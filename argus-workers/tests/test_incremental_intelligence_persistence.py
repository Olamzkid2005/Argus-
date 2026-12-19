"""SQLite persistence, restart/resume, concurrency and PostgreSQL SQL tests."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections import deque

import pytest

from incremental_intelligence.service import (
    IncrementalIntelligenceService,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    IncrementalIntelligenceStoreUnavailable,
    _PostgresIncrementalIntelligenceStore,
    _SQLiteIncrementalIntelligenceStore,
    reset_incremental_store,
)
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import incremental_support as helper
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-0000000d0001"
OBJECTIVE = "bypass a login form using default administrative credentials"
CATEGORY = "authentication-weakness"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "incremental-persist.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    reset_incremental_store()
    reset_incremental_service()
    yield path
    reset_incremental_service()
    reset_spec_store()


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def contract():
    return contracts()[0]


def _open(db_path):
    spec_store = _SQLiteSpecStore(db_path)
    store = _SQLiteIncrementalIntelligenceStore(db_path)
    service = IncrementalIntelligenceService(store=store, spec_store=spec_store)
    return store, service


def test_sqlite_persists_across_restart_and_engagement_resumption(
    db_path, contract
):
    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    eng_b = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec_store = _SQLiteSpecStore(db_path)
    spec = SpecService(spec_store)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="persist-a",
    )
    spec.stop()
    store, service = _open(db_path)
    acc = service.accumulate_for_engagement(eng_a)
    assert acc.created == 1
    intel_id = acc.records[0]["intelligence_id"]
    retrieved = service.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY
    )
    assert retrieved.recommended_ids() == [intel_id]
    usage_before = service.usage_history(eng_b, intelligence_id=intel_id)
    history_before = service.history(eng_b, intel_id)
    store.close()

    # Simulate a process restart: drop process-wide services and reopen the
    # same local database.
    reset_incremental_store()
    reset_incremental_service()
    reset_spec_store()
    store2, service2 = _open(db_path)
    try:
        again = service2.retrieve(
            eng_b, objective=OBJECTIVE, category=CATEGORY
        )
        assert again.recommended_ids() == [intel_id]
        assert service2.get_intelligence(eng_b, intel_id) is not None
        assert [item.version for item in service2.history(eng_b, intel_id)] == [
            item.version for item in history_before
        ]
        assert len(
            service2.usage_history(eng_b, intelligence_id=intel_id)
        ) == len(usage_before) + 1

        # Engagement resumption: B's own verified discovery arrives after the
        # restart and enriches the persisted record in a new version.
        spec2 = SpecService(_SQLiteSpecStore(db_path))
        helper.learn_verified(
            spec2,
            tenant_id=TENANT,
            engagement_id=eng_b,
            contract=contract,
            action_id="persist-b",
            evidence_refs=[f"evidence/{eng_b}/login-proof.json"],
        )
        spec2.stop()
        merged = service2.accumulate_for_engagement(eng_b)
        assert merged.updated == 1, merged.to_dict()
        head = service2.get_intelligence(eng_b, intel_id)
        assert head.version == 2
        assert len(head.provenance) == 2
        assert {p.source_engagement_id for p in head.provenance} == {
            eng_a,
            eng_b,
        }
        assert [item.version for item in service2.history(eng_b, intel_id)] == [
            1,
            2,
        ]
    finally:
        store2.close()

    # Second restart still sees the full history and merged head.
    store3, service3 = _open(db_path)
    try:
        history = service3.history(eng_b, intel_id)
        assert [item.version for item in history] == [1, 2]
        assert history[0].state == "current"
        assert len(history[0].provenance) == 1
        assert history[1].version == 2
        # Future-dated verification timestamps are not trusted as fresh.
        import copy
        from datetime import UTC, datetime, timedelta

        future_head = copy.deepcopy(history[1])
        future_head.provenance[0].verified_at = (
            datetime.now(UTC) + timedelta(days=3)
        ).isoformat()
        fresh, reason = future_head.is_fresh()
        assert fresh is False and "future" in reason
    finally:
        store3.close()


def test_concurrent_duplicate_accumulation_is_serialized(db_path, contract):
    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec = SpecService(_SQLiteSpecStore(db_path))
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="race-dup",
    )
    spec.stop()

    barrier = threading.Barrier(2)
    results: list[object] = []
    errors: list[BaseException] = []

    def worker():
        store, service = _open(db_path)
        try:
            barrier.wait(timeout=10)
            results.append(service.accumulate_for_engagement(eng_a))
        except BaseException as exc:  # noqa: BLE001 - captured for assertion
            errors.append(exc)
        finally:
            store.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors
    assert len(results) == 2
    assert all(item.available and item.authorized for item in results)
    assert sum(item.created for item in results) == 1, [
        item.to_dict() for item in results
    ]
    assert sum(item.duplicate for item in results) == 1, [
        item.to_dict() for item in results
    ]
    assert all(not item.errors for item in results)
    store, service = _open(db_path)
    try:
        visible = service.list_intelligence(eng_a)
        assert len(visible) == 1
        intel_id = visible[0]["intelligence_id"]
        assert [item.version for item in service.history(eng_a, intel_id)] == [1]
        head = service.get_intelligence(eng_a, intel_id)
        assert head.version == 1
        assert len(head.provenance) == 1
    finally:
        store.close()


def test_concurrent_conflicting_updates_preserve_both_versions(db_path, contract):
    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    eng_b = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec = SpecService(_SQLiteSpecStore(db_path))
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="race-conf-a",
        expected_result="an authenticated session",
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="race-conf-b",
        expected_result="a password reset token",
        evidence_refs=[f"evidence/{eng_b}/conflict.json"],
    )
    spec.stop()

    barrier = threading.Barrier(2)
    results: list[object] = []
    errors: list[BaseException] = []

    def worker(engagement_id: str):
        store, service = _open(db_path)
        try:
            barrier.wait(timeout=10)
            results.append(service.accumulate_for_engagement(engagement_id))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            store.close()

    threads = [
        threading.Thread(target=worker, args=(eng_a,)),
        threading.Thread(target=worker, args=(eng_b,)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not errors
    assert len(results) == 2
    assert all(item.available and item.authorized for item in results)
    outcomes = [item.to_dict() for item in results]
    assert not any(item["errors"] for item in outcomes), outcomes
    assert sum(item.created for item in results) == 1, outcomes
    assert sum(item.conflicted for item in results) == 1, outcomes

    store, service = _open(db_path)
    try:
        visible = service.list_intelligence(eng_a)
        assert len(visible) == 1
        intel_id = visible[0]["intelligence_id"]
        history = service.history(eng_a, intel_id)
        assert [item.version for item in history] == [1, 2]
        head = service.get_intelligence(eng_a, intel_id)
        assert head.version == 2
        assert head.state == "conflicted"
        assert len(head.provenance) == 2
        assert head.conflict_details
        # Retrieval excludes the conflicted head.
        assert service.retrieve(
            eng_a, objective=OBJECTIVE, category=CATEGORY
        ).recommendations == []
    finally:
        store.close()


def test_sqlite_store_unavailable_path_is_reported(db_path, tmp_path):
    # Opening a directory as a SQLite database must fail explicitly.
    bad_path = str(tmp_path)
    with pytest.raises(IncrementalIntelligenceStoreUnavailable):
        _SQLiteIncrementalIntelligenceStore(bad_path)


def test_retrieval_and_listing_paginate_beyond_1000_records(
    db_path, contract
):
    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    eng_b = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec = SpecService(_SQLiteSpecStore(db_path))
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="page-intel-target",
    )
    spec.stop()
    store, service = _open(db_path)
    try:
        acc = service.accumulate_for_engagement(eng_a)
        assert acc.created == 1, acc.to_dict()
        intel_id = acc.records[0]["intelligence_id"]
        head = store.get_head(TENANT, intel_id).to_dict()
        rows = []
        for index in range(1005):
            clone = json.loads(json.dumps(head))
            dummy_id = str(
                uuid.uuid5(uuid.NAMESPACE_URL, f"dummy-intel-{index}")
            )
            clone["intelligence_id"] = dummy_id
            clone["intelligence_key"] = f"dummy-key-{index}"
            clone["category"] = "dns-enumeration"
            clone["objective"] = "enumerate DNS subdomains and zone transfers"
            rows.append(
                (
                    dummy_id,
                    TENANT,
                    clone["intelligence_key"],
                    1,
                    clone["kind"],
                    "current",
                    "verified",
                    eng_a,
                    "",
                    json.dumps(clone, sort_keys=True),
                    head["created_at"],
                    "2030-01-01T00:00:00+00:00",
                )
            )
        conn = sqlite3.connect(db_path)
        try:
            conn.executemany(
                "INSERT INTO incremental_intelligence "
                "(intelligence_id, org_id, intelligence_key, version, kind, "
                "state, verification_status, source_engagement_id, "
                "source_experience_id, record, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            conn.commit()
        finally:
            conn.close()
        # The relevant record is older than 1000 newer rows but must still be
        # found (the old fixed LIMIT 1000 silently hid it).
        result = service.retrieve(
            eng_b, objective=OBJECTIVE, category=CATEGORY, limit=5
        )
        assert result.available and result.authorized
        assert result.recommended_ids() == [intel_id]
        listed = service.list_intelligence(eng_b)
        assert len(listed) == 1006
        assert any(item["intelligence_id"] == intel_id for item in listed)
        summary = service.summary(eng_b)
        assert summary["totals"]["records"] == 1006
    finally:
        store.close()


def test_spec_accumulation_paginates_beyond_2000_records(
    db_path, contract
):
    eng = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec_store = _SQLiteSpecStore(db_path)
    spec = SpecService(spec_store)
    learned = helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng,
        contract=contract,
        action_id="page-spec-target",
    )
    spec.stop()
    payload = spec_store.get(TENANT, learned.experience_id).to_dict()
    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.execute(
            "SELECT * FROM spec_experiences WHERE experience_id = ?",
            (learned.experience_id,),
        )
        columns = [item[0] for item in cursor.description]
        template = dict(zip(columns, cursor.fetchone(), strict=False))
        rows = []
        for index in range(2005):
            dummy_payload = json.loads(json.dumps(payload))
            dummy_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"dummy-spec-{index}"))
            dummy_payload["experience_id"] = dummy_id
            dummy_payload["submission_key"] = ""
            dummy_payload["state"] = "observed"
            dummy_payload["outcome"] = "attempted"
            dummy_payload["independently_verified"] = False
            dummy_payload["proof_status"] = ""
            dummy_payload["evidence_refs"] = []
            dummy_payload["verification_result_id"] = ""
            row = [template[column] for column in columns]
            values = {
                "experience_id": dummy_id,
                "submission_key": "",
                "state": "observed",
                "outcome": "attempted",
                "independently_verified": 0,
                "record": json.dumps(dummy_payload, sort_keys=True),
                "created_at": template["created_at"],
                "updated_at": "2030-01-01T00:00:00+00:00",
            }
            for column, value in values.items():
                row[columns.index(column)] = value
            rows.append(tuple(row))
        conn.executemany(
            f"INSERT INTO spec_experiences ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})",
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    store, service = _open(db_path)
    try:
        acc = service.accumulate_for_engagement(eng)
        assert acc.created == 1, acc.to_dict()
        assert acc.errors == []
        intel_id = acc.records[0]["intelligence_id"]
        head = service.get_intelligence(eng, intel_id)
        assert head is not None
        assert head.source_experience_id == learned.experience_id
    finally:
        store.close()


def test_keyset_pagination_survives_concurrent_updated_at_changes(
    db_path, contract
):
    eng = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec_store = _SQLiteSpecStore(db_path)
    spec = SpecService(spec_store)
    learned = helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng,
        contract=contract,
        action_id="keyset-base",
    )
    spec.stop()
    store, service = _open(db_path)
    try:
        acc = service.accumulate_for_engagement(eng)
        assert acc.created == 1, acc.to_dict()
        intel_real_id = acc.records[0]["intelligence_id"]
        head = store.get_head(TENANT, intel_real_id).to_dict()
        intel_rows = []
        for index in range(8):
            clone = json.loads(json.dumps(head))
            dummy_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"keyset-intel-{index}"))
            clone["intelligence_id"] = dummy_id
            clone["intelligence_key"] = f"keyset-intel-key-{index}"
            intel_rows.append(
                (
                    dummy_id,
                    TENANT,
                    clone["intelligence_key"],
                    1,
                    clone["kind"],
                    "current",
                    "verified",
                    eng,
                    "",
                    json.dumps(clone, sort_keys=True),
                    f"2026-12-01T00:00:{index:02d}+00:00",
                    "2030-01-01T00:00:00+00:00",
                )
            )
        conn = sqlite3.connect(db_path)
        try:
            conn.executemany(
                "INSERT INTO incremental_intelligence "
                "(intelligence_id, org_id, intelligence_key, version, kind, "
                "state, verification_status, source_engagement_id, "
                "source_experience_id, record, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                intel_rows,
            )
            conn.commit()
        finally:
            conn.close()
        all_intel_ids = {row[0] for row in intel_rows} | {intel_real_id}
        first, errors, cursor = store.query_heads_reporting_page(TENANT, limit=3)
        assert not errors and cursor is not None
        seen = [item.intelligence_id for item in first]
        unseen = sorted(all_intel_ids - set(seen))
        assert unseen
        target = unseen[len(unseen) // 2]
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                "UPDATE incremental_intelligence SET updated_at = ?, "
                "version = version + 1 WHERE org_id = ? AND intelligence_id = ?",
                ("2031-01-01T00:00:00+00:00", TENANT, target),
            )
            conn.commit()
        finally:
            conn.close()
        while cursor is not None:
            page, page_errors, cursor = store.query_heads_reporting_page(
                TENANT,
                limit=3,
                after_created_at=cursor[0],
                after_intelligence_id=cursor[1],
            )
            assert not page_errors
            seen.extend(item.intelligence_id for item in page)
        assert len(seen) == len(set(seen)) == len(all_intel_ids)
        assert set(seen) == all_intel_ids

        # The SPEC source scan follows the same immutable keyset ordering.
        learned_payload = spec_store.get(TENANT, learned.experience_id).to_dict()
        conn = sqlite3.connect(db_path)
        spec_columns = [
            item[0]
            for item in conn.execute(
                "SELECT * FROM spec_experiences WHERE experience_id = ? LIMIT 0",
                (learned.experience_id,),
            ).description
        ]
        template_row = conn.execute(
            "SELECT * FROM spec_experiences WHERE experience_id = ?",
            (learned.experience_id,),
        ).fetchone()
        template = dict(zip(spec_columns, template_row, strict=False))
        spec_rows = []
        dummy_spec_ids = set()
        for index in range(8):
            dummy_payload = json.loads(json.dumps(learned_payload))
            dummy_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"keyset-spec-{index}"))
            dummy_spec_ids.add(dummy_id)
            dummy_payload["experience_id"] = dummy_id
            dummy_payload["submission_key"] = ""
            row_values = dict(template)
            row_values.update(
                {
                    "experience_id": dummy_id,
                    "submission_key": "",
                    "record": json.dumps(dummy_payload, sort_keys=True),
                    "created_at": f"2026-12-01T00:00:{index:02d}+00:00",
                    "updated_at": "2030-01-01T00:00:00+00:00",
                }
            )
            spec_rows.append(tuple(row_values[column] for column in spec_columns))
        try:
            conn.executemany(
                f"INSERT INTO spec_experiences ({', '.join(spec_columns)}) "
                f"VALUES ({', '.join('?' for _ in spec_columns)})",
                spec_rows,
            )
            conn.commit()
        finally:
            conn.close()
        all_spec_ids = dummy_spec_ids | {learned.experience_id}
        first_spec, spec_cursor = spec_store.query_page(
            TENANT,
            record_kind="experience",
            source_engagement_id=eng,
            limit=3,
        )
        assert spec_cursor is not None
        seen_spec = [item.experience_id for item in first_spec]
        unseen_spec = sorted(all_spec_ids - set(seen_spec))
        assert unseen_spec
        spec_target = unseen_spec[len(unseen_spec) // 2]
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                "UPDATE spec_experiences SET updated_at = ? "
                "WHERE org_id = ? AND experience_id = ?",
                ("2031-01-01T00:00:00+00:00", TENANT, spec_target),
            )
            conn.commit()
        finally:
            conn.close()
        while spec_cursor is not None:
            page, spec_cursor = spec_store.query_page(
                TENANT,
                record_kind="experience",
                source_engagement_id=eng,
                limit=3,
                after_created_at=spec_cursor[0],
                after_experience_id=spec_cursor[1],
            )
            seen_spec.extend(item.experience_id for item in page)
        assert len(seen_spec) == len(set(seen_spec)) == len(all_spec_ids)
        assert set(seen_spec) == all_spec_ids
    finally:
        store.close()


def test_usage_keyset_pagination_survives_concurrent_insert(
    db_path, contract, monkeypatch
):
    from datetime import UTC, datetime, timedelta

    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    eng_b = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec = SpecService(_SQLiteSpecStore(db_path))
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="usage-page-base",
    )
    spec.stop()
    store, service = _open(db_path)
    try:
        acc = service.accumulate_for_engagement(eng_a)
        assert acc.created == 1, acc.to_dict()
        intel_id = acc.records[0]["intelligence_id"]
        base = datetime(2026, 12, 1, tzinfo=UTC)
        conn = sqlite3.connect(db_path)
        try:
            conn.executemany(
                "INSERT INTO incremental_intelligence_usage "
                "(org_id, intelligence_id, intelligence_version, engagement_id, "
                "purpose, decision, objective, context_digest, detail, created_at) "
                "VALUES (?, ?, 1, ?, 'retrieval', 'retrieved', '', '', '{}', ?)",
                [
                    (
                        TENANT,
                        intel_id,
                        eng_b,
                        (base + timedelta(seconds=index)).isoformat(),
                    )
                    for index in range(600)
                ],
            )
            conn.commit()
        finally:
            conn.close()

        original_usage_for = store.usage_for
        inserted: set[str] = set()

        def injecting_usage_for(*args, **kwargs):
            batch = original_usage_for(*args, **kwargs)
            if not inserted:
                inserted.add("new")
                conn = sqlite3.connect(db_path)
                try:
                    conn.execute(
                        "INSERT INTO incremental_intelligence_usage "
                        "(org_id, intelligence_id, intelligence_version, engagement_id, "
                        "purpose, decision, objective, context_digest, detail, created_at) "
                        "VALUES (?, ?, 1, ?, 'retrieval', 'retrieved', '', '', '{}', ?)",
                        (TENANT, intel_id, eng_b, "2030-01-01T00:00:00+00:00"),
                    )
                    conn.commit()
                finally:
                    conn.close()
            return batch

        monkeypatch.setattr(store, "usage_for", injecting_usage_for)
        events = service.usage_history(eng_b, intelligence_id=intel_id, limit=1000)
        assert inserted
        ids = [event["usage_id"] for event in events]
        assert len(ids) == len(set(ids)) == 600
        assert all(event["created_at"] < "2030-01-01T00:00:00+00:00" for event in events)
        # A fresh summary read sees every event, including the concurrent one.
        assert not service.summary(eng_b)["incomplete"]
        summary = service.summary(eng_b)
        assert summary["usage"]["events_for_engagement"] == 601
    finally:
        store.close()


# ── PostgreSQL store SQL alignment (recording fake cursor) ─────────────


class _RecordingCursor:
    def __init__(self, responses=None):
        self.responses = deque(responses or [])
        self.statements: list[tuple[str, tuple]] = []
        self.rowcount = 1
        self._current = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=()):
        self.statements.append((str(sql), tuple(params or ())))
        self._current = self.responses.popleft() if self.responses else None
        if isinstance(self._current, int):
            self.rowcount = self._current
            self._current = None
        return self

    def fetchone(self):
        return self._current

    def fetchall(self):
        return list(self._current or [])


def _install_fake_pg(monkeypatch, cursor):
    import database.connection as connection

    monkeypatch.setattr(connection, "db_cursor", lambda *a, **k: cursor)


def test_postgres_store_sql_placeholders_tenant_scope_and_casts(monkeypatch):
    record_payload = {
        "intelligence_id": "intel-pg-1",
        "tenant_id": TENANT,
        "intelligence_key": "key-1",
        "kind": "verified_angle",
        "state": "inactive" if False else "current",
        "verification_status": "verified",
        "category": CATEGORY,
        "objective": OBJECTIVE,
        "tool_sequence": ["httpx", "hydra"],
        "provenance": [],
    }
    # Empty tenant is refused before any SQL is issued.
    store = _PostgresIncrementalIntelligenceStore()
    cursor = _RecordingCursor()
    _install_fake_pg(monkeypatch, cursor)
    assert store.get_head("", "intel-pg-1") is None
    assert store.find_by_key("", "key-1") is None
    assert store.get_history("", "intel-pg-1") == []
    assert store.query_heads_reporting("") == ([], [])
    assert cursor.statements == []

    # create_head issues INSERT ... RETURNING, then append version from the
    # same record; the JSONB record is cast at parameter position 10.
    from incremental_intelligence.models import IntelligenceRecord

    rec = IntelligenceRecord.from_dict(record_payload)
    rec.version = 0
    rec.intelligence_key = "key-1"
    cursor = _RecordingCursor(responses=[("intel-pg-1",), None])
    _install_fake_pg(monkeypatch, cursor)
    saved, created = store.create_head(rec)
    assert created is True and saved is not None and saved.version == 1
    assert len(cursor.statements) == 2
    head_sql, head_params = cursor.statements[0]
    assert "INSERT INTO incremental_intelligence" in head_sql
    assert "ON CONFLICT (org_id, intelligence_key) DO NOTHING" in head_sql
    assert "RETURNING intelligence_id" in head_sql
    assert len(head_params) == 12
    assert head_params[1] == TENANT
    placeholders = head_sql.split("VALUES (", 1)[1].split(")", 1)[0].split(", ")
    assert len(placeholders) == 12
    assert placeholders[9] == "%s::jsonb"
    assert all(item == "%s" for i, item in enumerate(placeholders) if i != 9)
    # Parameter 10 is the serialized record JSON.
    assert isinstance(head_params[9], str) and "intel-pg-1" in head_params[9]
    version_sql, version_params = cursor.statements[1]
    assert "INSERT INTO incremental_intelligence_versions" in version_sql
    assert len(version_params) == 11
    v_placeholders = version_sql.split("VALUES (", 1)[1].split(")", 1)[0].split(
        ", "
    )
    assert v_placeholders[9] == "%s::jsonb"
    assert all(item == "%s" for i, item in enumerate(v_placeholders) if i != 9)

    # append_version locks the head row FOR UPDATE and uses optimistic version.
    rec.version = 0
    cursor = _RecordingCursor(responses=[(1, "key-1"), 1, None])
    _install_fake_pg(monkeypatch, cursor)
    saved, appended = store.append_version(rec, expected_version=1)
    assert appended is True and saved is not None and saved.version == 2
    select_sql, select_params = cursor.statements[0]
    assert "FOR UPDATE" in select_sql
    assert "WHERE org_id = %s AND intelligence_id = %s" in select_sql
    assert select_params == (TENANT, "intel-pg-1")
    update_sql, update_params = cursor.statements[1]
    assert "UPDATE incremental_intelligence SET version = %s" in update_sql
    assert "record = %s::jsonb" in update_sql
    assert "AND version = %s" in update_sql
    assert update_params[-1] == 1
    assert len(update_params) == 11
    assert isinstance(update_params[6], str)

    # Stale expected version returns (None, False) without updating.
    cursor = _RecordingCursor(responses=[(2, "key-1")])
    _install_fake_pg(monkeypatch, cursor)
    saved, appended = store.append_version(rec, expected_version=1)
    assert appended is False and saved is None
    assert len(cursor.statements) == 1

    # record_usage casts JSONB detail at its parameter position and is tenant
    # scoped; usage_for never queries without a tenant.
    cursor = _RecordingCursor(responses=[("usage-uuid-1",)])
    _install_fake_pg(monkeypatch, cursor)
    event = store.record_usage(
        TENANT,
        {
            "intelligence_id": "intel-pg-1",
            "intelligence_version": 1,
            "engagement_id": "eng-pg",
            "purpose": "planning",
            "decision": "retrieved",
            "objective": OBJECTIVE,
            "context_digest": "abc",
            "detail": {"score": 0.8},
        },
    )
    assert event["usage_id"] == "usage-uuid-1"
    usage_sql, usage_params = cursor.statements[0]
    assert "INSERT INTO incremental_intelligence_usage" in usage_sql
    assert usage_sql.count("%s::jsonb") == 1
    assert usage_params[0] == TENANT
    assert isinstance(usage_params[8], str)
    assert store.usage_for("", intelligence_id="x") == []

    # Head pagination uses stable keyset cursor with the tenant predicate.
    cursor = _RecordingCursor(responses=[[]])
    _install_fake_pg(monkeypatch, cursor)
    heads, head_errors = store.query_heads_reporting(
        TENANT,
        limit=500,
        after_created_at="2026-12-01T00:00:00+00:00",
        after_intelligence_id="intel-b",
    )
    assert heads == [] and head_errors == []
    query_sql, query_params = cursor.statements[0]
    assert "WHERE org_id = %s" in query_sql
    assert "ORDER BY created_at DESC, intelligence_id ASC LIMIT %s" in query_sql
    assert "OFFSET" not in query_sql
    assert "(created_at < %s OR (created_at = %s AND intelligence_id > %s))" in query_sql
    assert query_params == (
        TENANT,
        "2026-12-01T00:00:00+00:00",
        "2026-12-01T00:00:00+00:00",
        "intel-b",
        500,
    )

    # Usage history paginates with the same stable keyset predicate, no OFFSET.
    cursor = _RecordingCursor(responses=[[]])
    _install_fake_pg(monkeypatch, cursor)
    assert (
        store.usage_for(
            TENANT,
            engagement_id="eng-pg",
            limit=10,
            after_created_at="2026-12-01T00:00:00+00:00",
            after_usage_id="usage-b",
        )
        == []
    )
    usage_sql, usage_params = cursor.statements[0]
    assert "ORDER BY created_at DESC, usage_id DESC LIMIT %s" in usage_sql
    assert "OFFSET" not in usage_sql
    assert "(created_at < %s OR (created_at = %s AND usage_id < %s))" in usage_sql
    assert usage_params == (
        TENANT,
        "eng-pg",
        "2026-12-01T00:00:00+00:00",
        "2026-12-01T00:00:00+00:00",
        "usage-b",
        10,
    )


def test_migration_059_matches_store_and_is_structural():
    from pathlib import Path

    migration = (
        Path(__file__).resolve().parents[1]
        / "database"
        / "migrations"
        / "059_incremental_intelligence.sql"
    ).read_text()
    # All four tables and tenant/ownership guards exist.
    for table in (
        "incremental_intelligence",
        "incremental_intelligence_versions",
        "incremental_intelligence_links",
        "incremental_intelligence_usage",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in migration
    for needle in (
        "incremental_intelligence_versions_no_change",
        "BEFORE UPDATE OR DELETE",
        "incremental_intelligence_tenant_guard",
        "incremental_intelligence_no_delete",
        "NEW.version <= OLD.version",
        "incremental_intelligence_link_guard",
        "incremental_intelligence_usage_guard",
        "incremental_intelligence_versions_guard",
        "incremental_intelligence_links_immutable",
        "incremental_intelligence_usage_immutable",
        "FROM engagements",
        "BEFORE INSERT OR UPDATE ON incremental_intelligence",
        "Rollback",
        "idx_spec_experiences_org_source",
        "idx_spec_experiences_org_evidence",
    ):
        assert needle in migration
    # Migration 059 was already applied in existing environments; the new
    # keyset indexes must live in a later migration instead of being edited in.
    assert "idx_incremental_intelligence_org_created" not in migration
    assert "idx_spec_experiences_org_created" not in migration
    # The delete trigger's function must be declared before the trigger uses
    # it (PostgreSQL resolves the function at CREATE TRIGGER time).
    assert migration.index(
        "CREATE OR REPLACE FUNCTION incremental_intelligence_raise_delete"
    ) < migration.index(
        "CREATE TRIGGER incremental_intelligence_no_delete"
    )
    # No embedded transaction control: the migration runner owns it.
    assert "BEGIN;" not in migration
    assert "COMMIT;" not in migration
    # The migration declares the same record JSONB column the store writes.
    assert "record JSONB NOT NULL" in migration
    assert "org_id UUID NOT NULL" in migration
    assert "UNIQUE (org_id, intelligence_key)" in migration


def test_migration_060_adds_keyset_indexes_for_upgraded_databases(monkeypatch):
    import sys
    from pathlib import Path
    from types import SimpleNamespace

    from database.migrations import runner as migration_runner

    migrations_dir = (
        Path(__file__).resolve().parents[1] / "database" / "migrations"
    )
    migration_059 = (migrations_dir / "059_incremental_intelligence.sql").read_text()
    migration_060 = (
        migrations_dir / "060_incremental_intelligence_keyset_indexes.sql"
    ).read_text()
    assert "idx_incremental_intelligence_org_created" not in migration_059
    assert "idx_spec_experiences_org_created" not in migration_059
    for index_name, table in (
        ("idx_incremental_intelligence_org_created", "incremental_intelligence"),
        ("idx_spec_experiences_org_created", "spec_experiences"),
    ):
        assert f"CREATE INDEX IF NOT EXISTS {index_name}" in migration_060
        assert f"ON {table}(org_id, created_at DESC," in migration_060
    assert "BEGIN;" not in migration_060
    assert "COMMIT;" not in migration_060

    # Simulate a database where 059 was already applied: rerunning migrations
    # must apply 060 and issue its CREATE INDEX statements.
    all_files = [path.name for path in migration_runner._get_migration_files()]
    pending = {
        "060_incremental_intelligence_keyset_indexes.sql",
        "061_stage_plans.sql",
    }
    applied = [name for name in all_files if name not in pending]
    executed: list[str] = []

    class _Cursor:
        def __init__(self):
            self.rows: list[tuple] = []

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, sql, params=()):
            text = str(sql)
            executed.append(text)
            if "SELECT filename FROM _migrations" in text:
                self.rows = [(name,) for name in applied]
            elif "SELECT to_regclass" in text:
                self.rows = [("organizations",)]
            elif "information_schema.columns" in text:
                self.rows = [("status",)]
            else:
                self.rows = []

        def fetchone(self):
            return self.rows[0] if self.rows else None

        def fetchall(self):
            return list(self.rows)

    class _Connection:
        def cursor(self):
            return _Cursor()

        def commit(self):
            return None

        def rollback(self):
            return None

        def close(self):
            return None

    monkeypatch.setitem(
        sys.modules,
        "psycopg2",
        SimpleNamespace(connect=lambda *args, **kwargs: _Connection()),
    )
    applied_now = migration_runner.run_migrations("postgresql://fake/argus")
    assert applied_now == [
        "060_incremental_intelligence_keyset_indexes.sql",
        "061_stage_plans.sql",
    ]
    joined = "\n".join(executed)
    assert "CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_created" in joined
    assert "CREATE INDEX IF NOT EXISTS idx_spec_experiences_org_created" in joined
