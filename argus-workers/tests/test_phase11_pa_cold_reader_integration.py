"""Phase 11 / P-A: the cold reader has a production caller.

The gap these tests pin: ``ColdReader`` could independently re-derive memory
from durable storage and compare it with the stored projection, but nothing in
production ever called it. ``memory-gc`` reconstructed memory through the
snapshot it was meant to verify, so a journal-level disagreement between the
snapshot and the record was invisible.

The production consumer is ``argus memory-gc ENG --verify``. Each test states
the consequence: what the command must report, and what it must never do
(promote memory, write a decision, or delete a record).
"""

from __future__ import annotations

import json
import sqlite3
from argparse import Namespace
from datetime import UTC, datetime, timedelta

import pytest

from agent.continuity_compactor import (
    SNAPSHOT_SCHEMA_VERSION,
    CompactionSnapshot,
    ContinuityCompactor,
    get_snapshot_store,
    open_snapshot_store,
)
from agent.continuity_memory import EngagementMemory
from agent.continuity_repository import (
    AGENT_STARTED,
    HYPOTHESIS_RECORDED,
    OBSERVATION_RECORDED,
    SQLiteContinuityJournal,
)
from agent.memory_cold_reader import (
    ColdReader,
    default_evidence_reader,
    default_scope_resolver,
)
from agent.memory_invalidation import DEFAULT_POLICY
from agent.memory_invalidation_store import get_invalidation_store
from cli.cmd import memory_gc as memory_gc_module
from cli.cmd.memory_gc import cmd_memory_gc
from tools.effective_scope import (
    POLICY_ALLOWLIST,
    SOURCE_POSTGRES,
    EffectiveScope,
    scope_fingerprint,
)

ENGAGEMENT = "ENG-phase11-pa"
OTHER = "ENG-phase11-pa-other"
SCOPE_DOMAINS = ["example.com"]


def make_scope(engagement_id: str = ENGAGEMENT) -> EffectiveScope:
    recorded = {"domains": list(SCOPE_DOMAINS), "ipRanges": []}
    return EffectiveScope(
        engagement_id=engagement_id,
        policy=POLICY_ALLOWLIST,
        source=SOURCE_POSTGRES,
        scope=recorded,
        fingerprint=scope_fingerprint(POLICY_ALLOWLIST, recorded),
    )


def scope_reference(engagement_id: str = ENGAGEMENT) -> dict:
    return make_scope(engagement_id).reference()


def seed(
    path: str,
    engagement_id: str = ENGAGEMENT,
    *,
    title: str = "Reflected XSS",
    endpoint: str = "https://example.com/search",
    finding_id: str = "F-1",
) -> None:
    """Write a real journal through the real SQLite backend."""
    journal = SQLiteContinuityJournal(path)
    try:
        journal.append(
            engagement_id,
            AGENT_STARTED,
            payload={
                "objective": "Assess example.com",
                "target": "https://example.com",
                "continuity_id": f"RUN-{engagement_id}",
                "scope_reference": scope_reference(engagement_id),
            },
            idempotency_key=f"start:{engagement_id}",
        )
        journal.append(
            engagement_id,
            HYPOTHESIS_RECORDED,
            payload={
                "hypothesis": "Try the login form for CSRF",
                "status": "active",
                "confidence": 0.3,
            },
        )
        journal.append(
            engagement_id,
            OBSERVATION_RECORDED,
            action_id=f"act-{engagement_id}",
            payload={
                "kind": "finding",
                "value": title,
                "endpoint": endpoint,
                "type": "xss",
                "source_tool": "dalfox",
                "finding_id": finding_id,
                "verification_status": "CONFIRMED",
                "proof_status": "REPRODUCED",
                "verifier": "finding_verifier",
                "evidence_refs": ["evidence://xss/1"],
            },
            idempotency_key=f"obs:{engagement_id}:{finding_id}",
        )
    finally:
        journal.close()


def compact(path: str, engagement_id: str = ENGAGEMENT):
    journal = SQLiteContinuityJournal(path)
    snapshot_store = get_snapshot_store(path, force_backend="sqlite")
    try:
        return ContinuityCompactor(journal, snapshot_store).compact(
            engagement_id,
            scope_reference=scope_reference(engagement_id),
            force=True,
        )
    finally:
        snapshot_store.close()
        journal.close()


def verification(
    *,
    finding_id: str = "F-1",
    proof_status: str = "reproduced",
    attempt_id: str = "",
) -> dict:
    return {
        "id": attempt_id or f"attempt-{proof_status}-{finding_id}",
        "finding_id": finding_id,
        "proof_status": proof_status,
        "verifier_id": "finding_verifier",
        "completed": True,
        "created_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
        "evidence_refs": ["evidence://verify/1"],
    }


def make_reader(
    path: str,
    *,
    evidence=(),
    journal_factory=None,
    snapshot_factory=None,
    scope_resolver=None,
) -> ColdReader:
    """A real cold reader over fresh handles to the test database."""
    return ColdReader(
        journal_factory=journal_factory or (lambda: SQLiteContinuityJournal(path)),
        snapshot_factory=snapshot_factory
        or (lambda: open_snapshot_store(path, force_backend="sqlite")),
        evidence_reader=lambda engagement_id: list(evidence),
        scope_resolver=scope_resolver or (lambda engagement_id: make_scope(engagement_id)),
        policy=DEFAULT_POLICY,
    )


def use_reader(monkeypatch, reader) -> None:
    monkeypatch.setattr(memory_gc_module, "_cold_reader", lambda _args: reader)


def args(path: str, engagements, **overrides) -> Namespace:
    values = {
        "local": True,
        "db": path,
        "engagement_id": list(engagements),
        "verify": True,
        "json": True,
        "apply": False,
        "confirm": False,
    }
    values.update(overrides)
    return Namespace(**values)


def json_payload(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def snapshot_rows(path: str, engagement_id: str = ENGAGEMENT) -> list[dict]:
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        return [
            snapshot.to_dict()
            for snapshot in (
                store.get(engagement_id, sequence, schema)
                for sequence, schema in store.sequences(engagement_id)
            )
            if snapshot is not None
        ]
    finally:
        store.close()


def journal_head(path: str, engagement_id: str = ENGAGEMENT) -> tuple[int, int]:
    journal = SQLiteContinuityJournal(path)
    try:
        return journal.count(engagement_id), journal.last_sequence(engagement_id)
    finally:
        journal.close()


# --- the production path is wired ----------------------------------------


def test_the_production_factory_binds_fresh_handles_to_the_inspected_database(
    tmp_path,
):
    path = str(tmp_path / "continuity.db")
    reader = memory_gc_module._cold_reader(args(path, [ENGAGEMENT]))

    assert isinstance(reader, ColdReader)
    journal = reader.journal_factory()
    try:
        assert journal.db_path == path
    finally:
        journal.close()
    store = reader.snapshot_factory()
    try:
        assert store.db_path == path
    finally:
        store.close()
    assert reader.evidence_reader is default_evidence_reader
    assert reader.scope_resolver is default_scope_resolver


def test_memory_gc_verify_invokes_the_cold_reader_for_each_engagement(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path, ENGAGEMENT)
    compact(path, ENGAGEMENT)
    seed(path, OTHER, finding_id="F-2")
    compact(path, OTHER)
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    calls = []
    original = ColdReader.read

    def recording_read(self, engagement_id, **kwargs):
        calls.append((engagement_id, dict(kwargs)))
        return original(self, engagement_id, **kwargs)

    monkeypatch.setattr(ColdReader, "read", recording_read)

    assert cmd_memory_gc(args(path, [ENGAGEMENT, OTHER])) == 0
    assert [call[0] for call in calls] == [ENGAGEMENT, OTHER]
    assert all(call[1]["persist"] is False for call in calls)


# --- what a verified read reports ----------------------------------------


def test_a_valid_cold_record_is_reported_as_verified(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 0
    payload = json_payload(capsys)
    report = payload["engagements"][0]
    result = report["verification"]

    assert result["status"] == "verified"
    assert result["verified"] is True
    assert result["empty"] is False
    # Three seeded events plus the compaction record.
    assert result["journal_events"] == 4
    assert result["snapshot_sequence"] == 3
    assert result["last_sequence"] == 4
    assert result["problems"] == []
    assert result["mismatches"] == []
    assert payload["verification_incomplete"] is False

    assert cmd_memory_gc(args(path, [ENGAGEMENT], json=False)) == 0
    text = capsys.readouterr().out
    assert "Verification: VERIFIED" in text
    assert "agree (4 event(s), snapshot sequence 3)" in text


def test_a_journal_without_a_snapshot_is_verified_and_says_so(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path)
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 0
    result = json_payload(capsys)["engagements"][0]["verification"]

    assert result["status"] == "verified"
    assert result["snapshot_sequence"] is None
    assert any("no compaction snapshot" in note for note in result["notes"])


def test_an_empty_engagement_is_empty_not_verified(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "continuity.db")
    use_reader(monkeypatch, make_reader(path))

    assert cmd_memory_gc(args(path, ["ENG-EMPTY"])) == 0
    payload = json_payload(capsys)
    result = payload["engagements"][0]["verification"]

    assert result["status"] == "empty"
    assert result["verified"] is False
    assert payload["verification_incomplete"] is False

    assert cmd_memory_gc(args(path, ["ENG-EMPTY"], json=False)) == 0
    assert "Verification: EMPTY" in capsys.readouterr().out


def test_a_snapshot_without_a_journal_is_not_reported_as_empty(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        store.save(
            CompactionSnapshot(
                engagement_id="ENG-SNAPSHOT-ONLY",
                covered_through_sequence=1,
                schema_version=SNAPSHOT_SCHEMA_VERSION,
                memory=EngagementMemory(engagement_id="ENG-SNAPSHOT-ONLY").to_dict(),
                experiments=[],
                authorization={},
                covered_event_count=0,
            )
        )
    finally:
        store.close()
    use_reader(monkeypatch, make_reader(path))

    assert cmd_memory_gc(args(path, ["ENG-SNAPSHOT-ONLY"])) == 1
    payload = json_payload(capsys)
    inspection = payload["engagements"][0]
    result = inspection["verification"]

    assert result["status"] == "failed"
    assert result["verified"] is False
    # The inspection sees the snapshot, but the cold read never trusts it: with
    # no journal events there is nothing to compare it against.
    assert inspection["snapshot_sequence"] == 1
    assert result["snapshot_sequence"] is None
    assert any("no events" in problem for problem in result["problems"])
    assert payload["verification_incomplete"] is True


# --- missing, corrupt and unreadable records ------------------------------


def test_a_snapshot_entry_without_journal_backing_is_reported_as_missing(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        latest = store.latest(ENGAGEMENT)
        memory = latest.to_memory()
        memory.findings.append(
            {
                "finding_id": "F-ghost",
                "title": "Injected finding",
                "endpoint": "https://example.com/ghost",
                "confirmed": True,
                "sequence": 99,
                "evidence_refs": [],
            }
        )
        store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        store.close()
    use_reader(
        monkeypatch,
        make_reader(
            path,
            evidence=[verification(), verification(finding_id="F-ghost")],
        ),
    )

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 1
    payload = json_payload(capsys)
    result = payload["engagements"][0]["verification"]

    assert result["status"] == "failed"
    assert any("snapshot_only" in item["detail"] for item in result["mismatches"])
    assert any(item["key"] == "id:F-ghost" for item in result["mismatches"])
    assert any("no journal event behind it" in problem for problem in result["problems"])


def test_a_journal_entry_missing_from_the_snapshot_is_reported_as_inconsistent(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)
    journal = SQLiteContinuityJournal(path)
    try:
        journal.append(
            ENGAGEMENT,
            OBSERVATION_RECORDED,
            action_id="act-after-snapshot",
            payload={
                "kind": "endpoint",
                "value": "https://example.com/tail",
                "source_tool": "httpx",
            },
        )
    finally:
        journal.close()
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        latest = store.latest(ENGAGEMENT)
        memory = latest.to_memory()
        memory.findings = []
        store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        store.close()
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 1
    result = json_payload(capsys)["engagements"][0]["verification"]

    assert result["status"] == "failed"
    assert any("journal_only" in item["detail"] for item in result["mismatches"])


def test_a_corrupt_snapshot_does_not_crash_the_other_engagements(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path, ENGAGEMENT)
    compact(path, ENGAGEMENT)
    seed(path, OTHER, finding_id="F-2")
    compact(path, OTHER)
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "INSERT INTO agent_continuity_compactions"
            " (engagement_id, covered_through_sequence, schema_version, snapshot, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (ENGAGEMENT, 999, SNAPSHOT_SCHEMA_VERSION, "{not json", "2026-01-01T00:00:00+00:00"),
        )
        connection.commit()
    finally:
        connection.close()
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(args(path, [ENGAGEMENT, OTHER])) == 1
    payload = json_payload(capsys)
    first, second = payload["engagements"]

    assert first["verification"]["status"] == "failed"
    assert any(
        "could not be read" in problem or "not valid JSON" in problem
        for problem in first["verification"]["problems"]
    )
    assert second["verification"]["status"] == "verified"
    assert payload["verification_incomplete"] is True


@pytest.mark.parametrize("json_mode", [True, False])
def test_an_unreadable_journal_is_a_failed_verification_not_a_pass(
    tmp_path, monkeypatch, capsys, json_mode
):
    from agent.continuity_memory import ContinuityUnavailable

    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)

    class BrokenJournal:
        backend = "broken"

        def events(self, engagement_id, **kwargs):
            raise ContinuityUnavailable("journal schema is missing")

        def close(self):
            return None

    use_reader(
        monkeypatch,
        make_reader(path, evidence=[verification()], journal_factory=lambda: BrokenJournal()),
    )

    assert cmd_memory_gc(args(path, [ENGAGEMENT], json=json_mode)) == 1
    out = capsys.readouterr().out
    if json_mode:
        result = json.loads(out)["engagements"][0]["verification"]
        assert result["status"] == "failed"
        assert any("continuity unavailable" in problem for problem in result["problems"])
    else:
        assert "Verification: FAILED" in out
        assert "continuity unavailable" in out


def test_unavailable_evidence_is_reported_as_unverified_not_as_success(
    tmp_path, monkeypatch, capsys
):
    from runtime import pre_gate

    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)

    def unavailable(_engagement_id):
        raise pre_gate.StoreUnavailable("verification store is down")

    monkeypatch.setattr(pre_gate, "default_verifications_reader", unavailable)
    monkeypatch.setattr(
        "tools.effective_scope.resolve_effective_scope",
        lambda engagement_id: make_scope(engagement_id),
    )

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 1
    result = json_payload(capsys)["engagements"][0]["verification"]

    assert result["status"] == "failed"
    assert result["verified"] is False
    assert any(
        "verification evidence unavailable" in problem
        and "verification store is down" in problem
        for problem in result["problems"]
    )
    assert any(
        "verification evidence was not supplied" in problem
        for problem in result["invalidations"]["problems"]
    )


def test_a_reader_failure_is_reported_not_raised(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)

    class ExplodingReader:
        def read(self, engagement_id, *, persist=False):
            raise RuntimeError("cold reader exploded")

    use_reader(monkeypatch, ExplodingReader())

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 1
    result = json_payload(capsys)["engagements"][0]["verification"]

    assert result["status"] == "failed"
    assert any("cold read failed" in problem for problem in result["problems"])
    assert "cold reader exploded" in result["problems"][0]


# --- isolation, provenance and non-mutation -------------------------------


def test_verification_is_isolated_by_engagement(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "continuity.db")
    seed(path, ENGAGEMENT)
    compact(path, ENGAGEMENT)
    seed(path, OTHER, title="Other engagement XSS", finding_id="F-other")
    compact(path, OTHER)
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        latest = store.latest(OTHER)
        memory = latest.to_memory()
        memory.findings.append(
            {
                "finding_id": "F-other-ghost",
                "title": "Other ghost",
                "endpoint": "https://other.example/ghost",
                "confirmed": True,
                "sequence": 99,
                "evidence_refs": [],
            }
        )
        store.save(
            CompactionSnapshot(
                engagement_id=OTHER,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        store.close()
    use_reader(
        monkeypatch,
        make_reader(
            path,
            evidence=[verification(), verification(finding_id="F-other-ghost")],
        ),
    )

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 0
    payload = json_payload(capsys)
    isolated = json.dumps(payload["engagements"][0])
    assert payload["engagements"][0]["verification"]["status"] == "verified"
    assert "F-other-ghost" not in isolated
    assert OTHER not in isolated

    assert cmd_memory_gc(args(path, [ENGAGEMENT, OTHER])) == 1
    payload = json_payload(capsys)
    first, second = payload["engagements"]
    assert first["verification"]["status"] == "verified"
    assert second["verification"]["status"] == "failed"
    assert any(
        item["key"] == "id:F-other-ghost"
        for item in second["verification"]["mismatches"]
    )


def test_verification_preserves_timestamps_and_entry_identity(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)
    journal = SQLiteContinuityJournal(path)
    try:
        before = {
            int(event.sequence): str(getattr(event, "recorded_at", "") or "")
            for event in journal.events(ENGAGEMENT)
        }
    finally:
        journal.close()
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 0
    result = json_payload(capsys)["engagements"][0]["verification"]

    read_at = datetime.fromisoformat(result["read_at"])
    assert read_at.tzinfo is not None
    assert result["last_sequence"] == max(before)
    journal = SQLiteContinuityJournal(path)
    try:
        after = {
            int(event.sequence): str(getattr(event, "recorded_at", "") or "")
            for event in journal.events(ENGAGEMENT)
        }
    finally:
        journal.close()
    assert after == before


def test_verification_does_not_mutate_or_delete_cold_records(tmp_path):
    from cli.cmd.memory_gc import verify_engagement

    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)
    snapshots_before = snapshot_rows(path)
    head_before = journal_head(path)

    result = verify_engagement(
        ENGAGEMENT, reader=make_reader(path, evidence=[verification()])
    )

    assert result["status"] == "verified"
    assert snapshot_rows(path) == snapshots_before
    assert journal_head(path) == head_before


def test_verification_does_not_persist_invalidation_decisions(tmp_path):
    from cli.cmd.memory_gc import verify_engagement

    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)

    result = verify_engagement(
        ENGAGEMENT,
        reader=make_reader(
            path, evidence=[verification(proof_status="not_reproduced")]
        ),
    )

    assert result["status"] == "verified"
    assert result["invalidations"]["counts"]["invalidated"] >= 1
    store = get_invalidation_store(path, force_backend="sqlite")
    try:
        stored, _ = store.latest_with_status(ENGAGEMENT)
    finally:
        store.close()
    assert not stored, "a verification read must not write invalidation decisions"


def test_verification_never_exposes_or_promotes_memory_content(
    tmp_path, monkeypatch, capsys
):
    path = str(tmp_path / "continuity.db")
    seed(path, title="PA-SECRET-TITLE", endpoint="https://example.com/pa-secret")
    compact(path)
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(args(path, [ENGAGEMENT])) == 0
    payload = json_payload(capsys)
    report = payload["engagements"][0]
    result = report["verification"]
    serialized = json.dumps(result)

    assert result["status"] == "verified"
    assert "PA-SECRET-TITLE" not in serialized
    assert "pa-secret" not in serialized
    assert "memory" not in result
    assert "usable_memory" not in result
    assert "findings" not in result
    assert "PA-SECRET-TITLE" not in json.dumps(report)

    assert cmd_memory_gc(args(path, [ENGAGEMENT], json=False)) == 0
    text = capsys.readouterr().out
    assert "PA-SECRET-TITLE" not in text
    assert "pa-secret" not in text


def test_a_disproved_entry_stays_excluded_from_the_usable_view(tmp_path):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)

    report = make_reader(
        path, evidence=[verification(proof_status="not_reproduced")]
    ).read(ENGAGEMENT, persist=False)

    assert report.inspection_complete
    assert report.usable_memory is not None
    assert report.usable_memory.findings == []
    assert any(decision.reason == "disproved" for decision in report.invalidations.decisions)


# --- compatibility and safety gates ---------------------------------------


def test_without_verify_the_report_is_unchanged(tmp_path, capsys):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)

    assert cmd_memory_gc(args(path, [ENGAGEMENT], verify=False)) == 0
    payload = json_payload(capsys)

    assert "verification" not in payload["engagements"][0]
    assert "verification_incomplete" not in payload
    assert payload["read_only"] is True


def test_verify_and_apply_cannot_be_combined(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "continuity.db")
    seed(path)
    compact(path)
    use_reader(monkeypatch, make_reader(path, evidence=[verification()]))

    assert cmd_memory_gc(
        args(path, [ENGAGEMENT], verify=True, apply=True, confirm=True)
    ) == 2
    out = capsys.readouterr().out
    assert "--verify" in out
    assert "--apply" in out


def test_the_parser_refuses_to_combine_verify_and_apply(capsys):
    from cli.main import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(
            ["memory-gc", ENGAGEMENT, "--verify", "--apply", "--confirm"]
        )
    error = capsys.readouterr().err
    assert "--verify" in error
    assert "--apply" in error
    assert "not allowed with" in error
