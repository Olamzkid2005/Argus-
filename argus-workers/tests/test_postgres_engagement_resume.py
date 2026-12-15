"""P1.1: PostgreSQL engagement resumption against a real PostgreSQL server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest
from psycopg2.extras import Json

try:
    import pgserver  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    pgserver = None

TARGET = "https://app.example.com"
TENANT = "00000000-0000-0000-0000-00000000f001"


def _reset_connection_manager() -> None:
    import database.connection as connection

    if connection._db is not None:
        connection._db.close()
    connection._db = None


def _validated_test_server() -> str | None:
    dsn = os.getenv("ARGUS_TEST_DATABASE_URL")
    if not dsn:
        return None
    return dsn


@pytest.fixture(scope="module")
def postgres_url(tmp_path_factory):
    server_dsn = _validated_test_server()
    if server_dsn is not None:
        _reset_connection_manager()
        yield server_dsn
        _reset_connection_manager()
        return
    if pgserver is None:
        pytest.skip("pgserver unavailable and ARGUS_TEST_DATABASE_URL not set")
    server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata_resume")))
    url = server.get_uri()
    _reset_connection_manager()
    yield url
    _reset_connection_manager()
    server.cleanup()


@pytest.fixture(scope="module")
def migrated(postgres_url):
    from database.migrations.runner import run_migrations

    run_migrations(postgres_url)
    yield postgres_url


@pytest.fixture()
def pg(migrated, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", migrated)
    _reset_connection_manager()
    from runtime.engagement_policy import clear_policy_cache

    clear_policy_cache()
    yield migrated
    _reset_connection_manager()
    clear_policy_cache()


def _create_engagement(
    *,
    metadata: dict | None = None,
    status: str = "paused",
    scope: dict | None = None,
) -> str:
    from database.repositories.engagement_repository import EngagementRepository

    created = EngagementRepository().create(
        {
            "org_id": TENANT,
            "target": TARGET,
            "target_url": TARGET,
            "status": status,
            "authorized_scope": scope
            or {"domains": ["app.example.com"], "ipRanges": []},
            "created_by": "resume-test",
            "scan_type": "web",
            "metadata": dict(metadata or {}),
        }
    )
    return str(created["id"])


def _save_reference(engagement_id: str) -> None:
    from database.repositories.engagement_repository import EngagementRepository
    from tools.effective_scope import resolve_effective_scope

    repo = EngagementRepository()
    row = repo.find_by_id(engagement_id)
    metadata = dict(row.get("metadata") or {})
    metadata["authorization_reference"] = resolve_effective_scope(engagement_id).reference()
    repo.update_by_id(engagement_id, {"metadata": metadata})


def _save_phase_checkpoint(engagement_id: str, *, payload: dict | None = None) -> str:
    from checkpoint_manager import CheckpointManager

    data = {
        "target": TARGET,
        "trace_id": "trace-pg-resume-1",
        "aggressiveness": "high",
        "format": "json",
        "phase_results": [
            {"phase": "recon", "findings_count": 2, "status": "completed"}
        ],
        "findings_count": 2,
        "degradation_ledger": {"_missing": True},
        "task_states": [
            {"id": "T-1", "phase": "recon", "status": "completed"},
            {"id": "T-2", "phase": "scan", "status": "pending"},
        ],
        "planner_state": {
            "current_objective": "validate authentication",
            "queued_tasks": ["T-2"],
        },
        "objectives": ["Validate authentication", "Check access control"],
    }
    if payload:
        data.update(payload)
    mgr = CheckpointManager()
    checkpoint_id = mgr.save_checkpoint(engagement_id, "recon", data)
    time.sleep(0.01)
    # Per-tool checkpoint written later must not hide the phase checkpoint.
    mgr.save_tool_checkpoint(
        engagement_id, "scan", "nuclei", {"tool": "nuclei", "output": "raw"}
    )
    return checkpoint_id


def _seed_full_engagement() -> tuple[str, str, str, str]:
    from database.repositories.finding_repository import FindingRepository
    from database.repositories.verification_repository import (
        VerificationRepository,
    )

    engagement_id = _create_engagement(
        status="paused",
        metadata={
            "aggressiveness": "high",
            "format": "json",
            "llm_refine": True,
            "objectives": ["Validate authentication", "Check access control"],
            "task_states": [
                {"id": "T-1", "phase": "recon", "status": "completed"},
                {"id": "T-2", "phase": "scan", "status": "pending"},
            ],
            "planner_state": {"current_objective": "validate authentication"},
        },
    )
    finding_id = FindingRepository().create_finding(
        engagement_id=engagement_id,
        finding_type="XSS",
        severity="MEDIUM",
        endpoint="/login",
        evidence={
            "proof_evidence_refs": ["evidence/pg/req-1.json"],
            "artifacts": [
                {"path": "evidence/pg/shot-1.png", "type": "screenshot"}
            ],
        },
        confidence=0.7,
        source_tool="nuclei",
        status="PENDING",
    )
    verification_id = VerificationRepository().record(
        engagement_id=engagement_id,
        finding_id=finding_id,
        target=TARGET,
        proof_status="inconclusive",
        reproduced=None,
        evidence_refs=["evidence/pg/req-1.json"],
    )
    assert verification_id is not None
    checkpoint_id = _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)
    return engagement_id, finding_id, verification_id, checkpoint_id


def test_postgres_resume_restores_state_in_fresh_runtime_process(pg):
    engagement_id, finding_id, verification_id, checkpoint_id = (
        _seed_full_engagement()
    )
    _reset_connection_manager()  # shut down the seeding runtime

    script = (
        "import json;"
        "from runtime.engagement_resume import PostgresEngagementResumeService;"
        f"state = PostgresEngagementResumeService().resume({engagement_id!r});"
        "print(json.dumps(state.to_dict(), default=str))"
    )
    env = dict(os.environ)
    env["DATABASE_URL"] = pg
    env.pop("ARGUS_LOCAL_MODE", None)
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    restored = json.loads(proc.stdout.strip().splitlines()[-1])

    assert restored["engagement_id"] == engagement_id
    assert restored["target"] == TARGET
    assert restored["status"] == "running"
    assert restored["previous_status"] == "paused"
    assert restored["configuration"]["aggressiveness"] == "high"
    assert restored["configuration"]["output_format"] == "json"
    assert restored["configuration"]["llm_refine"] is True
    assert restored["objectives"] == [
        "Validate authentication",
        "Check access control",
    ]
    assert restored["progress"]["phase_results"][0]["phase"] == "recon"
    assert restored["completed_phases"] == ["recon"]
    assert restored["remaining_phases"] == ["scan", "analyze", "report"]
    assert restored["task_states"][1] == {
        "id": "T-2",
        "phase": "scan",
        "status": "pending",
    }
    assert restored["planner_state"]["current_objective"] == "validate authentication"
    assert restored["checkpoint"]["id"] == checkpoint_id
    assert restored["checkpoint"]["phase"] == "recon"
    assert len(restored["checkpoint_references"]) == 2
    assert finding_id in restored["finding_ids"]
    assert verification_id in restored["verification_result_ids"]
    refs = {
        ref
        for row in restored["evidence_references"]
        if row["finding_id"] == finding_id
        for ref in row["evidence_refs"]
    }
    assert "evidence/pg/req-1.json" in refs
    assert "evidence/pg/shot-1.png" in refs
    assert restored["authorization"]["revalidated"] is True
    assert restored["authorization"]["target_authorized"] is True
    assert restored["recovery_metadata"]["resume_count"] == 1
    assert restored["recovery_metadata"]["resumed_from_phase"] == "recon"

    # Reload through a fresh pool: the resume write was committed atomically.
    _reset_connection_manager()
    from database.repositories.engagement_repository import EngagementRepository

    row = EngagementRepository().find_by_id(engagement_id)
    assert row is not None
    assert row["status"] == "running"
    assert row["resumed_at"] is not None
    assert row["metadata"]["recovery"]["resume_count"] == 1
    assert row["metadata"]["recovery"]["checkpoint_id"] == checkpoint_id
    assert row["metadata"]["authorization_reference"]["fingerprint"].startswith(
        "sha256:"
    )


def test_resume_refuses_changed_or_invalid_scope(pg):
    from database.connection import db_cursor
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement()
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    # Scope changed after the engagement started: fail closed.
    EngagementRepository().update_by_id(
        engagement_id,
        {"authorized_scope": {"domains": ["other.example.com"], "ipRanges": []}},
    )
    with pytest.raises(ResumeRefused) as changed:
        PostgresEngagementResumeService().resume(engagement_id)
    assert changed.value.code == "authorization_changed"

    # Corrupt scope record is a denial, not a fallback (on an engagement with
    # no saved reference, so the denial comes from the scope parser itself).
    corrupt_id = _create_engagement()
    _save_phase_checkpoint(corrupt_id)
    with db_cursor() as cursor:
        cursor.execute(
            "UPDATE engagements SET authorized_scope = %s::jsonb WHERE id = %s",
            (Json("not-a-scope-object"), corrupt_id),
        )
    with pytest.raises(ResumeRefused) as invalid:
        PostgresEngagementResumeService().resume(corrupt_id)
    assert invalid.value.code == "authorization_denied"

    # Neither refusal changed the engagement state.
    for eid in (engagement_id, corrupt_id):
        row = EngagementRepository().find_by_id(eid)
        assert row["status"] == "paused"
        assert row["resumed_at"] is None


def test_resume_refuses_expired_engagement_policy(pg):
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_policy import POLICY_SCHEMA_VERSION
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement(
        metadata={
            "engagement_policy": {
                "schema_version": POLICY_SCHEMA_VERSION,
                "targets": {"authorized_domains": ["app.example.com"]},
                "expires_at": "2020-01-01T00:00:00+00:00",
            }
        }
    )
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    with pytest.raises(ResumeRefused) as expired:
        PostgresEngagementResumeService().resume(engagement_id)
    assert expired.value.code == "policy_denied"

    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "paused"
    assert row["resumed_at"] is None


def test_resume_refuses_checkpoint_with_unavailable_evidence(pg, tmp_path):
    from checkpoint_manager import CheckpointManager
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.checkpoint_integrity import CheckpointIntegrityError
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    missing = tmp_path / "missing-evidence.json"
    engagement_id = _create_engagement()
    _save_phase_checkpoint(
        engagement_id, payload={"evidence_refs": [str(missing)]}
    )
    _save_reference(engagement_id)

    with pytest.raises(CheckpointIntegrityError) as ckpt_error:
        CheckpointManager().load_latest_phase_checkpoint(engagement_id)
    assert ckpt_error.value.state == "evidence_unavailable"

    with pytest.raises(ResumeRefused) as refused:
        PostgresEngagementResumeService().resume(engagement_id)
    assert "unavailable evidence" in refused.value.reason
    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "paused"
    assert row["resumed_at"] is None

    missing.write_text("{}", encoding="utf-8")
    restored = PostgresEngagementResumeService().resume(engagement_id)
    assert restored.status == "running"


def test_resume_revalidates_scope_under_row_lock(pg):
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement()
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    class _ScopeRaceService(PostgresEngagementResumeService):
        def _prepare(self, eid):
            state, metadata = super()._prepare(eid)
            # Scope changes after preparation resolved authorization but before
            # the row lock is acquired in _persist_resume.
            EngagementRepository().update_by_id(
                eid,
                {
                    "authorized_scope": {
                        "domains": ["other.example.com"],
                        "ipRanges": [],
                    }
                },
            )
            return state, metadata

    with pytest.raises(ResumeRefused) as refused:
        _ScopeRaceService().resume(engagement_id)
    assert refused.value.code == "authorization_changed"

    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "paused"
    assert row["resumed_at"] is None
    assert "recovery" not in (row["metadata"] or {})


def test_resume_revalidates_policy_under_row_lock(pg):
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_policy import POLICY_SCHEMA_VERSION, clear_policy_cache
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement()
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    class _PolicyRaceService(PostgresEngagementResumeService):
        def _prepare(self, eid):
            state, metadata = super()._prepare(eid)
            row = EngagementRepository().find_by_id(eid)
            changed = dict(row.get("metadata") or {})
            changed["engagement_policy"] = {
                "schema_version": POLICY_SCHEMA_VERSION,
                "targets": {"authorized_domains": ["app.example.com"]},
                "expires_at": "2020-01-01T00:00:00+00:00",
            }
            EngagementRepository().update_by_id(eid, {"metadata": changed})
            clear_policy_cache()
            return state, metadata

    with pytest.raises(ResumeRefused) as refused:
        _PolicyRaceService().resume(engagement_id)
    assert refused.value.code == "policy_denied"

    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "paused"
    assert row["resumed_at"] is None


def test_resume_active_lease_refuses_duplicate_and_stale_running_can_recover(pg):
    from database.connection import db_cursor
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement()
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    first = PostgresEngagementResumeService(lease_seconds=60).resume(engagement_id)
    assert first.execution_generation == 1
    assert first.resume_lease_owner
    assert first.resume_lease_expires_at

    # While the lease is active, a second resume cannot claim the same row.
    with pytest.raises(ResumeRefused) as active:
        PostgresEngagementResumeService(lease_seconds=60).resume(engagement_id)
    assert active.value.code == "resume_lease_active"
    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "running"
    assert row["execution_generation"] == 1
    assert row["resume_lease_owner"] == first.resume_lease_owner

    # Once the lease expires, the stale running engagement is recoverable and
    # gets a new generation and owner.
    with db_cursor() as cursor:
        cursor.execute(
            """
            UPDATE engagements
               SET resume_lease_expires_at = NOW() - INTERVAL '1 minute'
             WHERE id = %s
            """,
            (engagement_id,),
        )
    recovered = PostgresEngagementResumeService(lease_seconds=60).resume(
        engagement_id
    )
    assert recovered.status == "running"
    assert recovered.execution_generation == 2
    assert recovered.resume_lease_owner != first.resume_lease_owner
    assert recovered.recovery_metadata["resume_count"] == 2
    assert recovered.recovery_metadata["execution_generation"] == 2
    row = EngagementRepository().find_by_id(engagement_id)
    assert row["execution_generation"] == 2
    assert row["resume_lease_owner"] == recovered.resume_lease_owner
    assert row["metadata"]["recovery"]["resume_count"] == 2


def test_concurrent_resumes_claim_one_execution_generation(pg):
    import threading

    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement()
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    barrier = threading.Barrier(2)

    class _RacingResumeService(PostgresEngagementResumeService):
        def _prepare(self, eid):
            state, metadata = super()._prepare(eid)
            # Both workers prepare the same paused row before either locks it.
            barrier.wait(timeout=10)
            return state, metadata

    succeeded: list = []
    refused: list[ResumeRefused] = []
    failures: list[BaseException] = []

    def _worker() -> None:
        try:
            succeeded.append(_RacingResumeService(lease_seconds=60).resume(engagement_id))
        except ResumeRefused as exc:
            refused.append(exc)
        except BaseException as exc:  # pragma: no cover - surfaced below
            failures.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not failures, failures
    assert len(succeeded) == 1
    assert len(refused) == 1
    assert refused[0].code == "resume_lease_active"

    winner = succeeded[0]
    assert winner.execution_generation == 1
    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "running"
    assert row["execution_generation"] == 1
    assert row["resume_lease_owner"] == winner.resume_lease_owner
    assert row["metadata"]["recovery"]["resume_count"] == 1


def test_resume_persistence_failure_is_atomic(pg, monkeypatch):
    import database.connection as connection
    from database.repositories.engagement_repository import EngagementRepository
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeRefused,
    )

    engagement_id = _create_engagement()
    _save_phase_checkpoint(engagement_id)
    _save_reference(engagement_id)

    original_cursor = connection.db_cursor

    @contextmanager
    def interrupted_cursor(*args, **kwargs):
        with original_cursor(*args, **kwargs) as cursor:
            class _InterruptedCursor:
                def execute(self, sql, params=None):
                    if "UPDATE engagements" in sql:
                        # Simulate the process failing after SELECT FOR UPDATE.
                        raise RuntimeError("simulated interruption")
                    return cursor.execute(sql, params)

                def fetchone(self):
                    return cursor.fetchone()

            yield _InterruptedCursor()

    monkeypatch.setattr(connection, "db_cursor", interrupted_cursor)

    with pytest.raises(ResumeRefused) as failed:
        PostgresEngagementResumeService().resume(engagement_id)
    assert failed.value.code == "persistence_failed"

    monkeypatch.setattr(connection, "db_cursor", original_cursor)
    row = EngagementRepository().find_by_id(engagement_id)
    assert row["status"] == "paused"
    assert row["resumed_at"] is None
    assert "recovery" not in (row["metadata"] or {})
