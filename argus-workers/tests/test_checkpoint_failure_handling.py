"""P1.3: checkpoint failures are explicit, recoverable where possible."""

from __future__ import annotations

import sqlite3
from unittest.mock import MagicMock, patch

import pytest

from database.sqlite_checkpoint import SQLiteCheckpointManager
from runtime.checkpoint_integrity import (
    CheckpointIntegrityError,
    CheckpointPersistenceError,
    CheckpointState,
    filesystem_evidence_checker,
)

try:
    import pgserver  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    pgserver = None


@pytest.fixture()
def mgr(tmp_path):
    m = SQLiteCheckpointManager(str(tmp_path / "checkpoints.db"))
    yield m
    m.close()


class _InterruptingConnection:
    """Delegate to a real SQLite connection but fail on commit."""

    def __init__(self, real):
        self._real = real

    def execute(self, *args, **kwargs):
        return self._real.execute(*args, **kwargs)

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        # Simulate the process dying after the INSERT but before COMMIT.
        self._real.rollback()
        if exc_type is None:
            raise sqlite3.OperationalError("disk full during checkpoint commit")
        return False


def test_filesystem_write_failure_is_explicit_and_preserves_previous(mgr, monkeypatch):
    first_id = mgr.save_checkpoint("eng-1", "recon", {"phase": "recon"})

    real_conn = mgr._conn

    class _DiskFailureConn:
        def execute(self, sql, params=None):
            if sql.lstrip().upper().startswith("INSERT"):
                raise sqlite3.OperationalError("disk I/O error")
            return real_conn.execute(sql, params)

        def __enter__(self):
            real_conn.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return real_conn.__exit__(exc_type, exc, tb)

        def __getattr__(self, name):
            return getattr(real_conn, name)

    monkeypatch.setattr(mgr, "_conn", _DiskFailureConn())
    with pytest.raises(CheckpointPersistenceError, match="Failed to save checkpoint"):
        mgr.save_checkpoint("eng-1", "scan", {"phase": "scan"})

    latest = mgr.load_latest_checkpoint("eng-1")
    assert latest["id"] == first_id
    assert latest["phase"] == "recon"


def test_interrupted_creation_rolls_back_and_keeps_last_known_good(mgr, monkeypatch):
    first_id = mgr.save_checkpoint("eng-1", "recon", {"phase": "recon"})
    wrapped = _InterruptingConnection(mgr._conn)
    monkeypatch.setattr(mgr, "_conn", wrapped)
    # The wrapper returns the real connection's cursor but keeps transaction
    # methods on itself.
    with pytest.raises(CheckpointPersistenceError, match="disk full"):
        mgr.save_checkpoint("eng-1", "scan", {"phase": "scan"})

    monkeypatch.setattr(mgr, "_conn", wrapped._real)
    result = mgr.restore_checkpoint("eng-1")
    assert result.state == CheckpointState.VALID
    assert result.checkpoint["id"] == first_id


def test_corrupted_latest_falls_back_to_last_known_good(mgr):
    first_id = mgr.save_checkpoint("eng-1", "recon", {"phase": "recon"})
    second_id = mgr.save_checkpoint("eng-1", "scan", {"phase": "scan"})

    with mgr._conn:
        mgr._conn.execute(
            "UPDATE checkpoints SET data = ? WHERE id = ?",
            ('{"phase":"tampered"}', second_id),
        )

    result = mgr.restore_checkpoint("eng-1")
    assert result.state == CheckpointState.VALID
    assert result.checkpoint["id"] == first_id
    assert result.skipped and second_id in result.skipped[0]
    assert mgr.load_latest_checkpoint("eng-1")["id"] == first_id


def test_corrupted_only_checkpoint_raises_explicit_error(mgr):
    cp_id = mgr.save_checkpoint("eng-1", "recon", {"phase": "recon"})
    with mgr._conn:
        mgr._conn.execute(
            "UPDATE checkpoints SET data = ? WHERE id = ?",
            ('{"phase":"broken"}', cp_id),
        )
    result = mgr.restore_checkpoint("eng-1")
    assert result.state == CheckpointState.CORRUPTED
    with pytest.raises(CheckpointIntegrityError) as exc:
        mgr.load_latest_checkpoint("eng-1")
    assert exc.value.state == "corrupted"


def test_missing_checkpoint_is_distinct(mgr):
    result = mgr.restore_checkpoint("missing-eng")
    assert result.state == CheckpointState.MISSING
    assert result.checkpoint is None
    assert mgr.load_latest_checkpoint("missing-eng") is None


def test_invalid_version_is_rejected(mgr):
    cp_id = mgr.save_checkpoint("eng-1", "recon", {"phase": "recon"})
    with mgr._conn:
        mgr._conn.execute(
            "UPDATE checkpoints SET schema_version = 999 WHERE id = ?", (cp_id,)
        )
    result = mgr.restore_checkpoint("eng-1")
    assert result.state == CheckpointState.VERSION_INCOMPATIBLE
    with pytest.raises(CheckpointIntegrityError) as exc:
        mgr.load_latest_checkpoint("eng-1")
    assert exc.value.state == "version_incompatible"


def test_incomplete_and_truncated_checkpoints_are_rejected(mgr):
    cp_id = mgr.save_checkpoint("eng-1", "recon", {"phase": "recon"})
    with mgr._conn:
        mgr._conn.execute(
            "UPDATE checkpoints SET checksum = '' WHERE id = ?", (cp_id,)
        )
    assert mgr.restore_checkpoint("eng-1").state == CheckpointState.INCOMPLETE

    with mgr._conn:
        mgr._conn.execute(
            "UPDATE checkpoints SET checksum = 'sha256:x', data = ? WHERE id = ?",
            ('{"phase":', cp_id),
        )
    assert mgr.restore_checkpoint("eng-1").state == CheckpointState.INCOMPLETE


def test_unavailable_evidence_is_distinguished_from_valid_checkpoint(mgr, tmp_path):
    mgr.save_checkpoint(
        "eng-1", "recon",
        {"phase": "recon", "evidence_refs": ["evidence/proof.json"]},
    )
    checker = filesystem_evidence_checker(tmp_path)
    result = mgr.restore_checkpoint("eng-1", evidence_checker=checker)
    assert result.state == CheckpointState.EVIDENCE_UNAVAILABLE
    assert "evidence/proof.json" in result.error

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    (evidence_dir / "proof.json").write_text("{}", encoding="utf-8")
    valid = mgr.restore_checkpoint("eng-1", evidence_checker=checker)
    assert valid.state == CheckpointState.VALID
    assert valid.checkpoint["phase"] == "recon"


def test_normal_sqlite_resume_enforces_evidence_availability(
    mgr, tmp_path, monkeypatch
):
    monkeypatch.setenv("ARGUS_EVIDENCE_DIR", str(tmp_path))
    mgr.save_checkpoint(
        "eng-ev",
        "recon",
        {"phase": "recon", "evidence_refs": ["evidence/proof.json"]},
    )
    with pytest.raises(CheckpointIntegrityError) as exc:
        mgr.get_resume_plan("eng-ev")
    assert exc.value.state == "evidence_unavailable"
    with pytest.raises(CheckpointIntegrityError) as load_exc:
        mgr.load_latest_checkpoint("eng-ev")
    assert load_exc.value.state == "evidence_unavailable"

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    (evidence_dir / "proof.json").write_text("{}", encoding="utf-8")
    plan = mgr.get_resume_plan("eng-ev")
    assert plan is not None
    assert plan.next_phase == "scan"
    assert mgr.load_latest_checkpoint("eng-ev")["phase"] == "recon"


def test_sqlite_resume_falls_back_past_evidence_unavailable_row(
    mgr, tmp_path, monkeypatch
):
    monkeypatch.setenv("ARGUS_EVIDENCE_DIR", str(tmp_path))
    proof = tmp_path / "evidence" / "proof.json"
    proof.parent.mkdir()
    proof.write_text("{}", encoding="utf-8")
    first_id = mgr.save_checkpoint(
        "eng-fallback",
        "recon",
        {"phase": "recon", "evidence_refs": ["evidence/proof.json"]},
    )
    newer_id = mgr.save_checkpoint(
        "eng-fallback",
        "scan",
        {"phase": "scan", "evidence_refs": ["evidence/missing.json"]},
    )
    result = mgr.restore_checkpoint("eng-fallback")
    assert result.state == CheckpointState.VALID
    assert result.checkpoint["id"] == first_id
    assert result.skipped and newer_id in result.skipped[0]
    latest = mgr.load_latest_checkpoint("eng-fallback")
    assert latest["id"] == first_id
    assert latest["phase"] == "recon"


def test_postgres_save_failure_raises_explicit_error_and_rolls_back():
    from checkpoint_manager import CheckpointManager

    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_cursor.execute.side_effect = RuntimeError("database connection lost")
    mock_conn.cursor.return_value = mock_cursor
    mock_db = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    manager = CheckpointManager("postgresql://test/test")
    with (
        patch("checkpoint_manager.get_db", return_value=mock_db),
        pytest.raises(CheckpointPersistenceError, match="Failed to save checkpoint"),
    ):
        manager.save_checkpoint("ENG-1", "scan", {"findings": []})
    mock_conn.rollback.assert_called_once()


# ── Real PostgreSQL checkpoint integrity ─────────────────────────────


def _reset_connection_manager() -> None:
    import database.connection as connection

    if connection._db is not None:
        connection._db.close()
    connection._db = None


@pytest.fixture(scope="module")
def pg_url(tmp_path_factory):
    if pgserver is None:
        pytest.skip("pgserver unavailable")
    server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata_ckpt")))
    url = server.get_uri()
    _reset_connection_manager()
    yield url
    _reset_connection_manager()
    server.cleanup()


def test_postgres_corrupted_latest_falls_back_and_invalid_version_fails(pg_url, monkeypatch):
    from checkpoint_manager import CheckpointManager
    from database.connection import db_cursor
    from database.migrations.runner import run_migrations

    monkeypatch.setenv("DATABASE_URL", pg_url)
    _reset_connection_manager()
    run_migrations(pg_url)
    manager = CheckpointManager()
    engagement_id = "87700000-0000-0000-0000-000000000001"
    first_id = manager.save_checkpoint(engagement_id, "recon", {"phase": "recon"})
    second_id = manager.save_checkpoint(engagement_id, "scan", {"phase": "scan"})

    with db_cursor() as cursor:
        cursor.execute(
            "UPDATE checkpoints SET data = %s::jsonb WHERE id = %s",
            ('{"phase":"tampered"}', second_id),
        )
    result = manager.restore_checkpoint(engagement_id)
    assert result.state == CheckpointState.VALID
    assert result.checkpoint["id"] == first_id
    assert result.skipped and second_id in result.skipped[0]
    assert manager.load_checkpoint(engagement_id)["id"] == first_id

    with db_cursor() as cursor:
        cursor.execute("DELETE FROM checkpoints WHERE id = %s", (second_id,))
        cursor.execute(
            "UPDATE checkpoints SET schema_version = 999 WHERE id = %s", (first_id,)
        )
    assert manager.restore_checkpoint(engagement_id).state == CheckpointState.VERSION_INCOMPATIBLE
    with pytest.raises(CheckpointIntegrityError) as exc:
        manager.load_checkpoint(engagement_id)
    assert exc.value.state == "version_incompatible"


def test_postgres_phase_checkpoint_requires_available_evidence(pg_url, monkeypatch):
    from checkpoint_manager import CheckpointManager
    from database.migrations.runner import run_migrations

    monkeypatch.setenv("DATABASE_URL", pg_url)
    _reset_connection_manager()
    run_migrations(pg_url)
    manager = CheckpointManager()
    engagement_id = "87700000-0000-0000-0000-000000000002"
    manager.save_checkpoint(
        engagement_id,
        "recon",
        {"phase": "recon", "evidence_refs": ["evidence/missing-proof.json"]},
    )
    with pytest.raises(CheckpointIntegrityError) as exc:
        manager.load_latest_phase_checkpoint(engagement_id)
    assert exc.value.state == "evidence_unavailable"
    with pytest.raises(CheckpointIntegrityError):
        manager.get_resume_plan(engagement_id)


# ── Tool checkpoint failure contract ────────────────────────────────


def test_postgres_save_tool_checkpoint_failure_raises_and_rolls_back():
    """A failed tool checkpoint is loud and never returns a fake success."""
    from checkpoint_manager import CheckpointManager

    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_cursor.execute.side_effect = RuntimeError("database connection lost")
    mock_conn.cursor.return_value = mock_cursor
    mock_db = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    manager = CheckpointManager("postgresql://test/test")
    with (
        patch("checkpoint_manager.get_db", return_value=mock_db),
        pytest.raises(CheckpointPersistenceError, match="Failed to save tool checkpoint"),
    ):
        manager.save_tool_checkpoint("ENG-1", "scan", "nuclei", {"status": "done"})
    mock_conn.rollback.assert_called_once()


def test_postgres_save_tool_checkpoint_validates_identity():
    from checkpoint_manager import CheckpointManager

    manager = CheckpointManager("postgresql://test/test")
    with pytest.raises(ValueError, match="engagement_id"):
        manager.save_tool_checkpoint("", "scan", "nuclei", {})
    with pytest.raises(ValueError, match="phase"):
        manager.save_tool_checkpoint("ENG-1", "", "nuclei", {})
    with pytest.raises(ValueError, match="tool_name"):
        manager.save_tool_checkpoint("ENG-1", "scan", "", {})


def test_postgres_completed_tools_read_failure_is_not_empty_success():
    from checkpoint_manager import CheckpointManager

    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_cursor.execute.side_effect = RuntimeError("database unavailable")
    mock_conn.cursor.return_value = mock_cursor
    mock_db = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    manager = CheckpointManager("postgresql://test/test")
    with (
        patch("checkpoint_manager.get_db", return_value=mock_db),
        pytest.raises(CheckpointPersistenceError, match="Failed to read completed tools"),
    ):
        manager.get_completed_tools("ENG-1", "scan")


def test_sqlite_tool_checkpoints_roundtrip_and_failure(tmp_path):
    mgr = SQLiteCheckpointManager(str(tmp_path / "tool.db"))
    try:
        first = mgr.save_tool_checkpoint("eng-1", "scan", "nuclei", {"status": "done"})
        mgr.save_tool_checkpoint("eng-1", "scan", "nuclei", {"status": "done"})
        mgr.save_tool_checkpoint("eng-1", "scan", "sqlmap", {"status": "done"})
        assert first
        assert mgr.get_completed_tools("eng-1", "scan") == ["nuclei", "sqlmap"]

        mgr.close()
        with pytest.raises(CheckpointPersistenceError, match="closed"):
            mgr.save_tool_checkpoint("eng-1", "scan", "nuclei", {})
        with pytest.raises(CheckpointPersistenceError, match="closed"):
            mgr.get_completed_tools("eng-1", "scan")
    finally:
        mgr.close()


def test_assessment_orchestrator_propagates_checkpoint_failure(monkeypatch):
    """A checkpoint write failure aborts the phase instead of being ignored."""
    from tool_core.base import ToolContext
    from tools.assessment_orchestrator import AssessmentOrchestrator

    observed: list[dict] = []

    class _FakeMCP:
        def handle_agent_init(self, params):
            return {"session_id": "s-1", "plan": ["nuclei"]}

        def call_tool(self, *args, **kwargs):
            return {"isError": False, "meta": {"data": {"structured": []}}}

        def handle_agent_observe(self, params):
            observed.append(params)

    class _FailingCheckpoints:
        def get_completed_tools(self, engagement_id, phase):
            return []

        def save_tool_checkpoint(self, *args, **kwargs):
            raise CheckpointPersistenceError("disk full")

    monkeypatch.setattr("tools.assessment_orchestrator.get_mcp_server", lambda: _FakeMCP())
    monkeypatch.setattr("database.connection.local_mode_active", lambda: False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/test")
    monkeypatch.setattr("checkpoint_manager.CheckpointManager", _FailingCheckpoints)

    ctx = ToolContext(
        target="http://lab.local",
        engagement_id="eng-1",
        authorized_scope={"domains": ["lab.local"]},
    )
    ctx._orchestrator_start_phase = "recon"
    ctx._orchestrator_end_phase = "recon"
    with pytest.raises(CheckpointPersistenceError, match="disk full"):
        AssessmentOrchestrator().execute(ctx)
    assert not any(item.get("success") for item in observed), (
        "the tool must not be observed as successful after its checkpoint failed"
    )



def test_assessment_orchestrator_runs_without_configured_database(monkeypatch):
    """No DATABASE_URL means no persistent checkpoints, not a phase failure."""
    from tool_core.base import ToolContext
    from tools.assessment_orchestrator import AssessmentOrchestrator

    class _FakeMCP:
        def handle_agent_init(self, params):
            return {"session_id": "s-no-db", "plan": ["nuclei"]}

        def call_tool(self, *args, **kwargs):
            return {"isError": False, "meta": {"data": {"structured": []}}}

        def handle_agent_observe(self, params):
            return {}

    monkeypatch.setattr("tools.assessment_orchestrator.get_mcp_server", lambda: _FakeMCP())
    monkeypatch.setattr("database.connection.local_mode_active", lambda: False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)

    ctx = ToolContext(
        target="https://example.com",
        engagement_id="test-123",
        authorized_scope={"domains": ["example.com"]},
    )
    ctx._orchestrator_start_phase = "recon"
    ctx._orchestrator_end_phase = "recon"
    result = AssessmentOrchestrator().execute(ctx)
    assert result.status.value == "success"
