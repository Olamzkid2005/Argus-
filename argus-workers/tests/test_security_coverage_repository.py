"""Repository behaviour without a live database.

The loader is driven through a recording cursor so the SQL it issues, the rows
it maps and its fail-closed behaviour are all testable in the normal CI job.
PostgreSQL-specific idempotency is a database constraint (migration 049) and is
not claimed to be exercised here.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime

import pytest

from security_coverage import repository
from security_coverage.repository import (
    REASON_ANNOTATIONS_TABLE_MISSING,
    REASON_LOCAL_MODE,
    REASON_NO_DATABASE,
    REASON_NON_UUID_ENGAGEMENT,
    REASON_RUN_SCOPE_NOT_AVAILABLE,
    CoverageUnavailable,
    load_evidence,
    record_annotation,
)
from security_coverage.scope import infer_target_kinds

pytestmark = pytest.mark.unit

NOW = datetime(2026, 12, 6, tzinfo=UTC)
UUID_ENGAGEMENT = "0f6f6f5e-6b8f-4c1a-9f1f-0b7f6e4f9a11"


class _FakeCursor:
    def __init__(self, rows=None, raise_on: str | None = None, row=None):
        self.rows = rows or {}
        self.raise_on = raise_on
        self.row = row
        self.statements: list[tuple[str, tuple]] = []

    def execute(self, sql: str, params=()):
        self.statements.append((sql, tuple(params)))
        if self.raise_on and self.raise_on in sql:
            raise _UndefinedTable("relation does not exist")

    def fetchall(self):
        sql, _ = self.statements[-1]
        for marker, rows in self.rows.items():
            if marker in sql:
                return rows
        return []

    def fetchone(self):
        return self.row


class _UndefinedTable(Exception):
    pgcode = "42P01"


def _install(monkeypatch, cursor):
    @contextmanager
    def fake_cursor(commit=True, org_id=None):
        yield cursor

    monkeypatch.setattr("database.connection.db_cursor", fake_cursor)
    return cursor


def test_local_mode_is_reported_not_guessed(monkeypatch) -> None:
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    with pytest.raises(CoverageUnavailable) as excinfo:
        load_evidence(UUID_ENGAGEMENT)
    assert excinfo.value.reason == REASON_LOCAL_MODE


def test_missing_database_is_reported(monkeypatch) -> None:
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(CoverageUnavailable) as excinfo:
        load_evidence(UUID_ENGAGEMENT)
    assert excinfo.value.reason == REASON_NO_DATABASE


def test_non_uuid_engagement_reads_verification_and_annotations_only(
    monkeypatch,
) -> None:
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/test")
    cursor = _install(
        monkeypatch,
        _FakeCursor(
            rows={
                "verification_results": [
                    (
                        "f1",
                        "sql-injection-differential-response",
                        "1",
                        "reproduced",
                        ["evidence/request.txt"],
                        [{"path": "evidence/response.json"}],
                        NOW,
                    )
                ],
                "coverage_objective_states": [
                    ("SESS.LIFECYCLE.CSRF", "not_applicable", "no endpoints", "1.0.0", [], "", NOW)
                ],
            }
        ),
    )
    evidence = load_evidence("ENG-local-1", target="https://example.com")
    sql = " ".join(statement for statement, _ in cursor.statements)
    assert "tool_metrics" not in sql
    assert "FROM findings" not in sql
    assert "verification_results" in sql
    assert any(REASON_NON_UUID_ENGAGEMENT in note for note in evidence.limitations)
    assert evidence.verifications[0].artifact_paths == ("evidence/response.json",)
    assert evidence.verifications[0].evidence_refs == ("evidence/request.txt",)
    assert evidence.annotations[0].state == "not_applicable"


def test_uuid_engagement_reads_all_three_evidence_stores(monkeypatch) -> None:
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/test")
    cursor = _install(
        monkeypatch,
        _FakeCursor(
            rows={
                "tool_metrics": [("sqlmap", True, 120, NOW)],
                "FROM findings": [
                    ("f1", "SQL_INJECTION", "sqlmap", "/a?id=1", {"k": "v"}, NOW)
                ],
                "verification_results": [
                    ("f1", "sql-injection-differential-response", "1", "reproduced", [], [], NOW)
                ],
                "coverage_objective_states": [],
            }
        ),
    )
    evidence = load_evidence(UUID_ENGAGEMENT)
    sql = " ".join(statement for statement, _ in cursor.statements)
    assert "tool_metrics" in sql
    assert "FROM findings" in sql
    assert "verification_results" in sql
    assert evidence.tool_executions[0].tool_name == "sqlmap"
    assert evidence.tool_executions[0].success is True
    assert evidence.findings[0].evidence_present is True
    assert evidence.findings[0].family == "SQLI"
    assert not any(REASON_NON_UUID_ENGAGEMENT in note for note in evidence.limitations)


def test_missing_annotation_table_degrades_with_a_limitation(monkeypatch) -> None:
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/test")
    _install(monkeypatch, _FakeCursor(raise_on="coverage_objective_states"))
    evidence = load_evidence(UUID_ENGAGEMENT)
    assert REASON_ANNOTATIONS_TABLE_MISSING in evidence.limitations


def test_run_label_is_reported_as_unable_to_scope_execution_rows(monkeypatch) -> None:
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/test")
    _install(monkeypatch, _FakeCursor())
    evidence = load_evidence(UUID_ENGAGEMENT, run_id="run-7")
    assert any(
        limitation.startswith(REASON_RUN_SCOPE_NOT_AVAILABLE)
        for limitation in evidence.limitations
    )


def test_record_annotation_upserts_and_returns_the_stored_row(monkeypatch) -> None:
    cursor = _install(
        monkeypatch,
        _FakeCursor(row=("id-1", "ENG-x", "", "WEB.INJECTION.SQL_INJECTION", "1.0.0", "blocked", "WAF blocks every probe", "analyst", NOW, NOW)),
    )
    stored = record_annotation(
        engagement_id="ENG-x",
        objective_id="WEB.INJECTION.SQL_INJECTION",
        state="blocked",
        reason="WAF blocks every probe",
        taxonomy_version="1.0.0",
        recorded_by="analyst",
        evidence_refs=("evidence/waf-block.txt",),
    )
    sql, params = cursor.statements[0]
    assert "ON CONFLICT" in sql
    assert "coverage_objective_states" in sql
    assert params[:5] == (
        "ENG-x",
        "",
        "WEB.INJECTION.SQL_INJECTION",
        "1.0.0",
        "blocked",
    )
    assert "evidence/waf-block.txt" in params[6]
    assert stored["state"] == "blocked"
    assert stored["reason"] == "WAF blocks every probe"


def test_repository_source_has_no_derived_coverage_table() -> None:
    source = __import__("inspect").getsource(repository).lower()
    assert "coverage_results" not in source
    assert "coverage_records" not in source
    assert "coverage_snapshots" not in source


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("https://example.com", ("web",)),
        ("https://api.example.com/v1", ("web", "api")),
        ("https://example.com/api/users", ("web", "api")),
        ("example.com", ("web", "host", "network")),
        ("10.0.0.0/24", ("network", "host")),
        ("/tmp/source", ("code",)),
        ("", ("web",)),
    ],
)
def test_target_kind_inference_is_conservative(target, expected) -> None:
    assert infer_target_kinds(target) == expected


def test_target_kind_inference_does_not_depend_on_the_filesystem(
    tmp_path, monkeypatch
) -> None:
    """A matching directory must not turn a hostname into a source target."""
    (tmp_path / "filesystem-only.test").mkdir()
    monkeypatch.chdir(tmp_path)
    assert infer_target_kinds("filesystem-only.test") == ("web", "host", "network")
