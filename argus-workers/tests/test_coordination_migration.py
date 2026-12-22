"""Static checks for the coordination schema and migration 065.

These tests require no live database: they parse the PostgreSQL migration and
the SQLite schema, execute the SQLite DDL in a temporary file, and inspect the
migration runner's discovery order.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest

from coordination import schema_sqlite
from database.migrations import runner as migration_runner

EXPECTED_TABLES = {
    "coord_announcements",
    "coord_announcement_acks",
    "coord_assignments",
    "coord_notes",
    "coord_tasks",
    "coord_task_dependencies",
    "coord_task_participants",
    "coord_landed",
    "coord_agents",
    "coord_events",
    "coord_cursors",
    "coord_assistance_requests",
}

# Required column groups called out by the coordination brief. Every key is a
# table and every value is the set of columns that must exist in both schemas.
REQUIRED_COLUMNS: dict[str, set[str]] = {
    "coord_announcements": {
        "announcement_id",
        "org_id",
        "engagement_id",
        "author_id",
        "author_role",
        "announcement_type",
        "title",
        "content",
        "priority",
        "recipient_roles",
        "created_at",
        "expires_at",
        "superseded_by",
        "requires_ack",
    },
    "coord_announcement_acks": {
        "announcement_id",
        "agent_id",
        "acknowledged_at",
    },
    "coord_task_participants": {
        "task_id",
        "engagement_id",
        "agent_id",
        "claim_token",
        "lease_expires_at",
        "lease_heartbeat_at",
        "status",
        "joined_at",
    },
    "coord_assignments": {
        "assignment_id",
        "org_id",
        "engagement_id",
        "agent_id",
        "role",
        "objective_id",
        "responsibility",
        "priority",
        "status",
        "created_at",
        "assigned_by",
        "expires_at",
        "released_at",
        "release_reason",
    },
    "coord_notes": {
        "note_id",
        "org_id",
        "engagement_id",
        "author_agent_id",
        "author_role",
        "source_task_id",
        "note_type",
        "knowledge_type",
        "title",
        "content",
        "evidence_refs",
        "confidence",
        "relevance",
        "provenance",
        "validation_state",
        "superseded_by",
        "duplicate_of",
        "stale",
        "redacted",
        "graph_ref",
        "target",
        "dedupe_key",
        "created_at",
    },
    "coord_tasks": {
        "task_id",
        "org_id",
        "engagement_id",
        "parent_task_id",
        "objective_id",
        "title",
        "description",
        "task_type",
        "required_capabilities",
        "priority",
        "status",
        "owner_agent_id",
        "owner_role",
        "collaborative",
        "created_by_agent_id",
        "created_at",
        "started_at",
        "completed_at",
        "lease_expires_at",
        "lease_heartbeat_at",
        "claim_token",
        "fencing_version",
        "attempt_count",
        "max_retries",
        "retry_policy",
        "completion_conditions",
        "required_deliverables",
        "required_evidence",
        "failure_reason",
        "cancellation_reason",
        "blocked_reason",
        "wait_reason",
        "dedupe_key",
        "depth",
        "superseded_by",
        "origin_note_id",
        "origin_event",
        "targets",
        "progress",
        "last_progress_at",
        "question",
        "assistance_request_id",
    },
    "coord_task_dependencies": {
        "engagement_id",
        "task_id",
        "depends_on_task_id",
        "dependency_kind",
    },
    "coord_landed": {
        "submission_id",
        "org_id",
        "engagement_id",
        "task_id",
        "agent_id",
        "claim_token",
        "attempt_number",
        "deliverable_summary",
        "structured_output",
        "evidence_refs",
        "graph_changes",
        "finding_ids",
        "verification_refs",
        "submitted_at",
        "acceptance_status",
        "reviewer_id",
        "rejection_reason",
        "reviewed_at",
        "acceptance_checks",
        "submission_key",
    },
    "coord_agents": {
        "engagement_id",
        "agent_id",
        "org_id",
        "role",
        "capabilities",
        "lifecycle_state",
        "current_task_id",
        "registered_at",
        "last_heartbeat_at",
        "last_progress_at",
        "last_evidence_at",
        "failure_count",
        "retry_count",
        "resource_usage",
        "cancellation_state",
        "is_commander",
        "terminated_at",
        "session_id",
        "last_progress_note",
        "heartbeat_sequence",
    },
    "coord_events": {
        "event_id",
        "org_id",
        "engagement_id",
        "event_type",
        "agent_id",
        "task_id",
        "payload",
        "created_at",
        "idempotency_key",
    },
    "coord_cursors": {
        "engagement_id",
        "consumer",
        "last_event_id",
        "updated_at",
    },
    "coord_assistance_requests": {
        "request_id",
        "org_id",
        "engagement_id",
        "task_id",
        "requesting_agent_id",
        "required_capability",
        "description",
        "evidence_refs",
        "expected_deliverable",
        "status",
        "created_at",
        "claimed_by",
        "claimed_at",
        "resolved_at",
        "follow_up_task_id",
    },
}

_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+(\w+)\s*\((.*?)\)\s*;",
    re.IGNORECASE | re.DOTALL,
)
_CONSTRAINT_PREFIXES = {
    "PRIMARY",
    "UNIQUE",
    "CHECK",
    "FOREIGN",
    "CONSTRAINT",
}


def _repo_root() -> Path:
    # tests/ -> argus-workers/ -> worktree repo root
    return Path(__file__).resolve().parents[2]


def _pg_migration_path() -> Path:
    return _repo_root() / "argus-workers" / "database" / "migrations" / "065_shared_state_coordination.sql"


def _parse_sql_tables(sql: str) -> dict[str, set[str]]:
    """Return {table_name: {column_name, ...}} for CREATE TABLE statements."""
    tables: dict[str, set[str]] = {}
    for match in _CREATE_TABLE_RE.finditer(sql):
        table = match.group(1).lower()
        columns: set[str] = set()
        for raw_line in match.group(2).splitlines():
            line = raw_line.strip().rstrip(",")
            if not line or line.startswith("--"):
                continue
            first = line.split(None, 1)[0]
            if first.upper() in _CONSTRAINT_PREFIXES:
                continue
            columns.add(first.strip('"').lower())
        tables[table] = columns
    return tables


def _strip_sql_comments(sql: str) -> str:
    return "\n".join(
        line.split("--", 1)[0] for line in sql.splitlines()
    )


def _sqlite_columns(path: Path, table: str) -> set[str]:
    conn = sqlite3.connect(str(path))
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    finally:
        conn.close()
    return {str(row[1]).lower() for row in rows}


def test_pg_migration_and_sqlite_schema_define_the_same_twelve_tables():
    pg_path = _pg_migration_path()
    assert pg_path.is_file(), f"migration file missing: {pg_path}"
    pg_sql = pg_path.read_text(encoding="utf-8")

    pg_tables = _parse_sql_tables(pg_sql)
    sqlite_tables = _parse_sql_tables(schema_sqlite.SCHEMA_SQL)

    assert set(schema_sqlite.COORDINATION_TABLES) == EXPECTED_TABLES
    assert len(EXPECTED_TABLES) == 12
    assert set(pg_tables) == EXPECTED_TABLES
    assert set(sqlite_tables) == EXPECTED_TABLES
    assert set(pg_tables) == set(sqlite_tables) == set(schema_sqlite.COORDINATION_TABLES)


def test_required_columns_exist_in_both_schemas(tmp_path):
    pg_sql = _pg_migration_path().read_text(encoding="utf-8")
    pg_tables = _parse_sql_tables(pg_sql)
    sqlite_tables = _parse_sql_tables(schema_sqlite.SCHEMA_SQL)

    assert set(REQUIRED_COLUMNS) == EXPECTED_TABLES

    for table, required in REQUIRED_COLUMNS.items():
        missing_pg = required - pg_tables[table]
        missing_sqlite = required - sqlite_tables[table]
        assert not missing_pg, f"{table} missing PG columns: {sorted(missing_pg)}"
        assert not missing_sqlite, (
            f"{table} missing SQLite columns: {sorted(missing_sqlite)}"
        )

    # The SQLite DDL actually runs and produces the parsed columns.
    db_path = tmp_path / "schema-columns.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sqlite.SCHEMA_SQL)
    finally:
        conn.close()
    for table, required in REQUIRED_COLUMNS.items():
        actual = _sqlite_columns(db_path, table)
        assert required <= actual, (
            f"{table} SQLite runtime columns missing: {sorted(required - actual)}"
        )

    # Specific domain-critical column families from the brief.
    assert {
        "lease_expires_at",
        "lease_heartbeat_at",
        "fencing_version",
        "attempt_count",
        "claim_token",
        "dedupe_key",
        "depth",
    } <= REQUIRED_COLUMNS["coord_tasks"]
    assert {
        "submitted_at",
        "acceptance_status",
        "reviewer_id",
        "reviewed_at",
        "acceptance_checks",
    } <= REQUIRED_COLUMNS["coord_landed"]
    assert {
        "lifecycle_state",
        "last_heartbeat_at",
        "last_progress_at",
        "last_evidence_at",
    } <= REQUIRED_COLUMNS["coord_agents"]
    assert "idempotency_key" in REQUIRED_COLUMNS["coord_events"]


def test_sqlite_ddl_is_idempotent_when_executed_twice(tmp_path):
    db_path = tmp_path / "idempotent.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sqlite.SCHEMA_SQL)
        conn.executescript(schema_sqlite.SCHEMA_SQL)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    finally:
        conn.close()
    assert tables >= EXPECTED_TABLES


def test_pg_migration_has_no_explicit_transaction_control_and_uses_if_not_exists():
    sql = _pg_migration_path().read_text(encoding="utf-8")
    statements = _strip_sql_comments(sql)

    assert not re.search(r"\bBEGIN\b", statements, re.IGNORECASE)
    assert not re.search(r"\bCOMMIT\b", statements, re.IGNORECASE)

    creates = re.findall(
        r"CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)\s+(?:IF\s+NOT\s+EXISTS\s+)?",
        statements,
        re.IGNORECASE,
    )
    assert creates, "expected CREATE TABLE / INDEX statements in migration"
    assert all("IF NOT EXISTS" in match.upper() for match in creates)

    # Every durable table is explicitly created with IF NOT EXISTS.
    for table in EXPECTED_TABLES:
        assert re.search(
            rf"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+{re.escape(table)}\b",
            statements,
            re.IGNORECASE,
        ), f"{table} not created with IF NOT EXISTS"

    # Rollback guidance is documented in the migration header.
    lowered = sql.lower()
    assert "rollback:" in lowered
    assert "drop table if exists coord_" in lowered
    assert "cascade" in lowered


def test_migration_runner_discovers_065_and_sorts_it_after_064():
    files = migration_runner._get_migration_files()
    names = [path.name for path in files]

    assert names == sorted(names)
    assert "065_shared_state_coordination.sql" in names

    index = names.index("065_shared_state_coordination.sql")
    assert index > 0
    assert names[index - 1].startswith("064_"), names[index - 1]
    assert any(name.startswith("064_") for name in names[:index])


def test_discovery_doc_mentions_migration_065_and_coordination():
    doc = (
        _repo_root()
        / "docs"
        / "architecture"
        / "argus-shared-state-coordination-discovery.md"
    )
    assert doc.is_file(), f"discovery doc missing: {doc}"
    content = doc.read_text(encoding="utf-8")
    lowered = content.lower()
    assert "coordination" in lowered
    assert (
        "065_shared_state_coordination.sql" in lowered
        or "migration 065" in lowered
    )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
