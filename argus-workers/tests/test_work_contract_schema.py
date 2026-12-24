"""WP0: additive schema, migration and objective persistence contract checks."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from supervision import objectives
from supervision.contract import CONTRACT_VERSION, GOAL_SCHEMA, OUTCOME_SCHEMA
from supervision.objectives import ObjectiveError
from supervision.schema import ensure_sqlite_schema
from tools import run_engagement

ROOT = Path(__file__).resolve().parent.parent
MIGRATION = ROOT / "database" / "migrations" / "068_work_contract.sql"


def _engagement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = tmp_path / "engagement.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = run_engagement.create_engagement(
        "https://app.example.test", db_path=db
    )
    return engagement_id, db


def test_sqlite_supervision_schema_creates_work_contract_tables_and_columns():
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute(
            "CREATE TABLE hypotheses (id TEXT PRIMARY KEY, "
            "engagement_id TEXT NOT NULL DEFAULT '', canonical_key TEXT NOT NULL DEFAULT '')"
        )
        ensure_sqlite_schema(conn)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {
            "work_item_attempts",
            "work_item_blockers",
            "work_outcome_snapshots",
        } <= tables

        def columns(table: str) -> set[str]:
            return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}

        assert {
            "schema_version",
            "contract_version",
            "required_outcomes",
        } <= columns("engagement_goals")
        assert {
            "acceptance_mode",
            "contract_version",
            "required_outcomes",
            "expected_result_schema",
            "owner_agent_id",
        } <= columns("investigation_objectives")
        assert {
            "attempt_id",
            "engagement_id",
            "objective_id",
            "work_item_id",
            "technique_fingerprint",
            "hypothesis",
            "expected_signal",
            "observed_result",
            "failure_class",
            "evidence_refs",
            "next_work_item_id",
            "blocker_id",
            "contract_version",
        } <= columns("work_item_attempts")
        assert {
            "blocker_id",
            "engagement_id",
            "objective_id",
            "work_item_id",
            "code",
            "summary",
            "observed_evidence",
            "evidence_refs",
            "unblock_condition",
            "attempted_actions",
            "status",
            "contract_version",
        } <= columns("work_item_blockers")
        assert {
            "snapshot_id",
            "engagement_id",
            "objective_id",
            "work_item_id",
            "result_schema",
            "contract_version",
            "result_status",
            "result_payload",
            "proof_state",
            "verification_record_id",
            "producer_work_item_id",
            "producer_agent_id",
            "verifier_work_item_id",
            "verifier_agent_id",
            "legacy",
        } <= columns("work_outcome_snapshots")
    finally:
        conn.close()


def test_migration_067_is_additive_and_covers_contract_surface():
    sql = MIGRATION.read_text(encoding="utf-8")
    assert "ALTER TABLE coord_tasks" in sql
    assert "ALTER TABLE coord_landed" in sql
    assert "ALTER TABLE engagement_goals" in sql
    assert "ALTER TABLE investigation_objectives" in sql
    assert "ALTER TABLE delegation_tasks" in sql
    assert "ALTER TABLE delegation_subtasks" in sql
    assert "ALTER TABLE findings" in sql
    assert "ALTER TABLE verification_results" in sql
    for table in (
        "work_item_attempts",
        "work_item_blockers",
        "work_outcome_snapshots",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    assert "ADD COLUMN IF NOT EXISTS" in sql
    assert "DROP TABLE" not in sql.upper()
    assert "DROP COLUMN" not in sql.upper()
    assert "TRUNCATE" not in sql.upper()
    assert "result_validated" in sql
    assert "proof_reference" in sql


def test_goal_and_objective_rows_store_versioned_contract_fields(
    tmp_path, monkeypatch
):
    engagement_id, db = _engagement(tmp_path, monkeypatch)
    result = objectives.set_original_goal(
        engagement_id,
        "Determine whether the login endpoint accepts default credentials",
        target="https://app.example.test",
        db_path=db,
    )
    assert result["stored"] is True
    goal = result["goal"]
    assert goal["schema_version"] == GOAL_SCHEMA
    assert goal["contract_version"] == CONTRACT_VERSION
    assert goal["legacy"] is False
    assert goal["required_outcomes"][0]["schema_version"] == OUTCOME_SCHEMA
    assert goal["required_outcomes"][0]["acceptance_mode"] == "coverage"
    assert "verified evidence for" not in goal["required_outcomes"][0]["description"].lower()

    primary = objectives.primary_objective(engagement_id, db_path=db)
    assert primary is not None
    assert primary["contract_version"] == CONTRACT_VERSION
    assert primary["expected_result_schema"] == "argus.work_result.v1"
    assert primary["required_outcomes"][0]["description"].startswith(
        "Determine whether"
    )

    created = objectives.create_objective(
        engagement_id,
        "Map every authenticated API route",
        objective_id="obj-map",
        required_outcome="Document each authenticated API route with its method",
        required=False,
        db_path=db,
    )
    assert created["contract_version"] == CONTRACT_VERSION
    assert created["acceptance_mode"] == "coverage"
    assert created["required_outcomes"][0]["id"] == "outcome:obj-map"
    # The canonical original objective stays unambiguous.
    assert objectives.primary_objective(engagement_id, db_path=db)["id"] == primary["id"]

    with pytest.raises(ObjectiveError):
        objectives.create_objective(
            engagement_id,
            "Placeholder objective",
            required_outcome="TBD",
            db_path=db,
        )
    with pytest.raises(ObjectiveError):
        objectives.set_original_goal(
            engagement_id,
            "TBD",
            authorized_change=True,
            reason="replace the goal for this contract test",
            db_path=db,
        )


def test_primary_objective_is_none_when_required_objectives_are_ambiguous(
    tmp_path, monkeypatch
):
    engagement_id, db = _engagement(tmp_path, monkeypatch)
    objectives.create_objective(
        engagement_id,
        "Inspect login",
        objective_id="obj-login",
        required_outcome="Determine whether login rejects default credentials",
        db_path=db,
    )
    objectives.create_objective(
        engagement_id,
        "Inspect admin",
        objective_id="obj-admin",
        required_outcome="Determine whether admin routes require authentication",
        db_path=db,
    )
    assert objectives.primary_objective(engagement_id, db_path=db) is None


def test_legacy_goal_and_objective_rows_are_adapted_as_unverified(
    tmp_path, monkeypatch
):
    engagement_id, db = _engagement(tmp_path, monkeypatch)
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            """
            INSERT INTO engagement_goals (
                engagement_id, original_objective, target, scope, policy,
                required_outcomes, schema_version, contract_version,
                created_at, updated_at, updated_by, change_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy-eng",
                "Assess legacy target",
                "https://legacy.test",
                "[]",
                "{}",
                json.dumps(["Verified evidence for the stated engagement objective"]),
                "legacy.v0",
                "legacy.v0",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
                "old",
                "",
            ),
        )
        conn.execute(
            """
            INSERT INTO investigation_objectives (
                id, engagement_id, kind, description, required_outcome,
                acceptance_mode, contract_version, required_outcomes,
                expected_result_schema, owner_agent_id, evidence_requirements,
                status, assigned_agent, dependencies, verification_refs,
                evidence_refs, flag_id, flag_value, original, change_reason,
                metadata, created_at, updated_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy-obj",
                "legacy-eng",
                "generic",
                "Old objective",
                "Verified evidence for the stated engagement objective",
                "coverage",
                "legacy.v0",
                "[]",
                "legacy.v0",
                "",
                "[]",
                "pending",
                "",
                "[]",
                "[]",
                "[]",
                "",
                "",
                0,
                "",
                "{}",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
                "",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    legacy_goal = objectives.get_goal("legacy-eng", db_path=db)
    assert legacy_goal["legacy"] is True
    assert legacy_goal["verification_state"] == "unverified"
    assert legacy_goal["contract_version"] == "legacy.v0"

    legacy_objectives = objectives.list_objectives("legacy-eng", db_path=db)
    assert legacy_objectives[0]["legacy"] is True
    assert legacy_objectives[0]["verification_state"] == "unverified"
    assert legacy_objectives[0]["authoritative"] is False
