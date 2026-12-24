"""WP5 tests: one truthful engagement outcome calculator and stored snapshots."""

from __future__ import annotations

import sqlite3

import pytest

from assessment_outcome import (
    BLOCKED_EXIT_CODE,
    PARTIALLY_COMPLETED_EXIT_CODE,
    calculate_engagement_outcome,
    collect_engagement_outcome_facts,
    latest_engagement_outcome,
    store_engagement_outcome,
)
from tests.incremental_support import new_engagement


def _facts(**overrides):
    payload = {
        "goal": {"original_objective": "Prove the SQL injection"},
        "required_outcomes": [
            {
                "id": "outcome:1",
                "description": "Prove SQL injection on /login",
                "acceptance_mode": "proof",
                "required": True,
                "objective_ids": ["obj-1"],
            }
        ],
        "objectives": [
            {"id": "obj-1", "status": "verified", "acceptance_mode": "proof"}
        ],
        "proof_checks": [{"outcome_id": "outcome:1", "valid": True}],
        "work_items": [],
        "blockers": [],
    }
    payload.update(overrides)
    return payload


def test_all_required_proof_settled_is_verified():
    result = calculate_engagement_outcome(_facts())
    assert result["outcome"] == "verified"
    assert result["exit_code"] == 0
    assert result["unresolved_outcome_ids"] == []


def test_coverage_only_outcome_is_completed_without_proof_claim():
    facts = _facts(
        required_outcomes=[
            {
                "id": "outcome:1",
                "description": "Map the login endpoint",
                "acceptance_mode": "coverage",
                "required": True,
                "objective_ids": ["obj-1"],
            }
        ],
        proof_checks=[],
        objectives=[{"id": "obj-1", "status": "satisfied"}],
    )
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "completed"
    assert result["exit_code"] == 0


def test_proof_outcome_without_proof_never_completes():
    facts = _facts(proof_checks=[])
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "partially_completed"
    assert result["unresolved_outcome_ids"] == ["outcome:1"]


def test_missing_goal_or_required_outcome_is_partial():
    assert calculate_engagement_outcome({})["outcome"] == "partially_completed"
    assert (
        "objective_contract_missing"
        in calculate_engagement_outcome({})["reasons"]
    )
    facts = _facts(required_outcomes=[])
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "partially_completed"
    assert "objective_contract_missing" in result["reasons"]


def test_valid_blocker_with_no_viable_work_is_blocked():
    facts = _facts(
        proof_checks=[],
        objectives=[{"id": "obj-1", "status": "in_progress"}],
        blockers=[
            {
                "objective_id": "obj-1",
                "code": "missing_credentials",
                "observed_evidence": "login endpoint requires MFA",
                "unblock_condition": "operator provides test account",
                "status": "open",
                "valid": True,
            }
        ],
    )
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "blocked"
    assert result["exit_code"] == BLOCKED_EXIT_CODE


def test_budget_or_open_viable_work_stays_partial():
    facts = _facts(
        proof_checks=[],
        objectives=[{"id": "obj-1", "status": "in_progress"}],
        work_items=[
            {"id": "w-1", "objective_id": "obj-1", "status": "ready", "required": True}
        ],
        blockers=[
            {
                "objective_id": "obj-1",
                "code": "approaches_exhausted",
                "observed_evidence": "budget exhausted",
                "unblock_condition": "increase budget",
                "status": "open",
                "valid": True,
            }
        ],
    )
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "partially_completed"
    assert result["exit_code"] == PARTIALLY_COMPLETED_EXIT_CODE


def test_execution_outcomes_are_separate():
    assert calculate_engagement_outcome(
        _facts(persistence_failed=True)
    )["outcome"] == "failed"
    assert calculate_engagement_outcome(
        _facts(authorization_refused=True)
    )["outcome"] == "failed"
    assert calculate_engagement_outcome(
        _facts(execution_failed=True)
    )["outcome"] == "failed"
    interrupted = calculate_engagement_outcome(_facts(interrupted=True))
    assert interrupted["outcome"] == "interrupted"
    assert interrupted["exit_code"] == 130


def test_caller_supplied_label_is_ignored():
    facts = _facts(proof_checks=[], status="verified", outcome="verified")
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "partially_completed"


def test_outcome_snapshot_store_recomputes_on_change(tmp_path):
    db_path = str(tmp_path / "outcome.db")
    engagement_id = new_engagement(
        db_path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    first = store_engagement_outcome(engagement_id, _facts(), db_path=db_path)
    assert first["outcome"] == "verified"
    assert first["snapshot_id"]
    assert first["policy_version"]

    same = store_engagement_outcome(engagement_id, _facts(), db_path=db_path)
    assert same["snapshot_id"] == first["snapshot_id"]

    changed = store_engagement_outcome(
        engagement_id, _facts(proof_checks=[]), db_path=db_path
    )
    assert changed["snapshot_id"] != first["snapshot_id"]
    assert changed["outcome"] == "partially_completed"
    latest = latest_engagement_outcome(engagement_id, db_path=db_path)
    assert latest["outcome"] == "partially_completed"
    assert latest["input_digest"] == changed["input_digest"]


def _blocked_facts(work_status: str):
    return _facts(
        proof_checks=[],
        objectives=[{"id": "obj-1", "status": "in_progress"}],
        work_items=[
            {
                "id": "w-1",
                "objective_id": "obj-1",
                "status": work_status,
                "required": True,
            }
        ],
        blockers=[
            {
                "objective_id": "obj-1",
                "code": "missing_credentials",
                "observed_evidence": "login endpoint requires MFA",
                "unblock_condition": "operator provides test account",
                "status": "open",
                "valid": True,
            }
        ],
    )


def test_in_progress_required_work_counts_as_viable_and_stays_partial():
    in_progress = calculate_engagement_outcome(_blocked_facts("in_progress"))
    assert in_progress["outcome"] == "partially_completed"
    assert in_progress["exit_code"] == PARTIALLY_COMPLETED_EXIT_CODE
    blocked = calculate_engagement_outcome(_blocked_facts("blocked"))
    assert blocked["outcome"] == "blocked"
    assert blocked["exit_code"] == BLOCKED_EXIT_CODE


def test_blocker_without_target_does_not_match_idless_outcome():
    facts = {
        "goal": {"original_objective": "Prove the SQL injection"},
        "required_outcomes": [
            {
                "description": "Prove SQL injection on /login",
                "acceptance_mode": "coverage",
                "required": True,
            }
        ],
        "objectives": [],
        "proof_checks": [],
        "work_items": [],
        "blockers": [
            {
                "code": "missing_credentials",
                "observed_evidence": "login endpoint requires MFA",
                "unblock_condition": "operator provides test account",
                "status": "open",
                "valid": True,
            }
        ],
    }
    result = calculate_engagement_outcome(facts)
    assert result["outcome"] == "partially_completed"
    assert result["exit_code"] == PARTIALLY_COMPLETED_EXIT_CODE


def test_latest_outcome_unknown_label_returns_exit_code_one(tmp_path):
    db_path = str(tmp_path / "outcome.db")
    engagement_id = new_engagement(
        db_path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO engagement_outcome_snapshots "
            "(snapshot_id, engagement_id, outcome, policy_version, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                "outcome-legacy",
                engagement_id,
                "legacy_mystery_outcome",
                "argus.engagement_outcome.v0",
                "2025-01-01T00:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    latest = latest_engagement_outcome(engagement_id, db_path=db_path)
    assert latest is not None
    assert latest["outcome"] == "legacy_mystery_outcome"
    assert latest["exit_code"] == 1


def test_collect_facts_marks_incomplete_blocker_row_invalid(tmp_path):
    db_path = str(tmp_path / "outcome.db")
    engagement_id = new_engagement(
        db_path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO work_item_blockers "
            "(blocker_id, engagement_id, objective_id, code, summary, "
            "observed_evidence, unblock_condition, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "blocker-incomplete",
                engagement_id,
                "obj-1",
                "missing_credentials",
                "MFA required",
                "login endpoint requires MFA",
                "",
                "open",
                "2025-01-01T00:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    facts = collect_engagement_outcome_facts(engagement_id, db_path=db_path)
    assert len(facts["blockers"]) == 1
    assert facts["blockers"][0]["valid"] is False
