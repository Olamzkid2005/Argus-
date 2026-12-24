"""Acceptance rules, completion conditions and verification-authority boundaries.

These tests drive the real SQLite coordination stack and real governance gate.
Acceptance is a coordination decision: it may accept/reject landed work and
unlock dependents, but it must never promote a finding to VERIFIED/CONFIRMED.
"""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest

from coordination.errors import (
    AcceptanceError,
    CoordinationAuthorizationError,
    CoordinationValidationError,
)
from coordination.models import TaskStatus
from database.sqlite_backend import SQLiteFindingRepo
from tests.coordination_support import (
    Clock,
    assign_standard_team,
    make_harness,
    standard_team,
)


def _with_contract_result(structured: Any, summary: str) -> dict[str, Any]:
    """Test helper: keep old condition tests contract-valid."""
    payload = dict(structured or {})
    if not summary or payload.get("status"):
        return payload
    payload.update(
        {
            "status": "completed",
            "conclusion": "no_finding",
            "summary": summary,
            "actions": [
                {
                    "action_id": "acceptance-action-1",
                    "tool": "test-tool",
                    "outcome": "completed",
                    "evidence_refs": ["tool:test-tool:acceptance-action-1"],
                }
            ],
            "findings": [],
        }
    )
    return payload


@pytest.fixture()
def stack(tmp_path: Any):
    harness = make_harness(tmp_path, clock=Clock())
    team = standard_team(harness)
    assign_standard_team(harness, team)
    original_api_submit = harness.api.submit_landed_work
    original_store_submit = harness.store.submit_landed

    def api_submit(*args, **kwargs):
        kwargs["structured_output"] = _with_contract_result(
            kwargs.get("structured_output"), str(kwargs.get("deliverable_summary") or "")
        )
        return original_api_submit(*args, **kwargs)

    def store_submit(*args, **kwargs):
        kwargs["structured_output"] = _with_contract_result(
            kwargs.get("structured_output"), str(kwargs.get("deliverable_summary") or "")
        )
        return original_store_submit(*args, **kwargs)

    harness.api.submit_landed_work = api_submit
    harness.store.submit_landed = store_submit
    try:
        yield harness, team
    finally:
        harness.close()


def _create(harness: Any, team: dict[str, Any], title: str, **kwargs: Any):
    return harness.api.create_subtask(team["commander"], title=title, **kwargs)


def _claim(harness: Any, team: dict[str, Any], task_id: str, actor: str = "recon"):
    claim = harness.api.claim_subtask(team[actor], task_id=task_id)
    assert claim is not None, f"task {task_id} was not claimable by {actor}"
    return claim


def _checks(submission: dict[str, Any]) -> dict[str, dict[str, Any]]:
    payload = submission.get("acceptance_checks") or {}
    return {entry["name"]: entry for entry in payload.get("checks", [])}


def _reject_then_accept(
    stack: Any,
    *,
    conditions: list[dict[str, Any]],
    fail_kwargs: dict[str, Any],
    pass_kwargs: dict[str, Any],
    expected_failed_check: str,
    task_kwargs: dict[str, Any] | None = None,
    prepare: Any = None,
):
    harness, team = stack
    api = harness.api
    task, created = api.create_subtask(
        team["commander"],
        title=f"Condition {conditions[0]['type']}",
        completion_conditions=conditions,
        **(task_kwargs or {}),
    )
    assert created is True
    claim = _claim(harness, team, task["task_id"])

    first = api.submit_landed_work(
        team["recon"], task["task_id"], claim["claim_token"], **fail_kwargs
    )
    assert first["accepted"] is False, first
    assert first["task"]["status"] == TaskStatus.REJECTED.value
    assert first["submission"]["acceptance_status"] == "REJECTED"
    checks = _checks(first["submission"])
    assert checks[expected_failed_check]["passed"] is False
    assert expected_failed_check in first["submission"]["rejection_reason"]

    if prepare is not None:
        prepare(harness, team, task)
    harness.advance(1)

    second = api.submit_landed_work(
        team["recon"], task["task_id"], claim["claim_token"], **pass_kwargs
    )
    assert second["accepted"] is True, second
    assert second["task"]["status"] == TaskStatus.ACCEPTED.value
    assert second["submission"]["acceptance_status"] == "ACCEPTED"
    return first, second, task


def _finding(repo: SQLiteFindingRepo, engagement_id: str, finding_id: str) -> dict[str, Any]:
    rows = repo.get_findings_by_engagement(engagement_id)[0]
    return next(row for row in rows if row["id"] == finding_id)


def test_incomplete_submission_rejected_with_actionable_reasons_and_history_preserved(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    task, _ = _create(harness, team, "Incomplete then corrected task")
    claim = _claim(harness, team, task["task_id"])

    first = api.submit_landed_work(
        team["recon"], task["task_id"], claim["claim_token"]
    )
    assert first["accepted"] is False
    assert first["task"]["status"] == TaskStatus.REJECTED.value
    first_submission = first["submission"]
    assert first_submission["acceptance_status"] == "REJECTED"
    assert first_submission["rejection_reason"]
    assert "submission_not_empty" in first_submission["rejection_reason"]
    assert "condition:field_required" in first_submission["rejection_reason"]
    checks = _checks(first_submission)
    assert checks["submission_not_empty"]["passed"] is False
    assert checks["condition:field_required"]["passed"] is False
    assert "reason" in checks["submission_not_empty"]
    assert "reason" in checks["condition:field_required"]
    assert first_submission["acceptance_checks"]["checks"]

    # Rejection keeps the fenced claim alive for correction with the same token.
    rejected_task = harness.store.get_task(
        task["task_id"], engagement_id=harness.engagement_id
    )
    assert rejected_task["status"] == TaskStatus.REJECTED.value
    assert rejected_task["claim_token"] == claim["claim_token"]

    harness.advance(1)
    second = api.submit_landed_work(
        team["recon"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary="Completed assessment with the requested summary",
    )
    assert second["accepted"] is True
    assert second["task"]["status"] == TaskStatus.ACCEPTED.value
    second_submission = second["submission"]
    assert second_submission["acceptance_status"] == "ACCEPTED"
    assert second_submission["submission_id"] != first_submission["submission_id"]

    history = api.read_submissions(
        team["commander"], task_id=task["task_id"]
    )
    assert len(history) == 2
    by_id = {row["submission_id"]: row for row in history}
    assert by_id[first_submission["submission_id"]]["acceptance_status"] == "REJECTED"
    assert (
        by_id[first_submission["submission_id"]]["rejection_reason"]
        == first_submission["rejection_reason"]
    )
    assert by_id[second_submission["submission_id"]]["acceptance_status"] == "ACCEPTED"

    events = harness.store.read_events(
        harness.engagement_id,
        event_types=["landed.rejected", "landed.accepted", "task.rejected", "task.accepted"],
        limit=100,
    )
    event_types = {event["event_type"] for event in events}
    assert {"landed.rejected", "landed.accepted", "task.rejected", "task.accepted"} <= event_types


def test_required_evidence_and_required_deliverables_are_enforced(stack: Any):
    harness, team = stack
    api = harness.api
    finding_id = harness.add_finding(endpoint="https://app.example.com/required-evidence")

    evidence_task, _ = _create(
        harness, team, "Task requiring evidence", required_evidence=1
    )
    evidence_claim = _claim(harness, team, evidence_task["task_id"])
    missing_evidence = api.submit_landed_work(
        team["recon"],
        evidence_task["task_id"],
        evidence_claim["claim_token"],
        deliverable_summary="claim without any evidence reference",
    )
    assert missing_evidence["accepted"] is False
    assert missing_evidence["task"]["status"] == TaskStatus.REJECTED.value
    evidence_checks = _checks(missing_evidence["submission"])
    assert evidence_checks["required_evidence"]["passed"] is False
    assert "required_evidence" in missing_evidence["submission"]["rejection_reason"]

    harness.advance(1)
    supplied_evidence = api.submit_landed_work(
        team["recon"],
        evidence_task["task_id"],
        evidence_claim["claim_token"],
        deliverable_summary="claim with valid evidence reference",
        evidence_refs=[finding_id],
    )
    assert supplied_evidence["accepted"] is True
    assert _checks(supplied_evidence["submission"])["required_evidence"]["passed"] is True

    deliverable_task, _ = _create(
        harness,
        team,
        "Task requiring deliverables",
        required_deliverables=["report", "deliverable_summary"],
    )
    deliverable_claim = _claim(harness, team, deliverable_task["task_id"])
    missing_deliverable = api.submit_landed_work(
        team["recon"],
        deliverable_task["task_id"],
        deliverable_claim["claim_token"],
        deliverable_summary="summary present but report missing",
        structured_output={"other": "value"},
    )
    assert missing_deliverable["accepted"] is False
    assert missing_deliverable["task"]["status"] == TaskStatus.REJECTED.value
    deliverable_checks = _checks(missing_deliverable["submission"])
    assert deliverable_checks["required_deliverables"]["passed"] is False
    assert deliverable_checks["required_deliverables"]["detail"]["missing"] == ["report"]
    assert "report" in missing_deliverable["submission"]["rejection_reason"]

    harness.advance(1)
    supplied_deliverable = api.submit_landed_work(
        team["recon"],
        deliverable_task["task_id"],
        deliverable_claim["claim_token"],
        deliverable_summary="summary present with report",
        structured_output={"report": "detailed findings"},
    )
    assert supplied_deliverable["accepted"] is True
    assert _checks(supplied_deliverable["submission"])["required_deliverables"]["passed"] is True


def test_completion_condition_always(stack: Any):
    first, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "always"}],
        fail_kwargs={},
        pass_kwargs={"deliverable_summary": "non-empty submission"},
        expected_failed_check="submission_not_empty",
    )
    assert first["accepted"] is False
    assert _checks(second["submission"])["condition:always"]["passed"] is True


def test_completion_condition_min_evidence(stack: Any):
    harness, _ = stack
    finding_id = harness.add_finding(endpoint="https://app.example.com/min-evidence")
    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "min_evidence", "count": 1}],
        fail_kwargs={"deliverable_summary": "no evidence supplied"},
        pass_kwargs={
            "deliverable_summary": "evidence supplied",
            "evidence_refs": [finding_id],
        },
        expected_failed_check="condition:min_evidence",
    )
    assert _checks(second["submission"])["condition:min_evidence"]["passed"] is True


def test_completion_condition_deliverable(stack: Any):
    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "deliverable", "key": "report"}],
        fail_kwargs={"deliverable_summary": "summary only"},
        pass_kwargs={
            "deliverable_summary": "summary with report",
            "structured_output": {"report": "details"},
        },
        expected_failed_check="condition:deliverable",
    )
    assert _checks(second["submission"])["condition:deliverable"]["passed"] is True


def test_completion_condition_min_structured_keys(stack: Any):
    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "min_structured_keys", "keys": ["alpha", "beta"]}],
        fail_kwargs={
            "deliverable_summary": "partial structured output",
            "structured_output": {"alpha": 1},
        },
        pass_kwargs={
            "deliverable_summary": "complete structured output",
            "structured_output": {"alpha": 1, "beta": 2},
        },
        expected_failed_check="condition:min_structured_keys",
    )
    assert _checks(second["submission"])["condition:min_structured_keys"]["passed"] is True


def test_completion_condition_field_required(stack: Any):
    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "field_required", "field": "target_host"}],
        fail_kwargs={"deliverable_summary": "missing target_host field"},
        pass_kwargs={
            "deliverable_summary": "target_host present",
            "structured_output": {"target_host": "app.example.com"},
        },
        expected_failed_check="condition:field_required",
    )
    assert _checks(second["submission"])["condition:field_required"]["passed"] is True


def test_completion_condition_finding_linked(stack: Any):
    harness, _ = stack
    finding_id = harness.add_finding(endpoint="https://app.example.com/finding-linked")
    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "finding_linked", "count": 1}],
        fail_kwargs={"deliverable_summary": "no linked finding"},
        pass_kwargs={
            "deliverable_summary": "linked finding supplied",
            "finding_ids": [finding_id],
        },
        expected_failed_check="condition:finding_linked",
    )
    assert _checks(second["submission"])["condition:finding_linked"]["passed"] is True


def test_completion_condition_verification_ref_present(stack: Any):
    harness, _ = stack
    verification_ref = harness.add_finding(
        endpoint="https://app.example.com/verification-ref-present"
    )
    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "verification_ref_present"}],
        fail_kwargs={"deliverable_summary": "no verification reference"},
        pass_kwargs={
            "deliverable_summary": "verification reference supplied",
            "verification_refs": [verification_ref],
        },
        expected_failed_check="condition:verification_ref_present",
    )
    assert _checks(second["submission"])["condition:verification_ref_present"]["passed"] is True


def test_completion_condition_note_published(stack: Any):
    def publish_task_note(harness: Any, team: dict[str, Any], task: dict[str, Any]) -> None:
        note = harness.api.publish_note(
            team["recon"],
            note_type="OBSERVATION",
            knowledge_type="OBSERVATION",
            title="Condition note",
            content="published for the task before resubmission",
            source_task_id=task["task_id"],
        )
        assert note["source_task_id"] == task["task_id"]

    _, second, _ = _reject_then_accept(
        stack,
        conditions=[{"type": "note_published", "note_type": "OBSERVATION"}],
        fail_kwargs={"deliverable_summary": "no note published yet"},
        pass_kwargs={"deliverable_summary": "note now published"},
        expected_failed_check="condition:note_published",
        prepare=publish_task_note,
    )
    assert _checks(second["submission"])["condition:note_published"]["passed"] is True


def test_custom_condition_auto_rejects_and_commander_review_requires_acknowledgement(
    stack: Any,
):
    harness, team = stack
    api = harness.api

    auto_task, _ = _create(
        harness,
        team,
        "Custom condition auto reject",
        completion_conditions=[{"type": "custom", "description": "needs sign-off"}],
    )
    auto_claim = _claim(harness, team, auto_task["task_id"])
    auto = api.submit_landed_work(
        team["recon"],
        auto_task["task_id"],
        auto_claim["claim_token"],
        deliverable_summary="work ready for manual review",
    )
    assert auto["accepted"] is False
    assert auto["task"]["status"] == TaskStatus.REJECTED.value
    assert auto["submission"]["acceptance_status"] == "REJECTED"
    auto_checks = _checks(auto["submission"])
    assert auto_checks["condition:custom"]["passed"] is False
    assert "manual acceptance required" in auto["submission"]["rejection_reason"]

    # Stage a PENDING submission for direct commander review.
    review_task, _ = _create(
        harness,
        team,
        "Custom condition commander review",
        completion_conditions=[{"type": "custom", "description": "needs sign-off"}],
    )
    review_claim = _claim(harness, team, review_task["task_id"])
    pending, created = harness.store.submit_landed(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        task_id=review_task["task_id"],
        agent_id=team["recon"].agent_id,
        claim_token=review_claim["claim_token"],
        deliverable_summary="work ready for manual review",
        now=harness.clock.now,
    )
    assert created is True
    assert pending["acceptance_status"] == "PENDING"

    with pytest.raises(AcceptanceError, match="manual acceptance required"):
        api.review_submission(
            team["commander"], pending["submission_id"], decision="ACCEPTED"
        )
    still_pending = harness.store.get_submission(
        pending["submission_id"], engagement_id=harness.engagement_id
    )
    assert still_pending["acceptance_status"] == "PENDING"

    accepted = api.review_submission(
        team["commander"],
        pending["submission_id"],
        decision="ACCEPTED",
        acknowledge_custom=True,
    )
    assert accepted["accepted"] is True
    assert accepted["submission"]["acceptance_status"] == "ACCEPTED"
    assert accepted["task"]["status"] == TaskStatus.ACCEPTED.value

    # Acknowledging custom work never waives machine-checkable requirements.
    machine_task, _ = _create(
        harness,
        team,
        "Custom plus required evidence",
        required_evidence=1,
        completion_conditions=[
            {"type": "custom", "description": "needs sign-off"},
            {"type": "min_evidence", "count": 1},
        ],
    )
    machine_claim = _claim(harness, team, machine_task["task_id"])
    machine_pending, created_machine = harness.store.submit_landed(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        task_id=machine_task["task_id"],
        agent_id=team["recon"].agent_id,
        claim_token=machine_claim["claim_token"],
        deliverable_summary="manual acknowledgement without the required evidence",
        now=harness.clock.now,
    )
    assert created_machine is True
    with pytest.raises(AcceptanceError, match="required_evidence"):
        api.review_submission(
            team["commander"],
            machine_pending["submission_id"],
            decision="ACCEPTED",
            acknowledge_custom=True,
        )
    not_accepted = harness.store.get_submission(
        machine_pending["submission_id"], engagement_id=harness.engagement_id
    )
    assert not_accepted["acceptance_status"] == "PENDING"


def test_invalid_and_foreign_evidence_refs_rejected_at_submission_and_audited(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    foreign_engagement = harness.add_other_engagement()
    foreign_finding = harness.add_finding(
        endpoint="https://app.example.com/foreign-evidence",
        engagement_id=foreign_engagement,
    )
    task, _ = _create(harness, team, "Reject invalid references")
    claim = _claim(harness, team, task["task_id"])

    with pytest.raises(CoordinationValidationError, match="another engagement"):
        api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="foreign evidence ref",
            evidence_refs=[foreign_finding],
        )
    with pytest.raises(CoordinationValidationError, match="unknown evidence reference"):
        api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="missing evidence ref",
            evidence_refs=["missing-evidence-ref"],
        )
    with pytest.raises(CoordinationValidationError, match="verification reference rejected"):
        api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="bogus verification ref",
            verification_refs=["bogus-verification-ref"],
        )
    with pytest.raises(CoordinationValidationError, match="another engagement"):
        api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="foreign verification ref",
            verification_refs=[foreign_finding],
        )

    stored = harness.store.get_task(task["task_id"], engagement_id=harness.engagement_id)
    assert stored["status"] == TaskStatus.RUNNING.value
    assert stored["owner_agent_id"] == team["recon"].agent_id
    assert harness.store.list_submissions(harness.engagement_id, task_id=task["task_id"]) == []

    events = harness.store.read_events(
        harness.engagement_id, event_types=["security.rejection"], limit=200
    )
    codes = [event["payload"].get("code") for event in events]
    assert "evidence.rejected" in codes
    assert "verification.rejected" in codes
    assert any(
        "another engagement" in event["payload"].get("detail", "")
        for event in events
        if event["payload"].get("code") == "evidence.rejected"
    )


def test_accepted_submission_unlocks_dependent_task_and_emits_unblocked_event(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    prerequisite, _ = _create(
        harness,
        team,
        "Prerequisite task A",
        required_capabilities=["recon"],
        completion_conditions=[{"type": "always"}],
    )
    dependent, _ = _create(
        harness,
        team,
        "Dependent task B",
        required_capabilities=["web"],
        dependencies=[prerequisite["task_id"]],
        completion_conditions=[{"type": "always"}],
    )
    assert dependent["status"] == TaskStatus.BLOCKED.value

    # B is neither claimable nor discoverable while A is not accepted.
    assert api.claim_subtask(team["web"], task_id=dependent["task_id"]) is None
    web_available = api.find_available_subtasks(team["web"], limit=100)
    assert dependent["task_id"] not in {row["task_id"] for row in web_available}

    claim_a = _claim(harness, team, prerequisite["task_id"], actor="recon")
    accepted_a = api.submit_landed_work(
        team["recon"],
        prerequisite["task_id"],
        claim_a["claim_token"],
        deliverable_summary="prerequisite work accepted",
    )
    assert accepted_a["accepted"] is True
    assert accepted_a["task"]["status"] == TaskStatus.ACCEPTED.value

    unlocked = harness.store.get_task(
        dependent["task_id"], engagement_id=harness.engagement_id
    )
    assert unlocked["status"] == TaskStatus.READY.value
    assert unlocked["blocked_reason"] is None

    unblocked_events = harness.store.read_events(
        harness.engagement_id, event_types=["task.unblocked"], limit=100
    )
    assert any(
        event["task_id"] == dependent["task_id"]
        and event["payload"].get("reason") == "dependencies_accepted"
        for event in unblocked_events
    )

    claim_b = api.claim_subtask(team["web"], task_id=dependent["task_id"])
    assert claim_b is not None
    assert claim_b["owner_agent_id"] == team["web"].agent_id


def test_rejected_work_corrected_and_resubmitted_with_same_token_preserves_evidence(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    finding_id = harness.add_finding(endpoint="https://app.example.com/resubmit-evidence")
    task, _ = _create(
        harness,
        team,
        "Rejected then resubmitted with evidence",
        required_evidence=1,
        completion_conditions=[{"type": "min_evidence", "count": 1}],
    )
    claim = _claim(harness, team, task["task_id"])

    rejected = api.submit_landed_work(
        team["recon"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary="first attempt without evidence",
    )
    assert rejected["accepted"] is False
    assert rejected["submission"]["evidence_refs"] == []

    harness.advance(1)
    accepted = api.submit_landed_work(
        team["recon"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary="corrected attempt with evidence",
        evidence_refs=[finding_id],
    )
    assert accepted["accepted"] is True
    assert accepted["task"]["status"] == TaskStatus.ACCEPTED.value
    assert accepted["submission"]["evidence_refs"] == [finding_id]
    checks = _checks(accepted["submission"])
    assert checks["required_evidence"]["passed"] is True
    assert checks["condition:min_evidence"]["passed"] is True

    history = api.read_submissions(team["commander"], task_id=task["task_id"])
    assert len(history) == 2
    by_id = {row["submission_id"]: row for row in history}
    assert by_id[rejected["submission"]["submission_id"]]["acceptance_status"] == "REJECTED"
    assert by_id[rejected["submission"]["submission_id"]]["evidence_refs"] == []
    assert by_id[accepted["submission"]["submission_id"]]["evidence_refs"] == [finding_id]
    assert _finding(SQLiteFindingRepo(harness.db_path), harness.engagement_id, finding_id)


def test_review_submission_requires_commander_and_enforces_required_evidence(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    task, _ = _create(
        harness,
        team,
        "Commander review failure",
        required_evidence=1,
        completion_conditions=[{"type": "min_evidence", "count": 1}],
    )
    claim = _claim(harness, team, task["task_id"])
    pending, created = harness.store.submit_landed(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        task_id=task["task_id"],
        agent_id=team["recon"].agent_id,
        claim_token=claim["claim_token"],
        deliverable_summary="submitted for review without required evidence",
        now=harness.clock.now,
    )
    assert created is True
    assert pending["acceptance_status"] == "PENDING"

    with pytest.raises(CoordinationAuthorizationError, match="commander"):
        api.review_submission(
            team["recon"], pending["submission_id"], decision="ACCEPTED"
        )
    denial_events = harness.store.read_events(
        harness.engagement_id, event_types=["security.rejection"], limit=200
    )
    assert any(
        event["payload"].get("code") == "authorization.commander"
        for event in denial_events
    )

    with pytest.raises(AcceptanceError, match="required_evidence"):
        api.review_submission(
            team["commander"], pending["submission_id"], decision="ACCEPTED"
        )
    still = harness.store.get_submission(
        pending["submission_id"], engagement_id=harness.engagement_id
    )
    assert still["acceptance_status"] == "PENDING"
    task_now = harness.store.get_task(task["task_id"], engagement_id=harness.engagement_id)
    assert task_now["status"] == TaskStatus.SUBMITTED.value


def test_acceptance_does_not_mark_findings_verified_or_add_verified_flag(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    repo = SQLiteFindingRepo(harness.db_path)
    try:
        finding_id = harness.add_finding(
            endpoint="https://app.example.com/acceptance-verify"
        )
        before = _finding(repo, harness.engagement_id, finding_id)
        assert str(before["status"]).upper() not in ("VERIFIED", "CONFIRMED")
        assert before["verified"] is False

        task, _ = _create(
            harness,
            team,
            "Forged verification in structured output",
            required_evidence=1,
            completion_conditions=[{"type": "min_evidence", "count": 1}],
        )
        claim = _claim(harness, team, task["task_id"])
        result = api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="submission claims verification",
            structured_output={
                "status": "VERIFIED",
                "verified": True,
                "verification_status": "CONFIRMED",
                "proof_status": "reproduced",
            },
            evidence_refs=[finding_id],
            finding_ids=[finding_id],
        )
        assert result["accepted"] is False
        after = _finding(repo, harness.engagement_id, finding_id)
        assert after["status"] == before["status"]
        assert after["verified"] == before["verified"] is False

        submission = result["submission"]
        assert submission["acceptance_status"] == "REJECTED"
        assert "verified" not in submission
        assert "verified" not in result["task"]
        # Forged structured output remains inert submission data, not a verdict.
        assert submission["structured_output"]["status"] == "VERIFIED"
        assert "result_contract" in submission["rejection_reason"]

        conn = sqlite3.connect(harness.db_path)
        try:
            landed_columns = {
                row[1] for row in conn.execute("PRAGMA table_info(coord_landed)")
            }
            task_columns = {
                row[1] for row in conn.execute("PRAGMA table_info(coord_tasks)")
            }
        finally:
            conn.close()
        assert "verified" not in landed_columns
        assert "verified" not in task_columns
    finally:
        repo.close()


def test_report_accuracy_accepted_submission_distinct_from_verified_findings(
    stack: Any,
):
    harness, team = stack
    api = harness.api
    repo = SQLiteFindingRepo(harness.db_path)
    try:
        finding_id = harness.add_finding(
            endpoint="https://app.example.com/report-accuracy"
        )
        task, _ = _create(
            harness,
            team,
            "Report accuracy submission",
            required_evidence=1,
            completion_conditions=[{"type": "min_evidence", "count": 1}],
        )
        claim = _claim(harness, team, task["task_id"])
        result = api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="accepted coordination work referencing a finding",
            evidence_refs=[finding_id],
            structured_output={"claim": "finding noted, not verified by coordination"},
        )
        assert result["accepted"] is True
        assert result["submission"]["acceptance_status"] == "ACCEPTED"

        rows = repo.get_findings_by_engagement(harness.engagement_id)[0]
        assert rows
        assert all(str(row["status"]).upper() not in ("VERIFIED", "CONFIRMED") for row in rows)
        assert all(bool(row["verified"]) is False for row in rows)
        assert not any(
            str(row["status"]).upper() == "VERIFIED"
            for row in rows
            if row["id"] == finding_id
        )

        submissions = api.read_submissions(
            team["commander"], task_id=task["task_id"]
        )
        assert [row["acceptance_status"] for row in submissions] == ["ACCEPTED"]
        assert all("verified" not in row for row in submissions)

        accepted_events = harness.store.read_events(
            harness.engagement_id, event_types=["landed.accepted"], limit=100
        )
        assert any(event["task_id"] == task["task_id"] for event in accepted_events)
    finally:
        repo.close()
