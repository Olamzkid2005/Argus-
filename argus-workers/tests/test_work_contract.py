"""WP0: shared work contract validators and legacy read adapters."""

from __future__ import annotations

import pytest

from supervision import contract as work_contract
from supervision.contract import ContractViolation


def valid_action(**overrides):
    action = {
        "action_id": "act-1",
        "tool": "httpx",
        "outcome": "completed",
        "evidence_refs": ["tool:httpx:act-1"],
    }
    action.update(overrides)
    return action


def valid_result(**overrides):
    payload = {
        "contract_version": work_contract.CONTRACT_VERSION,
        "result_schema": work_contract.WORK_RESULT_SCHEMA,
        "engagement_id": "eng-1",
        "objective_id": "eng-1:original",
        "work_item_id": "task-1",
        "owner_agent_id": "web-agent",
        "status": "completed",
        "conclusion": "no_finding",
        "summary": "checked the login endpoint",
        "actions": [valid_action()],
        "blockers": [],
        "findings": [],
        "evidence_refs": ["tool:httpx:act-1"],
        "discoveries": [],
        "attempts": [],
        "proposed_next_actions": [],
    }
    payload.update(overrides)
    return payload


def valid_outcome(**overrides):
    outcome = {
        "id": "outcome:auth",
        "description": "Determine whether the login endpoint accepts default credentials",
        "acceptance_mode": "coverage",
        "required": True,
        "objective_ids": ["obj-1"],
    }
    outcome.update(overrides)
    return outcome


def test_goal_requires_real_required_outcomes_and_typed_acceptance_mode():
    goal = work_contract.validate_goal(
        {
            "schema_version": work_contract.GOAL_SCHEMA,
            "contract_version": work_contract.CONTRACT_VERSION,
            "engagement_id": "eng-1",
            "original_objective": "Assess the login endpoint for default credentials",
            "required_outcomes": [valid_outcome()],
        }
    )
    assert goal["required_outcomes"][0]["acceptance_mode"] == "coverage"
    assert goal["required_outcomes"][0]["schema_version"] == work_contract.OUTCOME_SCHEMA
    assert goal["legacy"] is False

    for bad_description in ("", "   ", "TBD", "N/A", "placeholder", "unknown"):
        with pytest.raises(ContractViolation):
            work_contract.validate_required_outcome(
                valid_outcome(description=bad_description), objective_id="obj-1"
            )
    with pytest.raises(ContractViolation):
        work_contract.validate_required_outcome(
            valid_outcome(acceptance_mode="best_effort"), objective_id="obj-1"
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_required_outcomes(
            [valid_outcome(required=False)], objective_id="obj-1"
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_required_outcomes(
            [valid_outcome(), valid_outcome()], objective_id="obj-1"
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_required_outcomes(
            ["plain legacy string"], objective_id="obj-1"
        )


def test_default_goal_outcome_is_derived_from_real_objective():
    outcomes = work_contract.build_default_goal_outcomes(
        "Prove whether the admin panel is exposed without authentication",
        "eng-1",
        kind="vulnerability",
    )
    assert outcomes[0]["description"].startswith("Prove whether")
    assert outcomes[0]["acceptance_mode"] == "proof"
    assert outcomes[0]["objective_ids"] == ["eng-1:original"]
    with pytest.raises(ContractViolation):
        work_contract.build_default_goal_outcomes("TBD", "eng-1")


def test_work_item_requires_objective_owner_acceptance_and_schema():
    record = {
        "work_item_id": "task-1",
        "engagement_id": "eng-1",
        "objective_id": "obj-1",
        "owner_agent_id": "web-agent",
        "role": "specialist",
        "task_type": "web",
        "required_capabilities": ["web"],
        "targets": ["https://target.test"],
        "status": "running",
        "contract_version": work_contract.CONTRACT_VERSION,
        "result_schema": work_contract.WORK_RESULT_SCHEMA,
        "acceptance_conditions": [{"type": "contract_result_valid"}],
        "question": "Does the login endpoint accept default credentials?",
    }
    validated = work_contract.validate_work_item(record)
    assert validated["work_item_id"] == "task-1"

    unclaimed = dict(record, owner_agent_id="", status="created")
    assert work_contract.validate_work_item(unclaimed)["owner_agent_id"] == ""

    for field, value in (
        ("objective_id", "root"),
        ("objective_id", ""),
        ("owner_agent_id", ""),
        ("acceptance_conditions", []),
        ("result_schema", "argus.unknown.v1"),
        ("contract_version", work_contract.LEGACY_CONTRACT_VERSION),
        ("question", ""),
    ):
        broken = dict(record)
        broken[field] = value
        with pytest.raises(ContractViolation):
            work_contract.validate_work_item(broken)


def test_objective_resolution_rejects_root_missing_unknown_and_ambiguous():
    objectives = [
        {"id": "obj-1", "engagement_id": "eng-1", "original": True, "metadata": {"required": True}},
        {"id": "obj-2", "engagement_id": "eng-1", "original": False, "metadata": {"required": False}},
    ]
    assert (
        work_contract.resolve_work_objective_id(
            objectives, "eng-1", explicit="obj-2"
        )
        == "obj-2"
    )
    assert (
        work_contract.resolve_work_objective_id(objectives, "eng-1")
        == "obj-1"
    )
    assert (
        work_contract.resolve_work_objective_id(
            objectives, "eng-1", parent_objective_id="obj-2"
        )
        == "obj-2"
    )
    # A child may name a different real objective explicitly.
    assert (
        work_contract.resolve_work_objective_id(
            objectives,
            "eng-1",
            explicit="obj-2",
            parent_objective_id="obj-1",
        )
        == "obj-2"
    )
    for kwargs in (
        {"explicit": "root"},
        {"explicit": "missing"},
        {"parent_objective_id": "missing"},
    ):
        with pytest.raises(ContractViolation):
            work_contract.resolve_work_objective_id(
                objectives, "eng-1", **kwargs
            )

    ambiguous = [
        {"id": "obj-1", "engagement_id": "eng-1", "metadata": {"required": True}},
        {"id": "obj-2", "engagement_id": "eng-1", "metadata": {"required": True}},
    ]
    with pytest.raises(ContractViolation):
        work_contract.resolve_work_objective_id(ambiguous, "eng-1")
    with pytest.raises(ContractViolation):
        work_contract.resolve_work_objective_id(
            [{"id": "obj-x", "engagement_id": "eng-other"}], "eng-1"
        )


def test_result_rejects_summary_only_and_completed_without_action_evidence():
    validated = work_contract.validate_result(valid_result())
    assert validated["status"] == "completed"
    assert validated["actions"][0]["evidence_refs"] == ["tool:httpx:act-1"]
    assert validated["evidence_refs"] == ["tool:httpx:act-1"]

    summary_only = {
        "contract_version": work_contract.CONTRACT_VERSION,
        "result_schema": work_contract.WORK_RESULT_SCHEMA,
        "engagement_id": "eng-1",
        "objective_id": "eng-1:original",
        "work_item_id": "task-1",
        "owner_agent_id": "web-agent",
        "status": "completed",
        "conclusion": "no_finding",
        "summary": "I checked it and it is fine",
    }
    with pytest.raises(ContractViolation) as exc:
        work_contract.validate_result(summary_only)
    assert "completed result needs at least one executed action" in str(exc.value)

    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(actions=[valid_action(outcome="refused")])
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(actions=[valid_action(evidence_refs=[])])
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_result(valid_result(actions=[]))
    with pytest.raises(ContractViolation):
        work_contract.validate_result(valid_result(status="unknown"))
    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(status="blocked", conclusion="none", actions=[])
        )


def test_result_failed_refusal_and_blocked_blocker_are_valid():
    failed_refusal = work_contract.validate_result(
        valid_result(
            status="failed",
            conclusion="none",
            actions=[valid_action(outcome="refused", evidence_refs=["refusal:x"])],
            evidence_refs=["refusal:x"],
        )
    )
    assert failed_refusal["status"] == "failed"

    blocked = work_contract.validate_result(
        valid_result(
            status="blocked",
            conclusion="none",
            actions=[valid_action(outcome="refused", evidence_refs=["refusal:x"])],
            blockers=[
                {
                    "code": "scope_denied",
                    "summary": "target is outside engagement scope",
                    "evidence_refs": ["refusal:x"],
                    "unblock_condition": "Authorize the target in engagement scope",
                }
            ],
            findings=[],
        )
    )
    assert blocked["blockers"][0]["code"] == "scope_denied"
    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(
                status="blocked",
                conclusion="none",
                blockers=[{"code": "tool_error", "summary": "opaque", "evidence_refs": ["x"], "unblock_condition": "retry"}],
            )
        )


def test_result_identity_schema_and_candidate_finding_rules():
    context = {
        "engagement_id": "eng-1",
        "objective_id": "eng-1:original",
        "work_item_id": "task-1",
        "owner_agent_id": "web-agent",
    }
    payload = valid_result()
    for key in context:
        payload.pop(key)
    payload["result_schema"] = work_contract.SPECIALIST_RESULT_SCHEMA
    validated = work_contract.validate_result(payload, context=context)
    assert validated["owner_agent_id"] == "web-agent"

    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(owner_agent_id="other-agent"), context=context
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_result(valid_result(result_schema="unknown"))
    with pytest.raises(ContractViolation):
        work_contract.validate_result(valid_result(conclusion="finding"))
    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(
                conclusion="finding",
                findings=[
                    {
                        "title": "SQL injection",
                        "verified": True,
                        "evidence_refs": ["tool:httpx:act-1"],
                    }
                ],
            )
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_result(
            valid_result(
                conclusion="finding",
                findings=[
                    {
                        "title": "SQL injection",
                        "verification_status": "confirmed",
                        "proof_status": "reproduced",
                        "evidence_refs": ["tool:httpx:act-1"],
                    }
                ],
            )
        )


def test_attempt_and_blocker_contract_shapes():
    attempt = work_contract.validate_attempt(
        {
            "engagement_id": "eng-1",
            "objective_id": "eng-1:original",
            "work_item_id": "task-1",
            "technique_fingerprint": {"tool": "httpx", "target": "https://target.test"},
            "hypothesis": "login accepts default credentials",
            "expected_signal": "200 response with authenticated cookie",
            "observed_result": "401 response",
            "failure_class": "no_signal",
            "outcome": "failed",
            "evidence_refs": ["tool:httpx:act-1"],
            "next_work_item_id": "task-2",
        }
    )
    assert attempt["schema_version"] == work_contract.ATTEMPT_SCHEMA
    with pytest.raises(ContractViolation):
        work_contract.validate_attempt(
            {
                **attempt,
                "evidence_refs": [],
                "next_work_item_id": "",
                "blocker_id": "",
            }
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_attempt(
            {**attempt, "technique_fingerprint": "", "hypothesis": ""}
        )

    blocker = work_contract.validate_blocker(
        {
            "code": "capability_absent",
            "summary": "no specialist for mobile testing",
            "evidence_refs": ["ref:capability:mobile"],
            "unblock_condition": "Register a mobile specialist",
        }
    )
    assert blocker["schema_version"] == work_contract.BLOCKER_SCHEMA
    with pytest.raises(ContractViolation):
        work_contract.validate_blocker(
            {
                "code": "budget_exhausted",
                "summary": "budget is gone",
                "evidence_refs": ["ref"],
                "unblock_condition": "raise budget",
            }
        )
    with pytest.raises(ContractViolation):
        work_contract.validate_blocker(
            {
                "code": "capability_absent",
                "summary": "no specialist",
                "evidence_refs": [],
                "unblock_condition": "",
            }
        )


def test_proof_reference_requires_independent_verification_identity_and_evidence():
    proof = {
        "engagement_id": "eng-1",
        "finding_id": "finding-1",
        "verification_record_id": "ver-1",
        "contract_id": "cond:sqli",
        "contract_version": "1.0",
        "verifier_id": "independent-verifier",
        "verifier_version": "2.0",
        "proof_status": "reproduced",
        "producer_work_item_id": "task-1",
        "verifier_work_item_id": "task-2",
        "producer_agent_id": "web-agent",
        "verifier_agent_id": "verifier-agent",
        "evidence_refs": ["evidence:ver-1"],
    }
    validated = work_contract.validate_proof_reference(proof)
    assert validated["authoritative"] is True

    for overrides in (
        {"producer_work_item_id": "task-2"},
        {"producer_agent_id": "verifier-agent"},
        {"contract_id": ""},
        {"verifier_version": ""},
        {"evidence_refs": []},
        {"proof_status": "verified"},
        {"finding_id": ""},
    ):
        with pytest.raises(ContractViolation):
            work_contract.validate_proof_reference({**proof, **overrides})

    unverified = work_contract.validate_proof_reference(
        {
            **proof,
            "proof_status": "unverified",
            "contract_id": "",
            "verifier_id": "",
            "verifier_version": "",
            "evidence_refs": [],
        }
    )
    assert unverified["authoritative"] is False


def test_legacy_adapters_never_infer_proof_or_current_contract():
    legacy_goal = work_contract.adapt_legacy_goal(
        {
            "engagement_id": "eng-1",
            "original_objective": "Assess the login endpoint",
            "required_outcomes": ["Determine whether login accepts default credentials"],
        }
    )
    assert legacy_goal["legacy"] is True
    assert legacy_goal["verification_state"] == "unverified"
    assert legacy_goal["contract_version"] == work_contract.LEGACY_CONTRACT_VERSION
    assert legacy_goal["required_outcomes"][0]["acceptance_mode"] == "coverage"
    assert legacy_goal["required_outcomes"][0]["verification_state"] == "unverified"

    placeholder_goal = work_contract.adapt_legacy_goal(
        {"engagement_id": "eng-1", "required_outcomes": ["TBD"]}
    )
    assert placeholder_goal["required_outcomes"][0]["legacy"] is True
    assert placeholder_goal["required_outcomes"][0]["acceptance_mode"] == "coverage"

    legacy_work = work_contract.adapt_legacy_work_item(
        {"task_id": "old-1", "objective_id": "root", "status": "completed"}
    )
    assert legacy_work["legacy"] is True
    assert legacy_work["authoritative"] is False
    assert legacy_work["verification_state"] == "unverified"
    assert legacy_work["contract_version"] == work_contract.LEGACY_CONTRACT_VERSION

    legacy_result = work_contract.adapt_legacy_result(
        {"status": "completed", "conclusion": "finding", "verified": True, "proof_status": "reproduced"}
    )
    assert legacy_result["conclusion"] == "inconclusive"
    assert legacy_result["proof_status"] == "unverified"
    assert legacy_result["proof"] is None
    assert "verified" not in legacy_result

    legacy_proof = work_contract.adapt_legacy_proof(
        {
            "finding_id": "finding-old",
            "verified": True,
            "proof_status": "reproduced",
            "evidence_refs": ["old-ref"],
        }
    )
    assert legacy_proof["proof_status"] == "unverified"
    assert legacy_proof["authoritative"] is False
    assert legacy_proof["proof"] is None
    assert legacy_proof["legacy"] is True
    assert "verified" not in legacy_proof

    legacy_blocker = work_contract.adapt_legacy_blocker({"reason": "old free text"})
    assert legacy_blocker["legacy"] is True
    assert legacy_blocker["valid"] is False


def test_normalize_result_for_task_fills_identity_from_task_when_structured_blank():
    structured = valid_result()
    for key in (
        "engagement_id",
        "objective_id",
        "work_item_id",
        "owner_agent_id",
        "summary",
    ):
        structured[key] = ""

    payload, errors = work_contract.normalize_result_for_task(
        {
            "engagement_id": "eng-1",
            "objective_id": "eng-1:original",
            "task_id": "task-1",
            "owner_agent_id": "web-agent",
        },
        {
            "agent_id": "web-agent",
            "deliverable_summary": "checked the login endpoint",
            "structured_output": structured,
        },
    )

    assert errors == []
    assert payload is not None
    assert payload["engagement_id"] == "eng-1"
    assert payload["objective_id"] == "eng-1:original"
    assert payload["work_item_id"] == "task-1"
    assert payload["owner_agent_id"] == "web-agent"
    assert payload["summary"] == "checked the login endpoint"


def test_attempt_non_success_and_blocked_require_follow_up_or_blocker():
    base = {
        "engagement_id": "eng-1",
        "objective_id": "eng-1:original",
        "work_item_id": "task-1",
        "technique_fingerprint": {"tool": "httpx", "target": "https://target.test"},
        "hypothesis": "login accepts default credentials",
        "expected_signal": "200 response with authenticated cookie",
        "observed_result": "401 response",
        "failure_class": "no_signal",
        "outcome": "failed",
        "evidence_refs": ["tool:httpx:act-1"],
        "next_work_item_id": "task-2",
    }
    for outcome in ("error", "stalled"):
        with pytest.raises(ContractViolation):
            work_contract.validate_attempt(
                {
                    **base,
                    "outcome": outcome,
                    "next_work_item_id": "",
                    "blocker_id": "",
                    "replan_request_id": "",
                }
            )
    with pytest.raises(ContractViolation):
        work_contract.validate_attempt(
            {
                **base,
                "outcome": "blocked",
                "blocker_id": "",
                "next_work_item_id": "task-2",
                "replan_request_id": "",
            }
        )
    blocked = work_contract.validate_attempt(
        {**base, "outcome": "blocked", "blocker_id": "blocker-1"}
    )
    assert blocked["outcome"] == "blocked"
    assert blocked["blocker_id"] == "blocker-1"


def test_alternative_approach_rejects_repeating_an_earlier_not_just_last_attempt():
    earlier = {
        "hypothesis": "default credentials on login",
        "tool": "httpx",
        "endpoint": "/login",
        "target": "https://target.test",
        "evidence_refs": "ref:earlier",
    }
    last = {
        "hypothesis": "sql injection in login",
        "tool": "sqlmap",
        "endpoint": "/login",
        "target": "https://target.test",
        "evidence_refs": "ref:last",
    }
    candidate = {
        "hypothesis": "default credentials on login",
        "tool": "httpx",
        "endpoint": "/login",
        "target": "https://target.test",
    }
    with pytest.raises(ContractViolation):
        work_contract.validate_alternative_approach(
            candidate, previous_attempts=[earlier, last]
        )
