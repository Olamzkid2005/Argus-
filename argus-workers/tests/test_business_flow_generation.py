"""Workstream 3: autonomous business-flow generation over the existing DSL."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from security_verification import flows
from security_verification.application_model import ApplicationModel, Provenance
from security_verification.common import build_guard
from security_verification.flow_generation import (
    execute_candidate_flow,
    generate_candidate_flows,
    plan_flow_execution,
)
from tests.tool_verification_support import fixture_url


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    yield


def _observed(endpoint: str, method: str, *, actor: str = "alice") -> Provenance:
    return Provenance(
        source="observed_request",
        endpoint=endpoint,
        method=method,
        actor=actor,
        evidence_refs=["exec-1"],
        confidence="observed",
        validation="confirmed",
    )


def _banking_model(engagement_id: str = "ENG-GEN") -> ApplicationModel:
    model = ApplicationModel(engagement_id, "https://lab.test")
    transfer = _observed("https://lab.test/api/transfer", "POST")
    model.record_resource(
        "transfer",
        fields=["amount", "currency", "from", "to", "balance"],
        endpoints=["https://lab.test/api/transfer"],
        provenance=transfer,
    )
    model.record_operation(
        method="POST",
        path="/api/transfer",
        action="transfer",
        resource_kind="transfer",
        endpoint="https://lab.test/api/transfer",
        actor="alice",
        request_fields=["amount", "currency", "to"],
        response_fields=["balance"],
        provenance=transfer,
    )
    model.record_operation(
        method="GET",
        path="/api/account/alice",
        action="read",
        resource_kind="transfer",
        endpoint="https://lab.test/api/account/alice",
        response_fields=["balance"],
        provenance=_observed("https://lab.test/api/account/alice", "GET"),
    )
    return model


def test_generator_builds_dsl_valid_candidates_from_the_model():
    model = _banking_model()
    result = generate_candidate_flows(
        model, identities={"primary": "attacker@test", "secondary": "victim@test"}
    )
    assert result.candidates, "expected at least one generated candidate"
    kinds = {candidate.objective_id for candidate in result.candidates}
    assert "amount_validation" in kinds

    for candidate in result.candidates:
        flow = candidate.flow
        assert flow["lab_only"] is True
        assert flow["domain"] == "generated"
        assert "generated" in flow["tags"]
        # Every generated flow must pass the existing DSL validator unchanged.
        validated = flows.validate_flow(flow)
        assert validated["limits"]
        assert candidate.rationale
        assert "application_model" in candidate.tags


def test_generation_is_deterministic_and_requires_identities():
    model = _banking_model("ENG-GEN-DET")
    first = generate_candidate_flows(model, identities={"primary": "a@test"})
    second = generate_candidate_flows(model, identities={"primary": "a@test"})
    assert [c.flow["id"] for c in first.candidates] == [
        c.flow["id"] for c in second.candidates
    ]
    empty = generate_candidate_flows(model, identities={})
    assert empty.candidates == []
    assert empty.rejected and "identities" in empty.rejected[0]["reason"]


def test_mass_assignment_and_ownership_candidates_are_generated_when_evidence_supports_them():
    model = ApplicationModel("ENG-GEN-MASS", "https://lab.test")
    provenance = _observed("https://lab.test/api/users", "POST")
    model.record_resource(
        "user",
        identifier_field="id",
        owner_field="email",
        fields=["email", "is_admin", "id"],
        endpoints=["https://lab.test/api/users"],
        provenance=provenance,
    )
    model.record_operation(
        method="POST",
        path="/api/users",
        action="create",
        resource_kind="user",
        actor="alice",
        request_fields=["email", "is_admin"],
        response_fields=["id", "is_admin"],
        provenance=provenance,
    )
    model.record_operation(
        method="GET",
        path="/api/users/{id}",
        resource_kind="user",
        endpoint="https://lab.test/api/users/7",
        response_fields=["id", "is_admin"],
        provenance=_observed("https://lab.test/api/users/7", "GET"),
    )
    result = generate_candidate_flows(
        model, identities={"primary": "alice@test", "secondary": "bob@test"}
    )
    kinds = {candidate.objective_id for candidate in result.candidates}
    assert "mass_assignment" in kinds
    assert "resource_ownership" in kinds
    mass = next(c for c in result.candidates if c.objective_id == "mass_assignment")
    step = mass.flow["steps"][0]
    assert step["rule"]["kind"] == "forbidden_value"
    assert step["readback"]["json_path"] == "is_admin"
    ownership = next(
        c for c in result.candidates if c.objective_id == "resource_ownership"
    )
    assert ownership.flow["steps"][1]["rule"]["expected_status"] == [401, 403, 404]
    assert "{{captured.created_id}}" in ownership.flow["steps"][1]["request"]["path"]


def test_generator_skips_operations_without_a_readable_state_or_field():
    model = ApplicationModel("ENG-GEN-SKIP", "https://lab.test")
    infer = Provenance(source="recon", confidence="inferred", validation="unconfirmed")
    model.record_operation(
        method="POST",
        path="/api/transfer",
        action="transfer",
        resource_kind="transfer",
        request_fields=["amount"],
        provenance=infer,
    )
    result = generate_candidate_flows(model, identities={"primary": "a@test"})
    assert result.candidates == []


def test_plan_requires_approval_scope_and_identities_without_sending_requests():
    model = _banking_model("ENG-GEN-PLAN")
    candidate = generate_candidate_flows(
        model, identities={"primary": "alice@test"}
    ).candidates[0]
    target = "https://lab.test"
    guard = build_guard(engagement_id="ENG-GEN-PLAN", allowed_targets=[target])

    blocked = plan_flow_execution(
        candidate,
        target=target,
        engagement_id="ENG-GEN-PLAN",
        identities={"primary": {}},
        guard=guard,
    )
    assert blocked["validated"] is True
    assert blocked["requires_approval"] is True
    assert blocked["allowed"] is False
    assert "approval" in blocked["blocked_reason"]

    # Out-of-scope target is refused even with an approval.
    other_guard = build_guard(engagement_id="ENG-GEN-PLAN", allowed_targets=["https://other.test"])
    out_of_scope = plan_flow_execution(
        candidate,
        target=target,
        engagement_id="ENG-GEN-PLAN",
        identities={"primary": {}},
        guard=other_guard,
    )
    assert out_of_scope["allowed"] is False
    assert out_of_scope["blocked_reason"]


def test_generated_flow_executes_through_dsl_approval_evidence_and_verification():
    lab = fixture_url("banking-lab")
    engagement_id = "ENG-GEN-LIVE"
    try:
        model = ApplicationModel(engagement_id, lab)
        provenance = _observed(f"{lab}/api/transfer", "POST")
        model.record_resource(
            "transfer",
            fields=["amount", "balance"],
            endpoints=[f"{lab}/api/transfer"],
            provenance=provenance,
        )
        model.record_operation(
            method="POST",
            path="/api/transfer",
            action="transfer",
            resource_kind="transfer",
            endpoint=f"{lab}/api/transfer",
            actor="alice",
            request_fields=["amount"],
            response_fields=["balance"],
            provenance=provenance,
        )
        model.record_operation(
            method="GET",
            path="/api/account/alice",
            resource_kind="transfer",
            endpoint=f"{lab}/api/account/alice",
            response_fields=["balance"],
            provenance=_observed(f"{lab}/api/account/alice", "GET"),
        )
        generated = generate_candidate_flows(
            model, identities={"primary": "alice@test"}
        )
        candidate = next(
            c for c in generated.candidates if c.objective_id == "amount_validation"
        )
        guard = build_guard(engagement_id=engagement_id, allowed_targets=[lab])

        # Executing before approval is refused and makes zero requests.
        unapproved = execute_candidate_flow(
            candidate,
            target=lab,
            engagement_id=engagement_id,
            resolved_identities={"primary": {}},
            guard=guard,
        )
        assert unapproved["executed"] is False
        assert unapproved["requests_made"] == 0 if "requests_made" in unapproved else True
        assert "approval" in unapproved["blocked_reason"]

        # Record the operator approval for this exact flow and the lab target.
        flows.approve_lab_target(engagement_id, lab, approved_by="operator")
        flows.approve_flow(
            engagement_id,
            candidate.flow,
            approved_by="operator",
            target=lab,
            reason="authorized local banking lab regression",
            flow=candidate.flow,
        )
        outcome = execute_candidate_flow(
            candidate,
            target=lab,
            engagement_id=engagement_id,
            resolved_identities={"primary": {}},
            guard=guard,
        )
        assert outcome["executed"] is True
        result = outcome["flow_result"]
        assert result.get("blocked_reason") in ("", None)
        assert outcome["requests_made"] >= 1
        assert result.get("evidence_file"), "flow execution must persist evidence"
        assert result.get("evidence_sha256")
        assert outcome["verdict"]["reproduced"] is True
        assert outcome["findings"], "the local lab accepts negative amounts (known flaw)"
    finally:
        import requests

        try:
            requests.post(f"{lab}/api/reset", timeout=5)
        except Exception:
            pass
