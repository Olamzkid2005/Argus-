"""Workstream 4: planner integration for application-model and flow investigations."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from agent.blitz.telemetry import BlitzTelemetry
from orchestrator_pkg.planning.business_flow_planning import (
    BusinessFlowPlanner,
    canonical_objective_key,
    derive_follow_on_paths,
    investigate_business_flows,
    load_flow_history,
    record_verified_follow_on_paths,
)
from security_verification import flows
from security_verification.application_model import ApplicationModel, Provenance
from security_verification.common import build_guard
from tests.tool_verification_support import fixture_url


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    yield


def _observed(endpoint: str, method: str) -> Provenance:
    return Provenance(
        source="observed_request",
        endpoint=endpoint,
        method=method,
        confidence="observed",
        validation="confirmed",
        evidence_refs=["exec-1"],
    )


def _lab_model(engagement_id: str, lab: str) -> ApplicationModel:
    model = ApplicationModel(engagement_id, lab)
    model.record_resource(
        "transfer",
        fields=["amount", "balance"],
        endpoints=[f"{lab}/api/transfer"],
        provenance=_observed(f"{lab}/api/transfer", "POST"),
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
        provenance=_observed(f"{lab}/api/transfer", "POST"),
    )
    model.record_operation(
        method="GET",
        path="/api/account/alice",
        resource_kind="transfer",
        endpoint=f"{lab}/api/account/alice",
        response_fields=["balance"],
        provenance=_observed(f"{lab}/api/account/alice", "GET"),
    )
    model.save()
    return model


def test_planner_does_not_select_flow_investigation_without_justifying_evidence():
    empty = ApplicationModel("ENG-PLAN-EMPTY", "https://lab.test")
    planner = BusinessFlowPlanner("ENG-PLAN-EMPTY", "https://lab.test", history=[])
    decision = planner.consider(empty, identities={"primary": "alice@test"})
    assert decision.considered is True
    assert decision.selected is False
    assert "no observed operations" in decision.reason

    model = ApplicationModel("ENG-PLAN-NOID", "https://lab.test")
    model.record_operation(
        method="POST",
        path="/api/transfer",
        resource_kind="transfer",
        request_fields=["amount"],
        endpoint="https://lab.test/api/transfer",
    )
    model.record_operation(
        method="GET",
        path="/api/account/alice",
        resource_kind="transfer",
        response_fields=["balance"],
        endpoint="https://lab.test/api/account/alice",
    )
    no_identity = planner.consider(model, identities={})
    assert no_identity.selected is False
    assert "identity" in no_identity.reason


def test_planner_selects_when_model_justifies_it_and_skips_completed_objectives():
    model = _lab_model("ENG-PLAN-SEL", "https://lab.test")
    planner = BusinessFlowPlanner("ENG-PLAN-SEL", "https://lab.test", history=[])
    decision = planner.consider(model, identities={"primary": "alice@test"})
    assert decision.selected is True
    assert decision.engine == "business_flow"
    assert decision.candidates
    assert "justified by observed operations" in decision.reason
    candidate = decision.candidates[0]
    objective_key = canonical_objective_key(candidate)

    # After a conclusive run, the same objective with the same evidence is not
    # proposed again.
    history = [
        {
            "objective_key": objective_key,
            "evidence_signature": __import__(
                "orchestrator_pkg.planning.business_flow_planning", fromlist=["evidence_signature"]
            ).evidence_signature(candidate),
            "status": "missed",
        }
    ]
    again = BusinessFlowPlanner(
        "ENG-PLAN-SEL", "https://lab.test", history=history
    ).consider(model, identities={"primary": "alice@test"})
    assert again.selected is False
    assert "already investigated" in again.reason or "survived" in again.reason
    assert again.skipped and "already investigated" in again.skipped[0]["reason"]


def test_invalid_endpoint_updates_model_and_changes_the_planner_decision():
    model = _lab_model("ENG-PLAN-INV", "https://lab.test")
    outcome = model.update_from_http_classification(
        "https://lab.test/api/transfer",
        "POST",
        classification="not_found",
        status_code=404,
        evidence_refs=["exec-404"],
    )
    assert outcome["replan_required"] is True
    assert model.replan_required is True
    model.save()

    planner = BusinessFlowPlanner("ENG-PLAN-INV", "https://lab.test", history=[])
    decision = planner.consider(model, identities={"primary": "alice@test"})
    assert decision.selected is False
    assert any(
        "invalidated in the application model" in item["reason"]
        for item in decision.skipped
    ), "the planner must revisit the model instead of re-issuing the flow"
    assert "revisit the application model" in model.replan_reason


def test_investigate_business_flows_records_the_full_chain_and_skips_unapproved():
    lab = fixture_url("banking-lab")
    engagement_id = "ENG-PLAN-LIVE"
    try:
        model = _lab_model(engagement_id, lab)
        guard = build_guard(engagement_id=engagement_id, allowed_targets=[lab])
        telemetry = BlitzTelemetry(engagement_id, "scanning", emit_log=False, persist=False)
        identities = {"primary": "alice@test"}

        blocked = investigate_business_flows(
            engagement_id=engagement_id,
            target=lab,
            findings=[],
            identities=identities,
            guard=guard,
            telemetry=telemetry,
            identity_headers={"primary": {}},
        )
        assert blocked["decision"]["selected"] is True
        assert blocked["findings"] == []
        assert blocked["flows"] and blocked["flows"][0]["status"] == "blocked"
        blocked_events = [event["event"] for event in telemetry.events()]
        assert "planner_decision" in blocked_events
        assert "business_flow_engine_selected" in blocked_events
        assert "flow_generated" in blocked_events
        assert "flow_validated" in blocked_events
        assert "flow_blocked" in blocked_events
        assert "flow_scheduled" not in blocked_events
        history = load_flow_history(engagement_id)
        assert history and history[-1]["status"] == "blocked"

        # Record operator approval for the generated flow and rerun.
        candidate_flow = flows.validate_flow  # keep the import referenced
        assert candidate_flow is not None
        flow_history = blocked["decision"]["candidates"]
        assert flow_history and flow_history[0]["flow_id"]
        # Re-generate the exact flow definition deterministically and approve it.
        from security_verification.flow_generation import generate_candidate_flows

        generated = generate_candidate_flows(
            ApplicationModel.load(engagement_id), identities=identities
        )
        candidate = next(
            c for c in generated.candidates if c.flow["id"] == flow_history[0]["flow_id"]
        )
        flows.approve_lab_target(engagement_id, lab, approved_by="operator")
        flows.approve_flow(
            engagement_id,
            candidate.flow,
            approved_by="operator",
            target=lab,
            reason="authorized local lab regression run",
            flow=candidate.flow,
        )
        telemetry2 = BlitzTelemetry(engagement_id, "scanning", emit_log=False, persist=False)
        executed = investigate_business_flows(
            engagement_id=engagement_id,
            target=lab,
            findings=[],
            identities=identities,
            guard=guard,
            telemetry=telemetry2,
            identity_headers={"primary": {}},
        )
        assert executed["decision"]["selected"] is True
        assert executed["flows"][0]["status"] == "verified"
        assert executed["findings"], "the local lab accepts negative amounts"
        finding = executed["findings"][0]
        assert finding["verification_status"] == "confirmed"
        assert finding["proof_status"] == "reproduced"
        assert finding["verification_contract_id"] == "business-flow-abuse"
        assert finding["evidence_refs"]

        events = telemetry2.events()
        names = [event["event"] for event in events]
        for expected in (
            "planner_decision",
            "business_flow_engine_selected",
            "flow_generated",
            "flow_validated",
            "flow_scheduled",
            "flow_execution_completed",
            "evidence_captured",
            "verification_recorded",
        ):
            assert expected in names, f"missing {expected} in the execution chain"

        flow_ids = {
            event.get("flow_id")
            for event in events
            if event.get("flow_id") and event["event"].startswith("flow_")
        }
        assert len(flow_ids) == 1, "the same flow id must be traceable across the chain"
        execution_ids = {
            event.get("execution_id")
            for event in events
            if event.get("execution_id")
        }
        assert f"flow:{next(iter(flow_ids))}" in execution_ids
        evidence_events = [e for e in events if e["event"] == "evidence_captured"]
        assert evidence_events and evidence_events[0]["evidence_file"]
        verification = next(e for e in events if e["event"] == "verification_recorded")
        assert verification["result"] == "reproduced"
        assert verification["verification_contract_id"] == "business-flow-abuse"
        assert verification["evidence_refs"] == executed["findings"][0]["evidence_refs"]

        # A second identical run does not repeat the verified objective.
        telemetry3 = BlitzTelemetry(engagement_id, "scanning", emit_log=False, persist=False)
        third = investigate_business_flows(
            engagement_id=engagement_id,
            target=lab,
            findings=[],
            identities=identities,
            guard=guard,
            telemetry=telemetry3,
            identity_headers={"primary": {}},
        )
        assert third["decision"]["selected"] is False
        assert "already investigated" in third["decision"]["reason"] or third["decision"]["skipped"]
    finally:
        import requests

        try:
            requests.post(f"{lab}/api/reset", timeout=5)
        except Exception:
            pass


def test_verified_jwt_creates_follow_on_paths_but_unverified_suspicion_does_not():
    verified = {
        "finding_id": "find-jwt-1",
        "title": "JWT key confusion accepts HS256 with the published public key",
        "type": "AUTHENTICATION",
        "endpoint": "https://app.test/api/partner/v2/tokens",
        "proof_status": "reproduced",
        "verification_status": "confirmed",
        "verification_contract_id": "jwt-key-confusion",
        "evidence_refs": ["exec-jwt-1", "artifact-1"],
    }
    paths = derive_follow_on_paths([verified], engagement_id="ENG-FOLLOW")
    assert len(paths) >= 3
    objectives = " ".join(path["objective"].lower() for path in paths)
    assert "identity" in objectives
    assert "authorization" in objectives
    assert "session" in objectives or "claims" in objectives
    assert "resources" in objectives
    for path in paths:
        assert path["source_finding"] == "find-jwt-1"
        assert path["evidence_refs"] == ["exec-jwt-1", "artifact-1"]
        assert path["status"] == "proposed"

    suspicion = dict(verified)
    suspicion.pop("proof_status")
    suspicion.pop("verification_status")
    suspicion["verification_status"] = "suspected"
    assert derive_follow_on_paths([suspicion], engagement_id="ENG-FOLLOW") == []

    unrelated = dict(
        verified,
        title="Reflected XSS on search",
        type="XSS",
        endpoint="https://app.test/search",
        verification_contract_id="xss",
    )
    assert derive_follow_on_paths([unrelated], engagement_id="ENG-FOLLOW") == []

    telemetry = BlitzTelemetry("ENG-FOLLOW", "verification", emit_log=False, persist=False)
    recorded = record_verified_follow_on_paths(
        "ENG-FOLLOW", [verified], telemetry=telemetry
    )
    assert recorded
    event_names = [event["event"] for event in telemetry.events()]
    assert "planner_decision" in event_names
    assert "follow_on_path_proposed" in event_names
    decision = next(
        event
        for event in telemetry.events()
        if event["event"] == "planner_decision"
        and event.get("engine") == "follow_on_investigation"
    )
    assert decision["selected"] is True
    assert decision["paths"]
