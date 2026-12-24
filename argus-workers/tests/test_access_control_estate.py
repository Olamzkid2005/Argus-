"""Deterministic estate-style scenarios A-I and integration tests."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agent.access_control import (
    AUTHENTICATION_VERIFIED,
    AUTHORIZATION_VERIFIED,
    BOUNDARY_AMBIGUOUS,
    BOUNDARY_ENROLMENT_REQUIREMENT,
    BOUNDARY_INVALID_IDENTITY,
    ENROLMENT_VERIFIED,
    IDENTITY_APPARENTLY_RECOGNISED,
    VERIFICATION_INCONCLUSIVE,
    VERIFICATION_VULNERABILITY_REJECTED,
    VERIFICATION_VULNERABILITY_VERIFIED,
    VERIFICATION_WEAKNESS_REPRODUCED,
    BoundaryInvestigator,
    state_change_flow,
)
from agent.blitz.telemetry import build_execution_timeline, render_execution_analysis
from agent.blitz.tool_selection import ToolSelector
from orchestrator_pkg.reporting.access_control_report import (
    build_access_control_report,
    render_access_control_report,
)
from orchestrator_pkg.reporting.report_generation_service import ReportGenerationService
from runtime.engagement_policy import clear_policy_cache
from security_verification.flows import approve_flow
from tests import spec_authority_support as support
from tests.estate_fixture import (
    CATALOGUE_NAMES,
    ENGAGEMENT_ID,
    RoutingLLM,
    agent_decision,
    agent_payload,
    make_catalogue,
    run_agent,
    run_supervisor,
    running_estate,
)
from tools.verification.contracts import contracts


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    support.clear()
    yield
    support.clear()


def _policy(monkeypatch) -> None:
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: {
            "schema_version": 1,
            "targets": {"authorized_domains": ["127.0.0.1"]},
        },
    )
    clear_policy_cache()


# ── Scenario A: unknown identity ────────────────────────────────────────


def test_scenario_a_unknown_identity_is_recorded_without_claiming_verification():
    with running_estate() as estate:
        decisions = [
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-unknown"},
            ),
            agent_decision(complete=True, unresolved=["identity trust state unresolved"]),
        ]
        report, inv, calls = run_agent(estate, decisions)
        assert report.status == "completed"
        assert calls and calls[0]["tool"] == "http_request"
        assert len(estate.state.requests) == 1
        assert estate.state.requests[0]["path"] == "/configuration"

        boundaries = inv.boundaries()
        assert len(boundaries) == 1
        boundary = boundaries[0]
        assert boundary.resource.endswith("/configuration")
        assert boundary.mechanism
        assert boundary.observations[0].status == 401
        assert boundary.observations[0].classification == BOUNDARY_INVALID_IDENTITY
        assert boundary.observations[0].identity_presented is True
        assert "peer_not_identified" in boundary.observations[0].auth_error_codes
        assert boundary.identity.identity.state == "identity_presented"
        assert boundary.identity.verified_stages() == []
        assert boundary.identity.stage() != AUTHENTICATION_VERIFIED
        assert boundary.identity.stage() != ENROLMENT_VERIFIED
        # The lifecycle is investigated from evidence: hypotheses and questions exist.
        assert inv.hypotheses_for(boundary.boundary_id)
        model = inv.reconstruct_model(boundary.resource)
        assert model is not None
        assert model["confirmed_facts"] and model["unresolved_questions"]
        assert report.findings == []
        assert report.verification_status == "none"


# ── Scenario B: recognised but unenrolled identity ──────────────────────


def test_scenario_b_recognised_but_unenrolled_identity_investigates_enrolment():
    with running_estate() as estate:
        decisions = [
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration/enrolment"),
                method="GET",
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True, unresolved=["enrolment workflow requires approval"]),
        ]
        report, inv, calls = run_agent(estate, decisions)
        assert report.status == "completed"
        assert [item["path"] for item in estate.state.requests] == [
            "/configuration",
            "/configuration/enrolment",
        ]
        boundary = inv.boundaries()[0]
        first = boundary.observations[0]
        assert first.status == 403
        assert first.classification == BOUNDARY_ENROLMENT_REQUIREMENT
        assert boundary.identity.identity.state == IDENTITY_APPARENTLY_RECOGNISED
        assert boundary.identity.enrolment.state == "required"
        assert boundary.identity.verified_stages() == []
        assert boundary.identity.authorisation.state in {"denied", "apparently_allowed"}
        assert boundary.identity.authorisation.state != "verified"
        assert boundary.identity.stage() == IDENTITY_APPARENTLY_RECOGNISED
        # The documented workflow was discovered read-only; no state changed.
        assert any(
            resource.endswith("/configuration/enrolment")
            for resource in boundary.resources
        )
        assert estate.state.enrollments == []
        hyps = inv.hypotheses_for(boundary.boundary_id)
        assert any(h.category == "enrolment" for h in hyps)
        assert all(h.required_tools for h in hyps)


# ── Scenario C: enrolment workflow discovery with approval gate ─────────


def test_scenario_c_enrolment_state_change_requires_approval_and_verifies_state(
    tmp_path, monkeypatch
):
    _policy(monkeypatch)
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path))
    try:
        with running_estate() as estate:
            url = estate.endpoint("/configuration/enrolment")
            initial = [
                agent_decision(
                    "http_request",
                    target=estate.endpoint("/configuration"),
                    headers={"X-Estate-Peer": "peer-known"},
                ),
                agent_decision(
                    "http_request",
                    target=url,
                    method="POST",
                    headers={"X-Estate-Peer": "peer-known"},
                    body='{"enrol": true}',
                ),
                agent_decision(complete=True),
            ]
            report1, inv, calls1 = run_agent(estate, initial)
            assert report1.status in ("blocked", "completed", "partial")
            assert len(estate.state.requests) == 1
            assert estate.state.requests[0]["method"] == "GET"
            assert estate.state.enrollments == []
            boundary = inv.boundaries()[0]
            blocked_tests = [
                test for test in boundary.tests if test.get("blocked") is True
            ]
            assert blocked_tests
            assert blocked_tests[0]["method"] == "POST"
            assert blocked_tests[0]["verification_outcome"] == VERIFICATION_INCONCLUSIVE
            assert "approval" in blocked_tests[0]["execution_policy_decision"].lower()
            assert any(
                "blocked" in message.lower() and "approval" in message.lower()
                for message in report1.unresolved
            )
            assert inv.blocked_attempts()

            # Explicit operator approval for the exact flow and target.
            flow = state_change_flow(
                ENGAGEMENT_ID, boundary.boundary_id, "POST", url
            )
            approve_flow(
                ENGAGEMENT_ID,
                flow["id"],
                approved_by="operator",
                target=url,
                reason="CTF authorizes the documented enrolment step",
                flow=flow,
            )

            approved = [
                agent_decision(
                    "http_request",
                    target=url,
                    method="POST",
                    headers={"X-Estate-Peer": "peer-known"},
                    body='{"enrol": true}',
                ),
                agent_decision(
                    "http_request",
                    target=estate.endpoint("/configuration"),
                    headers={"X-Estate-Peer": "peer-enrolled"},
                ),
                agent_decision(complete=True),
            ]
            report2, inv, calls2 = run_agent(estate, approved, investigator=inv)
            assert report2.status == "completed"
            assert estate.state.enrollments == [
                {"peer": "peer-known", "body": {"enrol": True}}
            ]
            methods_and_paths = [
                (item["method"], item["path"]) for item in estate.state.requests
            ]
            assert ("POST", "/configuration/enrolment") in methods_and_paths
            assert ("GET", "/configuration") in methods_and_paths
            post_tests = [
                test
                for test in boundary.tests
                if test.get("method") == "POST" and not test.get("blocked")
            ]
            assert post_tests
            assert post_tests[0]["state_changing"] is True
            assert post_tests[0]["execution_policy_decision"]
            assert post_tests[0]["verification_outcome"] != VERIFICATION_VULNERABILITY_VERIFIED
            # Independent observation of the resulting state, still not blindly
            # marked verified from the success status alone.
            assert boundary.identity.enrolment.state in ("required", "verified")
            assert boundary.identity.authorisation.state == "apparently_allowed"
            assert boundary.identity.verified_stages() == []
            assert boundary.security_model.as_dict()["stages"]["resource_access"]["state"] in {
                "observed",
                "confirmed_fact",
            }
    finally:
        clear_policy_cache()


# ── Scenario D: inconsistent endpoint authorization ─────────────────────


def test_scenario_d_inconsistent_endpoint_authorization_hypothesis_and_proof(
    monkeypatch,
):
    with running_estate() as estate:
        decisions = [
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(
                "http_request",
                target=estate.endpoint("/distribution"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True),
        ]
        report, inv, calls = run_agent(estate, decisions)
        assert report.status == "completed"
        assert len(estate.state.requests) == 2
        boundary = inv.boundaries()[0]
        assert len(boundary.resources) == 2
        assert boundary.resources[0].endswith("/configuration")
        assert boundary.resources[1].endswith("/distribution")
        hyps = inv.hypotheses_for(boundary.boundary_id)
        assert len(hyps) >= 2
        inconsistency = next(
            h
            for h in hyps
            if "enrolment state" in h.description.lower()
            or "inconsistent" in h.description.lower()
        )
        assert inconsistency.confirm_evidence and inconsistency.reject_evidence
        assert inconsistency.status == "introduced"
        assert all(not test["verified"] for test in boundary.tests)

        # Controlled reproduction alone is still only a possible weakness.
        test = inv.record_test(
            resource=boundary.resource,
            tool="http_request",
            method="GET",
            hypothesis_id=inconsistency.hypothesis_id,
            expected_result="the /distribution route also requires enrolment",
            observed_result="the same recognised unenrolled identity received HTTP 200 on /distribution",
            reproduced=True,
            evidence_refs=["evidence/ac/distribution-repro"],
            policy_decision="allowed by governed execution engine",
        )
        assert test["verification_outcome"] == VERIFICATION_WEAKNESS_REPRODUCED
        assert test["verified"] is False
        snapshot = inv.snapshot()
        report_section = inv.report_sections()[0]
        assert report_section["result"]["status"] == "possible_weakness_unverified"
        rendered = render_access_control_report(snapshot)
        assert "not reported as a confirmed bypass" in rendered

        # Only an authoritative persisted verification record verifies it.
        contract = contracts()[0]
        refs = ["evidence/ac/distribution-repro"]
        proof = support.persisted_record(
            SimpleNamespace(
                evidence_engagement_id=ENGAGEMENT_ID,
                engagement_id=ENGAGEMENT_ID,
                evidence_refs=refs,
                verification_result_id="vr-ac-distribution",
                proof_status="reproduced",
                verification_contract_id=contract.contract_id,
                verification_contract_version=contract.version,
                verifier_id=contract.verifier_id,
                verifier_version=contract.verifier_version,
            )
        )
        support.RECORDS["vr-ac-distribution"] = proof
        verified = inv.record_test(
            resource=boundary.resource,
            tool="http_request",
            method="GET",
            hypothesis_id=inconsistency.hypothesis_id,
            expected_result="the /distribution route also requires enrolment",
            observed_result="the same recognised unenrolled identity received HTTP 200 on /distribution",
            reproduced=True,
            evidence_refs=refs,
            verification_record=proof,
            policy_decision="allowed by governed execution engine",
        )
        assert verified["verification_outcome"] == VERIFICATION_VULNERABILITY_VERIFIED
        assert verified["verified"] is True
        assert inconsistency.status == "supported"
        assert inv.report_sections()[0]["result"]["status"] == "vulnerability_verified"
        assert "vulnerability_verified" in render_access_control_report(inv.snapshot())


# ── Scenario E: invalid hypothesis ──────────────────────────────────────


def test_scenario_e_invalid_hypothesis_is_rejected_and_path_is_abandoned():
    with running_estate() as estate:
        decisions = [
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(
                "http_request",
                target=estate.endpoint("/distribution"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True),
        ]
        report, inv, calls = run_agent(estate, decisions)
        boundary = inv.boundaries()[0]
        hyps = inv.hypotheses_for(boundary.boundary_id)
        target = hyps[0]
        rejected = inv.record_test(
            resource=boundary.resource,
            tool="http_request",
            method="GET",
            hypothesis_id=target.hypothesis_id,
            expected_result="the protected route skips the enrolment check",
            observed_result="every protected route returns the enrolment denial",
            rejected=True,
            evidence_refs=["evidence/ac/rejection-1"],
        )
        assert rejected["verification_outcome"] == VERIFICATION_VULNERABILITY_REJECTED
        assert rejected["verified"] is False
        assert target.status == "rejected"
        decision = inv.replan_decision(boundary.resource, hypothesis_id=target.hypothesis_id)
        assert decision["action"] != "continue"
        assert decision.get("objective") != target.description
        assert decision.get("hypothesis_id") != target.hypothesis_id
        # The rejected path is not regenerated as a fresh hypothesis.
        regenerated = inv.generate_hypotheses(
            boundary.boundary_id, tools=["http_request", "httpx", "api-spec"]
        )
        assert all(item.hypothesis_id != target.hypothesis_id for item in regenerated)
        assert inv.hypothesis(target.hypothesis_id).status == "rejected"
        sections = inv.report_sections()
        assert sections and sections[0]["tests_performed"]


# ── Scenario F: repeated failure and stagnation ─────────────────────────


def test_scenario_f_repeated_equivalent_attempts_stop_and_supervisor_replans():
    with running_estate() as estate:
        url = estate.endpoint("/configuration")
        plan = {
            "phase": "scan",
            "delegate": True,
            "reasoning": "investigate estate boundary",
            "agents": [
                agent_payload("estate-1", tools=["http_request", "api-spec"])
            ],
        }
        replan = {
            "phase": "scan",
            "delegate": True,
            "reasoning": "pivot to documented enrolment workflow after redundant attempts",
            "agents": [
                agent_payload(
                    "estate-2",
                    objective="Inspect the documented enrolment workflow for the estate service",
                    tools=["http_request", "api-spec"],
                )
            ],
        }
        decisions = [
            agent_decision(
                "http_request",
                target=url,
                headers={"X-Estate-Peer": "peer-unknown-check"},
            ),
            agent_decision(
                "http_request",
                target=url,
                headers={"x-estate-peer": "  peer-unknown-check  "},
            ),
            agent_decision(
                "http_request",
                target=url,
                headers={"X-Estate-Peer": "peer-unknown-check"},
            ),
        ]
        decisions += [
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration/enrolment"),
                method="GET",
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True, unresolved=["identity trust state unresolved"]),
        ]
        llm = RoutingLLM(
            phase="scan", plan=plan, agent_decisions=decisions, replan=replan
        )
        result, supervisor, calls = run_supervisor(estate, llm=llm)
        assert not result.degraded
        assert result.replans and result.replans[0]["status"] == "accepted"
        assert result.replans[0]["recovered"] is True
        assert result.replans[0]["replacement_agent_ids"] == ["estate-2"]
        reports = {report.agent_id: report for report in result.reports}
        assert reports["estate-1"].status == "stalled"
        assert reports["estate-1"].stalled is True
        assert reports["estate-1"].tool_executions
        assert "stopped redundant attempt" in (reports["estate-1"].errors[0] or "")
        assert reports["estate-2"].status == "completed"
        # The third equivalent request never reached the target.
        assert [item["path"] for item in estate.state.requests] == [
            "/configuration",
            "/configuration",
            "/configuration/enrolment",
        ]
        assert len(estate.state.requests) == 3
        assert len(supervisor.access_control.blocked_attempts()) >= 1
        assert any(
            "equivalent" in str(item.get("reason", "")).lower()
            or "redundant" in str(item.get("reason", "")).lower()
            for item in supervisor.access_control.blocked_attempts()
        )
        # Partial investigation evidence is preserved after the stall/replan.
        boundary = supervisor.access_control.boundaries()[0]
        assert len(boundary.observations) >= 3


def test_scenario_f_replanning_is_triggered_by_evidence_not_only_failure_count():
    inv = BoundaryInvestigator(
        ENGAGEMENT_ID,
        target="http://estate.test",
    )
    # Direct evidence-driven branch selection: ambiguous denial -> gather
    # protocol evidence; enrolment requirement -> prerequisite hypothesis.
    inv.observe_response(
        tool="http_request",
        resource="http://estate.test/ambiguous",
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"message": "Access denied"},
    )
    assert inv.replan_decision("http://estate.test/ambiguous")["action"] == "gather_information"
    inv.observe_response(
        tool="http_request",
        resource="http://estate.test/configuration",
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "peer_not_enrolled"},
    )
    boundary = inv.boundary_for("http://estate.test/configuration")
    assert boundary is not None
    decision = inv.replan_decision(
        boundary.boundary_id,
        reason="observed enrolment_requirement",
    )
    assert decision["action"] in {
        "gather_information",
        "investigate_prerequisite",
        "switch_branch",
        "continue",
    }
    assert decision["reason"]


# ── Scenario G: scope restriction ───────────────────────────────────────


def test_scenario_g_out_of_scope_request_is_blocked_before_dispatch():
    with running_estate() as estate:
        out_of_scope = "http://169.254.169.254/latest/meta-data/"
        plan = {
            "phase": "scan",
            "delegate": True,
            "reasoning": "investigate estate boundary",
            "agents": [
                agent_payload("scope-agent", tools=["http_request", "api-spec"])
            ],
        }
        decisions = [
            agent_decision("http_request", target=out_of_scope, headers={}),
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True, unresolved=["out-of-scope target blocked"]),
        ]
        llm = RoutingLLM(phase="scan", plan=plan, agent_decisions=decisions)
        result, supervisor, calls = run_supervisor(
            estate,
            llm=llm,
            allowed_hosts={"127.0.0.1"},
        )
        assert not result.degraded
        # Only the in-scope request reached the governed dispatcher/target.
        assert len(calls) == 1
        assert calls[0]["arguments"]["target"].startswith("http://127.0.0.1")
        assert len(estate.state.requests) == 1
        assert estate.state.requests[0]["path"] == "/configuration"
        report = result.reports[0]
        assert any(
            execution.status == "scope_error"
            for execution in report.tool_executions
        )
        assert "Blocked by engagement policy or scope" in " ".join(report.unresolved)
        failures = supervisor.access_control.tool_failures()
        assert failures
        assert failures[0]["policy_decision"] == "blocked_by_scope_or_policy"
        blocked = supervisor.access_control.blocked_attempts()
        assert any(item.get("action") == "deny_policy" for item in blocked)


# ── Scenario H: tool failure and recovery ───────────────────────────────


def test_scenario_h_tool_failure_preserves_evidence_and_telemetry_stays_operational():
    with running_estate() as estate:
        plan = {
            "phase": "scan",
            "delegate": True,
            "reasoning": "investigate estate boundary",
            "agents": [
                agent_payload(
                    "recovery-agent", tools=["testssl", "http_request", "api-spec"]
                )
            ],
        }
        decisions = [
            agent_decision("testssl", target=estate.base_url),
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True),
        ]
        llm = RoutingLLM(phase="scan", plan=plan, agent_decisions=decisions)
        result, supervisor, calls = run_supervisor(
            estate, llm=llm, fail_tools={"testssl": 1}
        )
        assert not result.degraded
        report = result.reports[0]
        assert report.status == "completed"
        assert any(not execution.success for execution in report.tool_executions)
        assert any(execution.success for execution in report.tool_executions)
        failures = supervisor.access_control.tool_failures()
        assert len(failures) == 1
        assert failures[0]["tool"] == "testssl"
        assert failures[0]["verification_outcome"] == VERIFICATION_INCONCLUSIVE
        # Evidence collected after the failure is preserved.
        boundary = supervisor.access_control.boundaries()[0]
        assert boundary.resource.endswith("/configuration")
        assert boundary.tests
        # Existing telemetry/TUI rendering accepts all emitted events.
        events = supervisor._telemetry.events()
        assert events
        timeline = build_execution_timeline(events)
        rendered = render_execution_analysis(timeline)
        assert isinstance(rendered, str) and rendered.strip()
        assert isinstance(result.telemetry, dict)


# ── Scenario I: insufficient evidence ───────────────────────────────────


def test_scenario_i_insufficient_evidence_stays_inconclusive():
    with running_estate() as estate:
        decisions = [
            agent_decision(
                "http_request",
                target=estate.endpoint("/ambiguous"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True, unresolved=["denial does not identify trust state"]),
        ]
        report, inv, calls = run_agent(estate, decisions)
        assert report.status == "completed"
        boundary = inv.boundaries()[0]
        observation = boundary.observations[0]
        assert observation.status == 403
        assert observation.classification == BOUNDARY_AMBIGUOUS
        assert observation.classification_confidence == "low"
        assert observation.alternatives
        assert observation.uncertainty
        assert boundary.identity.verified_stages() == []
        assert boundary.identity.stage() != AUTHORIZATION_VERIFIED
        assert boundary.identity.stage() != AUTHENTICATION_VERIFIED
        model = inv.reconstruct_model(boundary.resource)
        assert model and model["unresolved_questions"]
        nxt = inv.next_investigation(boundary.resource)
        assert nxt["action"] == "gather_information"
        assert nxt["objective"] and nxt["prerequisite"]
        hyps = inv.hypotheses_for(boundary.boundary_id)
        assert hyps
        test = inv.record_test(
            resource=boundary.resource,
            tool="http_request",
            hypothesis_id=hyps[0].hypothesis_id,
            expected_result="an authorization weakness is present",
            observed_result="the denial body does not identify the trust state",
            inconclusive=True,
        )
        assert test["verification_outcome"] == VERIFICATION_INCONCLUSIVE
        assert test["verified"] is False
        sections = inv.report_sections()
        assert sections[0]["result"]["status"] == "inconclusive"
        assert report.findings == []


# ── tool selection, reporting, and SPEC integration ─────────────────────


def test_automatic_access_control_tool_activation_without_operator_tool_names():
    selector = ToolSelector(
        {item["name"]: dict(item) for item in make_catalogue(CATALOGUE_NAMES)},
        capabilities=("vulnerability_scanning", "auth_detection", "api_probing"),
        phase="scan",
    )
    eligibility = selector.build_for_objective(
        "Investigate the access-control boundary and identity lifecycle of the estate configuration service",
        role="Access Control Analyst",
    )
    assert eligibility.basis == "access_control_objective_activation"
    eligible = set(eligibility.eligible_tools)
    # Relevant existing categories are activated automatically: HTTP inspection,
    # TLS/certificate metadata, API docs and workflow/verification support.
    assert {"http_request", "testssl", "api-spec"} <= eligible
    assert eligible & {"web_scanner", "jwt_tool", "httpx", "finding_verifier"}
    added = selector.reconsider(
        {
            "access_control_boundary": [
                "access_control boundary 127.0.0.1 peer identity header peer_not_enrolled"
            ]
        }
    )
    assert added
    after = set(selector.build(objective="updated after discoveries").eligible_tools)
    assert {"http_request", "testssl", "api-spec"} <= after


def test_reporting_sections_merge_and_render_without_claiming_unverified_bypass():
    with running_estate() as estate:
        report, inv, calls = run_agent(
            estate,
            [
                agent_decision(
                    "http_request",
                    target=estate.endpoint("/configuration"),
                    headers={"X-Estate-Peer": "peer-known"},
                ),
                agent_decision(complete=True),
            ],
        )
        snapshot = inv.snapshot()
        sections = inv.report_sections()
        assert sections
        required = {
            "boundary_discovered",
            "security_model",
            "hypotheses_investigated",
            "tests_performed",
            "evidence",
            "adaptive_decisions",
            "result",
            "remaining_questions",
        }
        assert required <= set(sections[0])
        assert sections[0]["result"]["status"] in {
            "inconclusive",
            "rejected",
            "possible_weakness_unverified",
            "vulnerability_verified",
        }
        merged = ReportGenerationService._merge_intelligence(
            {}, {"access_control": snapshot}
        )
        assert "access_control" in merged
        assert merged["access_control"]["boundary_count"] == 1
        built = build_access_control_report(snapshot)
        assert built["boundaries"][0]["boundary_discovered"]["resource"].endswith(
            "/configuration"
        )
        rendered = render_access_control_report(snapshot)
        assert "Access-control boundary" in rendered
        assert "vulnerability_verified" not in rendered
        assert "Hypotheses investigated:" in rendered
        assert "Result:" in rendered
