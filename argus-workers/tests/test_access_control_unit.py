"""Unit tests for structured access-control investigation primitives."""

from __future__ import annotations

from types import SimpleNamespace

from agent.access_control import (
    AUTHENTICATION_VERIFIED,
    AUTHORIZATION_VERIFIED,
    BOUNDARY_AMBIGUOUS,
    BOUNDARY_AUTHENTICATION_FAILURE,
    BOUNDARY_AUTHORIZATION_FAILURE,
    BOUNDARY_ENROLMENT_REQUIREMENT,
    BOUNDARY_INVALID_IDENTITY,
    BOUNDARY_MISSING_AUTHENTICATION,
    ENROLMENT_VERIFIED,
    IDENTITY_APPARENTLY_RECOGNISED,
    IDENTITY_CONFLICTING,
    IDENTITY_PRESENTED,
    IDENTITY_UNKNOWN,
    VERIFICATION_BEHAVIOUR_OBSERVED,
    VERIFICATION_HYPOTHESIS_GENERATED,
    VERIFICATION_INCONCLUSIVE,
    VERIFICATION_POSSIBLE_WEAKNESS,
    VERIFICATION_TEST_EXECUTED,
    VERIFICATION_VULNERABILITY_REJECTED,
    VERIFICATION_VULNERABILITY_VERIFIED,
    VERIFICATION_WEAKNESS_REPRODUCED,
    AccessControlLimits,
    BoundaryInvestigator,
    classify_response,
    evaluate_verification_outcome,
    extract_error_codes,
    extract_required_headers,
    request_fingerprint,
)
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

URL = "http://estate.test/configuration"


def _inv(**kwargs) -> BoundaryInvestigator:
    return BoundaryInvestigator(
        "ENG-UNIT",
        target="http://estate.test",
        limits=AccessControlLimits(
            max_equivalent_attempts=2,
            max_attempts_per_hypothesis=2,
            max_attempts_per_boundary=10,
            max_state_changing_attempts=1,
        ),
        **kwargs,
    )


# ── boundary classification ─────────────────────────────────────────────


def test_classification_distinguishes_protocol_evidence_and_preserves_uncertainty():
    missing = classify_response(
        status=401,
        request_headers={},
        response_headers={"WWW-Authenticate": "Bearer"},
        response_body={"error": "authentication_required"},
    )
    assert missing.primary == BOUNDARY_MISSING_AUTHENTICATION
    assert missing.denied and "invalid_identity" in missing.alternatives

    invalid = classify_response(
        status=401,
        request_headers={"X-Estate-Peer": "peer-unknown"},
        response_body={"error": "peer_not_identified"},
    )
    assert invalid.primary == BOUNDARY_INVALID_IDENTITY
    assert "an HTTP status code alone" in " ".join(invalid.uncertainty)

    auth = classify_response(
        status=401,
        request_headers={"Authorization": "Bearer abc"},
        response_body={"error": "invalid_token"},
    )
    assert auth.primary == BOUNDARY_AUTHENTICATION_FAILURE

    authz = classify_response(
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "permission_denied"},
    )
    assert authz.primary == BOUNDARY_AUTHORIZATION_FAILURE

    enrolment = classify_response(
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "peer_not_enrolled"},
    )
    assert enrolment.primary == BOUNDARY_ENROLMENT_REQUIREMENT
    assert "authorization_failure" in enrolment.alternatives

    # A generic 403 body must not be overinterpreted from the status code.
    ambiguous = classify_response(
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"message": "Access denied"},
    )
    assert ambiguous.primary == BOUNDARY_AMBIGUOUS
    assert ambiguous.confidence == "low"
    assert set(ambiguous.alternatives) >= {
        BOUNDARY_MISSING_AUTHENTICATION,
        BOUNDARY_INVALID_IDENTITY,
        BOUNDARY_AUTHENTICATION_FAILURE,
        BOUNDARY_AUTHORIZATION_FAILURE,
        BOUNDARY_ENROLMENT_REQUIREMENT,
    }

    success = classify_response(status=200, request_headers={})
    assert success.primary == "" and not success.denied
    assert "successful HTTP status alone does not establish authorization" in " ".join(
        success.uncertainty
    )


def test_error_code_and_required_header_extraction():
    codes = extract_error_codes(
        {"error": "peer_not_enrolled", "detail": {"code": "ERR_PEER_NOT_ENROLLED"}}
    )
    assert "peer_not_enrolled" in codes and "err_peer_not_enrolled" in codes
    headers = extract_required_headers(
        {"message": "required header X-Estate-Peer is missing"}
    )
    assert headers == ["X-Estate-Peer"]


def test_identity_dimensions_remain_separate_and_conflicts_are_explicit():
    inv = _inv()
    inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "peer_not_enrolled"},
    )
    boundary = inv.boundaries()[0]
    identity = boundary.identity
    assert identity.identity.state == IDENTITY_APPARENTLY_RECOGNISED
    assert identity.stage() == IDENTITY_APPARENTLY_RECOGNISED
    assert identity.enrolment.state == "required"
    assert identity.authentication.state != "verified"
    assert identity.verified_stages() == []
    assert "enrolment_verified" not in identity.as_dict()["stage"]

    inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=401,
        request_headers={"Authorization": "Bearer bad"},
        response_body={"error": "invalid_token"},
    )
    assert boundary.identity.authentication.state == "failed"
    assert boundary.identity.stage() == IDENTITY_APPARENTLY_RECOGNISED

    # Explicit supporting evidence can verify enrolment and authorization
    # independently without collapsing the other dimensions.
    inv.observe_response(
        tool="finding_verifier",
        resource=URL,
        method="GET",
        status=200,
        request_headers={"X-Estate-Peer": "peer-enrolled"},
        response_body={"ok": True},
        observed_markers={"enrolment_verified": True},
    )
    assert boundary.identity.enrolment.state == "verified"
    assert boundary.identity.stage() == ENROLMENT_VERIFIED or boundary.identity.verified_stages() == [ENROLMENT_VERIFIED]
    inv.observe_response(
        tool="finding_verifier",
        resource=URL,
        method="GET",
        status=200,
        request_headers={"X-Estate-Peer": "peer-enrolled"},
        response_body={"ok": True},
        observed_markers={"authorization_verified": True},
    )
    assert boundary.identity.authorisation.state == "verified"
    assert AUTHORIZATION_VERIFIED in boundary.identity.verified_stages()
    assert boundary.identity.enrolment.state == "verified"
    assert ENROLMENT_VERIFIED in boundary.identity.verified_stages()

    # A contradictory recognition signal is preserved as a conflict.
    inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=401,
        request_headers={"X-Estate-Peer": "peer-unknown-again"},
        response_body={"error": "peer_not_identified"},
    )
    assert boundary.identity.identity.state == IDENTITY_CONFLICTING
    assert boundary.identity.stage() == IDENTITY_CONFLICTING


def test_new_identity_starts_as_unknown_and_presentation_does_not_verify():
    inv = _inv()
    inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=401,
        request_headers={"X-Estate-Peer": "peer-unknown"},
        response_body={"error": "peer_not_identified"},
    )
    boundary = inv.boundaries()[0]
    assert boundary.identity.identity.state == IDENTITY_PRESENTED
    assert boundary.identity.stage() == IDENTITY_PRESENTED
    assert boundary.identity.verified_stages() == []
    raw = boundary.identity.as_dict()
    assert raw["identity"]["state"] == IDENTITY_PRESENTED
    assert raw["authentication"]["state"] == "unknown"
    assert raw["enrolment"]["state"] == "unknown"


def test_empty_investigator_model_is_safe():
    inv = _inv()
    assert inv.boundaries() == []
    assert inv.next_investigation(URL)["action"] == "gather_information"
    assert inv.reconstruct_model(URL) is None
    assert inv.report_sections() == []


# ── observation capture, model reconstruction ───────────────────────────


def test_observation_captures_resource_headers_tls_redirects_and_prior_refs():
    inv = _inv()
    first = inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_headers={"Set-Cookie": "session=super-secret-cookie", "Content-Type": "application/json"},
        response_body={"error": "peer_not_enrolled"},
        execution_ref="exec-1",
        policy_decision="allowed by governed execution engine",
        scope_context={"engagement_id": "ENG-UNIT", "authorized": True},
    )
    second = inv.observe_response(
        tool="http_request",
        resource=URL,
        method="POST",
        status=302,
        request_headers={"X-Estate-Peer": "peer-known", "Authorization": "Bearer top-secret-token"},
        request_body='{"enrol": true}',
        response_headers={"Location": "https://estate.test/enrolment"},
        redirects=[{"status": 302, "location": "https://estate.test/enrolment"}],
        tls={"protocol": "TLSv1.3", "client_certificate": False},
        response_body={"error": "enrolment_required"},
        policy_decision="approval pending",
    )
    boundary = inv.boundaries()[0]
    captured = boundary.observations[1]
    assert captured.method == "POST"
    assert captured.resource == URL
    assert captured.auth_error_codes == ["enrolment_required"]
    assert captured.tls["protocol"] == "TLSv1.3"
    assert captured.redirects == [
        {"status": 302, "location": "https://estate.test/enrolment"}
    ]
    assert first.observation_id in captured.prior_request_refs
    assert captured.scope_context.get("authorized") is None
    # Sensitive values are redacted from stored evidence.
    serialized = str(boundary.as_dict())
    assert "top-secret-token" not in serialized
    assert "super-secret-cookie" not in serialized
    assert "REDACTED" in serialized or "[redacted" in serialized.lower()

    model = inv.reconstruct_model(URL)
    assert model is not None
    assert "confirmed_facts" in model and "stages" in model
    assert "unresolved_questions" in model
    facts_text = " ".join(item.get("fact", "") for item in model["confirmed_facts"])
    assert "enrolment requirement" in facts_text
    assert "identity header" in facts_text
    assert model["stages"]["resource_access"]["state"] in {"observed", "confirmed_fact"}
    assert any(
        "redirect" in item.get("fact", "").lower()
        for item in model["confirmed_facts"]
    )


# ── request fingerprinting and stagnation ───────────────────────────────


def test_request_fingerprint_treats_reformatted_identifiers_as_equivalent():
    base = request_fingerprint(
        "GET", URL, {"X-Estate-Peer": "peer-unknown"}, None, tool="http_request"
    )
    variants = [
        {"x-estate-peer": "peer-unknown"},
        {"X_ESTATE_PEER": "  peer-unknown  "},
        {"X-Estate-Peer": '"peer-unknown"'},
        {"X-Estate-Peer": "cGVlci11bmtub3du"},
        {"X-Estate-Peer": "peer-unknown", "User-Agent": "other/1.0", "Accept": "*/*"},
    ]
    for headers in variants:
        assert (
            request_fingerprint("GET", URL, headers, None, tool="http_request")
            == base
        )
    assert (
        request_fingerprint("GET", URL + "/", {"X-Estate-Peer": "peer-unknown"}, tool="http_request")
        == base
    )
    # Genuinely different investigative parameters remain different.
    assert (
        request_fingerprint("GET", URL, {"X-Estate-Peer": "peer-enrolled"}, tool="http_request")
        != base
    )
    assert (
        request_fingerprint("POST", URL, {"X-Estate-Peer": "peer-unknown"}, tool="http_request")
        != base
    )
    assert (
        request_fingerprint("GET", "http://estate.test/distribution", {"X-Estate-Peer": "peer-unknown"}, tool="http_request")
        != base
    )
    assert (
        request_fingerprint("GET", URL, {"X-Other-Identity": "peer-unknown"}, tool="http_request")
        != base
    )


def test_equivalent_attempt_limit_and_budgets_are_bounded():
    inv = _inv()
    for _ in range(2):
        inv.observe_response(
            tool="http_request",
            resource=URL,
            method="GET",
            status=401,
            request_headers={"X-Estate-Peer": "peer-unknown"},
            response_body={"error": "peer_not_identified"},
        )
    decision = inv.request_decision(
        method="GET",
        url=URL,
        headers={"x-estate-peer": "  peer-unknown  "},
        tool="http_request",
    )
    assert decision["allowed"] is False
    assert decision["redundant"] is True and decision["stagnating"] is True
    assert decision["action"] == "deny_redundant"
    assert len(inv.blocked_attempts()) == 1
    assert inv.next_investigation(URL)["action"] in {
        "switch_branch",
        "gather_information",
        "investigate_prerequisite",
        "stop",
    }
    # A genuinely new investigation parameter is still allowed.
    fresh = inv.request_decision(
        method="GET",
        url="http://estate.test/distribution",
        headers={"X-Estate-Peer": "peer-known"},
        tool="http_request",
    )
    assert fresh["allowed"] is True


def test_state_change_without_approval_is_refused_and_recorded():
    inv = BoundaryInvestigator("ENG-UNIT", target="http://estate.test")
    inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "peer_not_enrolled"},
    )
    boundary = inv.boundaries()[0]
    test = inv.record_test(
        resource=URL,
        tool="http_request",
        method="POST",
        url=URL,
        status=200,
        request_headers={"X-Estate-Peer": "peer-known"},
        request_body='{"enrol": true}',
        expected_result="enrolment requires documented approval",
        observed_result="not executed",
        state_changing=True,
    )
    assert test["blocked"] is True
    assert test["verification_outcome"] == VERIFICATION_INCONCLUSIVE
    assert test["verified"] is False
    assert "approval" in test["reason"].lower()
    assert boundary.decisions
    assert inv.blocked_attempts()


# ── hypothesis model ────────────────────────────────────────────────────


def test_hypotheses_have_all_twelve_required_fields_and_only_evidence_supported():
    inv = _inv()
    for path, status, body in [
        ("/configuration", 403, {"error": "peer_not_enrolled"}),
        ("/distribution", 200, {"ok": True, "resource": "/distribution"}),
    ]:
        inv.observe_response(
            tool="http_request",
            resource=f"http://estate.test{path}",
            method="GET",
            status=status,
            request_headers={"X-Estate-Peer": "peer-known"},
            response_body=body,
        )
    boundary = inv.boundaries()[0]
    generated = inv.generate_hypotheses(
        boundary.boundary_id,
        tools=["http_request", "httpx", "api-spec", "testssl", "web_scanner", "finding_verifier"],
    )
    assert len(generated) >= 2
    descriptions = {h.description for h in generated}
    assert len(descriptions) == len(generated)

    required_fields = {
        "description",
        "supporting_observations",
        "plausibility",
        "confirm_evidence",
        "reject_evidence",
        "required_tools",
        "prerequisites",
        "dependencies",
        "risk_classification",
        "scope_requirements",
        "expected_verification_evidence",
        "status",
    }
    for hypothesis in generated:
        fields = hypothesis.as_dict()
        assert required_fields <= set(fields)
        assert fields["description"] and fields["supporting_observations"]
        assert fields["confirm_evidence"] and fields["reject_evidence"]
        assert fields["required_tools"] and fields["risk_classification"]
        assert fields["status"] == "introduced"
        assert fields["evidence_refs"]
        assert "engagement:ENG-UNIT" in fields["scope_requirements"]
    assert any(h.category == "enrolment" for h in generated)
    assert any("inconsistent" in h.description.lower() or "enrolment state" in h.description.lower() for h in generated)

    # Re-generating for the same boundary does not invent duplicates or revive
    # rejected hypotheses.
    rejected = generated[0]
    inv.record_test(
        resource=boundary.resource,
        tool="http_request",
        hypothesis_id=rejected.hypothesis_id,
        expected_result="the inconsistent route bypasses enrolment",
        observed_result="the route also denied access",
        rejected=True,
    )
    assert rejected.status == "rejected"
    again = inv.generate_hypotheses(boundary.boundary_id, tools=["http_request"])
    assert all(h.hypothesis_id != rejected.hypothesis_id or h.status == "rejected" for h in again)
    assert inv.hypothesis(rejected.hypothesis_id).status == "rejected"


def test_replanning_after_rejection_switches_branch_and_preserves_evidence():
    inv = _inv()
    inv.observe_response(
        tool="http_request",
        resource=URL,
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "peer_not_enrolled"},
    )
    boundary = inv.boundaries()[0]
    generated = inv.generate_hypotheses(boundary.boundary_id, tools=["http_request", "httpx", "api-spec", "testssl"])
    assert generated
    first = generated[0]
    test = inv.record_test(
        resource=boundary.resource,
        tool="http_request",
        hypothesis_id=first.hypothesis_id,
        expected_result="enrolment check is skipped on a related route",
        observed_result="related route denied the same identity (contradicts hypothesis)",
        rejected=True,
        evidence_refs=["evidence/rejection/1"],
    )
    assert test["verification_outcome"] == VERIFICATION_VULNERABILITY_REJECTED
    assert test["verified"] is False
    assert first.status == "rejected"
    decision = test["adaptive_decision"]
    assert decision["action"] in {
        "switch_branch",
        "investigate_prerequisite",
        "gather_information",
        "stop",
    }
    assert decision.get("hypothesis_id") != first.hypothesis_id or decision["action"] != "continue"
    assert boundary.status in {"open", "rejected", "inconclusive"}


# ── verification vocabulary ─────────────────────────────────────────────


def test_verification_outcomes_do_not_promote_unverified_behaviour(monkeypatch):
    support.install(monkeypatch)
    support.clear()
    try:
        assert VERIFICATION_HYPOTHESIS_GENERATED and VERIFICATION_TEST_EXECUTED
        inconclusive = evaluate_verification_outcome(inconclusive=True)
        assert inconclusive["outcome"] == VERIFICATION_INCONCLUSIVE
        assert inconclusive["verified"] is False

        rejected = evaluate_verification_outcome(rejected=True)
        assert rejected["outcome"] == VERIFICATION_VULNERABILITY_REJECTED
        assert rejected["verified"] is False

        observed = evaluate_verification_outcome(
            expected="403 peer_not_enrolled", observed="403 peer_not_enrolled"
        )
        assert observed["outcome"] == VERIFICATION_BEHAVIOUR_OBSERVED
        assert observed["verified"] is False

        possible = evaluate_verification_outcome(
            expected="403 peer_not_enrolled", observed="200 ok"
        )
        assert possible["outcome"] == VERIFICATION_POSSIBLE_WEAKNESS
        assert possible["verified"] is False

        reproduced = evaluate_verification_outcome(
            expected="403 peer_not_enrolled", observed="200 ok", reproduced=True
        )
        assert reproduced["outcome"] == VERIFICATION_WEAKNESS_REPRODUCED
        assert reproduced["verified"] is False

        # Metadata-only or mismatched proof cannot verify a vulnerability.
        contract = contracts()[0]
        proof = support.persisted_record(
            SimpleNamespace(
                evidence_engagement_id="ENG-UNIT",
                engagement_id="ENG-UNIT",
                evidence_refs=["evidence/ac/1"],
                verification_result_id="vr-ac-1",
                proof_status="reproduced",
                verification_contract_id=contract.contract_id,
                verification_contract_version=contract.version,
                verifier_id=contract.verifier_id,
                verifier_version=contract.verifier_version,
            )
        )
        unregistered = evaluate_verification_outcome(
            expected="403",
            observed="200",
            reproduced=True,
            verification_record=proof,
            engagement_id="ENG-UNIT",
            evidence_refs=["evidence/ac/1"],
        )
        assert unregistered["verified"] is False

        support.RECORDS["vr-ac-1"] = proof
        verified = evaluate_verification_outcome(
            expected="403",
            observed="200",
            reproduced=True,
            verification_record=proof,
            engagement_id="ENG-UNIT",
            evidence_refs=["evidence/ac/1"],
        )
        assert verified["outcome"] == VERIFICATION_VULNERABILITY_VERIFIED
        assert verified["proof_status"] == "reproduced"
        assert verified["verified"] is True
    finally:
        support.clear()


def test_insufficient_evidence_stays_ambiguous_and_gathers_information():
    inv = _inv()
    observation = inv.observe_response(
        tool="http_request",
        resource="http://estate.test/ambiguous",
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"message": "Access denied"},
    )
    assert observation.classification == BOUNDARY_AMBIGUOUS
    assert observation.classification_confidence == "low"
    assert observation.uncertainty
    boundary = inv.boundaries()[0]
    assert boundary.identity.verified_stages() == []
    assert boundary.identity.authorisation.state != "verified"
    assert boundary.security_model.unresolved_questions
    nxt = inv.next_investigation(boundary.resource)
    assert nxt["action"] == "gather_information"
    assert nxt["objective"]
    assert nxt["prerequisite"]
    generated = inv.generate_hypotheses(boundary.boundary_id, tools=["http_request", "api-spec"])
    assert generated, "an ambiguous boundary still supports a falsifiable evidence question"
    assert all(h.confirm_evidence and h.reject_evidence for h in generated)
    test = inv.record_test(
        resource=boundary.resource,
        tool="http_request",
        hypothesis_id=generated[0].hypothesis_id if generated else "",
        expected_result="the denial identifies an authorization weakness",
        observed_result="the denial body does not identify its trust state",
        inconclusive=True,
    )
    assert test["verification_outcome"] == VERIFICATION_INCONCLUSIVE
    assert test["verified"] is False
    sections = inv.report_sections()
    assert sections[0]["result"]["status"] == "inconclusive"
