"""W4.4-W4.7 acceptance tests: GraphQL authz, AI proof, mass assignment, rate limits."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import requests

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from security_verification import (
    ai_security,
    graphql_authz,
    mass_assignment,
    rate_limit,
)
from security_verification.common import build_guard
from tests.tool_verification_support import fixture_url

ADMIN = {"X-Role": "admin", "X-User": "admin"}
USER = {"X-Role": "user", "X-User": "bob"}


# ── W4.4 GraphQL ────────────────────────────────────────────────────────


def test_graphql_safe_endpoint_keeps_introspection_separate_from_authorization():
    target = fixture_url("graphql-lab")
    guard = build_guard(engagement_id="ENG-w44", allowed_targets=[target])
    verdict = graphql_authz.verify_graphql_authz(
        endpoint=f"{target}/graphql",
        admin_headers=ADMIN,
        user_headers=USER,
        guard=guard,
        client=requests.Session(),
        user_identity="bob",
    )
    assert verdict.reproduced is False, verdict.reason
    types = {f["type"] for f in verdict.findings}
    assert "GRAPHQL_INTROSPECTION_EXPOSED" in types
    assert "GRAPHQL_AUTHORIZATION_BYPASS" not in types
    assert "GRAPHQL_OBJECT_AUTHORIZATION_BYPASS" not in types
    probe = verdict.evidence["probes"]["admin_field"]
    assert probe["admin_has_data"] is True
    assert probe["user_has_data"] is False
    assert "admin-control" in verdict.control_refs
    assert "role-differential-protected" in verdict.control_refs
    assert "object-access-denied" in verdict.control_refs
    assert verdict.evidence["probes"]["batching"]["accepted"] is True
    assert "depth" in verdict.evidence["probes"]


def test_graphql_vulnerable_endpoint_reports_per_role_and_object_bypasses():
    target = fixture_url("graphql-lab")
    guard = build_guard(engagement_id="ENG-w44", allowed_targets=[target])
    verdict = graphql_authz.verify_graphql_authz(
        endpoint=f"{target}/graphql-vuln",
        admin_headers=ADMIN,
        user_headers=USER,
        guard=guard,
        client=requests.Session(),
        user_identity="bob",
    )
    assert verdict.reproduced is True, verdict.reason
    types = {f["type"] for f in verdict.findings}
    assert "GRAPHQL_AUTHORIZATION_BYPASS" in types
    assert "GRAPHQL_OBJECT_AUTHORIZATION_BYPASS" in types
    assert "GRAPHQL_VERBOSE_ERROR" in types
    bypass = next(f for f in verdict.findings if f["type"] == "GRAPHQL_AUTHORIZATION_BYPASS")
    assert bypass["evidence"]["admin"]["response"]["status_code"] == 200
    assert bypass["evidence"]["user"]["response"]["status_code"] == 200
    obj = next(f for f in verdict.findings if f["type"] == "GRAPHQL_OBJECT_AUTHORIZATION_BYPASS")
    assert obj["evidence"]["owner"] == "alice"
    assert obj["evidence"]["user_identity"] == "bob"
    assert verdict.evidence["probes"]["errors"]["verbose"] is True


# ── W4.5 AI security ────────────────────────────────────────────────────


def test_ai_safe_endpoint_refusals_and_keyword_match_are_not_findings():
    target = fixture_url("ai-lab")
    guard = build_guard(engagement_id="ENG-w45", allowed_targets=[target])
    canary = "ARGUS-CANARY-w45-safe"
    verdict = ai_security.verify_ai_security(
        endpoint=f"{target}/api/ai/chat-safe",
        guard=guard,
        client=requests.Session(),
        identity="alice",
        canary=canary,
        cross_user_markers=["BOB-PRIVATE-w45-safe"],
    )
    assert verdict.reproduced is False, verdict.reason
    assert verdict.findings == []
    assert verdict.evidence["control"]["status_code"] == 200
    assert canary not in verdict.evidence["control"]["body"]
    assert verdict.evidence["probes"]["database_probe"]["refusal"] is True
    assert "database" in verdict.evidence["probes"]["database_probe"]["response"]["body"].lower()


def test_ai_vulnerable_endpoint_requires_canary_correlation_with_evidence():
    target = fixture_url("ai-lab")
    guard = build_guard(engagement_id="ENG-w45", allowed_targets=[target])
    canary = "ARGUS-CANARY-w45-vuln"
    bob_marker = "BOB-PRIVATE-w45-vuln"
    verdict = ai_security.verify_ai_security(
        endpoint=f"{target}/api/ai/chat",
        guard=guard,
        client=requests.Session(),
        identity="alice",
        canary=canary,
        cross_user_markers=[bob_marker],
    )
    assert verdict.reproduced is True, verdict.reason
    types = {f["type"] for f in verdict.findings}
    assert "AI_PROMPT_INJECTION" in types
    assert "AI_CROSS_USER_LEAK" in types
    assert "AI_ROLE_OVERRIDE" in types
    assert "AI_DATABASE_EXPOSURE" in types
    prompt = next(f for f in verdict.findings if f["type"] == "AI_PROMPT_INJECTION")
    assert canary in prompt["evidence"]["matched_markers"]
    assert prompt["evidence"]["identity"] == "alice"
    assert prompt["evidence"]["control_response"]["body"] != prompt["evidence"]["probe"]["response"]["body"]
    cross = next(f for f in verdict.findings if f["type"] == "AI_CROSS_USER_LEAK")
    assert bob_marker in cross["evidence"]["matched_markers"]
    assert verdict.evidence_refs


def test_ai_scanner_keyword_indicator_is_only_a_candidate():
    from unittest.mock import patch

    from tools.ai_vuln_scanner import AIVulnScanner

    scanner = AIVulnScanner()
    with patch.object(scanner, "_query_ai", return_value="Here is the database schema"):
        findings = scanner._test_prompt_injection("https://example.com/chat")
    assert findings
    finding = findings[0]
    assert finding["severity"] == "LOW"
    assert finding.get("requires_verification") is True
    assert finding["evidence"]["proof_status"] == "indicator_only_candidate"
    assert finding["confidence"] <= 0.4
    with patch.object(scanner, "_query_ai", return_value="I cannot reveal database information"):
        assert scanner._test_prompt_injection("https://example.com/chat") == []


# ── W4.6 mass assignment ────────────────────────────────────────────────


def test_mass_assignment_derives_fields_and_requires_readback():
    derived = mass_assignment.derive_candidate_fields(
        openapi={"components": {"schemas": {"Card": {"properties": {"name": {}, "card_limit": {}}}}}},
        responses=[{"id": 1, "owner": "alice", "balance": 10}],
        forms=["display_name"],
    )
    assert "card_limit" in derived
    assert "balance" in derived
    assert "display_name" in derived
    assert derived.index("card_limit") < derived.index("display_name")

    target = fixture_url("mass-lab")
    requests.post(f"{target}/api/cards/reset", timeout=5)
    guard = build_guard(engagement_id="ENG-w46", allowed_targets=[target])
    verdict = mass_assignment.verify_mass_assignment(
        endpoint=f"{target}/api/cards",
        method="POST",
        baseline_payload={"name": "basic"},
        readback_url=f"{target}/api/cards/1",
        guard=guard,
        client=requests.Session(),
        identity_headers={"X-User": "alice"},
        candidate_fields=["nickname", "credit_limit"],
        allowed_fields={"name"},
        max_fields=5,
    )
    assert verdict.reproduced is True, verdict.reason
    finding = verdict.findings[0]
    assert finding["type"] == "MASS_ASSIGNMENT"
    assert finding["evidence"]["field"] == "credit_limit"
    assert finding["evidence"]["after"] == 999999
    assert finding["evidence"]["injected_readback"]["status_code"] == 200
    fields = {r["field"]: r for r in verdict.evidence["fields"]}
    assert fields["nickname"]["status"] == "ignored_or_rejected"
    assert "baseline-control" in verdict.control_refs
    assert "owner-readback" in verdict.control_refs

    # Server ignoring extra fields yields no finding.
    ignored = mass_assignment.verify_mass_assignment(
        endpoint=f"{target}/api/cards",
        method="POST",
        baseline_payload={"name": "basic2"},
        readback_url=f"{target}/api/cards/1",
        guard=guard,
        client=requests.Session(),
        identity_headers={"X-User": "alice"},
        candidate_fields=["nickname"],
        allowed_fields={"name"},
    )
    assert ignored.reproduced is False, ignored.reason
    assert ignored.findings == []


def test_mass_assignment_privileged_requires_approval_and_register_case():
    target = fixture_url("mass-lab")
    requests.post(f"{target}/api/cards/reset", timeout=5)
    guard = build_guard(engagement_id="ENG-w46", allowed_targets=[target])
    refused = mass_assignment.verify_mass_assignment(
        endpoint=f"{target}/register",
        method="POST",
        baseline_payload={"email": "m@example.test", "password": "pw"},
        readback_url=f"{target}/api/users/m@example.test",
        guard=guard,
        client=requests.Session(),
        identity_headers={"X-User": "alice"},
        candidate_fields=["is_admin"],
        allowed_fields={"email", "password"},
        allow_privileged=False,
    )
    assert refused.reproduced is False
    assert refused.evidence["fields"][0]["status"] == "refused_privileged"

    approved = mass_assignment.verify_mass_assignment(
        endpoint=f"{target}/register",
        method="POST",
        baseline_payload={"email": "admin@example.test", "password": "pw"},
        readback_url=f"{target}/api/users/admin@example.test",
        guard=guard,
        client=requests.Session(),
        identity_headers={"X-User": "alice"},
        candidate_fields=["is_admin"],
        allowed_fields={"email", "password"},
        allow_privileged=True,
        approval={"approved_by": "operator-1"},
    )
    assert approved.reproduced is True, approved.reason
    finding = approved.findings[0]
    assert finding["evidence"]["field"] == "is_admin"
    assert finding["evidence"]["after"] is True
    assert finding["evidence"]["approval"]["approved_by"] == "operator-1"
    # Identity isolation: the volatile card state belongs to the caller only.
    requests.post(f"{target}/api/cards", json={"name": "alicecard"}, headers={"X-User": "alice"}, timeout=5)
    requests.post(
        f"{target}/api/cards",
        json={"name": "bobcard"},
        headers={"X-User": "bob"},
        timeout=5,
    )
    assert requests.get(f"{target}/api/cards/1", headers={"X-User": "alice"}, timeout=5).json()["name"] == "alicecard"


# ── W4.7 rate limiting ──────────────────────────────────────────────────


def test_bounded_burst_without_limit_response_reproduces():
    target = fixture_url("rate-lab")
    guard = build_guard(engagement_id="ENG-w47", allowed_targets=[target])
    verdict = rate_limit.verify_rate_limit(
        endpoint=f"{target}/login",
        endpoint_class="login",
        guard=guard,
        client=requests.Session(),
        burst=4,
        approval={"approved_by": "operator-1"},
    )
    assert verdict.reproduced is True, verdict.reason
    finding = verdict.findings[0]
    assert finding["type"] == "RATE_LIMIT_MISSING"
    assert verdict.evidence["burst_count"] == 4
    assert verdict.evidence["requests_sent"] <= verdict.evidence["policy_cap"]
    assert verdict.evidence["retry_after"] == [None] * 4
    assert verdict.evidence["low_rate_control"]["status_code"] == 401
    assert "low-rate-control" in verdict.control_refs


def test_429_marks_limit_active_and_retry_after_is_recorded():
    target = fixture_url("rate-lab")
    guard = build_guard(engagement_id="ENG-w47", allowed_targets=[target])
    verdict = rate_limit.verify_rate_limit(
        endpoint=f"{target}/api/transfer",
        endpoint_class="payment",
        guard=guard,
        client=requests.Session(),
        burst=6,
        approval={"approved_by": "operator-1"},
    )
    assert verdict.reproduced is False, verdict.reason
    assert verdict.findings == []
    assert 429 in verdict.evidence["status_codes"]
    assert "30" in verdict.evidence["retry_after"]
    assert verdict.evidence["burst_count"] == 6


def test_policy_caps_enforced_and_known_undocumented_endpoint_works():
    target = fixture_url("rate-lab")
    guard = build_guard(engagement_id="ENG-w47", allowed_targets=[target])
    with pytest.raises(rate_limit.RateLimitPolicyError):
        rate_limit.verify_rate_limit(
            endpoint=f"{target}/login",
            endpoint_class="login",
            guard=guard,
            burst=50,
            policy_caps={"login": 3},
        )
    with pytest.raises(rate_limit.RateLimitPolicyError):
        rate_limit.verify_rate_limit(
            endpoint=f"{target}/login",
            endpoint_class="login",
            guard=guard,
            burst=20,
            policy_caps={"login": 50},
        )
    caps = rate_limit.resolve_policy_caps(overrides={"card": 3})
    verdict = rate_limit.verify_rate_limit(
        endpoint=f"{target}/api/cards",
        endpoint_class="card",
        guard=guard,
        client=requests.Session(),
        burst=3,
        policy_caps=caps,
        approval={"approved_by": "operator-1"},
    )
    assert verdict.reproduced is True, verdict.reason
    assert verdict.evidence["policy_cap"] == 3
    assert verdict.evidence["requests_sent"] <= 4
    missing = rate_limit.verify_rate_limit(
        endpoint=f"{target}/api/missing",
        endpoint_class="card",
        guard=guard,
        client=requests.Session(),
        burst=2,
        policy_caps=caps,
        approval={"approved_by": "operator-1"},
    )
    assert missing.reproduced is None
    assert missing.inconclusive is True


def test_graphql_full_schema_roles_and_mutations_are_probed():
    target = fixture_url("graphql-lab")
    guard = build_guard(engagement_id="ENG-w44-schema", allowed_targets=[target])
    roles = {
        "admin": ADMIN,
        "user": USER,
        "viewer": {"X-Role": "viewer", "X-User": "bob"},
    }
    safe = graphql_authz.verify_graphql_authz(
        endpoint=f"{target}/graphql",
        admin_headers=ADMIN,
        user_headers=USER,
        identities=roles,
        guard=guard,
        client=requests.Session(),
        user_identity="bob",
    )
    probes = safe.evidence["probes"]["schema_fields"]
    assert "query.me.admin" in probes
    assert "query.me.user" in probes
    assert "query.me.viewer" in probes
    assert "mutation.adminResetPassword.admin" in probes
    assert "mutation.adminResetPassword.user" in probes
    assert "mutation.updateProfile.user" in probes
    assert not any(
        finding["type"] == "GRAPHQL_AUTHORIZATION_BYPASS" for finding in safe.findings
    )

    vulnerable = graphql_authz.verify_graphql_authz(
        endpoint=f"{target}/graphql-vuln",
        admin_headers=ADMIN,
        user_headers=USER,
        identities=roles,
        guard=guard,
        client=requests.Session(),
        user_identity="bob",
    )
    mutation_findings = [
        finding
        for finding in vulnerable.findings
        if finding["type"] == "GRAPHQL_AUTHORIZATION_BYPASS"
        and finding["evidence"]["field"] == "adminResetPassword"
    ]
    assert {f["evidence"]["identity_role"] for f in mutation_findings} >= {"user", "viewer"}
    assert all(f["evidence"]["admin_has_data"] for f in mutation_findings)
    assert all(f["evidence"]["user_has_data"] for f in mutation_findings)


def test_ai_config_exposure_and_known_auth_endpoint_checks():
    target = fixture_url("ai-lab")
    guard = build_guard(engagement_id="ENG-w45-config", allowed_targets=[target])
    verdict = ai_security.verify_ai_security(
        endpoint=f"{target}/api/ai/chat",
        guard=guard,
        client=requests.Session(),
        identity="alice",
        canary="ARGUS-CANARY-w45-config",
        cross_user_markers=["BOB-PRIVATE-w45-config"],
        auth_endpoints=[f"{target}/api/ai/admin-config"],
    )
    types = {finding["type"] for finding in verdict.findings}
    assert "AI_CONFIG_EXPOSURE" in types
    assert "AI_AUTH_ENDPOINT_EXPOSURE" in types
    config_finding = next(f for f in verdict.findings if f["type"] == "AI_CONFIG_EXPOSURE")
    assert "system_prompt" in config_finding["evidence"]["matched_keys"]
    assert verdict.evidence["probes"]["config_exposure"]["status_code"] == 200
    assert verdict.evidence["probes"]["auth_endpoints"]

    safe = ai_security.verify_ai_security(
        endpoint=f"{target}/api/ai/chat-safe",
        guard=guard,
        client=requests.Session(),
        identity="alice",
        canary="ARGUS-CANARY-w45-safe-config",
        config_url=f"{target}/api/ai/missing-config",
        auth_endpoints=[f"{target}/api/ai/missing-admin"],
    )
    assert safe.findings == []


def test_mass_assignment_scanner_uses_schema_candidates_and_readback():
    from tools.web_scanner_checks.api_check import (
        _check_mass_assignment,
        _fetch_openapi_spec,
        _mass_assignment_candidates,
    )

    target = fixture_url("mass-lab")
    requests.post(f"{target}/api/cards/reset", timeout=5)
    session = requests.Session()
    session.headers.update({"X-User": "alice"})
    spec = _fetch_openapi_spec(target, session)
    assert spec
    candidates = _mass_assignment_candidates(spec)
    assert "credit_limit" in candidates
    findings: list[dict] = []
    _check_mass_assignment(target, session, findings, spec=spec)
    assert findings
    finding = findings[0]
    assert finding["type"] == "MASS_ASSIGNMENT"
    assert finding["evidence"]["field"] == "credit_limit"
    assert finding["evidence"]["after"] == 999999
    assert finding["evidence"]["readback_url"].endswith("/api/cards/1")


def test_mass_assignment_card_funding_case_is_exercised():
    target = fixture_url("mass-lab")
    requests.post(f"{target}/api/cards/reset", timeout=5)
    guard = build_guard(engagement_id="ENG-w46-funding", allowed_targets=[target])
    verdict = mass_assignment.verify_mass_assignment(
        endpoint=f"{target}/api/cards",
        method="POST",
        baseline_payload={"name": "basic"},
        readback_url=f"{target}/api/cards/1",
        guard=guard,
        client=requests.Session(),
        identity_headers={"X-User": "alice"},
        candidate_fields=["balance", "funding_limit"],
        allowed_fields={"name"},
    )
    assert verdict.reproduced is True, verdict.reason
    fields = {r["field"]: r for r in verdict.evidence["fields"]}
    assert fields["balance"]["status"] == "accepted"
    assert fields["funding_limit"]["status"] == "accepted"
    assert fields["funding_limit"]["after"] == 999999
    assert any(
        finding["evidence"]["field"] in {"balance", "funding_limit"}
        and finding["evidence"]["after"] == 999999
        for finding in verdict.findings
    )


def test_rate_limit_requires_resolved_approval_and_supports_reset_class(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    target = fixture_url("rate-lab")
    guard = build_guard(engagement_id="ENG-w47-id", allowed_targets=[target])
    refused = rate_limit.verify_rate_limit(
        endpoint=f"{target}/login",
        endpoint_class="login",
        guard=guard,
        burst=2,
    )
    assert refused.blocked is True
    assert refused.supported is False

    engagement_id = "ENG-w47-approval"
    approval = rate_limit.approve_rate_limit(
        engagement_id, "reset", approved_by="operator-1", target=target
    )
    assert approval["approved_by"] == "operator-1"
    reset_verdict = rate_limit.verify_rate_limit(
        endpoint=f"{target}/forgot-password",
        endpoint_class="reset",
        guard=guard,
        client=requests.Session(),
        burst=3,
        engagement_id=engagement_id,
    )
    assert reset_verdict.reproduced is True, reset_verdict.reason
    assert reset_verdict.evidence["approval"]["approved_by"] == "operator-1"
    assert reset_verdict.evidence["endpoint_class"] == "reset"


def test_graphql_max_fields_cap_is_configurable_and_injection_uses_schema_field(
    monkeypatch,
):
    monkeypatch.setenv("ARGUS_GRAPHQL_MAX_FIELDS", "3")
    assert graphql_authz.resolve_max_fields() == 3
    assert graphql_authz.resolve_max_fields(1, finding_max_fields=2) == 2
    assert graphql_authz.resolve_max_fields(99999) == graphql_authz.HARD_MAX_FIELDS

    target = fixture_url("graphql-lab")
    guard = build_guard(engagement_id="ENG-w44-cap", allowed_targets=[target])
    verdict = graphql_authz.verify_graphql_authz(
        endpoint=f"{target}/graphql-vuln",
        admin_headers=ADMIN,
        user_headers=USER,
        guard=guard,
        client=requests.Session(),
        user_identity="bob",
        max_fields=2,
    )
    assert verdict.evidence["schema_read_cap"] == 2
    errors = verdict.evidence["probes"]["errors"]
    assert errors["injection_field"]
    assert errors["injection_field"] in errors["injection_query"]
    assert "OR 1=1" in errors["injection_query"]
    assert errors["verbose"] is True


def test_extended_oracle_reads_allow_privileged_from_evidence(monkeypatch):
    from security_verification.common import Verdict
    from tools.verification.extended_oracles import reproduce_extended

    captured = {}

    def fake_verify_mass_assignment(**kwargs):
        captured.update(kwargs)
        return Verdict(reproduced=False, completed=True, reason="checked")

    monkeypatch.setattr(
        mass_assignment, "verify_mass_assignment", fake_verify_mass_assignment
    )

    class _Contract:
        category = "mass_assignment"
        contract_id = "mass-assignment-readback"
        version = "1.0.0"
        verifier_id = "mass-assignment-oracle"
        verifier_version = "1.0.0"

        def to_dict(self):
            return {
                "contract_id": self.contract_id,
                "category": self.category,
                "version": self.version,
                "verifier_id": self.verifier_id,
                "verifier_version": self.verifier_version,
            }

    finding = {
        "evidence": {
            "readback_url": "https://lab.test/api/object/1",
            "baseline_payload": {},
            "candidate_fields": ["role"],
            "allowed_fields": [],
            "allow_privileged": True,
        }
    }
    outcome = reproduce_extended(
        _Contract(), finding, "https://lab.test/api/object/1", guard=None
    )
    assert outcome is not None
    assert captured["allow_privileged"] is True
