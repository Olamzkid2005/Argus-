"""W2 acceptance tests: governed provisioning, object map, unified BOLA/BOPLA."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import requests

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from agent import auth_env
from agent.auth_sessions import clear_engagement_sessions, get_engagement_sessions
from security_verification.bola import verify_bola, verify_bopla, wrong_password_control
from security_verification.common import build_guard, record_verification
from security_verification.object_map import (
    discover_object_map,
    load_object_map,
    object_map_path,
)
from security_verification.provisioning import (
    approve_privileged_creation,
    cleanup_engagement_accounts,
    enable_provisioning,
    load_provisioning_record,
    provision_two_accounts,
)
from tests.tool_verification_support import fixture_url
from tools.scope_validator import clear_process_scope


@pytest.fixture(autouse=True)
def _isolated_w2(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_VERIFICATION_TEST_ENV", "1")
    auth_env.clear()
    clear_engagement_sessions()
    clear_process_scope()
    yield
    auth_env.clear()
    clear_engagement_sessions()
    clear_process_scope()


def _fixture_session_headers(target: str, email: str, password: str) -> dict[str, str]:
    session = requests.Session()
    page = session.get(f"{target}/login", timeout=8)
    match = re.search(r'name="_token" type="hidden" value="([^"]+)"', page.text)
    token = match.group(1) if match else ""
    resp = session.post(
        f"{target}/login",
        data={"_token": token, "email": email, "password": password},
        timeout=8,
    )
    assert resp.status_code < 400
    me = session.get(f"{target}/api/me", timeout=8)
    assert me.status_code == 200
    cookie = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
    return {"Cookie": cookie}


# ── W2.1 provisioning ───────────────────────────────────────────────────


def test_provisioning_is_off_by_default():
    target = fixture_url("w2-lab")
    result = provision_two_accounts(target, "ENG-w2-default")
    assert result["status"] == "disabled"
    assert result["accounts"] == []
    assert load_provisioning_record("ENG-w2-default") == {}


def test_enabled_provisioning_creates_two_distinct_sessions_and_retention():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-enabled"
    enable_provisioning(engagement_id, retention_days=3)
    result = provision_two_accounts(target, engagement_id)
    assert result["status"] == "provisioned", result
    assert len(result["accounts"]) == 2
    assert result["distinct_identities"] is True
    emails = {a["identity"] for a in result["accounts"]}
    assert len(emails) == 2
    assert all(a["authenticated"] and a["created"] for a in result["accounts"])
    session_refs = {a["session_ref"] for a in result["accounts"]}
    assert len(session_refs) == 2
    assert result["credentials_redacted"] is True
    assert "password" not in json.dumps(result)
    stored = get_engagement_sessions(engagement_id)
    assert sorted(stored.identities(engagement_id)) == sorted(emails)
    assert result["retention"]["days"] == 3
    record = load_provisioning_record(engagement_id)
    assert record["retention_expires_at"]
    # Cleanup is recorded and sessions are released.
    event = cleanup_engagement_accounts(engagement_id)
    assert event["sessions_released"] >= 2
    assert event["credentials_removed"] is True
    assert load_provisioning_record(engagement_id)["cleanup_events"]


def test_privileged_creation_requires_approval_and_strict_signup_creates_no_role_claim():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-priv"
    enable_provisioning(engagement_id)
    refused = provision_two_accounts(target, engagement_id, requested_role="admin")
    assert refused["status"] == "refused_privileged"
    assert refused["accounts"] == []

    approval = approve_privileged_creation(engagement_id, approved_by="operator-1", reason="lab")
    assert approval["approved_by"] == "operator-1"
    result = provision_two_accounts(target, engagement_id, requested_role="admin")
    assert result["status"] == "provisioned", result
    assert all(account["role_claim"] is None for account in result["accounts"])
    record = load_provisioning_record(engagement_id)
    assert record["approvals"][0]["approved_by"] == "operator-1"


def test_missing_signup_is_detected_before_creating_accounts():
    target = fixture_url("trust-chain")
    engagement_id = "ENG-w2-nosignup"
    enable_provisioning(engagement_id)
    result = provision_two_accounts(target, engagement_id)
    assert result["status"] == "signup_unavailable"
    assert result["accounts"] == []


# ── W2.2 object map ─────────────────────────────────────────────────────


def _build_map(target: str, engagement_id: str, **kwargs):
    identities = {
        "owner": _fixture_session_headers(target, "bob@test.com", "bob-pw-123"),
        "accessor": _fixture_session_headers(target, "alice@test.com", "alice-pw-123"),
    }
    guard = build_guard(engagement_id=engagement_id, allowed_targets=[target])
    object_map = discover_object_map(
        engagement_id,
        target,
        identities,
        guard=guard,
        client=requests.Session(),
        **kwargs,
    )
    return identities, guard, object_map


def test_object_map_persists_owners_and_discovers_openapi_routes_bounded():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-map"
    identities, _, object_map = _build_map(target, engagement_id, max_requests=40)
    assert object_map.request_count <= 40
    assert "openapi:/openapi.json" in object_map.sources
    endpoints = {o.endpoint for o in object_map.objects}
    assert f"{target}/api/data/1" in endpoints
    assert f"{target}/api/widgets/9" in endpoints
    owned = next(o for o in object_map.objects if o.endpoint.endswith("/api/data/1"))
    assert owned.owner == "bob"
    assert owned.method == "GET"
    assert owned.object_type
    assert owned.object_id == "1"
    assert owned.owner_response["status_code"] == 200
    assert owned.other_identity_access["role"] == "accessor"
    assert owned.other_identity_access["received_owner_data"] is True
    protected = next(o for o in object_map.objects if o.endpoint.endswith("/api/data/3"))
    assert protected.other_identity_access["received_owner_data"] is False

    path = object_map_path(engagement_id)
    assert path.is_file()
    loaded = load_object_map(engagement_id)
    assert loaded is not None
    assert loaded.to_dict() == object_map.to_dict()
    # Bound is enforced with truncation recorded.
    _, _, bounded = _build_map(target, "ENG-w2-bounded", max_requests=3)
    assert bounded.request_count <= 3
    assert bounded.truncated is True


def test_object_map_has_typescript_consumer_for_the_same_schema():
    ts = (
        WORKERS.parent
        / "Argus-Tui/packages/opencode/src/argus/security/object-map.ts"
    )
    assert ts.is_file()
    source = ts.read_text(encoding="utf-8")
    assert "schema_version" in source
    assert "owner_response" in source
    assert "other_identity_access" in source


# ── W2.3 unified BOLA/BOPLA ─────────────────────────────────────────────


def test_unified_bola_reports_owner_and_accessor_responses_for_unauthorized_objects():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-bola"
    identities, guard, object_map = _build_map(target, engagement_id, max_requests=40)
    control = wrong_password_control(
        guard=guard,
        login_url=f"{target}/login",
        email="bob@test.com",
        protected_url=f"{target}/api/me",
    )
    assert control["rejected"] is True
    verdict = verify_bola(
        object_map, identities=identities, guard=guard, login_control=control
    )
    assert verdict.reproduced is True
    endpoints = {f["endpoint"] for f in verdict.findings}
    assert f"{target}/api/data/1" in endpoints
    assert f"{target}/api/widgets/9" in endpoints
    assert f"{target}/api/data/3" not in endpoints  # protected
    assert f"{target}/api/data/4" not in endpoints  # unrelated public 200
    first = next(f for f in verdict.findings if f["endpoint"].endswith("/api/data/1"))
    assert first["evidence"]["owner_response"]["status_code"] == 200
    assert first["evidence"]["accessor_response"]["status_code"] == 200
    assert "anonymous" in first["evidence"]["controls"]
    assert "resource-owner" in verdict.control_refs
    assert "wrong-password-rejected" in verdict.control_refs


def test_unified_bola_protected_object_and_unrelated_200_are_not_findings():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-bola-neg"
    identities, guard, object_map = _build_map(target, engagement_id, max_requests=40)
    protected_map = type(object_map)(
        engagement_id=engagement_id,
        target=target,
        objects=[o for o in object_map.objects if o.endpoint.endswith("/api/data/3")],
    )
    verdict = verify_bola(protected_map, identities=identities, guard=guard)
    assert verdict.findings == []
    assert verdict.reproduced is False
    unrelated_map = type(object_map)(
        engagement_id=engagement_id,
        target=target,
        objects=[o for o in object_map.objects if o.endpoint.endswith("/api/data/4")],
    )
    unrelated = verify_bola(unrelated_map, identities=identities, guard=guard)
    assert unrelated.findings == []
    assert unrelated.reproduced is False


def test_unified_bopla_lists_sensitive_fields_and_confirm_readback():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-bopla"
    identities, guard, object_map = _build_map(target, engagement_id, max_requests=40)
    positive_map = type(object_map)(
        engagement_id=engagement_id,
        target=target,
        objects=[o for o in object_map.objects if o.endpoint.endswith("/api/data/1")],
    )
    verdict = verify_bopla(positive_map, identities=identities, guard=guard)
    assert verdict.reproduced is True
    assert verdict.findings
    assert all(f["type"] == "BOPLA" for f in verdict.findings)
    fields = {field for f in verdict.findings for field in f["evidence"]["sensitive_fields"]}
    assert "credit_limit" in fields or "balance" in fields
    assert any(f["evidence"].get("direction") == "write" for f in verdict.findings)
    write_finding = next(
        f for f in verdict.findings if f["evidence"].get("direction") == "write"
    )
    assert write_finding["evidence"]["before"] != write_finding["evidence"]["after"]
    assert write_finding["evidence"]["owner_readback"]["status_code"] == 200

    protected_map = type(object_map)(
        engagement_id=engagement_id,
        target=target,
        objects=[o for o in object_map.objects if o.endpoint.endswith("/api/data/3")],
    )
    negative = verify_bopla(protected_map, identities=identities, guard=guard)
    assert negative.findings == []


def test_playwright_bola_is_marked_legacy_and_does_not_confirm_on_bare_200():
    source = (WORKERS / "tools/scripts/playwright_bola.py").read_text(encoding="utf-8")
    assert "LEGACY_PATH = True" in source
    assert "requires_verification" in source
    assert "_contains_victim_data" in source


def test_dual_auth_scanner_reads_object_map_and_confirms_against_owner(tmp_path, monkeypatch):
    from tools.dual_auth_scanner import DualAuthScanner

    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-dual"
    _, _, object_map = _build_map(target, engagement_id, max_requests=40)
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    # Re-persist under the patched data dir.
    from security_verification.object_map import save_object_map

    save_object_map(object_map)
    scanner = DualAuthScanner(engagement_id=engagement_id)
    scanner.target_url = target
    mapped = scanner._objects_from_map()
    assert mapped["data"]
    owner_session = requests.Session()
    owner_session.cookies.set("session", "unused")
    # Use mocked sessions to exercise confirmation with and without owner data.
    from unittest.mock import Mock

    session_a = Mock()
    session_a.request.return_value = Mock(status_code=200, text='{"id": 1, "owner": "bob"}')
    session_b = Mock()
    session_b.request.return_value = Mock(status_code=200, text='{"id": 1, "owner": "bob"}')
    findings = scanner._test_cross_account_access(
        session_b, {"data": ["1"]}, session_a=session_a
    )
    assert len(findings) == 1
    assert findings[0]["type"] == "CONFIRMED_BOLA"
    assert "owner_response" in findings[0]["evidence"]


@pytest.fixture(scope="module")
def pg_database(pg_dsn):
    from database.migrations.runner import run_migrations
    from tests.continuity_support import active_dsn

    with active_dsn(pg_dsn):
        run_migrations()
        yield pg_dsn


def test_cross_account_evidence_reaches_python_verification_record(pg_database):
    from database.repositories.verification_repository import VerificationRepository
    from tools.verification.contracts import contract_by_id

    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-record"
    identities, guard, object_map = _build_map(target, engagement_id, max_requests=40)
    verdict = verify_bola(object_map, identities=identities, guard=guard)
    contract = contract_by_id("bola-object-access")
    assert contract is not None and contract.supports("python")
    repo = VerificationRepository()
    row_id = record_verification(
        repo,
        engagement_id=engagement_id,
        finding_id="finding-bola-w2",
        contract=contract,
        verdict=verdict,
        target=target,
    )
    assert row_id
    stored = repo.latest_for_finding(engagement_id, "finding-bola-w2")
    assert stored is not None
    assert stored["proof_status"] == "reproduced"
    assert stored["contract_id"] == "bola-object-access"
    assert stored["verifier_id"] == contract.verifier_id


def test_bopla_has_anonymous_and_wrong_password_controls_and_ts_consumer_is_wired():
    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-bopla-controls"
    identities, guard, object_map = _build_map(target, engagement_id, max_requests=40)
    control = wrong_password_control(
        guard=guard,
        login_url=f"{target}/login",
        email="bob@test.com",
        protected_url=f"{target}/api/me",
    )
    assert control["rejected"] is True
    positive_map = type(object_map)(
        engagement_id=engagement_id,
        target=target,
        objects=[
            o
            for o in object_map.objects
            if o.endpoint.endswith("/api/data/1") or o.endpoint.endswith("/api/data/3")
        ],
    )
    verdict = verify_bopla(
        positive_map,
        identities=identities,
        guard=guard,
        login_control=control,
    )
    assert verdict.findings
    assert "anonymous-denied" in verdict.control_refs
    assert "wrong-password-rejected" in verdict.control_refs
    assert verdict.evidence["controls"]["anonymous_by_endpoint"]
    for finding in verdict.findings:
        assert finding["evidence"]["controls"]["wrong_password"]["rejected"] is True

    # The TS runtime consumes the same persisted map in the object-access path.
    ts_object_map = (
        WORKERS.parent
        / "Argus-Tui/packages/opencode/src/argus/security/object-map.ts"
    ).read_text(encoding="utf-8")
    ts_runner = (
        WORKERS.parent
        / "Argus-Tui/packages/opencode/src/argus/workflow-runner.ts"
    ).read_text(encoding="utf-8")
    assert "loadObjectMap" in ts_object_map
    assert "resourceFromMappedObject" in ts_object_map
    assert "mappedObjectForEndpoint" in ts_runner
    assert "resourceFromMappedObject" in ts_runner


def _fixture_login_session(target: str, email: str, password: str) -> requests.Session:
    session = requests.Session()
    page = session.get(f"{target}/login", timeout=8)
    match = re.search(r'name="_token" type="hidden" value="([^"]+)"', page.text)
    token = match.group(1) if match else ""
    resp = session.post(
        f"{target}/login",
        data={"_token": token, "email": email, "password": password},
        timeout=8,
    )
    assert resp.status_code < 400
    return session


def test_dual_auth_scanner_production_path_builds_and_saves_object_map():
    from tools.dual_auth_scanner import DualAuthScanner

    target = fixture_url("w2-lab")
    engagement_id = "ENG-w2-scanner-map"
    session_a = _fixture_login_session(target, "bob@test.com", "bob-pw-123")
    session_b = _fixture_login_session(target, "alice@test.com", "alice-pw-123")
    try:
        object_map = DualAuthScanner.ensure_object_map(
            engagement_id, target, session_a, session_b
        )
    finally:
        session_a.close()
        session_b.close()
    assert object_map is not None
    assert object_map_path(engagement_id).is_file()
    loaded = load_object_map(engagement_id)
    assert loaded is not None
    endpoints = {item.endpoint for item in loaded.objects}
    assert f"{target}/api/data/1" in endpoints
    assert any(item.other_identity_access for item in loaded.objects)
