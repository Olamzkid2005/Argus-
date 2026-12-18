"""W4.1/W4.2/W4.3 acceptance tests: session lifecycle, upload, CSRF flow."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import requests

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from security_verification import csrf, session_lifecycle, upload
from security_verification.common import build_guard
from tests.tool_verification_support import fixture_url


def _cookie_header(session: requests.Session) -> dict[str, str]:
    return {"Cookie": "; ".join(f"{c.name}={c.value}" for c in session.cookies)}


# ── W4.1 session lifecycle ──────────────────────────────────────────────


def test_safe_logout_and_expiry_are_rejected_while_control_succeeds():
    target = fixture_url("session-lab")
    guard = build_guard(engagement_id="ENG-w41", allowed_targets=[target])
    session = requests.Session()
    login = session.post(f"{target}/login", json={"email": "alice@test.com"}, timeout=8)
    assert login.status_code == 200
    headers = _cookie_header(session)
    expired = requests.Session()
    expired.post(f"{target}/login", json={"email": "bob@test.com", "ttl": 1}, timeout=8)
    time.sleep(1.2)
    expired_headers = _cookie_header(expired)
    verdict = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout",
        session_headers=headers,
        expired_headers=expired_headers,
        storage_url=f"{target}/",
        storage_reader=lambda url: {"localStorage": {}, "sessionStorage": {}, "url_tokens": []},
    )
    assert verdict.reproduced is False, verdict
    assert verdict.findings == []
    assert "pre-logout-control" in verdict.control_refs
    assert "post-logout-replay-denied" in verdict.control_refs
    assert "expired-session-denied" in verdict.control_refs
    assert verdict.evidence["browser_storage"]["available"] is True


def test_logout_vulnerable_replay_produces_finding_with_control_and_replay():
    target = fixture_url("session-lab")
    guard = build_guard(engagement_id="ENG-w41", allowed_targets=[target])
    session = requests.Session()
    session.post(f"{target}/login", json={"email": "alice@test.com"}, timeout=8)
    headers = _cookie_header(session)
    verdict = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout-vulnerable",
        session_headers=headers,
    )
    assert verdict.reproduced is True
    finding = next(f for f in verdict.findings if f["type"] == "SESSION_LOGOUT_NOT_INVALIDATED")
    assert finding["evidence"]["control_response"]["status_code"] == 200
    assert finding["evidence"]["replay_response"]["status_code"] == 200
    assert "pre-logout-control" in verdict.control_refs


def test_expired_session_accepted_produces_finding():
    target = fixture_url("session-lab")
    guard = build_guard(engagement_id="ENG-w41", allowed_targets=[target])
    session = requests.Session()
    session.post(f"{target}/login", json={"email": "alice@test.com"}, timeout=8)
    headers = _cookie_header(session)
    expired = requests.Session()
    expired.post(f"{target}/login-unsafe-expiry", json={"email": "bob@test.com"}, timeout=8)
    verdict = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout",
        session_headers=headers,
        expired_headers=_cookie_header(expired),
    )
    assert verdict.reproduced is True
    assert any(f["type"] == "SESSION_EXPIRED_ACCEPTED" for f in verdict.findings)


def test_browser_storage_comes_from_browser_and_unavailable_is_not_clean(monkeypatch):
    target = fixture_url("session-lab")
    guard = build_guard(engagement_id="ENG-w41", allowed_targets=[target])
    session = requests.Session()
    session.post(f"{target}/login", json={"email": "alice@test.com"}, timeout=8)
    headers = _cookie_header(session)
    # A browser reader reports tokens from localStorage.
    verdict = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout",
        session_headers=headers,
        storage_url=f"{target}/",
        storage_reader=lambda url: {
            "localStorage": {"token": "eyJhbGciOiJIUzI1NiJ9.payload.sig"},
            "sessionStorage": {},
            "url_tokens": [],
        },
    )
    assert verdict.reproduced is True
    assert any(f["type"] == "SESSION_TOKEN_IN_BROWSER_STORAGE" for f in verdict.findings)
    storage = session_lifecycle.browser_token_storage(
        f"{target}/",
        storage_reader=lambda url: {"localStorage": {"jwt": "a.b.c"}, "sessionStorage": {}},
    )
    assert storage["available"] is True
    assert session_lifecycle.token_storage_findings(storage)
    # No browser engine: storage is unavailable and the verdict is inconclusive,
    # never "no tokens inferred from headers".
    monkeypatch.setattr(
        session_lifecycle,
        "browser_token_storage",
        lambda url, storage_reader=None: {
            "available": False,
            "url": url,
            "reason": "browser engine unavailable",
        },
    )
    fresh = requests.Session()
    fresh.post(f"{target}/login", json={"email": "bob@test.com"}, timeout=8)
    unavailable = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout",
        session_headers=_cookie_header(fresh),
        storage_url=f"{target}/",
    )
    assert unavailable.reproduced is None
    assert unavailable.inconclusive is True
    assert unavailable.evidence["browser_storage"]["available"] is False


def test_cookie_flag_findings_from_set_cookie_header():
    findings = session_lifecycle.cookie_flag_findings("session=abc; Path=/")
    assert findings and findings[0]["type"] == "SESSION_COOKIE_FLAGS"
    assert "httponly" in findings[0]["missing_attributes"]
    assert session_lifecycle.cookie_flag_findings(
        "session=abc; HttpOnly; Secure; SameSite=Lax"
    ) == []


# ── W4.2 upload and traversal ───────────────────────────────────────────


def test_upload_discovery_and_vulnerable_upload_finding_with_artifact():
    target = fixture_url("upload-lab")
    guard = build_guard(engagement_id="ENG-w42", allowed_targets=[target])
    session = requests.Session()
    forms = upload.discover_upload_forms(session, guard, f"{target}/")
    assert forms and forms[0]["field"] == "file"
    verdict = upload.verify_upload(
        target=target,
        endpoint=forms[0]["action"],
        field=forms[0]["field"],
        guard=guard,
        client=session,
    )
    assert verdict.reproduced is True, verdict.reason
    types = {f["type"] for f in verdict.findings}
    assert "UNRESTRICTED_FILE_UPLOAD" in types
    assert "PATH_TRAVERSAL" in types
    assert "UPLOAD_SIZE_LIMIT_MISSING" in types
    served = next(f for f in verdict.findings if f["type"] == "UNRESTRICTED_FILE_UPLOAD")
    assert "text/html" in served["evidence"]["served_response"]["headers"]["content-type"]
    assert "upload_request" in served["evidence"]
    assert "control-upload" in verdict.control_refs
    assert verdict.evidence_refs


def test_rejected_upload_is_not_a_finding():
    target = fixture_url("upload-lab")
    guard = build_guard(engagement_id="ENG-w42", allowed_targets=[target])
    verdict = upload.verify_upload(
        target=target,
        endpoint=f"{target}/upload-strict",
        guard=guard,
        client=requests.Session(),
        enable_lfi_probe=False,
    )
    assert verdict.reproduced is False, verdict
    assert verdict.findings == []
    cases = {c["case"]: c for c in verdict.evidence["cases"]}
    assert cases["extension_mismatch_php"]["status"] == "rejected"
    assert cases["filename_traversal"]["status"] == "rejected"
    assert cases["size_limit"]["status"] == "rejected"


def test_upload_requires_approved_lab_target():
    guard = build_guard(engagement_id="ENG-w42", allowed_targets=["https://example.com"])
    verdict = upload.verify_upload(
        target="https://example.com",
        endpoint="https://example.com/upload",
        guard=guard,
    )
    assert verdict.supported is False
    assert verdict.blocked is True


def test_traversal_evidence_follows_lfi_contract():
    from tools.verification.reproduction_engine import ReproductionEngine

    target = fixture_url("upload-lab")
    engine = ReproductionEngine(allow_internal=True)
    outcome = engine.reproduce(
        {"type": "LFI", "endpoint": f"{target}/download?file=x"},
        target,
        engagement_id="ENG-w42",
        allowed_targets=[target],
    )
    assert outcome["reproduced"] is True, outcome
    assert outcome["evidence"]["contract_id"] == "lfi-path-traversal-differential"


# ── W4.3 CSRF flow wiring ───────────────────────────────────────────────


def test_discovered_csrf_form_feeds_verifier_and_missing_token_reproduces():
    target = fixture_url("csrf-lab")
    requests.post(f"{target}/account/reset", timeout=5)
    guard = build_guard(engagement_id="ENG-w43", allowed_targets=[target])
    session = requests.Session()
    forms = csrf.discover_state_forms(session, guard, target, f"{target}/account/settings")
    assert forms
    form = forms[0]
    assert form["action"].endswith("/account/settings-weak")
    assert form["csrf_field"] == "_token"
    verdict = csrf.verify_csrf_flow(
        target=target,
        form=form,
        guard=guard,
        client=session,
        readback_url=f"{target}/account/state",
        readback_json_path="display_name",
    )
    assert verdict.reproduced is True, verdict
    finding = verdict.findings[0]
    assert finding["type"] == "CSRF"
    assert finding["evidence"]["missing_token"]["state_changed"] is True
    assert finding["evidence"]["missing_token"]["cross_origin"] is True
    assert finding["evidence"]["control"]["state_after"]["value"] == "control-valid"
    assert finding["evidence"]["invalid_token"]["state_changed"] is False
    assert "valid-token-control" in verdict.control_refs


def test_token_enforced_csrf_form_returns_no_finding():
    target = fixture_url("csrf-lab")
    guard = build_guard(engagement_id="ENG-w43", allowed_targets=[target])
    requests.post(f"{target}/account/reset", timeout=5)
    session = requests.Session()
    forms = csrf.discover_state_forms(
        session, guard, target, f"{target}/account/settings-strict"
    )
    form = forms[0]
    assert form["action"].endswith("/account/settings-strict")
    verdict = csrf.verify_csrf_flow(
        target=target,
        form=form,
        guard=guard,
        client=session,
        readback_url=f"{target}/account/state",
        readback_json_path="display_name",
    )
    assert verdict.reproduced is False, verdict
    assert verdict.findings == []
    assert "valid-token-control" in verdict.control_refs
    assert "invalid-token-rejected" in verdict.control_refs


def test_idle_and_absolute_expiry_measured_on_short_ttl_sessions():
    target = fixture_url("session-lab")
    guard = build_guard(engagement_id="ENG-w41-expiry", allowed_targets=[target])
    session = requests.Session()
    session.post(f"{target}/login", json={"email": "alice@test.com"}, timeout=8)
    headers = _cookie_header(session)
    safe = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout",
        session_headers=headers,
        login_url=f"{target}/login",
        expiry_credentials={"email": "alice@test.com"},
        idle_timeout_seconds=0.35,
        absolute_timeout_seconds=0.35,
        expiry_wait_seconds=0.45,
    )
    assert safe.reproduced is False, safe
    assert "idle-expiry-denied" in safe.control_refs
    assert "absolute-expiry-denied" in safe.control_refs
    assert safe.evidence["expiry_policy"]["idle"]["accepted"] is False
    assert safe.evidence["expiry_policy"]["absolute"]["accepted"] is False

    # The earlier call logged the original session out; use a fresh session.
    fresh_session = requests.Session()
    fresh_session.post(f"{target}/login", json={"email": "alice@test.com"}, timeout=8)
    vulnerable = session_lifecycle.verify_session_lifecycle(
        guard=guard,
        target=target,
        protected_url=f"{target}/api/protected",
        logout_url=f"{target}/logout",
        session_headers=_cookie_header(fresh_session),
        login_url=f"{target}/login",
        expiry_credentials={"email": "alice@test.com", "ignore_expiry": True},
        idle_timeout_seconds=0.3,
        absolute_timeout_seconds=0.3,
        expiry_wait_seconds=0.4,
    )
    types = {finding["type"] for finding in vulnerable.findings}
    assert "SESSION_IDLE_EXPIRY_ACCEPTED" in types
    assert "SESSION_ABSOLUTE_EXPIRY_ACCEPTED" in types


def test_upload_discovery_uses_openapi_and_object_map_and_finds_lfi(caplog):
    from security_verification.object_map import (
        MappedObject,
        ObjectMap,
        save_object_map,
    )

    target = fixture_url("upload-lab")
    guard = build_guard(engagement_id="ENG-w42-discovery", allowed_targets=[target])
    session = requests.Session()
    forms = upload.discover_upload_forms(session, guard, target, crawl=True)
    sources = {form["source"] for form in forms}
    assert "html-form" in sources
    assert any(source.startswith("openapi:") for source in sources)

    engagement_id = "ENG-w42-map"
    object_map = ObjectMap(
        engagement_id=engagement_id,
        target=target,
        objects=[
            MappedObject(
                endpoint=f"{target}/files/imported.txt",
                method="GET",
                object_type="file-upload",
                object_id="1",
                owner="alice",
                role="owner",
            )
        ],
    )
    save_object_map(object_map)
    mapped_forms = upload.discover_upload_forms(
        session, guard, target, engagement_id=engagement_id, crawl=False
    )
    assert any(form["source"] == "object-map" for form in mapped_forms)

    verdict = upload.verify_upload(
        target=target,
        endpoint=f"{target}/upload-strict",
        guard=guard,
        client=session,
    )
    discovered = [
        finding
        for finding in verdict.findings
        if finding["evidence"].get("case") == "discovered_lfi"
    ]
    assert discovered
    assert discovered[0]["evidence"]["lfi_contract"] == "lfi-path-traversal-differential"
    assert any(case["case"] == "discovered_lfi" for case in verdict.evidence["cases"])


def test_csrf_api_call_discovery_and_verifier():
    target = fixture_url("csrf-lab")
    guard = build_guard(engagement_id="ENG-w43-api", allowed_targets=[target])
    requests.post(f"{target}/account/reset", timeout=5)
    session = requests.Session()
    calls = csrf.discover_state_api_calls(
        session, guard, target, f"{target}/account/settings"
    )
    weak = next(call for call in calls if call["action"].endswith("/api/account/settings-weak"))
    assert weak["kind"] == "api"
    assert weak["csrf_value"]
    verdict = csrf.verify_csrf_flow(
        target=target,
        form=weak,
        guard=guard,
        client=session,
        readback_url=f"{target}/account/state",
        readback_json_path="display_name",
    )
    assert verdict.reproduced is True, verdict
    assert verdict.findings[0]["evidence"]["missing_token"]["state_changed"] is True

    requests.post(f"{target}/account/reset", timeout=5)
    strict = next(
        call for call in calls if call["action"].endswith("/api/account/settings-strict")
    )
    strict["csrf_value"] = weak["csrf_value"]
    strict_verdict = csrf.verify_csrf_flow(
        target=target,
        form=strict,
        guard=guard,
        client=session,
        readback_url=f"{target}/account/state",
        readback_json_path="display_name",
    )
    assert strict_verdict.reproduced is False, strict_verdict
    assert "invalid-token-rejected" in strict_verdict.control_refs


def test_extended_csrf_oracle_discovers_state_form_and_verifies():
    from tools.verification.contracts import contract_by_id
    from tools.verification.extended_oracles import reproduce_extended

    target = fixture_url("csrf-lab")
    requests.post(f"{target}/account/reset", timeout=5)
    guard = build_guard(engagement_id="ENG-w43-ext", allowed_targets=[target])
    contract = contract_by_id("csrf-token-boundary")
    assert contract is not None
    endpoint = f"{target}/account/settings-weak"
    outcome = reproduce_extended(
        contract,
        {
            "type": "CSRF",
            "endpoint": endpoint,
            "target": target,
            "page_url": f"{target}/account/settings",
            "readback_url": f"{target}/account/state",
            "readback_json_path": "display_name",
        },
        endpoint,
        guard,
    )
    assert outcome is not None
    assert outcome["reproduced"] is True, outcome
    assert outcome["evidence"]["csrf_discovery"]["source"] == "html-form"
