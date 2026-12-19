"""Tests for the real verifier-input wiring (no fabricated verifier evidence)."""

from __future__ import annotations

import requests

from tools.dual_auth_scanner import DualAuthScanner
from tools.web_scanner import WebScanner


class _Resp:
    def __init__(self, *, status=200, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text
        self.headers = {"Content-Type": "application/json"}

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


def test_csrf_form_inputs_extracts_real_field_names():
    html = """
    <form method="post" action="/profile">
      <input name="display_name" value="alice">
      <input name="bio" value="hi">
    </form>
    """
    csrf_field, csrf_value, fields, writable = WebScanner._csrf_form_inputs(html)
    assert csrf_field == "csrf_token"
    assert csrf_value == ""
    assert fields == {"display_name": "alice", "bio": "hi"}
    assert writable == "display_name"


def test_csrf_readback_is_discovered_from_page_json_not_hardcoded():
    scanner = WebScanner()
    scanner.target_url = "https://app.example.com"
    page = '<a href="/api/profile">profile</a>'

    def fake_request(method, url, **kwargs):
        if url.endswith("/api/profile"):
            return _Resp(payload={"display_name": "alice", "email": "a@example.test"})
        return _Resp(status=404, text="missing")

    scanner._safe_request = fake_request
    url, path = scanner._discover_csrf_readback(page, "https://app.example.com/profile", "display_name")
    assert url.endswith("/api/profile")
    assert path == "display_name"


def test_graphql_role_headers_use_real_session_and_anonymous_control():
    scanner = WebScanner()
    scanner.session.headers["Authorization"] = "Bearer real-token"
    admin, user, identities = scanner._graphql_role_headers()
    assert admin == {"Authorization": "Bearer real-token"}
    assert user == {}
    assert identities["current"] == {"Authorization": "Bearer real-token"}
    assert identities["anonymous"] == {}


def test_bopla_oracle_runs_without_persisted_object_map(monkeypatch):
    scanner = DualAuthScanner(engagement_id="eng-1")
    scanner.target_url = "https://app.example.com"
    session_a = requests.Session()
    session_a.headers["Authorization"] = "Bearer owner"
    session_b = requests.Session()
    session_b.headers["Authorization"] = "Bearer accessor"

    captured = {}

    def fake_verify_bopla(object_map, **kwargs):
        captured["object_map"] = object_map
        captured["identities"] = kwargs["identities"]
        return type("V", (), {"findings": []})()

    monkeypatch.setattr("security_verification.object_map.load_object_map", lambda eng: None)
    monkeypatch.setattr("security_verification.bola.verify_bopla", fake_verify_bopla)
    monkeypatch.setattr(
        "security_verification.common.build_guard", lambda **kwargs: object()
    )

    result = scanner._run_bopla_oracle(
        session_a, session_b, owned_resources={"accounts": ["42"]}
    )
    assert result == []
    assert captured["object_map"].objects
    mapped = captured["object_map"].objects[0]
    assert mapped.endpoint == "https://app.example.com/api/accounts/42"
    assert mapped.role == "user_a"
    assert captured["identities"]["user_b"]["Authorization"] == "Bearer accessor"
