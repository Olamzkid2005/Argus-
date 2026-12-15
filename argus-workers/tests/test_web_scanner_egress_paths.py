"""Every WebScanner outbound request uses the pinned, audited path.

These run against real local servers and assert on the peer each server
actually saw, so a connection that quietly bypassed the pin would be caught.
"""

from __future__ import annotations

import http.server
import socketserver
import threading
import uuid

import pytest

from tools.web_scanner import WebScanner

AUTHORIZED = "127.0.0.1"

def _engagement_id() -> str:
    """A fresh engagement id for one test.

    The continuity journal is the real control-plane database whenever one is
    reachable, so a fixed id counts the events of every earlier run *and* of
    every other test in this file that shares it — and the phase counts below
    drift with the order pytest happens to pick. One id per test keeps the
    assertion about this test's requests only.
    """
    return f"eng-paths-{uuid.uuid4().hex[:12]}"


#: Id for the tests that do not assert on an exact event count.
ENGAGEMENT = _engagement_id()


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib hook
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://{AUTHORIZED}:{self.server.other_port}/final")
            self.end_headers()
            return
        self.server.hits.append((self.path, self.client_address[0]))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


def _server(other_port: int = 0):
    server = socketserver.TCPServer((AUTHORIZED, 0), _Handler)
    server.hits = []
    server.other_port = other_port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _Verdict:
    def __init__(self, allowed=True, reason="authorized"):
        self.allowed = allowed
        self.reason = reason
        self.addresses = (AUTHORIZED,)
        self.candidate_address = AUTHORIZED
        self.scope_rule = "hostname"


def _scanner(tmp_path, monkeypatch, *, authorized=True, engagement=None):
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
    from agent.continuity_repository import reset_continuity_journal

    reset_continuity_journal()
    scanner = WebScanner(engagement_id=engagement or ENGAGEMENT)
    scanner.target_url = f"http://{AUTHORIZED}"
    if authorized:
        scanner._pin_destination = lambda method, url: _Verdict()
    else:
        scanner._pin_destination = lambda method, url: _Verdict(
            False, "outside authorized scope"
        )
    return scanner


@pytest.fixture(autouse=True)
def _clean_journal(tmp_path, monkeypatch):
    yield
    monkeypatch.delenv("ARGUS_STRICT_EGRESS", raising=False)
    from agent.continuity_repository import reset_continuity_journal

    reset_continuity_journal()


def test_preflight_redirect_and_explicit_session_are_audited(tmp_path, monkeypatch):
    engagement = _engagement_id()
    scanner = _scanner(tmp_path, monkeypatch, engagement=engagement)
    final = _server()
    first = _server(other_port=final.server_address[1])
    first_port = first.server_address[1]
    final_port = final.server_address[1]
    # The redirect-chain guard consults the engagement's published scope in
    # addition to this path's authority; both local servers are in it.
    from tools.scope_validator import clear_process_scope, set_process_scope

    clear_process_scope()
    set_process_scope(
        engagement,
        mode="allowlist",
        allowed_targets=[AUTHORIZED],
        blocked_targets=[],
    )

    def authorize(method, url):
        return _Verdict() if f":{first_port}" in url or f":{final_port}" in url else _Verdict(False, "denied")

    scanner._pin_destination = authorize
    try:
        # Preflight (no redirect) and an explicit-session redirect hop.
        preflight = scanner._safe_request(
            "GET", f"http://{AUTHORIZED}:{first_port}/ok", allow_redirects=False
        )
        redirect = scanner._safe_request(
            "GET", f"http://{AUTHORIZED}:{first_port}/redirect", allow_redirects=True
        )
    finally:
        first.shutdown()
        final.shutdown()
        first.server_close()
        final.server_close()
        clear_process_scope()

    assert preflight is not None and preflight.status_code == 200
    assert redirect is not None
    # The first hop was made and pinned; the redirect hop is refused by the
    # engagement policy (no record exists for this engagement, so the default
    # policy applies), so the second server must never be contacted.
    assert redirect.status_code == 302
    assert first.hits and all(peer == AUTHORIZED for _, peer in first.hits)
    assert final.hits == []

    from agent.continuity_repository import NETWORK_REQUEST, get_continuity_journal

    journal = get_continuity_journal()
    events = [
        event
        for event in journal.events(engagement)
        if event.event_type == NETWORK_REQUEST
    ]
    phases = [event.phase for event in events]
    # Two requests (preflight + first hop), each with an attempt, an allow
    # decision and an observed result; the blocked hop produced none.
    assert phases.count("attempted") == 2
    assert phases.count("allowed") == 2
    assert phases.count("completed") == 2
    identities = {event.payload["network_request_id"] for event in events}
    assert len(identities) == 2


def test_denied_destination_is_never_requested(tmp_path, monkeypatch):
    scanner = _scanner(tmp_path, monkeypatch, authorized=False)
    server = _server()
    try:
        response = scanner._safe_request(
            "GET", f"http://{AUTHORIZED}:{server.server_address[1]}/ok"
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response is None
    assert server.hits == []


def test_strict_mode_refuses_when_the_authority_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "1")
    scanner = _scanner(tmp_path, monkeypatch)

    def explode(method, url):
        from runtime.egress_authority import EgressVerdict

        return EgressVerdict(False, "authorization failed: resolver down", "authority")

    scanner._pin_destination = explode
    server = _server()
    try:
        response = scanner._safe_request(
            "GET", f"http://{AUTHORIZED}:{server.server_address[1]}/ok"
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response is None
    assert server.hits == []


def test_strict_mode_refuses_without_an_engagement_authority(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "1")
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
    scanner = WebScanner()
    scanner.target_url = f"http://{AUTHORIZED}"
    server = _server()
    try:
        response = scanner._safe_request(
            "GET", f"http://{AUTHORIZED}:{server.server_address[1]}/ok"
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response is None
    assert server.hits == []


def test_strict_mode_refuses_when_the_journal_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "1")
    scanner = _scanner(tmp_path, monkeypatch)

    class _Unavailable:
        def append(self, *args, **kwargs):
            raise OSError("journal unavailable")

    scanner._network_recorder = lambda: __import__(
        "runtime.egress_audit", fromlist=["NetworkAuditRecorder"]
    ).NetworkAuditRecorder(ENGAGEMENT, journal=_Unavailable())
    server = _server()
    try:
        response = scanner._safe_request(
            "GET", f"http://{AUTHORIZED}:{server.server_address[1]}/ok"
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response is None
    # No request was sent: the allow decision could not be made durable.
    assert server.hits == []
