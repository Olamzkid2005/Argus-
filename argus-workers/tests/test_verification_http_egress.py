"""The verification HTTP path refuses what it cannot pin, and audits what it does.

Uses a local server and a fake async client, so nothing leaves the host. The
"pinned" client records the address it was told to connect to and asserts it is
the one the authority validated; the "raw" client has no such capability.
"""

from __future__ import annotations

import asyncio
import http.server
import socketserver
import threading

import pytest

from agent.continuity_repository import (
    NETWORK_REQUEST,
    SQLiteContinuityJournal,
)
from runtime.egress_audit import NetworkAuditRecorder
from tools.verification.http_guard import (
    VerificationBlocked,
    VerificationTargetGuard,
    guarded_request,
)

AUTHORIZED = "127.0.0.1"


class _Handler(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):  # noqa: N802 - stdlib hook
        type(self).hits.append((self.path, self.client_address[0]))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


def _server():
    server = socketserver.TCPServer((AUTHORIZED, 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _Response:
    def __init__(self, url, status_code=200, headers=None, text="ok"):
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self.content = text.encode()


class _PinnedClient:
    """An async client that can be told to dial one validated address."""

    records_lifecycle = True
    supports_pinned_connect = True

    def __init__(self, allowed_peer):
        self.allowed_peer = allowed_peer
        self.dialed = []

    async def request(self, method, url, *, _pinned_address=None, _network_request_id="", **kwargs):
        assert _pinned_address == self.allowed_peer, (_pinned_address, self.allowed_peer)
        self.dialed.append((url, _pinned_address, _network_request_id))
        if url.endswith("/redirect"):
            return _Response(url, status_code=302, headers={"location": "/final"})
        return _Response(url)


class _RawClient:
    """A duck-typed client with no pinning capability at all."""

    def __init__(self):
        self.dialed = []

    async def request(self, method, url, **kwargs):
        self.dialed.append(url)
        return _Response(url)


def _guard(port):
    from tools.scope_validator import clear_process_scope, set_process_scope

    # The authority consults the engagement's published run scope.
    clear_process_scope()
    set_process_scope(
        "eng-http",
        mode="allowlist",
        allowed_targets=[AUTHORIZED],
        blocked_targets=[],
    )
    return VerificationTargetGuard(
        engagement_id="eng-http",
        mode="allowlist",
        allowed_targets=[f"{AUTHORIZED}:{port}"],
        allow_internal=True,
    )


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def _opt_in(monkeypatch):
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.delenv("ARGUS_STRICT_EGRESS", raising=False)


def test_pinned_client_succeeds_and_records_each_hop(tmp_path):
    server = _server()
    port = server.server_address[1]
    journal = SQLiteContinuityJournal(str(tmp_path / "journal.db"))
    audit = NetworkAuditRecorder("eng-http", tool="finding_verifier", journal=journal)
    client = _PinnedClient(allowed_peer=AUTHORIZED)
    try:
        response = _run(
            guarded_request(
                client,
                _guard(port),
                "GET",
                f"http://{AUTHORIZED}:{port}/redirect",
                audit=audit,
            )
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response.status_code == 200
    # Two hops, each dialed at the validated peer with its own identity.
    assert len(client.dialed) == 2
    identities = {item[2] for item in client.dialed}
    assert len(identities) == 2
    events = [
        event
        for event in journal.events("eng-http")
        if event.event_type == NETWORK_REQUEST
    ]
    phases = [event.phase for event in events]
    # The guard records each hop's attempt and decision under its own identity.
    assert phases == ["attempted", "allowed", "attempted", "allowed"]
    journal_identities = {event.payload["network_request_id"] for event in events}
    assert len(journal_identities) == 2
    journal.close()


def test_raw_client_is_refused_in_strict_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "1")
    server = _server()
    port = server.server_address[1]
    client = _RawClient()
    try:
        with pytest.raises(VerificationBlocked, match="strict egress"):
            _run(
                guarded_request(
                    client, _guard(port), "GET", f"http://{AUTHORIZED}:{port}/"
                )
            )
    finally:
        server.shutdown()
        server.server_close()

    # Authorization happened, but no unpinned connection was made.
    assert client.dialed == []


def test_raw_client_is_allowed_in_compatibility_mode_but_not_claimed_pinned(
    tmp_path,
):
    server = _server()
    port = server.server_address[1]
    journal = SQLiteContinuityJournal(str(tmp_path / "journal.db"))
    audit = NetworkAuditRecorder("eng-http", tool="finding_verifier", journal=journal)
    client = _RawClient()
    try:
        response = _run(
            guarded_request(
                client,
                _guard(port),
                "GET",
                f"http://{AUTHORIZED}:{port}/",
                audit=audit,
            )
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response.status_code == 200
    assert client.dialed == [f"http://{AUTHORIZED}:{port}/"]
    events = [
        event
        for event in journal.events("eng-http")
        if event.event_type == NETWORK_REQUEST
    ]
    # The guard records what it authorized and observed; it does not claim the
    # connection peer because the client could not report one.
    assert all(event.payload.get("peer_address", "") == "" for event in events)
    journal.close()


def test_audit_failure_refuses_the_request():
    class _Unavailable:
        def append(self, *args, **kwargs):
            raise OSError("journal unavailable")

    recorder = NetworkAuditRecorder("eng-http", journal=_Unavailable())

    with pytest.raises(Exception):
        recorder.attempted("req-1", host=AUTHORIZED, port=80)
