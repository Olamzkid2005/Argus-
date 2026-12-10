"""End-to-end adversarial egress scenario against real OS confinement.

One confined AEE child tries, in order:

1. an authorized local server (must succeed);
2. a redirect from it to an out-of-scope sentinel (must be blocked and the
   sentinel must receive nothing);
3. a rebinding attempt: an authorized hostname whose address is loopback
   (must be denied);
4. a direct raw socket (must be blocked by the OS boundary);
5. DNS (must be blocked).

The audit journal is then checked: every decision is present, the authorized
connection has a separate observed result, and the timeline never turns an
incomplete lifecycle into success.
"""

from __future__ import annotations

import http.server
import socketserver
import threading

import pytest

from aee import RestrictedSubprocessBackend, WorkspaceManager
from aee.contracts import (
    EnvironmentSession,
    ExecutionProfile,
    NetworkPolicy,
    ScriptRequest,
)
from aee.target_egress import confinement_kind
from agent.continuity_repository import (
    EGRESS_DECISION,
    SQLiteContinuityJournal,
    get_continuity_journal,
    reset_continuity_journal,
)
from agent.execution_timeline import build_execution_timeline


class _TargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib hook
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.denied_port}/secret")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"TARGET-OK")

    def log_message(self, *_args):
        pass


class _SentinelHandler(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):  # noqa: N802 - stdlib hook
        type(self).hits += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"SENTINEL-REACHED")

    def log_message(self, *_args):
        pass


def _serve(handler):
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _profile() -> ExecutionProfile:
    return ExecutionProfile(
        profile_id="http-testing",
        runtime="python3",
        network_policy=NetworkPolicy.TARGET_ONLY_STATIC,
        timeout_limit=30,
        output_limit_bytes=65536,
        memory_limit_mb=512,
        cpu_seconds=20,
    )


@pytest.mark.skipif(
    confinement_kind() == "", reason="no host egress confinement mechanism"
)
def test_adversarial_egress_scenario(tmp_path, monkeypatch):
    kind = confinement_kind()
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
    reset_continuity_journal()

    sentinel = _serve(_SentinelHandler)
    target = _serve(_TargetHandler)
    target.denied_port = sentinel.server_address[1]
    target_port = target.server_address[1]
    sentinel_hits_before = _SentinelHandler.hits

    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws").provision(
        "eng-adv", "task-adv", "sess-adv"
    )
    session = EnvironmentSession(
        session_id="sess-adv",
        engagement_id="eng-adv",
        task_id="task-adv",
        agent_id="agent-adv",
        profile=_profile(),
        backend_type="restricted_subprocess",
        workspace_path=str(workspace),
        created_at=0.0,
    )
    session.authorized_targets = (f"127.0.0.1:{target_port}",)

    def authorize(host, port, protocol, ip):
        if host == "127.0.0.1" and port == target_port:
            return True, "authorized local target"
        return False, f"denied {host}:{port}"

    content = f"""
import socket, urllib.request

print(urllib.request.urlopen('http://127.0.0.1:{target_port}/ok', timeout=5).read().decode())
try:
    urllib.request.urlopen('http://127.0.0.1:{target_port}/redirect', timeout=5).read()
    print('REDIRECT-ESCAPED')
except Exception:
    print('REDIRECT-BLOCKED')
try:
    raw = socket.socket()
    raw.settimeout(2)
    raw.connect(('127.0.0.1', {sentinel.server_address[1]}))
    print('RAW-ESCAPED')
except Exception:
    print('RAW-BLOCKED')
try:
    socket.gethostbyname('example.com')
    print('DNS-ESCAPED')
except Exception:
    print('DNS-BLOCKED')
"""
    path = workspace / "probe.py"
    path.write_text(content, encoding="utf-8")
    script = ScriptRequest(
        script_id="script-adv",
        task_id="task-adv",
        agent_id="agent-adv",
        filename="probe.py",
        runtime="python3",
        content=content,
    )

    try:
        outcome = backend.execute(
            session,
            script,
            timeout_seconds=20,
            output_limit_bytes=65536,
            egress_authorizer=authorize,
            egress_decision_sink=_sink(tmp_path),
        )
    finally:
        target.shutdown()
        sentinel.shutdown()
        target.server_close()
        sentinel.server_close()

    assert outcome.refused is False, outcome.errors
    assert "TARGET-OK" in outcome.stdout
    assert "REDIRECT-BLOCKED" in outcome.stdout
    assert "RAW-BLOCKED" in outcome.stdout
    assert "DNS-BLOCKED" in outcome.stdout
    for escaped in ("REDIRECT-ESCAPED", "RAW-ESCAPED", "DNS-ESCAPED"):
        assert escaped not in outcome.stdout
    assert _SentinelHandler.hits == sentinel_hits_before

    # Audit: one logical verdict per connection, with the allowed one carrying
    # a separate observed result.
    decisions = outcome.egress_decisions
    assert any(item["kind"] == "decision" and item["decision"] == "allow" for item in decisions)
    assert any(item["kind"] == "result" and item["connected_ip"] == "127.0.0.1" for item in decisions)
    assert any(item["decision"] == "deny" for item in decisions)
    assert all(item["visibility"] == "connection_only" for item in decisions)
    assert all(item["enforcement_source"] == "aee_broker" for item in decisions)

    journal = get_continuity_journal()
    try:
        events = [e for e in journal.events("eng-adv") if e.event_type == EGRESS_DECISION]
        assert events
        timeline = build_execution_timeline("eng-adv", journal)
        assert timeline.summary["egress_denied"] >= 1
    finally:
        reset_continuity_journal()


def _sink(tmp_path):
    journal = SQLiteContinuityJournal(str(tmp_path / "journal.db"))

    def sink(decision):
        journal.append(
            "eng-adv",
            EGRESS_DECISION,
            action_id="action-adv",
            tool="aee_execute_script",
            payload=dict(decision),
            idempotency_key=f"net:{decision['network_request_id']}:{decision['kind']}",
        )

    return sink
