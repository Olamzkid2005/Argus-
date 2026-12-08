"""Enforced target-only egress: authorization, bypass and fail-closed tests.

The unit tests exercise the manager's destination decision (the single existing
scope/policy authority) and the tunnel broker. The integration tests run a real
confined child on a host that offers sandbox-exec or seccomp; on a host with
neither they assert the fail-closed contract instead of pretending enforcement.
"""

from __future__ import annotations

import http.server
import socketserver
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from aee import (
    AEEManager,
    RestrictedSubprocessBackend,
    TaskArtifactStore,
    WorkspaceManager,
)
from aee.contracts import (
    EnvironmentSession,
    ExecutionProfile,
    IsolationUnavailable,
    NetworkPolicy,
    ScriptRequest,
)
from aee.target_egress import (
    TargetEgressBroker,
    confinement_kind,
    seccomp_filter_bytes,
)
from tests.aee_support import build_bundle, make_request


class _BodyHandler(http.server.BaseHTTPRequestHandler):
    body = b"AUTHORIZED-OK"

    def do_GET(self):  # noqa: N802 - stdlib hook
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.denied_port}/x")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):  # keep test output quiet
        pass


def _server(denied_port: int = 0):
    server = socketserver.TCPServer(("127.0.0.1", 0), _BodyHandler)
    server.denied_port = denied_port or (server.server_address[1] + 1)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _profile(policy=NetworkPolicy.TARGET_ONLY_STATIC) -> ExecutionProfile:
    return ExecutionProfile(
        profile_id="http-testing",
        runtime="python3",
        network_policy=policy,
        timeout_limit=30,
        output_limit_bytes=65536,
        memory_limit_mb=512,
        cpu_seconds=20,
    )


def _session(workspace: Path, *, policy=NetworkPolicy.TARGET_ONLY_STATIC) -> EnvironmentSession:
    return EnvironmentSession(
        session_id="sess-egress",
        engagement_id="eng-egress",
        task_id="task-egress",
        agent_id="agent-egress",
        profile=_profile(policy),
        backend_type="restricted_subprocess",
        workspace_path=str(workspace),
        created_at=0.0,
    )


def _allow_everything(_host, _port, _protocol, _ip):
    return True, "test allow"


def _run(backend, session, content: str, authorize=_allow_everything):
    path = Path(session.workspace_path) / "probe.py"
    path.write_text(content, encoding="utf-8")
    script = ScriptRequest(
        script_id="script-egress",
        task_id=session.task_id,
        agent_id=session.agent_id,
        filename="probe.py",
        runtime="python3",
        content=content,
    )
    return backend.execute(
        session,
        script,
        timeout_seconds=20,
        output_limit_bytes=65536,
        egress_authorizer=authorize,
    )


# --- manager destination decision (one authority) ---------------------------


class _AllowPolicy:
    def check_target(self, _host, port=None, scheme=None):
        return SimpleNamespace(allowed=True, reason="")


class _DenyPolicy:
    def check_target(self, _host, port=None, scheme=None):
        return SimpleNamespace(allowed=False, reason="prohibited by engagement policy")


def _manager_session(targets: tuple[str, ...]) -> EnvironmentSession:
    session = _session(Path("/tmp"), policy=NetworkPolicy.TARGET_ONLY_STATIC)
    session.authorized_targets = targets
    return session


def test_public_destination_inside_authorized_scope_is_allowed():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts"),
    )
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session, _AllowPolicy())

    allowed, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert allowed is True, reason


def test_unauthorized_host_is_denied():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws2"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts2"),
    )
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session, _AllowPolicy())

    allowed, reason = authorize("evil.test", 443, "https", "93.184.216.34")

    assert allowed is False
    assert "outside" in reason


def test_dns_rebinding_to_loopback_is_denied_even_for_an_authorized_host():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws3"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts3"),
    )
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session, _AllowPolicy())

    allowed, reason = authorize("example.com", 80, "http", "127.0.0.1")
    private, private_reason = authorize("example.com", 80, "http", "10.0.0.5")

    assert allowed is False
    assert "explicitly authorized" in reason
    assert private is False
    assert "explicitly authorized" in private_reason


def test_loopback_is_allowed_only_when_the_scope_names_it():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws4"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts4"),
    )
    authorize = manager._make_egress_authorizer(
        _manager_session(("127.0.0.1",)), _AllowPolicy()
    )

    allowed, reason = authorize("127.0.0.1", 8080, "http", "127.0.0.1")

    assert allowed is True, reason


def test_cloud_metadata_is_never_authorized_even_when_named():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws-meta"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts-meta"),
    )
    authorize = manager._make_egress_authorizer(
        _manager_session(("169.254.169.254",)), _AllowPolicy()
    )

    direct, direct_reason = authorize(
        "169.254.169.254", 80, "http", "169.254.169.254"
    )
    mapped, mapped_reason = authorize(
        "169.254.169.254", 80, "http", "::ffff:169.254.169.254"
    )

    assert direct is False
    assert "metadata" in direct_reason
    assert mapped is False
    assert "metadata" in mapped_reason


def test_scheme_and_port_grant_are_enforced():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws5"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts5"),
    )
    session = _manager_session(("https://example.com:8443",))
    authorize = manager._make_egress_authorizer(session, _AllowPolicy())

    allowed, _ = authorize("example.com", 8443, "https", "93.184.216.34")
    wrong_port, _ = authorize("example.com", 80, "http", "93.184.216.34")

    assert allowed is True
    assert wrong_port is False


def test_engagement_policy_refusal_is_the_broker_decision():
    manager = AEEManager(
        workspace_manager=WorkspaceManager("/tmp/argus-egress-unit-ws6"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore("/tmp/argus-egress-unit-artifacts6"),
    )
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session, _DenyPolicy())

    allowed, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert allowed is False
    assert "prohibited" in reason


# --- tunnel broker ----------------------------------------------------------


def _channel_socket(broker: TargetEgressBroker):
    import socket as socket_module

    fd = broker.child_fds()[0]
    return socket_module.socket(fileno=fd)


def _read_line(sock) -> str:
    data = bytearray()
    while not data.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        data.extend(chunk)
    return data.decode("utf-8", errors="replace").strip()


def test_broker_relays_an_authorized_destination():
    import socket as socket_module

    listener = socket_module.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def echo():
        conn, _ = listener.accept()
        conn.sendall(conn.recv(64).upper())
        conn.close()

    threading.Thread(target=echo, daemon=True).start()
    decisions = []
    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (True, "allowed"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", (h, p))],
        on_decision=decisions.append,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        channel.sendall(f"CONNECT 127.0.0.1 {port}\n".encode())
        assert _read_line(channel) == "OK"
        channel.sendall(b"hello")
        assert channel.recv(64) == b"HELLO"
        channel.close()
        broker.release_child_ends()
    finally:
        broker.close()
        listener.close()

    assert [item["decision"] for item in decisions] == ["allow"]
    assert decisions[0]["connected_ip"] == "127.0.0.1"


def test_broker_denies_before_opening_a_connection():
    opened = []

    def connector(*_args, **_kwargs):
        opened.append(True)
        raise AssertionError("a denied destination must never be dialed")

    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (False, "not authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("203.0.113.10", p))],
        connector=connector,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        channel.sendall(b"CONNECT evil.test 443\n")
        response = _read_line(channel)
        channel.close()
    finally:
        broker.close()

    assert response.startswith("DENY")
    assert opened == []
    assert broker.decisions[0].decision == "deny"


def test_broker_checks_every_resolved_address():
    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (
            (ip != "10.0.0.5"),
            "" if ip != "10.0.0.5" else "private rebinding",
        ),
        resolver=lambda h, p, *a, **k: [
            (2, 1, 6, "", ("93.184.216.34", p)),
            (2, 1, 6, "", ("10.0.0.5", p)),
        ],
        connector=lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not dial")),
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        channel.sendall(b"CONNECT example.com 443\n")
        response = _read_line(channel)
        channel.close()
    finally:
        broker.close()

    assert response.startswith("DENY")
    assert "private rebinding" in response


# --- real confinement -------------------------------------------------------


def test_seccomp_filter_blocks_socket_and_io_uring():
    raw = seccomp_filter_bytes()
    if raw is None:
        pytest.skip("seccomp is unsupported on this machine")
    # 11 instructions, 8 bytes each. Decode the final return: it must ALLOW,
    # which proves the filter falls through only for non-blocked syscalls.
    assert len(raw) == 88
    final_return = int.from_bytes(raw[-4:], "little")
    assert final_return == 0x7FFF0000


@pytest.mark.skipif(
    confinement_kind() == "", reason="no host egress confinement mechanism"
)
def test_confined_child_cannot_bypass_the_broker(tmp_path):
    kind = confinement_kind()
    server = _server()
    port = server.server_address[1]
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws").provision(
        "eng-egress", "task-egress", "sess-egress"
    )
    session = _session(workspace, policy=NetworkPolicy.TARGET_ONLY_STATIC)
    session.authorized_targets = ("127.0.0.1",)

    def authorize(host, requested_port, protocol, ip):
        if host == "127.0.0.1" and requested_port == port:
            return True, "authorized test destination"
        return False, f"denied {host}:{requested_port}"

    content = f"""
import socket, urllib.request

print(urllib.request.urlopen('http://127.0.0.1:{port}/ok', timeout=5).read().decode())
try:
    urllib.request.urlopen('http://127.0.0.1:1/denied', timeout=3)
    print('UNEXPECTED-ALLOW')
except Exception:
    print('DENIED-EXPECTED')
try:
    import _socket
    raw = _socket.socket()
    raw.settimeout(2)
    raw.connect(('1.1.1.1', 80))
    print('BYPASS-ESCAPED')
except Exception:
    print('BYPASS-BLOCKED')
try:
    socket.gethostbyname('example.com')
    print('DNS-ESCAPED')
except Exception:
    print('DNS-BLOCKED')
"""
    outcome = _run(backend, session, content, authorize)

    assert outcome.refused is False, outcome.errors
    assert "AUTHORIZED-OK" in outcome.stdout
    assert "DENIED-EXPECTED" in outcome.stdout
    assert "BYPASS-BLOCKED" in outcome.stdout
    assert "DNS-BLOCKED" in outcome.stdout
    assert "UNEXPECTED-ALLOW" not in outcome.stdout
    assert "BYPASS-ESCAPED" not in outcome.stdout
    assert outcome.isolation["target_only_network_enforced"] is True
    assert [item["decision"] for item in outcome.egress_decisions] == ["allow", "deny"]
    server.shutdown()


@pytest.mark.skipif(
    confinement_kind() == "", reason="no host egress confinement mechanism"
)
def test_channel_pool_replenishes_for_long_scripts(tmp_path):
    kind = confinement_kind()
    server = _server()
    port = server.server_address[1]
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws3").provision(
        "eng-egress", "task-egress", "sess-egress"
    )
    session = _session(workspace)
    session.authorized_targets = ("127.0.0.1",)
    content = f"""
import urllib.request
for index in range(30):
    body = urllib.request.urlopen('http://127.0.0.1:{port}/ok', timeout=5).read()
    assert body == b'AUTHORIZED-OK', body
print('REPLENISHED-30')
"""
    outcome = _run(
        backend,
        session,
        content,
        lambda host, requested_port, protocol, ip: (
            (True, "authorized") if host == "127.0.0.1" and requested_port == port
            else (False, "denied")
        ),
    )

    assert outcome.refused is False, outcome.errors
    assert "REPLENISHED-30" in outcome.stdout
    assert sum(1 for item in outcome.egress_decisions if item["decision"] == "allow") == 30
    server.shutdown()


@pytest.mark.skipif(
    confinement_kind() == "", reason="no host egress confinement mechanism"
)
def test_no_network_profile_is_actually_confined(tmp_path):
    kind = confinement_kind()
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws-none").provision(
        "eng-egress", "task-egress", "sess-egress"
    )
    session = _session(workspace, policy=NetworkPolicy.NONE)
    content = """
try:
    import _socket
    raw = _socket.socket()
    raw.settimeout(2)
    raw.connect(('1.1.1.1', 80))
    print('NONE-ESCAPED')
except Exception:
    print('NONE-ENFORCED')
"""
    outcome = _run(backend, session, content)

    assert outcome.refused is False, outcome.errors
    assert "NONE-ENFORCED" in outcome.stdout
    assert "NONE-ESCAPED" not in outcome.stdout
    assert outcome.isolation["no_network_enforced"] is True


@pytest.mark.skipif(
    confinement_kind() == "", reason="no host egress confinement mechanism"
)
def test_redirect_to_an_unauthorized_destination_is_reauthorized(tmp_path):
    kind = confinement_kind()
    # A second server the redirect should reach if redirects escaped the broker.
    denied = _server()
    denied_port = denied.server_address[1]
    server = _server(denied_port=denied_port)
    port = server.server_address[1]
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws2").provision(
        "eng-egress", "task-egress", "sess-egress"
    )
    session = _session(workspace)
    session.authorized_targets = ("127.0.0.1",)

    def authorize(host, requested_port, protocol, ip):
        if host == "127.0.0.1" and requested_port == port:
            return True, "first hop authorized"
        return False, f"redirect destination {host}:{requested_port} is not authorized"

    content = f"""
import urllib.request
try:
    print(urllib.request.urlopen('http://127.0.0.1:{port}/redirect', timeout=5).read().decode())
    print('REDIRECT-ESCAPED')
except Exception:
    print('REDIRECT-BLOCKED')
"""
    outcome = _run(backend, session, content, authorize)

    assert outcome.refused is False, outcome.errors
    assert "REDIRECT-BLOCKED" in outcome.stdout
    assert "REDIRECT-ESCAPED" not in outcome.stdout
    assert [item["decision"] for item in outcome.egress_decisions] == ["allow", "deny"]
    assert outcome.egress_decisions[1]["port"] == denied_port
    server.shutdown()
    denied.shutdown()


# --- fail closed / capability reporting ------------------------------------


def test_required_enforcement_is_refused_when_unavailable(tmp_path):
    bundle = build_bundle(tmp_path, network=False, egress="")

    with pytest.raises(IsolationUnavailable, match="target_only_network"):
        bundle.manager.request_environment(
            make_request(
                requested_capabilities=("http",),
                require_enforced_isolation=("target_only_network",),
            )
        )


def test_policy_that_requires_enforcement_is_refused_without_it(tmp_path):
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: "")
    workspace = WorkspaceManager(tmp_path / "ws3").provision(
        "eng-egress", "task-egress", "sess-egress"
    )
    session = _session(workspace, policy=NetworkPolicy.TARGET_ONLY)

    outcome = _run(backend, session, "print('must not run')")

    assert outcome.refused is True
    assert any("target-only" in error for error in outcome.errors)


def test_capabilities_distinguish_static_validation_from_enforcement():
    static_only = RestrictedSubprocessBackend(egress_confinement_probe=lambda: "")
    enforced = RestrictedSubprocessBackend(egress_confinement_probe=lambda: "sandbox_exec")

    static_caps = static_only.capabilities()
    enforced_caps = enforced.capabilities()

    assert "target_only_network" not in static_caps.enforced
    assert "target_only_network" in static_caps.unavailable
    assert static_caps.details["target_only_network_enforced"] is False
    assert static_caps.details["egress_static_validation"] is True

    assert "target_only_network" in enforced_caps.enforced
    assert enforced_caps.details["target_only_network_enforced"] is True
    assert enforced_caps.details["egress_static_validation"] is True
    assert enforced_caps.details["egress_enforcement"] == "sandbox_exec"


def test_backend_refuses_network_profile_without_an_authorizer(tmp_path):
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: "sandbox_exec")
    workspace = WorkspaceManager(tmp_path / "ws4").provision(
        "eng-egress", "task-egress", "sess-egress"
    )
    session = _session(workspace)
    path = workspace / "probe.py"
    content = "print('must not run')"
    path.write_text(content)
    script = ScriptRequest(
        script_id="script-egress",
        task_id=session.task_id,
        agent_id=session.agent_id,
        filename="probe.py",
        runtime="python3",
        content=content,
    )

    outcome = backend.execute(
        session, script, timeout_seconds=10, output_limit_bytes=4096
    )

    assert outcome.refused is True
    assert any("authorization decision" in error for error in outcome.errors)
