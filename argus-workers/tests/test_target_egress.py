"""Enforced target-only egress: authorization, bypass and fail-closed tests.

The unit tests exercise the manager's destination decision (the single existing
scope/policy authority) and the tunnel broker. The integration tests run a real
confined child on a host that offers sandbox-exec or seccomp; on a host with
neither they assert the fail-closed contract instead of pretending enforcement.
"""

from __future__ import annotations

import http.server
import socket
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


class _Policy:
    """A current-authorization stub: execution gate plus target decision."""

    def __init__(
        self,
        *,
        execution: bool = True,
        targets: bool = True,
        execution_reason: str = "allowed",
        target_reason: str = "prohibited by engagement policy",
    ) -> None:
        self.execution = execution
        self.targets = targets
        self.execution_reason = execution_reason
        self.target_reason = target_reason

    def check_execution(self, **_kwargs):
        return SimpleNamespace(
            allowed=self.execution,
            reason="" if self.execution else self.execution_reason,
        )

    def check_target(self, _host, port=None, scheme=None):
        return SimpleNamespace(
            allowed=self.targets,
            reason="" if self.targets else self.target_reason,
        )


def _manager(policy, name: str) -> AEEManager:
    return AEEManager(
        workspace_manager=WorkspaceManager(f"/tmp/argus-egress-unit-ws-{name}"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore(f"/tmp/argus-egress-unit-artifacts-{name}"),
        egress_policy_resolver=lambda _engagement: policy,
    )


def _manager_session(targets: tuple[str, ...]) -> EnvironmentSession:
    session = _session(Path("/tmp"), policy=NetworkPolicy.TARGET_ONLY_STATIC)
    session.authorized_targets = targets
    return session


def test_public_destination_inside_authorized_scope_is_allowed():
    manager = _manager(_Policy(), "allow")
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session)

    allowed, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert allowed is True, reason


def test_unauthorized_host_is_denied():
    manager = _manager(_Policy(), "host")
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session)

    allowed, reason = authorize("evil.test", 443, "https", "93.184.216.34")

    assert allowed is False
    assert "outside" in reason


def test_dns_rebinding_to_loopback_is_denied_even_for_an_authorized_host():
    manager = _manager(_Policy(), "rebind")
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session)

    allowed, reason = authorize("example.com", 80, "http", "127.0.0.1")
    private, private_reason = authorize("example.com", 80, "http", "10.0.0.5")

    assert allowed is False
    assert "explicitly authorized" in reason
    assert private is False
    assert "explicitly authorized" in private_reason


def test_loopback_is_allowed_only_when_the_scope_names_it(monkeypatch):
    manager = _manager(_Policy(), "loopback")
    authorize = manager._make_egress_authorizer(
        _manager_session(("127.0.0.1",))
    )

    # An explicit scope grant alone is not enough: the operator must also have
    # opted in to internal targets.
    monkeypatch.delenv("ARGUS_ALLOW_INTERNAL_TARGETS", raising=False)
    without_opt_in, without_reason = authorize(
        "127.0.0.1", 8080, "http", "127.0.0.1"
    )
    assert without_opt_in is False
    assert "opt-in" in without_reason

    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    allowed, reason = authorize("127.0.0.1", 8080, "http", "127.0.0.1")

    assert allowed is True, reason


def test_cloud_metadata_is_never_authorized_even_when_named():
    manager = _manager(_Policy(), "meta")
    authorize = manager._make_egress_authorizer(
        _manager_session(("169.254.169.254",))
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
    manager = _manager(_Policy(), "port")
    session = _manager_session(("https://example.com:8443",))
    authorize = manager._make_egress_authorizer(session)

    allowed, _ = authorize("example.com", 8443, "https", "93.184.216.34")
    wrong_port, _ = authorize("example.com", 80, "http", "93.184.216.34")

    assert allowed is True
    assert wrong_port is False


def test_engagement_policy_refusal_is_the_broker_decision():
    manager = _manager(
        _Policy(targets=False, target_reason="prohibited by engagement policy"),
        "deny",
    )
    session = _manager_session(("example.com",))
    authorize = manager._make_egress_authorizer(session)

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

    # One connection produces a pre-connect decision and an observed result,
    # sharing one network identity. The decision cannot carry the peer address
    # (nothing is connected yet); the result does.
    assert [item["kind"] for item in decisions] == ["decision", "result"]
    assert [item["decision"] for item in decisions] == ["allow", "allow"]
    assert decisions[0]["connected_ip"] == ""
    assert decisions[0]["candidate_ip"] == "127.0.0.1"
    assert decisions[1]["connected_ip"] == "127.0.0.1"
    assert decisions[0]["network_request_id"] == decisions[1]["network_request_id"]
    assert decisions[1]["connected_ip"] in decisions[0]["resolved_ips"]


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


def test_broker_persists_the_allow_decision_before_connecting():
    order: list[str] = []

    def sink(record):
        order.append(f"audit:{record['kind']}:{record['connected_ip']}")

    def connector(address, _timeout):
        order.append(f"connect:{address[0]}")
        listener = socket.socket()
        listener.bind((address[0], 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=2)
        conn, _ = listener.accept()
        conn.close()
        listener.close()
        return client

    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (True, "allowed"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("127.0.0.1", p))],
        connector=connector,
        on_decision=sink,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        channel.sendall(b"CONNECT 127.0.0.1 9\n")
        assert _read_line(channel) == "OK"
        channel.close()
    finally:
        broker.close()

    assert order[0] == "audit:decision:"  # persisted first, with no peer
    assert order[1] == "connect:127.0.0.1"
    assert order[2] == "audit:result:127.0.0.1"  # observed peer afterwards


def test_broker_refuses_when_the_allow_decision_cannot_be_persisted():
    dialed = []

    def sink(_record):
        raise OSError("journal unavailable")

    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (True, "allowed"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("127.0.0.1", p))],
        connector=lambda address, timeout: dialed.append(address) or (_ for _ in ()).throw(OSError("stop")),
        on_decision=sink,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        channel.sendall(b"CONNECT 127.0.0.1 9\n")
        response = _read_line(channel)
        channel.close()
    finally:
        broker.close()

    assert response.startswith("DENY")
    assert "could not be journaled" in response
    assert dialed == []
    assert broker.audit_failures >= 1


def test_broker_denial_survives_audit_failure():
    def sink(_record):
        raise OSError("journal unavailable")

    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (False, "not authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("203.0.113.10", p))],
        connector=lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not dial")),
        on_decision=sink,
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
    assert "could not be journaled" in response
    assert broker.audit_failures >= 1


def test_broker_gives_each_fallback_candidate_its_own_identity():
    import socket as socket_module

    listener = socket_module.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    dialed = []

    def connector(address, _timeout):
        dialed.append(address[0])
        if address[0] == "192.0.2.1":
            # TEST-NET-1 is never a real service: this attempt must fail.
            raise OSError("first candidate refuses")
        return socket_module.create_connection(address, timeout=2)

    decisions = []
    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (True, "authorized"),
        resolver=lambda h, p, *a, **k: [
            (2, 1, 6, "", ("192.0.2.1", p)),
            (2, 1, 6, "", ("127.0.0.1", p)),
        ],
        connector=connector,
        on_decision=decisions.append,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        # A hostname, not an IP literal: a literal skips the resolver and would
        # never exercise the multi-address fallback.
        channel.sendall(f"CONNECT multi.test {port}\n".encode())
        assert _read_line(channel) == "OK"
        channel.close()
    finally:
        broker.close()
        listener.close()

    assert dialed == ["192.0.2.1", "127.0.0.1"]
    assert [item["candidate_ip"] for item in decisions] == [
        "192.0.2.1",
        "192.0.2.1",
        "127.0.0.1",
        "127.0.0.1",
    ]
    assert [item["kind"] for item in decisions] == [
        "decision",
        "result",
        "decision",
        "result",
    ]
    assert [item["outcome"] for item in decisions if item["kind"] == "result"] == [
        "connect_failed",
        "connected",
    ]
    # Each attempt has its own identity; the failed one never claims a peer.
    identities = [item["network_request_id"] for item in decisions]
    assert identities[0] == identities[1]
    assert identities[2] == identities[3]
    assert identities[0] != identities[2]
    assert decisions[1]["connected_ip"] == ""
    assert decisions[3]["connected_ip"] == "127.0.0.1"


def test_broker_does_not_dial_a_candidate_whose_decision_cannot_be_persisted():
    dialed = []

    def failing_sink(_record):
        raise OSError("journal unavailable")

    broker = TargetEgressBroker(
        lambda host, p, protocol, ip: (True, "authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("192.0.2.1", p))],
        connector=lambda address, _timeout: dialed.append(address[0]),
        on_decision=failing_sink,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel_socket(broker)
        channel.sendall(b"CONNECT multi.test 80\n")
        response = _read_line(channel)
        channel.close()
    finally:
        broker.close()

    assert response.startswith("DENY")
    assert dialed == []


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
    # The authorized connection has a decision and a result; the refused one
    # has only a denial (nothing was ever dialed for it).
    assert [item["decision"] for item in outcome.egress_decisions] == [
        "allow",
        "allow",
        "deny",
    ]
    assert [item["kind"] for item in outcome.egress_decisions] == [
        "decision",
        "result",
        "decision",
    ]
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
    # Each of the 30 connections has its own identity with one decision and
    # one result: 60 allow records, no shared identity between connections.
    allow_records = [
        item for item in outcome.egress_decisions if item["decision"] == "allow"
    ]
    assert len(allow_records) == 60
    identities = {item["network_request_id"] for item in allow_records}
    assert len(identities) == 30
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
    assert [item["decision"] for item in outcome.egress_decisions] == [
        "allow",
        "allow",
        "deny",
    ]
    # The redirect hop is a second, independently identified attempt.
    assert outcome.egress_decisions[2]["port"] == denied_port
    assert (
        outcome.egress_decisions[0]["network_request_id"]
        != outcome.egress_decisions[2]["network_request_id"]
    )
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
