"""Current-authorization checks for every CONNECT and every live tunnel.

The broker must not authorize a long-running worker from the decision that was
taken at dispatch. These tests exercise the real broker and the manager's real
authorize callback against mutable policies, so expiry, revocation, a closed
window and an unreachable authority are observed at connection time.
"""

from __future__ import annotations

import socket
import threading
import time
from types import SimpleNamespace

from aee import (
    AEEManager,
    RestrictedSubprocessBackend,
    TaskArtifactStore,
    WorkspaceManager,
)
from aee.contracts import EnvironmentSession, ExecutionProfile, NetworkPolicy
from aee.target_egress import TargetEgressBroker


class _Policy:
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


def _session(targets: tuple[str, ...], *, correlation_id: str = "") -> EnvironmentSession:
    return EnvironmentSession(
        session_id="sess-revalidate",
        engagement_id="eng-revalidate",
        task_id="task-revalidate",
        agent_id="agent-revalidate",
        profile=_profile(),
        backend_type="restricted_subprocess",
        workspace_path="/tmp",
        created_at=0.0,
        correlation_id=correlation_id,
        authorized_targets=targets,
    )


def _authorizer(
    policy,
    *,
    targets: tuple[str, ...] = ("example.com",),
    resolver=None,
    scope_validator_factory=None,
    name: str = "revalidate",
):
    manager = AEEManager(
        workspace_manager=WorkspaceManager(f"/tmp/argus-revalidate-ws-{name}"),
        backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: ""),
        artifact_store=TaskArtifactStore(f"/tmp/argus-revalidate-artifacts-{name}"),
        egress_policy_resolver=resolver
        if resolver is not None
        else (lambda _engagement: policy),
        scope_validator_factory=scope_validator_factory,
    )
    return manager._make_egress_authorizer(_session(targets))


def test_authorization_valid_at_dispatch_is_still_checked_at_connect():
    policy = _Policy()
    calls = {"count": 0}

    def resolver(_engagement):
        calls["count"] += 1
        return policy

    authorize = _authorizer(policy, resolver=resolver)

    first, first_reason = authorize("example.com", 443, "https", "93.184.216.34")
    second, second_reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert first is True, first_reason
    assert second is True, second_reason
    # Evaluated once per CONNECT, not once at dispatch.
    assert calls["count"] == 2


def test_authorization_expires_between_dispatch_and_connect():
    policy = _Policy()
    authorize = _authorizer(policy)
    allowed, _ = authorize("example.com", 443, "https", "93.184.216.34")
    assert allowed is True

    policy.execution = False
    policy.execution_reason = "the engagement policy expired at 2026-12-09T00:00:00Z"

    denied, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert denied is False
    assert "expired" in reason


def test_authorization_is_revoked_between_two_connects():
    policy = _Policy()
    authorize = _authorizer(policy)
    assert authorize("example.com", 443, "https", "93.184.216.34")[0] is True

    policy.targets = False
    policy.target_reason = "the target was removed from the engagement scope"

    denied, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert denied is False
    assert "removed" in reason


def test_authorization_window_closes_during_execution():
    policy = _Policy()
    authorize = _authorizer(policy)
    assert authorize("example.com", 443, "https", "93.184.216.34")[0] is True

    policy.execution = False
    policy.execution_reason = "the current time is outside every permitted testing window"

    denied, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert denied is False
    assert "testing window" in reason


def test_a_previously_authorized_destination_becomes_unauthorized():
    policy = _Policy()
    authorize = _authorizer(policy)
    assert authorize("example.com", 443, "https", "93.184.216.34")[0] is True

    policy.targets = False
    policy.target_reason = "the engagement policy no longer authorizes this host"

    denied, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert denied is False
    assert "no longer authorizes" in reason


def test_authorization_lookup_failure_denies_and_never_uses_the_snapshot():
    calls = {"count": 0}

    def resolver(_engagement):
        calls["count"] += 1
        if calls["count"] == 1:
            return _Policy()
        raise RuntimeError("scope authority is unreachable")

    authorize = _authorizer(None, resolver=resolver)
    assert authorize("example.com", 443, "https", "93.184.216.34")[0] is True

    denied, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert denied is False
    assert "could not be evaluated" in reason
    assert "unreachable" in reason
    assert calls["count"] == 2


def test_scope_validator_is_recreated_for_each_connect():
    state = {"scope_allowed": True}

    class _Validator:
        def validate_target(self, _target):
            if not state["scope_allowed"]:
                raise ValueError("the target was removed from the engagement scope")
            return True

    policy = _Policy()
    authorize = _authorizer(
        policy,
        scope_validator_factory=lambda _engagement: _Validator(),
    )
    assert authorize("example.com", 443, "https", "93.184.216.34")[0] is True

    state["scope_allowed"] = False

    denied, reason = authorize("example.com", 443, "https", "93.184.216.34")

    assert denied is False
    assert "removed" in reason


# --- broker: new connections after expiry ----------------------------------


def _echo_server():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                data = conn.recv(64)
                conn.sendall(data.upper())
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener


def _channel(broker: TargetEgressBroker, index: int = 0) -> socket.socket:
    return socket.socket(fileno=broker.child_fds()[index])


def _read_line(sock: socket.socket) -> str:
    data = bytearray()
    while not data.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        data.extend(chunk)
    return data.decode("utf-8", errors="replace").strip()


def test_long_running_worker_cannot_connect_after_expiry():
    listener = _echo_server()
    port = listener.getsockname()[1]
    state = {"enabled": True, "reason": "authorized"}

    def authorize(_host, _port, _protocol, _ip):
        return state["enabled"], state["reason"]

    broker = TargetEgressBroker(
        authorize,
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", (h, p))],
        connector=socket.create_connection,
        pool_size=4,
    )
    broker.start()
    try:
        first = _channel(broker)
        first.sendall(f"CONNECT 127.0.0.1 {port}\n".encode())
        assert _read_line(first) == "OK"
        first.close()

        # The worker is still running; the policy expires before its next
        # connection. This is a new CONNECT, not a reuse of the first decision.
        state["enabled"] = False
        state["reason"] = "the engagement policy expired"

        second = _channel(broker, 1)
        second.sendall(f"CONNECT 127.0.0.1 {port}\n".encode())
        denied = _read_line(second)
        second.close()
    finally:
        broker.close()
        listener.close()

    assert denied.startswith("DENY")
    assert "expired" in denied
    # The allowed connection records its pre-connect decision and its observed
    # result; the refused one has only the denial.
    assert [item.decision for item in broker.decisions] == ["allow", "allow", "deny"]
    assert [item.kind for item in broker.decisions] == ["decision", "result", "decision"]


def test_established_tunnel_is_closed_when_authorization_is_revoked():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted = threading.Event()
    release = threading.Event()

    def hold():
        conn, _ = listener.accept()
        accepted.set()
        release.wait(5)
        try:
            conn.sendall(b"still-here")
        except OSError:
            pass
        conn.close()

    threading.Thread(target=hold, daemon=True).start()
    state = {"enabled": True}

    def authorize(_host, _port, _protocol, _ip):
        if state["enabled"]:
            return True, "authorized"
        return False, "authorization was revoked"

    broker = TargetEgressBroker(
        authorize,
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", (h, p))],
        connector=socket.create_connection,
        revalidate=authorize,
        revalidate_interval=0.05,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel(broker)
        channel.sendall(f"CONNECT 127.0.0.1 {port}\n".encode())
        assert _read_line(channel) == "OK"
        assert accepted.wait(2)

        state["enabled"] = False
        channel.settimeout(3)
        assert channel.recv(64) == b""

        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and len(broker.decisions) < 2:
            time.sleep(0.02)
        channel.close()
    finally:
        release.set()
        broker.close()
        listener.close()

    assert [item.decision for item in broker.decisions] == ["allow", "allow", "deny"]
    assert [item.kind for item in broker.decisions] == ["decision", "result", "revoked"]
    assert "tunnel closed" in broker.decisions[2].reason
    assert "revoked" in broker.decisions[2].reason
