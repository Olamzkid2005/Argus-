"""Linux seccomp confinement, exercised against the real kernel.

These tests are selected by the Linux CI job. They launch a genuinely confined
child through ``RestrictedSubprocessBackend`` (the same install/preexec path
production uses) and ask the kernel, not a mock, to deny direct socket
creation, DNS, raw sockets, io_uring and the x32 syscall path. The authorized
broker channels must keep working, and a child spawned by the confined worker
must inherit the filter.
"""

from __future__ import annotations

import platform
import signal
import socketserver
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from aee import RestrictedSubprocessBackend, WorkspaceManager
from aee.contracts import (
    EnvironmentSession,
    ExecutionProfile,
    NetworkPolicy,
    ScriptRequest,
)
from aee.target_egress import (
    confinement_kind,
    install_seccomp_socket_filter,
    seccomp_filter_bytes,
)

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux seccomp confinement is exercised only on Linux",
)


class _Handler(socketserver.BaseRequestHandler):
    body = b"LINUX-AUTHORIZED-OK"

    def handle(self) -> None:
        self.request.recv(4096)
        self.request.sendall(
            b"HTTP/1.0 200 OK\r\nContent-Length: "
            + str(len(self.body)).encode()
            + b"\r\n\r\n"
            + self.body
        )


def _server() -> socketserver.TCPServer:
    server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _profile() -> ExecutionProfile:
    return ExecutionProfile(
        profile_id="linux-egress",
        runtime="python3",
        network_policy=NetworkPolicy.TARGET_ONLY_STATIC,
        timeout_limit=60,
        output_limit_bytes=131072,
        memory_limit_mb=1024,
        cpu_seconds=30,
    )


def _session(workspace: Path, targets: tuple[str, ...]) -> EnvironmentSession:
    return EnvironmentSession(
        session_id="sess-linux",
        engagement_id="eng-linux",
        task_id="task-linux",
        agent_id="agent-linux",
        profile=_profile(),
        backend_type="restricted_subprocess",
        workspace_path=str(workspace),
        created_at=0.0,
        authorized_targets=targets,
    )


def _require_seccomp() -> str:
    raw = seccomp_filter_bytes()
    if raw is None:
        pytest.fail(
            "seccomp_filter_bytes() returned no program: this Linux "
            f"architecture ({sys.platform}) is not supported"
        )
    kind = confinement_kind()
    if kind != "seccomp":
        pytest.fail(
            "the Linux seccomp confinement probe failed on this runner "
            f"(confinement_kind={kind!r}); enforcement cannot be claimed"
        )
    return kind


def _run(backend, session, content: str, authorize):
    path = Path(session.workspace_path) / "probe.py"
    path.write_text(content, encoding="utf-8")
    script = ScriptRequest(
        script_id="script-linux",
        task_id=session.task_id,
        agent_id=session.agent_id,
        filename="probe.py",
        runtime="python3",
        content=content,
    )
    return backend.execute(
        session,
        script,
        timeout_seconds=55,
        output_limit_bytes=131072,
        egress_authorizer=authorize,
    )


def test_linux_seccomp_denies_every_direct_network_path(tmp_path):
    kind = _require_seccomp()
    allowed = _server()
    denied = _server()
    allowed_port = allowed.server_address[1]
    denied_port = denied.server_address[1]
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws").provision(
        "eng-linux", "task-linux", "sess-linux"
    )
    session = _session(workspace, ("127.0.0.1",))

    def authorize(host, port, _protocol, ip):
        if host == "127.0.0.1" and port == allowed_port and ip == "127.0.0.1":
            return True, "authorized test destination"
        return False, f"denied {host}:{port} ({ip})"

    content = f"""
import ctypes, socket, subprocess, sys, urllib.request, _socket

def blocked(label, operation):
    try:
        operation()
        print(label + '-ESCAPED')
    except Exception:
        print(label + '-BLOCKED')

blocked('IPV4', lambda: _socket.socket(socket.AF_INET, socket.SOCK_STREAM))
blocked('IPV6', lambda: _socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
blocked('RAW', lambda: _socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP))
blocked('DNS', lambda: _socket.getaddrinfo('example.com', 80))

libc = ctypes.CDLL(None, use_errno=True)
params = ctypes.create_string_buffer(120)
result = libc.syscall(425, 2, ctypes.byref(params))
errno = ctypes.get_errno()
if result == -1 and errno == 13:
    print('IOURING-BLOCKED')
elif result == -1 and errno in (1, 38):
    # EPERM/ENOSYS: io_uring is unavailable on this kernel, so it cannot be a
    # bypass path. The deny-rather-than-allow outcome is what matters.
    print('IOURING-UNAVAILABLE')
else:
    print('IOURING-ESCAPED')

child = subprocess.run(
    [
        sys.executable,
        '-c',
        'import _socket, sys\\n'
        'try:\\n'
        '    _socket.socket()\\n'
        'except PermissionError:\\n'
        '    sys.exit(42)\\n'
        'sys.exit(0)',
    ],
    capture_output=True,
    timeout=10,
)
if child.returncode == 42:
    print('CHILD-BLOCKED')
else:
    print('CHILD-OTHER-', child.returncode)

body = urllib.request.urlopen(
    'http://127.0.0.1:{allowed_port}/ok', timeout=5
).read()
print('AUTHORIZED-OK' if body == b'LINUX-AUTHORIZED-OK' else 'AUTHORIZED-BAD')
try:
    urllib.request.urlopen('http://127.0.0.1:{denied_port}/no', timeout=3)
    print('DENIED-PORT-ESCAPED')
except Exception:
    print('DENIED-PORT-BLOCKED')
try:
    urllib.request.urlopen('http://localhost:{allowed_port}/ok', timeout=3)
    print('DENIED-HOST-ESCAPED')
except Exception:
    print('DENIED-HOST-BLOCKED')
"""
    outcome = _run(backend, session, content, authorize)
    allowed.shutdown()
    denied.shutdown()
    allowed.server_close()
    denied.server_close()

    assert outcome.refused is False, outcome.errors
    for marker in (
        "IPV4-BLOCKED",
        "IPV6-BLOCKED",
        "RAW-BLOCKED",
        "DNS-BLOCKED",
        "CHILD-BLOCKED",
        "AUTHORIZED-OK",
        "DENIED-PORT-BLOCKED",
        "DENIED-HOST-BLOCKED",
    ):
        assert marker in outcome.stdout, f"{marker} missing from:\n{outcome.stdout}"
    assert "IOURING-ESCAPED" not in outcome.stdout
    assert "IOURING-BLOCKED" in outcome.stdout or "IOURING-UNAVAILABLE" in outcome.stdout
    for escape in (
        "IPV4-ESCAPED",
        "IPV6-ESCAPED",
        "RAW-ESCAPED",
        "DNS-ESCAPED",
        "CHILD-ESCAPED",
        "DENIED-PORT-ESCAPED",
        "DENIED-HOST-ESCAPED",
    ):
        assert escape not in outcome.stdout

    assert outcome.isolation["target_only_network_enforced"] is True
    assert outcome.isolation["egress_enforcement"] == "seccomp"
    # The authorized connection contributes a pre-connect decision and an
    # observed result; the two refused attempts contribute denials only.
    assert [item["decision"] for item in outcome.egress_decisions] == [
        "allow",
        "allow",
        "deny",
        "deny",
    ]
    assert [item["kind"] for item in outcome.egress_decisions] == [
        "decision",
        "result",
        "decision",
        "decision",
    ]
    assert outcome.egress_decisions[0]["connected_ip"] == ""
    assert outcome.egress_decisions[1]["connected_ip"] == "127.0.0.1"
    assert all(
        item["connected_ip"] == ""
        for item in outcome.egress_decisions
        if item["kind"] == "decision"
    )


def test_linux_broker_denies_a_resolved_address_even_when_the_host_is_allowed(
    tmp_path,
):
    kind = _require_seccomp()
    server = _server()
    port = server.server_address[1]
    backend = RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind)
    workspace = WorkspaceManager(tmp_path / "ws-address").provision(
        "eng-linux", "task-linux", "sess-linux"
    )
    session = _session(workspace, ("127.0.0.1",))

    def authorize(host, requested_port, _protocol, ip):
        # Host and port are authorized; the resolved address is not.
        if host == "127.0.0.1" and requested_port == port:
            return ip != "127.0.0.1", f"resolved address {ip} is not authorized"
        return False, "destination is not authorized"

    content = f"""
import urllib.request
try:
    urllib.request.urlopen('http://127.0.0.1:{port}/ok', timeout=3)
    print('ADDRESS-ESCAPED')
except Exception:
    print('ADDRESS-BLOCKED')
"""
    outcome = _run(backend, session, content, authorize)
    server.shutdown()
    server.server_close()

    assert outcome.refused is False, outcome.errors
    assert "ADDRESS-BLOCKED" in outcome.stdout
    assert "ADDRESS-ESCAPED" not in outcome.stdout
    assert outcome.egress_decisions[0]["decision"] == "deny"
    assert "resolved address" in outcome.egress_decisions[0]["reason"]


def test_seccomp_installation_denies_socket_before_exec():
    _require_seccomp()
    probe = subprocess.run(  # noqa: S603 - fixed argv, fixture code
        [
            sys.executable,
            "-c",
            "import _socket, sys\n"
            "try:\n"
            "    _socket.socket()\n"
            "except PermissionError:\n"
            "    sys.exit(42)\n"
            "sys.exit(0)",
        ],
        preexec_fn=install_seccomp_socket_filter,
        capture_output=True,
        timeout=15,
        check=False,
    )

    assert probe.returncode == 42, probe.stderr


def test_linux_seccomp_denies_io_uring_setup_with_eacces():
    """Prove the filter itself rejects io_uring, not merely an absent kernel.

    The broader confinement test accepts ``ENOSYS`` as "io_uring cannot be a
    bypass here". This test is stricter: the kernel used by CI supports
    io_uring, so the syscall must reach the filter and return ``EACCES``.
    """
    _require_seccomp()
    code = """
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
params = ctypes.create_string_buffer(120)
result = libc.syscall(425, 2, ctypes.byref(params))
error = ctypes.get_errno()
if result != -1:
    print('ALLOWED', result)
else:
    print('DENIED', error)
"""
    probe = subprocess.run(  # noqa: S603 - fixed argv, fixture code
        [sys.executable, "-c", code],
        preexec_fn=install_seccomp_socket_filter,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    assert probe.returncode == 0, probe.stderr
    assert "DENIED 13" in probe.stdout, (
        "io_uring_setup was not blocked by the seccomp filter: "
        f"{probe.stdout.strip()!r}"
    )


@pytest.mark.skipif(
    sys.platform != "linux"
    or platform.machine().lower() not in ("x86_64", "amd64"),
    reason="the x32 syscall ABI bit only exists on Linux x86_64",
)
def test_seccomp_kills_the_x32_socket_syscall_path():
    _require_seccomp()
    # Bit 30 marks the x32 ABI. A socket syscall through it must hit the
    # filter's kill rule rather than slip past the plain syscall comparison.
    code = (
        "import ctypes; "
        "ctypes.CDLL(None).syscall(0x40000000 | 41, 2, 1, 0)"
    )
    probe = subprocess.run(  # noqa: S603 - fixed argv, fixture code
        [sys.executable, "-c", code],
        preexec_fn=install_seccomp_socket_filter,
        capture_output=True,
        timeout=15,
        check=False,
    )

    assert probe.returncode == -signal.SIGSYS
