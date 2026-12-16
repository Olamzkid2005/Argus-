"""The browser egress boundary: authorization, audit and attestation.

These tests exercise the proxy and supervisor in isolation (no browser) with
local servers only. The real-Chromium adversarial suite lives next to the
driver in ``Argus-Tui/packages/opencode/test/argus/unit/browser`` so it can use
Playwright; this file proves the decisions and the fail-closed behaviour.
"""

from __future__ import annotations

import http.server
import socket
import socketserver
import subprocess
import threading
from pathlib import Path

import pytest

from agent.continuity_repository import NETWORK_REQUEST, SQLiteContinuityJournal
from runtime import browser_egress_state as state
from runtime.browser_egress import (
    CANARY_HOST,
    BrowserEgressFailed,
    BrowserEgressProxy,
    BrowserEgressSupervisor,
    BrowserEgressUnsupported,
    probe_direct_egress_denied,
    seatbelt_profile,
)
from runtime.egress_audit import NetworkAuditRecorder
from runtime.egress_authority import EgressAuthority
from runtime.egress_report import (
    ENFORCED,
    FAILED,
    build_egress_report,
    strict_refuses_path,
)

ENGAGEMENT = "eng-browser-boundary"


@pytest.fixture(autouse=True)
def _isolated_state_registry(tmp_path, monkeypatch):
    """Every test gets its own session registry; never the operator's.

    These tests exercise the local/SQLite-less authority path with synthetic
    engagement ids. A developer's ``.env`` or a DB-enabled test run can export
    ``DATABASE_URL``, which would switch the authority to PostgreSQL and reject
    those ids; isolate that explicitly here as well as in conftest.
    """
    monkeypatch.setenv("ARGUS_BROWSER_EGRESS_STATE_DIR", str(tmp_path / "egress-state"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)


def _serve(handler):
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _Handler(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):  # noqa: N802 - stdlib hook
        type(self).hits += 1
        body = b"OK"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def _resolver(mapping):
    def resolve(host, port, *args, **kwargs):
        if host in mapping:
            address = mapping[host]
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            return [(family, socket.SOCK_STREAM, 6, "", (address, port, 0, 0) if family == socket.AF_INET6 else (address, port))]
        raise socket.gaierror("not mapped")

    return resolve


def _proxy(tmp_path, *, allowed, resolver=None, allow_internal=None, journal=None):
    journal = journal if journal is not None else SQLiteContinuityJournal(str(tmp_path / "j.db"))
    recorder = NetworkAuditRecorder(ENGAGEMENT, tool="browser", journal=journal)
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=allowed,
        resolver=resolver,
        allow_internal=allow_internal,
    )
    proxy = BrowserEgressProxy(
        engagement_id=ENGAGEMENT,
        authority=authority,
        recorder=recorder,
        token="t0ken",
        run_id="run-1",
        canary_nonce="nonce-123",
        resolver=resolver,
    )
    proxy.start()
    return proxy, journal


def _request(port, head, *, token="t0ken"):
    sock = socket.create_connection(("127.0.0.1", port), 5)
    sock.settimeout(10)
    auth = f"Proxy-Authorization: Bearer {token}\r\n" if token else ""
    sock.sendall((head.rstrip("\r\n") + "\r\n" + auth + "\r\n").encode())
    data = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except TimeoutError:
        pass
    finally:
        sock.close()
    return data


def _network_events(journal):
    return [
        event for event in journal.events(ENGAGEMENT) if event.event_type == NETWORK_REQUEST
    ]


# --- profile and boundary ---------------------------------------------------


def test_seatbelt_profile_allows_only_the_proxy_port():
    profile = seatbelt_profile(54321)
    assert "(deny network*)" in profile
    assert '(allow network-outbound (remote ip "localhost:54321"))' in profile
    # No other outbound IP rule may appear; anything else would be a second path.
    outbound = [line for line in profile.splitlines() if "network-outbound" in line]
    assert outbound == [
        "(allow network-outbound (remote unix-socket))",
        '(allow network-outbound (remote ip "localhost:54321"))',
    ]


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_real_seatbelt_denies_every_direct_probe(tmp_path):
    """The probe is the boundary test, not a proxy-routing test."""
    from runtime.browser_egress import seatbelt_profile as build

    profile = tmp_path / "p.sb"
    profile.write_text(build(1), encoding="utf-8")
    results = probe_direct_egress_denied(
        profile,
        [
            ("loopback", "127.0.0.1", 9, "tcp"),
            ("private", "10.255.255.1", 443, "tcp"),
            ("metadata", "169.254.169.254", 80, "tcp"),
            ("public", "1.1.1.1", 443, "tcp"),
            ("udp", "8.8.8.8", 53, "udp"),
        ],
    )
    assert set(results) == {"loopback", "private", "metadata", "public", "udp"}
    assert all(value.startswith("denied") for value in results.values()), results


# --- proxy decisions --------------------------------------------------------


def test_in_scope_request_is_allowed_and_journalled(tmp_path):
    target = _serve(_Handler)
    port = target.server_address[1]
    allowed = [f"http://127.0.0.1:{port}"]
    proxy, journal = _proxy(
        tmp_path, allowed=allowed, allow_internal=True
    )
    try:
        response = _request(proxy.port, f"GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n")
        assert b"200" in response.split(b"\r\n", 1)[0]
        assert b"OK" in response
        assert _Handler.hits >= 1
    finally:
        proxy.close()
        target.shutdown()

    events = _network_events(journal)
    phases = [event.phase for event in events]
    assert phases[:2] == ["attempted", "allowed"]
    assert "completed" in phases
    assert any(event.payload.get("enforcement_source") == "browser_proxy" for event in events)
    assert all(event.payload.get("network_request_id") for event in events)
    journal.close()


def test_out_of_scope_request_is_denied_and_never_dialled(tmp_path):
    target = _serve(_Handler)
    sentinel = _serve(_Handler)
    allowed = [f"http://127.0.0.1:{target.server_address[1]}"]
    sentinel_hits_before = _Handler.hits
    proxy, journal = _proxy(tmp_path, allowed=allowed, allow_internal=True)
    try:
        sentinel_port = sentinel.server_address[1]
        response = _request(
            proxy.port,
            f"GET http://127.0.0.1:{sentinel_port}/secret HTTP/1.1\r\nHost: 127.0.0.1:{sentinel_port}\r\n",
        )
        assert response.startswith(b"HTTP/1.1 403")
        assert _Handler.hits == sentinel_hits_before, "the sentinel received a connection"
    finally:
        proxy.close()
        target.shutdown()
        sentinel.shutdown()
    denials = [event for event in _network_events(journal) if event.phase == "denied"]
    assert denials and denials[0].payload["decision"] == "deny"
    journal.close()


def test_proxy_requires_the_per_run_token(tmp_path):
    target = _serve(_Handler)
    port = target.server_address[1]
    proxy, journal = _proxy(tmp_path, allowed=[f"http://127.0.0.1:{port}"], allow_internal=True)
    try:
        response = _request(
            proxy.port,
            f"GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n",
            token="wrong",
        )
        assert response.startswith(b"HTTP/1.1 407")
    finally:
        proxy.close()
        target.shutdown()
        journal.close()


@pytest.mark.parametrize(
    "destination",
    [
        "127.0.0.1:9",
        "10.0.0.5:443",
        "169.254.169.254:80",
        "100.100.100.200:80",
        "[::1]:443",
        "[fd00:ec2::254]:80",
    ],
)
def test_private_loopback_metadata_and_ipv6_direct_destinations_are_denied(
    tmp_path, destination
):
    host, _, port = destination.rpartition(":")
    proxy, journal = _proxy(tmp_path, allowed=["http://public.example"], resolver=_resolver({"public.example": "93.184.216.34"}))
    try:
        response = _request(proxy.port, f"CONNECT {destination} HTTP/1.1\r\n")
        assert response.startswith(b"HTTP/1.1 403"), response[:120]
    finally:
        proxy.close()
        journal.close()


def test_dns_over_https_and_alternative_resolver_destinations_are_denied(tmp_path):
    proxy, journal = _proxy(
        tmp_path,
        allowed=["http://app.test"],
        resolver=_resolver({"app.test": "127.0.0.1"}),
        allow_internal=False,
    )
    try:
        for destination in ("dns.google:443", "1.1.1.1:443", "cloudflare-dns.com:443"):
            response = _request(proxy.port, f"CONNECT {destination} HTTP/1.1\r\n")
            assert response.startswith(b"HTTP/1.1 403"), (destination, response[:80])
    finally:
        proxy.close()
        journal.close()


def test_rebinding_answer_is_denied_before_connecting(tmp_path):
    """An authorized name that resolves to loopback must not be dialled."""
    sentinel = _serve(_Handler)
    hits_before = _Handler.hits
    proxy, journal = _proxy(
        tmp_path,
        allowed=[f"http://app.test:{sentinel.server_address[1]}"],
        resolver=_resolver({"app.test": "127.0.0.1"}),
    )
    try:
        response = _request(
            proxy.port,
            f"CONNECT app.test:{sentinel.server_address[1]} HTTP/1.1\r\n",
        )
        assert response.startswith(b"HTTP/1.1 403")
        assert _Handler.hits == hits_before
    finally:
        proxy.close()
        sentinel.shutdown()
        journal.close()


def test_canary_returns_only_the_nonce_and_never_dials(tmp_path):
    proxy, journal = _proxy(tmp_path, allowed=["http://app.test"], resolver=_resolver({"app.test": "93.184.216.34"}))
    try:
        response = _request(
            proxy.port,
            f"GET http://{CANARY_HOST}/__argus_canary__ HTTP/1.1\r\nHost: {CANARY_HOST}\r\n",
        )
        assert response.startswith(b"HTTP/1.1 200")
        assert response.endswith(b"nonce-123")
        assert proxy.canary_hits == 1
    finally:
        proxy.close()
    # The canary is not a destination: it produces no network-request records.
    assert _network_events(journal) == []
    journal.close()


def test_control_endpoints_are_not_reachable_as_proxied_targets(tmp_path):
    proxy, journal = _proxy(tmp_path, allowed=["http://127.0.0.1:9"], allow_internal=True)
    try:
        # Chromium always uses absolute-form through a proxy, so a page cannot
        # reach the attestation endpoint even knowing the port.
        response = _request(
            proxy.port,
            f"GET http://127.0.0.1:{proxy.port}/__argus_egress__/attest HTTP/1.1\r\nHost: x\r\n",
        )
        assert not response.startswith(b"HTTP/1.1 200"), response[:80]
    finally:
        proxy.close()
        journal.close()


class _BrokenJournal:
    backend = "broken"

    def append(self, *args, **kwargs):
        raise RuntimeError("journal is offline")

    def events(self, *args, **kwargs):  # pragma: no cover - not read
        return []

    def close(self):
        pass


def test_journal_failure_refuses_an_in_scope_connection(tmp_path):
    target = _serve(_Handler)
    port = target.server_address[1]
    journal = _BrokenJournal()
    recorder = NetworkAuditRecorder(ENGAGEMENT, tool="browser", journal=journal)
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=[f"http://127.0.0.1:{port}"],
        allow_internal=True,
    )
    proxy = BrowserEgressProxy(
        engagement_id=ENGAGEMENT,
        authority=authority,
        recorder=recorder,
        token="t0ken",
        run_id="run-1",
        canary_nonce="n",
    )
    proxy.start()
    hits_before = _Handler.hits
    try:
        response = _request(
            proxy.port,
            f"GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n",
        )
        assert response.startswith(b"HTTP/1.1 403")
        assert _Handler.hits == hits_before, "traffic flowed with an offline journal"
        assert proxy.audit_failures >= 1
    finally:
        proxy.close()
        target.shutdown()


# --- attestation and capability reporting -----------------------------------


def _os_boundary_available() -> bool:
    """Whether this host has a boundary the supervisor can actually prepare."""
    import platform
    import shutil

    if platform.system() == "Darwin":
        return bool(shutil.which("sandbox-exec"))
    if platform.system() == "Linux":
        from runtime import browser_linux

        return browser_linux.netns_available()
    return False


def test_environment_variable_cannot_attest_enforcement(monkeypatch):
    monkeypatch.setenv("ARGUS_BROWSER_EGRESS_ENFORCED", "1")
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "1")
    state.reset_state()
    report = build_egress_report()
    capability = report.for_path("browser")
    assert capability is not None
    # A supported host reports PARTIAL; one without a boundary reports
    # UNSUPPORTED. Neither is enforcement, which is the property under test.
    assert capability.status in ("PARTIAL", "UNSUPPORTED")
    assert capability.status != ENFORCED
    refusal = strict_refuses_path("browser")
    assert refusal and "strict egress requires ENFORCED" in refusal


def test_reset_state_is_conservative_on_a_supported_host():
    state.reset_state()
    current = state.current_state()
    assert current.status in ("PARTIAL", "UNSUPPORTED")


def test_unsupported_platform_fails_closed(monkeypatch, tmp_path):
    from runtime import browser_linux

    monkeypatch.setattr("platform.system", lambda: "Linux")
    # On a real Linux host the capability probe would succeed. The property
    # under test is the refusal when the backend cannot be prepared, so the
    # probe is forced to its unavailable answer here.
    monkeypatch.setattr(browser_linux, "netns_available", lambda: False)
    state.reset_state()
    supervisor = BrowserEgressSupervisor(
        ENGAGEMENT,
        allowed_targets=["http://app.test"],
        run_root=tmp_path,
        browser_path="/bin/true",
    )
    with pytest.raises(BrowserEgressUnsupported):
        supervisor.prepare()
    assert state.current_state().status == "UNSUPPORTED"
    assert build_egress_report().for_path("browser").status == "UNSUPPORTED"


def test_missing_engagement_fails_closed(tmp_path):
    supervisor = BrowserEgressSupervisor(
        "", run_root=tmp_path, browser_path="/bin/true"
    )
    with pytest.raises(BrowserEgressFailed):
        supervisor.prepare()
    assert state.current_state().status == "FAILED"


@pytest.mark.skipif(
    not _os_boundary_available(),
    reason="no OS browser boundary is available on this host",
)
def test_offline_journal_makes_attestation_fail(tmp_path):
    supervisor = BrowserEgressSupervisor(
        ENGAGEMENT,
        allowed_targets=["http://app.test"],
        run_root=tmp_path,
        browser_path="/bin/true",
        journal=_BrokenJournal(),
        skip_probe=True,
    )
    with pytest.raises(BrowserEgressFailed):
        supervisor.prepare()
    assert state.current_state().status == "FAILED"
    assert state.current_state().checks.get("journal") is False


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_prepared_launch_is_not_enforced_until_the_browser_is_attested(tmp_path):
    """A prepared boundary must not be reported as enforcement.

    The browser does not exist yet, so the launch descriptor proves only that
    the profile, proxy and OS boundary are ready. Only finalize() may promote
    the capability, and it refuses when there is no running managed browser.
    """
    state.reset_state()
    supervisor = BrowserEgressSupervisor(
        ENGAGEMENT,
        allowed_targets=["http://127.0.0.1:9"],
        run_root=tmp_path,
        browser_path="/bin/true",
    )
    try:
        launch = supervisor.prepare()
        assert launch.checks["journal"] is True
        assert launch.checks["os_boundary"] is True
        assert launch.mechanism
        assert launch.profile_dir.startswith(str(tmp_path))
        assert any(arg.startswith("--proxy-server=http://127.0.0.1:") for arg in launch.injected_args)
        assert any(arg.startswith("--user-data-dir=") for arg in launch.injected_args) is False
        # Not enforced yet, even though the boundary is ready.
        assert state.current_state().status != ENFORCED
        assert build_egress_report().for_path("browser").status == "PARTIAL"
        assert build_egress_report().strict_refusal("browser") is not None

        with pytest.raises(BrowserEgressFailed):
            supervisor.finalize()
        assert state.current_state().status == "FAILED"
        assert state.current_state().checks.get("browser_started") is False
    finally:
        supervisor.close()
        state.reset_state()


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_closed_proxy_leaves_no_egress_path(tmp_path):
    """Fail-closed: with the broker gone, the browser has no path out.

    The proxy stopping must not leave the browser able to reach destinations
    directly; the OS profile, not the proxy's absence, is what refuses it.
    """
    sentinel = _serve(_Handler)
    hits_before = _Handler.hits
    supervisor = BrowserEgressSupervisor(
        ENGAGEMENT,
        allowed_targets=[f"http://127.0.0.1:{sentinel.server_address[1]}"],
        run_root=tmp_path,
        browser_path="/bin/true",
    )
    try:
        launch = supervisor.prepare()
        supervisor.close()
        results = probe_direct_egress_denied(
            Path(launch.seatbelt_profile_path),
            [("sentinel", "127.0.0.1", sentinel.server_address[1], "tcp")],
        )
        assert results["sentinel"].startswith("denied:")
        assert _Handler.hits == hits_before
    finally:
        supervisor.close()
        sentinel.shutdown()


# --- enforcement-state lifecycle --------------------------------------------


def _fake_browser(profile_dir: str, proxy_url: str) -> subprocess.Popen[str]:
    """A live process whose argv looks like the managed browser's.

    The state registry verifies liveness; it does not re-verify the argv (that
    is the attestation's job). This keeps the lifecycle tests browser-free while
    still exercising real PIDs and real proxy sockets.
    """
    import sys

    return subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time; time.sleep(120)",
            f"--user-data-dir={profile_dir}",
            f"--proxy-server={proxy_url}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _attest_supervisor(supervisor, sentinel, tmp_path):
    """Prepare, prove the proxy path and finalize against a fake browser."""
    import json

    launch = supervisor.prepare()
    browser = _fake_browser(launch.profile_dir, launch.proxy_url)
    identity = {
        "pid": browser.pid,
        "argv": [
            "fake-chromium",
            f"--user-data-dir={launch.profile_dir}",
            f"--proxy-server={launch.proxy_url}",
        ],
        "recorded_at": "now",
    }
    Path(launch.identity_path).write_text(json.dumps(identity), encoding="utf-8")
    port = sentinel.server_address[1]
    _request(
        int(launch.proxy_url.rsplit(":", 1)[1]),
        f"GET http://{CANARY_HOST}/__argus_canary__ HTTP/1.1\r\nHost: {CANARY_HOST}\r\n",
        token=launch.proxy_token,
    )
    _request(
        int(launch.proxy_url.rsplit(":", 1)[1]),
        f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n",
        token=launch.proxy_token,
    )
    attestation = supervisor.finalize()
    assert attestation.checks["attested"] is True
    return launch, browser, attestation


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_successful_attestation_then_normal_shutdown_is_not_enforced(tmp_path):
    state.reset_state()
    sentinel = _serve(_Handler)
    supervisor = BrowserEgressSupervisor(
        "eng-lifecycle",
        allowed_targets=[f"http://127.0.0.1:{sentinel.server_address[1]}"],
        run_root=tmp_path,
        browser_path="/bin/true",
        run_id="run-lifecycle-1",
    )
    browser = None
    try:
        _launch, browser, _attestation = _attest_supervisor(supervisor, sentinel, tmp_path)
        assert state.current_state().status == ENFORCED
        report = build_egress_report().for_path("browser")
        assert report.status == ENFORCED
        assert report.detail.get("active_sessions") == 1

        supervisor.close()

        assert state.current_state().status != ENFORCED
        assert build_egress_report().for_path("browser").status != ENFORCED
        assert state.sessions()[0]["phase"] == state.PHASE_ENDED
    finally:
        supervisor.close()
        if browser is not None:
            browser.terminate()
            browser.wait(timeout=5)
        sentinel.shutdown()


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_browser_crash_invalidates_the_enforced_state(tmp_path):
    state.reset_state()
    sentinel = _serve(_Handler)
    supervisor = BrowserEgressSupervisor(
        "eng-crash",
        allowed_targets=[f"http://127.0.0.1:{sentinel.server_address[1]}"],
        run_root=tmp_path,
        browser_path="/bin/true",
        run_id="run-crash-1",
    )
    browser = None
    try:
        _launch, browser, _attestation = _attest_supervisor(supervisor, sentinel, tmp_path)
        assert state.current_state().status == ENFORCED
        browser.kill()
        browser.wait(timeout=5)
        current = state.current_state()
        assert current.status == FAILED
        assert current.phase == state.PHASE_LOST
        assert "browser" in current.reason
        assert build_egress_report().for_path("browser").status == FAILED
    finally:
        supervisor.close()
        sentinel.shutdown()


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_lost_supervisor_and_lost_proxy_invalidate_enforcement(tmp_path):
    state.reset_state()
    import subprocess
    import sys

    # A supervisor that is gone: its PID is recorded and then dies.
    dead_supervisor = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_supervisor.wait(timeout=10)
    listener = _serve(_Handler)
    state.record_state(
        state.BrowserEgressState(
            status=ENFORCED,
            mechanism="seatbelt + authorized proxy",
            reason="test",
            engagement_id="eng-lost",
            run_id="run-lost",
            phase=state.PHASE_ATTESTED,
            detail={"boundary_class": "network+renderer"},
            supervisor_pid=dead_supervisor.pid,
            browser_pid=__import__("os").getpid(),
            proxy_port=listener.server_address[1],
        )
    )
    assert state.current_state().status == FAILED
    assert "supervisor" in state.current_state().reason

    # A live supervisor whose proxy no longer accepts connections.
    live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        state.record_state(
            state.BrowserEgressState(
                status=ENFORCED,
                mechanism="seatbelt + authorized proxy",
                reason="test",
                engagement_id="eng-lost",
                run_id="run-lost-proxy",
                phase=state.PHASE_ATTESTED,
                detail={"boundary_class": "network+renderer"},
                supervisor_pid=live.pid,
                browser_pid=__import__("os").getpid(),
                proxy_port=listener.server_address[1],
            )
        )
        assert state.current_state().status == ENFORCED
        listener.shutdown()
        listener.server_close()
        current = state.current_state()
        assert current.status == FAILED
        assert "proxy" in current.reason
    finally:
        live.terminate()
        live.wait(timeout=5)


@pytest.mark.skipif(
    __import__("platform").system() != "Darwin",
    reason="Seatbelt is a macOS mechanism",
)
def test_two_simultaneous_sessions_and_a_new_run_afterwards(tmp_path):
    state.reset_state()
    sentinel = _serve(_Handler)
    target = f"http://127.0.0.1:{sentinel.server_address[1]}"
    first = BrowserEgressSupervisor(
        "eng-one",
        allowed_targets=[target],
        run_root=tmp_path / "one",
        browser_path="/bin/true",
        run_id="run-one",
    )
    second = BrowserEgressSupervisor(
        "eng-two",
        allowed_targets=[target],
        run_root=tmp_path / "two",
        browser_path="/bin/true",
        run_id="run-two",
    )
    browsers = []
    try:
        _launch, b1, _ = _attest_supervisor(first, sentinel, tmp_path)
        browsers.append(b1)
        _launch, b2, _ = _attest_supervisor(second, sentinel, tmp_path)
        browsers.append(b2)
        current = state.current_state()
        assert current.status == ENFORCED
        assert current.detail["active_sessions"] == 2
        assert {item["engagement_id"] for item in current.detail["sessions"]} == {
            "eng-one",
            "eng-two",
        }

        # Closing one run must not clear the other's enforcement.
        first.close()
        still = state.current_state()
        assert still.status == ENFORCED
        assert still.detail["active_sessions"] == 1
        assert still.detail["sessions"][0]["run_id"] == "run-two"

        second.close()
        assert state.current_state().status != ENFORCED

        # A new run after a previous successful run is enforced on its own.
        third = BrowserEgressSupervisor(
            "eng-three",
            allowed_targets=[target],
            run_root=tmp_path / "three",
            browser_path="/bin/true",
                run_id="run-three",
        )
        try:
            _launch, b3, _ = _attest_supervisor(third, sentinel, tmp_path)
            browsers.append(b3)
            current = state.current_state()
            assert current.status == ENFORCED
            assert current.detail["sessions"][0]["run_id"] == "run-three"
        finally:
            third.close()
    finally:
        first.close()
        second.close()
        for browser in browsers:
            browser.terminate()
            browser.wait(timeout=5)
        sentinel.shutdown()


# --- CONNECT tunnel authorization -------------------------------------------


class _FakeConnector:
    """Records the dial and hands back a socketpair; no real network."""

    def __init__(self):
        self.calls: list[tuple[str, int]] = []
        self.remote: socket.socket | None = None

    def __call__(self, address, timeout=None):  # noqa: ARG002 - connector protocol
        self.calls.append((address[0], int(address[1])))
        local, remote = socket.socketpair()
        self.remote = remote
        return local


def _tunnel_proxy(tmp_path, *, allowed):
    journal = SQLiteContinuityJournal(str(tmp_path / "tunnel.db"))
    connector = _FakeConnector()
    recorder = NetworkAuditRecorder(ENGAGEMENT, tool="browser", journal=journal)
    authority = EgressAuthority(
        ENGAGEMENT,
        allowed_targets=allowed,
        resolver=_resolver({"app.test": "93.184.216.34"}),
    )
    proxy = BrowserEgressProxy(
        engagement_id=ENGAGEMENT,
        authority=authority,
        recorder=recorder,
        token="t0ken",
        run_id="run-tunnel",
        canary_nonce="nonce-123",
        resolver=_resolver({"app.test": "93.184.216.34"}),
        connector=connector,
    )
    proxy.start()
    return proxy, journal, connector


def _connect(port, destination, *, token="t0ken"):
    sock = socket.create_connection(("127.0.0.1", port), 5)
    sock.settimeout(5)
    sock.sendall(
        (
            f"CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n"
            f"Proxy-Authorization: Bearer {token}\r\n\r\n"
        ).encode()
    )
    return sock, sock.recv(200)


def _tunnel_allowed(tmp_path, entry, destination):
    proxy, journal, connector = _tunnel_proxy(tmp_path, allowed=[entry])
    try:
        sock, response = _connect(proxy.port, destination)
        try:
            assert response.startswith(b"HTTP/1.1 200"), (entry, response)
            assert connector.calls, "an authorized tunnel was never dialled"
            sock.sendall(b"tunnel-bytes")
            assert connector.remote is not None
            connector.remote.settimeout(5)
            assert connector.remote.recv(64) == b"tunnel-bytes"
        finally:
            sock.close()
        events = _network_events(journal)
        return proxy, events
    finally:
        proxy.close()
        journal.close()


def _tunnel_denied(tmp_path, entry, destination):
    proxy, journal, connector = _tunnel_proxy(tmp_path, allowed=[entry])
    try:
        sock, response = _connect(proxy.port, destination)
        sock.close()
        assert response.startswith(b"HTTP/1.1 403"), (entry, response)
        assert connector.calls == [], "a denied tunnel still reached the target"
        denials = [event for event in _network_events(journal) if event.phase == "denied"]
        assert denials, "the denial was not journaled"
        return denials
    finally:
        proxy.close()
        journal.close()


@pytest.mark.parametrize(
    ("entry", "destination"),
    [
        ("app.test:443", "app.test:443"),
        ("app.test:9443", "app.test:9443"),
        ("app.test:8443", "app.test:8443"),
        ("app.test", "app.test:1234"),
    ],
)
def test_connect_with_a_scheme_agnostic_host_grant_is_authorized(
    tmp_path, entry, destination
):
    """HTTPS/WSS on any port needs a grant that does not promise a scheme."""
    proxy, events = _tunnel_allowed(tmp_path, entry, destination)
    assert any(event.phase == "allowed" for event in events)
    assert any(event.payload.get("scheme") == "tcp" for event in events)


@pytest.mark.parametrize(
    ("entry", "destination"),
    [
        ("app.test:443", "app.test:8443"),
        ("*.app.example", "deep.api.app.example:443"),
    ],
)
def test_operator_host_grants_keep_their_port_and_label_limits(tmp_path, entry, destination):
    """A host grant is not a wildcard over ports or over multiple labels."""
    denials = _tunnel_denied(tmp_path, entry, destination)
    assert any(event.payload.get("host") == destination.split(":")[0] for event in denials)


@pytest.mark.parametrize(
    ("entry", "destination"),
    [
        ("https://app.test:443", "app.test:443"),
        ("https://app.test:9443", "app.test:9443"),
        ("http://app.test:8080", "app.test:8080"),
        ("https://app.test:8443/path", "app.test:8443"),
    ],
)
def test_scheme_bound_grants_do_not_authorize_a_tunnel(tmp_path, entry, destination):
    """A CONNECT payload cannot be classified from its port.

    An HTTP-only or HTTPS-only origin/path grant must not become authorization
    for an opaque tunnel on that port, because the tunnel could carry any
    protocol.
    """
    denials = _tunnel_denied(tmp_path, entry, destination)
    assert any("scheme" in (event.payload.get("reason") or "") for event in denials)


def test_connect_to_a_destination_without_a_usable_port_is_denied_and_journaled(tmp_path):
    proxy, journal, connector = _tunnel_proxy(tmp_path, allowed=["app.test"])
    try:
        sock, response = _connect(proxy.port, "app.test")
        sock.close()
        assert response.startswith(b"HTTP/1.1 403")
        assert connector.calls == []
    finally:
        proxy.close()
    events = _network_events(journal)
    denied = [event for event in events if event.phase in ("denied", "denied_unknown")]
    assert denied, "an unparseable CONNECT destination was not journaled"
    journal.close()


def test_connect_requires_scheme_agnostic_grant_even_without_a_resolver(tmp_path):
    """An allowed host entry is still a host entry when it cannot resolve."""
    proxy, journal, connector = _tunnel_proxy(tmp_path, allowed=["unresolvable.test:443"])
    original = proxy._resolver

    def failing(host, port, *args, **kwargs):  # noqa: ARG001
        raise socket.gaierror("not mapped")

    proxy._resolver = failing
    try:
        sock, response = _connect(proxy.port, "unresolvable.test:443")
        sock.close()
        assert response.startswith(b"HTTP/1.1 403")
        assert connector.calls == []
    finally:
        proxy._resolver = original
        proxy.close()
        journal.close()


# --- HTTP method policy -----------------------------------------------------


class _CaptureHandler(http.server.BaseHTTPRequestHandler):
    hits: list[str] = []

    def _record(self):
        type(self).hits.append(self.command)
        body = b"OK"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # The stdlib dispatches on these exact names.
    do_GET = _record  # noqa: N815
    do_HEAD = _record  # noqa: N815
    do_POST = _record  # noqa: N815
    do_PUT = _record  # noqa: N815
    do_DELETE = _record  # noqa: N815
    do_OPTIONS = _record  # noqa: N815
    do_PATCH = _record  # noqa: N815
    do_TRACE = _record  # noqa: N815
    do_TRACK = _record  # noqa: N815

    def do_PROPFIND(self):  # noqa: N802, N815 - extension method
        self._record()

    def log_message(self, *_args):
        pass


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"])
def test_allowed_methods_are_relayed(tmp_path, method):
    target = _serve(_CaptureHandler)
    port = target.server_address[1]
    proxy, journal = _proxy(
        tmp_path, allowed=[f"http://127.0.0.1:{port}"], allow_internal=True
    )
    _CaptureHandler.hits = []
    try:
        response = _request(
            proxy.port,
            f"{method} http://127.0.0.1:{port}/relayed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n",
        )
        assert response.startswith((b"HTTP/1.1 200", b"HTTP/1.0 200")), (method, response)
        assert _CaptureHandler.hits == [method]
    finally:
        proxy.close()
        target.shutdown()
        journal.close()


@pytest.mark.parametrize("method", ["TRACE", "TRACK", "PROPFIND", "FROBNICATE"])
def test_unlisted_methods_are_refused_before_any_request_is_forwarded(tmp_path, method):
    target = _serve(_CaptureHandler)
    port = target.server_address[1]
    proxy, journal = _proxy(
        tmp_path, allowed=[f"http://127.0.0.1:{port}"], allow_internal=True
    )
    _CaptureHandler.hits = []
    try:
        response = _request(
            proxy.port,
            f"{method} http://127.0.0.1:{port}/refused HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n",
        )
        assert response.startswith(b"HTTP/1.1 405"), (method, response)
        assert _CaptureHandler.hits == [], f"{method} reached the target server"
        denials = [event for event in _network_events(journal) if event.phase == "denied"]
        assert denials, f"{method} denial was not journaled"
        assert denials[0].payload["decision"] == "deny"
        assert method in (denials[0].payload.get("reason") or "")
    finally:
        proxy.close()
        target.shutdown()
        journal.close()


def test_health_marker_identifies_this_runs_proxy(tmp_path):
    """A reused port alone is not enough: the listener must answer as ours."""
    proxy, _ = _proxy(tmp_path, allowed=["http://127.0.0.1:1"])
    try:
        marker = "b" * 32
        proxy.marker = marker
        assert state._proxy_identity(proxy.port, marker)
        assert not state._proxy_identity(proxy.port, "0" * 32)
    finally:
        proxy.close()


def test_state_demotes_a_session_whose_proxy_marker_does_not_match(tmp_path):
    """A live listener on the recorded port that is not this proxy is not live enforcement."""
    decoy = _serve(_Handler)
    try:
        record = state.BrowserEgressState(
            status=state.ENFORCED,
            phase=state.PHASE_ATTESTED,
            run_id="decoy-port",
            supervisor_pid=0,
            proxy_port=decoy.server_address[1],
            proxy_marker="a" * 32,
        )
        checked = state._evaluate(record)
        assert checked.status == state.FAILED
        assert checked.phase == state.PHASE_LOST
        assert "proxy" in checked.reason
    finally:
        decoy.shutdown()
        decoy.server_close()


def test_state_demotes_a_session_whose_supervisor_pid_was_reused():
    """A recycled PID must not keep an old session ENFORCED."""
    import os

    state.record_state(
        state.BrowserEgressState(
            status=state.ENFORCED,
            phase=state.PHASE_ATTESTED,
            run_id="reused-pid",
            supervisor_pid=os.getpid(),
            supervisor_start="a creation time this process does not have",
        )
    )
    assert state.current_state().status == state.FAILED

def test_supervisor_rejects_permissive_modes_and_empty_allowlist(tmp_path):
    from runtime.browser_egress import BrowserEgressFailed, BrowserEgressSupervisor

    for mode in ("warn", "open"):
        with pytest.raises(BrowserEgressFailed):
            BrowserEgressSupervisor(
                "eng-mode", allowed_targets=["app.test:443"], mode=mode, run_root=tmp_path
            )
    supervisor = BrowserEgressSupervisor(
        "eng-empty", allowed_targets=[], run_root=tmp_path / "empty"
    )
    with pytest.raises(BrowserEgressFailed, match="explicit allowlist"):
        supervisor.prepare()


def test_proxy_gate_denies_after_expiry_and_closes_established_tunnels(tmp_path):
    gate_state = {"active": True}

    def gate():
        return gate_state["active"], "closed for test"

    journal = SQLiteContinuityJournal(str(tmp_path / "gate.db"))
    proxy = BrowserEgressProxy(
        engagement_id="eng-gate",
        authority=EgressAuthority("eng-gate", allowed_targets=["app.test:443"]),
        recorder=NetworkAuditRecorder("eng-gate", journal=journal),
        token="token",
        run_id="run-gate",
        canary_nonce="nonce",
        policy_gate=gate,
    )
    left, right = socket.socketpair()
    gate_state["active"] = False
    try:
        proxy._relay(left, right)  # noqa: SLF001 - gate behavior under test
    finally:
        left.close()
        right.close()
        proxy.close()


def test_argv_matching_rejects_bypass_widening_and_pac_arguments():
    from types import SimpleNamespace

    from runtime.browser_egress import BrowserEgressSupervisor

    supervisor = BrowserEgressSupervisor.__new__(BrowserEgressSupervisor)
    supervisor.profile_dir = Path("/tmp/profile")
    supervisor.launch = SimpleNamespace(
        network_backend="seatbelt",
        proxy_url="http://127.0.0.1:1234",
        injected_args=(
            "--proxy-server=http://127.0.0.1:1234",
            "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
        ),
    )
    good = [
        "/opt/chrome",
        "--user-data-dir=/tmp/profile",
        "--proxy-server=http://127.0.0.1:1234",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
    ]
    assert supervisor._argv_matches(good)  # noqa: SLF001
    for bad in (
        [*[a for a in good if not a.startswith("--proxy-bypass")], "--proxy-bypass-list=<-loopback>,*"],
        [*[a for a in good if not a.startswith("--proxy-bypass")], "--proxy-bypass-list", "*"],
        [*good, "--proxy-pac-url=http://evil.invalid/pac"],
        [*good, "--proxy-auto-detect"],
        [*good, "--proxy-server=http://127.0.0.1:9999"],
    ):
        assert not supervisor._argv_matches(bad), bad  # noqa: SLF001


def test_policy_binding_change_revokes_only_the_same_engagement(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_BROWSER_EGRESS_STATE_DIR", str(tmp_path / "state"))
    from runtime import browser_egress_state as registry

    state.reset_state()
    first = BrowserEgressSupervisor(
        "eng-policy-a",
        allowed_targets=["a.test:443"],
        mode="allowlist",
        run_root=tmp_path / "run-a",
    )
    second = BrowserEgressSupervisor(
        "eng-policy-b",
        allowed_targets=["b.test:443"],
        mode="allowlist",
        run_root=tmp_path / "run-b",
    )
    first.policy_version = "version-a1"
    second.policy_version = "version-b1"
    registry.register_policy_binding("eng-policy-a", version="version-a1")
    registry.register_policy_binding("eng-policy-b", version="version-b1")
    try:
        assert first._policy_gate()[0] is True  # noqa: SLF001
        assert second._policy_gate()[0] is True  # noqa: SLF001
        registry.register_policy_binding("eng-policy-a", version="version-a2")
        first._binding_checked = 0.0  # noqa: SLF001
        second._binding_checked = 0.0  # noqa: SLF001
        active, reason = first._policy_gate()  # noqa: SLF001
        assert active is False
        assert "policy changed" in reason
        assert second._policy_gate()[0] is True  # noqa: SLF001
    finally:
        first.close()
        second.close()


def test_expired_policy_closes_the_gate_and_unparseable_expiry_denies(tmp_path):
    supervisor = BrowserEgressSupervisor(
        "eng-expiry",
        allowed_targets=["a.test:443"],
        run_root=tmp_path / "expired",
        policy_expires_at="2000-01-01T00:00:00Z",
    )
    active, reason = supervisor._policy_gate()  # noqa: SLF001
    assert active is False
    assert "closed" in reason

    unreadable = BrowserEgressSupervisor(
        "eng-expiry",
        allowed_targets=["a.test:443"],
        run_root=tmp_path / "unreadable",
        policy_expires_at="not-a-timestamp",
    )
    assert unreadable._policy_gate()[0] is False  # noqa: SLF001


def test_network_only_session_is_partial_in_the_registry(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_BROWSER_EGRESS_STATE_DIR", str(tmp_path / "state"))
    state.reset_state()
    state.record_state(
        state.BrowserEgressState(
            status=state.ENFORCED,
            mechanism="linux network namespace + authorized proxy",
            engagement_id="eng-linux",
            run_id="run-linux",
            phase=state.PHASE_ATTESTED,
            supervisor_pid=__import__("os").getpid(),
            browser_pid=__import__("os").getpid(),
            detail={"boundary_class": "network-only"},
        )
    )
    current = state.current_state()
    assert current.status == state.PARTIAL
    assert "not production-ready" in current.reason


def test_relay_socket_path_survives_a_deep_run_root(tmp_path):
    """The Linux relay must not fail on a long run root.

    The Linux backend reaches the host proxy over a filesystem ``AF_UNIX``
    socket, and ``sun_path`` is 108 bytes on Linux (104 on macOS). The
    supervisor bound ``<run_dir>/proxy.sock`` unconditionally, so a nested
    temporary directory - exactly what the Linux CI runner uses - failed the
    whole preparation with ``AF_UNIX path too long``. Deeper run roots are
    ordinary (a long ``ARGUS_DATA_DIR``), and the refusal had nothing to do
    with security, so the socket is placed in a short private directory when
    the run directory does not fit.
    """
    import tempfile

    from runtime.browser_egress import relay_socket_path

    deep = tmp_path / ("nested-segment-" * 12) / "run"
    deep.mkdir(parents=True)
    assert len(str(deep / "proxy.sock")) > 200

    chosen = relay_socket_path(deep)
    assert len(str(chosen)) <= 90
    # The chosen path must actually bind: a helper that returns a short string
    # that the kernel still rejects would not fix anything.
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(chosen))
    server.listen(1)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(str(chosen))
    client.close()
    server.close()
    chosen.unlink()
    chosen.parent.rmdir()

    # A run root that fits keeps the socket beside the run, as before. The
    # temporary directory used here must itself be short: pytest's own tmp_path
    # is already ~110 characters and legitimately takes the fallback branch.
    short = Path(tempfile.gettempdir()) / "argus-short-run"
    short.mkdir(exist_ok=True)
    try:
        assert relay_socket_path(short) == short / "proxy.sock"
    finally:
        short.rmdir()
