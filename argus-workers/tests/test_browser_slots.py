"""Per-slot browser isolation, capacity and cross-slot authorization tests.

These tests use real :class:`runtime.browser_egress.BrowserEgressProxy`
instances, real :class:`runtime.egress_authority.EgressAuthority` decisions,
real local HTTP servers and real continuity journals. Only the browser process
is replaced by a deterministic supervisor, because launching 100 Chromium
processes is not what this file measures. The real-browser adversarial suite
lives in the TypeScript package.
"""

from __future__ import annotations

import http.server
import socket
import socketserver
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from agent.continuity_repository import NETWORK_REQUEST, SQLiteContinuityJournal
from runtime.browser_egress import BrowserEgressProxy
from runtime.browser_slots import (
    BrowserSlot,
    BrowserSlotCapacityError,
    BrowserSlotManager,
    BrowserSlotPolicyError,
    SlotPolicy,
)
from runtime.egress_audit import NetworkAuditRecorder
from runtime.egress_authority import EgressAuthority


@pytest.fixture(autouse=True)
def _isolated_state_registry(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_BROWSER_EGRESS_STATE_DIR", str(tmp_path / "egress-state"))


class _CountingHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - stdlib hook
        self.server.hits += 1
        if self.path == "/redirect":
            location = self.server.redirect_to
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"SENTINEL"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, handler):
        super().__init__(("127.0.0.1", 0), handler)
        self.hits = 0
        self.redirect_to = ""
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self) -> int:
        return int(self.server_address[1])


class _ListJournal:
    """A thread-safe journal double for the 100-slot load test."""

    backend = "memory"

    def __init__(self):
        self.events: list[SimpleNamespace] = []
        self._lock = threading.Lock()

    def append(self, engagement_id, event_type, **kwargs):
        with self._lock:
            self.events.append(
                SimpleNamespace(
                    engagement_id=engagement_id,
                    event_type=event_type,
                    payload=dict(kwargs.get("payload") or {}),
                    phase=kwargs.get("phase", ""),
                )
            )


def _resolver(mapping):
    def resolve(host, port, *args, **kwargs):
        address = mapping.get(host)
        if not address:
            raise socket.gaierror("not mapped")
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        if family == socket.AF_INET6:
            return [(family, socket.SOCK_STREAM, 6, "", (address, port, 0, 0))]
        return [(family, socket.SOCK_STREAM, 6, "", (address, port))]

    return resolve


class _FakeSupervisor:
    """One real proxy, one authority, one policy — the isolation unit."""

    def __init__(
        self,
        policy: SlotPolicy,
        run_id: str,
        slot_id: str,
        proxy_instance_id: str,
        *,
        resolver,
        journal=None,
        fail: bool = False,
    ):
        self.policy = policy
        self.run_id = run_id
        self.slot_id = slot_id
        self.proxy_instance_id = proxy_instance_id
        self.journal = journal
        self.fail = fail
        self.proxy: BrowserEgressProxy | None = None
        self.launch = None
        self.attestation = None
        self._local_targets: set[str] = set()

    def prepare(self):
        if self.fail:
            raise RuntimeError("synthetic supervisor failure")
        journal = self.journal or _ListJournal()
        for entry in self.policy.allowed_targets:
            _host, separator, port_text = entry.rpartition(":")
            if separator and port_text.isdigit():
                self._local_targets.add(f"127.0.0.1:{port_text}")
        recorder = NetworkAuditRecorder(
            self.policy.engagement_id,
            tool="browser",
            journal=journal,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=self.policy.version,
        )
        self.proxy = BrowserEgressProxy(
            engagement_id=self.policy.engagement_id,
            authority=EgressAuthority(
                self.policy.engagement_id,
                mode=self.policy.mode,
                # The local test servers are loopback. Grant that exact IP:port
                # explicitly, exactly as an operator must, and keep the
                # hostname grant as the real authorization under test.
                allowed_targets=list(self.policy.allowed_targets)
                + sorted(self._local_targets),
                blocked_targets=list(self.policy.blocked_targets),
                resolver=self._resolver,
                allow_internal=True,
            ),
            recorder=recorder,
            token="t0ken",
            run_id=self.run_id,
            canary_nonce="nonce",
            resolver=self._resolver,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=self.policy.version,
        )
        self.proxy.start()
        self.launch = SimpleNamespace(
            run_id=self.run_id,
            engagement_id=self.policy.engagement_id,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=self.policy.version,
            scope_fingerprint=self.policy.version,
            canary_nonce="nonce",
        )
        return self.launch

    @property
    def _resolver(self):
        return _resolver(self._mapping) if hasattr(self, "_mapping") else None

    def set_resolver(self, mapping):
        self._mapping = mapping

    def finalize(self):
        self.attestation = SimpleNamespace(
            engagement_id=self.policy.engagement_id,
            run_id=self.run_id,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=self.policy.version,
            canary_nonce="nonce",
        )
        return self.attestation

    def close(self):
        if self.proxy is not None:
            self.proxy.close()
            self.proxy = None

    def revoke(self, reason="authorization was revoked"):
        self.close()


def _factory(mapping, *, fail_engagement="", journal=None):
    def build(policy, run_id, slot_id, proxy_instance_id):
        supervisor = _FakeSupervisor(
            policy,
            run_id,
            slot_id,
            proxy_instance_id,
            resolver=None,
            journal=journal,
            fail=policy.engagement_id == fail_engagement,
        )
        supervisor.set_resolver(mapping)
        return supervisor

    return build


def _request(proxy: BrowserEgressProxy, url: str, *, method="GET", token="t0ken") -> bytes:
    sock = socket.create_connection(("127.0.0.1", proxy.port), 5)
    sock.settimeout(10)
    head = (
        f"{method} {url} HTTP/1.1\r\nHost: {url.split('/')[2]}\r\n"
        f"Proxy-Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )
    sock.sendall(head.encode())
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


def _connect(proxy: BrowserEgressProxy, target: str) -> bytes:
    sock = socket.create_connection(("127.0.0.1", proxy.port), 5)
    sock.settimeout(10)
    sock.sendall(
        (
            f"CONNECT {target} HTTP/1.1\r\n"
            "Proxy-Authorization: Bearer t0ken\r\n\r\n"
        ).encode()
    )
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    return data


def _status(response: bytes) -> int:
    return int(response.split(b" ", 2)[1])


def _make_manager(
    tmp_path, mapping, *, capacity=10, overflow="queue", fail_engagement="", journal=None
):
    return BrowserSlotManager(
        capacity,
        overflow=overflow,
        supervisor_factory=_factory(
            mapping, fail_engagement=fail_engagement, journal=journal
        ),
        auto_reap=False,
    )


def _open(manager, engagement, allowed, *, expires=""):
    policy = SlotPolicy.build(
        engagement, allowed_targets=list(allowed), mode="allowlist", expires_at=expires
    )
    return manager.open_slot(policy)


# --- exact/wildcard hostname rules -----------------------------------------


class _StaticSupervisor:
    """A supervisor double whose launch/attestation identity is chosen by a test."""

    def __init__(self, launch=None, attestation=None):
        self.launch = launch
        self.attestation = attestation
        self.closed = False

    def prepare(self):
        return self.launch

    def finalize(self):
        return self.attestation

    def close(self):
        self.closed = True


def _identity_fields(policy: SlotPolicy) -> dict[str, str]:
    return {
        "engagement_id": policy.engagement_id,
        "run_id": "run-identity",
        "slot_id": "slot-identity",
        "proxy_instance_id": "proxy-identity",
        "policy_version": policy.version,
        "canary_nonce": "nonce-identity",
    }


def _identity_slot(policy, supervisor):
    return BrowserSlot(
        slot_id="slot-identity",
        proxy_instance_id="proxy-identity",
        run_id="run-identity",
        policy=policy,
        supervisor=supervisor,
    )


@pytest.mark.parametrize(
    "field",
    [
        "engagement_id",
        "run_id",
        "slot_id",
        "proxy_instance_id",
        "policy_version",
        "canary_nonce",
    ],
)
def test_slot_prepare_refuses_a_missing_identity_field(field):
    policy = SlotPolicy.build("eng-identity", allowed_targets=["app.test:443"])
    fields = _identity_fields(policy)
    fields.pop(field)
    slot = _identity_slot(policy, _StaticSupervisor(SimpleNamespace(**fields)))
    with pytest.raises(BrowserSlotPolicyError):
        slot.prepare()
    assert slot.status == "failed"
    assert field in slot.failure_reason or "identity" in slot.failure_reason


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("engagement_id", "eng-other"),
        ("run_id", "run-other"),
        ("slot_id", "slot-other"),
        ("proxy_instance_id", "proxy-other"),
        ("policy_version", "policy-other"),
    ],
)
def test_slot_prepare_refuses_a_mismatched_identity_field(field, value):
    policy = SlotPolicy.build("eng-identity", allowed_targets=["app.test:443"])
    fields = _identity_fields(policy)
    fields[field] = value
    slot = _identity_slot(policy, _StaticSupervisor(SimpleNamespace(**fields)))
    with pytest.raises(BrowserSlotPolicyError):
        slot.prepare()
    assert slot.status == "failed"


@pytest.mark.parametrize(
    "field",
    [
        "engagement_id",
        "run_id",
        "slot_id",
        "proxy_instance_id",
        "policy_version",
        "canary_nonce",
    ],
)
def test_slot_finalize_refuses_a_missing_identity_field(field):
    policy = SlotPolicy.build("eng-identity", allowed_targets=["app.test:443"])
    launch = SimpleNamespace(**_identity_fields(policy))
    fields = _identity_fields(policy)
    fields.pop(field)
    slot = _identity_slot(
        policy,
        _StaticSupervisor(launch=launch, attestation=SimpleNamespace(**fields)),
    )
    slot.prepare()
    with pytest.raises(BrowserSlotPolicyError):
        slot.finalize()
    assert slot.status == "failed"


def test_exact_and_wildcard_rules_are_boundary_checks(tmp_path):
    sentinel = _Server(_CountingHandler)
    mapping = {
        "app.example.com": "127.0.0.1",
        "a.example.com": "127.0.0.1",
        "a.b.example.com": "127.0.0.1",
        "example.com.attacker.test": "127.0.0.1",
        "example.com": "127.0.0.1",
    }
    manager = _make_manager(tmp_path, mapping)
    try:
        slot = _open(
            manager,
            "eng-rules",
            ["*.example.com", f"127.0.0.1:{sentinel.port}"],
        )
        proxy = slot.supervisor.proxy
        assert _status(_request(proxy, f"http://a.example.com:{sentinel.port}/")) == 200
        assert sentinel.hits == 1
        for denied in (
            f"http://example.com.attacker.test:{sentinel.port}/",
            f"http://example.com:{sentinel.port}/",
            f"http://a.b.example.com:{sentinel.port}/",
        ):
            before = sentinel.hits
            assert _status(_request(proxy, denied)) == 403
            assert sentinel.hits == before
    finally:
        manager.close_all()
        sentinel.shutdown()


def test_port_restriction_and_suffix_are_not_authorization(tmp_path):
    allowed_server = _Server(_CountingHandler)
    other_server = _Server(_CountingHandler)
    mapping = {
        "app.example.com": "127.0.0.1",
        "example.com.attacker.test": "127.0.0.1",
    }
    manager = _make_manager(tmp_path, mapping)
    try:
        slot = _open(manager, "eng-port", [f"app.example.com:{allowed_server.port}"])
        proxy = slot.supervisor.proxy
        assert _status(_request(proxy, f"http://app.example.com:{allowed_server.port}/")) == 200
        assert allowed_server.hits == 1
        assert _status(_request(proxy, f"http://app.example.com:{other_server.port}/")) == 403
        assert other_server.hits == 0
        assert _status(
            _request(proxy, f"http://example.com.attacker.test:{allowed_server.port}/")
        ) == 403
        assert allowed_server.hits == 1
    finally:
        manager.close_all()
        allowed_server.shutdown()
        other_server.shutdown()


# --- cross-slot isolation ---------------------------------------------------


def test_slots_cannot_use_each_others_authorization(tmp_path):
    server_a = _Server(_CountingHandler)
    server_b = _Server(_CountingHandler)
    mapping = {"a.test": "127.0.0.1", "b.test": "127.0.0.1"}
    manager = _make_manager(tmp_path, mapping)
    try:
        slot_a = _open(manager, "eng-a", [f"a.test:{server_a.port}"])
        slot_b = _open(manager, "eng-b", [f"b.test:{server_b.port}"])
        proxy_a = slot_a.supervisor.proxy
        proxy_b = slot_b.supervisor.proxy
        assert proxy_a is not proxy_b
        assert slot_a.policy.version != slot_b.policy.version

        # B's host through A and A's host through B: both denied, no upstream.
        assert _status(_request(proxy_a, f"http://b.test:{server_b.port}/")) == 403
        assert _status(_request(proxy_b, f"http://a.test:{server_a.port}/")) == 403
        assert server_a.hits == 0 and server_b.hits == 0

        assert _status(_request(proxy_a, f"http://a.test:{server_a.port}/")) == 200
        assert _status(_request(proxy_b, f"http://b.test:{server_b.port}/")) == 200
        assert server_a.hits == 1 and server_b.hits == 1

        # Revoking one slot closes its listener and leaves the other untouched.
        manager.revoke_slot(slot_a.slot_id, "engagement closed")
        assert proxy_a.alive is False
        with pytest.raises(OSError):
            _request(proxy_a, f"http://a.test:{server_a.port}/")
        assert _status(_request(proxy_b, f"http://b.test:{server_b.port}/")) == 200
        assert server_a.hits == 1 and server_b.hits == 2
    finally:
        manager.close_all()
        server_a.shutdown()
        server_b.shutdown()


def test_redirect_hop_is_reauthorized(tmp_path):
    destination = _Server(_CountingHandler)
    origin = _Server(_CountingHandler)
    origin.redirect_to = f"http://other.test:{destination.port}/sentinel"
    mapping = {"origin.test": "127.0.0.1", "other.test": "127.0.0.1"}
    manager = _make_manager(tmp_path, mapping)
    try:
        slot = _open(manager, "eng-redirect", [f"origin.test:{origin.port}"])
        proxy = slot.supervisor.proxy
        first = _request(proxy, f"http://origin.test:{origin.port}/redirect")
        assert _status(first) == 302
        assert f"other.test:{destination.port}" in first.decode("iso-8859-1")
        before = destination.hits
        # The browser would follow the Location through the same proxy. That
        # second request is a new authorization decision and is denied.
        assert _status(_request(proxy, origin.redirect_to)) == 403
        assert destination.hits == before == 0
    finally:
        manager.close_all()
        origin.shutdown()
        destination.shutdown()


def test_connect_is_authorized_before_the_tunnel_opens(tmp_path):
    sentinel = _Server(_CountingHandler)
    mapping = {"secure.test": "127.0.0.1"}
    manager = _make_manager(tmp_path, mapping)
    try:
        slot = _open(manager, "eng-connect", [f"secure.test:{sentinel.port}"])
        proxy = slot.supervisor.proxy
        assert _status(_connect(proxy, f"secure.test:{sentinel.port}")) == 200
        assert _status(_connect(proxy, "169.254.169.254:80")) == 403
        assert _status(_connect(proxy, "other.test:443")) == 403
    finally:
        manager.close_all()
        sentinel.shutdown()


def test_evidence_is_attributed_to_the_slot_and_policy(tmp_path):
    sentinel = _Server(_CountingHandler)
    mapping = {"app.test": "127.0.0.1"}
    journal = SQLiteContinuityJournal(str(tmp_path / "evidence.db"))
    manager = BrowserSlotManager(
        2,
        supervisor_factory=_factory(mapping, journal=journal),
        auto_reap=False,
    )
    try:
        slot = _open(manager, "eng-evidence", [f"app.test:{sentinel.port}"])
        proxy = slot.supervisor.proxy
        assert _status(_request(proxy, f"http://app.test:{sentinel.port}/")) == 200
        events = [
            event
            for event in journal.events("eng-evidence")
            if event.event_type == NETWORK_REQUEST
        ]
        assert events
        decisions = [event for event in events if event.phase in ("allowed", "denied")]
        assert decisions
        payload = decisions[0].payload
        assert payload["slot_id"] == slot.slot_id
        assert payload["proxy_instance_id"] == slot.proxy_instance_id
        assert payload["policy_version"] == slot.policy.version
        assert payload["host"] == "app.test"
    finally:
        manager.close_all()
        sentinel.shutdown()


# --- capacity and policy lifecycle -----------------------------------------


def test_capacity_queues_and_times_out(tmp_path):
    sentinel = _Server(_CountingHandler)
    manager = _make_manager(tmp_path, {"a.test": "127.0.0.1"}, capacity=1)
    try:
        first = _open(manager, "eng-a", [f"a.test:{sentinel.port}"])
        started = threading.Event()
        result: dict[str, object] = {}

        def waiter():
            started.set()
            result["slot"] = manager.open_slot(
                SlotPolicy.build("eng-b", allowed_targets=[f"a.test:{sentinel.port}"]),
                timeout=5,
            )

        thread = threading.Thread(target=waiter, daemon=True)
        thread.start()
        started.wait(1)
        time.sleep(0.2)
        assert thread.is_alive(), "the queue must block while capacity is full"
        with pytest.raises(BrowserSlotCapacityError):
            manager.open_slot(
                SlotPolicy.build("eng-c", allowed_targets=[f"a.test:{sentinel.port}"]),
                timeout=0.1,
            )
        manager.close_slot(first.slot_id)
        thread.join(5)
        assert not thread.is_alive()
        assert result["slot"].policy.engagement_id == "eng-b"
    finally:
        manager.close_all()
        sentinel.shutdown()


def test_reject_overflow_never_waits(tmp_path):
    sentinel = _Server(_CountingHandler)
    manager = _make_manager(
        tmp_path, {"a.test": "127.0.0.1"}, capacity=1, overflow="reject"
    )
    try:
        _open(manager, "eng-a", [f"a.test:{sentinel.port}"])
        with pytest.raises(BrowserSlotCapacityError):
            manager.open_slot(
                SlotPolicy.build("eng-b", allowed_targets=[f"a.test:{sentinel.port}"])
            )
    finally:
        manager.close_all()
        sentinel.shutdown()


def test_expired_policy_is_refused_before_a_proxy_starts(tmp_path):
    expired = "2000-01-01T00:00:00+00:00"
    with pytest.raises(BrowserSlotPolicyError):
        SlotPolicy.build("eng-expired", allowed_targets=["a.test"], expires_at=expired)

    manager = _make_manager(tmp_path, {"a.test": "127.0.0.1"})
    try:
        policy = SlotPolicy.build("eng-live", allowed_targets=["a.test"])
        slot = manager.open_slot(policy)
        # A live policy that expires is revoked by the revalidator.
        slot.policy = SlotPolicy.__new__(SlotPolicy)  # type: ignore[assignment]
        object.__setattr__(slot.policy, "engagement_id", policy.engagement_id)
        object.__setattr__(slot.policy, "allowed_targets", policy.allowed_targets)
        object.__setattr__(slot.policy, "blocked_targets", policy.blocked_targets)
        object.__setattr__(slot.policy, "mode", policy.mode)
        object.__setattr__(slot.policy, "issued_at", policy.issued_at)
        object.__setattr__(slot.policy, "expires_at", expired)
        assert manager.revalidate() == 1
        assert manager.get(slot.slot_id) is None
        assert slot.status == "revoked"
    finally:
        manager.close_all()


def test_policy_change_revokes_stale_slots(tmp_path):
    sentinel = _Server(_CountingHandler)
    mapping = {"a.test": "127.0.0.1", "b.test": "127.0.0.1"}
    manager = _make_manager(tmp_path, mapping)
    try:
        old = _open(manager, "eng-change", [f"a.test:{sentinel.port}"])
        old_proxy = old.supervisor.proxy
        new = _open(manager, "eng-change", [f"b.test:{sentinel.port}"])
        assert manager.get(old.slot_id) is None
        assert old.status == "revoked"
        assert old_proxy.alive is False
        with pytest.raises(OSError):
            _request(old_proxy, f"http://a.test:{sentinel.port}/")
        assert _status(_request(new.supervisor.proxy, f"http://b.test:{sentinel.port}/")) == 200
    finally:
        manager.close_all()
        sentinel.shutdown()


def test_one_failed_slot_does_not_break_another(tmp_path):
    sentinel = _Server(_CountingHandler)
    manager = _make_manager(
        tmp_path, {"a.test": "127.0.0.1"}, fail_engagement="eng-fail"
    )
    try:
        with pytest.raises(RuntimeError):
            _open(manager, "eng-fail", [f"a.test:{sentinel.port}"])
        healthy = _open(manager, "eng-ok", [f"a.test:{sentinel.port}"])
        assert manager.stats()["active"] == 1
        assert _status(_request(healthy.supervisor.proxy, f"http://a.test:{sentinel.port}/")) == 200
        assert sentinel.hits == 1
    finally:
        manager.close_all()
        sentinel.shutdown()


# --- real concurrent load ---------------------------------------------------


def test_one_hundred_real_proxies_stay_isolated(tmp_path):
    """Open 100 real proxies at once and prove their policies never mix.

    This measures proxy/authority isolation, not 100 Chromium processes. The
    browser-process concurrency limit is exercised separately by the capacity
    tests and the real-Chromium suite.
    """
    server_a = _Server(_CountingHandler)
    server_b = _Server(_CountingHandler)
    mapping = {"a.test": "127.0.0.1", "b.test": "127.0.0.1"}
    journal_a = _ListJournal()
    journal_b = _ListJournal()

    def factory(policy, run_id, slot_id, proxy_instance_id):
        supervisor = _FakeSupervisor(
            policy,
            run_id,
            slot_id,
            proxy_instance_id,
            resolver=None,
            journal=journal_a if policy.engagement_id == "eng-load-a" else journal_b,
        )
        supervisor.set_resolver(mapping)
        return supervisor

    manager = BrowserSlotManager(
        100, overflow="reject", supervisor_factory=factory, auto_reap=False
    )
    try:
        slots_a = [
            manager.open_slot(
                SlotPolicy.build(
                    "eng-load-a", allowed_targets=[f"a.test:{server_a.port}"]
                )
            )
            for _ in range(50)
        ]
        slots_b = [
            manager.open_slot(
                SlotPolicy.build(
                    "eng-load-b", allowed_targets=[f"b.test:{server_b.port}"]
                )
            )
            for _ in range(50)
        ]
        assert len({slot.slot_id for slot in slots_a + slots_b}) == 100
        assert len({slot.proxy_instance_id for slot in slots_a + slots_b}) == 100
        assert len({slot.supervisor.proxy.port for slot in slots_a + slots_b}) == 100
        assert manager.stats()["peak"] == 100

        def allowed_request(slot):
            host, port = (
                ("a.test", server_a.port)
                if slot in slots_a
                else ("b.test", server_b.port)
            )
            return _status(_request(slot.supervisor.proxy, f"http://{host}:{port}/"))

        def cross_request(slot):
            host, port = (
                ("b.test", server_b.port)
                if slot in slots_a
                else ("a.test", server_a.port)
            )
            return _status(_request(slot.supervisor.proxy, f"http://{host}:{port}/"))

        with ThreadPoolExecutor(max_workers=20) as pool:
            allowed = list(pool.map(allowed_request, slots_a + slots_b))
            cross = list(pool.map(cross_request, slots_a + slots_b))
        assert allowed == [200] * 100
        assert cross == [403] * 100
        assert server_a.hits == 50
        assert server_b.hits == 50

        stats = manager.stats()
        print(f"SLOT_LOAD_STATS {stats}")
        assert stats["active"] == 100
        assert stats["total_opened"] == 100
        assert stats["rss_kb"] > 0
        decisions = [
            event.payload
            for event in journal_a.events
            if event.phase in ("allowed", "denied")
        ]
        assert len(decisions) == 100
        assert all(item["slot_id"] for item in decisions)
    finally:
        manager.close_all()
        server_a.shutdown()
        server_b.shutdown()
    assert manager.stats()["active"] == 0


def test_policy_identity_is_canonical_and_binds_every_decision_input():
    from runtime.browser_egress import policy_identity, scope_fingerprint

    base = policy_identity(
        "eng-1",
        "allowlist",
        ["Example.COM.:443", "app.test:8443"],
        ["blocked.test"],
        "2030-01-01T00:00:00Z",
    )
    reordered = policy_identity(
        "eng-1",
        "ALLOWLIST",
        ["app.test:8443", "example.com:443"],
        ["BLOCKED.TEST."],
        "2030-01-01T00:00:00+00:00",
    )
    assert base == reordered
    for changed in (
        policy_identity("eng-2", "allowlist", ["example.com:443"], ["blocked.test"], "2030-01-01T00:00:00Z"),
        policy_identity("eng-1", "allowlist", ["other.test:443"], ["blocked.test"], "2030-01-01T00:00:00Z"),
        policy_identity("eng-1", "allowlist", ["example.com:443"], ["other.test"], "2030-01-01T00:00:00Z"),
        policy_identity("eng-1", "allowlist", ["example.com:8443"], ["blocked.test"], "2030-01-01T00:00:00Z"),
        policy_identity("eng-1", "allowlist", ["example.com:443"], ["blocked.test"], "2031-01-01T00:00:00Z"),
    ):
        assert changed != base
    assert base != scope_fingerprint(["example.com:443"], "allowlist", ["blocked.test"])


def test_policy_identity_matches_the_shared_cross_language_goldens():
    """The TypeScript half asserts this same file.

    A digest only protects anything while both implementations produce it. The
    golden file pins the special cases that hand-written hostnames missed -
    most importantly IPv4-mapped IPv6, which the WHATWG URL parser spells
    ``::ffff:7f00:1`` and ``ipaddress`` spells ``::ffff:127.0.0.1``.
    """
    import json
    from pathlib import Path

    from runtime.browser_egress import policy_identity

    contract = Path(__file__).resolve().parents[2] / "contracts" / "browser-egress-policy-identity.json"
    cases = json.loads(contract.read_text(encoding="utf-8"))["cases"]
    assert len(cases) > 10
    for case in cases:
        engagement, mode, allowed, blocked, expires = case["in"]
        assert policy_identity(engagement, mode, allowed, blocked, expires) == case["digest"], case["in"]


def test_policy_identity_normalizes_mode_aliases_itself():
    """Not every caller pre-normalizes, so the canonical function must.

    `SlotPolicy` and the supervisor fold ``enforce``/``deny_by_default`` into
    ``allowlist`` before calling this. The TypeScript half folds the same
    aliases inside the function. If Python only folded in its callers, a new
    caller passing the engagement's raw mode would hash a different policy
    than the driver expects.
    """
    from runtime.browser_egress import policy_identity

    canonical = policy_identity("eng-mode", "allowlist", ["app.test:443"], [], "")
    for alias in ("enforce", "  ENFORCE ", "deny_by_default", "Deny_By_Default"):
        assert policy_identity("eng-mode", alias, ["app.test:443"], [], "") == canonical, alias


def test_policy_identity_folds_one_ipv4_mapped_address_to_one_version():
    """Every spelling of an IPv4-mapped address must be one policy version."""
    from runtime.browser_egress import policy_identity

    spellings = [
        ["[::ffff:127.0.0.1]:443"],
        ["[::ffff:7f00:1]:443"],
        ["[0:0:0:0:0:ffff:7f00:1]:443"],
        ["[::ffff:127.0.0.1]:443", "[::ffff:7f00:1]:443"],
    ]
    digests = {policy_identity("eng-1", "allowlist", s, [], "") for s in spellings}
    assert len(digests) == 1, digests


def test_slot_policy_modes_normalize_to_allowlist():
    for mode in ("enforce", "deny_by_default", "ALLOWLIST"):
        policy = SlotPolicy.build("eng-mode", allowed_targets=["app.test:443"], mode=mode)
        assert policy.mode == "allowlist"
    with pytest.raises(BrowserSlotPolicyError):
        SlotPolicy.build("eng-mode", allowed_targets=["app.test:443"], mode="open")


def test_default_supervisor_factory_forwards_the_exact_policy(tmp_path):
    from runtime.browser_slots import _default_supervisor_factory

    policy = SlotPolicy.build(
        "eng-default",
        allowed_targets=["app.test:443"],
        blocked_targets=["blocked.test"],
        mode="enforce",
        expires_at="2030-01-01T00:00:00Z",
    )
    supervisor = _default_supervisor_factory(policy, "run-default", "slot-default", "proxy-default")
    try:
        assert supervisor.engagement_id == "eng-default"
        assert supervisor.allowed_targets == ["app.test:443"]
        assert supervisor.blocked_targets == ["blocked.test"]
        assert supervisor.mode == "allowlist"
        assert supervisor.policy_expires_at == "2030-01-01T00:00:00Z"
        assert supervisor.slot_id == "slot-default"
        assert supervisor.proxy_instance_id == "proxy-default"
    finally:
        supervisor.close()
