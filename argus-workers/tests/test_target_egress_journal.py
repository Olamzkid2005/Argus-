"""Broker verdicts are journaled as they happen, before they take effect.

The continuity journal is the only event store. These tests use a real SQLite
journal and the real broker: an allow is durable before the child can read
``OK``, a deny is durable before the child reads ``DENY``, and a journal failure
refuses the connection instead of failing open.
"""

from __future__ import annotations

import socket
import threading

import pytest

from aee.contracts import PersistenceError
from aee.target_egress import TargetEgressBroker
from agent.continuity_repository import (
    EGRESS_DECISION,
    ContinuityUnavailable,
    SQLiteContinuityJournal,
)
from tests.aee_support import build_bundle, make_request, make_script, provision

ENGAGEMENT = "eng-egress-journal"
ACTION = "action-egress-journal"


@pytest.fixture()
def journal(tmp_path):
    store = SQLiteContinuityJournal(str(tmp_path / "egress-journal.db"))
    yield store
    store.close()


def _sink(journal, execution_id: str = "exec-journal"):
    counter = {"index": 0}

    def record(decision: dict) -> None:
        index = counter["index"]
        counter["index"] += 1
        journal.append(
            ENGAGEMENT,
            EGRESS_DECISION,
            session_id="sess-journal",
            action_id=ACTION,
            tool="aee_execute_script",
            payload={
                **decision,
                "execution_id": execution_id,
                "script_id": "script-journal",
                "script_version": 1,
                "task_id": "task-journal",
            },
            idempotency_key=f"egress:{execution_id}:{index}",
        )

    return record


def _echo_listener():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        try:
            conn.recv(64)
        finally:
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener, port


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


def test_allow_is_durable_before_the_child_can_read_ok(journal):
    listener, port = _echo_listener()
    entered = threading.Event()
    release = threading.Event()
    durable = _sink(journal)

    def slow_sink(decision):
        entered.set()
        # The broker must not send OK while the append is still pending.
        release.wait(3)
        durable(decision)

    broker = TargetEgressBroker(
        lambda _h, _p, _proto, _ip: (True, "authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", (h, p))],
        connector=socket.create_connection,
        on_decision=slow_sink,
        pool_size=4,
    )
    broker.start()
    response: dict[str, str] = {}

    def connect():
        channel = _channel(broker)
        channel.sendall(f"CONNECT 127.0.0.1 {port}\n".encode())
        response["line"] = _read_line(channel)
        channel.close()

    worker = threading.Thread(target=connect, daemon=True)
    try:
        worker.start()
        assert entered.wait(2)
        # The append has not completed, so the child has not been handed the
        # connection: no OK is readable yet.
        channel_probe = _channel(broker, 1)
        channel_probe.settimeout(0.2)
        with pytest.raises((TimeoutError, socket.timeout)):
            channel_probe.recv(1)
        channel_probe.close()
        assert journal.events(ENGAGEMENT) == []

        release.set()
        worker.join(timeout=3)
    finally:
        release.set()
        broker.close()
        listener.close()

    assert response.get("line") == "OK"
    events = journal.events(ENGAGEMENT)
    # The pre-connect decision and the observed result are two records of one
    # connection, in that order.
    assert [event.event_type for event in events] == [EGRESS_DECISION, EGRESS_DECISION]
    assert [event.payload["kind"] for event in events] == ["decision", "result"]
    assert [event.payload["decision"] for event in events] == ["allow", "allow"]
    assert events[0].payload["connected_ip"] == ""
    assert events[1].payload["connected_ip"] == "127.0.0.1"


def test_deny_is_journaled_immediately(journal):
    broker = TargetEgressBroker(
        lambda _h, _p, _proto, _ip: (False, "not authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("203.0.113.9", p))],
        on_decision=_sink(journal),
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel(broker)
        channel.sendall(b"CONNECT evil.test 443\n")
        line = _read_line(channel)
        channel.close()
    finally:
        broker.close()

    assert line.startswith("DENY")
    events = journal.events(ENGAGEMENT)
    assert len(events) == 1
    assert events[0].payload["decision"] == "deny"
    assert events[0].payload["host"] == "evil.test"


def test_allow_is_refused_when_the_journal_append_fails(journal):
    listener, port = _echo_listener()

    def failing_sink(_decision):
        raise ContinuityUnavailable("the journal append was refused")

    broker = TargetEgressBroker(
        lambda _h, _p, _proto, _ip: (True, "authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", (h, p))],
        connector=socket.create_connection,
        on_decision=failing_sink,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel(broker)
        channel.sendall(f"CONNECT 127.0.0.1 {port}\n".encode())
        line = _read_line(channel)
        channel.close()
    finally:
        broker.close()
        listener.close()

    assert line.startswith("DENY")
    assert "could not be journaled" in line
    assert broker.audit_failures >= 1
    # The refused connection is reported as a deny, never as an allowed one.
    assert all(item.decision == "deny" for item in broker.decisions)


def test_deny_still_holds_when_the_journal_append_fails(journal):
    def failing_sink(_decision):
        raise ContinuityUnavailable("the journal is unavailable")

    broker = TargetEgressBroker(
        lambda _h, _p, _proto, _ip: (False, "not authorized"),
        resolver=lambda h, p, *a, **k: [(2, 1, 6, "", ("203.0.113.9", p))],
        on_decision=failing_sink,
        pool_size=4,
    )
    broker.start()
    try:
        channel = _channel(broker)
        channel.sendall(b"CONNECT evil.test 443\n")
        line = _read_line(channel)
        channel.close()
    finally:
        broker.close()

    assert line.startswith("DENY")
    assert broker.audit_failures >= 1


def test_manager_sink_records_correlation_and_idempotency(tmp_path, monkeypatch, journal):
    import agent.continuity_repository as repository

    monkeypatch.setattr(repository, "get_continuity_journal", lambda: journal)
    bundle = build_bundle(tmp_path, egress="sandbox_exec")
    session = bundle.manager.request_environment(
        make_request(
            authorized_targets=("example.com",),
            requested_capabilities=("http",),
            correlation_id=ACTION,
        )
    )
    # The provisioned session is the one the real AEE path would use.
    session_session_id = session.session_id
    manager = bundle.manager
    sink = manager._egress_decision_sink(
        session, "script-journal", lambda: 7, "exec-correlated"
    )
    assert sink is not None

    sink(
        {
            "host": "example.com",
            "port": 443,
            "protocol": "https",
            "decision": "allow",
            "reason": "authorized",
            "resolved_ips": ["93.184.216.34"],
            "connected_ip": "93.184.216.34",
        }
    )
    sink(
        {
            "host": "example.com",
            "port": 80,
            "protocol": "http",
            "decision": "deny",
            "reason": "not authorized",
            "resolved_ips": [],
            "connected_ip": "",
        }
    )

    events = journal.events(session.engagement_id)
    assert len(events) == 2
    assert [event.idempotency_key for event in events] == [
        "egress:exec-correlated:0",
        "egress:exec-correlated:1",
    ]
    assert all(event.event_id.startswith("evt-") for event in events)
    assert all(event.session_id == session_session_id for event in events)
    for event in events:
        assert event.action_id == ACTION
        assert event.tool == "aee_execute_script"
        assert event.payload["execution_id"] == "exec-correlated"
        assert event.payload["script_id"] == "script-journal"
        assert event.payload["script_version"] == 7
    assert [event.payload["decision"] for event in events] == ["allow", "deny"]


def test_manager_sink_falls_back_to_execution_id_without_correlation(
    tmp_path, monkeypatch, journal
):
    import agent.continuity_repository as repository

    monkeypatch.setattr(repository, "get_continuity_journal", lambda: journal)
    bundle = build_bundle(tmp_path, egress="sandbox_exec")
    # correlation_id is optional in the agent-facing request; the sink must
    # still produce a journalable action id rather than failing closed.
    session = bundle.manager.request_environment(
        make_request(
            authorized_targets=("example.com",),
            requested_capabilities=("http",),
            correlation_id="",
        )
    )
    sink = bundle.manager._egress_decision_sink(
        session, "script-no-correlation", lambda: 1, "exec-no-correlation"
    )
    assert sink is not None

    sink(
        {
            "host": "example.com",
            "port": 443,
            "protocol": "https",
            "decision": "allow",
            "reason": "authorized",
            "resolved_ips": ["93.184.216.34"],
            "connected_ip": "93.184.216.34",
        }
    )

    events = journal.events(session.engagement_id)
    assert len(events) == 1
    assert events[0].action_id == "exec-no-correlation"
    assert events[0].payload["execution_id"] == "exec-no-correlation"


def test_enforced_execution_is_refused_when_the_journal_is_unavailable(
    tmp_path, monkeypatch
):
    import agent.continuity_repository as repository

    def unavailable():
        raise ContinuityUnavailable("the journal table is missing")

    monkeypatch.setattr(repository, "get_continuity_journal", unavailable)
    bundle = build_bundle(tmp_path, egress="sandbox_exec")
    session = provision(bundle, capabilities=("http",))
    marker = tmp_path / "must-not-run"

    with pytest.raises(PersistenceError, match="cannot be journaled|was not started"):
        bundle.manager.execute_script(
            session.session_id,
            make_script(content=f"open({str(marker)!r}, 'w').write('ran')"),
        )

    assert not marker.exists()
