"""A killed worker must not erase the egress verdicts it already caused.

The test starts a real confined AEE execution, lets it make one authorized and
one denied connection, then SIGKILLs the worker process that owns the broker.
Only the existing continuity journal is read afterwards: the verdicts persist,
the dispatched action has no completion, and the timeline calls it
``inconclusive`` rather than ``succeeded``.
"""

from __future__ import annotations

import os
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from aee.target_egress import confinement_kind
from agent.continuity_repository import SQLiteContinuityJournal
from agent.execution_timeline import INCONCLUSIVE, build_execution_timeline

ENGAGEMENT = "eng-crash-recovery"
TASK = "task-crash-recovery"
ACTION = "action-crash-recovery"
ROOT = Path(__file__).resolve().parents[1]


class _Handler(socketserver.BaseRequestHandler):
    body = b"CRASH-RECOVERY-OK"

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


HARNESS = r'''
import sys
from pathlib import Path

from aee import AEEManager, RestrictedSubprocessBackend, TaskArtifactStore, WorkspaceManager
from aee.contracts import ExecutionRequest, ScriptRequest
from aee.target_egress import confinement_kind
from agent.continuity_repository import AGENT_STARTED, TOOL_STARTED, get_continuity_journal

base = Path(sys.argv[1])
allowed_port = int(sys.argv[2])
denied_port = int(sys.argv[3])

kind = confinement_kind()
if not kind:
    raise SystemExit("no host egress confinement mechanism")

manager = AEEManager(
    workspace_manager=WorkspaceManager(base / "workspaces"),
    backend=RestrictedSubprocessBackend(egress_confinement_probe=lambda: kind),
    artifact_store=TaskArtifactStore(str(base / "artifacts")),
)
session = manager.request_environment(
    ExecutionRequest(
        engagement_id="eng-crash-recovery",
        task_id="task-crash-recovery",
        agent_id="agent-crash-recovery",
        objective="prove forced-termination reconstruction",
        authorized_targets=(f"http://127.0.0.1:{allowed_port}",),
        requested_capabilities=("http",),
        require_enforced_isolation=("target_only_network",),
        correlation_id="action-crash-recovery",
    )
)

journal = get_continuity_journal()
journal.append(
    "eng-crash-recovery",
    AGENT_STARTED,
    payload={"objective": "prove forced-termination reconstruction"},
)
journal.append(
    "eng-crash-recovery",
    TOOL_STARTED,
    action_id="action-crash-recovery",
    tool="aee_execute_script",
    payload={"arguments": {"script_id": "script-crash-recovery"}},
)

content = f"""
import urllib.request, time

body = urllib.request.urlopen('http://127.0.0.1:{allowed_port}/ok', timeout=5).read()
assert body == b'CRASH-RECOVERY-OK', body
# Assembled at runtime so the pre-dispatch static URL scan cannot see it;
# the broker still has to refuse the real connection attempt.
denied = 'http' + '://127.0.0.1:' + str({denied_port}) + '/no'
try:
    urllib.request.urlopen(denied, timeout=3)
    print('UNEXPECTED-ALLOW')
except Exception:
    print('DENIED-EXPECTED')
time.sleep(3)
"""
manager.execute_script(
    session.session_id,
    ScriptRequest(
        script_id="script-crash-recovery",
        task_id="task-crash-recovery",
        agent_id="agent-crash-recovery",
        filename="crash.py",
        runtime="python3",
        content=content,
    ),
)
'''


def _egress_events(journal: SQLiteContinuityJournal):
    return [
        event
        for event in journal.events(ENGAGEMENT)
        if event.event_type == "egress_decision"
    ]


@pytest.mark.skipif(
    confinement_kind() == "", reason="no host egress confinement mechanism"
)
def test_forced_worker_termination_keeps_egress_verdicts_and_is_inconclusive(
    tmp_path,
):
    allowed = _server()
    denied = _server()
    db_path = tmp_path / "continuity.db"
    harness = tmp_path / "crash_worker.py"
    harness.write_text(HARNESS, encoding="utf-8")

    env = dict(os.environ)
    env["ARGUS_LOCAL_MODE"] = "1"
    env["ARGUS_CONTINUITY_DB"] = str(db_path)
    # The scenario dials a loopback target on purpose. Internal destinations
    # require both an explicit scope grant (the session's authorized target)
    # and the operator opt-in, exactly like every other tool path.
    env["ARGUS_ALLOW_INTERNAL_TARGETS"] = "1"
    env.pop("DATABASE_URL", None)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"

    worker = subprocess.Popen(  # noqa: S603 - fixed interpreter and fixture script
        [
            sys.executable,
            str(harness),
            str(tmp_path),
            str(allowed.server_address[1]),
            str(denied.server_address[1]),
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    journal = None
    try:
        deadline = time.monotonic() + 45
        verdicts = []
        seen: dict[str, str] = {}
        while time.monotonic() < deadline and worker.poll() is None:
            try:
                if journal is None:
                    journal = SQLiteContinuityJournal(str(db_path))
                verdicts = _egress_events(journal)
            except Exception:  # noqa: BLE001 - the harness may still be writing
                verdicts = []
            # Wait for both *logical* verdicts, not merely two journal rows:
            # the authorized connection writes a pre-connect decision and an
            # observed result, so a row count of two can be reached while the
            # denied attempt has not run yet. Breaking there made the outcome
            # depend on scheduling (a collection-order-dependent failure).
            seen = {}
            for event in verdicts:
                seen.setdefault(
                    str(event.payload.get("network_request_id") or event.event_id),
                    event.payload["decision"],
                )
            if {"allow", "deny"} <= set(seen.values()):
                break
            time.sleep(0.05)

        if not {"allow", "deny"} <= set(seen.values()):
            worker.kill()
            stdout, stderr = worker.communicate(timeout=10)
            pytest.fail(
                "the confined worker did not record both verdicts before "
                f"termination\nstdout:\n{stdout}\nstderr:\n{stderr}"
            )

        # Forced termination, with no normal execution closeout.
        worker.kill()
        worker.wait(timeout=10)
    finally:
        allowed.shutdown()
        denied.shutdown()
        for server in (allowed, denied):
            server.server_close()

    if journal is None:
        journal = SQLiteContinuityJournal(str(db_path))
    try:
        events = journal.events(ENGAGEMENT)
        before = len(events)
        timeline = build_execution_timeline(ENGAGEMENT, journal)
        after = len(journal.events(ENGAGEMENT))
    finally:
        journal.close()

    egress = [event for event in events if event.event_type == "egress_decision"]
    # Each connection is one logical verdict: a pre-connect decision and, for
    # the authorized one, an observed result sharing its identity.
    first_seen: dict[str, str] = {}
    for event in egress:
        first_seen.setdefault(
            str(event.payload.get("network_request_id") or event.event_id),
            event.payload["decision"],
        )
    assert list(first_seen.values()) == ["allow", "deny"]
    assert all(event.action_id == ACTION for event in egress)
    assert len({event.payload["execution_id"] for event in egress}) == 1
    assert not any(event.event_type == "tool_completed" for event in events)

    assert len(timeline.actions) == 1
    action = timeline.actions[0]
    assert action.action_id == ACTION
    assert action.status == INCONCLUSIVE
    assert action.completion is None
    verdicts: dict[str, str] = {}
    for item in action.egress:
        verdicts.setdefault(
            str(item["payload"].get("network_request_id") or item["event_id"]),
            item["payload"]["decision"],
        )
    assert list(verdicts.values()) == ["allow", "deny"]
    assert len(action.execution_ids) == 1
    assert timeline.summary["succeeded"] == 0
    assert timeline.summary["inconclusive"] == 1
    assert timeline.summary["egress_allowed"] == 1
    assert timeline.summary["egress_denied"] == 1

    document = timeline.to_dict()
    assert document["read_only"] is True
    assert document["replay_performed"] is False
    # Building the timeline is inspection only: it did not append to the
    # journal or execute anything.
    assert after == before
