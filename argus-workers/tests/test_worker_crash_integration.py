"""P1.4: real child-worker crash detection and recovery integration tests."""

from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

from control_plane.contracts import (
    WorkerTimeoutError,
    WorkerTransportError,
)
from control_plane.dispatcher import ControlPlaneDispatcher
from control_plane.worker_bridge import MCPTaskBridge

try:
    import pgserver  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    pgserver = None


def _reset_connection_manager() -> None:
    import database.connection as connection

    if connection._db is not None:
        connection._db.close()
    connection._db = None


@pytest.fixture(scope="module")
def pg_url(tmp_path_factory):
    if pgserver is None:
        pytest.skip("pgserver unavailable")
    server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata_worker_crash")))
    url = server.get_uri()
    _reset_connection_manager()
    yield url
    _reset_connection_manager()
    server.cleanup()


# ── Transports with real child processes ─────────────────────────────

MALFORMED_WORKER = """
import sys
for line in sys.stdin:
    sys.stderr.write("malformed-worker-stderr\\n")
    sys.stderr.flush()
    sys.stdout.write("{not valid json}\\n")
    sys.stdout.flush()
"""


BROKEN_CHANNEL_WORKER = """
import os, sys, time
sys.stderr.write("channel-broken-diagnostic\\n")
sys.stderr.flush()
os.close(1)
time.sleep(0.2)
"""


TIMEOUT_WORKER = """
import sys, time
for line in sys.stdin:
    sys.stderr.write("slow-worker-diagnostic\\n")
    sys.stderr.flush()
    time.sleep(10)
"""


def _bridge(script: str, *, timeout: float = 2.0) -> MCPTaskBridge:
    return MCPTaskBridge(
        [sys.executable, "-c", script], timeout_seconds=timeout
    )


def test_malformed_worker_reply_records_diagnostics():
    bridge = _bridge(MALFORMED_WORKER)
    try:
        with pytest.raises(WorkerTransportError) as exc:
            bridge.bootstrap({"engagement_id": "e-1"})
        assert "not JSON" in str(exc.value)
        assert "malformed-worker-stderr" in str(exc.value)
        assert "malformed-worker-stderr" in exc.value.stderr
    finally:
        bridge.close()


def test_broken_worker_channel_is_detected_with_diagnostics():
    bridge = _bridge(BROKEN_CHANNEL_WORKER)
    try:
        with pytest.raises(WorkerTransportError) as exc:
            bridge.bootstrap({"engagement_id": "e-1"})
        assert "channel-broken-diagnostic" in str(exc.value)
    finally:
        bridge.close()


def test_worker_timeout_includes_stderr_and_kills_child():
    bridge = _bridge(TIMEOUT_WORKER, timeout=0.3)
    try:
        with pytest.raises(WorkerTimeoutError) as exc:
            bridge.explore({"engagement_id": "e-1"})
        assert isinstance(exc.value, TimeoutError)
        assert "slow-worker-diagnostic" in str(exc.value)
        assert "slow-worker-diagnostic" in exc.value.stderr
    finally:
        bridge.close()


# ── Full dispatcher + PostgreSQL + real worker crash ────────────────

WORKER = """
import json, os, sys, time

crash_flag = sys.argv[1]
pid_file = sys.argv[2]

def respond(request, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    if method == "task_bootstrap":
        Path = __import__("pathlib").Path
        Path(pid_file).write_text(str(os.getpid()), encoding="utf-8")
        if os.path.exists(crash_flag):
            sys.stderr.write("worker-fatal: simulated crash during bootstrap\\n")
            sys.stderr.flush()
            time.sleep(60)
            continue
        respond(request, {
            "accepted": True,
            "data": {
                "fact": {"description": "Bootstrapped fact from restarted worker"},
                "complete": {"description": "Bootstrap complete"},
            },
        })
    else:
        respond(request, {"accepted": False, "error": "unsupported method"})
"""


def _worker_pid(pid_file: Path, *, timeout: float = 10.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pid_file.exists():
            text = pid_file.read_text(encoding="utf-8").strip()
            if text:
                return int(text)
        time.sleep(0.05)
    raise AssertionError("worker did not start its assigned task in time")


def test_real_worker_crash_is_detected_recorded_and_retried_once(
    pg_url, tmp_path, monkeypatch
):
    from control_plane.store import PostgresControlPlaneStore
    from database.connection import db_cursor, get_db
    from database.migrations.runner import run_migrations

    monkeypatch.setenv("DATABASE_URL", pg_url)
    monkeypatch.setenv("ARGUS_HIERARCHICAL_DELEGATION", "on")
    _reset_connection_manager()
    run_migrations(pg_url)

    store = PostgresControlPlaneStore()
    engagement_id = "99900000-0000-0000-0000-000000000001"
    with get_db().connection() as conn:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO engagements (id, target, status) VALUES (%s, %s, %s)",
            (engagement_id, "https://worker-crash.example.test", "running"),
        )
        cur.close()
    store.graph.create_node(
        engagement_id,
        "goal",
        payload={"objective": "prove worker crash recovery"},
        state="open",
        origin="test",
    )

    worker_script = tmp_path / "crash_worker.py"
    worker_script.write_text(WORKER, encoding="utf-8")
    crash_flag = tmp_path / "crash.flag"
    crash_flag.write_text("crash", encoding="utf-8")
    pid_file = tmp_path / "worker.pid"
    worker_id = "crash-test-worker"
    store.register_worker(worker_id, ["bootstrap"])

    bridge = MCPTaskBridge(
        [
            sys.executable,
            str(worker_script),
            str(crash_flag),
            str(pid_file),
        ],
        worker_id=worker_id,
        timeout_seconds=15.0,
    )
    dispatcher = ControlPlaneDispatcher(store, bridge, owner="crash-test-dispatcher")
    outcome: dict = {}

    def run_first_tick() -> None:
        try:
            outcome["first"] = dispatcher.tick(engagement_id)
        except Exception as exc:  # noqa: BLE001 - surfaced by assertion below
            outcome["error"] = exc

    thread = threading.Thread(target=run_first_tick, daemon=True)
    thread.start()
    crashed_pid = _worker_pid(pid_file)
    # Forceful, ungraceful termination of the real Argus-managed worker.
    os.kill(crashed_pid, signal.SIGKILL)
    thread.join(timeout=15)
    assert not thread.is_alive(), "dispatcher did not detect worker exit"
    assert "error" not in outcome, outcome.get("error")
    assert outcome["first"] == "bootstrap"

    with db_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, status, worker_id, error
            FROM control_plane_tasks
            WHERE engagement_id = %s
            ORDER BY started_at ASC
            """,
            (engagement_id,),
        )
        tasks_after_crash = [dict(zip([d[0] for d in cursor.description], row, strict=False)) for row in cursor.fetchall()]
    assert len(tasks_after_crash) == 1
    failed = tasks_after_crash[0]
    assert failed["status"] == "failed"
    assert failed["worker_id"] == worker_id
    assert "exit code" in failed["error"]
    assert "worker-fatal: simulated crash during bootstrap" in failed["error"]

    # Worker is fenced and the reservation is released for safe recovery.
    workers = {row["worker_id"]: row for row in store.list_workers()}
    assert workers[worker_id]["healthy"] is False
    assert store.bootstrap_row(engagement_id)["status"] == "released"
    assert store.graph_counts(engagement_id)["facts"] == 0

    # Parent runtime remains operational: restart the worker and retry.
    crash_flag.unlink()
    store.set_worker_health(worker_id, healthy=True)
    try:
        assert dispatcher.tick(engagement_id) == "bootstrap"
    finally:
        bridge.close()

    restarted_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert restarted_pid != crashed_pid
    assert store.bootstrap_row(engagement_id)["status"] == "completed"
    assert store.graph_counts(engagement_id)["facts"] == 2

    with db_cursor() as cursor:
        cursor.execute(
            """
            SELECT id, status, error
            FROM control_plane_tasks
            WHERE engagement_id = %s
            ORDER BY started_at ASC, id ASC
            """,
            (engagement_id,),
        )
        tasks_after_retry = [dict(zip([d[0] for d in cursor.description], row, strict=False)) for row in cursor.fetchall()]
    assert [row["status"] for row in tasks_after_retry] == ["failed", "succeeded"]

    # Duplicate prevention: the completed bootstrap is not dispatched again.
    dispatcher.release_leadership(engagement_id)
    dispatcher_again = ControlPlaneDispatcher(
        store, bridge, owner="crash-test-dispatcher-2"
    )
    assert dispatcher_again.tick(engagement_id) in (None, "waiting")
    dispatcher_again.release_leadership(engagement_id)
    with db_cursor() as cursor:
        cursor.execute(
            "SELECT COUNT(*) FROM control_plane_tasks WHERE engagement_id = %s",
            (engagement_id,),
        )
        assert cursor.fetchone()[0] == 2
    assert store.graph_counts(engagement_id)["facts"] == 2
