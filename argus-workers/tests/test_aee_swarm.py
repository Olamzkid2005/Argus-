"""Swarm and recovery tests for AEE (Stage 6)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from aee.contracts import BudgetExceeded, SessionState
from aee.manager import AEEManager, ExecutionBudget
from tests.aee_support import ENGAGEMENT, TASK, build_bundle, make_request, make_script


def test_simultaneous_tasks_keep_separate_workspaces(tmp_path):
    bundle = build_bundle(tmp_path)
    first = bundle.manager.request_environment(make_request(task_id="task-a"))
    second = bundle.manager.request_environment(make_request(task_id="task-b"))

    assert first.workspace_path != second.workspace_path
    bundle.manager.execute_script(
        first.session_id,
        make_script(
            task_id="task-a",
            content="from pathlib import Path; Path('a.txt').write_text('a')",
        ),
    )
    bundle.manager.execute_script(
        second.session_id,
        make_script(
            task_id="task-b",
            content="from pathlib import Path; Path('b.txt').write_text('b')",
        ),
    )

    first_ws = Path(first.workspace_path)
    second_ws = Path(second.workspace_path)
    assert (first_ws / "a.txt").read_text() == "a"
    assert (second_ws / "b.txt").read_text() == "b"
    assert not (first_ws / "b.txt").exists()
    assert not (second_ws / "a.txt").exists()


def test_one_tasks_cleanup_does_not_terminate_a_sibling(tmp_path):
    bundle = build_bundle(tmp_path)
    first = bundle.manager.request_environment(make_request(task_id="task-a"))
    second = bundle.manager.request_environment(make_request(task_id="task-b"))
    first_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    second_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    registry = bundle.backend._registry_or_default()
    try:
        registry.register_task(
            ENGAGEMENT, "task-a", first.session_id, first_proc
        )
        registry.register_task(
            ENGAGEMENT, "task-b", second.session_id, second_proc
        )

        report = bundle.backend.terminate(first)

        assert report["ok"] is True
        assert first_proc.poll() is not None
        assert second_proc.poll() is None
        assert registry.active_for_task(
            ENGAGEMENT, "task-b", second.session_id
        ) == [second_proc.pid]
    finally:
        for proc in (first_proc, second_proc):
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)


def test_worker_restart_reconciles_abandoned_sessions(tmp_path):
    bundle = build_bundle(tmp_path)
    session = bundle.manager.request_environment(make_request())
    session_file = Path(session.workspace_path) / "session.json"
    document = json.loads(session_file.read_text("utf-8"))
    document["state"] = SessionState.RUNNING.value
    session_file.write_text(json.dumps(document), encoding="utf-8")

    restarted = AEEManager(
        workspace_manager=bundle.workspace,
        artifact_store=bundle.store,
        backend=bundle.backend,
    )

    reports = restarted.reconcile_abandoned_sessions()

    assert len(reports) == 1
    assert reports[0]["session_id"] == session.session_id
    assert reports[0]["previous_state"] == "running"
    assert reports[0]["state"] == "completed"
    assert not Path(session.workspace_path).exists()


def test_engagement_execution_budget_is_enforced(tmp_path):
    bundle = build_bundle(
        tmp_path, budget=ExecutionBudget(max_executions=1)
    )
    session = bundle.manager.request_environment(make_request())
    bundle.manager.execute_script(
        session.session_id, make_script(content="print('one')")
    )

    with pytest.raises(BudgetExceeded):
        bundle.manager.execute_script(
            session.session_id, make_script(content="print('two')")
        )


def test_concurrent_session_budget_is_enforced_and_released(tmp_path):
    bundle = build_bundle(
        tmp_path,
        budget=ExecutionBudget(max_concurrent_sessions=1),
    )
    first = bundle.manager.request_environment(make_request(task_id="task-a"))
    with pytest.raises(BudgetExceeded):
        bundle.manager.request_environment(make_request(task_id="task-b"))

    final = bundle.manager.finalize_task(first.session_id)
    assert final.ok is True

    second = bundle.manager.request_environment(make_request(task_id="task-b"))
    assert second.state is SessionState.READY


def test_orphan_processes_are_visible_and_terminated(tmp_path):
    bundle = build_bundle(tmp_path)
    session = bundle.manager.request_environment(make_request())
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    registry = bundle.backend._registry_or_default()
    try:
        registry.register_task(ENGAGEMENT, TASK, session.session_id, proc)
        inspection = bundle.manager.inspect_session(session.session_id)
        assert proc.pid in inspection["active_pids"]

        report = bundle.backend.terminate(session)

        assert report["ok"] is True
        assert proc.pid in report["terminated"]
        assert registry.active_for_task(ENGAGEMENT, TASK, session.session_id) == []
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
