"""P3.1 — bounded soak tests over real runtime components.

These tests run repeated engagement loops with hard upper bounds on cycles,
wall time, tasks, context size and memory retention. They use the real
``AdaptivePlanExecutor``, ``ContextCompactionManager`` and ``MetricsFeedback``
over a temporary SQLite counter store; no external target, tool binary or model
provider is contacted.

Default bounds stay small enough for routine runs. Operators can increase the
cycle count with ``ARGUS_SOAK_CYCLES`` up to the hard cap, never beyond it.
"""

from __future__ import annotations

import gc
import os
import time
import tracemalloc
import uuid

import pytest

from agent.context_compaction import ContextCompactionManager
from metrics.counters import get_counter
from metrics.feedback import (
    CONTEXT_COMPACTION,
    RECOVERY_SUCCESS,
    REPLAN_TOTAL,
    TASK_FAILURE,
    TASK_SUCCESS,
    TASK_TOTAL,
    MetricsFeedback,
)
from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)

pytestmark = [pytest.mark.soak, pytest.mark.slow]

_MAX_HARD_CYCLES = 100
_MAX_HARD_DEADLINE_SECONDS = 60.0


def _bounded_int(name: str, default: int, upper: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        value = default
    return max(1, min(value, upper))


def _cycles() -> int:
    return _bounded_int("ARGUS_SOAK_CYCLES", 8, _MAX_HARD_CYCLES)


def _deadline_seconds() -> float:
    try:
        value = float(os.getenv("ARGUS_SOAK_DEADLINE_SECONDS", "15"))
    except ValueError:
        value = 15.0
    return max(0.1, min(value, _MAX_HARD_DEADLINE_SECONDS))


def _plan(target: str, *, required_failure: bool = False) -> WorkflowPlan:
    return WorkflowPlan(
        phases=[
            TestingPhase(
                name="recon",
                description="bounded soak recon",
                activation_reason="soak",
                order=10,
                tools=[
                    ToolTask(
                        tool_name="httpx",
                        description="synthetic httpx",
                        priority=1,
                        timeout=2,
                        args_template=["{target}"],
                        required=True,
                    )
                ],
            ),
            TestingPhase(
                name="verify",
                description="bounded soak verification",
                activation_reason="soak",
                order=20,
                tools=[
                    ToolTask(
                        tool_name="sqlmap",
                        description="synthetic sqlmap",
                        priority=1,
                        timeout=2,
                        args_template=["{target}"],
                        required=required_failure,
                    )
                ],
                depends_on=["recon"],
            ),
        ],
        target_url=target,
        total_phases=2,
        activated_phases=2,
        summary="bounded soak plan",
    )


def _feedback(tmp_path) -> tuple[MetricsFeedback, str]:
    return (
        MetricsFeedback(backend="sqlite", db_path=str(tmp_path / "soak-metrics.db")),
        f"soak-{uuid.uuid4().hex}",
    )


def _executor(engagement_id: str, runner, feedback: MetricsFeedback, **kwargs):
    defaults = {
        "engagement_id": engagement_id,
        "target": "https://soak.example.test",
        "policy_gate": lambda tool, target, eng: True,
        "scope_check": lambda target: True,
        "budget": {"max_tasks": 4},
        "metrics_feedback": feedback,
    }
    defaults.update(kwargs)
    return AdaptivePlanExecutor(AdaptiveWorkflowPlanner([]), runner, **defaults)


def test_bounded_soak_loop_compacts_context_and_persists_metrics(tmp_path):
    """Repeated plans, compaction snapshots and counters stay bounded."""
    cycles = _cycles()
    deadline = _deadline_seconds()
    feedback, eng = _feedback(tmp_path)
    manager = ContextCompactionManager(
        eng,
        max_context_tokens=600,
        output_tokens=0,
        store_dir=tmp_path / "compactions",
    )
    started = time.monotonic()
    gc.collect()
    tracemalloc.start()
    baseline_current = 0
    total_executed = 0
    evicted_total = 0

    class Runner:
        def run(self, tool_name, args, timeout=2):
            return {
                "status": "success",
                "stdout": "synthetic output " + ("Z" * 5000),
                "exit_code": 0,
                "findings": [
                    {
                        "type": f"exposure-{tool_name}",
                        "verification_status": "UNVERIFIED",
                    }
                ],
                "evidence_refs": [f"evidence:{tool_name}:{args[0]}"],
                "tokens_used": 12,
            }

    for cycle in range(cycles):
        assert time.monotonic() - started < deadline, "bounded soak exceeded deadline"
        entries = [
            {"role": "observation", "content": f"cycle={cycle} item={i} " + ("Q" * 400)}
            for i in range(40)
        ]
        state = {
            "objective": "bounded soak synthetic objective",
            "authorized_scope": {"targets": ["https://soak.example.test"]},
            "policy_constraints": {"no_override": True},
            "current_task": f"cycle-{cycle}",
            "completed_objectives": [f"objective-{cycle}"],
            "outstanding_objectives": ["objective-final"],
            "decisions": [f"decision-{cycle}"],
            "findings": [
                {
                    "id": f"f-{cycle}",
                    "claimed": True,
                    "verification_status": "SUSPECTED",
                }
            ],
            "evidence_refs": [f"ev-{cycle}"],
            "tool_results": [
                {"tool": "httpx", "output": "W" * 20_000},
                {"tool": "sqlmap", "output": "V" * 20_000},
            ],
        }
        outcome = manager.maybe_compact(entries, state)
        assert outcome is not None
        assert outcome.compacted is True
        feedback.record_context_compaction(
            eng,
            tokens_before=manager.estimate_entries_tokens(entries),
            tokens_after=len(outcome.summary_text),
        )
        evicted_total += len(entries)

        result = _executor(eng, Runner(), feedback).run(_plan("https://soak.example.test"))
        assert result.status == "completed"
        assert result.executed_tasks <= 4
        total_executed += result.executed_tasks
        feedback.record_verification(
            eng, "reproduced" if result.status == "completed" else "inconclusive"
        )
        feedback.record_recovery(eng, success=True)

        current, _peak = tracemalloc.get_traced_memory()
        if cycle == 1:
            baseline_current = current

    # Snapshot is valid, bounded in size and keeps monotonic versioning.
    snapshot_path = tmp_path / "compactions" / f"{eng}.json"
    assert snapshot_path.exists()
    assert snapshot_path.stat().st_size < 30_000
    restored = manager.load()
    assert restored is not None
    assert restored.engagement_id == eng
    assert restored.compaction_count == cycles
    assert restored.objective == "bounded soak synthetic objective"
    assert restored.authorized_scope == {"targets": ["https://soak.example.test"]}
    assert restored.verified_findings == []
    assert len(restored.unverified_findings) == 1
    assert all(
        len(str(item.get("output_summary", ""))) <= 300
        for item in restored.tool_results
    )

    elapsed = time.monotonic() - started
    assert elapsed < deadline
    assert evicted_total == cycles * 40
    assert total_executed == cycles * 2

    stats = feedback.tool_metrics(eng, "httpx")
    assert stats.available
    assert stats.executions == cycles
    assert stats.successes == cycles
    assert stats.findings == cycles
    assert stats.evidence == cycles
    assert feedback.snapshot(eng, tools=["httpx", "sqlmap"])["available"] is True
    assert get_counter(
        TASK_TOTAL, tags={"engagement_id": eng}, backend="sqlite", db_path=feedback.db_path
    ) == cycles * 2
    assert get_counter(
        TASK_SUCCESS,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == cycles * 2
    assert get_counter(
        CONTEXT_COMPACTION,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == cycles
    assert get_counter(
        RECOVERY_SUCCESS,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == cycles

    gc.collect()
    final_current, _peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    growth_bytes = final_current - baseline_current
    assert growth_bytes < 5 * 1024 * 1024, (
        f"soak retained {growth_bytes} bytes across {cycles} cycles"
    )


def test_bounded_soak_failure_injection_recovery_and_advice(tmp_path):
    """Injected tool failures stay bounded and turn into bounded advice."""
    cycles = _cycles()
    deadline = _deadline_seconds()
    feedback, eng = _feedback(tmp_path)
    started = time.monotonic()
    calls = 0

    class FailingRunner:
        def run(self, tool_name, args, timeout=2):
            nonlocal calls
            calls += 1
            if tool_name == "sqlmap":
                raise TimeoutError("synthetic tool timeout")
            return {"status": "success", "stdout": "ok", "exit_code": 0}

    for _ in range(cycles):
        assert time.monotonic() - started < deadline
        result = _executor(
            eng,
            FailingRunner(),
            feedback,
            budget={"max_tasks": 2},
        ).run(_plan("https://soak.example.test", required_failure=True))
        assert result.executed_tasks <= 2
        assert result.status in {"completed", "failed", "stopped"}
        feedback.record_recovery(eng, success=False)

    # No automatic retry loop: exactly one attempt per task per cycle.
    assert calls == cycles * 2
    assert time.monotonic() - started < deadline
    assert feedback.should_retry(eng, "sqlmap", attempt=0, max_retries=2) is False
    assert feedback.choose_tool(["sqlmap", "httpx"], eng) == "httpx"
    advice = feedback.stopping_advice(
        eng,
        completed_objectives=0,
        total_objectives=2,
        failure_rate_stop_threshold=0.4,
    )
    assert advice.recommend_stop is False
    assert advice.recommend_replan is True
    failures = get_counter(
        TASK_FAILURE,
        tags={"engagement_id": eng, "tool": "sqlmap"},
        backend="sqlite",
        db_path=feedback.db_path,
    )
    assert failures == cycles
    replans = get_counter(
        REPLAN_TOTAL,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    )
    assert replans == 0


def test_bounded_soak_executor_stops_on_time_budget_with_fake_clock(tmp_path):
    """The soak loop respects a clock-driven execution budget deterministically."""
    feedback, eng = _feedback(tmp_path)
    now = [0.0]

    def clock() -> float:
        return now[0]

    calls = []

    class SlowRunner:
        def run(self, tool_name, args, timeout=2):
            calls.append(tool_name)
            now[0] += 0.6
            return {"status": "success", "stdout": "ok", "exit_code": 0}

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="many",
                description="many tasks",
                activation_reason="soak",
                order=10,
                tools=[
                    ToolTask(
                        tool_name=f"tool-{i}",
                        description=f"tool {i}",
                        priority=i,
                        timeout=2,
                        args_template=["{target}"],
                    )
                    for i in range(4)
                ],
            )
        ],
        target_url="https://soak.example.test",
        total_phases=1,
        activated_phases=1,
    )
    executor = _executor(
        eng,
        SlowRunner(),
        feedback,
        budget={"max_tasks": 10, "max_seconds": 1.0},
        clock=clock,
    )
    result = executor.run(plan)
    assert result.status == "budget_exhausted"
    assert result.stop_reason.startswith("time budget exhausted")
    assert len(calls) == 2
    assert result.executed_tasks == 2
    assert feedback.snapshot(eng)["counters"][TASK_TOTAL] == 2
    assert (tmp_path / "soak-metrics.db").exists()
