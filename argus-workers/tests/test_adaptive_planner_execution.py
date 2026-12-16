"""P2.1 — adaptive planner tasks genuinely drive execution."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from orchestrator_pkg.planning.adaptive_executor import (
    AdaptivePlanExecutor,
    ToolUnavailableError,
)
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.phases._registry import _PhaseDefinition


class StubRunner:
    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler

    def run(self, tool_name, args, timeout=180):
        self.calls.append((tool_name, list(args), timeout))
        if self.handler is not None:
            return self.handler(tool_name, args, timeout)
        return {
            "status": "success",
            "stdout": f"{tool_name} ok",
            "stderr": "",
            "exit_code": 0,
        }


def _plan(*phases):
    plan = WorkflowPlan(
        phases=list(phases),
        target_url="https://example.test",
        total_phases=len(phases),
        activated_phases=len(phases),
        summary="test plan",
    )
    return plan


def _phase(name, tools, *, order=10, depends_on=None, triggers=None):
    return TestingPhase(
        name=name,
        description=name,
        activation_reason="test",
        order=order,
        tools=list(tools),
        depends_on=list(depends_on or []),
        triggers=list(triggers or []),
    )


def _task(name, *, priority=100, args=None, required=False, depends_on=None):
    return ToolTask(
        tool_name=name,
        description=name,
        priority=priority,
        timeout=10,
        args_template=list(args or ["{target}"]),
        required=required,
        depends_on=list(depends_on or []),
    )


def _executor(planner, runner, **kwargs):
    defaults = {
        "engagement_id": "eng-1",
        "target": "https://example.test",
        "policy_gate": lambda tool, target, eng: True,
        "scope_check": lambda target: True,
    }
    defaults.update(kwargs)
    return AdaptivePlanExecutor(planner, runner, **defaults)


def _policy_document(**overrides) -> dict:
    doc = {
        "schema_version": 1,
        "targets": {"authorized_domains": ["example.test"]},
    }
    doc.update(overrides)
    return doc


def _policy_executor(runner, *, tool_name="httpx", **kwargs):
    """Executor wired to the real policy evaluator (no injected policy_gate)."""
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase("one", [_task(tool_name, args=["{target}"] )])
    defaults = {
        "engagement_id": "eng-1",
        "target": "https://example.test",
        "scope_check": lambda target: True,
    }
    defaults.update(kwargs)
    return AdaptivePlanExecutor(planner, runner, **defaults), _plan(phase)


@pytest.fixture
def _clean_policy_state():
    from runtime.engagement_policy import clear_auth_registries, clear_policy_cache

    clear_policy_cache()
    clear_auth_registries()
    yield
    clear_policy_cache()
    clear_auth_registries()


@pytest.mark.usefixtures("_clean_policy_state")
def test_real_policy_evaluator_allows_permitted_execution(monkeypatch):
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: _policy_document(),
    )
    runner = StubRunner()
    executor, plan = _policy_executor(runner)
    result = executor.run(plan)
    assert result.status == "completed"
    assert [call[0] for call in runner.calls] == ["httpx"]


@pytest.mark.usefixtures("_clean_policy_state")
@pytest.mark.parametrize(
    ("tool_name", "document", "expected_reason"),
    [
        (
            "httpx",
            _policy_document(expires_at="2020-01-01T00:00:00+00:00"),
            "expired",
        ),
        (
            "cloud_metadata_probe",
            _policy_document(prohibited_methods=["cloud_metadata_access"]),
            "forbids",
        ),
        (
            "httpx",
            _policy_document(
                authentication={"required": True, "context": "engagement-session"}
            ),
            "authenticat",
        ),
        (
            "httpx",
            {"schema_version": 999},
            "cannot be understood",
        ),
    ],
)
def test_real_policy_evaluator_denials_never_invoke_runner(
    monkeypatch, tool_name, document, expected_reason
):
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: document,
    )
    runner = StubRunner()
    executor, plan = _policy_executor(runner, tool_name=tool_name)
    result = executor.run(plan)
    assert result.status != "completed"
    assert result.outcomes[0].status == "unauthorized"
    assert expected_reason in result.outcomes[0].error.lower()
    assert runner.calls == []


@pytest.mark.usefixtures("_clean_policy_state")
def test_real_policy_evaluator_store_failure_never_invokes_runner(monkeypatch):
    def fail(_engagement_id):
        raise RuntimeError("policy store unavailable")

    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document", fail
    )
    runner = StubRunner()
    executor, plan = _policy_executor(runner)
    result = executor.run(plan)
    assert result.status != "completed"
    assert result.outcomes[0].status == "unauthorized"
    assert "unavailable" in result.outcomes[0].error.lower() or "failed" in result.outcomes[0].error.lower()
    assert runner.calls == []


def test_plan_generation_orders_phases_and_dependencies():
    recon = SimpleNamespace(target_url="https://example.test")
    defs = [
        _PhaseDefinition(
            name="later",
            description="later",
            order=20,
            activate_fn=lambda rc: (True, "signal"),
            tools_fn=lambda rc: [_task("later_tool")],
            depends_on=["first"],
        ),
        _PhaseDefinition(
            name="first",
            description="first",
            order=10,
            activate_fn=lambda rc: (True, "signal"),
            tools_fn=lambda rc: [_task("first_tool")],
        ),
    ]
    planner = AdaptiveWorkflowPlanner(defs)
    plan = planner.build_plan(recon, engagement_id="eng-1")
    assert [p.name for p in plan.phases] == ["first", "later"]
    assert plan.phases[1].depends_on == ["first"]
    runner = StubRunner()
    result = _executor(planner, runner, scope_check=lambda t: True).run(plan)
    assert result.status == "completed"
    assert [c[0] for c in runner.calls] == ["first_tool", "later_tool"]
    assert result.phase_statuses == {"first": "completed", "later": "completed"}


def test_executes_tasks_in_priority_order_resolves_args_and_captures_evidence():
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase(
        "scanning",
        [
            _task("slow", priority=20, args=["{target}", "{engagement_id}"]),
            _task("fast", priority=10, args=["{targets}"]),
        ],
    )
    plan = _plan(phase)
    runner = StubRunner(
        lambda tool, args, timeout: {
            "status": "success",
            "stdout": f"{tool}:{args}",
            "stderr": "",
            "exit_code": 0,
            "findings": [{"type": "exposure", "source_tool": tool}],
        }
    )
    recorded = []

    def evidence(task, result):
        ref = f"evidence:{task.tool_name}"
        recorded.append((task.tool_name, result["stdout"]))
        return [ref]

    result = _executor(
        planner, runner, evidence_recorder=evidence
    ).run(plan)
    assert result.status == "completed"
    assert [c[0] for c in runner.calls] == ["fast", "slow"]
    assert [c[1] for c in runner.calls] == [
        ["https://example.test"],
        ["https://example.test", "eng-1"],
    ]
    assert result.executed_tasks == 2
    assert len(result.findings) == 2
    assert result.evidence_refs == ["evidence:fast", "evidence:slow"]
    assert plan.executed["scanning"] == "completed"
    assert plan.get_coverage_report()["execution_coverage_status"] == "observed"


def test_task_dependencies_skip_blocked_tasks_and_failed_required_blocks_phase():
    planner = AdaptiveWorkflowPlanner([])
    phase1 = _phase(
        "one",
        [
            _task("bootstrap"),
            _task("dependent", depends_on=["bootstrap"]),
            _task("will_fail"),
            _task("blocked_after_fail", depends_on=["will_fail"]),
        ],
    )
    phase2 = _phase("two", [_task("after_one")], order=20, depends_on=["one"])

    def handler(tool, args, timeout):
        if tool == "will_fail":
            raise RuntimeError("boom")
        return {"status": "success", "stdout": "", "exit_code": 0}

    runner = StubRunner(handler)
    result = _executor(planner, runner).run(_plan(phase1, phase2))
    assert [c[0] for c in runner.calls] == [
        "bootstrap",
        "dependent",
        "will_fail",
        "after_one",
    ]
    statuses = {o.tool_name: o.status for o in result.outcomes}
    assert statuses["bootstrap"] == "completed"
    assert statuses["dependent"] == "completed"
    assert statuses["will_fail"] == "failed"
    assert statuses["blocked_after_fail"] == "blocked"
    assert result.phase_statuses["one"] == "partial"
    assert result.phase_statuses["two"] == "completed"


def test_required_task_failure_fails_phase_and_skips_dependent_phase():
    planner = AdaptiveWorkflowPlanner([])
    phase1 = _phase("one", [_task("critical", required=True)])
    phase2 = _phase("two", [_task("dependent_phase")], order=20, depends_on=["one"])
    runner = StubRunner(lambda t, a, to: {"status": "error", "error_message": "bad"})
    result = _executor(planner, runner).run(_plan(phase1, phase2))
    assert result.phase_statuses == {"one": "failed", "two": "skipped"}
    assert [c[0] for c in runner.calls] == ["critical"]
    assert result.status == "failed"


def test_tool_unavailability_skips_optional_task_and_continues():
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase(
        "one",
        [
            _task("missing", priority=1, required=False),
            _task("available", priority=2),
        ],
    )

    def handler(tool, args, timeout):
        if tool == "missing":
            raise ToolUnavailableError("binary not installed")
        return {"status": "success", "stdout": "ok", "exit_code": 0}

    runner = StubRunner(handler)
    result = _executor(planner, runner).run(_plan(phase))
    assert [c[0] for c in runner.calls] == ["missing", "available"]
    statuses = {o.tool_name: o.status for o in result.outcomes}
    assert statuses == {"missing": "skipped", "available": "completed"}
    assert result.phase_statuses["one"] == "partial"
    assert result.status == "completed"


def test_new_evidence_triggers_follow_up_phase_and_replan_limit_stops():
    recon = SimpleNamespace(target_url="https://example.test")
    defs = [
        _PhaseDefinition(
            name="one",
            description="one",
            order=10,
            activate_fn=lambda rc: (True, "signal"),
            tools_fn=lambda rc: [_task("one_tool")],
            triggers=["two"],
        ),
        _PhaseDefinition(
            name="two",
            description="two",
            order=20,
            activate_fn=lambda rc: (False, "not initially active"),
            tools_fn=lambda rc: [_task("two_tool")],
            triggers=["three"],
            depends_on=["one"],
        ),
        _PhaseDefinition(
            name="three",
            description="three",
            order=30,
            activate_fn=lambda rc: (False, "not initially active"),
            tools_fn=lambda rc: [_task("three_tool")],
            triggers=[],
            depends_on=["two"],
        ),
    ]
    planner = AdaptiveWorkflowPlanner(defs)
    plan = planner.build_plan(recon, engagement_id="eng-1")
    assert [p.name for p in plan.phases] == ["one"]

    def handler(tool, args, timeout):
        return {
            "status": "success",
            "stdout": "found",
            "exit_code": 0,
            "findings": [{"type": "auth", "source_tool": tool}],
        }

    runner = StubRunner(handler)
    result = _executor(planner, runner).run(plan)
    assert [c[0] for c in runner.calls] == ["one_tool", "two_tool", "three_tool"]
    assert result.replans == 2
    assert result.status == "completed"

    # Limit replanning to one activation: the second trigger is not executed.
    plan2 = planner.build_plan(recon, engagement_id="eng-1")
    runner2 = StubRunner(handler)
    result2 = _executor(planner, runner2, max_replans=1).run(plan2)
    assert [c[0] for c in runner2.calls] == ["one_tool", "two_tool"]
    assert result2.replans == 2
    assert result2.status == "stopped"
    assert "replan limit" in result2.stop_reason


def test_replan_hook_can_reprioritize_tasks_from_new_information():
    planner = AdaptiveWorkflowPlanner([])
    phase1 = _phase(
        "one",
        [_task("high", priority=1), _task("low", priority=2)],
    )
    phase2 = _phase("two", [_task("follow")], order=20)
    plan = _plan(phase1, phase2)
    runner = StubRunner()

    def hook(active_plan, completed_phase, exec_result):
        for phase in active_plan.phases:
            if phase.name == "two":
                phase.tools[0].priority = 0
                phase.tools.append(_task("follow_extra", priority=1))
        return active_plan

    result = _executor(planner, runner, replan_hook=hook).run(plan)
    assert result.status == "completed"
    assert [c[0] for c in runner.calls] == ["high", "low", "follow", "follow_extra"]


def test_budget_exhaustion_stops_before_next_task_and_token_budget_enforced():
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase(
        "one",
        [_task("a", priority=1), _task("b", priority=2), _task("c", priority=3)],
    )
    runner = StubRunner()
    result = _executor(planner, runner, budget={"max_tasks": 2}).run(_plan(phase))
    assert [c[0] for c in runner.calls] == ["a", "b"]
    assert result.status == "budget_exhausted"
    assert "task budget" in result.stop_reason

    tokens_runner = StubRunner(
        lambda t, a, to: {
            "status": "success",
            "stdout": "",
            "exit_code": 0,
            "tokens_used": 60,
        }
    )
    result2 = _executor(
        planner, tokens_runner, budget={"max_tokens": 100}
    ).run(_plan(phase))
    assert [c[0] for c in tokens_runner.calls] == ["a", "b"]
    assert result2.status == "budget_exhausted"
    assert "token budget" in result2.stop_reason

    clock_values = iter([0.0, 0.5, 2.0, 2.0, 2.0])
    time_runner = StubRunner()
    result3 = _executor(
        planner,
        time_runner,
        budget={"max_seconds": 1},
        clock=lambda: next(clock_values, 3.0),
    ).run(_plan(phase))
    assert result3.status == "budget_exhausted"
    assert "time budget" in result3.stop_reason


def test_authorization_change_mid_plan_stops_before_second_task():
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase("one", [_task("a", priority=1), _task("b", priority=2)])
    decisions = iter([True, False])
    runner = StubRunner()
    result = _executor(
        planner,
        runner,
        policy_gate=lambda tool, target, eng: next(decisions),
    ).run(_plan(phase))
    assert [c[0] for c in runner.calls] == ["a"]
    assert result.status == "unauthorized"
    assert result.outcomes[-1].status == "unauthorized"
    assert result.outcomes[-1].tool_name == "b"


def test_scope_restriction_denies_plan_execution_and_policy_error_fails_closed():
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase("one", [_task("a")])
    runner = StubRunner()
    result = _executor(
        planner, runner, scope_check=lambda target: False
    ).run(_plan(phase))
    assert runner.calls == []
    assert result.status == "unauthorized"
    assert result.stop_reason == "target is outside scope"

    def broken_gate(tool, target, eng):
        raise RuntimeError("policy database down")

    runner2 = StubRunner()
    result2 = _executor(
        planner, runner2, policy_gate=broken_gate
    ).run(_plan(phase))
    assert runner2.calls == []
    assert result2.status == "unauthorized"
    assert "policy evaluation failed" in result2.stop_reason

    missing_identity_runner = StubRunner()
    result3 = _executor(
        planner, missing_identity_runner, engagement_id=""
    ).run(_plan(phase))
    assert missing_identity_runner.calls == []
    assert result3.status == "unauthorized"
    assert result3.stop_reason == "missing engagement identity"


def test_invalid_plan_uses_deterministic_fallback_and_stops_without_one():
    planner = AdaptiveWorkflowPlanner([])
    invalid = _plan(
        _phase("broken", [_task("a")], depends_on=["missing_phase"])
    )
    fallback = _plan(_phase("fallback", [_task("safe_tool")]))
    runner = StubRunner()
    result = _executor(planner, runner).run(invalid, fallback_plan=fallback)
    assert result.used_fallback_plan is True
    assert result.status == "completed"
    assert [c[0] for c in runner.calls] == ["safe_tool"]

    runner2 = StubRunner()
    result2 = _executor(planner, runner2).run(invalid)
    assert result2.status == "invalid_plan"
    assert runner2.calls == []

    cyclic = _plan(
        _phase("a", [_task("ta")], depends_on=["b"]),
        _phase("b", [_task("tb")], depends_on=["a"]),
    )
    runner3 = StubRunner()
    result3 = _executor(planner, runner3).run(cyclic)
    assert result3.status == "invalid_plan"
    assert runner3.calls == []


def test_should_stop_hook_terminates_between_phases():
    planner = AdaptiveWorkflowPlanner([])
    phase1 = _phase("one", [_task("a")], order=10)
    phase2 = _phase("two", [_task("b")], order=20)
    runner = StubRunner()
    result = _executor(
        planner, runner, should_stop=lambda r: r.executed_tasks >= 1
    ).run(_plan(phase1, phase2))
    assert [c[0] for c in runner.calls] == ["a"]
    assert result.status == "stopped"
    assert result.phase_statuses["one"] == "completed"


def test_orchestrator_adapter_executes_and_persists_evidence_artifact(
    tmp_path, monkeypatch
):
    from orchestrator_pkg.orchestrator import Orchestrator

    monkeypatch.setenv("ARGUS_ADAPTIVE_ARTIFACT_DIR", str(tmp_path))
    orchestrator = object.__new__(Orchestrator)
    orchestrator.engagement_id = "eng-adapter"
    orchestrator.allowed_targets = ["https://example.test"]
    orchestrator.tool_runner = StubRunner(
        lambda t, a, to: {
            "status": "success",
            "stdout": "adapter-output",
            "stderr": "",
            "exit_code": 0,
        }
    )
    orchestrator._adaptive_planner = AdaptiveWorkflowPlanner([])
    plan = _plan(_phase("one", [_task("adapter_tool")]))
    orchestrator._adaptive_plan = plan

    result = Orchestrator.execute_adaptive_plan(
        orchestrator,
        plan=plan,
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        findings_parser=lambda result, task, phase: [
            {"type": "informational", "source_tool": task.tool_name}
        ],
    )
    assert result.status == "completed"
    assert result.executed_tasks == 1
    assert len(result.evidence_refs) == 1
    assert result.evidence_refs[0].startswith("artifact:")
    artifact_path = result.evidence_refs[0].split("artifact:", 1)[1]
    content = Path(artifact_path).read_text()
    assert "adapter-output" in content
    assert "eng-adapter" in content


def test_triggered_follow_up_from_baseline_scan_is_not_skipped_by_dependencies():
    """A trigger whose completed phase is outside the adaptive queue runs."""
    recon = SimpleNamespace(target_url="https://example.test")
    defs = [
        _PhaseDefinition(
            name="recon",
            description="recon",
            order=10,
            activate_fn=lambda rc: (True, "signal"),
            tools_fn=lambda rc: [_task("recon_tool")],
        ),
        _PhaseDefinition(
            name="scan",
            description="scan",
            order=20,
            activate_fn=lambda rc: (False, "runs outside adaptive queue"),
            tools_fn=lambda rc: [_task("scan_tool")],
            triggers=["follow"],
        ),
        _PhaseDefinition(
            name="follow",
            description="follow",
            order=30,
            activate_fn=lambda rc: (False, "triggered only"),
            tools_fn=lambda rc: [_task("follow_tool")],
            depends_on=["scan"],
        ),
    ]
    planner = AdaptiveWorkflowPlanner(defs)
    plan = planner.build_plan(recon, engagement_id="eng-baseline")
    utils = planner.update_plan_from_results(
        plan, "scan", [{"type": "graphql", "severity": "HIGH"}]
    )
    follow = next(p for p in utils.phases if p.name == "follow")
    assert follow.depends_on == []

    runner = StubRunner()
    result = _executor(planner, runner).run(utils)
    assert [call[0] for call in runner.calls] == ["recon_tool", "follow_tool"]
    assert result.phase_statuses["follow"] == "completed"
    assert result.status == "completed"


def test_required_unavailable_task_fails_the_whole_run():
    planner = AdaptiveWorkflowPlanner([])
    phase = _phase("one", [_task("missing", required=True)])

    def handler(tool, args, timeout):
        raise ToolUnavailableError("binary not installed")

    result = _executor(planner, StubRunner(handler)).run(_plan(phase))
    assert result.phase_statuses["one"] == "failed"
    assert result.status == "failed"
