"""Wiring tests for M1-M5 gap fixes (phase claims, reconcile, replans)."""

from __future__ import annotations

from typing import Any

from orchestrator_pkg.orchestrator import _todo_stage_gate
from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    WorkflowPlan,
)
from orchestrator_pkg.planning.phases._types import ToolTask
from orchestrator_pkg.todo_orchestration.gate import (
    AdaptivePhaseGate,
    CommittedPlanGate,
    TodoStageGate,
)
from orchestrator_pkg.todo_orchestration.service import fetch_snapshot
from tests.test_todo_stage_gate import (
    ACCEPTANCE,
    FakeTodoGraph,
    SequencePlanner,
    _item,
    _plan,
)


def _input_phase_item(**overrides: Any) -> dict[str, Any]:
    data = _item(
        item_key="probe-login-input",
        phase="input_validation",
        tools=["nuclei"],
    )
    data.update(overrides)
    return data


def _phase() -> TestingPhase:
    return TestingPhase(
        name="input_validation",
        description="Input validation probes",
        activation_reason="login form found",
        tools=[
            ToolTask(
                tool_name="nuclei",
                args_template=["{target}"],
                depends_on=[],
                required=True,
            )
        ],
    )


def _runner_with_evidence(calls: list[str] | None = None):
    calls = calls if calls is not None else []

    class Runner:
        def run(self, tool_name, args, timeout=None):
            calls.append(tool_name)
            return {
                "status": "success",
                "stdout": "",
                "evidence_refs": list(ACCEPTANCE),
            }

    return Runner(), calls


def test_adaptive_executor_claims_heartbeats_and_completes_phase_item():
    graph = FakeTodoGraph()
    planner = SequencePlanner(_plan(_input_phase_item()))
    gate = TodoStageGate("eng-1", graph=graph, planner=planner)
    hook = AdaptivePhaseGate(gate)
    runner, calls = _runner_with_evidence()
    plan = WorkflowPlan(phases=[_phase()], target_url="https://example.com")
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        runner,
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: True,
        scope_check=lambda target: True,
        stage_gate=hook,
    )

    result = executor.run(plan)

    assert result.status == "completed"
    assert calls == ["nuclei"]
    assert len(graph.todos) == 1
    todo = next(iter(graph.todos.values()))
    assert todo["status"] == "done"
    assert todo["outcome"] == "done"
    assert len(todo["evidence_refs"]) == len(ACCEPTANCE)
    kinds = [event["kind"] for event in graph.events]
    assert "item_claimed" in kinds
    assert "item_completed" in kinds
    assert "stage_completed" in kinds


def test_adaptive_executor_empty_committed_plan_runs_no_unclaimed_tool():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(summary="No remaining open work for this phase: both checks confirmed.")
    )
    gate = TodoStageGate("eng-1", graph=graph, planner=planner)
    hook = AdaptivePhaseGate(gate)
    runner, calls = _runner_with_evidence()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        runner,
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: True,
        scope_check=lambda target: True,
        stage_gate=hook,
    )

    result = executor.run(
        WorkflowPlan(phases=[_phase()], target_url="https://example.com")
    )

    assert result.status == "completed"
    assert calls == []
    assert graph.todos == {}
    assert any(event["kind"] == "stage_completed" for event in graph.events)


def test_adaptive_executor_lost_claim_before_tool_aborts_without_running_tool():
    graph = FakeTodoGraph()
    gate = TodoStageGate(
        "eng-1", graph=graph, planner=SequencePlanner(_plan(_input_phase_item()))
    )
    hook = AdaptivePhaseGate(gate)
    runner, calls = _runner_with_evidence()
    session = hook.begin_phase(_phase())
    assert session.items

    def _lose(*args, **kwargs):
        raise RuntimeError("CLAIM_LOST: stale claim token")

    gate.service.heartbeat_item = _lose  # type: ignore[method-assign]
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        runner,
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: True,
        scope_check=lambda target: True,
        stage_gate=hook,
    )

    result = executor.run(WorkflowPlan(phases=[_phase()], target_url="https://example.com"))

    assert result.status == "failed"
    assert "claim lost" in result.stop_reason.lower()
    assert calls == []
    todo = next(iter(graph.todos.values()))
    assert todo["status"] == "in_progress"


def test_reconcile_computes_ready_set_and_blocks_dependents_of_blocked_items():
    graph = FakeTodoGraph()
    gate = TodoStageGate(
        "eng-1",
        graph=graph,
        planner=SequencePlanner(
            _plan(
                _item(
                    item_key="probe-login",
                    objective="Probe /login for SQLi via the username field",
                ),
                _item(
                    item_key="probe-register",
                    objective="Probe /register for SQLi via the email field",
                    depends_on=["probe-login"],
                ),
            )
        ),
    )
    session = gate.begin_stage("scan")
    first, second = session.items
    graph.update_todo_status(first["id"], "blocked")

    snapshot = fetch_snapshot("eng-1", "scan", graph=graph)

    assert snapshot["ready_item_keys"] == []
    by_key = {item["item_key"]: item for item in snapshot["items"]}
    assert by_key["probe-register"]["status"] == "blocked"
    assert "probe-login" in by_key["probe-register"]["blocked_reason"]
    assert second["id"] == by_key["probe-register"]["id"]


def test_reconcile_reclaims_expired_claim_through_service():
    graph = FakeTodoGraph()
    gate = TodoStageGate(
        "eng-1", graph=graph, planner=SequencePlanner(_plan(_item()))
    )
    session = gate.begin_stage("scan")
    todo_id = session.items[0]["id"]
    graph.todos[todo_id].update(
        status="in_progress",
        claim_token="old-token",
        lease_expires_at="2000-01-01T00:00:00Z",
    )

    snapshot = fetch_snapshot("eng-1", "scan", graph=graph)
    assert snapshot["items"][0]["status"] == "open"
    assert "claim_token" not in snapshot["items"][0]

    claim = gate.service.claim_item(
        todo_id, stage="scan", owner="reclaimer"
    )
    assert claim["claim_token"] != "old-token"


def test_replanned_phase_sets_parent_and_supersedes_old_unresolved_items():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(_input_phase_item()),
        _plan(
            _input_phase_item(
                item_key="probe-login-input-v2",
                phase="input_validation_replan_1",
                tools=["nuclei"],
            )
        ),
    )
    gate = TodoStageGate("eng-1", graph=graph, planner=planner)
    hook = AdaptivePhaseGate(gate)
    old = hook.begin_phase(_phase())
    old_todo_id = old.items[0]["id"]
    claimed = gate.service.claim_item(
        old_todo_id, stage="scan", phase="input_validation", owner="w1"
    )
    assert claimed["status"] == "in_progress"

    replan_phase = TestingPhase(
        name="input_validation_replan_1",
        description="Retry input validation after failed assumption",
        tools=[ToolTask(tool_name="nuclei", args_template=["{target}"])],
    )
    new = hook.begin_phase(replan_phase)

    assert new.plan["phase"] == "input_validation_replan_1"
    assert new.plan["parent_plan_id"] == old.plan_id
    assert new.plan["replan_reason"]
    assert graph.todos[old_todo_id]["status"] == "superseded"
    assert graph.todos[old_todo_id]["superseded_by"] == new.plan_id
    assert planner.calls[1][0]["planning_context"]["task_dependencies"] == {
        "nuclei": []
    }
    assert planner.calls[1][0]["planning_context"]["tasks"][0]["tool"] == "nuclei"


def test_adaptive_executor_replan_creates_first_class_replan_phase():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(_input_phase_item()),
        _plan(
            _input_phase_item(
                item_key="probe-login-input-v2",
                objective="Retest /register email input for stored XSS with nuclei",
                intent=(
                    "To retest the registration email input after the first validation "
                    "phase found a new reflected field because the finding triggered "
                    "a fresh alternative check that must capture both evidence refs."
                ),
                phase="input_validation_replan_1",
                tools=["nuclei"],
            )
        ),
    )
    gate = TodoStageGate("eng-1", graph=graph, planner=planner)
    hook = AdaptivePhaseGate(gate)

    class FindingRunner:
        def __init__(self):
            self.calls = 0

        def run(self, tool_name, args, timeout=None):
            self.calls += 1
            return {
                "status": "success",
                "stdout": "",
                "findings": (
                    [{"id": "finding-1", "type": "xss"}]
                    if self.calls == 1
                    else []
                ),
                "evidence_refs": list(ACCEPTANCE),
            }

    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        FindingRunner(),
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: True,
        scope_check=lambda target: True,
        stage_gate=hook,
    )

    result = executor.run(
        WorkflowPlan(phases=[_phase()], target_url="https://example.com")
    )

    assert result.status == "completed"
    assert result.replans == 1
    assert [phase.name for phase in result.plan.phases] == [
        "input_validation",
        "input_validation_replan_1",
    ]
    assert len(graph.plans) == 2
    old_plan, new_plan = graph.plans
    assert new_plan["phase"] == "input_validation_replan_1"
    assert new_plan["parent_plan_id"] == old_plan["id"]
    assert new_plan["replan_reason"]
    replan_items = [
        todo for todo in graph.todos.values() if todo.get("plan_id") == new_plan["id"]
    ]
    assert len(replan_items) == 1
    assert replan_items[0]["status"] == "done"
    assert any(
        event["kind"] == "replan_requested" for event in graph.events
    )


def test_pre_gate_context_is_part_of_snapshot_and_planning_input():
    graph = FakeTodoGraph()
    planner = SequencePlanner(_plan(_input_phase_item()))
    gate = TodoStageGate("eng-1", graph=graph, planner=planner)
    pre_gate = {"status": "ok", "decisions": [{"tool": "nuclei", "duplicate": False}]}
    hook = AdaptivePhaseGate(gate, context={"pre_gate": pre_gate})

    session = hook.begin_phase(_phase())

    assert session.snapshot["pre_gate"] == pre_gate
    assert planner.calls[0][0]["planning_context"]["pre_gate"] == pre_gate


def test_committed_plan_gate_claims_and_completes_existing_revision():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(
            _item(
                item_key="verify-finding-1",
                todo_type="verify_finding",
                stage="verification",
                phase=None,
            )
        )
    )
    gate = TodoStageGate("eng-1", graph=graph, planner=planner)
    session = gate.begin_stage("verification")
    item = session.items[0]
    hook = CommittedPlanGate(gate, stage="verification", phase=None)
    phase = TestingPhase(
        name="verification_replan_1",
        tools=[
            ToolTask(
                tool_name="nuclei",
                args_template=["{target}"],
                item_key=item["item_key"],
                required=True,
            )
        ],
    )
    runner, calls = _runner_with_evidence()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        runner,
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: True,
        scope_check=lambda target: True,
        stage_gate=hook,
    )

    result = executor.run(
        WorkflowPlan(phases=[phase], target_url="https://example.com")
    )

    assert result.status == "completed"
    assert calls == ["nuclei"]
    assert graph.todos[item["id"]]["status"] == "done"
    assert len(graph.todos[item["id"]]["evidence_refs"]) == len(ACCEPTANCE)
    assert len(graph.plans) == 1  # no new revision was planned


def test_stage_decorator_claims_and_completes_items_from_stage_result(monkeypatch):
    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")
    graph = FakeTodoGraph()
    gate = TodoStageGate(
        "eng-1", graph=graph, planner=SequencePlanner(_plan(_item()))
    )

    class Staged:
        engagement_id = "eng-1"

        def _new_todo_stage_gate(self, job=None):
            return gate

        @_todo_stage_gate("scan")
        def run(self, job):
            return {
                "phase": "scan",
                "status": "completed",
                "findings": [{"id": "finding-1"}],
                "evidence_refs": list(ACCEPTANCE),
            }

    result = Staged().run({"target": "https://example.com"})

    assert result["status"] == "completed"
    todo = next(iter(graph.todos.values()))
    assert todo["status"] == "done"
    assert len(todo["evidence_refs"]) == len(ACCEPTANCE)
    kinds = [event["kind"] for event in graph.events]
    assert "item_claimed" in kinds
    assert "item_completed" in kinds
    assert "stage_completed" in kinds
