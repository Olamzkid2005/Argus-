"""P2.3 — verification outcomes drive bounded, policy-checked replanning."""

from __future__ import annotations

import pytest

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.verification_replanning import (
    VerificationReplanController,
    classify_verification,
)


class StubRunner:
    def __init__(self):
        self.calls = []

    def run(self, tool_name, args, timeout=10):
        self.calls.append((tool_name, list(args)))
        return {"status": "success", "output": f"{tool_name} ok", "exit_code": 0}


def _task(tool, priority=100):
    return ToolTask(
        tool_name=tool,
        description=tool,
        priority=priority,
        timeout=10,
        args_template=["{target}"],
    )


def _plan():
    return WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=[_task("primary_tool")],
            )
        ],
        target_url="https://example.test",
        total_phases=1,
        activated_phases=1,
        summary="test",
    )


def _controller(**kwargs):
    planner = AdaptiveWorkflowPlanner([])
    defaults = {
        "engagement_id": "eng-1",
        "target": "https://example.test",
        "tool_catalog": {"one": [_task("primary_tool"), _task("secondary_tool"), _task("third_tool")]},
        "objectives": [{"id": "obj-1", "status": "pending"}],
        "policy_gate": lambda tool, target, eng: True,
        "scope_check": lambda target: True,
    }
    defaults.update(kwargs)
    return VerificationReplanController(planner, _plan(), **defaults)


def test_classify_verification_never_upgrades_unknown_or_contradictory():
    assert classify_verification({"verification_status": "CONFIRMED"}) == "confirmed"
    assert classify_verification({"status": "verified"}) == "confirmed"
    assert classify_verification({"status": "FAILED"}) == "failed"
    assert classify_verification({"status": "inconclusive"}) == "inconclusive"
    assert classify_verification({"status": "contradictory"}) == "contradictory"
    assert classify_verification({"conflicts": ["a", "b"], "status": "CONFIRMED"}) == "contradictory"
    assert classify_verification({"status": "CONFIRMED", "proof_status": "FAILED"}) == "failed"
    assert classify_verification({}) == "inconclusive"
    assert classify_verification({"status": "CONFIRMED"}, {"verification_status": "FAILED"}) == "confirmed"


def test_successful_verification_updates_objective_and_task_priority():
    updated = []
    notified = []
    controller = _controller(
        objective_updater=lambda oid, status, event: updated.append((oid, status)),
        planner_notifier=lambda event, plan: notified.append((event, plan)),
    )
    result = controller.process(
        {
            "verification_status": "CONFIRMED",
            "finding_id": "f-1",
            "objective_id": "obj-1",
            "evidence_refs": ["evidence:proof-1"],
            "verifier": "sqlmap",
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert result.action == "confirmed"
    assert result.event.outcome == "confirmed"
    assert result.event.evidence_refs == ["evidence:proof-1"]
    assert result.event.verification_result["verifier"] == "sqlmap"
    assert result.objectives_completed == ["obj-1"]
    assert controller.objectives["obj-1"]["status"] == "completed"
    assert updated == [("obj-1", "completed")]
    assert len(notified) == 1
    assert result.revised_plan is None
    assert controller.replan_count == 0


@pytest.mark.parametrize(
    "status, expected_outcome, expected_task_status",
    [
        ("FAILED", "failed", "verification_failed"),
        ("inconclusive", "inconclusive", "verification_inconclusive"),
        ("contradictory", "contradictory", "verification_contradictory"),
    ],
)
def test_failed_inconclusive_and_contradictory_trigger_bounded_replan(
    status, expected_outcome, expected_task_status
):
    task_updates = []
    planner_events = []
    controller = _controller(
        task_state_updater=lambda key, state: task_updates.append((key, state)),
        planner_notifier=lambda event, plan: planner_events.append((event, plan)),
    )
    decision = controller.process(
        {
            "status": status,
            "finding_id": "f-1",
            "failed_assumption": "parameter is injectable",
            "evidence_refs": ["evidence:req-1", "artifact:/tmp/proof.json"],
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "replan"
    assert decision.event.outcome == expected_outcome
    assert decision.event.failed_assumption == "parameter is injectable"
    assert decision.event.evidence_refs == [
        "evidence:req-1",
        "artifact:/tmp/proof.json",
    ]
    assert decision.event.verification_result["status"] == status
    assert decision.task_state["status"] == expected_task_status
    assert task_updates and task_updates[0][1]["status"] == expected_task_status
    assert controller.task_states["primary_tool"]["failed_assumption"] == "parameter is injectable"
    assert decision.revised_plan is not None
    assert [p.name for p in decision.revised_plan.phases] == ["one_replan_1"]
    planned_tools = [t.tool_name for t in decision.revised_plan.phases[0].tools]
    assert "primary_tool" not in planned_tools
    assert "secondary_tool" in planned_tools
    assert decision.replan_count == 1
    assert len(planner_events) == 1
    assert planner_events[0][1] is decision.revised_plan


def test_verification_event_and_result_are_preserved_in_history():
    controller = _controller()
    controller.process(
        {
            "status": "FAILED",
            "finding_id": "f-9",
            "evidence_refs": ["evidence:1"],
            "raw_probe": {"exit_code": 1, "stdout": "not injectable"},
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert len(controller.history) == 1
    event_dict = controller.history[0].to_dict()
    assert event_dict["verification_result"]["raw_probe"]["exit_code"] == 1
    assert event_dict["evidence_refs"] == ["evidence:1"]
    assert event_dict["sequence"] == 1


def test_replanned_plan_executes_alternative_tool_under_policy_gate():
    controller = _controller()
    runner = StubRunner()
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "replan"
    calls = []

    def policy(tool, target, eng):
        calls.append((tool, target, eng))
        return True

    execution = controller.execute_revised_plan(
        decision,
        runner,
        policy_gate=policy,
        findings_parser=lambda result, task, phase: [
            {"type": "informational", "source_tool": task.tool_name}
        ],
    )
    assert execution.status == "completed"
    assert [c[0] for c in runner.calls] == ["secondary_tool", "third_tool"]
    assert all(c[2] == "eng-1" for c in calls)
    assert "secondary_tool" in {c[0] for c in calls}
    # The revised plan executed under the authoritative gate; no bypass.
    assert execution.executed_tasks == 2

    # Verify the new result: confirmed now completes the objective.
    confirmed = controller.process(
        {
            "status": "CONFIRMED",
            "finding_id": "f-1",
            "objective_id": "obj-1",
            "evidence_refs": ["evidence:proof-2"],
        },
        phase_name="one",
        task=_task("secondary_tool"),
    )
    assert confirmed.action == "confirmed"
    assert confirmed.objectives_completed == ["obj-1"]
    assert controller.objectives["obj-1"]["status"] == "completed"


def test_policy_denial_or_scope_denial_prevents_replanned_execution():
    controller = _controller()
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    runner = StubRunner()
    execution = controller.execute_revised_plan(
        decision,
        runner,
        policy_gate=lambda tool, target, eng: False,
        scope_check=lambda target: True,
    )
    assert execution.status == "unauthorized"
    assert runner.calls == []

    runner2 = StubRunner()
    execution2 = controller.execute_revised_plan(
        decision,
        runner2,
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: False,
    )
    assert execution2.status == "unauthorized"
    assert runner2.calls == []

    def broken_gate(tool, target, eng):
        raise RuntimeError("policy unavailable")

    runner3 = StubRunner()
    execution3 = controller.execute_revised_plan(
        decision, runner3, policy_gate=broken_gate
    )
    assert execution3.status == "unauthorized"
    assert runner3.calls == []


def test_replan_limit_stops_safely_and_does_not_loop():
    controller = _controller(max_replans=1, max_verification_failures=5)
    first = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert first.action == "replan"
    assert controller.replan_count == 1

    second = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one_replan_1",
        task=_task("secondary_tool"),
    )
    assert second.action == "blocked"
    assert "replan limit reached" in second.blocker
    assert second.revised_plan is None
    assert controller.stopped is True

    third = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("third_tool"),
    )
    assert third.action == "blocked"
    assert controller.replan_count == 1


def test_repeated_verification_failures_and_repeated_approach_limits():
    controller = _controller(max_verification_failures=2, max_repeated_failures=5)
    first = controller.process(
        {"status": "FAILED", "finding_id": "same"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert first.action == "replan"
    second = controller.process(
        {"status": "FAILED", "finding_id": "same"},
        phase_name="one",
        task=_task("secondary_tool"),
    )
    assert second.action == "blocked"
    assert "repeated verification failures" in second.blocker

    controller2 = _controller(
        max_verification_failures=5,
        max_repeated_failures=2,
        tool_catalog={
            "one": [_task("primary_tool"), _task("secondary_tool"), _task("third_tool")]
        },
    )
    # Directly process the same approach twice by injecting its attempt state.
    controller2.failed_approaches["one:primary_tool"] = 1
    decision = controller2.process(
        {"status": "FAILED", "finding_id": "other"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "blocked"
    assert "repeated failed approach" in decision.blocker


def test_invalid_or_missing_revised_plan_stops_with_blocker():
    controller = _controller(tool_catalog={"one": [_task("primary_tool")]})
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "blocked"
    assert "no valid alternative approach" in decision.blocker
    assert controller.stopped is True

    invalid = ToolTask(tool_name="", description="bad", args_template=[])
    controller2 = _controller(
        tool_catalog={"one": [_task("primary_tool"), invalid]}
    )
    decision2 = controller2.process(
        {"status": "FAILED", "finding_id": "f-2"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision2.action == "blocked"
    assert "invalid revised plan" in decision2.blocker


def test_token_and_time_budgets_stop_replanning():
    controller = _controller(max_tokens=100)
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
        usage={"tokens": 100},
    )
    assert decision.action == "blocked"
    assert "token budget exhausted" in decision.blocker
    assert controller.stopped is True

    now = [0.0]
    timed = _controller(timeout_seconds=5.0, clock=lambda: now[0])
    now[0] = 6.0
    decision2 = timed.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision2.action == "blocked"
    assert "timeout" in decision2.blocker


def test_evidence_recorder_failure_blocks_without_claiming_replan():
    def broken_recorder(event):
        raise OSError("evidence store down")

    controller = _controller(evidence_recorder=broken_recorder)
    decision = controller.process(
        {
            "status": "FAILED",
            "finding_id": "f-1",
            "evidence_refs": ["artifact:/tmp/proof.json"],
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "blocked"
    assert "evidence recording failed" in decision.blocker
    assert controller.stopped is True
    assert controller.replan_count == 0


def test_evidence_recorder_receives_event_and_adds_ref():
    seen = []
    controller = _controller(
        evidence_recorder=lambda event: seen.append(event) or "evidence:recorded-1"
    )
    decision = controller.process(
        {
            "status": "FAILED",
            "finding_id": "f-1",
            "evidence_refs": ["evidence:orig-1"],
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "replan"
    assert seen and seen[0].finding_id == "f-1"
    assert decision.event.evidence_refs == ["evidence:orig-1", "evidence:recorded-1"]


def test_never_attempted_alternatives_remain_eligible_for_later_replan():
    controller = _controller(max_repeated_failures=5)
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "replan"
    alternatives = {
        task.tool_name for task in decision.revised_plan.phases[0].tools
    }
    assert alternatives == {"secondary_tool", "third_tool"}

    # The executor stops on the first policy denial: secondary_tool is
    # unauthorized and third_tool never runs.
    execution = controller.execute_revised_plan(
        decision,
        StubRunner(),
        policy_gate=lambda tool, target, eng: False,
        scope_check=lambda target: True,
    )
    assert execution.status == "unauthorized"
    assert {outcome.status for outcome in execution.outcomes} == {"unauthorized"}

    # Neither alternative was attempted, so both stay eligible for the next
    # failed verification instead of being silently excluded.
    next_decision = controller.process(
        {"status": "FAILED", "finding_id": "f-2"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert next_decision.action == "replan"
    assert {
        task.tool_name for task in next_decision.revised_plan.phases[0].tools
    } == alternatives


def test_attempted_alternatives_are_excluded_from_later_replans():
    controller = _controller(max_repeated_failures=5)
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    execution = controller.execute_revised_plan(
        decision,
        StubRunner(),
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
    )
    assert execution.status == "completed"
    executed = {outcome.tool_name for outcome in execution.outcomes}
    assert executed == {"secondary_tool", "third_tool"}

    next_decision = controller.process(
        {"status": "FAILED", "finding_id": "f-2"},
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert next_decision.action == "blocked"
    assert "no valid alternative approach" in next_decision.blocker
