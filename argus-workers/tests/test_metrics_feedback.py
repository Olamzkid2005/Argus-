"""P3.1 — persisted metrics feed bounded orchestration decisions."""

from __future__ import annotations

import uuid
from unittest.mock import MagicMock, patch

import pytest

from metrics.counters import MetricPersistenceError, get_counter
from metrics.feedback import (
    CONTEXT_COMPACTION,
    ENGAGEMENT_COMPLETED,
    EVIDENCE_RECORDED,
    FINDING_RECORDED,
    PROVIDER_CALLS,
    PROVIDER_COST_MICROS,
    PROVIDER_FAILURES,
    RECOVERY_SUCCESS,
    REPLAN_TOTAL,
    TASK_FAILURE,
    TASK_SKIPPED,
    TASK_SUCCESS,
    TASK_TOTAL,
    TASK_UNAUTHORIZED,
    VERIFICATION_INCONCLUSIVE,
    VERIFICATION_REJECTED,
    VERIFICATION_TOTAL,
    VERIFICATION_VERIFIED,
    MetricsFeedback,
)
from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)


@pytest.fixture
def feedback(tmp_path):
    return MetricsFeedback(backend="sqlite", db_path=str(tmp_path / "metrics.db"))


def _engagement() -> str:
    return f"eng-{uuid.uuid4().hex}"


def test_records_task_verification_and_operational_counters_atomically(feedback):
    eng = _engagement()
    for _ in range(3):
        feedback.record_task_outcome(
            eng, "nuclei", "completed", duration_s=1.5, findings=2, evidence=1
        )
    feedback.record_task_outcome(eng, "nuclei", "failed", duration_s=0.5)
    feedback.record_task_outcome(eng, "slowscan", "skipped")
    feedback.record_task_outcome(eng, "forbidden", "unauthorized")
    feedback.record_verification(eng, "reproduced")
    feedback.record_verification(eng, "not_reproduced")
    feedback.record_verification(eng, "inconclusive")
    feedback.record_replan(eng)
    feedback.record_context_compaction(eng, tokens_before=8000, tokens_after=1200)
    feedback.record_provider_call(
        eng,
        "openai",
        "gpt-test",
        success=False,
        input_tokens=100,
        output_tokens=20,
        cost_usd=0.001,
        latency_ms=250,
    )
    feedback.record_recovery(eng, success=True)
    feedback.record_engagement_completed(eng)

    stats = feedback.tool_metrics(eng, "nuclei")
    assert stats.available
    assert stats.executions == 4
    assert stats.successes == 3
    assert stats.failures == 1
    assert stats.success_rate == pytest.approx(0.75)
    assert stats.avg_duration_ms == pytest.approx(1250)
    assert stats.findings == 6
    assert stats.evidence == 3

    snap = feedback.snapshot(eng, tools=["nuclei"])
    assert snap["available"] is True
    assert snap["counters"][TASK_TOTAL] == 6
    assert snap["counters"][TASK_SUCCESS] == 3
    assert snap["counters"][TASK_FAILURE] == 1
    assert snap["counters"][TASK_SKIPPED] == 1
    assert snap["counters"][TASK_UNAUTHORIZED] == 1
    assert snap["counters"][FINDING_RECORDED] == 6
    assert snap["counters"][EVIDENCE_RECORDED] == 3
    assert snap["counters"][VERIFICATION_TOTAL] == 3
    assert snap["counters"][VERIFICATION_VERIFIED] == 1
    assert snap["counters"][VERIFICATION_REJECTED] == 1
    assert snap["counters"][VERIFICATION_INCONCLUSIVE] == 1
    assert snap["counters"][REPLAN_TOTAL] == 1
    assert snap["counters"][CONTEXT_COMPACTION] == 1
    assert snap["counters"][PROVIDER_CALLS] == 1
    assert snap["counters"][PROVIDER_FAILURES] == 1
    assert snap["counters"][PROVIDER_COST_MICROS] == 1000
    assert snap["counters"][RECOVERY_SUCCESS] == 1
    assert snap["counters"][ENGAGEMENT_COMPLETED] == 1
    assert feedback.error_count == 0


def test_prioritize_plan_reorders_only_priorities_from_observed_metrics(feedback):
    eng = _engagement()
    for _ in range(3):
        feedback.record_task_outcome(eng, "reliable", "completed", duration_s=0.2)
        feedback.record_task_outcome(eng, "flaky", "failed", duration_s=2.0)
    feedback.record_task_outcome(eng, "mystery", "completed")

    tasks = [
        ToolTask(
            tool_name="flaky",
            description="flaky",
            priority=1,
            timeout=5,
            args_template=["{target}"],
            required=True,
            depends_on=["recon"],
            objective_id="WEB.X",
        ),
        ToolTask(
            tool_name="mystery",
            description="mystery",
            priority=2,
            timeout=5,
            args_template=["{target}"],
        ),
        ToolTask(
            tool_name="reliable",
            description="reliable",
            priority=3,
            timeout=5,
            args_template=["{target}"],
        ),
    ]
    phase = TestingPhase(
        name="scan",
        description="scan",
        activation_reason="test",
        order=10,
        tools=tasks,
    )
    plan = WorkflowPlan(
        phases=[phase],
        target_url="https://example.test",
        total_phases=1,
        activated_phases=1,
    )

    updated = feedback.prioritize_plan(plan, eng)
    assert updated is plan
    ordered = sorted(phase.tools, key=lambda t: t.priority)
    assert [t.tool_name for t in ordered] == ["reliable", "mystery", "flaky"]
    # Semantics and policy inputs are unchanged.
    assert [t.tool_name for t in phase.tools] == ["flaky", "mystery", "reliable"]
    by_name = {t.tool_name: t for t in phase.tools}
    assert by_name["flaky"].required is True
    assert by_name["flaky"].depends_on == ["recon"]
    assert by_name["flaky"].objective_id == "WEB.X"
    assert all(t.args_template == ["{target}"] for t in phase.tools)


def test_choose_tool_and_retry_follow_success_with_bounded_attempts(feedback):
    eng = _engagement()
    for _ in range(4):
        feedback.record_task_outcome(eng, "broken", "failed")
        feedback.record_task_outcome(eng, "working", "completed", duration_s=0.1)
    feedback.record_task_outcome(eng, "denied", "unauthorized")

    assert feedback.choose_tool(["broken", "working", "denied"], eng) == "working"
    assert feedback.choose_tool(["denied"], eng) is None
    assert feedback.choose_tool([], eng) is None

    assert feedback.should_retry(eng, "working", attempt=0, max_retries=2) is True
    assert feedback.should_retry(eng, "working", attempt=1, max_retries=2) is True
    assert feedback.should_retry(eng, "working", attempt=2, max_retries=2) is False
    assert feedback.should_retry(eng, "broken", attempt=0, max_retries=2) is False
    # Unknown tools stay allowed within the caller's retry cap.
    assert feedback.should_retry(eng, "new-tool", attempt=0, max_retries=2) is True


def test_replan_advice_is_bounded_and_does_not_override_limit(feedback):
    eng = _engagement()
    feedback.record_verification(eng, "verified")
    assert feedback.replan_advice(eng).recommended is False
    for _ in range(3):
        feedback.record_verification(eng, "rejected")
    advice = feedback.replan_advice(eng)
    assert advice.recommended is True
    assert advice.reason == "repeat_unverified_outcomes"
    assert advice.unverified_attempts == 3
    assert advice.failure_rate == pytest.approx(0.75)

    limited = feedback.replan_advice(eng, replans_used=3, max_replans=3)
    assert limited.recommended is False
    assert limited.hard_limit_reached is True


def test_concurrency_and_stopping_advice_never_waive_objectives(feedback):
    eng = _engagement()
    for _ in range(3):
        feedback.record_task_outcome(eng, "fine", "completed", duration_s=0.1)
        feedback.record_task_outcome(eng, "slow", "completed", duration_s=15.0)
        feedback.record_task_outcome(eng, "failing", "failed", duration_s=0.1)
    assert feedback.concurrency_limit(eng, "fine", baseline=4) == 4
    assert feedback.concurrency_limit(eng, "slow", baseline=4) == 2
    assert feedback.concurrency_limit(eng, "failing", baseline=4) == 2
    assert feedback.concurrency_limit(eng, "failing", baseline=4, min_limit=3) == 3

    outstanding = feedback.stopping_advice(
        eng, completed_objectives=1, total_objectives=3
    )
    assert outstanding.recommend_stop is False
    assert outstanding.reason == "objectives_outstanding"

    complete = feedback.stopping_advice(
        eng, completed_objectives=3, total_objectives=3
    )
    assert complete.recommend_stop is True
    assert complete.reason == "objectives_complete"

    no_budget = feedback.stopping_advice(
        eng,
        completed_objectives=0,
        total_objectives=2,
        budget_remaining=0,
    )
    assert no_budget.recommend_stop is True
    assert no_budget.hard_stop is True

    # Tool failures alone never complete objectives.
    high_fail = _engagement()
    for _ in range(6):
        feedback.record_task_outcome(high_fail, "broken", "failed")
    advice = feedback.stopping_advice(
        high_fail, completed_objectives=0, total_objectives=2
    )
    assert advice.recommend_stop is False
    assert advice.recommend_replan is True
    assert feedback.stopping_advice(eng, completed_objectives=0, total_objectives=0).reason == "objectives_unknown"


def test_metrics_storage_failure_is_observable_and_non_blocking(tmp_path):
    bad_path = "/dev/null/argus-metrics.db"
    feedback = MetricsFeedback(backend="sqlite", db_path=bad_path)
    eng = _engagement()
    feedback.record_task_outcome(eng, "nuclei", "completed")
    assert feedback.error_count >= 1
    assert feedback.last_error

    stats = feedback.tool_metrics(eng, "nuclei")
    assert stats.available is False
    assert stats.success_rate is None
    snap = feedback.snapshot(eng, tools=["nuclei"])
    assert snap["available"] is False
    # Neutral advice remains safe when metrics cannot be read.
    assert feedback.should_retry(eng, "nuclei", attempt=0, max_retries=1) is True
    assert feedback.choose_tool(["nuclei", "httpx"], eng) == "nuclei"
    assert feedback.concurrency_limit(eng, "nuclei") == 4
    assert feedback.stopping_advice(eng, completed_objectives=0, total_objectives=1).recommend_stop is False

    strict = MetricsFeedback(backend="sqlite", db_path=bad_path, strict=True)
    with pytest.raises(MetricPersistenceError):
        strict.record_task_outcome(eng, "nuclei", "completed")


def test_adaptive_executor_uses_feedback_and_records_outcomes_with_policy_checks(
    feedback,
):
    eng = _engagement()
    for _ in range(3):
        feedback.record_task_outcome(eng, "reliable", "completed", duration_s=0.1)
        feedback.record_task_outcome(eng, "flaky", "failed", duration_s=1.0)

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="scan",
                description="scan",
                activation_reason="test",
                order=10,
                tools=[
                    ToolTask(
                        tool_name="flaky",
                        description="flaky",
                        priority=1,
                        timeout=5,
                        args_template=["{target}"],
                    ),
                    ToolTask(
                        tool_name="reliable",
                        description="reliable",
                        priority=2,
                        timeout=5,
                        args_template=["{target}"],
                    ),
                ],
            )
        ],
        target_url="https://example.test",
        total_phases=1,
        activated_phases=1,
    )

    runner_calls = []

    class Runner:
        def run(self, tool_name, args, timeout=5):
            runner_calls.append(tool_name)
            return {
                "status": "success",
                "stdout": "ok",
                "exit_code": 0,
                "findings": [{"type": "x"}],
                "evidence_refs": [f"ev:{tool_name}"],
            }

    policy_calls = []
    scope_calls = []

    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        Runner(),
        engagement_id=eng,
        target="https://example.test",
        policy_gate=lambda tool, target, eid: (
            policy_calls.append((tool, target, eid)) or True
        ),
        scope_check=lambda target: scope_calls.append(target) or True,
        metrics_feedback=feedback,
    )
    result = executor.run(plan)

    assert result.status == "completed"
    assert runner_calls == ["reliable", "flaky"]
    assert {call[0] for call in policy_calls} == {"reliable", "flaky"}
    assert len(scope_calls) == 2
    assert get_counter(
        TASK_TOTAL,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == 8
    assert get_counter(
        TASK_SUCCESS,
        tags={"engagement_id": eng, "tool": "reliable"},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == 4
    assert get_counter(
        FINDING_RECORDED,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == 2
    assert get_counter(
        EVIDENCE_RECORDED,
        tags={"engagement_id": eng},
        backend="sqlite",
        db_path=feedback.db_path,
    ) == 2


def test_orchestrator_production_executor_uses_metrics_feedback(
    feedback, tmp_path, monkeypatch
):
    from orchestrator_pkg.orchestrator import Orchestrator

    monkeypatch.setenv("ARGUS_ADAPTIVE_ARTIFACT_DIR", str(tmp_path))
    eng = _engagement()
    for _ in range(3):
        feedback.record_task_outcome(eng, "reliable", "completed", duration_s=0.1)
        feedback.record_task_outcome(eng, "flaky", "failed", duration_s=1.0)
    calls = []

    class Runner:
        def run(self, tool_name, args, timeout=5):
            calls.append(tool_name)
            return {"status": "success", "stdout": "ok", "exit_code": 0}

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="scan",
                description="scan",
                activation_reason="test",
                order=10,
                tools=[
                    ToolTask(
                        tool_name="flaky",
                        description="flaky",
                        priority=1,
                        timeout=5,
                        args_template=["{target}"],
                    ),
                    ToolTask(
                        tool_name="reliable",
                        description="reliable",
                        priority=2,
                        timeout=5,
                        args_template=["{target}"],
                    ),
                ],
            )
        ],
        target_url="https://example.test",
        total_phases=1,
        activated_phases=1,
    )
    orch = object.__new__(Orchestrator)
    orch.engagement_id = eng
    orch.allowed_targets = ["https://example.test"]
    orch.tool_runner = Runner()
    orch.parser = MagicMock()
    orch.parser.parse.return_value = []
    orch.normalizer = MagicMock()
    orch.metrics_feedback = feedback
    orch._adaptive_planner = AdaptiveWorkflowPlanner([])
    orch._adaptive_plan = plan
    orch._normalize_finding = lambda raw, _tool: raw

    result = Orchestrator.execute_adaptive_plan(
        orch,
        plan=plan,
        policy_gate=lambda tool, target, eid: True,
        scope_check=lambda target: True,
    )
    assert result.status == "completed"
    assert calls == ["reliable", "flaky"]
    assert feedback.tool_metrics(eng, "reliable").executions == 4
    assert feedback.tool_metrics(eng, "flaky").executions == 4


def test_verification_replanning_uses_metrics_choice_and_executor(
    feedback,
):
    from orchestrator_pkg.planning.verification_replanning import (
        VerificationReplanController,
    )

    eng = _engagement()
    for _ in range(3):
        feedback.record_task_outcome(eng, "secondary", "failed", duration_s=1.0)
        feedback.record_task_outcome(eng, "third", "completed", duration_s=0.1)

    def task(name, priority=100):
        return ToolTask(
            tool_name=name,
            description=name,
            priority=priority,
            timeout=5,
            args_template=["{target}"],
        )

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=[task("primary")],
            )
        ],
        target_url="https://example.test",
        total_phases=1,
        activated_phases=1,
    )
    controller = VerificationReplanController(
        AdaptiveWorkflowPlanner([]),
        plan,
        engagement_id=eng,
        target="https://example.test",
        tool_catalog={"one": [task("primary"), task("secondary"), task("third")]},
        metrics_feedback=feedback,
        policy_gate=lambda tool, target, eid: True,
        scope_check=lambda target: True,
    )
    decision = controller.process(
        {"status": "FAILED", "finding_id": "f-1"},
        phase_name="one",
        task=task("primary"),
    )
    assert decision.action == "replan"
    revised_tools = [t.tool_name for t in decision.revised_plan.phases[0].tools]
    assert revised_tools[0] == "third"
    calls = []

    class Runner:
        def run(self, tool_name, args, timeout=5):
            calls.append(tool_name)
            return {"status": "success", "stdout": "ok", "exit_code": 0}

    execution = controller.execute_revised_plan(decision, Runner())
    assert execution.status == "completed"
    assert calls[0] == "third"
    assert feedback.tool_metrics(eng, "third").executions == 4


def test_orchestrator_verification_records_metrics_outcome(feedback):
    from orchestrator_pkg.orchestrator import Orchestrator

    eng = _engagement()
    orch = object.__new__(Orchestrator)
    orch.engagement_id = eng
    orch.ws_publisher = MagicMock()
    orch.trace_id = None
    orch.metrics_feedback = feedback

    async def _verified(finding, engagement_id=""):
        return {
            "id": finding.get("id"),
            "type": "xss",
            "endpoint": finding.get("endpoint", ""),
            "verification": {"verified": True, "persisted": True, "verification_result_id": f"vr-{finding.get('id')}"},
        }

    with patch("tools.finding_verifier.verify_finding", side_effect=_verified):
        result = Orchestrator.run_verification(
            orch,
            {
                "findings": [
                    {
                        "id": "f-1",
                        "severity": "CRITICAL",
                        "type": "XSS",
                        "endpoint": "https://example.test/search",
                    }
                ],
                "threshold": 3,
                "max_to_verify": 10,
                "phase": "scan",
            },
        )
    assert result["findings_verified"] == 1
    snap = feedback.snapshot(eng)
    assert snap["counters"][VERIFICATION_TOTAL] == 1
    assert snap["counters"][VERIFICATION_VERIFIED] == 1
