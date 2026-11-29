"""Tests for plan accounting fixes (review items 1 and 6).

Covers:
- ``build_plan`` measures ``total_phases`` as the execution-queue length,
  not the registry size.
- Skipped phases are recorded under the ``name`` key so the coverage
  report shows them instead of ``unknown``.
- The coverage report distinguishes activation coverage from execution
  coverage (recorded via ``record_execution``).
- ``should_continue`` measures completion against the scheduled queue
  (or the caller's explicit ``total_expected``), not the registry size.
"""

import pytest

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)


def _plan() -> WorkflowPlan:
    return WorkflowPlan(
        phases=[
            TestingPhase(name="auth_testing", order=20),
            TestingPhase(name="api_scan", order=25),
        ],
        summary="test plan",
        target_url="https://example.com",
        total_phases=3,
        activated_phases=2,
        skipped_phases=[{"name": "ssrf_testing", "reason": "no ssrf signals"}],
    )


class TestCoverageReport:
    def test_activation_coverage_counts_planned_vs_evaluated(self):
        report = _plan().get_coverage_report()
        assert report["activated_count"] == 2
        assert report["skipped_count"] == 1
        assert report["total_phases"] == 3
        assert report["coverage_pct"] == pytest.approx(round(2 / 3, 3))

    def test_skipped_phases_show_real_names(self):
        report = _plan().get_coverage_report()
        assert report["coverage_gaps"] == [
            {"name": "ssrf_testing", "reason": "no ssrf signals"}
        ]

    def test_no_execution_recorded_means_zero_execution_coverage(self):
        report = _plan().get_coverage_report()
        assert report["executed"] == []
        assert report["completed_count"] == 0
        assert report["execution_coverage_pct"] == 0.0
        # Activation coverage is unchanged by the lack of execution.
        assert report["coverage_pct"] == pytest.approx(round(2 / 3, 3))

    def test_execution_coverage_counts_completed_only(self):
        plan = _plan()
        plan.record_execution("auth_testing", "completed")
        plan.record_execution("api_scan", "failed")
        report = plan.get_coverage_report()
        assert sorted(report["executed"]) == ["api_scan", "auth_testing"]
        assert report["completed_count"] == 1
        assert report["failed_count"] == 1
        assert report["execution_coverage_pct"] == pytest.approx(round(1 / 3, 3))

    def test_record_execution_rejects_unknown_status(self):
        with pytest.raises(ValueError):
            _plan().record_execution("auth_testing", "done-ish")

    def test_empty_plan_reports_zero(self):
        report = WorkflowPlan().get_coverage_report()
        assert report["coverage_pct"] == 0.0
        assert report["execution_coverage_pct"] == 0.0


class TestShouldContinue:
    def test_continues_when_queue_not_finished(self):
        planner = AdaptiveWorkflowPlanner()
        plan = _plan()  # queue of 2
        results = [{"phase": "auth_testing", "findings_count": 3}]
        assert planner.should_continue(plan, results) is True

    def test_stops_when_queue_finished(self):
        planner = AdaptiveWorkflowPlanner()
        plan = _plan()  # queue of 2
        results = [
            {"phase": "auth_testing", "findings_count": 3},
            {"phase": "api_scan", "findings_count": 1},
        ]
        assert planner.should_continue(plan, results) is False

    def test_total_expected_overrides_queue_length(self):
        """Callers counting caller-side phases (e.g. CLI phases) measure
        against their own phase list, not the plan queue."""
        planner = AdaptiveWorkflowPlanner()
        plan = _plan()  # queue of 2
        results = [
            {"phase": "recon", "findings_count": 5},
            {"phase": "scan", "findings_count": 2},
        ]
        assert planner.should_continue(plan, results, total_expected=4) is True
        assert (
            planner.should_continue(
                plan,
                results
                + [
                    {"phase": "analyze", "findings_count": 1},
                    {"phase": "report", "findings_count": 0},
                ],
                total_expected=4,
            )
            is False
        )

    def test_denominator_ignores_registry_size(self):
        """A plan with a 2-phase queue is complete after 2 results even
        though the registry holds many more definitions."""
        planner = AdaptiveWorkflowPlanner()
        assert len(planner.phase_defs) > 2
        plan = _plan()
        results = [
            {"phase": "a", "findings_count": 2},
            {"phase": "b", "findings_count": 2},
        ]
        assert planner.should_continue(plan, results) is False


class TestBuildPlanAccounting:
    def test_total_phases_is_queue_length_not_registry_size(self):
        from .conftest import _make_mock_recon

        rc = _make_mock_recon(
            target_url="https://example.com",
            tech_stack=["WordPress"],
            has_login_page=True,
            auth_endpoints=["/wp-login.php"],
        )
        plan = AdaptiveWorkflowPlanner().build_plan(rc)
        assert len(plan.phases) > 0
        assert plan.total_phases == len(plan.phases)
        assert plan.total_phases < len(AdaptiveWorkflowPlanner().phase_defs)

    def test_skipped_entries_use_name_key(self):
        from .conftest import _make_mock_recon

        rc = _make_mock_recon(target_url="https://example.com")
        plan = AdaptiveWorkflowPlanner().build_plan(rc)
        assert len(plan.skipped_phases) > 0
        for entry in plan.skipped_phases:
            assert "name" in entry, f"skipped entry missing 'name': {entry}"
        report = plan.get_coverage_report()
        for gap in report["coverage_gaps"]:
            assert gap["name"] != "unknown"


class TestDedupKeepsHighestPriority:
    def test_same_tool_different_args_is_different_work(self):
        """Same tool with different severity flags must NOT dedupe."""
        phase1 = TestingPhase(
            name="auth_testing",
            order=20,
            tools=[
                ToolTask(
                    tool_name="nuclei",
                    priority=10,
                    args_template=["-u", "{target}", "-severity", "high"],
                ),
            ],
        )
        phase2 = TestingPhase(
            name="tech_deep_scan",
            order=10,
            tools=[
                ToolTask(
                    tool_name="nuclei",
                    priority=10,
                    args_template=["-u", "{target}", "-severity", "low"],
                ),
            ],
        )
        plan = WorkflowPlan(phases=[phase1, phase2])
        deduped = AdaptiveWorkflowPlanner.deduplicate_tools(plan)
        total = sum(len(p.tools) for p in deduped.phases)
        assert total == 2, f"different severities are different work, got {total}"

    def test_same_invocation_keeps_highest_priority(self):
        phase1 = TestingPhase(
            name="auth_testing",
            order=20,
            tools=[
                ToolTask(
                    tool_name="nuclei",
                    priority=100,
                    args_template=["-u", "{target}", "-tags", "auth"],
                ),
            ],
        )
        phase2 = TestingPhase(
            name="tech_deep_scan",
            order=10,
            tools=[
                ToolTask(
                    tool_name="nuclei",
                    priority=10,
                    args_template=["-u", "{target}", "-tags", "auth"],
                ),
            ],
        )
        plan = WorkflowPlan(phases=[phase1, phase2])
        deduped = AdaptiveWorkflowPlanner.deduplicate_tools(plan)
        total = sum(len(p.tools) for p in deduped.phases)
        assert total == 1
        kept = deduped.phases[0].tools[0]
        assert kept.priority == 10, "highest-priority occurrence must survive"
