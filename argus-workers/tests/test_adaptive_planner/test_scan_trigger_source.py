"""Tests for the scan trigger source (review item 1).

Scan jobs carry ``phase=\"scan\"``, but ``scan`` is not an adaptive queue
phase — it runs in the scan pipeline. ``update_plan_from_results`` must
still resolve the registry definition for ``scan`` so its triggers fire,
instead of silently matching nothing.
"""

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    WorkflowPlan,
)

from .conftest import _make_mock_recon


def _planner_with_recon() -> AdaptiveWorkflowPlanner:
    planner = AdaptiveWorkflowPlanner()
    planner._last_recon_context = _make_mock_recon(
        target_url="https://example.com",
        tech_stack=["WordPress"],
        has_login_page=True,
        auth_endpoints=["/wp-login.php"],
        has_api=True,
        api_endpoints=["/api/v1"],
        parameter_bearing_urls=["/page?id=1"],
    )
    return planner


class TestScanTriggerSource:
    def test_scan_findings_trigger_followup_phases(self):
        planner = _planner_with_recon()
        plan = WorkflowPlan(phases=[])
        updated = planner.update_plan_from_results(
            plan, "scan", [{"type": "LOGIN_PAGE", "endpoint": "/wp-login.php"}]
        )
        names = {p.name for p in updated.phases}
        assert {"auth_testing", "api_scan", "input_validation"} <= names
        assert updated.activated_phases == len(updated.phases)
        assert updated.total_phases == len(updated.phases)

    def test_triggered_phases_carry_tools(self):
        planner = _planner_with_recon()
        plan = WorkflowPlan(phases=[])
        updated = planner.update_plan_from_results(
            plan, "scan", [{"type": "LOGIN_PAGE"}]
        )
        for phase in updated.phases:
            assert len(phase.tools) > 0, f"triggered phase '{phase.name}' has no tools"

    def test_scan_def_never_self_activates(self):
        """The scan definition exists only as a trigger source; build_plan
        must never schedule it as work."""
        planner = AdaptiveWorkflowPlanner()
        rc = _make_mock_recon(
            target_url="https://example.com",
            tech_stack=["WordPress"],
            has_login_page=True,
            auth_endpoints=["/wp-login.php"],
            has_api=True,
            api_endpoints=["/api/v1"],
            parameter_bearing_urls=["/page?id=1"],
        )
        plan = planner.build_plan(rc)
        assert "scan" not in {p.name for p in plan.phases}

    def test_truly_unknown_phase_still_triggers_nothing(self):
        planner = _planner_with_recon()
        plan = WorkflowPlan(phases=[])
        updated = planner.update_plan_from_results(
            plan, "nonexistent", [{"type": "FAKE"}]
        )
        assert len(updated.phases) == 0
