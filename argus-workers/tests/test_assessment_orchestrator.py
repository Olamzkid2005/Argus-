"""Tests for tools.assessment_orchestrator — Category: class"""


from tools.assessment_orchestrator import AssessmentOrchestrator


class TestAssessmentOrchestrator:
    """Tests for the AssessmentOrchestrator class."""

    def test_instantiation(self):
        """Default instantiation succeeds."""
        instance = AssessmentOrchestrator()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = AssessmentOrchestrator()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)


class _FakeMCP:
    """Minimal stand-in for the MCP server the orchestrator plans through."""

    def __init__(self, plan, structured=None):
        self.plan = list(plan)
        self.structured = list(structured or [])
        self.calls = []
        self.init_params = []
        self.observed = []

    def handle_agent_init(self, params):
        self.init_params.append(params)
        return {"session_id": "sess-1", "plan": list(self.plan)}

    def call_tool(self, name, arguments=None, timeout=None, engagement_id=None, scope_validator=None, **kw):
        self.calls.append(name)
        return {
            "isError": False,
            "meta": {"data": {"structured": [dict(f) for f in self.structured]}},
        }

    def handle_agent_observe(self, params):
        self.observed.append(params)


def _run_phase(monkeypatch, fake, phase="scan", engagement_id="eng-orch-1"):
    import tools.assessment_orchestrator as mod
    from tool_core.base import ToolContext

    monkeypatch.setattr(mod, "get_mcp_server", lambda: fake)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    ctx = ToolContext(
        target="https://t.example.com",
        engagement_id=engagement_id,
        tech_stack=["web"],
        authorized_scope="",
    )
    ctx._orchestrator_start_phase = phase
    ctx._orchestrator_end_phase = phase
    return mod.AssessmentOrchestrator().execute(ctx)


class TestPlanningFallback:
    """The orchestrator must execute the phase pipeline even if planning is empty."""

    def test_empty_plan_falls_back_to_the_phase_pipeline(self, monkeypatch):
        from tools.assessment_orchestrator import PHASE_PIPELINE_TOOLS

        fake = _FakeMCP(
            plan=[],
            structured=[
                {
                    "type": "SCAN_RESULT",
                    "severity": 3,
                    "endpoint": "https://t.example.com",
                    "evidence": {"source": "test"},
                }
            ],
        )
        result = _run_phase(monkeypatch, fake, phase="scan")

        assert fake.calls == PHASE_PIPELINE_TOOLS["scan"]
        phase_complete = [
            f for f in result.findings if f.get("type") == "PHASE_COMPLETE"
        ]
        assert phase_complete, "phase did not complete"
        evidence = phase_complete[0]["evidence"]
        assert evidence["tools_executed"] == len(PHASE_PIPELINE_TOOLS["scan"])
        assert evidence["tools_skipped_checkpointed"] == 0
        # The structured finding reached the builder (numeric severity accepted).
        scan_results = [f for f in result.findings if f.get("type") == "SCAN_RESULT"]
        assert len(scan_results) == len(PHASE_PIPELINE_TOOLS["scan"])
        assert scan_results[0]["severity"] == "HIGH"

    def test_the_session_receives_the_engagement_id(self, monkeypatch):
        fake = _FakeMCP(plan=["httpx"])
        _run_phase(monkeypatch, fake, phase="recon", engagement_id="eng-orch-2")

        assert fake.init_params[0]["engagementId"] == "eng-orch-2"
        assert fake.calls == ["httpx"]

    def test_a_planned_order_is_used_as_given(self, monkeypatch):
        fake = _FakeMCP(plan=["dalfox", "wafw00f"])
        _run_phase(monkeypatch, fake, phase="scan")

        assert fake.calls == ["dalfox", "wafw00f"]


class TestPathOnlyToolsAreNotScheduledForUrls:
    """Path-only scanners cannot scan a URL; a URL run must not schedule them."""

    def test_repo_scan_for_a_url_skips_path_only_tools(self, monkeypatch):
        fake = _FakeMCP(plan=[])
        result = _run_phase(monkeypatch, fake, phase="repo_scan")

        # Every repo_scan pipeline tool declares target_kind: path, so none run.
        assert fake.calls == []
        phase_complete = [
            f for f in result.findings if f.get("type") == "PHASE_COMPLETE"
        ]
        assert phase_complete[0]["evidence"]["tools_executed"] == 0

    def test_repo_scan_for_a_path_keeps_path_only_tools(self, monkeypatch):
        import tools.assessment_orchestrator as mod
        from tool_core.base import ToolContext

        fake = _FakeMCP(plan=[])
        monkeypatch.setattr(mod, "get_mcp_server", lambda: fake)
        monkeypatch.delenv("DATABASE_URL", raising=False)
        monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
        ctx = ToolContext(target="/tmp/some-checkout", engagement_id="eng-orch-3", authorized_scope="")
        ctx._orchestrator_start_phase = "repo_scan"
        ctx._orchestrator_end_phase = "repo_scan"
        mod.AssessmentOrchestrator().execute(ctx)

        from tools.assessment_orchestrator import PHASE_PIPELINE_TOOLS

        assert fake.calls == PHASE_PIPELINE_TOOLS["repo_scan"]
