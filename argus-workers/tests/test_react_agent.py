"""Tests for agent.react_agent — Category: class"""

import os

import pytest

from agent.agent_action import AgentAction
from agent.auth_sessions import REDACTED as AUTH_REDACTED_MARKER
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry


class TestReActAgent:
    """Tests for the ReActAgent class."""

    def test_instantiation(self):
        """Class requires constructor args."""
        with pytest.raises(TypeError):
            ReActAgent()

    def test_str_repr(self):
        """String representation not available (requires constructor args)."""
        with pytest.raises(TypeError):
            ReActAgent()


# ── Phase 1.2: plan_next_phase / _deterministic_next_phase ────────────


class TestDeterministicNextPhase:
    """Tests for ReActAgent._deterministic_next_phase()."""

    def make_agent(self):
        return ReActAgent(ToolRegistry())

    def test_recon_phase(self):
        """recon phase should return VULN_SCAN and AUTH_TEST."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "recon")
        assert "VULN_SCAN" in result["next_capabilities"]
        assert "AUTH_TEST" in result["next_capabilities"]
        assert result["stop"] is False
        assert "Deterministic phase progression" in result["reasoning"]

    def test_scan_phase(self):
        """scan phase should return DEEP_SCAN, XSS_DETECTION, SQLI_DETECTION."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "scan")
        caps = result["next_capabilities"]
        assert "DEEP_SCAN" in caps
        assert "XSS_DETECTION" in caps
        assert "SQLI_DETECTION" in caps
        assert result["stop"] is False

    def test_deep_scan_phase(self):
        """deep_scan phase should return POST_EXPLOIT and EXPLOIT_CHAIN."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "deep_scan")
        caps = result["next_capabilities"]
        assert "POST_EXPLOIT" in caps
        assert "EXPLOIT_CHAIN" in caps
        assert result["stop"] is False

    def test_repo_scan_phase(self):
        """repo_scan phase should return VULN_SCAN."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "repo_scan")
        assert "VULN_SCAN" in result["next_capabilities"]
        assert result["stop"] is False

    def test_analyze_phase(self):
        """analyze phase should return REPORT."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "analyze")
        assert "REPORT" in result["next_capabilities"]
        assert result["stop"] is False

    def test_report_phase_stops(self):
        """report phase should return empty capabilities and stop."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "report")
        assert result["next_capabilities"] == []
        assert result["stop"] is True

    def test_unknown_phase_falls_back_to_vuln_scan(self):
        """Unknown/empty phase should return VULN_SCAN."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "")
        assert "VULN_SCAN" in result["next_capabilities"]
        assert result["stop"] is False

    def test_critical_findings_in_recon_adds_exploit_capabilities(self):
        """HIGH/CRITICAL findings during recon should add exploit capabilities."""
        agent = self.make_agent()
        findings = [
            {"type": "SQL_INJECTION", "severity": "CRITICAL", "endpoint": "/api"},
            {"type": "XSS", "severity": "HIGH", "endpoint": "/search"},
        ]
        result = agent._deterministic_next_phase(findings, "recon")
        caps = result["next_capabilities"]
        assert "VULN_SCAN" in caps
        assert "AUTH_TEST" in caps
        assert "EXPLOIT_CHAIN" in caps
        assert "POST_EXPLOIT" in caps

    def test_critical_findings_in_scan_adds_exploit_capabilities(self):
        """HIGH/CRITICAL findings during scan should add exploit capabilities."""
        agent = self.make_agent()
        findings = [
            {"type": "RCE", "severity": "CRITICAL", "endpoint": "/exec"},
        ]
        result = agent._deterministic_next_phase(findings, "scan")
        caps = result["next_capabilities"]
        assert "DEEP_SCAN" in caps
        assert "EXPLOIT_CHAIN" in caps
        assert "POST_EXPLOIT" in caps

    def test_no_critical_findings_does_not_add_exploit(self):
        """LOW findings should NOT add exploit capabilities."""
        agent = self.make_agent()
        findings = [
            {"type": "INFO", "severity": "LOW", "endpoint": "/robots.txt"},
        ]
        result = agent._deterministic_next_phase(findings, "recon")
        caps = result["next_capabilities"]
        assert "VULN_SCAN" in caps
        assert "EXPLOIT_CHAIN" not in caps
        assert "POST_EXPLOIT" not in caps

    def test_case_insensitive_phase(self):
        """Phase should be matched case-insensitively."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "RECON")
        assert "VULN_SCAN" in result["next_capabilities"]
        assert result["stop"] is False

    def test_whitespace_stripped_phase(self):
        """Leading/trailing whitespace in phase should be stripped."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "  scan  ")
        assert "DEEP_SCAN" in result["next_capabilities"]

    def test_stop_when_no_next_capabilities(self):
        """stop should be True when no next capabilities exist."""
        agent = self.make_agent()
        result = agent._deterministic_next_phase([], "report")
        assert result["stop"] is True
        assert result["next_capabilities"] == []


class TestPlanNextPhase:
    """Tests for ReActAgent.plan_next_phase().

    These tests verify the fallback-to-deterministic behavior when LLM is
    unavailable — the core error-handling path. LLM integration tests
    would require a live API key.
    """

    def make_agent(self, llm_client=None):
        return ReActAgent(ToolRegistry(), llm_client=llm_client)

    def test_no_llm_client_falls_back_to_deterministic(self):
        """Without llm_client, should fall back to deterministic progression."""
        agent = self.make_agent()
        result = agent.plan_next_phase([], phase="scan", target="http://test.com")
        assert "DEEP_SCAN" in result["next_capabilities"]
        assert "reasoning" in result
        assert "Deterministic" in result["reasoning"]

    def test_unavailable_llm_falls_back(self):
        """When llm_client.is_available() returns False, fall back."""
        mock = _MockLLMClient(available=False)
        agent = self.make_agent(llm_client=mock)
        result = agent.plan_next_phase([], phase="deep_scan")
        assert "POST_EXPLOIT" in result["next_capabilities"]
        assert "Deterministic" in result["reasoning"]

    def test_empty_phase_defaults_to_vuln_scan(self):
        """Empty/unknown phase should fall back to VULN_SCAN."""
        agent = self.make_agent()
        result = agent.plan_next_phase([], phase="")
        assert "VULN_SCAN" in result["next_capabilities"]

    def test_findings_passed_to_deterministic_fallback(self):
        """Findings should be passed to deterministic fallback for severity analysis."""
        agent = self.make_agent()
        findings = [{"type": "RCE", "severity": "CRITICAL"}]
        result = agent.plan_next_phase(findings, phase="recon")
        assert "EXPLOIT_CHAIN" in result["next_capabilities"]
        assert "POST_EXPLOIT" in result["next_capabilities"]


# ── LLM client test doubles ──


class _MockLLMClient:
    """Test double for LLMClient that controls is_available()."""

    def __init__(self, available: bool = False):
        self._available = available

    def is_available(self) -> bool:
        return self._available


class _BrokenLLMClient:
    """Test double for LLMClient that raises on is_available()."""

    def is_available(self):
        raise RuntimeError("Connection failed")


class _SelectingLLMClient:
    """Test double that returns a fixed JSON tool selection."""

    def __init__(self, payload: str, input_tokens: int = 321, output_tokens: int = 45):
        self.model = "test-model"
        self._payload = payload
        self._input_tokens = input_tokens
        self._output_tokens = output_tokens

    def is_available(self) -> bool:
        return True

    def chat_sync(self, messages, **kwargs):
        from llm_client import LLMResponse

        return LLMResponse(
            text=self._payload,
            input_tokens=self._input_tokens,
            output_tokens=self._output_tokens,
            cost_usd=0.000123,
        )


class _CountingLLMClient(_SelectingLLMClient):
    """A selecting client that also records whether it was consulted."""

    def __init__(self, payload: str):
        super().__init__(payload)
        self.calls = 0

    def chat_sync(self, messages, **kwargs):
        self.calls += 1
        return super().chat_sync(messages, **kwargs)


class _ExplodingLLMClient:
    """Test double whose calls fail, as a 503 from the provider would."""

    model = "test-model"

    def is_available(self) -> bool:
        return True

    def chat_sync(self, messages, **kwargs):
        raise RuntimeError("503 Service Unavailable")


class TestActionProvenance:
    """`was_fallback` must record who chose the tool, not whether an LLM was reachable.

    Both audit records — the `agent_decisions` row and the SSE decision event —
    answer "did the engine choose this tool?". The earlier rule keyed off
    `llm_client.is_available()`, so an LLM client that was configured but
    failing (the agent then uses deterministic ordering) was still recorded as
    `was_fallback=False`.
    """

    @staticmethod
    def _noop_tool():
        return {}

    def _agent_with_tool(self, llm_client):
        registry = ToolRegistry()
        registry.register(
            "httpx",
            self._noop_tool,
            {"name": "httpx", "description": "HTTP probe", "parameters": []},
        )
        return ReActAgent(registry, llm_client=llm_client)

    def _recon(self):
        from models.recon_context import ReconContext

        return ReconContext(
            target_url="http://127.0.0.1:55693",
            live_endpoints=["http://127.0.0.1:55693/health"],
        )

    def test_llm_choice_is_sourced_as_llm_and_carries_tokens(self):
        agent = self._agent_with_tool(
            _SelectingLLMClient('{"tool": "httpx", "reasoning": "probe the health endpoint"}')
        )
        action = agent.plan_next_action(
            "scan: http://127.0.0.1:55693", "no observations yet", recon_context=self._recon()
        )

        assert action is not None
        assert action.tool == "httpx"
        assert action.reasoning == "probe the health endpoint"
        assert action.source == "llm"
        assert ReActAgent.is_fallback_action(action) is False
        # The counts must survive to the audit row, not just to governance.
        assert (action.input_tokens, action.output_tokens) == (321, 45)

    def test_llm_failure_is_marked_a_fallback(self):
        agent = self._agent_with_tool(_ExplodingLLMClient())
        action = agent.plan_next_action(
            "scan: http://127.0.0.1:55693", "no observations yet", recon_context=self._recon()
        )

        assert action is not None
        assert action.source != "llm"
        assert ReActAgent.is_fallback_action(action) is True

    def test_action_without_provenance_counts_as_a_fallback(self):
        action = AgentAction("httpx", {}, "Trying httpx")
        assert ReActAgent.is_fallback_action(action) is True
        assert (action.input_tokens, action.output_tokens) == (0, 0)
        assert action.to_dict()["source"] == ""


class TestTriedToolEnforcement:
    """A tool this run already put behind it must not be chosen again.

    `tried_tools` is rendered into the selection prompt, but a small model
    ignores it: a live scan had the agent propose `nuclei` ten iterations in a
    row, each refused by scope validation, each costing an LLM call while the
    run advanced nothing.
    """

    @staticmethod
    def _noop_tool():
        return {}

    def _agent(self, llm_client, tools=("httpx", "nuclei")):
        registry = ToolRegistry()
        for name in tools:
            registry.register(
                name,
                self._noop_tool,
                {"name": name, "description": f"{name} probe", "parameters": []},
            )
        return ReActAgent(registry, llm_client=llm_client)

    def _recon(self):
        from models.recon_context import ReconContext

        return ReconContext(
            target_url="http://127.0.0.1:55693",
            live_endpoints=["http://127.0.0.1:55693/health"],
        )

    def test_reselecting_a_tried_tool_is_rejected(self):
        agent = self._agent(
            _SelectingLLMClient('{"tool": "nuclei", "reasoning": "nuclei again"}')
        )
        action = agent.plan_next_action(
            "scan: http://127.0.0.1:55693",
            "ctx",
            tried_tools={"nuclei"},
            recon_context=self._recon(),
        )

        assert action is not None
        assert action.tool != "nuclei"
        assert ReActAgent.is_fallback_action(action) is True
        assert agent._llm_failure_count == 1

    def test_a_degraded_run_stops_consulting_the_llm(self):
        """The DEGRADED policy ("switch to deterministic ordering") must bite.

        Nothing consumed that recommendation, so a run whose selections kept
        being refused kept buying LLM calls that could not change the outcome.
        """
        from models.recon_context import ReconContext
        from runtime.degradation_awareness import DegradationAwareness

        degradation = DegradationAwareness("ENG-degraded-test")
        for _ in range(6):
            degradation.record_llm_result(success=False)
        assert degradation.get_status().llm_success_rate < 0.5

        client = _CountingLLMClient('{"tool": "nuclei", "reasoning": "from llm"}')
        agent = self._agent(client)
        agent._degradation_awareness = degradation

        action = agent.plan_next_action(
            "scan: http://127.0.0.1:55693",
            "ctx",
            recon_context=ReconContext(target_url="http://127.0.0.1:55693"),
        )

        assert client.calls == 0
        assert action is not None
        assert ReActAgent.is_fallback_action(action) is True
        assert agent._llm_failure_count == 0

    def test_an_untried_selection_is_still_accepted(self):
        agent = self._agent(
            _SelectingLLMClient('{"tool": "nuclei", "reasoning": "fresh choice"}')
        )
        action = agent.plan_next_action(
            "scan: http://127.0.0.1:55693",
            "ctx",
            tried_tools={"httpx"},
            recon_context=self._recon(),
        )

        assert action is not None
        assert action.tool == "nuclei"
        assert action.source == "llm"
        assert agent._llm_failure_count == 0


# ── Plan 2.1: canonical dispatch and non-retryable schema errors ──────


class _RecordingRunner:
    """Minimal ToolRunner stand-in that records the argv it receives."""

    def __init__(self):
        self.calls: list[tuple[str, list[str]]] = []

    def run(self, tool, args, timeout=180, cache_mode=None, env_overlay=None):
        self.calls.append((tool, list(args)))
        from agent.agent_result import AgentResult

        return AgentResult(tool=tool, success=True, output="ok")


class TestPhaseToolsCache:
    """The shared phase-tools cache can never be trusted empty."""

    def test_an_empty_cache_is_rebuilt_even_when_the_flag_says_loaded(self, monkeypatch):
        from agent.react_agent import ReActAgent

        monkeypatch.setattr(ReActAgent, "PHASE_TOOLS", {})
        monkeypatch.setattr(ReActAgent, "PHASE_AGENTS", {})
        monkeypatch.setattr(ReActAgent, "_phase_tools_loaded", True)

        ReActAgent._ensure_phase_tools()

        # A polluter that restores the dict but not the flag used to leave every
        # later reader with PHASE_TOOLS == {} and a short-circuited cache.
        assert "recon" in ReActAgent.PHASE_TOOLS
        assert "recon" in ReActAgent.PHASE_AGENTS


class TestPhaseFactoryDispatch:
    """The phase factory must dispatch like a live agent, not a weaker copy."""

    @pytest.fixture
    def _arjun_stub_on_path(self, tmp_path, monkeypatch):
        """Provide an executable `arjun` stub so SSOT availability filtering

        (which checks the real PATH) keeps the scan-phase tool registered.
        The `_RecordingRunner` never executes anything, so the stub only
        needs to exist and be executable — no real binary required. The
        phase-tools cache is rebuilt around the stub to stay hermetic under
        random test ordering."""
        stub = tmp_path / "arjun"
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o755)

        # PHASE_TOOLS/_phase_tools_loaded are shared by every module that drives
        # ReActAgent. Rebuild a valid baseline before taking this test's stubbed
        # view, and let monkeypatch.context() put all three back on exit — even
        # when the test fails — instead of leaving an empty cache behind for a
        # later module under random collection order.
        ReActAgent._phase_tools_loaded = False
        ReActAgent.PHASE_TOOLS = {}
        ReActAgent.PHASE_AGENTS = {}
        ReActAgent._ensure_phase_tools()

        with monkeypatch.context() as patch:
            patch.setenv(
                "PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", "")
            )
            patch.setattr(ReActAgent, "_phase_tools_loaded", False)
            patch.setattr(ReActAgent, "PHASE_TOOLS", {})
            patch.setattr(ReActAgent, "PHASE_AGENTS", {})
            yield

    def test_scan_agent_registers_login_and_register(self, _arjun_stub_on_path):
        """They are internal tools, but the factory still has to expose them."""
        agent = ReActAgent.create_for_phase("scan", tool_runner=_RecordingRunner())

        assert agent.registry.get_tool("login") is not None
        assert agent.registry.get_tool("register") is not None
        assert agent.registry.get_tool("arjun") is not None

    def test_scan_agent_registers_agent_internal_engines(self, _arjun_stub_on_path):
        """Analysis/report engines must be reachable by the single-phase agent.

        The ReAct agent is created for one phase (the orchestrator only runs
        ``scan``). Phase-scoped registration used to hide every engine declared
        for analyze/report/recon phases from the registry, the AVAILABLE TOOLS
        prompt section and therefore the LLM's reachable set.
        """
        agent = ReActAgent.create_for_phase("scan", tool_runner=_RecordingRunner())

        for name in (
            "finding_correlation_engine",
            "attack_path_generator",
            "vulnerability_knowledge_engine",
            "evidence_intelligence_engine",
            "verification_agent",
            "executive_report_generator",
            "threat_intelligence_aggregator",
            "workflow_intelligence_engine",
            "engagement_analytics_engine",
            "secure_code_intelligence_engine",
            "infrastructure_security_analyzer",
        ):
            assert agent.registry.get_tool(name) is not None, name
        # Command-only tools (the retired Python assessment orchestrator) are
        # never offered to the ReAct agent: the TS assessment service is the
        # only user-facing assessment engine.
        assert agent.registry.get_tool("assessment_orchestrator") is None

    def test_declared_parameters_reach_the_runner_as_declared_flags(
        self, _arjun_stub_on_path
    ):
        """The target reaches the shim as its declared flag, not as a bare word.

        arjun is provisioned as a Python shim, so its argv starts with the shim
        path (the tool runner resolves the interpreter) and ends with the
        declared ``--target`` flag. A parameter the definition does not declare
        is not forwarded.
        """
        runner = _RecordingRunner()
        agent = ReActAgent.create_for_phase("scan", tool_runner=runner)

        result = agent._execute_with_recovery(
            AgentAction(
                tool="arjun",
                arguments={"target": "http://lab.local/login"},
            )
        )

        assert result.success is True
        assert runner.calls == [
            (
                "arjun",
                [
                    "argus-workers/tools/scripts/arjun_shim.py",
                    "--target",
                    "http://lab.local/login",
                ],
            )
        ]


class _CountingRegistry(ToolRegistry):
    def __init__(self):
        super().__init__()
        self.attempts = 0

    def call(self, name, **kwargs):
        self.attempts += 1
        return super().call(name, **kwargs)


class TestInvalidArgumentsDoNotRetry:
    """A rejected parameter is not transient, whatever words it contains."""

    def _agent(self):
        registry = _CountingRegistry()
        executed: list[dict] = []

        def tool_fn(**kwargs):
            executed.append(kwargs)
            from agent.agent_result import AgentResult

            return AgentResult(tool="arjun", success=True)

        registry.register(
            "arjun",
            tool_fn,
            {
                "name": "arjun",
                "parameters": [
                    {"name": "target", "required": True},
                    {"name": "threads", "required": False},
                ],
            },
        )
        return ReActAgent(registry), registry, executed

    def test_unknown_parameter_with_a_retryable_word_runs_once(self):
        """`connection_timeout` reads like a transient error but is a schema error."""
        agent, registry, executed = self._agent()

        result = agent._execute_with_recovery(
            AgentAction(
                tool="arjun",
                arguments={"target": "http://lab.local", "connection_timeout": 5},
            )
        )

        assert executed == []
        assert registry.attempts == 1
        assert result.success is False
        assert result.error.startswith("Invalid arguments")

    def test_the_registry_marks_validation_failures_non_retryable(self):
        _agent, registry, _executed = self._agent()

        result = registry.call("arjun", target="http://lab.local", bogus="x")

        assert result.retryable is False
        assert result.error.startswith("Invalid arguments")


# ── Stage 5.1/5.2: action policy, stop coverage, observations, auth ──


class _RecordingDecisionRepo:
    def __init__(self):
        self.records = []

    def log_decision(self, **kwargs):
        self.records.append(kwargs)


class TestStage5ActionPolicyAndStop:
    def test_identical_action_is_refused_and_new_arguments_are_a_revisit(self):
        agent = ReActAgent(ToolRegistry(), engagement_id="ENG-1")
        agent.action_policy.record("nuclei", {"target": "https://example.com"})

        duplicate = agent.action_policy.check("nuclei", {"target": "https://example.com"})
        assert duplicate.allowed is False

        revisit = agent.action_policy.check("nuclei", {"target": "https://example.com/admin"})
        assert revisit.allowed is True
        assert revisit.revisit is True

    def test_stop_without_required_coverage_continues_and_records_the_deferral(self):
        registry = ToolRegistry()
        registry.register(
            "nuclei",
            lambda **_kwargs: {"success": True},
            {
                "name": "nuclei",
                "description": "scan",
                "parameters": [{"name": "target", "required": True}],
            },
        )
        agent = ReActAgent(registry, engagement_id="ENG-1", phase="scan")
        agent.set_required_coverage(["nuclei"])
        agent.request_stop()

        action = agent.plan_next_action("scan: https://example.com", "", set())

        assert agent.last_stop_decision.stop is False
        assert agent.last_stop_decision.missing == ("nuclei",)
        assert action is not None  # the required action is still issued

    def test_stop_with_complete_coverage_ends_the_loop(self):
        agent = ReActAgent(ToolRegistry(), engagement_id="ENG-1")
        agent.action_policy.record("nuclei", {"target": "https://example.com"})
        agent.set_required_coverage(["nuclei"])
        agent.request_stop()

        assert agent.plan_next_action("scan: https://example.com", "", set()) is None
        assert agent.last_stop_decision.stop is True

    def test_decision_arguments_are_redacted_in_the_audit_log(self):
        agent = ReActAgent(ToolRegistry(), engagement_id="ENG-1")
        repo = _RecordingDecisionRepo()
        agent.decision_repo = repo
        agent.record_decision(
            AgentAction(
                tool="sqlmap",
                arguments={"target": "https://example.com", "password": "hunter2"},
            ),
            1,
        )
        assert repo.records
        assert repo.records[0]["arguments"]["password"] == AUTH_REDACTED_MARKER
        assert repo.records[0]["arguments"]["target"] == "https://example.com"


class TestStage5AuthSessions:
    def _agent(self):
        return ReActAgent(ToolRegistry(), engagement_id="ENG-AUTH")

    def _context(self, email, cookie):
        from agent.auth_context import AuthContext

        return AuthContext(
            session=object(),
            cookie_string=cookie,
            email=email,
            password="pw",
        )

    def test_two_identities_never_share_headers(self):
        agent = self._agent()
        agent.set_auth_context(self._context("alice@example.com", "sid=alice"))
        agent.set_auth_context(self._context("bob@example.com", "sid=bob"))

        assert agent.auth_headers_for("alice@example.com")["Cookie"] == "sid=alice"
        assert agent.auth_headers_for("bob@example.com")["Cookie"] == "sid=bob"

    def test_action_identity_selects_that_users_context_for_injection(self):
        agent = self._agent()
        agent.set_auth_context(self._context("alice@example.com", "sid=alice"))
        agent.set_auth_context(self._context("bob@example.com", "sid=bob"))

        assert agent.auth_context_for("alice@example.com").cookie_string == "sid=alice"
        # An action naming bob injects bob's session, not the last login.
        agent._active_identity = agent._identity_for_action({"email": "bob@example.com"})
        assert agent.auth_context_for().cookie_string == "sid=bob"
        assert agent._identity_for_action({"target": "https://example.com"}) == ""

    def test_an_unknown_identity_gets_nothing(self):
        from agent.auth_sessions import AuthSessionError

        agent = self._agent()
        agent.set_auth_context(self._context("alice@example.com", "sid=alice"))
        with pytest.raises(AuthSessionError):
            agent.auth_headers_for("mallory@example.com")

    def test_named_identity_without_a_session_fails_closed(self):
        from agent.auth_sessions import AuthSessionError

        agent = self._agent()
        agent.set_auth_context(self._context("alice@example.com", "sid=alice"))
        # It must not return alice's legacy context for a different identity.
        with pytest.raises(AuthSessionError, match="no authentication session"):
            agent.auth_context_for("mallory@example.com")
        agent._active_identity = agent._identity_for_action(
            {"identity": "mallory@example.com"}
        )
        with pytest.raises(AuthSessionError, match="no authentication session"):
            agent.auth_context_for()
        # The valid identity still resolves to its own scoped session.
        assert agent.auth_context_for("alice@example.com").cookie_string == "sid=alice"

    def test_expired_session_is_refreshed_once_then_pauses(self):
        from agent.auth_sessions import AuthExpiredError, AuthSessionError

        agent = self._agent()
        agent.set_auth_context(self._context("alice@example.com", "sid=old"))
        state = {"valid": False, "refreshes": 0}

        def refresh(session):
            state["refreshes"] += 1
            state["valid"] = True
            return self._context("alice@example.com", "sid=new")

        session = agent.verify_auth_session(
            "alice@example.com", lambda _ctx: state["valid"], refresh
        )
        assert session.context.cookie_string == "sid=new"
        assert state["refreshes"] == 1
        assert agent.auth_headers_for("alice@example.com")["Cookie"] == "sid=new"

        with pytest.raises(AuthExpiredError):
            agent.verify_auth_session(
                "alice@example.com",
                lambda _ctx: False,
                lambda _session: self._context("alice@example.com", "sid=still-bad"),
            )
        assert state["refreshes"] == 1  # never a second refresh
        with pytest.raises(AuthExpiredError):
            agent.auth_headers_for("alice@example.com")
        assert AuthSessionError  # exported error type is part of the contract

    def test_wrapper_persisted_session_is_visible_to_the_agent(self):
        from agent import auth_env
        from agent.auth_sessions import (
            clear_engagement_sessions,
            persist_auth_context,
        )

        engagement = "ENG-AUTH-WRAPPER"
        try:
            agent = ReActAgent(ToolRegistry(), engagement_id=engagement)
            persist_auth_context(
                engagement,
                self._context("alice@example.com", "sid=wrapper"),
            )
            assert (
                agent.auth_context_for("alice@example.com").cookie_string
                == "sid=wrapper"
            )
            assert '"sid": "wrapper"' in auth_env.env_for(
                "alice@example.com", engagement
            )["ARGUS_AUTH_COOKIES"]
        finally:
            auth_env.clear()
            clear_engagement_sessions(engagement)

    def test_expired_scoped_session_blocks_context_resolution(self):
        from agent import auth_env
        from agent.auth_sessions import AuthExpiredError, clear_engagement_sessions

        engagement = "ENG-AUTH-EXPIRED"
        try:
            agent = ReActAgent(ToolRegistry(), engagement_id=engagement)
            agent.set_auth_context(
                self._context("alice@example.com", "sid=stale")
            )
            agent.auth_sessions.invalidate(engagement, "alice@example.com")
            with pytest.raises(AuthExpiredError, match="pause"):
                agent.auth_context_for("alice@example.com")
        finally:
            auth_env.clear()
            clear_engagement_sessions(engagement)


# ── Stage 6.1: cumulative budget, deadline and LLM accounting ──


class TestStage6Budget:
    @staticmethod
    def _registry():
        registry = ToolRegistry()
        calls: list[dict] = []

        def nuclei(**kwargs):
            calls.append(kwargs)
            from agent.agent_result import AgentResult

            return AgentResult(tool="nuclei", success=True, output="ok")

        registry.register(
            "nuclei",
            nuclei,
            {
                "name": "nuclei",
                "description": "scan",
                "parameters": [{"name": "target", "required": True}],
            },
        )
        return registry, calls

    @staticmethod
    def _deadline_in(seconds: float) -> str:
        from datetime import UTC, datetime, timedelta

        return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()

    def test_action_selection_refuses_after_the_deadline(self):
        from runtime.engagement_budget import STOP_DEADLINE, EngagementBudgetLedger

        registry, _calls = self._registry()
        agent = ReActAgent(registry, engagement_id="ENG-6")
        agent.set_budget_ledger(
            EngagementBudgetLedger("ENG-6", deadline_at=self._deadline_in(-1))
        )

        assert agent.plan_next_action("scan: https://example.com", "", set()) is None
        assert agent.last_budget_stop == STOP_DEADLINE

    def test_cancellation_is_a_budget_stop_with_no_fallback(self):
        from runtime.engagement_budget import STOP_CANCELLED

        registry, _calls = self._registry()
        agent = ReActAgent(registry, engagement_id="ENG-6")
        agent.cancel()

        assert agent.plan_next_action("scan: https://example.com", "", set()) is None
        assert agent.last_budget_stop == STOP_CANCELLED

    def test_tool_timeout_cannot_outlive_the_deadline(self):
        from runtime.engagement_budget import EngagementBudgetLedger

        registry, calls = self._registry()
        agent = ReActAgent(registry, engagement_id="ENG-6")
        agent.set_budget_ledger(
            EngagementBudgetLedger("ENG-6", deadline_at=self._deadline_in(5))
        )

        result = agent._execute_with_recovery(
            AgentAction(tool="nuclei", arguments={"target": "https://example.com", "timeout": 300})
        )

        assert result.success is True
        assert calls and calls[0]["timeout"] <= 5

    def test_llm_calls_are_recorded_including_fallbacks_and_malformed(self):
        from runtime.engagement_budget import EngagementBudgetLedger

        registry, _calls = self._registry()
        agent = ReActAgent(registry, engagement_id="ENG-6")
        ledger = EngagementBudgetLedger("ENG-6")
        agent.set_budget_ledger(ledger)

        class FakeService:
            last_input_tokens = 100
            last_output_tokens = 20
            last_cost_usd = 0.02

        agent._record_llm_outcome({"tool": "nuclei"}, FakeService())
        agent._record_llm_outcome(
            {"_fallback": True, "_reason": "JSON parse error: no object"}, FakeService()
        )

        assert ledger.usage.llm_calls == 2
        assert ledger.usage.input_tokens == 200
        assert ledger.usage.output_tokens == 40
        assert ledger.usage.cost_usd == pytest.approx(0.04)
        assert ledger.usage.llm_fallbacks == 1
        assert ledger.usage.llm_malformed == 1

    def test_run_stops_before_any_tool_after_the_deadline(self):
        from runtime.engagement_budget import EngagementBudgetLedger

        registry, calls = self._registry()
        agent = ReActAgent(registry, engagement_id="ENG-6", max_iterations=3)
        agent.set_budget_ledger(
            EngagementBudgetLedger("ENG-6", deadline_at=self._deadline_in(-1))
        )

        results = agent.run("scan: https://example.com")

        assert results == []
        assert calls == []
