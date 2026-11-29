"""Tests for ReActAgent planning with LLM and deterministic fallback."""

import os
import sys
from unittest.mock import Mock, patch

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from types import SimpleNamespace
from unittest.mock import MagicMock

from agent.agent_result import AgentResult
from agent.auth_context import AuthContext
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from models.recon_context import ReconContext


class TestPlanNextAction:
    @pytest.fixture
    def agent(self):
        registry = ToolRegistry()
        registry.register(
            "nuclei",
            lambda _target="", **_kw: AgentResult(
                tool="nuclei", success=True, output="ok"
            ),
            {"name": "nuclei", "description": "Vuln scanner", "parameters": []},
        )
        registry.register(
            "dalfox",
            lambda _target="", **_kw: AgentResult(
                tool="dalfox", success=True, output="ok"
            ),
            {"name": "dalfox", "description": "XSS scanner", "parameters": []},
        )
        return ReActAgent(registry)

    @pytest.fixture
    def recon_context(self):
        return ReconContext(
            target_url="https://example.com",
            live_endpoints=["https://example.com/api"],
            has_api=True,
        )

    def test_plan_next_action_with_mock_llm(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_response = '{"tool": "nuclei", "arguments": {"target": "https://example.com"}, "reasoning": "API found, scanning for vulns"}'
        mock_llm.chat_sync.return_value = mock_response

        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
        )

        assert action is not None
        assert action.tool == "nuclei"
        assert action.arguments == {"target": "https://example.com"}
        assert "API" in action.reasoning

    def test_plan_next_action_llm_done(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.return_value = (
            '{"tool": "__done__", "arguments": {}, "reasoning": "All tools covered"}'
        )

        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
        )

        assert action is None

    def test_plan_next_action_llm_unknown_tool(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.return_value = (
            '{"tool": "nonexistent_tool", "arguments": {}, "reasoning": "Testing"}'
        )

        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
        )

        assert action is not None
        assert action.tool in ("nuclei", "dalfox")

    def test_plan_next_action_llm_exception(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.side_effect = Exception("API error")

        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
        )

        assert action is not None
        assert action.tool in ("nuclei", "dalfox")

    def test_plan_next_action_no_llm(self, agent):
        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
        )

        assert action is not None
        assert action.tool in ("nuclei", "dalfox")

    def test_plan_next_action_all_tools_tried(self, agent):
        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            tried_tools={"nuclei", "dalfox"},
        )

        assert action is None


class TestPlanNextActionWithHypotheses:
    """Tests that hypotheses influence tool selection planning."""

    @pytest.fixture
    def agent(self):
        registry = ToolRegistry()
        registry.register(
            "sqlmap",
            lambda _target="", **_kw: AgentResult(
                tool="sqlmap", success=True, output="sqlmap found: id parameter injectable"
            ),
            {"name": "sqlmap", "description": "SQL injection scanner", "parameters": []},
        )
        registry.register(
            "dalfox",
            lambda _target="", **_kw: AgentResult(
                tool="dalfox", success=True, output="ok"
            ),
            {"name": "dalfox", "description": "XSS scanner", "parameters": []},
        )
        registry.register(
            "nuclei",
            lambda _target="", **_kw: AgentResult(
                tool="nuclei", success=True, output="ok"
            ),
            {"name": "nuclei", "description": "Vuln scanner", "parameters": []},
        )
        return ReActAgent(registry)

    @pytest.fixture
    def recon_context(self):
        return ReconContext(
            target_url="https://example.com",
            live_endpoints=["https://example.com/api", "https://example.com/search"],
            has_api=True,
        )

    SAMPLE_HYPOTHESES = [
        {
            "id": "hyp-sqli-001",
            "description": "SQL injection possible on /api/search parameter 'id'",
            "confidence": 0.85,
            "status": "UNVERIFIED",
            "suggested_tools": ["sqlmap", "verification_agent"],
            "verification_steps": [
                {
                    "description": "Run sqlmap to verify SQLi",
                    "tool": "sqlmap",
                    "arguments": {"target": "/api/search"},
                    "expected": "findings_count > 0",
                }
            ],
            "finding_ids": ["f-001", "f-002"],
            "supporting_finding_ids": [],
            "refuting_finding_ids": [],
        },
        {
            "id": "hyp-xss-002",
            "description": "Reflected XSS possible on search endpoint",
            "confidence": 0.65,
            "status": "UNVERIFIED",
            "suggested_tools": ["dalfox", "verification_agent"],
            "verification_steps": [
                {
                    "description": "Run dalfox to verify XSS",
                    "tool": "dalfox",
                    "arguments": {"target": "/search"},
                    "expected": "findings_count > 0",
                }
            ],
            "finding_ids": ["f-003"],
            "supporting_finding_ids": [],
            "refuting_finding_ids": [],
        },
    ]

    def test_build_tool_selection_prompt_includes_hypotheses_section(self):
        from agent.agent_prompts import build_tool_selection_prompt

        prompt = build_tool_selection_prompt(
            recon_context="Target: example.com",
            available_tools=[
                {"name": "sqlmap", "description": "SQL injection scanner"},
                {"name": "dalfox", "description": "XSS scanner"},
            ],
            tried_tools=set(),
            observation_history="",
            hypotheses=self.SAMPLE_HYPOTHESES,
        )
        assert "=== ACTIVE HYPOTHESES ===" in prompt
        assert "SQL injection possible on /api/search" in prompt
        assert "Reflected XSS possible on search" in prompt
        assert "[0.85]" in prompt
        assert "[0.65]" in prompt
        assert "verify_with=sqlmap" in prompt
        assert "verify_with=dalfox" in prompt
        assert "NEXT_EXPERIMENT" in prompt

    def test_build_tool_selection_prompt_without_hypotheses(self):
        from agent.agent_prompts import build_tool_selection_prompt

        prompt = build_tool_selection_prompt(
            recon_context="Target: example.com",
            available_tools=[{"name": "nuclei", "description": "Scanner"}],
            tried_tools=set(),
            observation_history="",
        )
        assert "=== ACTIVE HYPOTHESES ===" not in prompt
        assert "Prefer tools that confirm or refute" not in prompt

    def test_build_tool_selection_prompt_hypotheses_sorted_by_confidence(self):
        from agent.agent_prompts import build_tool_selection_prompt

        unsorted_hypotheses = [
            self.SAMPLE_HYPOTHESES[1],
            self.SAMPLE_HYPOTHESES[0],
        ]
        prompt = build_tool_selection_prompt(
            recon_context="Target: example.com",
            available_tools=[{"name": "sqlmap", "description": "SQLi"}],
            tried_tools=set(),
            observation_history="",
            hypotheses=unsorted_hypotheses,
        )
        idx_085 = prompt.index("[0.85]")
        idx_065 = prompt.index("[0.65]")
        assert idx_085 < idx_065

    def test_plan_next_action_with_hypotheses_mock_llm(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.return_value = (
            '{"tool": "sqlmap", "arguments": {"target": "https://example.com"}, '
            '"reasoning": "SQLi hypothesis with highest confidence suggests sqlmap"}'
        )

        action = agent.plan_next_action(
            task="deep_scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
            hypotheses=self.SAMPLE_HYPOTHESES,
        )

        call_args = mock_llm.chat_sync.call_args
        assert call_args is not None
        # Use str() fallback to safely extract the prompt regardless of call signature
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "=== ACTIVE HYPOTHESES ===" in user_prompt
        assert "SQL injection possible on /api/search" in user_prompt
        assert "NEXT_EXPERIMENT" in user_prompt

        assert action is not None
        assert action.tool == "sqlmap"
        assert "SQLi" in action.reasoning

    def test_plan_next_action_with_hypotheses_selects_matching_tool(
        self, agent, recon_context
    ):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.return_value = (
            '{"tool": "sqlmap", "arguments": {"target": "https://example.com"}, '
            '"reasoning": "SQLi hypothesis with confidence 0.85 recommends sqlmap"}'
        )

        action = agent.plan_next_action(
            task="deep_scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
            hypotheses=self.SAMPLE_HYPOTHESES,
        )

        assert action is not None
        assert action.tool == "sqlmap"
        call_args = mock_llm.chat_sync.call_args
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "hypotheses" in user_prompt.lower() or "ACTIVE HYPOTHESES" in user_prompt

    def test_plan_next_action_hypotheses_empty_list(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.return_value = (
            '{"tool": "nuclei", "arguments": {"target": "https://example.com"}, '
            '"reasoning": "Standard scan"}'
        )

        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
            hypotheses=[],
        )

        assert action is not None
        call_args = mock_llm.chat_sync.call_args
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "=== ACTIVE HYPOTHESES ===" not in user_prompt

    def test_plan_next_action_hypotheses_none_list(self, agent, recon_context):
        mock_llm = Mock()
        mock_llm.is_available.return_value = True
        mock_llm.chat_sync.return_value = (
            '{"tool": "nuclei", "arguments": {"target": "https://example.com"}, '
            '"reasoning": "Running nuclei first"}'
        )

        action = agent.plan_next_action(
            task="scan: https://example.com",
            context="",
            recon_context=recon_context,
            llm_client=mock_llm,
            hypotheses=None,
        )

        assert action is not None
        call_args = mock_llm.chat_sync.call_args
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "=== ACTIVE HYPOTHESES ===" not in user_prompt


class TestReActAgentRunWithHypotheses:
    """End-to-end tests: agent.run() loads hypotheses from EngagementState
    and prioritizes tools matching the highest-confidence unverified hypothesis."""

    SAMPLE_HYPOTHESES = [
        {
            "id": "hyp-sqli-001",
            "description": "SQL injection possible on /api/search parameter 'id'",
            "confidence": 0.85,
            "status": "UNVERIFIED",
            "suggested_tools": ["sqlmap"],
            "verification_steps": [
                {
                    "description": "Run sqlmap to verify SQLi",
                    "tool": "sqlmap",
                    "arguments": {"target": "/api/search"},
                    "expected": "findings_count > 0",
                }
            ],
            "finding_ids": ["f-001"],
            "supporting_finding_ids": [],
            "refuting_finding_ids": [],
        },
    ]

    @pytest.fixture
    def mock_llm(self):
        m = Mock()
        m.is_available.return_value = True
        m.chat_sync.return_value = (
            '{"tool": "sqlmap", "arguments": {"target": "https://example.com"}, '
            '"reasoning": "SQLi hypothesis suggests sqlmap"}'
        )
        return m

    @pytest.fixture
    def agent(self, mock_llm):
        registry = ToolRegistry()
        registry.register(
            "sqlmap",
            lambda _target="", **_kw: AgentResult(
                tool="sqlmap", success=True, output="sqlmap found: parameter injectable"
            ),
            {"name": "sqlmap", "description": "SQL injection scanner", "parameters": []},
        )
        registry.register(
            "nuclei",
            lambda _target="", **_kw: AgentResult(
                tool="nuclei", success=True, output="ok"
            ),
            {"name": "nuclei", "description": "Vuln scanner", "parameters": []},
        )
        return ReActAgent(registry, llm_client=mock_llm)

    @pytest.fixture
    def engagement_state(self):
        from runtime.engagement_state import EngagementState

        state = EngagementState("test-eng-001")
        for h in self.SAMPLE_HYPOTHESES:
            state.add_hypothesis(dict(h))
        return state

    @pytest.fixture
    def recon_context(self):
        return ReconContext(
            target_url="https://example.com",
            live_endpoints=["https://example.com/api", "https://example.com/search"],
            has_api=True,
        )

    @patch("agent.react_agent._ff_enabled", return_value=True)
    def test_run_loads_hypotheses_and_selects_matching_tool(
        self, mock_ff, agent, engagement_state, recon_context
    ):
        """When EngagementState has active hypotheses, agent.run() loads them
        and selects the tool matching the highest-confidence hypothesis."""
        agent.engagement_state = engagement_state

        results = agent.run(
            task="deep_scan: https://example.com",
            recon_context=recon_context,
        )

        assert len(results) >= 1
        assert results[0].tool == "sqlmap"

    @patch("agent.react_agent._ff_enabled", return_value=True)
    def test_run_passes_hypotheses_to_llm_prompt(
        self, mock_ff, agent, engagement_state, recon_context
    ):
        """Verify the LLM received hypotheses in the prompt when run
        from agent.run()."""
        agent.engagement_state = engagement_state

        agent.run(
            task="deep_scan: https://example.com",
            recon_context=recon_context,
        )

        call_args = agent.llm_client.chat_sync.call_args
        assert call_args is not None
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "=== ACTIVE HYPOTHESES ===" in user_prompt
        assert "SQL injection possible on /api/search" in user_prompt
        assert "NEXT_EXPERIMENT" in user_prompt

    @patch("agent.react_agent._ff_enabled", return_value=False)
    def test_run_hypothesis_flag_disabled_hides_section(
        self, mock_ff, agent, engagement_state, recon_context
    ):
        """When HYPOTHESIS_ENGINE/ENGAGEMENT_STATE flags are disabled,
        no hypothesis section appears in the LLM prompt."""
        agent.engagement_state = engagement_state

        agent.run(
            task="deep_scan: https://example.com",
            recon_context=recon_context,
        )

        call_args = agent.llm_client.chat_sync.call_args
        assert call_args is not None
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "=== ACTIVE HYPOTHESES ===" not in user_prompt

    @patch("agent.react_agent._ff_enabled", return_value=True)
    def test_run_without_engagement_state_skips_hypotheses(
        self, mock_ff, agent, recon_context
    ):
        """When no engagement_state is set, agent.run() runs normally
        without hypotheses."""
        agent.engagement_state = None

        results = agent.run(
            task="deep_scan: https://example.com",
            recon_context=recon_context,
        )

        assert len(results) >= 1
        call_args = agent.llm_client.chat_sync.call_args
        assert call_args is not None
        user_prompt = call_args[0][1] if len(call_args[0]) > 1 else str(call_args)
        assert "=== ACTIVE HYPOTHESES ===" not in user_prompt


class TestUpdateHypothesesFromResult:
    """Tests for _update_hypotheses_from_result() — confidence/status transitions."""

    CONFIRMED_HYPOTHESIS = {
        "id": "hyp-sqli-090",
        "description": "SQL injection on /api/search with confidence 0.9",
        "confidence": 0.9,
        "status": "UNVERIFIED",
        "suggested_tools": ["sqlmap"],
        "finding_ids": ["f-001"],
        "supporting_finding_ids": [],
        "refuting_finding_ids": [],
    }

    @pytest.fixture
    def agent(self):
        registry = ToolRegistry()
        return ReActAgent(registry)

    @pytest.fixture
    def engagement_state(self):
        from runtime.engagement_state import EngagementState

        state = EngagementState("test-eng-confirmed")
        state.add_hypothesis(dict(self.CONFIRMED_HYPOTHESIS))
        return state

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_positive_result_transitions_status_to_confirmed(
        self, mock_update, agent, engagement_state
    ):
        """Start with confidence 0.9, call _update_hypotheses_from_result with
        a matching successful result that has findings. Expect:
        - confidence → 1.0 (capped from 0.9 + 0.1)
        - status → "CONFIRMED" (since 1.0 >= 0.85)
        - supporting_finding_ids contains the result finding ID."""
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="sqlmap",
            success=True,
            output="sqlmap found: parameter id injectable",
            findings=[{"id": "f-finding-001", "endpoint": "/api/search"}],
        )

        agent._update_hypotheses_from_result("sqlmap", result)

        # Verify Postgres was called
        mock_update.assert_called_once()

        # Verify in-memory state updated
        updated = engagement_state.hypotheses[0]
        assert updated["confidence"] == 1.0
        assert updated["status"] == "CONFIRMED"
        assert "f-finding-001" in updated["supporting_finding_ids"]

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_positive_result_confidence_below_threshold_stays_unverified(
        self, mock_update, agent, engagement_state
    ):
        """Start with confidence 0.7, positive result brings it to 0.8
        which is still below 0.85 → status stays UNVERIFIED."""
        engagement_state.hypotheses[0]["confidence"] = 0.7
        engagement_state.hypotheses[0]["status"] = "UNVERIFIED"
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="sqlmap",
            success=True,
            output="no obvious SQLi detected",
            findings=[{"id": "f-finding-002", "endpoint": "/api/search"}],
        )

        agent._update_hypotheses_from_result("sqlmap", result)

        updated = engagement_state.hypotheses[0]
        assert updated["confidence"] == pytest.approx(0.8)  # 0.7 + 0.1
        assert updated["status"] == "UNVERIFIED"  # 0.8 < 0.85

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_unrelated_findings_do_not_boost_hypothesis(
        self, mock_update, agent, engagement_state
    ):
        """Findings about a different endpoint/parameter must not raise
        confidence: a HIT elsewhere is not evidence for this hypothesis."""
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="nuclei",
            success=True,
            output="nuclei found: CVE-2024-1234",
            findings=[{"id": "f-other-001", "endpoint": "/unrelated",
                        "type": "CVE", "parameter": "other"}],
        )
        # nuclei must be suggested for the update path to evaluate it
        engagement_state.hypotheses[0]["suggested_tools"] = ["nuclei"]

        agent._update_hypotheses_from_result("nuclei", result)

        mock_update.assert_not_called()
        updated = engagement_state.hypotheses[0]
        assert updated["confidence"] == pytest.approx(0.9)
        assert updated["status"] == "UNVERIFIED"
        assert updated["supporting_finding_ids"] == []

    def test_host_scoped_hypothesis_requires_the_same_host(self):
        """Same vulnerability family on another host is a different root cause.

        ``type:SQLI:host:app-one`` must not be boosted by a SQL injection on
        app-two just because both are SQLI.
        """
        from agent.react_agent import _finding_supports_hypothesis

        hyp = {
            "root_cause_key": "type:SQLI:host:app-one.example",
            "description": "2 findings of type SQLI on app-one.example",
            "finding_ids": ["f-1"],
        }
        other_host = {
            "id": "f-2", "type": "SQL_INJECTION_ERROR",
            "endpoint": "https://app-two.example/search?q=1", "parameter": "q",
        }
        same_host = {
            "id": "f-3", "type": "SQL_INJECTION_ERROR",
            "endpoint": "https://app-one.example/search?q=1", "parameter": "q",
        }
        assert not _finding_supports_hypothesis(other_host, hyp)
        assert _finding_supports_hypothesis(same_host, hyp)
        # A CWE hypothesis is cross-host by design, but it still needs the
        # finding's CWE: family alone is not a CWE match.
        cwe_hyp = {"root_cause_key": "cwe:89", "description": "CWE-89 cluster"}
        assert not _finding_supports_hypothesis(other_host, cwe_hyp)
        assert _finding_supports_hypothesis(
            {**other_host, "cwe_id": "CWE-89"}, cwe_hyp
        )
        # A shared-parameter hypothesis names no host: parameter match is it.
        param_hyp = {
            "root_cause_key": "shared_param:q",
            "description": "Vulnerability on parameter 'q' across 2 endpoints",
        }
        assert _finding_supports_hypothesis(other_host, param_hyp)
        assert not _finding_supports_hypothesis(
            {**other_host, "parameter": "id"}, param_hyp
        )

    def test_shared_endpoint_requires_the_same_path_not_just_host(self):
        """Hostname equality alone must not match a different endpoint.

        ``shared_endpoint:https://app.example/api/users`` is about /api/users;
        a finding on /api/admin shares only the host and is a different root
        cause.
        """
        from agent.react_agent import _finding_supports_hypothesis

        hyp = {
            "root_cause_key": "shared_endpoint:https://app.example/api/users",
            "description": "2 findings on the same endpoint",
        }
        assert not _finding_supports_hypothesis(
            {"endpoint": "https://app.example/api/admin", "type": "IDOR"}, hyp
        )
        assert not _finding_supports_hypothesis(
            {"endpoint": "http://app.example/api/users", "type": "IDOR"}, hyp
        )
        # Same endpoint despite query string, trailing slash and default port.
        assert _finding_supports_hypothesis(
            {"endpoint": "https://APP.example:443/api/users/?id=1", "type": "IDOR"},
            hyp,
        )
        assert not _finding_supports_hypothesis(
            {"endpoint": "https://app.example/api/users/5", "type": "IDOR"}, hyp
        )

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_transport_failure_is_inconclusive_not_refuting(
        self, mock_update, agent, engagement_state
    ):
        """A NETWORK_UNREACHABLE failure must not decay confidence or record
        refuting evidence: the test never ran, so the outcome is inconclusive."""
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="login",
            success=False,
            output="",
            error="NETWORK_UNREACHABLE: Target unreachable during auth discovery",
        )
        # login is not in suggested_tools; add it so the hypothesis is evaluated
        engagement_state.hypotheses[0]["suggested_tools"] = ["login"]

        agent._update_hypotheses_from_result("login", result)

        # Inconclusive runs persist an INCONCLUSIVE experiment (so the next
        # experiment retries instead of assuming the tool ran) without
        # touching confidence or refuting evidence.
        mock_update.assert_called_once()
        assert mock_update.call_args[0][1]["experiments"] == [
            {"tool": "login", "outcome": "INCONCLUSIVE"}
        ]
        updated = engagement_state.hypotheses[0]
        assert updated["confidence"] == pytest.approx(0.9)
        assert updated["status"] == "UNVERIFIED"
        assert updated["refuting_finding_ids"] == []

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_clean_tool_run_records_falsifying_experiment(
        self, mock_update, agent, engagement_state
    ):
        """A suggested tool that runs cleanly records a CLEAN experiment and
        refutes the hypothesis harder than a transport failure (-0.15)."""
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="sqlmap",
            success=True,
            output="sqli_polyglot: 2 request template(s) tested — target does "
            "not seem to be injectable. Clean negative.",
            findings=[],
        )

        agent._update_hypotheses_from_result("sqlmap", result)

        mock_update.assert_called_once()
        updated = engagement_state.hypotheses[0]
        assert updated["experiments"] == [{"tool": "sqlmap", "outcome": "CLEAN"}]
        assert updated["confidence"] == pytest.approx(0.75)  # 0.9 - 0.15
        assert updated["refuting_finding_ids"] == ["sqlmap"]

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_all_tools_clean_falsifies_hypothesis(
        self, mock_update, agent, engagement_state
    ):
        """When every suggested tool has a clean run, the hypothesis is
        REJECTED (falsified) instead of lingering UNVERIFIED."""
        engagement_state.hypotheses[0]["suggested_tools"] = ["sqlmap", "nuclei"]
        engagement_state.hypotheses[0]["experiments"] = [
            {"tool": "sqlmap", "outcome": "CLEAN"}
        ]
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="nuclei", success=True, output="nuclei: clean negative.", findings=[]
        )
        engagement_state.hypotheses[0]["suggested_tools"] = ["sqlmap", "nuclei"]
        # nuclei must be a suggested tool for the update to apply
        agent._update_hypotheses_from_result("nuclei", result)

        updated = engagement_state.hypotheses[0]
        assert updated["status"] == "REJECTED"

    @patch("database.repositories.hypothesis_repository.HypothesisRepository.update")
    def test_clean_result_decays_confidence(
        self, mock_update, agent, engagement_state
    ):
        """A genuine valid-negative test (tool ran, found nothing) decays.

        CLEAN is the only decaying outcome; a failed execution would be
        FAILED/INCONCLUSIVE and leave confidence untouched. Here the only
        suggested tool came back clean, so the hypothesis is falsified.
        """
        agent.engagement_state = engagement_state

        result = AgentResult(
            tool="sqlmap",
            success=True,
            output="sqlmap completed: parameter id tested, not injectable",
            error="",
        )

        agent._update_hypotheses_from_result("sqlmap", result)

        mock_update.assert_called_once()
        updated = engagement_state.hypotheses[0]
        assert updated["confidence"] == pytest.approx(0.75)  # 0.9 - 0.15
        assert updated["status"] == "REJECTED"  # only suggested tool, clean
        assert updated["refuting_finding_ids"] == ["sqlmap"]


class TestWebScannerContextThreading:
    """The ReAct web_scanner registration must forward engagement, auth
    session, tech stack and LLM payload generation like the swarm path."""

    def test_bare_agent_passes_identity_and_timeout(self):
        agent = ReActAgent(ToolRegistry())
        agent.set_tool_runner(MagicMock())
        fn = agent.registry.get_tool("web_scanner")
        assert fn is not None
        with patch("tools.web_scanner.WebScanner") as scanner_cls:
            scanner_cls.return_value.scan.return_value = []
            result = fn("https://example.com")
        assert result.success is False
        _, kwargs = scanner_cls.call_args
        assert kwargs["engagement_id"] == ""
        assert kwargs["timeout"] == 300
        assert "session" not in kwargs
        assert "tech_stack" not in kwargs
        assert "llm_payload_generator" not in kwargs

    def test_full_context_is_threaded(self):
        import requests

        llm = MagicMock()
        llm.is_available.return_value = True
        agent = ReActAgent(ToolRegistry(), llm_client=llm, engagement_id="eng-ctx-1")
        agent._recon_context = SimpleNamespace(tech_stack=["Django"])
        session = requests.Session()
        session.cookies.set("session", "abc123")
        agent.set_auth_context(AuthContext(session=session))
        agent.set_tool_runner(MagicMock())
        fn = agent.registry.get_tool("web_scanner")
        with patch("tools.web_scanner.WebScanner") as scanner_cls:
            scanner_cls.return_value.scan.return_value = []
            fn("https://example.com", timeout=120)
        _, kwargs = scanner_cls.call_args
        assert kwargs["engagement_id"] == "eng-ctx-1"
        assert kwargs["timeout"] == 120
        # The identity-scoped session the agent resolves. The store
        # deep-copies on read, so compare auth content (marker cookie),
        # not object identity.
        assert kwargs["session"].cookies.get("session") == "abc123"
        assert kwargs["tech_stack"] == ["Django"]
        assert kwargs["llm_payload_generator"] is not None


class TestReActAgentRun:
    @pytest.fixture
    def agent(self):
        registry = ToolRegistry()
        registry.register(
            "nuclei",
            lambda _target="", **_kw: AgentResult(
                tool="nuclei", success=True, output="ok"
            ),
            {"name": "nuclei", "description": "Vuln scanner", "parameters": []},
        )
        return ReActAgent(registry, max_iterations=5)

    def test_run_respects_max_iterations(self, agent):
        results = agent.run("scan: https://example.com")
        assert len(results) <= 5

    def test_run_returns_agent_results(self, agent):
        results = agent.run("scan: https://example.com")
        for r in results:
            assert isinstance(r, AgentResult)
