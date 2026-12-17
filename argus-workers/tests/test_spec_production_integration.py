"""SPEC activation on the real production MCP construction path.

The audit found that SPEC was attached only in ``AgentRuntime``, a facade no
production code path uses, so the feature flag did nothing in a real
assessment. These tests drive the actual production sites in ``mcp_server``:

* ``MCPServer._agentic_plan`` (the phase planner that builds a ReActAgent),
* ``MCPServer._replan`` (the replan path, including its fallback).

They assert what the constructed agent actually received, with the flag on and
off, instead of injecting a service into a test-only agent.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

import feature_flags
import mcp_server
from mcp_server import MCPServer, ToolDefinition

ENGAGEMENT = "ENG-demo-1"


def _clear_flag_cache() -> None:
    """Drop the cached global flag manager so the next read sees the env."""
    feature_flags._global_flags = None


@pytest.fixture()
def spec_flag(monkeypatch):
    """Toggle ARGUS_FF_SPEC_SELF_LEARNING for one test."""

    def _set(enabled: bool) -> None:
        monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "1" if enabled else "0")
        _clear_flag_cache()

    yield _set
    _clear_flag_cache()


@pytest.fixture()
def captured_agents(monkeypatch):
    """Record every ReActAgent the production code constructs."""
    agents: list = []
    real = mcp_server.ReActAgent

    class Recording(real):  # type: ignore[misc, valid-type]
        """A real ReActAgent that also records itself on construction."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            agents.append(self)

        @classmethod
        def create_for_phase(cls, *args, **kwargs):
            agent = super().create_for_phase(*args, **kwargs)
            agents.append(agent)
            return agent

    # The MCP module resolves ReActAgent from its own namespace. Subclassing
    # keeps the class-level API (is_fallback_action, create_for_phase) intact.
    monkeypatch.setattr(mcp_server, "ReActAgent", Recording)
    return agents


def _server() -> MCPServer:
    server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
    for name in ("nuclei", "nmap", "ffuf"):
        server.register_tool(ToolDefinition(name=name, command=name))
    return server


def _session(server: MCPServer):
    session_id = server.session_store.create(
        target="https://example.com",
        phase="scan",
        engagement_id=ENGAGEMENT,
    )
    return server.session_store.get(session_id)


def _llm(tool: str = "nuclei") -> MagicMock:
    mock_llm = MagicMock()
    mock_llm.is_available.return_value = True
    reply = json.dumps(
        {
            "tool": tool,
            "arguments": {"target": "https://example.com"},
            "reasoning": "engine reason",
        }
    )
    mock_llm.chat_sync.side_effect = [reply] * 20
    return mock_llm


def _decision_repo() -> MagicMock:
    repo = MagicMock()
    repo.log_decision.return_value = None
    return repo


class TestAgenticPlanActivation:
    def test_flag_on_attaches_spec(self, spec_flag, captured_agents):
        spec_flag(True)
        server = _server()
        session = _session(server)
        with patch("mcp_server.LLMClient", return_value=_llm()), patch(
            "mcp_server._agent_decision_repo", return_value=_decision_repo()
        ):
            server._agentic_plan(session, [{"tool": "nuclei"}])
        assert captured_agents, "the production planner constructed no agent"
        assert captured_agents[0].spec_service is not None

    def test_flag_off_attaches_nothing(self, spec_flag, captured_agents):
        spec_flag(False)
        server = _server()
        session = _session(server)
        with patch("mcp_server.LLMClient", return_value=_llm()), patch(
            "mcp_server._agent_decision_repo", return_value=_decision_repo()
        ):
            server._agentic_plan(session, [{"tool": "nuclei"}])
        assert captured_agents
        assert captured_agents[0].spec_service is None

    def test_spec_initialisation_failure_does_not_break_planning(
        self, spec_flag, captured_agents, monkeypatch
    ):
        """A broken SPEC store leaves the agent usable; it never fails planning."""
        spec_flag(True)
        monkeypatch.setattr(
            "spec.service.get_spec_service",
            lambda: (_ for _ in ()).throw(RuntimeError("spec store unavailable")),
        )
        server = _server()
        session = _session(server)
        with patch("mcp_server.LLMClient", return_value=_llm()), patch(
            "mcp_server._agent_decision_repo", return_value=_decision_repo()
        ):
            server._agentic_plan(session, [{"tool": "nuclei"}])
        assert captured_agents
        assert captured_agents[0].spec_service is None


class TestReplanActivation:
    def test_replan_and_planner_share_one_service(self, spec_flag, captured_agents):
        """Every production site receives the same process-wide service."""
        spec_flag(True)
        server = _server()
        session = _session(server)
        with patch("mcp_server.LLMClient", return_value=_llm()), patch(
            "mcp_server._agent_decision_repo", return_value=_decision_repo()
        ):
            server._agentic_plan(session, [{"tool": "nuclei"}])
            server._replan(session)
        assert len(captured_agents) >= 2
        services = {id(agent.spec_service) for agent in captured_agents}
        assert len(services) == 1
        assert captured_agents[0].spec_service is not None

    def test_replan_without_flag_attaches_nothing(self, spec_flag, captured_agents):
        spec_flag(False)
        server = _server()
        session = _session(server)
        with patch("mcp_server.LLMClient", return_value=_llm()), patch(
            "mcp_server._agent_decision_repo", return_value=_decision_repo()
        ):
            server._replan(session)
        assert captured_agents
        assert all(agent.spec_service is None for agent in captured_agents)


def test_flag_defaults_on_without_explicit_enable(monkeypatch):
    """SPEC is on by default in code; an explicit 0 still disables it."""
    from spec.service import spec_enabled

    monkeypatch.delenv("ARGUS_FF_SPEC_SELF_LEARNING", raising=False)
    monkeypatch.delenv("ARGUS_AUTONOMOUS", raising=False)
    _clear_flag_cache()
    try:
        assert spec_enabled() is True
        monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "0")
        _clear_flag_cache()
        assert spec_enabled() is False
        monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "1")
        _clear_flag_cache()
        assert spec_enabled() is True
    finally:
        _clear_flag_cache()


def test_incremental_intelligence_flag_defaults_on(monkeypatch):
    """Incremental Intelligence is on by default; an explicit 0 disables it."""
    from incremental_intelligence.service import incremental_intelligence_enabled

    monkeypatch.delenv("ARGUS_FF_INCREMENTAL_INTELLIGENCE", raising=False)
    monkeypatch.delenv("ARGUS_AUTONOMOUS", raising=False)
    _clear_flag_cache()
    try:
        assert incremental_intelligence_enabled() is True
        monkeypatch.setenv("ARGUS_FF_INCREMENTAL_INTELLIGENCE", "0")
        _clear_flag_cache()
        assert incremental_intelligence_enabled() is False
        monkeypatch.setenv("ARGUS_FF_INCREMENTAL_INTELLIGENCE", "1")
        _clear_flag_cache()
        assert incremental_intelligence_enabled() is True
    finally:
        _clear_flag_cache()


def test_llm_refiner_agent_attaches_spec_and_incremental_intelligence(monkeypatch):
    """The local-mode refiner is a production ReActAgent site too."""
    import llm_client
    import reporting.llm_refiner as refiner
    from agent import react_agent
    from tool_core import registry as registry_module

    captured: dict[str, object] = {}

    class FakeLLM:
        def is_available(self):
            return True

    class FakeRegistry:
        pass

    class FakeAgent:
        def __init__(self, *args, **kwargs):
            captured["agent"] = self

        def plan_next_phase(self, **kwargs):
            return {"next_capabilities": [], "stop": True}

    monkeypatch.setattr(llm_client, "LLMClient", FakeLLM)
    monkeypatch.setattr(registry_module, "ToolRegistry", FakeRegistry)
    monkeypatch.setattr(react_agent, "ReActAgent", FakeAgent)

    spec_sentinel = object()
    intelligence_sentinel = object()
    monkeypatch.setattr("spec.service.get_spec_service", lambda: spec_sentinel)
    monkeypatch.setattr(
        "incremental_intelligence.service.get_incremental_service",
        lambda: intelligence_sentinel,
    )
    monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "1")
    monkeypatch.setenv("ARGUS_FF_INCREMENTAL_INTELLIGENCE", "1")
    _clear_flag_cache()
    try:
        result = refiner.llm_replan_from_findings(
            engagement_id="ENG-demo-1",
            phase="scan",
            target="https://example.com",
            findings=[{"id": "f1"}],
        )
        assert result["stop"] is True
        agent = captured["agent"]
        assert agent.spec_service is spec_sentinel
        assert agent.incremental_intelligence is intelligence_sentinel
    finally:
        _clear_flag_cache()


def test_spec_and_incremental_intelligence_switches_are_independent(monkeypatch):
    """Turning one off must not silently disable the other."""
    from types import SimpleNamespace

    from spec.service import attach_spec

    spec_sentinel = object()
    intelligence_sentinel = object()
    monkeypatch.setattr("spec.service.get_spec_service", lambda: spec_sentinel)
    monkeypatch.setattr(
        "incremental_intelligence.service.get_incremental_service",
        lambda: intelligence_sentinel,
    )
    monkeypatch.delenv("ARGUS_AUTONOMOUS", raising=False)
    monkeypatch.delenv("ARGUS_FF_INCREMENTAL_INTELLIGENCE", raising=False)
    monkeypatch.delenv("ARGUS_FF_SPEC_SELF_LEARNING", raising=False)

    def attach(spec_on: bool, incremental_on: bool) -> SimpleNamespace:
        monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "1" if spec_on else "0")
        monkeypatch.setenv("ARGUS_FF_INCREMENTAL_INTELLIGENCE", "1" if incremental_on else "0")
        _clear_flag_cache()
        agent = SimpleNamespace()
        attach_spec(agent)
        return agent

    try:
        both = attach(True, True)
        assert both.spec_service is spec_sentinel
        assert both.incremental_intelligence is intelligence_sentinel

        only_spec = attach(True, False)
        assert only_spec.spec_service is spec_sentinel
        assert getattr(only_spec, "incremental_intelligence", None) is None

        only_incremental = attach(False, True)
        assert getattr(only_incremental, "spec_service", None) is None
        assert only_incremental.incremental_intelligence is intelligence_sentinel

        neither = attach(False, False)
        assert getattr(neither, "spec_service", None) is None
        assert getattr(neither, "incremental_intelligence", None) is None
    finally:
        _clear_flag_cache()
