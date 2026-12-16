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


def test_flag_defaults_off_without_explicit_enable(monkeypatch):
    """SPEC's default-off code setting is intentional and must not drift on."""
    from spec.service import spec_enabled

    monkeypatch.delenv("ARGUS_FF_SPEC_SELF_LEARNING", raising=False)
    monkeypatch.delenv("ARGUS_AUTONOMOUS", raising=False)
    _clear_flag_cache()
    try:
        assert spec_enabled() is False
        monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "1")
        _clear_flag_cache()
        assert spec_enabled() is True
        monkeypatch.setenv("ARGUS_FF_SPEC_SELF_LEARNING", "0")
        _clear_flag_cache()
        assert spec_enabled() is False
    finally:
        _clear_flag_cache()
