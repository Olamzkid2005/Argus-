"""WS9: one Blitz path and one user-facing assessment engine.

- The canonical Blitz path is ``blitz_phase`` -> ``agent.blitz.supervisor``.
  The old single-agent planner bridge in ``react_agent`` is retired behind an
  explicit opt-in and must not run in normal ReAct planning.
- ``assessment_orchestrator`` is command-only: neither the ReAct tool registry
  nor the tool-selection prompts may offer it as a second assessment engine.
"""

from __future__ import annotations

import json
import os

import pytest

from agent.agent_action import AgentAction
from agent.agent_result import AgentResult
from agent.agent_prompts import (
    BUGBOUNTY_TOOL_SELECTION_SYSTEM_PROMPT,
    REPO_TOOL_SELECTION_SYSTEM_PROMPT,
    TOOL_SELECTION_SYSTEM_PROMPT,
)
from agent.react_agent import ReActAgent, _legacy_react_blitz_enabled
from agent.tool_registry import ToolRegistry
from models.recon_context import ReconContext
from tool_definitions import TOOLS, is_agent_internal_tool, is_command_only_tool


class _Service:
    last_input_tokens = 5
    last_output_tokens = 3
    last_cost_usd = 0.0

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def is_available(self):
        return True

    def chat_json(self, system_prompt, user_prompt, **kwargs):
        self.calls.append((system_prompt, user_prompt, kwargs))
        reply = self.replies.pop(0) if self.replies else {"_fallback": True}
        return json.loads(reply) if isinstance(reply, str) else reply


def _registry(*names):
    registry = ToolRegistry()
    for name in names:
        registry.register(
            name,
            lambda **_kw: AgentResult(tool=name, success=True, output="ok"),
            {
                "name": name,
                "description": f"{name} tool",
                "parameters": [{"name": "target", "required": False}],
            },
        )
    return registry


def test_assessment_orchestrator_is_command_only_and_not_offered_to_the_agent():
    assert TOOLS["assessment_orchestrator"].command_only is True
    assert is_command_only_tool("assessment_orchestrator") is True
    assert is_command_only_tool("httpx") is False
    # Classification remains truthful about how it runs, but command-only tools
    # are filtered out of the LLM tool surface at the registration boundary.
    assert is_agent_internal_tool("assessment_orchestrator") is True

    for prompt in (
        TOOL_SELECTION_SYSTEM_PROMPT,
        REPO_TOOL_SELECTION_SYSTEM_PROMPT,
        BUGBOUNTY_TOOL_SELECTION_SYSTEM_PROMPT,
    ):
        assert "assessment_orchestrator" not in prompt


class _RecordingRunner:
    def run(self, tool, args, timeout=180, cache_mode=None, env_overlay=None):
        self.calls.append((tool, list(args)))
        return AgentResult(tool=tool, success=True, output="ok")

    def __init__(self):
        self.calls = []


@pytest.fixture
def _stub_path(tmp_path, monkeypatch):
    stub = tmp_path / "arjun"
    stub.write_text("#!/bin/sh\nexit 0\n")
    stub.chmod(0o755)
    ReActAgent._phase_tools_loaded = False
    ReActAgent.PHASE_TOOLS = {}
    ReActAgent.PHASE_AGENTS = {}
    ReActAgent._ensure_phase_tools()
    with monkeypatch.context() as patch:
        patch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
        patch.setattr(ReActAgent, "_phase_tools_loaded", False)
        patch.setattr(ReActAgent, "PHASE_TOOLS", {})
        patch.setattr(ReActAgent, "PHASE_AGENTS", {})
        yield


@pytest.mark.parametrize("phase", ["scan", "analyze"])
def test_react_registry_never_exposes_command_only_assessment_engine(
    phase, _stub_path
):
    agent = ReActAgent.create_for_phase(phase, tool_runner=_RecordingRunner())

    assert agent.registry.get_tool("assessment_orchestrator") is None
    assert agent.registry.get_tool("finding_correlation_engine") is not None


def test_legacy_single_agent_blitz_bridge_is_off_by_default(monkeypatch):
    monkeypatch.delenv("ARGUS_LEGACY_REACT_BLITZ_PLANNER", raising=False)
    assert _legacy_react_blitz_enabled() is False
    monkeypatch.setenv("ARGUS_LEGACY_REACT_BLITZ_PLANNER", "1")
    assert _legacy_react_blitz_enabled() is True


def test_orchestrator_has_no_duplicate_blitz_route():
    """The only Blitz executor is MCP ``blitz_phase`` -> PhaseSupervisor.

    The old orchestrator-internal ``_run_blitz_specialists`` pass and its
    ``blitz_mode`` job payload switch are removed, so a recon/scan job cannot
    start a second Blitz lifecycle even if it carries ``blitz``/``mode=blitz``.
    """
    import inspect

    import orchestrator_pkg.orchestrator as orchestrator_module
    from agent.blitz.service import run_blitz_phase

    source = inspect.getsource(orchestrator_module)
    assert not hasattr(orchestrator_module.Orchestrator, "_run_blitz_specialists")
    assert "_run_blitz_specialists" not in source
    assert "blitz_mode" not in source
    assert "PhaseSupervisor" not in source
    assert 'job.get("blitz")' not in source
    assert callable(run_blitz_phase)


def test_normal_react_planning_does_not_call_the_legacy_blitz_bridge(monkeypatch):
    monkeypatch.delenv("ARGUS_LEGACY_REACT_BLITZ_PLANNER", raising=False)
    agent = ReActAgent(_registry("sqlmap"), phase="scan")
    service = _Service(
        [
            {
                "tool": "sqlmap",
                "arguments": {"target": "https://example.com/login"},
                "reasoning": "normal single-agent selection",
            }
        ]
    )

    def _forbidden(*args, **kwargs):
        raise AssertionError("legacy Blitz planner bridge must not run by default")

    monkeypatch.setattr(agent, "_blitz_plan_decision", _forbidden)
    recon = ReconContext(
        target_url="https://example.com",
        live_endpoints=["https://example.com/login"],
    )
    action = agent._call_llm_for_action(
        "scan: https://example.com", "", set(), recon, llm_service=service
    )

    assert isinstance(action, AgentAction)
    assert action.tool == "sqlmap"
    assert agent._blitz_plan is None
    assert len(service.calls) == 1
