"""Regression tests for planner and ReAct-loop defects."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from agent.agent_action import AgentAction
from agent.agent_result import AgentResult
from agent.action_policy import action_signature
from agent.react_agent import ReActAgent
from agent.session_store import ToolExecution
from agent.tool_registry import ToolRegistry
from models.recon_context import ReconContext
from mcp_server import MCPServer, ToolDefinition


def _scan_registry():
    registry = ToolRegistry()
    calls = []

    def nuclei(target="", **kwargs):
        calls.append({"target": target, **kwargs})
        return AgentResult(tool="nuclei", success=True, output="ok")

    registry.register(
        "nuclei",
        nuclei,
        {
            "name": "nuclei",
            "description": "scanner",
            "parameters": [{"name": "target", "required": True}],
        },
    )
    registry.register(
        "nmap",
        lambda target="", **kwargs: AgentResult(tool="nmap", success=True, output="ok"),
        {
            "name": "nmap",
            "description": "port scanner",
            "parameters": [{"name": "target", "required": True}],
        },
    )
    return registry, calls


class _LLM:
    model = "test-model"

    def __init__(self, payload: str):
        self.payload = payload

    def is_available(self) -> bool:
        return True

    def chat_sync(self, messages, **kwargs):
        from llm_client import LLMResponse

        return LLMResponse(text=self.payload, input_tokens=10, output_tokens=5, cost_usd=0.0)


def _server_with_tools(*names: str) -> MCPServer:
    server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
    for name in names:
        server.register_tool(ToolDefinition(name=name, command=name))
    return server


# ── MCP planner ────────────────────────────────────────────────────────


def test_agentic_plan_preserves_llm_arguments_and_remainder_pipeline_arguments():
    server = _server_with_tools("nuclei", "nmap", "ffuf")
    session_id = server.session_store.create(
        target="https://example.com", phase="scan", engagement_id="ENG-plan-1"
    )
    session = server.session_store.get(session_id)
    mock_llm = MagicMock()
    mock_llm.is_available.return_value = True
    # First choice is engine-chosen; the repeat is rejected and ends engine
    # contribution, leaving the pipeline remainder deterministic.
    mock_llm.chat_sync.return_value = (
        '{"tool":"nuclei","arguments":{"target":"https://example.com","templates":"cves"},'
        '"reasoning":"engine reason"}'
    )
    repo = MagicMock()
    pipeline = [
        {"tool": "nuclei", "arguments": {"threads": 4}},
        {"tool": "nmap", "arguments": {"ports": "80,443"}},
        {"tool": "ffuf", "arguments": {"wordlist": "common.txt"}},
    ]
    with patch("mcp_server.LLMClient", return_value=mock_llm), patch(
        "mcp_server._agent_decision_repo", return_value=repo
    ):
        plan = server._agentic_plan(session, pipeline)

    assert plan is not None
    assert plan["tool_order"] == ["nuclei", "nmap", "ffuf"]
    assert plan["sources"] == ["llm", "deterministic", "deterministic"]
    assert plan["arguments"] == [
        {"target": "https://example.com", "templates": "cves"},
        {"ports": "80,443"},
        {"wordlist": "common.txt"},
    ]


def test_agentic_plan_uses_canonical_phase_in_planner_task(monkeypatch):
    server = _server_with_tools("nuclei")
    session_id = server.session_store.create(
        target="https://example.com", phase="vulnerability_scanning"
    )
    session = server.session_store.get(session_id)
    mock_llm = MagicMock()
    mock_llm.is_available.return_value = True
    seen = {}

    def fake_plan(self, task, context, **kwargs):
        seen["task"] = task
        return None

    monkeypatch.setattr(ReActAgent, "plan_next_action", fake_plan)
    with patch("mcp_server.LLMClient", return_value=mock_llm), patch(
        "mcp_server._agent_decision_repo", return_value=None
    ):
        plan = server._agentic_plan(session, [{"tool": "nuclei"}])

    assert plan is None
    assert seen["task"] == "scan: https://example.com"


def test_replan_uses_canonical_phase_in_planner_task(monkeypatch):
    server = _server_with_tools("nuclei")
    session_id = server.session_store.create(
        target="https://example.com", phase="vulnerability_scanning"
    )
    session = server.session_store.get(session_id)
    mock_llm = MagicMock()
    mock_llm.is_available.return_value = True
    action = AgentAction(tool="nuclei", arguments={}, reasoning="x")
    seen = {}

    def fake_plan(self, task, context, **kwargs):
        seen["task"] = task
        return action

    monkeypatch.setattr(ReActAgent, "plan_next_action", fake_plan)
    with patch("mcp_server.LLMClient", return_value=mock_llm), patch(
        "mcp_server._agent_decision_repo", return_value=None
    ):
        result = server._replan(session)

    assert result["tool_order"] == ["nuclei"]
    assert seen["task"] == "scan: https://example.com"


def test_replan_seeds_action_policy_so_a_new_argument_revisit_is_allowed(monkeypatch):
    server = _server_with_tools("nuclei")
    session_id = server.session_store.create(
        target="https://example.com", phase="scan", engagement_id="ENG-replan-revisit"
    )
    old_args = {"target": "https://example.com", "url": "/old"}
    server.session_store.record_action_signature(
        session_id, "nuclei", action_signature("nuclei", old_args)
    )
    server.session_store.add_execution(
        session_id,
        ToolExecution(
            tool="nuclei",
            arguments=old_args,
            reasoning="old",
            success=True,
            duration_ms=1,
            finding_count=0,
            summary="old run",
        ),
    )
    session = server.session_store.get(session_id)
    mock_llm = MagicMock()
    mock_llm.is_available.return_value = True
    mock_llm.chat_sync.return_value = (
        '{"tool":"nuclei","arguments":{"target":"https://example.com","url":"/new"},'
        '"reasoning":"new endpoint revisit"}'
    )

    real_create = ReActAgent.create_for_phase

    def create_with_registered_tool(**kwargs):
        agent = real_create(**kwargs)
        agent.registry.register(
            "nuclei",
            lambda **kw: AgentResult(tool="nuclei", success=True),
            {
                "name": "nuclei",
                "description": "scanner",
                "parameters": [{"name": "target", "required": True}],
            },
        )
        return agent

    monkeypatch.setattr(
        ReActAgent, "create_for_phase", staticmethod(create_with_registered_tool)
    )
    with patch("mcp_server.LLMClient", return_value=mock_llm), patch(
        "mcp_server._agent_decision_repo", return_value=None
    ):
        result = server._replan(session)

    assert result["tool_order"] == ["nuclei"]
    assert result["source"] == "llm"
    assert result["arguments"] == [
        {"target": "https://example.com", "url": "/new"}
    ]
    assert "new endpoint revisit" in result["reasoning"]


def test_replan_skips_denied_first_step_even_without_continuity(monkeypatch):
    server = _server_with_tools("nuclei", "nmap")
    session_id = server.session_store.create(
        target="https://example.com", phase="scan"
    )
    server.session_store.set_plan(session_id, ["nuclei"], sources=["deterministic"])
    first = server.handle_agent_next({"session_id": session_id})
    assert first["tool"] == "nuclei"

    monkeypatch.setattr(
        server,
        "_replan",
        lambda _session: {
            "tool_order": ["nuclei", "nmap"],
            "arguments": [{}, {}],
            "source": "deterministic",
        },
    )
    second = server.handle_agent_next(
        {"session_id": session_id, "trigger": "stuck"}
    )

    # The repeated nuclei action is denied by signature; the stale-copy bug
    # stopped after one loop iteration and returned done instead of issuing
    # the second replanned step.
    assert second.get("done") is not True
    assert second["tool"] == "nmap"


# ── ReAct loop ─────────────────────────────────────────────────────────


def test_malformed_llm_arguments_fall_back_and_validation_rejects_non_objects():
    registry, _calls = _scan_registry()
    agent = ReActAgent(
        registry,
        llm_client=_LLM(
            '{"tool":"nuclei","arguments":["not","an","object"],"reasoning":"bad"}'
        ),
    )
    action = agent.plan_next_action(
        "scan: https://example.com",
        "ctx",
        recon_context=ReconContext(target_url="https://example.com"),
    )
    assert action is not None
    assert action.tool == "nuclei"
    assert action.source != "llm"
    assert agent._validate_arguments(AgentAction("nuclei", ["bad"])) is False
    assert (
        agent._validate_arguments(
            AgentAction("nuclei", {"target": ["https://example.com"]})
        )
        is False
    )


def test_llm_done_is_deferred_until_required_coverage_is_complete():
    registry, _calls = _scan_registry()
    agent = ReActAgent(registry, llm_client=_LLM('{"tool":"__done__"}'))
    agent.set_required_coverage(["nuclei"])
    action = agent.plan_next_action(
        "scan: https://example.com",
        "ctx",
        recon_context=ReconContext(target_url="https://example.com"),
    )
    assert action is not None
    assert action.tool == "nuclei"
    assert action.source != "llm"
    assert agent.last_stop_decision is not None
    assert agent.last_stop_decision.stop is False
    assert "nuclei" in agent.last_stop_decision.missing


def test_governance_denial_deterministic_remainder_still_checks_scope(monkeypatch):
    registry, calls = _scan_registry()
    monkeypatch.setattr(ReActAgent, "PHASE_TOOLS", {"scan": ["nuclei"]})
    monkeypatch.setattr(ReActAgent, "_phase_tools_loaded", True)
    monkeypatch.setattr(
        "agent.react_agent._ff_enabled",
        lambda flag, default=False: True if flag == "GOVERNANCE_V2" else default,
    )
    monkeypatch.setattr(
        "agent.auth_checkpoint.load_auth_checkpoint", lambda _eid: None
    )
    from orchestrator_pkg.engagement import EngagementService

    monkeypatch.setattr(
        EngagementService,
        "load_authorized_scope",
        staticmethod(
            lambda _eid: {"domains": ["example.com"], "ipRanges": []}
        ),
    )

    class DenyGovernance:
        def check(self, _action):
            return False, "cost_guard"

        def start_active_timer(self):
            pass

        def stop_active_timer(self):
            pass

    agent = ReActAgent(
        registry,
        engagement_id="ENG-governance-scope",
        max_iterations=2,
        governance=DenyGovernance(),
    )
    results = agent.run("scan: https://evil.example")

    assert calls == []
    assert results and results[0].success is False
    assert "scope validation" in results[0].error


def test_auth_checkpoint_restore_checks_scope_before_login(monkeypatch):
    registry, _calls = _scan_registry()
    login_calls = []
    monkeypatch.setattr(
        "agent.auth_checkpoint.load_auth_checkpoint",
        lambda _eid: SimpleNamespace(email="user@example.com", password="pw"),
    )
    monkeypatch.setattr(
        "agent.tools.login_tool.run_login",
        lambda **kwargs: login_calls.append(kwargs),
    )
    from orchestrator_pkg.engagement import EngagementService

    monkeypatch.setattr(
        EngagementService,
        "load_authorized_scope",
        staticmethod(
            lambda _eid: {"domains": ["example.com"], "ipRanges": []}
        ),
    )
    agent = ReActAgent(
        registry, engagement_id="ENG-auth-scope", max_iterations=0
    )
    agent.run("scan: https://evil.example")

    assert login_calls == []
