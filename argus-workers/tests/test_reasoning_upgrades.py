"""Focused tests for the ReAct reasoning upgrades.

Covers: cross-engagement tool memory, evidence-aware deterministic fallback,
two-pass candidate selection, expectation-driven result review, cheap
self-critique before risky tools, repeat-outcome stagnation flag, in-loop
hypothesis generation, and the Blitz planner bridge (plan_wave -> execute ->
review_wave).
"""

from __future__ import annotations

import json

import pytest

from agent.agent_action import AgentAction
from agent.agent_result import AgentResult
from agent.react_agent import ReActAgent
from agent.tool_outcome_memory import ToolOutcomeMemory, reset_tool_outcome_memory
from agent.tool_registry import ToolRegistry
from models.recon_context import ReconContext


@pytest.fixture(autouse=True)
def _isolated_memory(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "ARGUS_TOOL_OUTCOME_MEMORY_PATH", str(tmp_path / "tool_outcomes.json")
    )
    reset_tool_outcome_memory()
    yield
    reset_tool_outcome_memory()


def _registry(*names, risk=None):
    registry = ToolRegistry()
    for name in names:
        metadata = {
            "name": name,
            "description": f"{name} tool",
            "parameters": [{"name": "target", "required": False}],
        }
        if risk and name in risk:
            metadata["risk_level"] = risk[name]
        registry.register(
            name,
            lambda **_kw: AgentResult(tool=name, success=True, output="ok"),
            metadata,
        )
    return registry


class _Service:
    """Minimal LLMService stand-in returning scripted payloads."""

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
        if not self.replies:
            return {"_fallback": True, "_reason": "no scripted reply"}
        reply = self.replies.pop(0)
        if isinstance(reply, str):
            return json.loads(reply)
        return reply


class _ChatClient:
    """LLMClient stand-in for calls made through LLMService(llm_client=...)."""

    model = "test-model"
    provider = "test"

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def is_available(self):
        return True

    def chat_sync(self, messages, **kwargs):
        self.calls.append(messages)
        if not self.replies:
            return json.dumps({"verdict": "inconclusive", "reason": "none"})
        reply = self.replies.pop(0)
        return reply if isinstance(reply, str) else json.dumps(reply)


def test_tool_outcome_memory_reorders_by_signal_and_noise(tmp_path):
    memory = ToolOutcomeMemory(tmp_path / "outcomes.json")
    memory.record(["Django"], "noisy", "CLEAN", noise=True)
    memory.record(["Django"], "noisy", "CLEAN", noise=True)
    memory.record(["Django"], "good", "HIT", findings_count=1)
    assert memory.rank_tools(
        ["Django"], ["noisy", "unknown", "good"]
    ) == ["good", "unknown", "noisy"]
    guidance = memory.guidance(["Django"])
    assert "noise=2" in guidance
    assert "[signal]" in guidance and "[noisy]" in guidance


def test_deterministic_plan_prefers_next_experiment_and_skips_gated_tool(
    monkeypatch,
):
    registry = _registry("wpscan", "httpx", "sqlmap")
    monkeypatch.setattr(ReActAgent, "PHASE_TOOLS", {"scan": ["wpscan", "httpx"]})
    monkeypatch.setattr(ReActAgent, "_phase_tools_loaded", True)
    agent = ReActAgent(registry, phase="scan")
    agent._recon_context = ReconContext(
        target_url="https://example.com", tech_stack=["Django"]
    )

    action = agent._deterministic_plan(
        "scan: https://example.com", set(), hypotheses=[]
    )
    # wpscan requires WordPress; the recon tech stack does not fit it.
    assert action.tool == "httpx"

    hypothesis = {
        "id": "hyp-1",
        "description": "SQL injection on /search",
        "confidence": 0.9,
        "status": "UNVERIFIED",
        "suggested_tools": ["sqlmap"],
        "verification_steps": [{"tool": "sqlmap"}],
        "finding_ids": ["f-1"],
    }
    action = agent._deterministic_plan(
        "scan: https://example.com", set(), hypotheses=[hypothesis]
    )
    assert action.tool == "sqlmap"
    assert action.hypothesis_tested == "SQL injection on /search"


def test_two_pass_proposes_candidates_then_selects():
    registry = _registry("httpx", "sqlmap")
    service = _Service(
        [
            {
                "question": "Is /login injectable?",
                "candidates": [
                    {"tool": "sqlmap", "question": "SQLi", "cost": "medium"},
                    {"tool": "httpx", "question": "fingerprint", "cost": "low"},
                ],
            },
            {
                "tool": "sqlmap",
                "arguments": {"target": "https://example.com/login"},
                "reasoning": "sqlmap is decisive for SQLi",
                "hypothesis_tested": "login is injectable",
                "expected_result": "SQL error or injectable parameter",
            },
        ]
    )
    agent = ReActAgent(registry)
    action = agent._call_llm_for_action(
        "scan: https://example.com", "", set(), None, llm_service=service
    )

    assert action is not None
    assert action.tool == "sqlmap"
    assert action.hypothesis_tested == "login is injectable"
    assert action.expected_result.startswith("SQL error")
    assert len(service.calls) == 2
    assert "propose 2-3 candidate tools" in service.calls[0][1]
    assert "=== CANDIDATE OPTIONS ===" in service.calls[1][1]
    assert "Is /login injectable?" in service.calls[1][1]


def test_self_critique_swaps_risky_tool_to_cheaper_alternative():
    registry = _registry("sqlmap", "httpx", risk={"sqlmap": "high"})
    service = _Service(
        [
            {
                "tool": "sqlmap",
                "arguments": {"target": "https://example.com/login"},
                "reasoning": "test SQLi",
            },
            {
                "proceed": False,
                "reason": "httpx fingerprint is cheaper first",
                "alternative_tool": "httpx",
                "alternative_arguments": {"target": "https://example.com/login"},
            },
        ]
    )
    agent = ReActAgent(registry)
    action = agent._call_llm_for_action(
        "scan: https://example.com", "", set(), None, llm_service=service
    )

    assert action is not None
    assert action.tool == "httpx"
    assert "self-critique" in action.reasoning
    assert agent._last_self_critique is not None
    assert agent._last_self_critique["alternative_tool"] == "httpx"
    assert len(service.calls) == 2


def test_result_review_skips_without_expectation_and_runs_with_one():
    registry = _registry("sqlmap")
    client = _ChatClient(
        [{"verdict": "match", "reason": "injectable parameter confirmed", "confidence_delta": 0.2}]
    )
    agent = ReActAgent(registry, llm_client=client)
    result = AgentResult(
        tool="sqlmap",
        success=True,
        output="parameter id injectable",
        findings=[{"id": "f-2", "type": "SQLI", "endpoint": "https://x/login"}],
    )

    legacy = AgentAction("sqlmap", {"target": "https://x"}, "r", source="llm")
    assert agent._review_result_against_expectation(legacy, result, []) is None
    assert client.calls == []

    action = AgentAction(
        "sqlmap",
        {"target": "https://x"},
        "r",
        source="llm",
        hypothesis_tested="SQL injection on /login",
        expected_result="injectable parameter",
    )
    review = agent._review_result_against_expectation(action, result, [])
    assert review is not None
    assert review["verdict"] == "match"
    assert len(client.calls) == 1


def test_review_verdict_drives_hypothesis_update(monkeypatch):
    from database.repositories.hypothesis_repository import HypothesisRepository
    from runtime.engagement_state import EngagementState

    monkeypatch.setattr(
        HypothesisRepository, "update", lambda self, hyp_id, updates: None
    )
    state = EngagementState("eng-review")
    state.add_hypothesis(
        {
            "id": "hyp-sqli",
            "description": "SQL injection on /login",
            "confidence": 0.8,
            "status": "UNVERIFIED",
            "suggested_tools": ["sqlmap"],
            "finding_ids": ["f-1"],
            "supporting_finding_ids": [],
            "refuting_finding_ids": [],
        }
    )
    agent = ReActAgent(ToolRegistry(), engagement_state=state)
    result = AgentResult(
        tool="sqlmap", success=True, output="Clean negative: not injectable"
    )
    action = AgentAction(
        "sqlmap",
        {"target": "https://x/login"},
        "verify SQLi",
        source="llm",
        hypothesis_tested="SQL injection on /login",
        expected_result="injectable parameter",
    )
    review = {
        "verdict": "contradict",
        "reason": "tool reported clean negative",
        "confidence_delta": 0.2,
        "tool": "sqlmap",
    }

    agent._update_hypotheses_from_result(
        "sqlmap", result, review=review, action=action
    )

    updated = state.hypotheses[0]
    assert updated["confidence"] == pytest.approx(0.6)
    assert updated["last_review"]["verdict"] == "contradict"
    assert updated["experiments"][-1]["verdict"] == "contradict"
    assert updated["experiments"][-1]["outcome"] == "CLEAN"


def test_repeat_outcome_triggers_replan_flag():
    agent = ReActAgent(_registry("httpx"))
    action = AgentAction("httpx", {"target": "https://example.com"})
    result = AgentResult(
        tool="httpx", success=True, output="Clean negative: nothing found"
    )

    agent._record_outcome_and_stagnation(action, result, "same observation")
    assert agent._replan_required is False

    agent._record_outcome_and_stagnation(action, result, "same observation")
    assert agent._replan_required is True
    assert "Do NOT repeat" in agent._replan_context_text()


def test_in_loop_hypothesis_generation_supplies_next_experiment():
    registry = _registry("sqlmap", "verification_agent")
    agent = ReActAgent(registry)
    result = AgentResult(
        tool="nuclei",
        success=True,
        output="sql error on /search",
        findings=[
            {
                "id": "f-10",
                "type": "SQL_INJECTION",
                "severity": "HIGH",
                "endpoint": "https://example.com/search",
            }
        ],
    )

    created = agent._generate_hypotheses_from_new_findings(
        AgentAction("nuclei", {"target": "https://example.com"}, "r"), result
    )

    assert 1 <= len(created) <= 3
    assert created[0]["suggested_tools"]
    assert "sqlmap" in created[0]["suggested_tools"] or "verification_agent" in created[0]["suggested_tools"]
    next_experiment = agent._next_experiment_for(created[0])
    assert next_experiment
    active = agent._resolve_hypotheses(None)
    assert active and active[0]["next_experiment"]


def test_blitz_plan_runs_executes_and_reviews_wave(monkeypatch):
    monkeypatch.setenv("ARGUS_LEGACY_REACT_BLITZ_PLANNER", "1")
    registry = _registry("sqlmap")
    plan = {
        "phase": "scan",
        "delegate": True,
        "reasoning": "delegate the SQLi question",
        "agents": [
            {
                "id": "sqli-1",
                "role": "SQLi specialist",
                "objective": "Settle SQLi on /login",
                "instructions": "Use sqlmap on /login",
                "tools": ["sqlmap"],
                "priority": 1,
            }
        ],
    }
    client = _ChatClient(
        [
            plan,
            {
                "tool": "sqlmap",
                "arguments": {"target": "https://example.com/login"},
                "reasoning": "test SQLi",
                "hypothesis_tested": "SQLi on /login",
                "expected_result": "injectable parameter",
            },
            {"phase": "scan", "delegate": False, "reasoning": "question settled", "agents": []},
        ]
    )
    agent = ReActAgent(registry, llm_client=client, phase="scan")
    from llm_service import LLMService

    recon = ReconContext(
        target_url="https://example.com", live_endpoints=["https://example.com/login"]
    )
    action = agent._call_llm_for_action(
        "scan: https://example.com",
        "",
        set(),
        recon,
        llm_service=LLMService(llm_client=client),
    )

    assert action is not None
    assert action.tool == "sqlmap"
    assert agent._blitz_active_spec is not None
    assert agent._blitz_active_spec.id == "sqli-1"
    assert "Settle SQLi on /login" in json.dumps(client.calls[1])

    agent.action_policy.record(action.tool, action.arguments)
    result = AgentResult(
        tool="sqlmap", success=True, output="injectable", findings=[{"id": "f-1"}]
    )
    agent._advance_blitz_plan(action, result)

    assert agent._blitz_wave == 1
    assert "Wave review complete" in agent._blitz_plan_summary
    assert len(agent._blitz_reports) == 1
    assert agent._blitz_reports[0].agent_id == "sqli-1"
