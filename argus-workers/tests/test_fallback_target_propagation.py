"""D3 regression: the deterministic fallback must receive the parsed target.

At baseline the fallback built ``{"target": task}``, so a run whose LLM was
unavailable, refused or timed out sent every scanner the literal string
``"scan: https://host"``. These tests pin the canonical parse, the planner
hand-off, and the fact that the corrected target still goes through the same
authorization gate as an LLM-selected one.
"""

from __future__ import annotations

from unittest.mock import Mock

import pytest

from agent.react_agent import ReActAgent, parse_task_target
from models.recon_context import ReconContext


class FakeRegistry:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def list_tools(self):
        return [{"name": "nuclei", "parameters": [{"name": "target", "required": True}]}]

    def get_tool(self, name):
        return object()

    def call(self, name, **kwargs):
        from agent.agent_result import AgentResult

        self.calls.append((name, kwargs))
        return AgentResult(tool=name, success=True, output="", findings=[])


def _agent(engagement_id: str = "eng-d3") -> ReActAgent:
    agent = ReActAgent.create_for_phase(
        "scan", tool_runner=object(), engagement_id=engagement_id
    )
    agent.registry = FakeRegistry()
    agent.llm_client = None
    return agent


def _recon() -> ReconContext:
    return ReconContext(target_url="https://example.com")


@pytest.mark.parametrize(
    ("task", "expected"),
    [
        ("scan: https://example.com", ("scan", "https://example.com")),
        ("scan: example.com", ("scan", "example.com")),
        ("scan: 10.0.0.5", ("scan", "10.0.0.5")),
        ("scan: https://example.com:8443/app", ("scan", "https://example.com:8443/app")),
        ("recon: http://lab.local:8080/login", ("recon", "http://lab.local:8080/login")),
        # No known phase prefix: the whole string is the target, including its
        # colon — a host:port must never be split as if it were a phase.
        ("https://example.com:8443/app", ("", "https://example.com:8443/app")),
        ("example.com:8443", ("", "example.com:8443")),
        ("scan", ("scan", "")),
        ("scan:", ("scan", "")),
        ("", ("", "")),
    ],
)
def test_parse_task_target_is_canonical(task, expected):
    assert parse_task_target(task) == expected


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com",
        "example.com",
        "10.0.0.5",
        "https://example.com:8443/app",
        "http://127.0.0.1:18080/login",
        "http://[::1]:8080/",
    ],
)
def test_fallback_action_carries_the_canonical_target(target):
    agent = _agent()
    action = agent._deterministic_plan(f"scan: {target}", set())
    assert action is not None
    assert action.arguments["target"] == target
    assert not action.arguments["target"].startswith("scan:")


def test_fallback_handles_a_target_without_a_phase_prefix():
    agent = _agent()
    action = agent._deterministic_plan("https://example.com:8443/app", set())
    assert action is not None
    assert action.arguments["target"] == "https://example.com:8443/app"


def test_fallback_refuses_a_task_that_names_no_target():
    agent = _agent()
    assert agent._deterministic_plan("scan", set()) is None
    assert agent._deterministic_plan("scan:", set()) is None


def test_plan_next_action_returns_the_canonical_target_without_an_llm():
    agent = _agent()
    action = agent.plan_next_action(
        "scan: https://example.com:8443/app", "ctx", tried_tools=set()
    )
    assert action is not None
    assert action.arguments["target"] == "https://example.com:8443/app"


@pytest.mark.parametrize(
    "llm",
    [
        pytest.param("invalid", id="invalid-response"),
        pytest.param("timeout", id="timeout"),
        pytest.param("unavailable", id="unavailable"),
    ],
)
def test_target_survives_llm_failure_modes(llm):
    agent = _agent()
    if llm == "unavailable":
        mock = Mock()
        mock.is_available.return_value = False
    else:
        mock = Mock()
        mock.is_available.return_value = True
        if llm == "invalid":
            mock.chat_sync.return_value = "this is not json"
        else:
            mock.chat_sync.side_effect = TimeoutError("llm request timed out")

    action = agent.plan_next_action(
        "scan: https://example.com/app",
        "ctx",
        tried_tools=set(),
        recon_context=_recon(),
        llm_client=mock,
    )
    assert action is not None
    assert action.arguments["target"] == "https://example.com/app"


def test_multiple_targets_do_not_leak_between_planning_calls():
    agent = _agent()
    first = agent.plan_next_action("scan: https://one.example", "ctx", tried_tools=set())
    second = agent.plan_next_action("scan: https://two.example:9443/x", "ctx", tried_tools=set())
    assert first.arguments["target"] == "https://one.example"
    assert second.arguments["target"] == "https://two.example:9443/x"


def test_run_passes_the_parsed_target_to_the_planner(monkeypatch):
    agent = _agent()
    seen: dict[str, object] = {}

    def spy(task, context, **kwargs):
        seen["task"] = task
        seen["target"] = kwargs.get("target")
        return None

    monkeypatch.setattr(agent, "plan_next_action", spy)
    agent.run(task="scan: https://example.com:8443/app")

    # The original task is preserved for the model/phase, the target is canonical.
    assert seen["task"] == "scan: https://example.com:8443/app"
    assert seen["target"] == "https://example.com:8443/app"


def test_corrected_target_uses_the_same_authorization_gate(monkeypatch):
    from orchestrator_pkg.engagement import EngagementService

    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    monkeypatch.setattr(
        EngagementService,
        "load_authorized_scope",
        staticmethod(lambda _id: {"domains": ["example.com"], "ipRanges": []}),
    )
    agent = _agent()
    planned = agent._deterministic_plan("scan: https://example.com/app", set())
    # The fallback may pick any phase tool; authorize the corrected target itself
    # with a registered tool so this asserts the target, not the tool choice.
    from agent.agent_action import AgentAction

    allowed = AgentAction("nuclei", {"target": planned.arguments["target"]})
    denied = AgentAction("nuclei", {"target": "https://attacker.example.net/"})

    assert planned.arguments["target"] == "https://example.com/app"
    assert agent._validate_arguments(allowed) is True
    assert agent._validate_arguments(denied) is False
