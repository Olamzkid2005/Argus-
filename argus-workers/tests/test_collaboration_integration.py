"""Blitz and free-conversation integration tests for collaborative agents."""

from __future__ import annotations

import json

import pytest

from agent.blitz.models import BlitzLimits
from agent.blitz.supervisor import PhaseSupervisor
from agent.collaboration.authority import DelegationAuthority
from agent.collaboration.store import CollaborationStore
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from models.recon_context import ReconContext


class _FakeLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        self.calls.append((system_prompt, user_prompt))
        if not self.responses:
            return {"_fallback": True, "_reason": "script exhausted"}
        return self.responses.pop(0)


class _FakeScope:
    def validate_safe_target(self, value: str) -> None:
        if "target.test" not in value:
            raise ValueError("out of scope")


class _FakeState:
    def __init__(self):
        self.records = []

    def record_tool_execution(self, record):
        self.records.append(record)


class _ToolResult:
    def __init__(self, name: str):
        self.tool_name = name
        self.success = True
        self.findings = []
        self.stdout = "ok"
        self.stderr = ""
        self.status = "success"
        self.error_message = ""
        self.execution_id = f"exec-{name}"


def _tool_result(name, findings=None):
    result = _ToolResult(name)
    result.findings = findings or []
    return result


# ── E. Blitz integration ────────────────────────────────────────────────


def test_blitz_recursive_delegation_shared_discovery_and_communication(tmp_path):
    plan = {
        "phase": "recon",
        "delegate": True,
        "reasoning": "investigate api",
        "agents": [
            {
                "id": "a1",
                "role": "Specialist",
                "objective": "Investigate API surface",
                "instructions": "probe the API",
                "tools": ["httpx"],
            }
        ],
    }
    attacker_delegates = {
        "reasoning": "need dedicated recon",
        "action": {
            "tool": "delegate_agent",
            "arguments": {
                "objective": "Reconnaissance of API perimeter",
                "role": "Recon Agent",
                "reason": "need endpoint inventory",
                "wait": "true",
            },
        },
        "complete": False,
    }
    recon_delegates = {
        "reasoning": "need api discovery",
        "action": {
            "tool": "delegate_agent",
            "arguments": {
                "objective": "API Discovery details",
                "role": "API Discovery Agent",
                "reason": "need endpoint details",
                "wait": "true",
            },
        },
        "complete": False,
    }
    api_publishes = {
        "reasoning": "share endpoint",
        "action": {
            "tool": "publish_discovery",
            "arguments": {
                "discovery_type": "endpoint",
                "summary": "/api/v1/orders",
                "confidence": 0.9,
                "evidence_refs": "exec-api",
            },
        },
        "complete": False,
    }
    api_done = {
        "reasoning": "finished",
        "action": None,
        "complete": True,
        "summary": "api discovery complete",
    }
    recon_reads = {
        "reasoning": "check shared knowledge",
        "action": {
            "tool": "query_discoveries",
            "arguments": {"query": "orders"},
        },
        "complete": False,
    }
    recon_done = {
        "reasoning": "recon complete",
        "action": None,
        "complete": True,
        "summary": "recon complete",
    }
    attacker_reads = {
        "reasoning": "verify shared knowledge",
        "action": {
            "tool": "query_discoveries",
            "arguments": {"query": "orders"},
        },
        "complete": False,
    }
    attacker_done = {
        "reasoning": "resume complete",
        "action": None,
        "complete": True,
        "summary": "specialist resumed and completed",
    }
    review = {"phase": "recon", "delegate": False, "reasoning": "done", "agents": []}

    llm = _FakeLLM(
        [
            plan,
            attacker_delegates,
            recon_delegates,
            api_publishes,
            api_done,
            recon_reads,
            recon_done,
            attacker_reads,
            attacker_done,
            review,
        ]
    )
    executed = []
    authority = DelegationAuthority(
        store=CollaborationStore(tmp_path / "blitz_collab.db")
    )

    def execute(name, arguments, timeout):
        executed.append(name)
        return _tool_result(name)

    supervisor = PhaseSupervisor(
        engagement_id="ENG-BLITZ-COLLAB",
        phase="recon",
        target="https://app.target.test",
        llm_service=llm,
        tool_executor=execute,
        tool_catalogue=(
            {
                "name": "httpx",
                "description": "http probe",
                "parameters": [
                    {"name": "target", "type": "string", "required": True}
                ],
            },
        ),
        scope_validator=_FakeScope(),
        engagement_state=_FakeState(),
        limits=BlitzLimits(
            max_concurrent_agents=1,
            tool_budget_per_agent=4,
            max_waves_per_phase=1,
        ),
        collaboration_authority=authority,
    )
    result = supervisor.run()

    assert result.activated is True
    assert result.reports
    assert result.reports[0].status == "completed"
    hierarchy = supervisor._collaboration_root.hierarchy()
    specialist = hierarchy["children"][0]
    recon = specialist["children"][0]
    api = recon["children"][0]
    assert [specialist["depth"], recon["depth"], api["depth"]] == [1, 2, 3]
    assert api["role"] == "API Discovery Agent"
    # Discovery shared by the depth-3 agent is visible to the root supervisor.
    rows = authority.query_discoveries(
        supervisor._collaboration_root.agent_id, query="orders"
    )
    assert rows and rows[0]["summary"] == "/api/v1/orders"
    assert rows[0]["evidence_refs"] == ["exec-api"]
    # The discovery is not merely queryable: the actual review planner prompt
    # built after the wave must contain it, proving the context was refreshed.
    review_prompts = [
        user
        for system, user in llm.calls
        if "One execution wave has finished" in str(system)
    ]
    assert review_prompts, "review_wave was not called"
    assert any("/api/v1/orders" in prompt for prompt in review_prompts)
    # Child completion messages flow up the hierarchy.
    recon_messages = authority.read_messages(specialist["id"])
    assert any(m["message_type"] == "COMPLETION" for m in recon_messages)
    # The supervisor's existing adaptive execution still finishes the wave.
    assert result.waves


# ── F. Free conversation integration ────────────────────────────────────


class _QueueLLMClient:
    """LLMClient test double driving the real ReActAgent loop."""

    model = "scripted"

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def is_available(self) -> bool:
        return True

    def chat_sync(self, messages, **kwargs):
        from llm_client import LLMResponse

        self.calls.append(messages)
        if self.responses:
            payload = self.responses.pop(0)
        else:
            payload = {"tool": "__done__"}
        return LLMResponse(
            text=json.dumps(payload),
            input_tokens=10,
            output_tokens=5,
            cost_usd=0.0,
        )


def test_free_conversation_recursive_delegation_and_shared_discovery(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "conversation.db"))
    monkeypatch.delenv("ARGUS_DELEGATION_MAX_DEPTH", raising=False)
    monkeypatch.delenv("ARGUS_DELEGATION_MAX_DIRECT_CHILDREN", raising=False)
    monkeypatch.setenv("ARGUS_DELEGATION_CONFIG", str(tmp_path / "none.yaml"))

    responses = [
        # parent (Authority Coordinator in free conversation)
        {
            "tool": "delegate_agent",
            "arguments": {
                "objective": "Specialized attack on auth boundary",
                "role": "Specialized Attacker",
                "reason": "auth expertise needed",
                "wait": "true",
            },
            "reasoning": "delegate to attacker",
        },
        # attacker -> recon
        {
            "tool": "delegate_agent",
            "arguments": {
                "objective": "Recon conversation perimeter",
                "role": "Recon Agent",
                "reason": "need recon context",
                "wait": "true",
            },
            "reasoning": "delegate to recon",
        },
        # recon -> api discovery
        {
            "tool": "delegate_agent",
            "arguments": {
                "objective": "API discovery in conversation",
                "role": "API Discovery Agent",
                "reason": "need api details",
                "wait": "true",
            },
            "reasoning": "delegate to api",
        },
        # api discovery publishes a discovery
        {
            "tool": "publish_discovery",
            "arguments": {
                "discovery_type": "endpoint",
                "summary": "Conversation discovered /api/v2/orders",
                "confidence": 0.8,
                "evidence_refs": "conv-exec-1",
            },
            "reasoning": "share endpoint",
        },
        {"tool": "__done__"},
        # recon reads shared discovery
        {
            "tool": "query_discoveries",
            "arguments": {"query": "orders"},
            "reasoning": "read discovery",
        },
        {"tool": "__done__"},
        # attacker reads shared discovery and resumes
        {
            "tool": "query_discoveries",
            "arguments": {"query": "orders"},
            "reasoning": "read discovery",
        },
        {"tool": "__done__"},
        # parent reads shared discovery
        {
            "tool": "query_discoveries",
            "arguments": {"query": "orders"},
            "reasoning": "read discovery",
        },
        {"tool": "__done__"},
    ]
    client = _QueueLLMClient(responses)
    agent = ReActAgent(
        ToolRegistry(),
        llm_client=client,
        engagement_id="ENG-CONVERSATION-COLLAB",
        phase="recon",
        max_iterations=4,
    )
    # The ReActAgent registered collaboration tools on construction.
    for name in (
        "delegate_agent",
        "delegate_agents_parallel",
        "wait_for_agent",
        "send_agent_message",
        "read_agent_messages",
        "publish_discovery",
        "query_discoveries",
        "challenge_discovery",
        "submit_verification_result",
        "collaboration_hierarchy",
    ):
        assert agent.registry.get_tool(name) is not None

    recon_context = ReconContext(target_url="http://app.target.test/")
    agent.run(
        task="free conversation objective: assess auth boundary",
        recon_context=recon_context,
    )

    handle = agent._collaboration_handle
    assert handle is not None
    hierarchy = handle.hierarchy()
    root = hierarchy
    attacker = root["children"][0]
    recon = attacker["children"][0]
    api = recon["children"][0]
    assert [attacker["depth"], recon["depth"], api["depth"]] == [1, 2, 3]
    assert attacker["role"] == "Specialized Attacker"
    assert api["role"] == "API Discovery Agent"
    # Discovery shared by depth-3 agent retrievable by the main conversation agent.
    rows = handle.query_discoveries(query="orders")
    assert rows and rows[0]["summary"] == "Conversation discovered /api/v2/orders"
    assert rows[0]["evidence_refs"] == ["conv-exec-1"]
    assert rows[0]["provenance"]["origin_agent_id"] == api["id"]
    # The tool wrapper must return the real AgentResult, not None, and the
    # parent ReAct history must contain the actual discovery output it received.
    from agent.agent_result import AgentResult

    query_tool = agent.registry.get_tool("query_discoveries")
    direct = query_tool(query="orders")
    assert isinstance(direct, AgentResult)
    assert direct.success is True
    assert "Conversation discovered /api/v2/orders" in str(direct.output)
    history_text = "\n".join(
        str(entry.get("content", ""))
        for entry in agent.history
        if isinstance(entry, dict)
    )
    # The parent's own history carries the real delegate_agent payload (the
    # produced child id), proving the ReAct loop received the wrapper result.
    assert "delegate_agent: found" in history_text
    assert attacker["id"] in history_text
    # Completion notifications reached parents.
    assert any(
        m["message_type"] == "COMPLETION" for m in handle.authority.read_messages(attacker["id"])
    )
    # In free conversation too, depth 3 cannot delegate further.
    from agent.collaboration.authority import DelegationDenied

    with pytest.raises(DelegationDenied):
        handle.authority.delegate(
            api["id"],
            objective="depth four attempt",
            reason="must be refused",
        )


def test_mcp_call_tool_exposes_collaboration_authority(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "mcp.db"))
    from mcp_server import MCPServer

    server = MCPServer()
    # MCP has no agent executor: execution-requiring delegation must fail
    # honestly instead of reporting "created" as a successful delegation.
    result = server.call_tool(
        "delegate_agent",
        {"objective": "MCP delegated recon", "role": "Recon Agent", "reason": "mcp test"},
        engagement_id="ENG-MCP-COLLAB",
    )
    assert result["isError"] is True
    assert "no agent executor" in result["content"][0]["text"].lower()
    hierarchy = server.call_tool(
        "collaboration_hierarchy", {}, engagement_id="ENG-MCP-COLLAB"
    )
    assert hierarchy["isError"] is False
    tree = json.loads(hierarchy["content"][0]["text"])["hierarchy"]
    assert tree["children"] == []

    # Non-execution collaboration tools still work through the same boundary.
    published = server.call_tool(
        "publish_discovery",
        {
            "discovery_type": "endpoint",
            "summary": "/mcp/status",
            "evidence_refs": "ev-mcp-1",
        },
        engagement_id="ENG-MCP-COLLAB",
    )
    assert published["isError"] is False
    queried = server.call_tool(
        "query_discoveries", {"query": "mcp"}, engagement_id="ENG-MCP-COLLAB"
    )
    assert queried["isError"] is False
    discoveries = json.loads(queried["content"][0]["text"])["discoveries"]
    assert discoveries[0]["summary"] == "/mcp/status"
