"""Integration tests for the worker-side ``blitz_phase`` entry point."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agent.blitz import service


class FakeScope:
    def __init__(self):
        self.checked: list[str] = []

    def validate_safe_target(self, value: str):
        self.checked.append(value)


class FakeServer:
    """Mirrors the MCP server surface the service depends on."""

    def __init__(self):
        self.calls: list[dict] = []
        self._tools = {
            "httpx": SimpleNamespace(
                name="httpx",
                description="HTTP probe",
                phases=["scan"],
                parameters=[
                    SimpleNamespace(name="target", type="string", description="url", required=True)
                ],
            ),
            "nuclei": SimpleNamespace(
                name="nuclei",
                description="Template scanner",
                phases=["scan"],
                parameters=[
                    SimpleNamespace(name="target", type="string", description="url", required=True)
                ],
            ),
        }

    def call_tool(self, name, arguments, timeout=None, cache_mode=None, engagement_id=None, scope_validator=None):
        self.calls.append(
            {
                "name": name,
                "arguments": dict(arguments),
                "timeout": timeout,
                "engagement_id": engagement_id,
                "scope": scope_validator,
            }
        )
        return {
            "content": [{"type": "text", "text": "ok"}],
            "isError": False,
            "meta": {
                "tool": name,
                "success": True,
                "data": {"structured": [{"title": "Observed", "type": "INFO"}]},
            },
        }


class ScriptedLLM:
    def __init__(self, responses):
        self.responses = list(responses)

    def is_available(self):
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        if not self.responses:
            return {"_fallback": True, "_reason": "exhausted"}
        return self.responses.pop(0)


@pytest.fixture()
def patched(monkeypatch):
    scope = FakeScope()
    monkeypatch.setattr(service, "_scope_validator", lambda engagement_id: scope)
    return scope


@pytest.fixture(autouse=True)
def _isolate_blitz_checkpoints(monkeypatch):
    """Never read or write real engagement checkpoints from these tests.

    ``run_blitz_phase`` resolves the on-disk CheckpointManager; without this a
    test run would leave resume state behind and a later run of the same
    engagement/phase/target would replay reports instead of dispatching agents.
    """
    import checkpoint_manager

    class _InMemoryCheckpoints:
        def __init__(self, *args, **kwargs):
            self.store: dict[str, dict] = {}

        def save_checkpoint(self, engagement_id, key, payload):
            self.store[f"{engagement_id}:{key}"] = payload

        def load_checkpoint(self, engagement_id, key=None):
            return None

    monkeypatch.setattr(checkpoint_manager, "CheckpointManager", _InMemoryCheckpoints)


def _install_llm(monkeypatch, responses):
    llm = ScriptedLLM(responses)

    class FakeService:
        def __init__(self, llm_client=None, **kwargs):
            self._llm = llm

        def is_available(self):
            return True

        def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
            return self._llm.chat_json(system_prompt, user_prompt, max_tokens)

    import llm_client
    import llm_service

    monkeypatch.setattr(llm_client, "LLMClient", lambda *a, **k: object())
    monkeypatch.setattr(llm_service, "LLMService", FakeService)
    return llm


def _agent(agent_id="recon-agent"):
    return {
        "id": agent_id,
        "role": "Services Analyst",
        "objective": "Investigate exposed services",
        "instructions": "Probe the target and report evidence.",
        "context": ["target is a web app"],
        "deliverables": ["services"],
        "tools": ["httpx"],
        "depends_on": [],
        "priority": 1,
    }


def _decision(action=None, complete=False):
    return {"reasoning": "why", "action": action, "findings": [], "unresolved": [], "complete": complete}


def test_blitz_phase_requires_context(patched):
    result = service.run_blitz_phase(FakeServer(), {"phase": "recon"})
    assert result["degraded"] is True
    assert "required" in result["error"]


def test_blitz_phase_degrades_when_authorization_cannot_be_resolved(monkeypatch):
    def boom(engagement_id):
        raise RuntimeError("no scope record")

    monkeypatch.setattr(service, "_scope_validator", boom)
    result = service.run_blitz_phase(
        FakeServer(), {"engagement_id": "ENG-1", "phase": "scan", "target": "https://t.test"}
    )
    assert result["activated"] is False
    assert result["degraded"] is True
    assert "authorization" in result["degraded_reason"]


def test_blitz_phase_dispatches_agents_through_the_mcp_tool_boundary(monkeypatch, patched):
    _install_llm(
        monkeypatch,
        [
            {
                "phase": "scan",
                "delegate": True,
                "reasoning": "two independent questions",
                "agents": [_agent()],
            },
            _decision(action={"tool": "httpx", "arguments": {"target": "https://t.test"}}),
            _decision(complete=True),
            {"phase": "scan", "delegate": False, "reasoning": "settled", "agents": []},
        ],
    )
    server = FakeServer()
    result = service.run_blitz_phase(
        server,
        {
            "engagement_id": "ENG-1",
            "phase": "scan",
            "target": "https://t.test",
            "capabilities": ["vulnerability_scanning"],
        },
    )

    assert result["activated"] is True
    assert result["degraded"] is False
    assert len(result["reports"]) == 1
    assert len(server.calls) == 1
    call = server.calls[0]
    assert call["name"] == "httpx"
    assert call["engagement_id"] == "ENG-1"
    # The same scope validator the rest of the worker uses reached the call.
    assert call["scope"] is patched
    assert patched.checked, "the engine must authorize the agent target"
    assert result["reports"][0]["tool_executions"][0]["success"] is True


def test_blitz_phase_reports_llm_planning_failure_as_degraded(monkeypatch, patched):
    _install_llm(monkeypatch, [{"_fallback": True, "_reason": "provider down"}])
    result = service.run_blitz_phase(
        FakeServer(),
        {"engagement_id": "ENG-1", "phase": "scan", "target": "https://t.test"},
    )
    assert result["degraded"] is True
    assert result["activated"] is False
    assert "provider down" in result["degraded_reason"]


def test_blitz_cancel_signal_is_visible_then_cleared(patched):
    service.request_blitz_cancel("ENG-C")
    assert service.blitz_cancelled("ENG-C") is True
    service.clear_blitz_cancel("ENG-C")
    assert service.blitz_cancelled("ENG-C") is False


def test_mcp_result_adapter_marks_failures_and_extracts_findings():
    success = service._mcp_payload_to_result(
        "httpx",
        "https://t.test",
        {
            "content": [{"type": "text", "text": "body"}],
            "isError": False,
            "meta": {"success": True, "data": {"structured": [{"title": "x"}]}},
        },
    )
    assert success.success is True
    assert success.findings == [{"title": "x"}]

    failure = service._mcp_payload_to_result(
        "httpx",
        "https://t.test",
        {"content": [{"type": "text", "text": "denied"}], "isError": True, "meta": {}},
    )
    assert failure.success is False
    assert "denied" in failure.error_message


# ── tool allowlist fails closed ─────────────────────────────────────────


def test_tool_catalogue_distinguishes_missing_and_empty_allowlist():
    server = FakeServer()
    # Missing allowlist: phase-compatible tools are offered.
    missing = service._tool_catalogue(server, "scan", None)
    assert {tool["name"] for tool in missing} == {"httpx", "nuclei"}
    # Explicit empty allowlist: no tools at all, not "all phase tools".
    assert service._tool_catalogue(server, "scan", ()) == ()
    # Non-empty allowlist narrows to exactly the named tools.
    narrowed = service._tool_catalogue(server, "scan", ("httpx",))
    assert [tool["name"] for tool in narrowed] == ["httpx"]


def _allowlist_plan(tools):
    return {
        "phase": "scan",
        "delegate": True,
        "reasoning": "probe",
        "agents": [
            {
                "id": "allow-agent",
                "role": "Prober",
                "objective": "probe",
                "instructions": "probe only permitted tools",
                "context": [],
                "deliverables": [],
                "tools": tools,
                "depends_on": [],
                "priority": 1,
            }
        ],
    }


def test_explicit_empty_allowlist_cannot_be_bypassed(monkeypatch, patched):
    _install_llm(
        monkeypatch,
        [
            _allowlist_plan(["httpx"]),
            _decision(complete=True),
            {"phase": "scan", "delegate": False, "reasoning": "done", "agents": []},
        ],
    )
    server = FakeServer()
    result = service.run_blitz_phase(
        server,
        {
            "engagement_id": "ENG-ALLOW",
            "phase": "scan",
            "target": "https://t.test",
            "allowed_tools": [],
        },
    )
    # The empty allowlist is authoritative: an agent naming a tool outside it is
    # rejected during plan validation, so nothing is dispatched.
    assert result["activated"] is False
    assert result["degraded"] is True
    assert server.calls == []


def test_missing_allowlist_falls_back_to_phase_tools(monkeypatch, patched):
    _install_llm(
        monkeypatch,
        [
            _allowlist_plan(["httpx"]),
            _decision(action={"tool": "httpx", "arguments": {"target": "https://t.test"}}),
            _decision(complete=True),
            {"phase": "scan", "delegate": False, "reasoning": "done", "agents": []},
        ],
    )
    server = FakeServer()
    result = service.run_blitz_phase(
        server,
        {"engagement_id": "ENG-NOALLOW", "phase": "scan", "target": "https://t.test"},
    )
    assert result["activated"] is True
    assert len(server.calls) == 1
    assert server.calls[0]["name"] == "httpx"


def test_valid_allowlist_blocks_a_tool_outside_it(monkeypatch, patched):
    # The agent is assigned httpx but asks for nuclei: the runner must refuse.
    _install_llm(
        monkeypatch,
        [
            _allowlist_plan(["httpx"]),
            _decision(action={"tool": "nuclei", "arguments": {"target": "https://t.test"}}),
            _decision(complete=True),
            {"phase": "scan", "delegate": False, "reasoning": "done", "agents": []},
        ],
    )
    server = FakeServer()
    result = service.run_blitz_phase(
        server,
        {
            "engagement_id": "ENG-NARROW",
            "phase": "scan",
            "target": "https://t.test",
            "allowed_tools": ["httpx"],
        },
    )
    assert all(call["name"] != "nuclei" for call in server.calls)
    assert result["reports"][0]["errors"]


class _PolicyScope:
    """Allows both the supervisor's and MCPServer.call_tool's target checks."""

    def validate_target(self, _target: str) -> None:
        return None

    def validate_safe_target(self, _target: str) -> None:
        return None


def _dispatch_real_server(monkeypatch):
    """A real MCPServer whose tool handler only records that it ran."""
    import sys

    import mcp_server as ms
    from tools.bounded_process import BoundedProcessResult

    calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        calls.append(list(cmd))
        return BoundedProcessResult(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("tools.bounded_process.run_bounded", fake_run)
    server = ms.MCPServer(tools_dir="/tmp/argus_no_such_tools_dir")
    server.register_tool(
        ms.ToolDefinition(
            name="httpx",
            command=sys.executable,
            args=["-c", "print('blitz-handler-ran')"],
            phases=["scan"],
            parameters=[{"name": "target", "type": "string"}],
        )
    )
    return server, calls


def test_blitz_tool_dispatch_cannot_bypass_the_policy_gate(monkeypatch, patched):
    """Blitz calls ``server.call_tool`` directly; the policy must still refuse."""
    from runtime.engagement_policy import POLICY_SCHEMA_VERSION, clear_policy_cache

    monkeypatch.setattr(service, "_scope_validator", lambda _engagement_id: _PolicyScope())
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: {
            "schema_version": POLICY_SCHEMA_VERSION,
            "targets": {"authorized_domains": ["t.test"]},
            "prohibited_methods": ["reconnaissance"],
        },
    )
    clear_policy_cache()
    _install_llm(
        monkeypatch,
        [
            {
                "phase": "scan",
                "delegate": True,
                "reasoning": "one question",
                "agents": [_agent()],
            },
            _decision(action={"tool": "httpx", "arguments": {"target": "https://t.test"}}),
            _decision(complete=True),
            {"phase": "scan", "delegate": False, "reasoning": "settled", "agents": []},
        ],
    )
    server, handler_calls = _dispatch_real_server(monkeypatch)
    try:
        result = service.run_blitz_phase(
            server,
            {
                "engagement_id": "11111111-1111-1111-1111-111111111111",
                "phase": "scan",
                "target": "https://t.test",
                "cache_mode": "no_cache",
            },
        )
    finally:
        clear_policy_cache()

    assert handler_calls == []
    execution = result["reports"][0]["tool_executions"][0]
    assert execution["success"] is False
    assert "Engagement policy refused" in execution["error"]


def test_blitz_tool_dispatch_still_runs_when_policy_permits(monkeypatch, patched):
    from runtime.engagement_policy import clear_policy_cache

    monkeypatch.setattr(service, "_scope_validator", lambda _engagement_id: _PolicyScope())
    # deny_all (nothing recorded) is the legacy default and must not refuse.
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document", lambda _engagement_id: None
    )
    monkeypatch.setattr(
        "runtime.engagement_policy._load_recorded_scope", lambda _engagement_id: None
    )
    clear_policy_cache()
    _install_llm(
        monkeypatch,
        [
            {
                "phase": "scan",
                "delegate": True,
                "reasoning": "one question",
                "agents": [_agent()],
            },
            _decision(action={"tool": "httpx", "arguments": {"target": "https://t.test"}}),
            _decision(complete=True),
            {"phase": "scan", "delegate": False, "reasoning": "settled", "agents": []},
        ],
    )
    server, handler_calls = _dispatch_real_server(monkeypatch)
    try:
        result = service.run_blitz_phase(
            server,
            {
                "engagement_id": "11111111-1111-1111-1111-111111111111",
                "phase": "scan",
                "target": "https://t.test",
                "cache_mode": "no_cache",
            },
        )
    finally:
        clear_policy_cache()

    assert len(handler_calls) == 1
    assert result["reports"][0]["tool_executions"][0]["success"] is True


def test_blitz_adopts_the_configured_worker_llm(monkeypatch, patched):
    adopted = []
    import config.llm_env as llm_env

    monkeypatch.setattr(
        llm_env, "set_worker_llm_config", lambda block: adopted.append(block)
    )
    _install_llm(
        monkeypatch,
        [{"phase": "scan", "delegate": False, "reasoning": "none", "agents": []}],
    )
    service.run_blitz_phase(
        FakeServer(),
        {
            "engagement_id": "ENG-LLM",
            "phase": "scan",
            "target": "https://t.test",
            "llm": {"provider_id": "anthropic", "model": "claude-x", "api_key": "k"},
        },
    )
    assert adopted and adopted[0]["model"] == "claude-x"
