"""ReAct/MCP integration tests for AEE (Stage 5)."""

from __future__ import annotations

import json

import pytest

from aee.agent_tools import TOOL_NAMES, build_aee_tools
from aee.manager import set_aee_manager
from aee.mcp_api import dispatch_aee_tool
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from mcp_server import MCPServer
from tests.aee_support import AGENT, ENGAGEMENT, TASK, build_bundle


@pytest.fixture
def wired(tmp_path):
    bundle = build_bundle(tmp_path)
    set_aee_manager(bundle.manager)
    registry = ToolRegistry()
    for name, (func, metadata) in build_aee_tools().items():
        registry.register(name, func, metadata)
    yield bundle, registry
    set_aee_manager(None)


def request_environment(registry: ToolRegistry, **overrides):
    arguments = {
        "engagement_id": ENGAGEMENT,
        "task_id": TASK,
        "agent_id": AGENT,
        "objective": "assess the authorized target",
        "authorized_targets": ["example.com"],
        "capabilities": ["static_analysis"],
    }
    arguments.update(overrides)
    result = registry.call("aee_request_environment", **arguments)
    assert result.success, result.error
    return json.loads(result.output)


def test_agent_can_request_execute_and_finalize(wired):
    bundle, registry = wired
    session = request_environment(registry)
    assert session["profile"] == "static-analysis"

    execution = registry.call(
        "aee_execute_script",
        engagement_id=ENGAGEMENT,
        task_id=TASK,
        agent_id=AGENT,
        session_id=session["session_id"],
        filename="probe.py",
        content="print(40 + 2)",
        purpose="verify reasoning from output",
    )
    assert execution.success, execution.error
    payload = json.loads(execution.output)
    assert payload["status"] == "succeeded"
    assert payload["stdout"].strip() == "42"
    assert payload["persisted"] is True
    assert payload["script_version"] == 1

    manifest = registry.call(
        "aee_collect_artifacts",
        engagement_id=ENGAGEMENT,
        session_id=session["session_id"],
    )
    assert manifest.success
    manifest_payload = json.loads(manifest.output)
    assert manifest_payload["script_versions"] == [1]
    assert manifest_payload["persistence_status"] == "persisted"

    finalized = registry.call(
        "aee_finalize_task",
        engagement_id=ENGAGEMENT,
        session_id=session["session_id"],
    )
    assert finalized.success, finalized.error
    final_payload = json.loads(finalized.output)
    assert final_payload["ok"] is True
    assert final_payload["task_state"] == "completed"


def test_second_execution_observes_new_results(wired):
    _bundle, registry = wired
    session = request_environment(registry)
    first = registry.call(
        "aee_execute_script",
        engagement_id=ENGAGEMENT,
        task_id=TASK,
        session_id=session["session_id"],
        filename="probe.py",
        content="print('first')",
    )
    second = registry.call(
        "aee_execute_script",
        engagement_id=ENGAGEMENT,
        task_id=TASK,
        session_id=session["session_id"],
        filename="probe.py",
        content="print('second')",
    )
    assert first.success and second.success
    assert json.loads(second.output)["stdout"].strip() == "second"
    assert json.loads(second.output)["script_version"] == 2


def test_agent_cannot_use_another_engagements_session(wired):
    _bundle, registry = wired
    session = request_environment(registry)

    result = registry.call(
        "aee_execute_script",
        engagement_id="eng-other",
        task_id=TASK,
        session_id=session["session_id"],
        filename="probe.py",
        content="print('cross engagement')",
    )

    assert result.success is False
    assert "another engagement" in result.error


def test_execution_without_a_session_is_rejected(wired):
    _bundle, registry = wired
    result = registry.call(
        "aee_execute_script",
        engagement_id=ENGAGEMENT,
        task_id=TASK,
        session_id="aee-does-not-exist",
        filename="probe.py",
        content="print('no session')",
    )
    assert result.success is False
    assert "no AEE session" in result.error


def test_aee_selects_the_profile_agent_does_not(wired):
    _bundle, registry = wired
    http_session = request_environment(registry, capabilities=["http"])
    web_session = request_environment(
        registry, task_id="task-web", capabilities=["web_assessment"]
    )

    assert http_session["profile"] == "http-testing"
    assert web_session["profile"] == "web-assessment"
    assert "filesystem_isolation" in http_session["capabilities"]["unavailable"]


def test_mcp_dispatch_returns_structured_result(wired):
    _bundle, registry = wired
    session = request_environment(registry)

    result = dispatch_aee_tool(
        "aee_inspect_session",
        {"engagement_id": ENGAGEMENT, "session_id": session["session_id"]},
    )

    assert result["isError"] is False
    assert result["meta"]["success"] is True
    assert result["meta"]["data"]["state"] == "ready"
    assert "capabilities" in result["meta"]["data"]


def test_mcp_call_tool_routes_aee_names(wired):
    _bundle, registry = wired
    session = request_environment(registry)
    server = MCPServer.__new__(MCPServer)
    server._tools = {}

    result = server.call_tool(
        "aee_inspect_session",
        {"session_id": session["session_id"]},
        engagement_id=ENGAGEMENT,
    )

    assert result["isError"] is False
    assert result["meta"]["data"]["task_id"] == TASK


def test_react_agent_registers_structured_tools():
    agent = ReActAgent.__new__(ReActAgent)
    agent.registry = ToolRegistry()

    ReActAgent.register_aee_tools(agent)

    for name in TOOL_NAMES:
        assert agent.registry.get_tool(name) is not None
    # Registration is idempotent: a second call does not duplicate or fail.
    ReActAgent.register_aee_tools(agent)
    assert len(agent.registry.list_tools()) == len(TOOL_NAMES)


class _CountingBackend:
    """Counts dispatches so 'refused before execution' can be proven."""

    def __init__(self, inner):
        self.inner = inner
        self.calls = 0

    def execute(self, *args, **kwargs):
        self.calls += 1
        return self.inner.execute(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.inner, name)


@pytest.fixture
def method_restricted(wired, monkeypatch):
    """The public AEE tools wired to an engagement that restricts methods."""
    bundle, registry = wired
    counting = _CountingBackend(bundle.backend)
    bundle.manager.backend = counting

    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: {
            "schema_version": 1,
            "targets": {"authorized_domains": ["example.com"]},
            "prohibited_methods": ["denial_of_service"],
        },
    )
    from runtime.engagement_policy import clear_auth_registries, clear_policy_cache

    clear_policy_cache()
    clear_auth_registries()
    yield bundle, registry, counting
    clear_policy_cache()
    clear_auth_registries()


def test_public_execute_script_cannot_claim_a_tool_identity(method_restricted):
    """A model-written script must not be able to name itself an approved tool.

    Every input the model controls is tried: the purpose, the script body, the
    environment and an extra tool argument. None of them may become the trusted
    identity the method policy reads, so each attempt is refused before the
    backend starts.
    """
    _bundle, registry, counting = method_restricted
    session = request_environment(registry)

    attempts = [
        {"purpose": "nuclei"},
        {
            "filename": "content.py",
            "content": "import os\nprint(os.environ.get('ARGUS_TOOL'))\n",
        },
        {
            "filename": "env.py",
            "content": "print('ok')\n",
            "environment": {"ARGUS_TOOL": "nuclei"},
        },
    ]
    for attempt in attempts:
        arguments = {
            "engagement_id": ENGAGEMENT,
            "task_id": TASK,
            "agent_id": AGENT,
            "session_id": session["session_id"],
            "filename": attempt.pop("filename", "probe.py"),
            "content": attempt.pop("content", "print('ok')\n"),
            "purpose": "verify reasoning from output",
            "environment": {"LANG": "C"},
        }
        arguments.update(attempt)
        result = registry.call("aee_execute_script", **arguments)
        assert not result.success, f"unexpected success for {attempt!r}"
        assert (
            "trusted tool identity" in result.error or "environment" in result.error
        ), result.error
    assert counting.calls == 0


def test_public_execute_script_has_no_identity_argument(method_restricted):
    """The tool schema is the first line of defence: there is no such field."""
    _bundle, registry, counting = method_restricted
    session = request_environment(registry)
    result = registry.call(
        "aee_execute_script",
        engagement_id=ENGAGEMENT,
        task_id=TASK,
        agent_id=AGENT,
        session_id=session["session_id"],
        filename="claim.py",
        content="print('ok')\n",
        purpose="probe",
        tool_identity="nuclei",
    )
    assert not result.success
    # Rejected as an unknown parameter, before any dispatch: the schema has no
    # field that could carry a trusted identity.
    assert "unknown parameter 'tool_identity'" in result.error, result.error
    assert counting.calls == 0


def test_public_execute_script_still_runs_under_a_permissive_policy(wired):
    """No identity is needed while the engagement does not restrict methods."""
    bundle, registry = wired
    session = request_environment(registry)
    result = registry.call(
        "aee_execute_script",
        engagement_id=ENGAGEMENT,
        task_id=TASK,
        agent_id=AGENT,
        session_id=session["session_id"],
        filename="probe.py",
        content="print(6 * 7)\n",
        purpose="verify arithmetic",
    )
    assert result.success, result.error
