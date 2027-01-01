"""Phase 6: the policy gate on the real MCP execution entry points.

These tests deliberately call ``MCPServer.call_tool`` rather than a lower-level
policy function. Blitz reaches tools through that method directly, and the
verification agent reaches it through ``orchestrator.mcp_run``; a decision that
is only correct inside the evaluator is not enforcement.
"""

from __future__ import annotations

import sys

import pytest

from runtime.engagement_policy import (
    POLICY_SCHEMA_VERSION,
    clear_auth_registries,
    clear_policy_cache,
)

ENGAGEMENT = "11111111-1111-1111-1111-111111111111"


def _document(**overrides) -> dict:
    doc = {
        "schema_version": POLICY_SCHEMA_VERSION,
        "targets": {"authorized_domains": ["app.example.com"]},
    }
    doc.update(overrides)
    return doc


class _AllowScope:
    """A scope authority that authorizes the test target.

    Scope validation is covered by its own tests; here it must not be the thing
    that refuses the call, so a policy refusal is unambiguous.
    """

    def validate_target(self, _target: str) -> None:
        return None

    def validate_safe_target(self, _target: str) -> None:
        return None


class _EngagementScope(_AllowScope):
    """A validator that carries the engagement it was resolved for."""

    engagement_id = ENGAGEMENT


def _server():
    from mcp_server import MCPServer, ToolDefinition

    server = MCPServer(tools_dir="/tmp/argus_no_such_tools_dir")
    server.register_tool(
        ToolDefinition(
            name="httpx",
            command=sys.executable,
            args=["-c", "print('handler-ran')"],
            phases=["recon", "scan"],
            parameters=[{"name": "target", "type": "string"}],
        )
    )
    return server


def _record_handler(monkeypatch) -> list[list[str]]:
    """Replace the bounded runner with a recorder: an empty list means no handler."""
    from tools.bounded_process import BoundedProcessResult

    calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        calls.append(list(cmd))
        return BoundedProcessResult(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("tools.bounded_process.run_bounded", fake_run)
    return calls


@pytest.fixture(autouse=True)
def _isolate_policy_state(monkeypatch):
    import mcp_server

    # MCPServer's constructor probes DNS; tests must not depend on it.
    monkeypatch.setattr(mcp_server.socket, "getaddrinfo", lambda *_a, **_kw: [])
    clear_policy_cache()
    clear_auth_registries()
    yield
    clear_policy_cache()
    clear_auth_registries()


class TestCallToolRefusesBeforeTheHandler:
    def test_prohibited_method_is_refused(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(prohibited_methods=["reconnaissance"]),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "Engagement policy refused" in result["content"][0]["text"]
        assert calls == []

    def test_a_scope_validator_supplies_the_engagement_when_the_caller_omits_it(
        self, monkeypatch
    ):
        """A validator but no engagement_id must not become a policy-free call."""
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(prohibited_methods=["reconnaissance"]),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=None,
            scope_validator=_EngagementScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "Engagement policy refused" in result["content"][0]["text"]
        assert calls == []

    def test_permitted_method_allowlist_refuses_an_unlisted_tool(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(permitted_methods=["vulnerability_scanning"]),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "Engagement policy refused" in result["content"][0]["text"]
        assert calls == []

    def test_an_expired_policy_is_refused(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(
                expires_at="2020-01-01T00:00:00+00:00"
            ),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "expired" in result["content"][0]["text"].lower()
        assert calls == []

    def test_a_closed_testing_window_is_refused(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(
                windows=[
                    {
                        "start": "2020-01-01T00:00:00+00:00",
                        "end": "2020-01-02T00:00:00+00:00",
                    }
                ]
            ),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "window" in result["content"][0]["text"].lower()
        assert calls == []

    def test_a_missing_required_authentication_session_is_refused(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(
                authentication={
                    "required": True,
                    "context": "engagement-session",
                }
            ),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "authenticat" in result["content"][0]["text"].lower()
        assert calls == []

    def test_an_invalid_policy_is_refused(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(schema_version=99),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "cannot be understood" in result["content"][0]["text"].lower()
        assert calls == []

    def test_an_unreadable_policy_is_refused(self, monkeypatch):
        def unavailable(_engagement_id):
            raise RuntimeError("database is down")

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document", unavailable
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "could not be read" in result["content"][0]["text"].lower()
        assert calls == []


class TestCallToolRequiresAuthorizationContext:
    """F-01/F-02: no engagement id and no validator means no dispatch.

    The gate is one refusal in ``MCPServer.call_tool`` shared by every dispatch
    category. These negative tests call the method directly, without the
    test-suite allow-all wrapper, and prove the handler never runs.
    """

    def test_subprocess_tool_is_refused_without_context(self, monkeypatch):
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        text = result["content"][0]["text"]
        assert "Authorization required" in text
        assert "engagement_id or a scope validator" in text
        assert calls == []

    def test_every_aee_tool_is_refused_without_context(self, monkeypatch):
        from aee import mcp_api

        dispatched: list[str] = []
        monkeypatch.setattr(
            mcp_api,
            "dispatch_aee_tool",
            lambda name, params=None: dispatched.append(name) or {},
        )

        for name in sorted(mcp_api.AEE_TOOL_NAMES):
            result = _server().call_tool(name, {})
            assert result["isError"] is True, name
            assert "Authorization required" in result["content"][0]["text"], name
        assert dispatched == []

    def test_every_collaboration_tool_is_refused_without_context(self, monkeypatch):
        from agent.collaboration import tools as collaboration_tools

        dispatched: list[str] = []
        monkeypatch.setattr(
            collaboration_tools,
            "dispatch_collaboration_tool",
            lambda handle, name, payload: dispatched.append(name) or {},
        )

        for name in sorted(collaboration_tools.COLLABORATION_TOOL_NAMES):
            result = _server().call_tool(name, {})
            assert result["isError"] is True, name
            assert "Authorization required" in result["content"][0]["text"], name
        assert dispatched == []

    def test_empty_engagement_id_is_refused(self, monkeypatch):
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id="   ",
            cache_mode="no_cache",
        )

        assert result["isError"] is True
        assert "Authorization required" in result["content"][0]["text"]
        assert calls == []


class TestCallToolStillExecutesWhenPermitted:
    def test_a_valid_policy_permits_the_tool(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(),
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is False
        assert len(calls) == 1

    def test_deny_all_keeps_legacy_execution_working(self, monkeypatch):
        """Nothing recorded is the legacy default, not a policy refusal."""
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document", lambda _engagement_id: None
        )
        monkeypatch.setattr(
            "runtime.engagement_policy._load_recorded_scope", lambda _engagement_id: None
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is False
        assert len(calls) == 1

    def test_a_legacy_recorded_scope_keeps_execution_working(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document", lambda _engagement_id: None
        )
        monkeypatch.setattr(
            "runtime.engagement_policy._load_recorded_scope",
            lambda _engagement_id: {
                "domains": ["app.example.com"],
                "ipRanges": [],
            },
        )
        calls = _record_handler(monkeypatch)

        result = _server().call_tool(
            "httpx",
            {"target": "https://app.example.com"},
            engagement_id=ENGAGEMENT,
            scope_validator=_AllowScope(),
            cache_mode="no_cache",
        )

        assert result["isError"] is False
        assert len(calls) == 1


class TestVerificationAgentPathThroughMCPRun:
    """``orchestrator.mcp_run`` is the verification agent's execution path."""

    @staticmethod
    def _orchestrator(monkeypatch, server):
        # The fallback path installs a ScopeValidator from the engagement's
        # authorized scope. Pin both so the policy gate is the only refusal.
        from orchestrator_pkg.engagement import EngagementService
        from orchestrator_pkg.orchestrator import Orchestrator

        monkeypatch.setattr(
            EngagementService,
            "load_authorized_scope",
            classmethod(
                lambda _cls, _engagement_id: {
                    "domains": ["app.example.com"],
                    "ipRanges": [],
                }
            ),
        )
        monkeypatch.setattr(
            "tools.scope_validator.ScopeValidator", lambda *_a, **_k: _AllowScope()
        )

        orchestrator = object.__new__(Orchestrator)
        orchestrator.engagement_id = ENGAGEMENT
        orchestrator.mcp = server
        orchestrator.mcp_bridge = None
        return orchestrator

    def test_mcp_run_refuses_a_prohibited_method(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(prohibited_methods=["reconnaissance"]),
        )
        calls = _record_handler(monkeypatch)
        orchestrator = self._orchestrator(monkeypatch, _server())

        result = orchestrator.mcp_run(
            "httpx", {"target": "https://app.example.com"}, cache_mode="no_cache"
        )

        assert result["isError"] is True
        assert "Engagement policy refused" in result["content"][0]["text"]
        assert calls == []

    def test_mcp_run_executes_under_a_valid_policy(self, monkeypatch):
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(),
        )
        calls = _record_handler(monkeypatch)
        orchestrator = self._orchestrator(monkeypatch, _server())

        result = orchestrator.mcp_run(
            "httpx", {"target": "https://app.example.com"}, cache_mode="no_cache"
        )

        assert result["isError"] is False
        assert len(calls) == 1
