"""Tests for tools.mcp_bridge — Category: class"""

import logging

import pytest

from tool_definitions import _PIPELINE_STEP_TOOLS
from tools.mcp_bridge import MCPToolBridge
from tools.tool_runner import ToolRunner


class TestMCPToolBridge:
    """Tests for the MCPToolBridge class."""

    def test_instantiation(self):
        """Class requires constructor args."""
        with pytest.raises(TypeError):
            MCPToolBridge()

    def test_str_repr(self):
        """String representation not available (requires constructor args)."""
        with pytest.raises(TypeError):
            MCPToolBridge()


class TestMCPToolBridgeAuthorization:
    """The bridge must not run a tool it cannot authorize.

    A resumed run reaches tools through the bridge, so a resolver that cannot
    answer (no scope configured, unreadable authority) has to stop the call
    instead of passing it through unvalidated.
    """

    def test_call_is_refused_without_a_resolvable_scope(self, monkeypatch):
        from tools.mcp_bridge import MCPToolBridge
        from tools.tool_runner import ToolRunner

        monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
        monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
        monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)

        bridge = MCPToolBridge(ToolRunner(), engagement_id="ENG-unscoped")

        result = bridge.call_via_mcp("nuclei", {"target": "https://api.test"})

        assert result.get("isError") is True
        assert "Scope" in str(result.get("content"))


class TestMCPToolBridgeRegistration:
    """What the bridge actually exposes over MCP.

    Regression: hand-written registry entries used to replace the generated
    ones wholesale and lose the `binary` their YAML declares, so every
    `python3`-launcher tool was skipped as "binary not found on PATH".
    """

    @pytest.fixture(scope="class")
    def bridge(self):
        return MCPToolBridge(ToolRunner(), engagement_id="test-bridge")

    @pytest.mark.parametrize(
        "name",
        [
            "browser_security_operator",
            "verification_agent",
            "executive_report_generator",
            "finding_correlation_engine",
        ],
    )
    def test_registers_launcher_backed_tools(self, bridge, name):
        from mcp_server import get_mcp_server

        tool = get_mcp_server().get_tool(name)
        assert tool is not None, f"{name} was skipped by the bridge"
        assert tool.command == "python3"

    def test_pipeline_steps_are_exposed_but_never_dispatchable(self, bridge):
        """Registered so the planner can see them; disabled so it cannot run them.

        They used to be absent from the MCP registry entirely, which showed up
        as drift (`missing_from_mcp`) and as "Unknown tool" when a plan named
        one. Being absent also meant the TypeScript planner could not tell
        "this is an in-process step" from "this tool exists but I have not heard
        of it". Listing them with an explicit verdict fixes both.
        """
        from mcp_server import get_mcp_server

        server = get_mcp_server()
        advertised = {t["name"]: t for t in server.get_tools()}
        for name in sorted(_PIPELINE_STEP_TOOLS):
            entry = advertised.get(name)
            assert entry is not None, f"{name} should be advertised"
            assert entry["disabled"] is True, name
            assert entry["pipeline_step"] is True, name
            assert "pipeline step" in entry["disabled_reason"], name

            # ...and calling one gives the reason, not "Unknown tool".
            result = server.call_tool(name, {})
            assert result["isError"] is True, name
            assert "Unknown tool" not in result["content"][0]["text"], name

    def test_missing_binaries_are_reported_but_pipeline_steps_are_not(
        self, monkeypatch, caplog
    ):
        """A pathless registry entry is only a "missing binary" if it names one.

        Pipeline steps cannot be installed, so reporting them next to genuinely
        absent third-party binaries sends the operator chasing impossible fixes.
        """
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_args, **_kwargs: False
        )

        with caplog.at_level(logging.WARNING, logger="tools.mcp_bridge"):
            MCPToolBridge(ToolRunner(), engagement_id="test-bridge-classify")

        warnings = " ".join(
            r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING
        )
        assert "sqlmap" in warnings  # declared for scan, genuinely not installed
        for name in _PIPELINE_STEP_TOOLS:
            assert name not in warnings, (
                f"{name} is a pipeline step, not a missing binary"
            )


class TestMCPToolBridgeCredentialState:
    """Bridge registration agrees with the worker's credential verdict."""

    def test_a_credential_gated_tool_stays_registered_as_disabled(
        self, monkeypatch
    ):
        from mcp_server import ToolDefinition
        from tools import mcp_bridge

        monkeypatch.delenv("ARGUS_TEST_UNSET_KEY", raising=False)
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )
        tool_def = ToolDefinition(
            name="credential-probe",
            command="credential-probe",
            required_env=("ARGUS_TEST_UNSET_KEY",),
        )

        class _FakeMCP:
            def __init__(self) -> None:
                self.tools: dict[str, ToolDefinition] = {}

            def register_tool(self, tool: ToolDefinition) -> None:
                self.tools[tool.name] = tool

        fake = _FakeMCP()
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: fake)
        monkeypatch.setattr(
            mcp_bridge, "build_mcp_tool_definitions", lambda: [tool_def]
        )

        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-credential")

        registered = fake.tools["credential-probe"]
        assert registered.disabled is True
        assert "ARGUS_TEST_UNSET_KEY" in registered.disabled_reason
