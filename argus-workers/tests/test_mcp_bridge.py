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
        # This test is about authorization, not this host's scanner inventory.
        monkeypatch.setattr("tools.tool_utils.is_tool_available", lambda *_a, **_k: True)
        monkeypatch.setattr("tools.tool_utils.resolve_tool_binary", lambda name: f"/bin/{name}")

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
            optional_env=("ARGUS_TEST_MISSING_OPTIONAL_XYZ",),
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
        # Optional values never gate availability, even on the fallback path.
        assert "ARGUS_TEST_MISSING_OPTIONAL_XYZ" not in registered.disabled_reason

    def test_a_yaml_registered_tool_with_missing_required_env_stays_disabled(
        self, monkeypatch
    ):
        """Ordinary registry tools use the real builder, not a mocked list.

        The fallback test above proves the `declared is None` branch. This one
        inserts a synthetic definition into `tool_definitions.TOOLS`, lets
        `build_mcp_tool_definitions()` derive it, and then checks the credential
        gate is enforced and can later be cleared by a fresh assessment.
        """
        from dataclasses import replace

        from mcp_server import MCPServer
        from tool_definitions import TOOLS
        from tools import mcp_bridge

        name = "yaml-credential-probe"
        monkeypatch.delenv("ARGUS_TEST_UNSET_KEY_XYZ", raising=False)
        monkeypatch.setitem(
            TOOLS,
            name,
            replace(
                TOOLS["nuclei"],
                name=name,
                binary="python3",
                default_args=[],
                dependencies=(),
                phases=["scan"],
                required_env=("ARGUS_TEST_UNSET_KEY_XYZ",),
                optional_env=("ARGUS_TEST_MISSING_OPTIONAL_XYZ",),
                disabled_reason=None,
            ),
        )
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: server)

        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-yaml-credential")

        entry = {t["name"]: t for t in server.get_tools()}[name]
        assert entry["disabled"] is True
        assert "ARGUS_TEST_UNSET_KEY_XYZ" in entry["disabled_reason"]
        assert "ARGUS_TEST_MISSING_OPTIONAL_XYZ" not in entry["disabled_reason"]

        # The key is provided; the same bridge path must clear the verdict.
        monkeypatch.setenv("ARGUS_TEST_UNSET_KEY_XYZ", "fixture-only")
        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-yaml-credential")

        entry = {t["name"]: t for t in server.get_tools()}[name]
        assert entry["disabled"] is False
        assert "disabled_reason" not in entry
        # Optional metadata survives even though it did not gate availability.
        assert entry["optional_env"] == ["ARGUS_TEST_MISSING_OPTIONAL_XYZ"]


class TestWorkerToolStatusIsConsistentAcrossPaths:
    """Every bridge path publishes the same worker verdict over MCP.

    Regression: the bridge had its own copy of the availability rules while
    `tool_definitions.is_tool_available()` had another. A launcher whose script
    or engine was missing could be reported available on one path and skipped on
    the other. The bridge now consumes the one classification contract
    (`tool_unavailability_reason`), so the planner sees the same answer the
    worker used to decide.
    """

    class _FakeMCP:
        def __init__(self) -> None:
            self.tools: dict[str, object] = {}

        def register_tool(self, tool) -> None:
            self.tools[tool.name] = tool

    def test_missing_launcher_scripts_are_reported_and_stay_discoverable(
        self, monkeypatch, caplog
    ):
        from tools import mcp_bridge

        fake = self._FakeMCP()
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: fake)
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )
        monkeypatch.setattr(
            "tools.tool_utils.resolve_launcher_script", lambda _script: None
        )

        with caplog.at_level(logging.WARNING, logger="tools.mcp_bridge"):
            mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-script-gap")

        warned = " ".join(
            r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING
        )
        assert "launcher script is missing" in warned

        entry = fake.tools["finding_verifier"]
        assert entry.disabled is True
        assert "launcher script" in entry.disabled_reason

        # Register-and-disable is the contract: the planner can see the gap.
        entry = fake.tools["pip-audit"]
        assert entry.disabled is True
        assert "launcher script" in entry.disabled_reason

    def test_missing_dependencies_are_reported_distinctly(self, monkeypatch, caplog):
        from tools import mcp_bridge

        fake = self._FakeMCP()
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: fake)
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available",
            lambda name, *a, **kw: name not in ("semgrep", "trivy"),
        )

        with caplog.at_level(logging.WARNING, logger="tools.mcp_bridge"):
            mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-dependency-gap")

        warned = " ".join(
            r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING
        )
        assert "required dependency" in warned
        assert "semgrep" in warned
        assert "trivy" in warned

        # A delegated SAST tool is disabled for the engine, not for its script.
        bandit = fake.tools["bandit"]
        assert bandit.disabled is True
        assert "required dependency" in bandit.disabled_reason
        assert "semgrep" in bandit.disabled_reason
        assert "launcher script" not in bandit.disabled_reason

        pip_audit = fake.tools["pip-audit"]
        assert pip_audit.disabled is True
        assert "required dependency" in pip_audit.disabled_reason
        assert "trivy" in pip_audit.disabled_reason

        # A tool whose engine and script resolve stays runnable.
        assert fake.tools["httpx"].disabled is False

    def test_pipeline_steps_are_blocked_even_with_a_resolvable_binary(
        self, monkeypatch
    ):
        from tool_definitions import _PIPELINE_STEP_TOOLS
        from tools import mcp_bridge

        fake = self._FakeMCP()
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: fake)
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )

        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-pipeline")

        for name in sorted(_PIPELINE_STEP_TOOLS):
            entry = fake.tools.get(name)
            assert entry is not None, f"{name} should be advertised as disabled"
            assert entry.disabled is True, name
            assert entry.pipeline_step is True, name
            assert "pipeline step" in entry.disabled_reason, name

    def test_a_runnable_launcher_is_not_disabled(self, monkeypatch):
        from tools import mcp_bridge

        fake = self._FakeMCP()
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: fake)
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )

        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-runnable")

        entry = fake.tools["bandit"]
        assert entry.disabled is False
        assert "disabled_reason" not in entry.to_dict()


class TestFreshAssessmentReplacesStaleExecutionState:
    """A resolved prerequisite must clear the previous disabled verdict.

    Regression: ``MCPServer.register_tool()`` restored the previous
    ``disabled_reason`` whenever the incoming one was None, which is exactly
    what a bridge re-registration supplies after the dependency was installed.
    The tool stayed hidden even though its prerequisites now resolved.
    """

    @staticmethod
    def _entry(server, name: str) -> dict:
        return {tool["name"]: tool for tool in server.get_tools()}[name]

    def test_installing_a_dependency_makes_the_tool_runnable_again(
        self, monkeypatch, caplog
    ):
        from mcp_server import MCPServer
        from tools import mcp_bridge

        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: server)
        state = {"semgrep": False}

        def available(name, *args, **kwargs):
            return state["semgrep"] if name == "semgrep" else True

        monkeypatch.setattr("tools.tool_utils.is_tool_available", available)

        with caplog.at_level(logging.WARNING, logger="tools.mcp_bridge"):
            mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-stale")

        disabled = self._entry(server, "bandit")
        assert disabled["disabled"] is True
        assert "required dependency" in disabled["disabled_reason"]
        assert "semgrep" in disabled["disabled_reason"]

        # The engine is installed; a fresh bridge assessment must overwrite,
        # not inherit, the old verdict.
        state["semgrep"] = True
        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-stale")

        runnable = self._entry(server, "bandit")
        assert runnable["disabled"] is False
        assert "disabled_reason" not in runnable
        assert runnable["available"] is True
        assert runnable["dependencies"] == ["semgrep"]

    def test_pipeline_classification_survives_a_fresh_reregistration(self, monkeypatch):
        from mcp_server import MCPServer
        from tools import mcp_bridge

        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        monkeypatch.setattr(mcp_bridge, "get_mcp_server", lambda: server)
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )

        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-pipeline-1")
        first = self._entry(server, "post_exploitation")
        assert first["disabled"] is True
        assert first["pipeline_step"] is True

        mcp_bridge.MCPToolBridge(ToolRunner(), engagement_id="ENG-pipeline-2")
        second = self._entry(server, "post_exploitation")
        assert second["disabled"] is True
        assert second["pipeline_step"] is True
        assert "pipeline step" in second["disabled_reason"]

    def test_invocation_only_reregistration_keeps_the_execution_state(self):
        """A legacy caller that supplies no assessment must not clear a verdict."""
        from mcp_server import MCPServer
        from mcp_server import ToolDefinition as MCPToolDefinition

        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            MCPToolDefinition(
                name="legacy-disabled",
                command="legacy-disabled",
                args=[],
                parameters=[],
                phases=["scan"],
                disabled_reason="no execution phase in the worker registry",
                dependencies=("semgrep",),
                required_env=("LEGACY_KEY",),
                optional_env=("LEGACY_OPTIONAL_KEY",),
            )
        )

        # Only invocation metadata; no execution-state assessment.
        server.register_tool(
            MCPToolDefinition(
                name="legacy-disabled",
                command="legacy-disabled",
                args=["--version"],
                parameters=[],
            )
        )

        entry = self._entry(server, "legacy-disabled")
        assert entry["disabled"] is True
        assert entry["disabled_reason"] == "no execution phase in the worker registry"
        assert entry["phases"] == ["scan"]
        assert entry["dependencies"] == ["semgrep"]
        assert "LEGACY_KEY" in entry["required_env"]
        assert "LEGACY_OPTIONAL_KEY" in entry["optional_env"]
