"""Tests for mcp_server.py — MCPServer, ToolSchema, ToolDefinition, MCPToolResult."""

import os
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_server import (
    MCPServer,
    MCPToolResult,
    ToolDefinition,
    ToolSchema,
    get_mcp_server,
)


class _AllowAllScope:
    """Explicit authorization context for tool-runner unit tests.

    ``call_tool`` refuses a call that carries no engagement or scope validator.
    These tests exercise the runner, not authorization, so they supply a
    permissive validator instead of bypassing the gate.
    """

    engagement_id = "test-engagement"

    def validate_target(self, _target: str) -> None:
        return None

    def validate_safe_target(self, _target: str) -> None:
        return None


@pytest.fixture(autouse=True)
def _authorized_tool_calls(monkeypatch):
    original = MCPServer.call_tool

    def call_tool(
        self,
        name,
        arguments=None,
        timeout=None,
        cache_mode=None,
        engagement_id=None,
        scope_validator=None,
        worker_id=None,
        task_id=None,
    ):
        if engagement_id is None and scope_validator is None:
            scope_validator = _AllowAllScope()
        return original(
            self,
            name,
            arguments,
            timeout,
            cache_mode,
            engagement_id=engagement_id,
            scope_validator=scope_validator,
            worker_id=worker_id,
            task_id=task_id,
        )

    monkeypatch.setattr(MCPServer, "call_tool", call_tool)


class TestToolSchema:
    def test_minimal(self):
        ts = ToolSchema(name="target", type="string")
        assert ts.name == "target"
        assert ts.type == "string"
        assert ts.description == ""
        assert ts.required is False
        assert ts.enum == []
        assert ts.default is None
        assert ts.flag is None

    def test_full(self):
        ts = ToolSchema(
            name="target",
            type="string",
            description="The target",
            required=True,
            enum=["a", "b"],
            default="x",
            flag="-u",
        )
        assert ts.required is True
        assert ts.enum == ["a", "b"]
        assert ts.default == "x"
        assert ts.flag == "-u"

    def test_extra_kwargs_ignored(self):
        """Extra kwargs from dict unpacking should not cause TypeError."""
        ts = ToolSchema(name="x", type="string", extra_field="ignored")
        assert ts.name == "x"


class TestToolDefinition:
    def test_minimal(self):
        td = ToolDefinition(name="nuclei", command="nuclei")
        assert td.name == "nuclei"
        assert td.command == "nuclei"
        assert td.enabled is True
        assert td.timeout == 300

    def test_parameters_from_dict(self):
        td = ToolDefinition(
            name="test",
            command="test",
            parameters=[{"name": "target", "type": "string", "required": True}],
        )
        assert len(td.parameters) == 1
        assert td.parameters[0].name == "target"
        assert td.parameters[0].required is True

    def test_to_dict(self):
        td = ToolDefinition(
            name="nmap",
            command="nmap",
            description="Port scanner",
        )
        d = td.to_dict()
        assert d["name"] == "nmap"
        assert d["description"] == "Port scanner"
        assert "inputSchema" in d

    def test_to_dict_with_params(self):
        td = ToolDefinition(
            name="nuclei",
            command="nuclei",
            parameters=[{"name": "target", "type": "string", "required": True}],
        )
        d = td.to_dict()
        assert d["inputSchema"]["required"] == ["target"]
        assert "target" in d["inputSchema"]["properties"]

    def test_to_dict_exposes_credential_names_but_never_values(self, monkeypatch):
        monkeypatch.setenv("ARGUS_TEST_REQUIRED_KEY", "required-secret")
        monkeypatch.setenv("GITHUB_TOKEN", "optional-secret")
        td = ToolDefinition(
            name="credential-probe",
            command="credential-probe",
            required_env=("ARGUS_TEST_REQUIRED_KEY",),
            optional_env=("GITHUB_TOKEN",),
        )

        d = td.to_dict()

        assert d["required_env"] == ["ARGUS_TEST_REQUIRED_KEY"]
        assert d["optional_env"] == ["GITHUB_TOKEN"]
        assert "required-secret" not in str(d)
        assert "optional-secret" not in str(d)


class TestMCPToolResult:
    def test_success_default(self):
        r = MCPToolResult(success=True, output="ok", tool="nuclei")
        d = r.to_dict()
        assert d["isError"] is False
        assert d["content"][0]["text"] == "ok"
        assert d["meta"]["tool"] == "nuclei"
        assert d["meta"]["success"] is True

    def test_error(self):
        r = MCPToolResult(success=False, error="failed", tool="test")
        d = r.to_dict()
        assert d["isError"] is True
        assert d["content"][0]["text"] == "failed"


class TestMCPServer:
    def setup_method(self) -> None:
        """Patch slow/potentially-hanging initialization steps.
        socket.getaddrinfo can hang on some systems (DNS timeout).
        """
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None  # no-op DNS check

    def teardown_method(self) -> None:
        """Restore original DNS."""
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def test_init(self):
        # Pass a non-existent tools_dir to avoid auto-loading all YAML tool defs
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        assert server._tools == {}
        assert server._execution_stats == {}

    def test_register_tool(self):
        server = MCPServer()
        td = ToolDefinition(name="test", command="test")
        server.register_tool(td)
        assert "test" in server._tools
        assert server._execution_stats["test"]["calls"] == 0

    def test_get_tools_publishes_disabled_tools(self):
        """A disabled tool stays discoverable so the planner can plan around it."""
        server = MCPServer()
        server.register_tool(ToolDefinition(name="enabled", command="e", enabled=True))
        server.register_tool(
            ToolDefinition(name="disabled", command="d", enabled=False)
        )
        by_name = {t["name"]: t for t in server.get_tools()}
        assert by_name["enabled"]["disabled"] is False
        assert by_name["disabled"]["disabled"] is True
        assert by_name["disabled"]["disabled_reason"]

    def test_get_tool_returns_none_for_missing(self):
        server = MCPServer()
        assert server.get_tool("nonexistent") is None

    def test_call_unknown_tool(self):
        server = MCPServer()
        result = server.call_tool("unknown")
        assert result["isError"] is True
        assert "Unknown tool" in result["content"][0]["text"]

    def test_call_disabled_tool(self):
        server = MCPServer()
        server.register_tool(ToolDefinition(name="off", command="off", enabled=False))
        result = server.call_tool("off")
        assert result["isError"] is True
        assert "disabled" in result["content"][0]["text"]

    def test_call_tool_args_sanitized(self):
        """Shell metacharacters are safe with subprocess list form (no shell=True).
        Only null bytes and control chars are blocked.
        Uses sys.executable (cross-platform) instead of 'echo' (Unix-only).
        """
        import sys
        server = MCPServer()
        td = ToolDefinition(
            name="test",
            command=sys.executable,
            args=["-c", "import sys; print(sys.argv[1])"],
            parameters=[{"name": "target", "type": "string"}],
        )
        server.register_tool(td)
        result = server.call_tool("test", {"target": "hello; rm -rf /"})
        # List-form subprocess (no shell=True) passes args literally — safe
        assert result["isError"] is False

    def test_call_tool_blocks_null_bytes(self):
        """Null bytes in args should be rejected.
        Uses sys.executable (cross-platform) instead of 'echo' (Unix-only).
        """
        import sys
        server = MCPServer()
        td = ToolDefinition(
            name="test",
            command=sys.executable,
            args=["-c", "import sys; print(sys.argv[1])"],
            parameters=[{"name": "msg", "type": "string"}],
        )
        server.register_tool(td)
        result = server.call_tool("test", {"msg": "cat\x00/etc/passwd"})
        assert result["isError"] is True
        assert "shell metacharacters" in result["content"][0]["text"].lower()

    def test_finding_verifier_requires_authoritative_envelope(self):
        import sys

        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")

        def call(envelope: dict) -> dict:
            td = ToolDefinition(
                name="finding_verifier",
                command=sys.executable,
                args=["-c", f"import json; print(json.dumps({envelope!r}))"],
                parameters=[
                    {"name": "finding_id", "type": "string"},
                    {"name": "engagement_id", "type": "string"},
                ],
            )
            server.register_tool(td)
            return server.call_tool(
                "finding_verifier",
                {"finding_id": "f-1", "engagement_id": "e-1"},
                engagement_id="e-1",
                cache_mode="no_cache",
            )

        legacy = call({"success": True, "data": {"verified": True, "reason": "legacy"}})
        assert legacy["isError"] is True
        legacy_verification = legacy["meta"]["data"]["verification"]
        assert legacy_verification["success"] is False
        assert legacy_verification["authoritative"] is False

        authoritative = call(
            {
                "contract_version": 1,
                "finding_id": "f-1",
                "engagement_id": "e-1",
                "state": "verified",
                "verified": True,
                "authoritative": True,
                "persisted": True,
                "verification_result_id": "vr-1",
                "reason": "reproduced",
            }
        )
        assert authoritative["isError"] is False
        assert authoritative["meta"]["data"]["verification"]["success"] is True

    def test_get_stats(self):
        server = MCPServer()
        td = ToolDefinition(name="test", command="test")
        server.register_tool(td)
        stats = server.get_stats()
        assert "test" in stats
        assert stats["test"]["calls"] == 0

    def test_yaml_loading_nonexistent_dir(self):
        """Server should handle missing tools directory gracefully."""
        with tempfile.TemporaryDirectory() as tmp:
            server = MCPServer(tools_dir=str(Path(tmp) / "nonexistent"))
            assert server._tools == {}


class TestGetMCPServer:
    def setup_method(self) -> None:
        """Patch DNS to prevent hang during MCPServer init."""
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        """Restore original DNS."""
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def test_singleton(self):
        s1 = get_mcp_server()
        s2 = get_mcp_server()
        assert s1 is s2


# ── Binary availability cache & PATH validation ──


class TestBinaryOnPath:
    """Tests for MCPServer._binary_on_path() and execution-time
    binary validation in call_tool().

    Uses mocker to patch shutil.which() so tests don't hit the
    filesystem (which is extremely slow on Windows).
    """

    def setup_method(self) -> None:
        """Clear the class-level binary cache and patch DNS
        before each test. DNS can hang on some systems.
        """
        MCPServer._binary_cache.clear()
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        """Restore original DNS."""
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def make_server(self):
        return MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")

    def test_binary_found(self, mocker):
        """_binary_on_path returns the path when binary exists."""
        mocker.patch("mcp_server.resolve_tool_binary", return_value="/usr/bin/nuclei")
        server = self.make_server()
        path = server._binary_on_path("nuclei")
        assert path == "/usr/bin/nuclei"

    def test_binary_not_found(self, mocker):
        """_binary_on_path returns None when binary doesn't exist."""
        mocker.patch("mcp_server.resolve_tool_binary", return_value=None)
        server = self.make_server()
        path = server._binary_on_path("nonexistent_tool")
        assert path is None

    def test_binary_cache_hit(self, mocker):
        """Repeated lookups for the same binary hit the cache.

        Uses a non-critical tool name so _check_critical_tools()
        during __init__() doesn't populate the cache for this tool.
        The CRITICAL_TOOLS are looked up during init, so
        mock_which.call_count starts at len(CRITICAL_TOOLS)
        after make_server().
        """
        INIT_TOOL_CHECKS = len(MCPServer.CRITICAL_TOOLS)
        mock_which = mocker.patch("mcp_server.resolve_tool_binary", return_value="/usr/bin/my_tool")
        server = self.make_server()
        assert mock_which.call_count == INIT_TOOL_CHECKS

        # First call for a non-critical tool — should call shutil.which
        path1 = server._binary_on_path("my_tool")
        assert path1 == "/usr/bin/my_tool"
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1

        # Second call — should use cache, not call shutil.which again
        path2 = server._binary_on_path("my_tool")
        assert path2 == "/usr/bin/my_tool"
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1  # Still cached

    def test_binary_cache_separate_tools(self, mocker):
        """Different tool names get separate cache entries.

        Uses non-critical tool names (not in CRITICAL_TOOLS) so
        _check_critical_tools() doesn't interfere.
        """
        INIT_TOOL_CHECKS = len(MCPServer.CRITICAL_TOOLS)
        # Provide side_effect for init's calls + 3 test calls
        mock_which = mocker.patch(
            "mcp_server.resolve_tool_binary",
            side_effect=(
                # CRITICAL_TOOLS names for init (values don't matter)
                ["/usr/bin/critical"] * INIT_TOOL_CHECKS
                + ["/usr/bin/tool_a", "/usr/bin/tool_b", None]
            ),
        )
        server = self.make_server()
        assert mock_which.call_count == INIT_TOOL_CHECKS

        assert server._binary_on_path("tool_a") == "/usr/bin/tool_a"
        assert server._binary_on_path("tool_b") == "/usr/bin/tool_b"
        assert server._binary_on_path("tool_c") is None
        assert mock_which.call_count == INIT_TOOL_CHECKS + 3

    def test_binary_cache_shared_across_instances(self, mocker):
        """Cache is class-level so different instances share it.

        Uses a non-critical tool name so init's critical tool checks
        don't pollute the cache for this test.
        """
        INIT_TOOL_CHECKS = len(MCPServer.CRITICAL_TOOLS)
        mock_which = mocker.patch("mcp_server.resolve_tool_binary", return_value="/usr/bin/my_tool")

        server1 = self.make_server()
        assert mock_which.call_count == INIT_TOOL_CHECKS
        server1._binary_on_path("my_tool")
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1

        server2 = self.make_server()
        server2._binary_on_path("my_tool")
        # Should use server1's cached result — no additional shutil.which calls
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1

    def test_binary_cache_reset(self, mocker):
        """Clearing the class-level cache forces re-lookup.

        Uses a non-critical tool name so init's critical tool checks
        don't pollute the cache for this test.
        """
        INIT_TOOL_CHECKS = len(MCPServer.CRITICAL_TOOLS)
        mock_which = mocker.patch("mcp_server.resolve_tool_binary", return_value="/usr/bin/my_tool")
        server = self.make_server()
        assert mock_which.call_count == INIT_TOOL_CHECKS

        # Look up a non-critical tool — should call shutil.which
        server._binary_on_path("my_tool")
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1

        # Clear the cache
        MCPServer._binary_cache.clear()

        # Re-lookup should call shutil.which again
        server._binary_on_path("my_tool")
        assert mock_which.call_count == INIT_TOOL_CHECKS + 2  # Re-fetched

    def test_check_critical_tools_all_found(self, mocker):
        """When all critical tools are on PATH, log info."""
        mocker.patch("mcp_server.resolve_tool_binary", return_value="/usr/bin/tool")
        mock_logger = mocker.patch("mcp_server.logger.info")
        server = self.make_server()

        server._check_critical_tools()
        mock_logger.assert_any_call(
            "All %d critical tool(s) are available",
            len(server.CRITICAL_TOOLS),
        )

    def test_check_critical_tools_some_missing(self, mocker):
        """When some critical tools are missing, log warning."""
        # Return None for some critical tools to trigger warning
        which_results = {
            "nuclei": "/usr/bin/nuclei",
            "nmap": None,  # missing
            "sqlmap": "/usr/bin/sqlmap",
            "subfinder": None,  # missing
            "httpx": "/usr/bin/httpx",
            "whatweb": None,  # missing
        }
        mocker.patch(
            "mcp_server.resolve_tool_binary",
            side_effect=lambda name, **_kw: which_results.get(name),
        )
        mock_logger = mocker.patch("mcp_server.logger.warning")
        server = self.make_server()

        server._check_critical_tools()
        # Should log a warning about missing tools
        assert mock_logger.called
        # call_args[0][0] = "STARTUP GUARD: %s", call_args[0][1] = the formatted msg
        warning_msg = mock_logger.call_args[0][1]
        assert "critical tool(s) missing" in warning_msg


class TestCallToolBinaryValidation:
    """Tests for execution-time binary validation in call_tool()."""

    def setup_method(self) -> None:
        """Clear the class-level binary cache and patch DNS
        before each test. DNS can hang on some systems.
        """
        MCPServer._binary_cache.clear()
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        """Restore original DNS."""
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def make_server(self):
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="nuclei",
            command="nuclei",
            description="Fast vulnerability scanner",
        ))
        return server

    def test_binary_not_found_returns_clean_error(self, mocker):
        """When binary is not on PATH, call_tool returns clean error."""
        mocker.patch("mcp_server.resolve_tool_binary", return_value=None)
        server = self.make_server()
        result = server.call_tool("nuclei", {"target": "http://test.com"})
        assert result["isError"] is True
        error_text = result["content"][0]["text"]
        assert "not found on PATH" in error_text
        assert "nuclei" in error_text

    def test_binary_found_proceeds_to_execution(self, mocker):
        """When binary is on PATH, call_tool proceeds to subprocess.

        Uses sys.executable (always available) to verify the happy path.
        """
        import sys
        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="test",
            command=sys.executable,
            args=["-c", "print('hello')"],
        ))
        result = server.call_tool("test")
        assert result["isError"] is False
        assert "hello" in result["content"][0]["text"]

    def test_python3_tool_skips_binary_check(self, mocker):
        """Python3-based tools skip the binary check entirely."""
        mocker.patch("mcp_server.resolve_tool_binary", return_value=None)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="agent-tool",
            command="python3",
            args=["-c", "print('hello')"],
        ))
        # Even though shutil.which would fail, python3 tools bypass the check
        # and are executed via the current interpreter
        result = server.call_tool("agent-tool")
        assert result["isError"] is False

    def test_binary_check_cached_per_tool(self, mocker, tmp_path):
        """Binary check is cached so repeated calls for the same tool are fast."""
        import sys
        INIT_TOOL_CHECKS = len(MCPServer.CRITICAL_TOOLS)
        # ``call_tool`` deliberately skips the binary check for a command named
        # exactly ``python3``. The interpreter's basename depends on the
        # runner (`python3` in a venv, `python` on the hosted toolcache), so a
        # stable alias is used to exercise the check on every platform.
        alias = tmp_path / "argus-test-binary"
        alias.symlink_to(sys.executable)
        mock_which = mocker.patch(
            "mcp_server.resolve_tool_binary", return_value=str(alias)
        )
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="test",
            command=str(alias),
            args=["-c", "print('hello')"],
        ))

        # First call — 6 init calls + 1 binary check = 7
        server.call_tool("test")
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1

        # Second call — should use cached result, no additional shutil.which
        server.call_tool("test")
        # Still INIT_TOOL_CHECKS + 1 — second call used cache
        assert mock_which.call_count == INIT_TOOL_CHECKS + 1


class TestLauncherExtraArgument:
    """Launcher tools (run_agent_tool.py) take credentials through ``--extra``.

    The ``extra`` parameter used to be declared without a CLI flag, so its JSON
    payload was appended positionally and argparse rejected every credentialed
    call: ``run_agent_tool.py: error: unrecognized arguments: {"email": ...}``.
    That is how executive_report_generator and engagement_analytics_engine
    failed every reporting phase.

    Fixing the YAML alone was not enough: every launcher is ALSO written inline
    in tool_definitions.py, and those copies lacked the parameter entirely, so
    the live registry (and the MCP bridge built from it) still dropped the
    credentials JSON. The final test here asserts the path the worker calls, not
    just the YAML file.
    """

    LAUNCHERS = [
        "assessment_orchestrator",
        "attack_path_generator",
        "attack_surface_mapper",
        "browser_security_operator",
        "cloud_metadata_probe",
        "engagement_analytics_engine",
        "evidence_intelligence_engine",
        "executive_report_generator",
        "finding_correlation_engine",
        "infrastructure_security_analyzer",
        "login",
        "register",
        "secure_code_intelligence_engine",
        "threat_intelligence_aggregator",
        "verification_agent",
        "vulnerability_knowledge_engine",
        "workflow_intelligence_engine",
    ]

    def test_every_extra_parameter_in_the_definitions_has_the_cli_flag(self):
        from pathlib import Path

        import yaml

        definitions = Path(__file__).resolve().parent.parent / "tools" / "definitions"
        offenders = []
        for path in sorted(definitions.glob("*.yaml")):
            data = yaml.safe_load(path.read_text()) or {}
            for param in data.get("parameters") or []:
                if param.get("name") == "extra" and param.get("flag") != "--extra":
                    offenders.append(path.name)
        assert offenders == [], f"extra parameter without the --extra flag: {offenders}"

    def test_the_live_registry_exposes_extra_for_every_launcher(self):
        """build_mcp_tool_definitions() is what MCPToolBridge registers."""
        from tool_definitions import build_mcp_tool_definitions

        by_name = {t.name: t for t in build_mcp_tool_definitions()}
        offenders = []
        for name in self.LAUNCHERS:
            extra = next(
                (p for p in by_name[name].parameters if p.name == "extra"), None
            )
            if extra is None or extra.flag != "--extra":
                offenders.append(name)
        assert offenders == [], (
            f"the live registry drops the credentials JSON for: {offenders}"
        )

    def test_extra_is_passed_as_a_flag_not_positionally(self, mocker):
        import sys

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="launcher-tool",
            command=sys.executable,
            args=["-c", "import sys; print('|'.join(sys.argv[1:]))"],
            parameters=[
                ToolSchema(name="target", type="string", flag="--target"),
                ToolSchema(name="extra", type="string", flag="--extra"),
            ],
        ))
        payload = '{"email":"admin","password":"admin"}'

        result = server.call_tool("launcher-tool", {
            "target": "http://127.0.0.1:1",
            "extra": payload,
        })

        assert result["isError"] is False
        argv = result["content"][0]["text"]
        assert "--extra" in argv
        assert payload in argv
        # The flag must precede the payload, not trail it as a stray positional.
        assert argv.count("--extra") == 1


class TestScannerInvocationDefinitions:
    """The scanner definitions must match the CLIs that are actually installed.

    Each of these shipped an argument its binary rejects, or omitted one it
    needs, so the tool "ran", exited 0 and reported success while scanning
    nothing — or scanned the wrong port entirely.
    """

    @staticmethod
    def _definition(name):
        from pathlib import Path

        import yaml

        path = (
            Path(__file__).resolve().parent.parent
            / "tools"
            / "definitions"
            / f"{name}.yaml"
        )
        return yaml.safe_load(path.read_text())

    def test_dalfox_uses_the_url_subcommand_and_jsonl_format(self):
        args = self._definition("dalfox")["args"]
        assert args[0] == "url", "dalfox v2 requires the `url` subcommand"
        assert "--json" not in args, "`--json` was removed in dalfox v2"
        assert args[args.index("--format") + 1] == "jsonl", (
            "the dalfox parser reads JSON Lines"
        )

    def test_dalfox_deep_dom_flag_is_deep_domxss(self):
        params = {p["name"]: p for p in self._definition("dalfox")["parameters"]}
        assert params["deep_dom"]["flag"] == "--deep-domxss"

    def test_nikto_does_not_format_output_to_a_file(self):
        # With -Format and no -output, nikto writes its report to a
        # nikto_<host>_<timestamp>.<ext> file in the *current directory* and
        # prints plain text to stdout, so the findings never reach the parser
        # and the working tree fills with scan artifacts.
        args = self._definition("nikto")["args"]
        assert "-Format" not in args
        assert "-nointeractive" in args, "nikto prompts for CIRT.net updates"

    def test_gitleaks_scans_a_path_and_reports_json_to_stdout(self):
        args = self._definition("gitleaks")["args"]
        assert "--no-git" in args, "without it gitleaks requires a git repository"
        assert args[args.index("--report-path") + 1] == "-", (
            "the JSON report must go to stdout for the parser to see it"
        )

    def test_gitleaks_does_not_claim_http_vulnerability_scanning(self):
        caps = self._definition("gitleaks")["capabilities"]
        assert caps == ["secret_detection"], (
            "gitleaks scans filesystem paths; claiming vulnerability_scanning "
            "put it in HTTP phases that handed it a URL it could only reject"
        )

    def test_nuclei_uses_jsonl_because_v3_removed_json(self):
        # nuclei v3.7.1: `-json` is gone; `-jsonl`/`-j` writes JSON Lines.
        args = self._definition("nuclei")["args"]
        assert "-json" not in args, (
            "nuclei v3 rejects -json with `flag provided but not defined`"
        )
        assert "-jsonl" in args

    def test_gospider_json_flag_is_the_long_form(self):
        args = self._definition("gospider")["args"]
        assert "-j" not in args, "gospider rejects -j: unknown shorthand flag"
        assert "--json" in args

    def test_alterx_runs_the_native_permutation_shim(self):
        # alterx is a Go binary that is not installable here; the definition
        # runs the recon shim's permutation mode, which needs no network and
        # always reports an attributed result.
        definition = self._definition("alterx")
        assert definition["command"] == "python3"
        assert definition["args"][0] == "argus-workers/tools/scripts/recon_shim.py"
        assert definition["args"][definition["args"].index("--mode") + 1] == "permute"
        assert definition["args"][definition["args"].index("--tool") + 1] == "alterx"
        params = {p["name"]: p for p in definition["parameters"]}
        assert params["target"]["flag"] == "--target"

    def test_whatweb_runs_the_python_fingerprint_shim(self):
        # Ruby WhatWeb cannot be installed here, so the definition runs the
        # native fingerprint shim: it prints the same text line WhatWeb does
        # and the existing parser reads it. No Ruby flags are passed.
        definition = self._definition("whatweb")
        assert definition["command"] == "python3"
        assert definition["args"] == [
            "argus-workers/tools/scripts/whatweb_shim.py"
        ]
        assert not any(arg.startswith("--") for arg in definition["args"])

    def test_discovery_tools_no_longer_depend_on_missing_binaries(self):
        """sqlmap/arjun/whatweb/sn1per must execute, not skip as missing.

        Each of these was recorded as `skipped: binary missing`, so SQL
        injection, parameter discovery, technology fingerprinting and
        vulnerability aggregation never ran. They now go through Python shims
        that run the real tool when it exists and a native equivalent when it
        does not, and always report an attributed result.
        """
        expected = {
            "sqlmap": "sqlmap_shim.py",
            "arjun": "arjun_shim.py",
            "whatweb": "whatweb_shim.py",
            "sn1per": "sn1per_shim.py",
        }
        for name, script in expected.items():
            definition = self._definition(name)
            assert definition["command"] == "python3", name
            assert definition["args"] == [f"argus-workers/tools/scripts/{script}"], name
            params = {p["name"]: p for p in definition["parameters"]}
            assert params["target"]["flag"] == "--target", name
            assert definition["capabilities"], name
            assert not definition.get("disabled"), name
            shim = Path(__file__).resolve().parent.parent / "tools" / "scripts" / script
            assert shim.is_file(), f"{name} definition points at missing {shim}"

    def test_nikto_target_keeps_its_port(self, mocker):
        import sys

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="nikto",
            command=sys.executable,
            args=["-c", "import sys; print('|'.join(sys.argv[1:]))"],
            parameters=[ToolSchema(name="target", type="string", flag="-h")],
        ))

        result = server.call_tool("nikto", {"target": "http://127.0.0.1:55693/user?id=1"})

        assert result["isError"] is False
        argv = result["content"][0]["text"]
        assert "55693" in argv, "stripping to the bare hostname dropped the port"

    def test_boolean_parameter_emits_only_its_flag(self, mocker):
        import sys

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="switch-tool",
            command=sys.executable,
            args=["-c", "import sys; print('|'.join(sys.argv[1:]))"],
            parameters=[
                ToolSchema(name="target", type="string"),
                ToolSchema(name="deep", type="boolean", flag="--deep"),
            ],
        ))

        on = server.call_tool("switch-tool", {"target": "x", "deep": True})
        off = server.call_tool("switch-tool", {"target": "x", "deep": False})
        as_string = server.call_tool("switch-tool", {"target": "x", "deep": "true"})

        assert on["content"][0]["text"].strip().endswith("--deep")
        assert "True" not in on["content"][0]["text"], (
            "a switch must not receive the bool as its argument"
        )
        assert "--deep" not in off["content"][0]["text"]
        assert as_string["content"][0]["text"].strip().endswith("--deep")


class TestAugmentedToolPath:
    """Discovery and execution must agree on which binary a name resolves to.

    ``venv/bin/httpx`` is the Python HTTPX CLI while ``~/go/bin/httpx`` is the
    ProjectDiscovery scanner. With the venv first the worker executed the
    Python CLI — ``Usage: httpx [OPTIONS] URL / Error: No such option: -s`` —
    even though the availability check reported the tool as present.
    """

    def test_go_bin_precedes_the_venv(self):
        import os
        import sys

        from mcp_server import _augmented_tool_path

        parts = _augmented_tool_path().split(os.pathsep)
        go_bin = os.path.expanduser("~/go/bin")
        venv_bin = str(Path(sys.executable).parent)
        assert parts.index(go_bin) < parts.index(venv_bin)

    def test_inherited_path_precedes_the_venv(self, monkeypatch):
        """Operator tools on PATH must win over Python console scripts.

        The lab keeps the ProjectDiscovery builds in `.livefire/bin`, which the
        worker inherits on PATH. With the inherited PATH appended last, `httpx`
        resolved to venv/bin/httpx (the Python CLI) and recon failed with
        "No such option '-s'" despite the Go binary being installed.
        """
        import os
        import sys

        from mcp_server import _augmented_tool_path

        monkeypatch.setenv("PATH", "/opt/argus-tools:/usr/bin")
        parts = _augmented_tool_path().split(os.pathsep)
        venv_bin = str(Path(sys.executable).parent)
        assert parts.index("/opt/argus-tools") < parts.index(venv_bin)

    def test_path_is_deduplicated(self, monkeypatch):
        import os
        import sys

        from mcp_server import _augmented_tool_path

        venv_bin = str(Path(sys.executable).parent)
        monkeypatch.setenv("PATH", f"{venv_bin}:/usr/bin")
        parts = _augmented_tool_path().split(os.pathsep)
        assert parts.count(venv_bin) == 1

    def test_browser_runtime_paths_are_exported_when_present(self, monkeypatch, tmp_path):
        """Chromium needs libs, fontconfig and a HOME-independent browser cache.

        Without these the verifiers fail with a Skia ``FATAL`` on fontconfig or
        a missing executable while the gate runs use a throw-away HOME.
        """
        import os

        from mcp_server import _tool_environment_overrides

        libs = tmp_path / "libs"
        libs.mkdir()
        fonts = tmp_path / "fonts.conf"
        fonts.write_text("<fontconfig/>")
        browsers = tmp_path / "ms-playwright"
        browsers.mkdir()
        monkeypatch.setenv("ARGUS_BROWSER_LIBS", str(libs))
        monkeypatch.setenv("ARGUS_FONTCONFIG_FILE", str(fonts))
        monkeypatch.setenv("ARGUS_PLAYWRIGHT_BROWSERS", str(browsers))
        monkeypatch.delenv("FONTCONFIG_FILE", raising=False)
        monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
        monkeypatch.setenv("LD_LIBRARY_PATH", "/existing")

        overrides = _tool_environment_overrides()

        assert overrides["LD_LIBRARY_PATH"] == f"{libs}{os.pathsep}/existing"
        assert overrides["FONTCONFIG_FILE"] == str(fonts)
        assert overrides["PLAYWRIGHT_BROWSERS_PATH"] == str(browsers)

    def test_browser_runtime_overrides_do_not_override_the_operator(self, monkeypatch, tmp_path):
        from mcp_server import _tool_environment_overrides

        libs = tmp_path / "libs"
        libs.mkdir()
        browsers = tmp_path / "browsers"
        browsers.mkdir()
        monkeypatch.setenv("ARGUS_BROWSER_LIBS", str(libs))
        monkeypatch.setenv("ARGUS_PLAYWRIGHT_BROWSERS", str(browsers))
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "/operator/cache")

        assert "PLAYWRIGHT_BROWSERS_PATH" not in _tool_environment_overrides()

    def test_nuclei_gets_the_configured_template_directory(self, monkeypatch, tmp_path):
        """nuclei ships no templates; without -t the phase loses its scanner."""
        import json
        import sys

        monkeypatch.setenv("ARGUS_NUCLEI_TEMPLATES", str(tmp_path))
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="nuclei",
            command=sys.executable,
            args=["-c", "import json,sys; print(json.dumps(sys.argv[1:]))"],
            parameters=[],
        ))

        result = server.call_tool("nuclei", {})

        assert result["isError"] is False, result
        argv = json.loads(result["content"][0]["text"].strip().splitlines()[-1])
        # The official template set is ~14k files; unfiltered it outlives the
        # MCP call timeout (measured: still scanning at 150s), so the injected
        # directory comes with the high-signal tag classes.
        assert argv == [
            "-t",
            str(tmp_path),
            "-tags",
            "cve,default-login,exposure,misconfig,panel,takeover",
        ], argv

    def test_nuclei_default_tags_yield_to_the_caller(self, monkeypatch, tmp_path):
        import json
        import sys

        monkeypatch.setenv("ARGUS_NUCLEI_TEMPLATES", str(tmp_path))
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="nuclei",
            command=sys.executable,
            args=["-c", "import json,sys; print(json.dumps(sys.argv[1:]))"],
            parameters=[],
        ))

        result = server.call_tool("nuclei", {"tags": "sqli"})

        assert result["isError"] is False, result
        argv = json.loads(result["content"][0]["text"].strip().splitlines()[-1])
        assert "-tags" not in argv, argv

    def test_nuclei_keeps_caller_templates(self, monkeypatch, tmp_path):
        import json
        import sys

        monkeypatch.setenv("ARGUS_NUCLEI_TEMPLATES", str(tmp_path))
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="nuclei",
            command=sys.executable,
            args=["-c", "import json,sys; print(json.dumps(sys.argv[1:]))"],
            parameters=[ToolSchema(name="templates", type="string", flag="-t")],
        ))

        result = server.call_tool("nuclei", {"target": "http://x", "templates": "/custom"})

        assert result["isError"] is False, result
        argv = json.loads(result["content"][0]["text"].strip().splitlines()[-1])
        assert argv.count("-t") == 1, argv
        assert "/custom" in argv

    def test_extra_path_is_honored_for_discovery_and_execution(self, monkeypatch):
        import os

        from mcp_server import _augmented_tool_path

        monkeypatch.setenv("ARGUS_EXTRA_PATH", "/custom/argus-tools")
        assert "/custom/argus-tools" in _augmented_tool_path().split(os.pathsep)

    def test_execution_path_uses_the_same_augmented_path(self, mocker):
        import os
        import sys

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="pathtool",
            command=sys.executable,
            args=["-c", "import os; print(os.environ.get('PATH', ''))"],
            parameters=[],
        ))

        result = server.call_tool("pathtool", {}, cache_mode="no_cache")

        assert result["isError"] is False
        parts = result["content"][0]["text"].strip().split(os.pathsep)
        go_bin = os.path.expanduser("~/go/bin")
        venv_bin = str(Path(sys.executable).parent)
        assert parts.index(go_bin) < parts.index(venv_bin)


class TestToolSubprocessStdin:
    """Scanner subprocesses must not inherit the worker's stdin.

    alterx switches to stdin input mode when stdin is any pipe (even at EOF)
    and then ignores its flags with ``[FTL] alterx: no input found``. Handing
    every tool ``/dev/null`` keeps flag-based invocations deterministic.
    """

    def test_tools_get_devnull_stdin(self, mocker):
        import sys

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="stdin-probe",
            command=sys.executable,
            args=["-c", "import sys; print('empty' if sys.stdin.read() == '' else 'data')"],
            parameters=[],
        ))

        result = server.call_tool("stdin-probe", {}, cache_mode="no_cache")

        assert result["isError"] is False
        assert result["content"][0]["text"].strip() == "empty"


class TestTargetKindEnforcement:
    """A path-only tool must never be handed a URL.

    The planner or a ReAct step can pass any string as target. Without a guard
    the URL reached gitleaks/semgrep and the run failed only after spawning the
    tool ("stat http://...: no such file or directory"). The refusal comes from
    the definition's target_kind, so one place covers every path-only tool.
    """

    @staticmethod
    def _server(mocker, target_kind):
        import sys

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="kind-tool",
            command=sys.executable,
            args=["-c", "import sys; print('|'.join(sys.argv[1:]))"],
            parameters=[ToolSchema(name="target", type="string", flag="--target")],
            target_kind=target_kind,
        ))
        return server

    def test_path_tool_rejects_scheme_bearing_urls(self, mocker):
        server = self._server(mocker, "path")
        for target in (
            "http://127.0.0.1:55693/",
            "https://example.com/user?id=1",
            "ftp://host/dir",
        ):
            result = server.call_tool(
                "kind-tool", {"target": target}, cache_mode="no_cache"
            )
            assert result["isError"] is True, target
            assert "target_kind=path" in result["content"][0]["text"]

    def test_path_tool_accepts_a_real_path(self, mocker):
        server = self._server(mocker, "path")
        result = server.call_tool(
            "kind-tool", {"target": "/tmp"}, cache_mode="no_cache"
        )
        assert result["isError"] is False
        # The probe joins argv with "|" so both flag and value are visible.
        assert "--target|/tmp" in result["content"][0]["text"]

    def test_path_tool_accepts_a_bare_module_path(self, mocker):
        # some tools take identifiers that look like hosts; only
        # scheme-bearing URLs are refused, or those calls would break too.
        server = self._server(mocker, "path")
        result = server.call_tool(
            "kind-tool",
            {"target": "example.com/my/module"},
            cache_mode="no_cache",
        )
        assert result["isError"] is False

    def test_any_tool_still_accepts_a_url(self, mocker):
        server = self._server(mocker, "any")
        result = server.call_tool(
            "kind-tool",
            {"target": "http://127.0.0.1:55693/"},
            cache_mode="no_cache",
        )
        assert result["isError"] is False

    def test_the_live_registry_marks_the_path_only_tools(self):
        from tool_definitions import build_mcp_tool_definitions

        by_name = {t.name: t for t in build_mcp_tool_definitions()}
        for name in (
            "semgrep",
            "bandit",
            "gitleaks",
            "pip-audit",
            "npm-audit",
            "trivy",
            "gosec",
            "brakeman",
            "phpcs",
            "eslint",
            "spotbugs",
        ):
            assert by_name[name].target_kind == "path", name
        # ai-surface's upstream scanner is a filesystem scanner, but the delegated
        # implementation probes the live target's AI endpoints over HTTP.
        assert by_name["ai-surface"].target_kind == "any"
        assert by_name["httpx"].target_kind == "any"


class TestFindingsExitCodeWithoutFindings:
    """A findings-bearing exit code with nothing to parse is a CLI error.

    gitleaks/dalfox/nuclei exit non-zero when they FIND something. When the
    tool's own parser extracts nothing from that output the run was almost
    certainly misconfigured ("unknown flag", bad path) — reporting success
    lets the error text be promoted into a finding downstream.
    """

    def setup_method(self) -> None:
        MCPServer._binary_cache.clear()
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def make_server(self, script: str):
        import sys
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(ToolDefinition(
            name="gitleaks",
            command=sys.executable,
            args=["-c", script],
        ))
        return server

    def test_findings_exit_code_with_unparseable_output_reports_failure(self, mocker):
        import sys
        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        script = (
            "import sys; "
            "sys.stderr.write('stat http://127.0.0.1:1: no such file or directory\\n'); "
            "sys.exit(1)"
        )
        server = self.make_server(script)
        result = server.call_tool("gitleaks", {"target": "http://127.0.0.1:1"})
        assert result["isError"] is True
        assert result["meta"]["success"] is False
        assert "no such file" in result["content"][0]["text"]
        assert "structured" not in result["meta"].get("data", {})

    def test_findings_exit_code_with_parsed_findings_reports_success(self, mocker):
        import json
        import sys
        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        payload = json.dumps([{
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "config.py",
            "StartLine": 3,
            "Secret": "AKIAEXAMPLE",
        }])
        server = self.make_server(f"print({payload!r}); raise SystemExit(1)")
        result = server.call_tool("gitleaks", {"target": "http://127.0.0.1:2"})
        assert result["isError"] is False
        structured = result["meta"]["data"]["structured"]
        assert structured
        assert structured[0]["title"] == "aws-access-token"
        assert structured[0]["tool"] == "gitleaks"


# ── Phase 1.2: _fallback_phase_complete ──────────────────────────────


class TestFallbackPhaseComplete:
    """Tests for MCPServer._fallback_phase_complete()."""

    def test_recon_returns_scan_and_auth(self):
        """recon phase should return VULN_SCAN and AUTH_TEST."""
        result = MCPServer._fallback_phase_complete("recon")
        caps = result["next_capabilities"]
        assert "VULN_SCAN" in caps
        assert "AUTH_TEST" in caps
        assert result["stop"] is False

    def test_scan_returns_deep_scan_and_detection(self):
        """scan phase should return DEEP_SCAN, XSS_DETECTION, SQLI_DETECTION."""
        result = MCPServer._fallback_phase_complete("scan")
        caps = result["next_capabilities"]
        assert "DEEP_SCAN" in caps
        assert "XSS_DETECTION" in caps
        assert "SQLI_DETECTION" in caps
        assert result["stop"] is False

    def test_deep_scan_returns_post_exploit(self):
        """deep_scan phase should return POST_EXPLOIT and EXPLOIT_CHAIN."""
        result = MCPServer._fallback_phase_complete("deep_scan")
        caps = result["next_capabilities"]
        assert "POST_EXPLOIT" in caps
        assert "EXPLOIT_CHAIN" in caps
        assert result["stop"] is False

    def test_repo_scan_returns_vuln_scan(self):
        """repo_scan phase should return VULN_SCAN."""
        result = MCPServer._fallback_phase_complete("repo_scan")
        assert "VULN_SCAN" in result["next_capabilities"]
        assert result["stop"] is False

    def test_analyze_returns_report(self):
        """analyze phase should return REPORT."""
        result = MCPServer._fallback_phase_complete("analyze")
        assert "REPORT" in result["next_capabilities"]
        assert result["stop"] is False

    def test_report_stops(self):
        """report phase should stop the assessment."""
        result = MCPServer._fallback_phase_complete("report")
        assert result["next_capabilities"] == []
        assert result["stop"] is True

    def test_empty_phase_falls_back_to_vuln_scan(self):
        """Empty/unknown phase should return VULN_SCAN and not stop."""
        result = MCPServer._fallback_phase_complete("")
        assert "VULN_SCAN" in result["next_capabilities"]
        assert result["stop"] is False

    def test_critical_findings_add_exploit_capabilities_in_recon(self):
        """CRITICAL findings in recon should add exploit capabilities."""
        findings = [
            {"type": "RCE", "severity": "CRITICAL", "endpoint": "/exec"},
        ]
        result = MCPServer._fallback_phase_complete("recon", findings)
        caps = result["next_capabilities"]
        assert "EXPLOIT_CHAIN" in caps
        assert "POST_EXPLOIT" in caps

    def test_critical_findings_add_exploit_capabilities_in_scan(self):
        """HIGH findings in scan should add exploit capabilities."""
        findings = [
            {"type": "SQL_INJECTION", "severity": "HIGH", "endpoint": "/api"},
        ]
        result = MCPServer._fallback_phase_complete("scan", findings)
        caps = result["next_capabilities"]
        assert "EXPLOIT_CHAIN" in caps
        assert "POST_EXPLOIT" in caps

    def test_low_findings_do_not_add_exploit(self):
        """LOW findings should NOT add exploit capabilities."""
        findings = [
            {"type": "INFO", "severity": "LOW", "endpoint": "/robots.txt"},
        ]
        result = MCPServer._fallback_phase_complete("recon", findings)
        caps = result["next_capabilities"]
        assert "EXPLOIT_CHAIN" not in caps
        assert "POST_EXPLOIT" not in caps

    def test_severity_counts_in_reasoning(self):
        """Reasoning should include severity counts."""
        findings = [
            {"type": "RCE", "severity": "CRITICAL"},
            {"type": "XSS", "severity": "HIGH"},
            {"type": "INFO", "severity": "MEDIUM"},
        ]
        result = MCPServer._fallback_phase_complete("recon", findings)
        reasoning = result["reasoning"]
        assert "1 CRITICAL" in reasoning
        assert "1 HIGH" in reasoning
        assert "1 MEDIUM" in reasoning

    def test_no_duplicate_exploit_capabilities(self):
        """Exploit capabilities should not be duplicated."""
        findings = [{"type": "RCE", "severity": "CRITICAL"}]
        result = MCPServer._fallback_phase_complete("deep_scan", findings)
        caps = result["next_capabilities"]
        # POST_EXPLOIT and EXPLOIT_CHAIN are already in deep_scan's map
        assert caps.count("EXPLOIT_CHAIN") == 1
        assert caps.count("POST_EXPLOIT") == 1


class TestBuildAttackGraph:
    """Tests for MCPServer._build_attack_graph()."""

    def setup_method(self) -> None:
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def make_server(self):
        return MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")

    def test_build_empty_graph(self):
        """Empty findings should produce an empty graph (no nodes)."""
        server = self.make_server()
        graph, skipped, findings = server._build_attack_graph("ENG-test", [])
        assert len(graph.nodes) == 0
        assert skipped == 0

    def test_build_from_valid_findings(self):
        """Valid findings should populate the graph."""
        server = self.make_server()
        findings_data = [
            {
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": "/api/users",
                "source_tool": "dalfox",
                "confidence": 0.8,
            },
            {
                "type": "SSRF",
                "severity": "CRITICAL",
                "endpoint": "/api/fetch",
                "source_tool": "nuclei",
                "confidence": 0.9,
            },
        ]
        graph, skipped, findings = server._build_attack_graph("ENG-test", findings_data)
        assert len(graph.nodes) >= 2  # Each finding creates at least 1 vuln node + 1 endpoint node
        assert skipped == 0

    def test_skips_invalid_findings(self):
        """Non-dict findings should be skipped and counted."""
        server = self.make_server()
        findings_data = [
            {"type": "XSS", "severity": "HIGH", "endpoint": "/xss", "source_tool": "test", "confidence": 0.5},
            None,  # invalid
            "not a dict",  # invalid
        ]
        graph, skipped, findings = server._build_attack_graph("ENG-test", findings_data)
        assert len(graph.nodes) >= 1
        assert skipped >= 2

    def test_build_detects_chains(self):
        """Findings matching a chain rule should produce detectable chains."""
        server = self.make_server()
        findings_data = [
            {
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": "/api/comments",
                "source_tool": "dalfox",
                "confidence": 0.85,
            },
            {
                "type": "CSRF",
                "severity": "MEDIUM",
                "endpoint": "/api/action",
                "source_tool": "nuclei",
                "confidence": 0.7,
            },
        ]
        graph, skipped, _ = server._build_attack_graph("ENG-chain-test", findings_data)
        chains = graph.find_chains()
        # XSS + CSRF should trigger chain_2 (XSS + CSRF → Account Takeover)
        chain_ids = [c["chain_id"] for c in chains]
        assert "chain_2" in chain_ids  # XSS + CSRF → ATO
        assert skipped == 0


class TestHandleAttackGraphSnapshot:
    """Tests for MCPServer.handle_get_attack_graph_snapshot()."""

    def setup_method(self) -> None:
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def make_server(self):
        return MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")

    def test_missing_engagement_id_returns_empty(self):
        """Without engagement_id, should return empty paths and zero metadata."""
        server = self.make_server()
        result = server.handle_get_attack_graph_snapshot({})
        assert result["paths"] == []
        assert result["metadata"]["totalPaths"] == 0
        assert result["metadata"]["totalFindings"] == 0
        assert result["metadata"]["highestRiskScore"] == 0
        assert result["metadata"]["chainsDetected"] == 0

    def test_returns_snapshot_structure(self):
        """Valid findings should return a properly structured snapshot."""
        server = self.make_server()
        findings_data = [
            {
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": "/search",
                "source_tool": "dalfox",
                "confidence": 0.85,
            },
            {
                "type": "SSRF",
                "severity": "CRITICAL",
                "endpoint": "/proxy",
                "source_tool": "nuclei",
                "confidence": 0.9,
            },
        ]
        result = server.handle_get_attack_graph_snapshot({
            "engagement_id": "ENG-snap-test",
            "findings": findings_data,
        })

        # Check top-level structure
        assert "paths" in result
        assert "metadata" in result
        assert len(result["paths"]) > 0

        # Check path structure (each path should have nodes, edges, risk_score)
        for path in result["paths"]:
            assert "risk_score" in path
            assert "nodes" in path
            assert "edges" in path
            assert isinstance(path["nodes"], list)
            assert isinstance(path["edges"], list)

            # Each node should have the required fields
            for node in path["nodes"]:
                assert "id" in node
                assert "type" in node
                assert "data" in node

        # Check metadata structure
        meta = result["metadata"]
        assert meta["totalPaths"] > 0
        assert meta["totalFindings"] > 0
        assert meta["highestRiskScore"] > 0

    def test_chains_are_reflected_in_metadata(self):
        """Chainable findings should propagate to chainsDetected metadata."""
        server = self.make_server()
        # XSS + CSRF should trigger chain_2
        findings_data = [
            {
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": "/comments",
                "source_tool": "dalfox",
                "confidence": 0.85,
            },
            {
                "type": "CSRF",
                "severity": "MEDIUM",
                "endpoint": "/action",
                "source_tool": "nuclei",
                "confidence": 0.7,
            },
        ]
        result = server.handle_get_attack_graph_snapshot({
            "engagement_id": "ENG-chain-snap",
            "findings": findings_data,
        })

        assert result["metadata"]["chainsDetected"] >= 1

        # At least one path should have chain_id and chain_name enriched
        has_chain_enrichment = any(
            p.get("chain_id") and p.get("chain_name")
            for p in result["paths"]
        )
        assert has_chain_enrichment, "No paths were enriched with chain metadata"

    def test_missing_engagement_id_via_params(self):
        """Empty engagement_id in params should return empty result."""
        server = self.make_server()
        result = server.handle_get_attack_graph_snapshot({"engagement_id": ""})
        assert result["paths"] == []

    def test_snapshot_with_single_finding(self):
        """A single finding should still produce a valid snapshot."""
        server = self.make_server()
        findings_data = [
            {
                "type": "SQL_INJECTION",
                "severity": "CRITICAL",
                "endpoint": "/api/login",
                "source_tool": "sqlmap",
                "confidence": 0.95,
            },
        ]
        result = server.handle_get_attack_graph_snapshot({
            "engagement_id": "ENG-single",
            "findings": findings_data,
        })
        assert len(result["paths"]) >= 1
        assert result["metadata"]["highestRiskScore"] >= 0
        assert result["metadata"]["chainsDetected"] == 0  # Single finding can't form a chain


class TestHandlePhaseComplete:
    """Tests for MCPServer.handle_phase_complete().

    Verifies error handling and fallback behavior. LLM integration tests
    require a live API key and are not included here.
    """

    def setup_method(self) -> None:
        """Patch DNS to prevent hang during MCPServer init."""
        import mcp_server as ms
        self._orig_getaddrinfo = ms.socket.getaddrinfo
        ms.socket.getaddrinfo = lambda *_a, **_kw: None

    def teardown_method(self) -> None:
        """Restore original DNS."""
        import mcp_server as ms
        ms.socket.getaddrinfo = self._orig_getaddrinfo

    def make_server(self):
        return MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")

    def test_missing_engagement_id(self):
        """Without engagement_id, should return error with stop=True."""
        server = self.make_server()
        result = server.handle_phase_complete({
            "phase": "scan",
            "target": "http://test.com",
        })
        assert result["stop"] is True
        assert "No engagement_id" in result["reasoning"]

    def test_falls_back_on_no_llm_client(self, mocker):
        """When LLMClient() fails, should use _fallback_phase_complete."""
        server = self.make_server()

        mocker.patch("mcp_server.LLMClient", side_effect=Exception("No API key"))
        result = server.handle_phase_complete({
            "engagement_id": "ENG-001",
            "phase": "scan",
        })

        assert "DEEP_SCAN" in result["next_capabilities"]
        assert result["stop"] is False
        assert "Fallback" in result["reasoning"]

    def test_falls_back_when_llm_unavailable(self, mocker):
        """When llm_client.is_available() is False, should use fallback."""
        server = self.make_server()

        mock_client = mocker.MagicMock()
        mock_client.is_available.return_value = False
        mocker.patch("mcp_server.LLMClient", return_value=mock_client)

        result = server.handle_phase_complete({
            "engagement_id": "ENG-002",
            "phase": "deep_scan",
        })

        assert "POST_EXPLOIT" in result["next_capabilities"]
        assert "Fallback" in result["reasoning"]

    def test_passes_findings_to_fallback_on_llm_failure(self, mocker):
        """Findings should be passed to fallback when LLM is unavailable."""
        server = self.make_server()
        findings = [{"type": "RCE", "severity": "CRITICAL"}]

        mock_client = mocker.MagicMock()
        mock_client.is_available.return_value = False
        mocker.patch("mcp_server.LLMClient", return_value=mock_client)

        result = server.handle_phase_complete({
            "engagement_id": "ENG-003",
            "phase": "recon",
            "findings": findings,
        })

        # Critical findings should propagate through fallback
        assert "EXPLOIT_CHAIN" in result["next_capabilities"]
        assert "POST_EXPLOIT" in result["next_capabilities"]

    def test_successful_llm_path(self, mocker):
        """When LLM is available and works, should return LLM result."""
        server = self.make_server()

        mock_client = mocker.MagicMock()
        mock_client.is_available.return_value = True
        mocker.patch("mcp_server.LLMClient", return_value=mock_client)

        # Mock the ReActAgent.plan_next_phase to return a canned result
        expected = {
            "next_capabilities": ["SQLI_DETECTION", "XSS_DETECTION"],
            "reasoning": "LLM found SQL patterns requiring deeper inspection",
            "stop": False,
        }
        mocker.patch(
            "mcp_server.ReActAgent.plan_next_phase",
            return_value=expected,
        )

        result = server.handle_phase_complete({
            "engagement_id": "ENG-004",
            "phase": "scan",
            "target": "http://test.com",
            "findings": [{"type": "SQLI", "severity": "HIGH"}],
        })

        assert result["next_capabilities"] == ["SQLI_DETECTION", "XSS_DETECTION"]
        assert "LLM found" in result["reasoning"]
        assert result["stop"] is False

    def test_llm_exception_falls_back(self, mocker):
        """When plan_next_phase raises, should fall back."""
        server = self.make_server()

        mock_client = mocker.MagicMock()
        mock_client.is_available.return_value = True
        mocker.patch("mcp_server.LLMClient", return_value=mock_client)

        mocker.patch(
            "mcp_server.ReActAgent.plan_next_phase",
            side_effect=Exception("LLM timeout"),
        )

        result = server.handle_phase_complete({
            "engagement_id": "ENG-005",
            "phase": "scan",
        })

        assert "DEEP_SCAN" in result["next_capabilities"]
        assert "Fallback" in result["reasoning"]

    def test_phase_complete_with_report_stops(self, mocker):
        """report phase should stop the assessment even via handle_phase_complete."""
        server = self.make_server()

        mocker.patch("mcp_server.LLMClient", side_effect=Exception("No API key"))
        result = server.handle_phase_complete({
            "engagement_id": "ENG-006",
            "phase": "report",
        })

        assert result["next_capabilities"] == []
        assert result["stop"] is True


class TestWorkerToolStatePublishedOverMCP:
    """The planner is TypeScript; only this server knows what can run.

    Phase selection happens in `Argus-Tui/.../planner`, so a worker-side
    `phases=[]` had no effect: the run still dispatched dnsx and gospider (both
    deliberately disabled) and tools whose binary is not installed, collecting a
    usage error for each. `list_tools` is the channel that fixes that, so its
    payload has to carry the worker's verdict.
    """

    @staticmethod
    def _server():
        return MCPServer()  # default tools_dir → declarative registry overlaid

    def test_every_entry_states_whether_it_is_disabled(self):
        tools = self._server().get_tools()
        assert tools, "the default registry must not be empty"
        for entry in tools:
            assert "disabled" in entry, entry["name"]
            assert isinstance(entry["disabled"], bool), entry["name"]

    def test_a_tool_with_no_phase_states_the_real_reason(self, tmp_path, monkeypatch):
        """The planner prints disabled_reason verbatim into the run log.

        masscan and shuffledns used to be the live examples here; both are
        runnable now, so the contract is exercised against an isolated
        definition instead of a shipped tool that would have to be disabled
        again to satisfy it.
        """
        import yaml

        import mcp_server as ms

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        spec = {
            "name": "needs-root",
            "command": "needs-root",
            "disabled": True,
            "disabled_reason": "requires root or CAP_NET_RAW",
        }
        (tmp_path / "root.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")

        by_name = {
            t["name"]: t for t in ms.MCPServer(tools_dir=str(tmp_path)).get_tools()
        }

        entry = by_name["needs-root"]
        assert entry["disabled"] is True
        assert entry["disabled_reason"] == "requires root or CAP_NET_RAW"
        assert "no execution phase" not in entry["disabled_reason"]

    def test_dnsx_and_gospider_are_runnable_again(self):
        """Both were disabled for fixable reasons and are now provisioned.

        dnsx needed a resolver list and a domain file (the definition runs
        dnsx_shim.py, which supplies both); gospider's older build segfaulted
        and v1.1.6 does not, so its recon phase is back.
        """
        from tools.tool_utils import is_tool_available

        if not all(is_tool_available(name) for name in ("dnsx", "gospider")):
            pytest.skip("dnsx/gospider are not installed on this host")
        by_name = {t["name"]: t for t in self._server().get_tools()}
        for name in ("dnsx", "gospider"):
            entry = by_name[name]
            assert entry["disabled"] is False, (name, entry.get("disabled_reason"))
            assert "disabled_reason" not in entry, name
            assert "recon" in entry["phases"], name

    def test_a_runnable_tool_is_not_disabled(self):
        from tools.tool_utils import is_tool_available

        names = ("httpx", "nuclei", "katana", "nmap")
        if not all(is_tool_available(name) for name in names):
            pytest.skip("one or more scanners are not installed on this host")
        by_name = {t["name"]: t for t in self._server().get_tools()}
        for name in names:
            assert by_name[name]["disabled"] is False, name
            assert "disabled_reason" not in by_name[name], name

    def test_declarative_only_tools_are_registered(self):
        """These exist only as inline entries in tool_definitions.py.

        `_load_yaml_tools()` reads tools/definitions/*.yaml, which has no file
        for them, so the MCP registry never knew them and
        `call_tool("credential_replay")` returned "Unknown tool".
        """
        names = {t["name"] for t in self._server().get_tools()}
        for name in ("credential_replay", "post_exploitation", "internal_probe"):
            assert name in names, name

    def test_pipeline_steps_are_disabled_and_flagged(self):
        """An in-process step can never be dispatched as a subprocess."""
        by_name = {t["name"]: t for t in self._server().get_tools()}
        for name in ("credential_replay", "internal_probe", "attack-graph"):
            entry = by_name[name]
            assert entry["pipeline_step"] is True, name
            assert entry["disabled"] is True, name
            assert "pipeline step" in entry["disabled_reason"], name

    def test_availability_reflects_the_execution_path(self):
        import shutil

        from mcp_server import _augmented_tool_path
        from tools.tool_utils import is_python_console_script, resolve_tool_binary

        by_name = {t["name"]: t for t in self._server().get_tools()}
        for entry in by_name.values():
            assert isinstance(entry["available"], bool), entry["name"]
        # `available` must agree with the PATH execution actually receives.
        # venv/bin/httpx is the *Python* HTTPX CLI, which is why the augmented
        # path puts ~/go/bin first — checking a different PATH than the one the
        # subprocess gets is what made the availability report lie before.
        expected = resolve_tool_binary("httpx") is not None
        assert by_name["httpx"]["available"] is expected
        # `shutil.which` alone is not the oracle either: on a host that only
        # has the pip console script it finds venv/bin/httpx and calls the tool
        # available, while execution rejects that shadow as native-only.
        shadow = shutil.which("httpx", path=_augmented_tool_path())
        shadowed = shadow is not None and is_python_console_script(shadow)
        if shadowed and expected is False:
            assert by_name["httpx"]["available"] is False

    def test_a_missing_binary_is_reported_unavailable(self, mocker):
        mocker.patch("mcp_server.resolve_tool_binary", return_value=None)
        MCPServer._binary_cache.clear()
        try:
            server = MCPServer()
            by_name = {t["name"]: t for t in server.get_tools()}
            assert by_name["httpx"]["available"] is False
        finally:
            MCPServer._binary_cache.clear()


class TestRequiredEnvDisablesATool:
    """A tool whose API key is unset can only fail.

    chaos/uncover/github-endpoints read their credential from the environment,
    so with none configured every run collected "PDCP_API_KEY not specified"
    and similar. Publishing them as disabled stops the planner scheduling them.
    """

    def _server_with_env(self, mocker, name, required_env, present):
        import tool_definitions

        # Isolate: build a server whose declarative registry has one tool with a
        # required_env entry. Using the live registry would depend on the
        # developer's own environment.
        declared = tool_definitions.TOOLS[name]
        mocker.patch.dict(
            tool_definitions.TOOLS,
            {name: replace(declared, required_env=tuple(required_env))},
        )
        if present:
            mocker.patch.dict(os.environ, {present: "set"})
        else:
            mocker.patch.dict(os.environ, {}, clear=False)
            os.environ.pop(required_env[0], None)
        server = MCPServer()
        return {t["name"]: t for t in server.get_tools()}[name]

    def test_missing_env_marks_the_tool_disabled(self, mocker):
        entry = self._server_with_env(mocker, "chaos", ["ARGUS_TEST_UNSET_KEY"], None)
        assert entry["disabled"] is True
        assert "ARGUS_TEST_UNSET_KEY" in entry["disabled_reason"]

    def test_present_env_leaves_the_tool_dispatchable(self, mocker):
        entry = self._server_with_env(mocker, "chaos", ["ARGUS_TEST_SET_KEY"], "ARGUS_TEST_SET_KEY")
        assert entry["disabled"] is False

    def test_missing_required_env_refuses_execution_without_spawning(
        self, mocker, monkeypatch
    ):
        import mcp_server as ms

        monkeypatch.delenv("ARGUS_TEST_UNSET_KEY", raising=False)
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="needs-key",
                command="needs-key",
                required_env=("ARGUS_TEST_UNSET_KEY",),
            )
        )
        spawn = mocker.patch("tools.bounded_process.run_bounded")

        result = server.call_tool("needs-key")

        assert result["isError"] is True
        assert "ARGUS_TEST_UNSET_KEY" in result["content"][0]["text"]
        spawn.assert_not_called()

    def test_a_required_env_value_reaches_the_intended_child(
        self, monkeypatch
    ):
        import sys

        import mcp_server as ms

        monkeypatch.setenv("ARGUS_TEST_REQUIRED_KEY", "required-value")
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="required-env-probe",
                command=sys.executable,
                args=[
                    "-c",
                    "import os; print(os.environ.get('ARGUS_TEST_REQUIRED_KEY', ''))",
                ],
                required_env=("ARGUS_TEST_REQUIRED_KEY",),
            )
        )

        result = server.call_tool("required-env-probe")

        assert result["isError"] is False
        assert "required-value" in result["content"][0]["text"]

    def test_missing_optional_env_does_not_disable_the_tool(self, monkeypatch):
        import mcp_server as ms

        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="optional-env-tool",
                command="optional-env-tool",
                optional_env=("GITHUB_TOKEN",),
            )
        )

        entry = {t["name"]: t for t in server.get_tools()}["optional-env-tool"]

        assert entry["disabled"] is False
        assert "disabled_reason" not in entry
        assert entry["optional_env"] == ["GITHUB_TOKEN"]

    def test_optional_env_reaches_only_the_declaring_tool(self, monkeypatch):
        import sys

        import mcp_server as ms

        token = "ghp_argus_probe_token"
        monkeypatch.setenv("GITHUB_TOKEN", token)
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        probe = [
            "-c",
            "import os; print(os.environ.get('GITHUB_TOKEN', ''))",
        ]
        server.register_tool(
            ms.ToolDefinition(
                name="github-env-probe",
                command=sys.executable,
                args=probe,
                optional_env=("GITHUB_TOKEN",),
            )
        )
        server.register_tool(
            ms.ToolDefinition(
                name="unrelated-env-probe",
                command=sys.executable,
                args=probe,
            )
        )

        declared = server.call_tool("github-env-probe")
        unrelated = server.call_tool("unrelated-env-probe")

        assert token in declared["content"][0]["text"]
        assert token not in unrelated["content"][0]["text"]
        assert token not in str(declared.get("meta", {}))
        assert token not in str(unrelated.get("meta", {}))


class TestMcpToolEnvironmentIsolation:
    """A tool child receives process plumbing plus only its declared credentials.

    The MCP path used to copy the whole parent environment and then remove a
    fixed ``BLOCKED_ENV_VARS`` list. Any sensitive variable missing from that
    list — the documented ``CYBER_MODEL_API_KEY``, a ``DB_PASSWORD``, a
    ``STRIPE_SECRET_KEY`` — therefore reached scanners that never declared it.
    The child environment is now built from scratch (`OPERATIONAL_ENV_VARS`
    plus the definition's own required/optional names), and every test here
    inspects the environment a real local fixture child actually received.
    No network requests and no real credentials: the values are throwaway
    fixture strings.
    """

    FIXTURE = Path(__file__).resolve().parent / "fixtures" / "env_dump.py"

    def _child_env(
        self,
        *,
        name="env-fixture",
        required_env=(),
        optional_env=(),
        arguments=None,
        engagement_id=None,
    ):
        import json
        import sys

        import mcp_server as ms

        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name=name,
                command=sys.executable,
                args=[str(self.FIXTURE)],
                parameters=[],
                required_env=tuple(required_env),
                optional_env=tuple(optional_env),
            )
        )

        result = server.call_tool(
            name,
            dict(arguments or {}),
            cache_mode="no_cache",
            engagement_id=engagement_id,
        )

        assert result["isError"] is False, result
        payload = json.loads(result["content"][0]["text"].strip().splitlines()[-1])
        return payload["env"]

    def test_undeclared_sensitive_parent_variables_never_reach_a_child(self, monkeypatch):
        import json

        secrets = {
            "CYBER_MODEL_API_KEY": "cyber-fixture-undeclared",
            "DB_PASSWORD": "db-fixture-undeclared",
            "STRIPE_SECRET_KEY": "stripe-fixture-undeclared",
        }
        for _name, _value in secrets.items():
            monkeypatch.setenv(_name, _value)

        env = self._child_env()

        for _name, _value in secrets.items():
            assert _name not in env, f"{_name} leaked into an unrelated child"
            assert _value not in json.dumps(env)
        # Operational plumbing still reaches the child.
        assert env["PATH"]
        if os.environ.get("HOME"):
            assert env["HOME"] == os.environ["HOME"]

    def test_undeclared_vcs_and_provider_tokens_never_reach_a_child(self, monkeypatch):
        import json

        secrets = {
            "GITHUB_TOKEN": "ghp_fixture_undeclared",
            "OPENAI_API_KEY": "sk-fixture-undeclared",
            "AWS_SECRET_ACCESS_KEY": "aws-fixture-undeclared",
            "ARGUS_AUTH_BEARER": "identity-fixture-undeclared",
            "UNRELATED_SETTING": "plain-fixture-undeclared",
        }
        for _name, _value in secrets.items():
            monkeypatch.setenv(_name, _value)

        env = self._child_env()

        for _name, _value in secrets.items():
            assert _name not in env, f"{_name} leaked into an unrelated child"
            assert _value not in json.dumps(env)

    def test_declared_optional_credential_reaches_only_its_child(self, monkeypatch):
        token = "ghp_fixture_declared_optional"
        monkeypatch.setenv("GITHUB_TOKEN", token)

        declared = self._child_env(optional_env=("GITHUB_TOKEN",))
        unrelated = self._child_env(name="unrelated-env-fixture")

        assert declared["GITHUB_TOKEN"] == token
        assert "GITHUB_TOKEN" not in unrelated

    def test_declared_required_credential_reaches_its_child(self, monkeypatch):
        value = "fixture-required-value"
        monkeypatch.setenv("ARGUS_TEST_REQUIRED_KEY", value)

        env = self._child_env(required_env=("ARGUS_TEST_REQUIRED_KEY",))

        assert env["ARGUS_TEST_REQUIRED_KEY"] == value

    def test_missing_optional_credential_does_not_prevent_spawning(self, monkeypatch, tmp_path):
        marker = tmp_path / "spawned"
        monkeypatch.setenv("ARGUS_ENV_FIXTURE_MARKER", str(marker))
        monkeypatch.delenv("ARGUS_TEST_MISSING_OPTIONAL_XYZ", raising=False)

        env = self._child_env(
            optional_env=("ARGUS_TEST_MISSING_OPTIONAL_XYZ", "ARGUS_ENV_FIXTURE_MARKER"),
        )

        assert marker.exists(), "a missing optional credential must not prevent the spawn"
        assert "ARGUS_TEST_MISSING_OPTIONAL_XYZ" not in env

    def test_missing_required_credential_still_refuses_before_spawning(
        self, monkeypatch, tmp_path
    ):
        import sys

        import mcp_server as ms

        monkeypatch.delenv("ARGUS_TEST_UNSET_KEY", raising=False)
        marker = tmp_path / "spawned"
        monkeypatch.setenv("ARGUS_ENV_FIXTURE_MARKER", str(marker))
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="missing-required-env-fixture",
                command=sys.executable,
                args=[str(self.FIXTURE)],
                parameters=[],
                required_env=("ARGUS_TEST_UNSET_KEY",),
                optional_env=("ARGUS_ENV_FIXTURE_MARKER",),
            )
        )

        result = server.call_tool(
            "missing-required-env-fixture", {}, cache_mode="no_cache"
        )

        assert result["isError"] is True
        assert "ARGUS_TEST_UNSET_KEY" in result["content"][0]["text"]
        # The fixture writes this marker when it runs: absent proves no spawn.
        assert not marker.exists()

    def test_authorized_identity_overlay_still_applies(self, monkeypatch):
        import json

        from agent import auth_env

        inherited = "inherited-identity-fixture-must-not-leak"
        monkeypatch.setenv("ARGUS_AUTH_BEARER", inherited)
        auth_env.clear()
        auth_env.register_identity(
            "alice@example.com",
            headers={"Authorization": "Bearer alice-fixture"},
            cookies={"session": "alice-fixture-cookie"},
            bearer="alice-fixture-bearer",
            csrf_token="alice-fixture-csrf",
            engagement_id="eng-fixture",
        )
        try:
            env = self._child_env(
                name="llm_polyglot",
                arguments={"identity": "alice@example.com"},
                engagement_id="eng-fixture",
            )
        finally:
            auth_env.clear()

        assert json.loads(env["ARGUS_AUTH_HEADERS"]) == {
            "Authorization": "Bearer alice-fixture"
        }
        assert json.loads(env["ARGUS_AUTH_COOKIES"]) == {"session": "alice-fixture-cookie"}
        assert env["ARGUS_AUTH_BEARER"] == "alice-fixture-bearer"
        assert env["ARGUS_CSRF_TOKEN"] == "alice-fixture-csrf"
        # The inherited value must not survive alongside the authorized one.
        assert inherited not in json.dumps(env)

    def test_parent_environment_values_are_not_mutated(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_fixture_parent_untouched")
        monkeypatch.setenv("CYBER_MODEL_API_KEY", "cyber-fixture-parent-untouched")
        before = dict(os.environ)

        self._child_env(optional_env=("GITHUB_TOKEN",))

        assert dict(os.environ) == before


class TestDisabledFlagInYaml:
    """`disabled: true` is the only way a YAML file can express `phases=[]`.

    An empty `phases:` key is falsy, so the generator re-derived phases from
    capabilities — which is how a deliberately-disabled tool got scheduled.
    """

    def test_generator_emits_no_phases_for_a_disabled_yaml_tool(self):
        from scripts.generate_tool_defs import _build_tool_registration

        registration = _build_tool_registration({
            "name": "disabled-tool",
            "description": "nope",
            "command": "disabled-tool",
            "capabilities": ["web_recon"],
            "disabled": True,
        })
        assert "phases=[]" in registration

    def test_generator_derives_phases_when_not_disabled(self):
        from scripts.generate_tool_defs import _build_tool_registration

        registration = _build_tool_registration({
            "name": "enabled-tool",
            "description": "yes",
            "command": "enabled-tool",
            "capabilities": ["web_recon"],
        })
        assert 'phases=["recon"]' in registration

    def test_generator_treats_legacy_enabled_false_as_disabled(self):
        """`enabled: false` must not fall through to phase derivation."""
        from scripts.generate_tool_defs import _build_tool_registration

        registration = _build_tool_registration({
            "name": "legacy-off",
            "description": "nope",
            "command": "legacy-off",
            "capabilities": ["web_recon"],
            "enabled": False,
        })
        assert "phases=[]" in registration
        assert "disabled_reason=" in registration

    def test_generator_keeps_an_explicit_disabled_reason(self):
        from scripts.generate_tool_defs import _build_tool_registration

        registration = _build_tool_registration({
            "name": "off",
            "description": "nope",
            "command": "off",
            "disabled": True,
            "disabled_reason": "requires root",
        })
        assert "requires root" in registration

    def test_generator_default_reason_matches_the_runtime(self):
        import mcp_server
        from scripts.generate_tool_defs import DEFAULT_DISABLED_REASON

        assert DEFAULT_DISABLED_REASON == mcp_server.DEFAULT_DISABLED_REASON

    def test_generator_emits_optional_env(self):
        from scripts.generate_tool_defs import _build_tool_registration

        registration = _build_tool_registration({
            "name": "optional-env-tool",
            "description": "yes",
            "command": "optional-env-tool",
            "capabilities": ["web_recon"],
            "optional_env": ["GITHUB_TOKEN"],
        })
        assert 'optional_env=("GITHUB_TOKEN",)' in registration

    def test_shuffledns_and_masscan_were_re_enabled_deliberately(self):
        """b305ed84 re-enabled both behind shims; this pins that state.

        This test asserted `phases == []` long after the fix that made both
        runnable, so it only passed against a registry that had been rolled
        back. Disabling a working scanner to satisfy it would delete coverage,
        so it now fails if either is disabled again without a decision.
        """
        import tool_definitions

        for name in ("shuffledns", "masscan"):
            assert tool_definitions.TOOLS[name].phases == ["recon"], name
            assert tool_definitions.TOOLS[name].disabled_reason is None, name

    def test_api_key_tools_no_longer_gate_on_credentials(self):
        import tool_definitions

        # chaos/uncover/github-endpoints delegate to keyless sources (HackerTarget,
        # Shodan InternetDB, the public GitHub API), so a worker without API keys
        # runs them instead of skipping the capability.
        for name in ("chaos", "uncover", "github-endpoints"):
            assert tool_definitions.TOOLS[name].required_env == (), name
        assert tool_definitions.TOOLS["github-endpoints"].optional_env == (
            "GITHUB_TOKEN",
        )
        # The YAML definition is what the worker actually invokes.
        import pathlib

        import yaml

        definitions = pathlib.Path(__file__).resolve().parents[1] / "tools" / "definitions"
        for name in ("chaos", "uncover", "github-endpoints"):
            spec = yaml.safe_load((definitions / f"{name}.yaml").read_text())
            assert any("delegate_shim.py" in str(arg) for arg in spec["args"]), name
            assert not spec.get("required_env"), name
        github_spec = yaml.safe_load(
            (definitions / "github-endpoints.yaml").read_text()
        )
        assert github_spec.get("optional_env") == ["GITHUB_TOKEN"]


class TestDisabledToolState:
    """`disabled`/`disabled_reason` are canonical; `available` stays separate.

    A disabled tool must stay discoverable (the planner has to know the
    capability exists but cannot be scheduled), and its missing/installed
    binary is reported on `available` rather than being folded into the
    disablement verdict.
    """

    @staticmethod
    def _server(tmp_path, monkeypatch, spec):
        import yaml

        import mcp_server as ms

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        (tmp_path / "tool.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")
        return ms.MCPServer(tools_dir=str(tmp_path))

    def test_legacy_enabled_false_is_discoverable_as_disabled(self, tmp_path, monkeypatch):
        import mcp_server as ms

        server = self._server(tmp_path, monkeypatch, {
            "name": "legacy-off",
            "command": "legacy-off",
            "enabled": False,
        })

        entry = {t["name"]: t for t in server.get_tools()}["legacy-off"]
        assert entry["disabled"] is True
        assert entry["disabled_reason"] == ms.DEFAULT_DISABLED_REASON

    def test_calling_a_legacy_disabled_tool_returns_the_reason(self, tmp_path, monkeypatch):
        import mcp_server as ms

        server = self._server(tmp_path, monkeypatch, {
            "name": "legacy-off",
            "command": "legacy-off",
            "enabled": False,
        })

        result = server.call_tool("legacy-off")
        assert result["isError"] is True
        assert ms.DEFAULT_DISABLED_REASON in result["content"][0]["text"]

    def test_disabled_true_overrides_enabled_true(self, tmp_path, monkeypatch):
        server = self._server(tmp_path, monkeypatch, {
            "name": "both-flags",
            "command": "both-flags",
            "enabled": True,
            "disabled": True,
            "disabled_reason": "requires root",
        })

        entry = {t["name"]: t for t in server.get_tools()}["both-flags"]
        assert entry["disabled"] is True
        assert entry["disabled_reason"] == "requires root"

    def test_disabled_reason_survives_loading_and_serialization(self, tmp_path, monkeypatch):
        reason = "needs a public resolver list (-r)"
        server = self._server(tmp_path, monkeypatch, {
            "name": "off-with-reason",
            "command": "off-with-reason",
            "disabled": True,
            "disabled_reason": reason,
        })

        tool = server.get_tool("off-with-reason")
        assert tool.disabled_reason == reason
        serialized = tool.to_dict()
        assert serialized["disabled"] is True
        assert serialized["disabled_reason"] == reason
        assert {t["name"]: t for t in server.get_tools()}["off-with-reason"][
            "disabled_reason"
        ] == reason

    def test_calling_a_disabled_tool_returns_its_reason(self, tmp_path, monkeypatch):
        reason = "installed build segfaults"
        server = self._server(tmp_path, monkeypatch, {
            "name": "off-with-reason",
            "command": "off-with-reason",
            "disabled": True,
            "disabled_reason": reason,
        })

        result = server.call_tool("off-with-reason")
        assert result["isError"] is True
        assert reason in result["content"][0]["text"]

    def test_missing_binary_is_unavailable_not_disabled(self, monkeypatch):
        import mcp_server as ms

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        ms.MCPServer._binary_cache.clear()
        try:
            server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
            server.register_tool(
                ms.ToolDefinition(
                    name="ghost-tool-argus", command="ghost-tool-argus"
                )
            )
            entry = {t["name"]: t for t in server.get_tools()}["ghost-tool-argus"]
        finally:
            ms.MCPServer._binary_cache.clear()

        assert entry["disabled"] is False
        assert "disabled_reason" not in entry
        assert entry["available"] is False

    def test_installed_but_disabled_reports_both_states(self, monkeypatch):
        import sys

        import mcp_server as ms

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        ms.MCPServer._binary_cache.clear()
        try:
            server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
            server.register_tool(
                ms.ToolDefinition(
                    name="installed-off",
                    command=sys.executable,
                    disabled=True,
                    disabled_reason="installed but intentionally off",
                )
            )
            entry = {t["name"]: t for t in server.get_tools()}["installed-off"]
        finally:
            ms.MCPServer._binary_cache.clear()

        assert entry["disabled"] is True
        assert entry["disabled_reason"] == "installed but intentionally off"
        assert entry["available"] is True

    def test_a_disabled_tool_stays_discoverable(self, tmp_path, monkeypatch):
        """A deliberate disablement is reported, never hidden from the planner."""
        import yaml

        import mcp_server as ms

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        spec = {
            "name": "off-by-config",
            "command": "off-by-config",
            "disabled": True,
            "disabled_reason": "disabled by configuration",
        }
        (tmp_path / "off.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")

        entry = {
            t["name"]: t for t in ms.MCPServer(tools_dir=str(tmp_path)).get_tools()
        }["off-by-config"]

        assert entry["disabled"] is True
        assert entry["disabled_reason"]

    def test_masscan_and_shuffledns_stay_discoverable_and_runnable(self, monkeypatch):
        """b305ed84 provisioned both behind shims, so neither is disabled."""
        import mcp_server as ms

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        by_name = {t["name"]: t for t in ms.MCPServer().get_tools()}

        for name in ("masscan", "shuffledns"):
            assert name in by_name
            assert by_name[name]["disabled"] is False
            assert "disabled_reason" not in by_name[name]


class TestPythonScriptDefinitionsAreLoadable:
    def test_every_python_script_definition_loads_from_the_tools_tree(self):
        """A python3 definition whose script is outside tools/ is skipped.

        The check is directory-scoped (any .py under argus-workers/tools/), so
        adding a shim needs no edit to mcp_server.py; a missing script must
        still fail loudly here rather than becoming a silent skip.
        """
        import yaml

        definitions = Path(__file__).resolve().parents[1] / "tools" / "definitions"
        server = MCPServer(tools_dir=str(definitions))
        skipped = []
        for path in sorted(definitions.glob("*.yaml")):
            spec = yaml.safe_load(path.read_text()) or {}
            if spec.get("command") != "python3":
                continue
            if spec.get("disabled") or not spec.get("enabled", True):
                continue
            if spec.get("name") not in server._tools:
                skipped.append(f"{spec.get('name')} ({path.name})")
        assert not skipped, f"python3 definitions skipped by the worker: {skipped}"


class TestIntentClaimAttribution:
    """A tool run inside a claimed intent belongs to that intent's goal.

    The agent should never have to pass the goal itself: the server remembers
    the claim it handed out and stamps/forwards it.
    """

    @staticmethod
    def _server_with_claim(monkeypatch, *, goal_node_id="goal-1"):
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        # These tests are about claim attribution, not authorization. The
        # execution boundary now refuses an engagement-scoped call whose
        # authorization cannot be resolved, so declare the allowlist an operator
        # would have configured for this engagement.
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "t.example.com")

        class FakeRpc:
            def claim_intent(self, engagement_id, worker_id, **_kwargs):
                return {
                    "id": "intent-1",
                    "claim_token": "token-1",
                    "payload": {"goal_node_id": goal_node_id},
                }

            def worker_intent_package(self, engagement_id, intent_node_id):
                return {
                    "engagement_id": engagement_id,
                    "intent": {"id": intent_node_id},
                    "goal_node_id": goal_node_id,
                    "write_authority": "dispatcher-only",
                }

            def complete_intent(self, engagement_id, intent_node_id, **_kwargs):
                return {"intent": {"id": intent_node_id, "state": "concluded"}}

        monkeypatch.setattr(server, "_graph_worker_rpc", lambda: FakeRpc())
        claimed = server.handle_graph_claim_intent(
            {"engagement_id": "e-1", "worker_id": "w-1"}
        )
        assert claimed["intent"]["id"] == "intent-1"
        return server

    @staticmethod
    def _agent_tool(server):
        repo_root = Path(__file__).resolve().parents[1]
        tool = ToolDefinition(
            name="fake_agent_tool",
            command="python3",
            args=[str(repo_root / "tools" / "run_agent_tool.py"), "fake"],
            parameters=[{"name": "target", "type": "string"}],
        )
        server.register_tool(tool)
        return tool

    def test_call_tool_forwards_the_claimed_goal_to_run_agent_tool(
        self, monkeypatch
    ):
        server = self._server_with_claim(monkeypatch)
        self._agent_tool(server)

        captured = {}

        def fake_run(cmd, **_kwargs):
            from tools.bounded_process import BoundedProcessResult

            captured["cmd"] = cmd
            return BoundedProcessResult(0, stdout="ok", stderr="")

        monkeypatch.setattr("tools.bounded_process.run_bounded", fake_run)

        result = server.call_tool(
            "fake_agent_tool",
            {"target": "https://t.example.com"},
            engagement_id="e-1",
            cache_mode="no_cache",
        )

        assert result["isError"] is False
        cmd = captured["cmd"]
        assert "--goal-node-id" in cmd
        assert cmd[cmd.index("--goal-node-id") + 1] == "goal-1"
        assert cmd[cmd.index("--intent-node-id") + 1] == "intent-1"

    def test_completing_the_intent_stops_the_attribution(self, monkeypatch):
        server = self._server_with_claim(monkeypatch)
        self._agent_tool(server)
        server.handle_graph_complete_intent(
            {
                "engagement_id": "e-1",
                "intent_node_id": "intent-1",
                "claim_token": "token-1",
                "fact_description": "done",
            }
        )

        captured = {}

        def fake_run(cmd, **_kw):
            from tools.bounded_process import BoundedProcessResult

            captured.setdefault("cmd", cmd)
            return BoundedProcessResult(0, stdout="ok", stderr="")

        monkeypatch.setattr("tools.bounded_process.run_bounded", fake_run)

        server.call_tool(
            "fake_agent_tool",
            {"target": "https://t.example.com"},
            engagement_id="e-1",
            cache_mode="no_cache",
        )

        assert "--goal-node-id" not in captured["cmd"]

    def test_ambiguous_claims_attribute_nothing_without_a_worker_id(self, monkeypatch):
        server = self._server_with_claim(monkeypatch)
        server._record_intent_claim(
            engagement_id="e-1",
            worker_id="w-2",
            intent={"id": "intent-2", "payload": {"goal_node_id": "goal-2"}},
            package={"goal_node_id": "goal-2"},
        )

        assert server._claim_for_tool_call("e-1") is None
        assert server._claim_for_tool_call("e-1", "w-2")["goal_node_id"] == "goal-2"
        assert server._claim_for_tool_call("e-1", "w-1")["goal_node_id"] == "goal-1"

    def test_structured_findings_from_native_tools_are_stamped(self, monkeypatch):
        server = self._server_with_claim(monkeypatch)
        server.register_tool(
            ToolDefinition(
                name="nuclei",
                command="python3",
                args=["-c", "print('finding')"],
                parameters=[{"name": "target", "type": "string"}],
            )
        )
        from tools.bounded_process import BoundedProcessResult

        monkeypatch.setattr(
            "tools.bounded_process.run_bounded",
            lambda cmd, **_kw: BoundedProcessResult(
                returncode=0, stdout="finding", stderr=""
            ),
        )
        monkeypatch.setattr(
            "mcp_server.dispatch",
            lambda name, output, **_kw: [
                {"type": "XSS", "severity": "HIGH", "endpoint": "https://t/x"}
            ],
        )

        result = server.call_tool(
            "nuclei",
            {"target": "https://t.example.com"},
            engagement_id="e-1",
            cache_mode="no_cache",
        )

        structured = result["meta"]["data"]["structured"]
        assert structured[0]["goal_node_id"] == "goal-1"
        assert structured[0]["intent_node_id"] == "intent-1"

    def test_cached_results_are_reattributed_to_the_current_claim(self, monkeypatch):
        server = self._server_with_claim(monkeypatch)
        server.register_tool(
            ToolDefinition(name="cached_tool", command="python3", args=["-c", "1"])
        )
        monkeypatch.setattr(
            "mcp_server._mcp_cache.get",
            lambda _key: {
                "content": [],
                "isError": False,
                # The cache stores MCPToolResult.to_dict(), whose payload lives
                # under meta.data.
                "meta": {
                    "data": {
                        "structured": [
                            {
                                "type": "SQL_INJECTION",
                                "severity": "HIGH",
                                "endpoint": "u",
                            }
                        ]
                    }
                },
            },
        )

        result = server.call_tool(
            "cached_tool", {"target": "https://t.example.com"}, engagement_id="e-1"
        )

        assert result["meta"]["data"]["structured"][0]["goal_node_id"] == "goal-1"


class TestLauncherReadinessReporting:
    """`available` must describe the launcher, not merely `python3`.

    Regression: a Python tool was reported available whenever `python3`
    resolved. The launcher script it names and the engine it declares as a
    dependency were never inspected, so the planner scheduled scans that could
    only fail with a bare spawn error.
    """

    SCRIPT = "argus-workers/tools/scripts/delegate_shim.py"

    def _server(self, mocker, *, script_exists: bool, dependency: str | None):
        import sys

        import mcp_server as ms

        mocker.patch("mcp_server.MCPServer._BINARY_CACHE_MISS_TTL_SECS", 0)
        ms.MCPServer._binary_cache.clear()
        if script_exists:
            mocker.patch(
                "tools.tool_utils.resolve_launcher_script",
                return_value="/repo/" + self.SCRIPT,
            )
        else:
            mocker.patch("tools.tool_utils.resolve_launcher_script", return_value=None)
        mocker.patch(
            "mcp_server.MCPServer._binary_on_path",
            side_effect=lambda name: name == sys.executable or name == "python3",
        )
        mocker.patch(
            "tools.tool_utils.is_tool_available",
            side_effect=lambda name, *a, **kw: name != dependency,
        )

        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="launcher-probe",
                command=sys.executable,
                args=[self.SCRIPT, "--tool", "bandit"],
                parameters=[],
                dependencies=(dependency,) if dependency else (),
            )
        )
        return server

    def test_missing_launcher_script_is_unavailable(self, mocker):
        server = self._server(mocker, script_exists=False, dependency=None)

        entry = {t["name"]: t for t in server.get_tools()}["launcher-probe"]

        assert entry["available"] is False

    def test_missing_dependency_is_unavailable(self, mocker):
        server = self._server(mocker, script_exists=True, dependency="semgrep")

        entry = {t["name"]: t for t in server.get_tools()}["launcher-probe"]

        assert entry["available"] is False

    def test_a_provisioned_launcher_is_available(self, mocker):
        server = self._server(mocker, script_exists=True, dependency=None)

        entry = {t["name"]: t for t in server.get_tools()}["launcher-probe"]

        assert entry["available"] is True


class TestSuccessfulEmptyResultIsNotAFailure:
    """A clean exit with no output is success, never "could not launch".

    The two used to collapse together: a tool that printed nothing was counted
    as an error, while a tool whose launcher could not start was reported as a
    generic failure. They are distinct terminal outcomes.
    """

    def test_clean_exit_with_no_output_is_success_with_empty_data(self, mocker):
        import sys

        import mcp_server as ms

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="empty-result-probe",
                command=sys.executable,
                args=["-c", "import sys; sys.exit(0)"],
                parameters=[],
            )
        )

        result = server.call_tool("empty-result-probe", {}, cache_mode="no_cache")

        assert result["isError"] is False
        assert result["content"][0]["text"].strip() == ""
        assert result["meta"]["success"] is True

    def test_a_launcher_that_cannot_start_is_not_a_clean_empty_result(
        self, mocker
    ):
        import sys

        import mcp_server as ms

        mocker.patch("mcp_server.resolve_tool_binary", return_value=sys.executable)
        mocker.patch("tools.tool_utils.resolve_launcher_script", return_value=None)
        server = ms.MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ms.ToolDefinition(
                name="unlaunchable-probe",
                command=sys.executable,
                args=["argus-workers/tools/scripts/missing_xyz.py"],
                parameters=[],
            )
        )

        entry = {t["name"]: t for t in server.get_tools()}["unlaunchable-probe"]
        assert entry["available"] is False

        result = server.call_tool("unlaunchable-probe", {}, cache_mode="no_cache")

        assert result["isError"] is True
        assert result["content"][0]["text"].strip() != ""


class TestMCPWorkerPythonInterpreter:
    """MCP python3 launchers must use the server's own interpreter.

    Regression: a definition's literal `python3` resolved off PATH, which on
    this host selected a system interpreter without the repo's dependencies
    (`requests`, `httpx`). The call failed with ImportError inside the worker
    while a direct venv run succeeded.
    """

    def test_call_tool_runs_python3_definition_under_sys_executable(self, monkeypatch):
        import sys

        from mcp_server import MCPServer, ToolDefinition

        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )
        monkeypatch.setattr(
            "mcp_server.resolve_tool_binary", lambda *_a, **_kw: sys.executable
        )
        monkeypatch.setattr(
            "mcp_server.MCPServer._binary_on_path", lambda *_a, **_kw: sys.executable
        )
        server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
        server.register_tool(
            ToolDefinition(
                name="python-probe",
                command="python3",
                args=["-c", "print('ok')"],
                parameters=[],
            )
        )
        captured = {}

        def fake_run(cmd, **_kwargs):
            from tools.bounded_process import BoundedProcessResult

            captured["cmd"] = cmd
            return BoundedProcessResult(0, stdout="ok", stderr="")

        monkeypatch.setattr("tools.bounded_process.run_bounded", fake_run)

        result = server.call_tool("python-probe", {}, cache_mode="no_cache")

        assert result["isError"] is False
        assert captured["cmd"][0] == sys.executable
        assert captured["cmd"][0] != "python3"
