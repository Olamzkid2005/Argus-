"""Tests for tool_definitions.py — TOOLS registry, helpers, and gate evaluation."""

from pathlib import Path
from unittest.mock import patch

import pytest

from tool_definitions import (
    _AGENT_INTERNAL_TOOLS,
    _PIPELINE_STEP_TOOLS,
    _YAML_DEFINED,
    ALL_PHASES,
    TOOLS,
    SignalQuality,
    ToolDefinition,
    ToolParameter,
    ToolRequires,
    _register,
    build_mcp_tool_definitions,
    build_phase_tools_dict,
    evaluate_gate,
    get_phase_tool_names,
    get_tool,
    get_tools_for_phase,
    is_agent_internal_tool,
    is_pipeline_step,
    is_tool_available,
    tool_classification,
    tool_unavailability_reason,
)


class TestSignalQuality:
    def test_values(self):
        assert SignalQuality.CONFIRMED.value == "confirmed"
        assert SignalQuality.PROBABLE.value == "probable"
        assert SignalQuality.CANDIDATE.value == "candidate"


class TestToolRequires:
    def test_defaults(self):
        req = ToolRequires()
        assert req.tech_contains == []
        assert req.recon_signals == []
        assert req.target_scheme is None

    def test_full(self):
        req = ToolRequires(
            tech_contains=["python"], recon_signals=["has_api"], target_scheme="https"
        )
        assert req.tech_contains == ["python"]
        assert req.recon_signals == ["has_api"]
        assert req.target_scheme == "https"


class TestToolParameter:
    def test_defaults(self):
        p = ToolParameter(name="target", description="Target URL")
        assert p.name == "target"
        assert p.required is False
        assert p.flag is None
        assert p.default is None
        assert p.enum is None


class TestToolDefinition:
    def test_minimal(self):
        td = ToolDefinition(name="test", description="A test tool")
        assert td.name == "test"
        assert td.description == "A test tool"
        assert td.phases == []
        assert td.timeout == 300
        assert td.parallel_safe is True
        assert td.signal_quality == SignalQuality.CANDIDATE

    def test_frozen(self):
        td = ToolDefinition(name="test", description="test")
        with pytest.raises(AttributeError):
            td.name = "new-name"  # frozen dataclass


class TestTOOLSRegistry:
    def test_nuclei_registered(self):
        assert "nuclei" in TOOLS
        assert TOOLS["nuclei"].description != ""
        assert "scan" in TOOLS["nuclei"].phases

    def test_httpx_registered(self):
        assert "httpx" in TOOLS
        assert "recon" in TOOLS["httpx"].phases

    def test_all_phases_covered(self):
        """Every phase should have at least one tool registered."""
        tools_by_phase = {}
        for name, td in TOOLS.items():
            for phase in td.phases:
                tools_by_phase.setdefault(phase, []).append(name)
        for phase in ALL_PHASES:
            assert phase in tools_by_phase, f"Phase {phase} has no tools"

    def test_tool_names_unique(self):
        assert len(TOOLS) == len({t.name for t in TOOLS.values()})

    def test_metadata_on_nuclei(self):
        td = TOOLS["nuclei"]
        assert td.metadata is not None
        assert td.metadata.vendor == "projectdiscovery"
        assert td.metadata.homepage is not None


class TestGetTool:
    def test_returns_none_for_missing(self):
        assert get_tool("nonexistent_tool_xyz") is None

    def test_returns_tool(self):
        td = get_tool("nuclei")
        assert td is not None
        assert td.name == "nuclei"


class TestIsToolAvailable:
    def test_agent_internal_always_available(self):
        """register and login are agent-internal tools."""
        assert is_tool_available("register") is True
        assert is_tool_available("login") is True

    def test_unknown_tool_not_available(self):
        assert is_tool_available("__nonexistent_binary_xyz__") is False


class TestGetToolsForPhase:
    def test_recon_returns_tools(self):
        with patch("tool_definitions.is_tool_available", return_value=True):
            tools = get_tools_for_phase("recon")
            assert len(tools) > 0
            names = [t.name for t in tools]
            assert "httpx" in names

    def test_report_returns_tools(self):
        with patch("tool_definitions.is_tool_available", return_value=True):
            tools = get_tools_for_phase("report")
            assert len(tools) > 0
            names = [t.name for t in tools]
            assert "report-generator" in names

    def test_phase_empty_not_in_error(self):
        """A tool with no execution phase must not appear in any phase."""
        with patch("tool_definitions.is_tool_available", return_value=True):
            names = []
            for phase in ALL_PHASES:
                names.extend(t.name for t in get_tools_for_phase(phase))
            # masscan is enabled (shim falls back to naabu unprivileged),
            # so it now has a recon phase like the other port scanners.
            assert "masscan" in names
            # nmap is enabled now that its XML parser is in the registry.
            assert "nmap" in names


class TestGetPhaseToolNames:
    def test_recon(self):
        with patch("tool_definitions.is_tool_available", return_value=True):
            names = get_phase_tool_names("recon")
            assert isinstance(names, list)
            assert len(names) > 0

    def test_scan(self):
        with patch("tool_definitions.is_tool_available", return_value=True):
            names = get_phase_tool_names("scan")
            assert isinstance(names, list)
            assert "nuclei" in names


class TestBuildPhaseToolsDict:
    def test_has_all_phases(self):
        with patch("tool_definitions.is_tool_available", return_value=True):
            d = build_phase_tools_dict()
            for phase in ALL_PHASES:
                assert phase in d, f"Missing phase: {phase}"
                assert isinstance(d[phase], list)

    def test_recon_nonempty(self):
        with patch("tool_definitions.is_tool_available", return_value=True):
            d = build_phase_tools_dict()
            assert len(d["recon"]) > 0


class TestEvaluateGate:
    def test_no_requires_always_true(self):
        """Tools with no requires gate should always run."""
        assert evaluate_gate("nuclei", None) is True

    def test_no_tool_definition_returns_true(self):
        assert evaluate_gate("nonexistent", None) is True

    def test_tech_contains_matches(self):
        class MockReconContext:
            tech_stack = ["python", "django"]
            target_url = "https://example.com"
            has_api = True

        assert evaluate_gate("bandit", MockReconContext()) is True

    def test_tech_contains_no_match(self):
        class MockReconContext:
            tech_stack = ["javascript", "node"]
            target_url = "https://example.com"
            has_api = True

        assert evaluate_gate("bandit", MockReconContext()) is False

    def test_target_scheme_matches(self):
        class MockReconContext:
            target_url = "https://example.com"
            tech_stack = []
            has_api = True

        assert evaluate_gate("testssl", MockReconContext()) is True

    def test_target_scheme_no_match(self):
        class MockReconContext:
            target_url = "http://example.com"
            tech_stack = []
            has_api = True

        assert evaluate_gate("testssl", MockReconContext()) is False

    def test_recon_signals_all_true(self):
        class MockReconContext:
            has_api = True
            has_login_page = True
            tech_stack = []

        assert evaluate_gate("jwt_tool", MockReconContext()) is True

    def test_recon_signals_one_false(self):
        class MockReconContext:
            has_api = False
            has_login_page = True
            tech_stack = []

        assert evaluate_gate("jwt_tool", MockReconContext()) is False


class TestBuildMCPToolDefinitions:
    def test_returns_list(self):
        mcp_tools = build_mcp_tool_definitions()
        assert isinstance(mcp_tools, list)
        assert len(mcp_tools) > 0

    def test_has_nuclei(self):
        mcp_tools = build_mcp_tool_definitions()
        names = [t.name for t in mcp_tools]
        assert "nuclei" in names


class TestReregistrationKeepsGeneratedFields:
    """A hand-written entry must not drop what the YAML definition carried.

    The generated definitions are imported before the hand-written ones, so a
    later `_register()` of the same name used to replace them wholesale. That
    stripped the `binary` (`python3` for the in-process launchers) and made the
    MCP bridge skip the tool as "unavailable" because PATH has no binary named
    after it.
    """

    def test_missing_binary_and_args_are_inherited(self):
        name = "__test_reregister_keep__"
        try:
            _register(
                ToolDefinition(
                    name=name,
                    description="from yaml",
                    binary="python3",
                    default_args=["argus-workers/tools/run_agent_tool.py", name],
                )
            )
            _register(ToolDefinition(name=name, description="hand-written"))

            td = TOOLS[name]
            assert td.binary == "python3"
            assert td.default_args == ["argus-workers/tools/run_agent_tool.py", name]
            # Everything else still comes from the later registration.
            assert td.description == "hand-written"
        finally:
            TOOLS.pop(name, None)

    def test_command_only_survives_reregistration(self):
        name = "__test_reregister_command_only__"
        try:
            _register(
                ToolDefinition(
                    name=name,
                    description="from yaml",
                    command_only=True,
                )
            )
            _YAML_DEFINED.add(name)
            _register(ToolDefinition(name=name, description="hand-written"))

            assert TOOLS[name].command_only is True
        finally:
            TOOLS.pop(name, None)
            _YAML_DEFINED.discard(name)

    def test_explicit_binary_and_args_still_win(self):
        name = "__test_reregister_override__"
        try:
            _register(
                ToolDefinition(
                    name=name,
                    description="from yaml",
                    binary="python3",
                    default_args=["old-launcher.py", name],
                )
            )
            _register(
                ToolDefinition(
                    name=name,
                    description="hand-written",
                    binary="custom-bin",
                    default_args=["new-launcher.py", name],
                )
            )

            td = TOOLS[name]
            assert td.binary == "custom-bin"
            assert td.default_args == ["new-launcher.py", name]
        finally:
            TOOLS.pop(name, None)

    @pytest.mark.parametrize(
        "name,binary",
        [
            ("browser_security_operator", "python3"),
            ("verification_agent", "python3"),
            ("executive_report_generator", "python3"),
            ("attack_path_generator", "python3"),
            ("finding_correlation_engine", "python3"),
            ("npm-audit", "npm"),
        ],
    )
    def test_real_registry_keeps_the_yaml_launcher(self, name, binary):
        td = TOOLS[name]
        assert td.binary == binary, (
            f"{name} lost its YAML binary — the MCP bridge will skip it as "
            f"unavailable (got {td.binary!r})"
        )

    def test_mcp_definitions_use_the_yaml_launcher(self):
        by_name = {t.name: t for t in build_mcp_tool_definitions()}
        assert by_name["browser_security_operator"].command == "python3"
        assert by_name["browser_security_operator"].args[:2] == [
            "argus-workers/tools/run_agent_tool.py",
            "browser_security_operator",
        ]
        assert by_name["npm-audit"].command == "npm"


class TestInlineOverridesDoNotLoseYamlData:
    """An inline override may change policy, but it must not drop YAML data.

    The inline blocks are the newer, verified invocation (they enable nmap in
    recon, keep the SAST tools out of HTTP phases, drop the playwright
    auto-generated scheme gate), so their policy fields win. Everything they simply left
    unset — parameters, the CLI flag of a same-named parameter, binary,
    metadata — must survive from the YAML definition. Two live bugs came from
    the old wholesale replacement: httpx received its target positionally and
    exited 0 having scanned nothing, and the launcher tools lost ``extra``, so
    the credentials JSON was rejected as an unrecognized argument.
    """

    @staticmethod
    def _param(tool_name: str, param_name: str):
        tool = TOOLS[tool_name]
        return next(p for p in tool.parameters if p.name == param_name)

    def test_httpx_target_keeps_its_u_flag(self):
        assert self._param("httpx", "target").flag == "-u", (
            "without -u httpx treats the URL as a stray positional argument "
            "and exits 0 with no output"
        )

    def test_mcp_definition_for_httpx_carries_the_flag(self):
        by_name = {t.name: t for t in build_mcp_tool_definitions()}
        flag = next(
            p.flag for p in by_name["httpx"].parameters if p.name == "target"
        )
        assert flag == "-u"

    def test_cloud_metadata_probe_extra_keeps_its_flag(self):
        assert self._param("cloud_metadata_probe", "extra").flag == "--extra"

    def test_alterx_target_uses_the_recon_shim_flag(self):
        # alterx is delegated to recon_shim.py (the upstream binary is not
        # installable in this image), and that shim takes --target. The old
        # -l list flag belonged to the upstream binary, not to this entry.
        assert self._param("alterx", "target").flag == "--target"
        assert TOOLS["alterx"].binary == "python3"

    def test_parameter_declared_only_inline_is_kept(self):
        assert self._param("login", "email") is not None
        assert self._param("login", "password") is not None

    def test_yaml_metadata_is_inherited_when_inline_leaves_it_unset(self):
        assert TOOLS["httpx"].priority == 80
        assert TOOLS["nuclei"].priority == 95
        assert TOOLS["httpx"].cost == "low"

    def test_path_only_tools_keep_their_target_kind(self):
        # The inline blocks all default to target_kind="any"; a YAML path
        # restriction must survive them or the URL guard is dead on arrival.
        for name in (
            "semgrep",
            "bandit",
            "gitleaks",
            "pip-audit",
            "trivy",
        ):
            assert TOOLS[name].target_kind == "path", name
        assert TOOLS["httpx"].target_kind == "any"

    def test_inline_policy_is_not_overwritten(self):
        # nmap runs in recon: parsers/parsers/nmap.py parses `-oX -` XML, and
        # the scan is a TCP connect (`-sT`) with discovery off (`-Pn`) because
        # the worker is unprivileged.
        assert TOOLS["nmap"].phases == ["recon"]
        assert TOOLS["nmap"].timeout == 600
        assert TOOLS["nmap"].default_args == [
            "-sT",
            "-Pn",
            "-oX",
            "-",
            "-T4",
            "--top-ports",
            "200",
        ]
        # dnsx is enabled again: its definition runs dnsx_shim.py, which
        # supplies the -l domain file and -r resolver list v1.2+ requires.
        assert TOOLS["dnsx"].phases == ["recon"]
        # gospider v1.1.6 crawls without the older build's segfault; the flag
        # fix (`--json`, not `-j`) still stands.
        assert TOOLS["gospider"].phases == ["recon"]
        # whatweb is delegated to whatweb_shim.py, so its fixed arguments are
        # the shim invocation and the target is appended as --target.
        assert TOOLS["whatweb"].default_args == [
            "argus-workers/tools/scripts/whatweb_shim.py",
        ]
        assert self._param("whatweb", "target").flag == "--target"
        # Path-only tools stay out of the HTTP phases.
        assert TOOLS["bandit"].phases == ["repo_scan"]
        # playwright-* removed the auto-generated scheme gate on purpose.
        assert TOOLS["playwright-xss"].requires is None
        # pip-audit audits the current directory when no target is given.
        assert self._param("pip-audit", "target").required is False

    def test_merge_rules_on_a_synthetic_pair(self):
        name = "__test_yaml_merge__"
        try:
            _register(
                ToolDefinition(
                    name=name,
                    description="from yaml",
                    parameters=[
                        ToolParameter("target", "t", flag="-u", required=True),
                        ToolParameter("extra", "e", flag="--extra"),
                    ],
                    priority=90,
                    target_kind="path",
                )
            )
            _YAML_DEFINED.add(name)
            _register(
                ToolDefinition(
                    name=name,
                    description="inline",
                    phases=[],
                    parameters=[ToolParameter("target", "t")],
                )
            )

            td = TOOLS[name]
            # Inline policy wins...
            assert td.description == "inline"
            assert td.phases == []
            # ...but nothing the YAML carried is lost.
            assert next(p.flag for p in td.parameters if p.name == "target") == "-u"
            assert next(p.name for p in td.parameters if p.name == "extra")
            assert td.priority == 90
            assert td.target_kind == "path"
        finally:
            TOOLS.pop(name, None)
            _YAML_DEFINED.discard(name)


class TestInlineRegistrationsMatchYaml:
    """An inline _register() may add metadata, never override YAML policy.

    ``_register`` deliberately keeps YAML *invocation* and lets an inline entry
    replace execution policy. That precedence is how ``gau`` kept running
    ``gau --json`` and how path-only scanners claimed the HTTP scan phase long
    after their YAML said otherwise. Every policy field an inline block states
    must therefore agree with the YAML it overrides; metadata the YAML schema
    cannot express (parallel_safe, model_tier, …) is unaffected.
    """

    FIELDS = ("phases", "timeout", "signal_quality", "default_args", "requires")

    @classmethod
    def _literal(cls, node):
        import ast

        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.List):
            return [cls._literal(element) for element in node.elts]
        if isinstance(node, ast.Attribute):  # SignalQuality.CONFIRMED
            return node.attr
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "ToolRequires":
            return {kw.arg: cls._literal(kw.value) for kw in node.keywords}
        raise AssertionError(f"unsupported value in an inline definition: {ast.unparse(node)}")

    @staticmethod
    def _yaml_policy(spec: dict) -> dict:
        from scripts.generate_tool_defs import CAPABILITY_TO_PHASES

        phases = list(spec.get("phases") or [])
        if spec.get("disabled"):
            phases = []
        elif not phases:
            for capability in spec.get("capabilities") or []:
                for phase in CAPABILITY_TO_PHASES.get(capability, []):
                    if phase not in phases:
                        phases.append(phase)
            if not phases:
                phases = ["scan"]
        return {
            "phases": phases,
            "timeout": spec.get("timeout", 300),
            "signal_quality": (spec.get("signal_quality") or "CANDIDATE").upper(),
            "default_args": list(spec.get("args") or []),
            "requires": {
                key: value
                for key, value in (spec.get("requires") or {}).items()
                if value
            },
        }

    def test_inline_blocks_do_not_override_yaml_policy(self):
        import ast
        from pathlib import Path

        import yaml

        definitions = Path(__file__).resolve().parents[1] / "tools" / "definitions"
        source = (Path(__file__).resolve().parents[1] / "tool_definitions.py").read_text()

        conflicts: list[str] = []
        inspected: list[str] = []
        for node in ast.parse(source).body:
            if not isinstance(node, ast.Expr):
                continue
            call = node.value
            if not isinstance(call, ast.Call) or ast.unparse(call.func) != "_register":
                continue
            if not call.args or not isinstance(call.args[0], ast.Call):
                continue
            definition = call.args[0]
            if ast.unparse(definition.func) != "ToolDefinition":
                continue
            keywords = {kw.arg: kw.value for kw in definition.keywords}
            name_node = keywords.get("name")
            if not isinstance(name_node, ast.Constant):
                continue
            yaml_path = definitions / f"{name_node.value}.yaml"
            if not yaml_path.exists():
                continue  # inline-only tool: nothing to disagree with

            inspected.append(name_node.value)
            expected = self._yaml_policy(yaml.safe_load(yaml_path.read_text()) or {})
            for field in self.FIELDS:
                if field not in keywords:
                    continue
                actual = self._literal(keywords[field])
                if field == "default_args" and not actual:
                    continue  # empty inline args inherit the YAML invocation
                if field == "requires":
                    actual = {
                        key: value for key, value in (actual or {}).items() if value
                    }
                if actual != expected[field]:
                    conflicts.append(
                        f"{name_node.value}.{field}: inline={actual!r} "
                        f"yaml={expected[field]!r}"
                    )

        assert len(inspected) > 20, f"the scan found too few inline blocks: {inspected}"
        assert "nuclei" in inspected
        assert not conflicts, (
            "inline _register() blocks override their YAML definition; move these "
            "values into tools/definitions/*.yaml instead:\n  " + "\n  ".join(conflicts)
        )


class TestPipelineStepTools:
    """Registry entries that name an in-process step, not an executable."""

    def test_every_pipeline_step_is_registered(self):
        unknown = sorted(name for name in _PIPELINE_STEP_TOOLS if name not in TOOLS)
        assert unknown == [], f"declared as pipeline steps but not registered: {unknown}"

    def test_pipeline_steps_declare_no_launcher(self):
        """A step that declares a binary is executable and must not be listed."""
        with_launcher = sorted(
            name for name in _PIPELINE_STEP_TOOLS if TOOLS[name].binary is not None
        )
        assert with_launcher == [], (
            f"these declare a binary and are executable: {with_launcher}"
        )

    def test_helper_agrees_with_the_set(self):
        assert is_pipeline_step("report-generator") is True
        assert is_pipeline_step("browser_security_operator") is False
        assert is_pipeline_step("nuclei") is False
        assert is_pipeline_step("__nonexistent__") is False


class TestInlineOnlyToolsArePipelineSteps:
    """Every registry entry without a YAML file must be an in-process step.

    YAML (tools/definitions/*.yaml) is the single source of truth for
    executable tools. An inline-only _register() is allowed only for entries
    the orchestrator runs itself — pipeline steps and advisory markers — so a
    tool can never be registered yet have no invokable definition. Adding a
    new inline-only tool fails here: either give it a YAML file or mark it a
    pipeline step in tool_definitions._PIPELINE_STEP_TOOLS.
    """

    def test_inline_only_names_are_all_pipeline_steps(self):
        inline_only = sorted(set(TOOLS) - _YAML_DEFINED)
        assert inline_only == [
            "ai_surface_detected",
            "attack-graph",
            "compliance-check",
            "credential_replay",
            "intelligence-engine",
            "internal_probe",
            "post_exploitation",
            "report-generator",
        ]
        not_steps = [n for n in inline_only if not is_pipeline_step(n)]
        assert not_steps == [], (
            f"these have no YAML definition but are not pipeline steps: {not_steps}"
        )


class TestCrossSurfaceConsistency:
    """Every consumer must see the same tool set as the canonical registry.

    The LLM (phase tools + prompt catalogues), the MCP server, and the
    run_agent_tool launcher all derive from TOOLS. These tests pin that
    derivation so a tool can never be registered in one surface but missing
    or uncallable in another.
    """

    def test_mcp_definitions_cover_exactly_the_registry(self):
        names = {t.name for t in build_mcp_tool_definitions()}
        assert names == set(TOOLS), (
            f"mcp-only={sorted(names - set(TOOLS))} "
            f"registry-only={sorted(set(TOOLS) - names)}"
        )

    def test_every_mcp_tool_is_described_and_addressable(self):
        for tool in build_mcp_tool_definitions():
            assert tool.description, f"{tool.name} has no description for the LLM"
            params = {p.name for p in (tool.parameters or [])}
            # Analyze/report-phase tools work on stored findings instead.
            assert {"target", "engagement_id"} & params, (
                f"{tool.name} takes neither target nor engagement_id"
            )

    def test_llm_phase_tools_all_resolve_in_the_registry(self):
        phase_tools = build_phase_tools_dict()
        names = {n for tools in phase_tools.values() for n in tools}
        assert names <= set(TOOLS), f"unknown to registry: {sorted(names - set(TOOLS))}"

    def test_prompt_catalogue_tools_all_resolve_in_the_registry(self):
        """Tools the selection prompts offer must exist and be dispatchable."""
        catalogue = [
            "nuclei", "web_scanner", "dalfox", "sqlmap", "arjun",
            "wpscan", "jwt_tool", "commix", "testssl", "ffuf", "nikto",
            "semgrep", "gitleaks", "bandit", "brakeman", "gosec",
            "eslint", "phpcs", "spotbugs", "trivy", "pip-audit",
            "npm-audit", "register", "login",
        ]
        for name in catalogue:
            assert name in TOOLS, f"prompt offers '{name}' which is not registered"
            assert TOOLS[name].phases, (
                f"prompt offers '{name}' but it has no phase and is undispatched"
            )

    def test_launcher_tools_are_registered_and_dispatchable(self):
        from tools.run_agent_tool import ALLOWED_TOOLS

        for name in sorted(ALLOWED_TOOLS):
            assert name in TOOLS, f"launcher allows '{name}' with no registry entry"
            assert TOOLS[name].phases, (
                f"launcher allows '{name}' but it has no phase and is undispatched"
            )


class TestOneToolClassification:
    """One classification table, so the two sets can never silently disagree.

    Regression: `_AGENT_INTERNAL_TOOLS` and `_PIPELINE_STEP_TOOLS` were
    independent literals that overlapped on `post_exploitation`,
    `credential_replay`, `internal_probe` and `ai_surface_detected` — those
    names were simultaneously offered to the ReAct agent as callable tools and
    declared as in-process steps that can only fail as subprocesses.
    """

    def test_agent_and_pipeline_sets_are_disjoint(self):
        overlap = sorted(_AGENT_INTERNAL_TOOLS & _PIPELINE_STEP_TOOLS)
        assert overlap == [], f"classified both agent-internal and pipeline: {overlap}"

    def test_every_classified_name_is_registered(self):
        for name in sorted(_AGENT_INTERNAL_TOOLS | _PIPELINE_STEP_TOOLS):
            assert name in TOOLS, f"classified tool '{name}' has no registry entry"

    def test_classification_agrees_with_the_sets(self):
        for name in sorted(_AGENT_INTERNAL_TOOLS):
            assert tool_classification(name) == "agent", name
            assert is_agent_internal_tool(name) is True, name
            assert is_pipeline_step(name) is False, name
        for name in sorted(_PIPELINE_STEP_TOOLS):
            assert tool_classification(name) == "pipeline", name
            assert is_pipeline_step(name) is True, name
            assert is_agent_internal_tool(name) is False, name
        # Unclassified names are external tools.
        assert tool_classification("nuclei") == "external"
        assert tool_classification("__nonexistent__") == "external"

    def test_ai_surface_advisory_is_pipeline_only(self):
        """The advisory is not a callable agent tool and never a subprocess."""
        assert tool_classification("ai_surface_detected") == "pipeline"
        assert "ai_surface_detected" not in _AGENT_INTERNAL_TOOLS
        assert is_tool_available("ai_surface_detected") is False
        reason = tool_unavailability_reason("ai_surface_detected")
        assert reason is not None and "pipeline step" in reason

    def test_pipeline_steps_are_unavailable_but_agent_tools_are_not(self):
        for name in sorted(_PIPELINE_STEP_TOOLS):
            assert is_tool_available(name) is False, name
        for name in sorted(_AGENT_INTERNAL_TOOLS):
            assert is_tool_available(name) is True, name


class TestLauncherAvailabilityReasons:
    """Availability distinguishes missing scripts from missing dependencies.

    Reporting a Python launcher as available merely because `python3` exists
    handed the planner tools whose script (or engine) was not installed, so the
    run collected a bare spawn error instead of an actionable gap.
    """

    @staticmethod
    def _synthetic(monkeypatch, *, args, dependencies=(), name="synthetic-launcher"):
        from dataclasses import replace

        spec = replace(
            TOOLS["nuclei"],
            name=name,
            binary="python3",
            default_args=list(args),
            dependencies=tuple(dependencies),
            phases=["recon"],
            required_env=(),
        )
        monkeypatch.setitem(TOOLS, name, spec)
        return name

    def test_missing_launcher_script_is_reported_as_such(self, monkeypatch):
        name = self._synthetic(
            monkeypatch,
            args=["argus-workers/tools/scripts/does_not_exist_xyz.py"],
        )

        reason = tool_unavailability_reason(name)

        assert reason is not None
        assert "launcher script" in reason
        assert "does_not_exist_xyz.py" in reason
        assert "dependency" not in reason
        assert is_tool_available(name) is False

    def test_missing_dependency_is_reported_as_such(self, monkeypatch):
        name = self._synthetic(
            monkeypatch,
            args=["argus-workers/tools/scripts/delegate_shim.py"],
            dependencies=("semgrep",),
        )
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available",
            lambda tool_name, *a, **kw: tool_name != "semgrep",
        )

        reason = tool_unavailability_reason(name)

        assert reason is not None
        assert "required dependency" in reason
        assert "semgrep" in reason
        assert "launcher script" not in reason
        assert is_tool_available(name) is False

    def test_a_present_dependency_leaves_the_tool_available(self, monkeypatch):
        name = self._synthetic(
            monkeypatch,
            args=["argus-workers/tools/scripts/delegate_shim.py"],
            dependencies=("semgrep",),
        )
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available", lambda *_a, **_kw: True
        )

        assert tool_unavailability_reason(name) is None
        assert is_tool_available(name) is True

    def test_missing_required_credentials_stay_distinct(self, monkeypatch):
        from dataclasses import replace

        name = self._synthetic(
            monkeypatch,
            args=["argus-workers/tools/scripts/delegate_shim.py"],
        )
        monkeypatch.setitem(
            TOOLS, name, replace(TOOLS[name], required_env=("ARGUS_TEST_UNSET_KEY_XYZ",))
        )
        monkeypatch.delenv("ARGUS_TEST_UNSET_KEY_XYZ", raising=False)

        reason = tool_unavailability_reason(name)

        assert reason is not None
        assert "environment variable" in reason
        assert "ARGUS_TEST_UNSET_KEY_XYZ" in reason

    def test_unknown_tool_gets_a_distinct_reason(self):
        reason = tool_unavailability_reason("__nonexistent_binary_xyz__")
        assert reason is not None
        assert "unknown tool" in reason

    def test_launcher_tools_declare_their_engine_dependencies(self):
        """The delegated engines are declarative registry data, not guesses."""
        expected = {
            "bandit": "semgrep",
            "gosec": "semgrep",
            "eslint": "semgrep",
            "phpcs": "semgrep",
            "brakeman": "semgrep",
            "spotbugs": "semgrep",
            "pip-audit": "trivy",
        }
        for name, dependency in expected.items():
            assert name in TOOLS, name
            assert dependency in TOOLS[name].dependencies, (
                f"{name} must declare its engine dependency {dependency}"
            )
        # openssl only enriches testssl's certificate details; protocol
        # findings come from Python's ssl module, so it is not a hard gate.
        assert "openssl" not in TOOLS["testssl"].dependencies


class TestGeneratedDefinitionsMatchTheRegistry:
    """Generated TS/planner definitions cannot silently drift from source.

    `scripts/generate_argus_tools_ts.py` derives `argus-tools.specs.generated.ts`
    from `tool_definitions.TOOLS`, and `scripts/generate_tool_defs.py` derives
    `_generated_tools.py` from the YAML files. These checks cover the contract
    this fix changed — launcher script, declared dependencies and the
    agent/pipeline classification — so neither surface can disagree with its
    source without a failing test.
    """

    TS_SPECS = (
        Path(__file__).resolve().parent.parent.parent
        / "Argus-Tui/packages/opencode/src/tool/argus-tools.specs.generated.ts"
    )

    def test_generated_specs_carry_the_declared_dependencies(self):
        text = self.TS_SPECS.read_text()
        for name, tool in TOOLS.items():
            if not tool.dependencies:
                continue
            expected = ", ".join(f'"{dep}"' for dep in tool.dependencies)
            # `id` is kebab-case and the registry name survives in `toolName`;
            # anchoring on `id` missed every tool whose name has an underscore
            # (zword_decompile, browser_security_operator, ...).
            marker = f'toolName: "{name}"'
            start = text.index(marker)
            end = text.index("\n  }\n", start)
            block = text[start:end]
            assert f"dependencies: [{expected}]" in block, (
                f"generated spec for {name} lost its dependencies"
            )

    def test_assessment_orchestrator_is_command_only(self):
        assert TOOLS["assessment_orchestrator"].command_only is True
        assert TOOLS["httpx"].command_only is False

    def test_generated_specs_mark_command_only_tools(self):
        text = self.TS_SPECS.read_text()
        for name, tool in TOOLS.items():
            if not tool.phases or is_pipeline_step(name):
                continue
            marker = f'toolName: "{name}"'
            start = text.index(marker)
            end = text.index("\n  }\n", start)
            block = text[start:end]
            assert ("commandOnly: true" in block) is tool.command_only, (
                f"generated spec for {name} disagrees with command_only"
            )

    def test_generated_specs_never_expose_pipeline_steps_as_tools(self):
        text = self.TS_SPECS.read_text()
        for name in sorted(_PIPELINE_STEP_TOOLS):
            assert f'id: "{name}"' not in text, (
                f"pipeline step {name} was generated as an executable tool"
            )
            assert f'toolName: "{name}"' not in text, (
                f"pipeline step {name} was generated under its registry name"
            )

    def test_generated_specs_cover_exactly_the_executable_tools(self):
        text = self.TS_SPECS.read_text()
        # The generated native id is kebab-case; the original declarative
        # registry name survives in `toolName`. Compare the latter: asserting
        # on `id` made this test ask for snake_case ids that the generator
        # deliberately never emits.
        expected = {
            name
            for name in TOOLS
            if TOOLS[name].phases and not is_pipeline_step(name)
        }
        generated = {
            line.split('"', 2)[1]
            for line in text.splitlines()
            if line.strip().startswith("toolName: ")
        }
        assert generated == expected, (
            f"missing from specs: {sorted(expected - generated)}; "
            f"unexpected in specs: {sorted(generated - expected)}"
        )


class TestGeneratorsStayInSyncWithTheRegistry:
    """The checked-in generated files match what the generators emit now.

    Requirement 5: a declarative registry entry, the generated runtime
    definitions and the runtime classification must not drift apart. These
    tests regenerate in a temporary directory and compare, so a dependency or
    classification edit that was not followed by a regeneration fails here
    instead of silently shipping a stale tool.
    """

    WORKER_ROOT = Path(__file__).resolve().parent.parent
    TOOLS_DIR = WORKER_ROOT / "tools/definitions"
    TS_DIR = WORKER_ROOT.parent / "Argus-Tui/packages/opencode/src/tool"

    @staticmethod
    def _load(name: str):
        import importlib.util

        path = TestGeneratorsStayInSyncWithTheRegistry.WORKER_ROOT / "scripts" / name
        spec = importlib.util.spec_from_file_location(f"_argus_{name.removesuffix('.py')}", path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_generated_ts_files_match_the_registry(self):
        import tempfile

        module = self._load("generate_argus_tools_ts.py")
        with tempfile.TemporaryDirectory() as tmp:
            module.generate(str(Path(tmp) / "argus-tools.generated.ts"))
            for name in ("argus-tools.generated.ts", "argus-tools.specs.generated.ts"):
                assert (Path(tmp) / name).read_text() == (self.TS_DIR / name).read_text(), (
                    f"{name} has drifted from tool_definitions.TOOLS — run "
                    f"scripts/generate_argus_tools_ts.py"
                )

    def test_generated_python_definitions_match_the_yaml(self):
        import tempfile

        module = self._load("generate_tool_defs.py")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "_generated_tools.py"
            module.generate(str(out), str(self.TOOLS_DIR))
            assert out.read_text() == (
                self.WORKER_ROOT / "_generated_tools.py"
            ).read_text(), (
                "_generated_tools.py has drifted from the YAML definitions — run "
                "scripts/generate_tool_defs.py"
            )


class TestOptionalHelpersAreNotHardDependencies:
    """A helper that only enriches findings must not disable the whole tool.

    Regression: testssl declared ``openssl`` as a hard dependency even though
    its protocol results come from Python's ``ssl`` module. On a host without
    the openssl executable the tool was hidden from the planner although it
    could still produce findings.
    """

    def test_testssl_does_not_declare_openssl(self):
        assert TOOLS["testssl"].dependencies == ()

    def test_testssl_stays_available_without_openssl(self, monkeypatch):
        monkeypatch.setattr(
            "tools.tool_utils.is_tool_available",
            lambda name, *a, **kw: name != "openssl",
        )

        assert tool_unavailability_reason("testssl") is None
        assert is_tool_available("testssl") is True

    def test_only_helpers_that_are_genuinely_required_are_declared(self):
        # The remaining launchers delegate their actual scanning to these
        # engines, so without them there is nothing to report.
        required = {
            "bandit": "semgrep",
            "pip-audit": "trivy",
            "testssl": None,
        }
        for name, dependency in required.items():
            declared = set(TOOLS[name].dependencies)
            if dependency is None:
                assert declared == set(), f"{name} must not require optional helpers"
            else:
                assert dependency in declared, f"{name} must require {dependency}"


class TestWhatwebRemainsExecutable:
    """WhatWeb availability must describe the real implementation.

    Regression: `whatweb` was in `NATIVE_ONLY_TOOLS`, so a host with only the
    Python console script (no native Go/Rust binary) reported it unavailable
    even though the installed wrapper runs. Resolution still prefers a native
    binary when one exists; the fix only stops rejecting the usable one.
    """

    def test_whatweb_is_not_native_only(self):
        from tools.tool_utils import NATIVE_ONLY_TOOLS

        assert "whatweb" not in NATIVE_ONLY_TOOLS
