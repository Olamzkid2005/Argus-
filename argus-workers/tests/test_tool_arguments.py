"""Tests for agent.tool_arguments — category: function.

The builder is the agent's half of the contract the MCP server already honors:
a validated named parameter must reach the binary as its declared flag, and a
target declared with a flag must not be passed as a bare positional.
"""

from agent.tool_arguments import build_tool_argv

ARJUN_SHIM = "argus-workers/tools/scripts/arjun_shim.py"


class TestBuildToolArgv:
    def test_shim_definition_keeps_its_script_before_the_flags(self):
        """A shim-provisioned tool runs as ``python3 <shim> <flags>``.

        The dispatcher (MCP) and the tool runner resolve the interpreter from
        the definition; the argv this builder returns must therefore start with
        the shim path, not with the flags of the upstream engine.
        """
        argv = build_tool_argv("arjun", target="http://lab.local/login")
        assert argv == [ARJUN_SHIM, "--target", "http://lab.local/login"]

    def test_target_with_flag_uses_the_flag(self):
        """nuclei declares target as -u; a bare URL is not accepted."""
        argv = build_tool_argv("nuclei", target="http://lab.local/login")
        assert argv[-2:] == ["-u", "http://lab.local/login"]

    def test_named_parameter_keeps_its_flag_and_order(self):
        """A parameter the registry validated must not be silently dropped."""
        argv = build_tool_argv(
            "nuclei", target="http://lab.local/login", parameters={"severity": "high"}
        )
        assert argv[-4:] == ["-u", "http://lab.local/login", "-severity", "high"]

    def test_positional_target_is_not_invented_a_flag(self):
        """nmap's target has no flag and stays positional, after default args."""
        argv = build_tool_argv("nmap", target="127.0.0.1", parameters={"ports": "80"})
        assert argv == [
            "-sT",
            "-Pn",
            "-oX",
            "-",
            "-T4",
            "--top-ports",
            "200",
            "127.0.0.1",
            "-p",
            "80",
        ]

    def test_boolean_parameter_is_a_switch(self):
        """A truthy boolean emits its flag alone; a falsey one emits nothing."""
        on = build_tool_argv("dalfox", target="http://lab.local", parameters={"deep_dom": True})
        assert "--deep-domxss" in on
        assert "--deep-domxss" not in build_tool_argv(
            "dalfox", target="http://lab.local", parameters={"deep_dom": False}
        )

    def test_unknown_parameter_is_not_forwarded(self):
        """Dispatch never receives an undeclared flag, even if called directly."""
        argv = build_tool_argv(
            "arjun", target="http://lab.local", parameters={"not_a_parameter": "x"}
        )
        assert argv == [ARJUN_SHIM, "--target", "http://lab.local"]

    def test_none_values_are_skipped(self):
        """An explicit null means \"not supplied\", not the string \"None\"."""
        argv = build_tool_argv(
            "nuclei", target="http://lab.local", parameters={"severity": None}
        )
        assert argv[-2:] == ["-u", "http://lab.local"]
        assert "-severity" not in argv

    def test_undefined_tool_falls_back_to_a_bare_target(self):
        """Tools outside the registry keep the previous behavior."""
        assert build_tool_argv("not_a_tool", target="http://lab.local") == ["http://lab.local"]
        assert build_tool_argv("not_a_tool") == []
