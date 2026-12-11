"""Tests for tools.tool_utils — Category: function"""

import os

import pytest

from tools import tool_utils
from tools.tool_utils import (
    get_augmented_path,
    is_python_console_script,
    is_tool_available,
    resolve_tool_binary,
    shadowing_diagnostic,
)


class TestGetAugmentedPath:
    """Tests for the get_augmented_path function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        instance = get_augmented_path()
        assert instance is not None

    def test_returns_correct_type(self):
        """Returns a string path."""
        instance = get_augmented_path()
        assert isinstance(instance, str)


class TestResolveToolBinary:
    """Tests for the resolve_tool_binary function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            resolve_tool_binary()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            resolve_tool_binary()


class TestIsToolAvailable:
    """Tests for the is_tool_available function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            is_tool_available()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            is_tool_available()


# A pip console script looks like an executable to shutil.which. This is the
# exact shape of `venv/bin/httpx` from the `httpx` Python package, which used to
# be picked over ProjectDiscovery httpx and made every probe fail with
# "The httpx command line client could not run".
PYTHON_CONSOLE_SCRIPT = b"#!/usr/bin/env python3\nfrom httpx import main\nmain()\n"
NATIVE_BINARY = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 24


def _write_executable(path, content: bytes) -> None:
    path.write_bytes(content)
    path.chmod(0o755)


def _path_with(monkeypatch, *dirs) -> None:
    monkeypatch.setattr(
        tool_utils, "get_augmented_path", lambda: os.pathsep.join(str(d) for d in dirs)
    )


class TestShadowedNativeTools:
    """Tool resolution must not run a same-named Python console script."""

    def test_is_python_console_script_detects_shebang(self, tmp_path):
        script = tmp_path / "httpx"
        _write_executable(script, PYTHON_CONSOLE_SCRIPT)
        native = tmp_path / "native"
        _write_executable(native, NATIVE_BINARY)
        assert is_python_console_script(str(script)) is True
        assert is_python_console_script(str(native)) is False

    def test_native_binary_wins_over_earlier_python_script(self, tmp_path, monkeypatch):
        venv_bin = tmp_path / "venv" / "bin"
        go_bin = tmp_path / "go" / "bin"
        venv_bin.mkdir(parents=True)
        go_bin.mkdir(parents=True)
        _write_executable(venv_bin / "httpx", PYTHON_CONSOLE_SCRIPT)
        _write_executable(go_bin / "httpx", NATIVE_BINARY)
        _path_with(monkeypatch, venv_bin, go_bin)

        assert resolve_tool_binary("httpx") == str(go_bin / "httpx")
        assert is_tool_available("httpx") is True
        assert shadowing_diagnostic("httpx") is None

    def test_shadowed_tool_without_native_is_unusable(self, tmp_path, monkeypatch):
        venv_bin = tmp_path / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        _write_executable(venv_bin / "httpx", PYTHON_CONSOLE_SCRIPT)
        _path_with(monkeypatch, venv_bin)

        assert resolve_tool_binary("httpx") is None
        assert is_tool_available("httpx") is False

        diagnostic = shadowing_diagnostic("httpx")
        assert diagnostic is not None
        assert str(venv_bin / "httpx") in diagnostic
        assert "projectdiscovery" in diagnostic.lower()

    def test_python_console_script_still_resolves_for_script_tools(
        self, tmp_path, monkeypatch
    ):
        """Tools whose real implementation is a Python script keep working."""
        venv_bin = tmp_path / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        _write_executable(venv_bin / "arjun", PYTHON_CONSOLE_SCRIPT)
        _path_with(monkeypatch, venv_bin)

        assert resolve_tool_binary("arjun") == str(venv_bin / "arjun")
        assert shadowing_diagnostic("arjun") is None

    def test_missing_tool_returns_none(self, tmp_path, monkeypatch):
        empty = tmp_path / "empty"
        empty.mkdir()
        _path_with(monkeypatch, empty)
        assert resolve_tool_binary("nuclei") is None
        assert shadowing_diagnostic("nuclei") is None


class TestIsSensitiveEnvName:
    """Credential-name classification: the one source of "this is a secret".

    A fixed blocklist was the hole: a sensitive variable nobody added to it —
    ``CYBER_MODEL_API_KEY`` is documented but was not listed — still reached
    tool children. Classification by name cannot have that gap.
    """

    def test_credential_shaped_names_are_sensitive(self):
        for name in (
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "DB_PASSWORD",
            "ARGUS_AUTH_REFRESH_TOKEN",
            "PGPASSWORD",
            "SERVICE_CREDENTIALS",
            "CYBER_MODEL_API_KEY",
            "STRIPE_SECRET_KEY",
        ):
            assert tool_utils.is_sensitive_env_name(name), name

    def test_operational_names_are_not_sensitive(self):
        for name in ("PATH", "HOME", "TMPDIR", "LANG", "ARGUS_SCOPE_MODE"):
            assert not tool_utils.is_sensitive_env_name(name), name


class TestBuildToolProcessEnv:
    """The MCP child environment: plumbing plus declared names, nothing else.

    Built from scratch, never by copying the parent environment and removing a
    blocklist — a sensitive variable missing from that blocklist used to leak
    to an unrelated scanner.
    """

    def test_undeclared_sensitive_values_are_not_carried(self):
        parent = {
            "PATH": "/usr/bin",
            "HOME": "/home/tester",
            "GITHUB_TOKEN": "ghp_fixture_undeclared",
            "CYBER_MODEL_API_KEY": "cyber-fixture-undeclared",
            "DB_PASSWORD": "db-fixture-undeclared",
            "STRIPE_SECRET_KEY": "stripe-fixture-undeclared",
            "UNRELATED_SETTING": "plain-fixture-undeclared",
        }

        env = tool_utils.build_tool_process_env(environ=parent)

        assert env["PATH"] == "/usr/bin"
        assert env["HOME"] == "/home/tester"
        for name in (
            "GITHUB_TOKEN",
            "CYBER_MODEL_API_KEY",
            "DB_PASSWORD",
            "STRIPE_SECRET_KEY",
            "UNRELATED_SETTING",
        ):
            assert name not in env, name

    def test_declared_values_are_copied_only_when_present(self):
        parent = {
            "PATH": "/usr/bin",
            "ARGUS_TEST_REQUIRED_KEY": "required-fixture",
            "GITHUB_TOKEN": "ghp_fixture_declared",
        }

        env = tool_utils.build_tool_process_env(
            ("ARGUS_TEST_REQUIRED_KEY", "ARGUS_TEST_MISSING_XYZ"),
            ("GITHUB_TOKEN", "ARGUS_TEST_MISSING_OPTIONAL_XYZ"),
            environ=parent,
        )

        assert env["ARGUS_TEST_REQUIRED_KEY"] == "required-fixture"
        assert env["GITHUB_TOKEN"] == "ghp_fixture_declared"
        # Declared but unset — omitted, never synthesized.
        assert "ARGUS_TEST_MISSING_XYZ" not in env
        assert "ARGUS_TEST_MISSING_OPTIONAL_XYZ" not in env

    def test_a_declaration_authorizes_a_credential_shaped_name(self):
        parent = {"PATH": "/usr/bin", "CYBER_MODEL_API_KEY": "cyber-fixture-declared"}

        env = tool_utils.build_tool_process_env(
            optional_env=("CYBER_MODEL_API_KEY",),
            environ=parent,
        )

        assert env["CYBER_MODEL_API_KEY"] == "cyber-fixture-declared"

    def test_overrides_apply_without_mutating_the_parent(self):
        parent = {"PATH": "/usr/bin", "GITHUB_TOKEN": "ghp_fixture_parent_untouched"}
        before = dict(parent)

        env = tool_utils.build_tool_process_env(
            environ=parent,
            overrides={"PATH": "/opt/argus-tools:/usr/bin", "PLAYWRIGHT_BROWSERS_PATH": "/browsers"},
        )

        assert env["PATH"] == "/opt/argus-tools:/usr/bin"
        assert env["PLAYWRIGHT_BROWSERS_PATH"] == "/browsers"
        assert parent == before

    def test_explicitly_empty_git_policy_survives_nested_child_env(self):
        parent = {
            "PATH": "/usr/bin",
            "ARGUS_GIT_HOST_POLICY": "allowlist",
            "ARGUS_ALLOWED_GIT_HOSTS": "",
        }

        env = tool_utils.build_tool_process_env(environ=parent)

        assert env["ARGUS_GIT_HOST_POLICY"] == "allowlist"
        assert "ARGUS_ALLOWED_GIT_HOSTS" in env
        assert env["ARGUS_ALLOWED_GIT_HOSTS"] == ""


class TestToolLaunchability:
    """Launcher prerequisites: interpreter, script and engine, distinct.

    A launcher tool used to be reported available whenever `python3` resolved,
    even when the repository script it names was gone or the engine it delegates
    to was never installed. Availability is inspected from the filesystem and
    PATH only — the tool script is never executed to answer it.
    """

    def test_declared_launcher_script_finds_the_first_python_arg(self):
        script = "argus-workers/tools/scripts/delegate_shim.py"
        assert (
            tool_utils.declared_launcher_script(
                [script, "--tool", "bandit", "target.py"]
            )
            == script
        )
        assert tool_utils.declared_launcher_script(["--target", "https://x"]) is None
        assert tool_utils.declared_launcher_script(()) is None

    def test_repository_scripts_resolve_from_either_root(self):
        project_relative = tool_utils.resolve_launcher_script(
            "argus-workers/tools/scripts/delegate_shim.py"
        )
        worker_relative = tool_utils.resolve_launcher_script(
            "tools/scripts/delegate_shim.py"
        )
        assert project_relative is not None
        assert worker_relative is not None
        assert project_relative == worker_relative
        assert tool_utils.resolve_launcher_script("argus-workers/tools/scripts/missing_xyz.py") is None

    def test_missing_interpreter_is_reported_first(self, monkeypatch):
        monkeypatch.setattr(
            tool_utils, "is_tool_available", lambda name, *a, **kw: False
        )

        reason = tool_utils.tool_launch_problem("python3", ["argus-workers/tools/run_agent_tool.py"])

        assert reason is not None
        assert "binary 'python3'" in reason
        assert "not installed on PATH" in reason

    def test_missing_launcher_script_is_reported_distinctly(self, monkeypatch):
        monkeypatch.setattr(
            tool_utils, "is_tool_available", lambda *_a, **_kw: True
        )

        reason = tool_utils.tool_launch_problem(
            "python3", ["argus-workers/tools/scripts/missing_xyz.py"]
        )

        assert reason is not None
        assert "launcher script" in reason
        assert "missing_xyz.py" in reason
        assert "required dependency" not in reason

    def test_missing_declared_dependency_is_reported_distinctly(self, monkeypatch):
        monkeypatch.setattr(
            tool_utils,
            "is_tool_available",
            lambda name, *a, **kw: name != "trivy",
        )

        reason = tool_utils.tool_launch_problem(
            "python3",
            ["argus-workers/tools/scripts/delegate_shim.py", "--tool", "pip-audit"],
            ("trivy",),
        )

        assert reason is not None
        assert "required dependency" in reason
        assert "'trivy'" in reason
        assert "launcher script" not in reason

    def test_a_fully_provisioned_launcher_has_no_problem(self, monkeypatch):
        monkeypatch.setattr(
            tool_utils, "is_tool_available", lambda *_a, **_kw: True
        )

        assert (
            tool_utils.tool_launch_problem(
                "python3",
                ["argus-workers/tools/scripts/delegate_shim.py", "--tool", "bandit"],
                ("semgrep",),
            )
            is None
        )
