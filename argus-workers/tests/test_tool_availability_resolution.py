"""One resolver: every availability check must give the same answer.

Three code paths used to answer "is this tool installed?" independently:

* ``tools.tool_utils.resolve_tool_binary`` — augmented PATH, native binaries
  preferred over same-named Python console scripts;
* ``mcp_server._binary_on_path`` — its own PATH and a raw ``shutil.which``, so
  ``venv/bin/httpx`` (the Python HTTPX CLI) counted as ProjectDiscovery's httpx;
* ``runtime.preflight._check_critical_tools`` — a third PATH, built venv-first,
  with the same raw ``shutil.which``.

The consequence was a worker that announced a critical tool as available at
startup and then refused to execute it, and preflight that passed on a machine
where the native scanners were not installed at all.

Two more consumers answered for themselves: ``tool_core.registry`` built its
own PATH and called ``shutil.which``, the health checker fell back to
``shutil.which`` when the registry said no, and both ``AsyncToolRunner`` paths
asked the registry before the runner. Each could therefore reintroduce the
shadow the canonical resolver had just rejected. These tests stage real
directory layouts and assert every consumer agrees, including the console
script shadowing case.
"""

from __future__ import annotations

import asyncio
import os
from unittest.mock import MagicMock, patch

import pytest

import mcp_server
from runtime import preflight
from tool_core.async_runner import AsyncToolRunner
from tool_core.health_checker import ToolHealthChecker
from tool_core.registry import ToolRegistry
from tools import tool_utils
from tools.tool_utils import (
    get_augmented_path,
    is_tool_available,
    resolve_tool_binary,
)

# A pip console script: recognised by its shebang, not its name.
PYTHON_CONSOLE_SCRIPT = b"#!/usr/bin/env python3\nfrom httpx import main\nmain()\n"
NATIVE_BINARY = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 24


@pytest.fixture(autouse=True)
def _clear_binary_cache():
    """The startup guard caches positive lookups for the process lifetime."""
    mcp_server.MCPServer._binary_cache.clear()
    yield
    mcp_server.MCPServer._binary_cache.clear()


def _write_executable(path, content: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(0o755)
    return path


def _stage(monkeypatch, tmp_path, *dirs):
    """Point every checker at exactly these directories, in order."""
    search_path = os.pathsep.join(str(d) for d in dirs)
    monkeypatch.setattr(tool_utils, "get_augmented_path", lambda: search_path)
    return search_path


def _binary_on_path(name: str) -> str | None:
    """Call the startup guard's checker without building a whole server."""
    server = mcp_server.MCPServer.__new__(mcp_server.MCPServer)
    return server._binary_on_path(name)


def _preflight_missing() -> str:
    return preflight._check_critical_tools().detail or ""


def test_a_native_binary_is_available_to_all_three_checkers(tmp_path, monkeypatch):
    native = _write_executable(tmp_path / "bin" / "nuclei", NATIVE_BINARY)
    _stage(monkeypatch, tmp_path, native.parent)

    assert resolve_tool_binary("nuclei") == str(native)
    assert is_tool_available("nuclei") is True
    assert _binary_on_path("nuclei") == str(native)
    assert "nuclei" not in _preflight_missing()


def test_a_python_console_script_is_not_a_native_tool(tmp_path, monkeypatch):
    """The pip `httpx` CLI is a different program from ProjectDiscovery's."""
    script = _write_executable(tmp_path / "venv" / "bin" / "httpx", PYTHON_CONSOLE_SCRIPT)
    _stage(monkeypatch, tmp_path, script.parent)

    assert resolve_tool_binary("httpx") is None
    assert is_tool_available("httpx") is False
    # The startup guard used to call shutil.which here and report it available.
    assert _binary_on_path("httpx") is None
    # Preflight used to build a venv-first PATH and pass on the same script.
    assert "httpx" in _preflight_missing()


def test_the_native_binary_wins_even_when_the_script_is_earlier_on_path(
    tmp_path, monkeypatch
):
    script = _write_executable(tmp_path / "venv" / "bin" / "httpx", PYTHON_CONSOLE_SCRIPT)
    native = _write_executable(tmp_path / "go" / "bin" / "httpx", NATIVE_BINARY)
    _stage(monkeypatch, tmp_path, script.parent, native.parent)

    assert resolve_tool_binary("httpx") == str(native)
    assert _binary_on_path("httpx") == str(native)
    assert "httpx" not in _preflight_missing()


def test_a_missing_binary_is_missing_everywhere(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    _stage(monkeypatch, tmp_path, empty)

    assert resolve_tool_binary("nuclei") is None
    assert is_tool_available("nuclei") is False
    assert _binary_on_path("nuclei") is None
    assert "nuclei" in _preflight_missing()


def test_argus_extra_path_is_part_of_the_shared_search_path(tmp_path, monkeypatch):
    """The resolver ignored ARGUS_EXTRA_PATH while the guard and preflight used it."""
    operator_bin = tmp_path / "operator" / "bin"
    _write_executable(operator_bin / "argus-availability-probe-xyz", NATIVE_BINARY)
    monkeypatch.setenv("ARGUS_EXTRA_PATH", str(operator_bin))

    assert str(operator_bin) in get_augmented_path().split(os.pathsep)
    assert resolve_tool_binary("argus-availability-probe-xyz") == str(
        operator_bin / "argus-availability-probe-xyz"
    )
    assert is_tool_available("argus-availability-probe-xyz") is True


def test_discovery_and_execution_share_one_path():
    """The PATH handed to a child process is the resolver's PATH."""
    assert mcp_server._augmented_tool_path() == get_augmented_path()


# ── ToolRegistry ─────────────────────────────────────────────────────


def test_registry_rejects_a_console_script_for_a_native_only_tool(
    tmp_path, monkeypatch
):
    """The registry used to answer with venv/bin/httpx from its own PATH."""
    script = _write_executable(tmp_path / "venv" / "bin" / "httpx", PYTHON_CONSOLE_SCRIPT)
    _stage(monkeypatch, tmp_path, script.parent)

    registry = ToolRegistry()

    assert registry.resolve("httpx") is None
    assert registry.is_available("httpx") is False


def test_registry_prefers_the_native_binary_when_both_exist(tmp_path, monkeypatch):
    script = _write_executable(tmp_path / "venv" / "bin" / "httpx", PYTHON_CONSOLE_SCRIPT)
    native = _write_executable(tmp_path / "go" / "bin" / "httpx", NATIVE_BINARY)
    _stage(monkeypatch, tmp_path, script.parent, native.parent)

    registry = ToolRegistry()

    assert registry.resolve("httpx") == str(native)
    assert registry.is_available("httpx") is True


def test_registry_forgets_answers_when_the_search_path_changes(
    tmp_path, monkeypatch
):
    """A cached answer must not outlive the PATH that produced it."""
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.delenv("ARGUS_EXTRA_PATH", raising=False)
    registry = ToolRegistry()
    assert registry.is_available("argus-path-change-probe") is False

    native = _write_executable(
        tmp_path / "installed" / "argus-path-change-probe", NATIVE_BINARY
    )
    monkeypatch.setenv("PATH", str(native.parent))

    assert registry.resolve("argus-path-change-probe") == str(native)


# ── Health checks ────────────────────────────────────────────────────


def test_health_checker_does_not_override_a_canonical_unavailable_result(
    tmp_path, monkeypatch
):
    """A shutil.which fallback here reported the shadow as healthy."""
    script = _write_executable(tmp_path / "venv" / "bin" / "httpx", PYTHON_CONSOLE_SCRIPT)
    _stage(monkeypatch, tmp_path, script.parent)

    checker = ToolHealthChecker()

    assert checker._resolve_binary("httpx") is None
    result = checker._probe("httpx")
    assert result.available is False
    assert result.status == "unavailable"
    assert result.path == ""


# ── ARGUS_EXTRA_PATH ─────────────────────────────────────────────────


def test_argus_extra_path_reaches_the_registry_and_health_checks(
    tmp_path, monkeypatch
):
    operator_bin = tmp_path / "operator" / "bin"
    probe = _write_executable(operator_bin / "argus-extra-path-probe", NATIVE_BINARY)
    monkeypatch.setenv("ARGUS_EXTRA_PATH", str(operator_bin))

    assert ToolRegistry().resolve("argus-extra-path-probe") == str(probe)
    assert ToolHealthChecker()._resolve_binary("argus-extra-path-probe") == str(probe)


# ── AsyncToolRunner execution paths ──────────────────────────────────


@pytest.mark.parametrize("method_name", ["run", "run_streaming"])
def test_async_runner_cannot_execute_the_python_shadow(
    method_name, tmp_path, monkeypatch
):
    """Both paths asked the registry first, which answered with the shadow."""
    script = _write_executable(tmp_path / "venv" / "bin" / "httpx", PYTHON_CONSOLE_SCRIPT)
    _stage(monkeypatch, tmp_path, script.parent)
    assert resolve_tool_binary("httpx") is None

    async_runner = AsyncToolRunner()
    fake_runner = MagicMock()
    fake_runner.is_dangerous.return_value = False
    fake_runner._missing_required_env.return_value = None
    fake_runner.is_tool_available.return_value = True
    # The canonical execution resolver: a console-script shadow is refused.
    fake_runner._resolve_tool_path.return_value = None
    fake_runner._locked_env.return_value = {"PATH": str(script.parent)}
    fake_runner._redact_sensitive_args.side_effect = lambda args, env: (args, env)
    fake_runner.sandbox_dir = str(tmp_path)

    executed: list[tuple] = []

    async def _record_exec(*cmd, **_kwargs):
        executed.append(cmd)
        raise AssertionError("a console-script shadow must never be executed")

    with (
        patch.object(AsyncToolRunner, "_get_runner", return_value=fake_runner),
        patch.object(
            async_runner.registry, "resolve", return_value=str(script)
        ) as registry_resolve,
        patch("tool_core.async_runner.asyncio.create_subprocess_exec", _record_exec),
        pytest.raises(RuntimeError),
    ):
        asyncio.run(
            getattr(async_runner, method_name)(
                "httpx", ["-u", "https://example.com"]
            )
        )

    assert executed == []
    registry_resolve.assert_not_called()
