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
where the native scanners were not installed at all. These tests stage real
directory layouts and assert the three checkers agree, including the console
script shadowing case.
"""

from __future__ import annotations

import os

import pytest

import mcp_server
from runtime import preflight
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
