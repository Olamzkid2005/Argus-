"""One resolution contract for the optional Zword binary.

The adapter, the declarative registry (which the MCP server and the planner
read) and the worker's launch check must answer "is Zword installed?" the same
way. When they disagreed, an operator who configured ``ARGUS_ZWORD_BIN`` got a
healthy adapter behind nine tools the planner had already filtered out as
"required dependency 'zword' is not installed on PATH".

These tests pin that contract for every supported configuration, using a fake
executable so the suite needs no real Zword:

1. available on PATH,
2. available through ``ARGUS_EXTRA_PATH``,
3. supplied only through ``ARGUS_ZWORD_BIN``,
4. missing,
5. explicitly disabled.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from tests.helpers.tool_search_path import isolate_tool_search_path  # noqa: E402
from tools import zword_backend  # noqa: E402
from tools.tool_utils import (  # noqa: E402
    DECLARED_BINARY_ENV_OVERRIDES,
    is_declared_binary_available,
    resolve_declared_binary,
)

ZWORD_TOOLS = (
    "zword_import_artifact",
    "zword_inspect_artifact",
    "zword_find_function",
    "zword_decompile",
    "zword_callers",
    "zword_callees",
    "zword_xrefs",
    "zword_find_string",
    "zword_diff_binaries",
)


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    """Isolate every path the adapter writes to, and clear Zword settings."""
    base = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(base))
    for var in (
        "ARGUS_ZWORD_BIN",
        "ARGUS_ZWORD_MCP_BIN",
        "ARGUS_ZWORD_DISABLED",
        "ARGUS_ZWORD_STORE",
        "ARGUS_ZWORD_IMPORT_ROOT",
        "ARGUS_ZWORD_EVIDENCE_DIR",
        "ARGUS_ZWORD_MAX_BYTES",
        "ARGUS_ZWORD_TIMEOUT",
        "ARGUS_EXTRA_PATH",
    ):
        monkeypatch.delenv(var, raising=False)
    # The worker's real search path appends host install locations; narrow it to
    # the directories this test controls so "missing" is not a host fact.
    isolate_tool_search_path(monkeypatch)
    return base


def _fake_zword(directory: Path, *, executable: bool = True) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "zword"
    path.write_text(
        f"#!{sys.executable}\nimport sys\nprint('zword 0.2.0')\nsys.exit(0)\n",
        encoding="utf-8",
    )
    path.chmod(0o755 if executable else 0o644)
    return path


def _clean_path(monkeypatch, *extra: Path) -> None:
    """A PATH with no Zword on it, so only the setting under test can match."""
    monkeypatch.setenv("PATH", ":".join(str(d) for d in (*extra, Path("/usr/bin"), Path("/bin"))))


def _registry_verdict(name: str = "zword_decompile") -> str | None:
    from tool_definitions import tool_unavailability_reason

    return tool_unavailability_reason(name)


def test_the_contract_is_declared_in_one_place():
    assert DECLARED_BINARY_ENV_OVERRIDES["zword"] == "ARGUS_ZWORD_BIN"


def test_available_on_path_is_visible_to_every_gate(data_dir, tmp_path, monkeypatch):
    binary = _fake_zword(tmp_path / "bin")
    _clean_path(monkeypatch, binary.parent)

    assert resolve_declared_binary("zword") == str(binary)
    assert zword_backend.detect_install().available is True
    assert _registry_verdict() is None
    # The adapter's version probe reads the very binary the gates resolved.
    assert zword_backend.detect_install().binary == str(binary)


def test_available_through_argus_extra_path(data_dir, tmp_path, monkeypatch):
    binary = _fake_zword(tmp_path / "extra-bin")
    _clean_path(monkeypatch)
    monkeypatch.setenv("ARGUS_EXTRA_PATH", str(binary.parent))

    assert resolve_declared_binary("zword") == str(binary)
    assert zword_backend.detect_install().available is True
    assert _registry_verdict() is None


def test_available_only_through_argus_zword_bin(data_dir, tmp_path, monkeypatch):
    """The regression this contract exists for: no PATH entry, env only."""
    binary = _fake_zword(tmp_path / "isolated")
    _clean_path(monkeypatch)
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))

    install = zword_backend.detect_install()
    assert install.available is True
    assert install.binary == str(binary)
    assert install.version == "0.2.0"

    # The planner must not filter out tools the adapter calls healthy.
    assert is_declared_binary_available("zword") is True
    for name in ZWORD_TOOLS:
        assert _registry_verdict(name) is None, (
            f"{name} is filtered out although ARGUS_ZWORD_BIN resolves a working binary"
        )


def test_a_broken_argus_zword_bin_fails_closed(data_dir, tmp_path, monkeypatch):
    """An explicit path that is not executable never falls back to PATH."""
    on_path = _fake_zword(tmp_path / "bin")
    _clean_path(monkeypatch, on_path.parent)
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(tmp_path / "missing" / "zword"))

    assert resolve_declared_binary("zword") is None
    assert zword_backend.detect_install().available is False
    assert _registry_verdict() is not None


def test_missing_zword_is_reported_by_every_gate(data_dir, tmp_path, monkeypatch):
    _clean_path(monkeypatch)

    install = zword_backend.detect_install()
    assert install.available is False
    assert "zword executable not found" in (install.reason or "")
    for name in ZWORD_TOOLS:
        reason = _registry_verdict(name)
        assert reason is not None and "zword" in reason

    # Graceful degradation: a call says so instead of raising.
    result = zword_backend.run("decompile", artifact="sample.elf", function="main")
    assert result.status == "unavailable"
    assert result.success is False


def test_explicitly_disabled_zword_degrades_cleanly(data_dir, tmp_path, monkeypatch):
    binary = _fake_zword(tmp_path / "bin")
    _clean_path(monkeypatch, binary.parent)
    monkeypatch.setenv("ARGUS_ZWORD_DISABLED", "1")

    install = zword_backend.detect_install()
    assert install.available is False
    assert "ARGUS_ZWORD_DISABLED" in (install.reason or "")

    result = zword_backend.run("decompile", artifact="sample.elf", function="main")
    assert result.status == "unavailable"
    assert result.success is False
    assert result.error and "ARGUS_ZWORD_DISABLED" in result.error
