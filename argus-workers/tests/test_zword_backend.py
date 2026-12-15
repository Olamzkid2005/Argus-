"""Tests for the optional Zword static-analysis backend.

Nothing here needs Zword installed. A tiny fake ``zword`` executable stands in
for the real one, so the adapter's contract (argv, JSON parsing, timeouts,
containment, provenance) is tested deterministically and the suite still runs
on a machine that never installed the tool.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from tests.helpers.tool_search_path import isolate_tool_search_path  # noqa: E402
from tools import zword_backend  # noqa: E402

# ── helpers ──────────────────────────────────────────────────────────────────


def _script(tmp_path: Path, body: str, name: str = "zword") -> Path:
    """A fake zword executable whose behaviour is *body* (Python source)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    path = bindir / name
    path.write_text(f"#!{sys.executable}\nimport json, sys, time\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


VERSION_BODY = """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(json.dumps({"error": "unexpected"}))
sys.exit(1)
"""


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    """Isolate every path the adapter writes to."""
    base = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(base))
    monkeypatch.delenv("ARGUS_ZWORD_BIN", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_MCP_BIN", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_DISABLED", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_STORE", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_IMPORT_ROOT", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_EVIDENCE_DIR", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_MAX_BYTES", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_TIMEOUT", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_COMMIT", raising=False)
    monkeypatch.delenv("ARGUS_EXTRA_PATH", raising=False)
    # Availability must be a property of this test, not of the host: the worker's
    # real search path appends ~/.local/bin, the venv and Homebrew *and* this
    # host keeps a real zword on PATH, so the "not installed" cases would
    # otherwise resolve the host binary. The tests here set ARGUS_ZWORD_BIN to a
    # fake (absolute path), so a PATH with no zword on it is all they need.
    monkeypatch.setenv("PATH", os.pathsep.join(("/usr/bin", "/bin")))
    isolate_tool_search_path(monkeypatch)
    return base


@pytest.fixture()
def fake_zword(tmp_path, data_dir, monkeypatch):
    """Install a fake zword that answers --version and one canned operation."""
    binary = _script(
        tmp_path,
        """
argv = sys.argv[1:]
if argv == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
if argv[0] == "decompile":
    print(json.dumps({
        "status": "ok",
        "address": "0x401136",
        "analysis_status": "complete",
        "function": {"name": "parse_header", "address": "0x401136", "size": 32},
        "lines": [
            {"text": "int parse_header(void *p) {", "source": {"address": "0x401136", "bytes": "55"}},
            {"text": "    return 0;", "source": {"address": "0x401137", "bytes": "31c0"}},
            {"text": "}", "source": None},
        ],
    }))
    sys.exit(0)
if argv[0] == "diff":
    print(json.dumps({
        "status": "partial",
        "total": 1,
        "rows": [{
            "class": "changed",
            "basis": "name",
            "changes": ["instructions", "size"],
            "old": {"name": "parse_header", "address": "0x401136", "size": 32},
            "new": {"name": "parse_header", "address": "0x401140", "size": 48},
        }],
    }))
    sys.exit(0)
if argv[0] == "find-string":
    print(json.dumps({
        "status": "partial",
        "strings": [{
            "address": "0x402000",
            "text": "usage: %s\\n",
            "encoding": "ascii",
            "functions": [{"name": "main", "address": "0x401000", "sites": ["0x401020"]}],
        }],
    }))
    sys.exit(0)
print(json.dumps({
    "status": "ok",
    "binary_id": "a" * 64,
    "matches": [{"name": "parse_header", "address": "0x401136"}],
    "callers": [{"name": "main", "address": "0x401000", "via": "call"}],
}))
""",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(data_dir / "zword" / "evidence"))
    return binary


@pytest.fixture()
def sample(tmp_path, data_dir):
    """An approved sample inside the import root."""
    root = data_dir / "zword" / "imports"
    root.mkdir(parents=True, exist_ok=True)
    path = root / "sample.elf"
    path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    return path


# ── availability and version detection ───────────────────────────────────────


def test_missing_binary_is_reported_without_raising(data_dir):
    install = zword_backend.detect_install()

    assert install.available is False
    assert "zword executable not found" in (install.reason or "")
    assert zword_backend.is_available() is False


def test_version_detection_uses_the_installed_binary(fake_zword, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_COMMIT", "24029b7d2c623d146787175b11e796810cbe82f4")

    install = zword_backend.detect_install()

    assert install.available is True
    assert install.version == "0.2.0"
    assert install.binary == str(fake_zword)
    assert install.source_commit == "24029b7d2c623d146787175b11e796810cbe82f4"


def test_binary_that_cannot_report_a_version_is_unavailable(tmp_path, data_dir, monkeypatch):
    broken = _script(tmp_path, "sys.exit(3)\n")
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(broken))

    install = zword_backend.detect_install()

    assert install.available is False
    assert "did not report a version" in (install.reason or "")


def test_operator_can_disable_zword(fake_zword, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_DISABLED", "1")

    install = zword_backend.detect_install()

    assert install.available is False
    assert "ARGUS_ZWORD_DISABLED" in (install.reason or "")


def test_configured_paths_are_relative_to_the_data_dir(data_dir):
    assert zword_backend.store_dir() == data_dir / "zword" / "store"
    assert zword_backend.import_root() == data_dir / "zword" / "imports"
    assert zword_backend.evidence_dir() == data_dir / "zword" / "evidence"


# ── backend selection ────────────────────────────────────────────────────────


def test_selection_prefers_zword_when_available(fake_zword):
    decision = zword_backend.select_backend("decompile", artifact_size=1024)

    assert decision["backend"] == "zword"
    assert "static analysis" in decision["reason"]


def test_selection_falls_back_when_zword_is_missing(data_dir):
    decision = zword_backend.select_backend("decompile", artifact_size=1024)

    assert decision["backend"] == "existing"
    assert "zword executable not found" in decision["reason"]


def test_selection_respects_the_size_budget(fake_zword):
    decision = zword_backend.select_backend(
        "decompile", artifact_size=zword_backend.max_bytes() + 1
    )

    assert decision["backend"] == "existing"
    assert "budget" in decision["reason"]


def test_selection_leaves_non_zword_work_to_existing_tools(fake_zword):
    decision = zword_backend.select_backend("symbolic_execution")

    assert decision["backend"] == "existing"
    assert "not a Zword operation" in decision["reason"]


# ── artifact containment ─────────────────────────────────────────────────────


def test_traversal_is_refused_before_any_filesystem_access(sample):
    with pytest.raises(zword_backend.ZwordArtifactError, match="traversal"):
        zword_backend.resolve_artifact("../etc/passwd")


def test_path_outside_the_import_root_is_refused(tmp_path, sample, monkeypatch):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"MZ")

    with pytest.raises(zword_backend.ZwordArtifactError, match="outside the approved import directory"):
        zword_backend.resolve_artifact(outside)


def test_symlink_escape_is_refused(tmp_path, sample, monkeypatch):
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "secret.bin").write_bytes(b"secret")
    link_dir = sample.parent / "linked"
    try:
        link_dir.symlink_to(outside_dir, target_is_directory=True)
    except OSError:  # pragma: no cover - platform without symlink support
        pytest.skip("symlinks unavailable")

    with pytest.raises(zword_backend.ZwordArtifactError, match="outside the approved import directory"):
        zword_backend.resolve_artifact(link_dir / "secret.bin")

    # A link on the final component is refused by name instead.
    link = sample.parent / "link.bin"
    link.symlink_to(outside_dir / "secret.bin")
    with pytest.raises(zword_backend.ZwordArtifactError, match="symlink"):
        zword_backend.resolve_artifact(link)


def test_symlink_inside_the_import_root_is_still_refused(sample):
    link = sample.parent / "alias.bin"
    try:
        link.symlink_to(sample)
    except OSError:  # pragma: no cover
        pytest.skip("symlinks unavailable")

    with pytest.raises(zword_backend.ZwordArtifactError, match="symlink"):
        zword_backend.resolve_artifact(link)


def test_directory_is_not_an_artifact(sample):
    with pytest.raises(zword_backend.ZwordArtifactError, match="not a regular file"):
        zword_backend.resolve_artifact(sample.parent)


def test_oversized_and_empty_artifacts_are_refused(sample, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_MAX_BYTES", "4")
    with pytest.raises(zword_backend.ZwordArtifactError, match="above the configured limit"):
        zword_backend.resolve_artifact(sample)

    empty = sample.parent / "empty.bin"
    empty.write_bytes(b"")
    monkeypatch.setenv("ARGUS_ZWORD_MAX_BYTES", str(zword_backend.DEFAULT_MAX_BYTES))
    with pytest.raises(zword_backend.ZwordArtifactError, match="empty"):
        zword_backend.resolve_artifact(empty)


def test_missing_artifact_is_reported(sample):
    with pytest.raises(zword_backend.ZwordArtifactError, match="does not exist"):
        zword_backend.resolve_artifact(sample.parent / "nope.bin")


def test_resolved_artifact_carries_its_identity(sample):
    artifact = zword_backend.resolve_artifact(sample)

    assert artifact.name == "sample.elf"
    assert artifact.size == 64
    assert len(artifact.sha256) == 64


# ── import ──────────────────────────────────────────────────────────────────


def test_import_copies_into_a_read_only_content_addressed_path(sample, data_dir):
    sources = data_dir / "zword" / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    source = sources / "incoming.bin"
    source.write_bytes(b"MZ" + b"\x01" * 30)

    first = zword_backend.import_artifact(source, engagement_id="ENG-1")
    second = zword_backend.import_artifact(source, engagement_id="ENG-1")

    assert first.path == second.path
    assert Path(first.path).read_bytes() == source.read_bytes()
    # Content-addressed by the *full* digest: a truncated name cannot be
    # mistaken for "same content".
    assert first.sha256 in Path(first.path).name
    assert Path(first.path).is_relative_to(data_dir / "zword" / "imports" / "ENG-1")
    mode = Path(first.path).stat().st_mode
    assert not mode & stat.S_IWUSR, "the imported copy must be read-only"


def test_import_rejects_an_unsafe_engagement_id(data_dir, sample):
    sources = data_dir / "zword" / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    source = sources / "incoming.bin"
    source.write_bytes(b"MZ")

    with pytest.raises(zword_backend.ZwordArtifactError, match="engagement_id"):
        zword_backend.import_artifact(source, engagement_id="../../escape")


def test_import_refuses_a_symlinked_source(tmp_path):
    real = tmp_path / "real.bin"
    real.write_bytes(b"MZ")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(real)
    except OSError:  # pragma: no cover
        pytest.skip("symlinks unavailable")

    with pytest.raises(zword_backend.ZwordArtifactError, match="symlink"):
        zword_backend.import_artifact(link)


# ── operations ──────────────────────────────────────────────────────────────


def test_decompile_returns_observations_and_evidence(fake_zword, sample, data_dir):
    result = zword_backend.run(
        "decompile",
        artifact=str(sample),
        function="parse_header",
        engagement_id="ENG-1",
    )

    assert result.success is True
    assert result.status == "ok"
    assert result.artifact and result.artifact.sha256 == zword_backend.sha256_file(sample)

    observation = result.observations[0]
    assert observation["type"] == "function_decompile"
    assert observation["name"] == "parse_header"
    assert observation["address"] == "0x401136"
    # The original instruction bytes Zword cited travel with the observation.
    assert observation["bytes"] == "0x401136:55 0x401137:31c0"
    assert observation["chars"] > 0

    evidence = result.provenance["evidence"]
    types = {ref["type"] for ref in evidence}
    assert types == {"analysis_record", "decompilation", "analysis_output"}
    for ref in evidence:
        path = Path(ref["path"])
        assert path.is_file()
        assert path.is_relative_to(data_dir / "zword" / "evidence" / "ENG-1")
        assert ref["sha256"] == zword_backend.sha256_file(path)

    record = json.loads(Path(evidence[0]["path"]).read_text())
    assert record["schema"] == "argus.zword.analysis/v1"
    assert record["operation"] == "decompile"
    assert record["engagement_id"] == "ENG-1"
    assert record["binary"]["sha256"] == result.artifact.sha256
    assert record["zword"]["version"] == "0.2.0"


def test_find_function_and_callers_report_function_rows(fake_zword, sample):
    find = zword_backend.run("find_function", artifact=str(sample), function="parse_header")
    callers = zword_backend.run("callers", artifact=str(sample), function="parse_header")

    assert find.success is True
    assert [o["address"] for o in find.observations] == ["0x401136"]
    assert callers.observations[0]["type"] == "function_callers"
    assert callers.observations[0]["name"] == "main"
    assert callers.observations[0]["via"] == "call"


def test_find_string_reports_the_referencing_functions(fake_zword, sample):
    result = zword_backend.run("find_string", artifact=str(sample), text="usage:")

    assert result.success is True
    observation = result.observations[0]
    assert observation["type"] == "string_reference"
    assert observation["name"].startswith("usage:")
    assert observation["address"] == "0x402000"
    assert observation["callers"] == ["0x401000"]


def test_diff_reports_both_sides_of_a_changed_function(fake_zword, sample):
    other = sample.parent / "sample-next.elf"
    other.write_bytes(b"\x7fELF" + b"\x01" * 60)

    result = zword_backend.run(
        "diff_binaries", artifact=str(sample), artifact_b=str(other), view="changed"
    )

    assert result.success is True
    observation = result.observations[0]
    assert observation["type"] == "binary_diff_changed"
    assert observation["name"] == "parse_header"
    assert observation["old_address"] == "0x401136"
    assert observation["new_address"] == "0x401140"
    assert observation["changes"] == ["instructions", "size"]


def test_an_empty_result_is_reported_as_an_observation_not_an_error(fake_zword, sample, monkeypatch):
    empty = _script(
        Path(fake_zword).parent.parent,
        """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(json.dumps({
    "status": "partial",
    "callers": [],
    "total": 0,
    "note": "Transfers through registers are not covered, so this is not evidence of no caller.",
}))
""",
        name="zword-empty",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(empty))

    result = zword_backend.run("callers", artifact=str(sample), function="main")

    assert result.success is True
    assert result.status == "partial"
    assert result.observations[0]["type"] == "callers_empty"
    assert "not evidence of no caller" in result.observations[0]["detail"]


def test_zword_error_status_carries_its_message(fake_zword, sample, monkeypatch):
    refusing = _script(
        Path(fake_zword).parent.parent,
        """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(json.dumps({"status": "error", "message": "store root is not private to this user"}))
""",
        name="zword-refusing",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(refusing))

    result = zword_backend.run("decompile", artifact=str(sample), function="main")

    assert result.success is False
    assert result.status == "error"
    assert "not private to this user" in (result.error or "")
    assert result.observations == []


def test_the_store_is_created_private(fake_zword, sample, data_dir):
    zword_backend.run("find_function", artifact=str(sample), function="main")

    mode = zword_backend.store_dir().stat().st_mode
    assert mode & 0o077 == 0, "zword refuses a store other accounts can read"


def test_diff_binaries_requires_the_second_build(fake_zword, sample):
    result = zword_backend.run("diff_binaries", artifact=str(sample))

    assert result.success is False
    assert "second" in (result.error or "")


def test_malformed_json_is_reported_as_an_error(tmp_path, data_dir, sample, monkeypatch):
    binary = _script(
        tmp_path,
        """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print('{"status": "ok", "rows": [')
sys.exit(0)
""",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(data_dir / "zword" / "evidence"))

    result = zword_backend.run("callers", artifact=str(sample), function="main")

    assert result.success is False
    assert result.status == "error"
    assert "malformed JSON" in (result.error or "")


def test_non_zero_exit_with_no_output_is_an_error(tmp_path, data_dir, sample, monkeypatch):
    binary = _script(
        tmp_path,
        """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print("fatal: store is locked", file=sys.stderr)
sys.exit(2)
""",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(data_dir / "zword" / "evidence"))

    result = zword_backend.run("find_string", artifact=str(sample), text="usage")

    assert result.success is False
    assert "exited 2" in (result.error or "")
    assert "store is locked" in (result.error or "")


def test_timeout_is_reported_and_bounded(tmp_path, data_dir, sample, monkeypatch):
    binary = _script(
        tmp_path,
        """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
time.sleep(10)
""",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(data_dir / "zword" / "evidence"))

    result = zword_backend.run("inspect_artifact", artifact=str(sample), timeout=1)

    assert result.success is False
    assert "timed out after 1s" in (result.error or "")


def test_preparing_status_is_retried_then_reported(tmp_path, data_dir, sample, monkeypatch):
    counter = tmp_path / "calls.txt"
    binary = _script(
        tmp_path,
        f"""
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
count = open({str(counter)!r}, "a")
count.write("x")
count.close()
attempt = len(open({str(counter)!r}).read())
if attempt == 1:
    print(json.dumps({{"status": "preparing", "next_call": "retry"}}))
    sys.exit(0)
print(json.dumps({{"status": "ok", "rows": [{{"name": "main", "address": 4096}}]}}))
""",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(data_dir / "zword" / "evidence"))
    monkeypatch.setattr(zword_backend, "PREPARING_SLEEP", 0)

    result = zword_backend.run("find_function", artifact=str(sample), function="main")

    assert result.success is True
    assert result.status == "ok"
    assert counter.read_text() == "xx"


def test_persistent_preparing_is_returned_as_a_truthful_partial(tmp_path, data_dir, sample, monkeypatch):
    binary = _script(
        tmp_path,
        """
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(json.dumps({"status": "preparing"}))
""",
    )
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(binary))
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(data_dir / "zword" / "evidence"))
    monkeypatch.setattr(zword_backend, "PREPARING_SLEEP", 0)

    result = zword_backend.run("decompile", artifact=str(sample), address="0x401136")

    assert result.status == "preparing"
    # Still preparing is not an analysis: no success, no empty decompilation,
    # and an explicit handoff instead.
    assert result.success is False
    assert result.completed is False
    assert result.provenance["status"] == "preparing"
    assert [o["type"] for o in result.observations] == ["decompile_pending"]
    # No pseudocode length is claimed: nothing was decompiled.
    assert "chars" not in result.observations[0]
    assert result.handoff and result.handoff["tools"]


# ── graceful degradation ────────────────────────────────────────────────────


def test_every_operation_degrades_when_zword_is_missing(data_dir, sample):
    for operation in zword_backend.OPERATIONS:
        result = zword_backend.run(operation, artifact=str(sample), function="main", text="x")
        assert result.success is False
        assert result.status == "unavailable"
        assert result.provenance["backend_decision"]["backend"] == "existing"


def test_calling_an_operation_does_not_raise_on_refused_paths(fake_zword, data_dir):
    result = zword_backend.run("decompile", artifact="../etc/passwd", function="main")

    assert result.success is False
    assert result.status == "refused"
    assert "traversal" in (result.error or "")


def test_unknown_operation_is_refused(fake_zword, sample):
    result = zword_backend.run("patch_binary", artifact=str(sample))

    assert result.success is False
    assert "unsupported operation" in (result.error or "")


def test_evidence_write_failure_keeps_the_answer(fake_zword, sample, data_dir, monkeypatch):
    blocker = data_dir / "zword" / "evidence"
    blocker.parent.mkdir(parents=True, exist_ok=True)
    blocker.write_text("not a directory")

    result = zword_backend.run("find_function", artifact=str(sample), function="main")

    assert result.success is True
    assert "evidence_error" in result.provenance
    assert result.provenance["evidence_error"]


# ── registry integration ────────────────────────────────────────────────────


def test_registry_registers_the_zword_tools_as_optional_analysis_tools(data_dir):
    from tool_definitions import TOOLS, tool_unavailability_reason

    expected = {
        "zword_import_artifact",
        "zword_inspect_artifact",
        "zword_find_function",
        "zword_decompile",
        "zword_callers",
        "zword_callees",
        "zword_xrefs",
        "zword_find_string",
        "zword_diff_binaries",
    }
    assert expected <= set(TOOLS)

    for name in expected:
        tool = TOOLS[name]
        assert tool.phases == ["analyze"]
        assert tool.dependencies == ("zword",)
        assert tool.binary == "python3"
        assert any("zword_shim.py" in arg for arg in tool.default_args)
        reason = tool_unavailability_reason(name)
        assert reason and "'zword' is not installed on PATH" in reason


def test_registry_reports_zword_tools_available_once_the_binary_resolves(
    fake_zword, data_dir, monkeypatch
):
    from tool_definitions import tool_unavailability_reason

    monkeypatch.setenv("ARGUS_EXTRA_PATH", str(fake_zword.parent))

    assert tool_unavailability_reason("zword_decompile") is None


def test_shim_availability_document_matches_the_adapter(fake_zword, data_dir):
    import subprocess

    shim = WORKER_ROOT / "tools" / "scripts" / "zword_shim.py"
    env = dict(os.environ)
    proc = subprocess.run(
        [sys.executable, str(shim), "--op", "availability"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )

    document = json.loads(proc.stdout)
    assert proc.returncode == 0
    assert document["success"] is True
    assert document["zword"]["version"] == "0.2.0"
    assert document["operations"] == list(zword_backend.OPERATIONS)


# ── MCP dispatch ────────────────────────────────────────────────────────────


def test_the_worker_exposes_zword_output_as_candidate_observations(
    fake_zword, sample, data_dir, monkeypatch
):
    """The whole path: declarative tool -> shim -> parser -> CANDIDATE finding.

    This is the contract REA depends on. Without it Zword's output would either
    be invisible to the findings pipeline or (worse) funnelled through the
    generic heuristic parser, which turns pseudocode into fake vulnerabilities.
    """

    from mcp_server import MCPServer

    monkeypatch.setenv("ARGUS_EXTRA_PATH", str(Path(fake_zword).parent))
    server = MCPServer()
    result = server.call_tool(
        "zword_decompile",
        {"target": str(sample), "function": "parse_header", "engagement_id": "ENG-1"},
        cache_mode="no_cache",
    )

    assert result["isError"] is False
    structured = result["meta"]["data"]["structured"]
    assert len(structured) == 1
    observation = structured[0]
    assert observation["subtype"] == "reverse_engineering_observation"
    assert observation["severity"] == 0
    assert observation["confidence"] == 2
    payload = observation["evidence"][0]
    assert payload["binary_sha256"] == zword_backend.sha256_file(sample)
    assert payload["address"] == "0x401136"
    assert payload["bytes"] == "0x401136:55 0x401137:31c0"
    assert payload["engagement_id"] == "ENG-1"


def test_the_worker_refuses_a_zword_tool_cleanly_when_unavailable(data_dir, sample):
    from mcp_server import MCPServer

    server = MCPServer()
    result = server.call_tool(
        "zword_decompile", {"target": str(sample), "function": "main"}, cache_mode="no_cache"
    )

    # The registry marks the tool unavailable before dispatch, so the planner
    # never schedules it; if it is called anyway the answer is an explicit
    # refusal naming the missing engine, not a spawn error.
    assert result["isError"] is True
    message = result["content"][0]["text"]
    assert "not runnable" in message
    assert "zword" in message
    assert "'zword' is not installed on PATH" in message


# ── the analysis budget covers both diff inputs ─────────────────────────────


def test_the_budget_applies_to_both_diff_inputs(fake_zword, sample, data_dir, monkeypatch):
    """A small primary with an over-budget second build is still a handoff.

    The sweep Zword would run covers both binaries, so checking only
    ``primary.size`` authorized a whole-binary analysis of an input the budget
    was supposed to exclude.
    """
    monkeypatch.setenv("ARGUS_ZWORD_BUDGET_BYTES", "100")
    secondary = sample.parent / "second.elf"
    secondary.write_bytes(b"\x7fELF" + b"\x00" * 200)

    calls: list[list[str]] = []
    real_invoke = zword_backend._invoke

    def _spy(argv, *, timeout):
        calls.append(list(argv))
        return real_invoke(argv, timeout=timeout)

    monkeypatch.setattr(zword_backend, "_invoke", _spy)

    result = zword_backend.run(
        "diff_binaries",
        artifact=sample,
        artifact_b=secondary,
        engagement_id="ENG-1",
    )

    # Zword is never invoked: the refusal happens before any process starts.
    assert calls == []
    assert result.status == "handoff"
    assert result.success is False
    assert result.completed is False

    # The handoff names the input that exceeded the budget and both identities.
    assert result.handoff is not None
    over = result.handoff["exceeded"]
    assert over["role"] == "secondary"
    assert over["name"] == "second.elf"
    assert over["size"] == secondary.stat().st_size
    assert over["budget_bytes"] == 100
    assert "secondary" in result.error and "budget" in result.error

    roles = {entry["role"]: entry for entry in result.provenance["binaries"]}
    assert roles["primary"]["sha256"] == result.artifact.sha256
    assert roles["secondary"]["sha256"] == over["sha256"]
    assert result.provenance["budget_exceeded"] == over


def test_a_single_artifact_over_budget_still_hands_off(fake_zword, sample, data_dir, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_BUDGET_BYTES", "10")

    result = zword_backend.run("inspect_artifact", artifact=sample, engagement_id="ENG-1")

    assert result.status == "handoff"
    assert result.handoff["exceeded"]["role"] == "primary"
    assert result.handoff["tools"]
