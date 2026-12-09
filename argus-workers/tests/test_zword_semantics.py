"""Truthful result states: what Zword did, what it did not, and what happens next.

Zword is an accelerator, not a replacement. When it cannot answer — the index is
still building, the format is unsupported, the sample is over budget, or the
process failed while printing JSON — the result must say so and name the
existing REA tools that can, instead of returning an empty "analysis" a planner
would read as a finding.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from tools import zword_backend  # noqa: E402

ENG_ID = "ENG-SEMANTICS"


def _script(tmp_path: Path, body: str, name: str = "zword") -> Path:
    directory = tmp_path / "bin"
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


@pytest.fixture()
def env(tmp_path, monkeypatch):
    data = tmp_path / "data"
    sources = tmp_path / "sources"
    sources.mkdir()
    sample = sources / "sample.elf"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 4096)

    monkeypatch.setenv("ARGUS_DATA_DIR", str(data))
    monkeypatch.setenv("ARGUS_ZWORD_SOURCE_ROOTS", str(sources))
    monkeypatch.setenv("ARGUS_ZWORD_STORE", str(data / "store"))
    for var in ("ARGUS_ZWORD_DISABLED", "ARGUS_ZWORD_BUDGET_BYTES", "ARGUS_ZWORD_MAX_BYTES"):
        monkeypatch.delenv(var, raising=False)
    artifact = zword_backend.import_artifact(sample, engagement_id=ENG_ID)
    return {"data": data, "artifact": artifact, "sources": sources, "tmp": tmp_path}


def _answers(tmp_path: Path, document: dict, *, exit_code: int = 0) -> Path:
    body = (
        "import json, sys\n"
        'if sys.argv[1:] == ["--version"]:\n'
        '    print("zword 0.2.0")\n'
        "    sys.exit(0)\n"
        f"print(json.dumps({json.dumps(document)}))\n"
        f"sys.exit({exit_code})\n"
    )
    return _script(tmp_path, body)


# ── a pending index is not an analysis ─────────────────────────────────────


def test_a_pending_index_never_produces_a_decompilation_observation(env, monkeypatch):
    monkeypatch.setenv(
        "ARGUS_ZWORD_BIN",
        str(_script(
            env["tmp"],
            "import json, sys\n"
            'if sys.argv[1:] == ["--version"]:\n'
            '    print("zword 0.2.0")\n'
            "    sys.exit(0)\n"
            'print(json.dumps({"status": "preparing", "note": "indexing 42%"}))\n',
        )),
    )

    result = zword_backend.run(
        "decompile", artifact=env["artifact"].path, function="main", engagement_id=ENG_ID
    )

    assert result.success is False
    assert result.completed is False
    assert result.status == "preparing"
    types = [obs["type"] for obs in result.observations]
    assert types == ["decompile_pending"]
    # Nothing that looks like pseudocode, and no empty function row.
    assert all(t != "decompile" for t in types)
    assert "indexing" in json.dumps(result.observations)
    # The caller is told to use the existing tools rather than wait forever.
    assert result.handoff is not None
    assert "ghidra_headless" in result.handoff["tools"]


def test_an_unsupported_sample_is_a_handoff_not_a_success(env, monkeypatch):
    monkeypatch.setenv(
        "ARGUS_ZWORD_BIN",
        str(_answers(env["tmp"], {"status": "unsupported", "message": "unknown container format"})),
    )

    result = zword_backend.run(
        "decompile", artifact=env["artifact"].path, function="main", engagement_id=ENG_ID
    )

    assert result.success is False
    assert result.completed is False
    assert result.status == "unsupported"
    assert [obs["type"] for obs in result.observations] == ["decompile_handoff"]
    assert result.handoff is not None
    assert set(result.handoff["tools"]) == set(zword_backend.EXISTING_REA_TOOLS)
    assert "unknown container format" in json.dumps(result.observations)


def test_a_partial_answer_is_answered_but_not_complete(env, monkeypatch):
    monkeypatch.setenv(
        "ARGUS_ZWORD_BIN",
        str(
            _answers(
                env["tmp"],
                {
                    "status": "partial",
                    "callers": [{"name": "main", "address": "0x401000"}],
                    "total": 1,
                    "note": "tail calls are not followed",
                },
            )
        ),
    )

    result = zword_backend.run(
        "callers", artifact=env["artifact"].path, function="parse_header", engagement_id=ENG_ID
    )

    # A partial answer is a real answer, and it says it is not whole.
    assert result.success is True
    assert result.completed is False
    assert result.status == "partial"
    assert result.handoff is None
    assert result.observations[0]["type"] == "function_callers"
    record = next(
        ref for ref in result.provenance["evidence"] if ref["type"] == "analysis_record"
    )
    assert json.loads(Path(record["path"]).read_text())["status"] == "partial"


def test_a_complete_answer_is_marked_complete(env, monkeypatch):
    monkeypatch.setenv(
        "ARGUS_ZWORD_BIN",
        str(
            _answers(
                env["tmp"],
                {"status": "ok", "callers": [{"name": "main", "address": "0x401000"}], "total": 1},
            )
        ),
    )

    result = zword_backend.run(
        "callers", artifact=env["artifact"].path, function="parse_header", engagement_id=ENG_ID
    )

    assert result.success is True
    assert result.completed is True
    assert result.provenance["completed"] is True


# ── over budget: reachable, and it hands off ───────────────────────────────


def test_an_over_budget_sample_hands_off_instead_of_running(env, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(_script(env["tmp"], "sys.exit(0)\n")))
    # The input cap stays generous so the sample can be imported and analysed;
    # the analysis budget is what triggers the handoff.
    monkeypatch.setenv("ARGUS_ZWORD_MAX_BYTES", str(1024 * 1024))
    monkeypatch.setenv("ARGUS_ZWORD_BUDGET_BYTES", "1024")

    result = zword_backend.run("decompile", artifact=env["artifact"].path, engagement_id=ENG_ID)

    assert result.success is False
    assert result.completed is False
    assert result.status == "handoff"
    assert result.observations == []
    assert "budget" in (result.error or "")
    assert result.handoff is not None
    assert result.handoff["binary"]["sha256"] == env["artifact"].sha256
    assert set(result.handoff["tools"]) == set(zword_backend.EXISTING_REA_TOOLS)
    assert result.provenance["binaries"][0]["sha256"] == env["artifact"].sha256


def test_the_budget_defaults_to_the_input_cap(env, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_MAX_BYTES", "2048")
    monkeypatch.delenv("ARGUS_ZWORD_BUDGET_BYTES", raising=False)

    assert zword_backend.budget_bytes() == 2048
    monkeypatch.setenv("ARGUS_ZWORD_BUDGET_BYTES", "64")
    assert zword_backend.budget_bytes() == 64


def test_the_over_budget_handoff_is_reachable_through_the_shim(env, monkeypatch):
    """The decision survives the worker boundary, not only the direct call."""
    from mcp_server import MCPServer

    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(_script(env["tmp"], "sys.exit(0)\n")))
    monkeypatch.setenv("ARGUS_ZWORD_MAX_BYTES", str(1024 * 1024))
    monkeypatch.setenv("ARGUS_ZWORD_BUDGET_BYTES", "1024")

    result = MCPServer().call_tool(
        "zword_decompile",
        {"target": env["artifact"].path, "function": "main"},
        engagement_id=ENG_ID,
    )

    payload = json.loads(result["content"][0]["text"])
    assert payload["status"] == "handoff"
    assert payload["handoff"]["tools"]
    assert payload["observations"] == []


# ── a failed process is a failure, even with JSON on stdout ────────────────


def test_valid_json_with_a_non_zero_exit_is_an_error(env, monkeypatch):
    document = {"status": "ok", "callers": [{"name": "main", "address": "0x401000"}]}
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(_answers(env["tmp"], document, exit_code=2)))

    result = zword_backend.run(
        "callers", artifact=env["artifact"].path, function="parse_header", engagement_id=ENG_ID
    )

    assert result.success is False
    assert result.completed is False
    assert result.status == "error"
    assert "exit" in (result.error or "").lower()
    assert result.observations == []
    # The parsed payload is kept for diagnosis, but it is never a result.
    assert result.result.get("callers")
    assert result.provenance["exit_code"] == 2


def test_a_zero_exit_with_a_zword_error_status_is_not_success(env, monkeypatch):
    monkeypatch.setenv(
        "ARGUS_ZWORD_BIN",
        str(_answers(env["tmp"], {"status": "error", "message": "store is corrupt"})),
    )

    result = zword_backend.run(
        "decompile", artifact=env["artifact"].path, function="main", engagement_id=ENG_ID
    )

    assert result.success is False
    assert result.observations == []
    assert "store is corrupt" in (result.error or "")


def test_an_unknown_operation_is_refused_before_anything_runs(env):
    result = zword_backend.run("patch_binary", artifact=env["artifact"].path)

    assert result.success is False
    assert result.status == "error"
    assert "unsupported operation" in (result.error or "")
    assert result.observations == []


def test_every_status_keeps_the_observation_types_distinct(env, monkeypatch):
    """No status may be reported with another status' observation type."""
    seen: dict[str, str] = {}
    cases = {
        "preparing": {"status": "preparing"},
        "unsupported": {"status": "unsupported"},
        "empty": {"status": "ok", "callers": [], "total": 0},
        "rows": {"status": "ok", "callers": [{"name": "main", "address": "0x401000"}]},
    }
    for label, document in cases.items():
        monkeypatch.setenv("ARGUS_ZWORD_BIN", str(_answers(env["tmp"], document)))
        result = zword_backend.run(
            "callers",
            artifact=env["artifact"].path,
            function="parse_header",
            engagement_id=ENG_ID,
        )
        assert result.observations, label
        seen[label] = result.observations[0]["type"]

    assert len(set(seen.values())) == len(seen), seen
    assert seen["preparing"].endswith("_pending")
    assert seen["unsupported"].endswith("_handoff")
    assert seen["empty"].endswith("_empty")
    assert seen["rows"] == "function_callers"
