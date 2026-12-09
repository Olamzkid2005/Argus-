"""Evidence completeness: a Zword answer must be reconstructable later.

A hash of the result cannot answer "which two binaries did you compare, with
which build, and what did the old function look like?". These tests pin the
record that can: both input identities, the Zword build, the operation and
status, the engagement, and the content-addressed raw document — plus the
parser's job of keeping the addresses, byte-level changes and references the
analysis actually produced.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from tool_core.parser.parsers import zword as zword_parser  # noqa: E402
from tools import zword_backend  # noqa: E402

ENG_ID = "ENG-EVIDENCE"

DIFF_DOCUMENT = {
    "status": "ok",
    "kind": "elf",
    "old": {"sha256": "a" * 64, "architecture": "x86_64"},
    "new": {"sha256": "b" * 64, "architecture": "x86_64"},
    "view": "changed",
    "changed": [
        {
            "class": "changed",
            "old": {"name": "parse_header", "address": "0x401000", "size": 128},
            "new": {"name": "parse_header", "address": "0x401040", "size": 144},
            "changes": ["+0x00: 55 48 89 e5 -> 55 53 48 89 e5", "-0x10: 90", "instructions", "size"],
        }
    ],
    "summary": {"changed": 1, "added": 0, "removed": 0, "identical": 7},
}

XREF_DOCUMENT = {
    "status": "ok",
    "kind": "elf",
    "functions": [{"name": "parse_header", "address": "0x401000", "size": 128}],
    "references": [
        {
            "from_function": "main",
            "from_address": "0x401100",
            "to_function": "parse_header",
            "to_address": "0x401000",
            "instruction": "e8 fb fe ff ff",
        }
    ],
    "strings": [{"value": "MZ", "section": ".rodata", "encoding": "ascii", "byte_length": 2}],
}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    data = tmp_path / "data"
    sources = tmp_path / "sources"
    sources.mkdir()

    old = sources / "old.elf"
    new = sources / "new.elf"
    old.write_bytes(b"\x7fELF old build")
    new.write_bytes(b"\x7fELF new build")

    document = {"text": json.dumps(DIFF_DOCUMENT)}

    bindir = tmp_path / "bin"
    bindir.mkdir()
    zword = bindir / "zword"
    zword.write_text(
        f"""#!{sys.executable}
import json, os, sys
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(open({document["text"]!r}).read())
""",
        encoding="utf-8",
    )
    document_file = tmp_path / "document.json"
    document_file.write_text(json.dumps(DIFF_DOCUMENT), encoding="utf-8")
    zword.write_text(
        f"""#!{sys.executable}
import sys
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(open({str(document_file)!r}).read())
""",
        encoding="utf-8",
    )
    zword.chmod(0o755)

    monkeypatch.setenv("ARGUS_DATA_DIR", str(data))
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(zword))
    monkeypatch.setenv("ARGUS_ZWORD_SOURCE_ROOTS", str(sources))
    monkeypatch.setenv("ARGUS_ZWORD_STORE", str(data / "store"))
    monkeypatch.setenv("ARGUS_ZWORD_COMMIT", "24029b7d2c623d146787175b11e796810cbe82f4")
    monkeypatch.delenv("ARGUS_ZWORD_DISABLED", raising=False)
    monkeypatch.delenv("ARGUS_ZWORD_BUDGET_BYTES", raising=False)

    artifacts = [zword_backend.import_artifact(p, engagement_id=ENG_ID) for p in (old, new)]
    return {"data": data, "artifacts": artifacts, "document": document_file}


def _record(result) -> dict:
    refs = result.provenance["evidence"]
    path = next(Path(ref["path"]) for ref in refs if ref["path"].endswith(".json"))
    return json.loads(path.read_text())


def test_a_diff_identifies_both_inputs_independently(env):
    old, new = env["artifacts"]

    result = zword_backend.run(
        "diff_binaries",
        artifact=old.path,
        artifact_b=new.path,
        engagement_id=ENG_ID,
    )

    assert result.success is True, result.error
    provenance = result.provenance
    assert provenance["binaries"][0]["role"] == "primary"
    assert provenance["binaries"][0]["sha256"] == old.sha256
    assert provenance["binaries"][1]["role"] == "secondary"
    assert provenance["binaries"][1]["sha256"] == new.sha256
    assert old.sha256 != new.sha256

    record = _record(result)
    assert [b["sha256"] for b in record["binaries"]] == [old.sha256, new.sha256]
    assert [b["path"] for b in record["binaries"]] == [old.path, new.path]
    assert record["binary"]["sha256"] == old.sha256


def test_the_record_carries_the_build_operation_status_and_engagement(env):
    old, new = env["artifacts"]

    result = zword_backend.run(
        "diff_binaries", artifact=old.path, artifact_b=new.path, engagement_id=ENG_ID
    )

    record = _record(result)
    assert record["schema"] == "argus.zword.analysis/v1"
    assert record["operation"] == "diff_binaries"
    assert record["status"] == "ok"
    assert record["engagement_id"] == ENG_ID
    assert record["zword"]["version"] == "0.2.0"
    assert record["zword"]["binary"] == str(env["data"].parent / "bin" / "zword")
    assert record["zword"]["source_commit"] == "24029b7d2c623d146787175b11e796810cbe82f4"
    assert record["zword"]["store"] == str(env["data"] / "store")
    assert record["backend_decision"]["backend"] == "zword"
    assert isinstance(record["duration_ms"], (int, float))


def test_the_raw_document_is_content_addressed_and_retrievable(env):
    old, new = env["artifacts"]
    result = zword_backend.run(
        "diff_binaries", artifact=old.path, artifact_b=new.path, engagement_id=ENG_ID
    )

    refs = result.provenance["evidence"]
    raw = next(Path(ref["path"]) for ref in refs if ref["type"] == "analysis_output")
    body = raw.read_bytes()

    # The name is the digest of the bytes that were written, so the document can
    # be checked against the record years later.
    assert hashlib.sha256(body).hexdigest() in raw.name
    document = json.loads(body)
    assert document["changed"][0]["old"]["address"] == "0x401000"
    assert document["changed"][0]["new"]["address"] == "0x401040"
    assert document["summary"]["changed"] == 1

    record = _record(result)
    assert record["result_sha256"] == hashlib.sha256(body).hexdigest()
    assert any(ref["type"] == "analysis_record" for ref in refs)


def test_the_same_document_twice_lands_on_one_path(env):
    old, new = env["artifacts"]
    first = zword_backend.run(
        "diff_binaries", artifact=old.path, artifact_b=new.path, engagement_id=ENG_ID
    )
    second = zword_backend.run(
        "diff_binaries", artifact=old.path, artifact_b=new.path, engagement_id=ENG_ID
    )

    def raw_paths(result):
        return sorted(
            ref["path"] for ref in result.provenance["evidence"] if ref["type"] == "analysis_output"
        )

    assert raw_paths(first) == raw_paths(second)


def test_a_reference_query_keeps_artifact_identity_and_rows(env):
    document = env["document"]
    document.write_text(json.dumps(XREF_DOCUMENT), encoding="utf-8")
    old = env["artifacts"][0]

    result = zword_backend.run(
        "xrefs", artifact=old.path, function="parse_header", engagement_id=ENG_ID
    )

    assert result.success is True, result.error
    record = _record(result)
    assert record["binary"]["sha256"] == old.sha256
    assert record["operation"] == "xrefs"
    assert record["engagement_id"] == ENG_ID

    rows = [obs for obs in result.observations if obs["type"] == "function_xrefs"]
    assert rows, result.observations
    row = rows[0]
    assert row["from_function"] == "main"
    assert row["from_address"] == "0x401100"
    assert row["to_function"] == "parse_header"
    assert row["to_address"] == "0x401000"
    assert row["instruction"] == "e8 fb fe ff ff"


# ── parser fidelity ────────────────────────────────────────────────────────


def _shim_document(operation: str, rows: list[dict], artifact) -> dict:
    """The result the shim hands the parser, built from real adapter rows.

    The parser reads the shim's own document, so the rows here come from a real
    adapter run rather than a hand-written fixture: the field names under test
    are the ones the adapter actually emits.
    """
    return {
        "tool": "zword",
        "operation": operation,
        "status": "ok",
        "success": True,
        "completed": True,
        "artifact": artifact.to_dict(),
        "observations": rows,
        "provenance": {
            "source_tool": "zword",
            "operation": operation,
            "engagement_id": ENG_ID,
            "completed": True,
            "zword": {"version": "0.2.0", "source_commit": "24029b7"},
            "evidence": [
                {
                    "path": "/evidence/ENG-EVIDENCE/aa/diff_binaries-result.json",
                    "sha256": "b" * 64,
                    "type": "analysis_output",
                    "size_bytes": 128,
                }
            ],
        },
    }


def _parse(env, document: dict, operation: str, **kwargs):
    """Run the adapter on *document*, then the parser on what it produced."""
    env["document"].write_text(json.dumps(document), encoding="utf-8")
    old, new = env["artifacts"]
    result = zword_backend.run(
        operation,
        artifact=old.path,
        artifact_b=new.path if operation == "diff_binaries" else None,
        engagement_id=ENG_ID,
        **kwargs,
    )
    assert result.observations, result.error
    shim = _shim_document(operation, result.observations, result.artifact)
    return zword_parser.parse(json.dumps(shim)), result


def test_the_parser_keeps_both_addresses_byte_changes_and_callers(env):
    findings, result = _parse(env, DIFF_DOCUMENT, "diff_binaries")
    assert findings
    row = findings[0].evidence[0]
    assert row["old_address"] == "0x401000"
    assert row["new_address"] == "0x401040"
    assert row["changes"] == DIFF_DOCUMENT["changed"][0]["changes"]
    assert row["address"] == "0x401040"
    # Instruction-level evidence survives, not just the addresses.
    assert any("55 48 89 e5" in change for change in row["changes"])


def test_the_parser_keeps_string_details(env):
    findings, _ = _parse(env, XREF_DOCUMENT, "find_string", text="MZ")
    assert findings
    row = findings[0].evidence[0]
    assert row["name"] == "MZ"
    assert row["section"] == ".rodata"
    assert row["encoding"] == "ascii"
    assert row["byte_length"] == 2


def test_observations_stay_candidates_so_nothing_auto_promotes(env):
    findings, _ = _parse(env, DIFF_DOCUMENT, "diff_binaries")
    assert findings
    for finding in findings:
        assert finding.subtype == "reverse_engineering_observation"
        assert finding.severity == 0
        assert finding.confidence == 2
        assert "not a confirmed finding" in finding.description
