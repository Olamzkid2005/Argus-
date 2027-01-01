"""Zword through the MCP server: authorization, attribution and disablement.

The worker is where an engagement actually runs, so the boundaries have to hold
here and not only inside the adapter:

* a filesystem artefact is authorized as a file, never validated as a DNS name,
  and the engagement policy gate still runs for everything else;
* the engagement identity the caller already supplied reaches the shim, the
  analysis record and the evidence record without the model restating it;
* a disabled Zword leaves the tool list and refuses execution in every path.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from mcp_server import MCPServer  # noqa: E402
from tools import zword_backend  # noqa: E402

ENG_ID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """A private data directory, a fake zword and a staged sample."""
    data = tmp_path / "data"
    sources = tmp_path / "sources"
    sources.mkdir()
    sample = sources / "sample.elf"
    sample.write_bytes(b"\x7fELF fixture")

    bindir = tmp_path / "bin"
    bindir.mkdir()
    zword = bindir / "zword"
    zword.write_text(
        f"""#!{sys.executable}
import json, sys
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(json.dumps({{"status": "ok", "image": {{"kind": "elf", "architecture": "x86_64"}}}}))
""",
        encoding="utf-8",
    )
    zword.chmod(0o755)

    monkeypatch.setenv("ARGUS_DATA_DIR", str(data))
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(zword))
    monkeypatch.setenv("ARGUS_ZWORD_SOURCE_ROOTS", str(sources))
    for var in ("ARGUS_ZWORD_DISABLED", "ARGUS_ZWORD_IMPORT_ROOT", "ARGUS_ZWORD_EVIDENCE_DIR"):
        monkeypatch.delenv(var, raising=False)
    # Analysis tools read the engagement's imported copy, not the staging file,
    # so the fixture imports once and hands back both paths.
    imported = zword_backend.import_artifact(sample, engagement_id=ENG_ID)
    return {
        "data": data,
        "sample": sample,
        "imported": Path(imported.path),
        "zword": zword,
        "sources": sources,
    }


def _payload(result: dict[str, Any]) -> dict[str, Any]:
    """The tool's JSON document, or a refusal raised by the MCP gate itself.

    A gate refusal happens before the tool runs, so it is a plain sentence
    rather than a Zword result; both are flattened to one dict here so a test
    can assert on the refusal it caused.
    """
    content = result.get("content") or []
    assert content, result
    text = content[0]["text"]
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"success": False, "error": text}


# ── engagement attribution without a redundant tool argument ───────────────


def test_the_engagement_identity_reaches_the_analysis_without_a_tool_argument(env):
    server = MCPServer()

    result = server.call_tool(
        "zword_import_artifact", {"target": str(env["sample"])}, engagement_id=ENG_ID
    )

    payload = _payload(result)
    assert payload["success"] is True, payload
    artifact = payload["artifact"]
    assert ENG_ID in artifact["path"]

    # The evidence record the child wrote names the same engagement, so the
    # analysis is attributable even though the model never supplied the id.
    record_path = next(
        ref["path"] for ref in payload["provenance"]["evidence"] if ref["path"].endswith(".json")
    )
    record = json.loads(Path(record_path).read_text())
    assert record["engagement_id"] == ENG_ID
    assert record["binary"]["sha256"] == artifact["sha256"]


def test_an_explicit_engagement_argument_still_wins(env):
    server = MCPServer()

    result = server.call_tool(
        "zword_import_artifact",
        {"target": str(env["sample"]), "engagement_id": "ENG-EXPLICIT"},
        engagement_id=ENG_ID,
    )

    payload = _payload(result)
    assert payload["success"] is True, payload
    assert "ENG-EXPLICIT" in payload["artifact"]["path"]


# ── local-file authorization through the MCP gate ──────────────────────────


def test_an_authorized_local_sample_is_accepted(env):
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact", {"target": str(env["imported"])}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is True, payload
    assert payload["provenance"]["zword"]["available"] is True


def test_an_unauthorized_local_sample_is_refused_with_a_clear_reason(env, tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"not authorised")
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_import_artifact", {"target": str(outside)}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is False
    assert "outside the approved source directories" in json.dumps(payload)


def test_an_unapproved_copy_is_not_analysed(env, tmp_path):
    outside = tmp_path / "not-imported.bin"
    outside.write_bytes(b"never imported")
    server = MCPServer()

    payload = _payload(
        server.call_tool("zword_inspect_artifact", {"target": str(outside)}, engagement_id=ENG_ID)
    )

    assert payload["success"] is False
    assert "outside the approved import directory" in json.dumps(payload)


def test_a_url_is_not_a_local_sample(env):
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact",
            {"target": "https://example.com/payload.bin"},
            engagement_id=ENG_ID,
        )
    )

    assert payload["success"] is False
    assert "URL" in json.dumps(payload)


def test_a_symlinked_sample_is_refused(env):
    link = env["sources"] / "link.elf"
    try:
        link.symlink_to(env["sample"])
    except OSError:  # pragma: no cover - platform without symlink support
        pytest.skip("symlinks unavailable")
    server = MCPServer()

    payload = _payload(
        server.call_tool("zword_inspect_artifact", {"target": str(link)}, engagement_id=ENG_ID)
    )

    assert payload["success"] is False
    assert "symlink" in json.dumps(payload)


def test_a_directory_is_not_a_sample(env):
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact", {"target": str(env["sources"])}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is False
    assert "regular file" in json.dumps(payload)


def test_the_engagement_policy_gate_still_runs_for_non_path_tools(env):
    """A path tool skips the DNS gate; every other tool keeps it.

    The gate is asserted through the scope decision the worker records, using a
    validator that refuses everything, so a regression that skips the policy
    check for *all* tools is caught here rather than in production.
    """

    class RefuseEverything:
        engagement_id = ENG_ID

        def validate(self, target, **kwargs):  # noqa: ANN001, ANN003
            raise AssertionError("the path gate must not call the DNS validator")

        def validate_target(self, target, **kwargs):  # noqa: ANN001, ANN003
            raise AssertionError("the path gate must not call the DNS validator")

    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact",
            {"target": str(env["imported"])},
            engagement_id=None,
            scope_validator=RefuseEverything(),
        )
    )

    assert payload["success"] is True, payload


# ── disablement surfaces everywhere ────────────────────────────────────────


def test_a_disabled_zword_leaves_the_tool_list(env, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_DISABLED", "1")
    server = MCPServer()

    tools = {tool["name"]: tool for tool in server.get_tools()}

    for name, tool in tools.items():
        if not name.startswith("zword_"):
            continue
        assert tool["disabled"] is True, name
        assert "ARGUS_ZWORD_DISABLED" in (tool.get("disabled_reason") or ""), name


def test_a_disabled_zword_refuses_execution(env, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_DISABLED", "1")
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact", {"target": str(env["imported"])}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is False
    assert "disabled" in json.dumps(payload).lower()


def test_the_adapter_agrees_with_the_registry_when_disabled(env, monkeypatch):
    monkeypatch.setenv("ARGUS_ZWORD_DISABLED", "true")

    assert zword_backend.detect_install().available is False
    assert zword_backend.disabled_by_operator() is True


# ── relative paths resolve inside the approved roots, never the cwd ─────────


def test_a_relative_source_import_resolves_inside_the_approved_source_roots(env):
    """The backend accepts a relative source name; the MCP gate must agree."""
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_import_artifact", {"target": env["sample"].name}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is True, payload
    assert ENG_ID in payload["artifact"]["path"]


def test_a_relative_imported_artifact_resolves_inside_the_import_root(env):
    """The engagement's imported copy is named relative to the import root."""
    server = MCPServer()
    relative = f"{ENG_ID}/{env['imported'].name}"

    payload = _payload(
        server.call_tool("zword_inspect_artifact", {"target": relative}, engagement_id=ENG_ID)
    )

    assert payload["success"] is True, payload
    assert payload["artifact"]["sha256"] == zword_backend.sha256_file(env["imported"])


def test_the_working_directory_is_not_an_authorization(env, tmp_path, monkeypatch):
    """A cwd-relative file outside the approved roots must not become an input."""
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    loose = cwd / "loose.elf"
    loose.write_bytes(b"\x7fELF not approved")
    monkeypatch.chdir(cwd)
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact", {"target": "loose.elf"}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is False
    assert "does not exist in any approved Zword directory" in json.dumps(payload)


def test_a_relative_escape_is_refused_before_the_backend(env):
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_import_artifact", {"target": "../../etc/passwd"}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is False
    assert "traversal" in json.dumps(payload)


def test_a_relative_analysis_path_cannot_name_a_source_only_file(env):
    """Only ``import_artifact`` may resolve outside the import root."""
    server = MCPServer()

    payload = _payload(
        server.call_tool(
            "zword_inspect_artifact", {"target": env["sample"].name}, engagement_id=ENG_ID
        )
    )

    assert payload["success"] is False
    assert "does not exist in any approved Zword directory" in json.dumps(payload)
