"""Tests for the Zword findings parser.

The parser is the boundary between "a decompiler said something" and "Argus
recorded an observation". These tests pin the properties that matter: rows
become candidate observations, a failed run produces nothing, and the generic
fallback (which would turn every line of pseudocode into a "finding") is never
reached for a Zword tool.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from tool_core.parser.dispatcher import (  # noqa: E402
    ZWORD_TOOL_NAMES,
    dispatch,
    has_parser,
)
from tool_core.parser.parsers import zword as zword_parser  # noqa: E402


def _document(**overrides):
    document = {
        "tool": "zword",
        "operation": "decompile",
        "status": "ok",
        "success": True,
        "artifact": {
            "name": "sample.elf",
            "path": "/imports/sample.elf",
            "sha256": "a" * 64,
            "size": 64,
        },
        "observations": [
            {
                "type": "function_decompile",
                "title": "parse_header (function)",
                "operation": "decompile",
                "binary_sha256": "a" * 64,
                "binary_name": "sample.elf",
                "address": "0x401136",
                "bytes": "554889e5",
                "confidence": "candidate",
            }
        ],
        "provenance": {
            "source_tool": "zword",
            "operation": "decompile",
            "engagement_id": "ENG-1",
            "zword": {"version": "0.2.0", "source_commit": "24029b7"},
            "evidence": [
                {
                    "path": "/evidence/ENG-1/aaaa/decompile-1.c",
                    "sha256": "b" * 64,
                    "type": "decompilation",
                    "size_bytes": 42,
                }
            ],
        },
    }
    document.update(overrides)
    return document


def test_rows_become_candidate_observations():
    findings = zword_parser.parse(json.dumps(_document()))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.subtype == "reverse_engineering_observation"
    assert finding.tool == "zword"
    # An observation is not a vulnerability claim: informational severity and
    # the registry's CANDIDATE confidence tier.
    assert finding.severity == 0
    assert finding.confidence == 2
    assert "not a confirmed finding" in finding.description


def test_evidence_carries_provenance_and_artifacts():
    finding = zword_parser.parse(json.dumps(_document()))[0]

    payload, artifact = finding.evidence[0], finding.evidence[1]
    assert payload["binary_sha256"] == "a" * 64
    assert payload["address"] == "0x401136"
    assert payload["bytes"] == "554889e5"
    assert payload["engagement_id"] == "ENG-1"
    assert payload["zword_version"] == "0.2.0"
    assert payload["zword_source_commit"] == "24029b7"
    assert artifact["type"] == "decompilation"
    assert artifact["path"].endswith(".c")
    assert artifact["sha256"] == "b" * 64


def test_a_failed_run_produces_no_observations():
    document = _document(success=False, status="error", error="zword timed out after 300s")

    assert zword_parser.parse(json.dumps(document)) == []


def test_malformed_and_foreign_documents_produce_nothing():
    assert zword_parser.parse("{not json") == []
    assert zword_parser.parse(json.dumps({"tool": "nuclei", "observations": [{}]})) == []
    assert zword_parser.parse(json.dumps([1, 2, 3])) == []


def test_observations_without_a_title_are_skipped():
    document = _document(observations=[{"type": "function"}, {"title": "main (function)"}])

    findings = zword_parser.parse(json.dumps(document))

    assert [f.title for f in findings] == ["main (function)"]


def test_dispatcher_routes_every_zword_tool_to_this_parser():
    for name in ZWORD_TOOL_NAMES:
        assert has_parser(name)

    findings = dispatch("zword_decompile", json.dumps(_document()))
    assert len(findings) == 1
    assert findings[0].tool == "zword"


def test_generic_fallback_is_not_used_for_zword_output():
    # A document with no observations must not be "rescued" by the generic
    # heuristic parser, which would invent findings from pseudocode text.
    document = _document(observations=[])

    assert dispatch("zword_decompile", json.dumps(document)) == []
