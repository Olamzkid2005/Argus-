"""Tests for the five-level VulnBank tool health check."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from tools import tool_health_check as health  # noqa: E402


def _write_evidence(tmp_path, engagement_id: str, tool_name: str):
    path = tmp_path / f"{tool_name}.json"
    path.write_text(
        json.dumps({"engagement_id": engagement_id, "tool": tool_name}),
        encoding="utf-8",
    )
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_unregistered_tool_reports_level_zero():
    result = health.check_registry_tool("dual_auth_scanner")

    assert result["level"] == 0
    assert result["level_label"] == "Not registered"
    assert "definition registered" in result["next_requirement"]


def test_levels_progress_only_with_real_result_and_persisted_evidence(tmp_path):
    engagement_id = "ENG-HEALTH"
    evidence, digest = _write_evidence(tmp_path, engagement_id, "synthetic-tool")

    unregistered = health.assess_tool(
        "synthetic-tool", registered=False, definition_problem="not registered"
    )
    assert unregistered["level"] == 0

    dependency_missing = health.assess_tool(
        "synthetic-tool", registered=True, dependency_problem="missing engine"
    )
    assert dependency_missing["level"] == 1
    assert "missing engine" in dependency_missing["next_requirement"]

    no_invocation = health.assess_tool(
        "synthetic-tool", registered=True, invocation=None
    )
    assert no_invocation["level"] == 2

    failed = health.assess_tool(
        "synthetic-tool", registered=True, invocation={"exit_code": 1, "error": "boom"}
    )
    assert failed["level"] == 2
    assert "exit code 1" in failed["next_requirement"]

    exit_only = health.assess_tool(
        "synthetic-tool", registered=True, invocation={"exit_code": 0}
    )
    assert exit_only["level"] == 3
    assert "no structured result" in exit_only["next_requirement"]

    no_result = health.assess_tool(
        "synthetic-tool",
        registered=True,
        invocation={"exit_code": 0, "result": {"clean": False}},
    )
    assert no_result["level"] == 3

    no_evidence = health.assess_tool(
        "synthetic-tool",
        registered=True,
        invocation={
            "exit_code": 0,
            "result": {"findings": [{"type": "BOLA"}]},
            "engagement_id": engagement_id,
        },
    )
    assert no_evidence["level"] == 4
    assert "no evidence_file" in no_evidence["next_requirement"]

    persisted = health.assess_tool(
        "synthetic-tool",
        registered=True,
        invocation={
            "exit_code": 0,
            "result": {"clean": True, "target": "https://lab.test"},
            "engagement_id": engagement_id,
            "evidence_file": str(evidence),
        },
    )
    assert persisted["level"] == 5
    assert persisted["next_requirement"] == "none"
    assert persisted["evidence_sha256"] == digest


def test_evidence_with_wrong_engagement_or_tool_stays_at_level_four(tmp_path):
    engagement_id = "ENG-HEALTH"
    evidence, _ = _write_evidence(tmp_path, "ENG-OTHER", "synthetic-tool")
    wrong_engagement = health.assess_tool(
        "synthetic-tool",
        registered=True,
        invocation={
            "exit_code": 0,
            "result": {"findings": [{"type": "BOLA"}]},
            "engagement_id": engagement_id,
            "evidence_file": str(evidence),
        },
    )
    assert wrong_engagement["level"] == 4
    assert "engagement_id does not match" in wrong_engagement["next_requirement"]

    evidence2, _ = _write_evidence(tmp_path, engagement_id, "other-tool")
    wrong_tool = health.assess_tool(
        "synthetic-tool",
        registered=True,
        invocation={
            "exit_code": 0,
            "result": {"findings": [{"type": "BOLA"}]},
            "engagement_id": engagement_id,
            "evidence_file": str(evidence2),
        },
    )
    assert wrong_tool["level"] == 4
    assert "does not match" in wrong_tool["next_requirement"]


def test_a_stubbed_module_without_a_spec_is_not_an_installed_dependency(monkeypatch):
    """A test stub in sys.modules must not crash the dependency probe."""
    import types

    stub = types.ModuleType("playwright")
    stub.__spec__ = None
    monkeypatch.setitem(sys.modules, "playwright", stub)

    assert health._module_available("playwright") is False
    result = health.check_registry_tool("playwright-bola")
    assert result["level"] <= 2
    assert "playwright" in result["next_requirement"]


def test_report_names_every_level_and_tool():
    results = health.check_all()
    report = health.render_report(
        results, generated_at="2026-12-17T00:00:00+00:00", command="test"
    )

    for level, label in health.LEVEL_LABELS.items():
        assert f"Level {level} ({label}):" in report
    for name in health.REGISTRY_TOOLS:
        assert f"`{name}`" in report
    for spec in health.BROWSER_VERIFIERS:
        assert f"`{spec['name']}`" in report
    assert "A registered definition is not availability" in report
