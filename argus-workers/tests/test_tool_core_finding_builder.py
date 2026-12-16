"""Tests for tool_core/finding_builder.py — FindingBuilder."""

import re
from pathlib import Path

import pytest

from tool_core.finding_builder import FindingBuilder


class TestFindingBuilder:
    def test_init(self):
        builder = FindingBuilder(source_tool="nuclei")
        assert builder.source_tool == "nuclei"
        assert builder.findings == []

    def test_add_creates_finding(self):
        builder = FindingBuilder(source_tool="nuclei")
        finding = builder.add("XSS", "HIGH", "/api", {"payload": "<script>"})
        assert finding["type"] == "XSS"
        assert finding["severity"] == "HIGH"
        assert finding["endpoint"] == "/api"
        assert finding["source_tool"] == "nuclei"
        assert finding["confidence"] == 0.8

    def test_add_with_extra_fields(self):
        builder = FindingBuilder(source_tool="nuclei")
        finding = builder.add(
            "SQLI",
            "CRITICAL",
            "/api/login",
            {"sql": "1=1"},
            confidence=0.95,
            cve="CVE-2024-0001",
        )
        assert finding["cve"] == "CVE-2024-0001"
        assert finding["confidence"] == 0.95

    def test_add_accepts_list_evidence(self):
        """Parser structured findings carry evidence as a list of dicts."""
        builder = FindingBuilder(source_tool="httpx")
        finding = builder.add(
            "TECHNOLOGY_DETECTED", 0, "https://example.test", [{"status_code": 200}]
        )
        assert finding["severity"] == "INFO"
        assert finding["evidence"] == [{"status_code": 200}]

    def test_clamps_confidence(self):
        builder = FindingBuilder(source_tool="test")
        finding = builder.add("XSS", "HIGH", "/api", {}, confidence=2.5)
        assert finding["confidence"] == 1.0
        finding = builder.add("XSS", "HIGH", "/api", {}, confidence=-0.5)
        assert finding["confidence"] == 0.0

    def test_add_invalid_severity(self):
        builder = FindingBuilder(source_tool="test")
        with pytest.raises(ValueError, match="Invalid severity"):
            builder.add("XSS", "INVALID", "/api", {})

    def test_severity_case_insensitive(self):
        builder = FindingBuilder(source_tool="test")
        finding = builder.add("XSS", "high", "/api", {})
        assert finding["severity"] == "HIGH"

    def test_numeric_severity_is_mapped(self):
        """Parsers emit severity 0-4 (INFO..CRITICAL) in structured findings.

        The orchestrator forwards those directly to add(); an int severity used
        to crash with ``'int' object has no attribute 'upper'``.
        """
        builder = FindingBuilder(source_tool="test")
        for level, label in enumerate(("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")):
            finding = builder.add("XSS", level, "/api", {})
            assert finding["severity"] == label
        # A numeric string takes the same scale.
        assert builder.add("XSS", "4", "/api", {})["severity"] == "CRITICAL"

    def test_findings_setter_maps_numeric_severity(self):
        builder = FindingBuilder(source_tool="test")
        builder.findings = [{"type": "XSS", "severity": 3, "endpoint": "/api", "evidence": {}}]
        assert builder.findings[0]["severity"] == "HIGH"

    def test_vulnerability_convenience(self):
        builder = FindingBuilder(source_tool="nuclei")
        finding = builder.vulnerability(
            "SQLI", "CRITICAL", "/api", {"evidence": "test"}
        )
        assert finding["type"] == "SQLI"
        assert finding["severity"] == "CRITICAL"

    def test_info_convenience(self):
        builder = FindingBuilder(source_tool="nuclei")
        finding = builder.info("PARAM_DISCOVERY", "/api", {"param": "id"})
        assert finding["type"] == "PARAM_DISCOVERY"
        assert finding["severity"] == "INFO"

    def test_findings_property_returns_copy(self):
        builder = FindingBuilder(source_tool="test")
        builder.add("XSS", "HIGH", "/api", {})
        f = builder.findings
        assert len(f) == 1
        # Modifying the returned list should not affect internal state
        f.clear()
        assert len(builder.findings) == 1

    def test_findings_setter(self):
        builder = FindingBuilder(source_tool="test")
        builder.findings = [{"test": "value"}]
        assert len(builder._findings) == 1
        assert builder.findings[0]["test"] == "value"

    def test_clear(self):
        builder = FindingBuilder(source_tool="test")
        builder.add("XSS", "HIGH", "/api", {})
        assert len(builder.findings) == 1
        builder.clear()
        assert builder.findings == []

    def test_emit_callback_called(self):
        results = []

        def emit(engagement_id, finding, tool_name):
            results.append((engagement_id, finding, tool_name))

        builder = FindingBuilder(
            source_tool="nuclei", engagement_id="eng-1", emit_finding=emit
        )
        builder.add("XSS", "HIGH", "/api", {})
        assert len(results) == 1
        assert results[0][0] == "eng-1"
        assert results[0][2] == "nuclei"

    def test_emit_callback_exception_does_not_propagate(self):
        def broken_emit(engagement_id, finding, tool_name):
            raise RuntimeError("broken")

        builder = FindingBuilder(
            source_tool="test", engagement_id="eng-1", emit_finding=broken_emit
        )
        # Should not raise
        finding = builder.add("XSS", "HIGH", "/api", {})
        assert finding["type"] == "XSS"


class TestAttributionIsStampedAtCreation:
    """An intent worker's findings must name the goal that intent serves."""

    def test_builder_stamps_the_goal_and_intent(self):
        builder = FindingBuilder(
            "sqlmap",
            engagement_id="e-1",
            goal_node_id="goal-1",
            intent_node_id="intent-1",
        )

        finding = builder.vulnerability(
            "SQL_INJECTION", "HIGH", "https://t/api", {"payload": "x"}
        )

        assert finding["goal_node_id"] == "goal-1"
        assert finding["intent_node_id"] == "intent-1"

    def test_explicit_attribution_from_the_tool_wins(self):
        builder = FindingBuilder("sqlmap", goal_node_id="goal-from-context")

        finding = builder.add(
            "SQL_INJECTION",
            "HIGH",
            "https://t/api",
            {},
            goal_node_id="goal-from-tool",
        )

        assert finding["goal_node_id"] == "goal-from-tool"

    def test_no_attribution_leaves_findings_unchanged(self):
        finding = FindingBuilder("sqlmap").vulnerability(
            "SQL_INJECTION", "HIGH", "https://t/api", {}
        )

        assert "goal_node_id" not in finding
        assert "intent_node_id" not in finding


class TestKnownVulnTypesCoversTheCodeThatEmitsThem:
    """A scanner's finding type must be known, or the builder loses it.

    ``add()`` warns and relabels an unknown type GENERIC_FINDING, so a scanner
    emitting a type that is missing from KNOWN_VULN_TYPES silently stops
    producing its own vulnerability type. Measured: the local assess run turned
    the web scanner's NO_HTTPS into GENERIC_FINDING.
    """

    #: Directories whose ``finding_type=`` literals are not production output.
    SKIPPED_DIRS = frozenset({"venv", ".venv", "tests", "tool_assets", "node_modules"})

    def test_every_emitted_type_is_known(self):
        root = Path(__file__).resolve().parent.parent
        pattern = re.compile(
            "finding_type\\s*=\\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"
        )
        emitted: dict[str, set[str]] = {}
        for path in root.rglob("*.py"):
            if set(path.parts) & self.SKIPPED_DIRS:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for match in pattern.finditer(text):
                emitted.setdefault(match.group(1), set()).add(
                    str(path.relative_to(root))
                )

        assert emitted, "no finding_type= literals found — has the scan gone stale?"
        unknown = {
            name: sorted(paths)
            for name, paths in emitted.items()
            if name not in FindingBuilder.KNOWN_VULN_TYPES
        }
        assert unknown == {}, (
            f"{len(unknown)} finding type(s) are emitted but unknown, so they are "
            f"relabelled GENERIC_FINDING: "
            + ", ".join(f"{name} ({paths[0]})" for name, paths in sorted(unknown.items()))
        )
