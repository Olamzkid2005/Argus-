"""Regression tests: orchestrator merges structured AgentResult.findings.

Covers the finding-loss defect where ``run_scan_with_agent`` parsed only
the human-readable output summary (e.g. "web_scanner found 2 finding(s)")
and dropped the structured finding objects riding on the AgentResult.
"""

import sys
from unittest.mock import MagicMock, patch

import pytest

from models.recon_context import ReconContext

# ── Module-level mocks for OpenTelemetry (same pattern as test_orchestrator_*) ──
_otel = MagicMock()
_otel.trace = MagicMock()
_otel.trace.get_tracer.return_value = MagicMock()
_otel_exporter = MagicMock()
_otel_otlp = MagicMock()
_otel_proto = MagicMock()
_otel_http = MagicMock()
_otel_http.trace_exporter = MagicMock()
_otel_proto.http = _otel_http
_otel_otlp.proto = _otel_proto
_otel_sdk = MagicMock()
_otel_sdk.resources = MagicMock()
_otel_sdk.trace = MagicMock()
_otel_sdk.trace.export = MagicMock()
_otel.exporter = _otel_exporter
_otel.sdk = _otel_sdk

_heavy_deps_patcher = patch.dict(
    sys.modules,
    {
        "opentelemetry": _otel,
        "opentelemetry.trace": _otel.trace,
        "opentelemetry.exporter": _otel_exporter,
        "opentelemetry.exporter.otlp": _otel_otlp,
        "opentelemetry.exporter.otlp.proto": _otel_otlp,
        "opentelemetry.exporter.otlp.proto.http": _otel_http,
        "opentelemetry.exporter.otlp.proto.http.trace_exporter": _otel_http.trace_exporter,
        "opentelemetry.sdk": _otel_sdk,
        "opentelemetry.sdk.resources": _otel_sdk.resources,
        "opentelemetry.sdk.trace": _otel_sdk.trace,
        "opentelemetry.sdk.trace.export": _otel_sdk.trace.export,
    },
)
_heavy_deps_patcher.start()
from orchestrator_pkg.orchestrator import Orchestrator

_heavy_deps_patcher.stop()


@pytest.fixture(autouse=True)
def _mock_otel():
    with patch.dict(
        sys.modules,
        {
            "opentelemetry": _otel,
            "opentelemetry.trace": _otel.trace,
            "opentelemetry.exporter": _otel_exporter,
            "opentelemetry.exporter.otlp": _otel_otlp,
            "opentelemetry.exporter.otlp.proto": _otel_otlp,
            "opentelemetry.exporter.otlp.proto.http": _otel_http,
            "opentelemetry.exporter.otlp.proto.http.trace_exporter": _otel_http.trace_exporter,
            "opentelemetry.sdk": _otel_sdk,
            "opentelemetry.sdk.resources": _otel_sdk.resources,
            "opentelemetry.sdk.trace": _otel_sdk.trace,
            "opentelemetry.sdk.trace.export": _otel_sdk.trace.export,
        },
    ):
        yield


def _orch(**overrides) -> Orchestrator:
    obj = object.__new__(Orchestrator)
    obj.engagement_id = "ingestion-test-001"
    obj.tool_runner = MagicMock()
    obj.trace_id = None
    llm = MagicMock()
    llm.is_available.return_value = True
    obj.llm_client = llm
    obj.decision_repo = None
    obj.bug_bounty_mode = False
    obj.parser = MagicMock()
    obj.parser.parse.return_value = []

    from parsers.normalizer import FindingNormalizer

    obj.normalizer = FindingNormalizer()
    for k, v in overrides.items():
        setattr(obj, k, v)
    return obj


def _raw_finding(title, endpoint, ftype="reflected_xss"):
    return {
        "type": ftype,
        "title": title,
        "severity": "HIGH",
        "endpoint": endpoint,
        "evidence": {"request": f"GET {endpoint}"},
    }


class TestAgentFindingIngestion:
    def test_structured_findings_survive_collector(self, monkeypatch):
        """Structured findings must reach all_findings even when the output
        summary carries no finding objects (the reported defect)."""
        from agent import AgentResult

        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()
        fake_agent = MagicMock()
        fake_agent.run.return_value = [
            AgentResult(
                tool="web_scanner",
                success=True,
                output="web_scanner found 2 finding(s)",
                findings=[
                    _raw_finding("Reflected XSS in q", "https://example.com/search"),
                    _raw_finding("Stored XSS in comment", "https://example.com/post"),
                ],
            )
        ]
        rc = ReconContext(target_url="https://example.com")
        with patch("agent.create_phase_agent", return_value=fake_agent), patch(
            "feature_flags.is_enabled", return_value=False
        ), patch("orchestrator_pkg.orchestrator.emit_thinking"):
            findings = orch.run_scan_with_agent(["https://example.com"], rc, "high")

        titles = {f["title"] for f in findings}
        assert "Reflected XSS in q" in titles
        assert "Stored XSS in comment" in titles
        assert all(f["source_tool"] == "web_scanner" for f in findings)

    def test_output_parser_findings_deduped_against_structured(self, monkeypatch):
        """A finding recovered both structurally and from output parsing must
        appear exactly once; parser-only findings still appear."""
        from agent import AgentResult

        monkeypatch.delenv("DATABASE_URL", raising=False)
        shared = _raw_finding("Reflected XSS in q", "https://example.com/search")
        orch = _orch()
        orch.parser.parse.return_value = [
            dict(shared),
            _raw_finding("Open redirect in next", "https://example.com/login"),
        ]
        fake_agent = MagicMock()
        fake_agent.run.return_value = [
            AgentResult(
                tool="web_scanner",
                success=True,
                output="web_scanner found 2 finding(s)",
                findings=[dict(shared)],
            )
        ]
        rc = ReconContext(target_url="https://example.com")
        with patch("agent.create_phase_agent", return_value=fake_agent), patch(
            "feature_flags.is_enabled", return_value=False
        ), patch("orchestrator_pkg.orchestrator.emit_thinking"):
            findings = orch.run_scan_with_agent(["https://example.com"], rc, "high")

        titles = [f["title"] for f in findings]
        assert titles.count("Reflected XSS in q") == 1
        assert "Open redirect in next" in titles
