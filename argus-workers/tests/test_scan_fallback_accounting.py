"""Regression tests: per-target fallback accounting (review item 5).

Covers the double-execution defect where a target whose agent attempt
raised was covered by the per-target deterministic fallback inside
``run_scan_with_agent`` and then scanned *again* by the safety net in
``_run_scan_with_fallback`` — while also being counted as an agent success.
"""

import sys
from unittest.mock import MagicMock, patch

from models.recon_context import ReconContext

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


def _orch(**overrides):
    obj = object.__new__(Orchestrator)
    obj.engagement_id = "fallback-acct-001"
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


# The orchestrator module can exist twice in the test process (loader
# double-import): patch the namespace the running methods actually read —
# their own __globals__ — rather than the sys.modules entry, which may point
# at a different copy. Captured here, before any patch.object replaces the
# class attribute (with-tuple items apply left to right).
_ORCH_NS = Orchestrator.run_scan_with_agent.__globals__


def _raw_finding(title, endpoint, ftype="reflected_xss"):
    return {
        "type": ftype,
        "title": title,
        "severity": "HIGH",
        "endpoint": endpoint,
        "evidence": {"request": f"GET {endpoint}"},
    }


class TestFallbackTargetTracking:
    def test_failed_target_recorded_for_fallback(self, monkeypatch):
        """A target whose agent attempt raises is recorded so the safety
        net can exclude it."""
        from agent import AgentResult

        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()
        ok_agent = MagicMock()
        ok_agent.run.return_value = [
            AgentResult(
                tool="web_scanner",
                success=True,
                output="web_scanner found 0 finding(s)",
                findings=[],
            )
        ]
        fallback_finding = dict(
            _raw_finding("Fallback SQLi", "https://b.example/search"),
            source_tool="sqlmap",
        )
        scan_pipeline = MagicMock(return_value=[fallback_finding])
        with (
            patch(
                "agent.create_phase_agent", side_effect=[ok_agent, RuntimeError("boom")]
            ),
            patch.dict(_ORCH_NS, {"execute_scan_pipeline": scan_pipeline}),
            patch("feature_flags.is_enabled", return_value=False),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            findings = orch.run_scan_with_agent(
                ["https://a.example", "https://b.example"],
                ReconContext(target_url="https://a.example"),
                "high",
            )
        assert orch._agent_fallback_targets == {"https://b.example"}
        # Fallback ran exactly once, for the failed target only.
        assert scan_pipeline.call_count == 1
        assert scan_pipeline.call_args.args[1] == ["https://b.example"]
        assert any(f["title"] == "Fallback SQLi" for f in findings)


class TestSafetyNetExclusion:
    def _run_fallback(self, orch, targets):
        def fake_agent_scan(*args, **kwargs):
            orch._agent_fallback_targets = {"https://b.example"}
            orch._agent_tried_tools = {"nuclei"}
            return [_raw_finding("Agent XSS", "https://a.example/search")]

        scan_pipeline = MagicMock(return_value=[])
        with (
            patch.object(
                Orchestrator, "run_scan_with_agent", side_effect=fake_agent_scan
            ),
            patch.dict(_ORCH_NS, {"execute_scan_pipeline": scan_pipeline}),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("feature_flags.is_enabled", return_value=False),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            findings = orch._run_scan_with_fallback(
                targets,
                ReconContext(target_url="https://a.example"),
                {},
                "high",
                {},
            )
        return findings, scan_pipeline

    def test_safety_net_skips_fallback_covered_targets(self, monkeypatch):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()
        findings, scan_pipeline = self._run_fallback(
            orch, ["https://a.example", "https://b.example"]
        )
        assert scan_pipeline.call_count == 1
        assert scan_pipeline.call_args.args[1] == ["https://a.example"]
        titles = {f["title"] for f in findings}
        assert "Agent XSS" in titles

    def test_all_targets_fallen_back_means_no_safety_net(self, monkeypatch):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()

        def fake_agent_scan(*args, **kwargs):
            orch._agent_fallback_targets = {"https://a.example"}
            orch._agent_tried_tools = set()
            return []

        scan_pipeline = MagicMock(return_value=[])
        with (
            patch.object(
                Orchestrator, "run_scan_with_agent", side_effect=fake_agent_scan
            ),
            patch.dict(_ORCH_NS, {"execute_scan_pipeline": scan_pipeline}),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("feature_flags.is_enabled", return_value=False),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch._run_scan_with_fallback(
                ["https://a.example"],
                ReconContext(target_url="https://a.example"),
                {},
                "high",
                {},
            )
        assert scan_pipeline.call_count == 0
