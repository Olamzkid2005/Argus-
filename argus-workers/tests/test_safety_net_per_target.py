"""Regression tests: per-target agent safety-net exclusions (review item P1).

The safety net used to receive one global set of agent-executed tools, so a
tool the agent ran against target A was also skipped for target B — silently
losing that tool's coverage on every other target. Exclusions are now kept
per target, and the agent-success metric counts only targets where the agent
actually executed at least one tool.
"""

import sys
from unittest.mock import MagicMock, patch

import pytest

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
from orchestrator_pkg.scan import _is_tool_skipped
from runtime.deterministic_runtime import DeterministicRuntime

_heavy_deps_patcher.stop()


# Every deterministic path now runs through DeterministicRuntime, so that is
# where the pipeline binding is patched (the orchestrator no longer calls
# execute_scan_pipeline itself). Module-level helpers such as
# _emit_scan_metrics still live in the orchestrator's own namespace.
_DR_NS = DeterministicRuntime.run.__globals__
_ORCH_NS = Orchestrator._run_scan_with_fallback.__globals__


def _orch(**overrides):
    obj = object.__new__(Orchestrator)
    obj.engagement_id = "safety-net-001"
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


class TestSkipPolicy:
    """The exclusion predicate itself: global vs per-target."""

    def test_per_target_exclusion_does_not_leak_to_other_target(self):
        by_target = {"https://a.example": {"nuclei"}}
        assert _is_tool_skipped("nuclei", "https://a.example", None, by_target)
        # The whole point: target B keeps the tool.
        assert not _is_tool_skipped("nuclei", "https://b.example", None, by_target)

    def test_global_exclusion_applies_to_every_target(self):
        by_target = {"https://a.example": {"nuclei"}}
        for target in ("https://a.example", "https://b.example"):
            assert _is_tool_skipped("nuclei", target, {"nuclei"}, by_target)

    def test_other_tools_are_untouched(self):
        by_target = {"https://a.example": {"nuclei"}}
        assert not _is_tool_skipped("web_scanner", "https://a.example", None, by_target)

    def test_missing_entries_and_empty_inputs(self):
        assert not _is_tool_skipped("nuclei", "https://c.example", None, None)
        assert not _is_tool_skipped("nuclei", "https://c.example", set(), {})
        assert not _is_tool_skipped(
            "nuclei", "https://c.example", None, {"https://a.example": set()}
        )


class TestAgentToolTracking:
    """run_scan_with_agent must keep successful tools per target."""

    def test_tools_recorded_per_target(self, monkeypatch):
        from agent import AgentResult

        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()
        # Target A: agent ran nuclei. Target B: agent ran nothing successfully.
        agent_a = MagicMock()
        agent_a.run.return_value = [
            AgentResult(tool="nuclei", success=True, output="{}", findings=[]),
            AgentResult(tool="sqlmap", success=False, error="timeout"),
        ]
        agent_b = MagicMock()
        agent_b.run.return_value = [
            AgentResult(tool="web_scanner", success=False, error="boom"),
        ]
        with (
            patch("agent.create_phase_agent", side_effect=[agent_a, agent_b]),
            patch.dict(_DR_NS, {"execute_scan_pipeline": MagicMock(return_value=[])}),
            patch("feature_flags.is_enabled", return_value=False),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch.run_scan_with_agent(
                ["https://a.example", "https://b.example"],
                ReconContext(target_url="https://a.example"),
                "high",
            )

        assert orch._agent_tried_tools_by_target == {
            "https://a.example": {"nuclei"},
            "https://b.example": set(),
        }
        # The engagement-wide union is still available for state/metrics.
        assert orch._agent_tried_tools == {"nuclei"}


class TestSafetyNetExclusions:
    def _run(self, orch, targets, tried_by_target, agent_findings=None):
        def fake_agent_scan(*args, **kwargs):
            orch._agent_fallback_targets = set()
            orch._agent_tried_tools_by_target = tried_by_target
            orch._agent_tried_tools = set().union(*tried_by_target.values())
            return agent_findings or []

        scan_pipeline = MagicMock(return_value=[])
        metrics = MagicMock()
        with (
            patch.object(
                Orchestrator, "run_scan_with_agent", side_effect=fake_agent_scan
            ),
            patch.dict(_DR_NS, {"execute_scan_pipeline": scan_pipeline}),
            patch.dict(_ORCH_NS, {"_emit_scan_metrics": metrics}),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("feature_flags.is_enabled", return_value=False),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch._run_scan_with_fallback(
                targets,
                ReconContext(target_url=targets[0]),
                {},
                "high",
                {},
            )
        return scan_pipeline, metrics

    def test_exclusions_are_passed_per_target(self, monkeypatch):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()
        tried = {
            "https://a.example": {"nuclei"},
            "https://b.example": {"nuclei", "web_scanner"},
        }
        scan_pipeline, _ = self._run(
            orch, ["https://a.example", "https://b.example"], tried
        )
        assert scan_pipeline.call_count == 1
        assert scan_pipeline.call_args.args[1] == [
            "https://a.example",
            "https://b.example",
        ]
        kwargs = scan_pipeline.call_args.kwargs
        assert kwargs["skip_tools_by_target"] == tried
        # The global union must NOT be used: it would suppress nuclei for B.
        assert kwargs["skip_tools"] is None

    def test_agent_success_counts_only_targets_with_real_tool_runs(
        self, monkeypatch
    ):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()
        tried = {
            "https://a.example": {"nuclei"},
            "https://b.example": set(),
        }
        _, metrics = self._run(orch, ["https://a.example", "https://b.example"], tried)
        assert metrics.call_count == 1
        assert metrics.call_args.kwargs["agent_success"] == 1

    def test_legacy_global_only_path_still_skips_globally(self, monkeypatch):
        """Without per-target detail the old behaviour is kept, not broken."""
        monkeypatch.delenv("DATABASE_URL", raising=False)
        orch = _orch()

        def fake_agent_scan(*args, **kwargs):
            orch._agent_fallback_targets = set()
            orch._agent_tried_tools = {"nuclei"}
            return []

        scan_pipeline = MagicMock(return_value=[])
        with (
            patch.object(
                Orchestrator, "run_scan_with_agent", side_effect=fake_agent_scan
            ),
            patch.dict(_DR_NS, {"execute_scan_pipeline": scan_pipeline}),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("feature_flags.is_enabled", return_value=False),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch._run_scan_with_fallback(
                ["https://a.example", "https://b.example"],
                ReconContext(target_url="https://a.example"),
                {},
                "high",
                {},
            )
        kwargs = scan_pipeline.call_args.kwargs
        assert kwargs["skip_tools"] == {"nuclei"}
        assert kwargs["skip_tools_by_target"] is None


@pytest.mark.parametrize(
    "tool", ["arjun", "wafw00f", "nuclei", "dalfox", "sqlmap", "jwt_tool", "commix", "testssl"]
)
def test_every_safety_net_tool_honours_per_target_skip(tool):
    """Every gated scanner in the deterministic pass must use the per-target
    predicate — a tool hard-coded to the global set would silently keep
    skipping other targets."""
    import inspect

    from orchestrator_pkg import scan as scan_module

    source = inspect.getsource(scan_module.execute_scan_tools)
    assert f'_skip_for("{tool}", target)' in source
