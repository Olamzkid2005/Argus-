"""Every deterministic orchestrator path runs behind the AEE boundary.

The per-target fallback, deterministic-only scan mode and the deterministic
safety net used to call ``execute_scan_pipeline`` directly. These tests drive
the real orchestrator methods — not a standalone ``DeterministicRuntime`` — and
assert that the pipeline receives an ``EngineToolRunner`` whenever
``CLEAN_ORCHESTRATOR`` is enabled, and the plain runner when it is not.
"""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

from models.recon_context import ReconContext
from orchestrator_pkg.orchestrator import Orchestrator
from runtime.deterministic_runtime import DeterministicRuntime
from runtime.execution_engine import EngineToolRunner
from tool_core.result import ToolStatus, UnifiedToolResult

# DeterministicRuntime.run reads this binding; the orchestrator no longer holds
# its own reference to execute_scan_pipeline.
_DR_NS = DeterministicRuntime.run.__globals__


class FakeToolRunner:
    """ToolRunner stand-in: records calls, returns a normalised success."""

    def __init__(self):
        self.calls = []
        self.sandbox_dir = "/tmp/fake-sandbox"

    def run(self, tool, args, timeout=None, **kwargs):
        self.calls.append((tool, list(args)))
        result = UnifiedToolResult(tool_name=tool, stdout=f"{tool} ok")
        result.status = ToolStatus.SUCCESS
        result.mark_finished()
        return result

    def run_streaming(self, tool, args, timeout, on_line, **kwargs):
        on_line("started")
        return self.run(tool, args, timeout=timeout, **kwargs)


class PipelineSpy:
    """Stands in for execute_scan_pipeline and inspects what it was handed."""

    def __init__(self, findings=None):
        self.findings = list(findings or [])
        self.runners = []
        self.calls = []

    def __call__(
        self,
        ctx,
        targets,
        budget,
        aggressiveness="default",
        auth_config=None,
        **kwargs,
    ):
        self.runners.append(ctx.tool_runner)
        self.calls.append({"targets": list(targets), "kwargs": kwargs})
        # Execute one real tool through whatever boundary the pipeline got.
        ctx.tool_runner.run(
            "nuclei", list(targets)[:1] or ["https://example.com"], timeout=5
        )
        return list(self.findings)


def _flags(clean_orchestrator: bool):
    def is_enabled(name, default=False):
        return clean_orchestrator if name == "CLEAN_ORCHESTRATOR" else default

    return is_enabled


def _orch(tool_runner=None):
    orch = object.__new__(Orchestrator)
    orch.engagement_id = "aee-deterministic-paths"
    orch.tool_runner = tool_runner or FakeToolRunner()
    orch.trace_id = None
    orch.start_time = time.time()
    orch.bug_bounty_mode = False
    orch.decision_repo = None
    orch.llm_client = MagicMock()
    orch.llm_client.is_available.return_value = False
    orch.llm_payload_generator = None
    orch.mcp = MagicMock()
    orch.logger = MagicMock()
    orch.ws_publisher = MagicMock()
    orch.state = None
    orch.parser = MagicMock()
    orch.parser.parse.return_value = []
    orch._check_timeout = MagicMock()
    orch._save_findings = MagicMock(return_value=0)
    orch._maybe_run_browser_scanner = MagicMock(return_value=[])
    orch.run_verification = MagicMock(return_value={})

    from parsers.normalizer import FindingNormalizer

    orch.normalizer = FindingNormalizer()
    return orch


def _assert_crossed_the_engine(spy, orch):
    assert spy.runners, "the deterministic pipeline never ran"
    for runner in spy.runners:
        assert isinstance(runner, EngineToolRunner), (
            f"pipeline reached a tool through {type(runner).__name__}, "
            "bypassing the execution boundary"
        )
        assert runner._engine is orch._execution_engine


class TestDeterministicOnlyMode:
    def test_scan_mode_deterministic_runs_behind_the_engine(self):
        orch = _orch()
        spy = PipelineSpy()

        with (
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.custom_rules.CustomRulesService"),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
            patch.object(Orchestrator, "_publish_scope", return_value=None),
        ):
            result = orch.run_scan(
                {
                    "type": "scan",
                    "targets": ["https://example.com"],
                    "budget": {},
                    "recon_context": ReconContext(target_url="https://example.com"),
                    "scan_mode": "deterministic",
                }
            )

        assert result["status"] == "completed"
        _assert_crossed_the_engine(spy, orch)
        assert spy.calls[0]["targets"] == ["https://example.com"]
        # The tool actually executed through the engine and was recorded once.
        history = orch.engagement_state.tool_history
        assert [r.tool for r in history] == ["nuclei"]
        assert history[0].success is True
        assert len(orch._execution_engine.rate_limit_events()) == 1


class TestPerTargetFallback:
    def test_failed_target_fallback_runs_behind_the_engine(self):
        orch = _orch()
        agent = MagicMock()
        agent.run.side_effect = RuntimeError("llm unavailable")
        spy = PipelineSpy()

        with (
            patch("agent.create_phase_agent", return_value=agent),
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch.run_scan_with_agent(
                ["https://example.com"],
                ReconContext(target_url="https://example.com"),
                "high",
            )

        assert orch._agent_fallback_targets == {"https://example.com"}
        _assert_crossed_the_engine(spy, orch)
        assert spy.calls[0]["targets"] == ["https://example.com"]
        # Fallback must still disable caching for fresh results.
        assert spy.calls[0]["kwargs"]["cache_mode"] is None
        assert len(orch.engagement_state.tool_history) == 1


class TestSafetyNet:
    def _run(self, clean_orchestrator):
        orch = _orch()

        def fake_agent_scan(*args, **kwargs):
            orch._agent_fallback_targets = set()
            orch._agent_tried_tools_by_target = {"https://example.com": {"nuclei"}}
            orch._agent_tried_tools = {"nuclei"}
            return []

        spy = PipelineSpy()
        with (
            patch.object(
                Orchestrator, "run_scan_with_agent", side_effect=fake_agent_scan
            ),
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("feature_flags.is_enabled", side_effect=_flags(clean_orchestrator)),
            patch("orchestrator_pkg.orchestrator._emit_scan_metrics"),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch._run_scan_with_fallback(
                ["https://example.com"],
                ReconContext(target_url="https://example.com"),
                {},
                "high",
                {},
                dual_auth_config={"username": "second"},
                cache_mode="refresh",
            )
        return orch, spy

    def test_safety_net_runs_behind_the_engine(self):
        orch, spy = self._run(clean_orchestrator=True)

        _assert_crossed_the_engine(spy, orch)
        kwargs = spy.calls[0]["kwargs"]
        # Skip-tools accounting, dual auth and cache mode survive the boundary.
        assert kwargs["skip_tools_by_target"] == {"https://example.com": {"nuclei"}}
        assert kwargs["skip_tools"] is None
        assert kwargs["dual_auth_config"] == {"username": "second"}
        assert kwargs["cache_mode"] == "refresh"
        assert len(orch.engagement_state.tool_history) == 1

    def test_legacy_flag_off_path_gets_the_plain_runner(self):
        orch, spy = self._run(clean_orchestrator=False)

        assert spy.runners == [orch.tool_runner]
        assert not hasattr(orch, "_execution_engine")
