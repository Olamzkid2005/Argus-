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

import pytest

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
    # The run scope the orchestrator publishes from the job payload. Without it
    # the resolved authority is deny-all and the engine correctly blocks.
    orch.scope_mode = "allowlist"
    orch.allowed_targets = ["example.com"]
    orch.blocked_targets = []
    # These attributes came from an explicitly supplied scope. Provenance is
    # recorded, not re-inferred from whether the lists are set.
    orch.run_scope_supplied = True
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


def _run_deterministic_scan(orch, target="https://example.com", scope=None, stored_scope=None):
    """Drive the real deterministic-only ``run_scan`` and return its spy."""
    spy = PipelineSpy()
    job = {
        "type": "scan",
        "targets": [target],
        "budget": {},
        "recon_context": ReconContext(target_url=target),
        "scan_mode": "deterministic",
    }
    if scope is not None:
        job["scope"] = scope
    with (
        patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
        patch("feature_flags.is_enabled", side_effect=_flags(True)),
        patch("orchestrator_pkg.custom_rules.CustomRulesService"),
        patch("orchestrator_pkg.orchestrator.emit_thinking"),
        patch.object(Orchestrator, "_publish_scope", return_value=None),
        patch(
            "orchestrator_pkg.engagement.EngagementService.load_scope_config",
            return_value=stored_scope,
        ),
    ):
        orch.run_scan(job)
    return spy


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


class TestExecutionScopeAuthorization:
    """The engine's scope authority is the real one, on every deterministic path.

    Each test drives the orchestrator method and then inspects whether the
    inner runner was reached: an unauthorized target must be stopped at the
    engine boundary, not merely produce a finding-less result downstream.
    """

    def test_unauthorized_deterministic_only_target_is_never_dispatched(self):
        orch = _orch()
        spy = PipelineSpy()

        with (
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.custom_rules.CustomRulesService"),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
            patch.object(Orchestrator, "_publish_scope", return_value=None),
        ):
            orch.run_scan(
                {
                    "type": "scan",
                    "targets": ["https://evil.test"],
                    "budget": {},
                    "recon_context": ReconContext(target_url="https://evil.test"),
                    "scan_mode": "deterministic",
                }
            )

        assert spy.runners, "the deterministic pipeline never ran"
        assert spy.runners[0]._engine.scope_validator is not None
        assert orch.tool_runner.calls == []
        last = orch.engagement_state.tool_history[-1]
        assert last.tool == "nuclei"
        assert last.success is False
        assert last.status == "scope_error"

    def test_unauthorized_per_target_fallback_target_is_never_dispatched(self):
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
                ["https://evil.test"],
                ReconContext(target_url="https://evil.test"),
                "high",
            )

        assert orch._agent_fallback_targets == {"https://evil.test"}
        assert spy.runners, "the fallback pipeline never ran"
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_unauthorized_safety_net_target_is_never_dispatched(self):
        orch = _orch()

        def fake_agent_scan(*args, **kwargs):
            orch._agent_fallback_targets = set()
            orch._agent_tried_tools_by_target = {"https://evil.test": {"nuclei"}}
            orch._agent_tried_tools = {"nuclei"}
            return []

        spy = PipelineSpy()
        with (
            patch.object(
                Orchestrator, "run_scan_with_agent", side_effect=fake_agent_scan
            ),
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.orchestrator._emit_scan_metrics"),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch._run_scan_with_fallback(
                ["https://evil.test"],
                ReconContext(target_url="https://evil.test"),
                {},
                "high",
                {},
            )

        assert spy.runners, "the safety-net pipeline never ran"
        assert spy.runners[0]._engine.scope_validator is not None
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_scope_change_rebuilds_the_engine_instead_of_reusing_it(self):
        orch = _orch()
        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            first = orch._pipeline_execution_engine()
        assert first.scope_validator.validate_target("https://example.com")

        orch.allowed_targets = ["other.test"]
        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            second = orch._pipeline_execution_engine()

        assert second is not first
        assert second.scope_validator.validate_target("https://other.test")
        with pytest.raises(Exception):
            second.scope_validator.validate_target("https://example.com")

    def test_no_configured_authority_denies_before_dispatch(self, monkeypatch):
        for name in (
            "ARGUS_ALLOW_UNSCOPED",
            "ARGUS_SCOPE_MODE",
            "ARGUS_ALLOWED_TARGETS",
            "ARGUS_BLOCKED_TARGETS",
        ):
            monkeypatch.delenv(name, raising=False)
        orch = _orch()
        orch.allowed_targets = None
        orch.blocked_targets = None
        orch.scope_mode = "allowlist"
        # No scope was supplied at all, so resolution (not a run scope) decides.
        orch.run_scope_supplied = False

        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine()
        result = EngineToolRunner(engine).run(
            "nuclei", ["https://example.com"], timeout=5
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []

    def test_empty_run_allowlist_denies_before_dispatch_even_when_unscoped(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        orch = _orch()
        orch.allowed_targets = []
        orch.blocked_targets = []
        orch.scope_mode = "allowlist"

        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine()
        result = EngineToolRunner(engine).run(
            "nuclei", ["https://example.com"], timeout=5
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_empty_explicit_scope_denies_before_dispatch_despite_a_permissive_run_scope(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        orch = _orch()  # its run scope authorizes example.com

        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine(authorized_scope={})
        result = EngineToolRunner(engine).run(
            "nuclei", ["https://example.com"], timeout=5
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_deterministic_only_run_with_an_empty_allowlist_never_dispatches(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        orch = _orch()
        orch.allowed_targets = []
        orch.blocked_targets = []
        spy = PipelineSpy()

        with (
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.custom_rules.CustomRulesService"),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
            patch.object(Orchestrator, "_publish_scope", return_value=None),
        ):
            orch.run_scan(
                {
                    "type": "scan",
                    "targets": ["https://example.com"],
                    "scope": {"mode": "allowlist", "allowed_targets": []},
                    "budget": {},
                    "recon_context": ReconContext(target_url="https://example.com"),
                    "scan_mode": "deterministic",
                }
            )

        assert spy.runners, "the deterministic pipeline never ran"
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_streaming_is_authorized_before_the_inner_runner(self):
        orch = _orch()
        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine()
        lines: list[str] = []

        result = EngineToolRunner(engine).run_streaming(
            "nuclei", ["https://evil.test"], 5, lines.append
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []
        assert lines == []

    def test_agent_and_deterministic_paths_share_one_resolved_validator(self):
        orch = _orch()
        agent = MagicMock()
        agent.run.return_value = []

        with (
            patch("agent.create_phase_agent", return_value=agent),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
        ):
            orch.run_scan_with_agent(
                ["https://example.com"],
                ReconContext(target_url="https://example.com"),
                "high",
            )

        agent_engine = agent.registry.set_execution_engine.call_args.args[0]
        assert agent_engine.scope_validator is orch._execution_engine.scope_validator
        assert agent_engine.scope_validator.validate_target("https://example.com") is True
        with pytest.raises(Exception):
            agent_engine.scope_validator.validate_target("https://evil.test")

    # ── Run-scope provenance: supplied-but-empty vs absent ─────────────

    def test_explicit_allowlist_without_target_lists_denies_despite_environment(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        # The environment allowlist would authorize the target on its own.
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")
        orch = _orch()

        spy = _run_deterministic_scan(orch, scope={"mode": "allowlist"})

        assert orch.run_scope_supplied is True
        assert orch.allowed_targets is None
        assert spy.runners, "the deterministic pipeline never ran"
        validator = spy.runners[0]._engine.scope_validator
        with pytest.raises(Exception):
            validator.validate_target("https://example.com")
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_explicit_allowlist_without_target_lists_denies_despite_unscoped_override(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        orch = _orch()

        spy = _run_deterministic_scan(orch, scope={"mode": "allowlist"})

        assert spy.runners, "the deterministic pipeline never ran"
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_explicit_allowlist_without_target_lists_denies_on_the_agent_first_path(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")
        orch = _orch()
        agent = MagicMock()
        agent.run.return_value = []
        spy = PipelineSpy()

        with (
            patch("agent.create_phase_agent", return_value=agent),
            patch.dict(_DR_NS, {"execute_scan_pipeline": spy}),
            patch("feature_flags.is_enabled", side_effect=_flags(True)),
            patch("orchestrator_pkg.custom_rules.CustomRulesService"),
            patch("orchestrator_pkg.orchestrator.emit_thinking"),
            patch.object(Orchestrator, "_publish_scope", return_value=None),
            patch.object(Orchestrator, "_run_swarm_specialists", return_value=[]),
            patch("orchestrator_pkg.orchestrator._emit_scan_metrics"),
        ):
            orch.run_scan(
                {
                    "type": "scan",
                    "targets": ["https://example.com"],
                    "scope": {"mode": "allowlist"},
                    "budget": {},
                    "recon_context": ReconContext(target_url="https://example.com"),
                }
            )

        agent_engine = agent.registry.set_execution_engine.call_args.args[0]
        with pytest.raises(Exception):
            agent_engine.scope_validator.validate_target("https://example.com")
        assert orch.tool_runner.calls == []

    def test_no_run_scope_supplied_still_resolves_the_environment_authority(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")
        orch = _orch()
        # This job supplies no scope, and no engagement scope is persisted.
        orch.run_scope_supplied = False

        spy = _run_deterministic_scan(orch)

        assert orch.run_scope_supplied is False
        assert spy.runners, "the deterministic pipeline never ran"
        validator = spy.runners[0]._engine.scope_validator
        assert validator.validate_target("https://example.com") is True
        assert [call[0] for call in orch.tool_runner.calls] == ["nuclei"]
        assert orch.engagement_state.tool_history[-1].success is True

    def test_scope_loaded_from_the_engagement_record_keeps_its_provenance(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")
        orch = _orch()

        spy = _run_deterministic_scan(orch, stored_scope={"mode": "allowlist"})

        # A persisted scope that names no targets authorizes nothing, exactly
        # like one supplied in the job payload.
        assert orch.run_scope_supplied is True
        assert spy.runners, "the deterministic pipeline never ran"
        validator = spy.runners[0]._engine.scope_validator
        with pytest.raises(Exception):
            validator.validate_target("https://example.com")
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    # ── ``enforce`` is a strict allowlist at the engine boundary ───────

    def test_enforce_mode_permits_its_allowlisted_target_and_blocks_the_rest(self):
        orch = _orch()
        orch.scope_mode = "enforce"
        orch.allowed_targets = ["example.com"]
        orch.blocked_targets = []

        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine()
        assert engine.scope_validator.validate_target("https://example.com") is True
        result = EngineToolRunner(engine).run(
            "nuclei", ["https://evil.test"], timeout=5
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []
        assert orch.engagement_state.tool_history[-1].status == "scope_error"

    def test_enforce_mode_without_targets_denies_before_dispatch(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        orch = _orch()
        orch.scope_mode = "enforce"
        orch.allowed_targets = None
        orch.blocked_targets = None

        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine()
        result = EngineToolRunner(engine).run(
            "nuclei", ["https://example.com"], timeout=5
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []

    def test_unsupported_run_scope_mode_denies_before_dispatch(self):
        orch = _orch()
        orch.scope_mode = "audit"
        orch.allowed_targets = ["example.com"]
        orch.blocked_targets = []

        with patch("feature_flags.is_enabled", side_effect=_flags(True)):
            engine = orch._pipeline_execution_engine()
        result = EngineToolRunner(engine).run(
            "nuclei", ["https://example.com"], timeout=5
        )

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert orch.tool_runner.calls == []
