"""Cross-runtime tests for the shared execution boundary.

The point is not that ExecutionEngine has methods, but that the agent path and
the deterministic fallback both reach a tool through it — and that neither can
reach one around it.
"""

from types import SimpleNamespace

from agent.agent_result import AgentResult
from agent.tool_registry import ToolRegistry
from runtime.deterministic_runtime import DeterministicRuntime
from runtime.engagement_state import EngagementState
from runtime.execution_engine import EngineToolRunner, ExecutionEngine
from tool_core.result import ToolStatus, UnifiedToolResult


class FakeScope:
    def __init__(self, domains):
        self.domains = list(domains)

    def validate_target(self, target):
        from exceptions import ScopeViolationError

        host = target.split("://")[-1].split("/")[0].split(":")[0].lower()
        if not any(host == d or host.endswith("." + d) for d in self.domains):
            raise ScopeViolationError(f"{target} out of scope")


def ok_result(tool="nuclei", stdout="ok"):
    result = UnifiedToolResult(tool_name=tool, stdout=stdout)
    result.status = ToolStatus.SUCCESS
    result.mark_finished()
    return result


def agent_registry(state, calls):
    registry = ToolRegistry()

    def run(target=""):
        calls.append(target)
        return AgentResult(tool="nuclei", success=True, output="ok")

    registry.register(
        "nuclei",
        run,
        {
            "name": "nuclei",
            "description": "scan",
            "parameters": [{"name": "target", "type": "string", "required": False}],
        },
    )
    engine = ExecutionEngine(
        dispatcher=lambda name, args, kwargs, timeout: registry.dispatch(
            name, kwargs, timeout
        ),
        scope_validator=FakeScope(["example.com"]),
        engagement_state=state,
    )
    registry.set_execution_engine(engine)
    return registry, engine


class TestAgentPath:
    def test_agent_call_dispatches_through_the_engine(self):
        state = EngagementState("eng-1")
        calls = []
        registry, engine = agent_registry(state, calls)

        result = registry.call("nuclei", target="https://example.com")

        assert result.success is True
        assert calls == ["https://example.com"]
        assert len(state.tool_history) == 1
        assert state.tool_history[0].tool == "nuclei"

    def test_out_of_scope_call_never_reaches_the_tool(self):
        state = EngagementState("eng-1")
        calls = []
        registry, _ = agent_registry(state, calls)

        result = registry.call("nuclei", target="https://evil.test")

        assert result.success is False
        assert calls == []
        assert len(state.tool_history) == 1
        assert state.tool_history[0].success is False

    def test_argument_validation_still_rejects_unknown_parameters(self):
        state = EngagementState("eng-1")
        calls = []
        registry, _ = agent_registry(state, calls)

        result = registry.call("nuclei", bogus_parameter="x")

        assert result.success is False
        assert getattr(result, "retryable", None) is False
        assert "bogus_parameter" in result.error
        assert calls == []

    def test_each_call_records_exactly_one_execution(self):
        state = EngagementState("eng-1")
        calls = []
        registry, _ = agent_registry(state, calls)

        registry.call("nuclei", target="https://example.com")
        registry.call("nuclei", target="https://example.com")

        assert len(calls) == 2
        assert len(state.tool_history) == 2


class TestDeterministicPath:
    def _ctx(self):
        class Runner:
            def __init__(self):
                self.calls = []

            def run(self, name, args, timeout=None, **kwargs):
                self.calls.append((name, list(args), timeout))
                return ok_result()

        return SimpleNamespace(tool_runner=Runner())

    def test_pipeline_tool_calls_go_through_the_engine(self, monkeypatch):
        state = EngagementState("eng-1")
        ctx = self._ctx()
        inner = ctx.tool_runner
        engine = ExecutionEngine(
            tool_runner=inner,
            scope_validator=FakeScope(["example.com"]),
            engagement_state=state,
        )
        seen = {}

        def fake_pipeline(ctx, targets, budget, aggressiveness, auth_config=None, **kwargs):
            seen["runner"] = type(ctx.tool_runner).__name__
            good = ctx.tool_runner.run("nuclei", ["https://example.com"], timeout=5)
            bad = ctx.tool_runner.run("nuclei", ["https://evil.test"], timeout=5)
            return [{"ok": good.success, "blocked": bad.success is False}]

        monkeypatch.setattr(
            "runtime.deterministic_runtime.execute_scan_pipeline", fake_pipeline
        )

        findings = DeterministicRuntime(ctx, execution_engine=engine).run(
            ["https://example.com"], {}
        )

        assert seen["runner"] == "EngineToolRunner"
        assert findings == [{"ok": True, "blocked": True}]
        # Scope blocked one of the two, so the real runner saw exactly one call.
        assert len(inner.calls) == 1
        assert inner.calls[0][1] == ["https://example.com"]
        # Restored for the next runtime.
        assert ctx.tool_runner is inner

    def test_pipeline_runs_unprotected_when_no_engine_is_supplied(self):
        """No engine means the legacy path, not a half-wired boundary."""
        ctx = self._ctx()
        assert ctx.tool_runner is not None
        runtime = DeterministicRuntime(ctx)
        assert runtime.execution_engine is None


class TestCrossRuntimeEquivalence:
    def test_both_paths_block_the_same_out_of_scope_target(self):
        state = EngagementState("eng-1")
        agent_state = EngagementState("eng-1")
        calls = []
        registry, _ = agent_registry(agent_state, calls)

        agent_result = registry.call("nuclei", target="https://evil.test")

        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            scope_validator=FakeScope(["example.com"]),
            engagement_state=state,
        )
        det_result = engine.execute("nuclei", args=[], target="https://evil.test")

        assert agent_result.success is False
        assert det_result.success is False
        assert det_result.status == ToolStatus.SCOPE_ERROR
        assert len(agent_state.tool_history) == 1
        assert len(state.tool_history) == 1

    def test_streaming_adapter_takes_one_slot_and_records_once(self):
        from runtime.rate_limiter import acquire_for_execution

        class Limiter:
            def __init__(self):
                self.hosts = []

            def acquire(self, host):
                self.hosts.append(host)
                return True

        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, name, args, timeout=None, **kwargs):
                self.calls += 1
                return ok_result()

            def run_streaming(self, name, args, timeout, on_line, **kwargs):
                # Same call site as the real ToolRunner.run_streaming.
                acquire_for_execution(args[0] if args else None)
                self.calls += 1
                on_line("line")
                return ok_result()

        state = EngagementState("eng-1")
        runner = Runner()
        limiter = Limiter()
        engine = ExecutionEngine(
            tool_runner=runner, engagement_state=state, rate_limiter=limiter
        )
        wrapper = EngineToolRunner(engine, inner=runner)
        lines = []

        wrapper.run_streaming("nuclei", ["https://example.com"], 5, lines.append)

        assert limiter.hosts == ["example.com"]
        assert runner.calls == 1
        assert lines == ["line"]
        assert len(state.tool_history) == 1

    def test_engine_tool_runner_exposes_the_wrapped_runner(self):
        class Runner:
            sandbox_dir = "/tmp/sandbox"

            def run(self, *a, **k):
                return ok_result()

        runner = Runner()
        wrapper = EngineToolRunner(ExecutionEngine(tool_runner=runner), inner=runner)

        assert wrapper.sandbox_dir == "/tmp/sandbox"
        assert wrapper.run("nuclei", ["https://example.com"]).success is True
