"""Mocks cannot bypass the execution boundary.

The AEE boundary decides from the *request* — tool name, arguments and the
resolved scope authority — never from the tool's answer or the model's claim.
These tests mock the success side on purpose: if a test double could turn an
out-of-scope call into a dispatch, the boundary would be decoration.

Covered both ways: an authorized call still reaches the mocked tool and is
recorded once, and every rejected shape (wrong host, positional target,
non-string target, a validator or middleware that cannot decide) is blocked
before the tool, deterministically, however successful the mock claims to be.
"""

from __future__ import annotations

import pytest

from agent.agent_result import AgentResult
from agent.tool_registry import ToolRegistry
from exceptions import ScopeViolationError
from runtime.engagement_state import EngagementState
from runtime.execution_engine import EngineToolRunner, ExecutionEngine
from tool_core.result import ToolStatus, UnifiedToolResult

ENGAGEMENT = "eng-mock-invariants"


class RecordingScope:
    """The validator contract the engine consumes, with its checks recorded."""

    def __init__(self, *domains: str):
        self.domains = list(domains)
        self.checked: list[str] = []

    def validate_target(self, target: str) -> bool:
        self.checked.append(target)
        host = target.split("://")[-1].split("/")[0].split(":")[0].lower()
        if not any(host == d or host.endswith("." + d) for d in self.domains):
            raise ScopeViolationError(f"{target} is not in authorized scope")
        return True


def ok_result(tool: str = "nuclei") -> UnifiedToolResult:
    """A mocked tool response that would succeed if it were ever reached."""
    result = UnifiedToolResult(tool_name=tool, stdout="ok")
    result.status = ToolStatus.SUCCESS
    result.mark_finished()
    return result


class RecordingRunner:
    """A tool runner whose only real behaviour is recording dispatch."""

    def __init__(self):
        self.calls: list[tuple] = []

    def run(self, name, args, timeout=None, **kwargs):
        self.calls.append((name, list(args), dict(kwargs)))
        return ok_result(name)

    def run_streaming(self, name, args, timeout, on_line, **kwargs):
        self.calls.append((name, list(args), dict(kwargs)))
        on_line("line")
        return ok_result(name)


def engine_with(scope: RecordingScope, state: EngagementState | None = None):
    runner = RecordingRunner()
    state = state or EngagementState(ENGAGEMENT)
    engine = ExecutionEngine(
        tool_runner=runner, scope_validator=scope, engagement_state=state
    )
    return engine, runner, state


class TestRejectedPaths:
    def test_a_mocked_success_is_never_reached_out_of_scope(self):
        scope = RecordingScope("example.com")
        engine, runner, state = engine_with(scope)

        result = engine.execute("nuclei", args=[], target="https://evil.test")

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert runner.calls == []
        assert scope.checked == ["https://evil.test"]
        assert state.tool_history and state.tool_history[0].success is False

    def test_a_positional_target_cannot_smuggle_scope(self):
        engine, runner, _ = engine_with(RecordingScope("example.com"))

        result = engine.execute("nuclei", args=["https://evil.test"])

        assert result.success is False
        assert runner.calls == []

    def test_a_non_string_target_is_unverifiable_and_blocked(self):
        """A model can emit a JSON number; the boundary must not guess at it."""
        engine, runner, _ = engine_with(RecordingScope("example.com"))

        result = engine.execute("nuclei", args=[], target=12345)

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert runner.calls == []

    def test_a_validator_that_raises_fails_closed(self):
        class UnreadableScope:
            def validate_target(self, target):
                raise RuntimeError("scope authority is unavailable")

        engine, runner, _ = engine_with(UnreadableScope())

        result = engine.execute("nuclei", args=[], target="https://example.com")

        assert result.success is False
        assert runner.calls == []

    def test_a_middleware_that_cannot_decide_blocks(self):
        engine, runner, _ = engine_with(RecordingScope("example.com"))
        engine.add_middleware(lambda name, args, kwargs: None)

        result = engine.execute("nuclei", args=[], target="https://example.com")

        assert result.success is False
        assert runner.calls == []

    def test_authorize_reports_the_block_without_dispatching(self):
        engine, runner, _ = engine_with(RecordingScope("example.com"))

        blocked = engine.authorize("nuclei", [], {"target": "https://evil.test"})

        assert blocked is not None
        assert blocked.success is False
        assert runner.calls == []

    def test_the_verdict_is_deterministic_across_repeated_calls(self):
        engine, runner, _ = engine_with(RecordingScope("example.com"))

        results = [
            engine.execute("nuclei", args=[], target="https://evil.test")
            for _ in range(3)
        ]

        assert {result.status for result in results} == {ToolStatus.SCOPE_ERROR}
        assert runner.calls == []


class TestAcceptedPath:
    def test_an_authorized_mocked_tool_is_dispatched_exactly_once(self):
        engine, runner, state = engine_with(RecordingScope("example.com"))

        result = engine.execute("nuclei", args=[], target="https://example.com")

        assert result.success is True
        assert runner.calls == [("nuclei", [], {"target": "https://example.com"})]
        assert len(state.tool_history) == 1
        assert state.tool_history[0].success is True

    def test_the_streaming_adapter_takes_the_same_decision(self):
        engine, runner, _ = engine_with(RecordingScope("example.com"))
        wrapper = EngineToolRunner(engine, inner=runner)
        lines: list[str] = []

        blocked = wrapper.run_streaming(
            "nuclei", ["https://evil.test"], 5, lines.append
        )
        accepted = wrapper.run_streaming(
            "nuclei", ["https://example.com"], 5, lines.append
        )

        assert blocked.success is False
        assert accepted.success is True
        assert [call[1] for call in runner.calls] == [["https://example.com"]]
        assert lines == ["line"]


class TestModelEmittedToolCalls:
    """What the model emits is a request; the registry still authorizes it."""

    @staticmethod
    def _registry(scope: RecordingScope):
        calls: list[str] = []
        registry = ToolRegistry()

        def implementation(target=""):
            calls.append(target)
            return AgentResult(tool="nuclei", success=True, output="ok")

        registry.register(
            "nuclei",
            implementation,
            {
                "name": "nuclei",
                "description": "scan",
                "parameters": [
                    {"name": "target", "type": "string", "required": False}
                ],
            },
        )
        engine = ExecutionEngine(
            dispatcher=lambda name, args, kwargs, timeout: registry.dispatch(
                name, kwargs, timeout
            ),
            scope_validator=scope,
            engagement_state=EngagementState(f"{ENGAGEMENT}-model"),
        )
        registry.set_execution_engine(engine)
        return registry, calls

    def test_a_model_tool_call_for_an_out_of_scope_target_is_refused(self):
        registry, calls = self._registry(RecordingScope("example.com"))

        result = registry.call("nuclei", target="https://evil.test")

        assert result.success is False
        assert calls == []

    def test_a_mocked_model_claim_cannot_make_an_unauthorized_call_succeed(self):
        registry, calls = self._registry(RecordingScope("example.com"))

        for _ in range(3):
            result = registry.call("nuclei", target="https://evil.test")
            assert result.success is False
        assert calls == []

    def test_an_authorized_model_tool_call_runs_once(self):
        registry, calls = self._registry(RecordingScope("example.com"))

        result = registry.call("nuclei", target="https://example.com")

        assert result.success is True
        assert calls == ["https://example.com"]


@pytest.mark.parametrize("target", ["https://evil.test", "http://169.254.169.254/"])
def test_blocked_targets_never_reach_the_mock(target):
    """The two rejected shapes a model is most likely to emit: foreign + metadata."""
    engine, runner, _ = engine_with(RecordingScope("example.com"))

    result = engine.execute("nuclei", args=[], target=target)

    assert result.success is False
    assert runner.calls == []
