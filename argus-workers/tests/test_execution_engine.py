"""Execution-boundary tests for runtime.execution_engine.

These exercise real dispatch behaviour — ordering, refusal, normalisation,
recording — rather than constructor shape. The constructor smoke tests that
used to live here moved into the first test below.
"""

import pytest

from agent.agent_result import AgentResult
from runtime.engagement_state import EngagementState
from runtime.execution_engine import (
    REDACTED,
    ExecutionEngine,
    redact_arguments,
    redact_text,
)
from runtime.rate_limiter import acquire_for_execution, extract_host
from tool_core.result import ToolStatus, UnifiedToolResult


class FakeScope:
    """Scope validator limited to the given domains; no DNS, no network."""

    def __init__(self, domains):
        self.domains = list(domains)
        self.checked = []

    def validate_target(self, target):
        from exceptions import ScopeViolationError

        self.checked.append(target)
        host = target.split("://")[-1].split("/")[0].split(":")[0].lower()
        if not any(host == d or host.endswith("." + d) for d in self.domains):
            raise ScopeViolationError(f"{target} out of scope")


class RejectingLimiter:
    def __init__(self):
        self.hosts = []

    def acquire(self, host):
        self.hosts.append(host)
        raise RuntimeError("budget exhausted")


class RecordingLimiter:
    def __init__(self):
        self.hosts = []

    def acquire(self, host):
        self.hosts.append(host)
        return True


def ok_result(tool="nuclei", stdout="ok"):
    result = UnifiedToolResult(tool_name=tool, stdout=stdout)
    result.status = ToolStatus.SUCCESS
    result.mark_finished()
    return result


def _host_of(args):
    return next((extract_host(a) for a in args if extract_host(a)), None)


class RateLimitedRunner:
    """A ToolRunner stand-in that consults the limiter, like the real one.

    It calls ``acquire_for_execution`` exactly where tools/tool_runner.py does,
    so the test measures the real double-acquisition risk rather than a
    simplified runner that never rate limits.
    """

    def __init__(self):
        self.calls = 0
        self.acquired = []

    def run(self, name, args, timeout=None, **kwargs):
        self.acquired.append(acquire_for_execution(_host_of(args)))
        self.calls += 1
        return ok_result()

    def run_streaming(self, name, args, timeout, on_line, **kwargs):
        self.acquired.append(acquire_for_execution(_host_of(args)))
        on_line("stdout line")
        return ok_result()


class TestExecutionEngineBoundary:
    def test_requires_a_dispatch_source(self):
        with pytest.raises(TypeError):
            ExecutionEngine()

    def test_successful_execution_returns_the_tool_result(self):
        class Runner:
            def __init__(self):
                self.calls = []

            def run(self, name, args, timeout=None, **kwargs):
                self.calls.append((name, args, timeout, kwargs))
                return ok_result(stdout="scan complete")

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner)

        result = engine.execute("nuclei", args=["https://example.com"], timeout=42)

        assert result.success is True
        assert result.stdout == "scan complete"
        assert runner.calls == [("nuclei", ["https://example.com"], 42, {})]

    def test_middleware_runs_in_registration_order(self):
        runner = type("R", (), {"run": lambda self, *a, **k: ok_result()})()
        engine = ExecutionEngine(tool_runner=runner)
        seen = []

        engine.add_middleware(lambda n, a, k: seen.append("first") or (n, a, k))
        engine.add_middleware(lambda n, a, k: seen.append("second") or (n, a, k))
        engine.execute("nuclei", args=[])

        assert seen == ["first", "second"]

    def test_middleware_can_modify_the_request(self):
        calls = []

        class Runner:
            def run(self, name, args, timeout=None, **kwargs):
                calls.append((name, args, kwargs))
                return ok_result()

        engine = ExecutionEngine(tool_runner=Runner())
        engine.add_middleware(
            lambda n, a, k: ("modified_" + n, ["modified"], {"depth": 2})
        )
        engine.execute("nuclei", args=["original"], target="https://example.com")

        assert calls == [("modified_nuclei", ["modified"], {"depth": 2})]

    def test_middleware_rejection_prevents_dispatch(self):
        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, *a, **k):
                self.calls += 1
                return ok_result()

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner)
        engine.add_middleware(lambda n, a, k: None)

        result = engine.execute("nuclei", args=["out-of-scope"])

        assert result.success is False
        assert "Blocked by middleware" in result.stderr
        assert runner.calls == 0

    def test_middleware_exception_blocks_instead_of_allowing(self):
        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, *a, **k):
                self.calls += 1
                return ok_result()

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner)

        def exploding(n, a, k):
            raise RuntimeError("validator unavailable")

        engine.add_middleware(exploding)
        result = engine.execute("nuclei", args=["target"])

        assert result.success is False
        assert runner.calls == 0
        assert "validator unavailable" in result.stderr

    def test_tool_exception_is_returned_not_raised(self):
        class Runner:
            def run(self, *a, **k):
                raise RuntimeError("Tool crashed")

        engine = ExecutionEngine(tool_runner=Runner())
        result = engine.execute("nuclei", args=["target"])

        assert result.success is False
        assert result.status == ToolStatus.EXCEPTION
        assert "Tool crashed" in result.stderr

    def test_timeout_is_reported_as_a_timeout(self):
        class Runner:
            def run(self, *a, **k):
                raise TimeoutError("deadline exceeded")

        engine = ExecutionEngine(tool_runner=Runner())
        result = engine.execute("nuclei", args=["target"], timeout=1)

        assert result.success is False
        assert result.status == ToolStatus.TIMEOUT
        assert result.is_timeout is True


class TestScopeEnforcement:
    def test_out_of_scope_target_never_reaches_the_tool(self):
        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, *a, **k):
                self.calls += 1
                return ok_result()

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner, scope_validator=FakeScope(["example.com"]))

        result = engine.execute("nuclei", args=[], target="https://evil.test")

        assert result.success is False
        assert result.status == ToolStatus.SCOPE_ERROR
        assert runner.calls == 0

    def test_in_scope_target_executes(self):
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            scope_validator=FakeScope(["example.com"]),
        )

        assert engine.execute("nuclei", args=[], target="https://example.com/api").success

    def test_out_of_scope_positional_argument_is_blocked(self):
        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, *a, **k):
                self.calls += 1
                return ok_result()

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner, scope_validator=FakeScope(["example.com"]))

        # No keyword target at all: a bare hostname as argv is still a target.
        result = engine.execute("nuclei", args=["evil.test"])

        assert result.success is False
        assert runner.calls == 0

    def test_non_string_target_argument_is_unverifiable_and_blocked(self):
        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, *a, **k):
                self.calls += 1
                return ok_result()

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner, scope_validator=FakeScope(["example.com"]))

        result = engine.execute("nuclei", args=[], target={"host": "example.com"})

        assert result.success is False
        assert runner.calls == 0

    def test_list_of_targets_is_checked_element_by_element(self):
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            scope_validator=FakeScope(["example.com"]),
        )

        result = engine.execute(
            "nuclei", args=[], targets=["https://example.com", "https://evil.test"]
        )

        assert result.success is False

    def test_middleware_error_does_not_allow_execution(self):
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            scope_validator=FakeScope([]),
        )

        # Empty fake scope rejects everything, which is the fail-closed default.
        assert engine.execute("nuclei", args=[], target="example.com").success is False


class TestRateLimiting:
    def test_limiter_is_consulted_for_the_target_host(self):
        limiter = RecordingLimiter()
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            rate_limiter=limiter,
        )

        engine.execute("nuclei", args=[], target="https://example.com/path")

        assert limiter.hosts == ["example.com"]
        assert engine.rate_limit_events()[0]["host"] == "example.com"

    def test_rejecting_limiter_blocks_and_is_not_a_success(self):
        class Runner:
            def __init__(self):
                self.calls = 0

            def run(self, *a, **k):
                self.calls += 1
                return ok_result()

        runner = Runner()
        engine = ExecutionEngine(tool_runner=runner, rate_limiter=RejectingLimiter())

        result = engine.execute("nuclei", args=[], target="https://example.com")

        assert result.success is False
        assert "rate limited" in result.stderr
        assert runner.calls == 0

    def test_engine_and_runner_take_exactly_one_slot(self):
        """Regression: the engine's middleware and ToolRunner both acquired."""
        limiter = RecordingLimiter()
        runner = RateLimitedRunner()
        engine = ExecutionEngine(tool_runner=runner, rate_limiter=limiter)

        engine.execute("nuclei", args=["https://example.com"])

        assert limiter.hosts == ["example.com"]
        # The runner still consulted the limiter — and was told the slot was
        # already taken for this execution.
        assert runner.acquired == [False]
        assert runner.calls == 1
        assert len(engine.rate_limit_events()) == 1

    def test_streaming_execution_takes_exactly_one_slot(self):
        limiter = RecordingLimiter()
        runner = RateLimitedRunner()
        engine = ExecutionEngine(tool_runner=runner, rate_limiter=limiter)
        lines = []

        engine.execute_streaming(
            "nuclei",
            args=["https://example.com"],
            timeout=5,
            on_line=lines.append,
        )

        assert limiter.hosts == ["example.com"]
        assert runner.acquired == [False]
        assert lines == ["stdout line"]

    def test_direct_runner_call_still_acquires_without_an_engine(self, monkeypatch):
        """Legacy/direct ToolRunner calls keep their rate-limit guarantee."""

        class Limiter:
            def __init__(self):
                self.hosts = []

            def acquire(self, host):
                self.hosts.append(host)
                return True

        limiter = Limiter()
        monkeypatch.setattr(
            "runtime.rate_limiter.PER_HOST_LIMITER", limiter, raising=True
        )

        assert acquire_for_execution("example.com") is True
        assert limiter.hosts == ["example.com"]


class TestRecording:
    def _state(self):
        return EngagementState("eng-1")

    def test_successful_execution_is_recorded_once(self):
        state = self._state()
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result(stdout="found 2")})(),
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://example.com")

        assert len(state.tool_history) == 1
        record = state.tool_history[0]
        assert record.tool == "nuclei"
        assert record.success is True
        assert record.result_summary == "found 2"
        assert record.duration_ms >= 0

    def test_blocked_execution_is_recorded_as_a_failure(self):
        state = self._state()
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            scope_validator=FakeScope(["example.com"]),
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://evil.test")

        assert len(state.tool_history) == 1
        assert state.tool_history[0].success is False
        assert "out of scope" in state.tool_history[0].failure_state

    def test_credentials_are_redacted_in_history(self):
        state = self._state()
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            engagement_state=state,
        )

        engine.execute(
            "sqlmap",
            args=[],
            target="https://example.com",
            password="hunter2",
            headers={"Authorization": "Bearer abcdef", "X-Trace": "keep"},
        )

        recorded = state.tool_history[0].args
        assert recorded["password"] == REDACTED
        assert recorded["headers"]["Authorization"] == REDACTED
        assert recorded["headers"]["X-Trace"] == "keep"
        assert "hunter2" not in str(recorded)
        assert "abcdef" not in str(recorded)

    def test_redact_arguments_handles_url_credentials(self):
        cleaned = redact_arguments({"target": "https://user:pass@example.com/x"})

        assert "user:pass" not in cleaned["target"]
        assert cleaned["target"].endswith("@example.com/x")

    def test_agent_result_success_output_is_recorded(self):
        state = self._state()
        engine = ExecutionEngine(
            dispatcher=lambda name, args, kwargs, timeout: AgentResult(
                tool=name, success=True, output="2 findings in /admin"
            ),
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://example.com")

        record = state.tool_history[0]
        assert record.success is True
        assert record.result_summary == "2 findings in /admin"
        assert record.failure_state == ""
        assert record.status == "success"
        assert record.metadata == {"status": "success", "result_type": "AgentResult"}

    def test_agent_result_failure_explanation_is_recorded(self):
        state = self._state()
        engine = ExecutionEngine(
            dispatcher=lambda name, args, kwargs, timeout: AgentResult(
                tool=name, success=False, error="401 Unauthorized from upstream"
            ),
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://example.com")

        record = state.tool_history[0]
        assert record.success is False
        assert record.failure_state == "401 Unauthorized from upstream"
        assert record.status == "failure"

    def test_timeout_and_middleware_block_statuses_are_distinct(self):
        class TimingOut:
            def run(self, *a, **k):
                raise TimeoutError("deadline exceeded")

        state = self._state()
        engine = ExecutionEngine(tool_runner=TimingOut(), engagement_state=state)
        engine.execute("nuclei", args=[], target="https://example.com")

        timeout_record = state.tool_history[-1]
        assert timeout_record.status == "timeout"
        assert timeout_record.success is False

        blocked_engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            engagement_state=state,
        )
        blocked_engine.add_middleware(lambda n, a, k: None)
        blocked_engine.execute("nuclei", args=[], target="https://example.com")

        blocked_record = state.tool_history[-1]
        assert blocked_record.status == "skipped"
        assert blocked_record.metadata["blocked"] == "skipped"
        assert blocked_record.status != timeout_record.status

    def test_secrets_in_agent_output_are_sanitized(self):
        state = self._state()
        engine = ExecutionEngine(
            dispatcher=lambda name, args, kwargs, timeout: AgentResult(
                tool=name,
                success=True,
                output=(
                    "Authorization: Bearer sk-live-abcdef123\n"
                    "password=hunter2\n"
                    "replayed https://user:pw@example.com/x"
                ),
            ),
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://example.com")

        recorded = str(state.tool_history[0].result_summary)
        assert "sk-live-abcdef123" not in recorded
        assert "hunter2" not in recorded
        assert "user:pw" not in recorded
        assert REDACTED in recorded

    def test_secrets_in_tool_error_are_sanitized(self):
        state = self._state()
        failing = UnifiedToolResult(
            tool_name="nuclei",
            status=ToolStatus.EXCEPTION,
            stderr="api_key=abc123 rejected by https://user:pw@example.com",
            error_message="api_key=abc123 rejected by https://user:pw@example.com",
        )
        failing.mark_finished()
        engine = ExecutionEngine(
            dispatcher=lambda name, args, kwargs, timeout: failing,
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://example.com")

        record = state.tool_history[0]
        assert record.success is False
        assert "abc123" not in record.failure_state
        assert "user:pw" not in record.failure_state
        assert "api_key" in record.failure_state

    def test_redact_text_keeps_ordinary_output(self):
        text = "found 2 endpoints on https://example.com/admin rate=10"
        assert redact_text(text) == text

    def test_same_execution_observed_twice_is_recorded_once(self):
        state = self._state()
        engine = ExecutionEngine(
            tool_runner=type("R", (), {"run": lambda self, *a, **k: ok_result()})(),
            engagement_state=state,
        )

        engine.execute("nuclei", args=[], target="https://example.com")

        # An outer layer replaying the same record must not double history.
        record = state.tool_history[0]
        state.record_tool_execution(record)

        assert len(state.tool_history) == 1


class TestDispatcherMode:
    def test_agent_dispatcher_is_used_instead_of_a_tool_runner(self):
        calls = []

        def dispatcher(name, args, kwargs, timeout):
            calls.append((name, args, kwargs, timeout))
            return ok_result(tool=name, stdout="agent tool")

        engine = ExecutionEngine(dispatcher=dispatcher)

        result = engine.execute("nuclei", args=[], timeout=12, target="https://example.com")

        assert result.stdout == "agent tool"
        assert calls == [
            ("nuclei", [], {"target": "https://example.com"}, 12)
        ]

    def test_dispatcher_exception_is_normalised(self):
        def dispatcher(name, args, kwargs, timeout):
            raise ValueError("bad arguments")

        engine = ExecutionEngine(dispatcher=dispatcher)
        result = engine.execute("nuclei", args=[])

        assert result.success is False
        assert "bad arguments" in result.stderr
