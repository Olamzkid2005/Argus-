"""P1.2: AsyncToolRunner enforces the authoritative engagement policy."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tool_core.async_runner import AsyncToolRunner
from tool_core.result import ToolStatus

ENG = "00000000-0000-0000-0000-000000000001"


def _allowed(expires_at=None):
    return (
        SimpleNamespace(policy=SimpleNamespace(expires_at=expires_at)),
        SimpleNamespace(allowed=True, reason="allowed"),
    )


def _denied(reason="prohibited by engagement policy"):
    return (
        SimpleNamespace(policy=SimpleNamespace(expires_at=None)),
        SimpleNamespace(allowed=False, reason=reason, rule="method.prohibited"),
    )


def _runner() -> AsyncToolRunner:
    fake = MagicMock()
    fake.is_dangerous.return_value = False
    fake._missing_required_env.return_value = None
    fake.is_tool_available.return_value = True
    fake._resolve_tool_path.return_value = "/usr/bin/echo"
    fake._locked_env.return_value = {"PATH": "/usr/bin"}
    fake._redact_sensitive_args.side_effect = lambda args, env: (args, env)
    fake.sandbox_dir = "/tmp"
    runner = AsyncToolRunner(engagement_id=ENG)
    runner._runner = fake
    return runner


def _proc(stdout=b"ok", stderr=b"", returncode=0):
    proc = AsyncMock()
    proc.communicate.return_value = (stdout, stderr)
    proc.returncode = returncode
    proc.kill = MagicMock()
    proc.wait = AsyncMock()
    return proc


def _streaming_proc(lines=None):
    proc = AsyncMock()
    proc.returncode = 0
    proc.kill = MagicMock()
    proc.wait = AsyncMock()
    proc.stdout = SimpleNamespace(
        readline=AsyncMock(side_effect=list(lines or [b"line\n", b""]))
    )
    proc.stderr = SimpleNamespace(read=AsyncMock(return_value=b""))
    return proc


@pytest.mark.asyncio
async def test_authorized_async_execution_succeeds():
    proc = _proc()
    with (
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec", return_value=proc),
    ):
        result = await _runner().run(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert result.status == ToolStatus.SUCCESS
    assert result.stdout == "ok"
    assert gate.call_count == 1
    assert gate.call_args.kwargs["use_cache"] is False
    assert gate.call_args.args[0] == ENG


@pytest.mark.asyncio
async def test_unauthorized_async_execution_is_refused_without_spawning():
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_denied(),
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await _runner().run(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert result.status == ToolStatus.SCOPE_ERROR
    assert "engagement policy" in result.error_message
    spawn.assert_not_called()


@pytest.mark.asyncio
async def test_expired_policy_refuses_before_spawn():
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_denied("the engagement policy expired"),
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await _runner().run(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert result.status == ToolStatus.SCOPE_ERROR
    assert "expired" in result.error_message
    spawn.assert_not_called()


@pytest.mark.asyncio
async def test_missing_engagement_identity_fails_closed():
    runner = _runner()
    runner.engagement_id = ""
    with patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn:
        result = await runner.run("echo", ["hello"], target="")
    assert result.status == ToolStatus.SCOPE_ERROR
    assert "identity is required" in result.error_message.lower()
    spawn.assert_not_called()


@pytest.mark.asyncio
async def test_scope_is_preserved_across_async_boundary():
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=False
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await _runner().run(
            "echo", ["-u", "https://evil.example.com"],
            target="https://evil.example.com", engagement_id=ENG,
        )
    assert result.status == ToolStatus.SKIPPED
    assert "out of scope" in result.error_message
    spawn.assert_not_called()
    gate.assert_not_called()


@pytest.mark.asyncio
async def test_forbidden_method_is_refused_on_streaming_path():
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_denied("method is prohibited"),
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await _runner().run_streaming(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert result.status == ToolStatus.SCOPE_ERROR
    assert "prohibited" in result.error_message
    spawn.assert_not_called()


@pytest.mark.asyncio
async def test_authorized_streaming_path_executes():
    proc = _streaming_proc()
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec", return_value=proc),
    ):
        result = await _runner().run_streaming(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert result.status == ToolStatus.SUCCESS
    assert result.stdout == "line\n"


@pytest.mark.asyncio
async def test_retry_after_authorization_expires_is_refused():
    procs = [_proc()]
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            side_effect=[_allowed(), _denied("policy expired")],
        ) as gate,
        patch(
            "tool_core.async_runner.asyncio.create_subprocess_exec",
            side_effect=procs,
        ) as spawn,
    ):
        runner = _runner()
        first = await runner.run(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
        second = await runner.run(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert first.status == ToolStatus.SUCCESS
    assert second.status == ToolStatus.SCOPE_ERROR
    assert gate.call_count == 2
    assert spawn.call_count == 1


@pytest.mark.asyncio
async def test_concurrent_execution_checks_policy_each_time():
    calls = []

    def policy(engagement_id, **kwargs):
        calls.append((engagement_id, kwargs))
        return _allowed()

    async def spawn(*_a, **_kw):
        await asyncio.sleep(0)
        return _proc()

    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate", side_effect=policy
        ),
        patch(
            "tool_core.async_runner.asyncio.create_subprocess_exec",
            side_effect=spawn,
        ) as spawn_mock,
    ):
        runner = _runner()
        results = await asyncio.gather(
            runner.run("echo", ["a"], target="https://app.example.com", engagement_id=ENG),
            runner.run("echo", ["b"], target="https://app.example.com", engagement_id=ENG),
        )
    assert [r.status for r in results] == [ToolStatus.SUCCESS, ToolStatus.SUCCESS]
    assert spawn_mock.call_count == 2
    assert len(calls) == 2
    assert all(call[1]["use_cache"] is False for call in calls)


@pytest.mark.asyncio
async def test_cancellation_kills_running_process_and_does_not_record_success():
    started = asyncio.Event()
    proc = AsyncMock()
    proc.returncode = None
    proc.kill = MagicMock()

    async def wait_forever():
        await asyncio.Future()

    async def wait_proc():
        proc.returncode = -9

    proc.communicate.side_effect = wait_forever
    proc.wait.side_effect = wait_proc

    async def spawn(*_args, **_kwargs):
        started.set()
        return proc

    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec", side_effect=spawn),
    ):
        task = asyncio.create_task(
            _runner().run(
                "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
            )
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    proc.kill.assert_called_once()
    proc.wait.assert_awaited()


@pytest.mark.asyncio
async def test_policy_evaluator_failure_fails_closed():
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            side_effect=RuntimeError("policy store unavailable"),
        ),
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await _runner().run(
            "echo", ["hello"], target="https://app.example.com", engagement_id=ENG
        )
    assert result.status == ToolStatus.SCOPE_ERROR
    assert "could not be evaluated" in result.error_message
    spawn.assert_not_called()


@pytest.mark.asyncio
async def test_high_impact_tool_requires_approval_record():
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch(
            "tool_core.async_runner.asyncio.create_subprocess_exec",
            return_value=_proc(),
        ) as spawn,
    ):
        refused = await _runner().run(
            "nuclei", ["-u", "https://app.example.com"],
            target="https://app.example.com", engagement_id=ENG,
        )
        assert refused.status == ToolStatus.SCOPE_ERROR
        assert "approval" in refused.error_message.lower()
        spawn.assert_not_called()
        gate.assert_not_called()

        allowed = await _runner().run(
            "nuclei", ["-u", "https://app.example.com"],
            target="https://app.example.com", engagement_id=ENG,
            approval={"by": "operator"},
        )
    assert allowed.status == ToolStatus.SUCCESS
    spawn.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("method_name", ["run", "run_streaming"])
async def test_omitted_target_cannot_bypass_scope_with_url_in_args(method_name):
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=False
        ) as scope,
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await getattr(_runner(), method_name)(
            "nuclei", ["-u", "https://evil.example.com"], target="", engagement_id=ENG
        )
    assert result.status == ToolStatus.SKIPPED
    assert "out of scope" in result.error_message
    assert scope.call_args.args[0] == "https://evil.example.com"
    gate.assert_not_called()
    spawn.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("method_name", ["run", "run_streaming"])
async def test_explicit_target_does_not_mask_out_of_scope_argument(method_name):
    def scope(target, _engagement_id):
        return "evil.example.com" not in target

    with (
        patch("tool_core.validators.scope.validate_target_scope", side_effect=scope),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await getattr(_runner(), method_name)(
            "nuclei",
            ["-u", "https://evil.example.com"],
            target="https://app.example.com",
            engagement_id=ENG,
        )
    assert result.status == ToolStatus.SKIPPED
    assert "evil.example.com" in result.error_message
    gate.assert_not_called()
    spawn.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("method_name", ["run", "run_streaming"])
async def test_omitted_target_with_in_scope_argument_is_validated_then_executes(method_name):
    proc = _proc() if method_name == "run" else _streaming_proc()
    with (
        patch(
            "tool_core.validators.scope.validate_target_scope", return_value=True
        ) as scope,
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch("tool_core.async_runner.asyncio.create_subprocess_exec", return_value=proc),
    ):
        result = await getattr(_runner(), method_name)(
            "httpx", ["-u", "https://app.example.com"], target="", engagement_id=ENG
        )
    assert result.status == ToolStatus.SUCCESS
    scope.assert_called_once_with("https://app.example.com", ENG)
    gate.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("method_name", ["run", "run_streaming"])
async def test_ambiguous_network_invocation_is_refused(method_name):
    with (
        patch("tool_core.validators.scope.validate_target_scope", return_value=True),
        patch(
            "runtime.engagement_policy.evaluate_execution_gate",
            return_value=_allowed(),
        ) as gate,
        patch("tool_core.async_runner.asyncio.create_subprocess_exec") as spawn,
    ):
        result = await getattr(_runner(), method_name)(
            "nuclei", ["-l", "targets.txt"], target="", engagement_id=ENG
        )
    assert result.status == ToolStatus.SCOPE_ERROR
    assert "could not be determined" in result.error_message
    gate.assert_not_called()
    spawn.assert_not_called()
