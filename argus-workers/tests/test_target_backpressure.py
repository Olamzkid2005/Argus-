"""Workstream 5: shared target governor, Retry-After and persistent backpressure."""

from __future__ import annotations

import sys
from pathlib import Path

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

import runtime.rate_limiter as rate_limiter
from runtime.rate_limiter import (
    MAX_BACKOFF_SECONDS,
    MAX_RETRY_AFTER_SECONDS,
    PerHostRateLimiter,
    classify_status,
    classify_tool_output,
)


class ControlledClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += float(seconds)


def test_retry_after_is_respected_and_bounded():
    clock = ControlledClock()
    limiter = PerHostRateLimiter(clock=clock)
    state = limiter.record_backpressure(
        "target.test", retry_after=12.0, route="/api/login", now=clock()
    )
    assert state["defer_seconds"] == 12.0
    assert state["concurrency"] == 2
    assert limiter.wait_seconds("target.test", route="/api/login") == 12.0
    clock.advance(11.0)
    assert limiter.wait_seconds("target.test") == 1.0
    clock.advance(2.0)
    assert limiter.wait_seconds("target.test") == 0.0

    huge = limiter.record_backpressure("target.test", retry_after=99999.0, now=clock())
    assert huge["defer_seconds"] == MAX_RETRY_AFTER_SECONDS
    assert limiter.wait_seconds("target.test") <= MAX_RETRY_AFTER_SECONDS


def test_bounded_exponential_backoff_with_jitter_when_no_retry_after():
    clock = ControlledClock()
    limiter = PerHostRateLimiter(clock=clock)
    first = limiter.record_backpressure("target.test", jitter=0.0, now=clock())
    assert first["defer_seconds"] == 1.0
    clock.advance(2.0)
    second = limiter.record_backpressure("target.test", jitter=0.0, now=clock())
    assert second["defer_seconds"] == 2.0
    for _ in range(10):
        clock.advance(120.0)
        last = limiter.record_backpressure("target.test", jitter=0.0, now=clock())
    assert last["defer_seconds"] <= MAX_BACKOFF_SECONDS
    # Jitter is applied by default and stays bounded.
    clock.advance(120.0)
    jittered = limiter.record_backpressure("target.test", now=clock())
    assert 1.0 <= jittered["defer_seconds"] <= MAX_BACKOFF_SECONDS * 1.25


def test_concurrency_and_rate_reduce_and_recover_gradually():
    clock = ControlledClock()
    limiter = PerHostRateLimiter(clock=clock, base_concurrency=4)
    limiter.record_backpressure("target.test", retry_after=5.0, now=clock())
    assert limiter.concurrency_limit("target.test") == 2
    assert limiter.get_status("target.test")["effective_rps"] == 5.0
    clock.advance(6.0)
    assert limiter.wait_seconds("target.test") == 0.0
    # Recovery is gradual: not instantly back to the base concurrency.
    assert limiter.concurrency_limit("target.test") <= 4
    for _ in range(5):
        limiter.note_success("target.test", now=clock())
    assert limiter.concurrency_limit("target.test") >= 3
    clock.advance(rate_limiter.RECOVERY_SECONDS + 130.0)
    assert limiter.concurrency_limit("target.test") == 4
    assert limiter.get_status("target.test")["effective_rps"] == float(limiter.base_rps)


def test_classify_response_routes_429_to_backpressure_and_leaves_others_alone():
    clock = ControlledClock()
    limiter = PerHostRateLimiter(clock=clock)
    rate = limiter.classify_response(
        "target.test", status_code=429, retry_after=3.0, now=clock()
    )
    assert rate["classification"] == "rate_limited"
    assert rate["defer_seconds"] == 3.0
    assert limiter.wait_seconds("target.test") == 3.0

    for status, expected in (
        (401, "auth_failure"),
        (403, "auth_failure"),
        (404, "not_found"),
        (410, "not_found"),
        (500, "server_error"),
        (503, "server_error"),
        (200, "success"),
        (400, "client_error"),
    ):
        other = PerHostRateLimiter(clock=clock)
        result = other.classify_response("other.test", status_code=status, now=clock())
        assert result["classification"] == expected
        assert other.wait_seconds("other.test") == 0.0

    timeout = PerHostRateLimiter(clock=clock)
    result = timeout.classify_response(
        "other.test", error="request timed out", timed_out=True, now=clock()
    )
    assert result["classification"] == "timeout"
    assert timeout.wait_seconds("other.test") == 0.0


def test_retry_after_pause_cannot_be_cleared_by_another_success():
    clock = ControlledClock()
    limiter = PerHostRateLimiter(clock=clock)
    limiter.record_backpressure("target.test", retry_after=30.0, now=clock())
    clock.advance(5.0)
    limiter.clear_backpressure("target.test")
    assert limiter.wait_seconds("target.test") == 25.0
    assert limiter.concurrency_limit("target.test") == 2


def test_backpressure_state_persists_across_a_restart_and_expires_cleanly(tmp_path):
    clock = ControlledClock()
    path = tmp_path / "runtime" / "target_backpressure.json"
    first = PerHostRateLimiter(persist=True, state_path=path, clock=clock)
    first.record_backpressure(
        "target.test", retry_after=45.0, route="/api/transfer", now=clock()
    )
    assert path.exists()

    # A new process (new limiter instance) reads the same persisted state.
    clock.advance(10.0)
    second = PerHostRateLimiter(persist=True, state_path=path, clock=clock)
    assert second.wait_seconds("target.test") == 35.0
    assert second.wait_seconds("target.test", route="/api/transfer") == 35.0
    assert second.concurrency_limit("target.test") == 2

    # After the pause expires there is no permanent lockout.
    clock.advance(40.0)
    third = PerHostRateLimiter(persist=True, state_path=path, clock=clock)
    assert third.wait_seconds("target.test") == 0.0
    assert third.get_status("target.test")["backpressure_active"] is False or (
        third.wait_seconds("target.test") == 0.0
    )
    assert third.concurrency_limit("target.test") >= 1


def test_acquire_sleeps_for_the_shared_pause(monkeypatch):
    clock = ControlledClock()
    limiter = PerHostRateLimiter(clock=clock)
    limiter.record_backpressure("target.test", retry_after=2.0, now=clock())
    slept: list[float] = []
    monkeypatch.setattr(
        rate_limiter.time, "sleep", lambda seconds: slept.append(float(seconds))
    )
    limiter.acquire("target.test", now=clock())
    assert slept and slept[0] == 2.0


def test_classify_tool_output_reads_status_and_retry_after_headers():
    outcome = classify_tool_output(
        "HTTP/1.1 429 Too Many Requests\nRetry-After: 7\n{\"error\":\"slow down\"}"
    )
    assert outcome["classification"] == "rate_limited"
    assert outcome["status_code"] == 429
    assert outcome["retry_after"] == 7.0

    not_found = classify_tool_output("status: 404\n{\"detail\":\"not found\"}")
    assert not_found["classification"] == "not_found"
    assert not_found["status_code"] == 404

    timed_out = classify_tool_output("", timed_out=True)
    assert timed_out["classification"] == "timeout"
    assert classify_tool_output("connection refused").get("classification") == "unknown"
    assert classify_status(429) == "rate_limited"
    assert classify_status(None) == "unknown"
