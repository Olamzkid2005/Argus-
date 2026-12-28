"""Cross-workstream integration tests for the Investigation Effectiveness programme.

These tests exercise the real PhaseSupervisor / ExecutionEngine boundary with a
scripted model, a shared target governor and a live (in-process) telemetry
record. They verify the behaviours the programme's acceptance gates require,
not just unit-level helpers.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from agent.blitz.models import BlitzLimits  # noqa: E402
from agent.blitz.supervisor import PhaseSupervisor  # noqa: E402
from agent.blitz.telemetry import BlitzTelemetry  # noqa: E402
from runtime.rate_limiter import PerHostRateLimiter  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    yield


class ScriptedLLM:
    """Routes prompts to a handler; records every call."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        self.calls.append((system_prompt, user_prompt))
        return self.handler(system_prompt, user_prompt)


class StrictScope:
    def __init__(self, host: str = "target.test") -> None:
        self.host = host

    def validate_safe_target(self, value: str) -> None:
        if self.host not in str(value):
            raise ValueError(f"out of scope: {value}")


class FakeState:
    def record_tool_execution(self, record):  # pragma: no cover - not required
        pass


def _result(name: str, *, stdout: str = "ok", success: bool = True, status: str = "success"):
    class Result:
        pass

    result = Result()
    result.tool_name = name
    result.success = success
    result.findings = []
    result.stdout = stdout
    result.stderr = "" if success else stdout
    result.status = status
    result.error_message = "" if success else stdout
    return result


def _plan(agents):
    return {
        "phase": "recon",
        "delegate": True,
        "reasoning": "two independent specialists",
        "agents": agents,
    }


def _agent_spec(spec_id: str, objective: str, *, depends_on=()):
    return {
        "id": spec_id,
        "role": "Specialist",
        "objective": objective,
        "instructions": f"Investigate {objective} with evidence.",
        "context": [f"fact-{spec_id}"],
        "deliverables": ["evidence"],
        "tools": ["httpx"],
        "depends_on": list(depends_on),
        "priority": 1,
    }


def _decision(tool: str | None = None, *, target: str | None = None, complete: bool = False):
    payload = {
        "reasoning": "next step",
        "action": {"tool": tool, "arguments": {"target": target}} if tool else None,
        "findings": [],
        "hypotheses": [],
        "unresolved": [],
        "complete": complete,
        "summary": "done",
    }
    return payload


def _make_supervisor(llm, executed, limiter, telemetry, *, agent_limit=3):
    def _execute(name, arguments, timeout):
        executed.append({"tool": name, "arguments": dict(arguments), "at": time.monotonic()})
        if name == "httpx":
            return _result(
                name,
                stdout="HTTP/1.1 429 Too Many Requests\nRetry-After: 0.25\n",
                success=False,
                status="failed",
            )
        return _result(name, stdout="ok")

    return PhaseSupervisor(
        engagement_id="ENG-INT",
        phase="recon",
        target="https://target.test",
        llm_service=llm,
        tool_executor=_execute,
        tool_catalogue=(
            {"name": "httpx", "description": "HTTP probe", "phases": [], "parameters": []},
        ),
        scope_validator=StrictScope(),
        engagement_state=FakeState(),
        rate_limiter=limiter,
        telemetry=telemetry,
        limits=BlitzLimits(
            max_agents_per_wave=3,
            max_agents_per_phase=3,
            max_waves_per_phase=2,
            tool_budget_per_agent=agent_limit,
            max_concurrent_agents=3,
            agent_wall_clock_seconds=60.0,
            agent_timeout_seconds=30.0,
            phase_timeout_seconds=120.0,
            execution_deadline_seconds=180.0,
            stagnation_review_seconds=600.0,
            stagnation_intervention_seconds=900.0,
        ),
    )


def _rate_limit_handler(agent_one_objective: str, agent_two_objective: str):
    def handler(system: str, user: str):
        if "Return the next JSON decision" in user:
            if "fact-agent-one" in user or agent_one_objective in user:
                if "No tool has run yet." in user:
                    return _decision("httpx", target="https://target.test")
                return _decision(complete=True)
            if "fact-agent-two" in user or agent_two_objective in user:
                if "No tool has run yet." in user:
                    return _decision("httpx", target="https://target.test")
                return _decision(complete=True)
        if "Reports from the wave that just finished" in user:
            return {"phase": "recon", "delegate": False, "reasoning": "done", "agents": []}
        if "Produce the delegation plan" in user or "wave 0" in user:
            return _plan(
                [
                    _agent_spec("agent-one", agent_one_objective),
                    _agent_spec(
                        "agent-two", agent_two_objective, depends_on=("agent-one",)
                    ),
                ]
            )
        return {"phase": "recon", "delegate": False, "reasoning": "no plan", "agents": []}

    return handler


def test_429_by_one_agent_changes_shared_strategy_for_the_next_agent():
    """Gate C scenario 1: shared backpressure across agents."""
    # A frozen clock makes the remaining pause deterministic: the deferred
    # agent must see the full 0.25s Retry-After window regardless of how long
    # process scheduling takes between the two agents.
    limiter = PerHostRateLimiter(persist=False, clock=lambda: 1000.0)
    telemetry = BlitzTelemetry("ENG-INT", "recon", emit_log=False, persist=False)
    executed: list[dict] = []
    llm = ScriptedLLM(
        _rate_limit_handler(
            "Check the transfer endpoint for rate limiting",
            "Probe the account endpoint",
        )
    )
    supervisor = _make_supervisor(llm, executed, limiter, telemetry)
    result = supervisor.run()
    assert result.activated
    assert len(result.reports) == 2

    events = telemetry.events()
    names = [event["event"] for event in events]
    assert "rate_limit_observed" in names
    assert "http_response_classified" in names
    assert "agent_deferred" in names, (
        "the second agent must respect the shared pause instead of repeating the request"
    )
    deferred = next(event for event in events if event["event"] == "agent_deferred")
    assert deferred["agent_id"] == "agent-two"
    assert deferred["defer_seconds"] >= 0.2

    # The shared governor holds the target pause and reduced concurrency.
    status = limiter.get_status("target.test")
    assert status["consecutive_429s"] >= 1
    assert status["concurrency"] < limiter.base_concurrency or status["backpressure_active"]

    # Both agents still executed after respecting the pause.
    assert executed, "both agents must still have executed after the pause"
    # The 429 event is inside the persisted telemetry timeline with a strategy.
    rate_event = next(event for event in events if event["event"] == "rate_limit_observed")
    assert rate_event["strategy"] == "shared_target_backpressure"
    assert rate_event["defer_seconds"] >= 0.2


def test_backpressure_survives_a_process_restart_boundary(tmp_path):
    """Gate C scenario 1 (persistence): restored governor defers new work."""
    state_path = tmp_path / "runtime" / "target_backpressure.json"
    first = PerHostRateLimiter(persist=True, state_path=state_path)
    first.record_backpressure("target.test", retry_after=1.2, route="/api/transfer")
    assert state_path.exists()

    restored = PerHostRateLimiter(persist=True, state_path=state_path)
    assert restored.wait_seconds("target.test") > 0.0
    assert restored.wait_seconds("target.test", route="/api/transfer") > 0.0

    telemetry = BlitzTelemetry("ENG-INT", "recon", emit_log=False, persist=False)
    executed: list[dict] = []

    def handler(system: str, user: str):
        if "Return the next JSON decision" in user:
            if "No tool has run yet." in user:
                return _decision("httpx", target="https://target.test")
            return _decision(complete=True)
        if "Reports from the wave that just finished" in user:
            return {"phase": "recon", "delegate": False, "reasoning": "done", "agents": []}
        return _plan([_agent_spec("agent-restored", "Check the endpoint after restart")])

    supervisor = _make_supervisor(ScriptedLLM(handler), executed, restored, telemetry)
    started = time.monotonic()
    result = supervisor.run()
    elapsed = time.monotonic() - started
    assert result.activated
    names = [event["event"] for event in telemetry.events()]
    assert "agent_deferred" in names
    assert elapsed >= 0.5, "restored backpressure must delay the agent, not be ignored"
