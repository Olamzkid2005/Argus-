"""Stage B tests: progress evaluator, bounds, stagnation, safe replanning."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agent.blitz.governor import (
    ProgressEvaluator,
    ProgressState,
    approach_fingerprint,
    objective_fingerprint,
)
from agent.blitz.models import BlitzLimits, BlitzPlanError, parse_plan
from agent.blitz.supervisor import PhaseSupervisor
from tools import process_ownership
from tools.process_ownership import (
    EngagementProcessRegistry,
    current_owner_key,
    process_owner_context,
    register_process,
    unregister_process,
)

# ── fakes ────────────────────────────────────────────────────────────────


class Clock:
    def __init__(self, start: float = 0.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class FakeState:
    def __init__(self) -> None:
        self.records: list = []

    def record_tool_execution(self, record) -> None:
        self.records.append(record)


class FakeScope:
    def validate_safe_target(self, value: str) -> None:
        if "target.test" not in value:
            raise ValueError(f"out of scope: {value}")


def tool_result(name, findings=None, success=True, stdout="ok"):
    class Result:
        pass

    result = Result()
    result.tool_name = name
    result.success = success
    result.findings = findings or []
    result.stdout = stdout
    result.stderr = "" if success else "boom"
    result.status = "success" if success else "failed"
    result.error_message = "" if success else "boom"
    return result


def plan_payload(phase, agents, delegate=True, reasoning="because"):
    return {
        "phase": phase,
        "delegate": delegate,
        "reasoning": reasoning,
        "agents": agents,
    }


def agent_payload(agent_id, role="Specialist", objective="Investigate", tools=("httpx",), **extra):
    return {
        "id": agent_id,
        "role": role,
        "objective": objective,
        "instructions": f"Instructions for {agent_id}: investigate {objective}.",
        "context": [f"fact for {agent_id}"],
        "deliverables": ["evidence"],
        "tools": list(tools),
        "depends_on": [],
        "priority": 1,
        **extra,
    }


def decision(action=None, findings=None, complete=False, summary="done", hypotheses=None):
    payload = {
        "reasoning": "next step",
        "action": action,
        "findings": findings or [],
        "unresolved": [],
        "complete": complete,
        "summary": summary,
    }
    if hypotheses is not None:
        payload["hypotheses"] = hypotheses
    return payload


class HandlerLLM:
    """Scripted LLM that routes by prompt type and can advance the clock."""

    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str]] = []
        self._lock = threading.Lock()

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        with self._lock:
            self.calls.append((system_prompt, user_prompt))
            return self.handler(system_prompt, user_prompt)


def _is_agent_prompt(system: str) -> bool:
    return "one of several agents working in parallel" in system


def _is_initial_plan(system: str) -> bool:
    return (
        "You are the phase supervisor of Argus Blitz" in system
        and "One execution wave has finished" not in system
        and "One subagent stopped making meaningful" not in system
    )


def _is_review(system: str) -> bool:
    return "One execution wave has finished" in system


def _is_replan(system: str) -> bool:
    return "One subagent stopped making meaningful" in system


def _execution_id_from_prompt(user_prompt: str) -> str:
    match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
    return match.group(1) if match else ""


def make_supervisor(
    llm,
    execute,
    *,
    clock=None,
    limits=None,
    capabilities=(),
    catalogue=("httpx", "nuclei", "jwt_tool", "katana", "nmap"),
    should_cancel=None,
    checkpoint=None,
    artifact_dir=None,
    telemetry=None,
    target="https://target.test",
):
    return PhaseSupervisor(
        engagement_id="ENG-GOV",
        phase="scan",
        target=target,
        llm_service=llm,
        tool_executor=execute,
        tool_catalogue=tuple(
            {
                "name": name,
                "description": f"{name} tool",
                "parameters": [{"name": "target", "type": "string", "required": True}],
            }
            for name in catalogue
        ),
        scope_validator=FakeScope(),
        engagement_state=FakeState(),
        capabilities=tuple(capabilities),
        limits=limits
        or BlitzLimits(
            max_concurrent_agents=1,
            tool_budget_per_agent=5,
            max_waves_per_phase=1,
        ),
        should_cancel=should_cancel,
        checkpoint_manager=checkpoint,
        clock=clock,
        telemetry=telemetry,
        artifact_dir=artifact_dir,
    )


# ── progress evaluator ───────────────────────────────────────────────────


def test_new_endpoint_counts_as_progress():
    clock = Clock()
    evaluator = ProgressEvaluator(clock=clock)
    evaluator.register_agent("a1", objective="map")
    signal = evaluator.record_execution(
        "a1",
        tool="httpx",
        arguments={"target": "https://t.test"},
        success=True,
        execution_id="exec-1",
        endpoints=["https://t.test/api/users"],
        now=clock(),
    )
    assert signal.meaningful is True
    assert "new_endpoint" in signal.kind or signal.kind == "new_endpoint"
    assert signal.state == ProgressState.PROGRESSING


def test_new_evidence_counts_as_progress():
    clock = Clock()
    evaluator = ProgressEvaluator(clock=clock)
    evaluator.register_agent("a1")
    signal = evaluator.record_execution(
        "a1",
        tool="nuclei",
        arguments={"target": "https://t.test"},
        success=True,
        execution_id="exec-2",
        evidence_refs=["exec-2"],
        now=clock(),
    )
    assert signal.meaningful is True
    assert signal.kind == "new_evidence"


def test_new_test_needs_an_attributable_result_to_count_as_progress():
    clock = Clock()
    evaluator = ProgressEvaluator(clock=clock)
    evaluator.register_agent("a1")
    # A new fingerprint with no factual or test result is not progress.
    bare = evaluator.record_execution(
        "a1",
        tool="nuclei",
        arguments={"target": "https://t.test/admin"},
        success=True,
        execution_id="exec-3",
        now=clock(),
    )
    assert bare.meaningful is False
    assert bare.kind == "no_new_result"
    assert bare.repeated is False
    # An attributable negative test result is progress.
    clock.advance(20)
    signal = evaluator.record_execution(
        "a1",
        tool="nuclei",
        arguments={"target": "https://t.test/admin"},
        success=True,
        execution_id="exec-4",
        test_results=["ruled_out: admin path is not exposed"],
        now=clock(),
    )
    assert signal.meaningful is True
    assert signal.kind == "new_test_result"
    # Repeated arguments and repeated result are not progress.
    clock.advance(20)
    again = evaluator.record_execution(
        "a1",
        tool="nuclei",
        arguments={"target": "https://t.test/admin"},
        success=True,
        execution_id="exec-5",
        test_results=["ruled_out: admin path is not exposed"],
        now=clock(),
    )
    assert again.meaningful is False
    assert again.repeated is True
    assert again.kind == "repeated_action"


def test_varying_arguments_without_new_results_does_not_reset_clock():
    clock = Clock()
    evaluator = ProgressEvaluator(
        review_after_seconds=100, intervene_after_seconds=200, clock=clock
    )
    evaluator.register_agent("a1", now=0)
    clock.advance(50)
    first = evaluator.record_execution(
        "a1",
        tool="httpx",
        arguments={"target": "https://t.test/a"},
        success=True,
        execution_id="exec-1",
        now=clock(),
    )
    assert first.meaningful is False
    clock.advance(100)
    second = evaluator.record_execution(
        "a1",
        tool="httpx",
        arguments={"target": "https://t.test/b"},
        success=True,
        execution_id="exec-2",
        now=clock(),
    )
    assert second.meaningful is False
    assert second.repeated is False
    assert second.elapsed_since_progress == pytest.approx(150.0)
    snapshot = evaluator.snapshot(now=clock())["a1"]
    assert snapshot["elapsed_since_progress"] == pytest.approx(150.0)
    assert snapshot["meaningful_updates"] == 0
    assert snapshot["state"] == ProgressState.STAGNATING


def test_identical_tool_execution_does_not_reset_stagnation_timer():
    clock = Clock()
    evaluator = ProgressEvaluator(
        review_after_seconds=100, intervene_after_seconds=200, clock=clock
    )
    evaluator.register_agent("a1", now=0)
    first = evaluator.record_execution(
        "a1", tool="httpx", arguments={"target": "https://t.test"}, success=True,
        execution_id="exec-1", test_results=["baseline negative result"], now=0,
    )
    assert first.meaningful is True
    clock.advance(150)
    second = evaluator.record_execution(
        "a1", tool="httpx", arguments={"target": "https://t.test"}, success=True,
        execution_id="exec-2", now=clock(),
    )
    assert second.meaningful is False
    assert second.elapsed_since_progress == pytest.approx(150.0)
    snapshot = evaluator.snapshot(now=clock())["a1"]
    # The last meaningful progress is still at t=0: the repeated identical
    # execution at t=150 did not reset the window.
    assert snapshot["elapsed_since_progress"] == pytest.approx(150.0)
    assert snapshot["state"] == ProgressState.STAGNATING


def test_repeated_error_does_not_reset_timer_and_triggers_early_review():
    clock = Clock()
    evaluator = ProgressEvaluator(
        review_after_seconds=300,
        intervene_after_seconds=600,
        repeated_error_review_count=3,
        clock=clock,
    )
    evaluator.register_agent("a1", now=0)
    # Establish one real progress point at t=0.
    evaluator.record_execution(
        "a1", tool="httpx", arguments={"target": "https://t.test"}, success=True,
        execution_id="exec-1", test_results=["baseline negative result"], now=0,
    )
    clock.advance(5)
    first_error = evaluator.record_execution(
        "a1", tool="nuclei", arguments={"target": "https://t.test/err"},
        success=False, error="timeout contacting host", now=clock(),
    )
    assert first_error.repeated_error is False
    clock.advance(5)
    second_error = evaluator.record_execution(
        "a1", tool="nuclei", arguments={"target": "https://t.test/err"},
        success=False, error="timeout contacting host", now=clock(),
    )
    assert second_error.repeated_error is True
    clock.advance(5)
    third_error = evaluator.record_execution(
        "a1", tool="nuclei", arguments={"target": "https://t.test/err"},
        success=False, error="timeout contacting host", now=clock(),
    )
    assert third_error.repeated_error is True
    # Only 15 seconds elapsed (review threshold is 300) but three repeated
    # errors triggered an early review state.
    assert third_error.elapsed_since_progress == pytest.approx(15.0)
    assert third_error.state == ProgressState.STAGNATING
    assert evaluator.snapshot(now=clock())["a1"]["elapsed_since_progress"] == pytest.approx(15.0)
    assert evaluator.consume_review("a1") is True
    # The timer was never reset by the repeated errors.
    assert evaluator.snapshot(now=clock())["a1"]["meaningful_updates"] == 1


def test_completed_objective_closes_progress_state():
    clock = Clock()
    evaluator = ProgressEvaluator(review_after_seconds=100, intervene_after_seconds=200, clock=clock)
    evaluator.register_agent("a1", now=0)
    evaluator.record_execution(
        "a1", tool="httpx", arguments={"target": "https://t.test"}, success=True,
        execution_id="exec-1", now=0,
    )
    clock.advance(500)
    assert evaluator.evaluate("a1") == ProgressState.STALLED
    assert evaluator.mark_completed("a1", now=clock()) == ProgressState.COMPLETED
    assert evaluator.evaluate("a1", now=clock()) == ProgressState.COMPLETED
    assert evaluator.consume_review("a1") is False
    assert evaluator.consume_intervention("a1") is False


def test_blocked_state_is_distinct_and_long_running_tool_is_not_stagnant():
    clock = Clock()
    evaluator = ProgressEvaluator(
        review_after_seconds=100,
        intervene_after_seconds=200,
        long_running_tool_grace_seconds=600,
        clock=clock,
    )
    evaluator.register_agent("a1", now=0)
    evaluator.begin_tool("a1", "nmap", {"target": "t.test"}, now=0)
    clock.advance(400)  # past both thresholds, but the tool is still running
    assert evaluator.evaluate("a1") == ProgressState.PROGRESSING
    clock.advance(300)  # past the long-running grace window
    assert evaluator.evaluate("a1") == ProgressState.STALLED
    evaluator.mark_blocked("a1", reason="scope refused", now=clock())
    assert evaluator.evaluate("a1") == ProgressState.BLOCKED


def test_thresholds_are_configurable_and_review_intervention_fire_once():
    clock = Clock()
    evaluator = ProgressEvaluator(review_after_seconds=10, intervene_after_seconds=25, clock=clock)
    evaluator.register_agent("a1", now=0)
    evaluator.record_execution("a1", tool="httpx", arguments={"target": "t"}, success=True, now=0)
    clock.advance(10)
    assert evaluator.evaluate("a1") == ProgressState.STAGNATING
    assert evaluator.consume_review("a1") is True
    assert evaluator.consume_review("a1") is False
    clock.advance(15)
    assert evaluator.evaluate("a1") == ProgressState.STALLED
    assert evaluator.consume_intervention("a1") is True
    assert evaluator.stop_reason("a1") == "stagnation"
    assert evaluator.consume_intervention("a1") is False
    # New factual progress reopens the review window.
    evaluator.record_fact("a1", "new_endpoint", "https://t.test/new", now=clock())
    assert evaluator.evaluate("a1") == ProgressState.PROGRESSING


def test_fingerprints_are_stable_and_argument_sensitive():
    assert approach_fingerprint("httpx", {"target": "https://t.test"}) == approach_fingerprint(
        "httpx", {"target": "https://t.test"}
    )
    assert approach_fingerprint("httpx", {"target": "https://t.test/a"}) != approach_fingerprint(
        "httpx", {"target": "https://t.test/b"}
    )
    assert objective_fingerprint("Probe login", ["httpx"]) != objective_fingerprint(
        "Probe login", ["nuclei"]
    )


# ── supervisor behaviour ─────────────────────────────────────────────────


def test_progressing_agent_continues_and_completes():
    clock = Clock()
    limits = BlitzLimits(
        max_concurrent_agents=1,
        tool_budget_per_agent=3,
        max_waves_per_phase=1,
        stagnation_review_seconds=100,
        stagnation_intervention_seconds=1000,
    )
    counts = {"agent": 0, "review": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("p1", tools=("httpx", "nuclei"))])
        if _is_review(system):
            counts["review"] += 1
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            counts["agent"] += 1
            clock.advance(50)
            if counts["agent"] == 1:
                return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/a"}})
            if counts["agent"] == 2:
                return decision(action={"tool": "nuclei", "arguments": {"target": "https://target.test/b"}})
            return decision(complete=True, summary="both surfaces investigated")
        raise AssertionError("unexpected prompt")

    executed = []

    def execute(name, arguments, timeout):
        executed.append(name)
        return tool_result(name, findings=[{"title": f"{name} observation", "endpoint": "https://target.test/a"}])

    supervisor = make_supervisor(
        HandlerLLM(handler), execute, clock=clock, limits=limits
    )
    result = supervisor.run()
    assert not result.errors
    assert len(result.reports) == 1
    report = result.reports[0]
    assert report.status == "completed"
    assert report.stalled is False
    assert report.progress_state == "COMPLETED"
    assert executed == ["httpx", "nuclei"]
    assert result.interrupted is False
    assert result.governor["states"]["p1"]["state"] == "COMPLETED"
    events = supervisor._telemetry.events()
    assert any(e["event"] == "agent_progress" and e.get("meaningful") is True for e in events)
    assert not any(e["event"] == "stagnation_review" for e in events)
    assert not any(e["event"] == "stagnation_intervention" for e in events)


def test_stagnating_agent_triggers_review_without_premature_stop():
    clock = Clock()
    limits = BlitzLimits(
        max_concurrent_agents=1,
        tool_budget_per_agent=3,
        max_waves_per_phase=1,
        stagnation_review_seconds=100,
        stagnation_intervention_seconds=1000,
    )
    calls = {"agent": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("s1", tools=("httpx",), objective="Probe endpoint")])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            clock.advance(150)
            if calls["agent"] <= 2:
                return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/same"}})
            return decision(complete=True, summary="stopped after review")
        raise AssertionError("unexpected prompt")

    executed = []

    def execute(name, arguments, timeout):
        executed.append(name)
        return tool_result(name, findings=[])

    supervisor = make_supervisor(HandlerLLM(handler), execute, clock=clock, limits=limits)
    result = supervisor.run()
    assert result.reports[0].status == "completed"
    assert result.reports[0].stalled is False
    events = supervisor._telemetry.events()
    reviews = [e for e in events if e["event"] == "stagnation_review"]
    assert reviews, "stagnating agent must trigger a review event"
    assert reviews[0]["agent_id"] == "s1"
    assert reviews[0]["state"] == "STAGNATING"
    assert all("signals" in review for review in reviews)
    assert not any(e["event"] == "stagnation_intervention" for e in events)
    assert executed == ["httpx", "httpx"]


def _stalled_setup(llm_handler, *, limits, clock, executed_log, findings_by_tool=None):
    def execute(name, arguments, timeout):
        owner = current_owner_key()
        session = owner[2] if owner else ""
        executed_log.append({"tool": name, "session": session, "at": clock()})
        findings = (findings_by_tool or {}).get(name, [])
        return tool_result(name, findings=findings)

    return execute


def test_stalled_agent_is_stopped_safely_and_replanned_materially_differently(tmp_path):
    clock = Clock()
    limits = BlitzLimits(
        max_concurrent_agents=1,
        tool_budget_per_agent=5,
        max_waves_per_phase=3,
        stagnation_review_seconds=100,
        stagnation_intervention_seconds=200,
    )
    counts = {"a1": 0, "a2": 0, "review": 0, "replan": 0, "initial": 0}
    original_objective = "Probe login endpoint with HTTP probing"
    alternative_objective = "Analyze JWT token handling on the login flow"

    def handler(system, user):
        if _is_initial_plan(system):
            counts["initial"] += 1
            return plan_payload(
                "scan",
                [
                    agent_payload(
                        "a1",
                        role="HTTP Prober",
                        objective=original_objective,
                        tools=("httpx",),
                    )
                ],
            )
        if _is_replan(system):
            counts["replan"] += 1
            return plan_payload(
                "scan",
                [
                    agent_payload(
                        "a2",
                        role="JWT Analyst",
                        objective=alternative_objective,
                        tools=("jwt_tool",),
                    )
                ],
                reasoning="The login endpoint is already mapped; switch to JWT analysis instead of repeating HTTP probes.",
            )
        if _is_review(system):
            counts["review"] += 1
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            if original_objective in system:
                counts["a1"] += 1
                if counts["a1"] == 1:
                    clock.advance(50)
                    return decision(
                        action={"tool": "httpx", "arguments": {"target": "https://target.test/login"}}
                    )
                if counts["a1"] == 2:
                    # The accepted finding is meaningful progress; it resets
                    # the window at t=350, and the next turn then crosses the
                    # 200s intervention threshold with no new context.
                    clock.advance(300)
                    exec_id = _execution_id_from_prompt(user)
                    return decision(
                        findings=[
                            {
                                "title": "Login endpoint reachable",
                                "type": "INFO",
                                "severity": "LOW",
                                "endpoint": "https://target.test/login",
                                "confidence": 0.5,
                                "evidence_refs": [exec_id] if exec_id else [],
                            }
                        ],
                        action={"tool": "httpx", "arguments": {"target": "https://target.test/login"}},
                    )
                clock.advance(300)  # crosses the 200s intervention threshold
                return decision(
                    action={"tool": "httpx", "arguments": {"target": "https://target.test/login"}}
                )
            if alternative_objective in system:
                counts["a2"] += 1
                clock.advance(50)
                if counts["a2"] == 1:
                    return decision(
                        action={"tool": "jwt_tool", "arguments": {"target": "https://target.test/login"}}
                    )
                exec_id = _execution_id_from_prompt(user)
                return decision(
                    complete=True,
                    hypotheses=[
                        {
                            "claim": "Login flow accepts forged JWT tokens",
                            "status": "ruled_out",
                            "evidence_refs": [exec_id] if exec_id else [],
                        }
                    ],
                    summary="JWT flow analysed",
                )
        raise AssertionError("unexpected prompt")

    executed_log: list[dict] = []
    execute = _stalled_setup(
        handler,
        limits=limits,
        clock=clock,
        executed_log=executed_log,
        findings_by_tool={
            "httpx": [
                {
                    "title": "Login page",
                    "type": "INFO",
                    "endpoint": "https://target.test/login",
                }
            ]
        },
    )
    supervisor = make_supervisor(
        HandlerLLM(handler),
        execute,
        clock=clock,
        limits=limits,
        artifact_dir=tmp_path / "artifacts",
    )
    result = supervisor.run()

    by_id = {report.agent_id: report for report in result.reports}
    assert set(by_id) == {"a1", "a2"}
    stalled = by_id["a1"]
    assert stalled.status == "stalled"
    assert stalled.stalled is True
    assert stalled.interrupted is True
    assert len(stalled.tool_executions) == 2
    assert all(execution.success for execution in stalled.tool_executions)
    assert len(stalled.findings) == 1
    assert stalled.findings[0]["title"] == "Login endpoint reachable"
    assert stalled.findings[0]["evidence_refs"] == [stalled.tool_executions[0].execution_id]
    assert any("safe boundary" in error for error in stalled.errors)

    replacement = by_id["a2"]
    assert replacement.status == "completed"
    assert replacement.objective == alternative_objective

    # Replan is materially different and recorded with its reasons.
    accepted = [entry for entry in result.replans if entry["status"] == "accepted"]
    assert len(accepted) == 1
    assert accepted[0]["previous_agent_id"] == "a1"
    assert accepted[0]["replacement_agent_ids"] == ["a2"]
    assert accepted[0]["recovered"] is True
    assert accepted[0]["differences"]
    assert "tool_sequence_changed" in accepted[0]["differences"]
    assert "objective_changed" in accepted[0]["differences"]
    assert accepted[0]["why_different"]
    assert accepted[0]["new_fingerprints"] != [accepted[0]["previous_fingerprint"]]

    # Safe interruption: the replacement never overlaps the stalled agent and
    # executes through the same authorization boundary (owner-scoped engine).
    assert [entry["tool"] for entry in executed_log] == ["httpx", "httpx", "jwt_tool"]
    assert [entry["session"] for entry in executed_log] == ["a1", "a1", "a2"]
    assert executed_log[2]["at"] >= executed_log[1]["at"] >= executed_log[0]["at"]

    events = supervisor._telemetry.events()
    intervention = [e for e in events if e["event"] == "stagnation_intervention"]
    assert intervention and intervention[0]["agent_id"] == "a1"
    replans = [e for e in events if e["event"] == "replan_generated"]
    assert len(replans) == 1
    assert replans[0]["recovered"] is True
    assert any(e["event"] == "agent_replanned" and e["agent_id"] == "a1" for e in events)
    assert any(
        e["event"] == "agent_interrupted" and e["agent_id"] == "a1" and e["state"] == "STALLED"
        for e in events
    )
    assert any(e["event"] == "stagnation_review" and e["agent_id"] == "a1" for e in events)
    # Objectives: stalled investigation preserved/incomplete; replacement completed.
    objectives = {item["objective_id"]: item for item in result.objectives}
    assert objectives["a1"]["status"] == "incomplete"
    assert objectives["a1"]["replaced_by"] == "a2"
    assert objectives["a2"]["status"] == "completed"
    assert result.interrupted is True
    assert result.governor["stalled_agents"] == ["a1"]

    # Artefacts are generated for this run.
    assert Path(result.artifacts["timeline"]).name == "execution-timeline.json"
    assert Path(result.artifacts["analysis"]).name == "execution-analysis.md"
    timeline = json.loads(Path(result.artifacts["timeline"]).read_text(encoding="utf-8"))
    assert timeline["phase"] == "scan"
    assert timeline["analysis"]["replanning"]["generated"] == 1
    assert timeline["analysis"]["replanning"]["recovered"] == 1
    markdown = Path(result.artifacts["analysis"]).read_text(encoding="utf-8")
    assert "Stalled agents: a1" in markdown
    assert "Replans generated: 1" in markdown


def test_repeated_wave_with_same_approach_is_refused_not_executed():
    clock = Clock()
    limits = BlitzLimits(
        max_concurrent_agents=1,
        tool_budget_per_agent=4,
        max_waves_per_phase=3,
        stagnation_review_seconds=100,
        stagnation_intervention_seconds=200,
    )
    counts = {"a1": 0, "review": 0, "stall_probe": False}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload(
                "scan",
                [agent_payload("a1", objective="Probe login endpoint", tools=("httpx",))],
            )
        if _is_replan(system):
            # Renamed agent id, same objective and same tool sequence.
            return plan_payload(
                "scan",
                [agent_payload("a1-renamed", objective="Probe login endpoint", tools=("httpx",))],
                reasoning="Retry the same probe under a new agent id",
            )
        if _is_review(system):
            counts["review"] += 1
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            counts["a1"] += 1
            if counts["a1"] == 1:
                return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/login"}})
            clock.advance(300)
            return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/login"}})
        raise AssertionError("unexpected prompt")

    executed = []

    def execute(name, arguments, timeout):
        executed.append(name)
        return tool_result(name, findings=[])

    supervisor = make_supervisor(HandlerLLM(handler), execute, clock=clock, limits=limits)
    result = supervisor.run()
    assert executed == ["httpx"], "the repeated wave must never execute"
    rejected = [entry for entry in result.replans if entry["status"] == "rejected"]
    assert rejected, "the non-different plan must be recorded as rejected"
    assert "materially different" in rejected[0]["reason"] or "fingerprint" in rejected[0]["reason"]
    assert any("not materially different" in error for error in result.errors)
    events = supervisor._telemetry.events()
    assert any(e["event"] == "replan_rejected" for e in events)
    assert not any(e["event"] == "replan_generated" for e in events)
    assert not any(report.agent_id == "a1-renamed" for report in result.reports)


def test_agent_and_wave_limits_are_enforced_visibly():
    limits = BlitzLimits(
        max_concurrent_agents=2,
        max_agents_per_wave=5,
        max_agents_per_phase=2,
        max_waves_per_phase=2,
        tool_budget_per_agent=2,
    )
    phase = {"agents": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload(
                "scan",
                [agent_payload(f"wave0-{i}", tools=("httpx",)) for i in range(4)],
            )
        if _is_review(system):
            return plan_payload(
                "scan",
                [agent_payload(f"wave1-{i}", tools=("httpx",)) for i in range(2)],
                reasoning="more agents",
            )
        if _is_agent_prompt(system):
            phase["agents"] += 1
            return decision(complete=True)
        raise AssertionError("unexpected prompt")

    executed = []
    supervisor = make_supervisor(
        HandlerLLM(handler),
        lambda name, arguments, timeout: (executed.append(name), tool_result(name))[1],
        limits=limits,
    )
    result = supervisor.run()
    assert len(result.reports) == 2
    assert {report.agent_id for report in result.reports} == {"wave0-0", "wave0-1"}
    assert not any(report.agent_id.startswith("wave1-") for report in result.reports)
    assert "max_agents_per_phase" in result.limits_reached
    assert any("max_agents_per_phase" in error for error in result.errors)
    events = supervisor._telemetry.events()
    limited = [e for e in events if e["event"] == "limit_reached"]
    assert any(e["limit"] == "max_agents_per_phase" for e in limited)
    assert len(result.waves) == 1


def test_max_waves_per_phase_is_enforced():
    limits = BlitzLimits(
        max_concurrent_agents=1,
        max_agents_per_wave=2,
        max_agents_per_phase=6,
        max_waves_per_phase=1,
        tool_budget_per_agent=2,
    )

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("w0", tools=("httpx",))])
        if _is_review(system):
            return plan_payload("scan", [agent_payload("w1", tools=("httpx",))], reasoning="one more wave")
        if _is_agent_prompt(system):
            return decision(complete=True)
        raise AssertionError("unexpected prompt")

    supervisor = make_supervisor(
        HandlerLLM(handler),
        lambda name, arguments, timeout: tool_result(name),
        limits=limits,
    )
    result = supervisor.run()
    assert [report.agent_id for report in result.reports] == ["w0"]
    assert len(result.waves) == 1
    assert "max_waves_per_phase" in result.limits_reached
    assert any("maximum waves per phase" in error for error in result.errors)


def test_parse_plan_refuses_more_agents_per_wave_than_configured():
    limits = BlitzLimits(max_agents_per_wave=2)
    payload = plan_payload(
        "scan",
        [agent_payload(f"a{i}", tools=("httpx",)) for i in range(3)],
    )
    with pytest.raises(BlitzPlanError, match="above the configured maximum"):
        parse_plan(
            payload,
            phase="scan",
            allowed_tools=frozenset({"httpx"}),
            limits=limits,
        )


def test_partial_reports_survive_cancellation():
    cancel = {"value": False}
    calls = {"agent": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("c1", tools=("httpx", "nuclei"))])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            if calls["agent"] == 1:
                return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/a"}})
            cancel["value"] = True
            return decision(action={"tool": "nuclei", "arguments": {"target": "https://target.test/b"}})
        raise AssertionError("unexpected prompt")

    class Checkpoint:
        def __init__(self):
            self.data = None

        def save_checkpoint(self, engagement_id, phase, data):
            self.data = data

        def load_checkpoint(self, engagement_id):
            return None

    checkpoint = Checkpoint()
    executed = []

    def execute(name, arguments, timeout):
        executed.append(name)
        return tool_result(name)

    supervisor = make_supervisor(
        HandlerLLM(handler),
        execute,
        should_cancel=lambda: cancel["value"],
        checkpoint=checkpoint,
    )
    result = supervisor.run()
    assert executed == ["httpx"], "no tool may dispatch after the stop"
    assert result.cancelled is True
    assert result.interrupted is True
    assert len(result.reports) == 1
    report = result.reports[0]
    assert report.status == "cancelled"
    assert len(report.tool_executions) == 1
    assert report.tool_executions[0].tool == "httpx"
    assert report.tool_executions[0].execution_id
    assert any("no new tool was dispatched" in error for error in report.errors)
    assert checkpoint.data["completed"] is False
    events = supervisor._telemetry.events()
    assert any(e["event"] == "blitz_interrupted" or e["event"] == "phase_interrupted" for e in events)


def test_cancelled_tool_cannot_continue_alongside_replacement(monkeypatch):
    """A blocking tool is stopped at the grace boundary and nothing replaces it."""
    entered = threading.Event()
    release = threading.Event()
    cancel = {"value": False}
    terminated: list[tuple] = []
    class SpyRegistry:
        def terminate_task(self, engagement_id, task_id, session_id="", **kwargs):
            terminated.append((engagement_id, task_id, session_id))

    monkeypatch.setattr(process_ownership, "get_process_registry", lambda: SpyRegistry())

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("slow-agent", tools=("httpx",))])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/slow"}})
        raise AssertionError("unexpected prompt")

    executed = []

    def execute(name, arguments, timeout):
        owner = current_owner_key()
        executed.append({"tool": name, "owner": owner})
        entered.set()
        release.wait(timeout=5)
        return tool_result(name)

    supervisor = make_supervisor(
        HandlerLLM(handler),
        execute,
        should_cancel=lambda: cancel["value"],
    )
    result_holder = {}

    def run():
        result_holder["result"] = supervisor.run()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert entered.wait(timeout=5), "tool should have started"
    # The tool runs under the agent's task-scoped process owner.
    assert executed[0]["owner"] == ("ENG-GOV", "blitz:scan", "slow-agent")
    cancel["value"] = True
    # Give the supervisor time to request stop, wait the grace period and
    # terminate the task-scoped process tree.
    deadline = time.monotonic() + 5
    while thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not thread.is_alive()
    result = result_holder["result"]
    assert result.cancelled is True
    assert len(result.reports) == 1
    assert result.reports[0].agent_id == "slow-agent"
    assert result.reports[0].status in ("cancelled", "timeout")
    assert executed and executed[0]["tool"] == "httpx"
    assert terminated == [("ENG-GOV", "blitz:scan", "slow-agent")]
    assert len(executed) == 1, "no replacement or additional tool may start"
    release.set()


def test_stagnation_intervention_terminates_task_processes_after_grace(monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    terminated: list[tuple] = []
    active = {"value": True}

    class SpyRegistry:
        def terminate_task(self, engagement_id, task_id, session_id="", **kwargs):
            terminated.append((engagement_id, task_id, session_id))
            active["value"] = False
            release.set()
            return None

        def active_for_task(self, engagement_id, task_id, session_id=""):
            return [1234] if active["value"] else []

    monkeypatch.setattr(process_ownership, "get_process_registry", lambda: SpyRegistry())
    limits = BlitzLimits(
        max_concurrent_agents=1,
        tool_budget_per_agent=3,
        max_waves_per_phase=1,
        stagnation_review_seconds=0.05,
        stagnation_intervention_seconds=0.15,
    )

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload(
                "scan",
                [
                    agent_payload(
                        "stalled-slow",
                        objective="Probe slow endpoint",
                        tools=("httpx",),
                    )
                ],
            )
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_replan(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            return decision(
                action={
                    "tool": "httpx",
                    "arguments": {"target": "https://target.test/slow"},
                }
            )
        raise AssertionError("unexpected prompt")

    def execute(name, arguments, timeout):
        entered.set()
        release.wait(timeout=5)
        return tool_result(name)

    supervisor = make_supervisor(HandlerLLM(handler), execute, limits=limits)
    holder: dict = {}

    def run():
        holder["result"] = supervisor.run()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert entered.wait(timeout=5), "tool should have started"
    deadline = time.monotonic() + 5
    while thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not thread.is_alive(), (
        "stagnation intervention must terminate the blocked tool after the grace period"
    )
    result = holder["result"]
    assert result.reports[0].agent_id == "stalled-slow"
    assert result.reports[0].status == "stalled"
    assert terminated == [("ENG-GOV", "blitz:scan", "stalled-slow")]
    events = supervisor._telemetry.events()
    assert any(
        e["event"] == "stagnation_intervention"
        and e["agent_id"] == "stalled-slow"
        for e in events
    )
    assert any(
        e["event"] == "stagnation_process_terminated"
        and e["agent_id"] == "stalled-slow"
        and e.get("active_processes") == []
        for e in events
    )
    release.set()


def test_replacement_is_blocked_while_previous_task_process_remains(monkeypatch):
    terminated: list[tuple] = []

    class SpyRegistry:
        def terminate_task(self, engagement_id, task_id, session_id="", **kwargs):
            terminated.append((engagement_id, task_id, session_id))
            return None

        def active_for_task(self, engagement_id, task_id, session_id=""):
            return [4321]

    monkeypatch.setattr(process_ownership, "get_process_registry", lambda: SpyRegistry())
    from agent.blitz.models import BlitzAgentReport, BlitzAgentSpec, BlitzPhaseResult

    supervisor = make_supervisor(
        HandlerLLM(lambda system, user: {}),
        lambda *args: tool_result("httpx"),
        limits=BlitzLimits(max_waves_per_phase=2),
    )
    spec = BlitzAgentSpec(
        id="old",
        role="Prober",
        objective="Probe login",
        instructions="Probe",
        tools=("httpx",),
    )
    report = BlitzAgentReport(
        agent_id="old",
        role="Prober",
        phase="scan",
        objective=spec.objective,
        status="stalled",
        stalled=True,
    )
    result = BlitzPhaseResult(phase="scan", engagement_id="ENG-GOV")
    pending: dict = {}
    plan = supervisor._maybe_replan(
        result,
        supervisor._context(),
        [report],
        0,
        {"old"},
        {"old": spec},
        pending,
    )
    assert plan is None
    assert terminated == [("ENG-GOV", "blitz:scan", "old")]
    assert pending == {}
    assert any(
        "previous task processes are still running" in error
        for error in result.errors
    )
    events = supervisor._telemetry.events()
    assert any(e["event"] == "replan_blocked" for e in events)


def test_independent_verification_flows_back_before_spec_submission(monkeypatch):
    captured: dict = {}

    def fake_submit(engagement_id, findings, *, service=None):
        captured["engagement_id"] = engagement_id
        captured["findings"] = [dict(finding) for finding in findings]
        return {
            "reviewed": len(findings),
            "submitted": sum(
                1
                for finding in findings
                if finding.get("proof_status") == "reproduced"
            ),
            "skipped": [],
        }

    monkeypatch.setattr(
        "agent.blitz.supervisor.submit_verified_experiences", fake_submit
    )
    calls = {"agent": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload(
                "scan",
                [
                    agent_payload(
                        "v1",
                        role="JWT Analyst",
                        objective="Analyze JWT token handling",
                        tools=("httpx",),
                    )
                ],
            )
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            if calls["agent"] == 1:
                return decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": "https://target.test/api/auth/login"},
                    }
                )
            exec_id = _execution_id_from_prompt(user)
            return decision(
                findings=[
                    {
                        "title": "JWT key confusion",
                        "type": "JWT_KEY_CONFUSION",
                        "endpoint": "https://target.test/api/auth/login",
                        "severity": "HIGH",
                        "evidence_refs": [exec_id] if exec_id else [],
                        "verification_status": "confirmed",
                        "proof_status": "reproduced",
                    }
                ],
                complete=True,
            )
        raise AssertionError("unexpected prompt")

    verifier_calls: list[tuple] = []

    def verifier(finding, engagement_id):
        verifier_calls.append((finding.get("title"), engagement_id))
        return {
            "id": finding.get("id"),
            "verification": {
                "proof_status": "reproduced",
                "verification_result_id": "vr-real-1",
                "verification_contract_id": "jwt-asymmetric-to-hmac-key-confusion-http",
                "verification_contract_version": "1.0.0",
                "verifier_id": "finding_verifier.jwt_key_confusion",
                "verifier_version": "1.0.0",
                "verification_timestamp": "2026-12-20T00:00:00+00:00",
                "real_http": True,
                "evidence_refs": ["/tmp/proof.json"],
                "control_refs": ["control:invalid-key-hs256-token"],
            },
        }

    supervisor = make_supervisor(
        HandlerLLM(handler),
        lambda *args: tool_result("httpx"),
        limits=BlitzLimits(
            max_concurrent_agents=1,
            tool_budget_per_agent=3,
            max_waves_per_phase=1,
        ),
    )
    supervisor.finding_verifier = verifier
    result = supervisor.run()
    assert verifier_calls and verifier_calls[0][1] == "ENG-GOV"
    finding = result.findings[0]
    assert finding["proof_status"] == "reproduced"
    assert finding["verification_status"] == "confirmed"
    assert finding["verification_result_id"] == "vr-real-1"
    assert (
        finding["verification_contract_id"]
        == "jwt-asymmetric-to-hmac-key-confusion-http"
    )
    assert finding["evidence"]["proof_status"] == "reproduced"
    assert captured["findings"]
    assert captured["findings"][0]["verification_result_id"] == "vr-real-1"
    events = supervisor._telemetry.events()
    recorded = [e for e in events if e["event"] == "verification_recorded"]
    assert recorded and recorded[0]["verification_result_id"] == "vr-real-1"
    assert recorded[0]["execution_id"] == finding["evidence_refs"][0]
    assert recorded[0]["evidence_refs"] == ["/tmp/proof.json"]
    assert result.governor["spec_learning"]["submitted"] == 1


def test_task_scoped_process_ownership_registration_and_termination(monkeypatch):
    registry = EngagementProcessRegistry()
    monkeypatch.setattr(process_ownership, "get_process_registry", lambda: registry)

    class DummyProc:
        pid = 4242

    proc = DummyProc()
    with process_owner_context("ENG-P", "blitz:scan", "agent-a"):
        register_process("ENG-P", proc)
        assert registry.active_for_task("ENG-P", "blitz:scan", "agent-a") == [4242]
        assert current_owner_key() == ("ENG-P", "blitz:scan", "agent-a")
    with process_owner_context("ENG-P", "blitz:scan", "agent-b"):
        register_process("ENG-P", proc)
        assert registry.active_for_task("ENG-P", "blitz:scan", "agent-b") == [4242]
    assert registry.active_for("ENG-P") == [4242, 4242] or set(registry.active_for("ENG-P")) == {4242}
    with process_owner_context("ENG-P", "blitz:scan", "agent-a"):
        unregister_process("ENG-P", proc)
    assert registry.active_for_task("ENG-P", "blitz:scan", "agent-a") == []
    assert registry.active_for_task("ENG-P", "blitz:scan", "agent-b") == [4242]
    assert registry.owners_for("ENG-P") == [("ENG-P", "blitz:scan", "agent-b")]


def test_llm_cannot_inject_verification_proof_into_agent_findings():
    calls = {"agent": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("v1", tools=("httpx",))])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            if calls["agent"] == 1:
                return decision(
                    action={"tool": "httpx", "arguments": {"target": "https://target.test/a"}}
                )
            exec_id = _execution_id_from_prompt(user)
            return decision(
                findings=[
                    {
                        "title": "Claimed verified issue",
                        "type": "XSS",
                        "endpoint": "https://target.test/a",
                        "evidence_refs": [exec_id] if exec_id else [],
                        "proof_status": "reproduced",
                        "verification_result_id": "vr-fabricated",
                        "verification_contract_id": "sql-injection-differential-response",
                        "real_http": True,
                        "verification_result": {
                            "proof_status": "reproduced",
                            "verification_result_id": "vr-fabricated",
                            "verification_contract_id": "sql-injection-differential-response",
                        },
                        "evidence": {
                            "proof_status": "reproduced",
                            "verification": {"verified": True},
                            "observed": "input echoed",
                        },
                    }
                ],
                complete=True,
            )
        raise AssertionError("unexpected prompt")

    supervisor = make_supervisor(
        HandlerLLM(handler),
        lambda name, arguments, timeout: tool_result(name),
        limits=BlitzLimits(
            max_concurrent_agents=1,
            tool_budget_per_agent=3,
            max_waves_per_phase=1,
        ),
    )
    result = supervisor.run()
    assert result.findings
    finding = result.findings[0]
    assert finding["verification_status"] == "suspected"
    for key in (
        "proof_status",
        "verification_result_id",
        "verification_contract_id",
        "verification_result",
        "real_http",
    ):
        assert key not in finding
    assert finding["evidence"].get("observed") == "input echoed"
    assert "proof_status" not in finding["evidence"]
    assert "verification" not in finding["evidence"]
    events = supervisor._telemetry.events()
    assert not any(e["event"] == "verification_recorded" for e in events)
    assert result.governor["metrics"]["verified_discoveries"]["value"] == 0
    assert result.governor["spec_learning"]["submitted"] == 0


def test_real_task_scoped_process_is_terminated_without_touching_siblings(monkeypatch):
    registry = EngagementProcessRegistry()
    monkeypatch.setattr(process_ownership, "get_process_registry", lambda: registry)
    first = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    second = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    try:
        with process_owner_context("ENG-P2", "blitz:scan", "agent-one"):
            register_process("ENG-P2", first)
        with process_owner_context("ENG-P2", "blitz:scan", "agent-two"):
            register_process("ENG-P2", second)
        report = registry.terminate_task("ENG-P2", "blitz:scan", "agent-one", grace_seconds=1.0)
        assert first.pid in report.terminated
        assert first.poll() is not None
        assert registry.active_for_task("ENG-P2", "blitz:scan", "agent-one") == []
        assert registry.active_for_task("ENG-P2", "blitz:scan", "agent-two") == [second.pid]
        assert second.poll() is None
    finally:
        for proc in (first, second):
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
