"""Deterministic progress evaluation for Blitz investigations.

The evaluator answers one question with recorded signals only: is this agent
still producing useful investigative knowledge, or is it repeating itself?

It is deliberately not an LLM score. Meaningful progress includes a new
endpoint, asset, technology fingerprint, authentication behaviour, hypothesis,
tested hypothesis, captured evidence, accepted finding, verification result or
completed objective. A genuinely new, evidence-backed negative test is
progress too: an unsuccessful vulnerability test is not a useless
investigation. A repeated identical tool call, a repeated error, repeated
reasoning without an action or an action with no new result is not progress.

The clock is injectable, so the five-minute review and ten-minute
intervention thresholds are tested without waiting.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ProgressState(StrEnum):
    """Explicit progress state of one agent investigation."""

    PROGRESSING = "PROGRESSING"
    STAGNATING = "STAGNATING"
    STALLED = "STALLED"
    BLOCKED = "BLOCKED"
    COMPLETED = "COMPLETED"


@dataclass(frozen=True)
class ProgressSignal:
    """One evaluated progress update, with the reason it was or was not."""

    agent_id: str
    state: ProgressState
    meaningful: bool
    kind: str
    fingerprint: str = ""
    reason: str = ""
    timestamp: float = 0.0
    repeated: bool = False
    repeated_error: bool = False
    elapsed_since_progress: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "state": str(self.state),
            "meaningful": self.meaningful,
            "kind": self.kind,
            "fingerprint": self.fingerprint,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "repeated": self.repeated,
            "repeated_error": self.repeated_error,
            "elapsed_since_progress": round(self.elapsed_since_progress, 3),
        }


@dataclass
class _AgentProgress:
    agent_id: str
    started_at: float
    last_progress_at: float
    objective: str = ""
    state: ProgressState = ProgressState.PROGRESSING
    completed: bool = False
    blocked: bool = False
    blocked_reason: str = ""
    stop_reason: str = ""
    review_announced: bool = False
    intervention_announced: bool = False
    seen_fingerprints: set[str] = field(default_factory=set)
    seen_evidence: set[str] = field(default_factory=set)
    seen_endpoints: set[str] = field(default_factory=set)
    seen_assets: set[str] = field(default_factory=set)
    seen_technologies: set[str] = field(default_factory=set)
    seen_auth_behaviours: set[str] = field(default_factory=set)
    seen_hypotheses: set[str] = field(default_factory=set)
    seen_findings: set[str] = field(default_factory=set)
    seen_verifications: set[str] = field(default_factory=set)
    seen_test_results: set[str] = field(default_factory=set)
    repeated_executions: dict[str, int] = field(default_factory=dict)
    error_counts: dict[str, int] = field(default_factory=dict)
    repeated_error_count: int = 0
    reasoning_only_count: int = 0
    in_flight: dict[str, float] = field(default_factory=dict)
    signals: list[dict[str, Any]] = field(default_factory=list)
    tool_executions: int = 0
    meaningful_updates: int = 0
    last_error: str = ""


def _norm(value: Any) -> str:
    if isinstance(value, str):
        return value.strip().lower()
    return json.dumps(value, sort_keys=True, default=str).lower()


def approach_fingerprint(tool: str, arguments: dict[str, Any] | str | None) -> str:
    """Stable identity of one tool call (tool + normalized arguments)."""
    arguments = arguments or {}
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            arguments = {"raw": arguments}
    material = json.dumps(
        {"tool": str(tool or "").strip().lower(), "arguments": arguments},
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def objective_fingerprint(objective: str, tools: tuple[str, ...] | list[str] = ()) -> str:
    """Stable identity of an investigative strategy (objective + tool set)."""
    material = (
        _norm(objective)
        + "|"
        + ",".join(sorted(str(tool).strip().lower() for tool in tools))
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


class ProgressEvaluator:
    """Thread-safe deterministic progress state for all Blitz agents."""

    def __init__(
        self,
        *,
        review_after_seconds: float = 300.0,
        intervene_after_seconds: float = 600.0,
        repeated_error_review_count: int = 3,
        long_running_tool_grace_seconds: float = 600.0,
        reasoning_review_count: int = 4,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.review_after_seconds = float(max(review_after_seconds, 0.0))
        self.intervene_after_seconds = float(
            max(intervene_after_seconds, self.review_after_seconds)
        )
        self.repeated_error_review_count = max(int(repeated_error_review_count), 1)
        self.long_running_tool_grace_seconds = float(
            max(long_running_tool_grace_seconds, 0.0)
        )
        self.reasoning_review_count = max(int(reasoning_review_count), 1)
        self._clock = clock or time.monotonic
        self._agents: dict[str, _AgentProgress] = {}
        self._lock = threading.RLock()

    # ── clock ─────────────────────────────────────────────────────────────

    def now(self) -> float:
        return float(self._clock())

    def _at(self, now: float | None) -> float:
        return self.now() if now is None else float(now)

    # ── lifecycle ─────────────────────────────────────────────────────────

    def register_agent(
        self, agent_id: str, *, objective: str = "", now: float | None = None
    ) -> None:
        at = self._at(now)
        with self._lock:
            existing = self._agents.get(agent_id)
            if existing is None:
                self._agents[agent_id] = _AgentProgress(
                    agent_id=agent_id,
                    started_at=at,
                    last_progress_at=at,
                    objective=objective,
                )
                return
            # Re-registration marks the agent's actual start (a queued agent in
            # a bounded pool is registered at plan time and again when its
            # worker begins). The stagnation window must start then, not while
            # the agent was waiting for a concurrency slot.
            existing.started_at = at
            existing.last_progress_at = at
            if objective:
                existing.objective = objective

    def ensure_agent(self, agent_id: str, now: float | None = None) -> _AgentProgress:
        at = self._at(now)
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                agent = _AgentProgress(
                    agent_id=agent_id, started_at=at, last_progress_at=at
                )
                self._agents[agent_id] = agent
            return agent

    # ── execution tracking ────────────────────────────────────────────────

    def begin_tool(
        self,
        agent_id: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        execution_id: str = "",
        now: float | None = None,
    ) -> str:
        """Record that a tool call is in flight; returns its fingerprint."""
        at = self._at(now)
        fingerprint = approach_fingerprint(tool, arguments)
        with self._lock:
            agent = self.ensure_agent(agent_id, at)
            agent.in_flight[execution_id or fingerprint] = at
        return fingerprint

    def end_tool(
        self,
        agent_id: str,
        fingerprint: str,
        *,
        success: bool,
        error: str = "",
        execution_id: str = "",
        findings_count: int = 0,
        evidence_refs: list[str] | tuple[str, ...] = (),
        endpoints: list[str] | tuple[str, ...] = (),
        assets: list[str] | tuple[str, ...] = (),
        technologies: list[str] | tuple[str, ...] = (),
        auth_behaviours: list[str] | tuple[str, ...] = (),
        hypotheses: list[str] | tuple[str, ...] = (),
        verification_results: list[str] | tuple[str, ...] = (),
        test_results: list[str] | tuple[str, ...] = (),
        finding_keys: list[str] | tuple[str, ...] = (),
        now: float | None = None,
    ) -> ProgressSignal:
        """Evaluate the outcome of one tool execution.

        A new tool call fingerprint is not progress by itself. Progress needs
        a new factual change or a new attributable test result. This stops an
        agent from resetting its stagnation clock by merely varying arguments.
        """
        at = self._at(now)
        with self._lock:
            agent = self.ensure_agent(agent_id, at)
            agent.in_flight.pop(fingerprint, None)
            if execution_id:
                agent.in_flight.pop(execution_id, None)
            agent.tool_executions += 1

            if not success:
                error_key = _norm(error or "tool failed")
                agent.last_error = str(error or "tool failed")[:300]
                error_count = agent.error_counts.get(error_key, 0) + 1
                agent.error_counts[error_key] = error_count
                repeated_error = error_count >= 2
                # Count occurrences of the most frequent identical error so a
                # configurable threshold of N identical errors triggers review.
                agent.repeated_error_count = max(agent.repeated_error_count, error_count)
                agent.state = self._evaluate_locked(agent, at)
                signal = ProgressSignal(
                    agent_id=agent_id,
                    state=agent.state,
                    meaningful=False,
                    kind="problem",
                    fingerprint=fingerprint,
                    reason=(
                        f"repeated error: {agent.last_error}"
                        if repeated_error
                        else f"tool execution failed: {agent.last_error}"
                    ),
                    timestamp=at,
                    repeated=agent.repeated_executions.get(fingerprint, 0) > 0,
                    repeated_error=repeated_error,
                    elapsed_since_progress=max(at - agent.last_progress_at, 0.0),
                )
                agent.signals.append(signal.as_dict())
                agent.repeated_executions[fingerprint] = (
                    agent.repeated_executions.get(fingerprint, 0) + 1
                )
                return signal

            # A successful execution is evaluated for what it actually added.
            new_kinds: list[str] = []

            def collect(
                label: str, values: list[str] | tuple[str, ...] | None, seen: set[str]
            ) -> bool:
                added = False
                for raw in values or ():
                    key = _norm(raw)
                    if not key:
                        continue
                    if key not in seen:
                        seen.add(key)
                        added = True
                if added:
                    new_kinds.append(label)
                return added

            # Real AEE execution ids are evidence; an unattributed label is not.
            real_evidence = [
                str(ref)
                for ref in evidence_refs or ()
                if str(ref).strip() and not str(ref).startswith("unattributed-")
            ]
            new_evidence = collect("new_evidence", real_evidence, agent.seen_evidence)
            fact_kinds: list[str] = []
            for label, values, seen in (
                ("new_findings", finding_keys, agent.seen_findings),
                ("new_endpoint", list(endpoints or ()), agent.seen_endpoints),
                ("new_asset", list(assets or ()), agent.seen_assets),
                ("new_technology", list(technologies or ()), agent.seen_technologies),
                ("new_auth_behaviour", list(auth_behaviours or ()), agent.seen_auth_behaviours),
                ("new_hypothesis", list(hypotheses or ()), agent.seen_hypotheses),
                ("new_verification", list(verification_results or ()), agent.seen_verifications),
                ("new_test_result", list(test_results or ()), agent.seen_test_results),
            ):
                if collect(label, values, seen):
                    fact_kinds.append(label)
            new_fact_kinds = list(fact_kinds)

            repeated = fingerprint in agent.seen_fingerprints
            agent.repeated_executions[fingerprint] = (
                agent.repeated_executions.get(fingerprint, 0) + 1
            )
            if not repeated:
                agent.seen_fingerprints.add(fingerprint)

            # Only a new factual change or an attributable test result counts.
            # A new fingerprint with no new result is not progress; otherwise
            # varying arguments would reset the progress clock forever.
            meaningful = bool(new_kinds) and not (
                repeated and not new_evidence and not new_fact_kinds
            )

            if meaningful:
                agent.last_progress_at = at
                agent.meaningful_updates += 1
                # New factual progress reopens the review/intervention window.
                agent.review_announced = False
                agent.intervention_announced = False
                agent.repeated_error_count = 0
                agent.error_counts.clear()
                agent.reasoning_only_count = 0
                if agent.stop_reason == "stagnation":
                    # New evidence rescinds a stagnation stop that has not yet
                    # been acted on; cancellation/timeout stops stay in force.
                    agent.stop_reason = ""
                agent.state = self._evaluate_locked(agent, at)
                kind = new_kinds[0] if new_kinds else "new_evidence"
                reason = f"meaningful progress: {', '.join(new_kinds)}"
            else:
                agent.state = self._evaluate_locked(agent, at)
                kind = "repeated_action" if repeated else "no_new_result"
                reason = (
                    "identical tool execution returned no new context"
                    if repeated
                    else "tool execution added no new investigative result"
                )

            signal = ProgressSignal(
                agent_id=agent_id,
                state=agent.state,
                meaningful=meaningful,
                kind=kind,
                fingerprint=fingerprint,
                reason=reason,
                timestamp=at,
                repeated=repeated,
                repeated_error=False,
                elapsed_since_progress=max(at - agent.last_progress_at, 0.0),
            )
            agent.signals.append(signal.as_dict())
            return signal

    def record_execution(
        self,
        agent_id: str,
        *,
        tool: str,
        arguments: dict[str, Any] | None = None,
        success: bool,
        error: str = "",
        execution_id: str = "",
        findings_count: int = 0,
        evidence_refs: list[str] | tuple[str, ...] = (),
        endpoints: list[str] | tuple[str, ...] = (),
        assets: list[str] | tuple[str, ...] = (),
        technologies: list[str] | tuple[str, ...] = (),
        auth_behaviours: list[str] | tuple[str, ...] = (),
        hypotheses: list[str] | tuple[str, ...] = (),
        verification_results: list[str] | tuple[str, ...] = (),
        test_results: list[str] | tuple[str, ...] = (),
        finding_keys: list[str] | tuple[str, ...] = (),
        now: float | None = None,
    ) -> ProgressSignal:
        """Convenience: record one complete tool execution at one instant."""
        fingerprint = self.begin_tool(
            agent_id, tool, arguments, execution_id=execution_id, now=now
        )
        return self.end_tool(
            agent_id,
            fingerprint,
            success=success,
            error=error,
            execution_id=execution_id,
            findings_count=findings_count,
            evidence_refs=evidence_refs,
            endpoints=endpoints,
            assets=assets,
            technologies=technologies,
            auth_behaviours=auth_behaviours,
            hypotheses=hypotheses,
            verification_results=verification_results,
            test_results=test_results,
            finding_keys=finding_keys,
            now=now,
        )

    def record_fact(
        self,
        agent_id: str,
        kind: str,
        value: Any,
        *,
        now: float | None = None,
    ) -> ProgressSignal:
        """Record a newly confirmed fact (finding, endpoint, hypothesis, ...)."""
        at = self._at(now)
        with self._lock:
            agent = self.ensure_agent(agent_id, at)
            seen_map = {
                "new_findings": agent.seen_findings,
                "new_endpoint": agent.seen_endpoints,
                "new_asset": agent.seen_assets,
                "new_technology": agent.seen_technologies,
                "new_auth_behaviour": agent.seen_auth_behaviours,
                "new_hypothesis": agent.seen_hypotheses,
                "new_verification": agent.seen_verifications,
                "new_test_result": agent.seen_test_results,
                "new_negative_result": agent.seen_test_results,
                "new_evidence": agent.seen_evidence,
            }
            seen = seen_map.get(kind)
            key = _norm(value)
            meaningful = False
            if seen is not None and key and key not in seen:
                seen.add(key)
                meaningful = True
                agent.last_progress_at = at
                agent.meaningful_updates += 1
                agent.review_announced = False
                agent.intervention_announced = False
                agent.repeated_error_count = 0
                agent.error_counts.clear()
                agent.reasoning_only_count = 0
                if agent.stop_reason == "stagnation":
                    agent.stop_reason = ""
            agent.state = self._evaluate_locked(agent, at)
            signal = ProgressSignal(
                agent_id=agent_id,
                state=agent.state,
                meaningful=meaningful,
                kind=kind,
                fingerprint=key[:64],
                reason=(
                    f"meaningful progress: {kind}"
                    if meaningful
                    else f"already recorded: {kind}"
                ),
                timestamp=at,
                elapsed_since_progress=max(at - agent.last_progress_at, 0.0),
            )
            agent.signals.append(signal.as_dict())
            return signal

    def record_reasoning_only(
        self, agent_id: str, *, now: float | None = None
    ) -> ProgressSignal:
        """Record a reasoning turn that executed no tool."""
        at = self._at(now)
        with self._lock:
            agent = self.ensure_agent(agent_id, at)
            agent.reasoning_only_count += 1
            agent.state = self._evaluate_locked(agent, at)
            signal = ProgressSignal(
                agent_id=agent_id,
                state=agent.state,
                meaningful=False,
                kind="reasoning_only",
                reason="reasoning without a tool execution",
                timestamp=at,
                elapsed_since_progress=max(at - agent.last_progress_at, 0.0),
            )
            agent.signals.append(signal.as_dict())
            return signal

    def mark_completed(
        self, agent_id: str, *, now: float | None = None
    ) -> ProgressState:
        """Close the objective as completed; progress state becomes COMPLETED."""
        at = self._at(now)
        with self._lock:
            agent = self.ensure_agent(agent_id, at)
            agent.completed = True
            agent.state = ProgressState.COMPLETED
            agent.in_flight.clear()
            return agent.state

    def mark_blocked(
        self, agent_id: str, *, reason: str = "", now: float | None = None
    ) -> ProgressState:
        """Close the objective as blocked (no further useful actions)."""
        at = self._at(now)
        with self._lock:
            agent = self.ensure_agent(agent_id, at)
            agent.blocked = True
            agent.blocked_reason = str(reason or "blocked")[:300]
            agent.state = ProgressState.BLOCKED
            return agent.state

    def request_stop(self, agent_id: str, reason: str = "stagnation") -> None:
        """Ask an agent to stop at its next safe boundary."""
        with self._lock:
            agent = self.ensure_agent(agent_id)
            if not agent.stop_reason:
                agent.stop_reason = str(reason or "stagnation")

    def should_stop(self, agent_id: str) -> bool:
        with self._lock:
            agent = self._agents.get(agent_id)
            return bool(agent and agent.stop_reason)

    def stop_reason(self, agent_id: str) -> str:
        with self._lock:
            agent = self._agents.get(agent_id)
            return agent.stop_reason if agent else ""

    # ── evaluation ────────────────────────────────────────────────────────

    def _evaluate_locked(self, agent: _AgentProgress, at: float) -> ProgressState:
        if agent.completed:
            return ProgressState.COMPLETED
        if agent.blocked:
            return ProgressState.BLOCKED
        # A tool that is still running within its legitimate grace period is
        # an active execution, not an agent issuing useless actions. It must
        # not be marked stagnant just because it has not completed yet.
        for started in agent.in_flight.values():
            if at - started < self.long_running_tool_grace_seconds:
                return ProgressState.PROGRESSING
        elapsed = max(at - agent.last_progress_at, 0.0)
        early_error_review = (
            agent.repeated_error_count >= self.repeated_error_review_count
        )
        early_reasoning_review = (
            agent.reasoning_only_count >= self.reasoning_review_count
            and elapsed > 0
        )
        if elapsed >= self.intervene_after_seconds:
            return ProgressState.STALLED
        if elapsed >= self.review_after_seconds or early_error_review or early_reasoning_review:
            return ProgressState.STAGNATING
        return ProgressState.PROGRESSING

    def evaluate(self, agent_id: str, *, now: float | None = None) -> ProgressState:
        at = self._at(now)
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                return ProgressState.PROGRESSING
            return self._evaluate_locked(agent, at)

    def consume_review(self, agent_id: str) -> bool:
        """Return True once per review threshold crossing for this agent."""
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                return False
            state = self._evaluate_locked(agent, self.now())
            if state in (ProgressState.STAGNATING, ProgressState.STALLED):
                if not agent.review_announced:
                    agent.review_announced = True
                    return True
                return False
            # Meaningful progress resets the review window.
            agent.review_announced = False
            agent.intervention_announced = False
            return False

    def consume_intervention(self, agent_id: str) -> bool:
        """Return True once per intervention threshold crossing.

        Recording the stop under the same lock closes the race where the
        supervisor and worker both call this and the non-consumer dispatches
        another tool before the consumer records the stop.
        """
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                return False
            state = self._evaluate_locked(agent, self.now())
            if state is ProgressState.STALLED and not agent.intervention_announced:
                agent.intervention_announced = True
                if not agent.stop_reason:
                    agent.stop_reason = "stagnation"
                return True
            if state in (ProgressState.PROGRESSING, ProgressState.COMPLETED, ProgressState.BLOCKED):
                agent.intervention_announced = False
            return False

    def is_in_flight(self, agent_id: str, *, now: float | None = None) -> bool:
        at = self._at(now)
        with self._lock:
            agent = self._agents.get(agent_id)
            if agent is None:
                return False
            return any(
                at - started < self.long_running_tool_grace_seconds
                for started in agent.in_flight.values()
            )

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        at = self._at(now)
        with self._lock:
            return {
                agent_id: {
                    "state": str(self._evaluate_locked(agent, at)),
                    "objective": agent.objective,
                    "elapsed_since_progress": round(
                        max(at - agent.last_progress_at, 0.0), 3
                    ),
                    "tool_executions": agent.tool_executions,
                    "meaningful_updates": agent.meaningful_updates,
                    "repeated_executions": dict(agent.repeated_executions),
                    "repeated_error_count": agent.repeated_error_count,
                    "reasoning_only_count": agent.reasoning_only_count,
                    "stop_reason": agent.stop_reason,
                    "in_flight": sorted(agent.in_flight),
                }
                for agent_id, agent in self._agents.items()
            }

    def signals(self, agent_id: str) -> list[dict[str, Any]]:
        with self._lock:
            agent = self._agents.get(agent_id)
            return [dict(item) for item in agent.signals] if agent else []

    def seen_endpoints_for(self, agent_id: str) -> set[str]:
        with self._lock:
            agent = self._agents.get(agent_id)
            return set(agent.seen_endpoints) if agent else set()

    def last_signal(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            agent = self._agents.get(agent_id)
            if not agent or not agent.signals:
                return None
            return dict(agent.signals[-1])


#: Friendly alias used by callers that describe the supervisor-side role.
ExecutionGovernor = ProgressEvaluator
