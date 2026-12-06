"""The Blitz phase supervisor.

One reusable orchestration mechanism, used by every assessment phase. It owns
the delegation decision loop:

    plan -> validate -> dispatch agents -> collect reports -> review -> more waves
                                                                     -> synthesize

It never dispatches an unvalidated plan, never creates agents outside itself
(no recursive spawning), and degrades visibly instead of pretending a plain
phase was a Blitz phase.
"""

from __future__ import annotations

import concurrent.futures
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import events
from .agent_runner import BlitzSubAgent
from .models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzPhaseResult,
    BlitzPlanError,
    UsageMeter,
)
from .planner import BlitzPlanner, PhaseContext
from .synthesis import synthesize


@dataclass
class _RunState:
    cancelled: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def cancel(self) -> None:
        with self.lock:
            self.cancelled = True


class _CancelSignal(Exception):
    """Raised internally when the phase budget or the operator stops the run."""


def _levels(agents: tuple[BlitzAgentSpec, ...]) -> list[list[BlitzAgentSpec]]:
    """Group agents into dependency-ordered levels so independent ones run together."""
    graph = {agent.id: set(agent.depends_on) for agent in agents}
    by_id = {agent.id: agent for agent in agents}
    remaining = dict(graph)
    levels: list[list[BlitzAgentSpec]] = []
    while remaining:
        ready = [aid for aid, deps in remaining.items() if not (deps & set(remaining))]
        if not ready:  # pragma: no cover - parse_plan rejects cycles first
            ready = list(remaining)
        levels.append(sorted((by_id[aid] for aid in ready), key=lambda a: (a.priority, a.id)))
        for aid in ready:
            remaining.pop(aid, None)
    return levels


@dataclass
class PhaseSupervisor:
    """Adaptive multi-agent execution for one assessment phase."""

    engagement_id: str
    phase: str
    target: str
    llm_service: Any
    tool_executor: Callable[[str, dict[str, Any], float], Any]
    tool_catalogue: tuple[dict[str, Any], ...] = ()
    scope_validator: Any = None
    engagement_state: Any = None
    rate_limiter: Any = None
    recon: dict[str, Any] = field(default_factory=dict)
    prior_findings: tuple[dict[str, Any], ...] = ()
    notes: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    limits: BlitzLimits = field(default_factory=BlitzLimits.from_env)
    memory: Any = None
    decision_repo: Any = None
    checkpoint_manager: Any = None
    should_cancel: Callable[[], bool] | None = None
    phase_index: int = 0
    phase_total: int = 0
    cache_mode: str | None = None
    #: Shared token allowance for the whole assessment. When omitted a private
    #: meter is created so standalone use still has a usage ceiling. Every
    #: planner, review and subagent call records into the same meter.
    usage: UsageMeter | None = None

    _planner: BlitzPlanner | None = None
    _state: _RunState = field(default_factory=_RunState)
    _deadline: float = 0.0

    def __post_init__(self) -> None:
        if self.usage is None:
            self.usage = UsageMeter.for_limits(self.limits)
        self._deadline = time.time() + self.limits.phase_timeout_seconds

    # ── construction helpers ──────────────────────────────────────────────

    def _build_engine(self):
        """The execution boundary every agent action goes through (AEE + scope)."""
        if self.scope_validator is None:
            # Fail closed: an engine without authorization cannot dispatch.
            raise BlitzPlanError(
                "Blitz requires a resolved scope validator for the engagement; "
                "refusing to dispatch agents without authorization"
            )
        from runtime import ExecutionEngine

        def _dispatch(name: str, _args: list, kwargs: dict, timeout: float | None):
            return self.tool_executor(
                name,
                dict(kwargs),
                float(timeout or self.limits.agent_timeout_seconds),
            )

        return ExecutionEngine(
            dispatcher=_dispatch,
            scope_validator=self.scope_validator,
            engagement_state=self.engagement_state,
            rate_limiter=self.rate_limiter,
        )

    def _context(self) -> PhaseContext:
        return PhaseContext(
            phase=self.phase,
            target=self.target,
            capabilities=self.capabilities,
            tools=self.tool_catalogue,
            findings=self.prior_findings,
            recon=self.recon,
            notes=self.notes,
            phase_index=self.phase_index,
            phase_total=self.phase_total,
        )

    @property
    def planner(self) -> BlitzPlanner:
        if self._planner is None:
            self._planner = BlitzPlanner(
                llm_service=self.llm_service,
                limits=self.limits,
                usage=self.usage,
            )
        return self._planner

    # ── cancellation & checkpointing ──────────────────────────────────────

    def _cancelled(self) -> bool:
        if self._state.cancelled:
            return True
        if self._deadline and time.time() > self._deadline:
            return True
        return bool(self.should_cancel and self.should_cancel())

    def _save_checkpoint(self, result: BlitzPhaseResult, *, completed: bool = False) -> None:
        if self.checkpoint_manager is None or not self.engagement_id:
            return
        try:
            self.checkpoint_manager.save_checkpoint(
                self.engagement_id,
                f"blitz_{self.phase}",
                {
                    "phase": self.phase,
                    "target": self.target,
                    "activated": result.activated,
                    "degraded": result.degraded,
                    "degraded_reason": result.degraded_reason,
                    # Only an *interrupted* phase is resumable. A finished
                    # phase writes `completed: True`, so re-running the same
                    # engagement/phase starts fresh instead of silently
                    # replaying the previous run's agent reports.
                    "completed": completed,
                    "cancelled": result.cancelled,
                    "waves": [plan.as_dict() for plan in result.waves],
                    "reports": [report.as_dict() for report in result.reports],
                    "synthesis": result.synthesis,
                    "errors": result.errors,
                },
            )
        except Exception as exc:  # noqa: BLE001 — checkpointing is non-fatal
            result.errors.append(f"checkpoint not persisted: {exc}")

    def load_resume_state(self) -> dict[str, Any] | None:
        if self.checkpoint_manager is None or not self.engagement_id:
            return None
        try:
            return self.checkpoint_manager.load_checkpoint(self.engagement_id)
        except Exception:  # noqa: BLE001 — a missing checkpoint is not a failure
            return None

    def _resumed_reports(self, state: dict[str, Any] | None) -> dict[str, BlitzAgentReport]:
        """Reports from a persisted checkpoint for this exact phase/target."""
        if not state:
            return {}
        data = state.get("data") if isinstance(state, dict) else None
        if not isinstance(data, dict):
            return {}
        if data.get("phase") != self.phase or data.get("target") != self.target:
            return {}
        # A completed phase is not resume state: a fresh attempt of the same
        # engagement/target/phase must dispatch its own agents.
        if data.get("completed"):
            return {}
        reports: dict[str, BlitzAgentReport] = {}
        for raw in data.get("reports") or ():
            if not isinstance(raw, dict):
                continue
            agent_id = str(raw.get("agent_id") or "")
            if not agent_id:
                continue
            report = BlitzAgentReport(
                agent_id=agent_id,
                role=str(raw.get("role") or ""),
                phase=self.phase,
                objective=str(raw.get("objective") or ""),
                status=str(raw.get("status") or "completed"),
                summary=str(raw.get("summary") or "") + " (resumed from checkpoint)",
                findings=[dict(f) for f in raw.get("findings") or () if isinstance(f, dict)],
                evidence_refs=[str(ref) for ref in raw.get("evidence_refs") or ()],
                unresolved=[str(q) for q in raw.get("unresolved") or ()],
                errors=[str(e) for e in raw.get("errors") or ()],
            )
            reports[agent_id] = report
        return reports

    # ── agent execution ───────────────────────────────────────────────────

    def _tokens_exhausted(self) -> bool:
        """True once the shared token allowance is spent.

        Reaching it stops *new* investigation work; it never cancels completed
        agent results or changes authorization/timeout behaviour.
        """
        return bool(self.usage is not None and self.usage.exhausted())

    def _record_usage(self, input_tokens: int, output_tokens: int) -> None:
        if self.usage is not None:
            self.usage.record(input_tokens, output_tokens)

    def _run_agent(
        self,
        spec: BlitzAgentSpec,
        engine: Any,
        catalogue: dict[str, dict[str, Any]],
    ) -> BlitzAgentReport:
        agent = BlitzSubAgent(
            spec=spec,
            phase=self.phase,
            engagement_id=self.engagement_id,
            target=self.target,
            llm_service=self.llm_service,
            engine=engine,
            tool_catalogue=catalogue,
            limits=self.limits,
            prior_findings=self.prior_findings,
            memory=self.memory,
            should_cancel=self._cancelled,
            usage=self.usage,
            tokens_exhausted=self._tokens_exhausted,
        )
        return agent.run()

    def _run_level(
        self,
        agents: list[BlitzAgentSpec],
        engine: Any,
        catalogue: dict[str, dict[str, Any]],
        deadline: float,
    ) -> list[BlitzAgentReport]:
        if not agents:
            return []
        workers = max(1, min(self.limits.max_concurrent_agents, len(agents)))
        reports: list[BlitzAgentReport] = []
        # Not a context manager: `ThreadPoolExecutor.__exit__` waits for running
        # tasks, which would make the phase deadline unenforceable. On timeout
        # or cancellation we stop waiting, record the unfinished agents, and
        # keep every report that already completed.
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        futures = {pool.submit(self._run_agent, spec, engine, catalogue): spec for spec in agents}
        done: set[concurrent.futures.Future] = set()
        stop_reason = ""
        try:
            pending = set(futures)
            while pending:
                if self._cancelled():
                    stop_reason = "cancelled"
                    break
                timeout = max(deadline - time.time(), 0.0)
                if timeout <= 0:
                    stop_reason = "timeout"
                    break
                finished, pending = concurrent.futures.wait(
                    pending, timeout=min(timeout, 1.0),
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for future in finished:
                    done.add(future)
                    spec = futures[future]
                    try:
                        reports.append(future.result())
                    except Exception as exc:  # noqa: BLE001 — one agent never kills the phase
                        reports.append(
                            BlitzAgentReport(
                                agent_id=spec.id,
                                role=spec.role,
                                phase=self.phase,
                                objective=spec.objective,
                                status="failed",
                                errors=[f"agent crashed: {exc}"],
                                target=self.target,
                            )
                        )
        finally:
            if stop_reason:
                self._state.cancel()
            for future, spec in futures.items():
                if future in done:
                    continue
                future.cancel()
                reports.append(
                    BlitzAgentReport(
                        agent_id=spec.id,
                        role=spec.role,
                        phase=self.phase,
                        objective=spec.objective,
                        status=(
                            "cancelled" if stop_reason == "cancelled" else "timeout"
                        ),
                        errors=[
                            "agent stopped before finishing; its finished evidence "
                            "was preserved"
                        ],
                        target=self.target,
                    )
                )
            # Do not block on in-flight threads; they stop at their next
            # cooperative cancellation/deadline check.
            pool.shutdown(wait=False, cancel_futures=True)
        return reports

    # ── public entry point ────────────────────────────────────────────────

    def run(self) -> BlitzPhaseResult:
        started = time.time()
        result = BlitzPhaseResult(
            phase=self.phase, engagement_id=self.engagement_id
        )
        events.emit_phase_started(
            self.engagement_id, self.phase, self.target, self.limits.as_dict()
        )
        deadline = started + min(
            self.limits.phase_timeout_seconds,
            self.limits.execution_deadline_seconds,
        )
        resumed = self._resumed_reports(self.load_resume_state())

        try:
            engine = self._build_engine()
        except BlitzPlanError as exc:
            result.degraded = True
            result.degraded_reason = str(exc)
            result.errors.append(str(exc))
            events.emit_degraded(self.engagement_id, self.phase, str(exc))
            result.duration_ms = int((time.time() - started) * 1000)
            return result

        catalogue = {
            str(tool.get("name")): dict(tool)
            for tool in self.tool_catalogue
            if tool.get("name")
        }
        context = self._context()

        # ── wave 0: the delegation decision ──
        try:
            plan = self.planner.plan_wave(context)
        except BlitzPlanError as exc:
            result.degraded = True
            result.degraded_reason = f"delegation planning failed: {exc}"
            result.errors.append(result.degraded_reason)
            events.emit_degraded(self.engagement_id, self.phase, result.degraded_reason)
            result.duration_ms = int((time.time() - started) * 1000)
            return result

        result.activated = True
        result.decision = plan
        events.emit_decision(
            self.engagement_id,
            self.phase,
            wave=0,
            delegate=plan.delegate,
            agent_count=len(plan.agents),
            reasoning=plan.reasoning,
            roles=[agent.role for agent in plan.agents],
        )

        wave = 0
        spawned: set[str] = set()
        # No wave ceiling: the LLM decides how many waves the work needs. The
        # engagement-wide agent/tool budgets, the overall deadline and
        # cancellation bound the loop instead.
        while plan.delegate and plan.agents:
            if self._cancelled() or time.time() > deadline:
                result.cancelled = True
                result.errors.append("phase cancelled before the next wave")
                break
            if self._tokens_exhausted():
                result.errors.append(
                    "shared token allowance reached "
                    "(ARGUS_BLITZ_MAX_TOTAL_TOKENS) — no further investigation "
                    "was started"
                )
                break
            newly_spawned = [a for a in plan.agents if a.id not in spawned]
            if not newly_spawned:
                result.errors.append(
                    "wave requested only agents that already ran; stopping"
                )
                break
            result.waves.append(plan)
            events.emit_wave(
                self.engagement_id,
                self.phase,
                wave=wave,
                agent_count=len(plan.agents),
                reason=plan.reasoning or "delegation requested",
            )
            spawned.update(a.id for a in newly_spawned)

            wave_reports: list[BlitzAgentReport] = [
                resumed[spec.id] for spec in newly_spawned if spec.id in resumed
            ]
            fresh = [spec for spec in newly_spawned if spec.id not in resumed]
            for level in _levels(tuple(fresh)):
                wave_reports.extend(self._run_level(level, engine, catalogue, deadline))
            result.reports.extend(wave_reports)
            result.synthesis = synthesize(result.reports)
            events.emit_synthesis(self.engagement_id, self.phase, result.synthesis)
            self._save_checkpoint(result)

            wave += 1
            if self._tokens_exhausted():
                result.errors.append(
                    "shared token allowance reached "
                    "(ARGUS_BLITZ_MAX_TOTAL_TOKENS) — no further investigation "
                    "waves were started"
                )
                break
            if self._cancelled() or time.time() > deadline:
                result.cancelled = True
                break
            try:
                plan = self.planner.review_wave(
                    context,
                    wave=wave,
                    reports=wave_reports,
                    synthesis=result.synthesis,
                    existing_ids=spawned,
                    cancelled=self._cancelled(),
                )
            except BlitzPlanError as exc:
                # A failed review is not a failed phase: the evidence collected
                # so far stands and the stop is recorded.
                result.errors.append(f"wave review ended: {exc}")
                events.emit_degraded(
                    self.engagement_id, self.phase, f"wave review ended: {exc}"
                )
                break
            events.emit_decision(
                self.engagement_id,
                self.phase,
                wave=wave,
                delegate=plan.delegate,
                agent_count=len(plan.agents),
                reasoning=plan.reasoning,
                roles=[agent.role for agent in plan.agents],
            )

        result.synthesis = synthesize(result.reports)
        result.findings = list(result.synthesis.get("findings") or ())
        result.tools_executed = sorted(
            {
                execution.tool
                for report in result.reports
                for execution in report.tool_executions
            }
        )
        for report in result.reports:
            if report.status in ("failed", "timeout", "cancelled"):
                result.errors.append(
                    f"agent {report.agent_id} ({report.role}) finished {report.status}"
                    + (f": {report.errors[0]}" if report.errors else "")
                )
        if not result.reports and result.activated:
            result.synthesis = {
                "agents": 0,
                "findings_total": 0,
                "confirmed": 0,
                "suspected": 0,
                "duplicates_removed": 0,
                "conflicts": [],
                "gaps": [],
                "provenance": [],
                "findings": [],
                "decision": "no_delegation",
            }
        if self.usage is not None:
            result.usage = self.usage.as_dict()
            if self._tokens_exhausted():
                result.early_stop = (
                    "shared token allowance reached (ARGUS_BLITZ_MAX_TOTAL_TOKENS)"
                )
        result.duration_ms = int((time.time() - started) * 1000)
        # Persist the terminal state. A cancelled phase stays resumable
        # (completed=False); a phase that ran to the end is marked complete so a
        # later attempt does not replay its agent reports.
        self._save_checkpoint(result, completed=not result.cancelled)
        events.emit_phase_completed(
            self.engagement_id,
            self.phase,
            agents=len(result.reports),
            waves=len(result.waves),
            findings=len(result.findings),
            duration_ms=result.duration_ms,
        )
        return result
