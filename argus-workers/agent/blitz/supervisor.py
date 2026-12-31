"""The Blitz phase supervisor.

One reusable orchestration mechanism, used by every assessment phase. It owns
the delegation decision loop:

    plan -> validate -> dispatch bounded agents -> collect reports
         -> monitor progress / intervene -> replan or review -> synthesize

It never dispatches an unvalidated plan, never creates agents outside itself
(no recursive spawning), never lets an interrupted agent's tool silently
continue, and degrades visibly instead of pretending a plain phase was a Blitz
phase.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from supervision import contract as work_contract

from . import events
from .agent_runner import BlitzSubAgent
from .governor import (
    ProgressEvaluator,
    ProgressState,
    objective_fingerprint,
)
from .metrics import compute_investigation_metrics
from .models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzPhaseResult,
    BlitzPlan,
    BlitzPlanError,
    UsageMeter,
)
from .objectives import (
    ObjectiveTracker,
    apply_verification_result,
    submit_verified_experiences,
)
from .planner import BlitzPlanner, PhaseContext
from .synthesis import synthesize
from .telemetry import BlitzTelemetry
from .tool_selection import ToolSelector, discoverable_facts

logger = logging.getLogger(__name__)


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


def _normalize_objective(value: str) -> str:
    return " ".join(str(value or "").lower().split())


@dataclass
class PhaseSupervisor:
    """Adaptive multi-agent execution for one assessment phase."""

    engagement_id: str
    phase: str
    target: str
    llm_service: Any
    tool_executor: Callable[[str, dict[str, Any], float], Any]
    objective_id: str | None = None
    acceptance_conditions: tuple[dict[str, Any], ...] | None = None
    tool_catalogue: tuple[dict[str, Any], ...] = ()
    scope_validator: Any = None
    engagement_state: Any = None
    rate_limiter: Any = None
    recon: dict[str, Any] = field(default_factory=dict)
    #: Bounded, evidence-backed application behaviour model summary provided by
    #: the caller; shown to the planner so it can target real business
    #: operations instead of re-scanning already-observed endpoints.
    application_model: dict[str, Any] = field(default_factory=dict)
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
    #: Durable telemetry (created with in-memory fallback when omitted).
    telemetry: Any = None
    #: Explicit artefact directory. Production paths pass default_artifact_dir;
    #: unit tests leave it None to avoid touching the user's home directory.
    artifact_dir: Any = None
    #: Injectable clock shared by the governor, agents and telemetry.
    clock: Callable[[], float] | None = None
    #: Optional shared progress evaluator.
    governor: ProgressEvaluator | None = None
    #: Independent verifier (sync or async) called before SPEC submission.
    #: Its result is the only path that can attach verification proof.
    finding_verifier: Callable[[dict[str, Any], str], Any] | None = None
    #: Shared hypothesis state across agents and waves. When omitted an
    #: in-memory store is created so standalone use still deduplicates.
    hypotheses: Any = None
    #: Shared access-control boundary investigator. When omitted a shared
    #: investigator with configured limits is created (never one per agent).
    access_control: Any = None
    #: Optional existing dual-graph activator and SPEC service for integration.
    graph_activator: Any = None
    spec_service: Any = None
    #: Incremental Intelligence service; historical hypotheses only.
    incremental_intelligence: Any = None
    #: False when SPEC is disabled or unavailable; prevents fallback construction.
    spec_learning_enabled: bool = True
    #: Optional phase objective text used for recall queries.
    phase_objective: str = ""
    tenant_id: str = ""
    #: Bound on findings sent to the independent verifier per phase.
    max_findings_to_verify: int = 10
    #: WP2 durable replan store path and engagement attempt-limit override.
    #: Standalone tests leave these None so they do not touch the home DB.
    replan_db_path: Any = None
    attempt_limit: int | None = None
    #: Optional collaborative hierarchy authority (tests inject a temp store).
    collaboration_authority: Any = None
    collaboration_store: Any = None

    _planner: BlitzPlanner | None = None
    _state: _RunState = field(default_factory=_RunState)
    _deadline: float = 0.0
    _governor: ProgressEvaluator | None = None
    _telemetry: Any = None
    _explicit_telemetry: bool = False
    _eligibility: Any = None
    _selector: ToolSelector | None = None
    _objective_eligibility: dict[str, Any] = field(default_factory=dict)
    _objectives: ObjectiveTracker = field(default_factory=ObjectiveTracker)
    _limits_reached: list[str] = field(default_factory=list)
    _stalled_handled: set[str] = field(default_factory=set)
    _replan_attempts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    _replan_requests: list[dict[str, Any]] = field(default_factory=list)
    _lineage: dict[str, str] = field(default_factory=dict)
    _replanned_from: dict[str, str] = field(default_factory=dict)
    _recorded_reports: set[str] = field(default_factory=set)
    _verified_finding_keys: set[str] = field(default_factory=set)
    _started_agents: set[str] = field(default_factory=set)
    _started_lock: threading.Lock = field(default_factory=threading.Lock)
    _collaboration_runtime: Any = None
    _collaboration_root: Any = None
    _collaboration_handles: dict[str, Any] = field(default_factory=dict)
    _engine: Any = None
    _catalogue: dict[str, dict[str, Any]] = field(default_factory=dict)
    _recall_loaded: bool = False
    _spec_recall_state: dict[str, Any] = field(default_factory=dict)
    _incremental_recall_state: dict[str, Any] = field(default_factory=dict)
    _incremental_records: dict[str, Any] = field(default_factory=dict)
    _incremental_usage: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.usage is None:
            self.usage = UsageMeter.for_limits(self.limits)
        self._explicit_telemetry = self.telemetry is not None
        if self.telemetry is None:
            # Standalone/test supervisor: keep events in memory and do not
            # touch the user's durable journal. Service and orchestrator pass
            # a persistent BlitzTelemetry with the engagement's artefact dir.
            self.telemetry = BlitzTelemetry(
                self.engagement_id,
                self.phase,
                clock=self.clock,
                emit_log=True,
                persist=False,
            )
        self._telemetry = self.telemetry
        if self.hypotheses is None:
            from .hypotheses import HypothesisStore

            self.hypotheses = HypothesisStore(self.engagement_id, persist=False)
        if self.access_control is None:
            from agent.access_control import AccessControlLimits, BoundaryInvestigator

            self.access_control = BoundaryInvestigator(
                self.engagement_id,
                target=self.target,
                limits=AccessControlLimits.from_blitz_limits(self.limits),
                hypothesis_store=self.hypotheses,
                graph=self.graph_activator,
                spec_service=self.spec_service,
                clock=self.clock,
            )
        self._deadline_clock: Callable[[], float] = self.clock or time.time
        self._clock: Callable[[], float] = self.clock or time.monotonic
        if self.governor is None:
            self._governor = ProgressEvaluator(
                review_after_seconds=self.limits.stagnation_review_seconds,
                intervene_after_seconds=self.limits.stagnation_intervention_seconds,
                repeated_error_review_count=self.limits.repeated_error_review_count,
                long_running_tool_grace_seconds=(
                    self.limits.stagnation_intervention_seconds
                    if self.limits.stagnation_intervention_seconds > 0
                    else 600.0
                ),
                clock=self._clock,
            )
        else:
            self._governor = self.governor
        if not self._spec_recall_state:
            self._spec_recall_state = {
                "available": False,
                "packet": "",
                "experience_ids": [],
                "reason": "not recalled",
            }
        if not self._incremental_recall_state:
            self._incremental_recall_state = {
                "available": False,
                "authorized": False,
                "packet": "",
                "intelligence_ids": [],
                "avoid_tools": [],
                "reason": "not recalled",
                "context_digest": "",
            }

    # ── event helpers ─────────────────────────────────────────────────────

    def _emit(self, event: str, **fields: Any) -> None:
        try:
            self._telemetry.record(event, **fields)
        except Exception:  # noqa: BLE001 - observability is never fatal
            pass

    def _timed_planner_call(self, call: str, thunk: Callable[[], Any]) -> Any:
        """Run one planner model call and record its wall-clock duration."""
        started = time.time()
        try:
            return thunk()
        finally:
            self._emit(
                "planner_call_completed",
                call=call,
                duration_ms=int((time.time() - started) * 1000),
                time_category="model_planning",
            )

    def _record_limit(self, limit: str, value: Any, message: str) -> None:
        if limit not in self._limits_reached:
            self._limits_reached.append(limit)
        self._emit("limit_reached", limit=limit, value=value)
        if message:
            self._telemetry_errors = getattr(self, "_telemetry_errors", [])
        # The caller decides where the result error is recorded.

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

    def _shared_discoveries_lines(self) -> tuple[str, ...]:
        if self.memory is None or self._collaboration_root is None:
            return ()
        try:
            rows = self.memory.query_discoveries(
                self._collaboration_root.agent_id, limit=12
            )
        except Exception:  # noqa: BLE001 - shared memory is advisory
            return ()
        lines = []
        for row in rows:
            lines.append(
                "shared discovery "
                f"[{row.get('status')}/{row.get('discovery_type')}] "
                f"{str(row.get('summary') or '')[:220]} "
                f"(by {row.get('origin_agent_id')})"
            )
        return tuple(lines)

    def _phase_objective_text(self) -> str:
        objective = str(self.phase_objective or "").strip()
        if objective:
            return objective[:400]
        return f"{self.phase} phase for {self.target}"[:400]

    def _available_tool_names(self) -> list[str]:
        return [
            str(tool.get("name")).strip()
            for tool in self.tool_catalogue
            if isinstance(tool, dict) and str(tool.get("name") or "").strip()
        ]

    def _recall_spec_experience(self) -> dict[str, Any]:
        """Recall within-engagement SPEC experience once per phase."""
        state = {
            "available": False,
            "packet": "",
            "experience_ids": [],
            "reason": "",
        }
        service = self.spec_service
        if service is None:
            state["reason"] = "SPEC service not attached"
            self._spec_recall_state = state
            return state
        objective = self._phase_objective_text()
        try:
            result = service.recall_for_objective(
                objective,
                available_tools=self._available_tool_names(),
                engagement_id=self.engagement_id,
                tenant_id=self.tenant_id or "",
            )
        except Exception as exc:  # noqa: BLE001 - experience is an optimisation
            state["reason"] = f"SPEC recall failed: {exc}"[:200]
            self._spec_recall_state = state
            self._emit("spec_recall_failed", phase=self.phase, reason=state["reason"])
            return state
        packet = str(getattr(result, "packet", "") or "").strip()
        experience_ids: list[str] = []
        for item in getattr(result, "applicable", ()) or ():
            record = getattr(item, "record", None)
            experience_id = str(getattr(record, "experience_id", "") or "")
            if experience_id and experience_id not in experience_ids:
                experience_ids.append(experience_id)
        state.update(
            {
                "available": bool(packet),
                "packet": packet[:4000],
                "experience_ids": experience_ids[:10],
                "reason": str(getattr(result, "reason", "") or "")[:200],
            }
        )
        self._spec_recall_state = state
        if packet:
            self._emit(
                "spec_recalled",
                phase=self.phase,
                objective=objective[:200],
                experience_ids=experience_ids[:10],
            )
        return state

    def _recall_incremental_intelligence(self) -> dict[str, Any]:
        """Recall authorized historical hypotheses; never treats them as facts."""
        state = {
            "available": False,
            "authorized": False,
            "packet": "",
            "intelligence_ids": [],
            "avoid_tools": [],
            "reason": "",
        }
        service = self.incremental_intelligence
        if service is None:
            state["reason"] = "Incremental Intelligence service not attached"
            self._incremental_recall_state = state
            return state
        objective = self._phase_objective_text()
        try:
            result = service.retrieve(
                self.engagement_id,
                objective=objective,
                recon_context=self.recon or None,
                findings=list(self.prior_findings or ())[:10] or None,
                available_tools=self._available_tool_names(),
                limit=3,
                purpose="phase_planning",
            )
        except Exception as exc:  # noqa: BLE001 - intelligence is an optimisation
            state["reason"] = f"Incremental Intelligence recall failed: {exc}"[:200]
            self._incremental_recall_state = state
            self._emit(
                "incremental_intelligence_recall_failed",
                phase=self.phase,
                reason=state["reason"],
            )
            return state
        packet = str(getattr(result, "packet", "") or "").strip()
        intelligence_ids: list[str] = []
        records: dict[str, Any] = {}
        for evaluation in getattr(result, "recommendations", ()) or ():
            record = getattr(evaluation, "record", None)
            intelligence_id = str(getattr(record, "intelligence_id", "") or "")
            if intelligence_id:
                intelligence_ids.append(intelligence_id)
                if record is not None:
                    records[intelligence_id] = record
        avoid_tools: list[str] = []
        for evaluation in getattr(result, "avoid", ()) or ():
            record = getattr(evaluation, "record", None)
            for tool in getattr(record, "tool_sequence", ()) or ():
                name = str(tool).strip()
                if name and name not in avoid_tools:
                    avoid_tools.append(name)
        state.update(
            {
                "available": bool(packet),
                "authorized": bool(getattr(result, "authorized", False)),
                "packet": packet[:4000],
                "intelligence_ids": intelligence_ids[:10],
                "avoid_tools": avoid_tools[:10],
                "reason": str(getattr(result, "reason", "") or "")[:200],
                "context_digest": str(getattr(result, "context_digest", "") or ""),
            }
        )
        self._incremental_recall_state = state
        self._incremental_records = records
        if packet:
            self._emit(
                "incremental_intelligence_recalled",
                phase=self.phase,
                objective=objective[:200],
                intelligence_ids=intelligence_ids[:10],
                authorized=state["authorized"],
            )
        return state

    def _record_incremental_usage(self, result: BlitzPhaseResult) -> None:
        """Record how recalled historical hypotheses were used in this phase."""
        service = self.incremental_intelligence
        if service is None or not self._incremental_records:
            return
        tool_runs: list[tuple[str, bool]] = []
        for report in result.reports:
            for execution in report.tool_executions:
                tool_runs.append((str(execution.tool or "").strip().lower(), bool(execution.success)))
        usage: list[dict[str, Any]] = []
        for intelligence_id, record in self._incremental_records.items():
            expected = {
                str(tool).strip().lower()
                for tool in getattr(record, "tool_sequence", ()) or ()
                if str(tool).strip()
            }
            if not expected:
                continue
            matching = [(tool, ok) for tool, ok in tool_runs if tool in expected]
            if not matching:
                continue
            decision = "applied" if any(ok for _tool, ok in matching) else "attempted_failed"
            try:
                service.record_usage(
                    self.engagement_id,
                    intelligence_id,
                    decision=decision,
                    purpose="phase",
                    detail={
                        "phase": self.phase,
                        "tools": sorted({tool for tool, _ok in matching}),
                        "lead_id": str(getattr(record, "lead_id", "") or ""),
                    },
                    objective=self._phase_objective_text(),
                    context_digest=str(
                        self._incremental_recall_state.get("context_digest", "") or ""
                    ),
                )
                usage.append({"intelligence_id": intelligence_id, "decision": decision})
            except Exception:  # noqa: BLE001 - usage is non-fatal
                logger.debug("Incremental Intelligence phase usage could not be recorded")
        self._incremental_usage = usage
        if usage:
            self._emit(
                "incremental_intelligence_used",
                phase=self.phase,
                usage=usage,
            )

    def _spec_recall_summary(self) -> dict[str, Any]:
        state = self._spec_recall_state or {}
        return {
            "available": bool(state.get("available")),
            "experience_ids": list(state.get("experience_ids") or ()),
            "reason": str(state.get("reason") or ""),
        }

    def _incremental_recall_summary(self) -> dict[str, Any]:
        state = self._incremental_recall_state or {}
        return {
            "available": bool(state.get("available")),
            "authorized": bool(state.get("authorized")),
            "intelligence_ids": list(state.get("intelligence_ids") or ()),
            "avoid_tools": list(state.get("avoid_tools") or ()),
            "usage": [dict(item) for item in self._incremental_usage],
            "reason": str(state.get("reason") or ""),
        }

    def _ensure_recall_context(self) -> None:
        if self._recall_loaded:
            return
        self._recall_loaded = True
        self._recall_spec_experience()
        self._recall_incremental_intelligence()

    def _refresh_collaboration_context(self, context: PhaseContext) -> None:
        """Refresh shared discoveries into the planner context.

        Discoveries published during a wave must reach the next review/replan
        decision, not stay frozen at the snapshot taken before wave 0.
        """
        context.notes = tuple(self.notes) + self._shared_discoveries_lines()

    def _context(self) -> PhaseContext:
        self._ensure_recall_context()
        return PhaseContext(
            phase=self.phase,
            target=self.target,
            objective_id=self.objective_id,
            acceptance_conditions=self.acceptance_conditions,
            capabilities=self.capabilities,
            tools=self.tool_catalogue,
            findings=self.prior_findings,
            recon=self.recon,
            notes=tuple(self.notes) + self._shared_discoveries_lines(),
            application_model=self.application_model,
            phase_index=self.phase_index,
            phase_total=self.phase_total,
            access_control=(
                {"summary": self.access_control.prompt_summary(limit=1400)}
                if self.access_control is not None
                and self.access_control.boundaries()
                else {}
            ),
            spec_recall=str(self._spec_recall_state.get("packet") or ""),
            incremental_intelligence=str(
                self._incremental_recall_state.get("packet") or ""
            ),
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
        if self._deadline and self._deadline_clock() > self._deadline:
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
                engagement_id=str(raw.get("engagement_id") or self.engagement_id),
                objective_id=str(raw.get("objective_id") or ""),
                work_item_id=str(raw.get("work_item_id") or agent_id),
                owner_agent_id=str(raw.get("owner_agent_id") or ""),
                contract_valid=bool(raw.get("contract_valid")),
                contract_errors=[str(e) for e in raw.get("contract_errors") or ()],
                contract_result=(
                    dict(raw["contract_result"])
                    if isinstance(raw.get("contract_result"), dict)
                    else None
                ),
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

    def _eligibility_for(self, spec: BlitzAgentSpec) -> Any:
        """Compute objective-specific eligibility within the phase ceiling."""
        if self._selector is None:
            return self._eligibility
        eligibility = self._selector.build_for_objective(
            spec.objective, role=spec.role
        )
        self._objective_eligibility[spec.id] = eligibility
        return eligibility

    def _defer_for_backpressure(self, spec: BlitzAgentSpec) -> None:
        """Wait out a shared target pause before starting a queued agent.

        A rate limit observed by any agent or tool pauses the host in the
        shared governor; every other agent must respect that pause rather than
        immediately repeating the same request.
        """
        limiter = self.rate_limiter
        if limiter is None or not hasattr(limiter, "wait_seconds"):
            return
        try:
            from runtime.rate_limiter import extract_host

            host = extract_host(self.target)
            wait = float(limiter.wait_seconds(host) or 0.0)
        except Exception:  # noqa: BLE001 - backpressure check never breaks dispatch
            return
        if wait <= 0:
            return
        wait = min(wait, 300.0)
        self._emit(
            "agent_deferred",
            agent_id=spec.id,
            host=host or "",
            defer_seconds=round(wait, 3),
            reason="target backpressure pause shared across agents",
        )
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if self._cancelled():
                return
            time.sleep(min(0.25, max(deadline - time.monotonic(), 0.0)))

    def _resolve_spec_contract(self, spec: BlitzAgentSpec) -> BlitzAgentSpec:
        """Resolve defaults and validate one Blitz work item before dispatch."""
        if spec.objective_id is None:
            if self.objective_id is not None:
                objective_id = str(self.objective_id).strip()
            else:
                objective_id = f"{self.engagement_id}:blitz:{self.phase}:{spec.id}"
        else:
            objective_id = str(spec.objective_id).strip()
        if not objective_id or objective_id.lower() == "root":
            raise BlitzPlanError(
                f"agent {spec.id!r} has no real objective_id; cannot dispatch"
            )
        if spec.acceptance_conditions is None:
            if self.acceptance_conditions is not None:
                conditions = tuple(dict(item) for item in self.acceptance_conditions)
            elif spec.deliverables:
                conditions = tuple(
                    {"type": "deliverable", "description": item}
                    for item in spec.deliverables
                )
            else:
                conditions = ({"type": "contract_result_valid"},)
        else:
            conditions = tuple(
                dict(item) if isinstance(item, dict) else {"type": str(item)}
                for item in spec.acceptance_conditions
            )
        if not conditions:
            raise BlitzPlanError(
                f"agent {spec.id!r} has no acceptance conditions; cannot dispatch"
            )
        owner = spec.owner_agent_id or f"blitz:{self.phase}:{spec.id}"
        try:
            if spec.required_outcomes:
                work_contract.validate_required_outcomes(
                    list(spec.required_outcomes),
                    engagement_id=self.engagement_id,
                    objective_id=objective_id,
                )
            work_contract.validate_work_item(
                {
                    "work_item_id": str(spec.id),
                    "engagement_id": self.engagement_id,
                    "objective_id": objective_id,
                    "owner_agent_id": owner,
                    "role": spec.role,
                    "task_type": spec.work_kind or "specialist",
                    "required_capabilities": [],
                    "targets": [self.target],
                    "status": "running",
                    "contract_version": spec.contract_version,
                    "result_schema": spec.result_schema,
                    "acceptance_conditions": conditions,
                    "question": spec.instructions or spec.objective,
                }
            )
        except work_contract.ContractViolation as exc:
            raise BlitzPlanError(
                f"agent {spec.id!r} violates the work contract: "
                + "; ".join(exc.errors)
            ) from exc
        return replace(
            spec,
            objective_id=objective_id,
            acceptance_conditions=conditions,
            owner_agent_id=owner,
        )

    def _contract_ready_specs(
        self, specs: list[BlitzAgentSpec], result: BlitzPhaseResult
    ) -> list[BlitzAgentSpec]:
        ready: list[BlitzAgentSpec] = []
        for spec in specs:
            try:
                ready.append(self._resolve_spec_contract(spec))
            except BlitzPlanError as exc:
                message = f"agent {spec.id} was not dispatched: {exc}"
                result.errors.append(message)
                self._emit(
                    "agent_dispatch_refused",
                    agent_id=spec.id,
                    reason=str(exc)[:500],
                )
        return ready

    def _ensure_collaboration(self) -> None:
        if self._collaboration_runtime is not None:
            return
        from agent.collaboration import (
            CollaborationStore,
            CollaborativeRuntime,
            DelegationAuthority,
        )

        authority = self.collaboration_authority
        if authority is None:
            store = self.collaboration_store or CollaborationStore()
            authority = DelegationAuthority(store=store)
        if self.memory is None:
            from agent.swarm_memory import SwarmMemory

            self.memory = SwarmMemory(engagement_id=self.engagement_id)
        runtime = CollaborativeRuntime(
            authority=authority,
            memory=self.memory,
            executor_factory=self._child_executor_factory,
        )
        if self.memory is not None and hasattr(self.memory, "attach_store"):
            self.memory.attach_store(
                self.engagement_id, authority.store, authority
            )
        root = runtime.root_for_session(
            self.engagement_id,
            session_key=f"blitz:{self.phase}",
            role="Authority Coordinator",
            objective=f"Coordinate Blitz phase {self.phase}",
            execution_mode="blitz",
            target=self.target,
            tool_authorization="*",
        )
        self._collaboration_runtime = runtime
        self._collaboration_root = root

    def _ensure_agent_for_spec(self, spec: BlitzAgentSpec) -> Any:
        self._ensure_collaboration()
        root = self._collaboration_root
        if root is None:
            return None
        cached = self._collaboration_handles.get(spec.id)
        if cached is not None:
            return cached
        authority = root.authority
        from agent.collaboration.authority import CollaborationError

        agent_id = f"{root.agent_id}:{spec.id}"
        existing = authority.get_agent(agent_id)
        if existing is None:
            try:
                existing = authority.delegate(
                    root.agent_id,
                    objective=spec.objective,
                    role=spec.role,
                    task_type="blitz_specialist",
                    reason=spec.instructions or "planned by the Blitz phase supervisor",
                    deliverables=list(spec.deliverables),
                    tool_authorization=list(spec.tools) if spec.tools else None,
                    target=self.target,
                    dedupe_key=f"blitz:{self.phase}:{spec.id}",
                    reuse_dedupe=True,
                    agent_id=agent_id,
                    metadata={"blitz_spec_id": spec.id, "wave": getattr(self, "_current_wave", 0)},
                )
            except CollaborationError as exc:
                self._emit(
                    "collaboration_delegation_refused",
                    agent_id=spec.id,
                    reason=str(exc)[:300],
                )
                return None
        handle = self._collaboration_runtime.handle(existing)
        self._collaboration_handles[spec.id] = handle
        return handle

    def _child_executor_factory(self, child_record: dict[str, Any], child_handle: Any):
        def _run_child(record: dict[str, Any], handle: Any) -> dict[str, Any]:
            from .agent_runner import BlitzSubAgent
            from .models import BlitzAgentSpec

            tools = tuple(
                tool
                for tool in (record.get("tool_authorization") or ())
                if tool != "*"
            )
            spec = BlitzAgentSpec(
                id=str(record.get("id") or handle.agent_id),
                role=str(record.get("role") or "Specialist"),
                objective=str(record.get("objective") or ""),
                instructions=str(record.get("reason") or "child investigation"),
                deliverables=tuple(record.get("deliverables") or ()),
                tools=tools,
            )
            agent = BlitzSubAgent(
                spec=spec,
                phase=self.phase,
                engagement_id=self.engagement_id,
                target=self.target,
                llm_service=self.llm_service,
                engine=self._engine,
                tool_catalogue=self._catalogue,
                limits=self.limits,
                prior_findings=self.prior_findings,
                memory=self.memory,
                should_cancel=self._cancelled,
                usage=self.usage,
                tokens_exhausted=self._tokens_exhausted,
                telemetry=self._telemetry,
                governor=self._governor,
                clock=self.clock,
                wave=child_handle.record.get("metadata", {}).get("wave", 0),
                rate_limiter=self.rate_limiter,
                hypotheses=self.hypotheses,
                access_control=self.access_control,
                collaboration=child_handle,
                spec_recall=str(self._spec_recall_state.get("packet") or ""),
                incremental_intelligence=str(
                    self._incremental_recall_state.get("packet") or ""
                ),
            )
            report = agent.run()
            return {
                "status": report.status,
                "summary": report.summary or f"{spec.id}: {report.status}",
                "findings": list(report.findings or []),
                "evidence_refs": [
                    e.execution_id
                    for e in getattr(agent, "_executions", [])
                    if getattr(e, "execution_id", "")
                ],
            }

        return _run_child

    def _run_agent(
        self,
        spec: BlitzAgentSpec,
        engine: Any,
        catalogue: dict[str, dict[str, Any]],
        wave: int = 0,
    ) -> BlitzAgentReport:
        spec = self._resolve_spec_contract(spec)
        # The monitor must only judge agents that actually started. A queued
        # agent in a bounded pool is not stagnating while earlier agents run;
        # reset its progress clock before exposing it to the monitor.
        self._governor.register_agent(
            spec.id, objective=spec.objective, now=self._clock()
        )
        self._defer_for_backpressure(spec)
        with self._started_lock:
            self._started_agents.add(spec.id)
        eligibility = self._eligibility_for(spec)
        self._current_wave = wave
        collaboration_handle = self._ensure_agent_for_spec(spec)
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
            telemetry=self._telemetry,
            governor=self._governor,
            eligible_tools=(
                frozenset(eligibility.eligible_tools)
                if eligibility is not None
                else None
            ),
            clock=self.clock,
            wave=wave,
            rate_limiter=self.rate_limiter,
            hypotheses=self.hypotheses,
            access_control=self.access_control,
            collaboration=collaboration_handle,
            spec_recall=str(self._spec_recall_state.get("packet") or ""),
            incremental_intelligence=str(
                self._incremental_recall_state.get("packet") or ""
            ),
        )
        report = agent.run()
        if collaboration_handle is not None:
            try:
                if getattr(report, "status", "") in ("cancelled",):
                    collaboration_handle.cancel("blitz agent cancelled")
                elif getattr(report, "status", "") == "failed" and not getattr(report, "findings", None):
                    collaboration_handle.fail(
                        "; ".join(getattr(report, "errors", []) or ["failed"])[:500]
                    )
                else:
                    collaboration_handle.complete(
                        getattr(report, "summary", "") or "completed",
                        findings=list(getattr(report, "findings", []) or []),
                        result={
                            "status": getattr(report, "status", "completed"),
                            "summary": getattr(report, "summary", ""),
                        },
                    )
            except Exception:  # noqa: BLE001 - lifecycle bookkeeping must not break Blitz
                pass
        return report

    def _monitor_active(self, specs: list[BlitzAgentSpec], wave: int) -> list[str]:
        """Emit review/intervention signals; return agents intervened now."""
        with self._started_lock:
            started = set(self._started_agents)
        intervened: list[str] = []
        for spec in specs:
            if spec.id not in started:
                continue
            now = self._clock()
            state = self._governor.evaluate(spec.id, now=now)
            if state not in (ProgressState.STAGNATING, ProgressState.STALLED):
                continue
            if self._governor.consume_review(spec.id):
                self._emit(
                    "stagnation_review",
                    agent_id=spec.id,
                    wave=wave,
                    state=str(state),
                    reason="no meaningful progress within the review threshold",
                    signals=self._governor.signals(spec.id)[-3:],
                    last_signal=self._governor.last_signal(spec.id),
                )
            if self._governor.consume_intervention(spec.id):
                self._emit(
                    "stagnation_intervention",
                    agent_id=spec.id,
                    wave=wave,
                    state=str(state),
                    reason="stagnation intervention threshold crossed",
                    signals=self._governor.signals(spec.id)[-3:],
                    last_signal=self._governor.last_signal(spec.id),
                )
                self._governor.request_stop(spec.id, "stagnation")
                intervened.append(spec.id)
        return intervened

    def _terminate_task_processes(self, spec_ids: list[str]) -> None:
        """Terminate task-scoped tool processes that outlived the stop grace."""
        if not self.engagement_id or not spec_ids:
            return
        try:
            from tools.process_ownership import get_process_registry

            registry = get_process_registry()
            for spec_id in spec_ids:
                try:
                    registry.terminate_task(
                        self.engagement_id, f"blitz:{self.phase}", spec_id
                    )
                except Exception:  # noqa: BLE001 - best effort
                    pass
        except Exception:  # noqa: BLE001
            pass

    def _task_processes_active(self, spec_id: str) -> list[int]:
        """Return live pids still owned by one agent task."""
        if not self.engagement_id or not spec_id:
            return []
        try:
            from tools.process_ownership import get_process_registry

            return list(
                get_process_registry().active_for_task(
                    self.engagement_id, f"blitz:{self.phase}", spec_id
                )
            )
        except Exception:  # noqa: BLE001 - registry may be unavailable
            return []

    def _run_level(
        self,
        agents: list[BlitzAgentSpec],
        engine: Any,
        catalogue: dict[str, dict[str, Any]],
        deadline: float,
        *,
        wave: int = 0,
        stop_grace_seconds: float = 1.0,
    ) -> list[BlitzAgentReport]:
        if not agents:
            return []
        concurrency_cap = int(self.limits.max_concurrent_agents)
        limiter = self.rate_limiter
        if limiter is not None and hasattr(limiter, "concurrency_limit"):
            try:
                from runtime.rate_limiter import extract_host

                host = extract_host(self.target)
                if host:
                    concurrency_cap = min(
                        concurrency_cap, int(limiter.concurrency_limit(host))
                    )
            except Exception:  # noqa: BLE001 - fall back to the configured cap
                pass
        workers = max(1, min(concurrency_cap, len(agents)))
        reports: list[BlitzAgentReport] = []
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        futures = {
            pool.submit(self._run_agent, spec, engine, catalogue, wave): spec
            for spec in agents
        }
        done: set[concurrent.futures.Future] = set()
        pending = set(futures)
        stop_reason = ""
        stop_started_real = 0.0
        stagnation_stop_started: dict[str, float] = {}
        stagnation_terminated: set[str] = set()
        try:
            while pending:
                now_real = time.monotonic()
                if not stop_reason:
                    if self._cancelled():
                        stop_reason = (
                            "timeout"
                            if self._deadline and self._deadline_clock() > self._deadline
                            else "cancelled"
                        )
                    elif deadline and self._deadline_clock() > deadline:
                        stop_reason = "timeout"
                    if stop_reason:
                        stop_started_real = now_real
                        active_ids: list[str] = []
                        for future, spec in futures.items():
                            if future in done:
                                continue
                            active_ids.append(spec.id)
                            self._governor.request_stop(spec.id, stop_reason)
                        self._emit(
                            "phase_stop_requested",
                            wave=wave,
                            reason=stop_reason,
                            active_agents=active_ids,
                        )
                # Progress monitoring: review then intervene. The agent itself
                # also checks the same thresholds at every safe boundary, so
                # the result does not depend on poll timing.
                active_specs = [
                    spec for future, spec in futures.items() if future not in done
                ]
                intervened = self._monitor_active(active_specs, wave)
                monitor_now = time.monotonic()
                for agent_id in intervened:
                    stagnation_stop_started.setdefault(agent_id, monitor_now)
                for spec in active_specs:
                    if spec.id in stagnation_terminated:
                        continue
                    if self._governor.stop_reason(spec.id) != "stagnation":
                        continue
                    stop_started = stagnation_stop_started.setdefault(
                        spec.id, monitor_now
                    )
                    # Preserve the grace period before targeted termination.
                    if (monitor_now - stop_started) < stop_grace_seconds:
                        continue
                    self._terminate_task_processes([spec.id])
                    stagnation_terminated.add(spec.id)
                    self._emit(
                        "stagnation_process_terminated",
                        agent_id=spec.id,
                        wave=wave,
                        reason="stagnation grace period elapsed",
                        active_processes=self._task_processes_active(spec.id),
                    )
                if stop_reason and (now_real - stop_started_real) >= stop_grace_seconds:
                    break
                if stop_reason:
                    wait_for = 0.05
                else:
                    remaining = max(deadline - self._deadline_clock(), 0.0) if deadline else 0.2
                    wait_for = min(max(remaining, 0.01), 0.1)
                finished, pending = concurrent.futures.wait(
                    pending,
                    timeout=wait_for,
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
                                engagement_id=self.engagement_id,
                                objective_id=str(spec.objective_id or ""),
                                work_item_id=spec.id,
                                owner_agent_id=spec.owner_agent_id or "",
                                contract_valid=False,
                                contract_errors=[f"agent crashed: {exc}"],
                            )
                        )
        finally:
            unfinished = [spec for future, spec in futures.items() if future not in done]
            if stop_reason:
                self._state.cancel()
                # Terminate task-scoped process trees for agents that did not
                # reach a safe boundary within the grace window, so a cancelled
                # tool cannot silently keep executing.
                self._terminate_task_processes([spec.id for spec in unfinished])
            for future in futures:
                if future in done:
                    continue
                future.cancel()
            for spec in unfinished:
                reports.append(
                    BlitzAgentReport(
                        agent_id=spec.id,
                        role=spec.role,
                        phase=self.phase,
                        objective=spec.objective,
                        status=("cancelled" if stop_reason == "cancelled" else "timeout"),
                        errors=[
                            "agent stopped before finishing; its finished evidence "
                            "was preserved"
                        ],
                        target=self.target,
                        interrupted=True,
                    )
                )
            pool.shutdown(wait=False, cancel_futures=True)
        return reports

    # ── tool relevance & replanning ───────────────────────────────────────

    def _sync_access_control_state(self) -> None:
        """Generate missing boundary hypotheses and sync the existing graph."""
        if self.access_control is None:
            return
        try:
            eligible = sorted(
                getattr(self._eligibility, "eligible_tools", []) or []
            )
            for boundary in self.access_control.boundaries():
                if boundary.observations and not self.access_control.hypotheses_for(
                    boundary.boundary_id
                ):
                    self.access_control.generate_hypotheses(
                        boundary.boundary_id, tools=eligible
                    )
            self.access_control.sync_to_graph()
        except Exception as exc:  # noqa: BLE001 - integration is non-fatal
            self._emit("access_control_sync_failed", error=str(exc)[:300])

    def _reconsider_tools(self, reports: list[BlitzAgentReport], wave: int) -> None:
        self._sync_access_control_state()
        if self._selector is None or not reports:
            return
        facts = discoverable_facts(reports)
        if self.access_control is not None:
            for boundary in self.access_control.boundaries():
                marker = (
                    f"access_control boundary {boundary.service} "
                    f"{boundary.mechanism}"
                )
                bucket = facts.setdefault("access_control_boundary", [])
                if marker not in bucket:
                    bucket.append(marker[:200])
        if not facts:
            return
        added = self._selector.reconsider(facts)
        if not added:
            return
        previous = self._eligibility
        eligibility = self._selector.build(objective="updated after discoveries")
        self._eligibility = eligibility
        self._objective_eligibility.clear()
        self._emit(
            "tool_relevance_reconsidered",
            wave=wave,
            discoveries=facts,
            added_capabilities=added,
            previous_eligible=sorted(getattr(previous, "eligible_tools", []) or []),
            eligible_tools=list(eligibility.eligible_tools),
        )
        self._emit("tool_eligibility", **eligibility.as_dict())

    def _screen_objectives(
        self, specs: list[BlitzAgentSpec], result: BlitzPhaseResult
    ) -> list[BlitzAgentSpec]:
        """Refuse objectives that repeat an already-rejected hypothesis.

        Specialists share one hypothesis store, so a later agent cannot
        re-investigate a rejected claim merely by rewording its objective or
        changing its tool arguments. A rejection may only be reconsidered when
        new evidence or context is recorded, which the store decides.
        """
        if self.hypotheses is None:
            return specs
        accepted: list[BlitzAgentSpec] = []
        for spec in specs:
            try:
                skip, record = self.hypotheses.should_skip(spec.objective)
            except Exception:  # noqa: BLE001 - hypothesis state is advisory
                skip, record = False, None
            if skip:
                reason = (
                    "objective repeats a hypothesis already rejected in this "
                    "engagement without materially new evidence"
                )
                self._emit(
                    "hypothesis_duplicate_refused",
                    agent_id=spec.id,
                    objective=spec.objective[:300],
                    hypothesis_key=str((record or {}).get("key") or ""),
                    reason=reason,
                    prior_reason=str((record or {}).get("reason") or "")[:300],
                )
                result.errors.append(f"agent {spec.id} was not dispatched: {reason}")
                continue
            try:
                registered = self.hypotheses.register(
                    spec.objective, status="testing", agent_id=spec.id
                )
                if registered.get("reconsidered"):
                    self._emit(
                        "hypothesis_reconsidered",
                        agent_id=spec.id,
                        objective=spec.objective[:300],
                        hypothesis_key=str(registered.get("key") or ""),
                        reason="materially new evidence or context recorded",
                    )
            except Exception:  # noqa: BLE001
                pass
            accepted.append(spec)
        return accepted

    def _stalled_reports(
        self,
        reports: list[BlitzAgentReport],
        specs_by_id: dict[str, BlitzAgentSpec],
    ) -> list[BlitzAgentReport]:
        """Reports that need a justified alternative or blocker.

        Includes stopped/stalled agents, failed agents, timed-out or cancelled
        agents, explicitly rejected agents and blocked contract results.
        """
        stalled: list[BlitzAgentReport] = []
        failed_statuses = {
            "stalled",
            "failed",
            "timeout",
            "cancelled",
            "rejected",
            "error",
            "inconclusive",
        }
        for report in reports:
            if report.agent_id in self._stalled_handled:
                continue
            status = str(report.status or "").lower()
            contract_rejected = bool(
                report.contract_errors
                and status in {"failed", "rejected", "blocked", "error"}
            )
            if (
                status in failed_statuses
                or report.stalled
                or contract_rejected
                or self._governor.stop_reason(report.agent_id) == "stagnation"
            ):
                stalled.append(report)
        return stalled

    @staticmethod
    def _spec_approach(
        spec: BlitzAgentSpec,
        objective_id: str,
        *,
        target: str = "",
        agent_id: str = "",
    ) -> dict[str, Any]:
        tools = [str(tool).strip() for tool in (spec.tools or ()) if str(tool).strip()]
        approach = {
            "hypothesis": str(spec.objective or ""),
            "objective": str(objective_id or ""),
            "tool": ",".join(tools) if tools else "any",
            "tools": tools,
            "input_class": str(spec.role or "specialist"),
            "endpoint": str(target or ""),
            "auth_context": "engagement_context",
            "target": str(target or ""),
            "agent_id": str(agent_id or spec.id or ""),
        }
        approach["fingerprint"] = work_contract.approach_fingerprint(approach)
        return approach

    def _record_blitz_failure(
        self,
        *,
        report: BlitzAgentReport,
        previous_spec: BlitzAgentSpec,
        root: str,
        attempts: list[dict[str, Any]],
        wave: int,
        result: BlitzPhaseResult,
    ) -> dict[str, Any]:
        """Record one durable attempt and replan request for a Blitz failure."""
        objective_id = str(
            report.objective_id
            or previous_spec.objective_id
            or self.objective_id
            or f"{self.engagement_id}:blitz:{self.phase}:{root}"
        ).strip()
        if not objective_id or objective_id.lower() == "root":
            objective_id = f"{self.engagement_id}:blitz:{self.phase}:{root}"
        work_item_id = str(report.work_item_id or report.agent_id or previous_spec.id)
        approach = self._spec_approach(
            previous_spec,
            objective_id,
            target=self.target,
            agent_id=report.agent_id,
        )
        approach["work_item_id"] = work_item_id
        approach["fingerprint"] = work_contract.approach_fingerprint(approach)
        reason = "; ".join(
            [str(error) for error in (report.errors or ())[:3] if str(error)]
        ) or str(report.summary or report.status or "agent failed")
        failure = work_contract.classify_failure(
            report.status or "failed", reason=reason
        )
        if failure == "none":
            failure = "other"
        occurrence = (
            f"blitz:{self.engagement_id}:{self.phase}:{root}:"
            f"{work_item_id}:{wave}:{report.status}:{len(attempts)}"
        )
        recorded: dict[str, Any]
        if self.replan_db_path is not None:
            from supervision import replanning as replan_service

            recorded = replan_service.record_failure_and_replan(
                engagement_id=self.engagement_id,
                objective_id=objective_id,
                work_item_id=work_item_id,
                agent_id=str(report.agent_id or previous_spec.id),
                outcome=(
                    "timeout"
                    if str(report.status).lower() in {"timeout", "stalled"}
                    else "rejected"
                    if str(report.status).lower() == "rejected"
                    else "failed"
                ),
                failure_class=failure,
                reason=reason,
                observed_result=reason,
                hypothesis=str(approach.get("hypothesis") or ""),
                expected_signal=str(previous_spec.instructions or previous_spec.objective or "")[:2000],
                technique_fingerprint=approach,
                evidence_refs=[
                    str(
                        (previous_spec.id if not report.tool_executions else report.tool_executions[0].execution_id)
                        or f"blitz-report:{work_item_id}"
                    )
                ],
                source="blitz",
                occurrence_key=occurrence,
                attempt_limit=self.attempt_limit,
                db_path=self.replan_db_path,
            )
        else:
            import hashlib

            digest = hashlib.sha256(occurrence.encode("utf-8")).hexdigest()[:24]
            attempt_id = f"attempt-{digest}"
            request_id = f"replan-{digest}"
            attempt = {
                "attempt_id": attempt_id,
                "engagement_id": self.engagement_id,
                "objective_id": objective_id,
                "work_item_id": work_item_id,
                "agent_id": str(report.agent_id or previous_spec.id),
                "attempt_number": len(attempts) + 1,
                "outcome": "failed",
                "failure_class": failure,
                "technique_fingerprint": approach,
                "hypothesis": str(approach.get("hypothesis") or ""),
                "observed_result": reason,
                "replan_request_id": request_id,
            }
            request = {
                "request_id": request_id,
                "engagement_id": self.engagement_id,
                "objective_id": objective_id,
                "work_item_id": work_item_id,
                "attempt_id": attempt_id,
                "failure_class": failure,
                "source": "blitz",
                "failed_hypothesis": str(approach.get("hypothesis") or ""),
                "failed_fingerprint": str(approach.get("fingerprint") or ""),
                "reason": reason,
                "status": "open",
                "decision": "",
            }
            recorded = {
                "attempt": attempt,
                "request": request,
                "objective": None,
                "limit_reached": False,
                "created": True,
            }
        self._replan_requests.append(dict(recorded.get("request") or {}))
        if not any(
            str(item.get("attempt_id")) == str((recorded.get("attempt") or {}).get("attempt_id"))
            for item in attempts
        ):
            attempts.append(
                {
                    "agent_id": previous_spec.id,
                    "objective": previous_spec.objective,
                    "tools": list(previous_spec.tools),
                    "hypothesis": str(approach.get("hypothesis") or ""),
                    "fingerprint": objective_fingerprint(
                        previous_spec.objective, previous_spec.tools
                    ),
                    "contract_fingerprint": str(approach.get("fingerprint") or ""),
                    "outcome": report.status,
                    "attempt_id": str((recorded.get("attempt") or {}).get("attempt_id") or ""),
                    "replan_request_id": str((recorded.get("request") or {}).get("request_id") or ""),
                }
            )
        return {
            "recorded": recorded,
            "approach": approach,
            "request_id": str((recorded.get("request") or {}).get("request_id") or ""),
            "attempt_id": str((recorded.get("attempt") or {}).get("attempt_id") or ""),
            "objective_id": objective_id,
            "work_item_id": work_item_id,
        }

    def _resolve_blitz_blocker(
        self,
        request_id: str,
        *,
        previous_spec: BlitzAgentSpec,
        report: BlitzAgentReport,
        reason: str,
        objective_id: str,
        work_item_id: str,
    ) -> dict[str, Any] | None:
        """Persist a valid blocker when the planner has no viable alternative."""
        if not request_id or self.replan_db_path is None:
            return None
        from supervision import replanning as replan_service

        blocker = {
            "code": "approaches_exhausted",
            "summary": (
                f"No materially different alternative approach for {previous_spec.id} "
                f"({previous_spec.objective[:120]})"
            )[:1000],
            "observed_evidence": str(reason or "planner returned no alternative")[:2000],
            "evidence_refs": [f"blitz:{self.phase}:{work_item_id}"],
            "unblock_condition": (
                "Provide a new tool, hypothesis, input/payload class, "
                "endpoint/parameter or auth context for this objective"
            ),
            "attempted_actions": [
                {
                    "agent_id": previous_spec.id,
                    "objective": previous_spec.objective,
                    "tools": list(previous_spec.tools),
                }
            ],
        }
        try:
            resolved = replan_service.resolve_replan_request(
                request_id,
                blocker=blocker,
                resolution_note=str(reason or "no viable alternative")[:2000],
                db_path=self.replan_db_path,
            )
            for item in self._replan_requests:
                if str(item.get("request_id")) == request_id:
                    item.update(resolved.get("request") or {})
            return resolved
        except Exception as exc:  # noqa: BLE001 - invalid blocker stays visible
            self._emit(
                "replan_blocker_invalid",
                request_id=request_id,
                reason=str(exc)[:500],
            )
            return None

    def _validate_alternative(
        self,
        plan: BlitzPlan,
        previous_spec: BlitzAgentSpec,
        attempts: list[dict[str, Any]],
        existing_ids: set[str],
    ) -> tuple[list[BlitzAgentSpec], str]:
        """Return accepted specs and a difference note, or raise BlitzPlanError."""
        if not plan.delegate or not plan.agents:
            raise BlitzPlanError("planner proposed no alternative investigation")
        previous_objective = _normalize_objective(previous_spec.objective)
        previous_tools = tuple(sorted(str(t).strip().lower() for t in (previous_spec.tools or ())))
        seen_fingerprints = {str(item.get("fingerprint")) for item in attempts}
        seen_contract_fingerprints = {
            str(item.get("contract_fingerprint"))
            for item in attempts
            if str(item.get("contract_fingerprint") or "").strip()
        }
        prior_approaches: list[dict[str, Any]] = []
        for item in attempts:
            prior_item = dict(item)
            if not prior_item.get("contract_fingerprint"):
                legacy_approach = {
                    "hypothesis": str(
                        prior_item.get("hypothesis")
                        or prior_item.get("objective")
                        or ""
                    ),
                    "objective": str(prior_item.get("objective") or ""),
                    "tools": list(prior_item.get("tools") or ()),
                }
                prior_item["fingerprint"] = work_contract.approach_fingerprint(
                    legacy_approach
                )
            else:
                prior_item["fingerprint"] = str(prior_item["contract_fingerprint"])
            prior_approaches.append(prior_item)
        seen_agent_ids = set(existing_ids) | {spec.id for spec in plan.agents}
        if len(seen_agent_ids) != len(existing_ids) + len(plan.agents):
            raise BlitzPlanError("alternative plan reuses an existing agent id")
        accepted: list[BlitzAgentSpec] = []
        notes: list[str] = []
        for spec in plan.agents:
            fp = objective_fingerprint(spec.objective, spec.tools)
            normalized = _normalize_objective(spec.objective)
            tools = tuple(sorted(str(t).strip().lower() for t in (spec.tools or ())))
            if fp in seen_fingerprints:
                raise BlitzPlanError(
                    "alternative repeats a previous objective/strategy fingerprint "
                    f"({fp}); different wording or a new agent id is not a new strategy"
                )
            candidate_approach = {
                "hypothesis": spec.objective,
                "objective": str(self.objective_id or ""),
                "tool": ",".join(spec.tools) if spec.tools else "any",
                "tools": list(spec.tools),
                "input_class": spec.role,
                "endpoint": self.target,
                "auth_context": "engagement_context",
                "target": self.target,
                "agent_id": spec.id,
            }
            candidate_approach["fingerprint"] = work_contract.approach_fingerprint(
                candidate_approach
            )
            if candidate_approach["fingerprint"] in seen_contract_fingerprints:
                raise BlitzPlanError(
                    "alternative repeats a previous technique fingerprint "
                    f"({candidate_approach['fingerprint']}); different wording "
                    "or a new agent id is not a new strategy"
                )
            try:
                work_contract.validate_alternative_approach(
                    candidate_approach,
                    prior_approaches,
                )
            except work_contract.ContractViolation as exc:
                raise BlitzPlanError(
                    "; ".join(exc.errors)
                ) from exc
            if normalized == previous_objective and tools == previous_tools:
                raise BlitzPlanError(
                    "alternative repeats the stalled objective with the same tool "
                    "sequence"
                )
            if normalized == previous_objective and not spec.tools and not previous_tools:
                raise BlitzPlanError(
                    "alternative repeats the stalled objective without a different "
                    "tool selection"
                )
            if self.hypotheses is not None:
                try:
                    skip, _record = self.hypotheses.should_skip(spec.objective)
                except Exception:  # noqa: BLE001 - advisory state
                    skip = False
                if skip:
                    raise BlitzPlanError(
                        "alternative repeats a hypothesis already rejected in this "
                        "engagement without materially new evidence"
                    )
            differences: list[str] = []
            if normalized != previous_objective:
                differences.append("objective_changed")
            if tools != previous_tools:
                differences.append("tool_sequence_changed")
            if not differences:
                raise BlitzPlanError(
                    "alternative is not materially different from the stalled approach"
                )
            accepted.append(spec)
            notes.append(
                f"{spec.id}: {', '.join(differences)} vs {previous_spec.id}"
            )
        return accepted, "; ".join(notes)

    def _maybe_replan(
        self,
        result: BlitzPhaseResult,
        context: PhaseContext,
        wave_reports: list[BlitzAgentReport],
        wave: int,
        spawned: set[str],
        specs_by_id: dict[str, BlitzAgentSpec],
        pending_replans: dict[str, dict[str, Any]],
    ) -> BlitzPlan | None:
        stalled = self._stalled_reports(wave_reports, specs_by_id)
        if not stalled:
            return None
        accepted_specs: list[BlitzAgentSpec] = []
        reasons: list[str] = []
        existing_ids = set(spawned)
        for report in stalled:
            agent_id = report.agent_id
            self._stalled_handled.add(agent_id)
            previous_spec = specs_by_id.get(agent_id)
            if previous_spec is None:
                continue
            root = self._lineage.get(agent_id, agent_id)
            attempts = self._replan_attempts.setdefault(root, [])
            failure_record = self._record_blitz_failure(
                report=report,
                previous_spec=previous_spec,
                root=root,
                attempts=attempts,
                wave=wave,
                result=result,
            )
            recorded = failure_record["recorded"]
            request_id = failure_record["request_id"]
            if recorded.get("limit_reached"):
                message = (
                    f"replan for {agent_id} stopped: engagement attempt limit reached"
                )
                self._emit(
                    "replan_limit_reached",
                    agent_id=agent_id,
                    wave=wave,
                    reason=message,
                    request_id=request_id,
                )
                result.errors.append(message)
                self._objectives.mark_unresolved(agent_id, message)
                result.replans.append(
                    {
                        "previous_agent_id": agent_id,
                        "wave": wave,
                        "status": (
                            "blocked"
                            if str((recorded.get("request") or {}).get("decision"))
                            == "blocker"
                            else "limit_reached"
                        ),
                        "decision": str(
                            (recorded.get("request") or {}).get("decision") or "partial"
                        ),
                        "reason": message,
                        "attempts": len(attempts),
                        "attempt_id": failure_record["attempt_id"],
                        "replan_request_id": request_id,
                        "request": recorded.get("request"),
                        "limit_reached": True,
                    }
                )
                continue
            # A replacement must not start while the stalled agent's process
            # tree is still alive. Terminate it again, then refuse to replan
            # if any owned pid remains.
            active_processes = self._task_processes_active(agent_id)
            if active_processes:
                self._terminate_task_processes([agent_id])
                active_processes = self._task_processes_active(agent_id)
            if active_processes:
                message = (
                    f"replacement for {agent_id} blocked: previous task "
                    f"processes are still running ({active_processes})"
                )
                self._emit(
                    "replan_blocked",
                    agent_id=agent_id,
                    wave=wave,
                    reason=message,
                    active_processes=active_processes,
                )
                result.errors.append(message)
                self._objectives.mark_unresolved(agent_id, message)
                continue
            stall_payload = {
                "failed_attempt_id": failure_record["attempt_id"],
                "replan_request_id": request_id,
                "reason": self._governor.stop_reason(agent_id)
                or "; ".join(report.errors[:2])
                or "stagnation",
                "signals": self._governor.signals(agent_id)[-5:],
                "state": str(self._governor.evaluate(agent_id, now=self._clock())),
            }
            try:
                plan = self._timed_planner_call(
                    "replan_wave",
                    lambda: self.planner.replan_wave(
                        context,
                        wave=wave,
                        report=report,
                        previous_spec=previous_spec,
                        attempts=attempts,
                        existing_ids=existing_ids,
                        stall=stall_payload,
                    ),
                )
            except BlitzPlanError as exc:
                self._emit(
                    "replan_rejected",
                    agent_id=agent_id,
                    wave=wave,
                    reason=str(exc),
                    attempts=len(attempts),
                    replan_request_id=request_id,
                )
                result.errors.append(
                    f"replan for agent {agent_id} was not generated: {exc}"
                )
                self._objectives.mark_unresolved(agent_id, f"replan unavailable: {exc}")
                result.replans.append(
                    {
                        "previous_agent_id": agent_id,
                        "wave": wave,
                        "status": "rejected",
                        "reason": str(exc),
                        "attempts": len(attempts),
                        "attempt_id": failure_record["attempt_id"],
                        "replan_request_id": request_id,
                    }
                )
                continue
            try:
                specs, difference_note = self._validate_alternative(
                    plan, previous_spec, attempts, existing_ids
                )
            except BlitzPlanError as exc:
                self._emit(
                    "replan_rejected",
                    agent_id=agent_id,
                    wave=wave,
                    reason=str(exc),
                    attempts=len(attempts),
                    replan_request_id=request_id,
                    proposed_agents=[
                        {"id": spec.id, "objective": spec.objective[:200], "tools": list(spec.tools)}
                        for spec in plan.agents[:6]
                    ],
                )
                result.errors.append(
                    f"replan for agent {agent_id} was refused as not materially "
                    f"different: {exc}"
                )
                self._objectives.mark_unresolved(
                    agent_id, f"replan refused: {exc}"
                )
                blocker_resolution = None
                if not plan.delegate or not plan.agents:
                    blocker_resolution = self._resolve_blitz_blocker(
                        request_id,
                        previous_spec=previous_spec,
                        report=report,
                        reason=str(exc),
                        objective_id=failure_record["objective_id"],
                        work_item_id=failure_record["work_item_id"],
                    )
                result.replans.append(
                    {
                        "previous_agent_id": agent_id,
                        "wave": wave,
                        "status": "rejected",
                        "reason": str(exc),
                        "attempts": len(attempts),
                        "attempt_id": failure_record["attempt_id"],
                        "replan_request_id": request_id,
                        "blocker_id": str(
                            ((blocker_resolution or {}).get("blocker") or {}).get(
                                "blocker_id"
                            )
                            or ""
                        ),
                    }
                )
                continue
            # Accept the alternative. Record its fingerprint immediately so a
            # later attempt in the same phase cannot repeat it.
            failed_attempt_id = str(failure_record["attempt_id"] or "")
            for spec in specs:
                if failed_attempt_id and failed_attempt_id not in (
                    f"{spec.objective} {spec.instructions}"
                ):
                    spec = replace(
                        spec,
                        instructions=(
                            f"{spec.instructions.rstrip()} Replaces failed attempt "
                            f"{failed_attempt_id}; request {request_id}."
                        )[:4000],
                    )
                existing_ids.add(spec.id)
                fp = objective_fingerprint(spec.objective, spec.tools)
                if not any(item.get("fingerprint") == fp for item in attempts):
                    attempts.append(
                        {
                            "agent_id": spec.id,
                            "objective": spec.objective,
                            "tools": list(spec.tools),
                            "fingerprint": fp,
                            "outcome": "planned",
                        }
                    )
                self._lineage[spec.id] = root
                self._replanned_from[spec.id] = agent_id
                accepted_specs.append(spec)
            resolved_request: dict[str, Any] = {}
            alternate_spec = specs[0]
            alternate_approach = self._spec_approach(
                alternate_spec,
                failure_record["objective_id"],
                target=self.target,
                agent_id=alternate_spec.id,
            )
            alternate_approach["work_item_id"] = alternate_spec.id
            alternate_approach["fingerprint"] = work_contract.approach_fingerprint(
                alternate_approach
            )
            if request_id and self.replan_db_path is not None:
                from supervision import replanning as replan_service

                try:
                    resolved_request = replan_service.resolve_replan_request(
                        request_id,
                        alternative_work_item_id=str(alternate_spec.id),
                        alternative_approach=alternate_approach,
                        resolution_note=(
                            f"blitz accepted {alternate_spec.id}: {difference_note}"
                        )[:2000],
                        db_path=self.replan_db_path,
                    )
                except Exception as exc:  # noqa: BLE001 - request stays open
                    self._emit(
                        "replan_resolution_failed",
                        agent_id=agent_id,
                        request_id=request_id,
                        reason=str(exc)[:500],
                    )
                for item in self._replan_requests:
                    if str(item.get("request_id")) == request_id:
                        item.update(resolved_request.get("request") or {})
            entry = {
                "previous_agent_id": agent_id,
                "wave": wave,
                "status": "accepted",
                "reason": stall_payload["reason"],
                "attempt_id": failure_record["attempt_id"],
                "replan_request_id": request_id,
                "request_status": (
                    str((resolved_request.get("request") or {}).get("status") or "")
                    or ("open" if self.replan_db_path is not None else "resolved")
                ),
                "stalled_state": stall_payload["state"],
                "failed_objective": previous_spec.objective[:300],
                "failed_tools": list(previous_spec.tools),
                "why_different": (plan.reasoning or "")[:500],
                "differences": difference_note,
                "previous_fingerprint": objective_fingerprint(
                    previous_spec.objective, previous_spec.tools
                ),
                "replacement_agent_ids": [spec.id for spec in specs],
                "alternative_objectives": [spec.objective[:300] for spec in specs],
                "alternative_tools": [list(spec.tools) for spec in specs],
                "new_fingerprints": [
                    objective_fingerprint(spec.objective, spec.tools) for spec in specs
                ],
                "recovered": False,
            }
            result.replans.append(entry)
            for internal in self._replan_requests:
                if str(internal.get("request_id")) == request_id and "resolved" not in internal:
                    internal["status"] = entry["request_status"]
                    internal["decision"] = "alternative"
                    internal["next_work_item_id"] = str(alternate_spec.id)
                    internal["alternative_fingerprint"] = alternate_approach["fingerprint"]
            pending_replans[agent_id] = entry
            reasons.append(plan.reasoning or difference_note)
        if not accepted_specs:
            return None
        return BlitzPlan(
            phase=self.phase,
            delegate=True,
            reasoning=(" | ".join(reasons) or "alternative strategy")[:800],
            agents=tuple(accepted_specs),
            wave=wave,
        )

    def _finalize_pending_replans(
        self,
        result: BlitzPhaseResult,
        pending_replans: dict[str, dict[str, Any]],
        *,
        reason: str,
    ) -> None:
        for previous_id, entry in list(pending_replans.items()):
            entry["status"] = "rejected"
            entry["reason"] = reason
            self._emit(
                "replan_rejected",
                agent_id=previous_id,
                wave=entry.get("wave"),
                reason=reason,
            )
            self._objectives.mark_unresolved(previous_id, reason)
        pending_replans.clear()

    # ── finalisation ──────────────────────────────────────────────────────

    def _emit_objective_events(self, result: BlitzPhaseResult) -> None:
        for record in self._objectives.all():
            base = {
                "agent_id": record.objective_id,
                "wave": record.wave,
                "objective": record.objective[:300],
                "state": record.status,
                "role": record.role,
                "set_status": record.status,
            }
            if record.status == "completed":
                self._emit(
                    "objective_completed",
                    evidence_refs=record.evidence_refs[:20],
                    findings=len(record.findings),
                    reason=record.completion_reason,
                    **base,
                )
            elif record.status == "blocked":
                self._emit(
                    "objective_blocked",
                    reason=record.completion_reason or "blocked",
                    **base,
                )
            elif record.status == "untested":
                self._emit(
                    "objective_untested",
                    reason=record.completion_reason or "no execution recorded",
                    **base,
                )
            else:
                self._emit(
                    "objective_unresolved",
                    reason=record.completion_reason or "unresolved",
                    unresolved=record.unresolved[:10],
                    blocked_paths=record.blocked_paths[:10],
                    **base,
                )

    @staticmethod
    def _run_awaitable(awaitable: Any) -> Any:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(awaitable)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, awaitable).result()

    @staticmethod
    def _finding_verification_key(finding: dict[str, Any]) -> str:
        return "|".join(
            [
                str(finding.get("source_agent") or ""),
                str(finding.get("title") or finding.get("type") or ""),
                str(finding.get("endpoint") or finding.get("url") or finding.get("target") or ""),
                ",".join(sorted(str(ref) for ref in (finding.get("evidence_refs") or ()))),
            ]
        )

    def _verify_findings(
        self,
        result: BlitzPhaseResult,
        findings: list[dict[str, Any]] | None = None,
    ) -> None:
        """Attach independently verified proof before SPEC submission.

        Model-supplied proof fields are stripped at finding acceptance. Only
        the trusted verifier result can flow proof back into a finding, and
        only a persisted reproduced result with contract provenance is used.
        Verification runs per wave as well as at finalisation so a rejected
        hypothesis is in shared state before a later wave is planned.
        """
        verifier = self.finding_verifier
        targets = result.findings if findings is None else findings
        if verifier is None or not targets:
            return
        limit = max(int(self.max_findings_to_verify), 0)
        if limit <= 0:
            return
        changed = False
        for finding in targets[:limit]:
            if not isinstance(finding, dict):
                continue
            finding_key = self._finding_verification_key(finding)
            if finding_key in self._verified_finding_keys:
                continue
            if (
                str(finding.get("proof_status") or "").strip().lower() == "reproduced"
                and str(finding.get("verification_result_id") or "").strip()
                and str(finding.get("verification_contract_id") or "").strip()
            ):
                continue
            try:
                outcome = verifier(dict(finding), self.engagement_id)
                if inspect.isawaitable(outcome):
                    outcome = self._run_awaitable(outcome)
            except Exception as exc:  # noqa: BLE001 - verification never breaks run
                self._emit(
                    "verification_failed",
                    agent_id=str(finding.get("source_agent") or ""),
                    title=str(finding.get("title") or "")[:120],
                    reason=f"verifier failed: {exc}"[:300],
                )
                continue
            # Only mark the finding as attempted after the verifier actually
            # returned, so a verifier failure can be retried at finalisation.
            self._verified_finding_keys.add(finding_key)
            verification: Any = None
            if isinstance(outcome, dict):
                nested = outcome.get("verification")
                verification = nested if isinstance(nested, dict) else outcome
            if not apply_verification_result(finding, verification or {}):
                if isinstance(verification, dict) and verification:
                    try:
                        rejection = self.hypotheses.record_verification_rejection(
                            finding,
                            verification,
                            agent_id=str(finding.get("source_agent") or ""),
                        )
                        self._emit(
                            "hypothesis_rejected",
                            agent_id=str(finding.get("source_agent") or ""),
                            hypothesis_key=str(rejection.get("key") or ""),
                            claim=str(finding.get("title") or "")[:200],
                            reason=str(rejection.get("record", {}).get("reason") or "")[:300],
                            result="rejected",
                        )
                    except Exception:  # noqa: BLE001 - hypothesis state is advisory
                        pass
                continue
            changed = True
            original_refs = [
                str(ref)
                for ref in finding.get("evidence_refs") or ()
                if str(ref).strip()
            ]
            attributable_execution_refs = [
                ref
                for ref in original_refs
                if not ref.startswith("unattributed-")
            ]
            # Verifier references can be artifact paths. Keep them in
            # evidence_refs, but attribute execution_id to the original AEE
            # execution reference recorded on the finding.
            artifact_refs = [
                str(ref)
                for ref in finding.get("proof_evidence_refs") or ()
                if str(ref).strip()
            ]
            evidence_refs = artifact_refs or original_refs
            self._emit(
                "verification_recorded",
                agent_id=str(finding.get("source_agent") or ""),
                execution_id=(
                    attributable_execution_refs[0]
                    if attributable_execution_refs
                    else ""
                ),
                evidence_refs=evidence_refs,
                result="reproduced",
                proof_status="reproduced",
                verification_result_id=str(
                    finding.get("verification_result_id") or ""
                ),
                verification_contract_id=str(
                    finding.get("verification_contract_id") or ""
                ),
                verifier_id=str(finding.get("verifier_id") or ""),
                title=str(finding.get("title") or "")[:120],
            )
        if changed and isinstance(result.synthesis, dict):
            confirmed = sum(
                1
                for finding in result.findings
                if str(finding.get("proof_status") or "").lower() == "reproduced"
                or str(finding.get("verification_status") or "").lower()
                == "confirmed"
            )
            result.synthesis["confirmed"] = confirmed
            result.synthesis["suspected"] = max(len(result.findings) - confirmed, 0)

    def _finish(
        self,
        result: BlitzPhaseResult,
        started: float,
        *,
        terminal: str = "completed",
        reason: str = "",
    ) -> BlitzPhaseResult:
        result.duration_ms = int((time.time() - started) * 1000)
        self._verify_findings(result)
        try:
            if self._collaboration_root is not None:
                if result.cancelled:
                    self._collaboration_root.cancel(reason or "cancelled")
                elif terminal == "failed":
                    self._collaboration_root.fail(reason or "phase failed")
                else:
                    self._collaboration_root.complete(
                        reason or terminal,
                        findings=list(result.findings or []),
                        result={
                            "phase": self.phase,
                            "terminal": terminal,
                            "waves": len(result.waves),
                            "agents": [r.agent_id for r in result.reports],
                        },
                    )
        except Exception:  # noqa: BLE001 - observability bookkeeping is best-effort
            pass
        self._emit_objective_events(result)
        result.objectives = self._objectives.as_list()
        result.limits_reached = list(self._limits_reached)
        stalled_agents = sorted(
            {
                report.agent_id
                for report in result.reports
                if report.stalled or report.status == "stalled"
            }
            | self._stalled_handled
        )
        interrupted = bool(
            result.cancelled
            or stalled_agents
            or any(report.interrupted for report in result.reports)
        )
        result.interrupted = interrupted
        result.interruption_reason = (
            "cancelled"
            if result.cancelled
            else ("stagnation_intervention" if stalled_agents else "")
        )
        spec_learning = {"reviewed": 0, "submitted": 0, "skipped": []}
        if self.spec_learning_enabled and any(
            isinstance(finding, dict)
            and (
                str(finding.get("proof_status") or "").lower() == "reproduced"
                or str(
                    (finding.get("evidence") or {}).get("proof_status")
                    if isinstance(finding.get("evidence"), dict)
                    else ""
                ).lower()
                == "reproduced"
            )
            for finding in result.findings
        ):
            spec_learning = submit_verified_experiences(
                self.engagement_id,
                result.findings,
                service=self.spec_service,
            )
        self._record_incremental_usage(result)
        hypothesis_snapshot: dict[str, Any] = {}
        if self.hypotheses is not None and hasattr(self.hypotheses, "snapshot"):
            try:
                hypothesis_snapshot = self.hypotheses.snapshot()
            except Exception:  # noqa: BLE001 - advisory state
                hypothesis_snapshot = {}
        self._sync_access_control_state()
        if self.access_control is not None:
            try:
                snapshot = self.access_control.snapshot()
                sections = self.access_control.report_sections()
                snapshot["report_sections"] = sections
                if self.spec_service is not None:
                    submissions = []
                    for test in snapshot.get("tests") or []:
                        if not isinstance(test, dict) or test.get("blocked"):
                            continue
                        if not str(test.get("tool_used") or test.get("tool") or ""):
                            continue
                        submissions.append(
                            self.access_control.submit_experience(
                                str(test.get("test_id") or ""),
                                engagement_id=self.engagement_id,
                                tenant_id=self.tenant_id,
                                service=self.spec_service,
                            )
                        )
                    if submissions:
                        snapshot["spec_submissions"] = submissions
                result.access_control = snapshot
                result.synthesis["access_control"] = {
                    "boundary_count": len(sections),
                    "report_sections": sections,
                }
            except Exception as exc:  # noqa: BLE001 - reporting stays non-fatal
                result.errors.append(
                    f"access-control investigation snapshot unavailable: {exc}"
                )
        result.governor = {
            "states": self._governor.snapshot(now=self._clock()),
            "limits": self.limits.as_dict(),
            "hypotheses": hypothesis_snapshot,
            "stalled_agents": stalled_agents,
            "replans": [dict(item) for item in result.replans],
            "replan_requests": [dict(item) for item in self._replan_requests],
            "spec_learning": spec_learning,
            "spec_recall": self._spec_recall_summary(),
            "incremental_intelligence": self._incremental_recall_summary(),
            "access_control": {
                "boundaries": len(self.access_control.boundaries())
                if self.access_control is not None
                else 0,
                "hypotheses": len(result.access_control.get("hypotheses") or []),
                "tests": len(result.access_control.get("tests") or []),
                "blocked_attempts": len(
                    result.access_control.get("blocked_attempts") or []
                ),
            },
            "eligibility": (
                self._eligibility.as_dict() if self._eligibility is not None else {}
            ),
        }
        usage_dict = result.usage or {}
        if terminal == "completed":
            self._emit(
                "blitz_completed",
                agents=len(result.reports),
                waves=len(result.waves),
                findings=len(result.findings),
                duration_ms=result.duration_ms,
                limits_reached=list(self._limits_reached),
                usage=usage_dict,
                interrupted=interrupted,
            )
        elif terminal == "interrupted":
            self._emit(
                "blitz_interrupted",
                reason=(reason or result.interruption_reason or "cancelled")[:500],
                agents=len(result.reports),
                waves=len(result.waves),
                findings=len(result.findings),
                duration_ms=result.duration_ms,
                limits_reached=list(self._limits_reached),
                usage=usage_dict,
            )
        else:
            self._emit(
                "blitz_failed",
                reason=(reason or result.degraded_reason or "failed")[:500],
                agents=len(result.reports),
                waves=len(result.waves),
                findings=len(result.findings),
                duration_ms=result.duration_ms,
            )
        timeline = self._telemetry.timeline()
        tokens_used = None
        if usage_dict:
            try:
                tokens_used = int(usage_dict.get("tokens_used"))
            except (TypeError, ValueError):
                tokens_used = None
        try:
            metrics = compute_investigation_metrics(
                timeline.get("events") or [],
                duration_seconds=(timeline.get("analysis") or {}).get("duration_seconds"),
                tokens_used=tokens_used if tokens_used and tokens_used > 0 else None,
                cost_usd=None,
            )
        except Exception as exc:  # noqa: BLE001 - metrics are best effort
            metrics = {"error": str(exc)}
        result.governor["metrics"] = metrics
        result.telemetry = {
            **self._telemetry.as_dict(),
            "event_count": timeline.get("event_count", 0),
            "source": timeline.get("source", ""),
            "analysis": timeline.get("analysis", {}),
        }
        if self.artifact_dir is not None:
            try:
                result.artifacts = self._telemetry.write_artifacts(
                    self.artifact_dir, timeline=timeline
                )
            except Exception as exc:  # noqa: BLE001 - artifact write is non-fatal
                result.errors.append(f"execution artefacts not written: {exc}")
        return result

    # ── public entry point ────────────────────────────────────────────────

    def run(self) -> BlitzPhaseResult:
        started = time.time()
        result = BlitzPhaseResult(
            phase=self.phase, engagement_id=self.engagement_id
        )
        self._emit(
            "blitz_started",
            target=self.target,
            limits=self.limits.as_dict(),
            phase_index=self.phase_index,
            phase_total=self.phase_total,
        )
        deadline = self._deadline_clock() + min(
            self.limits.phase_timeout_seconds,
            self.limits.execution_deadline_seconds,
        )
        self._deadline = deadline
        resumed = self._resumed_reports(self.load_resume_state())

        try:
            engine = self._build_engine()
        except BlitzPlanError as exc:
            result.degraded = True
            result.degraded_reason = str(exc)
            result.errors.append(str(exc))
            events.emit_degraded(self.engagement_id, self.phase, str(exc))
            return self._finish(result, started, terminal="failed", reason=str(exc))

        catalogue = {
            str(tool.get("name")): dict(tool)
            for tool in self.tool_catalogue
            if tool.get("name")
        }
        self._engine = engine
        self._catalogue = catalogue
        try:
            self._ensure_collaboration()
        except Exception as exc:  # noqa: BLE001 - collaboration runs alongside Blitz
            result.errors.append(f"collaboration runtime unavailable: {exc}")
        self._selector = ToolSelector(
            catalogue, self.capabilities, phase=self.phase
        )
        self._eligibility = self._selector.build(objective="phase")
        self._emit(
            "tool_eligibility",
            **{
                **self._eligibility.as_dict(),
                "initial": True,
            },
        )
        context = self._context()

        # ── wave 0: the delegation decision ──
        try:
            plan = self._timed_planner_call("plan_wave", lambda: self.planner.plan_wave(context))
        except BlitzPlanError as exc:
            result.degraded = True
            result.degraded_reason = f"delegation planning failed: {exc}"
            result.errors.append(result.degraded_reason)
            events.emit_degraded(self.engagement_id, self.phase, result.degraded_reason)
            return self._finish(result, started, terminal="failed", reason=result.degraded_reason)

        result.activated = True
        result.decision = plan
        self._emit(
            "delegation_decision",
            wave=0,
            delegate=plan.delegate,
            agents=len(plan.agents),
            roles=[agent.role for agent in plan.agents],
            reasoning=(plan.reasoning or "")[:500],
        )

        wave = 0
        spawned: set[str] = set()
        specs_by_id: dict[str, BlitzAgentSpec] = {}
        agent_wave: dict[str, int] = {}
        pending_replans: dict[str, dict[str, Any]] = {}
        # Bounded wave loop: bounded by max_waves_per_phase, max_agents_per_phase,
        # the wall-clock deadlines, cancellation and the shared token allowance.
        while plan.delegate and plan.agents:
            if self._cancelled() or self._deadline_clock() > deadline:
                result.cancelled = True
                result.errors.append("phase cancelled before the next wave")
                self._emit("phase_interrupted", reason="cancelled before next wave")
                break
            if self._tokens_exhausted():
                result.errors.append(
                    "shared token allowance reached "
                    "(ARGUS_BLITZ_MAX_TOTAL_TOKENS) — no further investigation "
                    "was started"
                )
                if "max_total_tokens" not in self._limits_reached:
                    self._record_limit(
                        "max_total_tokens",
                        self.limits.max_total_tokens,
                        "shared token allowance reached",
                    )
                break
            if len(result.waves) >= max(int(self.limits.max_waves_per_phase), 1):
                message = (
                    f"maximum waves per phase ({self.limits.max_waves_per_phase}) "
                    "reached; remaining work was not dispatched"
                )
                self._record_limit(
                    "max_waves_per_phase",
                    self.limits.max_waves_per_phase,
                    message,
                )
                result.errors.append(message)
                break
            newly_spawned = [a for a in plan.agents if a.id not in spawned]
            if not newly_spawned:
                result.errors.append(
                    "wave requested only agents that already ran; stopping"
                )
                break
            # Enforce the explicit agent bounds; cap visibly and record the limit.
            max_wave = max(int(self.limits.max_agents_per_wave), 1)
            if len(newly_spawned) > max_wave:
                self._record_limit(
                    "max_agents_per_wave",
                    self.limits.max_agents_per_wave,
                    f"capped wave at {max_wave} agents",
                )
                result.errors.append(
                    f"delegation plan requested {len(newly_spawned)} agents; "
                    f"wave capped at the configured maximum of {max_wave}"
                )
                newly_spawned = newly_spawned[:max_wave]
            remaining_slots = max(int(self.limits.max_agents_per_phase), 1) - len(spawned)
            if remaining_slots <= 0:
                message = (
                    f"maximum agents per phase ({self.limits.max_agents_per_phase}) "
                    "reached; no further agents were dispatched"
                )
                self._record_limit(
                    "max_agents_per_phase",
                    self.limits.max_agents_per_phase,
                    message,
                )
                result.errors.append(message)
                break
            if len(newly_spawned) > remaining_slots:
                self._record_limit(
                    "max_agents_per_phase",
                    self.limits.max_agents_per_phase,
                    f"capped phase at {self.limits.max_agents_per_phase} agents",
                )
                result.errors.append(
                    f"wave requested {len(newly_spawned)} new agents; only "
                    f"{remaining_slots} remain within max_agents_per_phase "
                    f"({self.limits.max_agents_per_phase})"
                )
                newly_spawned = newly_spawned[:remaining_slots]
            if not newly_spawned:
                break
            newly_spawned = self._screen_objectives(newly_spawned, result)
            if not newly_spawned:
                result.errors.append(
                    "every agent in this wave targeted a hypothesis already "
                    "rejected in this engagement; nothing was dispatched"
                )
                break
            newly_spawned = self._contract_ready_specs(newly_spawned, result)
            if not newly_spawned:
                result.errors.append(
                    "every agent in this wave failed the work contract; nothing "
                    "was dispatched"
                )
                break

            result.waves.append(plan)
            wave_started_at = time.time()
            self._emit(
                "wave_started",
                wave=wave,
                agents=len(newly_spawned),
                agent_ids=[spec.id for spec in newly_spawned],
                reason=(plan.reasoning or "delegation requested")[:400],
            )
            spawned.update(a.id for a in newly_spawned)
            for spec in newly_spawned:
                agent_wave[spec.id] = wave
                specs_by_id[spec.id] = spec
                if spec.id in self._replanned_from:
                    self._objectives.register_replan(
                        self._replanned_from[spec.id], spec, wave=wave
                    )
                else:
                    self._objectives.register_spec(spec, wave=wave)
                self._governor.register_agent(
                    spec.id, objective=spec.objective, now=self._clock()
                )
                spec_eligibility = self._eligibility_for(spec)
                spec_eligible_set = set(
                    getattr(spec_eligibility, "eligible_tools", ()) or ()
                )
                assigned = spec.tools or tuple(catalogue)[:40]
                self._emit(
                    "objective_tool_eligibility",
                    agent_id=spec.id,
                    **spec_eligibility.as_dict(),
                )
                self._emit(
                    "agent_created",
                    agent_id=spec.id,
                    wave=wave,
                    role=spec.role,
                    objective=spec.objective[:300],
                    eligible_tools=[name for name in assigned if name in spec_eligible_set],
                    ineligible_tools=[name for name in assigned if name not in spec_eligible_set],
                    tools=[name for name in assigned if name in spec_eligible_set],
                )

            wave_reports: list[BlitzAgentReport] = [
                resumed[spec.id] for spec in newly_spawned if spec.id in resumed
            ]
            fresh = [spec for spec in newly_spawned if spec.id not in resumed]
            for level in _levels(tuple(fresh)):
                wave_reports.extend(
                    self._run_level(
                        level, engine, catalogue, deadline, wave=wave
                    )
                )
            result.reports.extend(wave_reports)

            # Finalize replans whose replacement agents just finished.
            completed_ids = {report.agent_id for report in wave_reports}
            for previous_id, entry in list(pending_replans.items()):
                replacement_ids = set(entry.get("replacement_agent_ids") or ())
                if not (replacement_ids & completed_ids):
                    continue
                recovered = any(
                    report.agent_id in replacement_ids
                    and report.status in ("completed", "partial")
                    and any(execution.success for execution in report.tool_executions)
                    for report in wave_reports
                )
                entry["recovered"] = recovered
                entry["replacement_status"] = {
                    report.agent_id: report.status
                    for report in wave_reports
                    if report.agent_id in replacement_ids
                }
                self._emit(
                    "replan_generated",
                    agent_id=previous_id,
                    wave=wave,
                    previous_agent_id=previous_id,
                    new_agent_ids=sorted(replacement_ids),
                    reason=entry.get("reason", "")[:300],
                    differences=entry.get("differences", "")[:500],
                    why_different=entry.get("why_different", "")[:500],
                    previous_fingerprint=entry.get("previous_fingerprint", ""),
                    new_fingerprints=entry.get("new_fingerprints", []),
                    recovered=recovered,
                )
                self._emit(
                    "agent_replanned",
                    agent_id=previous_id,
                    wave=wave,
                    new_agent_ids=sorted(replacement_ids),
                    recovered=recovered,
                )
                pending_replans.pop(previous_id, None)

            result.synthesis = synthesize(result.reports)
            # Later waves and reviews must see what earlier waves already
            # accepted, so an agent cannot be asked to re-investigate settled
            # evidence merely because the context was built before wave 0.
            accepted = [
                dict(item)
                for item in (result.synthesis.get("findings") or ())
                if isinstance(item, dict)
            ]
            if accepted:
                context.findings = tuple(accepted[:40])
            self._refresh_collaboration_context(context)
            # Verify this wave's findings now, so a rejection reaches the
            # shared hypothesis state before the next wave is planned.
            wave_findings = [
                finding
                for report in wave_reports
                for finding in report.findings
                if isinstance(finding, dict)
            ]
            if wave_findings:
                self._verify_findings(result, wave_findings)
                result.synthesis = synthesize(result.reports)
            # Verification may publish or update discoveries too; refresh again
            # before replanning and wave review consume the context.
            self._refresh_collaboration_context(context)
            self._emit(
                "synthesis",
                wave=wave,
                agents=int(result.synthesis.get("agents", 0)),
                findings_total=int(result.synthesis.get("findings_total", 0)),
                findings=int(result.synthesis.get("findings_total", 0)),
                confirmed=int(result.synthesis.get("confirmed", 0)),
                suspected=int(result.synthesis.get("suspected", 0)),
                conflicts=len(result.synthesis.get("conflicts") or ()),
                duplicates_removed=int(result.synthesis.get("duplicates_removed", 0)),
                gaps=len(result.synthesis.get("gaps") or ()),
            )
            self._emit(
                "wave_completed",
                wave=wave,
                agents=len(wave_reports),
                findings=sum(len(report.findings) for report in wave_reports),
                duration_ms=int((time.time() - wave_started_at) * 1000),
            )
            self._reconsider_tools(wave_reports, wave)
            for report in wave_reports:
                if report.agent_id in self._recorded_reports:
                    continue
                self._recorded_reports.add(report.agent_id)
                self._objectives.record_report(
                    report, wave=agent_wave.get(report.agent_id, wave)
                )
            self._save_checkpoint(result)

            wave += 1
            if self._tokens_exhausted():
                result.errors.append(
                    "shared token allowance reached "
                    "(ARGUS_BLITZ_MAX_TOTAL_TOKENS) — no further investigation "
                    "waves were started"
                )
                if "max_total_tokens" not in self._limits_reached:
                    self._record_limit(
                        "max_total_tokens",
                        self.limits.max_total_tokens,
                        "shared token allowance reached",
                    )
                break
            if self._cancelled() or self._deadline_clock() > deadline:
                result.cancelled = True
                self._emit("phase_interrupted", reason="cancelled after wave")
                break

            # Stagnation replanning: for each agent that was stopped at a safe
            # boundary, ask for a materially different bounded alternative.
            replan_plan = self._maybe_replan(
                result,
                context,
                wave_reports,
                wave,
                spawned,
                specs_by_id,
                pending_replans,
            )
            if replan_plan is not None:
                plan = replan_plan
                continue

            try:
                plan = self._timed_planner_call(
                    "review_wave",
                    lambda: self.planner.review_wave(
                        context,
                        wave=wave,
                        reports=wave_reports,
                        synthesis=result.synthesis,
                        existing_ids=spawned,
                        cancelled=self._cancelled(),
                    ),
                )
            except BlitzPlanError as exc:
                # A failed review is not a failed phase: the evidence collected
                # so far stands and the stop is recorded.
                result.errors.append(f"wave review ended: {exc}")
                events.emit_degraded(
                    self.engagement_id, self.phase, f"wave review ended: {exc}"
                )
                self._emit(
                    "phase_degraded", reason=f"wave review ended: {exc}"
                )
                break
            self._emit(
                "delegation_decision",
                wave=wave,
                delegate=plan.delegate,
                agents=len(plan.agents),
                roles=[agent.role for agent in plan.agents],
                reasoning=(plan.reasoning or "")[:500],
            )

        # A replan accepted just before the loop stopped (wave/agent/token limit)
        # must be closed honestly as unresolved, not left silently pending.
        self._finalize_pending_replans(
            result,
            pending_replans,
            reason="replacement investigation did not run within phase limits",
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
            if report.status in ("failed", "timeout", "cancelled", "stalled", "blocked"):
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
        # Persist the terminal state. A cancelled phase stays resumable
        # (completed=False); a phase that ran to the end is marked complete so a
        # later attempt does not replay its agent reports.
        self._save_checkpoint(result, completed=not result.cancelled)
        terminal = "interrupted" if result.cancelled else "completed"
        return self._finish(
            result,
            started,
            terminal=terminal,
            reason="cancelled" if result.cancelled else "",
        )
