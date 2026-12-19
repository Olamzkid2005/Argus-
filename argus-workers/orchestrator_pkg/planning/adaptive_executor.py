"""Execute and adapt an adaptive WorkflowPlan.

The planner used to produce an advisory plan that only reached the LLM prompt.
This executor turns the same ``WorkflowPlan`` / ``TestingPhase`` / ``ToolTask``
structures into actual, dependency-aware work:

* every task checks engagement authorization and scope immediately before it
  runs (the plan is scheduling guidance, never permission);
* tasks run through the injected runner (normally ``ToolRunner``), outcomes and
  evidence references are recorded, and failures do not silently disappear;
* findings can activate follow-up phases through the existing
  ``AdaptiveWorkflowPlanner.update_plan_from_results`` contract;
* resource limits and authorization changes stop execution explicitly.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)

logger = logging.getLogger(__name__)

_SUCCESS_STATUSES = frozenset(
    {"success", "success_empty", "completed", "ok", "done"}
)
_DENIED_STATUSES = frozenset(
    {"scope_error", "denied", "unauthorized", "forbidden", "policy_denied"}
)
_UNAVAILABLE_STATUSES = frozenset(
    {"skipped", "not_installed", "unavailable", "tool_unavailable"}
)


class ToolUnavailableError(RuntimeError):
    """The runner cannot provide a tool requested by the plan."""


@dataclass
class AdaptiveTaskOutcome:
    phase: str
    tool_name: str
    args: list[str]
    status: str
    findings_count: int = 0
    evidence_refs: list[str] = field(default_factory=list)
    error: str = ""
    duration_s: float = 0.0
    dependencies: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "tool_name": self.tool_name,
            "args": list(self.args),
            "status": self.status,
            "findings_count": self.findings_count,
            "evidence_refs": list(self.evidence_refs),
            "error": self.error,
            "duration_s": round(self.duration_s, 4),
            "dependencies": list(self.dependencies),
        }


@dataclass
class AdaptiveExecutionResult:
    status: str
    outcomes: list[AdaptiveTaskOutcome] = field(default_factory=list)
    phase_statuses: dict[str, str] = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    executed_tasks: int = 0
    replans: int = 0
    stop_reason: str = ""
    used_fallback_plan: bool = False
    plan: WorkflowPlan | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "outcomes": [o.to_dict() for o in self.outcomes],
            "phase_statuses": dict(self.phase_statuses),
            "findings": list(self.findings),
            "evidence_refs": list(self.evidence_refs),
            "executed_tasks": self.executed_tasks,
            "replans": self.replans,
            "stop_reason": self.stop_reason,
            "used_fallback_plan": self.used_fallback_plan,
        }


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _normalise_status(value: Any) -> str:
    if value is None:
        return ""
    raw = getattr(value, "value", value)
    return str(raw).strip().lower()


class AdaptivePlanExecutor:
    """Run a ``WorkflowPlan`` with policy, dependency and budget control."""

    def __init__(
        self,
        planner: AdaptiveWorkflowPlanner,
        runner: Any,
        *,
        engagement_id: str,
        target: str,
        policy_gate: Callable[[str, str, str], bool] | None = None,
        scope_check: Callable[[str], bool] | None = None,
        budget: dict[str, Any] | None = None,
        max_replans: int = 3,
        findings_parser: Callable[[Any, ToolTask, TestingPhase], list[dict]] | None = None,
        evidence_recorder: Callable[[ToolTask, Any], Any] | None = None,
        replan_hook: Callable[[WorkflowPlan, TestingPhase, AdaptiveExecutionResult], Any] | None = None,
        should_stop: Callable[[AdaptiveExecutionResult], bool] | None = None,
        clock: Callable[[], float] | None = None,
        metrics_feedback: Any | None = None,
        fencing_check: Callable[[], None] | None = None,
        intelligence_service: Any | None = None,
        intelligence_context: Any | None = None,
        intelligence_objective: str = "",
        stage_gate: Any | None = None,
    ) -> None:
        self.planner = planner
        self.runner = runner
        self.engagement_id = (engagement_id or "").strip()
        self.target = (target or "").strip()
        self.policy_gate = policy_gate
        self.scope_check = scope_check
        self.budget = dict(budget or {})
        self.max_replans = max(0, int(max_replans))
        self.findings_parser = findings_parser
        self.evidence_recorder = evidence_recorder
        self.replan_hook = replan_hook
        self.should_stop = should_stop
        self.metrics_feedback = metrics_feedback
        # Ownership fence for a resumed execution: called immediately before
        # each task is authorized/launched and again before its result is
        # recorded. It raises ``ResumeLeaseLost`` when another worker took the
        # execution generation.
        self.fencing_check = fencing_check
        # Historical intelligence is advisory planning data: it can change task
        # priority and is reported as usage, never authorization.
        self.intelligence_service = intelligence_service
        self.intelligence_context = intelligence_context
        self.intelligence_objective = str(intelligence_objective or "")
        # Optional M3 todo stage gate hook. It is called once at phase entry
        # (before any task runs) and once at phase exit; None keeps the legacy
        # behaviour exactly as before (ARGUS_TODO_ORCHESTRATION off).
        self.stage_gate = stage_gate
        self._clock = clock or time.monotonic

    def _check_fence(self) -> None:
        if self.fencing_check is not None:
            self.fencing_check()

    def _open_phase_gate(self, phase: TestingPhase) -> Any:
        hook = self.stage_gate
        if hook is None:
            return None
        begin = getattr(hook, "begin_phase", None)
        if callable(begin):
            return begin(phase)
        if callable(hook):
            return hook(phase)
        return None

    def _close_phase_gate(
        self, phase: TestingPhase, session: Any, phase_status: str
    ) -> None:
        hook = self.stage_gate
        if hook is None:
            return
        finish = getattr(hook, "finish_phase", None)
        if callable(finish):
            outcome = (
                "failed" if phase_status in ("failed", "partial", "skipped") else None
            )
            finish(phase, session=session, outcome=outcome)

    def _claim_phase_item(
        self, phase: TestingPhase, task: ToolTask
    ) -> dict[str, Any] | None:
        hook = self.stage_gate
        claim = getattr(hook, "claim_phase_item", None)
        if not callable(claim):
            return None
        result = claim(phase, task)
        if result is None:
            return None
        return dict(result) if isinstance(result, dict) else {"claim": result}

    def _heartbeat_phase_item(
        self, phase: TestingPhase, task: ToolTask, claim: dict[str, Any] | None
    ) -> None:
        if claim is None:
            return
        hook = self.stage_gate
        heartbeat = getattr(hook, "heartbeat_phase_item", None)
        if callable(heartbeat):
            heartbeat(phase, task, claim)

    def _complete_phase_item(
        self,
        phase: TestingPhase,
        task: ToolTask,
        claim: dict[str, Any] | None,
        *,
        outcome: str,
        evidence_refs: list[Any] | None = None,
        reason: str = "",
    ) -> str | None:
        """Write the task outcome back to its todo item; return error text on failure."""
        if claim is None:
            return None
        hook = self.stage_gate
        complete = getattr(hook, "complete_phase_item", None)
        if not callable(complete):
            return None
        normalized = str(outcome or "failed").strip().lower()
        if normalized not in ("done", "failed", "blocked"):
            normalized = "failed" if normalized != "blocked" else "blocked"
        refs = list(evidence_refs or ())
        try:
            complete(
                phase,
                task,
                claim,
                outcome=normalized,
                evidence_refs=refs,
                reason=reason,
            )
            return None
        except Exception as exc:  # noqa: BLE001 - fail closed on completion refusal
            error = f"todo completion failed: {exc}"
            if normalized == "done":
                # A done completion refused for missing evidence leaves the
                # item in progress in the store; record the failed outcome with
                # the gap reason so the phase blocks with a truthful status.
                try:
                    complete(
                        phase,
                        task,
                        claim,
                        outcome="failed",
                        evidence_refs=refs,
                        reason=f"evidence/acceptance incomplete: {exc}",
                    )
                except Exception:  # noqa: BLE001 - original refusal is the error
                    pass
            return error

    # ── Validation ──────────────────────────────────────────────────

    @staticmethod
    def validate_plan(plan: WorkflowPlan) -> None:
        """Reject malformed plans before any task can be executed."""
        if not isinstance(plan, WorkflowPlan):
            raise ValueError("adaptive plan must be a WorkflowPlan")
        names: list[str] = []
        for phase in plan.phases:
            if not isinstance(phase, TestingPhase) or not phase.name:
                raise ValueError("adaptive plan phase is missing a name")
            if phase.name in names:
                raise ValueError(f"duplicate phase name: {phase.name}")
            names.append(phase.name)
            for task in phase.tools:
                if not isinstance(task, ToolTask) or not task.tool_name:
                    raise ValueError(
                        f"phase {phase.name!r} contains a task without a tool name"
                    )
        known = set(names)
        for phase in plan.phases:
            for dep in phase.depends_on:
                if dep not in known:
                    raise ValueError(
                        f"phase {phase.name!r} depends on unknown phase {dep!r}"
                    )
        # Cycles would otherwise silently execute in registry order.
        visiting: set[str] = set()
        visited: set[str] = set()
        by_name = {p.name: p for p in plan.phases}

        def visit(name: str) -> None:
            if name in visiting:
                raise ValueError(f"dependency cycle in adaptive plan at {name!r}")
            if name in visited:
                return
            visiting.add(name)
            for dep in by_name[name].depends_on:
                visit(dep)
            visiting.remove(name)
            visited.add(name)

        for name in names:
            visit(name)

    # ── Authorization helpers ───────────────────────────────────────

    def _scope_allows(self, target: str) -> tuple[bool, str]:
        if self.scope_check is not None:
            try:
                allowed = bool(self.scope_check(target))
                return allowed, "" if allowed else "target is outside scope"
            except Exception as exc:  # noqa: BLE001 - fail closed
                return False, f"scope check failed: {exc}"
        try:
            from tools.scope_validator import build_execution_scope_validator

            validator = build_execution_scope_validator(self.engagement_id)
            validator.validate_target(target)
            return True, ""
        except Exception as exc:  # noqa: BLE001 - fail closed
            return False, f"scope validation failed: {exc}"

    def _policy_allows(self, tool_name: str, target: str) -> tuple[bool, str]:
        if not self.engagement_id:
            return False, "missing engagement identity"
        if not target:
            return False, "missing target"
        if self.policy_gate is not None:
            try:
                allowed = bool(self.policy_gate(tool_name, target, self.engagement_id))
                return allowed, "" if allowed else "engagement policy denied execution"
            except Exception as exc:  # noqa: BLE001 - fail closed
                return False, f"policy evaluation failed: {exc}"
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            _resolved, decision = evaluate_execution_gate(
                self.engagement_id,
                tool=tool_name,
                scope="adaptive_planner.execute",
                use_cache=False,
            )
            allowed = bool(getattr(decision, "allowed", False))
            if allowed:
                return True, ""
            reason = str(getattr(decision, "reason", "") or "policy denied")
            return False, reason
        except Exception as exc:  # noqa: BLE001 - fail closed
            return False, f"policy evaluation failed: {exc}"

    def _authorise(self, tool_name: str, target: str) -> tuple[bool, str]:
        allowed, reason = self._scope_allows(target)
        if not allowed:
            return False, reason
        return self._policy_allows(tool_name, target)

    # ── Budget helpers ──────────────────────────────────────────────

    def _max_tasks(self) -> int:
        raw = self.budget.get(
            "max_tasks", self.budget.get("max_tool_calls", 100)
        )
        return int(raw)

    def _max_seconds(self) -> float | None:
        raw = self.budget.get(
            "max_seconds", self.budget.get("remaining_budget_seconds")
        )
        return None if raw is None else float(raw)

    def _max_tokens(self) -> int | None:
        raw = self.budget.get(
            "max_tokens", self.budget.get("remaining_tokens")
        )
        return None if raw is None else int(raw)

    # ── Result helpers ──────────────────────────────────────────────

    def _parse_findings(
        self, result: Any, task: ToolTask, phase: TestingPhase
    ) -> list[dict]:
        if self.findings_parser is not None:
            parsed = self.findings_parser(result, task, phase)
            if parsed:
                return [dict(f) for f in parsed]
        raw = _field(result, "findings", None)
        if isinstance(raw, list):
            return [dict(f) if isinstance(f, dict) else f for f in raw]
        return []

    def _record_evidence(self, task: ToolTask, result: Any) -> list[str]:
        if self.evidence_recorder is not None:
            recorded = self.evidence_recorder(task, result)
            if recorded is None:
                return []
            if isinstance(recorded, (str, bytes)):
                return [recorded.decode() if isinstance(recorded, bytes) else recorded]
            if isinstance(recorded, dict):
                ref = recorded.get("id") or recorded.get("ref") or recorded.get("path")
                return [str(ref)] if ref else []
            return [str(r) for r in recorded]
        raw = _field(result, "evidence_refs", None)
        if isinstance(raw, (list, tuple)):
            return [str(r) for r in raw]
        if isinstance(raw, str) and raw:
            return [raw]
        return []

    @staticmethod
    def _result_status(result: Any) -> tuple[str, str]:
        status = _normalise_status(_field(result, "status", ""))
        exit_code = _field(result, "exit_code", _field(result, "returncode", None))
        error = _field(result, "error_message", _field(result, "error", "")) or ""
        if status in _DENIED_STATUSES:
            return "unauthorized", str(error)
        if status in _UNAVAILABLE_STATUSES:
            return "skipped", str(error) or "tool unavailable"
        if status in _SUCCESS_STATUSES:
            return "completed", ""
        if not status and exit_code in (0, None):
            return "completed", ""
        return "failed", str(error) or f"tool failed (status={status or 'unknown'})"

    def _invoke_runner(self, tool_name: str, args: list[str], timeout: int) -> Any:
        run = getattr(self.runner, "run", None)
        if run is not None:
            return run(tool_name, args, timeout=timeout)
        if callable(self.runner):
            return self.runner(tool_name, args, timeout=timeout)
        raise TypeError("runner must expose run(tool, args, timeout=...) or be callable")

    # ── Main execution ──────────────────────────────────────────────

    def run(
        self,
        plan: WorkflowPlan,
        *,
        fallback_plan: WorkflowPlan | None = None,
    ) -> AdaptiveExecutionResult:
        result = AdaptiveExecutionResult(status="completed", plan=plan)
        try:
            self.validate_plan(plan)
        except Exception as exc:  # noqa: BLE001 - invalid LLM/plan fallback
            if fallback_plan is not None:
                try:
                    self.validate_plan(fallback_plan)
                except Exception:
                    fallback_plan = None
            if fallback_plan is None:
                result.status = "invalid_plan"
                result.stop_reason = str(exc)
                return result
            plan = fallback_plan
            result.plan = plan
            result.used_fallback_plan = True

        if not self.engagement_id:
            result.status = "unauthorized"
            result.stop_reason = "missing engagement identity"
            return result

        # Metrics can reprioritize tasks inside a phase, but only task
        # priorities change: phases, tools, dependencies, arguments and every
        # policy/scope check remain exactly as planned below.
        if self.metrics_feedback is not None:
            try:
                updated_plan = self.metrics_feedback.prioritize_plan(
                    plan, self.engagement_id
                )
                if updated_plan is not None:
                    plan = updated_plan
                    result.plan = plan
            except Exception as exc:  # noqa: BLE001 - metrics never block execution
                logger.warning("Metrics plan prioritization failed: %s", exc)

        intelligence_tools: dict[str, str] = {}
        if self.intelligence_service is not None:
            try:
                from incremental_intelligence.planner import apply_to_plan

                intel_result = self.intelligence_service.retrieve(
                    self.engagement_id,
                    objective=self.intelligence_objective,
                    context=self.intelligence_context,
                    purpose="execution",
                    limit=5,
                )
                apply_to_plan(plan, intel_result)
                for evaluation in intel_result.recommendations:
                    for tool in evaluation.record.tool_sequence:
                        intelligence_tools.setdefault(
                            str(tool).lower(), evaluation.record.intelligence_id
                        )
            except Exception as exc:  # noqa: BLE001 - intelligence never blocks
                logger.debug("Execution intelligence skipped: %s", exc)

        started = self._clock()
        task_limit = self._max_tasks()
        seconds_limit = self._max_seconds()
        tokens_limit = self._max_tokens()
        tokens_used = 0
        executed = 0
        phase_statuses: dict[str, str] = result.phase_statuses
        completed_task_keys: set[str] = set()
        failed_task_keys: set[str] = set()
        skipped_task_keys: set[str] = set()
        processed_phases: set[str] = set()

        def budget_reason() -> str:
            nonlocal executed, tokens_used
            if executed >= task_limit:
                return f"task budget exhausted ({task_limit})"
            if seconds_limit is not None and (self._clock() - started) >= seconds_limit:
                return f"time budget exhausted ({seconds_limit}s)"
            if tokens_limit is not None and tokens_used >= tokens_limit:
                return f"token budget exhausted ({tokens_limit})"
            return ""

        index = 0
        stop = False
        while index < len(plan.phases) and not stop:
            phase = plan.phases[index]
            index += 1
            if phase.name in processed_phases:
                continue
            processed_phases.add(phase.name)

            blocked_dep = None
            for dep in phase.depends_on:
                dep_status = phase_statuses.get(dep)
                if dep_status is None or dep_status == "failed":
                    blocked_dep = dep
                    break
            if blocked_dep is not None:
                phase_statuses[phase.name] = "skipped"
                try:
                    plan.record_execution(phase.name, "skipped")
                except Exception:
                    pass
                continue

            # M3 todo stage gate: snapshot + committed plan before any task of
            # this adaptive phase runs (no-op when the hook is not enabled).
            phase_gate_session = self._open_phase_gate(phase)
            phase_tools = list(phase.tools)
            if (
                phase_gate_session is not None
                and isinstance(getattr(phase_gate_session, "plan", None), Mapping)
                and getattr(phase_gate_session, "items", None) == []
            ):
                # AC-ADAPT-6: an empty committed plan (with its rationale) means
                # no work is scheduled; never run tools without a claimed item.
                phase_tools = []

            tasks = sorted(phase_tools, key=lambda t: t.priority)
            try:
                from incremental_intelligence.planner import (
                    order_tasks_by_dependencies,
                )

                tasks = order_tasks_by_dependencies(tasks, phase_name=phase.name)
            except Exception:  # noqa: BLE001 - keep priority order if helper fails
                pass
            phase_findings: list[dict] = []
            phase_had_failure = False
            phase_had_required_failure = False
            phase_completed = 0

            for task in tasks:
                reason = budget_reason()
                if reason:
                    result.status = "budget_exhausted"
                    result.stop_reason = reason
                    stop = True
                    break

                # Mid-phase fencing point: do not authorize or launch another
                # task after this worker lost its execution generation.
                self._check_fence()
                allowed, deny_reason = self._authorise(task.tool_name, self.target)
                if not allowed:
                    result.outcomes.append(
                        AdaptiveTaskOutcome(
                            phase=phase.name,
                            tool_name=task.tool_name,
                            args=[],
                            status="unauthorized",
                            error=deny_reason,
                            dependencies=list(getattr(task, "depends_on", []) or []),
                        )
                    )
                    result.status = "unauthorized"
                    result.stop_reason = deny_reason
                    phase_statuses[phase.name] = "failed"
                    stop = True
                    break

                # Task-level dependencies use qualified ``phase:tool``,
                # bare tool names, or completed phase names.
                deps = list(getattr(task, "depends_on", []) or [])
                dep_error = ""
                for dep in deps:
                    if dep in completed_task_keys:
                        continue
                    if dep in phase_statuses and phase_statuses[dep] in (
                        "completed",
                        "partial",
                    ):
                        continue
                    dep_error = f"dependency {dep!r} not satisfied"
                    break
                if dep_error:
                    outcome = AdaptiveTaskOutcome(
                        phase=phase.name,
                        tool_name=task.tool_name,
                        args=[],
                        status="blocked" if not task.required else "failed",
                        error=dep_error,
                        dependencies=deps,
                    )
                    result.outcomes.append(outcome)
                    key = f"{phase.name}:{task.tool_name}"
                    failed_task_keys.add(key)
                    failed_task_keys.add(task.tool_name)
                    phase_had_failure = True
                    if task.required:
                        phase_had_required_failure = True
                    continue

                args = self.planner.resolve_tool_args(
                    task, self.target, self.engagement_id
                )
                outcome = AdaptiveTaskOutcome(
                    phase=phase.name,
                    tool_name=task.tool_name,
                    args=args,
                    status="failed",
                    dependencies=deps,
                )

                # AC-ADAPT-5: no tool runs for an unclaimed stage item.
                item_claim: dict[str, Any] | None = None
                claim_fn = getattr(self.stage_gate, "claim_phase_item", None)
                if callable(claim_fn):
                    try:
                        item_claim = self._claim_phase_item(phase, task)
                    except Exception as exc:  # noqa: BLE001 - fail closed before tool
                        outcome.status = "blocked"
                        outcome.error = f"todo claim failed: {exc}"
                        result.outcomes.append(outcome)
                        result.status = "blocked"
                        result.stop_reason = outcome.error
                        phase_statuses[phase.name] = "failed"
                        phase_had_failure = True
                        phase_had_required_failure = True
                        stop = True
                        break

                # Claim lease must be live before invoking the tool.
                if item_claim is not None:
                    try:
                        self._heartbeat_phase_item(phase, task, item_claim)
                    except Exception as exc:  # noqa: BLE001 - CLAIM_LOST aborts
                        outcome.status = "failed"
                        outcome.error = f"claim lost before tool execution: {exc}"
                        result.outcomes.append(outcome)
                        result.status = "failed"
                        result.stop_reason = outcome.error
                        phase_statuses[phase.name] = "failed"
                        phase_had_failure = True
                        phase_had_required_failure = True
                        stop = True
                        break

                task_started = self._clock()
                try:
                    raw = self._invoke_runner(task.tool_name, args, int(task.timeout))
                except ToolUnavailableError as exc:
                    outcome.status = "skipped"
                    outcome.error = str(exc) or "tool unavailable"
                    outcome.duration_s = self._clock() - task_started
                    settle_error = self._complete_phase_item(
                        phase,
                        task,
                        item_claim,
                        outcome="blocked",
                        reason=outcome.error,
                    )
                    if settle_error:
                        outcome.error = f"{outcome.error}; {settle_error}"
                    result.outcomes.append(outcome)
                    skipped_task_keys.add(task.tool_name)
                    skipped_task_keys.add(f"{phase.name}:{task.tool_name}")
                    phase_had_failure = True
                    if task.required:
                        phase_had_required_failure = True
                    continue
                except Exception as exc:  # noqa: BLE001 - execution failure is data
                    outcome.status = "failed"
                    outcome.error = f"{type(exc).__name__}: {exc}"
                    outcome.duration_s = self._clock() - task_started
                    settle_error = self._complete_phase_item(
                        phase,
                        task,
                        item_claim,
                        outcome="failed",
                        reason=outcome.error,
                    )
                    if settle_error:
                        outcome.error = f"{outcome.error}; {settle_error}"
                    result.outcomes.append(outcome)
                    failed_task_keys.add(task.tool_name)
                    failed_task_keys.add(f"{phase.name}:{task.tool_name}")
                    phase_had_failure = True
                    if task.required:
                        phase_had_required_failure = True
                    continue

                # Fence again before interpreting/recording the result: a
                # phase that finished after ownership was lost must not write
                # evidence or findings as the current generation.
                self._check_fence()
                if item_claim is not None:
                    try:
                        self._heartbeat_phase_item(phase, task, item_claim)
                    except Exception as exc:  # noqa: BLE001 - lost claim: no conclusion
                        outcome.duration_s = self._clock() - task_started
                        outcome.status = "failed"
                        outcome.error = f"claim lost after tool execution: {exc}"
                        result.outcomes.append(outcome)
                        result.status = "failed"
                        result.stop_reason = outcome.error
                        phase_statuses[phase.name] = "failed"
                        phase_had_failure = True
                        phase_had_required_failure = True
                        stop = True
                        break
                outcome.duration_s = self._clock() - task_started
                executed += 1
                status, error = self._result_status(raw)
                outcome.status = status
                outcome.error = error
                token_use = _field(
                    raw, "tokens_used", _field(raw, "token_usage", 0)
                )
                try:
                    tokens_used += int(token_use or 0)
                except (TypeError, ValueError):
                    pass

                if status == "unauthorized":
                    settle_error = self._complete_phase_item(
                        phase,
                        task,
                        item_claim,
                        outcome="blocked",
                        reason=error or "runner denied execution",
                    )
                    if settle_error:
                        outcome.error = f"{outcome.error}; {settle_error}"
                    result.outcomes.append(outcome)
                    result.status = "unauthorized"
                    result.stop_reason = error or "runner denied execution"
                    phase_statuses[phase.name] = "failed"
                    stop = True
                    break

                if status == "completed":
                    try:
                        refs = self._record_evidence(task, raw)
                    except Exception as exc:  # noqa: BLE001 - lost evidence is a failure
                        outcome.status = "failed"
                        outcome.error = f"evidence capture failed: {exc}"
                        settle_error = self._complete_phase_item(
                            phase,
                            task,
                            item_claim,
                            outcome="failed",
                            reason=outcome.error,
                        )
                        if settle_error:
                            outcome.error = f"{outcome.error}; {settle_error}"
                        failed_task_keys.add(task.tool_name)
                        failed_task_keys.add(f"{phase.name}:{task.tool_name}")
                        phase_had_failure = True
                        if task.required:
                            phase_had_required_failure = True
                        result.outcomes.append(outcome)
                        continue
                    settle_error = self._complete_phase_item(
                        phase,
                        task,
                        item_claim,
                        outcome="done",
                        evidence_refs=refs,
                    )
                    if settle_error:
                        outcome.status = "failed"
                        outcome.error = settle_error
                        failed_task_keys.add(task.tool_name)
                        failed_task_keys.add(f"{phase.name}:{task.tool_name}")
                        phase_had_failure = True
                        if task.required:
                            phase_had_required_failure = True
                        result.outcomes.append(outcome)
                        continue
                    phase_completed += 1
                    parsed_findings = self._parse_findings(raw, task, phase)
                    outcome.findings_count = len(parsed_findings)
                    phase_findings.extend(parsed_findings)
                    outcome.evidence_refs = refs
                    result.evidence_refs.extend(r for r in refs if r not in result.evidence_refs)
                    completed_task_keys.add(task.tool_name)
                    completed_task_keys.add(f"{phase.name}:{task.tool_name}")
                elif status == "skipped":
                    settle_error = self._complete_phase_item(
                        phase,
                        task,
                        item_claim,
                        outcome="blocked",
                        reason=outcome.error or "tool skipped",
                    )
                    if settle_error:
                        outcome.error = f"{outcome.error}; {settle_error}"
                    skipped_task_keys.add(task.tool_name)
                    skipped_task_keys.add(f"{phase.name}:{task.tool_name}")
                    phase_had_failure = True
                    if task.required:
                        phase_had_required_failure = True
                else:
                    settle_error = self._complete_phase_item(
                        phase,
                        task,
                        item_claim,
                        outcome="failed",
                        reason=outcome.error or "tool failed",
                    )
                    if settle_error:
                        outcome.error = f"{outcome.error}; {settle_error}"
                    failed_task_keys.add(task.tool_name)
                    failed_task_keys.add(f"{phase.name}:{task.tool_name}")
                    phase_had_failure = True
                    if task.required:
                        phase_had_required_failure = True
                result.outcomes.append(outcome)
                self._note_intelligence_use(
                    intelligence_tools, phase, task, outcome.status
                )

            if stop:
                # Closing bookkeeping must run on every stop path (budget,
                # policy, claim loss, unauthorized) so the phase gate records
                # its outcome and does not leave claimed items dangling.
                phase_status = "failed"
                phase_statuses[phase.name] = phase_status
                try:
                    plan.record_execution(phase.name, phase_status)
                except Exception:
                    pass
                try:
                    self._close_phase_gate(phase, phase_gate_session, phase_status)
                except Exception:  # noqa: BLE001 - stop outcome still returns
                    pass
                break

            if phase_had_required_failure:
                phase_status = "failed"
            elif phase_had_failure:
                phase_status = "partial"
            elif phase_completed or not tasks:
                phase_status = "completed"
            else:
                phase_status = "skipped"
            phase_statuses[phase.name] = phase_status
            try:
                recorded = (
                    "failed"
                    if phase_status in ("failed", "partial")
                    else phase_status
                )
                plan.record_execution(phase.name, recorded)
            except Exception:
                pass

            self._close_phase_gate(phase, phase_gate_session, phase_status)

            result.executed_tasks = executed
            result.findings.extend(phase_findings)

            if phase_findings:
                before_names = {p.name for p in plan.phases}
                replan_phase_hook = getattr(self.stage_gate, "replan_phase", None)
                if callable(replan_phase_hook):
                    try:
                        new_phase = replan_phase_hook(plan, phase, phase_findings)
                        if isinstance(new_phase, TestingPhase):
                            plan.phases.append(new_phase)
                        elif isinstance(new_phase, WorkflowPlan):
                            plan = new_phase
                            result.plan = plan
                    except Exception as exc:  # noqa: BLE001 - bounded replan
                        if getattr(exc, "reason", None) == "replan_exhausted":
                            result.status = "blocked"
                            result.stop_reason = str(exc)
                            stop = True
                        else:
                            logger.warning("Adaptive phase replan failed: %s", exc)
                else:
                    try:
                        self.planner.update_plan_from_results(
                            plan, phase.name, phase_findings
                        )
                    except Exception as exc:  # noqa: BLE001 - replanning is bounded
                        logger.warning("Adaptive replanning failed: %s", exc)
                new_names = [
                    p.name for p in plan.phases if p.name not in before_names
                ]
                if new_names:
                    result.replans += 1
                    if result.replans > self.max_replans:
                        result.status = "stopped"
                        result.stop_reason = "replan limit reached"
                        stop = True

            if self.replan_hook is not None and not stop:
                try:
                    updated = self.replan_hook(plan, phase, result)
                    if isinstance(updated, WorkflowPlan):
                        plan = updated
                        result.plan = plan
                except Exception as exc:  # noqa: BLE001 - hook cannot crash execution
                    logger.warning("Adaptive replan hook failed: %s", exc)

            if self.should_stop is not None and not stop:
                try:
                    if self.should_stop(result):
                        result.status = "stopped"
                        result.stop_reason = result.stop_reason or "stop condition reached"
                        stop = True
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Adaptive stop check failed: %s", exc)

        result.executed_tasks = executed
        result.phase_statuses = phase_statuses
        if self.metrics_feedback is not None:
            self._record_metrics(result)
        if result.status == "completed" and any(
            s == "failed" for s in phase_statuses.values()
        ):
            # A phase is "failed" when a required task failed or was
            # unavailable (spawn failure / missing tool). Both are real phase
            # failures; the old outcome-status filter let a required skip
            # leave the overall run marked completed.
            result.status = "failed"
        if result.status == "completed" and result.stop_reason:
            result.status = "stopped"
        return result

    def _note_intelligence_use(
        self,
        intelligence_tools: dict[str, str],
        phase: TestingPhase,
        task: ToolTask,
        status: str,
    ) -> None:
        """Record that a recommended historical angle was actually attempted."""
        if self.intelligence_service is None or not intelligence_tools:
            return
        intelligence_id = intelligence_tools.get(str(task.tool_name or "").lower())
        if not intelligence_id:
            return
        if status in ("unauthorized", "blocked", "skipped", "policy_denied"):
            return
        try:
            self.intelligence_service.record_usage(
                self.engagement_id,
                intelligence_id,
                decision="applied",
                purpose="execution",
                detail={
                    "tool": task.tool_name,
                    "phase": phase.name,
                    "status": status,
                },
            )
        except Exception as exc:  # noqa: BLE001 - usage is non-fatal
            logger.debug("Intelligence usage recording skipped: %s", exc)

    def _record_metrics(self, result: AdaptiveExecutionResult) -> None:
        """Persist task outcomes and replans; metrics failure never fails a run."""
        feedback = self.metrics_feedback
        try:
            for outcome in result.outcomes:
                if outcome.status == "blocked":
                    continue
                feedback.record_task_outcome(
                    self.engagement_id,
                    outcome.tool_name,
                    outcome.status,
                    duration_s=outcome.duration_s,
                    findings=outcome.findings_count,
                    evidence=len(outcome.evidence_refs),
                )
            if result.replans:
                feedback.record_replan(self.engagement_id, result.replans)
        except Exception as exc:  # noqa: BLE001 - telemetry is best effort
            logger.warning("Metrics feedback recording failed: %s", exc)


__all__ = [
    "AdaptiveExecutionResult",
    "AdaptivePlanExecutor",
    "AdaptiveTaskOutcome",
    "ToolUnavailableError",
]
