"""Verification-triggered replanning with bounded execution.

Verification outcomes are more than a report label: a failed, inconclusive or
contradictory verification means the plan's current assumption is not
established. This controller turns that outcome into a recorded feedback event,
preserves the original verification result and evidence references, updates task
state, and asks the existing adaptive planner's phase definitions for an
alternative approach. It stops safely when replanning or verification limits are
exhausted and never grants execution permission: revised plans run through the
same ``AdaptivePlanExecutor`` policy/scope checks as the original plan.
"""

from __future__ import annotations

import copy
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)

logger = logging.getLogger(__name__)

_CONFIRMED = frozenset({"confirmed", "verified", "success", "pass", "passed", "reproduced"})
_FAILED = frozenset(
    {
        "failed",
        "failure",
        "rejected",
        "refuted",
        "false_positive",
        "not_reproduced",
        "error",
    }
)
_INCONCLUSIVE = frozenset(
    {
        "inconclusive",
        "unknown",
        "unsupported",
        "blocked",
        "timeout",
        "timed_out",
        "partial",
        "partially_verified",
    }
)
_CONTRADICTORY = frozenset(
    {"contradictory", "contradiction", "conflict", "conflicting", "mismatch"}
)


@dataclass
class VerificationEvent:
    outcome: str
    phase: str = ""
    tool: str = ""
    finding_id: str = ""
    task_id: str = ""
    failed_assumption: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    verification_result: dict = field(default_factory=dict)
    objective_ids: list[str] = field(default_factory=list)
    sequence: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "phase": self.phase,
            "tool": self.tool,
            "finding_id": self.finding_id,
            "task_id": self.task_id,
            "failed_assumption": self.failed_assumption,
            "evidence_refs": list(self.evidence_refs),
            "verification_result": copy.deepcopy(self.verification_result),
            "objective_ids": list(self.objective_ids),
            "sequence": self.sequence,
        }


@dataclass
class ReplanDecision:
    action: str  # confirmed | replan | blocked
    reason: str
    event: VerificationEvent
    revised_plan: WorkflowPlan | None = None
    blocker: str = ""
    replan_count: int = 0
    objectives_completed: list[str] = field(default_factory=list)
    task_state: dict | None = None
    #: Historical hypotheses retrieved for the replan (never authorization).
    intelligence_hypotheses: list[dict] = field(default_factory=list)
    #: M4 committed-revision provenance (empty on the legacy in-memory path).
    committed_plan_id: str = ""
    ready_item_keys: list[str] = field(default_factory=list)
    snapshot_digest: str = ""
    replan_request: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "event": self.event.to_dict(),
            "revised_plan_phases": (
                [p.name for p in self.revised_plan.phases]
                if self.revised_plan is not None
                else []
            ),
            "blocker": self.blocker,
            "replan_count": self.replan_count,
            "objectives_completed": list(self.objectives_completed),
            "task_state": copy.deepcopy(self.task_state),
            "intelligence_hypotheses": list(self.intelligence_hypotheses),
            "committed_plan_id": self.committed_plan_id,
            "ready_item_keys": list(self.ready_item_keys),
            "snapshot_digest": self.snapshot_digest,
            "replan_request": copy.deepcopy(self.replan_request),
        }


def _normalise(value: Any) -> str:
    return str(getattr(value, "value", value) or "").strip().lower().replace(" ", "_")


def classify_verification(
    result: dict | None,
    finding: dict | None = None,
) -> str:
    """Classify a verification result without ever inventing confirmation."""
    result = result if isinstance(result, dict) else {}
    finding = finding if isinstance(finding, dict) else {}
    if result.get("contradictory") is True or result.get("contradiction") is True:
        return "contradictory"
    conflicts = result.get("conflicts") or result.get("contradictions")
    if isinstance(conflicts, (list, tuple, dict)) and len(conflicts) > 0:
        return "contradictory"
    raw = (
        result.get("outcome")
        or result.get("status")
        or result.get("verification_status")
        or result.get("proof_status")
        or finding.get("verification_status")
        or finding.get("proof_status")
        or finding.get("status")
    )
    value = _normalise(raw)
    if value in _CONTRADICTORY:
        return "contradictory"
    if value in _CONFIRMED:
        # Confirmed requires the proof/verifier fields when the contract
        # supplies them; a contradictory proof state is never confirmed.
        proof = _normalise(result.get("proof_status") or finding.get("proof_status"))
        if proof in _FAILED or proof in _CONTRADICTORY:
            return "failed" if proof in _FAILED else "contradictory"
        return "confirmed"
    if value in _FAILED:
        return "failed"
    if value in _INCONCLUSIVE:
        return "inconclusive"
    return "inconclusive"


class VerificationReplanController:
    """Feed verification outcomes back into bounded adaptive replanning."""

    def __init__(
        self,
        planner: AdaptiveWorkflowPlanner,
        plan: WorkflowPlan,
        *,
        engagement_id: str = "",
        target: str = "",
        max_replans: int = 3,
        max_repeated_failures: int = 2,
        max_verification_failures: int = 2,
        max_tokens: int | None = None,
        timeout_seconds: float | None = None,
        objectives: list[dict] | None = None,
        tool_catalog: dict[str, list[ToolTask]] | None = None,
        evidence_recorder: Callable[[VerificationEvent], Any] | None = None,
        task_state_updater: Callable[[str, dict], Any] | None = None,
        objective_updater: Callable[[str, str, VerificationEvent], Any] | None = None,
        planner_notifier: Callable[[VerificationEvent, WorkflowPlan | None], Any] | None = None,
        policy_gate: Callable[[str, str, str], bool] | None = None,
        scope_check: Callable[[str], bool] | None = None,
        metrics_feedback: Any | None = None,
        clock: Callable[[], float] | None = None,
        intelligence_service: Any | None = None,
        intelligence_context: Any | None = None,
        intelligence_objective: str = "",
        todo_gate: Any | None = None,
        todo_stage: str = "verification",
        todo_phase: str | None = None,
    ) -> None:
        self.planner = planner
        self.plan = plan
        self.engagement_id = (engagement_id or "").strip()
        self.target = (target or getattr(plan, "target_url", "") or "").strip()
        self.max_replans = max(0, int(max_replans))
        self.max_repeated_failures = max(1, int(max_repeated_failures))
        self.max_verification_failures = max(1, int(max_verification_failures))
        self.max_tokens = max_tokens
        self.timeout_seconds = timeout_seconds
        self.tool_catalog = {k: list(v) for k, v in (tool_catalog or {}).items()}
        self.evidence_recorder = evidence_recorder
        self.task_state_updater = task_state_updater
        self.objective_updater = objective_updater
        self.planner_notifier = planner_notifier
        self.policy_gate = policy_gate
        self.scope_check = scope_check
        self.metrics_feedback = metrics_feedback
        self.intelligence_service = intelligence_service
        self.intelligence_context = intelligence_context
        self.intelligence_objective = str(intelligence_objective or "")
        # M4: with ARGUS_TODO_ORCHESTRATION on, the orchestrator injects the
        # todo stage gate. Triggers then call request_replan and the controller
        # executes the committed revision's ready set instead of an in-memory
        # alternative plan.
        self.todo_gate = todo_gate
        self.todo_stage = str(todo_stage or "verification")
        self.todo_phase = todo_phase
        self._clock = clock or time.monotonic
        self._started = self._clock()

        self.objectives: dict[str, dict] = {}
        for objective in objectives or []:
            if isinstance(objective, dict) and objective.get("id"):
                self.objectives[str(objective["id"])] = dict(objective)
        self.history: list[VerificationEvent] = []
        self.task_states: dict[str, dict] = {}
        self.failed_approaches: dict[str, int] = {}
        self.attempted_approaches: set[str] = set()
        self.verification_failures: dict[str, int] = {}
        self.replan_count = 0
        self.tokens_used = 0
        self.stopped = False
        self.blocker = ""
        self._sequence = 0

    # ── helpers ─────────────────────────────────────────────────────

    def _approach_key(self, phase: str, tool: str) -> str:
        return f"{phase or 'phase'}:{tool or 'unknown'}"

    def _budget_block(self) -> str:
        if self.max_tokens is not None and self.tokens_used >= self.max_tokens:
            return f"token budget exhausted ({self.max_tokens})"
        if (
            self.timeout_seconds is not None
            and (self._clock() - self._started) >= self.timeout_seconds
        ):
            return f"replanning timeout reached ({self.timeout_seconds}s)"
        return ""

    def _stop(self, action_reason: str, blocker: str) -> None:
        self.stopped = True
        self.blocker = blocker

    def _candidate_tasks(self, phase_name: str) -> list[ToolTask]:
        base = phase_name
        if base not in self.tool_catalog:
            for suffix in ("_replan",):
                if suffix in base:
                    base = base.split(suffix, 1)[0]
        if base in self.tool_catalog:
            tasks = self.tool_catalog[base]
        else:
            task_list: list[ToolTask] = []
            for phase_def in self.planner.phase_defs:
                if phase_def.name != base:
                    continue
                try:
                    task_list.extend(
                        phase_def.tools_fn(
                            getattr(self.planner, "_last_recon_context", {})
                        )
                    )
                except Exception:  # noqa: BLE001 - no tools means no alternative
                    task_list = []
            tasks = task_list
        return [copy.deepcopy(task) for task in tasks]

    def _build_revised_plan(
        self, phase_name: str, event: VerificationEvent
    ) -> tuple[WorkflowPlan | None, str]:
        base_phase = phase_name or event.phase or "verification"
        candidates = self._candidate_tasks(base_phase)
        alternatives: list[ToolTask] = []
        for task in candidates:
            approach = self._approach_key(base_phase, task.tool_name)
            # Exclude the failed tool and any approach that already failed.
            if event.tool and task.tool_name == event.tool:
                continue
            if approach in self.attempted_approaches:
                continue
            if self.failed_approaches.get(approach, 0) > 0:
                continue
            if not task.tool_name:
                return None, "invalid revised plan: task has no tool name"
            alternatives.append(task)
        if not alternatives:
            return None, "no valid alternative approach available"

        # Metrics are advice only: choose the historically stronger candidate
        # when available, but keep every alternative in the plan and let the
        # executor's unchanged policy/scope gates authorize each task.
        if self.metrics_feedback is not None and len(alternatives) > 1:
            try:
                chosen = self.metrics_feedback.choose_tool(
                    [task.tool_name for task in alternatives],
                    self.engagement_id,
                )
                if chosen:
                    try:
                        from incremental_intelligence.planner import (
                            order_tasks_by_dependencies,
                        )

                        alternatives = order_tasks_by_dependencies(
                            alternatives,
                            rank_key=lambda index, task: (
                                0 if task.tool_name == chosen else 1,
                                task.priority,
                                index,
                            ),
                            phase_name=base_phase,
                        )
                    except Exception:  # noqa: BLE001 - fallback keeps all tasks
                        indexed = list(enumerate(alternatives))
                        ordered = sorted(
                            indexed,
                            key=lambda item: (
                                0 if item[1].tool_name == chosen else 1,
                                item[1].priority,
                                item[0],
                            ),
                        )
                        alternatives = [task for _index, task in ordered]
                    for position, task in enumerate(alternatives):
                        task.priority = position
            except Exception as exc:  # noqa: BLE001 - advice never blocks a replan
                logger.debug("Metrics tool selection skipped: %s", exc)

        alternatives, intelligence_brief = self._apply_intelligence(
            alternatives, base_phase, event
        )

        replan_number = self.replan_count + 1
        new_phase = TestingPhase(
            name=f"{base_phase}_replan_{replan_number}",
            description=(
                f"Alternative approach after {event.outcome} verification "
                f"of {event.tool or event.finding_id or 'previous action'}"
            ),
            activation_reason=(
                f"verification {event.outcome}"
                + (f": {event.failed_assumption}" if event.failed_assumption else "")
            ),
            order=max((p.order for p in self.plan.phases), default=100) + replan_number,
            tools=alternatives,
            depends_on=[],
        )
        revised = WorkflowPlan(
            phases=[new_phase],
            summary=(
                f"replan {replan_number}: {len(alternatives)} alternative tool(s) "
                f"after {event.outcome} verification"
            ),
            target_url=self.target,
            total_phases=1,
            activated_phases=1,
            intelligence_hypotheses=list(intelligence_brief.get("hypotheses") or []),
            intelligence_brief=dict(intelligence_brief),
        )
        try:
            AdaptivePlanExecutor.validate_plan(revised)
        except Exception as exc:  # noqa: BLE001 - invalid revised plan stops safely
            return None, f"invalid revised plan: {exc}"
        return revised, ""

    def _apply_intelligence(
        self, alternatives: list[ToolTask], base_phase: str, event: VerificationEvent
    ) -> tuple[list[ToolTask], dict[str, Any]]:
        """Order alternative tasks using historical intelligence (advisory).

        The list is never shortened and no task is authorized here: the
        executor's unchanged policy and scope gates decide every action.
        """
        if self.intelligence_service is None:
            return alternatives, {}
        try:
            from incremental_intelligence.planner import (
                planning_brief,
                rank_alternatives,
            )

            result = self.intelligence_service.retrieve(
                self.engagement_id,
                objective=self.intelligence_objective,
                context=self.intelligence_context,
                purpose="replanning",
                limit=5,
            )
            brief = planning_brief(result)
            ordered = rank_alternatives(
                alternatives, result, phase_name=base_phase
            )
            for index, task in enumerate(ordered):
                task.priority = index
            available_tools = {
                str(getattr(task, "tool_name", "") or "").lower()
                for task in alternatives
            }
            for evaluation in result.recommendations:
                record_tools = {
                    str(tool).lower()
                    for tool in evaluation.record.tool_sequence
                    if tool
                }
                if record_tools & available_tools:
                    self.intelligence_service.record_usage(
                        self.engagement_id,
                        evaluation.record.intelligence_id,
                        decision="proposed",
                        purpose="replanning",
                        detail={
                            "tools": sorted(record_tools & available_tools),
                            "phase": base_phase,
                            "event_outcome": event.outcome,
                        },
                    )
            return ordered, brief
        except Exception as exc:  # noqa: BLE001 - intelligence never blocks replan
            logger.debug("Replanning intelligence skipped: %s", exc)
            return alternatives, {}

    def _replan_from_todo_gate(
        self, phase: str, event: VerificationEvent
    ) -> tuple[WorkflowPlan | None, list[str], dict[str, Any], str]:
        """Call request_replan and read the committed revision's ready set."""
        from orchestrator_pkg.todo_orchestration.planner import (
            request_replan_and_read_ready,
        )

        reason = f"verification {event.outcome}" + (
            f": {event.failed_assumption}" if event.failed_assumption else ""
        )
        planning_context = {
            "outcome": event.outcome,
            "verification_outcome": event.outcome,
            "verification_phase": phase,
            "tool": event.tool,
            "finding_id": event.finding_id,
            "task_id": event.task_id,
            "failed_assumption": event.failed_assumption,
            "evidence_refs": list(event.evidence_refs),
            "verification_result": copy.deepcopy(event.verification_result),
        }
        try:
            result = request_replan_and_read_ready(
                self.todo_gate,
                self.todo_stage,
                self.todo_phase,
                trigger_kind=f"verification_{event.outcome}",
                trigger_todo_id=event.finding_id or event.task_id or None,
                evidence_refs=event.evidence_refs,
                reason=reason,
                max_replans=self.max_replans,
                planning_context=planning_context,
                target=self.target,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed via blocked decision
            blocker = f"todo replan failed: {exc}"
            return None, [], {}, blocker
        revised = result.get("workflow_plan")
        if not isinstance(revised, WorkflowPlan):
            blocker = "todo replan did not produce a committed revision plan"
            return None, [], {}, blocker
        meta = {
            "plan_id": str(result.get("plan_id") or ""),
            "snapshot_digest": str(result.get("snapshot_digest") or ""),
            "request": result.get("request") or {},
        }
        ready_keys = [str(key) for key in (result.get("ready_item_keys") or [])]
        return revised, ready_keys, meta, ""

    # ── feedback processing ─────────────────────────────────────────

    def process(
        self,
        result: dict | None,
        *,
        phase_name: str = "",
        task: ToolTask | Any | None = None,
        finding: dict | None = None,
        usage: dict | None = None,
    ) -> ReplanDecision:
        if usage:
            try:
                self.tokens_used += int(
                    usage.get("tokens", usage.get("tokens_used", 0)) or 0
                )
            except (TypeError, ValueError):
                pass
        result_dict = copy.deepcopy(result) if isinstance(result, dict) else {}
        finding_dict = copy.deepcopy(finding) if isinstance(finding, dict) else {}
        outcome = classify_verification(result_dict, finding_dict)

        tool = ""
        if task is not None:
            tool = str(getattr(task, "tool_name", "") or "")
        tool = tool or str(
            finding_dict.get("source_tool")
            or result_dict.get("tool")
            or result_dict.get("source_tool")
            or ""
        )
        finding_id = str(
            finding_dict.get("finding_id")
            or finding_dict.get("id")
            or result_dict.get("finding_id")
            or result_dict.get("id")
            or ""
        )
        task_id = str(
            result_dict.get("task_id")
            or finding_dict.get("task_id")
            or (getattr(task, "task_id", "") if task is not None else "")
            or tool
        )
        phase = phase_name or str(result_dict.get("phase") or finding_dict.get("phase") or "")
        evidence_refs: list[str] = []
        for source in (result_dict, finding_dict):
            for key in (
                "evidence_refs",
                "proof_evidence_refs",
                "control_refs",
                "proof_control_refs",
                "artifact_refs",
            ):
                value = source.get(key)
                if isinstance(value, (list, tuple)):
                    for ref in value:
                        if ref and str(ref) not in evidence_refs:
                            evidence_refs.append(str(ref))
                elif isinstance(value, str) and value and value not in evidence_refs:
                    evidence_refs.append(value)

        objective_ids: list[str] = []
        for source in (result_dict, finding_dict):
            raw_ids = source.get("objective_ids") or source.get("objective_id")
            if isinstance(raw_ids, str) and raw_ids:
                objective_ids.append(raw_ids)
            elif isinstance(raw_ids, (list, tuple)):
                objective_ids.extend(str(item) for item in raw_ids if item)
        objective_ids = list(dict.fromkeys(objective_ids))

        self._sequence += 1
        event = VerificationEvent(
            outcome=outcome,
            phase=phase,
            tool=tool,
            finding_id=finding_id,
            task_id=task_id,
            failed_assumption=str(
                result_dict.get("failed_assumption")
                or result_dict.get("assumption")
                or finding_dict.get("assumption")
                or ""
            ),
            evidence_refs=evidence_refs,
            verification_result=copy.deepcopy(
                result_dict or finding_dict or {"outcome": outcome}
            ),
            objective_ids=objective_ids,
            sequence=self._sequence,
        )
        self.history.append(event)

        if self.evidence_recorder is not None and evidence_refs:
            try:
                recorded = self.evidence_recorder(event)
                if isinstance(recorded, (str, bytes)):
                    ref = recorded.decode() if isinstance(recorded, bytes) else recorded
                    if ref and ref not in event.evidence_refs:
                        event.evidence_refs.append(ref)
                elif isinstance(recorded, (list, tuple)):
                    for ref in recorded:
                        if ref and str(ref) not in event.evidence_refs:
                            event.evidence_refs.append(str(ref))
            except Exception as exc:  # noqa: BLE001 - evidence failure is a blocker
                reason = f"evidence recording failed: {exc}"
                self._stop("blocked", reason)
                return ReplanDecision(
                    action="blocked",
                    reason=reason,
                    event=event,
                    blocker=reason,
                    replan_count=self.replan_count,
                )

        if outcome == "confirmed":
            completed: list[str] = []
            for objective_id in objective_ids:
                objective = self.objectives.get(objective_id)
                if objective is None:
                    continue
                objective["status"] = "completed"
                completed.append(objective_id)
                if self.objective_updater is not None:
                    try:
                        self.objective_updater(objective_id, "completed", event)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning(
                            "Objective update failed for %s: %s", objective_id, exc
                        )
            # Successful verification improves priority of remaining tasks that
            # share the completed objective; it does not grant permission.
            if completed:
                completed_set = set(completed)
                for phase in self.plan.phases:
                    for task in phase.tools:
                        task_objective = getattr(task, "objective_id", "")
                        if task_objective in completed_set:
                            task.priority = min(task.priority, 0)
            if self.planner_notifier is not None:
                try:
                    self.planner_notifier(event, None)
                except Exception:  # noqa: BLE001
                    pass
            return ReplanDecision(
                action="confirmed",
                reason="verification confirmed the finding",
                event=event,
                replan_count=self.replan_count,
                objectives_completed=completed,
            )

        # Non-confirmed verification: preserve the failed assumption and update
        # task state before deciding whether another bounded replan is allowed.
        approach = self._approach_key(phase, tool)
        if tool:
            self.attempted_approaches.add(approach)
            self.failed_approaches[approach] = self.failed_approaches.get(approach, 0) + 1
        failure_key = finding_id or task_id or approach
        if outcome in ("failed", "contradictory"):
            self.verification_failures[failure_key] = (
                self.verification_failures.get(failure_key, 0) + 1
            )
        task_state = {
            "task_id": task_id,
            "phase": phase,
            "tool": tool,
            "status": (
                "verification_contradictory"
                if outcome == "contradictory"
                else f"verification_{outcome}"
            ),
            "failed_assumption": event.failed_assumption,
            "evidence_refs": list(event.evidence_refs),
            "verification_result": copy.deepcopy(event.verification_result),
        }
        self.task_states[task_id or approach] = task_state
        if self.task_state_updater is not None:
            try:
                self.task_state_updater(task_id or approach, task_state)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Task state update failed: %s", exc)

        if self.stopped:
            return ReplanDecision(
                action="blocked",
                reason="execution already stopped",
                event=event,
                blocker=self.blocker,
                replan_count=self.replan_count,
                task_state=task_state,
            )
        budget_block = self._budget_block()
        if budget_block:
            self._stop("blocked", budget_block)
            return ReplanDecision(
                action="blocked",
                reason=budget_block,
                event=event,
                blocker=budget_block,
                replan_count=self.replan_count,
                task_state=task_state,
            )
        if self.verification_failures.get(failure_key, 0) >= self.max_verification_failures:
            blocker = (
                f"repeated verification failures for {failure_key} "
                f"({self.max_verification_failures})"
            )
            self._stop("blocked", blocker)
            return ReplanDecision(
                action="blocked",
                reason=blocker,
                event=event,
                blocker=blocker,
                replan_count=self.replan_count,
                task_state=task_state,
            )
        if tool and self.failed_approaches.get(approach, 0) >= self.max_repeated_failures:
            blocker = f"repeated failed approach {approach} ({self.max_repeated_failures})"
            self._stop("blocked", blocker)
            return ReplanDecision(
                action="blocked",
                reason=blocker,
                event=event,
                blocker=blocker,
                replan_count=self.replan_count,
                task_state=task_state,
            )
        if self.replan_count >= self.max_replans:
            blocker = f"replan limit reached ({self.max_replans})"
            self._stop("blocked", blocker)
            return ReplanDecision(
                action="blocked",
                reason=blocker,
                event=event,
                blocker=blocker,
                replan_count=self.replan_count,
                task_state=task_state,
            )

        ready_keys: list[str] = []
        replan_meta: dict[str, Any] = {}
        if self.todo_gate is not None:
            revised_plan, ready_keys, replan_meta, reason = self._replan_from_todo_gate(
                phase, event
            )
        else:
            revised_plan, reason = self._build_revised_plan(phase, event)
        if revised_plan is None:
            self._stop("blocked", reason)
            return ReplanDecision(
                action="blocked",
                reason=reason,
                event=event,
                blocker=reason,
                replan_count=self.replan_count,
                task_state=task_state,
            )
        self.replan_count += 1
        if self.planner_notifier is not None:
            try:
                self.planner_notifier(event, revised_plan)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Planner notification failed: %s", exc)
        return ReplanDecision(
            action="replan",
            reason=(
                f"verification {outcome}"
                + (f" ({event.failed_assumption})" if event.failed_assumption else "")
                + (
                    f"; committed revision plan {replan_meta.get('plan_id')}"
                    if replan_meta.get("plan_id")
                    else "; revised plan generated"
                )
            ),
            event=event,
            revised_plan=revised_plan,
            replan_count=self.replan_count,
            task_state=task_state,
            intelligence_hypotheses=list(
                getattr(revised_plan, "intelligence_hypotheses", None) or []
            ),
            committed_plan_id=str(replan_meta.get("plan_id") or ""),
            ready_item_keys=ready_keys,
            snapshot_digest=str(replan_meta.get("snapshot_digest") or ""),
            replan_request=dict(replan_meta.get("request") or {}),
        )

    def mark_plan_attempted(
        self, decision: ReplanDecision, execution: Any | None = None
    ) -> None:
        """Record only the revised-plan approaches the execution actually attempted.

        An approach is attempted when the executor produced an outcome for it
        that is not a pre-execution refusal (``blocked`` dependency or
        ``unauthorized`` policy/scope denial). Alternatives the executor never
        reached — because it stopped on authorization, a budget limit or an
        error before their turn — stay eligible for a later replan in the same
        run instead of being silently excluded.
        """
        if decision.revised_plan is None or execution is None:
            return
        non_attempted = {"blocked", "unauthorized"}
        attempted_tools = {
            str(getattr(outcome, "tool_name", "") or "")
            for outcome in (getattr(execution, "outcomes", None) or [])
            if str(getattr(outcome, "status", "") or "") not in non_attempted
        }
        attempted_tools.discard("")
        if not attempted_tools:
            return
        for phase in decision.revised_plan.phases:
            for task in phase.tools:
                if task.tool_name in attempted_tools:
                    self.attempted_approaches.add(
                        self._approach_key(decision.event.phase, task.tool_name)
                    )

    def execute_revised_plan(
        self,
        decision: ReplanDecision,
        runner: Any,
        *,
        budget: dict | None = None,
        policy_gate: Callable[[str, str, str], bool] | None = None,
        scope_check: Callable[[str], bool] | None = None,
        findings_parser=None,
        evidence_recorder=None,
    ):
        """Execute a revised plan through the policy-enforcing executor."""
        if decision.action != "replan" or decision.revised_plan is None:
            return None
        executor = AdaptivePlanExecutor(
            self.planner,
            runner,
            engagement_id=self.engagement_id,
            target=self.target,
            policy_gate=policy_gate if policy_gate is not None else self.policy_gate,
            scope_check=scope_check if scope_check is not None else self.scope_check,
            budget=budget,
            findings_parser=findings_parser,
            evidence_recorder=evidence_recorder,
            metrics_feedback=self.metrics_feedback,
        )
        result = executor.run(decision.revised_plan)
        self.mark_plan_attempted(decision, result)
        return result


__all__ = [
    "ReplanDecision",
    "VerificationEvent",
    "VerificationReplanController",
    "classify_verification",
]
