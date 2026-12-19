"""Todo stage gate (M3).

``TodoStageGate`` owns the ``begin_stage`` / ``finish_stage`` boundary from
``docs/todo-driven-orchestration-plan.md`` §5:

* ``begin_stage`` fetches a fresh snapshot, reconciles it, and ensures a
  committed plan revision exists for ``(engagement_id, stage, phase)``. A
  missing or invalid plan fails closed with ``StagePlanError``.
* ``finish_stage`` fetches a fresh snapshot again and completes the stage only
  when every committed item is ``done`` (or the committed plan is empty).
  Otherwise it records ``stage_blocked`` and raises ``StagePlanError``.

``AdaptivePhaseGate`` adapts the same gate to the per-phase hook of
``AdaptivePlanExecutor`` (``scan`` stage, ``phase.name`` sub-stage).
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .contracts import STAGE_KEYS
from .service import (
    DEFAULT_LEASE_SECONDS,
    DEFAULT_MAX_REPLANS,
    StageGateError,
    StagePlanError,
    TodoGateService,
    TodoNotReadyError,
    _dependency_done,
    _item_dependency_keys,
    _item_status,
    _item_todo_id,
    _plan_id,
)

logger = logging.getLogger(__name__)


@dataclass
class StageGateSession:
    """The result of ``TodoStageGate.begin_stage`` for one stage boundary."""

    stage: str
    phase: str | None
    snapshot: dict[str, Any]
    plan: dict[str, Any] | None
    items: list[dict[str, Any]] = field(default_factory=list)
    reused: bool = False
    plan_id: str | None = None
    snapshot_digest: str = ""
    attempts: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "phase": self.phase,
            "plan_id": self.plan_id,
            "reused": self.reused,
            "snapshot_digest": self.snapshot_digest,
            "attempts": self.attempts,
            "item_count": len(self.items),
            "items": list(self.items),
        }


def _scope_context(context: Mapping[str, Any]) -> dict[str, Any]:
    """Extract snapshot scope overrides from gate context / job payload."""
    result: dict[str, Any] = {}
    if context.get("authorized_scope") is not None:
        result["authorized_scope"] = context["authorized_scope"]
    allowed: list[str] = []
    for target in context.get("allowed_targets") or ():
        text = str(target).strip()
        if text and text not in allowed:
            allowed.append(text)
    if context.get("allowed_tools") is not None:
        result["allowed_tools"] = list(context["allowed_tools"])
    if context.get("allowed_phases") is not None:
        result["allowed_phases"] = list(context["allowed_phases"])
    if context.get("budget_remaining") is not None:
        result["budget_remaining"] = context["budget_remaining"]
    if context.get("pre_gate") is not None:
        result["pre_gate"] = context["pre_gate"]
    if context.get("pre_gate_decisions") is not None:
        result["pre_gate_decisions"] = context["pre_gate_decisions"]

    def add_scope(scope: Any) -> None:
        if isinstance(scope, Mapping):
            if any(
                key in scope
                for key in ("domains", "ipRanges", "ip_ranges")
            ):
                result.setdefault("authorized_scope", scope)
            for target in scope.get("allowed_targets") or ():
                text = str(target).strip()
                if text and text not in allowed:
                    allowed.append(text)
        elif isinstance(scope, (list, tuple)):
            for target in scope:
                text = str(target).strip()
                if text and text not in allowed:
                    allowed.append(text)

    add_scope(context.get("scope"))
    job = context.get("job")
    if isinstance(job, Mapping):
        if job.get("authorized_scope") is not None:
            result.setdefault("authorized_scope", job["authorized_scope"])
        add_scope(job.get("scope"))
        add_scope(job.get("allowed_targets"))
    if allowed:
        result["allowed_targets"] = allowed
    return result


class TodoStageGate:
    """Stage-boundary facade over ``TodoGateService`` (M3)."""

    def __init__(
        self,
        engagement_id: str,
        *,
        service: TodoGateService | None = None,
        graph: Any | None = None,
        planner: Any | None = None,
        llm_client: Any | None = None,
        model: str | None = None,
        owner: str = "orchestrator",
        max_replans: int = DEFAULT_MAX_REPLANS,
        max_plan_retries: int | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> None:
        self.engagement_id = str(engagement_id or "").strip()
        if not self.engagement_id:
            raise ValueError("engagement_id is required")
        self._service = service
        self._graph = graph
        self._planner = planner
        self.llm_client = llm_client
        self.model = model
        self.owner = owner
        self.max_replans = max(0, int(max_replans))
        self.max_plan_retries = max_plan_retries
        self.lease_seconds = max(1, int(lease_seconds))
        self._sessions: dict[tuple[str, str | None], StageGateSession] = {}

    @property
    def service(self) -> TodoGateService:
        if self._service is None:
            self._service = TodoGateService(
                self.engagement_id,
                graph=self._graph,
                planner=self._planner,
                llm_client=self.llm_client,
                model=self.model,
                owner=self.owner,
                max_replans=self.max_replans,
                max_plan_retries=self.max_plan_retries,
                lease_seconds=self.lease_seconds,
            )
        return self._service

    def _apply_context_overrides(self, context: Mapping[str, Any]) -> None:
        supplied_service = context.get("service")
        if supplied_service is not None:
            self._service = supplied_service
        supplied_planner = context.get("planner")
        if supplied_planner is not None:
            self._planner = supplied_planner
            if self._service is not None:
                self._service._planner = supplied_planner
        if context.get("max_replans") is not None:
            try:
                self.service.max_replans = max(0, int(context["max_replans"]))
            except (TypeError, ValueError):
                logger.warning(
                    "Ignoring invalid max_replans context value %r",
                    context.get("max_replans"),
                )

    def begin_stage(
        self,
        stage: str,
        phase: str | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> StageGateSession:
        """Fetch snapshot, ensure a committed plan and start the stage."""
        if stage not in STAGE_KEYS:
            raise ValueError(
                f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}"
            )
        ctx = dict(context or {})
        self._apply_context_overrides(ctx)
        scope_ctx = _scope_context(ctx)
        if isinstance(ctx.get("planning_context"), Mapping):
            scope_ctx["planning_context"] = ctx["planning_context"]
        snapshot = self.service.fetch_snapshot(stage, phase, context=scope_ctx)
        plan_result = self.service.ensure_stage_plan(
            stage,
            phase,
            snapshot=snapshot,
            planner=ctx.get("planner"),
            force_replan=bool(ctx.get("force_replan")),
            replan_reason=(
                str(ctx.get("replan_reason")).strip()
                if ctx.get("replan_reason")
                else None
            ),
            planning_context=(
                ctx.get("planning_context")
                if isinstance(ctx.get("planning_context"), Mapping)
                else None
            ),
        )
        effective_snapshot = (
            plan_result.get("snapshot")
            if isinstance(plan_result.get("snapshot"), Mapping)
            else snapshot
        )
        plan = (
            dict(plan_result["plan"])
            if isinstance(plan_result.get("plan"), Mapping)
            else None
        )
        items = [
            dict(item)
            for item in (plan_result.get("items") or ())
            if isinstance(item, Mapping)
        ]
        plan_id = (
            plan_result.get("plan_id")
            or _plan_id(plan)
            or _plan_id(effective_snapshot.get("plan"))
        )
        session = StageGateSession(
            stage=stage,
            phase=phase,
            snapshot=dict(effective_snapshot),
            plan=plan,
            items=items,
            reused=bool(plan_result.get("reused")),
            plan_id=str(plan_id) if plan_id else None,
            snapshot_digest=str(effective_snapshot.get("snapshot_digest") or ""),
            attempts=int(plan_result.get("attempts") or 0),
        )
        self._sessions[(stage, phase)] = session
        self.service._record_event(
            stage=stage,
            phase=phase,
            kind="stage_started",
            plan_id=session.plan_id,
            snapshot_digest_value=session.snapshot_digest or None,
            detail={
                "reused_plan": session.reused,
                "item_count": len(session.items),
            },
        )
        return session

    def finish_stage(
        self,
        stage: str,
        phase: str | None = None,
        session: StageGateSession | None = None,
        outcome: str | None = None,
    ) -> dict[str, Any]:
        """Verify the fresh snapshot completes the stage or fail closed."""
        if stage not in STAGE_KEYS:
            raise ValueError(
                f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}"
            )
        active = session or self._sessions.get((stage, phase))
        fresh = self.service.fetch_snapshot(stage, phase)
        fresh_plan = fresh.get("plan") if isinstance(fresh.get("plan"), Mapping) else None
        plan = fresh_plan or (active.plan if active is not None else None)
        items = [
            dict(item) for item in (fresh.get("items") or ()) if isinstance(item, Mapping)
        ]
        if not items and fresh_plan is None and active is not None and active.items:
            # A snapshot without the just-committed plan must not hide open work.
            items = [dict(item) for item in active.items]
        digest = str(fresh.get("snapshot_digest") or "")
        plan_id = _plan_id(plan) or (active.plan_id if active else None)
        plan_status = (
            str(plan.get("status") or "committed").strip().lower()
            if isinstance(plan, Mapping)
            else ""
        )
        if not isinstance(plan, Mapping) or plan_status != "committed":
            # AC-X-2: a stage boundary cannot complete without a committed
            # plan revision for its stage key.
            self.service._record_event(
                stage=stage,
                phase=phase,
                kind="gate_failed",
                plan_id=plan_id,
                snapshot_digest_value=digest or None,
                detail={"reason": "no_committed_plan"},
            )
            self._sessions.pop((stage, phase), None)
            raise StagePlanError(
                f"stage {stage!r}{f' phase {phase!r}' if phase else ''} has no "
                "committed plan revision; stage is blocked",
                stage=stage,
                phase=phase,
                reason="no_committed_plan",
            )
        unresolved = [
            item
            for item in items
            if str(item.get("status") or "open").strip().lower()
            not in ("done", "superseded")
        ]
        # ``partial`` is a failure outcome at a stage boundary: the stage
        # decorator settles a partial stage as failed, so this gate must treat
        # it the same way instead of recording a completed stage.
        forced_failure = str(outcome or "").strip().lower() in (
            "failed",
            "blocked",
            "unauthorized",
            "cancelled",
            "error",
            "partial",
        )
        if (
            not forced_failure
            and not unresolved
            and not items
            and not str(plan.get("plan_summary") or "").strip()
        ):
            # AC-ADAPT-6 / §6: an empty committed plan is valid only with a
            # stated no-remaining-work rationale.
            self.service._record_event(
                stage=stage,
                phase=phase,
                kind="stage_blocked",
                plan_id=plan_id,
                snapshot_digest_value=digest or None,
                detail={
                    "reason": "empty_plan_without_rationale",
                    "unresolved": [],
                    "plan_id": plan_id,
                },
            )
            self._sessions.pop((stage, phase), None)
            raise StagePlanError(
                f"stage {stage!r}{f' phase {phase!r}' if phase else ''} has an "
                "empty committed plan without a rationale; stage is blocked",
                stage=stage,
                phase=phase,
                reason="stage_blocked",
            )
        if forced_failure or unresolved:
            unresolved_labels = [
                str(item.get("item_key") or item.get("id") or "unknown")
                for item in unresolved
            ]
            detail = {
                "outcome": outcome,
                "unresolved": unresolved_labels,
                "plan_id": plan_id,
            }
            self.service._record_event(
                stage=stage,
                phase=phase,
                kind="stage_blocked",
                plan_id=plan_id,
                snapshot_digest_value=digest or None,
                detail=detail,
            )
            self._sessions.pop((stage, phase), None)
            if unresolved:
                message = (
                    f"stage {stage!r}{f' phase {phase!r}' if phase else ''} is blocked: "
                    f"{len(unresolved)} committed todo(s) are not done: {unresolved_labels}"
                )
            else:
                message = (
                    f"stage {stage!r}{f' phase {phase!r}' if phase else ''} is blocked: "
                    f"outcome was {outcome!r}"
                )
            raise StagePlanError(
                message,
                stage=stage,
                phase=phase,
                reason="stage_blocked",
            )
        self.service._record_event(
            stage=stage,
            phase=phase,
            kind="stage_completed",
            plan_id=plan_id,
            snapshot_digest_value=digest or None,
            detail={"items_done": len(items)},
        )
        self._sessions.pop((stage, phase), None)
        return {
            "status": "completed",
            "stage": stage,
            "phase": phase,
            "plan_id": plan_id,
            "snapshot_digest": digest,
            "items_done": len(items),
        }

    def heartbeat_item(
        self,
        todo_id: str,
        *,
        claim_token: str,
        lease_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Renew a live claim on one staged todo item."""
        return self.service.heartbeat_item(
            todo_id, claim_token=claim_token, lease_seconds=lease_seconds
        )

    def request_replan(
        self,
        stage: str,
        phase: str | None = None,
        *,
        trigger_kind: str,
        trigger_todo_id: str | None = None,
        evidence_refs: Any = (),
        reason: str = "",
        max_replans: int | None = None,
    ) -> dict[str, Any]:
        """Delegate a replan request to the gate service."""
        return self.service.request_replan(
            stage,
            phase,
            trigger_kind=trigger_kind,
            trigger_todo_id=trigger_todo_id,
            evidence_refs=evidence_refs,
            reason=reason,
            max_replans=max_replans,
        )


class _PhaseItemClaimMixin:
    """Shared claim/heartbeat/complete wiring for executor phase gates."""

    gate: TodoStageGate
    stage: str
    _sessions: dict[str, StageGateSession]
    _claims: dict[str, dict[str, dict[str, Any]]]
    _deferred: dict[str, dict[str, list[dict[str, Any]]]]

    @staticmethod
    def _phase_name(phase: Any) -> str:
        return str(getattr(phase, "name", None) or phase or "").strip()

    def _claim_phase_for(self, name: str) -> str | None:
        raise NotImplementedError

    def _session_items(self, name: str) -> list[dict[str, Any]]:
        session = self._sessions.get(name)
        return list(session.items) if session is not None else []

    def _session_snapshot(self, name: str) -> dict[str, Any]:
        session = self._sessions.get(name)
        return dict(session.snapshot) if session is not None else {}

    def _item_ready(self, name: str, item: Mapping[str, Any]) -> bool:
        if _item_status(item) != "open":
            return False
        snapshot = self._session_snapshot(name)
        deps = _item_dependency_keys(item)
        return all(_dependency_done(snapshot, dep) for dep in deps)

    @staticmethod
    def _task_key(task: Any) -> str:
        return str(
            getattr(task, "item_key", "")
            or getattr(task, "tool_name", "")
            or getattr(task, "name", "")
            or "task"
        )

    def _expected_tasks_for_item(self, name: str, item: Mapping[str, Any]) -> int:
        session = self._sessions.get(name)
        phase = getattr(session, "_phase_obj", None) if session is not None else None
        tasks = list(getattr(phase, "tools", None) or ()) if phase is not None else []
        tools_raw = item.get("tools")
        if isinstance(tools_raw, str):
            allowed = {tools_raw}
        elif isinstance(tools_raw, (list, tuple, set)):
            allowed = {str(tool) for tool in tools_raw if str(tool).strip()}
        else:
            allowed = set()
        if allowed:
            matching = [
                task
                for task in tasks
                if str(getattr(task, "tool_name", "") or "") in allowed
            ]
            if matching:
                return len(matching)
        return 1

    def _choose_item(self, name: str, task: Any) -> dict[str, Any] | None:
        items = self._session_items(name)
        if not items:
            return None
        claims = self._claims.setdefault(name, {})
        explicit_key = str(getattr(task, "item_key", "") or "").strip()
        if explicit_key:
            for item in items:
                if str(item.get("item_key") or item.get("id") or "") == explicit_key:
                    return item
        tool = str(getattr(task, "tool_name", "") or "").strip()
        open_items = [
            item
            for item in items
            if _item_status(item) == "open"
            and str(item.get("item_key") or _item_todo_id(item) or "") not in claims
        ]
        if tool:
            matching = [
                item
                for item in open_items
                if tool
                in (
                    [item.get("tools")]
                    if isinstance(item.get("tools"), str)
                    else list(item.get("tools") or ())
                )
            ]
            ready_matching = [item for item in matching if self._item_ready(name, item)]
            if ready_matching:
                return ready_matching[0]
            if matching:
                return matching[0]
        ready = [item for item in open_items if self._item_ready(name, item)]
        if ready:
            return ready[0]
        # An in-progress item claimed by this phase can serve another tool loop.
        for item in items:
            key = str(item.get("item_key") or _item_todo_id(item) or "")
            entry = claims.get(key)
            if entry and not entry.get("finished"):
                claim = entry.get("claim") or {}
                if str(claim.get("item_key") or key) == explicit_key or not explicit_key:
                    return item
        raise TodoNotReadyError(
            f"phase {self._phase_name(name)!r} has no ready committed item for task "
            f"{tool or explicit_key!r}"
        )

    def claim_phase_item(
        self,
        phase: Any,
        task: Any,
        *,
        owner: str | None = None,
    ) -> dict[str, Any] | None:
        name = self._phase_name(phase)
        session = self._sessions.get(name)
        if session is None:
            raise StageGateError(
                f"phase {name!r} was not opened through the todo gate before execution"
            )
        if not session.items:
            return None
        item = self._choose_item(name, task)
        if item is None:
            return None
        item_key = str(item.get("item_key") or _item_todo_id(item) or "")
        todo_id = _item_todo_id(item)
        claims = self._claims.setdefault(name, {})
        existing = claims.get(item_key)
        if existing is not None:
            return dict(existing["claim"])
        if todo_id is None:
            raise TodoNotReadyError(
                f"committed item {item_key!r} has no todo id for claiming"
            )
        claim = self.gate.service.claim_item(
            todo_id,
            item_key=str(item.get("item_key") or "") or None,
            owner=owner or self.gate.owner,
            stage=self.stage,
            phase=self._claim_phase_for(name),
        )
        claim_dict = dict(claim) if isinstance(claim, Mapping) else {"claim": claim}
        claim_dict.setdefault("item_key", item_key)
        if not claim_dict.get("id") and not claim_dict.get("todo_id"):
            claim_dict["id"] = todo_id
        claims[item_key] = {
            "claim": claim_dict,
            "expected": self._expected_tasks_for_item(name, item),
            "finished": False,
        }
        item["status"] = "in_progress"
        item["claim_token"] = claim_dict.get("claim_token")
        return claim_dict

    def heartbeat_phase_item(self, phase: Any, task: Any, claim: Any) -> dict[str, Any]:
        if not isinstance(claim, Mapping):
            return {}
        todo_id = str(claim.get("id") or claim.get("todo_id") or "")
        token = str(claim.get("claim_token") or "")
        if not todo_id or not token:
            return {}
        return self.gate.heartbeat_item(todo_id, claim_token=token)

    def complete_phase_item(
        self,
        phase: Any,
        task: Any,
        claim: Any,
        *,
        outcome: str = "done",
        evidence_refs: Any = (),
        reason: str = "",
    ) -> dict[str, Any]:
        if not isinstance(claim, Mapping):
            return {}
        name = self._phase_name(phase)
        claims = self._claims.setdefault(name, {})
        item_key = str(claim.get("item_key") or "")
        entry = claims.get(item_key)
        todo_id = str(claim.get("id") or claim.get("todo_id") or "")
        if entry is None:
            for key, candidate in claims.items():
                c = candidate.get("claim") or {}
                if str(c.get("id") or c.get("todo_id") or "") == todo_id:
                    item_key, entry = key, candidate
                    break
        refs = list(evidence_refs or ())
        normalized = str(outcome or "done").strip().lower()
        if normalized not in ("done", "failed", "blocked"):
            normalized = "failed"
        if entry is None:
            entry = {
                "claim": dict(claim),
                "expected": 1,
                "finished": False,
                "results": [],
            }
            claims[item_key or todo_id] = entry
        results = entry.setdefault("results", [])
        results.append(
            {
                "outcome": normalized,
                "evidence_refs": refs,
                "reason": reason,
            }
        )
        if len(results) < int(entry.get("expected") or 1):
            return {
                "deferred": True,
                "todo_id": todo_id,
                "tasks_completed": len(results),
                "expected_tasks": int(entry.get("expected") or 1),
            }
        combined_outcome = "done"
        combined_refs: list[Any] = []
        reasons: list[str] = []
        for result in results:
            if result["outcome"] != "done":
                combined_outcome = "blocked" if result["outcome"] == "blocked" else "failed"
            for ref in result["evidence_refs"]:
                if ref not in combined_refs:
                    combined_refs.append(ref)
            if result.get("reason"):
                reasons.append(str(result["reason"]))
        token = str(claim.get("claim_token") or "")
        if not todo_id:
            raise StageGateError("claim has no todo id for completion")
        try:
            completed = self.gate.service.complete_item(
                todo_id,
                claim_token=token,
                outcome=combined_outcome,
                evidence_refs=combined_refs,
                reason="; ".join(reasons),
                stage=self.stage,
                phase=self._claim_phase_for(name),
            )
        except Exception:
            # The service refused completion (for example an evidence gap);
            # roll back the appended task result so a retry is not counted as
            # an extra task and cannot prematurely satisfy ``expected``.
            results.pop()
            raise
        entry["finished"] = True
        for item in self._session_items(name):
            if _item_todo_id(item) == todo_id:
                item["status"] = "done" if combined_outcome == "done" else "blocked"
                item["outcome"] = combined_outcome
                item.pop("claim_token", None)
                break
        return dict(completed) if isinstance(completed, Mapping) else {"completion": completed}


class AdaptivePhaseGate(_PhaseItemClaimMixin):
    """Per-phase hook for ``AdaptivePlanExecutor`` (scan sub-stages)."""

    def __init__(
        self,
        gate: TodoStageGate,
        *,
        context: Mapping[str, Any] | None = None,
        stage: str = "scan",
    ) -> None:
        self.gate = gate
        self.stage = stage
        self.context = dict(context or {})
        self._sessions = {}
        self._claims = {}
        self._deferred = {}

    def _claim_phase_for(self, name: str) -> str:
        return name

    @staticmethod
    def _phase_name(phase: Any) -> str:
        return str(getattr(phase, "name", None) or phase or "").strip()

    def begin_phase(self, phase: Any) -> StageGateSession:
        name = self._phase_name(phase)
        if not name:
            raise StageGateError("adaptive phase is missing a name for the todo gate")
        ctx = dict(self.context)
        phase_tools_raw = getattr(phase, "tools", None) or ()
        tools = [
            str(getattr(task, "tool_name", "") or "")
            for task in phase_tools_raw
            if getattr(task, "tool_name", "")
        ]
        task_specs = [
            {
                "tool": str(getattr(task, "tool_name", "") or ""),
                "depends_on": [
                    str(dep)
                    for dep in (getattr(task, "depends_on", None) or ())
                    if str(dep).strip()
                ],
                "required": bool(getattr(task, "required", False)),
                "priority": getattr(task, "priority", 100),
                "item_key": str(getattr(task, "item_key", "") or ""),
            }
            for task in phase_tools_raw
        ]
        task_dependencies = {
            str(getattr(task, "tool_name", "") or "task"): [
                str(dep)
                for dep in (getattr(task, "depends_on", None) or ())
                if str(dep).strip()
            ]
            for task in phase_tools_raw
        }
        is_replan = "_replan_" in name
        base_phase = name.split("_replan_", 1)[0]
        phase_depends_on = [
            str(dep)
            for dep in (getattr(phase, "depends_on", None) or ())
            if str(dep).strip()
        ]
        planning_context: dict[str, Any] = {
            "phase": name,
            "description": str(getattr(phase, "description", "") or ""),
            "activation_reason": str(getattr(phase, "activation_reason", "") or ""),
            "tools": tools,
            "depends_on": phase_depends_on,
            "phase_depends_on": phase_depends_on,
            "task_dependencies": task_dependencies,
            "tasks": task_specs,
        }
        if is_replan:
            replan_reason = str(
                self.context.get("replan_reason")
                or f"replan of phase {base_phase}"
            )
            planning_context["replan_of_phase"] = base_phase
            planning_context["replan_reason"] = replan_reason
            ctx["replan_reason"] = replan_reason
        ctx["allowed_phases"] = [base_phase]
        existing_context = ctx.get("planning_context")
        if isinstance(existing_context, Mapping):
            merged = dict(existing_context)
            merged.update(planning_context)
            planning_context = merged
        ctx["planning_context"] = planning_context
        session = self.gate.begin_stage(self.stage, name, ctx)
        session._phase_obj = phase  # type: ignore[attr-defined]
        self._sessions[name] = session
        self._claims[name] = {}
        self._deferred[name] = {}
        return session

    def finish_phase(
        self,
        phase: Any,
        *,
        session: StageGateSession | None = None,
        outcome: str | None = None,
    ) -> dict[str, Any]:
        name = self._phase_name(phase)
        try:
            return self.gate.finish_stage(
                self.stage, name, session=session, outcome=outcome
            )
        finally:
            self._claims.pop(name, None)

    def replan_phase(
        self, plan: Any, phase: Any, findings: Any
    ) -> Any:
        """Request a first-class ``<phase>_replan_<n>`` follow-up phase."""
        from orchestrator_pkg.planning.adaptive_planner import TestingPhase
        from orchestrator_pkg.planning.phases._types import ToolTask

        raw_name = self._phase_name(phase)
        base = raw_name.split("_replan_", 1)[0] if raw_name else ""
        if not base:
            return None
        existing_phases = list(getattr(plan, "phases", None) or ())
        numbers: list[int] = []
        for existing in existing_phases:
            existing_name = self._phase_name(existing)
            prefix = f"{base}_replan_"
            if existing_name.startswith(prefix):
                suffix = existing_name[len(prefix):]
                if suffix.isdigit():
                    numbers.append(int(suffix))
        next_number = max(numbers, default=0) + 1
        if next_number > max(1, int(self.gate.max_replans)):
            raise StagePlanError(
                f"phase {base!r} replan limit reached ({self.gate.max_replans}); "
                "stage is blocked",
                stage=self.stage,
                phase=base,
                reason="replan_exhausted",
            )
        finding_rows = [
            dict(row) for row in (findings or ()) if isinstance(row, Mapping)
        ]
        refs: list[Any] = []
        for finding in finding_rows:
            for key in ("finding_id", "id", "evidence_refs", "artifact_refs"):
                value = finding.get(key)
                if isinstance(value, (list, tuple)):
                    refs.extend(str(entry) for entry in value if entry)
                elif value:
                    refs.append(str(value))
        reason = (
            f"findings from phase {base} triggered replan "
            f"({len(finding_rows)} finding(s))"
        )
        self.gate.service.request_replan(
            self.stage,
            base,
            trigger_kind="phase_finding",
            evidence_refs=refs,
            reason=reason,
            max_replans=self.gate.max_replans,
        )
        self.context["replan_reason"] = reason
        self.context.setdefault("planning_context", {})
        if isinstance(self.context.get("planning_context"), dict):
            self.context["planning_context"]["replan_reason"] = reason
            self.context["planning_context"]["finding_ids"] = [
                str(row.get("finding_id") or row.get("id") or "")
                for row in finding_rows
                if row.get("finding_id") or row.get("id")
            ]
        new_name = f"{base}_replan_{next_number}"
        tools = []
        for task in getattr(phase, "tools", None) or ():
            if isinstance(task, ToolTask):
                tools.append(
                    ToolTask(
                        tool_name=task.tool_name,
                        description=task.description,
                        priority=task.priority,
                        timeout=task.timeout,
                        args_template=list(task.args_template),
                        required=task.required,
                        depends_on=list(task.depends_on),
                        objective_id=task.objective_id,
                    )
                )
        return TestingPhase(
            name=new_name,
            description=str(getattr(phase, "description", "") or ""),
            activation_reason=reason,
            order=int(getattr(phase, "order", 100) or 100) + 10,
            tools=tools,
            depends_on=list(getattr(phase, "depends_on", None) or ()),
        )


class CommittedPlanGate(_PhaseItemClaimMixin):
    """Execute the ready set of an already-committed revision (no new plan)."""

    def __init__(
        self,
        gate: TodoStageGate,
        *,
        stage: str,
        phase: str | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        self.gate = gate
        self.stage = stage
        self.phase = phase
        self.context = dict(context or {})
        self._sessions = {}
        self._claims = {}
        self._deferred = {}

    def _claim_phase_for(self, name: str) -> str | None:
        return self.phase

    def begin_phase(self, phase: Any) -> StageGateSession:
        name = self._phase_name(phase)
        if not name:
            raise StageGateError("adaptive phase is missing a name for the todo gate")
        snap = self.gate.service.fetch_snapshot(
            self.stage, self.phase, context=self.context or None
        )
        plan = snap.get("plan") if isinstance(snap.get("plan"), Mapping) else None
        status = str((plan or {}).get("status") or "").strip().lower()
        if plan is None or status != "committed":
            self.gate.service._record_event(
                stage=self.stage,
                phase=self.phase,
                kind="gate_failed",
                plan_id=_plan_id(plan),
                snapshot_digest_value=snap.get("snapshot_digest"),
                detail={"reason": "no_committed_plan"},
            )
            raise StagePlanError(
                f"stage {self.stage!r} has no committed plan revision; stage is blocked",
                stage=self.stage,
                phase=self.phase,
                reason="no_committed_plan",
            )
        items = [
            dict(item) for item in (snap.get("items") or ()) if isinstance(item, Mapping)
        ]
        session = StageGateSession(
            stage=self.stage,
            phase=self.phase,
            snapshot=dict(snap),
            plan=dict(plan),
            items=items,
            reused=True,
            plan_id=_plan_id(plan),
            snapshot_digest=str(snap.get("snapshot_digest") or ""),
            attempts=0,
        )
        session._phase_obj = phase  # type: ignore[attr-defined]
        self._sessions[name] = session
        self._claims[name] = {}
        self._deferred[name] = {}
        return session

    def finish_phase(
        self,
        phase: Any,
        *,
        session: StageGateSession | None = None,
        outcome: str | None = None,
    ) -> dict[str, Any]:
        name = self._phase_name(phase)
        forced_failure = str(outcome or "").strip().lower() in (
            "failed",
            "blocked",
            "unauthorized",
            "cancelled",
            "error",
            "partial",
        )
        fresh = self.gate.service.fetch_snapshot(self.stage, self.phase)
        statuses = {}
        for item in list(fresh.get("items") or ()) + list(fresh.get("open_todos") or ()):
            if isinstance(item, Mapping):
                todo_id = _item_todo_id(item)
                if todo_id:
                    statuses[todo_id] = _item_status(item)
        claimed = [
            str((entry.get("claim") or {}).get("id") or (entry.get("claim") or {}).get("todo_id") or "")
            for entry in (self._claims.get(name) or {}).values()
            if entry.get("finished")
        ]
        claimed = [todo_id for todo_id in claimed if todo_id]
        # Every committed item must be done: unclaimed open items cannot be
        # skipped just because no claim was ever taken for them.
        session_obj = session or self._sessions.get(name)
        raw_items = fresh.get("items") or (
            getattr(session_obj, "items", None) if session_obj is not None else None
        ) or ()
        committed = [
            todo_id
            for item in raw_items
            if isinstance(item, Mapping)
            for todo_id in [_item_todo_id(item)]
            if todo_id
        ]
        targeted = list(dict.fromkeys([*committed, *claimed])) or claimed
        unresolved = [
            todo_id
            for todo_id in targeted
            if statuses.get(todo_id) not in ("done", "superseded")
        ]
        plan_id = _plan_id(fresh.get("plan")) or (
            session_obj.plan_id if session_obj is not None else None
        )
        digest = str(fresh.get("snapshot_digest") or "")
        if forced_failure or unresolved:
            self.gate.service._record_event(
                stage=self.stage,
                phase=self.phase,
                kind="stage_blocked",
                plan_id=plan_id,
                snapshot_digest_value=digest or None,
                detail={
                    "outcome": outcome,
                    "unresolved": unresolved,
                    "plan_id": plan_id,
                },
            )
            raise StagePlanError(
                f"stage {self.stage!r} is blocked: committed todo outcomes are incomplete",
                stage=self.stage,
                phase=self.phase,
                reason="stage_blocked",
            )
        self.gate.service._record_event(
            stage=self.stage,
            phase=self.phase,
            kind="stage_completed",
            plan_id=plan_id,
            snapshot_digest_value=digest or None,
            detail={"items_done": len(targeted)},
        )
        self._claims.pop(name, None)
        return {
            "status": "completed",
            "stage": self.stage,
            "phase": self.phase,
            "plan_id": plan_id,
            "snapshot_digest": digest,
            "items_done": len(targeted),
        }


__all__ = [
    "AdaptivePhaseGate",
    "CommittedPlanGate",
    "StageGateSession",
    "TodoStageGate",
]
