"""Autonomous agent work discovery and execution over shared state.

Agents using this loop never talk to each other directly and never wait for a
commander round-trip: they read bounded shared context, claim available work
transactionally from the coordination store, execute it with an injected
executor, and publish the resulting notes / subtasks / assistance requests /
blockers / landed submissions back through the typed API.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any

from coordination.errors import ClaimLostError, CoordinationError, ResourceLimitError
from coordination.models import (
    AssistanceStatus,
    capabilities_match,
    normalise_capabilities,
)
from supervision import contract as work_contract


@dataclass
class ExecutorResult:
    """The outcome an executor asks the worker loop to apply to shared state."""

    notes: list[dict] = field(default_factory=list)
    subtasks: list[dict] = field(default_factory=list)
    assistance: dict | None = None
    blocker: str | None = None
    deliverable_summary: str = ""
    structured_output: dict = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    verification_refs: list[str] = field(default_factory=list)
    releases: bool = False
    progress: dict = field(default_factory=dict)
    progress_note: str = ""
    wait: bool = False
    submission_key: str | None = None


class AutonomousAgent:
    """Discover, claim and execute shared-state coordination work autonomously."""

    max_revisions = 2

    def __init__(
        self,
        api: Any,
        ctx: Any,
        executor: Any,
        *,
        lease_seconds: int = 300,
        max_tasks: int = 20,
        max_iterations: int = 40,
        capabilities: Any = None,
        heartbeat: bool = True,
        clock: Any = None,
    ) -> None:
        self.api = api
        self.ctx = ctx
        self.executor = executor
        self.lease_seconds = lease_seconds
        self.max_tasks = max_tasks
        self.max_iterations = max_iterations
        self.capabilities = (
            normalise_capabilities(capabilities)
            if capabilities is not None
            else list(ctx.capabilities or ())
        )
        self.heartbeat = bool(heartbeat)
        self.clock = clock

    # ── time / result helpers ──────────────────────────────────────────────

    def _now(self, now: float | None = None) -> float:
        if now is not None:
            return float(now)
        if self.clock is not None:
            return float(self.clock() if callable(self.clock) else self.clock)
        store = getattr(self.api, "store", None)
        if store is not None:
            return float(store.now(None))
        import time

        return time.time()

    @staticmethod
    def _outcome(task_id: str | None, outcome: str) -> dict[str, Any]:
        return {
            "task_id": task_id,
            "outcome": outcome,
            "submission": None,
            "reasons": [],
            "notes": [],
            "subtasks": [],
            "assistance": None,
            "blocker": None,
        }

    def _dispatch_contract_errors(self, claimed: dict[str, Any]) -> list[str]:
        """Validate the claimed work item again before the executor runs."""
        errors: list[str] = []
        owner = str(claimed.get("owner_agent_id") or "").strip()
        claim_kind = str(claimed.get("claim_kind") or "owner")
        if not owner:
            errors.append("claimed task has no owner_agent_id")
        elif owner != str(self.ctx.agent_id) and not (
            bool(claimed.get("collaborative")) and claim_kind == "collaborator"
        ):
            errors.append("claimed task owner does not match this worker")
        conditions = list(claimed.get("completion_conditions") or [])
        try:
            work_contract.validate_work_item(
                {
                    "work_item_id": str(claimed.get("task_id") or ""),
                    "engagement_id": str(
                        claimed.get("engagement_id")
                        or getattr(self.ctx, "engagement_id", "")
                        or ""
                    ),
                    "objective_id": str(claimed.get("objective_id") or ""),
                    "owner_agent_id": owner,
                    "role": str(claimed.get("task_type") or "investigation"),
                    "task_type": str(claimed.get("task_type") or "investigation"),
                    "required_capabilities": list(
                        claimed.get("required_capabilities") or []
                    ),
                    "targets": list(claimed.get("targets") or []),
                    "status": str(claimed.get("status") or "RUNNING"),
                    "contract_version": str(claimed.get("contract_version") or ""),
                    "result_schema": str(claimed.get("result_schema") or ""),
                    "completion_conditions": conditions,
                    "question": str(
                        claimed.get("question") or claimed.get("title") or ""
                    ),
                }
            )
        except work_contract.ContractViolation as exc:
            errors.extend(exc.errors)
        return errors

    @staticmethod
    def _coerce_result(value: Any) -> ExecutorResult:
        if isinstance(value, ExecutorResult):
            return value
        if value is None:
            return ExecutorResult()
        if isinstance(value, dict):
            allowed = {f.name for f in fields(ExecutorResult)}
            return ExecutorResult(**{k: v for k, v in value.items() if k in allowed})
        allowed = {f.name for f in fields(ExecutorResult)}
        data = {name: getattr(value, name) for name in allowed if hasattr(value, name)}
        return ExecutorResult(**data)

    @staticmethod
    def _result_dict(result: ExecutorResult, response: dict[str, Any] | None) -> dict[str, Any]:
        """Combined executor-result + submission-response view for revise()."""
        merged: dict[str, Any] = dict(asdict(result))
        if isinstance(response, dict):
            for key, value in response.items():
                merged.setdefault(key, value)
        return merged

    @staticmethod
    def _bound_notes(notes: list[dict[str, Any]], max_chars: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        used = 0
        for note in notes:
            item = dict(note)
            title = str(item.get("title") or "")
            content = str(item.get("content") or "")
            remaining = max_chars - used
            if remaining <= 0:
                break
            cost = len(title) + len(content)
            if cost > remaining:
                allowed = max(0, remaining - len(title))
                if out and allowed < 32:
                    break
                item["content"] = content[:allowed]
                item["truncated"] = True
                cost = len(title) + len(item["content"])
            out.append(item)
            used += cost
        return out

    # ── bounded shared-context read ────────────────────────────────────────

    def read_context(self) -> dict[str, Any]:
        announcements = list(self.api.read_announcements(self.ctx, active_only=True) or [])
        for announcement in announcements:
            if announcement.get("requires_ack") and not announcement.get("acknowledged"):
                self.api.acknowledge_announcement(
                    self.ctx, announcement["announcement_id"]
                )
                announcement["acknowledged"] = True

        assignments = list(self.api.read_assignments(self.ctx) or [])

        limits = self.api.store.limits
        max_notes = int(limits.max_context_notes)
        max_chars = int(limits.max_context_chars)
        raw_notes = list(self.api.read_notes(self.ctx, limit=max_notes) or [])
        other_notes = [
            note
            for note in raw_notes
            if str(note.get("author_agent_id") or "") != str(self.ctx.agent_id)
        ]
        notes = self._bound_notes(other_notes[:max_notes], max_chars)

        available = self.discover_work()

        request_status = AssistanceStatus.OPEN.value
        open_requests = list(
            self.api.read_assistance_requests(self.ctx, status=request_status) or []
        )
        matching_requests = []
        for request in open_requests:
            required = [str(request.get("required_capability") or "")]
            if getattr(self.ctx, "is_commander", False) or capabilities_match(
                required, self.capabilities
            ):
                matching_requests.append(request)

        return {
            "announcements": announcements,
            "assignments": assignments,
            "notes": notes,
            "available_subtasks": available,
            "available_subtask_count": len(available),
            "assistance_requests": matching_requests,
        }

    def discover_work(self) -> list[dict[str, Any]]:
        return list(self.api.find_available_subtasks(self.ctx, limit=100) or [])

    # ── execution ──────────────────────────────────────────────────────────

    def _replan_db_path(self) -> str | None:
        store = getattr(self.api, "store", None)
        backend = getattr(getattr(store, "_database", None), "backend", None)
        backend_path = getattr(backend, "path", None)
        if backend_path and str(backend_path) != ":memory:":
            return str(backend_path)
        return None

    def _record_failure_outcome(
        self, outcome: dict[str, Any], task: dict[str, Any]
    ) -> None:
        """Persist WP2 attempt/request for failed or rejected worker results."""
        kind = str(outcome.get("outcome") or "")
        if kind not in {"rejected", "error", "contract_rejected"}:
            return
        task_id = str(outcome.get("task_id") or task.get("task_id") or "")
        task_row = outcome.get("task")
        if not isinstance(task_row, dict):
            task_row = {}
        objective_id = str(
            task_row.get("objective_id")
            or (task if isinstance(task, dict) else {}).get("objective_id")
            or ""
        ).strip()
        if not task_id or not objective_id or objective_id.lower() == "root":
            return
        from supervision import contract as work_contract
        from supervision.replanning import record_failure_and_replan

        submission = outcome.get("submission")
        submission_id = (
            str(submission.get("submission_id") or "")
            if isinstance(submission, dict)
            else ""
        )
        if kind == "rejected" and submission_id:
            occurrence = f"rejected:{submission_id}"
        elif kind == "rejected":
            reasons = ",".join(str(item) for item in outcome.get("reasons") or [])
            occurrence = f"rejected:{task_id}:{reasons}"
        elif kind == "contract_rejected":
            reasons = ",".join(str(item) for item in outcome.get("reasons") or [])
            occurrence = f"contract_rejected:{task_id}:{reasons}"
        else:
            occurrence = ""
        reason = str(
            outcome.get("error")
            or ", ".join(str(item) for item in outcome.get("reasons") or [])
            or kind
        )
        title = str(task_row.get("title") or task_id)
        task_type = str(task_row.get("task_type") or "investigation")
        targets = [str(item) for item in (task_row.get("targets") or []) if item]
        approach = {
            "hypothesis": title,
            "objective": objective_id,
            "tool": task_type,
            "input_class": task_type,
            "endpoint": targets[0] if targets else "",
            "auth_context": "existing_session",
            "target": targets[0] if targets else "",
        }
        approach["fingerprint"] = work_contract.approach_fingerprint(approach)
        try:
            record_failure_and_replan(
                engagement_id=str(self.ctx.engagement_id),
                objective_id=objective_id,
                work_item_id=task_id,
                agent_id=str(self.ctx.agent_id),
                outcome="rejected" if kind == "rejected" else "failed",
                failure_class=work_contract.classify_failure(
                    "rejected" if kind == "rejected" else "failed",
                    reason=reason,
                ),
                reason=reason,
                observed_result=reason,
                hypothesis=title,
                technique_fingerprint=approach,
                evidence_refs=[f"coord_task:{task_id}"],
                source=f"coordination_worker:{kind}",
                occurrence_key=occurrence,
                org_id=str(self.ctx.org_id),
                db_path=self._replan_db_path(),
            )
        except Exception:
            # Persistence failure must not turn a recorded worker outcome into a
            # different task outcome; the commander tick can still record it.
            pass

    def execute_task(self, task: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        outcome = self._execute_task(task, now=now)
        self._record_failure_outcome(outcome, task)
        return outcome

    def _execute_task(self, task: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        task_id = str(task.get("task_id") if isinstance(task, dict) else task)
        task_data = task if isinstance(task, dict) else {"task_id": task_id}
        try:
            claimed = self.api.claim_subtask(
                self.ctx,
                task_id=task_id,
                lease_seconds=self.lease_seconds,
                now=now,
            )
            if claimed is None:
                return self._outcome(task_id, "claim_lost")

            token = str(claimed.get("claim_token") or "")
            contract_errors = self._dispatch_contract_errors(claimed)
            if contract_errors:
                try:
                    self.api.release_task(
                        self.ctx,
                        task_id,
                        token,
                        reason="contract_rejected",
                        now=now,
                    )
                except CoordinationError:
                    pass
                rejected = self._outcome(task_id, "contract_rejected")
                rejected["reasons"] = contract_errors
                return rejected
            if self.heartbeat:
                self.api.publish_agent_heartbeat(
                    self.ctx, current_task_id=task_id, now=now
                )

            result = self._coerce_result(self.executor(self.ctx, claimed))

            outcome = self._outcome(task_id, "error")

            # 1) progress updates
            if result.progress or result.progress_note:
                self.api.update_task_progress(
                    self.ctx,
                    task_id,
                    token,
                    progress=result.progress or None,
                    note=result.progress_note,
                    now=now,
                )

            # 2) notes
            for note in result.notes or []:
                note_kwargs = dict(note)
                note_kwargs.setdefault("source_task_id", task_id)
                published = self.api.publish_note(self.ctx, now=now, **note_kwargs)
                outcome["notes"].append(published)

            # 3) follow-up subtasks
            for spec in result.subtasks or []:
                item = dict(spec)
                parent = item.pop("parent_task_id", task_id)
                if parent is None:
                    parent = task_id
                objective = item.pop(
                    "objective_id", task_data.get("objective_id")
                )
                origin_note_id = item.pop("origin_note_id", None)
                depend_on_current = bool(item.pop("depend_on_current", False))
                dependencies = list(item.pop("dependencies", None) or [])
                if depend_on_current and task_id not in dependencies:
                    dependencies.append(task_id)
                created_task, _created = self.api.create_subtask(
                    self.ctx,
                    parent_task_id=parent,
                    objective_id=objective,
                    origin_note_id=origin_note_id,
                    dependencies=dependencies or None,
                    now=now,
                    **item,
                )
                outcome["subtasks"].append(created_task)

            # 4) assistance
            if result.assistance:
                assistance = self.api.request_task_assistance(
                    self.ctx, task_id, token, now=now, **result.assistance
                )
                outcome["outcome"] = "assistance"
                outcome["assistance"] = assistance
                outcome["request"] = assistance.get("request")
                outcome["follow_up_task"] = assistance.get("follow_up_task")
                outcome["task"] = assistance.get("task")
                return outcome

            # 5) blocker
            if result.blocker:
                updated = self.api.report_task_blocker(
                    self.ctx,
                    task_id,
                    token,
                    reason=result.blocker,
                    evidence_refs=result.evidence_refs,
                    now=now,
                )
                outcome["outcome"] = "blocked"
                outcome["blocker"] = result.blocker
                outcome["task"] = updated
                return outcome

            # 6) handoff / release
            if result.releases:
                updated = self.api.release_task(
                    self.ctx, task_id, token, reason="handoff", now=now
                )
                outcome["outcome"] = "released"
                outcome["task"] = updated
                return outcome

            # 7) landed submission + optional revision loop
            current = result
            attempt = 0
            used_keys: list[str] = []
            while True:
                key = current.submission_key
                if key is not None and key in used_keys:
                    suffix = attempt + 1
                    key = f"{key}#retry{suffix}"
                    while key in used_keys:
                        suffix += 1
                        key = f"{current.submission_key}#retry{suffix}"
                if key is not None:
                    used_keys.append(key)

                response = self.api.submit_landed_work(
                    self.ctx,
                    task_id,
                    token,
                    deliverable_summary=current.deliverable_summary,
                    structured_output=current.structured_output or {},
                    evidence_refs=current.evidence_refs,
                    finding_ids=current.finding_ids,
                    verification_refs=current.verification_refs,
                    submission_key=key,
                    now=now,
                )
                outcome["submission"] = response.get("submission")
                outcome["task"] = response.get("task")
                reasons = list(response.get("reasons") or [])
                outcome["reasons"] = reasons
                if response.get("accepted"):
                    outcome["outcome"] = "accepted"
                    return outcome

                if attempt >= self.max_revisions:
                    outcome["outcome"] = "rejected"
                    return outcome
                revise = getattr(self.executor, "revise", None)
                if not callable(revise):
                    outcome["outcome"] = "rejected"
                    return outcome

                previous = current
                revised = revise(
                    claimed, self._result_dict(current, response), reasons
                )
                attempt += 1
                if revised is None:
                    outcome["outcome"] = "rejected"
                    return outcome
                current = self._coerce_result(revised)
                if current.submission_key is None:
                    current.submission_key = previous.submission_key

        except ResourceLimitError as exc:
            outcome = self._outcome(task_id, "backpressure")
            outcome["error"] = str(exc)
            return outcome
        except ClaimLostError as exc:
            outcome = self._outcome(task_id, "claim_lost")
            outcome["error"] = str(exc)
            return outcome
        except CoordinationError as exc:
            outcome = self._outcome(task_id, "error")
            outcome["error"] = str(exc)
            return outcome

    def run_once(self, now: float | None = None) -> dict[str, Any] | None:
        try:
            claimed = self.api.claim_subtask(
                self.ctx, lease_seconds=self.lease_seconds, now=now
            )
        except ResourceLimitError as exc:
            outcome = self._outcome(None, "backpressure")
            outcome["error"] = str(exc)
            return outcome
        except ClaimLostError as exc:
            outcome = self._outcome(None, "claim_lost")
            outcome["error"] = str(exc)
            return outcome
        except CoordinationError as exc:
            outcome = self._outcome(None, "error")
            outcome["error"] = str(exc)
            return outcome
        if claimed is None:
            return None
        return self.execute_task(claimed, now=now)

    def run(
        self, *, max_tasks: int | None = None, now: float | None = None
    ) -> list[dict[str, Any]]:
        budget = self.max_tasks if max_tasks is None else max_tasks
        try:
            budget = int(budget)
        except (TypeError, ValueError):
            budget = self.max_tasks
        results: list[dict[str, Any]] = []
        executed = 0
        iterations = 0
        while iterations < int(self.max_iterations):
            if budget is not None and executed >= budget:
                break
            iterations += 1
            result = self.run_once(now=now)
            if result is None:
                break
            results.append(result)
            outcome = result.get("outcome")
            if outcome == "backpressure":
                break
            if outcome != "claim_lost":
                executed += 1
        return results

    def heartbeat_only(self, now: float | None = None) -> dict[str, Any]:
        return self.api.publish_agent_heartbeat(self.ctx, now=now)


__all__ = ["AutonomousAgent", "ExecutorResult"]
