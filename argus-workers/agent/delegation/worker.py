"""Sequential TaskWorker: one subtask at a time, Refiner after each terminal result.

Tasks are independent and may run concurrently under the graph worker limits
(two tasks have separate rows and locks). Inside one task the order is strict:
only the first non-terminal subtask may start, and only after its declared
dependencies are finished (P-04, P-05).
"""

from __future__ import annotations

import hashlib
import logging
import os
from collections.abc import Callable
from typing import Any, Protocol

from agent.delegation.models import (
    ACTIVE_SUBTASK_STATUSES,
    DelegationError,
    ReflectionExhausted,
    SubtaskStatus,
)
from agent.delegation.reflector import Reflector
from supervision import contract as work_contract

logger = logging.getLogger(__name__)


class SubtaskExecutor(Protocol):
    """Runs the actual action loop for one subtask and returns structured output."""

    def execute(self, request: dict[str, Any]) -> Any:
        ...


Parser = Callable[[Any], dict[str, Any]]


def _default_parser(output: Any) -> dict[str, Any]:
    if not isinstance(output, dict):
        raise DelegationError("structured subtask output must be an object")
    summary = output.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise DelegationError("structured subtask output needs a non-empty summary")
    return output


class TaskWorker:
    """Executes one task's plan sequentially; refinement is a post-subtask hook."""

    def __init__(
        self,
        store: Any,
        executor: SubtaskExecutor,
        *,
        refiner: Any | None = None,
        reporter: Any | None = None,
        reflector: Reflector | None = None,
        parser: Parser | None = None,
        agent_id: str = "delegation-worker",
        replan_db_path: Any = None,
        attempt_limit: int | None = None,
    ) -> None:
        self._store = store
        self._executor = executor
        self._refiner = refiner
        self._reporter = reporter
        self._reflector = reflector or Reflector()
        self._parser = parser or _default_parser
        self.agent_id = str(agent_id or "delegation-worker")
        #: WP2 optional durable replan store path. When omitted, environment
        #: configuration is honoured; standalone tests stay in-memory.
        self.replan_db_path = replan_db_path
        self.attempt_limit = attempt_limit
        self._replan_attempts: dict[str, list[dict[str, Any]]] = {}

    def _effective_replan_db_path(self) -> Any:
        if self.replan_db_path is not None:
            value = str(self.replan_db_path)
            return value or None
        for name in ("ARGUS_REPLAN_DB_PATH", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
            value = str(os.getenv(name) or "").strip()
            if value:
                return value
        return None

    @staticmethod
    def _subtask_approach(
        task: dict[str, Any], subtask: dict[str, Any], objective_id: str
    ) -> dict[str, Any]:
        raw_args = subtask.get("arguments")
        args = dict(raw_args) if isinstance(raw_args, dict) else {}
        tool = str(subtask.get("tool") or subtask.get("work_kind") or "specialist")
        work_kind = str(subtask.get("work_kind") or "specialist")
        input_class = str(
            args.get("input_class")
            or args.get("payload_class")
            or args.get("body_format")
            or work_kind
        )
        endpoint = str(
            args.get("endpoint") or args.get("url") or args.get("target") or ""
        )
        parameter = str(
            args.get("parameter") or args.get("query") or args.get("path") or ""
        )
        auth_context = str(
            args.get("auth_context")
            or args.get("auth")
            or ("authenticated" if args.get("token") else "default")
        )
        target = str(args.get("target") or args.get("url") or "")
        approach = {
            "hypothesis": str(
                subtask.get("title")
                or subtask.get("description")
                or task.get("objective")
                or objective_id
            ),
            "objective": objective_id,
            "tool": tool,
            "input_class": input_class,
            "endpoint": endpoint,
            "parameter": parameter,
            "auth_context": auth_context,
            "target": target,
        }
        approach["fingerprint"] = work_contract.approach_fingerprint(approach)
        return approach

    def _record_failed_subtask(
        self,
        task: dict[str, Any],
        failed: dict[str, Any],
        reason: str,
    ) -> dict[str, Any]:
        """Write one attempt and durable replan request for a failed subtask."""
        context = self._work_context(task, failed)
        objective_id = context["objective_id"]
        if not objective_id or objective_id.lower() == "root":
            return {}
        subtask_id = str(failed.get("id") or context["work_item_id"])
        approach = self._subtask_approach(task, failed, objective_id)
        failure_class = work_contract.classify_failure("failed", reason=reason)
        if failure_class == "none":
            failure_class = "other"
        occurrence = f"delegation:{subtask_id}:{failed.get('retry_count', 0)}"
        path = self._effective_replan_db_path()
        if path is not None:
            from supervision import replanning as replan_service

            recorded = replan_service.record_failure_and_replan(
                engagement_id=context["engagement_id"],
                objective_id=objective_id,
                work_item_id=subtask_id,
                agent_id=self.agent_id,
                outcome="failed",
                failure_class=failure_class,
                reason=reason,
                observed_result=reason,
                hypothesis=str(approach.get("hypothesis") or ""),
                expected_signal=str(task.get("objective") or "")[:2000],
                technique_fingerprint=approach,
                evidence_refs=[f"delegation_subtask:{subtask_id}"],
                source="delegation",
                occurrence_key=occurrence,
                attempt_limit=self.attempt_limit,
                db_path=path,
            )
        else:
            digest = hashlib.sha256(occurrence.encode("utf-8")).hexdigest()[:24]
            attempt_id = f"attempt-{digest}"
            request_id = f"replan-{digest}"
            attempt = {
                "attempt_id": attempt_id,
                "engagement_id": context["engagement_id"],
                "objective_id": objective_id,
                "work_item_id": subtask_id,
                "agent_id": self.agent_id,
                "outcome": "failed",
                "failure_class": failure_class,
                "technique_fingerprint": approach,
                "hypothesis": str(approach.get("hypothesis") or ""),
                "observed_result": reason,
                "replan_request_id": request_id,
            }
            request = {
                "request_id": request_id,
                "engagement_id": context["engagement_id"],
                "objective_id": objective_id,
                "work_item_id": subtask_id,
                "attempt_id": attempt_id,
                "failure_class": failure_class,
                "source": "delegation",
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
        attempts = self._replan_attempts.setdefault(objective_id, [])
        if not any(
            str(item.get("attempt_id"))
            == str((recorded.get("attempt") or {}).get("attempt_id"))
            for item in attempts
        ):
            attempts.append(
                {
                    "attempt_id": str((recorded.get("attempt") or {}).get("attempt_id") or ""),
                    "work_item_id": subtask_id,
                    "hypothesis": str(approach.get("hypothesis") or ""),
                    "fingerprint": str(approach.get("fingerprint") or ""),
                    "outcome": "failed",
                    "technique_fingerprint": approach,
                }
            )
        return {
            "recorded": recorded,
            "attempt": recorded.get("attempt") or {},
            "request": recorded.get("request") or {},
            "attempt_id": str((recorded.get("attempt") or {}).get("attempt_id") or ""),
            "request_id": str((recorded.get("request") or {}).get("request_id") or ""),
            "objective_id": objective_id,
            "work_item_id": subtask_id,
            "approach": approach,
            "limit_reached": bool(recorded.get("limit_reached")),
            "path": path,
            "occurrence": occurrence,
        }

    def _resolve_request(
        self,
        journal: dict[str, Any],
        *,
        alternative_work_item_id: str,
        alternative_approach: dict[str, Any],
        note: str,
    ) -> dict[str, Any]:
        request_id = str(journal.get("request_id") or "")
        path = journal.get("path")
        request = dict(journal.get("request") or {})
        resolved: dict[str, Any] = {}
        if request_id and path is not None:
            from supervision import replanning as replan_service

            try:
                resolved = replan_service.resolve_replan_request(
                    request_id,
                    alternative_work_item_id=alternative_work_item_id,
                    alternative_approach=alternative_approach,
                    resolution_note=note[:2000],
                    db_path=path,
                )
                request = dict(resolved.get("request") or request)
            except Exception as exc:  # noqa: BLE001 - keep the request open
                logger.warning(
                    "Delegation replan resolution rejected for %s: %s",
                    request_id,
                    exc,
                )
                return {
                    "request_id": request_id,
                    "request": request,
                    "attempt_id": journal.get("attempt_id"),
                    "alternative_work_item_id": "",
                    "alternative_approach": alternative_approach,
                    "resolved": False,
                    "error": str(exc),
                }
        else:
            request.update(
                {
                    "status": "resolved",
                    "decision": "alternative",
                    "next_work_item_id": alternative_work_item_id,
                    "alternative_fingerprint": str(
                        alternative_approach.get("fingerprint") or ""
                    ),
                    "resolution_note": note[:2000],
                }
            )
        return {
            "request_id": request_id,
            "request": request,
            "attempt_id": journal.get("attempt_id"),
            "alternative_work_item_id": alternative_work_item_id,
            "alternative_approach": alternative_approach,
            "resolved": True,
        }

    def _fallback_alternative(
        self,
        task: dict[str, Any],
        failed: dict[str, Any],
        journal: dict[str, Any],
        refiner_outcome: dict[str, Any],
    ) -> dict[str, Any]:
        """Use the refiner's new subtask or create one distinct fallback."""
        if not journal or journal.get("limit_reached"):
            return {
                "alternative_work_item_id": "",
                "resolved": False,
                "limit_reached": bool(journal.get("limit_reached")),
            }
        task_id = str(task.get("id") or failed.get("task_id") or "")
        failed_id = str(failed.get("id") or journal.get("work_item_id") or "")
        attempt_id = str(journal.get("attempt_id") or "")
        request_id = str(journal.get("request_id") or "")
        failed_approach = dict(journal.get("approach") or {})
        objective_id = str(journal.get("objective_id") or "")
        attempts = list(self._replan_attempts.get(objective_id, []))
        prior_attempts = [
            {
                "hypothesis": str(item.get("hypothesis") or ""),
                "objective": objective_id,
                "tool": str(
                    (item.get("technique_fingerprint") or {}).get("tool") or ""
                ),
                "input_class": str(
                    (item.get("technique_fingerprint") or {}).get("input_class") or ""
                ),
                "endpoint": str(
                    (item.get("technique_fingerprint") or {}).get("endpoint") or ""
                ),
                "parameter": str(
                    (item.get("technique_fingerprint") or {}).get("parameter") or ""
                ),
                "auth_context": str(
                    (item.get("technique_fingerprint") or {}).get("auth_context") or ""
                ),
                "target": str(
                    (item.get("technique_fingerprint") or {}).get("target") or ""
                ),
                "fingerprint": str(item.get("fingerprint") or ""),
            }
            for item in attempts
            if isinstance(item, dict)
        ]
        rows_before = []
        if hasattr(self._store, "find_subtasks"):
            try:
                rows_before = list(self._store.find_subtasks(task_id) or [])
            except Exception:
                rows_before = []
        before_ids = {str(row.get("id")) for row in rows_before}

        def _row_approach(row: dict[str, Any]) -> dict[str, Any]:
            approach = self._subtask_approach(task, row, objective_id)
            approach["work_item_id"] = str(row.get("id") or "")
            approach["fingerprint"] = work_contract.approach_fingerprint(approach)
            return approach

        # 1) Accept a refiner-proposed new subtask only when it names the failed
        # attempt and passes the shared distinct-approach contract.
        if refiner_outcome.get("applied"):
            for row in refiner_outcome.get("subtasks") or rows_before:
                if str(row.get("id")) in before_ids:
                    continue
                text = f"{row.get('title') or ''} {row.get('description') or ''}"
                if attempt_id and attempt_id not in text and failed_id not in text:
                    continue
                approach = _row_approach(row)
                try:
                    work_contract.validate_alternative_approach(
                        approach,
                        prior_attempts,
                        failed_attempt=failed_approach,
                    )
                except work_contract.ContractViolation:
                    continue
                resolved = self._resolve_request(
                    journal,
                    alternative_work_item_id=str(row.get("id") or ""),
                    alternative_approach=approach,
                    note=(
                        f"refiner added {row.get('id')} naming failed attempt "
                        f"{attempt_id}"
                    ),
                )
                return resolved

        # 2) The refiner failed, returned no patch, or proposed the same
        # technique: create one concrete fallback work item via the existing
        # plan patch path so the failure is not a dead end.
        if not hasattr(self._store, "apply_plan") or not task_id:
            return {
                "alternative_work_item_id": "",
                "resolved": False,
                "limit_reached": False,
                "reason": "store cannot apply a fallback plan patch",
            }
        raw_args = failed.get("arguments")
        failed_args = dict(raw_args) if isinstance(raw_args, dict) else {}
        failed_tool = str(failed.get("tool") or "specialist")
        title = str(failed.get("title") or objective_id or "work item")[:120]
        base_tool = "httpx" if failed_tool.lower() not in ("httpx", "") else "curl"
        base_endpoint = str(
            failed_approach.get("endpoint") or failed_args.get("endpoint") or ""
        )
        alternative: dict[str, Any] | None = None
        for index in range(4):
            alt = {
                "hypothesis": (
                    f"Alternative approach for '{title}' after failed attempt "
                    f"{attempt_id}: use {base_tool if index == 0 else base_tool + f'-variant-{index + 1}'} "
                    "with a different input class and endpoint parameter"
                ),
                "objective": objective_id,
                "tool": base_tool if index == 0 else f"{base_tool}-variant-{index + 1}",
                "input_class": "alternate_payload_form" if index == 0 else f"alternate_payload_form_{index + 1}",
                "endpoint": (
                    f"{base_endpoint}#alternate"
                    if base_endpoint and index == 0
                    else f"alternate-endpoint-{index + 1}"
                ),
                "parameter": f"alternate_parameter_{index + 1}",
                "auth_context": "fresh_session",
                "target": str(failed_approach.get("target") or failed_args.get("target") or ""),
            }
            alt["fingerprint"] = work_contract.approach_fingerprint(alt)
            try:
                work_contract.validate_alternative_approach(
                    alt,
                    prior_attempts,
                    failed_attempt=failed_approach,
                )
            except work_contract.ContractViolation:
                continue
            alternative = alt
            break
        if alternative is None:
            blocked: dict[str, Any] = {}
            if request_id and journal.get("path") is not None:
                from supervision.replanning import block_request_without_alternative

                try:
                    blocked = block_request_without_alternative(
                        request_id,
                        reason="no distinct alternative approach candidate",
                        db_path=journal.get("path"),
                    )
                except Exception as exc:  # noqa: BLE001 - keep request visible
                    logger.warning(
                        "Delegation exhausted blocker failed for %s: %s",
                        request_id,
                        exc,
                    )
            return {
                "alternative_work_item_id": "",
                "resolved": False,
                "limit_reached": False,
                "reason": "no distinct alternative approach candidate",
                "request": blocked.get("request") or journal.get("request") or {},
                "blocker_id": str(
                    ((blocked.get("blocker") or {}).get("blocker_id")) or ""
                ),
            }
        try:
            from agent.delegation.patch import apply_patch, plan_items

            arguments = dict(failed_args)
            arguments.update(
                {
                    "input_class": alternative["input_class"],
                    "payload_class": alternative["input_class"],
                    "endpoint": alternative["endpoint"],
                    "parameter": alternative["parameter"],
                    "auth_context": alternative["auth_context"],
                    "replan_request_id": request_id,
                    "failed_attempt_id": attempt_id,
                }
            )
            alt_title = f"Alternative approach: {title}"[:200]
            alt_description = (
                f"Different technique for failed subtask {failed_id}; failed attempt "
                f"{attempt_id}; replan request {request_id}; fingerprint "
                f"{alternative['fingerprint']}. Approach: {alternative['hypothesis']}. "
                f"Tool: {alternative['tool']}; input class: {alternative['input_class']}; "
                f"endpoint: {alternative['endpoint']}; parameter: "
                f"{alternative['parameter']}; auth context: {alternative['auth_context']}."
            )[:4000]
            current_rows = list(self._store.find_subtasks(task_id) or rows_before)
            operations = [
                {
                    "op": "ADD",
                    "title": alt_title,
                    "description": alt_description,
                    "tool": alternative["tool"],
                    "arguments": arguments,
                    "work_kind": str(failed.get("work_kind") or "specialist"),
                }
            ]
            patch_result = apply_patch(plan_items(current_rows), operations)
            persisted = self._store.apply_plan(
                task_id,
                patch_result.items,
                trigger_subtask_id=failed_id,
                rationale=(
                    f"replan request {request_id} after failed attempt {attempt_id}"
                ),
                operations=patch_result.operations,
                expected_statuses={
                    str(row.get("id")): str(row.get("status")) for row in current_rows
                },
            )
            before_current_ids = {str(row.get("id")) for row in current_rows}
            new_row = next(
                (
                    row
                    for row in persisted.get("subtasks") or []
                    if str(row.get("id")) not in before_current_ids
                ),
                None,
            )
            if new_row is None:
                return {
                    "alternative_work_item_id": "",
                    "resolved": False,
                    "limit_reached": False,
                    "reason": "fallback patch created no new subtask",
                }
            new_id = str(new_row.get("id") or "")
            resolved = self._resolve_request(
                journal,
                alternative_work_item_id=new_id,
                alternative_approach=alternative,
                note=(
                    f"delegation created fallback subtask {new_id} naming failed "
                    f"attempt {attempt_id} after the refiner did not supply a valid "
                    "alternative"
                ),
            )
            resolved["fallback_subtask"] = new_row
            resolved["fallback_used"] = True
            return resolved
        except Exception as exc:  # noqa: BLE001 - request remains durable open
            logger.warning(
                "Delegation fallback alternative failed for task %s subtask %s: %s",
                task_id,
                failed_id,
                exc,
            )
            return {
                "alternative_work_item_id": "",
                "resolved": False,
                "limit_reached": False,
                "error": str(exc),
            }

    @staticmethod
    def _work_context(task: dict[str, Any], subtask: dict[str, Any]) -> dict[str, str]:
        return {
            "engagement_id": str(
                task.get("engagement_id") or subtask.get("engagement_id") or ""
            ),
            "objective_id": str(
                subtask.get("objective_id") or task.get("objective_id") or ""
            ),
            "work_item_id": str(subtask.get("id") or ""),
            "owner_agent_id": str(
                subtask.get("owner_agent_id")
                or task.get("owner_agent_id")
                or ""
            ),
        }

    @classmethod
    def _validate_dispatch(
        cls, task: dict[str, Any], subtask: dict[str, Any]
    ) -> None:
        context = cls._work_context(task, subtask)
        conditions = list(
            subtask.get("acceptance_conditions")
            or subtask.get("completion_conditions")
            or []
        )
        if not conditions and subtask.get("completion_condition"):
            conditions = [
                {
                    "type": "completion_condition",
                    "description": str(subtask["completion_condition"]),
                }
            ]
        try:
            work_contract.validate_work_item(
                {
                    "work_item_id": context["work_item_id"],
                    "engagement_id": context["engagement_id"],
                    "objective_id": context["objective_id"],
                    "owner_agent_id": context["owner_agent_id"],
                    "role": "specialist",
                    "task_type": str(subtask.get("work_kind") or "specialist"),
                    "required_capabilities": [],
                    "targets": [],
                    "status": "running",
                    "contract_version": str(
                        subtask.get("contract_version")
                        or task.get("contract_version")
                        or ""
                    ),
                    "result_schema": str(
                        subtask.get("result_schema")
                        or task.get("result_schema")
                        or ""
                    ),
                    "acceptance_conditions": conditions,
                    "question": str(subtask.get("title") or subtask.get("description") or ""),
                }
            )
        except work_contract.ContractViolation as exc:
            raise DelegationError(
                "work item cannot be dispatched under the work contract: "
                + "; ".join(exc.errors)
            ) from exc

    @classmethod
    def _validated_result(
        cls, raw: Any, task: dict[str, Any], subtask: dict[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise DelegationError("structured subtask result must be an object")
        context = cls._work_context(task, subtask)
        payload = dict(raw)
        for key, value in context.items():
            if not payload.get(key) and value:
                payload[key] = value
        if not payload.get("contract_version"):
            payload["contract_version"] = str(
                subtask.get("contract_version")
                or task.get("contract_version")
                or ""
            )
        if not payload.get("result_schema"):
            payload["result_schema"] = str(
                subtask.get("result_schema")
                or task.get("result_schema")
                or ""
            )
        try:
            return work_contract.validate_result(payload, context=context)
        except work_contract.ContractViolation as exc:
            raise DelegationError(
                "subtask result violates the work contract: "
                + "; ".join(exc.errors)
            ) from exc

    def step(
        self,
        task_id: str,
        *,
        intelligence: Any | None = None,
    ) -> dict[str, Any]:
        """Run one subtask (or finalize the task when the plan is exhausted).

        ``intelligence`` is the dispatcher-built shared engagement context for
        this run. It travels with the subtask request so the executor can pass
        it to specialists; it carries no write authority.
        """
        task = self._store.find_task(task_id)
        if task is None:
            raise DelegationError(f"task {task_id} does not exist")
        try:
            subtask, reason = self._store.claim_next_subtask(
                task_id, agent_id=self.agent_id
            )
        except TypeError:
            subtask, reason = self._store.claim_next_subtask(task_id)
        if subtask is None:
            if reason == "all_terminal":
                return self.finish(task_id)
            return {"status": reason, "subtask": None}

        request = {
            "task": task,
            "subtask": subtask,
            "dependencies": self._dependency_results(task_id, subtask),
            "prior_actions": self._store.find_actions(subtask["id"]),
            "intelligence": intelligence,
        }
        try:
            assigned = str(subtask.get("owner_agent_id") or "").strip()
            if assigned and assigned != self.agent_id:
                raise DelegationError(
                    "subtask owner does not match this worker: "
                    f"owner={assigned!r}, worker={self.agent_id!r}"
                )
            self._validate_dispatch(task, subtask)
            raw = self._executor.execute(request)
            parsed = self._reflector.parse_or_repair(
                raw,
                self._parser,
                context={"subtask_id": subtask["id"], "task_id": task_id},
            ).value
            outcome = self._validated_result(parsed, task, subtask)
        except ReflectionExhausted as exc:
            failed = self._store.transition_subtask(
                subtask["id"],
                SubtaskStatus.FAILED,
                last_error=str(exc),
                increment_retry=True,
            )
            return self._failed_step_outcome(task, task_id, failed, str(exc))
        except Exception as exc:
            # An executor/repair-agent failure is a terminal subtask failure, not
            # a silent RUNNING row: record it explicitly and let the Refiner see it.
            reason = f"{type(exc).__name__}: {exc}"
            failed = self._store.transition_subtask(
                subtask["id"],
                SubtaskStatus.FAILED,
                last_error=reason,
                increment_retry=True,
            )
            return self._failed_step_outcome(task, task_id, failed, reason)

        completed = self._store.transition_subtask(
            subtask["id"],
            SubtaskStatus.FINISHED,
            result=outcome,
            result_ref=outcome.get("result_ref"),
            message_chain_ref=outcome.get("message_chain_ref")
            or subtask.get("message_chain_ref"),
        )
        self._after_terminal(task_id, completed)
        return {"status": "subtask_finished", "subtask": completed}

    def _failed_step_outcome(
        self,
        task: dict[str, Any],
        task_id: str,
        failed: dict[str, Any],
        reason: str,
    ) -> dict[str, Any]:
        """Record the failure, ask the refiner, then ensure a distinct replan."""
        journal = self._record_failed_subtask(task, failed, reason)
        refiner_outcome = self._after_terminal(task_id, failed, replan=journal or None)
        replan = self._fallback_alternative(
            task, failed, journal, refiner_outcome or {}
        )
        outcome: dict[str, Any] = {
            "status": "failed",
            "subtask": failed,
            "reason": reason,
        }
        if journal:
            outcome["attempt"] = journal.get("attempt")
            outcome["replan_request"] = replan.get("request") or journal.get("request")
            outcome["replan_request_id"] = journal.get("request_id")
            outcome["attempt_id"] = journal.get("attempt_id")
        if replan:
            outcome["replan"] = replan
            if replan.get("alternative_work_item_id"):
                outcome["alternative_work_item_id"] = replan[
                    "alternative_work_item_id"
                ]
            if replan.get("limit_reached"):
                outcome["limit_reached"] = True
        return outcome

    def run(self, task_id: str, *, max_steps: int = 50) -> dict[str, Any]:
        """Drive the task to a terminal state or an explicit wait."""
        outcome: dict[str, Any] = {"status": "not_started"}
        for _ in range(max_steps):
            outcome = self.step(task_id)
            if outcome["status"] == "failed":
                replan = outcome.get("replan") or {}
                if outcome.get("alternative_work_item_id") and not outcome.get(
                    "limit_reached"
                ):
                    # The failed attempt produced concrete alternative work;
                    # continue instead of stopping at a dead end.
                    continue
                return outcome
            if outcome["status"] in (
                "task_finished",
                "waiting_in_progress",
                "dependency_blocked",
                "empty_plan",
            ):
                return outcome
        return outcome

    def finish(self, task_id: str) -> dict[str, Any]:
        """Finalize a fully terminal task and assemble its report once."""
        task = self._store.finalize_task(task_id)
        report = None
        if self._reporter is not None:
            report = self._reporter.report(task_id)
        return {"status": "task_finished", "task": task, "report": report}

    def pause_for_input(self, subtask_id: str, question: str) -> dict[str, Any]:
        """Persist an operator question and leave the subtask WAITING (P-13)."""
        if not question or not question.strip():
            raise DelegationError("a question is required to wait for input")
        current = self._store.find_subtask(subtask_id) or {}
        chain = current.get("message_chain_ref") or f"subtask:{subtask_id}:chain"
        return self._store.transition_subtask(
            subtask_id,
            SubtaskStatus.WAITING,
            result={"question": question.strip()},
            message_chain_ref=chain,
        )

    def resume_subtask(self, subtask_id: str, answer: str) -> dict[str, Any]:
        """Resume the same subtask/message chain after operator input (P-13)."""
        if not answer or not answer.strip():
            raise DelegationError("an answer is required to resume a waiting subtask")
        return self._store.transition_subtask(
            subtask_id,
            SubtaskStatus.RUNNING,
            result={"operator_input": answer.strip()},
        )

    def reconcile(self, task_id: str) -> dict[str, Any]:
        """Reconcile interrupted RUNNING subtasks after a restart (P-14)."""
        if self._store.find_task(task_id) is None:
            raise DelegationError(f"task {task_id} does not exist")
        reconciled = self._store.reconcile_stale_subtasks(task_id)
        return {
            "task_id": task_id,
            "reconciled": reconciled,
            "resumable": [
                str(row["id"])
                for row in reconciled
                if row["status"] == SubtaskStatus.CREATED
            ],
        }

    def _dependency_results(
        self, task_id: str, subtask: dict[str, Any]
    ) -> list[dict[str, Any]]:
        depends_on = {str(dep) for dep in subtask.get("depends_on") or []}
        if not depends_on:
            return []
        return [
            row
            for row in self._store.find_subtasks(task_id)
            if str(row["id"]) in depends_on
        ]

    def _after_terminal(
        self,
        task_id: str,
        subtask: dict[str, Any],
        *,
        replan: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Invoke the Refiner after a terminal subtask; a bad patch changes nothing."""
        if self._refiner is None:
            return {"applied": False, "operations": [], "subtasks": []}
        try:
            try:
                outcome = self._refiner.refine_after(
                    task_id,
                    subtask["id"],
                    facts=(subtask.get("result") or {}).get("facts") or [],
                    replan=replan,
                )
            except TypeError as exc:
                if "replan" not in str(exc):
                    raise
                outcome = self._refiner.refine_after(
                    task_id,
                    subtask["id"],
                    facts=(subtask.get("result") or {}).get("facts") or [],
                )
            return outcome if isinstance(outcome, dict) else {"applied": False}
        except Exception as exc:
            # Refinement is advisory: a rejected patch leaves the committed plan
            # intact, and a broken refiner must not undo a finished subtask.
            logger.warning(
                "Refiner patch rejected for task %s after subtask %s: %s",
                task_id,
                subtask["id"],
                exc,
            )
            return {"applied": False, "error": str(exc), "subtasks": []}

    def status(self, task_id: str) -> dict[str, Any]:
        task = self._store.find_task(task_id)
        if task is None:
            raise DelegationError(f"task {task_id} does not exist")
        subtasks = self._store.find_subtasks(task_id)
        return {
            "task": task,
            "subtasks": subtasks,
            "active": [
                row for row in subtasks if row["status"] in ACTIVE_SUBTASK_STATUSES
            ],
        }
