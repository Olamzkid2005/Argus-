"""Single-dispatcher orchestration for bootstrap, reason and explore.

The dispatcher acquires a DB-backed leadership lease per engagement, chooses a
compatible healthy worker under its running limit, claims the work, invokes the
worker with a bounded JSON job, validates the result and commits it through the
store. Workers never claim work, heartbeat a lease or write graph state.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

from control_plane.contracts import (
    DEFAULT_MAX_INTENTS,
    ProtocolError,
    TodoContractProtocolError,
    WorkerTimeoutError,
    WorkerTransportError,
    parse_bootstrap_conclude,
    parse_bootstrap_execute,
    parse_explore_result,
    parse_reason_result,
)
from control_plane.rollout_scope import v2_enabled_for_engagement
from control_plane.scheduler import WorkerView, choose_worker, global_capacity_available
from control_plane.store import (
    ConclusionDeferred,
    LateResult,
    NotLeader,
    PostgresControlPlaneStore,
)
from database.graph_errors import GraphClaimLostError

logger = logging.getLogger(__name__)

#: Only a timeout or a contract violation may invoke a conclude fallback.
#: A crash, a store error or a programming bug must never look like a result.
CONCLUDE_FALLBACK_ERRORS: tuple[type[BaseException], ...] = (ProtocolError, TimeoutError)


class WorkerRunner(Protocol):
    """The dispatcher-facing worker transport (MCP bridge or test double)."""

    def supports(self, task_type: str) -> bool: ...

    def bootstrap(self, job: dict[str, Any], *, conclude: bool = False) -> Any: ...

    def reason(self, job: dict[str, Any]) -> Any: ...

    def explore(self, job: dict[str, Any], *, conclude: bool = False) -> Any: ...


class ControlPlaneDispatcher:
    def __init__(
        self,
        store: PostgresControlPlaneStore,
        runner: WorkerRunner,
        *,
        owner: str = "dispatcher",
        max_global_running: int | None = None,
        max_intents: int = DEFAULT_MAX_INTENTS,
        allow_legacy_intent: bool = False,
    ) -> None:
        self._store = store
        self._runner = runner
        self._owner = owner
        self._max_global_running = max_global_running
        self._max_intents = max_intents
        self._allow_legacy_intent = allow_legacy_intent
        self._leader_token: str | None = None

    @property
    def store(self) -> PostgresControlPlaneStore:
        return self._store

    def acquire_leadership(self, engagement_id: str, *, ttl_seconds: int = 60) -> str:
        lease = self._store.acquire_lease(
            engagement_id, "dispatcher", self._owner, ttl_seconds=ttl_seconds
        )
        if lease is None:
            raise NotLeader(
                f"another dispatcher owns scheduling authority for {engagement_id}"
            )
        self._leader_token = str(lease["token"])
        return self._leader_token

    def require_leadership(self, engagement_id: str) -> None:
        if self._leader_token is None:
            self.acquire_leadership(engagement_id)
            return
        if not self._store.holds_lease(
            engagement_id,
            "dispatcher",
            owner=self._owner,
            token=self._leader_token,
        ):
            raise NotLeader(f"leadership for {engagement_id} was lost")

    def release_leadership(self, engagement_id: str) -> None:
        if self._leader_token is None:
            return
        self._store.release_lease(
            engagement_id, "dispatcher", token=self._leader_token
        )
        self._leader_token = None

    def _parse_explore_contract(
        self, payload: Any, *, engagement_id: str, task_id: str
    ) -> Any:
        """Parse an explore result and audit any todo-contract rejection."""
        try:
            return parse_explore_result(payload)
        except TodoContractProtocolError as exc:
            try:
                self._store.record_todo_contract_rejection(
                    engagement_id,
                    task_id=task_id,
                    reason=str(exc),
                    errors=exc.errors,
                    todo_index=exc.todo_index,
                )
            except Exception as audit_exc:  # audit must not hide the rejection
                logger.warning(
                    "could not record todo contract rejection for audit: %s",
                    audit_exc,
                )
            raise

    def _record_worker_failure(self, worker_id: str, exc: BaseException) -> None:
        """Record a transport/crash failure and fence the worker temporarily.

        A crashed or timed-out worker must not stay schedulable as healthy.
        The next control-plane tick re-registers it when its process is
        available again; a direct dispatcher loop can restore health
        explicitly after restarting the worker.
        """
        if not isinstance(
            exc, (WorkerTransportError, WorkerTimeoutError, TimeoutError)
        ):
            return
        try:
            self._store.set_worker_health(worker_id, healthy=False)
        except Exception:  # noqa: BLE001 - health bookkeeping must not hide the failure
            logger.warning(
                "Could not mark worker %s unhealthy after %s", worker_id, exc,
                exc_info=True,
            )
        logger.error("Worker %s failed: %s", worker_id, exc)

    # ----- scheduling -----

    def _workers(self) -> list[WorkerView]:
        rows = self._store.list_workers()
        return [
            WorkerView(
                worker_id=row["worker_id"],
                task_types=frozenset(row.get("task_types") or []),
                max_running=int(row["max_running"]),
                running=int(row["running"]),
                priority=int(row["priority"]),
                healthy=bool(row["healthy"]),
                unavailable_until=row.get("unavailable_until"),
                warm=int(row["running"]) > 0,
            )
            for row in rows
        ]

    def _select(self, task_type: str) -> WorkerView | None:
        workers = self._workers()
        if not global_capacity_available(
            workers, max_global_running=self._max_global_running
        ):
            return None
        return choose_worker(workers, task_type)

    def tick(self, engagement_id: str) -> str | None:
        """Run at most one protocol step for an engagement."""
        if not v2_enabled_for_engagement(engagement_id):
            # Stage 5 scoped rollout: not allowlisted means the legacy path
            # owns this engagement. Leave it entirely alone — no leadership,
            # no tasks, no cancellation.
            return "not_in_rollout"
        if not self._store.engagement_active(engagement_id):
            self._store.cancel_engagement_tasks(
                engagement_id, "engagement is no longer active"
            )
            if self._leader_token is not None:
                self.release_leadership(engagement_id)
            return "cancelled"

        self.require_leadership(engagement_id)

        if self._store.bootstrap_eligible(engagement_id):
            worker = self._select("bootstrap")
            if worker is not None:
                self.run_bootstrap(engagement_id, worker.worker_id)
                return "bootstrap"
            return "waiting"

        if self._store.reason_trigger(engagement_id):
            worker = self._select("reason")
            if worker is not None:
                self.run_reason(engagement_id, worker.worker_id)
                return "reason"
            return "waiting"

        if self._store.graph_counts(engagement_id)["open_intents"] > 0:
            worker = self._select("explore")
            if worker is not None:
                result = self.run_explore(engagement_id, worker.worker_id)
                return "explore" if result is not None else None
            return "waiting"
        return None

    # ----- bootstrap -----

    def _bootstrap_job(self, engagement_id: str) -> dict[str, Any]:
        snapshot = self._store.reason_snapshot(engagement_id)
        goal = next(
            (row for row in snapshot["goals"] if row["state"] == "open"), None
        )
        return {
            "task_type": "bootstrap",
            "engagement_id": engagement_id,
            "origin": (goal or {}).get("origin")
            or ((goal or {}).get("payload") or {}).get("origin"),
            "goal": (goal or {}).get("payload") or {},
            "hints": [
                (row.get("payload") or {}).get("text", "")
                for row in snapshot["hints"]
            ],
            "expected": {
                "fact": "one non-empty description",
                "complete": "one non-empty description",
            },
        }

    def run_bootstrap(self, engagement_id: str, worker_id: str) -> dict[str, Any] | None:
        reservation = self._store.reserve_bootstrap(engagement_id)
        if reservation is None:
            return None
        job = self._bootstrap_job(engagement_id)
        task = self._store.start_task(engagement_id, "bootstrap", worker_id, request=job)
        try:
            payload = self._runner.bootstrap(job)
            parsed = parse_bootstrap_execute(payload)
        except WorkerTransportError as exc:
            self._record_worker_failure(worker_id, exc)
            self._store.release_bootstrap(
                engagement_id, f"bootstrap worker transport failed: {exc}"
            )
            return self._store.finish_task(
                task["id"], "failed", error=str(exc)
            )
        except CONCLUDE_FALLBACK_ERRORS as first_error:
            self._record_worker_failure(worker_id, first_error)
            current = self._store.get_task(task["id"])
            if current is None or current["status"] != "running":
                return "cancelled"
            try:
                payload = self._runner.bootstrap(job, conclude=True)
                parsed_conclude = parse_bootstrap_conclude(payload)
            except CONCLUDE_FALLBACK_ERRORS as second_error:
                self._record_worker_failure(worker_id, second_error)
                self._store.release_bootstrap(
                    engagement_id,
                    f"bootstrap failed: {first_error}; {second_error}",
                )
                return self._store.finish_task(
                    task["id"],
                    "failed",
                    error=f"{first_error}; conclude: {second_error}",
                )
            except Exception as exc:  # a crashed conclude is not a usable fallback
                logger.exception("bootstrap conclude crashed for %s", engagement_id)
                self._record_worker_failure(worker_id, exc)
                self._store.release_bootstrap(engagement_id, f"conclude crashed: {exc}")
                return self._store.finish_task(task["id"], "failed", error=str(exc))
            try:
                result = self._store.bootstrap_conclude_result(
                    engagement_id, parsed_conclude.fact_description, task_id=task["id"]
                )
            except LateResult as exc:
                logger.warning("bootstrap conclude rejected for %s: %s", engagement_id, exc)
                self._release_bootstrap(engagement_id, str(exc))
                return "cancelled"
            return self._store.finish_task(
                task["id"], "succeeded", result=result, conclusion_written=True
            )
        except Exception as exc:  # crash before a usable session: no fallback
            logger.exception("bootstrap executor failed for %s", engagement_id)
            self._record_worker_failure(worker_id, exc)
            self._store.release_bootstrap(engagement_id, f"bootstrap crashed: {exc}")
            return self._store.finish_task(task["id"], "failed", error=str(exc))
        try:
            result = self._store.bootstrap_execute_result(
                engagement_id,
                parsed.fact_description,
                parsed.complete_description,
                task_id=task["id"],
            )
        except LateResult as exc:
            logger.warning("bootstrap result rejected for %s: %s", engagement_id, exc)
            self._release_bootstrap(engagement_id, str(exc))
            return "cancelled"
        return self._store.finish_task(
            task["id"], "succeeded", result=result, conclusion_written=True
        )

    def _release_bootstrap(self, engagement_id: str, reason: str) -> None:
        """Release a reservation a rejected result can no longer complete."""
        try:
            self._store.release_bootstrap(engagement_id, reason)
        except ProtocolError:
            logger.debug("bootstrap reservation for %s was already gone", engagement_id)

    # ----- reason -----

    def _reason_job(self, engagement_id: str) -> dict[str, Any]:
        snapshot = self._store.reason_snapshot(engagement_id)
        return {
            "task_type": "reason",
            "engagement_id": engagement_id,
            "facts": [
                {
                    "id": str(row["id"]),
                    "description": str((row.get("payload") or {}).get("summary", "")),
                }
                for row in snapshot["facts"]
            ],
            "hints": [
                str((row.get("payload") or {}).get("text", ""))
                for row in snapshot["hints"]
            ],
            "open_intents": [
                {
                    "id": str(row["id"]),
                    "objective": str((row.get("payload") or {}).get("objective", "")),
                }
                for row in snapshot["open_intents"]
            ],
            "overview": self._store.graph_overview(engagement_id),
            "max_intents": self._max_intents,
            "expected": "complete, intents or noop (under the strict contract)",
        }

    def run_reason(self, engagement_id: str, worker_id: str) -> dict[str, Any] | str:
        lease = self._store.acquire_lease(
            engagement_id, "reason", self._owner, ttl_seconds=120
        )
        if lease is None:
            return "leased"
        token = str(lease["token"])
        task = self._store.start_task(
            engagement_id, "reason", worker_id, request={"trigger": "checkpoint"}
        )
        try:
            snapshot = self._store.reason_snapshot(engagement_id)
            job = self._reason_job(engagement_id)
            payload = self._runner.reason(job)
            planner_meta = (
                payload.get("planner") if isinstance(payload, dict) else None
            )
            decision = parse_reason_result(
                payload,
                valid_fact_ids=snapshot["valid_fact_ids"],
                goal_ids=snapshot["goal_ids"],
                open_intent_count=len(snapshot["open_intents"]),
                max_intents=self._max_intents,
                allow_legacy_intent=self._allow_legacy_intent,
                valid_asset_ids=snapshot["valid_asset_ids"],
                valid_intent_ids=snapshot["valid_intent_ids"],
                valid_todo_ids=snapshot["valid_todo_ids"],
                valid_hypothesis_ids=snapshot["valid_hypothesis_ids"],
                valid_finding_ids=snapshot["valid_finding_ids"],
                valid_observation_ids=snapshot["valid_observation_ids"],
                valid_trace_ids=snapshot["valid_trace_ids"],
            )
            if isinstance(planner_meta, dict):
                logger.info(
                    "reason planner engagement=%s status=%s provider=%s model=%s "
                    "failure_class=%s",
                    engagement_id,
                    planner_meta.get("status"),
                    planner_meta.get("provider"),
                    planner_meta.get("model"),
                    planner_meta.get("failure_class"),
                )
            try:
                result = self._store.apply_reason(
                    engagement_id, decision, task_id=task["id"]
                )
            except LateResult as exc:
                logger.warning("reason result rejected for %s: %s", engagement_id, exc)
                return "cancelled"
            checkpoint = self._store.record_reason_checkpoint(
                engagement_id, decision.kind
            )
            finished = self._store.finish_task(task["id"], "succeeded", result=result)
            finished["checkpoint"] = checkpoint
            return finished
        except Exception as exc:  # a failed reason run still advances the checkpoint
            logger.exception("reason task failed for %s", engagement_id)
            self._record_worker_failure(worker_id, exc)
            self._store.record_reason_checkpoint(engagement_id, "failed")
            self._store.finish_task(task["id"], "failed", error=str(exc))
            return "failed"
        finally:
            self._store.release_lease(engagement_id, "reason", token=token)

    # ----- explore -----

    def run_explore(
        self,
        engagement_id: str,
        worker_id: str,
        *,
        lease_seconds: int = 90,
    ) -> dict[str, Any] | str | None:
        from orchestrator_pkg.planning.flags import flag_mode

        if flag_mode("hierarchical_delegation") != "on":
            # The delegation hierarchy is the only explore engine: with the
            # flag off no delegation task may be created and nothing dispatches.
            logger.info(
                "explore dispatch refused for %s: hierarchical delegation is %s",
                engagement_id,
                flag_mode("hierarchical_delegation"),
            )
            return None
        claim = self._store.claim_explore(
            engagement_id, worker_id, lease_seconds=lease_seconds
        )
        if claim is None:
            return None
        task = claim["task"]
        job = claim["job"]
        explore = self._runner.explore
        try:
            if getattr(self._runner, "supports_heartbeat", False):
                payload = explore(
                    job,
                    heartbeat=self._explore_heartbeat(task, lease_seconds),
                )
            else:
                payload = explore(job)
            parsed = self._parse_explore_contract(
                payload, engagement_id=engagement_id, task_id=str(task["id"])
            )
        except GraphClaimLostError as exc:
            # The claim died mid-run (heartbeat or cancellation): stop the
            # worker path without a conclusion and without a fallback.
            current = self._store.get_task(task["id"])
            if current is not None and current["status"] == "running":
                self._store.fail_explore(task["id"], f"claim lost mid-run: {exc}")
            return "cancelled"
        except WorkerTransportError as exc:
            self._record_worker_failure(worker_id, exc)
            self._store.fail_explore(
                task["id"], f"worker transport failed: {exc}"
            )
            return "failed"
        except CONCLUDE_FALLBACK_ERRORS as first_error:
            self._record_worker_failure(worker_id, first_error)
            current = self._store.get_task(task["id"])
            if current is None or current["status"] != "running":
                return "cancelled"
            if not self._store.engagement_active(engagement_id):
                self._store.cancel_task(task["id"], "engagement is no longer active")
                return "cancelled"
            try:
                payload = self._runner.explore(job, conclude=True)
                parsed = self._parse_explore_contract(
                    payload, engagement_id=engagement_id, task_id=str(task["id"])
                )
            except CONCLUDE_FALLBACK_ERRORS as second_error:
                self._record_worker_failure(worker_id, second_error)
                self._store.fail_explore(
                    task["id"], f"{first_error}; conclude: {second_error}"
                )
                return "failed"
            except Exception as exc:  # a crashed conclude is not a usable fallback
                logger.exception("explore conclude crashed for %s", engagement_id)
                self._record_worker_failure(worker_id, exc)
                self._store.fail_explore(task["id"], f"conclude crashed: {exc}")
                return "failed"
            try:
                return self._store.conclude_explore(
                    task["id"],
                    parsed.description,
                    findings=parsed.findings,
                    anchors=parsed.anchors,
                    todos=parsed.todos,
                    observations=parsed.observations,
                )
            except ConclusionDeferred:
                # The conclusion is durable but its intelligence submission is
                # still leased: keep the task running and retry next tick.
                return "deferred"
            except LateResult:
                return "cancelled"
        except Exception as exc:  # crash without a usable session: no fallback
            logger.exception("explore executor failed for %s", engagement_id)
            self._record_worker_failure(worker_id, exc)
            self._store.fail_explore(task["id"], str(exc))
            return "failed"
        try:
            return self._store.conclude_explore(
                task["id"],
                parsed.description,
                findings=parsed.findings,
                anchors=parsed.anchors,
                todos=parsed.todos,
                observations=parsed.observations,
            )
        except ConclusionDeferred:
            return "deferred"
        except LateResult:
            return "cancelled"

    def _explore_heartbeat(
        self, task: dict[str, Any], lease_seconds: int = 90
    ) -> Any:
        """Dispatcher-owned intent-claim heartbeat for the run loop.

        The runner invokes this while delegation work is in flight; the worker
        never sees the claim token (plan §5.5/§5.6). A lost claim raises and
        aborts the run without a conclusion.
        """
        engagement_id = str(task.get("engagement_id") or "")
        intent_node_id = str(task.get("intent_node_id") or "")
        claim_token = str(task.get("lease_token") or "")
        lease_seconds = int(lease_seconds or 90)

        def heartbeat() -> None:
            self._store.graph.heartbeat_intent_node(
                engagement_id,
                intent_node_id,
                claim_token=claim_token,
                lease_seconds=lease_seconds,
            )

        return heartbeat

    # ----- cancellation -----

    def cancel(self, engagement_id: str, reason: str = "cancelled") -> list[dict[str, Any]]:
        """Cancel every running task; no conclude fallback may run afterwards.

        Engagement-owned tool processes are stopped too (plan §5.5: cancel all
        local running tasks and clean up execution environments), so a
        cancelled explore cannot keep a real tool running after its claim died.
        """
        cancelled = self._store.cancel_engagement_tasks(engagement_id, reason)
        try:
            from tools.tool_runner import ToolRunner

            ToolRunner(engagement_id=engagement_id).cancel_engagement(engagement_id)
        except Exception as exc:  # process cleanup must not hide the cancel
            logger.warning(
                "tool process cleanup for %s failed: %s", engagement_id, exc
            )
        return cancelled
