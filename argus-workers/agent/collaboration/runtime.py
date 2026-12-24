"""Per-agent collaboration handles and runtime used by both execution modes."""

from __future__ import annotations

import logging
import os
import threading
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

from .authority import CollaborationError, DelegationAuthority, DelegationDenied
from .models import ACTIVE_AGENT_STATUSES, TERMINAL_AGENT_STATUSES
from .store import CollaborationStore

logger = logging.getLogger(__name__)

Executor = Callable[[dict[str, Any], "AgentHandle"], dict[str, Any]]
ExecutorFactory = Callable[[dict[str, Any], "AgentHandle"], Executor]


def _configured_lease_ttl() -> float:
    raw = (os.getenv("ARGUS_COLLAB_LEASE_TTL_SECONDS") or "").strip()
    try:
        return max(0.5, float(raw)) if raw else 30.0
    except ValueError:
        return 30.0


class CollaborativeRuntime:
    """Owns the shared authority/memory used by an engagement's agents."""

    def __init__(
        self,
        authority: DelegationAuthority | None = None,
        *,
        memory: Any = None,
        executor_factory: ExecutorFactory | None = None,
        store: CollaborationStore | None = None,
        owner_id: str | None = None,
        lease_ttl_seconds: float | None = None,
    ) -> None:
        self.authority = authority or DelegationAuthority(store=store)
        self.memory = memory
        self._executor_factory = executor_factory
        self._handles: dict[str, AgentHandle] = {}
        self._futures: dict[str, Future] = {}
        self._lock = threading.RLock()
        self._pool: ThreadPoolExecutor | None = None
        # Worker liveness is a persisted lease with a heartbeat, not process-
        # local memory, so recovery in another process can protect live work.
        self.owner_id = owner_id or f"runtime:{os.getpid()}:{uuid.uuid4().hex}"
        self.lease_ttl_seconds = (
            max(0.5, float(lease_ttl_seconds))
            if lease_ttl_seconds is not None
            else _configured_lease_ttl()
        )
        self._lease_heartbeats: dict[str, tuple[threading.Event, threading.Thread]] = {}

    # ── handles ──────────────────────────────────────────────────────────
    def handle(
        self,
        agent_record: dict[str, Any] | str,
        *,
        executor: Executor | None = None,
        executor_factory: ExecutorFactory | None = None,
    ) -> "AgentHandle":
        record = (
            self.authority.get_agent(agent_record)
            if isinstance(agent_record, str)
            else agent_record
        )
        if record is None:
            raise CollaborationError(f"unknown agent {agent_record!r}")
        with self._lock:
            existing = self._handles.get(record["id"])
            if existing is not None:
                if executor is not None:
                    existing.executor = executor
                return existing
            handle = AgentHandle(
                runtime=self,
                record=record,
                executor=executor,
                executor_factory=executor_factory or self._executor_factory,
            )
            self._handles[record["id"]] = handle
            return handle

    def create_root(
        self,
        engagement_id: str,
        *,
        role: str = "Authority Coordinator",
        objective: str,
        execution_mode: str = "conversation",
        session_id: str = "",
        scope: Any = None,
        tool_authorization: Any = None,
        resource_budget: dict[str, Any] | None = None,
        target: str = "",
        metadata: dict[str, Any] | None = None,
        agent_id: str | None = None,
        executor: Executor | None = None,
        executor_factory: ExecutorFactory | None = None,
    ) -> "AgentHandle":
        record = self.authority.create_root(
            engagement_id,
            role=role,
            objective=objective,
            session_id=session_id,
            execution_mode=execution_mode,
            scope=scope,
            tool_authorization=tool_authorization,
            resource_budget=resource_budget,
            target=target,
            metadata=metadata,
            agent_id=agent_id,
        )
        return self.handle(
            record, executor=executor, executor_factory=executor_factory
        )

    def root_for_session(
        self,
        engagement_id: str,
        *,
        session_key: str,
        role: str = "Authority Coordinator",
        objective: str = "Engagement coordination",
        execution_mode: str = "conversation",
        target: str = "",
        scope: Any = None,
        tool_authorization: Any = None,
        resource_budget: dict[str, Any] | None = None,
        agent_id: str | None = None,
        executor: Executor | None = None,
        executor_factory: ExecutorFactory | None = None,
        resume: bool = True,
        reconcile: bool = True,
    ) -> "AgentHandle":
        """Reuse the session's root so resume keeps one durable hierarchy.

        A completed root is reopened for continuation instead of starting a
        second unrelated hierarchy. Any active descendant left behind by a
        dead worker is reconciled (marked failed, preserving its messages and
        discoveries) because this process has no live execution for it.
        """
        rows = self.authority.store.list_agents(engagement_id=engagement_id)
        roots = [
            row
            for row in rows
            if not row.get("parent_agent_id")
            and row.get("session_id") == session_key
            and (agent_id is None or row.get("id") == agent_id)
        ]
        chosen = None
        active = [row for row in roots if row.get("status") in ACTIVE_AGENT_STATUSES]
        if active:
            chosen = active[-1]
        elif roots and resume:
            # Continue the latest root of this session. Reopening it preserves
            # parent/child relationships, messages and discoveries.
            latest = roots[-1]
            chosen = self.authority.resume_agent(latest["id"], reason="session resumed")
        if chosen is None:
            return self.create_root(
                engagement_id,
                role=role,
                objective=objective,
                execution_mode=execution_mode,
                session_id=session_key,
                target=target,
                scope=scope,
                tool_authorization=tool_authorization,
                resource_budget=resource_budget,
                agent_id=agent_id,
                executor=executor,
                executor_factory=executor_factory,
            )
        handle = self.handle(
            chosen, executor=executor, executor_factory=executor_factory
        )
        if reconcile:
            self.reconcile(
                engagement_id,
                root_agent_id=str(chosen.get("root_agent_id") or chosen["id"]),
                keep_agent_ids={chosen["id"]},
            )
        return handle

    def reconcile(
        self,
        engagement_id: str,
        *,
        keep_agent_ids: Any = None,
        root_agent_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Fail orphaned active agents in one hierarchy (or kept hierarchies).

        Liveness is read from persisted leases only. Active agents in other
        roots of the same engagement are outside the scope and stay untouched.
        """
        return self.authority.reconcile_interrupted(
            engagement_id,
            root_agent_id=root_agent_id,
            keep_agent_ids=keep_agent_ids,
        )

    # ── worker leases ────────────────────────────────────────────────────
    def _acquire_lease(self, handle: "AgentHandle") -> None:
        handle.authority.store.set_lease(
            handle.agent_id,
            handle.engagement_id,
            self.owner_id,
            self.lease_ttl_seconds,
        )
        stop = threading.Event()
        interval = max(0.2, min(self.lease_ttl_seconds / 3.0, 5.0))

        def _heartbeat() -> None:
            while not stop.wait(interval):
                try:
                    renewed = handle.authority.store.renew_lease(
                        handle.agent_id, self.owner_id, self.lease_ttl_seconds
                    )
                    if not renewed:
                        return
                except Exception as exc:  # noqa: BLE001 - keep worker running
                    logger.debug("lease renewal failed for %s: %s", handle.agent_id, exc)

        thread = threading.Thread(
            target=_heartbeat,
            daemon=True,
            name=f"argus-collab-lease-{handle.agent_id}",
        )
        thread.start()
        with self._lock:
            self._lease_heartbeats[handle.agent_id] = (stop, thread)

    def _release_lease(self, agent_id: str) -> None:
        with self._lock:
            entry = self._lease_heartbeats.pop(agent_id, None)
        if entry is not None:
            stop, thread = entry
            stop.set()
            thread.join(timeout=0.2)
        try:
            self.authority.store.release_lease(agent_id, self.owner_id)
        except Exception as exc:  # noqa: BLE001 - release is best effort
            logger.debug("lease release failed for %s: %s", agent_id, exc)

    # ── execution ────────────────────────────────────────────────────────
    def _pool_instance(self) -> ThreadPoolExecutor:
        with self._lock:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(
                    max_workers=8, thread_name_prefix="argus-collab"
                )
            return self._pool

    @staticmethod
    def _terminal_result(row: dict[str, Any]) -> dict[str, Any]:
        payload = dict(row.get("result") or {})
        return {
            "status": row.get("status") or "cancelled",
            "agent_id": row.get("id") or "",
            "summary": payload.get("summary", ""),
            "result": payload,
            "error": row.get("error", ""),
        }

    def _resolved_terminal(self, child_handle: "AgentHandle") -> dict[str, Any] | None:
        row = child_handle.refresh()
        if row.get("status") in TERMINAL_AGENT_STATUSES:
            result = self._terminal_result(row)
            result["agent_id"] = child_handle.agent_id
            return result
        return None

    def run_child(
        self,
        child_handle: "AgentHandle",
        *,
        wait: bool = True,
        executor: Executor | None = None,
    ) -> dict[str, Any]:
        terminal_result = self._resolved_terminal(child_handle)
        if terminal_result is not None:
            future: Future = Future()
            future.set_result(terminal_result)
            with self._lock:
                self._futures[child_handle.agent_id] = future
            if wait:
                return terminal_result
            return {**terminal_result, "future": future}

        chosen = executor or child_handle.executor
        if chosen is None and child_handle._executor_factory is not None:
            chosen = child_handle._executor_factory(
                child_handle.record, child_handle
            )
        if chosen is None:
            error = "no executor is configured for delegated agent execution"
            try:
                updated = child_handle.update_status("failed", error=error)
                if updated.get("status") in TERMINAL_AGENT_STATUSES and updated.get("status") != "failed":
                    result = self._terminal_result(updated)
                    result["agent_id"] = child_handle.agent_id
                    future: Future = Future()
                    future.set_result(result)
                    with self._lock:
                        self._futures[child_handle.agent_id] = future
                    if wait:
                        return result
                    return {**result, "future": future}
            except Exception as exc:  # noqa: BLE001 - surface the failed record
                logger.debug("could not mark unexecuted child failed: %s", exc)
            result = {
                "status": "unavailable",
                "agent_id": child_handle.agent_id,
                "error": error,
                "summary": f"delegation was not executed: {error}",
            }
            future = Future()
            future.set_result(result)
            with self._lock:
                self._futures[child_handle.agent_id] = future
            if wait:
                return result
            return {**result, "future": future}

        def _run() -> dict[str, Any]:
            try:
                terminal_result = self._resolved_terminal(child_handle)
                if terminal_result is not None:
                    return terminal_result
                if child_handle.record.get("status") == "created":
                    child_handle.update_status("running")
                terminal_result = self._resolved_terminal(child_handle)
                if terminal_result is not None:
                    return terminal_result
                try:
                    result = chosen(child_handle.record, child_handle) or {}
                    if not isinstance(result, dict):
                        result = {"summary": str(result)}
                    # A cancellation or completion that landed while the
                    # executor was running is terminal and must win.
                    terminal_result = self._resolved_terminal(child_handle)
                    if terminal_result is not None:
                        return terminal_result
                    enriched = {
                        **result,
                        "agent_id": child_handle.agent_id,
                        "status": result.get("status") or "completed",
                    }
                    # Independent verification tasks feed their verdict back
                    # into the challenged discovery before the child closes.
                    if str(child_handle.record.get("task_type") or "") == "verification":
                        metadata = child_handle.record.get("metadata") or {}
                        discovery_id = str(metadata.get("discovery_id") or "")
                        outcome = (
                            result.get("verification_outcome")
                            or result.get("verification_status")
                            or result.get("outcome")
                        )
                        if discovery_id and outcome:
                            try:
                                verification = child_handle.authority.record_verification_result(
                                    child_handle.agent_id,
                                    discovery_id,
                                    str(outcome),
                                    evidence_refs=result.get("evidence_refs"),
                                    notes=str(
                                        result.get("summary")
                                        or result.get("notes")
                                        or ""
                                    ),
                                )
                                enriched["verification"] = verification
                            except Exception as exc:  # noqa: BLE001
                                logger.warning(
                                    "verification result for %s could not be applied: %s",
                                    discovery_id,
                                    exc,
                                )
                                enriched["verification_error"] = str(exc)
                    terminal_result = self._resolved_terminal(child_handle)
                    if terminal_result is not None:
                        return terminal_result
                    updated = child_handle.update_status("completed", result=enriched)
                    if updated.get("status") != "completed":
                        return self._terminal_result(updated)
                    parent_id = child_handle.parent_agent_id
                    if parent_id:
                        try:
                            child_handle.authority.send_message(
                                child_handle.agent_id,
                                parent_id,
                                "COMPLETION",
                                payload=enriched,
                                correlation_id=child_handle.agent_id,
                                evidence_refs=enriched.get("evidence_refs"),
                                engagement_id=child_handle.engagement_id,
                            )
                        except Exception as exc:  # noqa: BLE001 - notification is best-effort
                            logger.debug(
                                "completion notification failed for %s: %s",
                                child_handle.agent_id,
                                exc,
                            )
                    return enriched
                except Exception as exc:  # noqa: BLE001 - a worker failure must not crash the parent
                    terminal_result = self._resolved_terminal(child_handle)
                    if terminal_result is not None:
                        return terminal_result
                    logger.exception("child agent %s failed", child_handle.agent_id)
                    try:
                        child_handle.fail(str(exc))
                    except Exception:  # noqa: BLE001
                        pass
                    return {
                        "status": "failed",
                        "agent_id": child_handle.agent_id,
                        "error": str(exc),
                    }
            finally:
                pass

        self._acquire_lease(child_handle)
        if not wait:
            try:
                future = self._pool_instance().submit(_run)
            except Exception:
                self._release_lease(child_handle.agent_id)
                raise
            future.add_done_callback(
                lambda _future, agent_id=child_handle.agent_id: self._release_lease(
                    agent_id
                )
            )
            with self._lock:
                self._futures[child_handle.agent_id] = future
            return {
                "status": "running",
                "agent_id": child_handle.agent_id,
                "future": future,
            }
        try:
            result = _run()
        finally:
            self._release_lease(child_handle.agent_id)
        future = Future()
        future.set_result(result)
        with self._lock:
            self._futures[child_handle.agent_id] = future
        return result

    def wait_for(self, agent_id: str, timeout: float | None = None) -> dict[str, Any]:
        with self._lock:
            future = self._futures.get(agent_id)
        if future is None:
            row = self.authority.get_agent(agent_id)
            if row is None:
                raise CollaborationError(f"unknown agent {agent_id!r}")
            return {
                "status": row.get("status"),
                "agent_id": agent_id,
                "summary": (row.get("result") or {}).get("summary", ""),
                "result": row.get("result") or {},
                "error": row.get("error", ""),
            }
        try:
            return future.result(timeout=timeout)
        except Exception as exc:  # pragma: no cover - surfaced as failure result
            return {"status": "failed", "agent_id": agent_id, "error": str(exc)}

    def shutdown(self) -> None:
        with self._lock:
            pool = self._pool
            self._pool = None
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)


class AgentHandle:
    """An individual agent's view of the collaboration capabilities."""

    def __init__(
        self,
        *,
        runtime: CollaborativeRuntime,
        record: dict[str, Any],
        executor: Executor | None = None,
        executor_factory: ExecutorFactory | None = None,
    ) -> None:
        self.runtime = runtime
        self.record = record
        self.executor = executor
        self._executor_factory = executor_factory

    @property
    def agent_id(self) -> str:
        return self.record["id"]

    @property
    def engagement_id(self) -> str:
        return self.record["engagement_id"]

    @property
    def parent_agent_id(self) -> str | None:
        return self.record.get("parent_agent_id")

    @property
    def depth(self) -> int:
        return int(self.record.get("depth") or 0)

    @property
    def authority(self) -> DelegationAuthority:
        return self.runtime.authority

    @property
    def execution_available(self) -> bool:
        """True when a delegated child can actually run in this runtime."""
        return bool(
            self.executor
            or self._executor_factory
            or self.runtime._executor_factory
        )

    def is_tool_authorized(self, tool_name: str) -> bool:
        """Check this agent's persisted tool grant at the execution boundary."""
        return self.authority.is_tool_authorized(self.agent_id, tool_name)

    def authorize_tool(self, tool_name: str) -> bool:
        self.authority.authorize_tool(self.agent_id, tool_name)
        return True

    @property
    def authorized_tools(self) -> list[str]:
        return list(self.record.get("tool_authorization") or [])

    @property
    def cancelled(self) -> bool:
        row = self.authority.get_agent(self.agent_id)
        return bool(row and row.get("status") == "cancelled")

    def refresh(self) -> dict[str, Any]:
        row = self.authority.get_agent(self.agent_id) or self.record
        self.record = row
        return row

    def update_status(
        self,
        status: str,
        *,
        progress: str | None = None,
        result: dict[str, Any] | None = None,
        error: str = "",
    ) -> dict[str, Any]:
        updated = self.authority.update_status(
            self.agent_id, status, progress=progress, result=result, error=error
        )
        self.record = updated
        return updated

    def update_progress(self, progress: str, objective: str | None = None) -> dict[str, Any]:
        updated = self.authority.record_progress(
            self.agent_id, progress, objective=objective
        )
        self.record = updated
        return updated

    # ── delegation ───────────────────────────────────────────────────────
    def delegate(
        self,
        objective: str,
        *,
        role: str = "Specialist",
        task_type: str = "specialist",
        reason: str = "",
        scope: Any = None,
        deliverables: Any = None,
        completion_conditions: Any = None,
        resource_budget: dict[str, Any] | None = None,
        tool_authorization: Any = None,
        target: str = "",
        dedupe_key: str = "",
        metadata: dict[str, Any] | None = None,
        execute: bool = True,
        wait: bool = True,
        reuse_dedupe: bool = False,
        agent_id: str | None = None,
        executor: Executor | None = None,
    ) -> dict[str, Any]:
        child = self.authority.delegate(
            self.agent_id,
            objective=objective,
            role=role,
            task_type=task_type,
            reason=reason or f"delegated by {self.record.get('role', 'agent')}",
            scope=scope,
            deliverables=deliverables,
            completion_conditions=completion_conditions,
            resource_budget=resource_budget,
            tool_authorization=tool_authorization,
            engagement_id=self.engagement_id,
            execution_mode=self.record.get("execution_mode"),
            target=target or self.record.get("target", ""),
            dedupe_key=dedupe_key,
            metadata=metadata,
            reuse_dedupe=reuse_dedupe,
            agent_id=agent_id,
        )
        child_handle = self.runtime.handle(
            child,
            executor=executor,
            executor_factory=self._executor_factory,
        )
        if not execute:
            return {
                "status": "created",
                "agent_id": child["id"],
                "depth": child["depth"],
                "child": child_handle,
            }
        result = self.runtime.run_child(
            child_handle, wait=wait, executor=executor
        )
        return {**result, "child": child_handle}

    def delegate_async(
        self, objective: str, **kwargs: Any
    ) -> dict[str, Any]:
        return self.delegate(objective, wait=False, **kwargs)

    def wait_for(self, agent_id: str, timeout: float | None = None) -> dict[str, Any]:
        return self.runtime.wait_for(agent_id, timeout=timeout)

    # ── challenge / verification ─────────────────────────────────────────
    def request_verification(
        self,
        discovery_id: str,
        *,
        verifier_agent_id: str | None = None,
        reason: str = "",
        evidence_refs: Any = None,
    ) -> dict[str, Any]:
        return self.authority.request_verification(
            self.agent_id,
            discovery_id,
            verifier_agent_id=verifier_agent_id,
            reason=reason,
            evidence_refs=evidence_refs,
        )

    def challenge_discovery(
        self,
        discovery_id: str,
        reason: str,
        *,
        execute: bool = True,
        wait: bool = True,
        executor: Executor | None = None,
    ) -> dict[str, Any]:
        """Challenge a peer discovery and launch an independent verifier."""
        challenged = self.authority.raise_challenge(
            self.agent_id, discovery_id, reason=reason
        )
        discovery = challenged["discovery"]
        summary = str(discovery.get("summary") or "")[:200]
        created = self.delegate(
            f"Independently verify discovery {discovery_id}: {summary}",
            role="Verification Agent",
            task_type="verification",
            reason=str(reason).strip(),
            deliverables=["verification outcome with independent evidence"],
            completion_conditions=[
                "report verified or disproved with independent evidence"
            ],
            metadata={
                "discovery_id": discovery_id,
                "challenge_message_id": challenged["challenge"]["id"],
            },
            execute=False,
        )
        verification_agent_id = created["agent_id"]
        # Message tracking: the request names the discovery so the verifier's
        # result is delivered back to this challenger and the request can be
        # acknowledged when the verdict is recorded.
        self.authority.request_verification(
            self.agent_id,
            discovery_id,
            verifier_agent_id=verification_agent_id,
            reason=reason,
        )
        if not execute:
            return {
                **created,
                "challenge": challenged["challenge"],
                "discovery_id": discovery_id,
                "verifier_agent_id": verification_agent_id,
            }
        child_handle = created.get("child") or self.runtime.handle(verification_agent_id)
        executed = self.runtime.run_child(
            child_handle, wait=wait, executor=executor
        )
        return {
            **executed,
            "agent_id": verification_agent_id,
            "challenge": challenged["challenge"],
            "discovery_id": discovery_id,
            "verifier_agent_id": verification_agent_id,
        }

    def submit_verification_result(
        self,
        discovery_id: str,
        outcome: str,
        *,
        evidence_refs: Any = None,
        notes: str = "",
    ) -> dict[str, Any]:
        return self.authority.record_verification_result(
            self.agent_id,
            discovery_id,
            outcome,
            evidence_refs=evidence_refs,
            notes=notes,
        )

    # ── messaging ────────────────────────────────────────────────────────
    def send(
        self,
        *,
        recipient_id: str,
        message_type: str = "INFORMATION",
        payload: dict[str, Any] | None = None,
        correlation_id: str = "",
        evidence_refs: Any = None,
    ) -> dict[str, Any]:
        return self.authority.send_message(
            self.agent_id,
            recipient_id,
            message_type,
            payload=payload,
            correlation_id=correlation_id,
            evidence_refs=evidence_refs,
            engagement_id=self.engagement_id,
        )

    def receive(
        self,
        *,
        unacknowledged: bool = True,
        message_types: Any = None,
        limit: int = 100,
        acknowledge: bool = False,
    ) -> list[dict[str, Any]]:
        rows = self.authority.read_messages(
            self.agent_id,
            unacknowledged=unacknowledged,
            message_types=message_types,
            limit=limit,
        )
        if acknowledge and rows:
            self.authority.acknowledge_messages(
                self.agent_id, [row["id"] for row in rows]
            )
            for row in rows:
                row["status"] = "read"
        return rows

    def acknowledge(self, message_ids: list[str]) -> int:
        return self.authority.acknowledge_messages(self.agent_id, message_ids)

    # ── shared intelligence ──────────────────────────────────────────────
    def publish_discovery(
        self,
        discovery_type: str,
        summary: str,
        *,
        payload: dict[str, Any] | None = None,
        confidence: float = 0.5,
        status: str = "observed",
        evidence_refs: Any = None,
        provenance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.authority.publish_discovery(
            self.agent_id,
            discovery_type,
            summary,
            payload=payload,
            confidence=confidence,
            status=status,
            evidence_refs=evidence_refs,
            provenance=provenance,
        )

    def query_discoveries(
        self,
        *,
        query: str = "",
        discovery_type: str | None = None,
        status: str | None = None,
        limit: int = 50,
        include_own: bool = True,
    ) -> list[dict[str, Any]]:
        return self.authority.query_discoveries(
            self.agent_id,
            query=query,
            discovery_type=discovery_type,
            status=status,
            limit=limit,
            include_own=include_own,
        )

    # ── lifecycle ────────────────────────────────────────────────────────
    def complete(
        self,
        summary: str = "",
        *,
        findings: Any = None,
        evidence_refs: Any = None,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = dict(result or {})
        payload.setdefault("summary", summary)
        if findings is not None:
            payload.setdefault("findings", list(findings))
        if evidence_refs is not None:
            payload.setdefault("evidence_refs", list(evidence_refs))
        updated = self.authority.complete_agent(self.agent_id, result=payload)
        self.record = updated
        if updated.get("status") == "completed" and self.parent_agent_id:
            try:
                self.authority.send_message(
                    self.agent_id,
                    self.parent_agent_id,
                    "COMPLETION",
                    payload=payload,
                    correlation_id=self.agent_id,
                    evidence_refs=evidence_refs,
                    engagement_id=self.engagement_id,
                )
            except Exception:  # noqa: BLE001 - parent might already be terminal
                pass
        return updated

    def fail(self, error: str) -> dict[str, Any]:
        updated = self.authority.fail_agent(self.agent_id, error)
        self.record = updated
        if updated.get("status") == "failed" and self.parent_agent_id:
            try:
                self.authority.send_message(
                    self.agent_id,
                    self.parent_agent_id,
                    "COMPLETION",
                    payload={"status": "failed", "error": error},
                    correlation_id=self.agent_id,
                    engagement_id=self.engagement_id,
                )
            except Exception:  # noqa: BLE001
                pass
        return updated

    def cancel(self, reason: str = "cancelled") -> list[str]:
        cancelled = self.authority.cancel_agent(self.agent_id, reason=reason)
        self.refresh()
        if self.parent_agent_id and self.agent_id in cancelled:
            try:
                self.authority.send_message(
                    self.agent_id,
                    self.parent_agent_id,
                    "CANCELLATION",
                    payload={"agent_id": self.agent_id, "reason": reason},
                    correlation_id=self.agent_id,
                    engagement_id=self.engagement_id,
                )
            except Exception:  # noqa: BLE001
                pass
        return cancelled

    def hierarchy(self) -> dict[str, Any] | None:
        return self.authority.get_hierarchy(self.record.get("root_agent_id") or self.agent_id)
