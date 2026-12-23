"""Supervision of coordination agents: heartbeat, stagnation and failure recovery.

The supervisor is a trusted runtime component. It is the only actor allowed to
declare an agent stagnant or failed, confirm that the affected process tree has
stopped, and force-recover the tasks it owned so a replacement can claim them.
Agents themselves only publish liveness heartbeats and real progress through the
typed coordination API.

Key invariants:

* A heartbeat is liveness evidence only. It never moves ``last_progress_at`` and
  therefore never resets stagnation.
* Stagnation is detected in two phases. The first observation marks the agent
  ``STAGNANT`` and advertises it, but leaves the task leased. Only once the
  process tree is confirmed terminated does the supervisor recover the task, so
  a replacement cannot overlap with a still-running old owner.
* A heartbeat timeout marks an active agent ``FAILED`` and recovers its tasks
  (or, for an already ``STAGNANT`` agent, runs the confirmed termination path).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from coordination.errors import CoordinationValidationError
from coordination.models import AgentLifecycle, TaskStatus

#: Lifecycles the supervisor considers active (and therefore worth evaluating).
ACTIVE_LIFECYCLES = frozenset(
    {
        AgentLifecycle.CREATED.value,
        AgentLifecycle.INITIALIZING.value,
        AgentLifecycle.RUNNING.value,
        AgentLifecycle.WAITING.value,
        AgentLifecycle.BLOCKED.value,
        AgentLifecycle.STAGNANT.value,
    }
)

#: Terminal lifecycles the supervisor never touches.
_TERMINAL_LIFECYCLES = frozenset(
    {
        AgentLifecycle.FAILED.value,
        AgentLifecycle.COMPLETED.value,
        AgentLifecycle.TERMINATED.value,
    }
)

#: Task states that count as active owned work for stagnation detection.
_ACTIVE_OWNED_TASK_STATUSES = [
    TaskStatus.RUNNING.value,
    TaskStatus.ASSIGNED.value,
    TaskStatus.WAITING.value,
    TaskStatus.BLOCKED.value,
    TaskStatus.REJECTED.value,
]


@dataclass
class SupervisionPolicy:
    """Tunable thresholds for one supervisor evaluation pass."""

    heartbeat_interval_seconds: float = 15.0
    stagnation_grace_seconds: float = 60.0
    failure_timeout_seconds: float = 120.0
    lease_recovery_batch: int = 100
    interrupt_timeout_seconds: float = 5.0
    progress_grace_seconds: float = 0.0


@dataclass
class SupervisionReport:
    """Outcome of one :meth:`AgentSupervisor.evaluate` pass."""

    stagnant_agents: list[str] = field(default_factory=list)
    failed_agents: list[str] = field(default_factory=list)
    recovered_tasks: list[dict[str, Any]] = field(default_factory=list)
    interrupted: list[str] = field(default_factory=list)
    terminated: list[str] = field(default_factory=list)
    pending_interruptions: list[str] = field(default_factory=list)
    lease_recovered: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stagnant_agents": list(self.stagnant_agents),
            "failed_agents": list(self.failed_agents),
            "recovered_tasks": [dict(task) for task in self.recovered_tasks],
            "interrupted": list(self.interrupted),
            "terminated": list(self.terminated),
            "pending_interruptions": list(self.pending_interruptions),
            "lease_recovered": [dict(task) for task in self.lease_recovered],
        }


class AgentSupervisor:
    """Evaluates agent liveness/stagnation and recovers abandoned work."""

    def __init__(
        self,
        store: Any,
        *,
        policy: SupervisionPolicy | None = None,
        interrupt_agent: Callable[[str, str], bool] | None = None,
    ) -> None:
        self.store = store
        self.policy = policy or SupervisionPolicy()
        self._interrupt_agent = interrupt_agent

    # ── liveness ───────────────────────────────────────────────────────────

    def heartbeat(
        self,
        engagement_id: str,
        agent_id: str,
        *,
        now: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any] | None:
        """Publish a liveness heartbeat (never real progress)."""
        return self.store.heartbeat_agent(
            engagement_id, agent_id, now=now, **kwargs
        )

    # ── evaluation ─────────────────────────────────────────────────────────

    def evaluate(
        self,
        engagement_id: str,
        *,
        org_id: str | None = None,
        now: float | None = None,
    ) -> SupervisionReport:
        stamp = self.store.now(now)
        report = SupervisionReport()

        self.store.expire_assignments(engagement_id, now=stamp)

        agents = self.store.list_agents(engagement_id)
        resolved_org_id = org_id or self._derive_org_id(engagement_id, agents)

        # Lease expiry is a property of the claim, independent of agent liveness.
        lease_recovered = self.store.recover_expired_leases(
            engagement_id,
            org_id=resolved_org_id or None,
            now=stamp,
            limit=self.policy.lease_recovery_batch,
            actor_id="supervisor",
        )
        report.lease_recovered = list(lease_recovered)
        report.recovered_tasks.extend(lease_recovered)

        for agent in agents:
            if bool(agent.get("is_commander")):
                continue
            lifecycle = str(agent.get("lifecycle_state") or "")
            if lifecycle not in ACTIVE_LIFECYCLES:
                continue

            agent_id = str(agent.get("agent_id"))
            agent_org_id = str(agent.get("org_id") or resolved_org_id or "")
            registered_at = _as_float(agent.get("registered_at")) or stamp
            last_heartbeat_at = _as_float(agent.get("last_heartbeat_at"))
            last_progress_at = _as_float(agent.get("last_progress_at"))

            heartbeat_age = stamp - (
                last_heartbeat_at if last_heartbeat_at is not None else registered_at
            )
            progress_age = stamp - (
                last_progress_at
                if last_progress_at is not None
                else (
                    last_heartbeat_at
                    if last_heartbeat_at is not None
                    else registered_at
                )
            )

            owned_tasks = self._owned_active_tasks(engagement_id, agent_id)

            # ── failure: liveness timeout (only matters when work is owned) ─
            # An idle agent that owns no active task cannot strand coordination
            # work by missing heartbeats; it is left visible for the commander
            # rather than marked FAILED and locked out of claiming later.
            if (
                owned_tasks
                and heartbeat_age > self.policy.failure_timeout_seconds
                and lifecycle not in _TERMINAL_LIFECYCLES
            ):
                if lifecycle == AgentLifecycle.STAGNANT.value:
                    # Already advertised stagnant: use the termination path so a
                    # possibly still-running process is confirmed stopped first.
                    self._terminate_stagnant(
                        engagement_id,
                        agent_id=agent_id,
                        agent_org_id=agent_org_id,
                        now=stamp,
                        report=report,
                    )
                    continue

                # Confirm the process stopped before releasing its lease: an
                # unreachable heartbeat does not prove the worker exited, and a
                # replacement must not overlap a still-running exclusive owner.
                confirmed = True
                if self._interrupt_agent is not None:
                    try:
                        confirmed = bool(self._interrupt_agent(agent_id, "failure"))
                    except Exception:  # noqa: BLE001 - unconfirmed fails closed
                        confirmed = False
                if not confirmed:
                    report.pending_interruptions.append(agent_id)
                    continue
                self._set_lifecycle_failed(
                    engagement_id, agent_id=agent_id, now=stamp
                )
                self.store.record_agent_failure(
                    engagement_id, agent_id, now=stamp
                )
                recovered = self._recover_owned_tasks(
                    engagement_id,
                    agent_id=agent_id,
                    org_id=agent_org_id,
                    now=stamp,
                    reason="agent_failed",
                )
                report.failed_agents.append(agent_id)
                report.recovered_tasks.extend(recovered)
                continue

            # ── stagnation: active task + no real progress ─────────────────
            if (
                owned_tasks
                and progress_age > self.policy.stagnation_grace_seconds
                and heartbeat_age <= self.policy.failure_timeout_seconds
            ):
                if lifecycle != AgentLifecycle.STAGNANT.value:
                    if self._mark_stagnant(
                        engagement_id, agent_id=agent_id, lifecycle=lifecycle, now=stamp
                    ):
                        report.stagnant_agents.append(agent_id)
                    # Do not recover the task yet: the process tree has not been
                    # confirmed stopped, so a replacement must not overlap.
                    continue

                self._terminate_stagnant(
                    engagement_id,
                    agent_id=agent_id,
                    agent_org_id=agent_org_id,
                    now=stamp,
                    report=report,
                )

        return report

    # ── internal helpers ───────────────────────────────────────────────────

    def _derive_org_id(
        self, engagement_id: str, agents: list[dict[str, Any]]
    ) -> str:
        for agent in agents:
            value = str(agent.get("org_id") or "").strip()
            if value:
                return value
        for task in self.store.list_tasks(engagement_id, limit=1):
            value = str(task.get("org_id") or "").strip()
            if value:
                return value
        return ""

    def _owned_active_tasks(
        self, engagement_id: str, agent_id: str
    ) -> list[dict[str, Any]]:
        return self.store.list_tasks(
            engagement_id,
            owner_agent_id=agent_id,
            statuses=_ACTIVE_OWNED_TASK_STATUSES,
        )

    def _recover_owned_tasks(
        self,
        engagement_id: str,
        *,
        agent_id: str,
        org_id: str,
        now: float,
        reason: str,
    ) -> list[dict[str, Any]]:
        recovered: list[dict[str, Any]] = []
        for task in self._owned_active_tasks(engagement_id, agent_id):
            recovered.append(
                self.store.force_recover_task(
                    task_id=str(task["task_id"]),
                    org_id=org_id,
                    engagement_id=engagement_id,
                    reason=reason,
                    actor_id="supervisor",
                    extra_payload={"agent_id": agent_id},
                    now=now,
                )
            )
        return recovered

    def _mark_stagnant(
        self,
        engagement_id: str,
        *,
        agent_id: str,
        lifecycle: str,
        now: float,
    ) -> bool:
        if lifecycle != AgentLifecycle.STAGNANT.value:
            try:
                self.store.set_agent_lifecycle(
                    engagement_id,
                    agent_id,
                    AgentLifecycle.STAGNANT.value,
                    reason="stagnation_detected",
                    now=now,
                )
                return True
            except CoordinationValidationError:
                pass
        # CREATED / INITIALIZING cannot transition directly to STAGNANT; move to
        # RUNNING first. Any other illegal transition is tolerated.
        try:
            if lifecycle in (
                AgentLifecycle.CREATED.value,
                AgentLifecycle.INITIALIZING.value,
            ):
                self.store.set_agent_lifecycle(
                    engagement_id,
                    agent_id,
                    AgentLifecycle.RUNNING.value,
                    reason="stagnation_prepare",
                    now=now,
                )
            self.store.set_agent_lifecycle(
                engagement_id,
                agent_id,
                AgentLifecycle.STAGNANT.value,
                reason="stagnation_detected",
                now=now,
            )
            return True
        except CoordinationValidationError:
            return False

    def _set_lifecycle_failed(
        self, engagement_id: str, *, agent_id: str, now: float
    ) -> None:
        try:
            self.store.set_agent_lifecycle(
                engagement_id,
                agent_id,
                AgentLifecycle.FAILED.value,
                reason="heartbeat_timeout",
                now=now,
            )
            return
        except CoordinationValidationError:
            pass
        # Fallback: move through STAGNANT first, then FAILED.
        agent = self.store.get_agent(engagement_id, agent_id) or {}
        current = str(agent.get("lifecycle_state") or "")
        if current != AgentLifecycle.STAGNANT.value:
            self._mark_stagnant(
                engagement_id,
                agent_id=agent_id,
                lifecycle=current,
                now=now,
            )
        try:
            self.store.set_agent_lifecycle(
                engagement_id,
                agent_id,
                AgentLifecycle.FAILED.value,
                reason="heartbeat_timeout",
                now=now,
            )
        except CoordinationValidationError:
            pass

    def _terminate_stagnant(
        self,
        engagement_id: str,
        *,
        agent_id: str,
        agent_org_id: str,
        now: float,
        report: SupervisionReport,
    ) -> bool:
        if self._interrupt_agent is None:
            confirmed = True
        else:
            try:
                confirmed = bool(self._interrupt_agent(agent_id, "stagnation"))
            except Exception:  # noqa: BLE001 - unconfirmed termination fails closed
                confirmed = False

        if not confirmed:
            # Leave the task leased so no replacement overlaps a live process.
            report.pending_interruptions.append(agent_id)
            return False

        self.store.set_agent_cancellation(
            engagement_id, agent_id, "terminated", now=now
        )
        self._ensure_terminated(engagement_id, agent_id=agent_id, now=now)
        self.store.record_agent_retry(engagement_id, agent_id, now=now)
        recovered = self._recover_owned_tasks(
            engagement_id,
            agent_id=agent_id,
            org_id=agent_org_id,
            now=now,
            reason="stagnation",
        )
        report.recovered_tasks.extend(recovered)
        report.interrupted.append(agent_id)
        report.terminated.append(agent_id)
        return True

    def _ensure_terminated(
        self, engagement_id: str, *, agent_id: str, now: float
    ) -> None:
        agent = self.store.get_agent(engagement_id, agent_id) or {}
        current = str(agent.get("lifecycle_state") or "")
        already_terminal = current in (
            AgentLifecycle.TERMINATED.value,
            AgentLifecycle.COMPLETED.value,
        )
        if not already_terminal and current != AgentLifecycle.TERMINATING.value:
            try:
                self.store.set_agent_lifecycle(
                    engagement_id,
                    agent_id,
                    AgentLifecycle.TERMINATING.value,
                    reason="stagnation_termination",
                    now=now,
                )
            except CoordinationValidationError:
                # FAILED / CREATED can transition to TERMINATED directly.
                pass
        try:
            self.store.set_agent_lifecycle(
                engagement_id,
                agent_id,
                AgentLifecycle.TERMINATED.value,
                reason="stagnation_terminated",
                now=now,
            )
        except CoordinationValidationError:
            # Tolerate an already-terminal (or concurrently terminated) agent.
            pass


def build_supervisor(store: Any, **kwargs: Any) -> AgentSupervisor:
    """Construct an :class:`AgentSupervisor` for ``store``."""
    return AgentSupervisor(store, **kwargs)


def _as_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


__all__ = [
    "ACTIVE_LIFECYCLES",
    "AgentSupervisor",
    "SupervisionPolicy",
    "SupervisionReport",
    "build_supervisor",
]
