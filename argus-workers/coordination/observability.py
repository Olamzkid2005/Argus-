"""Read-only operator projections over authoritative coordination state.

There is deliberately no separate dashboard application: every projection in
this module is computed from the same :class:`~coordination.store.CoordinationStore`
that agents and the commander mutate.  The projections are bounded, never write
to the store, and redact secret-bearing values (including claim tokens) before
returning anything to an operator surface.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from coordination.errors import TaskNotFoundError
from coordination.models import (
    AssignmentStatus,
    AssistanceStatus,
    NoteType,
    TaskStatus,
)
from utils.logging_utils import redact_value

_TASK_IDENTITY = TaskStatus.ACCEPTED.value
_BLOCKED_CLASSIFICATIONS = frozenset(
    {
        TaskStatus.BLOCKED.value,
        TaskStatus.FAILED.value,
        TaskStatus.CANCELLED.value,
    }
)
_CLAIMED_STATUSES = (
    TaskStatus.ASSIGNED.value,
    TaskStatus.RUNNING.value,
    TaskStatus.WAITING.value,
)
_AVAILABLE_STATUSES = (
    TaskStatus.READY.value,
    TaskStatus.PENDING.value,
    TaskStatus.RETRYING.value,
)


def _strip_claim_tokens(value: Any) -> Any:
    """Recursively remove ``claim_token`` fields from mappings/lists."""
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if str(key).strip().lower() == "claim_token":
                continue
            out[key] = _strip_claim_tokens(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_strip_claim_tokens(item) for item in value]
    return value


def _sanitize(value: Any) -> Any:
    """Remove claim tokens and redact secrets anywhere in a projection."""
    return redact_value(_strip_claim_tokens(value))


def _classify_objective(task: dict[str, Any]) -> str:
    status = str(task.get("status") or "")
    if status == _TASK_IDENTITY:
        return "completed"
    if status in _BLOCKED_CLASSIFICATIONS:
        return "blocked"
    return "active"


class CoordinationObservability:
    """Bounded, read-only projections over a :class:`CoordinationStore`."""

    def __init__(self, store: Any) -> None:
        self.store = store

    # ── helpers ────────────────────────────────────────────────────────────

    def _task_limit(self) -> int:
        return max(
            500, int(getattr(self.store.limits, "max_tasks_per_engagement", 500)) + 100
        )

    def _safe_task(self, task: dict[str, Any]) -> dict[str, Any]:
        return _sanitize(dict(task))

    def _event_projection(self, event: dict[str, Any]) -> dict[str, Any]:
        payload = event.get("payload")
        if not isinstance(payload, dict):
            payload = {}
        return {
            "event_id": int(event.get("event_id") or 0),
            "event_type": str(event.get("event_type") or ""),
            "agent_id": str(event.get("agent_id") or ""),
            "task_id": str(event.get("task_id") or ""),
            "created_at": float(event.get("created_at") or 0.0),
            "payload": _sanitize(payload),
        }

    def _submission_projection(self, submission: dict[str, Any]) -> dict[str, Any]:
        refs = list(submission.get("evidence_refs") or [])
        projected = _sanitize(dict(submission))
        projected["reviewer"] = projected.get("reviewer_id")
        projected["evidence_ref_count"] = len(refs)
        return projected

    def _age(self, now: float, timestamp: Any) -> float | None:
        if timestamp is None:
            return None
        try:
            return float(now) - float(timestamp)
        except (TypeError, ValueError):
            return None

    # ── projections ────────────────────────────────────────────────────────

    def overview(self, engagement_id: str) -> dict[str, Any]:
        engagement_id = str(engagement_id)
        now = float(self.store.now())
        tasks = self.store.list_tasks(engagement_id, limit=self._task_limit())

        task_counts: dict[str, int] = {status.value: 0 for status in TaskStatus}
        for task in tasks:
            status = str(task.get("status") or "")
            if status not in task_counts:
                task_counts[status] = 0
            task_counts[status] += 1

        objectives: list[dict[str, Any]] = []
        for task in tasks:
            if task.get("parent_task_id"):
                continue
            classification = _classify_objective(task)
            objectives.append(
                {
                    "objective_id": task.get("objective_id"),
                    "task_id": task.get("task_id"),
                    "title": task.get("title"),
                    "status": task.get("status"),
                    "classification": classification,
                    "status_classification": classification,
                    "task": self._safe_task(task),
                }
            )

        accepted = int(task_counts.get(TaskStatus.ACCEPTED.value, 0))
        total = len(tasks)
        coverage = {
            "accepted": accepted,
            "total": total,
            "pct": round((accepted * 100.0 / total) if total else 0.0, 2),
        }

        ready_tasks = [
            self._safe_task(task)
            for task in tasks
            if str(task.get("status")) == TaskStatus.READY.value
        ]
        blocked_tasks = [
            self._safe_task(task)
            for task in tasks
            if str(task.get("status")) == TaskStatus.BLOCKED.value
        ]
        claimed_tasks = [
            self._safe_task(task)
            for task in tasks
            if str(task.get("status")) in _CLAIMED_STATUSES
        ]
        edges = self.store.list_dependencies(engagement_id)
        return {
            "engagement_id": engagement_id,
            "generated_at": now,
            "objectives": objectives,
            "task_counts": task_counts,
            "coverage": coverage,
            "ready_tasks": ready_tasks,
            "blocked_tasks": blocked_tasks,
            "claimed_tasks": claimed_tasks,
            "task_dag": {
                "nodes": total,
                "edges": len(edges),
                "node_count": total,
                "edge_count": len(edges),
            },
        }

    def agents(self, engagement_id: str) -> list[dict[str, Any]]:
        engagement_id = str(engagement_id)
        now = float(self.store.now())
        out: list[dict[str, Any]] = []
        for row in self.store.list_agents(engagement_id):
            heartbeat_at = row.get("last_heartbeat_at")
            progress_at = row.get("last_progress_at")
            heartbeat_age = self._age(now, heartbeat_at)
            progress_age = self._age(now, progress_at)
            out.append(
                {
                    "agent_id": row.get("agent_id"),
                    "role": row.get("role"),
                    "lifecycle_state": row.get("lifecycle_state"),
                    "current_task_id": row.get("current_task_id"),
                    "last_heartbeat_at": heartbeat_at,
                    "last_progress_at": progress_at,
                    "heartbeat_age": heartbeat_age,
                    "progress_age": progress_age,
                    "meaningful_progress_age": progress_age,
                    "last_progress_age": progress_age,
                    "resource_usage": redact_value(dict(row.get("resource_usage") or {})),
                    "failure_count": int(row.get("failure_count") or 0),
                    "retry_count": int(row.get("retry_count") or 0),
                    "cancellation_state": row.get("cancellation_state") or "",
                    "is_commander": bool(row.get("is_commander")),
                    "capabilities": list(row.get("capabilities") or []),
                    "heartbeat_sequence": int(row.get("heartbeat_sequence") or 0),
                    "registered_at": row.get("registered_at"),
                    "terminated_at": row.get("terminated_at"),
                    "last_progress_note": redact_value(row.get("last_progress_note") or ""),
                }
            )
        return out

    def coordination(self, engagement_id: str) -> dict[str, Any]:
        engagement_id = str(engagement_id)
        now = float(self.store.now())

        ack_counts: dict[str, int] = {}
        for agent in self.store.list_agents(engagement_id):
            agent_id = str(agent.get("agent_id") or "")
            if not agent_id:
                continue
            for announcement_id in self.store.acknowledged_announcements(
                engagement_id, agent_id
            ):
                ack_counts[announcement_id] = ack_counts.get(announcement_id, 0) + 1

        announcement_items: list[dict[str, Any]] = []
        for row in self.store.list_announcements(
            engagement_id, active_only=True, now=now, limit=100
        ):
            active = row.get("superseded_by") is None and (
                row.get("expires_at") is None or float(row["expires_at"]) > now
            )
            if not active:
                continue
            announcement_id = str(row.get("announcement_id") or "")
            announcement_items.append(
                {
                    "id": announcement_id,
                    "announcement_id": announcement_id,
                    "type": row.get("announcement_type"),
                    "announcement_type": row.get("announcement_type"),
                    "title": row.get("title"),
                    "priority": int(row.get("priority") or 0),
                    "active": True,
                    "acknowledged_count": int(ack_counts.get(announcement_id, 0)),
                    "requires_ack": bool(row.get("requires_ack")),
                    "author_id": row.get("author_id"),
                    "created_at": row.get("created_at"),
                    "expires_at": row.get("expires_at"),
                    "content": redact_value(row.get("content") or ""),
                }
            )

        assignment_rows = self.store.list_assignments(
            engagement_id, active_only=True, now=now
        )
        by_agent: dict[str, int] = {}
        for assignment in assignment_rows:
            agent_id = str(assignment.get("agent_id") or "")
            by_agent[agent_id] = by_agent.get(agent_id, 0) + 1

        note_counts: dict[str, int] = {}
        for note_type in NoteType:
            note_counts[note_type.value] = self.store.count_notes(
                engagement_id, note_types=[note_type.value]
            )
        note_counts["total"] = self.store.count_notes(engagement_id)

        def _count(statuses: Iterable[str]) -> int:
            return int(self.store.count_tasks(engagement_id, statuses=list(statuses)))

        tasks = {
            "available": _count(_AVAILABLE_STATUSES),
            "claimed": _count(_CLAIMED_STATUSES),
            "submitted": _count([TaskStatus.SUBMITTED.value]),
            "accepted": _count([TaskStatus.ACCEPTED.value]),
            "rejected": _count([TaskStatus.REJECTED.value]),
            "failed": _count([TaskStatus.FAILED.value]),
            "blocked": _count([TaskStatus.BLOCKED.value]),
        }

        open_assistance = self.store.list_assistance_requests(
            engagement_id, status=AssistanceStatus.OPEN.value, limit=1000
        )
        open_count = len(open_assistance)

        return {
            "engagement_id": engagement_id,
            "generated_at": now,
            "announcements": {
                "active_count": len(announcement_items),
                "count": len(announcement_items),
                "active": len(announcement_items),
                "items": announcement_items,
            },
            "assignments": {
                "active_count": len(assignment_rows),
                "total": len(assignment_rows),
                "by_agent": by_agent,
                "per_agent": dict(by_agent),
                "active_states": [AssignmentStatus.ASSIGNED.value],
            },
            "notes": note_counts,
            "tasks": tasks,
            "assistance_requests": {
                "open": open_count,
                "open_count": open_count,
            },
        }

    def task_details(self, engagement_id: str, task_id: str) -> dict[str, Any]:
        engagement_id = str(engagement_id)
        task_id = str(task_id)
        task = self.store.get_task(task_id, engagement_id=engagement_id)
        if not task:
            raise TaskNotFoundError(
                f"task {task_id!r} does not exist in engagement {engagement_id!r}"
            )

        parent_task: dict[str, Any] | None = None
        parent_id = task.get("parent_task_id")
        if parent_id:
            raw_parent = self.store.get_task(
                str(parent_id), engagement_id=engagement_id
            )
            if raw_parent is not None:
                parent_task = self._safe_task(raw_parent)

        dependencies = self.store.task_dependencies(task_id)
        dependents = self.store.task_dependents(engagement_id, task_id)
        children = [
            self._safe_task(child)
            for child in self.store.list_tasks(
                engagement_id, parent_task_id=task_id, limit=100
            )
        ]
        submissions = [
            self._submission_projection(item)
            for item in self.store.list_submissions(
                engagement_id, task_id=task_id, limit=50
            )
        ]

        raw_events = self.store.read_events(
            engagement_id,
            after_event_id=0,
            limit=int(
                getattr(self.store.limits, "max_poll_batch", 100) or 100
            ),
        )
        matching_events = [
            self._event_projection(event)
            for event in raw_events
            if str(event.get("task_id") or "") == task_id
        ]

        safe_task = self._safe_task(task)
        return {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "task": safe_task,
            "parent_task": parent_task,
            "parent": parent_task,
            "objective_id": task.get("objective_id"),
            "parent_task_id": parent_id,
            "dependencies": dependencies,
            "dependents": dependents,
            "children": children,
            "attempt_count": int(task.get("attempt_count") or 0),
            "fencing_version": int(task.get("fencing_version") or 0),
            "lease_expires_at": task.get("lease_expires_at"),
            "required_evidence": int(task.get("required_evidence") or 0),
            "required_deliverables": list(task.get("required_deliverables") or []),
            "completion_conditions": list(task.get("completion_conditions") or []),
            "submissions": submissions,
            "events": matching_events,
            "matching_events": list(matching_events),
        }

    def event_timeline(
        self,
        engagement_id: str,
        *,
        after_event_id: int = 0,
        limit: int = 200,
        event_types: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        engagement_id = str(engagement_id)
        max_batch = int(getattr(self.store.limits, "max_poll_batch", 100) or 100)
        bound = max(1, min(int(limit), max_batch))
        raw = self.store.read_events(
            engagement_id,
            after_event_id=int(after_event_id),
            limit=bound,
            event_types=event_types,
        )
        events = [self._event_projection(event) for event in raw]
        events.sort(key=lambda item: item["event_id"])
        return events

    def snapshot(self, engagement_id: str) -> dict[str, Any]:
        engagement_id = str(engagement_id)
        now = float(self.store.now())
        overview = self.overview(engagement_id)
        agents = self.agents(engagement_id)
        coordination = self.coordination(engagement_id)
        events = self.event_timeline(engagement_id, limit=200)
        notes = [
            _sanitize(note)
            for note in self.store.list_notes(
                engagement_id,
                include_superseded=True,
                include_stale=True,
                limit=int(getattr(self.store.limits, "max_context_notes", 50) or 50),
            )
        ]
        tasks = [
            self._safe_task(task)
            for task in self.store.list_tasks(
                engagement_id, limit=self._task_limit()
            )
        ]
        snapshot = {
            "engagement_id": engagement_id,
            "generated_at": now,
            "overview": overview,
            "agents": agents,
            "coordination": coordination,
            "events": events,
            "timeline": list(events),
            "notes": notes,
            "tasks": tasks,
        }
        return _sanitize(snapshot)

    def markdown(self, engagement_id: str) -> str:
        snapshot = self.snapshot(engagement_id)
        overview = snapshot["overview"]
        coordination = snapshot["coordination"]
        coverage = overview["coverage"]
        dag = overview["task_dag"]

        def _age(value: Any) -> str:
            if value is None:
                return "-"
            try:
                return f"{float(value):.1f}s"
            except (TypeError, ValueError):
                return str(value)

        lines: list[str] = [
            f"# Coordination Snapshot: {engagement_id}",
            "",
            "## Overview",
            f"- Objectives: {len(overview['objectives'])}",
            (
                f"- Coverage: {coverage['accepted']}/{coverage['total']} accepted "
                f"({coverage['pct']}%)"
            ),
            (
                f"- Ready: {len(overview['ready_tasks'])} | "
                f"Blocked: {len(overview['blocked_tasks'])} | "
                f"Claimed: {len(overview['claimed_tasks'])}"
            ),
            f"- DAG: {dag['nodes']} nodes / {dag['edges']} edges",
        ]
        for objective in overview["objectives"][:20]:
            lines.append(
                f"  - {objective.get('title')} "
                f"[{objective.get('status')} / {objective.get('classification')}]"
            )

        lines.extend(["", "## Agents"])
        for agent in snapshot["agents"]:
            lines.append(
                f"- {agent['agent_id']} role={agent['role']} "
                f"state={agent['lifecycle_state']} "
                f"task={agent.get('current_task_id') or '-'} "
                f"heartbeat_age={_age(agent.get('heartbeat_age'))} "
                f"progress_age={_age(agent.get('meaningful_progress_age'))}"
            )

        task_summary = coordination["tasks"]
        note_summary = {
            key: value
            for key, value in coordination["notes"].items()
            if key != "total" and value
        }
        lines.extend(
            [
                "",
                "## Coordination",
                (
                    "- Announcements active: "
                    f"{coordination['announcements']['active_count']}"
                ),
                f"- Assignments active: {coordination['assignments']['active_count']}",
                f"- Notes: {note_summary or 'none'} (total {coordination['notes'].get('total', 0)})",
                (
                    "- Tasks: "
                    + ", ".join(
                        f"{key}={task_summary.get(key, 0)}"
                        for key in (
                            "available",
                            "claimed",
                            "submitted",
                            "accepted",
                            "rejected",
                            "failed",
                            "blocked",
                        )
                    )
                ),
                (
                    "- Assistance requests open: "
                    f"{coordination['assistance_requests']['open']}"
                ),
            ]
        )

        lines.extend(["", "## Timeline"])
        for event in snapshot["events"][-20:]:
            lines.append(
                f"- #{event['event_id']} {event['event_type']} "
                f"agent={event['agent_id'] or '-'} task={event['task_id'] or '-'}"
            )
        return "\n".join(lines).strip() + "\n"


__all__ = ["CoordinationObservability"]
