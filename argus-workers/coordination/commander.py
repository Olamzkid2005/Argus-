"""Commander orchestration over the shared-state coordination store.

The commander is an ordinary registered agent with ``is_commander=True``.  It
has no private database access and no special mutation path: every change to
announcements, assignments, tasks or priorities goes through
:class:`coordination.api.CoordinationAPI` with the commander's trusted
:class:`~coordination.models.AgentContext`.

What this module adds is the *strategic loop* around that API:

* ``establish_mission`` turns a directive and a list of objectives into
  authoritative announcements, root tasks and assignments;
* ``observe`` produces an authoritative snapshot of the shared state;
* ``evaluate_events`` consumes the durable event cursor and separates real
  progress from liveness noise (heartbeats, lease renewals, bare progress
  pings);
* ``tick`` detects stagnation, repeated failure, verification rejection and
  high-confidence discoveries and performs a modest evidence-driven replan;
* ``replan`` applies task creation/priority/cancellation changes and publishes
  an ``INVESTIGATION_REPLANNED`` announcement.

A commander may disappear at any time; worker agents keep claiming, submitting
and landing work directly through the API.  A new ``CommanderService`` recovers
from the durable cursor and shared-state tables via ``recover``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Sequence
from typing import Any

from coordination.models import (
    TERMINAL_TASK_STATES,
    AcceptanceStatus,
    AnnouncementType,
    NoteType,
    TaskStatus,
)
from coordination.store import (
    EV_COMMANDER_MISSION,
    EV_COMMANDER_REPLANNED,
    EV_LANDED_ACCEPTED,
    EV_LANDED_REJECTED,
    EV_NOTE_PUBLISHED,
    EV_TASK_ACCEPTED,
    EV_TASK_ASSISTANCE_REQUESTED,
    EV_TASK_CREATED,
    EV_TASK_FAILED,
    EV_TASK_REJECTED,
    EV_TASK_UNBLOCKED,
)

#: Event types that by themselves represent meaningful progress.  Liveness
#: noise (agent.heartbeat, task.lease_renewed, task.claimed, bare
#: task.progress/agent.progress) is deliberately absent.
MEANINGFUL_EVENT_TYPES = frozenset(
    {
        EV_NOTE_PUBLISHED,
        EV_TASK_ACCEPTED,
        EV_LANDED_ACCEPTED,
        EV_TASK_CREATED,
        EV_TASK_UNBLOCKED,
        EV_TASK_ASSISTANCE_REQUESTED,
        EV_COMMANDER_REPLANNED,
    }
)

_ASSET_KNOWLEDGE_TYPES = frozenset(
    {
        "ASSET",
        "SERVICE",
        "ENDPOINT",
        "TECHNOLOGY",
        "AUTH_MECHANISM",
        "AUTHORIZATION",
    }
)

_DISCOVERY_MARKER_KEYS = (
    "new_finding",
    "new_findings",
    "new_finding_ids",
    "finding_id",
    "finding_ids",
    "findings",
    "asset",
    "assets",
    "asset_refs",
    "new_asset",
    "new_assets",
    "discovered_assets",
    "discovered_targets",
    "discovery",
)

_EVIDENCE_MARKER_KEYS = _DISCOVERY_MARKER_KEYS + (
    "evidence",
    "evidence_refs",
    "evidence_ref_count",
    "evidence_ids",
    "new_evidence",
    "artifact",
    "artifacts",
)

_TARGET_RE = re.compile(
    r"(?:https?://[^\s'\"<>]+)|(?:\b[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}\b)"
)

_OPEN_FOR_REPRIORITISE = frozenset(
    {
        TaskStatus.READY.value,
        TaskStatus.PENDING.value,
        TaskStatus.BLOCKED.value,
    }
)


def _truthy_marker(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value > 0
    if isinstance(value, (list, tuple, set, dict, str)):
        return bool(value)
    return value is not None




def _mission_key(engagement_id: str, *parts: Any) -> str:
    """Deterministic idempotency key scoped to one engagement."""
    raw = "|".join([str(engagement_id)] + [str(part) for part in parts])
    return "mission:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def _public_row(row: Any) -> dict[str, Any]:
    """Return a row without fencing secrets when exposing observation state."""
    if not isinstance(row, dict):
        return {}
    return {key: value for key, value in row.items() if key != "claim_token"}


class CommanderService:
    """Strategic commander loop backed exclusively by the shared-state API."""

    def __init__(
        self,
        api: Any,
        ctx: Any,
        *,
        cursor_consumer: str = "commander",
        stagnation_window_seconds: float = 600.0,
        repeated_failure_threshold: int = 3,
        discovery_db_path: Any = None,
    ) -> None:
        self.api = api
        self.ctx = ctx
        self.store = api.store
        self.cursor_consumer = str(cursor_consumer or "commander")
        self.stagnation_window_seconds = float(stagnation_window_seconds)
        self.repeated_failure_threshold = int(repeated_failure_threshold)
        self.discovery_db_path = discovery_db_path

    # ── event/classification helpers ───────────────────────────────────────

    @staticmethod
    def _payload(event: dict[str, Any]) -> dict[str, Any]:
        payload = event.get("payload")
        return payload if isinstance(payload, dict) else {}

    @classmethod
    def _payload_has_any_marker(
        cls, payload: dict[str, Any], keys: Iterable[str]
    ) -> bool:
        return any(_truthy_marker(payload.get(key)) for key in keys)

    @classmethod
    def _is_meaningful_event(cls, event: dict[str, Any]) -> bool:
        event_type = str(event.get("event_type") or "")
        if event_type in MEANINGFUL_EVENT_TYPES:
            return True
        payload = cls._payload(event)
        return cls._payload_has_any_marker(payload, _EVIDENCE_MARKER_KEYS)

    @classmethod
    def _is_finding_or_asset_event(cls, event: dict[str, Any]) -> bool:
        event_type = str(event.get("event_type") or "")
        payload = cls._payload(event)
        if cls._payload_has_any_marker(payload, _DISCOVERY_MARKER_KEYS):
            return True
        if event_type == EV_NOTE_PUBLISHED:
            if str(payload.get("note_type") or "") == NoteType.DISCOVERY.value:
                return True
            if str(payload.get("knowledge_type") or "") in _ASSET_KNOWLEDGE_TYPES:
                return True
            try:
                if int(payload.get("evidence_ref_count") or 0) > 0:
                    return True
            except (TypeError, ValueError):
                pass
        return False

    # ── mission establishment ──────────────────────────────────────────────

    def _emit_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        task_id: str = "",
        now: float | None = None,
    ) -> int:
        stamp = self.store.now(now)
        with self.store._tx(True) as tx:  # noqa: SLF001 - same coordination package
            return self.store.emit_event(
                tx,
                org_id=self.ctx.org_id,
                engagement_id=self.ctx.engagement_id,
                event_type=event_type,
                now=stamp,
                agent_id=self.ctx.agent_id,
                task_id=task_id,
                payload=payload,
            )

    def _advance_cursor(self, now: float | None = None) -> int:
        last_id = self.store.last_event_id(self.ctx.engagement_id)
        return self.store.set_cursor(
            self.ctx.engagement_id,
            self.cursor_consumer,
            last_id,
            now=self.store.now(now),
        )

    def establish_mission(
        self,
        *,
        directive: str,
        objectives: Sequence[dict],
        assignments: Sequence[dict] | None = None,
        title: str = "Engagement directive",
    ) -> dict:
        """Publish the directive, objectives, root tasks, and team assignments."""
        api = self.api
        ctx = self.ctx
        objective_list = list(objectives or [])

        announcement = api.publish_announcement(
            ctx,
            announcement_type=AnnouncementType.ENGAGEMENT_DIRECTIVE.value,
            title=title,
            content=str(directive or ""),
            priority=10,
            requires_ack=True,
            idempotency_key=_mission_key(ctx.engagement_id, "directive", title, directive),
        )

        from supervision.objectives import create_objective

        backend = getattr(getattr(self.store, "_database", None), "backend", None)
        backend_path = getattr(backend, "path", None)
        objective_db_path = (
            backend_path
            if backend_path and str(backend_path) != ":memory:"
            else None
        )
        objective_entries: list[dict[str, Any]] = []
        for index, raw_objective in enumerate(objective_list):
            objective = dict(raw_objective or {})
            objective_id = str(
                objective.get("objective_id") or f"objective-{index + 1}"
            ).strip()
            objective_title = str(
                objective.get("title") or objective_id or f"Objective {index + 1}"
            )
            objective_description = str(objective.get("description") or "")
            priority = int(objective.get("priority", 0) or 0)
            create_objective(
                ctx.engagement_id,
                objective_description or objective_title,
                objective_id=objective_id,
                kind=str(objective.get("kind") or "generic"),
                required_outcome=str(
                    objective.get("required_outcome")
                    or objective_description
                    or objective_title
                ),
                evidence_requirements=list(objective.get("evidence_requirements") or []),
                assigned_agent=str(objective.get("assigned_agent") or ""),
                db_path=objective_db_path,
            )

            api.publish_announcement(
                ctx,
                announcement_type=AnnouncementType.OBJECTIVE_CREATED.value,
                title=f"Objective: {objective_title}"[:200],
                content=(
                    f"objective_id={objective_id}\n"
                    f"{objective_description}"
                ),
                priority=priority,
                idempotency_key=_mission_key(
                    ctx.engagement_id, "objective", objective_id, objective_title, objective_description
                ),
            )

            task, _created = api.create_subtask(
                ctx,
                title=objective_title,
                description=objective_description,
                task_type=str(objective.get("task_type") or "investigation"),
                parent_task_id=None,
                objective_id=objective_id,
                required_capabilities=objective.get("required_capabilities") or [],
                priority=priority,
                completion_conditions=objective.get("completion_conditions") or [],
                required_deliverables=objective.get("required_deliverables") or [],
                required_evidence=int(objective.get("required_evidence") or 0),
                targets=objective.get("targets") or [],
                dependencies=objective.get("dependencies")
                or objective.get("depends_on")
                or [],
                origin_note_id=objective.get("origin_note_id"),
                dedupe_key=f"objective:{objective_id}",
                max_retries=objective.get("max_retries"),
                collaborative=bool(objective.get("collaborative", False)),
                question=objective.get("question"),
            )
            objective_entries.append(
                {"objective_id": objective_id, "task": task}
            )

        created_assignments: list[dict[str, Any]] = []
        existing_assignments = self.store.list_assignments(
            ctx.engagement_id, active_only=True
        )
        for raw_assignment in list(assignments or []):
            assignment = dict(raw_assignment or {})
            agent_id = str(
                assignment.get("agent_id") or assignment.get("agent") or ""
            ).strip()
            objective_id = assignment.get("objective_id")
            responsibility = str(
                assignment.get("responsibility")
                or (
                    f"Contribute to objective {objective_id}"
                    if objective_id
                    else "Contribute to the engagement"
                )
            )
            role_value = assignment.get("role")
            objective_value = str(objective_id) if objective_id is not None else None
            reused = next(
                (
                    existing
                    for existing in existing_assignments
                    if str(existing.get("agent_id")) == agent_id
                    and str(existing.get("objective_id") or "") == str(objective_value or "")
                    and (
                        role_value is None
                        or str(existing.get("role") or "") == str(role_value)
                    )
                    and str(existing.get("responsibility") or "") == responsibility
                ),
                None,
            )
            if reused is not None:
                created_assignments.append(reused)
                continue
            created = api.create_assignment(
                ctx,
                agent_id=agent_id,
                responsibility=responsibility,
                role=role_value,
                objective_id=objective_value,
                priority=int(assignment.get("priority", 0) or 0),
                expires_at=assignment.get("expires_at"),
            )
            created_assignments.append(created)
            existing_assignments.append(created)

        task_ids = [str(entry["task"]["task_id"]) for entry in objective_entries]
        self._emit_event(
            EV_COMMANDER_MISSION,
            {
                "title": title,
                "announcement_id": announcement.get("announcement_id"),
                "objective_ids": [
                    str(entry["objective_id"]) for entry in objective_entries
                ],
                "task_ids": task_ids,
                "assignment_ids": [
                    str(a.get("assignment_id")) for a in created_assignments
                ],
            },
        )
        return {
            "announcement": announcement,
            "objectives": objective_entries,
            "assignments": created_assignments,
        }

    # ── observation ────────────────────────────────────────────────────────

    def _all_tasks(self) -> list[dict[str, Any]]:
        return self.store.list_tasks(
            self.ctx.engagement_id,
            limit=max(500, int(self.store.limits.max_tasks_per_engagement) + 100),
        )

    @staticmethod
    def _classify_objective(task: dict[str, Any]) -> str:
        status = str(task.get("status") or "")
        if status == TaskStatus.ACCEPTED.value:
            return "accepted"
        if status in (
            TaskStatus.BLOCKED.value,
            TaskStatus.FAILED.value,
            TaskStatus.CANCELLED.value,
        ):
            return "blocked"
        return "in_progress"

    def observe(self) -> dict:
        """Return an authoritative snapshot of shared state without advancing cursors."""
        engagement_id = self.ctx.engagement_id
        tasks = [_public_row(task) for task in self._all_tasks()]
        roots = [task for task in tasks if not task.get("parent_task_id")]

        objectives: list[dict[str, Any]] = []
        for task in roots:
            objectives.append(
                {
                    "objective_id": task.get("objective_id"),
                    "task_id": task.get("task_id"),
                    "title": task.get("title"),
                    "status": task.get("status"),
                    "classification": self._classify_objective(task),
                    "task": task,
                }
            )

        task_counts: dict[str, int] = {status.value: 0 for status in TaskStatus}
        for task in tasks:
            status = str(task.get("status") or "")
            if status in task_counts:
                task_counts[status] += 1
            else:
                task_counts[status] = task_counts.get(status, 0) + 1

        blocked_tasks = [
            task for task in tasks if str(task.get("status")) == TaskStatus.BLOCKED.value
        ]
        available_tasks = [
            task for task in tasks if str(task.get("status")) == TaskStatus.READY.value
        ]

        agents: list[dict[str, Any]] = []
        for agent in self.store.list_agents(engagement_id):
            entry = _public_row(agent)
            entry["lifecycle"] = str(agent.get("lifecycle_state") or "")
            agents.append(entry)

        note_counts: dict[str, int] = {}
        for note_type in NoteType:
            note_counts[note_type.value] = self.store.count_notes(
                engagement_id, note_types=[note_type.value]
            )

        submissions = [
            _public_row(submission)
            for submission in self.store.list_submissions(engagement_id, limit=100000)
        ]
        accepted_submissions = sum(
            1
            for sub in submissions
            if str(sub.get("acceptance_status")) == AcceptanceStatus.ACCEPTED.value
        )
        rejected_submissions = sum(
            1
            for sub in submissions
            if str(sub.get("acceptance_status")) == AcceptanceStatus.REJECTED.value
        )
        pending_submissions = sum(
            1
            for sub in submissions
            if str(sub.get("acceptance_status")) == AcceptanceStatus.PENDING.value
        )
        submission_counts = {
            "accepted": accepted_submissions,
            "rejected": rejected_submissions,
            "pending": pending_submissions,
            "total": len(submissions),
        }

        cursor = self.store.get_cursor(engagement_id, self.cursor_consumer)
        recent_events = self.store.read_events(
            engagement_id,
            after_event_id=cursor,
            limit=self.store.limits.max_poll_batch,
        )

        return {
            "engagement_id": engagement_id,
            "cursor": cursor,
            "observed_at": self.store.now(),
            "objectives": objectives,
            "task_counts": task_counts,
            "blocked_tasks": blocked_tasks,
            "available_tasks": available_tasks,
            "ready_tasks": available_tasks,
            "agents": agents,
            "note_counts": note_counts,
            "submissions": submission_counts,
            "submission_counts": submission_counts,
            "submissions_accepted": accepted_submissions,
            "submissions_rejected": rejected_submissions,
            "recent_events": recent_events,
        }

    # ── event evaluation/stagnation ────────────────────────────────────────

    def _latest_meaningful_timestamp(self) -> float | None:
        """Latest meaningful-progress timestamp via one bounded aggregate query.

        Scanning forward page-by-page would only see the oldest events once the
        engagement exceeds one poll batch; the database aggregate always returns
        the real latest timestamp regardless of history length.
        """
        try:
            return self.store.latest_event_timestamp(
                self.ctx.engagement_id,
                event_types=sorted(MEANINGFUL_EVENT_TYPES),
            )
        except Exception:  # noqa: BLE001 - a failed read must not fake stagnation
            return self.store.now()

    def evaluate_events(self, *, now=None, advance: bool = True) -> dict:
        """Consume the commander cursor and classify progress signals + stagnation."""
        engagement_id = self.ctx.engagement_id
        events = self.store.poll_events(
            engagement_id,
            consumer=self.cursor_consumer,
            limit=self.store.limits.max_poll_batch,
            event_types=None,
            advance=bool(advance),
        )

        meaningful_events = [
            event for event in events if self._is_meaningful_event(event)
        ]
        new_notes = sum(
            1 for event in events if event.get("event_type") == EV_NOTE_PUBLISHED
        )
        accepted_task_keys: set[str] = set()
        accepted_fallback = 0
        for event in events:
            if event.get("event_type") not in (EV_TASK_ACCEPTED, EV_LANDED_ACCEPTED):
                continue
            task_id = str(event.get("task_id") or "")
            if task_id:
                accepted_task_keys.add(task_id)
            else:
                accepted_fallback += 1
        accepted_tasks = len(accepted_task_keys) + accepted_fallback
        new_tasks = sum(
            1 for event in events if event.get("event_type") == EV_TASK_CREATED
        )
        new_findings_or_assets = sum(
            1 for event in events if self._is_finding_or_asset_event(event)
        )

        tasks = self._all_tasks()
        unfinished_tasks = [
            task
            for task in tasks
            if str(task.get("status") or "") not in TERMINAL_TASK_STATES
        ]
        stagnant = False
        if unfinished_tasks:
            latest = self._latest_meaningful_timestamp()
            current = self.store.now(now)
            if latest is None:
                stagnant = True
            else:
                stagnant = (current - latest) > self.stagnation_window_seconds

        return {
            "events": events,
            "meaningful": bool(meaningful_events),
            "signals": {
                "new_notes": new_notes,
                "accepted_tasks": accepted_tasks,
                "new_tasks": new_tasks,
                "new_findings_or_assets": new_findings_or_assets,
            },
            "stagnant": stagnant,
        }

    # ── replanning ─────────────────────────────────────────────────────────

    def _discovered_targets(self, events: Sequence[dict[str, Any]]) -> list[str]:
        targets: list[str] = []
        seen: set[str] = set()

        def add(value: Any) -> None:
            text = str(value or "").strip()
            if len(text) < 3:
                return
            lowered = text.lower()
            if lowered in seen:
                return
            seen.add(lowered)
            targets.append(text)

        for event in events:
            payload = self._payload(event)
            for key in ("target", "asset", "discovered_target", "url"):
                if payload.get(key):
                    add(payload[key])
            if event.get("event_type") != EV_NOTE_PUBLISHED:
                continue
            note = None
            note_id = payload.get("note_id")
            if note_id:
                note = self.store.get_note(
                    str(note_id), engagement_id=self.ctx.engagement_id
                )
            if payload.get("target"):
                add(payload.get("target"))
            if note:
                if note.get("target"):
                    add(note.get("target"))
                text = f"{note.get('title') or ''} {note.get('content') or ''}"
            else:
                text = str(payload.get("note") or "")
            for match in _TARGET_RE.findall(text):
                add(match)
        return targets

    def _reprioritise_for_targets(
        self, targets: Sequence[str], *, bump: int = 5
    ) -> tuple[dict[str, int], dict[str, dict[str, Any]]]:
        if not targets:
            return {}, {}
        tasks = self._all_tasks()
        roots = [task for task in tasks if not task.get("parent_task_id")]
        finished_objectives = {
            str(root.get("objective_id"))
            for root in roots
            if root.get("objective_id") is not None
            and str(root.get("status") or "") in TERMINAL_TASK_STATES
        }
        lowered_targets = [
            str(target).strip().lower()
            for target in targets
            if str(target).strip()
        ]
        reprioritised_ids: dict[str, int] = {}
        snapshots: dict[str, dict[str, Any]] = {}
        for task in tasks:
            status = str(task.get("status") or "")
            if status not in _OPEN_FOR_REPRIORITISE:
                continue
            objective_id = task.get("objective_id")
            if (
                objective_id is not None
                and str(objective_id) in finished_objectives
            ):
                continue
            haystack = " ".join(
                [
                    str(task.get("title") or ""),
                    str(task.get("description") or ""),
                    " ".join(str(t) for t in (task.get("targets") or [])),
                ]
            ).lower()
            if not any(target in haystack for target in lowered_targets):
                continue
            current_priority = int(task.get("priority") or 0)
            new_priority = min(100, current_priority + int(bump))
            if new_priority == current_priority:
                continue
            task_id = str(task["task_id"])
            reprioritised_ids[task_id] = new_priority
            snapshots[task_id] = task
        return reprioritised_ids, snapshots

    def replan(
        self,
        *,
        reason: str,
        create_tasks: Sequence[dict] | None = None,
        reprioritize: dict[str, int] | None = None,
        cancel_tasks: dict[str, str] | None = None,
        summary: str = "",
        now=None,
    ) -> dict:
        """Apply strategic changes through the API and announce the replan."""
        api = self.api
        ctx = self.ctx

        created: list[dict[str, Any]] = []
        for raw_item in list(create_tasks or []):
            item = dict(raw_item or {})
            dependencies = item.get("dependencies")
            if dependencies is None:
                dependencies = item.get("depends_on")
            task, _is_new = api.create_subtask(
                ctx,
                title=str(item.get("title") or "Follow-up task"),
                description=str(item.get("description") or ""),
                task_type=str(item.get("task_type") or "investigation"),
                parent_task_id=item.get("parent_task_id"),
                objective_id=item.get("objective_id"),
                required_capabilities=item.get("required_capabilities") or [],
                priority=int(item.get("priority", 0) or 0),
                completion_conditions=item.get("completion_conditions") or [],
                required_deliverables=item.get("required_deliverables") or [],
                required_evidence=int(item.get("required_evidence") or 0),
                targets=item.get("targets") or [],
                dependencies=dependencies or [],
                origin_note_id=item.get("origin_note_id"),
                dedupe_key=item.get("dedupe_key"),
                max_retries=item.get("max_retries"),
                collaborative=bool(item.get("collaborative", False)),
                question=item.get("question"),
                now=now,
            )
            created.append(task)

        reprioritized: dict[str, dict[str, Any]] = {}
        for task_id, priority in (reprioritize or {}).items():
            updated = api.set_task_priority(
                ctx,
                str(task_id),
                int(priority),
                reason=reason,
                now=now,
            )
            reprioritized[str(task_id)] = updated

        cancelled: list[dict[str, Any]] = []
        for task_id, cancel_reason in (cancel_tasks or {}).items():
            updated = api.cancel_task(
                ctx,
                str(task_id),
                reason=str(cancel_reason or reason),
                now=now,
            )
            cancelled.append(updated)

        created_ids = [str(task.get("task_id")) for task in created]
        reprioritized_summary = {
            task_id: int(task.get("priority") or 0)
            for task_id, task in reprioritized.items()
        }
        cancelled_summary = {
            str(task.get("task_id")): str(task.get("cancellation_reason") or "")
            for task in cancelled
        }
        content_lines = [
            f"Reason: {reason}",
            f"Created tasks: {len(created)} {created_ids}",
            f"Reprioritized: {reprioritized_summary}",
            f"Cancelled: {cancelled_summary}",
        ]
        if summary:
            content_lines.append(f"Summary: {summary}")

        announcement = api.publish_announcement(
            ctx,
            announcement_type=AnnouncementType.INVESTIGATION_REPLANNED.value,
            title="Investigation replanned",
            content="\n".join(content_lines),
            priority=8,
        )

        self._emit_event(
            EV_COMMANDER_REPLANNED,
            {
                "reason": reason,
                "summary": summary,
                "announcement_id": announcement.get("announcement_id"),
                "created": created_ids,
                "reprioritized": reprioritized_summary,
                "cancelled": cancelled_summary,
            },
            now=now,
        )
        # A replan has observed all state up to and including this replan.
        self._advance_cursor(now=now)

        return {
            "reason": reason,
            "created": created,
            "reprioritized": reprioritized,
            "cancelled": cancelled,
            "announcement": announcement,
        }

    # ── WP2 failure attempts and concrete alternatives ─────────────────────

    def _replan_db_path(self) -> str | None:
        backend = getattr(getattr(self.store, "_database", None), "backend", None)
        backend_path = getattr(backend, "path", None)
        if backend_path and str(backend_path) != ":memory:":
            return str(backend_path)
        return None

    def _task_for_event(
        self, event: dict[str, Any]
    ) -> tuple[dict[str, Any], str]:
        """Return the task and real objective id for a failure event."""
        payload = self._payload(event)
        task_id = str(event.get("task_id") or payload.get("task_id") or "")
        task = None
        if task_id:
            try:
                task = self.store.get_task(
                    task_id, engagement_id=self.ctx.engagement_id
                )
            except Exception:
                task = None
        task = dict(task or {"task_id": task_id})
        objective_id = str(
            task.get("objective_id") or payload.get("objective_id") or ""
        ).strip()
        visited: set[str] = set()
        parent_id = str(task.get("parent_task_id") or "")
        while (not objective_id or objective_id.lower() == "root") and parent_id:
            if parent_id in visited:
                break
            visited.add(parent_id)
            parent = None
            try:
                parent = self.store.get_task(
                    parent_id, engagement_id=self.ctx.engagement_id
                )
            except Exception:
                parent = None
            if not parent:
                break
            parent_objective = str(parent.get("objective_id") or "").strip()
            if parent_objective and parent_objective.lower() != "root":
                objective_id = parent_objective
                break
            parent_id = str(parent.get("parent_task_id") or "")
        if objective_id.lower() == "root":
            objective_id = ""
        if not objective_id and task_id:
            # A root failure event without an explicit objective still needs a
            # concrete objective key; use the root work item only when it is real.
            objective_id = task_id
        return task, objective_id

    @staticmethod
    def _failure_events(
        events: Sequence[dict[str, Any]],
    ) -> list[tuple[dict[str, Any], str, str, str]]:
        """Return unique (event, task_id, outcome, occurrence_key) failures."""
        out: list[tuple[dict[str, Any], str, str, str]] = []
        seen: set[str] = set()
        for event in events:
            event_type = str(event.get("event_type") or "")
            payload = CommanderService._payload(event)
            task_id = str(event.get("task_id") or payload.get("task_id") or "")
            if event_type in (EV_TASK_REJECTED, EV_LANDED_REJECTED):
                submission_id = str(payload.get("submission_id") or "")
                occurrence = (
                    f"rejected:{submission_id}"
                    if submission_id
                    else f"rejected:{task_id}:{payload.get('reason') or ''}"
                )
                outcome = "rejected"
            elif event_type == EV_TASK_FAILED:
                event_id = event.get("event_id") or event.get("id")
                failure_reason = str(
                    payload.get("failure_reason") or payload.get("reason") or ""
                )
                occurrence = (
                    f"failed:{event_id}"
                    if event_id
                    else f"failed:{task_id}:{failure_reason}"
                )
                outcome = "failed"
            else:
                continue
            if occurrence in seen:
                continue
            seen.add(occurrence)
            out.append((event, task_id, outcome, occurrence))
        return out

    def _failure_approach(
        self, task: dict[str, Any], objective_id: str
    ) -> dict[str, Any]:
        targets = [str(item) for item in (task.get("targets") or []) if str(item)]
        title = str(task.get("title") or "").strip()
        task_type = str(task.get("task_type") or "investigation")
        return {
            "hypothesis": title or f"Complete {objective_id}",
            "objective": objective_id,
            "tool": task_type,
            "input_class": task_type,
            "endpoint": targets[0] if targets else "",
            "parameter": str(task.get("question") or task.get("description") or "")[:300],
            "auth_context": "existing_session",
            "target": targets[0] if targets else "",
        }

    @staticmethod
    def _alternative_candidates(
        *,
        task: dict[str, Any],
        objective_id: str,
        failed_attempt_id: str,
        outcome: str,
    ) -> list[dict[str, Any]]:
        targets = [str(item) for item in (task.get("targets") or []) if str(item)]
        target = targets[0] if targets else ""
        title = str(task.get("title") or objective_id).strip()[:120]
        reason = str(task.get("failure_reason") or "").strip()
        if outcome == "rejected" or str(task.get("task_type") or "") == "verification":
            return [
                {
                    "hypothesis": (
                        f"Independently re-verify '{title}' with a fresh replay "
                        "and a negative control after attempt "
                        f"{failed_attempt_id} was rejected; if the control differs, "
                        "create a test-and-replan item"
                    ),
                    "objective": objective_id,
                    "tool": "browser_replay",
                    "input_class": "replay_steps_with_control",
                    "endpoint": f"{target}#replay" if target else "/replay",
                    "parameter": "control_flow",
                    "auth_context": "fresh_verifier_session",
                    "target": target,
                },
                {
                    "hypothesis": (
                        f"Test-and-replan verification for '{title}': run a minimal "
                        "probe with a different parameter and record the observable "
                        "control result before deciding the next verification"
                    ),
                    "objective": objective_id,
                    "tool": "http_client",
                    "input_class": "query_parameter_probe",
                    "endpoint": f"{target}?probe=control" if target else "/probe",
                    "parameter": "probe",
                    "auth_context": "unauth_control",
                    "target": target,
                },
            ]
        return [
            {
                "hypothesis": (
                    f"Use a different approach for '{title}' after attempt "
                    f"{failed_attempt_id} failed"
                    + (f" ({reason[:120]})" if reason else "")
                    + ": browser-driven form input with a fresh auth context"
                ),
                "objective": objective_id,
                "tool": "browser_navigation",
                "input_class": "ui_form",
                "endpoint": f"{target}#form" if target else "/form",
                "parameter": "form_fields",
                "auth_context": "fresh_session",
                "target": target,
            },
            {
                "hypothesis": (
                    f"Use a different approach for '{title}' after attempt "
                    f"{failed_attempt_id} failed: encoded form payload instead of "
                    "the failed request format"
                ),
                "objective": objective_id,
                "tool": "http_client",
                "input_class": "form_encoded",
                "endpoint": f"{target}/api/alternate" if target else "/api/alternate",
                "parameter": "alternate_parameter",
                "auth_context": "unauth_context",
                "target": target,
            },
            {
                "hypothesis": (
                    f"Use a different approach for '{title}' after attempt "
                    f"{failed_attempt_id} failed: test an alternate parameter with "
                    "a separate auth context"
                ),
                "objective": objective_id,
                "tool": "curl",
                "input_class": "json_payload",
                "endpoint": f"{target}#parameter" if target else "/parameter",
                "parameter": "alternate_parameter",
                "auth_context": "privileged_test_account",
                "target": target,
            },
        ]

    def _create_failure_alternative(
        self,
        *,
        event: dict[str, Any],
        task_id: str,
        outcome: str,
        occurrence_key: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Record one failure and create one concrete alternative work item."""
        from supervision import contract as work_contract
        from supervision.replanning import (
            block_request_without_alternative,
            list_attempts,
            record_failure_and_replan,
            resolve_replan_request,
        )

        task, objective_id = self._task_for_event(event)
        if not objective_id or not task_id:
            return {"skipped": True, "reason": "no real objective_id"}
        payload = self._payload(event)
        reason = str(
            payload.get("reason")
            or payload.get("failure_reason")
            or task.get("failure_reason")
            or outcome
        )
        failed_approach = self._failure_approach(task, objective_id)
        failed_approach["fingerprint"] = work_contract.approach_fingerprint(
            failed_approach
        )
        db_path = self._replan_db_path()
        recorded = record_failure_and_replan(
            engagement_id=self.ctx.engagement_id,
            objective_id=objective_id,
            work_item_id=task_id,
            agent_id=str(task.get("owner_agent_id") or ""),
            outcome=outcome,
            failure_class=work_contract.classify_failure(outcome, reason=reason),
            reason=reason,
            observed_result=reason,
            hypothesis=str(failed_approach.get("hypothesis") or ""),
            technique_fingerprint=failed_approach,
            evidence_refs=[f"coord_task:{task_id}"],
            source="commander_tick",
            occurrence_key=occurrence_key,
            org_id=str(self.ctx.org_id),
            db_path=db_path,
        )
        request = recorded.get("request") or {}
        attempt = recorded.get("attempt") or {}
        if recorded.get("limit_reached"):
            return {
                "attempt": attempt,
                "request": request,
                "objective": recorded.get("objective"),
                "limit_reached": True,
                "created": [],
                "resolved": False,
            }
        if not recorded.get("created") and str(request.get("status") or "") != "open":
            return {
                "attempt": attempt,
                "request": request,
                "objective": recorded.get("objective"),
                "limit_reached": False,
                "created": [],
                "resolved": False,
                "existing": True,
            }
        request_id = str(request.get("request_id") or "")
        previous_rows = list_attempts(
            self.ctx.engagement_id,
            objective_id=objective_id,
            db_path=db_path,
        )
        previous = [
            dict(row.get("technique_fingerprint") or {})
            for row in previous_rows
            if isinstance(row.get("technique_fingerprint"), dict)
        ]
        candidates = self._alternative_candidates(
            task=task,
            objective_id=objective_id,
            failed_attempt_id=str(attempt.get("attempt_id") or request_id),
            outcome=outcome,
        )
        chosen: dict[str, Any] | None = None
        chosen_index = 0
        for index, raw_candidate in enumerate(candidates):
            candidate = dict(raw_candidate)
            if index > 0:
                candidate["parameter"] = (
                    f"{candidate.get('parameter', 'parameter')}_{index + 1}"
                )
                candidate["hypothesis"] = (
                    f"{candidate.get('hypothesis', '')} (variant {index + 1})"
                )
            candidate["fingerprint"] = work_contract.approach_fingerprint(candidate)
            try:
                work_contract.validate_alternative_approach(
                    candidate,
                    previous,
                    failed_attempt={
                        **failed_approach,
                        **(attempt.get("technique_fingerprint") or {}),
                    },
                )
            except work_contract.ContractViolation:
                continue
            chosen = candidate
            chosen_index = index
            break
        if chosen is None:
            blocked = block_request_without_alternative(
                request_id,
                reason="no viable distinct alternative candidate",
                db_path=db_path,
            )
            return {
                "attempt": attempt,
                "request": (blocked.get("request") or request),
                "objective": blocked.get("objective") or recorded.get("objective"),
                "limit_reached": False,
                "created": [],
                "resolved": False,
                "blocker_id": str(
                    ((blocked.get("blocker") or {}).get("blocker_id")) or ""
                ),
                "reason": "no viable distinct alternative candidate",
            }
        if outcome == "rejected" or str(task.get("task_type") or "") == "verification":
            title = f"Alternative verification: {str(task.get('title') or objective_id)[:150]}"
            task_type = "verification"
        else:
            title = f"Alternative approach: {str(task.get('title') or objective_id)[:150]}"
            task_type = "investigation"
        description = (
            f"Replan request {request_id}; failed attempt {attempt.get('attempt_id')}; "
            f"different technique fingerprint {chosen.get('fingerprint')}. "
            f"Approach: {chosen.get('hypothesis')}. "
            f"Tool: {chosen.get('tool')}; input class: {chosen.get('input_class')}; "
            f"endpoint: {chosen.get('endpoint')}; parameter: {chosen.get('parameter')}; "
            f"auth context: {chosen.get('auth_context')}."
        )
        replan_result = self.replan(
            reason=(
                f"Failed {outcome} attempt {attempt.get('attempt_id')} needs a "
                "distinct approach"
            ),
            create_tasks=[
                {
                    "title": title[:200],
                    "description": description[:2000],
                    "task_type": task_type,
                    "objective_id": objective_id,
                    "parent_task_id": task.get("parent_task_id") or None,
                    "required_capabilities": list(
                        task.get("required_capabilities") or []
                    ),
                    "priority": int(task.get("priority") or 0),
                    "completion_conditions": [{"type": "always"}],
                    "required_deliverables": list(
                        task.get("required_deliverables") or []
                    ),
                    "required_evidence": int(task.get("required_evidence") or 0),
                    "targets": list(task.get("targets") or []),
                    "dedupe_key": f"replan:{request_id}:{chosen_index}",
                    "question": str(chosen.get("hypothesis") or ""),
                }
            ],
            summary=(
                f"failure={outcome}; attempt={attempt.get('attempt_id')}; "
                f"fingerprint={chosen.get('fingerprint')}"
            ),
            now=now,
        )
        created = list(replan_result.get("created") or [])
        alternative_task_id = str(created[0].get("task_id") or "") if created else ""
        resolved = None
        if alternative_task_id:
            resolved = resolve_replan_request(
                request_id,
                alternative_work_item_id=alternative_task_id,
                alternative_approach=chosen,
                resolution_note=(
                    f"commander created {alternative_task_id} with tool "
                    f"{chosen.get('tool')} and input class "
                    f"{chosen.get('input_class')}; changes: "
                    + ", ".join(
                        work_contract.material_approach_change(
                            failed_approach, chosen
                        )[1]
                    )
                ),
                db_path=db_path,
            )
        return {
            "attempt": attempt,
            "request": (resolved or {}).get("request") or request,
            "becomes": (resolved or {}).get("request") or request,
            "objective": recorded.get("objective"),
            "limit_reached": False,
            "created": created,
            "alternative_work_item_id": alternative_task_id,
            "alternative_approach": chosen,
            "resolved": bool(resolved),
            "replan_result": replan_result,
        }

    # ── tick / triggers ────────────────────────────────────────────────────

    def _high_confidence_notes(
        self, events: Sequence[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        notes: list[dict[str, Any]] = []
        for event in events:
            if event.get("event_type") != EV_NOTE_PUBLISHED:
                continue
            payload = self._payload(event)
            note = None
            if payload.get("note_id"):
                note = self.store.get_note(
                    str(payload.get("note_id")),
                    engagement_id=self.ctx.engagement_id,
                )
            confidence = payload.get("confidence")
            if confidence is None and note is not None:
                confidence = note.get("confidence")
            try:
                high = confidence is not None and float(confidence) >= 0.8
            except (TypeError, ValueError):
                high = False
            if not high:
                continue
            entry = dict(note or {})
            if not entry:
                entry = {
                    "note_id": payload.get("note_id"),
                    "target": payload.get("target"),
                }
            notes.append(entry)
        return notes

    def _consume_discovery_decisions(self, *, now=None) -> dict[str, Any]:
        """Turn recorded WP3 decisions into follow-up work (planner turn)."""
        from supervision import discoveries as discovery_service

        db_path = self.discovery_db_path
        engagement_id = str(self.ctx.engagement_id)
        pending = discovery_service.list_pending_plan_decisions(
            engagement_id, db_path=db_path
        )
        created: list[dict[str, Any]] = []
        consumed: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        action_work = {"create_work_item", "add_dependency", "add_chain_edge"}
        for decision in pending:
            decision_id = str(decision.get("decision_id") or "")
            kind = str(decision.get("decision") or "no_change")
            payload = decision.get("payload")
            payload = payload if isinstance(payload, dict) else {}
            try:
                if kind in action_work:
                    title = str(
                        payload.get("title")
                        or payload.get("question")
                        or (
                            "Verify auth dependency from discovery"
                            if kind == "add_dependency"
                            else "Test dependent hypothesis from confirmed finding"
                        )
                    )[:200]
                    task, was_created = self.api.create_subtask(
                        self.ctx,
                        title=title,
                        description=(
                            f"Planned from discovery {decision_id}; "
                            f"reason={decision.get('reason')}; "
                            f"source work item={payload.get('source_work_item_id')}"
                        )[:2000],
                        task_type=str(payload.get("task_type") or "investigation"),
                        objective_id=str(decision.get("objective_id") or ""),
                        priority=int(payload.get("priority") or 0),
                        targets=[
                            str(item) for item in payload.get("targets") or [] if str(item)
                        ],
                        question=str(payload.get("question") or title),
                        dedupe_key=f"discovery:{decision_id}",
                        now=now,
                    )
                    task_id = str(task.get("task_id") or "")
                    updated = discovery_service.consume_plan_decision(
                        decision_id,
                        consumed_by=f"commander:{self.ctx.agent_id}",
                        work_item_id=task_id,
                        db_path=db_path,
                    )
                    consumed.append(updated or decision)
                    if was_created:
                        created.append({"decision_id": decision_id, "task": task})
                else:
                    updated = discovery_service.consume_plan_decision(
                        decision_id,
                        consumed_by=f"commander:{self.ctx.agent_id}",
                        db_path=db_path,
                    )
                    consumed.append(updated or decision)
            except Exception as exc:  # noqa: BLE001 - leave decision pending
                errors.append({"decision_id": decision_id, "error": str(exc)[:500]})
        return {"pending": len(pending), "created": created, "consumed": consumed, "errors": errors}

    def tick(self, *, now=None, auto_replan: bool = True) -> dict:
        """Evaluate events, compute triggers and (optionally) replan."""
        evaluation = self.evaluate_events(now=now, advance=True)
        events = evaluation["events"]
        discovery_plan = (
            self._consume_discovery_decisions(now=now)
            if auto_replan
            else {"pending": 0, "created": [], "consumed": [], "errors": []}
        )
        triggers: list[str] = []

        if evaluation["stagnant"]:
            triggers.append("stagnation")

        failed_events = sum(
            1 for event in events if event.get("event_type") == EV_TASK_FAILED
        )
        if failed_events >= self.repeated_failure_threshold:
            triggers.append("repeated_task_failure")
        if failed_events:
            triggers.append("task_failure")

        if any(
            event.get("event_type") in (EV_LANDED_REJECTED, EV_TASK_REJECTED)
            for event in events
        ):
            triggers.append("verification_rejection")

        high_confidence_notes = self._high_confidence_notes(events)
        if high_confidence_notes:
            triggers.append("new_high_confidence_discovery")

        if not triggers or not auto_replan:
            return {
                "triggers": triggers,
                "replanned": False,
                "result": None,
                "discovery_plan": discovery_plan,
            }

        failure_results: list[dict[str, Any]] = []
        failure_events = self._failure_events(events)
        for event, task_id, outcome, occurrence_key in failure_events:
            try:
                failure_results.append(
                    self._create_failure_alternative(
                        event=event,
                        task_id=task_id,
                        outcome=outcome,
                        occurrence_key=occurrence_key,
                        now=now,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - keep the tick responsive
                failure_results.append(
                    {
                        "event": event.get("event_type"),
                        "task_id": task_id,
                        "error": str(exc),
                    }
                )
        if failure_results:
            replanned = any(
                bool(item.get("created")) for item in failure_results
            )
            return {
                "triggers": triggers,
                "replanned": replanned,
                "result": (
                    failure_results[0].get("replan_result")
                    if len(failure_results) == 1
                    else None
                ),
                "failure_replans": failure_results,
                "replan_requests": [
                    item.get("request") for item in failure_results if item.get("request")
                ],
                "discovery_plan": discovery_plan,
            }

        targets: list[str] = []
        seen: set[str] = set()
        for note in high_confidence_notes:
            note_events = [
                {
                    "event_type": EV_NOTE_PUBLISHED,
                    "payload": {
                        "note_id": note.get("note_id"),
                        "target": note.get("target"),
                    },
                }
            ]
            for target in self._discovered_targets(note_events):
                lowered = target.lower()
                if lowered not in seen:
                    seen.add(lowered)
                    targets.append(target)
        if not targets:
            for target in self._discovered_targets(events):
                lowered = target.lower()
                if lowered not in seen:
                    seen.add(lowered)
                    targets.append(target)

        reprioritize, _snapshots = self._reprioritise_for_targets(targets)
        # Reprioritising discovered targets is priority maintenance, not a
        # replan. Do not publish INVESTIGATION_REPLANNED or emit
        # commander.replanned for a discovery-only priority update.
        if triggers == ["new_high_confidence_discovery"] or (
            "new_high_confidence_discovery" in triggers
            and "stagnation" not in triggers
            and "repeated_task_failure" not in triggers
        ):
            updated: dict[str, dict[str, Any]] = {}
            for task_id, priority in reprioritize.items():
                updated[str(task_id)] = self.api.set_task_priority(
                    self.ctx,
                    str(task_id),
                    int(priority),
                    reason="discovered target priority update",
                    now=now,
                )
            return {
                "triggers": triggers,
                "replanned": False,
                "result": None,
                "reprioritized": updated,
                "replan_requests": [],
                "discovery_plan": discovery_plan,
            }
        reason = "Automatic replan triggered by " + ", ".join(triggers)
        summary = (
            f"triggers={triggers}; discovered_targets={targets[:5]}; "
            f"reprioritized={len(reprioritize)}"
        )
        result = self.replan(
            reason=reason,
            reprioritize=reprioritize,
            summary=summary,
            now=now,
        )
        return {
            "triggers": triggers,
            "replanned": True,
            "result": result,
            "discovery_plan": discovery_plan,
        }

    # ── recovery / status ──────────────────────────────────────────────────

    def recover(self, *, now=None) -> dict:
        """Restore after a commander restart without advancing or losing the cursor."""
        cursor = self.store.get_cursor(
            self.ctx.engagement_id, self.cursor_consumer
        )
        observation = self.observe()
        evaluation = self.evaluate_events(now=now, advance=False)
        return {
            "cursor": cursor,
            "observation": observation,
            "pending_events": len(evaluation["events"]),
        }

    def investigation_status(self) -> dict:
        tasks = self._all_tasks()
        roots = [task for task in tasks if not task.get("parent_task_id")]
        objectives_total = len(roots)
        objectives_accepted = sum(
            1
            for task in roots
            if str(task.get("status")) == TaskStatus.ACCEPTED.value
        )
        open_tasks = sum(
            1
            for task in tasks
            if str(task.get("status") or "") not in TERMINAL_TASK_STATES
        )
        blocked_tasks = sum(
            1
            for task in tasks
            if str(task.get("status")) == TaskStatus.BLOCKED.value
        )
        ready_tasks = sum(
            1
            for task in tasks
            if str(task.get("status")) == TaskStatus.READY.value
        )
        failed_tasks = sum(
            1
            for task in tasks
            if str(task.get("status")) == TaskStatus.FAILED.value
        )
        execution_complete = bool(
            objectives_total > 0
            and objectives_accepted == objectives_total
            and open_tasks == 0
        )
        outcome_label = "partially_completed"
        outcome_exit_code = 6
        try:
            from assessment_outcome import (
                calculate_engagement_outcome,
                engagement_outcome_exit_code,
            )

            computed = calculate_engagement_outcome(
                {
                    "goal": {"original_objective": "commander investigation"},
                    "required_outcomes": [
                        {
                            "id": "outcome:commander",
                            "description": "commander objectives settled",
                            "acceptance_mode": "coverage",
                            "required": True,
                            "settled": execution_complete,
                        }
                    ],
                    "objectives": [
                        {
                            "id": "commander",
                            "status": "verified" if execution_complete else "in_progress",
                        }
                    ],
                    "work_items": [
                        {
                            "id": "open-work",
                            "status": "ready",
                            "required": True,
                        }
                    ]
                    if open_tasks
                    else [],
                }
            )
            outcome_label = computed["outcome"]
            outcome_exit_code = engagement_outcome_exit_code(outcome_label)
        except Exception:
            pass
        return {
            "objectives_total": objectives_total,
            "objectives_accepted": objectives_accepted,
            "open_tasks": open_tasks,
            "blocked_tasks": blocked_tasks,
            "ready_tasks": ready_tasks,
            "failed_tasks": failed_tasks,
            # ``execution_complete`` is teardown/execution state; ``outcome`` is
            # the calculator's truthful engagement label. ``complete`` is kept
            # as a compatibility alias and must never read as goal completion.
            "complete": execution_complete,
            "execution_complete": execution_complete,
            "outcome": outcome_label,
            "outcome_exit_code": outcome_exit_code,
        }


__all__ = ["CommanderService", "MEANINGFUL_EVENT_TYPES"]
