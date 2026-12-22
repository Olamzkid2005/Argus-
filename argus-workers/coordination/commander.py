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
    ) -> None:
        self.api = api
        self.ctx = ctx
        self.store = api.store
        self.cursor_consumer = str(cursor_consumer or "commander")
        self.stagnation_window_seconds = float(stagnation_window_seconds)
        self.repeated_failure_threshold = int(repeated_failure_threshold)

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
        tasks = self._all_tasks()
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
            entry = dict(agent)
            entry["lifecycle"] = str(agent.get("lifecycle_state") or "")
            agents.append(entry)

        note_counts: dict[str, int] = {}
        for note_type in NoteType:
            note_counts[note_type.value] = self.store.count_notes(
                engagement_id, note_types=[note_type.value]
            )

        submissions = self.store.list_submissions(engagement_id, limit=100000)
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
        engagement_id = self.ctx.engagement_id
        limit = max(1, int(self.store.limits.max_poll_batch))
        max_scan = max(limit * 5, 500)
        after = 0
        scanned = 0
        latest: float | None = None
        types = sorted(MEANINGFUL_EVENT_TYPES)
        while scanned < max_scan:
            batch = self.store.read_events(
                engagement_id,
                after_event_id=after,
                limit=limit,
                event_types=types,
            )
            if not batch:
                break
            for event in batch:
                try:
                    stamp = float(event.get("created_at") or 0.0)
                except (TypeError, ValueError):
                    stamp = 0.0
                if latest is None or stamp > latest:
                    latest = stamp
            scanned += len(batch)
            after = int(batch[-1].get("event_id") or after)
            if len(batch) < limit:
                break
        return latest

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

    def tick(self, *, now=None, auto_replan: bool = True) -> dict:
        """Evaluate events, compute triggers and (optionally) replan."""
        evaluation = self.evaluate_events(now=now, advance=True)
        events = evaluation["events"]
        triggers: list[str] = []

        if evaluation["stagnant"]:
            triggers.append("stagnation")

        failed_events = sum(
            1 for event in events if event.get("event_type") == EV_TASK_FAILED
        )
        if failed_events >= self.repeated_failure_threshold:
            triggers.append("repeated_task_failure")

        if any(
            event.get("event_type") == EV_LANDED_REJECTED for event in events
        ):
            triggers.append("verification_rejection")

        high_confidence_notes = self._high_confidence_notes(events)
        if high_confidence_notes:
            triggers.append("new_high_confidence_discovery")

        if not triggers or not auto_replan:
            return {"triggers": triggers, "replanned": False, "result": None}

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
        return {"triggers": triggers, "replanned": True, "result": result}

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
        complete = bool(
            objectives_total > 0
            and objectives_accepted == objectives_total
            and open_tasks == 0
        )
        return {
            "objectives_total": objectives_total,
            "objectives_accepted": objectives_accepted,
            "open_tasks": open_tasks,
            "blocked_tasks": blocked_tasks,
            "ready_tasks": ready_tasks,
            "failed_tasks": failed_tasks,
            "complete": complete,
        }


__all__ = ["CommanderService", "MEANINGFUL_EVENT_TYPES"]
