"""Typed coordination API over the shared-state database.

Agents (and the commander) call these methods; they never receive database
credentials or execute arbitrary SQL. Every operation:

* derives identity from the trusted :class:`AgentContext` (never a parameter),
* enforces tenant + engagement isolation using the context's scope,
* checks authorization (read vs mutation, commander vs agent, active
  assignment vs live claim),
* validates input (enum values, references, transitions, resource limits),
* redacts secrets before persistence,
* records an auditable coordination event.

The API is intentionally thin over :class:`coordination.store.CoordinationStore`
so the same behaviour is exercised by unit tests, the deterministic simulation
and the real agent loop.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from typing import Any

from coordination.acceptance import evaluate_submission
from coordination.errors import (
    AcceptanceError,
    ClaimLostError,
    CoordinationAuthorizationError,
    CoordinationError,
    CoordinationValidationError,
    DependencyCycleError,
    GovernanceViolation,
    IdentityError,
    LeaseExpiredError,
    ResourceLimitError,
    TaskNotFoundError,
)
from coordination.governance import (
    ArgusGovernanceGate,
    GovernanceGate,
    validate_evidence_refs,
)
from coordination.identity import agent_is_terminated, verify_context
from coordination.knowledge import KnowledgeBridge
from coordination.models import (
    AcceptanceStatus,
    AgentContext,
    AnnouncementType,
    AssignmentStatus,
    AssistanceStatus,
    KnowledgeType,
    NoteType,
    TaskStatus,
    capabilities_match,
    normalise_capabilities,
    validate_completion_conditions,
)
from coordination.store import CoordinationStore
from supervision import contract as work_contract
from utils.logging_utils import redact_string, redact_value

logger = logging.getLogger(__name__)

_AGENT_ANNOUNCEMENT_TYPES = frozenset(
    {
        AnnouncementType.NEW_DISCOVERY.value,
        AnnouncementType.INVESTIGATION_BLOCKER.value,
        AnnouncementType.TEAM_UPDATE.value,
    }
)


def _enum(value: Any, enum_cls: Any, name: str) -> str:
    try:
        return enum_cls(str(value)).value
    except ValueError as exc:
        raise CoordinationValidationError(f"invalid {name}: {value!r}") from exc


def _redact_text(value: Any) -> tuple[str, bool]:
    text = str(value if value is not None else "")
    redacted = redact_string(text)
    return redacted, redacted != text


_SECRET_TASK_FIELDS = frozenset({"claim_token", "_claim_kind", "_participant"})


def _public_task(row: Any) -> dict[str, Any]:
    """Remove fencing secrets/internal markers from a task returned to a reader."""
    if not isinstance(row, dict):
        return {}
    return {key: value for key, value in row.items() if key not in _SECRET_TASK_FIELDS}


def _public_submission(row: Any) -> dict[str, Any]:
    """Remove the submitting claim token from a landed record returned to a reader."""
    if not isinstance(row, dict):
        return {}
    return {key: value for key, value in row.items() if key != "claim_token"}


class CoordinationAPI:
    """The only supported entry point for agent coordination operations."""

    def __init__(
        self,
        store: CoordinationStore,
        *,
        governance: GovernanceGate | None = None,
        knowledge: KnowledgeBridge | None = None,
        discovery_ingestor: Any = None,
        metrics: Any = None,
        journal: Any = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.store = store
        self.governance: GovernanceGate = governance or ArgusGovernanceGate(store)
        self.knowledge = knowledge or KnowledgeBridge(None)
        self.discovery_ingestor = discovery_ingestor
        self.metrics = metrics
        self.journal = journal
        self._clock = clock or store._clock  # noqa: SLF001 - shared clock

    # ── internal helpers ───────────────────────────────────────────────────

    def _now(self, now: float | None = None) -> float:
        if now is not None:
            return float(now)
        if self._clock is not None:
            return float(self._clock() if callable(self._clock) else self._clock)
        return time.time()

    def _context(self, ctx: AgentContext, *, mutation: bool = False, allow_cancelling: bool = False) -> dict[str, Any]:
        if not isinstance(ctx, AgentContext):
            raise IdentityError("a trusted AgentContext is required")
        try:
            agent = verify_context(self.store, ctx)
        except IdentityError as exc:
            self._audit_denial(ctx, "identity.rejected", str(exc))
            raise
        if mutation:
            if agent_is_terminated(agent):
                raise CoordinationAuthorizationError(
                    "a terminated agent cannot mutate coordination state"
                )
            cancelling = str(agent.get("cancellation_state") or "") in (
                "requested",
                "terminated",
            )
            if cancelling and not allow_cancelling:
                raise CoordinationAuthorizationError(
                    "a cancelled agent cannot mutate coordination state"
                )
        return agent

    def _commander(self, ctx: AgentContext) -> dict[str, Any]:
        agent = self._context(ctx, mutation=True)
        if not bool(agent.get("is_commander")):
            self._audit_denial(ctx, "authorization.commander", "commander role required")
            raise CoordinationAuthorizationError("this operation requires the commander")
        return agent

    def _active_assignments(self, ctx: AgentContext, now: float | None = None) -> list[dict[str, Any]]:
        stamp = self._now(now)
        self.store.expire_assignments(ctx.engagement_id, now=stamp)
        return self.store.list_assignments(
            ctx.engagement_id, agent_id=ctx.agent_id, active_only=True, now=stamp
        )

    def _authorize_execution(
        self, ctx: AgentContext, *, allow_cancelling: bool = False, now: float | None = None
    ) -> dict[str, Any]:
        agent = self._context(ctx, mutation=True, allow_cancelling=allow_cancelling)
        if bool(agent.get("is_commander")):
            return agent
        if self._active_assignments(ctx, now=now):
            return agent
        stamp = self._now(now)
        owned = self.store.list_tasks(
            ctx.engagement_id,
            owner_agent_id=ctx.agent_id,
            statuses=[
                TaskStatus.RUNNING.value,
                TaskStatus.ASSIGNED.value,
                TaskStatus.WAITING.value,
                TaskStatus.BLOCKED.value,
                TaskStatus.REJECTED.value,
            ],
            limit=5,
        )
        for task in owned:
            expires = task.get("lease_expires_at")
            if expires is not None and float(expires) > stamp:
                return agent
        if self.store.agent_has_live_participation(
            engagement_id=ctx.engagement_id, agent_id=ctx.agent_id, now=stamp
        ):
            return agent
        raise CoordinationAuthorizationError(
            "no active assignment or live task claim authorizes this operation"
        )

    def _require_policy(self, ctx: AgentContext, *, tool: str | None = None) -> None:
        decision = self.governance.check_policy(ctx.engagement_id, tool=tool)
        if not decision.allowed:
            self._audit_denial(ctx, "policy.denied", decision.reason or decision.code)
            raise GovernanceViolation(
                f"engagement policy refuses this operation: {decision.reason or decision.code}"
            )

    def _audit_denial(self, ctx: Any, code: str, detail: str = "") -> None:
        """Best-effort durable audit for a refused operation (security invariant 12)."""
        try:
            if not isinstance(ctx, AgentContext):
                return
            # Never let a forged/cross-tenant context write an audit row into a
            # tenant it does not belong to: only a registered agent in the
            # claimed engagement/tenant may generate a rejection audit event.
            registered = self.store.get_agent(ctx.engagement_id, ctx.agent_id)
            if not registered or str(registered.get("org_id")) != str(ctx.org_id):
                return
            self.store.record_security_rejection(
                org_id=ctx.org_id,
                engagement_id=ctx.engagement_id,
                agent_id=ctx.agent_id,
                code=code,
                detail=detail,
            )
        except Exception:  # noqa: BLE001 - auditing must never mask the refusal
            return

    def _metric(self, name: str, tags: dict[str, Any] | None = None) -> None:
        try:
            from metrics.counters import increment_counter

            increment_counter(name, 1, tags=tags or {})
        except Exception:  # noqa: BLE001 - telemetry is best effort
            return

    def _journal(self, ctx: AgentContext, event_type: str, payload: dict[str, Any], task_id: str = "") -> None:
        if self.journal is None:
            return
        try:
            append = getattr(self.journal, "append", None)
            if append is None:
                return
            append(
                ctx.engagement_id,
                event_type,
                session_id=ctx.session_id,
                tool="coordination",
                payload=payload,
                idempotency_key=f"coord:{event_type}:{payload.get('event_key', '')}" if payload.get("event_key") else "",
            )
        except Exception:  # noqa: BLE001 - journal forwarding is best effort
            return

    # ── announcements (announce domain) ────────────────────────────────────

    def read_announcements(
        self,
        ctx: AgentContext,
        *,
        active_only: bool = True,
        include_superseded: bool = False,
        unacknowledged_only: bool = False,
        limit: int = 50,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        agent = self._context(ctx)
        stamp = self._now(now)
        rows = self.store.list_announcements(
            ctx.engagement_id,
            active_only=active_only,
            roles=None if bool(agent.get("is_commander")) else [ctx.role],
            include_superseded=include_superseded,
            now=stamp,
            limit=min(max(1, int(limit)), 200),
        )
        acked = self.store.acknowledged_announcements(ctx.engagement_id, ctx.agent_id)
        out: list[dict[str, Any]] = []
        for row in rows:
            row = dict(row)
            is_active = row.get("superseded_by") is None and (
                row.get("expires_at") is None or float(row["expires_at"]) > stamp
            )
            row["active"] = bool(is_active)
            row["acknowledged"] = str(row["announcement_id"]) in acked
            if unacknowledged_only and row["acknowledged"]:
                continue
            out.append(row)
        return out

    def acknowledge_announcement(
        self, ctx: AgentContext, announcement_id: str, *, now: float | None = None
    ) -> bool:
        self._context(ctx, mutation=True, allow_cancelling=True)
        ok = self.store.acknowledge_announcement(
            str(announcement_id),
            agent_id=ctx.agent_id,
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            now=self._now(now),
        )
        if not ok:
            raise CoordinationValidationError(
                "announcement does not exist in this engagement"
            )
        return True

    def publish_announcement(
        self,
        ctx: AgentContext,
        *,
        announcement_type: str,
        title: str,
        content: str,
        priority: int = 0,
        recipient_roles: Iterable[str] | None = None,
        expires_at: float | None = None,
        requires_ack: bool = False,
        supersedes: str | None = None,
        idempotency_key: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        agent = self._context(ctx, mutation=True)
        kind = _enum(announcement_type, AnnouncementType, "announcement_type")
        is_commander = bool(agent.get("is_commander"))
        if not is_commander and kind not in _AGENT_ANNOUNCEMENT_TYPES:
            raise CoordinationAuthorizationError(
                f"only the commander may publish {kind} announcements"
            )
        clean_title, changed_title = _redact_text(title)
        clean_content, changed_content = _redact_text(content)
        if not clean_title.strip():
            raise CoordinationValidationError("an announcement needs a title")
        decision = self.governance.check_announcement(
            is_commander=is_commander, announcement_type=kind, content=clean_content
        )
        decision.require("announcement refused by engagement governance")
        roles = [str(r).strip().lower() for r in (recipient_roles or []) if str(r).strip()]
        existing_superseded = None
        if supersedes:
            if not is_commander:
                self._audit_denial(
                    ctx, "authorization.commander", "only the commander may supersede an announcement"
                )
                raise CoordinationAuthorizationError(
                    "only the commander may supersede an announcement"
                )
            existing_superseded = self._require_announcement_in_scope(ctx, supersedes)
        announcement, _created = self.store.create_announcement(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            author_id=ctx.agent_id,
            author_role="commander" if is_commander else ctx.role,
            announcement_type=kind,
            title=clean_title,
            content=clean_content,
            priority=int(priority),
            recipient_roles=roles,
            expires_at=expires_at,
            requires_ack=bool(requires_ack),
            idempotency_key=idempotency_key,
            now=self._now(now),
        )
        if existing_superseded is not None:
            self.store.supersede_announcement(
                existing_superseded["announcement_id"],
                superseded_by=announcement["announcement_id"],
                org_id=ctx.org_id,
                engagement_id=ctx.engagement_id,
                actor_id=ctx.agent_id,
                now=self._now(now),
            )
        announcement = dict(announcement)
        stamp = self._now(now)
        announcement["active"] = announcement.get("superseded_by") is None and (
            announcement.get("expires_at") is None
            or float(announcement["expires_at"]) > stamp
        )
        announcement["acknowledged"] = False
        announcement["redacted"] = bool(
            changed_title or changed_content or announcement.get("redacted")
        )
        return announcement

    def supersede_announcement(
        self,
        ctx: AgentContext,
        announcement_id: str,
        *,
        superseded_by: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        self._commander(ctx)
        self._require_announcement_in_scope(ctx, announcement_id)
        replacement = self._require_announcement_in_scope(ctx, superseded_by)
        updated = self.store.supersede_announcement(
            announcement_id,
            superseded_by=replacement["announcement_id"],
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            actor_id=ctx.agent_id,
            now=self._now(now),
        )
        if updated is None:
            raise CoordinationValidationError("announcement does not exist in this engagement")
        return updated

    def _require_announcement_in_scope(self, ctx: AgentContext, announcement_id: str) -> dict[str, Any]:
        rows = self.store.list_announcements(
            ctx.engagement_id, active_only=False, include_superseded=True, limit=500
        )
        for row in rows:
            if str(row["announcement_id"]) == str(announcement_id):
                if str(row["org_id"]) != str(ctx.org_id):
                    raise CoordinationAuthorizationError("announcement belongs to another tenant")
                return row
        raise CoordinationValidationError("announcement does not exist in this engagement")

    # ── assignments (assign domain) ────────────────────────────────────────

    def read_assignments(
        self,
        ctx: AgentContext,
        *,
        include_inactive: bool = False,
        all_agents: bool = False,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        agent = self._context(ctx)
        if all_agents and not bool(agent.get("is_commander")):
            raise CoordinationAuthorizationError("only the commander may read all assignments")
        stamp = self._now(now)
        self.store.expire_assignments(ctx.engagement_id, now=stamp)
        return self.store.list_assignments(
            ctx.engagement_id,
            agent_id=None if all_agents else ctx.agent_id,
            active_only=not include_inactive,
            now=stamp,
        )

    def read_assignment_details(
        self, ctx: AgentContext, assignment_id: str, *, now: float | None = None
    ) -> dict[str, Any]:
        agent = self._context(ctx)
        self.store.expire_assignments(ctx.engagement_id, now=self._now(now))
        assignment = self.store.get_assignment(str(assignment_id), ctx.engagement_id)
        if not assignment:
            raise CoordinationValidationError("assignment does not exist in this engagement")
        if not bool(agent.get("is_commander")) and str(assignment["agent_id"]) != ctx.agent_id:
            raise CoordinationAuthorizationError("an agent may only read its own assignment")
        tasks = []
        if assignment.get("objective_id"):
            tasks = self.store.list_tasks(
                ctx.engagement_id, objective_id=assignment["objective_id"], limit=50
            )
        notes = self.store.list_notes(
            ctx.engagement_id, limit=min(10, self.store.limits.max_context_notes)
        )
        return {
            "assignment": assignment,
            "active": str(assignment.get("status")) == AssignmentStatus.ASSIGNED.value
            and (
                assignment.get("expires_at") is None
                or float(assignment["expires_at"]) > self._now(now)
            ),
            "tasks": [_public_task(task) for task in tasks],
            "recent_notes": notes,
        }

    def create_assignment(
        self,
        ctx: AgentContext,
        *,
        agent_id: str,
        responsibility: str,
        role: str | None = None,
        objective_id: str | None = None,
        priority: int = 0,
        expires_at: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        self._commander(ctx)
        target = self.store.get_agent(ctx.engagement_id, str(agent_id))
        if not target:
            raise CoordinationValidationError(
                f"agent {agent_id!r} is not registered in this engagement"
            )
        if str(target.get("org_id")) != str(ctx.org_id):
            raise CoordinationAuthorizationError("target agent belongs to another tenant")
        if not str(responsibility or "").strip():
            raise CoordinationValidationError("an assignment needs a responsibility")
        assignment_role = str(role or target.get("role") or "")
        return self.store.create_assignment(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            agent_id=str(agent_id),
            role=assignment_role,
            responsibility=str(responsibility),
            assigned_by=ctx.agent_id,
            objective_id=objective_id,
            priority=int(priority),
            expires_at=expires_at,
            now=self._now(now),
        )

    def reallocate_assignment(
        self,
        ctx: AgentContext,
        assignment_id: str,
        *,
        agent_id: str | None = None,
        role: str | None = None,
        responsibility: str | None = None,
        objective_id: str | None = None,
        priority: int | None = None,
        expires_at: float | None = None,
        reason: str = "reallocated",
        now: float | None = None,
    ) -> dict[str, Any]:
        self._commander(ctx)
        old = self.store.get_assignment(str(assignment_id), ctx.engagement_id)
        if not old:
            raise CoordinationValidationError("assignment does not exist in this engagement")
        if str(old["org_id"]) != str(ctx.org_id):
            raise CoordinationAuthorizationError("assignment belongs to another tenant")
        target_id = str(agent_id or old["agent_id"])
        target = self.store.get_agent(ctx.engagement_id, target_id)
        if not target:
            raise CoordinationValidationError(
                f"agent {target_id!r} is not registered in this engagement"
            )
        self.store.release_assignment(
            str(assignment_id),
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            actor_id=ctx.agent_id,
            reason=reason,
            now=self._now(now),
        )
        return self.store.create_assignment(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            agent_id=target_id,
            role=str(role or target.get("role") or old["role"]),
            responsibility=str(responsibility or old["responsibility"]),
            assigned_by=ctx.agent_id,
            objective_id=objective_id if objective_id is not None else old.get("objective_id"),
            priority=int(priority if priority is not None else old.get("priority") or 0),
            expires_at=expires_at if expires_at is not None else old.get("expires_at"),
            now=self._now(now),
        )

    def release_assignment(
        self,
        ctx: AgentContext,
        assignment_id: str,
        *,
        reason: str = "released",
        now: float | None = None,
    ) -> dict[str, Any]:
        agent = self._context(ctx, mutation=True, allow_cancelling=True)
        assignment = self.store.get_assignment(str(assignment_id), ctx.engagement_id)
        if not assignment:
            raise CoordinationValidationError("assignment does not exist in this engagement")
        if (
            not bool(agent.get("is_commander"))
            and str(assignment["agent_id"]) != ctx.agent_id
        ):
            raise CoordinationAuthorizationError("an agent may only release its own assignment")
        updated = self.store.release_assignment(
            str(assignment_id),
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            actor_id=ctx.agent_id,
            reason=reason,
            now=self._now(now),
        )
        if updated is None:
            raise CoordinationValidationError("assignment could not be released")
        return updated

    # ── notes (notes domain) ───────────────────────────────────────────────

    def read_notes(
        self,
        ctx: AgentContext,
        *,
        note_types: Iterable[str] | None = None,
        knowledge_types: Iterable[str] | None = None,
        source_task_id: str | None = None,
        include_superseded: bool = False,
        include_stale: bool = True,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        self._context(ctx)
        types = [
            _enum(t, NoteType, "note_type") for t in (note_types or []) if str(t)
        ]
        ktypes = [
            _enum(t, KnowledgeType, "knowledge_type")
            for t in (knowledge_types or [])
            if str(t)
        ]
        bound = min(int(limit or self.store.limits.max_context_notes), self.store.limits.max_context_notes)
        return self.store.list_notes(
            ctx.engagement_id,
            note_types=types or None,
            knowledge_types=ktypes or None,
            source_task_id=source_task_id,
            include_superseded=include_superseded,
            include_stale=include_stale,
            limit=bound,
        )

    def search_notes(
        self,
        ctx: AgentContext,
        query: str,
        *,
        note_types: Iterable[str] | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        self._context(ctx)
        types = [_enum(t, NoteType, "note_type") for t in (note_types or []) if str(t)]
        bound = min(int(limit or 20), self.store.limits.max_context_notes)
        return self.store.search_notes(
            ctx.engagement_id, str(query or ""), note_types=types or None, limit=bound
        )

    def publish_note(
        self,
        ctx: AgentContext,
        *,
        note_type: str,
        title: str,
        content: str,
        knowledge_type: str = KnowledgeType.OTHER.value,
        source_task_id: str | None = None,
        evidence_refs: Iterable[str] | None = None,
        confidence: float = 0.5,
        relevance: float = 0.5,
        target: str | None = None,
        dedupe_key: str | None = None,
        announce_discovery: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        self._authorize_execution(ctx, now=now)
        note_kind = _enum(note_type, NoteType, "note_type")
        knowledge_kind = _enum(knowledge_type, KnowledgeType, "knowledge_type")
        clean_title, title_changed = _redact_text(title)
        clean_content, content_changed = _redact_text(content)
        clean_target, target_changed = _redact_text(target) if target is not None else (None, False)
        if not clean_title.strip():
            raise CoordinationValidationError("a note needs a title")
        stamp = self._now(now)
        task_id: str | None = None
        if source_task_id:
            task = self.store.get_task(str(source_task_id), engagement_id=ctx.engagement_id)
            if not task:
                raise CoordinationValidationError(
                    "source task does not exist in this engagement"
                )
            task_id = str(task["task_id"])
        refs = [str(r) for r in (evidence_refs or []) if str(r).strip()]
        if refs:
            ok, valid_refs, problems = validate_evidence_refs(
                self.governance, engagement_id=ctx.engagement_id, refs=refs
            )
            if not ok:
                self._audit_denial(ctx, "evidence.rejected", "; ".join(problems))
                raise CoordinationValidationError(
                    "evidence reference rejected: " + "; ".join(problems)[:400]
                )
            refs = valid_refs
        provenance = {
            "source_agent": ctx.agent_id,
            "source_role": ctx.role,
            "source_task": task_id or "",
            "engagement_id": ctx.engagement_id,
            "org_id": ctx.org_id,
            "recorded_at": stamp,
            "evidence_refs": list(refs),
            "note_type": note_kind,
            "knowledge_type": knowledge_kind,
            "schema_version": 1,
        }
        note = self.store.create_note(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            author_agent_id=ctx.agent_id,
            author_role=ctx.role,
            note_type=note_kind,
            title=clean_title,
            content=clean_content,
            knowledge_type=knowledge_kind,
            source_task_id=task_id,
            evidence_refs=refs,
            confidence=confidence,
            relevance=relevance,
            provenance=provenance,
            dedupe_key=dedupe_key,
            target=clean_target,
            graph_ref=None,
            redacted=bool(title_changed or content_changed or target_changed),
            now=stamp,
        )
        graph_ref = ""
        try:
            graph_ref = self.knowledge.publish(note)
        except Exception:  # noqa: BLE001 - graph bridge is optional
            graph_ref = ""
        if graph_ref:
            updated = self.store.set_note_graph_ref(
                note["note_id"], engagement_id=ctx.engagement_id, graph_ref=graph_ref
            )
            if updated is not None:
                note = updated
        self.store.record_agent_progress(
            ctx.engagement_id, ctx.agent_id, note=f"published {note_kind} note", evidence=bool(refs), now=stamp
        )
        self._metric("argus.coordination.note_published", {"note_type": note_kind})
        if announce_discovery and note_kind == NoteType.DISCOVERY.value:
            self.store.create_announcement(
                org_id=ctx.org_id,
                engagement_id=ctx.engagement_id,
                author_id=ctx.agent_id,
                author_role=ctx.role,
                announcement_type=AnnouncementType.NEW_DISCOVERY.value,
                title=clean_title,
                content=clean_content[:2000],
                priority=5,
                recipient_roles=[],
                now=stamp,
            )
        self._journal(
            ctx,
            "coordination_event",
            {"event_type": "note.published", "note_id": note["note_id"], "note_type": note_kind},
            task_id=task_id or "",
        )
        return note

    def supersede_note(
        self,
        ctx: AgentContext,
        note_id: str,
        *,
        superseded_by: str,
        reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        agent = self._context(ctx, mutation=True)
        original = self._require_note_in_scope(ctx, note_id)
        if not bool(agent.get("is_commander")) and str(original["author_agent_id"]) != ctx.agent_id:
            raise CoordinationAuthorizationError("only the author or commander may supersede a note")
        replacement = self._require_note_in_scope(ctx, superseded_by)
        updated = self.store.supersede_note(
            original["note_id"],
            superseded_by=replacement["note_id"],
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            actor_id=ctx.agent_id,
            now=self._now(now),
        )
        if updated is None:
            raise CoordinationValidationError("note could not be superseded")
        return updated

    def mark_note_stale(
        self, ctx: AgentContext, note_id: str, *, stale: bool = True, now: float | None = None
    ) -> dict[str, Any]:
        agent = self._context(ctx, mutation=True)
        note = self._require_note_in_scope(ctx, note_id)
        if not bool(agent.get("is_commander")) and str(note["author_agent_id"]) != ctx.agent_id:
            raise CoordinationAuthorizationError("only the author or commander may mark a note stale")
        updated = self.store.mark_note_stale(
            note["note_id"],
            engagement_id=ctx.engagement_id,
            org_id=ctx.org_id,
            actor_id=ctx.agent_id,
            stale=stale,
            now=self._now(now),
        )
        if updated is None:
            raise CoordinationValidationError("note could not be updated")
        return updated

    def _require_note_in_scope(self, ctx: AgentContext, note_id: str) -> dict[str, Any]:
        note = self.store.get_note(str(note_id), engagement_id=ctx.engagement_id)
        if not note:
            raise CoordinationValidationError("note does not exist in this engagement")
        if str(note.get("org_id")) != str(ctx.org_id):
            raise CoordinationAuthorizationError("note belongs to another tenant")
        return note

    # ── subtasks (subtasks domain) ─────────────────────────────────────────

    def _authorize_dispatch(self, ctx: AgentContext, *, now: float | None = None) -> dict[str, Any]:
        """Authorization for claiming/creating/renewing work (needs a current assignment)."""
        agent = self._context(ctx, mutation=True)
        if bool(agent.get("is_commander")):
            return agent
        if self._active_assignments(ctx, now=now):
            return agent
        self._audit_denial(ctx, "authorization.dispatch", "no active assignment")
        raise CoordinationAuthorizationError(
            "an active assignment is required to claim, renew or create work"
        )

    def _claim_guard(self, ctx: AgentContext, operation: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except (ClaimLostError, LeaseExpiredError) as exc:
            self._audit_denial(ctx, f"claim.{operation}", str(exc))
            raise

    def _claimed_work_contract_errors(
        self, ctx: AgentContext, task: dict[str, Any]
    ) -> list[str]:
        errors: list[str] = []
        objective_id = str(task.get("objective_id") or "").strip()
        objective = None
        if not objective_id or objective_id.lower() == "root":
            errors.append("claimed task has no canonical objective_id")
        else:
            try:
                objective = self.store.get_objective(
                    objective_id, engagement_id=ctx.engagement_id
                )
            except Exception:  # noqa: BLE001 - lookup failure fails closed
                objective = None
            if not objective:
                errors.append(
                    f"objective {objective_id!r} is not a real objective in this engagement"
                )
        owner = str(task.get("owner_agent_id") or "").strip()
        claim_kind = str(task.get("claim_kind") or task.get("_claim_kind") or "owner")
        if not owner:
            errors.append("claimed task has no owner_agent_id")
        elif owner != ctx.agent_id and not (
            bool(task.get("collaborative")) and claim_kind == "collaborator"
        ):
            errors.append("claimed task owner does not match the claimant")
        contract_version = str(task.get("contract_version") or "").strip()
        if contract_version != work_contract.CONTRACT_VERSION:
            errors.append(
                f"task contract_version {contract_version or 'missing'!r} is not current "
                f"({work_contract.CONTRACT_VERSION})"
            )
        if not list(task.get("completion_conditions") or []):
            errors.append("task has no acceptance conditions")
        if not errors:
            try:
                work_contract.validate_work_item(
                    {
                        "id": str(task.get("task_id") or ""),
                        "task_id": str(task.get("task_id") or ""),
                        "engagement_id": str(task.get("engagement_id") or ctx.engagement_id),
                        "objective_id": objective_id,
                        "task_type": str(task.get("task_type") or "generic"),
                        "role": str(task.get("task_type") or "generic"),
                        "required_capabilities": list(task.get("required_capabilities") or []),
                        "targets": list(task.get("targets") or []),
                        "status": str(task.get("status") or "RUNNING"),
                        "owner_agent_id": owner,
                        "contract_version": contract_version,
                        "result_schema": str(task.get("result_schema") or ""),
                        "completion_conditions": list(task.get("completion_conditions") or []),
                        "question": str(task.get("question") or task.get("title") or ""),
                    }
                )
            except work_contract.ContractViolation as exc:
                errors.extend(exc.errors)
        return errors

    def _require_task_in_scope(self, ctx: AgentContext, task_id: str) -> dict[str, Any]:
        task = self.store.get_task(str(task_id), engagement_id=ctx.engagement_id)
        if not task:
            raise TaskNotFoundError(f"task {task_id!r} does not exist in this engagement")
        if str(task.get("org_id")) != str(ctx.org_id):
            raise CoordinationAuthorizationError("task belongs to another tenant")
        return task

    def _available(self, ctx: AgentContext, *, include_blocked: bool = False, limit: int = 20, now: float | None = None) -> list[dict[str, Any]]:
        stamp = self._now(now)
        wanted = [
            TaskStatus.READY.value,
            TaskStatus.PENDING.value,
            TaskStatus.RETRYING.value,
            TaskStatus.RUNNING.value,
            TaskStatus.ASSIGNED.value,
        ]
        if include_blocked:
            wanted.append(TaskStatus.BLOCKED.value)
        tasks = self.store.list_tasks(ctx.engagement_id, statuses=wanted, limit=300)
        out: list[dict[str, Any]] = []
        for task in tasks:
            status = str(task["status"])
            if status in (
                TaskStatus.RUNNING.value,
                TaskStatus.ASSIGNED.value,
            ):
                expires = task.get("lease_expires_at")
                live_primary = expires is not None and float(expires) > stamp
                if live_primary:
                    collaborative_joinable = bool(task.get("collaborative")) and str(
                        task.get("owner_agent_id") or ""
                    ) != ctx.agent_id
                    already_joined = collaborative_joinable and self.store.has_live_participation(
                        task_id=task["task_id"], agent_id=ctx.agent_id, now=stamp
                    )
                    if not collaborative_joinable or already_joined:
                        continue
                elif expires is None and task.get("owner_agent_id"):
                    continue
            if status == TaskStatus.BLOCKED.value and not include_blocked:
                continue
            deps = self.store.task_dependencies(task["task_id"])
            blocked = [
                d
                for d in deps
                if str(d.get("dependency_kind") or "REQUIRED") != "OPTIONAL"
                and str(d.get("status") or "") != TaskStatus.ACCEPTED.value
            ]
            if blocked:
                continue
            if not capabilities_match(task.get("required_capabilities") or [], ctx.capabilities):
                continue
            out.append(_public_task(task))
        out.sort(key=lambda t: (-int(t.get("priority") or 0), float(t.get("created_at") or 0)))
        return out[: max(1, min(int(limit), 100))]

    def find_available_subtasks(
        self,
        ctx: AgentContext,
        *,
        limit: int = 20,
        include_blocked: bool = False,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Discover work this agent can execute right now, without the commander."""
        agent = self._context(ctx)
        if not bool(agent.get("is_commander")) and not self._active_assignments(ctx, now=now):
            return []
        return self._available(ctx, include_blocked=include_blocked, limit=limit, now=now)

    def get_task_details(self, ctx: AgentContext, task_id: str) -> dict[str, Any]:
        self._context(ctx)
        task = self._require_task_in_scope(ctx, task_id)
        task_id = str(task["task_id"])
        owner = None
        if task.get("owner_agent_id"):
            owner = self.store.get_agent(ctx.engagement_id, str(task["owner_agent_id"]))
        assistance = [
            req
            for req in self.store.list_assistance_requests(
                ctx.engagement_id, status=None, limit=100
            )
            if str(req.get("task_id")) == task_id
            or str(req.get("follow_up_task_id")) == task_id
        ]
        return {
            "task": _public_task(task),
            "dependencies": self.store.task_dependencies(task_id),
            "dependents": self.store.task_dependents(ctx.engagement_id, task_id),
            "children": [
                _public_task(child)
                for child in self.store.list_tasks(
                    ctx.engagement_id, parent_task_id=task_id, limit=100
                )
            ],
            "submissions": [
                _public_submission(row)
                for row in self.store.list_submissions(
                    ctx.engagement_id, task_id=task_id, limit=50
                )
            ],
            "notes": self.store.list_notes(
                ctx.engagement_id, source_task_id=task_id, include_superseded=True, limit=20
            ),
            "assistance_requests": assistance,
            "owner": owner,
            "participants": [
                {key: value for key, value in row.items() if key != "claim_token"}
                for row in self.store.list_participants(task_id)
            ],
        }

    def claim_subtask(
        self,
        ctx: AgentContext,
        *,
        task_id: str | None = None,
        lease_seconds: int | float = 300,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Atomically claim one eligible task (exclusive ownership + fencing token)."""
        agent = self._authorize_dispatch(ctx, now=now)
        self._require_policy(ctx)
        stamp = self._now(now)
        if task_id:
            task = self._require_task_in_scope(ctx, task_id)
            targets = task.get("targets") or []
            if targets:
                target_decision = self.governance.check_targets(ctx.engagement_id, targets)
                if not target_decision.allowed:
                    self._audit_denial(ctx, "scope.task_claim", target_decision.reason)
                    raise GovernanceViolation(
                        "task targets are outside engagement scope: " + target_decision.reason
                    )
        claimed = self.store.claim_task(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            agent_id=ctx.agent_id,
            agent_role=ctx.role,
            capabilities=ctx.capabilities,
            task_id=str(task_id) if task_id else None,
            lease_seconds=lease_seconds,
            allow_any=bool(agent.get("is_commander")),
            now=stamp,
        )
        if claimed is None:
            return None
        targets = claimed.get("targets") or []
        if targets and not self.governance.check_targets(ctx.engagement_id, targets).allowed:
            # A legacy task with out-of-scope targets must not be executed.
            try:
                self.store.release_task(
                    org_id=ctx.org_id,
                    engagement_id=ctx.engagement_id,
                    task_id=str(claimed["task_id"]),
                    agent_id=ctx.agent_id,
                    claim_token=str(claimed["claim_token"]),
                    reason="scope_denied",
                    now=stamp,
                )
            except CoordinationError:
                pass
            self._audit_denial(ctx, "scope.task_claim", "claimed task targets are outside scope")
            raise GovernanceViolation("claimed task targets are outside engagement scope")
        contract_errors = self._claimed_work_contract_errors(ctx, claimed)
        if contract_errors:
            try:
                self.store.release_task(
                    org_id=ctx.org_id,
                    engagement_id=ctx.engagement_id,
                    task_id=str(claimed["task_id"]),
                    agent_id=ctx.agent_id,
                    claim_token=str(claimed["claim_token"]),
                    reason="contract_rejected",
                    now=stamp,
                )
            except CoordinationError:
                pass
            raise CoordinationValidationError(
                "work item cannot be dispatched under the work contract: "
                + "; ".join(contract_errors[:6])
            )
        if str(claimed.get("task_type")) == "assistance":
            self.store.claim_assistance_for_follow_up(
                engagement_id=ctx.engagement_id,
                follow_up_task_id=str(claimed["task_id"]),
                agent_id=ctx.agent_id,
                now=stamp,
            )
        self._metric("argus.coordination.task_claimed", {"task_type": str(claimed.get("task_type"))})
        self._journal(
            ctx,
            "coordination_event",
            {"event_type": "task.claimed", "task_id": claimed["task_id"]},
            task_id=str(claimed["task_id"]),
        )
        return claimed

    def renew_task_lease(
        self,
        ctx: AgentContext,
        task_id: str,
        claim_token: str,
        *,
        lease_seconds: int | float = 300,
        now: float | None = None,
    ) -> dict[str, Any]:
        # Renewal continues an already-owned live claim; an expired assignment
        # blocks new work (claim/create) but does not orphan an in-flight claim
        # until its lease runs out.
        self._authorize_execution(ctx, now=now)
        return self._claim_guard(ctx, "renew", lambda: self.store.renew_lease(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            agent_id=ctx.agent_id,
            claim_token=str(claim_token),
            lease_seconds=lease_seconds,
            now=self._now(now),
        ))

    def release_task(
        self,
        ctx: AgentContext,
        task_id: str,
        claim_token: str,
        *,
        reason: str = "released",
        now: float | None = None,
    ) -> dict[str, Any]:
        self._context(ctx, mutation=True, allow_cancelling=True)
        return self._claim_guard(ctx, "release", lambda: self.store.release_task(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            agent_id=ctx.agent_id,
            claim_token=str(claim_token),
            reason=reason,
            now=self._now(now),
        ))

    def create_subtask(
        self,
        ctx: AgentContext,
        *,
        title: str,
        description: str = "",
        task_type: str = "investigation",
        parent_task_id: str | None = None,
        objective_id: str | None = None,
        required_capabilities: Iterable[str] | None = None,
        priority: int = 0,
        completion_conditions: Iterable[Any] | None = None,
        required_deliverables: Iterable[str] | None = None,
        required_evidence: int = 0,
        targets: Iterable[str] | None = None,
        dependencies: Iterable[str] | None = None,
        origin_note_id: str | None = None,
        dedupe_key: str | None = None,
        max_retries: int | None = None,
        collaborative: bool = False,
        question: str | None = None,
        now: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        self._authorize_dispatch(ctx, now=now)
        clean_title, _ = _redact_text(title)
        clean_description, _ = _redact_text(description)
        if not clean_title.strip():
            raise CoordinationValidationError("a subtask needs a title")
        kind = str(task_type or "investigation").strip() or "investigation"
        if not isinstance(priority, int) or isinstance(priority, bool):
            raise CoordinationValidationError("priority must be an integer")
        priority = max(-100, min(100, priority))
        conditions = redact_value(validate_completion_conditions(completion_conditions or []))
        if not isinstance(conditions, list):
            raise CoordinationValidationError("completion_conditions must be a list")
        question_value = _redact_text(question)[0] if question is not None else None
        deliverables = [str(d) for d in (required_deliverables or []) if str(d)]
        target_list = [str(t) for t in (targets or []) if str(t).strip()]
        if target_list:
            target_decision = self.governance.check_targets(ctx.engagement_id, target_list)
            if not target_decision.allowed:
                self._audit_denial(ctx, "scope.task_creation", target_decision.reason)
                raise GovernanceViolation(
                    "a subtask cannot expand engagement scope: " + target_decision.reason
                )
        parent = None
        if parent_task_id:
            parent = self._require_task_in_scope(ctx, parent_task_id)
        try:
            resolved_objective_id = work_contract.resolve_work_objective_id(
                self.store.list_objectives(ctx.engagement_id),
                ctx.engagement_id,
                explicit=objective_id,
                parent_objective_id=(parent or {}).get("objective_id"),
            )
        except work_contract.ContractViolation as exc:
            raise CoordinationValidationError(
                "work item objective rejected: " + "; ".join(exc.errors)
            ) from exc
        objective = self.store.get_objective(
            resolved_objective_id, engagement_id=ctx.engagement_id
        )
        if objective is None:
            raise CoordinationValidationError(
                f"objective {resolved_objective_id!r} does not exist in this engagement"
            )
        dep_ids = [str(d) for d in (dependencies or []) if str(d)]
        if origin_note_id:
            self._require_note_in_scope(ctx, origin_note_id)
        caps = normalise_capabilities(required_capabilities)
        work_kind = "specialist" if caps else "generic"
        result_schema = (
            work_contract.SPECIALIST_RESULT_SCHEMA
            if work_kind == "specialist"
            else work_contract.WORK_RESULT_SCHEMA
        )
        acceptance_conditions = conditions or [
            {"type": "contract_result_valid"},
            {"type": "field_required", "field": "deliverable_summary"},
        ]
        question_value = question_value or clean_title
        stamp = self._now(now)
        task, created = self.store.create_task(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            title=clean_title,
            description=clean_description,
            task_type=kind,
            objective_id=resolved_objective_id,
            parent_task_id=str(parent_task_id) if parent_task_id else None,
            required_capabilities=caps,
            priority=priority,
            created_by_agent_id=ctx.agent_id,
            completion_conditions=acceptance_conditions,
            required_deliverables=deliverables,
            required_evidence=max(0, int(required_evidence)),
            max_retries=max_retries,
            retry_policy={},
            targets=target_list,
            dedupe_key=dedupe_key,
            collaborative=bool(collaborative),
            origin_note_id=origin_note_id,
            origin_event=f"agent:{ctx.agent_id}",
            dependencies=dep_ids,
            question=question_value,
            contract_version=work_contract.CONTRACT_VERSION,
            result_schema=result_schema,
            work_kind=work_kind,
            required_outcomes=list(objective.get("required_outcomes") or []),
            now=stamp,
        )
        if created:
            self.store.record_agent_progress(
                ctx.engagement_id,
                ctx.agent_id,
                note=f"created subtask {task['task_id']}",
                task_id=str(parent_task_id) if parent_task_id else None,
                now=stamp,
            )
            self._metric("argus.coordination.task_created", {"task_type": kind})
        return _public_task(task), created

    def update_task_progress(
        self,
        ctx: AgentContext,
        task_id: str,
        claim_token: str,
        *,
        progress: dict[str, Any] | None = None,
        note: str = "",
        status: str | None = None,
        wait_reason: str | None = None,
        question: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        self._authorize_execution(ctx, now=now)
        clean_progress = redact_value(dict(progress)) if progress else None
        target = None
        if status is not None:
            target = _enum(status, TaskStatus, "task status")
        return _public_task(self._claim_guard(ctx, "progress", lambda: self.store.progress_task(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            agent_id=ctx.agent_id,
            claim_token=str(claim_token),
            progress=clean_progress if isinstance(clean_progress, dict) else None,
            note=_redact_text(note)[0],
            status=target,
            wait_reason=_redact_text(wait_reason)[0] if wait_reason else wait_reason,
            question=_redact_text(question)[0] if question else question,
            now=self._now(now),
        )))

    def report_task_blocker(
        self,
        ctx: AgentContext,
        task_id: str,
        claim_token: str,
        *,
        reason: str,
        evidence_refs: Iterable[str] | None = None,
        publish_note: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        self._authorize_execution(ctx, now=now)
        task = self._require_task_in_scope(ctx, task_id)
        refs = [str(r) for r in (evidence_refs or []) if str(r).strip()]
        if refs:
            ok, valid, problems = validate_evidence_refs(
                self.governance, engagement_id=ctx.engagement_id, refs=refs
            )
            if not ok:
                self._audit_denial(ctx, "evidence.rejected", "; ".join(problems))
                raise CoordinationValidationError(
                    "evidence reference rejected: " + "; ".join(problems)[:400]
                )
            refs = valid
        clean_reason = _redact_text(reason)[0]
        updated = _public_task(self._claim_guard(ctx, "progress", lambda: self.store.progress_task(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            agent_id=ctx.agent_id,
            claim_token=str(claim_token),
            progress={"blocker": clean_reason[:500]},
            note=clean_reason[:500],
            status=TaskStatus.BLOCKED.value,
            wait_reason=clean_reason[:500],
            now=self._now(now),
        )))
        if publish_note:
            self.publish_note(
                ctx,
                note_type=NoteType.BLOCKER.value,
                title=f"Blocker: {clean_reason[:120]}",
                content=clean_reason,
                knowledge_type=KnowledgeType.BLOCKER.value,
                source_task_id=str(task["task_id"]),
                evidence_refs=refs,
                relevance=0.8,
                now=self._now(now),
            )
        return updated

    def request_task_assistance(
        self,
        ctx: AgentContext,
        task_id: str,
        claim_token: str,
        *,
        required_capability: str,
        description: str,
        evidence_refs: Iterable[str] | None = None,
        expected_deliverable: str = "",
        block_task: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Publish an assistance request + claimable follow-up task in shared state."""
        agent = self._authorize_execution(ctx, now=now)
        task = self._require_task_in_scope(ctx, task_id)
        if (
            not bool(agent.get("is_commander"))
            and str(task.get("owner_agent_id") or "") != ctx.agent_id
        ):
            raise CoordinationAuthorizationError(
                "only the task owner (or commander) may request assistance for it"
            )
        capability = str(required_capability or "").strip().lower()
        if not capability:
            raise CoordinationValidationError("a required capability is needed")
        clean_description = _redact_text(description)[0]
        refs = [str(r) for r in (evidence_refs or []) if str(r).strip()]
        if refs:
            ok, valid, problems = validate_evidence_refs(
                self.governance, engagement_id=ctx.engagement_id, refs=refs
            )
            if not ok:
                self._audit_denial(ctx, "evidence.rejected", "; ".join(problems))
                raise CoordinationValidationError(
                    "evidence reference rejected: " + "; ".join(problems)[:400]
                )
            refs = valid
        stamp = self._now(now)
        status = str(task.get("status") or "")
        if block_task and status in (
            TaskStatus.RUNNING.value,
            TaskStatus.ASSIGNED.value,
            TaskStatus.WAITING.value,
        ):
            def _progress(**kwargs: Any) -> dict[str, Any]:
                return self._claim_guard(
                    ctx,
                    "progress",
                    lambda: self.store.progress_task(
                        org_id=ctx.org_id,
                        engagement_id=ctx.engagement_id,
                        task_id=str(task_id),
                        agent_id=ctx.agent_id,
                        claim_token=str(claim_token),
                        now=stamp,
                        **kwargs,
                    ),
                )

            current = status
            if current == TaskStatus.ASSIGNED.value:
                _progress(
                    note="starting task before assistance request",
                    status=TaskStatus.RUNNING.value,
                )
                current = TaskStatus.RUNNING.value
            if current != TaskStatus.WAITING.value:
                _progress(
                    note=f"assistance requested: {capability}",
                    status=TaskStatus.WAITING.value,
                    wait_reason="assistance_requested",
                    question=clean_description[:500],
                )
        request, follow_up = self.store.create_assistance_request(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            requesting_agent_id=ctx.agent_id,
            required_capability=capability,
            description=clean_description,
            evidence_refs=refs,
            expected_deliverable=_redact_text(expected_deliverable)[0],
            now=stamp,
        )
        self._metric("argus.coordination.assistance_requested", {"capability": capability})
        latest = self.store.get_task(str(task_id), engagement_id=ctx.engagement_id) or task
        return {
            "request": request,
            "follow_up_task": _public_task(follow_up),
            "task": _public_task(latest),
        }

    # ── landed (landed domain) + acceptance ────────────────────────────────

    def submit_landed_work(
        self,
        ctx: AgentContext,
        task_id: str,
        claim_token: str,
        *,
        deliverable_summary: str = "",
        structured_output: dict[str, Any] | None = None,
        evidence_refs: Iterable[str] | None = None,
        graph_changes: Iterable[Any] | None = None,
        finding_ids: Iterable[str] | None = None,
        verification_refs: Iterable[str] | None = None,
        submission_key: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Submit completed work under a live fenced claim; validate acceptance."""
        self._authorize_execution(ctx, now=now)
        task = self._require_task_in_scope(ctx, task_id)
        limits = self.store.limits
        refs = [str(r) for r in (evidence_refs or []) if str(r).strip()]
        if len(refs) > limits.max_evidence_refs_per_submission:
            raise ResourceLimitError(
                f"too many evidence references (max {limits.max_evidence_refs_per_submission})",
                limit="max_evidence_refs_per_submission",
            )
        if refs:
            ok, valid, problems = validate_evidence_refs(
                self.governance, engagement_id=ctx.engagement_id, refs=refs
            )
            if not ok:
                self._audit_denial(ctx, "evidence.rejected", "; ".join(problems))
                raise CoordinationValidationError(
                    "evidence reference rejected: " + "; ".join(problems)[:400]
                )
            refs = valid
        finding_list = [str(f) for f in (finding_ids or []) if str(f).strip()]
        verification_list = [str(v) for v in (verification_refs or []) if str(v).strip()]
        if verification_list:
            ok, _valid, problems = validate_evidence_refs(
                self.governance, engagement_id=ctx.engagement_id, refs=verification_list
            )
            if not ok:
                self._audit_denial(ctx, "verification.rejected", "; ".join(problems))
                raise CoordinationValidationError(
                    "verification reference rejected: " + "; ".join(problems)[:400]
                )
        if structured_output is not None and not isinstance(structured_output, dict):
            raise CoordinationValidationError("structured_output must be an object")
        clean_summary = _redact_text(deliverable_summary)[0]
        clean_output = redact_value(dict(structured_output or {}))
        if not isinstance(clean_output, dict):
            raise CoordinationValidationError("structured_output must be an object")
        stamp = self._now(now)
        submission, created = self._claim_guard(ctx, "submit", lambda: self.store.submit_landed(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            agent_id=ctx.agent_id,
            claim_token=str(claim_token),
            deliverable_summary=clean_summary,
            structured_output=clean_output,
            evidence_refs=refs,
            graph_changes=redact_value(list(graph_changes or [])),
            finding_ids=finding_list,
            verification_refs=verification_list,
            submission_key=submission_key,
            contract_version=str(
                task.get("contract_version") or work_contract.LEGACY_CONTRACT_VERSION
            ),
            result_schema=str(
                task.get("result_schema") or work_contract.LEGACY_RESULT_SCHEMA
            ),
            now=stamp,
        ))
        if not created:
            task_now = self.store.get_task(str(task_id), engagement_id=ctx.engagement_id) or task
            return {
                "submission": _public_submission(submission),
                "task": _public_task(task_now),
                "accepted": str(submission.get("acceptance_status")) == AcceptanceStatus.ACCEPTED.value,
                "reasons": [],
                "checks": submission.get("acceptance_checks") or {},
            }
        result = evaluate_submission(
            store=self.store, gate=self.governance, task=task, submission=submission
        )
        if result.passed:
            self._ingest_accepted_discoveries(ctx, task, submission, result)
        decision = AcceptanceStatus.ACCEPTED.value if result.passed else AcceptanceStatus.REJECTED.value
        reason = "" if result.passed else ("; ".join(result.reasons)[:1000] or "incomplete submission")
        reviewed_submission, updated_task = self.store.review_submission(
            submission["submission_id"],
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            decision=decision,
            reviewer_id="coordination.acceptance",
            rejection_reason=reason,
            checks=result.checks,
            now=stamp,
        )
        if result.passed:
            self._metric("argus.coordination.task_accepted", {"task_type": str(task.get("task_type"))})
            self._journal(
                ctx,
                "coordination_event",
                {"event_type": "landed.accepted", "task_id": task_id},
                task_id=str(task_id),
            )
        else:
            self._metric("argus.coordination.task_rejected", {"task_type": str(task.get("task_type"))})
        return {
            "submission": _public_submission(reviewed_submission),
            "task": _public_task(updated_task),
            "accepted": bool(result.passed),
            "reasons": result.reasons,
            "checks": result.checks,
        }

    def review_submission(
        self,
        ctx: AgentContext,
        submission_id: str,
        *,
        decision: str,
        rejection_reason: str = "",
        acknowledge_custom: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Commander review of a pending submission (still subject to machine checks)."""
        self._commander(ctx)
        submission = self.store.get_submission(str(submission_id), engagement_id=ctx.engagement_id)
        if not submission:
            raise CoordinationValidationError("submission does not exist in this engagement")
        if str(submission.get("org_id")) != str(ctx.org_id):
            raise CoordinationAuthorizationError("submission belongs to another tenant")
        decided = str(decision).upper()
        if decided not in (AcceptanceStatus.ACCEPTED.value, AcceptanceStatus.REJECTED.value):
            raise CoordinationValidationError("decision must be ACCEPTED or REJECTED")
        task = self.store.get_task(
            str(submission["task_id"]), engagement_id=ctx.engagement_id
        )
        if not task:
            raise TaskNotFoundError("the submission's task no longer exists")
        stamp = self._now(now)
        if str(submission.get("acceptance_status")) != AcceptanceStatus.PENDING.value:
            return {
                "submission": _public_submission(submission),
                "task": _public_task(task),
                "accepted": str(submission.get("acceptance_status")) == AcceptanceStatus.ACCEPTED.value,
                "reasons": [],
                "checks": submission.get("acceptance_checks") or {},
            }
        result = evaluate_submission(
            store=self.store,
            gate=self.governance,
            task=task,
            submission=submission,
            manual_custom_attested=bool(acknowledge_custom),
        )
        if decided == AcceptanceStatus.ACCEPTED.value and result.passed:
            self._ingest_accepted_discoveries(ctx, task, submission, result)
        if decided == AcceptanceStatus.ACCEPTED.value and not result.passed:
            raise AcceptanceError(
                "submission cannot be accepted: " + "; ".join(result.reasons)[:500]
            )
        reason = rejection_reason or ("; ".join(result.reasons)[:500] if not result.passed else "")
        reviewed, updated_task = self.store.review_submission(
            submission["submission_id"],
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            decision=decided,
            reviewer_id=ctx.agent_id,
            rejection_reason=reason,
            checks=result.checks,
            now=stamp,
        )
        return {
            "submission": _public_submission(reviewed),
            "task": _public_task(updated_task),
            "accepted": decided == AcceptanceStatus.ACCEPTED.value and result.passed,
            "reasons": result.reasons,
            "checks": result.checks,
        }

    def _ingest_accepted_discoveries(
        self,
        ctx: AgentContext,
        task: dict[str, Any],
        submission: dict[str, Any],
        result: Any,
    ) -> dict[str, Any] | None:
        """Make graph ingestion part of acceptance (WP3)."""
        if self.discovery_ingestor is None:
            return None
        normalized = (getattr(result, "checks", {}) or {}).get("normalized_result")
        if not isinstance(normalized, dict):
            return None
        try:
            summary = self.discovery_ingestor.ingest_result(
                normalized,
                task=task,
                submission=submission,
            )
        except Exception as exc:  # noqa: BLE001 - graph failure must reject
            summary = {
                "ok": False,
                "status": "failed",
                "reason": str(exc)[:500],
                "discoveries": [],
                "decisions": [],
            }
        result.checks["discovery_ingestion"] = summary
        if not summary.get("ok", False):
            result.passed = False
            reason = (
                str(summary.get("reason") or "one or more discoveries were not ingested")[:500]
            )
            result.reasons.append(f"graph_ingest: {reason}")
        return summary

    def read_submissions(
        self,
        ctx: AgentContext,
        *,
        task_id: str | None = None,
        acceptance_status: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        self._context(ctx)
        if acceptance_status is not None:
            acceptance_status = _enum(acceptance_status, AcceptanceStatus, "acceptance_status")
        if task_id:
            self._require_task_in_scope(ctx, task_id)
        return [
            _public_submission(row)
            for row in self.store.list_submissions(
                ctx.engagement_id,
                task_id=str(task_id) if task_id else None,
                acceptance_status=acceptance_status,
                limit=limit,
            )
        ]

    # ── agents + events ────────────────────────────────────────────────────

    def publish_agent_heartbeat(
        self,
        ctx: AgentContext,
        *,
        current_task_id: str | None = None,
        resource_usage: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        # Heartbeat is a liveness signal only: it never mutates ownership or
        # progress and stays allowed while an agent is terminating/terminated so
        # the supervisor can observe shutdown.
        if not isinstance(ctx, AgentContext):
            raise IdentityError("a trusted AgentContext is required")
        try:
            verify_context(self.store, ctx)
        except IdentityError as exc:
            self._audit_denial(ctx, "identity.rejected", str(exc))
            raise
        if resource_usage is not None and not isinstance(resource_usage, dict):
            raise CoordinationValidationError("resource_usage must be an object")
        agent = self.store.heartbeat_agent(
            ctx.engagement_id,
            ctx.agent_id,
            session_id=ctx.session_id or None,
            resource_usage=redact_value(dict(resource_usage or {})) or {},
            current_task_id=current_task_id,
            now=self._now(now),
        )
        if agent is None:
            raise IdentityError("agent is not registered for this engagement")
        return agent

    def read_agent_status(
        self, ctx: AgentContext, *, agent_id: str | None = None
    ) -> Any:
        self._context(ctx)
        if agent_id is not None:
            agent = self.store.get_agent(ctx.engagement_id, str(agent_id))
            if agent and str(agent.get("org_id")) != str(ctx.org_id):
                raise CoordinationAuthorizationError("agent belongs to another tenant")
            return agent
        return self.store.list_agents(ctx.engagement_id)

    def read_assistance_requests(
        self,
        ctx: AgentContext,
        *,
        status: str | None = AssistanceStatus.OPEN.value,
        required_capability: str | None = None,
    ) -> list[dict[str, Any]]:
        self._context(ctx)
        if status is not None:
            status = _enum(status, AssistanceStatus, "assistance status")
        return self.store.list_assistance_requests(
            ctx.engagement_id,
            status=status,
            required_capability=required_capability,
        )

    def read_events(
        self,
        ctx: AgentContext,
        *,
        after_event_id: int = 0,
        limit: int | None = None,
        event_types: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        self._context(ctx)
        return self.store.read_events(
            ctx.engagement_id,
            after_event_id=int(after_event_id),
            limit=limit,
            event_types=event_types,
        )

    def poll_events(
        self,
        ctx: AgentContext,
        *,
        consumer: str,
        limit: int | None = None,
        event_types: Iterable[str] | None = None,
        advance: bool = True,
    ) -> list[dict[str, Any]]:
        self._context(ctx)
        return self.store.poll_events(
            ctx.engagement_id,
            consumer=consumer,
            limit=limit,
            event_types=event_types,
            advance=advance,
        )

    # ── commander-only strategic operations ────────────────────────────────

    def cancel_task(
        self,
        ctx: AgentContext,
        task_id: str,
        *,
        reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        self._commander(ctx)
        self._require_task_in_scope(ctx, task_id)
        return _public_task(self.store.cancel_task(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            actor_id=ctx.agent_id,
            reason=_redact_text(reason)[0],
            now=self._now(now),
        ))

    def set_task_priority(
        self,
        ctx: AgentContext,
        task_id: str,
        priority: int,
        *,
        reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        self._commander(ctx)
        self._require_task_in_scope(ctx, task_id)
        if not isinstance(priority, int) or isinstance(priority, bool):
            raise CoordinationValidationError("priority must be an integer")
        return _public_task(self.store.set_task_priority(
            org_id=ctx.org_id,
            engagement_id=ctx.engagement_id,
            task_id=str(task_id),
            priority=max(-100, min(100, priority)),
            actor_id=ctx.agent_id,
            reason=_redact_text(reason)[0],
            now=self._now(now),
        ))

    def add_task_dependency(
        self,
        ctx: AgentContext,
        task_id: str,
        depends_on_task_id: str,
        *,
        dependency_kind: str = "REQUIRED",
        now: float | None = None,
    ) -> dict[str, Any]:
        self._authorize_dispatch(ctx, now=now)
        self._require_task_in_scope(ctx, task_id)
        self._require_task_in_scope(ctx, depends_on_task_id)
        try:
            return _public_task(self.store.add_dependency(
                org_id=ctx.org_id,
                engagement_id=ctx.engagement_id,
                task_id=str(task_id),
                depends_on_task_id=str(depends_on_task_id),
                actor_id=ctx.agent_id,
                dependency_kind=str(dependency_kind or "REQUIRED"),
                now=self._now(now),
            ))
        except DependencyCycleError as exc:
            self._audit_denial(ctx, "dependency.cycle", str(exc))
            raise

    def recover_expired_leases(
        self,
        ctx: AgentContext,
        *,
        now: float | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self._commander(ctx)
        bounded = max(1, min(int(limit), self.store.limits.max_tasks_per_engagement))
        recovered = self.store.recover_expired_leases(
            ctx.engagement_id,
            org_id=ctx.org_id,
            now=self._now(now),
            limit=bounded,
            actor_id=ctx.agent_id,
        )
        if recovered:
            self._metric("argus.coordination.lease_recovered", {"count": len(recovered)})
        return [_public_task(task) for task in recovered]

    def expire_assignments(self, ctx: AgentContext, *, now: float | None = None) -> int:
        self._commander(ctx)
        return self.store.expire_assignments(ctx.engagement_id, now=self._now(now))

    # END_MARKER

