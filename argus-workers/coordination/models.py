"""Typed vocabulary and contracts for the shared-state coordination runtime.

These types are deliberately small and dependency-free: the coordination
database, the typed API, the autonomous worker loop and the commander all agree
on the same states and transitions, defined once here.

The five coordination domains mirror the task brief:

* ``announce``  — authoritative shared directives (``AnnouncementType``)
* ``assign``    — agent responsibilities (``AssignmentStatus``)
* ``notes``     — shared investigation knowledge (``NoteType`` / ``KnowledgeType``)
* ``subtasks``  — the dynamic work queue / execution DAG (``TaskStatus``)
* ``landed``    — submitted and accepted work (``AcceptanceStatus``)
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from coordination.errors import CoordinationValidationError

# ---------------------------------------------------------------------------
# Authoritative enumerations
# ---------------------------------------------------------------------------


class AnnouncementType(StrEnum):
    ENGAGEMENT_DIRECTIVE = "ENGAGEMENT_DIRECTIVE"
    OBJECTIVE_CREATED = "OBJECTIVE_CREATED"
    PRIORITY_CHANGED = "PRIORITY_CHANGED"
    SCOPE_UPDATED = "SCOPE_UPDATED"
    INVESTIGATION_REPLANNED = "INVESTIGATION_REPLANNED"
    NEW_DISCOVERY = "NEW_DISCOVERY"
    POLICY_UPDATE = "POLICY_UPDATE"
    INVESTIGATION_BLOCKER = "INVESTIGATION_BLOCKER"
    TEAM_UPDATE = "TEAM_UPDATE"


class AssignmentStatus(StrEnum):
    ASSIGNED = "ASSIGNED"
    RELEASED = "RELEASED"
    EXPIRED = "EXPIRED"
    COMPLETED = "COMPLETED"


class NoteType(StrEnum):
    DISCOVERY = "DISCOVERY"
    OBSERVATION = "OBSERVATION"
    HYPOTHESIS = "HYPOTHESIS"
    FAILED_APPROACH = "FAILED_APPROACH"
    BLOCKER = "BLOCKER"
    RELATIONSHIP = "RELATIONSHIP"
    RECOMMENDATION = "RECOMMENDATION"


class KnowledgeType(StrEnum):
    ASSET = "ASSET"
    SERVICE = "SERVICE"
    ENDPOINT = "ENDPOINT"
    TECHNOLOGY = "TECHNOLOGY"
    AUTH_MECHANISM = "AUTH_MECHANISM"
    AUTHORIZATION = "AUTHORIZATION"
    HYPOTHESIS = "HYPOTHESIS"
    OBSERVATION = "OBSERVATION"
    RESTRICTION = "RESTRICTION"
    BLOCKER = "BLOCKER"
    NEXT_STEP = "NEXT_STEP"
    OTHER = "OTHER"


class ValidationState(StrEnum):
    """How much authority a note carries. Notes never become verified findings."""

    UNVERIFIED = "unverified"
    SUPPORTED = "supported"
    STALE = "stale"
    SUPERSEDED = "superseded"


class TaskStatus(StrEnum):
    PENDING = "PENDING"
    BLOCKED = "BLOCKED"
    READY = "READY"
    ASSIGNED = "ASSIGNED"
    RUNNING = "RUNNING"
    WAITING = "WAITING"
    SUBMITTED = "SUBMITTED"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    RETRYING = "RETRYING"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class AgentLifecycle(StrEnum):
    CREATED = "CREATED"
    INITIALIZING = "INITIALIZING"
    RUNNING = "RUNNING"
    WAITING = "WAITING"
    BLOCKED = "BLOCKED"
    STAGNANT = "STAGNANT"
    RECOVERING = "RECOVERING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TERMINATING = "TERMINATING"
    TERMINATED = "TERMINATED"


class AcceptanceStatus(StrEnum):
    PENDING = "PENDING"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"


class AssistanceStatus(StrEnum):
    OPEN = "OPEN"
    CLAIMED = "CLAIMED"
    RESOLVED = "RESOLVED"
    CANCELLED = "CANCELLED"


#: Task states from which a losing/expired owner may not act.
TERMINAL_TASK_STATES = frozenset(
    {
        TaskStatus.ACCEPTED,
        TaskStatus.FAILED,
        TaskStatus.CANCELLED,
    }
)

#: The explicit task state machine. Every transition not listed is rejected.
#: ``README`` in docs/architecture/argus-shared-state-coordination-design.md
#: documents how these map onto Argus's existing planner-todo / delegation
#: states (open/in_progress/done/blocked/superseded + created/running/waiting).
TASK_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.PENDING: frozenset(
        {TaskStatus.BLOCKED, TaskStatus.READY, TaskStatus.FAILED, TaskStatus.CANCELLED}
    ),
    TaskStatus.BLOCKED: frozenset(
        {
            TaskStatus.PENDING,
            TaskStatus.READY,
            TaskStatus.RUNNING,
            TaskStatus.FAILED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.READY: frozenset(
        {
            TaskStatus.ASSIGNED,
            TaskStatus.RUNNING,
            TaskStatus.BLOCKED,
            TaskStatus.FAILED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.ASSIGNED: frozenset(
        {TaskStatus.RUNNING, TaskStatus.READY, TaskStatus.CANCELLED, TaskStatus.FAILED}
    ),
    TaskStatus.RUNNING: frozenset(
        {
            TaskStatus.WAITING,
            TaskStatus.BLOCKED,
            TaskStatus.SUBMITTED,
            TaskStatus.READY,
            TaskStatus.RETRYING,
            TaskStatus.FAILED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.WAITING: frozenset(
        {
            TaskStatus.RUNNING,
            TaskStatus.BLOCKED,
            TaskStatus.RETRYING,
            TaskStatus.FAILED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.SUBMITTED: frozenset(
        {TaskStatus.ACCEPTED, TaskStatus.REJECTED, TaskStatus.FAILED, TaskStatus.CANCELLED}
    ),
    TaskStatus.REJECTED: frozenset(
        {
            TaskStatus.RUNNING,
            TaskStatus.SUBMITTED,
            TaskStatus.RETRYING,
            TaskStatus.FAILED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.RETRYING: frozenset(
        {TaskStatus.READY, TaskStatus.PENDING, TaskStatus.BLOCKED, TaskStatus.CANCELLED}
    ),
    TaskStatus.FAILED: frozenset({TaskStatus.RETRYING, TaskStatus.CANCELLED}),
    TaskStatus.ACCEPTED: frozenset(),
    TaskStatus.CANCELLED: frozenset(),
}

#: States in which a claim can be taken (when dependencies are satisfied).
CLAIMABLE_STATES = frozenset({TaskStatus.READY, TaskStatus.PENDING, TaskStatus.RETRYING})

#: States in which a task counts as active work for concurrency limits.
ACTIVE_TASK_STATES = frozenset(
    {
        TaskStatus.ASSIGNED,
        TaskStatus.RUNNING,
        TaskStatus.WAITING,
        TaskStatus.SUBMITTED,
    }
)


class AgentLifecycleTransitions:
    """Allowed agent lifecycle transitions (supervision state machine)."""

    ALLOWED: dict[AgentLifecycle, frozenset[AgentLifecycle]] = {
        AgentLifecycle.CREATED: frozenset(
            {AgentLifecycle.INITIALIZING, AgentLifecycle.RUNNING, AgentLifecycle.FAILED,
             AgentLifecycle.TERMINATED}
        ),
        AgentLifecycle.INITIALIZING: frozenset(
            {AgentLifecycle.RUNNING, AgentLifecycle.FAILED, AgentLifecycle.TERMINATING}
        ),
        AgentLifecycle.RUNNING: frozenset(
            {
                AgentLifecycle.WAITING,
                AgentLifecycle.BLOCKED,
                AgentLifecycle.STAGNANT,
                AgentLifecycle.COMPLETED,
                AgentLifecycle.FAILED,
                AgentLifecycle.TERMINATING,
            }
        ),
        AgentLifecycle.WAITING: frozenset(
            {
                AgentLifecycle.RUNNING,
                AgentLifecycle.BLOCKED,
                AgentLifecycle.STAGNANT,
                AgentLifecycle.FAILED,
                AgentLifecycle.TERMINATING,
            }
        ),
        AgentLifecycle.BLOCKED: frozenset(
            {
                AgentLifecycle.RUNNING,
                AgentLifecycle.WAITING,
                AgentLifecycle.STAGNANT,
                AgentLifecycle.FAILED,
                AgentLifecycle.TERMINATING,
            }
        ),
        AgentLifecycle.STAGNANT: frozenset(
            {
                AgentLifecycle.RECOVERING,
                AgentLifecycle.RUNNING,
                AgentLifecycle.FAILED,
                AgentLifecycle.TERMINATING,
            }
        ),
        AgentLifecycle.RECOVERING: frozenset(
            {
                AgentLifecycle.RUNNING,
                AgentLifecycle.COMPLETED,
                AgentLifecycle.FAILED,
                AgentLifecycle.TERMINATING,
            }
        ),
        AgentLifecycle.COMPLETED: frozenset(),
        AgentLifecycle.FAILED: frozenset({AgentLifecycle.RECOVERING, AgentLifecycle.TERMINATED}),
        AgentLifecycle.TERMINATING: frozenset({AgentLifecycle.TERMINATED, AgentLifecycle.FAILED}),
        AgentLifecycle.TERMINATED: frozenset(),
    }


def validate_task_transition(current: TaskStatus | str, target: TaskStatus | str) -> bool:
    """Raise :class:`CoordinationValidationError` unless the transition is legal."""
    src = TaskStatus(str(current))
    dst = TaskStatus(str(target))
    if dst not in TASK_TRANSITIONS[src]:
        raise CoordinationValidationError(
            f"illegal task transition {src.value} -> {dst.value}"
        )
    return True


def validate_agent_transition(current: AgentLifecycle | str, target: AgentLifecycle | str) -> bool:
    src = AgentLifecycle(str(current))
    dst = AgentLifecycle(str(target))
    if dst not in AgentLifecycleTransitions.ALLOWED[src]:
        raise CoordinationValidationError(
            f"illegal agent lifecycle transition {src.value} -> {dst.value}"
        )
    return True


# ---------------------------------------------------------------------------
# Trusted runtime identity
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgentContext:
    """Trusted identity handed to the coordination API by the runtime.

    It is constructed by :func:`coordination.identity.agent_context_from_runtime`
    from persisted registration state, never from an LLM-supplied argument.
    Mutation methods never accept an ``agent_id`` parameter, so an agent cannot
    impersonate another agent by passing one.
    """

    agent_id: str
    role: str
    org_id: str
    engagement_id: str
    capabilities: tuple[str, ...] = ()
    is_commander: bool = False
    project_id: str = ""
    session_id: str = ""
    identity_source: str = "runtime"

    def has(self, capability: str) -> bool:
        return capability in self.capabilities or self.is_commander

    def public(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "org_id": self.org_id,
            "engagement_id": self.engagement_id,
            "capabilities": list(self.capabilities),
            "is_commander": self.is_commander,
            "project_id": self.project_id,
        }


# ---------------------------------------------------------------------------
# Resource limits
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ResourceLimits:
    """Central, non-overridable resource bounds.

    Stored on the store and enforced on every mutating coordination API. An
    agent-generated note, directive or task cannot raise these — they come from
    configuration (environment) or explicit construction in trusted code.
    """

    max_concurrent_agents: int = 16
    max_concurrent_tasks: int = 12
    max_tasks_per_engagement: int = 500
    max_task_depth: int = 6
    max_children_per_task: int = 20
    max_retries: int = 3
    max_lease_seconds: int = 900
    min_lease_seconds: int = 2
    task_creation_window_seconds: float = 60.0
    max_task_creation_per_window: int = 120
    max_queue_size: int = 400
    max_poll_batch: int = 100
    max_context_notes: int = 50
    max_context_chars: int = 12000
    max_agent_execution_seconds: float = 1800.0
    max_evidence_refs_per_submission: int = 50
    max_dependency_edges: int = 50

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> ResourceLimits:
        import os

        source = os.environ if env is None else env
        defaults = cls()

        def _int(name: str, attr: str) -> int:
            raw = source.get(name)
            if raw is None or raw == "":
                return int(getattr(defaults, attr))
            try:
                value = int(raw)
            except (TypeError, ValueError):
                return int(getattr(defaults, attr))
            return max(1, value)

        return cls(
            max_concurrent_agents=_int("ARGUS_COORD_MAX_CONCURRENT_AGENTS", "max_concurrent_agents"),
            max_concurrent_tasks=_int("ARGUS_COORD_MAX_CONCURRENT_TASKS", "max_concurrent_tasks"),
            max_tasks_per_engagement=_int("ARGUS_COORD_MAX_TASKS", "max_tasks_per_engagement"),
            max_task_depth=_int("ARGUS_COORD_MAX_TASK_DEPTH", "max_task_depth"),
            max_children_per_task=_int("ARGUS_COORD_MAX_CHILDREN", "max_children_per_task"),
            max_retries=_int("ARGUS_COORD_MAX_RETRIES", "max_retries"),
            max_lease_seconds=_int("ARGUS_COORD_MAX_LEASE_SECONDS", "max_lease_seconds"),
            min_lease_seconds=_int("ARGUS_COORD_MIN_LEASE_SECONDS", "min_lease_seconds"),
            max_task_creation_per_window=_int(
                "ARGUS_COORD_MAX_TASK_CREATION_PER_WINDOW", "max_task_creation_per_window"
            ),
            max_queue_size=_int("ARGUS_COORD_MAX_QUEUE", "max_queue_size"),
            max_poll_batch=_int("ARGUS_COORD_MAX_POLL", "max_poll_batch"),
            max_context_notes=_int("ARGUS_COORD_MAX_CONTEXT_NOTES", "max_context_notes"),
            max_context_chars=_int("ARGUS_COORD_MAX_CONTEXT_CHARS", "max_context_chars"),
            max_evidence_refs_per_submission=_int(
                "ARGUS_COORD_MAX_EVIDENCE_REFS", "max_evidence_refs_per_submission"
            ),
            max_dependency_edges=_int("ARGUS_COORD_MAX_DEPENDENCIES", "max_dependency_edges"),
        )

    def validate_lease_seconds(self, lease_seconds: int | float) -> int:
        try:
            value = int(lease_seconds)
        except (TypeError, ValueError) as exc:
            raise CoordinationValidationError("lease_seconds must be positive") from exc
        if value < self.min_lease_seconds:
            raise CoordinationValidationError(
                f"lease_seconds must be >= {self.min_lease_seconds}"
            )
        if value > self.max_lease_seconds:
            raise CoordinationValidationError(
                f"lease_seconds must be <= {self.max_lease_seconds}"
            )
        return value


# ---------------------------------------------------------------------------
# Completion conditions (machine-checkable acceptance criteria)
# ---------------------------------------------------------------------------

COMPLETION_CONDITION_TYPES = frozenset(
    {
        "always",
        "min_evidence",
        "deliverable",
        "field_required",
        "finding_linked",
        "verification_ref_present",
        "note_published",
        "min_structured_keys",
        "custom",
    }
)


def validate_completion_conditions(conditions: Iterable[Any]) -> list[dict[str, Any]]:
    """Validate the serialisable list of completion conditions for a task."""
    if conditions is None:
        return []
    if isinstance(conditions, (str, bytes, dict)):
        raise CoordinationValidationError("completion_conditions must be a list")
    out: list[dict[str, Any]] = []
    for condition in conditions:
        if isinstance(condition, str):
            condition = {"type": condition}
        if not isinstance(condition, dict):
            raise CoordinationValidationError("each completion condition must be an object")
        kind = str(condition.get("type") or "").strip()
        if kind not in COMPLETION_CONDITION_TYPES:
            raise CoordinationValidationError(
                f"unknown completion condition type {kind!r}"
            )
        cleaned = dict(condition)
        cleaned["type"] = kind
        if kind == "min_evidence":
            count = cleaned.get("count", 1)
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise CoordinationValidationError("min_evidence.count must be a non-negative integer")
        if kind in ("deliverable", "min_structured_keys"):
            keys = cleaned.get("keys")
            if kind == "deliverable":
                keys = [cleaned.get("key")] if cleaned.get("key") else keys
            if not isinstance(keys, list) or not all(isinstance(k, str) and k for k in keys):
                raise CoordinationValidationError(f"{kind} requires non-empty key names")
        out.append(cleaned)
    return out


@dataclass(frozen=True)
class CoordinationEvent:
    """One durable coordination event (cursor-ordered per engagement)."""

    event_id: int
    org_id: str
    engagement_id: str
    event_type: str
    agent_id: str = ""
    task_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    created_at: float = 0.0


# ---------------------------------------------------------------------------
# Helpers shared by the store and API
# ---------------------------------------------------------------------------


def capabilities_match(required: Iterable[str], capabilities: Iterable[str]) -> bool:
    """True when the agent holds every required capability.

    Capabilities are plain strings; an empty requirement matches everyone.
    """
    required_set = {str(item).lower() for item in required if str(item).strip()}
    if not required_set:
        return True
    held = {str(item).lower() for item in capabilities}
    return required_set.issubset(held)


def normalise_capabilities(values: Iterable[Any] | None) -> list[str]:
    if not values:
        return []
    if isinstance(values, (str, bytes)):
        values = [values]
    out: list[str] = []
    for item in values:
        text = str(item or "").strip().lower()
        if text and text not in out:
            out.append(text)
    return out


def json_list(value: Any) -> list[Any]:
    """Coerce a stored JSON list column to a list."""
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, str) and value.strip():
        import json

        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        import json

        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


__all__ = [
    "ACTIVE_TASK_STATES",
    "AgentContext",
    "AgentLifecycle",
    "AgentLifecycleTransitions",
    "AnnouncementType",
    "AssignmentStatus",
    "AssistanceStatus",
    "AcceptanceStatus",
    "CLAIMABLE_STATES",
    "CoordinationEvent",
    "KnowledgeType",
    "NoteType",
    "ResourceLimits",
    "TASK_TRANSITIONS",
    "TERMINAL_TASK_STATES",
    "TaskStatus",
    "ValidationState",
    "capabilities_match",
    "json_list",
    "json_object",
    "normalise_capabilities",
    "validate_agent_transition",
    "validate_completion_conditions",
    "validate_task_transition",
]
