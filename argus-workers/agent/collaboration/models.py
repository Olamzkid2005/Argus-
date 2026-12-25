"""Data contracts for the unified collaborative agent runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ACTIVE_AGENT_STATUSES = frozenset({"created", "running", "waiting"})
TERMINAL_AGENT_STATUSES = frozenset({"completed", "failed", "cancelled"})

DISCOVERY_STATUSES = frozenset(
    {"observed", "suspected", "verified", "disproved", "superseded"}
)

MESSAGE_TYPES = frozenset(
    {
        "INFORMATION",
        "DISCOVERY",
        "ASSISTANCE_REQUEST",
        "TASK_REQUEST",
        "TASK_ACCEPTED",
        "TASK_REJECTED",
        "HYPOTHESIS",
        "CHALLENGE",
        "EVIDENCE",
        "VERIFICATION_REQUEST",
        "VERIFICATION_RESULT",
        "STATUS_UPDATE",
        "BLOCKER",
        "HANDOFF",
        "COMPLETION",
        "CANCELLATION",
    }
)


@dataclass
class AgentRecord:
    """One agent in the durable engagement hierarchy."""

    id: str
    engagement_id: str
    parent_agent_id: str | None
    root_agent_id: str
    depth: int
    session_id: str
    role: str
    objective: str
    task_type: str = "specialist"
    reason: str = ""
    deliverables: list[str] = field(default_factory=list)
    completion_conditions: list[str] = field(default_factory=list)
    scope: list[str] = field(default_factory=list)
    tool_authorization: list = field(default_factory=list)
    execution_mode: str = "conversation"
    target: str = ""
    status: str = "created"
    progress: str = ""
    resource_budget: dict[str, Any] = field(default_factory=dict)
    budget_remaining: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    dedupe_key: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""
    started_at: str = ""
    completed_at: str = ""

    @property
    def is_active(self) -> bool:
        return self.status in ACTIVE_AGENT_STATUSES

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class MessageRecord:
    """A durable structured agent-to-agent message."""

    id: str
    engagement_id: str
    sender_id: str
    recipient_id: str
    message_type: str
    correlation_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    status: str = "queued"
    created_at: str = ""
    delivered_at: str = ""
    read_at: str = ""

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class DiscoveryRecord:
    """A durable, provenance-preserving shared engagement discovery."""

    id: str
    engagement_id: str
    origin_agent_id: str
    discovery_type: str
    summary: str
    payload: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    status: str = "observed"
    evidence_refs: list[str] = field(default_factory=list)
    provenance: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    content_hash: str = ""
    conflict_of: str = ""
    superseded_by: str = ""
    created_at: str = ""
    updated_at: str = ""

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)
