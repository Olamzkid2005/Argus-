"""Argus shared-state agent coordination runtime.

Database-coordinated, self-organizing multi-agent investigation coordination.
See ``docs/architecture/argus-shared-state-coordination-design.md``.
"""

from __future__ import annotations

from coordination.acceptance import AcceptanceResult, evaluate_submission
from coordination.api import CoordinationAPI
from coordination.errors import (
    AcceptanceError,
    ClaimError,
    ClaimLostError,
    CoordinationAuthorizationError,
    CoordinationError,
    CoordinationScopeError,
    CoordinationValidationError,
    DependencyCycleError,
    GovernanceViolation,
    IdentityError,
    LeaseExpiredError,
    ResourceLimitError,
    StorageUnavailable,
    TaskNotFoundError,
)
from coordination.governance import (
    ArgusGovernanceGate,
    GovernanceDecision,
    GovernanceGate,
    PermissiveGovernanceGate,
)
from coordination.identity import (
    agent_context_from_runtime,
    register_runtime_agent,
    verify_context,
)
from coordination.knowledge import KnowledgeBridge
from coordination.models import (
    AcceptanceStatus,
    AgentContext,
    AgentLifecycle,
    AnnouncementType,
    AssignmentStatus,
    AssistanceStatus,
    KnowledgeType,
    NoteType,
    ResourceLimits,
    TaskStatus,
)
from coordination.runtime import coordination_block, record_tool_run
from coordination.store import CoordinationStore

__all__ = [
    "AcceptanceError",
    "AcceptanceResult",
    "AcceptanceStatus",
    "AgentContext",
    "AgentLifecycle",
    "AnnouncementType",
    "ArgusGovernanceGate",
    "AssignmentStatus",
    "AssistanceStatus",
    "ClaimError",
    "ClaimLostError",
    "CoordinationAPI",
    "CoordinationAuthorizationError",
    "CoordinationError",
    "CoordinationScopeError",
    "CoordinationStore",
    "CoordinationValidationError",
    "DependencyCycleError",
    "coordination_block",
    "record_tool_run",
    "GovernanceDecision",
    "GovernanceGate",
    "GovernanceViolation",
    "IdentityError",
    "KnowledgeBridge",
    "KnowledgeType",
    "LeaseExpiredError",
    "NoteType",
    "PermissiveGovernanceGate",
    "ResourceLimitError",
    "ResourceLimits",
    "StorageUnavailable",
    "TaskNotFoundError",
    "TaskStatus",
    "agent_context_from_runtime",
    "evaluate_submission",
    "register_runtime_agent",
    "verify_context",
]
