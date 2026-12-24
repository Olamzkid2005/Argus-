"""Unified collaborative recursive agent runtime.

Shared by Blitz mode and free-conversation mode:

* :mod:`config` — ``/config``-driven delegation limits (depth, direct children)
* :mod:`store` — durable SQLite/Postgres-migration-backed hierarchy, messages,
  shared discoveries and lifecycle events
* :mod:`authority` — the single, atomic delegation validation authority
* :mod:`memory` — shared engagement intelligence built on ``SwarmMemory``
* :mod:`runtime` — per-agent handles for recursive delegation and messaging
* :mod:`tools` — tool-call surface registered on ReAct agents
"""

from .authority import (
    CollaborationError,
    DelegationAuthority,
    DelegationDenied,
    DuplicateObjectiveError,
)
from .config import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_DIRECT_CHILDREN,
    DelegationConfig,
    get_delegation_config,
)
from .models import (
    ACTIVE_AGENT_STATUSES,
    DISCOVERY_STATUSES,
    MESSAGE_TYPES,
    AgentRecord,
    DiscoveryRecord,
    MessageRecord,
)
from .runtime import AgentHandle, CollaborativeRuntime
from .store import CollaborationStore

__all__ = [
    "ACTIVE_AGENT_STATUSES",
    "AgentHandle",
    "AgentRecord",
    "CollaborationError",
    "CollaborationStore",
    "CollaborativeRuntime",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_DIRECT_CHILDREN",
    "DelegationAuthority",
    "DelegationConfig",
    "DelegationDenied",
    "DiscoveryRecord",
    "DISCOVERY_STATUSES",
    "DuplicateObjectiveError",
    "MESSAGE_TYPES",
    "MessageRecord",
    "get_delegation_config",
]
