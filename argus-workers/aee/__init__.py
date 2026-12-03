"""Agent Execution Environment (AEE).

AEE gives one assessment task its own temporary workspace, runs generated
scripts through a restricted subprocess backend, persists the exact scripts and
redacted execution output, and destroys the workspace only after persistence is
verified.

The backend is not a container. ``AEEManager.capabilities()`` reports which
protections are enforced on the host and which are unavailable; tasks that
require unavailable isolation are rejected.
"""

from .backend import (
    BackendCapabilities,
    BackendOutcome,
    ExecutionBackend,
    RestrictedSubprocessBackend,
)
from .contracts import (
    AEEError,
    ArtifactManifest,
    BudgetExceeded,
    ContractError,
    EnvironmentSession,
    ExecutionProfile,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
    FinalizationResult,
    IsolationUnavailable,
    NetworkPolicy,
    PersistenceError,
    PersistenceStatus,
    PolicyViolation,
    ScriptRequest,
    SessionNotFound,
    SessionState,
    StateTransitionError,
    WorkspaceError,
)
from .manager import (
    AEEManager,
    ExecutionBudget,
    ResourceAllocator,
    get_aee_manager,
    set_aee_manager,
    target_authorized,
)
from .persistence import TaskArtifactStore
from .profiles import ProfileSelector, default_profiles
from .workspace import WorkspaceManager

__all__ = [
    "AEEError",
    "AEEManager",
    "ArtifactManifest",
    "BackendCapabilities",
    "BackendOutcome",
    "BudgetExceeded",
    "ContractError",
    "EnvironmentSession",
    "ExecutionBackend",
    "ExecutionBudget",
    "ExecutionProfile",
    "ExecutionRequest",
    "ExecutionResult",
    "ExecutionStatus",
    "FinalizationResult",
    "IsolationUnavailable",
    "NetworkPolicy",
    "PersistenceError",
    "PersistenceStatus",
    "PolicyViolation",
    "ProfileSelector",
    "ResourceAllocator",
    "RestrictedSubprocessBackend",
    "ScriptRequest",
    "SessionNotFound",
    "SessionState",
    "StateTransitionError",
    "TaskArtifactStore",
    "WorkspaceError",
    "WorkspaceManager",
    "default_profiles",
    "get_aee_manager",
    "set_aee_manager",
    "target_authorized",
]
