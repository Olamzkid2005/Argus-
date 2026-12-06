"""Typed contracts for the Agent Execution Environment (AEE).

AEE gives one assessment task a temporary workspace and a restricted place to
run a generated script. The contracts here are the boundary between the
planning agent, the execution manager, the workspace layer, the backend and
artifact persistence, so each layer can be tested without the others.

Nothing in this module executes anything. Validation is deliberately strict
and fail-closed: an identifier that could escape a directory, an empty
objective, an unbounded timeout or a script larger than the configured cap is
rejected at construction time rather than later inside a subprocess call.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

#: A generated script larger than this is rejected. The cap exists so a
#: runaway LLM response cannot fill the worker's disk or the persistence layer.
MAX_SCRIPT_BYTES = 256 * 1024

#: Ids become path components, so they are restricted to a conservative set.
MAX_ID_LENGTH = 128
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

_MAX_TIMEOUT_SECONDS = 3600

#: Environment variable names a profile may pass through from the worker.
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
#: A registered tool name. Deliberately narrow: an identity is a registry key,
#: not free text, a URL or a sentence explaining what the script intends.
_TOOL_IDENTITY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,120}$")


class AEEError(Exception):
    """Base class for every AEE failure."""


class ContractError(AEEError):
    """A request, script or session is malformed."""


class PolicyViolation(AEEError):
    """The request asks for something the execution policy forbids."""


class IsolationUnavailable(AEEError):
    """The backend cannot enforce an isolation level the task requires."""


class WorkspaceError(AEEError):
    """A workspace is missing, escapes its root, or already exists."""


class PersistenceError(AEEError):
    """Artifacts could not be persisted or verified."""


class SessionNotFound(AEEError):
    """No live session has the requested id."""


class StateTransitionError(AEEError):
    """A lifecycle transition is not allowed from the current state."""


class BudgetExceeded(AEEError):
    """The engagement's execution budget is exhausted."""


def require_identifier(value: Any, label: str) -> str:
    """Return *value* if it is safe as a path component, else raise.

    Rejects traversal, separators, NUL and anything outside the conservative
    identifier alphabet. This is the only place path-shaped ids are accepted.
    """
    if not isinstance(value, str) or not value:
        raise ContractError(f"{label} must be a non-empty string")
    if len(value) > MAX_ID_LENGTH:
        raise ContractError(f"{label} exceeds {MAX_ID_LENGTH} characters")
    if not _ID_RE.match(value) or ".." in value:
        raise ContractError(f"{label} contains unsafe characters: {value!r}")
    return value


class SessionState(StrEnum):
    """Lifecycle of one task-scoped execution environment."""

    CREATED = "created"
    POLICY_CHECKED = "policy_checked"
    PROFILE_SELECTED = "profile_selected"
    PROVISIONING = "provisioning"
    READY = "ready"
    RUNNING = "running"
    COLLECTING = "collecting"
    PERSISTING = "persisting"
    PERSISTENCE_VERIFIED = "persistence_verified"
    TERMINATING = "terminating"
    CLEANING = "cleaning"
    COMPLETED = "completed"

    REJECTED = "rejected"
    PROVISION_FAILED = "provision_failed"
    EXECUTION_FAILED = "execution_failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    PERSISTENCE_FAILED = "persistence_failed"
    QUARANTINED = "quarantined"
    CLEANUP_FAILED = "cleanup_failed"


#: The normal path plus the only recovery edges. A terminal state has no
#: outgoing edges; finalization is idempotent, so a second call returns the
#: recorded result instead of moving the state again.
ALLOWED_TRANSITIONS: dict[SessionState, frozenset[SessionState]] = {
    SessionState.CREATED: frozenset(
        {SessionState.POLICY_CHECKED, SessionState.REJECTED}
    ),
    SessionState.POLICY_CHECKED: frozenset(
        {SessionState.PROFILE_SELECTED, SessionState.REJECTED}
    ),
    SessionState.PROFILE_SELECTED: frozenset(
        {SessionState.PROVISIONING, SessionState.REJECTED}
    ),
    SessionState.PROVISIONING: frozenset(
        {SessionState.READY, SessionState.PROVISION_FAILED}
    ),
    SessionState.READY: frozenset(
        {
            SessionState.RUNNING,
            SessionState.TERMINATING,
            SessionState.CANCELLED,
            SessionState.QUARANTINED,
        }
    ),
    SessionState.RUNNING: frozenset(
        {
            SessionState.COLLECTING,
            SessionState.EXECUTION_FAILED,
            SessionState.TIMED_OUT,
            SessionState.CANCELLED,
        }
    ),
    SessionState.COLLECTING: frozenset(
        {SessionState.PERSISTING, SessionState.PERSISTENCE_FAILED}
    ),
    SessionState.PERSISTING: frozenset(
        {SessionState.PERSISTENCE_VERIFIED, SessionState.PERSISTENCE_FAILED}
    ),
    SessionState.PERSISTENCE_VERIFIED: frozenset(
        {SessionState.READY, SessionState.TERMINATING, SessionState.QUARANTINED}
    ),
    SessionState.TERMINATING: frozenset(
        {SessionState.CLEANING, SessionState.CLEANUP_FAILED, SessionState.QUARANTINED}
    ),
    SessionState.CLEANING: frozenset(
        {SessionState.COMPLETED, SessionState.CLEANUP_FAILED}
    ),
    SessionState.QUARANTINED: frozenset(
        {SessionState.CLEANING, SessionState.CLEANUP_FAILED}
    ),
    SessionState.EXECUTION_FAILED: frozenset(
        {SessionState.TERMINATING, SessionState.CLEANING, SessionState.QUARANTINED}
    ),
    SessionState.TIMED_OUT: frozenset(
        {SessionState.TERMINATING, SessionState.CLEANING, SessionState.QUARANTINED}
    ),
    SessionState.CANCELLED: frozenset(
        {SessionState.TERMINATING, SessionState.CLEANING, SessionState.QUARANTINED}
    ),
    SessionState.PERSISTENCE_FAILED: frozenset(
        {SessionState.QUARANTINED, SessionState.CLEANING}
    ),
    SessionState.PROVISION_FAILED: frozenset({SessionState.CLEANING}),
    SessionState.CLEANUP_FAILED: frozenset(
        {SessionState.CLEANING, SessionState.TERMINATING}
    ),
    SessionState.COMPLETED: frozenset(),
    SessionState.REJECTED: frozenset(),
}

TERMINAL_STATES = frozenset({SessionState.COMPLETED, SessionState.REJECTED})

#: States in which a session may accept another script execution.
EXECUTABLE_STATES = frozenset({SessionState.READY, SessionState.RUNNING})


class NetworkPolicy(StrEnum):
    """Outbound network policy attached to a profile.

    ``NONE`` means the script must not use the network; the backend wraps it in
    a network namespace when the host can create one and otherwise reports that
    it could not.

    ``TARGET_ONLY_STATIC`` means the script's *statically identifiable* URLs are
    validated against the authorized targets before it runs (host, port and
    scheme). It is **not** a network boundary: a script that builds a URL at
    runtime, resolves a host itself or opens a raw socket can reach anything the
    worker's operating-system user can reach. Profiles use this value because it
    is what the backend can actually deliver.

    ``TARGET_ONLY`` means enforced confinement to the authorized targets. It is a
    real requirement, not a label: a task whose profile declares it is refused
    with ``IsolationUnavailable`` unless the backend reports it enforces
    ``target_only_network``. No shipped profile claims it, because the restricted
    subprocess backend cannot enforce it.
    """

    NONE = "none"
    TARGET_ONLY_STATIC = "target_only_static"
    TARGET_ONLY = "target_only"


class ExecutionStatus(StrEnum):
    """Outcome of one script execution."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    REFUSED = "refused"


class PersistenceStatus(StrEnum):
    """Whether an artifact bundle is durable."""

    PENDING = "pending"
    PERSISTED = "persisted"
    FAILED = "failed"
    QUARANTINED = "quarantined"


def _validate_env_allowlist(values: Any) -> tuple[str, ...]:
    if not values:
        return ()
    cleaned: list[str] = []
    for name in values:
        text = str(name)
        if not _ENV_NAME_RE.match(text):
            raise ContractError(f"environment variable name is unsafe: {text!r}")
        if text not in cleaned:
            cleaned.append(text)
    return tuple(cleaned)


@dataclass(frozen=True)
class ExecutionProfile:
    """An approved environment selected by AEE, never by the LLM.

    ``approved_executables`` are runtime names (``python3``), not arbitrary
    paths. ``allowed_workspace_paths`` are relative to the task workspace.
    ``required_isolation`` lists capabilities the backend must *enforce* before
    a task using this profile may run.
    """

    profile_id: str
    runtime: str
    approved_executables: tuple[str, ...] = ("python3",)
    env_allowlist: tuple[str, ...] = ()
    allowed_workspace_paths: tuple[str, ...] = (".",)
    network_policy: NetworkPolicy = NetworkPolicy.NONE
    timeout_limit: int = 120
    output_limit_bytes: int = 256 * 1024
    memory_limit_mb: int = 256
    cpu_seconds: int = 60
    max_processes: int = 32
    dependencies: tuple[str, ...] = ("stdlib",)
    required_isolation: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        require_identifier(self.profile_id, "profile_id")
        if not self.runtime:
            raise ContractError("profile runtime must not be empty")
        if self.timeout_limit < 1 or self.timeout_limit > _MAX_TIMEOUT_SECONDS:
            raise ContractError("profile timeout_limit is out of range")
        if self.output_limit_bytes < 1024:
            raise ContractError("profile output_limit_bytes is too small")
        object.__setattr__(
            self,
            "env_allowlist",
            _validate_env_allowlist(self.env_allowlist),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "runtime": self.runtime,
            "approved_executables": list(self.approved_executables),
            "env_allowlist": list(self.env_allowlist),
            "allowed_workspace_paths": list(self.allowed_workspace_paths),
            "network_policy": self.network_policy.value,
            "timeout_limit": self.timeout_limit,
            "output_limit_bytes": self.output_limit_bytes,
            "memory_limit_mb": self.memory_limit_mb,
            "cpu_seconds": self.cpu_seconds,
            "max_processes": self.max_processes,
            "dependencies": list(self.dependencies),
            "required_isolation": list(self.required_isolation),
            "description": self.description,
        }


def _clean_targets(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    cleaned: list[str] = []
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        if text not in cleaned:
            cleaned.append(text)
    return tuple(cleaned)


@dataclass(frozen=True)
class ExecutionRequest:
    """An assessment task asking AEE for somewhere to execute work."""

    engagement_id: str
    task_id: str
    agent_id: str
    objective: str
    authorized_targets: tuple[str, ...] = ()
    requested_capabilities: tuple[str, ...] = ()
    timeout_seconds: int = 120
    correlation_id: str = ""
    require_enforced_isolation: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        require_identifier(self.engagement_id, "engagement_id")
        require_identifier(self.task_id, "task_id")
        require_identifier(self.agent_id, "agent_id")
        if not isinstance(self.objective, str) or not self.objective.strip():
            raise ContractError("objective must describe what the task needs")
        if not isinstance(self.timeout_seconds, int):
            raise ContractError("timeout_seconds must be an integer")
        if not 1 <= self.timeout_seconds <= _MAX_TIMEOUT_SECONDS:
            raise ContractError(
                f"timeout_seconds must be between 1 and {_MAX_TIMEOUT_SECONDS}"
            )
        capabilities = tuple(
            sorted({str(item).strip().lower() for item in self.requested_capabilities if str(item).strip()})
        )
        object.__setattr__(self, "requested_capabilities", capabilities)
        object.__setattr__(self, "authorized_targets", _clean_targets(self.authorized_targets))
        object.__setattr__(
            self,
            "require_enforced_isolation",
            tuple(
                sorted(
                    {
                        str(item).strip().lower()
                        for item in self.require_enforced_isolation
                        if str(item).strip()
                    }
                )
            ),
        )
        if self.correlation_id:
            require_identifier(self.correlation_id, "correlation_id")

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "objective": self.objective,
            "authorized_targets": list(self.authorized_targets),
            "requested_capabilities": list(self.requested_capabilities),
            "timeout_seconds": self.timeout_seconds,
            "correlation_id": self.correlation_id,
            "require_enforced_isolation": list(self.require_enforced_isolation),
            "metadata": dict(self.metadata),
        }


@dataclass
class EnvironmentSession:
    """One temporary workspace owned by one task.

    The session id is also the workspace leaf name, so it is validated as an
    identifier. ``process_group_id`` records the group the backend created for
    the most recent execution, giving task-level termination a durable handle
    even after the manager is recreated.
    """

    session_id: str
    engagement_id: str
    task_id: str
    agent_id: str
    profile: ExecutionProfile
    backend_type: str
    workspace_path: str
    created_at: float
    state: SessionState = SessionState.CREATED
    process_group_id: int | None = None
    correlation_id: str = ""
    authorized_targets: tuple[str, ...] = ()
    state_history: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        require_identifier(self.session_id, "session_id")
        require_identifier(self.engagement_id, "engagement_id")
        require_identifier(self.task_id, "task_id")
        require_identifier(self.agent_id, "agent_id")
        if isinstance(self.state, str) and not isinstance(self.state, SessionState):
            self.state = SessionState(self.state)

    def transition(self, new_state: SessionState, *, reason: str = "") -> SessionState:
        """Move to *new_state* or raise ``StateTransitionError``.

        A no-op transition to the current state is allowed so retried
        finalization can call the same step twice.
        """
        if isinstance(new_state, str) and not isinstance(new_state, SessionState):
            new_state = SessionState(new_state)
        if new_state is self.state:
            return self.state
        allowed = ALLOWED_TRANSITIONS.get(self.state, frozenset())
        if new_state not in allowed:
            raise StateTransitionError(
                f"cannot move session {self.session_id} from "
                f"{self.state.value} to {new_state.value}"
            )
        self.state_history.append(
            {"from": self.state.value, "to": new_state.value, "reason": reason, "at": time.time()}
        )
        self.state = new_state
        return self.state

    @property
    def terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "engagement_id": self.engagement_id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "profile": self.profile.to_dict(),
            "backend_type": self.backend_type,
            "workspace_path": self.workspace_path,
            "created_at": self.created_at,
            "state": self.state.value,
            "process_group_id": self.process_group_id,
            "correlation_id": self.correlation_id,
            "authorized_targets": list(self.authorized_targets),
            "state_history": list(self.state_history),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EnvironmentSession:
        profile_data = dict(data.get("profile") or {})
        profile_data["network_policy"] = NetworkPolicy(
            profile_data.get("network_policy", NetworkPolicy.NONE.value)
        )
        for key in (
            "approved_executables",
            "env_allowlist",
            "allowed_workspace_paths",
            "dependencies",
            "required_isolation",
        ):
            if key in profile_data:
                profile_data[key] = tuple(profile_data[key])
        profile = ExecutionProfile(**profile_data)
        return cls(
            session_id=data["session_id"],
            engagement_id=data["engagement_id"],
            task_id=data["task_id"],
            agent_id=data.get("agent_id", ""),
            profile=profile,
            backend_type=data.get("backend_type", "restricted_subprocess"),
            workspace_path=data.get("workspace_path", ""),
            created_at=float(data.get("created_at", 0.0)),
            state=SessionState(data.get("state", SessionState.CREATED.value)),
            process_group_id=data.get("process_group_id"),
            correlation_id=data.get("correlation_id", ""),
            authorized_targets=tuple(data.get("authorized_targets") or ()),
            state_history=list(data.get("state_history") or []),
        )


@dataclass(frozen=True)
class ScriptRequest:
    """A generated or modified script submitted for one execution.

    ``version`` is assigned by the manager immediately before execution; a
    caller cannot choose it, because versions are the provenance key that ties
    a persisted script to its execution record.
    """

    script_id: str
    task_id: str
    agent_id: str
    filename: str
    runtime: str
    content: str
    purpose: str = ""
    version: int = 0
    authorized_targets: tuple[str, ...] = ()
    environment: dict[str, str] = field(default_factory=dict)
    #: Trusted tool identity for engagement-policy classification, set ONLY by
    #: trusted dispatcher code that already knows which registered tool this
    #: script body came from. It is deliberately not derived from ``purpose`` or
    #: an environment variable: a script's own text must never be able to claim
    #: it is an approved tool. Empty means "unclassified", and an unclassified
    #: script is refused while the engagement restricts testing methods.
    tool_identity: str = ""

    def __post_init__(self) -> None:
        require_identifier(self.script_id, "script_id")
        require_identifier(self.task_id, "task_id")
        require_identifier(self.agent_id, "agent_id")
        if not self.filename or "/" in self.filename or "\\" in self.filename:
            raise ContractError(f"script filename is unsafe: {self.filename!r}")
        if not self.filename.endswith(".py"):
            raise ContractError("only .py scripts are supported in this milestone")
        if not isinstance(self.content, str) or not self.content.strip():
            raise ContractError("script content must not be empty")
        if "\x00" in self.content:
            raise ContractError("script content contains a NUL byte")
        if len(self.content.encode("utf-8")) > MAX_SCRIPT_BYTES:
            raise ContractError(
                f"script exceeds the {MAX_SCRIPT_BYTES} byte limit"
            )
        if self.runtime not in {"python3"}:
            raise ContractError(f"unsupported runtime: {self.runtime!r}")
        if self.version < 0:
            raise ContractError("script version must be non-negative")
        if not isinstance(self.tool_identity, str):
            raise ContractError("tool_identity must be a string")
        identity = self.tool_identity.strip()
        if identity and not _TOOL_IDENTITY_RE.match(identity):
            raise ContractError(
                "tool_identity must be a registered tool name: "
                f"{identity[:64]!r}"
            )
        object.__setattr__(self, "tool_identity", identity)
        cleaned_env: dict[str, str] = {}
        for key, value in (self.environment or {}).items():
            if not _ENV_NAME_RE.match(str(key)):
                raise ContractError(f"script environment name is unsafe: {key!r}")
            cleaned_env[str(key)] = str(value)
        object.__setattr__(self, "environment", cleaned_env)

    def to_dict(self) -> dict[str, Any]:
        return {
            "script_id": self.script_id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "filename": self.filename,
            "runtime": self.runtime,
            "purpose": self.purpose,
            "version": self.version,
            "authorized_targets": list(self.authorized_targets),
            # Values may be credentials: only names are recorded here.
            "environment_keys": sorted(self.environment),
        }


@dataclass
class ExecutionResult:
    """Structured outcome of one script execution.

    Output is bounded by the profile's ``output_limit_bytes`` and the flags say
    so explicitly; callers that hand output to an LLM should bound it further.
    """

    execution_id: str
    script_id: str
    script_version: int
    exit_code: int | None
    status: ExecutionStatus
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    resource_usage: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    artifact_refs: list[dict[str, Any]] = field(default_factory=list)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    started_at: float = 0.0
    finished_at: float = 0.0
    backend: str = "restricted_subprocess"
    isolation: dict[str, Any] = field(default_factory=dict)
    persisted: bool = True
    persistence_error: str = ""

    @property
    def succeeded(self) -> bool:
        return self.status is ExecutionStatus.SUCCEEDED

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "script_id": self.script_id,
            "script_version": self.script_version,
            "exit_code": self.exit_code,
            "status": self.status.value,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "resource_usage": dict(self.resource_usage),
            "errors": list(self.errors),
            "artifact_refs": list(self.artifact_refs),
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "backend": self.backend,
            "isolation": dict(self.isolation),
            "persisted": self.persisted,
            "persistence_error": self.persistence_error,
        }


@dataclass
class ArtifactManifest:
    """Durable description of everything one task produced."""

    engagement_id: str
    task_id: str
    script_refs: list[dict[str, Any]] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    script_versions: list[int] = field(default_factory=list)
    execution_refs: list[dict[str, Any]] = field(default_factory=list)
    log_refs: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[dict[str, Any]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    persistence_status: PersistenceStatus = PersistenceStatus.PENDING

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "task_id": self.task_id,
            "script_refs": list(self.script_refs),
            "hashes": dict(self.hashes),
            "script_versions": list(self.script_versions),
            "execution_refs": list(self.execution_refs),
            "log_refs": list(self.log_refs),
            "evidence_refs": list(self.evidence_refs),
            "created_at": self.created_at,
            "persistence_status": self.persistence_status.value,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArtifactManifest:
        return cls(
            engagement_id=data.get("engagement_id", ""),
            task_id=data.get("task_id", ""),
            script_refs=list(data.get("script_refs") or []),
            hashes=dict(data.get("hashes") or {}),
            script_versions=list(data.get("script_versions") or []),
            execution_refs=list(data.get("execution_refs") or []),
            log_refs=list(data.get("log_refs") or []),
            evidence_refs=list(data.get("evidence_refs") or []),
            created_at=float(data.get("created_at", 0.0)),
            persistence_status=PersistenceStatus(
                data.get("persistence_status", PersistenceStatus.PENDING.value)
            ),
        )


@dataclass
class FinalizationResult:
    """Outcome of finishing a task and destroying its workspace."""

    session_id: str
    task_state: SessionState
    persistence_outcome: PersistenceStatus
    artifact_refs: list[dict[str, Any]] = field(default_factory=list)
    process_termination: dict[str, Any] = field(default_factory=dict)
    workspace_cleanup: dict[str, Any] = field(default_factory=dict)
    quarantine_status: str = ""
    failure_details: list[str] = field(default_factory=list)
    finalized_at: float = field(default_factory=time.time)

    @property
    def ok(self) -> bool:
        return (
            self.task_state is SessionState.COMPLETED
            and self.persistence_outcome is PersistenceStatus.PERSISTED
            and not self.failure_details
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "task_state": self.task_state.value,
            "persistence_outcome": self.persistence_outcome.value,
            "artifact_refs": list(self.artifact_refs),
            "process_termination": dict(self.process_termination),
            "workspace_cleanup": dict(self.workspace_cleanup),
            "quarantine_status": self.quarantine_status,
            "failure_details": list(self.failure_details),
            "finalized_at": self.finalized_at,
            "ok": self.ok,
        }


def new_id(prefix: str) -> str:
    """A short, path-safe identifier for a session/script/execution."""
    return f"{prefix}-{uuid.uuid4().hex[:16]}"
