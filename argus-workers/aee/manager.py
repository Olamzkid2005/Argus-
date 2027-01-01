"""AEE execution manager.

One session belongs to one task. The manager walks the session through its
lifecycle, enforces the engagement budget, hands the script to the backend,
and persists the exact script plus redacted execution output before the
workspace is ever destroyed.

Scope and network policy are checked before a process exists. The manager does
not claim the backend is a sandbox: ``capabilities()`` is the machine-readable
statement of what is enforced, and a request that requires unavailable
isolation is rejected instead of downgraded.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .backend import BackendOutcome, ExecutionBackend, RestrictedSubprocessBackend
from .contracts import (
    ArtifactManifest,
    BudgetExceeded,
    ContractError,
    EnvironmentSession,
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
    new_id,
)
from .persistence import TaskArtifactStore
from .profiles import ProfileSelector
from .workspace import WorkspaceManager

logger = logging.getLogger(__name__)

_URL_RE = re.compile(r"https?://[^\s'\"<>)]+", re.IGNORECASE)
_ISOLATION_ALIASES = {
    "network": "network_namespace",
    "network_isolation": "network_namespace",
    "filesystem": "filesystem_isolation",
    "filesystem_isolation": "filesystem_isolation",
    "user": "distinct_user",
    "egress_isolation": "target_only_network",
}


@dataclass
class ExecutionBudget:
    """Engagement-level limits the allocator enforces."""

    max_concurrent_sessions: int = 8
    max_executions: int = 200
    max_execution_seconds: int = 3600

    def to_dict(self) -> dict[str, int]:
        return {
            "max_concurrent_sessions": self.max_concurrent_sessions,
            "max_executions": self.max_executions,
            "max_execution_seconds": self.max_execution_seconds,
        }


class ResourceAllocator:
    """Thread-safe task/engagement budget accounting."""

    def __init__(self, budget: ExecutionBudget | None = None):
        self.budget = budget or ExecutionBudget()
        self._lock = threading.Lock()
        self._sessions: dict[str, int] = {}
        self._executions: dict[str, int] = {}
        self._seconds: dict[str, float] = {}

    def reserve_session(self, engagement_id: str) -> None:
        with self._lock:
            active = self._sessions.get(engagement_id, 0)
            if active >= self.budget.max_concurrent_sessions:
                raise BudgetExceeded(
                    f"engagement {engagement_id} already has {active} active AEE sessions"
                )
            self._sessions[engagement_id] = active + 1

    def release_session(self, engagement_id: str) -> None:
        with self._lock:
            active = self._sessions.get(engagement_id, 0)
            self._sessions[engagement_id] = max(0, active - 1)

    def reserve_execution(self, engagement_id: str, requested_seconds: int = 0) -> None:
        with self._lock:
            count = self._executions.get(engagement_id, 0)
            if count >= self.budget.max_executions:
                raise BudgetExceeded(
                    f"engagement {engagement_id} exhausted its AEE execution budget"
                )
            spent = self._seconds.get(engagement_id, 0.0)
            if (
                requested_seconds
                and spent + requested_seconds > self.budget.max_execution_seconds
            ):
                raise BudgetExceeded(
                    f"engagement {engagement_id} has no execution time left"
                )
            self._executions[engagement_id] = count + 1

    def record_seconds(self, engagement_id: str, seconds: float) -> None:
        with self._lock:
            self._seconds[engagement_id] = self._seconds.get(engagement_id, 0.0) + max(
                0.0, seconds
            )

    def snapshot(self, engagement_id: str) -> dict[str, Any]:
        with self._lock:
            return {
                "active_sessions": self._sessions.get(engagement_id, 0),
                "executions": self._executions.get(engagement_id, 0),
                "execution_seconds": round(self._seconds.get(engagement_id, 0.0), 3),
                "budget": self.budget.to_dict(),
            }


def _host_of(value: str) -> str:
    text = value.strip()
    parsed = urlparse(text if "://" in text else f"//{text}")
    host = parsed.hostname or ""
    return host.lower().rstrip(".")


def _parse_authorized_target(value: str) -> dict:
    """Host, port and scheme for a policy check, using the one target parser.

    Delegates to ``tools.scope_validator.parse_target`` so the policy sees the
    same parsed target the scope decision was made about rather than a second
    string interpretation.
    """
    from tools.scope_validator import parse_target

    parsed = parse_target(value)
    return {
        "hostname": parsed.hostname,
        "port": parsed.port,
        "scheme": parsed.scheme,
    }


def _normalized_host(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _host_matches(host: str, authorized_entry: str) -> bool:
    """Whether *host* falls under one authorized host, wildcard or CIDR entry."""
    host = _normalized_host(host)
    text = str(authorized_entry).strip()
    if not host or not text:
        return False
    if "/" in text and "://" not in text:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
    allowed_host = _host_of(text)
    if not allowed_host:
        return False
    if allowed_host.startswith("*."):
        suffix = allowed_host[2:]
        return host == suffix or host.endswith(f".{suffix}")
    return host == allowed_host or host.endswith(f".{allowed_host}")


def _grant_parts(entry: str) -> tuple[str, int | None, str]:
    """The host part, port and scheme one authorized entry constrains.

    ``None`` for port or scheme means the entry says nothing about that
    component and therefore does not restrict it. Entries are read with the one
    target parser; a value it cannot parse is still usable as a host/CIDR form.
    """
    text = str(entry).strip()
    if "://" not in text:
        return (text, None, "")
    try:
        parsed = _parse_authorized_target(text)
    except Exception:  # noqa: BLE001 - fall back to the host part only
        return (text, None, "")
    return (
        parsed.get("hostname") or "",
        parsed.get("port"),
        (parsed.get("scheme") or "").lower(),
    )


def _covered_by(candidate: dict, allowed: tuple[str, ...] | list[str]) -> bool:
    """Full-target containment: host, and port/scheme the grant restricts.

    A grant for ``https://example.com:8443`` does not cover
    ``https://example.com:22`` or ``http://example.com:8443``. A grant that
    names only a host constrains only the host, which is what a scope entry or a
    CIDR block states.
    """
    host = _normalized_host(candidate.get("hostname") or "")
    port = candidate.get("port")
    scheme = (candidate.get("scheme") or "").lower()
    if not host:
        return False
    for entry in allowed:
        grant_host, grant_port, grant_scheme = _grant_parts(entry)
        if not _host_matches(host, grant_host):
            continue
        if grant_port is not None and grant_port != port:
            continue
        if grant_scheme and grant_scheme != scheme:
            continue
        return True
    return False


def target_authorized(candidate: str, allowed: tuple[str, ...] | list[str]) -> bool:
    """Whether *candidate* is covered by one of the authorized targets.

    Supports exact hosts, subdomains of a bare domain, ``*.example.com``, CIDR
    ranges and origin grants that state a port and/or scheme. This mirrors the
    existing scope validator's matching model for the offline case; when a scope
    validator is wired, it is consulted too.
    """
    try:
        parsed = _parse_authorized_target(candidate)
    except Exception:  # noqa: BLE001 - unparseable is not authorized
        return False
    return _covered_by(parsed, allowed)


class AEEManager:
    """Owns sessions, lifecycle, budgets and finalization."""

    def __init__(
        self,
        *,
        workspace_manager: WorkspaceManager | None = None,
        backend: ExecutionBackend | None = None,
        artifact_store: TaskArtifactStore | None = None,
        profile_selector: ProfileSelector | None = None,
        scope_validator_factory: Callable[[str], Any] | None = None,
        budget: ExecutionBudget | None = None,
        session_id_factory: Callable[[], str] | None = None,
        clock: Callable[[], float] | None = None,
        egress_policy_resolver: Callable[[str], Any] | None = None,
    ):
        self.workspace_manager = workspace_manager or WorkspaceManager()
        self.backend = backend or RestrictedSubprocessBackend()
        artifact_dir = (os.getenv("AEE_ARTIFACT_DIR") or "").strip()
        if not artifact_dir:
            from utils.argus_paths import argus_data_dir

            artifact_dir = str(argus_data_dir() / "artifacts")
        self.artifact_store = artifact_store or TaskArtifactStore(base_dir=artifact_dir)
        self.profile_selector = profile_selector or ProfileSelector()
        self.scope_validator_factory = scope_validator_factory
        self.allocator = ResourceAllocator(budget)
        self._clock = clock or time.time
        self._session_id_factory = session_id_factory or (lambda: new_id("aee"))
        #: How the broker obtains current authorization for each CONNECT. The
        #: default resolves the engagement policy uncached, so a policy that
        #: expires or is revoked during execution cannot keep authorizing new
        #: connections. Tests inject a resolver to exercise the same path
        #: without an engagement database.
        self._egress_policy_resolver = egress_policy_resolver
        self._sessions: dict[str, EnvironmentSession] = {}
        self._finalized: dict[str, FinalizationResult] = {}
        self._versions: dict[tuple[str, str], int] = {}
        self._sequences: dict[tuple[str, str], int] = {}
        self._lock = threading.RLock()

    # ----- public inspection -----

    def capabilities(self) -> dict[str, Any]:
        return self.backend.capabilities().to_dict()

    def get_session(self, session_id: str) -> EnvironmentSession:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is not None:
            return session
        session = self._load_session_from_disk(session_id)
        if session is None:
            raise SessionNotFound(f"no AEE session {session_id!r}")
        with self._lock:
            self._sessions.setdefault(session_id, session)
        return session

    def inspect_session(self, session_id: str) -> dict[str, Any]:
        session = self.get_session(session_id)
        inspection = self.backend.inspect(session)
        inspection.update(
            {
                "task_id": session.task_id,
                "engagement_id": session.engagement_id,
                "agent_id": session.agent_id,
                "profile": session.profile.to_dict(),
                "state": session.state.value,
                "state_history": list(session.state_history),
                "budget": self.allocator.snapshot(session.engagement_id),
                "capabilities": self.capabilities(),
            }
        )
        return inspection

    # ----- request / provision -----

    def request_environment(self, request: ExecutionRequest) -> EnvironmentSession:
        """Validate policy, select a profile and provision a workspace."""
        if not str(request.engagement_id or "").strip():
            raise PolicyViolation("engagement identity is required for every AEE task")
        if not str(request.task_id or "").strip():
            raise PolicyViolation("task identity is required for every AEE task")
        self._check_scope(request)
        profile = self.profile_selector.select(request)
        capabilities = self.backend.capabilities()
        required = {
            _ISOLATION_ALIASES.get(item, item)
            for item in request.require_enforced_isolation
        } | set(profile.required_isolation)
        missing = sorted(required - set(capabilities.enforced))
        if missing:
            raise IsolationUnavailable(
                "the restricted subprocess backend cannot enforce required "
                f"isolation: {', '.join(missing)}; refusing to run this task"
            )

        self.allocator.reserve_session(request.engagement_id)
        session_id = self._session_id_factory()
        session = EnvironmentSession(
            session_id=session_id,
            engagement_id=request.engagement_id,
            task_id=request.task_id,
            agent_id=request.agent_id,
            profile=profile,
            backend_type=self.backend.backend_type,
            workspace_path="",
            created_at=self._clock(),
            state=SessionState.CREATED,
            correlation_id=request.correlation_id,
            authorized_targets=request.authorized_targets,
        )
        try:
            session.transition(SessionState.POLICY_CHECKED, reason="scope authorized")
            session.transition(
                SessionState.PROFILE_SELECTED, reason=f"selected {profile.profile_id}"
            )
            session.transition(SessionState.PROVISIONING, reason="creating workspace")
            workspace = self.workspace_manager.provision(
                request.engagement_id, request.task_id, session_id
            )
            session.workspace_path = str(workspace)
            self._persist_session(session)
            session.transition(SessionState.READY, reason="workspace ready")
            self._persist_session(session)
        except Exception as exc:
            self.allocator.release_session(request.engagement_id)
            if session.state is SessionState.PROVISIONING:
                try:
                    session.transition(
                        SessionState.PROVISION_FAILED, reason=str(exc)[:200]
                    )
                    self._persist_session(session)
                except StateTransitionError:
                    pass
            raise
        with self._lock:
            self._sessions[session_id] = session
        return session

    def _check_scope(self, request: ExecutionRequest) -> None:
        validator = None
        if self.scope_validator_factory is not None:
            try:
                validator = self.scope_validator_factory(request.engagement_id)
            except Exception as exc:  # noqa: BLE001 - authority failure is fatal
                raise PolicyViolation(
                    f"scope authority is unavailable for {request.engagement_id}: {exc}"
                ) from exc

        # Phase 6: the engagement policy is enforced at the execution boundary,
        # not only during planning. It can only add refusals: an unreadable or
        # malformed policy denies, an expired policy or closed window denies, and
        # everything else is decided by the scope validator below as before.
        self._check_engagement_policy(request)

        for target in request.authorized_targets:
            if not _host_of(target):
                raise PolicyViolation(f"authorized target is not a host: {target!r}")
            if validator is not None:
                try:
                    validator.validate_target(target)
                except Exception as exc:  # noqa: BLE001 - fail closed
                    raise PolicyViolation(
                        f"target {target!r} is outside the engagement scope: {exc}"
                    ) from exc

    def _check_engagement_policy(self, request: ExecutionRequest) -> None:
        """Refuse the task when the engagement policy does not permit it."""
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            resolved, execution = evaluate_execution_gate(
                request.engagement_id,
                scope="aee.manager._check_scope",
                use_cache=False,
            )
        except Exception as exc:  # noqa: BLE001 - a policy failure must not allow
            raise PolicyViolation(
                f"engagement policy could not be evaluated for "
                f"{request.engagement_id}: {exc}"
            ) from exc

        if not execution.allowed:
            raise PolicyViolation(
                f"engagement policy refuses this task: {execution.reason}"
            )

        self._check_policy_targets(resolved, request.engagement_id, request.authorized_targets)

    def _check_policy_targets(
        self,
        resolved: Any,
        engagement_id: str,
        targets: tuple[str, ...],
        *,
        provisioned: tuple[str, ...] | None = None,
    ) -> None:
        """Refuse any target the engagement policy does not authorize.

        A target that cannot be parsed is refused: skipping it would let a
        malformed value pass the policy check entirely. When ``provisioned`` is
        given, every target must also be one the session was provisioned with —
        a script cannot widen the target set by naming something new.
        """
        from runtime.engagement_policy import record_policy_decision

        # An empty provisioned set means the session was authorized for no
        # targets at all. It must never behave like "no restriction": a script
        # that supplies its own targets cannot widen a session that has none.
        if provisioned is not None and not tuple(provisioned):
            raise PolicyViolation(
                "this AEE session was provisioned with no authorized targets, so no "
                "destination is authorized; a script cannot supply its own"
            )
        for target in targets:
            try:
                parsed = _parse_authorized_target(target)
            except Exception as exc:  # noqa: BLE001 - unparseable is a refusal
                raise PolicyViolation(
                    f"engagement policy cannot evaluate target {target!r}: {exc}"
                ) from exc
            host = (parsed.get("hostname") or "").strip().lower().rstrip(".")
            if not host:
                raise PolicyViolation(
                    f"engagement policy cannot evaluate target {target!r}: it names no host"
                )
            if provisioned is not None and not _covered_by(parsed, provisioned):
                raise PolicyViolation(
                    f"target {target!r} was not authorized when this AEE session was "
                    "provisioned; a script cannot widen the authorized target set"
                )
            decision = resolved.check_target(
                parsed.get("hostname"), port=parsed.get("port"), scheme=parsed.get("scheme")
            )
            if not decision.allowed:
                record_policy_decision(
                    engagement_id,
                    decision,
                    scope="aee.manager._check_scope",
                    target=parsed.get("hostname"),
                )
                raise PolicyViolation(
                    f"engagement policy refuses target {target!r}: {decision.reason}"
                )

    def _recheck_policy_before_script(
        self, session: EnvironmentSession, script: ScriptRequest
    ) -> Any:
        """Re-evaluate the engagement policy immediately before a script runs.

        Covers expiry, testing windows, current authentication state and session
        age, target authorization and exclusions, and the permitted/prohibited
        method policy. The AEE path must not become a route around what
        ``ToolRunner`` enforces.

        A generic script that cannot be classified against the authored method
        registry is **refused** while a method policy is active: guessing a
        category would be inventing permission.
        """
        try:
            from runtime.engagement_policy import (
                evaluate_execution_gate,
                record_policy_decision,
            )

            # The one authoritative pre-execution gate, uncached so a policy
            # revoked between two scripts cannot keep authorizing for the cache
            # lifetime. It evaluates expiry, windows, authentication and the
            # method policy, and records its own refusal.
            resolved, decision = evaluate_execution_gate(
                session.engagement_id,
                tool=(script.tool_identity or None),
                scope="aee.manager.execute_script",
                use_cache=False,
            )
        except Exception as exc:  # noqa: BLE001 - a policy failure must not allow
            raise PolicyViolation(
                f"engagement policy could not be evaluated for "
                f"{session.engagement_id}: {exc}"
            ) from exc

        if not decision.allowed:
            raise PolicyViolation(
                f"engagement policy refuses script execution: {decision.reason}"
            )

        targets = tuple(dict.fromkeys(
            tuple(session.authorized_targets) + tuple(script.authorized_targets)
        ))
        self._check_policy_targets(
            resolved,
            session.engagement_id,
            targets,
            provisioned=tuple(session.authorized_targets),
        )

        # Static destinations are checked before the rate wait, so a refused
        # script never holds a slot it will not use.
        self._check_policy_destinations(resolved, session, script)

        method = self._check_policy_method(resolved, session.engagement_id, script)
        if not method.allowed:
            record_policy_decision(
                session.engagement_id,
                method,
                scope="aee.manager.execute_script",
            )
            raise PolicyViolation(
                f"engagement policy refuses script execution: {method.reason}"
            )

        self._acquire_policy_rate_slot(resolved, session, script, targets)

        # Acquiring a slot can sleep for as long as the limiter needs, so the
        # time-sensitive decisions are taken again through the same gate here,
        # immediately before dispatch. No second slot is taken: this is a
        # re-check, not a wait.
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            resolved, final = evaluate_execution_gate(
                session.engagement_id,
                tool=(script.tool_identity or None),
                scope="aee.manager.execute_script",
                use_cache=False,
            )
        except Exception as exc:  # noqa: BLE001 - a policy failure must not allow
            raise PolicyViolation(
                f"engagement policy could not be evaluated for "
                f"{session.engagement_id}: {exc}"
            ) from exc
        if not final.allowed:
            raise PolicyViolation(
                "engagement policy refuses script execution after waiting for a "
                f"rate-limit slot: {final.reason}"
            )
        return resolved

    def _check_policy_method(
        self, resolved: Any, engagement_id: str, script: ScriptRequest
    ):
        """Classify a script against the authored method registry, or refuse it.

        The only classification input is ``script.tool_identity``: an identity
        supplied out-of-band by trusted dispatcher code that already knows which
        registered tool produced the script body. ``purpose`` and the script's
        environment are written by whoever authored the script, so neither is
        accepted as evidence of what the script is — a script must not be able to
        name itself an approved tool.

        An identity that does not resolve to an entry in
        ``tool_definitions.TOOLS`` is refused rather than guessed at, and a
        script with no identity is refused while the engagement restricts
        testing methods.
        """
        from runtime.engagement_policy import PolicyDecision

        policy = resolved.policy
        if resolved.source == "deny_all":
            return PolicyDecision(True, "policy.unrecorded", "no policy recorded")
        if not (policy.permitted_methods or policy.prohibited_methods):
            return PolicyDecision(True, "method.unrestricted", "no method policy")

        identity = (script.tool_identity or "").strip()
        if not identity:
            return PolicyDecision(
                False,
                "method.unclassified_script",
                "the engagement restricts testing methods and this script carries no "
                "trusted tool identity, so it cannot be shown to be permitted",
            )
        try:
            from tool_definitions import TOOLS

            known = identity in TOOLS
        except Exception:  # pragma: no cover - registry unavailable
            known = False
        if not known:
            return PolicyDecision(
                False,
                "method.unclassified_script",
                f"the engagement restricts testing methods and trust identity "
                f"{identity!r} is not a registered tool",
            )
        return policy.check_tool(identity)

    def _check_policy_destinations(
        self, resolved: Any, session: EnvironmentSession, script: ScriptRequest
    ) -> None:
        """Validate every statically identifiable URL in the script body.

        Each literal URL must be inside the session's authorized targets (host,
        port and scheme) *and* permitted by the engagement policy. This is a
        static check, and it is reported as one: it cannot see a URL assembled at
        runtime, a resolved host name, a raw socket or another networking
        library, and the backend does not confine egress. Its value is that a
        script which names a prohibited destination outright is refused before
        the backend starts, rather than discovered afterwards.

        A URL the parser cannot evaluate is a refusal, not a skip.
        """
        from runtime.engagement_policy import record_policy_decision

        urls = _URL_RE.findall(script.content or "")
        if not urls:
            return
        authorizations = tuple(session.authorized_targets)
        for url in urls:
            try:
                parsed = _parse_authorized_target(url)
            except Exception as exc:  # noqa: BLE001 - unparseable is a refusal
                raise PolicyViolation(
                    f"script references {url!r}, which cannot be evaluated against "
                    f"the authorized targets: {exc}"
                ) from exc
            if not (parsed.get("hostname") or "").strip():
                raise PolicyViolation(
                    f"script references {url!r}, which names no host"
                )
            if not _covered_by(parsed, authorizations):
                raise PolicyViolation(
                    f"script references an unauthorized target: {url}"
                )
            decision = resolved.check_target(
                parsed.get("hostname"),
                port=parsed.get("port"),
                scheme=parsed.get("scheme"),
            )
            if not decision.allowed:
                record_policy_decision(
                    session.engagement_id,
                    decision,
                    scope="aee.manager.execute_script",
                    target=parsed.get("hostname"),
                )
                raise PolicyViolation(
                    f"script references a destination the engagement policy refuses "
                    f"({url}): {decision.reason}"
                )

    def _acquire_policy_rate_slot(
        self,
        resolved: Any,
        session: EnvironmentSession,
        script: ScriptRequest,
        targets: tuple[str, ...],
    ) -> None:
        """Take the existing per-host rate slot for this script's target.

        The AEE path otherwise bypasses the limiter ``ToolRunner`` uses, so a
        declared rate would be claimed but not applied. There is no second
        counter here: it is ``runtime.rate_limiter`` and nothing else. A policy
        that declares a rate and a script that names no target host cannot be
        enforced, so it is refused rather than run unthrottled.
        """
        policy = getattr(resolved, "policy", None)
        declared = getattr(getattr(policy, "rate_limits", None), "requests_per_second", None)
        if declared is None or resolved.source == "deny_all":
            return
        from runtime.rate_limiter import acquire_for_execution, apply_policy_clamp

        apply_policy_clamp(resolved)
        host = ""
        for target in targets:
            host = _host_of(target)
            if host:
                break
        if not host:
            raise PolicyViolation(
                "the engagement policy declares a rate limit but this script names no "
                "target host, so the limit cannot be enforced"
            )
        acquire_for_execution(host, engagement_id=session.engagement_id)
    # ----- execution -----

    def _validate_script(self, session: EnvironmentSession, script: ScriptRequest) -> None:
        if script.task_id != session.task_id:
            raise PolicyViolation("script belongs to a different task")
        if script.runtime not in session.profile.approved_executables:
            raise PolicyViolation(
                f"runtime {script.runtime!r} is not approved by profile "
                f"{session.profile.profile_id!r}"
            )
        unknown_env = set(script.environment) - set(session.profile.env_allowlist)
        if unknown_env:
            raise PolicyViolation(
                "script requested environment variables the profile does not "
                f"allow: {', '.join(sorted(unknown_env))}"
            )
        if (
            session.profile.network_policy is NetworkPolicy.TARGET_ONLY
            and not self.backend.capabilities().details.get(
                "target_only_network_enforced"
            )
        ):
            # Belt and braces: ``request_environment`` already refuses a profile
            # that requires enforced target-only egress. Literal URL validation
            # happens in ``_check_policy_destinations``; it is not a substitute
            # for confinement, which is why this is a refusal.
            raise PolicyViolation(
                "profile requires enforced target-only network access, which the "
                f"{self.backend.backend_type} backend cannot provide"
            )

    def _next_version(self, engagement_id: str, task_id: str) -> int:
        key = (engagement_id, task_id)
        with self._lock:
            if key not in self._versions:
                self._versions[key] = self.artifact_store.latest_version(
                    engagement_id, task_id
                )
            self._versions[key] += 1
            return self._versions[key]

    def _next_sequence(self, engagement_id: str, task_id: str) -> int:
        key = (engagement_id, task_id)
        with self._lock:
            if key not in self._sequences:
                self._sequences[key] = self.artifact_store.execution_count(
                    engagement_id, task_id
                )
            self._sequences[key] += 1
            return self._sequences[key]

    def execute_script(
        self, session_id: str, script: ScriptRequest
    ) -> ExecutionResult:
        """Run one script in the session's workspace and persist its outcome.

        The engagement policy is re-evaluated here, before every dispatch — not
        only when the workspace was provisioned. A session may execute many
        scripts, and a policy can expire, a testing window can close, an
        authentication session can age out or a target can be excluded between
        two of them. Nothing is written and no backend starts when the recheck
        refuses.
        """
        session = self.get_session(session_id)
        if not str(session.engagement_id or "").strip():
            raise PolicyViolation("AEE session has no engagement identity")
        if not str(session.task_id or "").strip():
            raise PolicyViolation("AEE session has no task identity")
        # Outside the lock: the rate-limit acquisition for a host may sleep.
        self._recheck_policy_before_script(session, script)
        # The execution id is created before dispatch so every broker verdict
        # can name the execution that caused it, even if the worker dies before
        # the normal closeout writes a result.
        execution_id = new_id("exec")
        decision_sink = self._egress_decision_sink(
            session, script.script_id, lambda: script.version, execution_id
        )
        with self._lock:
            if session.state not in (SessionState.READY,):
                raise StateTransitionError(
                    f"session {session_id} is {session.state.value}, not ready"
                )
            self._validate_script(session, script)
            version = self._next_version(session.engagement_id, session.task_id)
            script = replace(script, version=version)
            workspace = self.workspace_manager.validate(
                session.workspace_path, session_id=session.session_id
            )
            script_path = (workspace / script.filename).resolve()
            if not script_path.is_relative_to(workspace):
                raise PolicyViolation("script filename escapes the workspace")
            try:
                script_path.write_text(script.content, encoding="utf-8")
                os.chmod(script_path, 0o600)
            except OSError as exc:
                raise PersistenceError(
                    f"script could not be written to the workspace: {exc}"
                ) from exc

            # Persist the exact version before it runs: a crash during
            # execution must not lose the script that produced the result.
            script_ref = self.artifact_store.store_script(
                session.engagement_id, session.task_id, script
            )
            self.allocator.reserve_execution(
                session.engagement_id, session.profile.timeout_limit
            )
            session.transition(SessionState.RUNNING, reason=f"script v{version}")
            self._persist_session(session)

        started = self._clock()
        outcome = self.backend.execute(
            session,
            script,
            timeout_seconds=session.profile.timeout_limit,
            output_limit_bytes=session.profile.output_limit_bytes,
            egress_authorizer=self._make_egress_authorizer(session, script),
            egress_decision_sink=decision_sink,
        )
        finished = self._clock()
        self.allocator.record_seconds(
            session.engagement_id, (outcome.duration_ms or 0) / 1000.0
        )

        result = ExecutionResult(
            execution_id=execution_id,
            script_id=script.script_id,
            script_version=script.version,
            exit_code=outcome.exit_code,
            status=self._status_for(outcome),
            stdout=outcome.stdout,
            stderr=outcome.stderr,
            duration_ms=outcome.duration_ms,
            resource_usage=outcome.resource_usage,
            errors=list(outcome.errors),
            stdout_truncated=outcome.stdout_truncated,
            stderr_truncated=outcome.stderr_truncated,
            started_at=started,
            finished_at=finished,
            backend=session.backend_type,
            isolation=outcome.isolation,
        )

        with self._lock:
            try:
                session.transition(SessionState.COLLECTING, reason="execution finished")
                session.transition(SessionState.PERSISTING, reason="writing artifacts")
                self._persist_session(session)
            except StateTransitionError:
                # The session was cancelled while the child was running. The
                # backend has already been killed; do not resurrect it.
                result.persisted = False
                result.persistence_error = "session state changed during execution"
                result.errors.append(result.persistence_error)
                return result

        try:
            sequence = self._next_sequence(session.engagement_id, session.task_id)
            execution_ref = self.artifact_store.persist_with_retry(
                lambda: self.artifact_store.store_execution(
                    session.engagement_id,
                    session.task_id,
                    result,
                    sequence=sequence,
                    script_filename=script.filename,
                )
            )
            result.artifact_refs = [script_ref, execution_ref]
        except PersistenceError as exc:
            return self._quarantine_after_persistence_failure(session, result, exc)

        with self._lock:
            session.transition(
                SessionState.PERSISTENCE_VERIFIED, reason="artifacts durable"
            )
            self._persist_session(session)
            # The environment stays usable for another script version.
            session.transition(SessionState.READY, reason="ready for another script")
            self._persist_session(session)
        result.persisted = True
        return result

    def _quarantine_after_persistence_failure(
        self, session: EnvironmentSession, result: ExecutionResult, exc: Exception
    ) -> ExecutionResult:
        """Never report success when the artifact bundle is not durable."""
        result.persisted = False
        result.persistence_error = str(exc)
        result.errors.append(str(exc))
        with self._lock:
            try:
                session.transition(
                    SessionState.PERSISTENCE_FAILED, reason="persistence failed"
                )
                self._persist_session(session)
            except StateTransitionError:
                pass
        quarantine: dict[str, Any] = {}
        try:
            quarantine = self.artifact_store.quarantine(
                session.engagement_id,
                session.task_id,
                reason=str(exc),
                session_id=session.session_id,
            )
        except PersistenceError as quarantine_error:
            logger.error(
                "quarantine failed for %s: %s", session.session_id, quarantine_error
            )
        with self._lock:
            try:
                session.transition(
                    SessionState.QUARANTINED,
                    reason=f"quarantine {quarantine.get('quarantine_id', 'failed')}",
                )
                self._persist_session(session)
            except StateTransitionError:
                pass
        result.isolation = {
            **result.isolation,
            "quarantine": quarantine,
        }
        return result

    def _make_egress_authorizer(
        self,
        session: EnvironmentSession,
        script: ScriptRequest | None = None,
    ) -> Callable[[str, int, str, str], tuple[bool, str]]:
        """One destination decision for the enforced egress broker.

        Every call — a new CONNECT or the revalidation of a live tunnel —
        resolves authorization again. It does not reuse the dispatch-time
        snapshot. The building blocks are the existing ones: ``_covered_by``
        over the targets the session was provisioned with, a freshly created
        ``ScopeValidator`` when one is wired, and the current engagement
        policy's ``check_execution``/``check_target``. The hostname and the
        address are then decided by the shared
        :class:`runtime.egress_authority.EgressAuthority`, so this broker and
        every other enforcing path agree on what "in scope" means.

        Any failure to resolve or evaluate current authorization denies. There
        is deliberately no fallback to the policy object captured at dispatch.
        """
        from runtime.egress_authority import EgressAuthority, EgressRequest
        from runtime.engagement_policy import load_authentication_state

        from .target_egress import (
            METADATA_ADDRESSES,
            _is_sensitive_address,
            _normalize_address,
        )

        script_targets = tuple(script.authorized_targets) if script is not None else ()
        allowed = tuple(
            dict.fromkeys(tuple(session.authorized_targets) + script_targets)
        )

        def current_authorization() -> tuple[Any | None, str]:
            """The effective engagement policy right now, or a refusal."""
            try:
                if self._egress_policy_resolver is not None:
                    resolved = self._egress_policy_resolver(session.engagement_id)
                else:
                    from runtime.engagement_policy import resolve_engagement_policy

                    # Uncached on purpose: a cached policy could keep an expired
                    # or revoked authorization alive for the cache lifetime.
                    resolved = resolve_engagement_policy(
                        session.engagement_id, use_cache=False
                    )
            except Exception as exc:  # noqa: BLE001 - unevaluable authorization denies
                return None, f"current authorization could not be evaluated: {exc}"
            if resolved is None:
                return None, "current authorization could not be evaluated: no policy"
            check_execution = getattr(resolved, "check_execution", None)
            if not callable(check_execution):
                return (
                    None,
                    "current authorization could not be evaluated: the policy "
                    "has no execution decision",
                )
            try:
                decision = check_execution(
                    auth_state=load_authentication_state(session.engagement_id)
                )
            except Exception as exc:  # noqa: BLE001 - evaluate-or-deny
                return None, f"current authorization could not be evaluated: {exc}"
            if not getattr(decision, "allowed", False):
                return (
                    None,
                    str(getattr(decision, "reason", ""))
                    or "the engagement policy does not currently permit execution",
                )
            return resolved, ""

        def authorize(host: str, port: int, protocol: str, ip: str) -> tuple[bool, str]:
            scheme = "https" if protocol == "https" else "http"
            normalized_host = _normalized_host(host)
            if not normalized_host:
                return False, "the destination has no host"
            if not 1 <= int(port) <= 65535:
                return False, "the destination port is outside 1-65535"

            # Rebinding guard: the address actually dialed matters, not just the
            # name that was authorized. A sensitive address needs an explicit
            # grant of that address (or a CIDR containing it). Cloud metadata is
            # never authorizable, even by an explicit grant.
            normalized_ip = _normalize_address(ip)
            if normalized_ip in METADATA_ADDRESSES:
                return (
                    False,
                    f"resolved address {normalized_ip} is a cloud metadata "
                    "endpoint and is never target scope",
                )
            if _is_sensitive_address(normalized_ip):
                explicit = _covered_by(
                    {
                        "hostname": normalized_ip,
                        "port": int(port),
                        "scheme": scheme,
                    },
                    allowed,
                )
                if not explicit:
                    return (
                        False,
                        f"resolved address {normalized_ip} is "
                        "loopback/private/link-local and is not explicitly "
                        "authorized by the session scope",
                    )

            candidate = {
                "hostname": normalized_host,
                "port": int(port),
                "scheme": scheme,
            }
            if not _covered_by(candidate, allowed):
                return (
                    False,
                    f"{normalized_host}:{int(port)} ({scheme}) is outside the "
                    "targets this session was provisioned with",
                )

            resolved, reason = current_authorization()
            if resolved is None:
                return False, reason

            if self.scope_validator_factory is not None:
                try:
                    # A new validator per decision: the engagement's scope
                    # authority is allowed to change while a worker runs.
                    validator = self.scope_validator_factory(session.engagement_id)
                except Exception as exc:  # noqa: BLE001 - fail closed
                    return False, f"scope authority is unavailable: {exc}"
                try:
                    validator.validate_target(
                        f"{scheme}://{normalized_host}:{int(port)}"
                    )
                except Exception as exc:  # noqa: BLE001 - refusal is the decision
                    return False, str(exc)

            decision = resolved.check_target(
                normalized_host, port=int(port), scheme=scheme
            )
            if not decision.allowed:
                # Record through the existing policy audit path, not a second
                # decision log.
                try:
                    from runtime.engagement_policy import record_policy_decision

                    record_policy_decision(
                        session.engagement_id,
                        decision,
                        scope="aee.egress.broker",
                        target=normalized_host,
                    )
                except Exception:  # noqa: BLE001 - audit failure must not allow
                    pass
                return False, decision.reason

            # The shared authority makes the hostname-first decision and
            # validates the already-resolved address against the same policy,
            # so this broker, first-party HTTP and confined scanners cannot
            # disagree about a destination.
            authority = EgressAuthority(
                session.engagement_id,
                allowed_targets=list(allowed),
            )
            verdict = authority.evaluate(
                EgressRequest(
                    normalized_host,
                    int(port),
                    scheme,
                    protocol,
                    addresses=(normalized_ip,),
                    source="aee.broker",
                    tool="aee_execute_script",
                    engagement_id=session.engagement_id,
                )
            )
            if not verdict.allowed:
                return False, verdict.reason
            return True, "authorized"

        return authorize

    def _egress_decision_sink(
        self,
        session: EnvironmentSession,
        script_id: str,
        script_version: Callable[[], int],
        execution_id: str,
    ) -> Callable[[dict[str, Any]], None] | None:
        """A parent-side writer that makes each verdict durable as it happens.

        The sink is created before dispatch so the journal handle is known to
        work. Each broker decision is appended immediately, from the parent, to
        the existing continuity journal; a crash during execution therefore
        cannot lose a verdict. The sink raises on failure, and the broker
        refuses the connection when an allow decision cannot be persisted.

        Returns ``None`` when this execution has no enforced egress boundary, in
        which case there are no broker verdicts to journal.
        """
        if session.profile.network_policy not in (
            NetworkPolicy.TARGET_ONLY_STATIC,
            NetworkPolicy.TARGET_ONLY,
        ):
            return None
        if not self.backend.capabilities().details.get("target_only_network_enforced"):
            return None
        from agent.continuity_repository import (
            EGRESS_DECISION,
            get_continuity_journal,
        )

        try:
            journal = get_continuity_journal()
        except Exception as exc:  # noqa: BLE001 - no audit trail means no execution
            raise PersistenceError(
                "enforced egress decisions cannot be journaled, so the script "
                f"was not started: {exc}"
            ) from exc

        # The agent-facing request does not require a correlation id. Every
        # egress event still needs a stable action identity, and the execution
        # id is the one identity this path always has.
        action_id = (session.correlation_id or "").strip() or execution_id
        counters: dict[str, int] = {}
        counter_lock = threading.Lock()

        def sink(decision: dict[str, Any]) -> None:
            # The lifecycle steps of one connection (decision, result,
            # revocation) share a network_request_id but are distinct records:
            # each gets its own idempotency key so a retry cannot duplicate it,
            # while the pre-connect decision and the observed result both
            # survive. A record without an identity keeps the legacy index.
            identity = str(decision.get("network_request_id") or "")
            kind = str(decision.get("kind") or "decision")
            with counter_lock:
                if identity:
                    key = f"net:{identity}:{kind}"
                else:
                    key = f"egress:{execution_id}:{len(counters)}"
                counters.setdefault(key, len(counters))
            payload: dict[str, Any] = {
                **decision,
                "execution_id": execution_id,
                "script_id": script_id,
                "script_version": script_version(),
                "task_id": session.task_id,
                "profile": session.profile.profile_id,
            }
            if action_id:
                payload["action_id"] = action_id
            journal.append(
                session.engagement_id,
                EGRESS_DECISION,
                session_id=session.session_id,
                action_id=action_id,
                tool="aee_execute_script",
                payload=payload,
                idempotency_key=key,
            )

        return sink

    @staticmethod
    def _status_for(outcome: BackendOutcome) -> ExecutionStatus:
        if outcome.refused:
            return ExecutionStatus.REFUSED
        if outcome.timed_out:
            return ExecutionStatus.TIMED_OUT
        return (
            ExecutionStatus.SUCCEEDED
            if outcome.exit_code == 0
            else ExecutionStatus.FAILED
        )

    # ----- artifacts -----

    def collect_artifacts(self, session_id: str) -> ArtifactManifest:
        session = self.get_session(session_id)
        return self._build_manifest(session)

    def _build_manifest(self, session: EnvironmentSession) -> ArtifactManifest:
        engagement_id = session.engagement_id
        task_id = session.task_id
        root = self.artifact_store.task_dir(engagement_id, task_id)
        scripts_dir = root / "scripts"
        hashes = self.artifact_store.script_hashes(engagement_id, task_id)
        script_refs: list[dict[str, Any]] = []
        versions: list[int] = []
        if scripts_dir.is_dir():
            for path in sorted(scripts_dir.glob("script_v*.py")):
                digest = hashes.get(path.name, "")
                match = re.search(r"script_v(\d+)\.py$", path.name)
                version = int(match.group(1)) if match else 0
                versions.append(version)
                script_refs.append(
                    {
                        "path": path.relative_to(self.artifact_store.base_dir).as_posix(),
                        "sha256": digest,
                        "version": version,
                        "filename": path.name,
                    }
                )
        execution_refs = [
            entry
            for entry in self.artifact_store.list_artifacts(engagement_id, task_id)
            if "/executions/" in entry["path"]
        ]
        log_refs = [
            entry
            for entry in self.artifact_store.list_artifacts(engagement_id, task_id)
            if "/logs/" in entry["path"]
        ]
        artifact_hashes = {
            ref["path"]: ref["sha256"] for ref in script_refs if ref.get("sha256")
        }
        manifest = ArtifactManifest(
            engagement_id=engagement_id,
            task_id=task_id,
            script_refs=script_refs,
            hashes=artifact_hashes,
            script_versions=sorted(versions),
            execution_refs=execution_refs,
            log_refs=log_refs,
            created_at=self._clock(),
            persistence_status=PersistenceStatus.PERSISTED,
        )
        self.artifact_store.persist_with_retry(
            lambda: self.artifact_store.store_manifest(manifest)
        )
        return manifest

    # ----- finalization -----

    def finalize_task(self, session_id: str) -> FinalizationResult:
        """Terminate, verify, destroy. Safe to call more than once."""
        with self._lock:
            if session_id in self._finalized:
                return self._finalized[session_id]
        session = self.get_session(session_id)
        if session.state is SessionState.COMPLETED:
            result = FinalizationResult(
                session_id=session_id,
                task_state=SessionState.COMPLETED,
                persistence_outcome=PersistenceStatus.PERSISTED,
                artifact_refs=[],
            )
            with self._lock:
                self._finalized[session_id] = result
            return result

        termination = self.backend.terminate(session)
        failures: list[str] = []
        if not termination.get("ok", True):
            failures.extend(termination.get("errors") or [])

        quarantine_status = ""
        persistence = PersistenceStatus.PERSISTED
        artifact_refs: list[dict[str, Any]] = []
        already_unverified = session.state in (
            SessionState.PERSISTENCE_FAILED,
            SessionState.QUARANTINED,
        )
        if already_unverified:
            persistence = PersistenceStatus.FAILED
            failures.append(
                "artifacts were not durably persisted before finalization"
            )
            if session.state is SessionState.QUARANTINED:
                # The bundle was already quarantined when persistence failed;
                # report the existing entry instead of claiming there is none.
                for entry in self.artifact_store.quarantine_entries():
                    if (
                        entry.get("engagement_id") == session.engagement_id
                        and entry.get("task_id") == session.task_id
                    ):
                        quarantine_status = Path(str(entry["path"])).name
            if session.state is SessionState.PERSISTENCE_FAILED:
                try:
                    quarantine = self.artifact_store.quarantine(
                        session.engagement_id,
                        session.task_id,
                        reason="persistence failed during execution",
                        session_id=session.session_id,
                    )
                    quarantine_status = str(quarantine.get("quarantine_id", ""))
                except PersistenceError as exc:
                    failures.append(str(exc))
                self._move(
                    session, SessionState.QUARANTINED, "persistence failed"
                )
        else:
            try:
                manifest = self._build_manifest(session)
                problems = self.artifact_store.verify(manifest)
                artifact_refs = [*manifest.script_refs, *manifest.execution_refs]
                if problems:
                    raise PersistenceError("; ".join(problems))
            except PersistenceError as exc:
                persistence = PersistenceStatus.FAILED
                failures.append(str(exc))
                try:
                    quarantine = self.artifact_store.quarantine(
                        session.engagement_id,
                        session.task_id,
                        reason=str(exc),
                        session_id=session.session_id,
                    )
                    quarantine_status = str(quarantine.get("quarantine_id", ""))
                except PersistenceError as quarantine_error:
                    failures.append(str(quarantine_error))
                self._move(session, SessionState.QUARANTINED, "verification failed")

        cleanup: dict[str, Any] = {}
        if persistence is PersistenceStatus.PERSISTED:
            self._move(session, SessionState.TERMINATING, "task finished")
            self._move(session, SessionState.CLEANING, "destroying workspace")
            cleanup = self.workspace_manager.destroy(session.workspace_path)
            if cleanup.get("removed") or cleanup.get("reason") == "missing":
                self._move(session, SessionState.COMPLETED, "workspace destroyed")
            else:
                failures.append(
                    f"workspace cleanup failed: {cleanup.get('reason', 'unknown')}"
                )
                self._move(session, SessionState.CLEANUP_FAILED, "cleanup failed")
        else:
            # The workspace is destroyed, but the task is never reported as
            # successful: its artifacts live only in quarantine.
            cleanup = self.workspace_manager.destroy(session.workspace_path)
            if not cleanup.get("removed") and cleanup.get("reason") != "missing":
                failures.append(
                    f"workspace cleanup failed: {cleanup.get('reason', 'unknown')}"
                )

        self.allocator.release_session(session.engagement_id)
        result = FinalizationResult(
            session_id=session_id,
            task_state=session.state,
            persistence_outcome=persistence,
            artifact_refs=artifact_refs,
            process_termination=termination,
            workspace_cleanup=cleanup,
            quarantine_status=quarantine_status,
            failure_details=failures,
            finalized_at=self._clock(),
        )
        with self._lock:
            self._finalized[session_id] = result
        return result

    def cancel(self, session_id: str) -> dict[str, Any]:
        """Terminate the session's processes and mark it cancelled."""
        session = self.get_session(session_id)
        report = self.backend.terminate(session)
        with self._lock:
            if session.state in (SessionState.READY, SessionState.RUNNING):
                session.transition(SessionState.CANCELLED, reason="cancelled")
            self._persist_session(session)
        return {
            "session_id": session_id,
            "state": session.state.value,
            "termination": report,
        }

    def _move(
        self, session: EnvironmentSession, state: SessionState, reason: str
    ) -> None:
        """Transition, tolerating an already-terminal state for idempotency."""
        if session.state is state:
            return
        try:
            session.transition(state, reason=reason)
        except StateTransitionError as exc:
            if session.state not in (SessionState.CANCELLED, SessionState.QUARANTINED):
                raise
            logger.warning("finalization transition skipped: %s", exc)
        self._persist_session(session)

    # ----- persistence of session metadata -----

    def _session_file(self, session: EnvironmentSession) -> Path:
        return Path(session.workspace_path) / "session.json"

    def _persist_session(self, session: EnvironmentSession) -> None:
        if not session.workspace_path:
            return
        path = self._session_file(session)
        # After finalization the workspace is gone. Writing the completed
        # marker must not recreate it, or cleanup would silently undo itself.
        if not path.parent.is_dir():
            return
        try:
            tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
            tmp.write_text(
                json.dumps(session.to_dict(), indent=2, sort_keys=True),
                encoding="utf-8",
            )
            os.chmod(tmp, 0o600)
            tmp.replace(path)
        except OSError as exc:
            logger.warning(
                "could not persist AEE session metadata for %s: %s",
                session.session_id,
                exc,
            )

    def _load_session_from_disk(
        self, session_id: str
    ) -> EnvironmentSession | None:
        for directory in self.workspace_manager.session_dirs():
            if directory.name != session_id:
                continue
            path = directory / "session.json"
            if not path.is_file():
                return None
            try:
                return EnvironmentSession.from_dict(
                    json.loads(path.read_text("utf-8"))
                )
            except (ValueError, OSError, KeyError, ContractError):
                return None
        return None

    # ----- worker-restart reconciliation -----

    def reconcile_abandoned_sessions(self) -> list[dict[str, Any]]:
        """Clean up sessions left behind by a crashed worker.

        Every non-terminal on-disk session is terminated and its artifacts are
        persisted where possible. Environments are destroyed afterwards; the
        returned records say what happened so a restart is auditable.
        """
        reconciled: list[dict[str, Any]] = []
        for directory in self.workspace_manager.session_dirs():
            session_file = directory / "session.json"
            if not session_file.is_file():
                continue
            try:
                session = EnvironmentSession.from_dict(
                    json.loads(session_file.read_text("utf-8"))
                )
            except (ValueError, OSError, KeyError, ContractError):
                continue
            if session.state in (SessionState.COMPLETED, SessionState.REJECTED):
                continue
            termination = self.backend.terminate(session)
            failures = list(termination.get("errors") or [])
            try:
                self._build_manifest(session)
            except PersistenceError as exc:
                failures.append(str(exc))
            cleanup = self.workspace_manager.destroy(session.workspace_path)
            if cleanup.get("removed") or cleanup.get("reason") == "missing":
                final_state = (
                    SessionState.COMPLETED
                    if not failures
                    else SessionState.CLEANUP_FAILED
                )
            else:
                failures.append(str(cleanup.get("reason", "")))
                final_state = SessionState.CLEANUP_FAILED
            reconciled.append(
                {
                    "session_id": session.session_id,
                    "engagement_id": session.engagement_id,
                    "task_id": session.task_id,
                    "previous_state": session.state.value,
                    "state": final_state.value,
                    "termination": termination,
                    "failures": failures,
                }
            )
        return reconciled


#: Process-wide manager used by the tool adapters. Tests construct their own.
_default_manager: AEEManager | None = None
_default_lock = threading.Lock()


def get_aee_manager() -> AEEManager:
    """Lazily build the process-wide manager, with engagement scope wired."""
    global _default_manager
    with _default_lock:
        if _default_manager is None:
            _default_manager = AEEManager(scope_validator_factory=_scope_factory())
        return _default_manager


def _scope_factory() -> Callable[[str], Any] | None:
    try:
        from mcp_server import scope_validator_for_engagement

        return scope_validator_for_engagement
    except Exception:  # noqa: BLE001 - offline runs have no engagement record
        return None


def set_aee_manager(manager: AEEManager | None) -> None:
    """Replace the process-wide manager (test seam)."""
    global _default_manager
    with _default_lock:
        _default_manager = manager
