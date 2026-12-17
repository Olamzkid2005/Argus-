"""Identity-scoped authentication sessions (Stage 5.2).

The agent kept one ``AuthContext`` on the instance, so every tool after a login
used the last identity — in a two-user assessment the second login silently
replaced the first, and a verifier could read user B's session while claiming to
test user A. This module keeps sessions per ``(engagement, identity)``, hands
out only the requested identity's headers, verifies a session against a
protected resource before treating it as valid, performs at most one refresh
when it expired, and raises a distinguishable ``AuthExpiredError`` so a caller
pauses instead of continuing anonymously.

It also owns the redaction helpers that keep credentials and tokens out of
prompts, decision arguments, reports and caches.
"""

from __future__ import annotations

import copy
import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from agent.auth_context import AuthContext
from utils.logging_utils import REDACTED as _CANONICAL_REDACTED
from utils.logging_utils import _is_sensitive_key as _canonical_is_secret_key
from utils.logging_utils import redact_tool_arguments as _canonical_redact_arguments

logger = logging.getLogger(__name__)


def _now() -> str:
    return datetime.now(UTC).isoformat()


class AuthSessionError(RuntimeError):
    """An authentication session problem with a machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class AuthExpiredError(AuthSessionError):
    """The identity's session expired and could not be refreshed safely."""

    def __init__(self, engagement_id: str, identity: str, message: str) -> None:
        super().__init__(
            "auth-expired",
            f"authentication for {identity or 'unknown identity'} in engagement "
            f"{engagement_id} is no longer valid: {message}. The run must pause "
            "for operator credentials instead of continuing unauthenticated.",
        )
        self.engagement_id = engagement_id
        self.identity = identity


@dataclass
class IdentitySession:
    """One identity's authentication state inside one engagement."""

    engagement_id: str
    identity: str
    context: AuthContext
    established_at: str = field(default_factory=_now)
    last_verified_at: str = ""
    refresh_count: int = 0
    expired: bool = False

    def headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.context.cookie_string:
            headers["Cookie"] = self.context.cookie_string
        if self.context.authorization:
            headers["Authorization"] = self.context.authorization
        if self.context.csrf_token:
            headers["X-CSRF-Token"] = self.context.csrf_token
        return headers

    def snapshot(self) -> dict[str, Any]:
        """Safe view: identity and timing only, never tokens or credentials."""
        return {
            "engagement_id": self.engagement_id,
            "identity": self.identity,
            "established_at": self.established_at,
            "last_verified_at": self.last_verified_at,
            "refresh_count": self.refresh_count,
            "expired": self.expired,
        }


# Key classification and marker both come from the canonical helper now. This
# module used to keep its own SECRET_KEY_MARKERS tuple; the entries that were
# broader than the canonical list (session, csrf, auth_header, access_key) were
# folded into utils.logging_utils._SENSITIVE_KEY_MARKERS so that unifying here
# could not drop coverage this file used to have.

#: The one redaction marker in the codebase, re-exported under its historical
#: name so existing importers keep working. It is the canonical marker that
#: ``utils.logging_utils`` emits, not a local copy.
REDACTED = _CANONICAL_REDACTED


def is_secret_key(key: str) -> bool:
    """Whether a mapping key names a credential.

    Delegates to the canonical classifier. This module's older, broader marker
    list is folded into it (``utils.logging_utils``), so a key that was secret
    before this unification still is.
    """
    return _canonical_is_secret_key(key)


def redact_arguments(arguments: Any) -> Any:
    """Return a copy of ``arguments`` with credential-shaped data removed.

    Delegates to :func:`utils.logging_utils.redact_tool_arguments`, the single
    implementation the whole codebase uses.

    This wrapper used to redact by mapping key only and to leave every string
    value untouched. That was a measured leak, not a theoretical one: a
    credential in a CLI argument list or a ``user:pass@host`` URL passed through
    it unchanged, and ``react_agent`` persisted the result to
    ``agent_decisions.arguments`` and to the observation store with it.

    The name and signature are unchanged because callers import this name; only
    the implementation moved. The returned value is a copy for records -- the
    caller keeps the original object for execution.
    """
    return _canonical_redact_arguments(arguments)


def redact_text(text: str, secrets: list[str] | tuple[str, ...] | None = None) -> str:
    """Remove known secret values from arbitrary text."""
    redacted = text
    for secret in secrets or ():
        if secret:
            redacted = redacted.replace(str(secret), REDACTED)
    return redacted


def collects_secrets(text: str, secrets: list[str] | tuple[str, ...] | None = None) -> bool:
    """Whether any known secret value appears in text."""
    return any(secret and str(secret) in text for secret in (secrets or ()))


#: Process-wide registry of engagement session stores. A wrapper tool and the
#: agent loop run in the same process (for example under the MCP server); they
#: must read and write the same identity-scoped store or a session established
#: by one would be invisible to the next tool call. The store is keyed by
#: engagement, so two engagements never share a session either.
_PROCESS_SESSIONS: dict[str, EngagementAuthSessions] = {}
_PROCESS_SESSIONS_LOCK = threading.Lock()


def get_engagement_sessions(engagement_id: str) -> EngagementAuthSessions:
    """The shared identity-scoped session store for one engagement."""
    if not engagement_id:
        raise AuthSessionError(
            "engagement-required", "an auth session store must belong to an engagement"
        )
    with _PROCESS_SESSIONS_LOCK:
        store = _PROCESS_SESSIONS.get(engagement_id)
        if store is None:
            store = EngagementAuthSessions()
            _PROCESS_SESSIONS[engagement_id] = store
        return store


def clear_engagement_sessions(engagement_id: str | None = None) -> None:
    """Drop the process registry entries (tests and ended engagements)."""
    with _PROCESS_SESSIONS_LOCK:
        if engagement_id is None:
            _PROCESS_SESSIONS.clear()
        else:
            _PROCESS_SESSIONS.pop(engagement_id, None)


def _publish_session(session: IdentitySession) -> None:
    """Mirror a stored identity session into its isolated subprocess env."""
    try:
        from agent import auth_env

        auth_env.register_context(
            session.identity, session.context, session.engagement_id
        )
    except Exception:  # noqa: BLE001 - transport failure must not drop the store
        logger.debug("Could not publish auth session to subprocess env", exc_info=True)


def _mark_session_expired(session: IdentitySession) -> None:
    """Make an expired session unavailable to every transport."""
    try:
        from agent import auth_env

        auth_env.mark_expired(session.identity, session.engagement_id)
    except Exception:  # noqa: BLE001 - expiry state is still held by the store
        logger.debug("Could not mark auth env expired", exc_info=True)


def persist_auth_context(
    engagement_id: str,
    context: AuthContext | None,
    identity: str | None = None,
    sessions: EngagementAuthSessions | None = None,
    save_checkpoint: bool = False,
):
    """Persist an authenticated context into the identity-scoped store.

    Shared by the agent's auth tools and the AbstractTool wrappers so both
    paths record the session the same way. Only an authenticated context is
    persisted; a failed login has no session to hand to the next tool call.
    """
    if context is None:
        return None
    is_authenticated = getattr(context, "is_authenticated", None)
    if callable(is_authenticated) and not is_authenticated():
        return None
    identity = identity or getattr(context, "email", "") or "default"
    stored = None
    if engagement_id:
        store = sessions if sessions is not None else get_engagement_sessions(engagement_id)
        stored = store.store(engagement_id, identity, context)
    else:
        try:
            from agent import auth_env

            auth_env.register_context(identity, context, "")
        except Exception:  # noqa: BLE001 - persistence is best effort here
            logger.debug("Could not publish auth context", exc_info=True)
    if (
        save_checkpoint
        and engagement_id
        and os.environ.get("AUTH_CHECKPOINT_KEY")
        and os.environ.get("DATABASE_URL")
        and os.environ.get("ARGUS_LOCAL_MODE", "").lower() not in ("1", "true")
    ):
        try:
            from agent.auth_checkpoint import save_auth_checkpoint

            save_auth_checkpoint(engagement_id, context, identity=identity)
        except Exception:  # noqa: BLE001 - the live session remains usable
            logger.debug("Could not save auth checkpoint", exc_info=True)
    return stored


class EngagementAuthSessions:
    """Sessions per engagement and identity, isolated from each other."""

    def __init__(self) -> None:
        self._sessions: dict[tuple[str, str], IdentitySession] = {}
        self._lock = threading.Lock()

    def store(
        self,
        engagement_id: str,
        identity: str,
        context: AuthContext,
    ) -> IdentitySession:
        if not engagement_id:
            raise AuthSessionError("engagement-required", "an auth session must belong to an engagement")
        if not identity:
            raise AuthSessionError("identity-required", "an auth session must be scoped to an identity")
        session = IdentitySession(
            engagement_id=engagement_id,
            identity=identity,
            context=context,
        )
        with self._lock:
            self._sessions[(engagement_id, identity)] = session
        _publish_session(session)
        return session

    def get(self, engagement_id: str, identity: str) -> IdentitySession | None:
        with self._lock:
            session = self._sessions.get((engagement_id, identity))
            return copy.deepcopy(session) if session is not None else None

    def context_for(self, engagement_id: str, identity: str) -> AuthContext | None:
        """The stored context of exactly this identity, or None."""
        session = self.get(engagement_id, identity)
        return session.context if session is not None else None

    def identities(self, engagement_id: str) -> list[str]:
        with self._lock:
            return sorted(
                identity
                for (eng, identity) in self._sessions
                if eng == engagement_id
            )

    def headers_for(self, engagement_id: str, identity: str) -> dict[str, str]:
        """Headers for exactly this identity; never another identity's session."""
        session = self.get(engagement_id, identity)
        if session is None:
            raise AuthSessionError(
                "unknown-identity",
                f"no authentication session for {identity or 'unknown identity'} in engagement {engagement_id}",
            )
        if session.expired:
            raise AuthExpiredError(engagement_id, identity, "session is marked expired")
        return session.headers()

    def verify(
        self,
        engagement_id: str,
        identity: str,
        check: Callable[[AuthContext], bool],
        refresh: Callable[[IdentitySession], AuthContext] | None = None,
    ) -> IdentitySession:
        """Verify the session against a protected identity check.

        A valid session is timestamped. An invalid one is marked expired and
        refreshed **once**; if the refresh does not produce a session that
        passes the same check, ``AuthExpiredError`` is raised so the caller can
        pause for operator input rather than treat anonymous access as success.
        """
        session = self.get(engagement_id, identity)
        if session is None:
            raise AuthSessionError(
                "unknown-identity",
                f"no authentication session for {identity or 'unknown identity'} in engagement {engagement_id}",
            )

        if check(session.context):
            session.expired = False
            session.last_verified_at = _now()
            self._replace(session)
            _publish_session(session)
            return session

        session.expired = True
        self._replace(session)
        _mark_session_expired(session)

        if refresh is None:
            raise AuthExpiredError(engagement_id, identity, "protected check failed and no refresh is configured")
        if session.refresh_count >= 1:
            raise AuthExpiredError(
                engagement_id,
                identity,
                "protected check failed after the single allowed refresh",
            )

        refreshed_context = refresh(session)
        session.context = refreshed_context
        session.refresh_count += 1
        if not check(refreshed_context):
            session.expired = True
            self._replace(session)
            _mark_session_expired(session)
            raise AuthExpiredError(
                engagement_id,
                identity,
                "refreshed session still fails the protected identity check "
                "(the single allowed refresh is exhausted)",
            )

        session.expired = False
        session.last_verified_at = _now()
        self._replace(session)
        _publish_session(session)
        return session

    def release(self, engagement_id: str) -> int:
        """Drop every stored session for exactly one engagement.

        Closeout calls this to stop holding credentials after the engagement
        ends. It is scoped by engagement id, so releasing one engagement can
        never affect another's identities, and it is idempotent: releasing an
        engagement with no sessions returns 0.
        """
        if not engagement_id:
            raise AuthSessionError(
                "engagement-required", "an auth session release must name an engagement"
            )
        with self._lock:
            keys = [key for key in self._sessions if key[0] == engagement_id]
            for key in keys:
                del self._sessions[key]
            released = len(keys)
        try:
            from agent import auth_env

            auth_env.forget_engagement(engagement_id)
        except Exception:  # noqa: BLE001 - release still completed in the store
            logger.debug("Could not clear auth env for released engagement", exc_info=True)
        return released

    def invalidate(self, engagement_id: str, identity: str) -> None:
        session = self.get(engagement_id, identity)
        if session is not None:
            session.expired = True
            self._replace(session)
            _mark_session_expired(session)

    def snapshot(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [
                copy.deepcopy(session).snapshot()
                for (eng, _identity), session in sorted(self._sessions.items())
                if eng == engagement_id
            ]

    def _replace(self, session: IdentitySession) -> None:
        with self._lock:
            self._sessions[(session.engagement_id, session.identity)] = session
