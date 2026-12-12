"""One authority for what a run is authorized to touch.

`ScopeValidator` already decides whether a target is in scope, but it learns the
scope from two places (the engagement's PostgreSQL record, or the
`ARGUS_SCOPE_MODE`/`ARGUS_ALLOWED_TARGETS` allowlist) and it cannot tell "no
scope was configured" from "the scope could not be loaded". For recovery that
difference is the whole point: a resumed run must prove it is still authorized
for the same assessment, and a database outage must never quietly turn into a
different authorization source, let alone a wider one.

This module resolves the effective scope once, names where it came from, and
fingerprints it. `ScopeValidator` and the agent lifecycle both consume the
result, so there is one parser and one answer.

Resolution order (first match wins):

1. ``postgres_authorized_scope`` — the engagement's recorded scope.
2. ``authorization_unavailable`` — the record could not be read. NOT a fallback
   to the environment allowlist: an unreadable authority is not a missing one.
3. ``environment_allowlist`` — the declared allowlist local/TUI runs use.
4. ``explicit_unscoped_override`` — ``ARGUS_ALLOW_UNSCOPED`` development opt-in.
5. ``deny_all`` — nothing usable is configured; every target is refused.

The reference is a *reference*, never authorization: a resumed run resolves the
scope again and compares fingerprints, so a scope that changed, disappeared or
cannot be verified stops the run instead of being honoured.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any

# One parser for the environment allowlist, shared with the scope validator, so
# "what was declared" and "what a resumed run fingerprints" cannot diverge.
# Re-exported because callers and tests legitimately import them from here.
from tools.scope_config import normalize_scope, parse_environment_allowlist

__all__ = [
    "EffectiveScope",
    "ScopeAuthorityUnavailable",
    "compare_scope_reference",
    "normalize_scope",
    "parse_environment_allowlist",
    "resolve_effective_scope",
    "scope_fingerprint",
]

logger = logging.getLogger(__name__)

#: Bumped when the fingerprint or reference layout changes; a saved reference
#: from another version is unverifiable and must not compare equal.
REFERENCE_SCHEMA_VERSION = 1

POLICY_ALLOWLIST = "allowlist"
POLICY_UNSCOPED = "unscoped_override"
POLICY_DENY_ALL = "deny_all"

SOURCE_POSTGRES = "postgres_authorized_scope"
SOURCE_ENVIRONMENT = "environment_allowlist"
SOURCE_UNSCOPED = "explicit_unscoped_override"
SOURCE_DENY_ALL = "deny_all"
SOURCE_UNAVAILABLE = "authorization_unavailable"

AUTHORIZATION_SOURCES = (
    SOURCE_POSTGRES,
    SOURCE_ENVIRONMENT,
    SOURCE_UNSCOPED,
    SOURCE_DENY_ALL,
    SOURCE_UNAVAILABLE,
)

#: Sources that permit tool execution at all.
_AUTHORIZED_SOURCES = frozenset({SOURCE_POSTGRES, SOURCE_ENVIRONMENT, SOURCE_UNSCOPED})


class ScopeAuthorityUnavailable(RuntimeError):
    """The authorization record exists but cannot be read right now.

    Distinct from "no scope configured": callers must fail closed on this and
    must not substitute another source.
    """


def scope_fingerprint(policy: str, scope: dict) -> str:
    """Stable hash of the policy plus the normalized authorization.

    Includes the policy so an unscoped override can never collide with an
    allowlist that happens to be empty, and excludes anything target-controlled.
    """
    canonical = json.dumps(
        {
            "schema_version": REFERENCE_SCHEMA_VERSION,
            "policy": policy,
            "domains": list(scope.get("domains", [])),
            "ipRanges": list(scope.get("ipRanges", [])),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _unscoped_allowed() -> bool:
    return os.environ.get("ARGUS_ALLOW_UNSCOPED", "").lower() in ("1", "true")


def _read_recorded_scope(engagement_id: str) -> dict | None:
    """Read ``metadata->>'authorized_scope'`` directly, raising when unreadable.

    Returns the parsed scope, or None when the engagement genuinely has no scope
    recorded. A failed query or unparseable value raises
    :class:`ScopeAuthorityUnavailable`: a read failure must not be mistaken for
    "no scope configured", because the caller would then substitute a different
    (possibly wider) source.

    A local engagement id is not a PostgreSQL UUID, so no row can exist for it;
    that is a known absence, not an outage.
    """
    import json
    import uuid

    from database.connection import LocalModeError, db_cursor, local_mode_active

    if local_mode_active() or not os.getenv("DATABASE_URL"):
        return None
    try:
        uuid.UUID(str(engagement_id))
    except (ValueError, AttributeError, TypeError):
        return None
    try:
        with db_cursor() as cursor:
            # The authoritative column comes first, exactly as
            # ``EngagementService.load_authorized_scope`` and ``ToolRunner`` read
            # it: two readers disagreeing about where a scope lives is how a
            # recorded restriction goes missing and an override takes over.
            cursor.execute(
                "SELECT authorized_scope, "
                "metadata->>'authorized_scope', "
                "metadata->>'_authorized_scope' "
                "FROM engagements WHERE id = %s",
                (engagement_id,),
            )
            row = cursor.fetchone()
    except LocalModeError:
        return None
    except Exception as exc:
        if getattr(exc, "pgcode", "") == "22P02":
            # invalid_text_representation: the id is not a UUID, so there is no
            # PostgreSQL engagement to read. Local record, not an outage.
            return None
        raise ScopeAuthorityUnavailable(
            f"could not read the authorization record for {engagement_id}: {exc}"
        ) from exc
    if not row:
        return None

    from orchestrator_pkg.engagement.engagement_service import parse_persisted_scope

    for value in row:
        parsed = parse_persisted_scope(value)
        if parsed:
            return parsed
    return None


def _load_recorded_scope(engagement_id: str) -> dict | None:
    """Read the engagement's recorded scope through the existing authority.

    ``EngagementService.load_authorized_scope`` stays the primary call so every
    caller sees one implementation of the lookup. It swallows database errors,
    though, so when it returns None the scope column is read directly: a failure
    there raises, while a genuinely empty value returns None.
    """
    from orchestrator_pkg.engagement.engagement_service import EngagementService

    scope = EngagementService.load_authorized_scope(engagement_id)
    if scope is not None:
        return scope
    return _read_recorded_scope(engagement_id)


@dataclass(frozen=True)
class EffectiveScope:
    """What this run may be authorized to touch, and where that came from."""

    engagement_id: str
    policy: str
    source: str
    scope: dict = field(default_factory=dict)
    unscoped_allowed: bool = False
    fingerprint: str = ""
    error: str = ""

    @property
    def authorized(self) -> bool:
        """Whether tool execution is permitted at all under this resolution."""
        return self.source in _AUTHORIZED_SOURCES

    @property
    def denied(self) -> bool:
        return not self.authorized

    @property
    def unavailable(self) -> bool:
        return self.source == SOURCE_UNAVAILABLE

    def reference(self) -> dict:
        """Serializable authorization reference for the journal/snapshot.

        Contains no credential and no domain list: identity of the authorization,
        not the authorization itself.
        """
        return {
            "schema_version": REFERENCE_SCHEMA_VERSION,
            "engagement_id": self.engagement_id,
            "source": self.source,
            "policy": self.policy,
            "fingerprint": self.fingerprint,
        }


def resolve_effective_scope(
    engagement_id: str, *, loader: Any = None
) -> EffectiveScope:
    """Resolve one engagement's effective scope from the authoritative sources.

    Args:
        engagement_id: Engagement whose authorization is being resolved.
        loader: Optional override for the recorded-scope loader (tests). It must
            return a scope dict or None, and raise when the record is unreadable.
    """
    engagement_id = str(engagement_id or "")
    unscoped_allowed = _unscoped_allowed()
    load = loader if loader is not None else _load_recorded_scope

    if engagement_id:
        try:
            recorded = load(engagement_id)
        except ScopeAuthorityUnavailable as exc:
            return EffectiveScope(
                engagement_id=engagement_id,
                policy=POLICY_DENY_ALL,
                source=SOURCE_UNAVAILABLE,
                scope={"domains": [], "ipRanges": []},
                unscoped_allowed=unscoped_allowed,
                fingerprint=scope_fingerprint(POLICY_DENY_ALL, {"domains": [], "ipRanges": []}),
                error=str(exc),
            )
        except Exception as exc:  # defensive: a loader bug is still an outage
            return EffectiveScope(
                engagement_id=engagement_id,
                policy=POLICY_DENY_ALL,
                source=SOURCE_UNAVAILABLE,
                scope={"domains": [], "ipRanges": []},
                unscoped_allowed=unscoped_allowed,
                fingerprint=scope_fingerprint(POLICY_DENY_ALL, {"domains": [], "ipRanges": []}),
                error=str(exc),
            )
        normalized = normalize_scope(recorded)
        if normalized["domains"] or normalized["ipRanges"]:
            return EffectiveScope(
                engagement_id=engagement_id,
                policy=POLICY_ALLOWLIST,
                source=SOURCE_POSTGRES,
                scope=normalized,
                unscoped_allowed=unscoped_allowed,
                fingerprint=scope_fingerprint(POLICY_ALLOWLIST, normalized),
            )

    environment = parse_environment_allowlist()
    if environment["domains"] or environment["ipRanges"]:
        return EffectiveScope(
            engagement_id=engagement_id,
            policy=POLICY_ALLOWLIST,
            source=SOURCE_ENVIRONMENT,
            scope=environment,
            unscoped_allowed=unscoped_allowed,
            fingerprint=scope_fingerprint(POLICY_ALLOWLIST, environment),
        )

    if unscoped_allowed:
        return EffectiveScope(
            engagement_id=engagement_id,
            policy=POLICY_UNSCOPED,
            source=SOURCE_UNSCOPED,
            scope={"domains": [], "ipRanges": []},
            unscoped_allowed=True,
            fingerprint=scope_fingerprint(POLICY_UNSCOPED, {"domains": [], "ipRanges": []}),
        )

    empty = {"domains": [], "ipRanges": []}
    return EffectiveScope(
        engagement_id=engagement_id,
        policy=POLICY_DENY_ALL,
        source=SOURCE_DENY_ALL,
        scope=empty,
        unscoped_allowed=False,
        fingerprint=scope_fingerprint(POLICY_DENY_ALL, empty),
    )


def compare_scope_reference(
    saved_reference: dict | None, current: EffectiveScope
) -> tuple[bool, str]:
    """Whether a resumed run may proceed under the current authorization.

    Returns ``(same, reason)``. Any doubt is a mismatch: a reference that cannot
    be read, an authority that cannot be reached, or a different fingerprint all
    stop execution and hand the decision to a human.
    """
    if not saved_reference:
        return False, "no authorization reference was recorded for this engagement"
    version = saved_reference.get("schema_version")
    if version != REFERENCE_SCHEMA_VERSION:
        return False, (
            f"authorization reference schema version {version!r} cannot be verified "
            f"by this Argus (expects {REFERENCE_SCHEMA_VERSION})"
        )
    if current.unavailable:
        return False, f"authorization authority unavailable: {current.error or 'unknown error'}"
    saved_fingerprint = str(saved_reference.get("fingerprint") or "")
    if not saved_fingerprint:
        return False, "saved authorization reference has no fingerprint"
    if saved_fingerprint != current.fingerprint:
        return False, (
            f"authorization changed since this engagement started "
            f"({saved_reference.get('source')} -> {current.source}); "
            "review the scope before continuing"
        )
    return True, "authorization unchanged"
