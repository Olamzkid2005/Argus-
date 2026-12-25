"""Explicit identity-resolution contract for offensive investigation.

One deterministic function decides which authorized test identity a strategy
step, capability resolution, action or authentication adapter may use. It never
substitutes one identity for another: a missing secondary identity, an unknown
identity, or an ambiguous choice fails closed with an operator-input status.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

RESOLVED = "RESOLVED"
REQUIRES_OPERATOR_INPUT = "REQUIRES_OPERATOR_INPUT"
MISSING_PREREQUISITE = "MISSING_PREREQUISITE"

_SECONDARY_ALIASES = frozenset(
    {"secondary", "actor", "lower", "restricted", "unprivileged", "accessor", "attacker"}
)
_PRIMARY_ALIASES = frozenset({"primary", "owner", "admin", "privileged", "victim"})
_ANONYMOUS_ALIASES = frozenset({"anonymous", "none", "unauthenticated", "guest"})


@dataclass(frozen=True)
class IdentityResolution:
    status: str
    identity: str = ""
    reason: str = ""

    @property
    def resolved(self) -> bool:
        return self.status == RESOLVED

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "identity": self.identity,
            "reason": self.reason,
        }


def configured_identities(values: Any) -> list[str]:
    """Normalise an explicitly configured identity list without inventing any."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    items: list[str] = []
    if isinstance(values, Mapping):
        for key, entry in values.items():
            candidate = ""
            if isinstance(entry, Mapping):
                candidate = str(
                    entry.get("email") or entry.get("username") or entry.get("id") or ""
                ).strip()
            if not candidate:
                candidate = str(key).strip()
            if candidate:
                items.append(candidate)
        return list(dict.fromkeys(items))
    for item in values:
        if isinstance(item, Mapping):
            candidate = str(
                item.get("email") or item.get("username") or item.get("id") or ""
            ).strip()
            if candidate:
                items.append(candidate)
        else:
            candidate = str(item).strip()
            if candidate:
                items.append(candidate)
    return list(dict.fromkeys(items))


def resolve_identity(
    symbolic: Any,
    identities: Iterable[str] | None,
    *,
    context_identity: str = "",
) -> IdentityResolution:
    """Resolve a symbolic or concrete identity against configured identities.

    Rules:
    * secondary/actor/lower/restricted/unprivileged requires a second configured
      identity; it never falls back to the primary/owner identity.
    * primary/owner/admin/privileged requires at least one configured identity.
    * an empty step identity uses an explicitly provided context identity, or
      the single configured identity; with several configured identities and no
      explicit choice it fails closed instead of picking one arbitrarily.
    * a concrete identity must be one of the configured identities when a list
      is configured; an unknown identity fails closed.
    """
    configured = configured_identities(identities)
    value = str(symbolic or "").strip()
    explicit_context = str(context_identity or "").strip()
    if not value:
        if explicit_context:
            value = explicit_context
        elif len(configured) == 1:
            return IdentityResolution(RESOLVED, configured[0], "single configured identity")
        elif len(configured) > 1:
            return IdentityResolution(
                REQUIRES_OPERATOR_INPUT,
                "",
                "step names no identity and several identities are configured; "
                "an explicit choice is required",
            )
        else:
            return IdentityResolution(
                REQUIRES_OPERATOR_INPUT,
                "",
                "no identity is configured for the step",
            )
    lowered = value.lower()
    if lowered in _ANONYMOUS_ALIASES:
        return IdentityResolution(RESOLVED, "", "explicit anonymous unauthenticated probe")
    if lowered in _SECONDARY_ALIASES:
        if len(configured) >= 2:
            return IdentityResolution(RESOLVED, configured[1], "configured secondary identity")
        return IdentityResolution(
            REQUIRES_OPERATOR_INPUT,
            "",
            f"secondary identity '{value}' is required but only "
            f"{len(configured)} identity is configured; refusing to substitute "
            "the primary identity",
        )
    if lowered in _PRIMARY_ALIASES:
        if configured:
            return IdentityResolution(RESOLVED, configured[0], "configured primary identity")
        return IdentityResolution(
            REQUIRES_OPERATOR_INPUT,
            "",
            f"primary identity '{value}' is required but no identity is configured",
        )
    if configured and value not in configured:
        return IdentityResolution(
            REQUIRES_OPERATOR_INPUT,
            "",
            f"identity '{value}' is not one of the explicitly configured identities",
        )
    if not configured:
        return IdentityResolution(
            REQUIRES_OPERATOR_INPUT,
            "",
            f"identity '{value}' cannot be used because no identities are configured",
        )
    return IdentityResolution(RESOLVED, value, "explicit configured identity")


def identity_credentials(identity: str, context: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return runtime credentials for one identity from engagement context.

    Credentials stay in memory only; callers must never persist the returned
    password/header values into arguments, decisions or observations.
    """
    if not identity or not isinstance(context, Mapping):
        return {}
    for key in ("identity_credentials", "identity_config", "credentials"):
        raw = context.get(key)
        if not isinstance(raw, Mapping):
            continue
        entry = raw.get(identity)
        if isinstance(entry, Mapping):
            return dict(entry)
        for role, candidate in raw.items():
            if not isinstance(candidate, Mapping):
                continue
            names = {
                str(candidate.get("email") or "").strip(),
                str(candidate.get("username") or "").strip(),
                str(candidate.get("id") or "").strip(),
                str(role).strip(),
            }
            if identity in names:
                return dict(candidate)
    return {}


__all__ = [
    "IdentityResolution",
    "MISSING_PREREQUISITE",
    "REQUIRES_OPERATOR_INPUT",
    "RESOLVED",
    "configured_identities",
    "identity_credentials",
    "resolve_identity",
]
