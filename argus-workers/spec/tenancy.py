"""The authoritative tenant of an engagement, for SPEC's boundary.

SPEC is cross-engagement but never cross-tenant. The tenant is always derived
from the engagement record's ``org_id`` through Argus's existing authority
resolver (``control_plane.intelligence.resolve_authority``) — never from a
model, a tool result, an experience submission or any request field.

In local (SQLite) mode there is no PostgreSQL engagement row; the local
engagement store is the authority instead, and its ``org_id`` column is read
with the same fail-closed rule: no engagement, or no owning tenant, means no
tenant context, and a cross-engagement recall then returns nothing.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


class TenantUnresolved(RuntimeError):
    """The engagement has no authoritative tenant, so SPEC must fail closed."""


def resolve_engagement_tenant(engagement_id: str, *, require: bool = True) -> str:
    """Return the owning tenant of *engagement_id*.

    Args:
        engagement_id: The engagement whose ownership is being resolved.
        require: When true (the default) an unresolved tenant raises
            :class:`TenantUnresolved`. A caller that is only recording
            engagement-scoped diagnostics may pass ``False`` and receive ``""``.

    Raises:
        TenantUnresolved: when the tenant cannot be established and *require*.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        if require:
            raise TenantUnresolved("an engagement id is required to resolve a tenant")
        return ""

    from database.connection import local_mode_active

    if local_mode_active():
        tenant = _local_tenant(engagement_id)
    else:
        try:
            from control_plane.intelligence import resolve_authority

            authority = resolve_authority(engagement_id, require_tenant=require)
            tenant = str(authority.tenant_id or "")
        except Exception as exc:  # noqa: BLE001 - unreadable authority is unresolved
            if require:
                raise TenantUnresolved(
                    f"the tenant of engagement {engagement_id} could not be resolved: {exc}"
                ) from exc
            logger.debug("SPEC tenant unresolved for %s: %s", engagement_id, exc)
            return ""

    if not tenant and require:
        raise TenantUnresolved(
            f"engagement {engagement_id} has no owning tenant; "
            "cross-engagement SPEC recall is refused"
        )
    return tenant


def _local_tenant(engagement_id: str) -> str:
    """Read ``org_id`` from the local SQLite engagement store."""
    import os

    from database.sqlite_backend import SQLiteEngagementRepo

    path = os.getenv("ARGUS_SPEC_DB") or os.getenv("ARGUS_CONTINUITY_DB") or os.getenv(
        "ARGUS_LOCAL_DB"
    )
    if not path:
        from agent.continuity_repository import default_local_journal_path

        path = default_local_journal_path()
    try:
        engagement = SQLiteEngagementRepo(path).find_by_id(engagement_id)
    except Exception as exc:  # noqa: BLE001 - unreadable store is unresolved
        logger.debug("local tenant lookup failed for %s: %s", engagement_id, exc)
        return ""
    if not engagement:
        return ""
    return str(engagement.get("org_id") or "")
