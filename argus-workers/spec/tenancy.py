"""The authoritative tenant of an engagement, for SPEC's boundary.

SPEC is engagement-scoped and never cross-tenant: recall reads only the
current engagement's records, and cross-engagement reuse belongs to
Incremental Intelligence. The tenant is always derived from the engagement
record's ``org_id`` through Argus's existing authority resolver
(``control_plane.intelligence.resolve_authority``) — never from a model, a
tool result, an experience submission or any request field.

In local (SQLite) mode there is no PostgreSQL engagement row; the local
engagement store is the authority instead, and its ``org_id`` column is read
with the same fail-closed rule: no engagement, or no owning tenant, means no
tenant context, and recall then returns nothing.

The same fallback applies when the control plane simply does not know an
engagement id: a free-form/TUI run and a local-plan engagement are created in
the local SQLite store while non-local mode may still be set process-wide. A
missing control-plane row (or an id it cannot parse) is not evidence of "no
tenant"; the local engagement record is consulted before the boundary fails
closed.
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
        tenant = ""
        authority_unavailable: Exception | None = None
        try:
            from control_plane.intelligence import resolve_authority

            # Do not demand a tenant yet: a local/SQLite engagement has no
            # PostgreSQL row, and an ENG-* id is not even a Postgres UUID. Both
            # must reach the local fallback rather than fail before it runs.
            authority = resolve_authority(engagement_id, require_tenant=False)
            tenant = str(authority.tenant_id or "")
        except Exception as exc:  # noqa: BLE001 - try the local store before failing
            authority_unavailable = exc
        if not tenant and authority_unavailable is not None:
            tenant = _local_tenant(engagement_id)
            logger.debug(
                "SPEC control-plane tenant lookup failed for %s (%s); "
                "local store tenant=%r",
                engagement_id,
                authority_unavailable,
                tenant,
            )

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

    path = (
        os.getenv("ARGUS_SPEC_DB")
        or os.getenv("ARGUS_CONTINUITY_DB")
        or os.getenv("ARGUS_LOCAL_DB")
        or os.getenv("ARGUS_RUN_DB")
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
