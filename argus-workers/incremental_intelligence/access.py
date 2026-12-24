"""Access controls for cross-engagement historical intelligence.

Incremental Intelligence is cross-engagement, never cross-tenant. Access is
decided deterministically from the authoritative engagement record:

* the tenant comes from the existing resolver (``spec.tenancy``), never from a
  caller, model or intelligence record;
* an engagement can opt out of using shared intelligence
  (``metadata.intelligence_access`` / ``use_shared_intelligence``);
* a source engagement can opt out of sharing its discoveries with other
  engagements (``metadata.intelligence_sharing`` / ``share_intelligence`` /
  ``allow_cross_engagement_intelligence``);
* a read engagement is not automatically allowed to change shared knowledge;
  mutations require the source engagement itself or an explicit
  ``intelligence_mutation`` / ``manage_intelligence`` governance permission;
* an optional ``project_id`` in engagement metadata or authorized scope
  isolates intelligence to the same project. A record that declares a project
  is never visible to an engagement without the same project id.

Defaults are "enabled within the same tenant", matching SPEC's established
cross-engagement model. Conflicting explicit controls deny (deny-overrides),
conflicting project ids fail closed, and an unreadable or malformed explicit
control fails closed.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

_FALSE_WORDS = frozenset(
    {"0", "false", "no", "off", "disabled", "deny", "denied", "private", "none", "restricted"}
)
_TRUE_WORDS = frozenset(
    {"1", "true", "yes", "on", "enabled", "allow", "allowed", "tenant", "shared"}
)

_SHARE_KEYS = (
    "intelligence_sharing",
    "share_intelligence",
    "allow_cross_engagement_intelligence",
    "incremental_intelligence_sharing",
)
_ACCESS_KEYS = (
    "intelligence_access",
    "use_shared_intelligence",
    "allow_incremental_intelligence",
)
_MUTATION_KEYS = (
    "intelligence_mutation",
    "manage_intelligence",
    "allow_intelligence_mutation",
    "intelligence_governance",
)
_PROJECT_KEYS = ("project_id", "project", "intelligence_project_id")


class AccessAuthorityUnavailable(RuntimeError):
    """The engagement record needed for an access decision cannot be read."""


@dataclass(frozen=True)
class EngagementAccess:
    engagement_id: str
    tenant_id: str
    project_id: str = ""
    share_enabled: bool = True
    read_enabled: bool = True
    mutation_enabled: bool = False
    mutation_explicit: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "project_id": self.project_id,
            "share_enabled": self.share_enabled,
            "read_enabled": self.read_enabled,
            "mutation_enabled": self.mutation_enabled,
            "mutation_explicit": self.mutation_explicit,
            "reason": self.reason,
        }


def _parse_explicit_object(value: Any) -> tuple[dict[str, Any], bool]:
    """Return ``(mapping, valid)``; malformed explicit metadata fails closed."""
    if value is None or value == "":
        return {}, True
    if isinstance(value, dict):
        return dict(value), True
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}, False
        if parsed is None:
            return {}, True
        if isinstance(parsed, dict):
            return parsed, True
        return {}, False
    return {}, False


def _read_bool_gate(
    metadata: dict[str, Any], scope: dict[str, Any], keys: tuple[str, ...]
) -> tuple[bool, bool, str]:
    """Return ``(present, allowed, reason)`` with deny-overrides resolution.

    Every explicit gate in metadata and authorized scope is evaluated. If any
    explicit control denies, or has an unintelligible value, the gate is denied
    even when another control allows it.
    """
    decisions: list[tuple[str, bool | None]] = []
    for source_name, source in (("metadata", metadata), ("authorized_scope", scope)):
        for key in keys:
            if key not in source or source.get(key) is None:
                continue
            raw = source.get(key)
            if isinstance(raw, bool):
                decisions.append((f"{source_name}.{key}={raw}", raw))
                continue
            text = str(raw).strip().lower()
            if text in _TRUE_WORDS:
                decisions.append((f"{source_name}.{key}={text}", True))
            elif text in _FALSE_WORDS:
                decisions.append((f"{source_name}.{key}={text}", False))
            else:
                decisions.append(
                    (f"{source_name}.{key} is not a valid boolean", None)
                )
    if not decisions:
        return False, True, ""
    denials = [label for label, value in decisions if value is not True]
    allows = [label for label, value in decisions if value is True]
    if denials:
        reason = "denied by " + ", ".join(denials)
        if allows:
            reason += "; deny overrides " + ", ".join(allows)
        return True, False, reason
    return True, True, "allowed by " + ", ".join(allows)


def _load_engagement_record(engagement_id: str) -> dict[str, Any] | None:
    """Read the authoritative engagement row using the project's backends."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return None
    try:
        from spec.store import postgres_available

        use_postgres = postgres_available()
    except Exception:  # noqa: BLE001 - unresolved backend fails closed
        return None
    if use_postgres:
        try:
            from database.connection import db_cursor

            with db_cursor() as cursor:
                cursor.execute(
                    "SELECT id, org_id, metadata, authorized_scope, target_url "
                    "FROM engagements WHERE id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
        except Exception as exc:  # noqa: BLE001 - unreadable authority
            raise AccessAuthorityUnavailable(
                f"engagement {engagement_id} could not be read: {exc}"
            ) from exc
        if row is not None:
            if isinstance(row, dict):
                return dict(row)
            return {
                "id": row[0],
                "org_id": row[1],
                "metadata": row[2],
                "authorized_scope": row[3],
                "target_url": row[4] if len(row) > 4 else "",
            }
        # A free-form engagement may live only in the local assessment store
        # while DATABASE_URL still points at a Postgres server without this
        # row. Fall through to the local SQLite engagement store rather than
        # reporting the engagement as nonexistent.
    try:
        from database.sqlite_backend import SQLiteEngagementRepo
        from spec.store import _local_db_path

        repo = SQLiteEngagementRepo(_local_db_path())
        try:
            record = repo.find_by_id(engagement_id)
        finally:
            repo.close()
        return record
    except Exception as exc:  # noqa: BLE001 - unreadable authority
        raise AccessAuthorityUnavailable(
            f"engagement {engagement_id} could not be read: {exc}"
        ) from exc


def load_engagement_snapshot(engagement_id: str) -> dict[str, Any] | None:
    """Public wrapper for reading the engagement row (sanitized by callers)."""
    return _load_engagement_record(engagement_id)


def access_from_record(engagement_id: str, record: dict[str, Any]) -> EngagementAccess:
    tenant_id = str(record.get("org_id") or "").strip()
    metadata, metadata_ok = _parse_explicit_object(record.get("metadata"))
    scope, scope_ok = _parse_explicit_object(record.get("authorized_scope"))
    if not metadata_ok or not scope_ok:
        return EngagementAccess(
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            share_enabled=False,
            read_enabled=False,
            reason=(
                "engagement access metadata is malformed; failing closed"
            ),
        )
    if not tenant_id:
        return EngagementAccess(
            engagement_id=engagement_id,
            tenant_id="",
            share_enabled=False,
            read_enabled=False,
            reason="engagement has no owning tenant; intelligence access is refused",
        )

    share_present, share_allowed, share_reason = _read_bool_gate(
        metadata, scope, _SHARE_KEYS
    )
    read_present, read_allowed, read_reason = _read_bool_gate(
        metadata, scope, _ACCESS_KEYS
    )
    mutation_present, mutation_allowed, mutation_reason = _read_bool_gate(
        metadata, scope, _MUTATION_KEYS
    )
    project_values: list[tuple[str, str]] = []
    invalid_projects: list[str] = []
    for source_name, source in (("metadata", metadata), ("authorized_scope", scope)):
        for key in _PROJECT_KEYS:
            if key not in source:
                continue
            value = source.get(key)
            if value is None or value == "":
                continue
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                invalid_projects.append(f"{source_name}.{key}")
                continue
            text = str(value).strip()
            if text:
                project_values.append((f"{source_name}.{key}", text))
    distinct_projects = {value for _label, value in project_values}
    if invalid_projects or len(distinct_projects) > 1:
        detail = (
            "invalid project id in " + ", ".join(invalid_projects)
            if invalid_projects
            else "conflicting project ids: "
            + ", ".join(
                f"{label}={value}" for label, value in project_values
            )
        )
        return EngagementAccess(
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            share_enabled=False,
            read_enabled=False,
            mutation_enabled=False,
            mutation_explicit=True,
            reason=f"{detail}; failing closed",
        )
    project_id = next(iter(distinct_projects), "")
    reasons = [
        item
        for item in (share_reason, read_reason, mutation_reason)
        if item
    ]
    return EngagementAccess(
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        project_id=project_id,
        share_enabled=bool(not share_present or share_allowed),
        read_enabled=bool(not read_present or read_allowed),
        mutation_enabled=bool(mutation_present and mutation_allowed),
        mutation_explicit=bool(mutation_present),
        reason="; ".join(reasons),
    )


def resolve_engagement_access(
    engagement_id: str, *, snapshot: dict[str, Any] | None = None
) -> EngagementAccess:
    """Resolve explicit access controls from the authoritative record."""
    identifier = str(engagement_id or "").strip()
    if not identifier:
        return EngagementAccess(
            engagement_id="",
            tenant_id="",
            share_enabled=False,
            read_enabled=False,
            reason="no engagement id",
        )
    record = snapshot if snapshot is not None else _load_engagement_record(identifier)
    if record is None:
        return EngagementAccess(
            engagement_id=identifier,
            tenant_id="",
            share_enabled=False,
            read_enabled=False,
            reason=f"engagement {identifier} does not exist",
        )
    access = access_from_record(identifier, record)
    if access.tenant_id != str(record.get("org_id") or "").strip():
        return EngagementAccess(
            engagement_id=identifier,
            tenant_id="",
            share_enabled=False,
            read_enabled=False,
            reason="engagement tenant is not authoritative",
        )
    return access


def can_view_intelligence(
    current: EngagementAccess,
    source: EngagementAccess,
    *,
    tenant_id: str,
) -> tuple[bool, str]:
    """Whether *current* may use intelligence discovered by *source*."""
    if not tenant_id:
        return False, "no authoritative tenant"
    if not current.read_enabled:
        return False, "intelligence access is disabled for this engagement"
    if not current.tenant_id or current.tenant_id != tenant_id:
        return False, "current engagement tenant does not match"
    if not source.engagement_id or not source.tenant_id:
        return False, "source engagement ownership could not be verified"
    if source.tenant_id != tenant_id:
        return False, "source engagement belongs to a different tenant"
    if source.engagement_id == current.engagement_id:
        return True, "same engagement"
    if not source.share_enabled:
        return False, "source engagement does not share intelligence"
    if source.project_id or current.project_id:
        if not source.project_id or not current.project_id:
            return False, "project isolation: project id is missing on one side"
        if source.project_id != current.project_id:
            return False, "project isolation: different project ids"
    return True, "same tenant"


__all__ = [
    "AccessAuthorityUnavailable",
    "EngagementAccess",
    "access_from_record",
    "can_view_intelligence",
    "load_engagement_snapshot",
    "resolve_engagement_access",
]
