"""Authoritative shared-state coordination store.

This module is the single persistence surface for the five coordination domains
(announce / assign / notes / subtasks / landed) plus the supporting agent
registry, durable event cursor and assistance requests. It is deliberately
separate from Argus's authoritative graph, findings/verification, SPEC and
incremental-intelligence systems: those keep their own tables and services, and
the coordination store only references them by id / evidence ref.

Concurrency model (see :mod:`coordination.db`):

* **SQLite** — every write runs inside ``BEGIN IMMEDIATE``; a claim is a
  select-then-conditional-update inside that write transaction, so two claimers
  cannot both win.
* **PostgreSQL** — the candidate select uses ``FOR UPDATE SKIP LOCKED`` and the
  update is guarded on the row's ``fencing_version`` / status, so concurrent
  claimers skip a locked row instead of blocking and never both win.

Lease timing uses one injected clock value per operation (``now``) so lease
expiry is deterministic in tests/simulation without sleeping, and the same
comparison is applied to both engines.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import uuid
from collections.abc import Iterable, Sequence
from typing import Any

from coordination.db import Database, Tx, dumps, loads, now_epoch
from coordination.errors import (
    ClaimLostError,
    CoordinationValidationError,
    DependencyCycleError,
    LeaseExpiredError,
    ResourceLimitError,
    StorageUnavailable,
    TaskNotFoundError,
)
from coordination.models import (
    AcceptanceStatus,
    AgentLifecycle,
    AssignmentStatus,
    AssistanceStatus,
    KnowledgeType,
    ResourceLimits,
    TaskStatus,
    capabilities_match,
    normalise_capabilities,
    validate_task_transition,
)
from coordination.schema_sqlite import SCHEMA_SQL

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Durable coordination event vocabulary
# ---------------------------------------------------------------------------

EV_ANNOUNCEMENT_PUBLISHED = "announcement.published"
EV_ANNOUNCEMENT_SUPERSEDED = "announcement.superseded"
EV_ANNOUNCEMENT_ACKNOWLEDGED = "announcement.acknowledged"
EV_ASSIGNMENT_CREATED = "assignment.created"
EV_ASSIGNMENT_RELEASED = "assignment.released"
EV_NOTE_PUBLISHED = "note.published"
EV_NOTE_SUPERSEDED = "note.superseded"
EV_NOTE_STALE = "note.stale"
EV_TASK_CREATED = "task.created"
EV_TASK_CLAIMED = "task.claimed"
EV_TASK_COLLABORATOR_JOINED = "task.collaborator_joined"
EV_TASK_LEASE_RENEWED = "task.lease_renewed"
EV_TASK_LEASE_RECOVERED = "task.lease_recovered"
EV_TASK_PROGRESS = "task.progress"
EV_TASK_BLOCKED = "task.blocked"
EV_TASK_WAITING = "task.waiting"
EV_TASK_ASSISTANCE_REQUESTED = "task.assistance_requested"
EV_TASK_SUBMITTED = "task.submitted"
EV_TASK_ACCEPTED = "task.accepted"
EV_TASK_REJECTED = "task.rejected"
EV_TASK_FAILED = "task.failed"
EV_TASK_CANCELLED = "task.cancelled"
EV_TASK_RELEASED = "task.released"
EV_TASK_PRIORITY_CHANGED = "task.priority_changed"
EV_TASK_DEPENDENCY_ADDED = "task.dependency_added"
EV_TASK_UNBLOCKED = "task.unblocked"
EV_LANDED_SUBMITTED = "landed.submitted"
EV_LANDED_ACCEPTED = "landed.accepted"
EV_LANDED_REJECTED = "landed.rejected"
EV_AGENT_REGISTERED = "agent.registered"
EV_AGENT_HEARTBEAT = "agent.heartbeat"
EV_AGENT_PROGRESS = "agent.progress"
EV_AGENT_LIFECYCLE = "agent.lifecycle"
EV_AGENT_STAGNANT = "agent.stagnant"
EV_AGENT_FAILED = "agent.failed"
EV_AGENT_RECOVERED = "agent.recovered"
EV_AGENT_CANCELLED = "agent.cancelled"
EV_COMMANDER_MISSION = "commander.mission_established"
EV_COMMANDER_REPLANNED = "commander.replanned"
EV_COMMANDER_CURSOR = "commander.observed"
EV_SECURITY_REJECTION = "security.rejection"

#: Human-readable event types forwarded to the continuity journal (best effort).
#: The coordination event log remains the coordination cursor source of truth.
MEANINGFUL_PROGRESS_EVENTS = frozenset(
    {
        EV_NOTE_PUBLISHED,
        EV_TASK_CREATED,
        EV_TASK_SUBMITTED,
        EV_TASK_ACCEPTED,
        EV_TASK_UNBLOCKED,
        EV_LANDED_ACCEPTED,
        EV_TASK_ASSISTANCE_REQUESTED,
        EV_COMMANDER_REPLANNED,
    }
)

_DECODE_COLUMNS: dict[str, dict[str, type]] = {
    "announcements": {"recipient_roles": list},
    "notes": {"evidence_refs": list, "provenance": dict},
    "tasks": {
        "required_capabilities": list,
        "retry_policy": dict,
        "completion_conditions": list,
        "required_deliverables": list,
        "required_outcomes": list,
        "targets": list,
        "progress": dict,
    },
    "landed": {
        "structured_output": dict,
        "evidence_refs": list,
        "graph_changes": list,
        "finding_ids": list,
        "verification_refs": list,
        "acceptance_checks": dict,
        "validation_errors": list,
    },
    "agents": {"capabilities": list, "resource_usage": dict},
    "events": {"payload": dict},
    "assistance": {"evidence_refs": list},
}

_BOOL_COLUMNS = frozenset(
    {
        "requires_ack",
        "collaborative",
        "stale",
        "redacted",
        "is_commander",
        "result_validated",
    }
)

_TASK_CONTRACT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("contract_version", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("result_schema", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("work_kind", "TEXT NOT NULL DEFAULT 'generic'"),
    ("required_outcomes", "TEXT NOT NULL DEFAULT '[]'"),
)

_LANDED_CONTRACT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("contract_version", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("result_schema", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("result_status", "TEXT NOT NULL DEFAULT ''"),
    ("result_validated", "INTEGER NOT NULL DEFAULT 0"),
    ("validation_errors", "TEXT NOT NULL DEFAULT '[]'"),
)



def _decode(kind: str, row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    for column, expected in _DECODE_COLUMNS.get(kind, {}).items():
        if column in out:
            out[column] = loads(out[column], expected() if expected is dict else [])
    for column in _BOOL_COLUMNS:
        if column in out and out[column] is not None:
            out[column] = bool(out[column])
    return out


def _norm_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _default_task_dedupe(
    engagement_id: str,
    parent_task_id: str | None,
    objective_id: str | None,
    task_type: str,
    title: str,
    targets: Sequence[Any] | None = None,
) -> str:
    raw = "|".join(
        [
            str(engagement_id),
            str(parent_task_id or ""),
            str(objective_id or ""),
            str(task_type or ""),
            _norm_text(title),
            ",".join(sorted(str(t) for t in (targets or []))),
        ]
    )
    return "task:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _bound_limit(value: Any, default: int, cap: int | None = None) -> int:
    """Clamp a caller-supplied SQL LIMIT to a safe positive bound."""
    try:
        number = int(value) if value is not None else int(default)
    except (TypeError, ValueError):
        number = int(default)
    if number < 1:
        number = int(default)
    if cap is not None:
        number = min(number, int(cap))
    return max(1, number)


def _clamp(value: Any, low: float = 0.0, high: float = 1.0, default: float = 0.5) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


class CoordinationStore:
    """One coordination database connection (SQLite or PostgreSQL)."""

    def __init__(
        self,
        *,
        sqlite_path: str | None = None,
        dsn: str | None = None,
        database: Database | None = None,
        clock: Any = None,
        limits: ResourceLimits | None = None,
        auto_schema: bool = True,
    ) -> None:
        self._database = database or Database(sqlite_path=sqlite_path, dsn=dsn)
        self._clock = clock
        self.limits = limits or ResourceLimits.from_env()
        self._closed = False
        if auto_schema:
            self.ensure_schema()

    # ── construction / lifecycle ───────────────────────────────────────────

    @classmethod
    def from_env(
        cls,
        *,
        sqlite_path: str | None = None,
        dsn: str | None = None,
        org_id: str | None = None,
        clock: Any = None,
        limits: ResourceLimits | None = None,
    ) -> CoordinationStore:
        """Resolve the existing Argus storage configuration.

        * explicit ``sqlite_path`` / ``dsn`` win;
        * ``ARGUS_LOCAL_MODE=1`` (or no ``DATABASE_URL``) uses the local SQLite
          file (``ARGUS_COORD_DB``/``ARGUS_LOCAL_DB``/default assessments db);
        * otherwise the deployment ``DATABASE_URL`` PostgreSQL database.

        ``org_id`` is accepted for symmetry with the rest of Argus; tenant
        scoping is enforced per operation by the API layer.
        """
        del org_id  # accepted for symmetry with other Argus stores
        if sqlite_path or dsn:
            return cls(sqlite_path=sqlite_path, dsn=dsn, clock=clock, limits=limits)
        local = os.environ.get("ARGUS_LOCAL_MODE", "").lower() in ("1", "true")
        database_url = os.environ.get("DATABASE_URL", "")
        if local or not database_url:
            data_dir = (os.environ.get("ARGUS_DATA_DIR") or "").strip()
            base = data_dir or os.path.join(os.path.expanduser("~"), ".argus")
            path = (
                os.environ.get("ARGUS_COORD_DB")
                or os.environ.get("ARGUS_LOCAL_DB")
                or os.path.join(base, "assessments", "assessments.db")
            )
            return cls(sqlite_path=path, clock=clock, limits=limits)
        return cls(dsn=database_url, clock=clock, limits=limits)

    @property
    def dialect(self) -> str:
        return self._database.dialect

    @property
    def is_postgres(self) -> bool:
        return self._database.dialect == "postgres"

    @property
    def query_count(self) -> int:
        """Number of SQL statements executed on this store's connection."""
        return int(self._database.query_count)

    def reset_query_count(self) -> None:
        self._database.reset_query_count()

    def close(self) -> None:
        if not self._closed:
            self._database.close()
            self._closed = True

    def __enter__(self) -> CoordinationStore:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def now(self, now: float | None = None) -> float:
        if now is not None:
            return float(now)
        return now_epoch(self._clock)

    def _tx(self, write: bool = False):
        return self._database.transaction(write=write)

    def ensure_schema(self) -> None:
        if self.is_postgres:
            try:
                with self._tx(False) as tx:
                    row = tx.one(
                        "SELECT to_regclass('public.coord_tasks') AS present"
                    )
            except Exception as exc:  # pragma: no cover - requires server
                raise StorageUnavailable(
                    f"coordination postgres unreachable: {exc}"
                ) from exc
            if not row or row.get("present") is None:
                raise StorageUnavailable(
                    "coordination tables are not migrated: run "
                    "`python -m database.migrations.runner` (migration "
                    "065_shared_state_coordination.sql)"
                )
            return
        self._database.executescript(SCHEMA_SQL)
        self._ensure_sqlite_contract_columns()
        return

    def _ensure_sqlite_contract_columns(self) -> None:
        """Add contract columns to an existing local coordination database."""
        with self._tx(True) as tx:
            for table, columns in (
                ("coord_tasks", _TASK_CONTRACT_COLUMNS),
                ("coord_landed", _LANDED_CONTRACT_COLUMNS),
            ):
                rows = tx.all(f"PRAGMA table_info({table})")
                existing = {str(row.get("name") or "") for row in rows}
                for name, ddl in columns:
                    if existing and name not in existing:
                        tx.run(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")

    # ── canonical objective lookup (same database, existing ledger) ────────

    def list_objectives(self, engagement_id: str) -> list[dict[str, Any]]:
        """Read canonical objectives for contract resolution; never creates rows."""
        try:
            with self._tx(False) as tx:
                rows = tx.all(
                    "SELECT * FROM investigation_objectives WHERE engagement_id = ? "
                    "ORDER BY created_at, id",
                    (str(engagement_id),),
                )
        except Exception:
            return []
        objectives: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["metadata"] = loads(item.get("metadata"), {}) or {}
            item["required_outcomes"] = loads(item.get("required_outcomes"), []) or []
            item["original"] = bool(item.get("original"))
            objectives.append(item)
        return objectives

    def get_objective(
        self, objective_id: str, *, engagement_id: str | None = None
    ) -> dict[str, Any] | None:
        try:
            with self._tx(False) as tx:
                if engagement_id is None:
                    row = tx.one(
                        "SELECT * FROM investigation_objectives WHERE id = ?",
                        (str(objective_id),),
                    )
                else:
                    row = tx.one(
                        "SELECT * FROM investigation_objectives WHERE id = ? "
                        "AND engagement_id = ?",
                        (str(objective_id), str(engagement_id)),
                    )
        except Exception:
            return None
        if not row:
            return None
        item = dict(row)
        item["metadata"] = loads(item.get("metadata"), {}) or {}
        item["required_outcomes"] = loads(item.get("required_outcomes"), []) or []
        item["original"] = bool(item.get("original"))
        return item

    # ── event log + durable cursors ────────────────────────────────────────

    def emit_event(
        self,
        tx: Tx,
        *,
        org_id: str,
        engagement_id: str,
        event_type: str,
        now: float,
        agent_id: str = "",
        task_id: str = "",
        payload: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> int:
        """Insert one event inside an existing transaction and return its id."""
        params = (
            org_id,
            engagement_id,
            event_type,
            agent_id or "",
            task_id or "",
            dumps(payload or {}),
            now,
            idempotency_key or None,
        )
        if idempotency_key:
            row = tx.returning(
                "INSERT INTO coord_events "
                "(org_id, engagement_id, event_type, agent_id, task_id, payload, created_at, idempotency_key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING event_id",
                params,
            )
            if row is None:
                existing = tx.one(
                    "SELECT event_id FROM coord_events WHERE engagement_id = ? AND idempotency_key = ?",
                    (engagement_id, idempotency_key),
                )
                return int(existing["event_id"]) if existing else 0
            return int(row["event_id"])
        row = tx.returning(
            "INSERT INTO coord_events "
            "(org_id, engagement_id, event_type, agent_id, task_id, payload, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING event_id",
            params[:7],
        )
        return int(row["event_id"]) if row else 0

    def read_events(
        self,
        engagement_id: str,
        *,
        after_event_id: int = 0,
        limit: int | None = None,
        event_types: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Bounded cursor read over the durable event log."""
        bound = limit or self.limits.max_poll_batch
        bound = max(1, min(int(bound), self.limits.max_poll_batch))
        clauses = ["engagement_id = ?", "event_id > ?"]
        params: list[Any] = [engagement_id, int(after_event_id)]
        types = [str(t) for t in (event_types or []) if str(t)]
        if types:
            clauses.append("event_type IN (" + ",".join("?" for _ in types) + ")")
            params.extend(types)
        sql = (
            "SELECT * FROM coord_events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY event_id ASC LIMIT ?"
        )
        params.append(bound)
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        return [_decode("events", row) for row in rows]  # type: ignore[misc]

    def last_event_id(self, engagement_id: str) -> int:
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT COALESCE(MAX(event_id), 0) AS last_id FROM coord_events WHERE engagement_id = ?",
                (engagement_id,),
            )
        return int(row["last_id"]) if row else 0

    def latest_event_timestamp(
        self, engagement_id: str, *, event_types: Iterable[str] | None = None
    ) -> float | None:
        """Latest ``created_at`` among this engagement's matching events (one query)."""
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        types = [str(t) for t in (event_types or []) if str(t)]
        if types:
            clauses.append("event_type IN (" + ",".join("?" for _ in types) + ")")
            params.extend(types)
        sql = (
            "SELECT MAX(created_at) AS latest FROM coord_events WHERE "
            + " AND ".join(clauses)
        )
        with self._tx(False) as tx:
            row = tx.one(sql, tuple(params))
        if not row or row.get("latest") is None:
            return None
        return float(row["latest"])

    def get_cursor(self, engagement_id: str, consumer: str) -> int:
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT last_event_id FROM coord_cursors WHERE engagement_id = ? AND consumer = ?",
                (engagement_id, consumer),
            )
        return int(row["last_event_id"]) if row else 0

    def set_cursor(self, engagement_id: str, consumer: str, last_event_id: int, now: float | None = None) -> int:
        stamp = self.now(now)
        with self._tx(True) as tx:
            tx.run(
                "INSERT INTO coord_cursors (engagement_id, consumer, last_event_id, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT (engagement_id, consumer) DO UPDATE SET "
                "last_event_id = excluded.last_event_id, updated_at = excluded.updated_at",
                (engagement_id, consumer, int(last_event_id), stamp),
            )
        return int(last_event_id)

    def poll_events(
        self,
        engagement_id: str,
        *,
        consumer: str,
        limit: int | None = None,
        event_types: Iterable[str] | None = None,
        advance: bool = True,
    ) -> list[dict[str, Any]]:
        """Read events after the durable cursor and optionally advance it."""
        cursor = self.get_cursor(engagement_id, consumer)
        events = self.read_events(
            engagement_id, after_event_id=cursor, limit=limit, event_types=event_types
        )
        if advance and events:
            self.set_cursor(engagement_id, consumer, int(events[-1]["event_id"]))
        return events

    # ── announcements (announce domain) ────────────────────────────────────

    def create_announcement(
        self,
        *,
        org_id: str,
        engagement_id: str,
        author_id: str,
        author_role: str,
        announcement_type: str,
        title: str,
        content: str,
        priority: int = 0,
        recipient_roles: Iterable[str] | None = None,
        expires_at: float | None = None,
        requires_ack: bool = False,
        now: float | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        stamp = self.now(now)
        # A caller-supplied idempotency key doubles as the announcement id, so a
        # retried publication is a no-op returning the original row. Keys are
        # scoped by the caller (e.g. commander mission keys include the engagement).
        announcement_id = str(idempotency_key) if idempotency_key else str(uuid.uuid4())
        roles = [str(r).strip().lower() for r in (recipient_roles or []) if str(r).strip()]
        with self._tx(True) as tx:
            if idempotency_key:
                existing = tx.one(
                    "SELECT * FROM coord_announcements WHERE announcement_id = ?",
                    (announcement_id,),
                )
                if existing:
                    if (
                        str(existing.get("engagement_id")) != str(engagement_id)
                        or str(existing.get("org_id")) != str(org_id)
                    ):
                        raise CoordinationValidationError(
                            "announcement idempotency key is already used by another scope"
                        )
                    return _decode("announcements", existing), False  # type: ignore[return-value]
            row = tx.returning(
                "INSERT INTO coord_announcements "
                "(announcement_id, org_id, engagement_id, author_id, author_role, announcement_type, "
                " title, content, priority, recipient_roles, created_at, expires_at, requires_ack) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (announcement_id) DO NOTHING RETURNING *",
                (
                    announcement_id,
                    org_id,
                    engagement_id,
                    author_id,
                    author_role,
                    str(announcement_type),
                    title,
                    content,
                    int(priority),
                    dumps(roles),
                    stamp,
                    expires_at,
                    1 if requires_ack else 0,
                ),
            )
            if row is None:
                existing = tx.one(
                    "SELECT * FROM coord_announcements WHERE announcement_id = ?",
                    (announcement_id,),
                )
                if existing:
                    if (
                        str(existing.get("engagement_id")) != str(engagement_id)
                        or str(existing.get("org_id")) != str(org_id)
                    ):
                        raise CoordinationValidationError(
                            "announcement idempotency key is already used by another scope"
                        )
                    return _decode("announcements", existing), False  # type: ignore[return-value]
                raise CoordinationValidationError("announcement could not be created")
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_ANNOUNCEMENT_PUBLISHED,
                now=stamp,
                agent_id=author_id,
                payload={
                    "announcement_id": announcement_id,
                    "announcement_type": str(announcement_type),
                    "priority": int(priority),
                },
            )
        return _decode("announcements", row), True  # type: ignore[return-value]

    def list_announcements(
        self,
        engagement_id: str,
        *,
        active_only: bool = True,
        roles: Iterable[str] | None = None,
        include_superseded: bool = False,
        now: float | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        stamp = self.now(now)
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if active_only:
            clauses.append("(superseded_by IS NULL)")
            clauses.append("(expires_at IS NULL OR expires_at > ?)")
            params.append(stamp)
        elif not include_superseded:
            clauses.append("(superseded_by IS NULL)")
        sql = "SELECT * FROM coord_announcements WHERE " + " AND ".join(clauses)
        sql += " ORDER BY priority DESC, created_at DESC LIMIT ?"
        params.append(_bound_limit(limit, 100))
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        wanted = {str(r).strip().lower() for r in (roles or []) if str(r).strip()}
        out: list[dict[str, Any]] = []
        for row in rows:
            decoded = _decode("announcements", row)
            assert decoded is not None
            recipients = decoded.get("recipient_roles") or []
            if (
                wanted
                and recipients
                and not wanted.intersection(str(r).lower() for r in recipients)
            ):
                continue
            out.append(decoded)
        return out

    def supersede_announcement(
        self,
        announcement_id: str,
        *,
        superseded_by: str,
        org_id: str,
        engagement_id: str,
        actor_id: str,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        stamp = self.now(now)
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_announcements SET superseded_by = ? "
                "WHERE announcement_id = ? AND engagement_id = ? AND org_id = ?",
                (superseded_by, announcement_id, engagement_id, org_id),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_ANNOUNCEMENT_SUPERSEDED,
                now=stamp,
                agent_id=actor_id,
                payload={"announcement_id": announcement_id, "superseded_by": superseded_by},
            )
            row = tx.one("SELECT * FROM coord_announcements WHERE announcement_id = ?", (announcement_id,))
        return _decode("announcements", row)

    def acknowledge_announcement(
        self,
        announcement_id: str,
        *,
        agent_id: str,
        org_id: str,
        engagement_id: str,
        now: float | None = None,
    ) -> bool:
        stamp = self.now(now)
        with self._tx(True) as tx:
            row = tx.one(
                "SELECT announcement_id FROM coord_announcements WHERE announcement_id = ? "
                "AND engagement_id = ? AND org_id = ?",
                (announcement_id, engagement_id, org_id),
            )
            if not row:
                return False
            before = tx.run(
                "INSERT INTO coord_announcement_acks (announcement_id, agent_id, acknowledged_at) "
                "VALUES (?, ?, ?) ON CONFLICT (announcement_id, agent_id) DO NOTHING",
                (announcement_id, agent_id, stamp),
            )
            if before:
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_ANNOUNCEMENT_ACKNOWLEDGED,
                    now=stamp,
                    agent_id=agent_id,
                    payload={"announcement_id": announcement_id},
                )
            return bool(before)

    def acknowledged_announcements(self, engagement_id: str, agent_id: str) -> set[str]:
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT a.announcement_id FROM coord_announcement_acks a "
                "JOIN coord_announcements n ON n.announcement_id = a.announcement_id "
                "WHERE n.engagement_id = ? AND a.agent_id = ?",
                (engagement_id, agent_id),
            )
        return {str(row["announcement_id"]) for row in rows}

    # ── assignments (assign domain) ────────────────────────────────────────

    def create_assignment(
        self,
        *,
        org_id: str,
        engagement_id: str,
        agent_id: str,
        role: str,
        responsibility: str,
        assigned_by: str,
        objective_id: str | None = None,
        priority: int = 0,
        expires_at: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        assignment_id = str(uuid.uuid4())
        with self._tx(True) as tx:
            tx.run(
                "INSERT INTO coord_assignments "
                "(assignment_id, org_id, engagement_id, agent_id, role, objective_id, responsibility, "
                " priority, status, created_at, assigned_by, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    assignment_id,
                    org_id,
                    engagement_id,
                    agent_id,
                    role,
                    objective_id,
                    responsibility,
                    int(priority),
                    AssignmentStatus.ASSIGNED.value,
                    stamp,
                    assigned_by,
                    expires_at,
                ),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_ASSIGNMENT_CREATED,
                now=stamp,
                agent_id=assigned_by,
                payload={
                    "assignment_id": assignment_id,
                    "agent_id": agent_id,
                    "role": role,
                    "objective_id": objective_id,
                    "priority": int(priority),
                },
            )
            row = tx.one("SELECT * FROM coord_assignments WHERE assignment_id = ?", (assignment_id,))
        return dict(row) if row else {}

    def list_assignments(
        self,
        engagement_id: str,
        *,
        agent_id: str | None = None,
        active_only: bool = True,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        stamp = self.now(now)
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if active_only:
            clauses.append("status = ?")
            clauses.append("(expires_at IS NULL OR expires_at > ?)")
            params.extend([AssignmentStatus.ASSIGNED.value, stamp])
        sql = (
            "SELECT * FROM coord_assignments WHERE "
            + " AND ".join(clauses)
            + " ORDER BY priority DESC, created_at ASC"
        )
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        return [dict(row) for row in rows]

    def get_assignment(self, assignment_id: str, engagement_id: str) -> dict[str, Any] | None:
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT * FROM coord_assignments WHERE assignment_id = ? AND engagement_id = ?",
                (assignment_id, engagement_id),
            )
        return dict(row) if row else None

    def release_assignment(
        self,
        assignment_id: str,
        *,
        org_id: str,
        engagement_id: str,
        actor_id: str,
        reason: str = "",
        status: str = AssignmentStatus.RELEASED.value,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        stamp = self.now(now)
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_assignments SET status = ?, released_at = ?, release_reason = ? "
                "WHERE assignment_id = ? AND engagement_id = ? AND org_id = ? AND status = ?",
                (status, stamp, reason, assignment_id, engagement_id, org_id, AssignmentStatus.ASSIGNED.value),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_ASSIGNMENT_RELEASED,
                now=stamp,
                agent_id=actor_id,
                payload={"assignment_id": assignment_id, "reason": reason, "status": status},
            )
            row = tx.one(
                "SELECT * FROM coord_assignments WHERE assignment_id = ? AND engagement_id = ?",
                (assignment_id, engagement_id),
            )
        return dict(row) if row else None

    def expire_assignments(self, engagement_id: str, *, now: float | None = None) -> int:
        stamp = self.now(now)
        with self._tx(True) as tx:
            count = tx.run(
                "UPDATE coord_assignments SET status = ?, released_at = ?, release_reason = 'expired' "
                "WHERE engagement_id = ? AND status = ? AND expires_at IS NOT NULL AND expires_at <= ?",
                (
                    AssignmentStatus.EXPIRED.value,
                    stamp,
                    engagement_id,
                    AssignmentStatus.ASSIGNED.value,
                    stamp,
                ),
            )
        return count

    # ── notes (notes domain) ───────────────────────────────────────────────

    def create_note(
        self,
        *,
        org_id: str,
        engagement_id: str,
        author_agent_id: str,
        author_role: str,
        note_type: str,
        title: str,
        content: str,
        knowledge_type: str = KnowledgeType.OTHER.value,
        source_task_id: str | None = None,
        evidence_refs: Iterable[str] | None = None,
        confidence: float = 0.5,
        relevance: float = 0.5,
        provenance: dict[str, Any] | None = None,
        dedupe_key: str | None = None,
        target: str | None = None,
        graph_ref: str | None = None,
        redacted: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        note_id = str(uuid.uuid4())
        refs = [str(r) for r in (evidence_refs or []) if str(r)]
        if dedupe_key is None:
            raw = f"{engagement_id}|{note_type}|{knowledge_type}|{_norm_text(title)}|{_norm_text(target or '')}"
            dedupe_key = "note:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
        prov = dict(provenance or {})
        prov.setdefault("source_agent", author_agent_id)
        prov.setdefault("source_task", source_task_id or "")
        prov.setdefault("engagement_id", engagement_id)
        prov.setdefault("recorded_at", stamp)
        prov.setdefault("evidence_refs", list(refs))
        with self._tx(True) as tx:
            duplicate_of = None
            existing = tx.one(
                "SELECT note_id FROM coord_notes WHERE engagement_id = ? AND dedupe_key = ? "
                "AND (superseded_by IS NULL) ORDER BY created_at ASC LIMIT 1",
                (engagement_id, dedupe_key),
            )
            if existing:
                duplicate_of = str(existing["note_id"])
            tx.run(
                "INSERT INTO coord_notes "
                "(note_id, org_id, engagement_id, author_agent_id, author_role, source_task_id, "
                " note_type, knowledge_type, title, content, evidence_refs, confidence, relevance, "
                " provenance, validation_state, duplicate_of, redacted, target, dedupe_key, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    note_id,
                    org_id,
                    engagement_id,
                    author_agent_id,
                    author_role,
                    source_task_id,
                    str(note_type),
                    str(knowledge_type),
                    title,
                    content,
                    dumps(refs),
                    _clamp(confidence),
                    _clamp(relevance),
                    dumps(prov),
                    "unverified",
                    duplicate_of,
                    1 if redacted else 0,
                    target,
                    dedupe_key,
                    stamp,
                ),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_NOTE_PUBLISHED,
                now=stamp,
                agent_id=author_agent_id,
                task_id=source_task_id or "",
                payload={
                    "note_id": note_id,
                    "note_type": str(note_type),
                    "knowledge_type": str(knowledge_type),
                    "duplicate_of": duplicate_of,
                    "evidence_ref_count": len(refs),
                    "target": target,
                },
            )
            row = tx.one("SELECT * FROM coord_notes WHERE note_id = ?", (note_id,))
        return _decode("notes", row)  # type: ignore[return-value]

    def get_note(self, note_id: str, *, engagement_id: str | None = None) -> dict[str, Any] | None:
        with self._tx(False) as tx:
            if engagement_id is None:
                row = tx.one("SELECT * FROM coord_notes WHERE note_id = ?", (note_id,))
            else:
                row = tx.one(
                    "SELECT * FROM coord_notes WHERE note_id = ? AND engagement_id = ?",
                    (note_id, engagement_id),
                )
        return _decode("notes", row)

    def list_notes(
        self,
        engagement_id: str,
        *,
        note_types: Iterable[str] | None = None,
        knowledge_types: Iterable[str] | None = None,
        author_agent_id: str | None = None,
        source_task_id: str | None = None,
        include_superseded: bool = False,
        include_stale: bool = True,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        types = [str(t) for t in (note_types or []) if str(t)]
        if types:
            clauses.append("note_type IN (" + ",".join("?" for _ in types) + ")")
            params.extend(types)
        ktypes = [str(t) for t in (knowledge_types or []) if str(t)]
        if ktypes:
            clauses.append("knowledge_type IN (" + ",".join("?" for _ in ktypes) + ")")
            params.extend(ktypes)
        if author_agent_id:
            clauses.append("author_agent_id = ?")
            params.append(author_agent_id)
        if source_task_id:
            clauses.append("source_task_id = ?")
            params.append(source_task_id)
        if not include_superseded:
            clauses.append("superseded_by IS NULL")
        if not include_stale:
            clauses.append("stale = 0")
        sql = (
            "SELECT * FROM coord_notes WHERE "
            + " AND ".join(clauses)
            + " ORDER BY relevance DESC, confidence DESC, created_at DESC LIMIT ?"
        )
        params.append(_bound_limit(limit, self.limits.max_context_notes, self.limits.max_context_notes))
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        return [_decode("notes", row) for row in rows]  # type: ignore[misc]

    def search_notes(
        self,
        engagement_id: str,
        query: str,
        *,
        note_types: Iterable[str] | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Bounded substring search over active notes (no full-table scan)."""
        needle = str(query or "").strip().lower()
        clauses = ["engagement_id = ?", "superseded_by IS NULL"]
        params: list[Any] = [engagement_id]
        if needle:
            # SQLite has instr(), PostgreSQL has strpos(); both count characters.
            position_fn = "strpos" if self.is_postgres else "instr"
            clauses.append(
                f"({position_fn}(lower(title), ?) > 0 OR {position_fn}(lower(content), ?) > 0 "
                f"OR {position_fn}(lower(COALESCE(target, '')), ?) > 0)"
            )
            params.extend([needle, needle, needle])
        types = [str(t) for t in (note_types or []) if str(t)]
        if types:
            clauses.append("note_type IN (" + ",".join("?" for _ in types) + ")")
            params.extend(types)
        sql = (
            "SELECT * FROM coord_notes WHERE "
            + " AND ".join(clauses)
            + " ORDER BY relevance DESC, confidence DESC, created_at DESC LIMIT ?"
        )
        params.append(_bound_limit(limit, 20, self.limits.max_context_notes))
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        return [_decode("notes", row) for row in rows]  # type: ignore[misc]

    def supersede_note(
        self,
        note_id: str,
        *,
        superseded_by: str,
        org_id: str,
        engagement_id: str,
        actor_id: str,
        mark_stale: bool = False,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        stamp = self.now(now)
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_notes SET superseded_by = ?, validation_state = ?, stale = CASE WHEN ? THEN 1 ELSE stale END "
                "WHERE note_id = ? AND engagement_id = ? AND org_id = ?",
                (
                    superseded_by,
                    "superseded",
                    bool(mark_stale),
                    note_id,
                    engagement_id,
                    org_id,
                ),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_NOTE_SUPERSEDED,
                now=stamp,
                agent_id=actor_id,
                payload={"note_id": note_id, "superseded_by": superseded_by},
            )
            row = tx.one(
                "SELECT * FROM coord_notes WHERE note_id = ? AND engagement_id = ?",
                (note_id, engagement_id),
            )
        return _decode("notes", row)

    def mark_note_stale(
        self,
        note_id: str,
        *,
        engagement_id: str,
        org_id: str,
        actor_id: str,
        stale: bool = True,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        stamp = self.now(now)
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_notes SET stale = ?, validation_state = CASE WHEN ? THEN 'stale' ELSE validation_state END "
                "WHERE note_id = ? AND engagement_id = ? AND org_id = ?",
                (1 if stale else 0, bool(stale), note_id, engagement_id, org_id),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_NOTE_STALE,
                now=stamp,
                agent_id=actor_id,
                payload={"note_id": note_id, "stale": bool(stale)},
            )
            row = tx.one(
                "SELECT * FROM coord_notes WHERE note_id = ? AND engagement_id = ?",
                (note_id, engagement_id),
            )
        return _decode("notes", row)

    def count_notes(self, engagement_id: str, *, note_types: Iterable[str] | None = None) -> int:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        types = [str(t) for t in (note_types or []) if str(t)]
        if types:
            clauses.append("note_type IN (" + ",".join("?" for _ in types) + ")")
            params.extend(types)
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT COUNT(*) AS n FROM coord_notes WHERE " + " AND ".join(clauses),
                tuple(params),
            )
        return int(row["n"]) if row else 0


    # ── subtasks (subtasks domain): creation, DAG, claiming ────────────────

    def _create_task_tx(
        self,
        tx: Tx,
        *,
        org_id: str,
        engagement_id: str,
        title: str,
        description: str,
        task_type: str,
        objective_id: str | None,
        parent_task_id: str | None,
        required_capabilities: Sequence[str],
        priority: int,
        created_by_agent_id: str,
        completion_conditions: Sequence[dict[str, Any]],
        required_deliverables: Sequence[str],
        required_evidence: int,
        max_retries: int,
        retry_policy: dict[str, Any],
        targets: Sequence[str],
        dedupe_key: str | None,
        collaborative: bool,
        origin_note_id: str | None,
        origin_event: str | None,
        dependencies: Sequence[str],
        now: float,
        enforce_limits: bool,
        question: str | None = None,
        contract_version: str = "legacy.v0",
        result_schema: str = "legacy.v0",
        work_kind: str = "generic",
        required_outcomes: Sequence[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        if str(objective_id or "").strip().lower() == "root":
            raise CoordinationValidationError(
                "synthetic objective_id 'root' is not allowed; use a canonical objective"
            )
        conditions = list(completion_conditions or [])
        outcomes = list(required_outcomes or [])
        if str(contract_version) != "legacy.v0":
            if not conditions:
                conditions = [
                    {"type": "contract_result_valid"},
                    {"type": "field_required", "field": "deliverable_summary"},
                ]
            if objective_id:
                objective_row = tx.one(
                    "SELECT id FROM investigation_objectives "
                    "WHERE id = ? AND engagement_id = ?",
                    (str(objective_id), engagement_id),
                )
                if objective_row is None:
                    raise CoordinationValidationError(
                        f"objective {objective_id!r} does not exist in this engagement"
                    )
            from supervision import contract as work_contract

            try:
                work_contract.validate_new_work_item(
                    {
                        "engagement_id": engagement_id,
                        "objective_id": objective_id,
                        "task_type": task_type,
                        "role": task_type,
                        "required_capabilities": list(required_capabilities),
                        "targets": list(targets),
                        "status": "READY",
                        "contract_version": contract_version,
                        "result_schema": result_schema,
                        "completion_conditions": conditions,
                        "question": question or title,
                    }
                )
            except work_contract.ContractViolation as exc:
                raise CoordinationValidationError(
                    "work item violates the contract: " + "; ".join(exc.errors)
                ) from exc
        if dedupe_key is None:
            dedupe_key = _default_task_dedupe(
                engagement_id, parent_task_id, objective_id, task_type, title, targets
            )
        elif dedupe_key == "":
            dedupe_key = None

        if dedupe_key:
            existing = tx.one(
                "SELECT * FROM coord_tasks WHERE engagement_id = ? AND dedupe_key = ?",
                (engagement_id, dedupe_key),
            )
            if existing:
                return _decode("tasks", existing), False  # type: ignore[return-value]

        parent = None
        depth = 0
        if parent_task_id:
            parent = tx.one(
                "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
                (parent_task_id, engagement_id),
            )
            if not parent:
                raise TaskNotFoundError(
                    f"parent task {parent_task_id!r} does not exist in this engagement"
                )
            depth = int(parent.get("depth") or 0) + 1

        if enforce_limits:
            if depth > self.limits.max_task_depth:
                raise ResourceLimitError(
                    f"task depth {depth} exceeds max_task_depth={self.limits.max_task_depth}",
                    limit="max_task_depth",
                )
            if parent_task_id:
                row = tx.one(
                    "SELECT COUNT(*) AS n FROM coord_tasks WHERE engagement_id = ? AND parent_task_id = ?",
                    (engagement_id, parent_task_id),
                )
                if row and int(row["n"]) >= self.limits.max_children_per_task:
                    raise ResourceLimitError(
                        f"parent task has reached max_children_per_task={self.limits.max_children_per_task}",
                        limit="max_children_per_task",
                    )
            row = tx.one(
                "SELECT COUNT(*) AS n FROM coord_tasks WHERE engagement_id = ?",
                (engagement_id,),
            )
            if row and int(row["n"]) >= self.limits.max_tasks_per_engagement:
                raise ResourceLimitError(
                    f"engagement has reached max_tasks_per_engagement={self.limits.max_tasks_per_engagement}",
                    limit="max_tasks_per_engagement",
                )
            row = tx.one(
                "SELECT COUNT(*) AS n FROM coord_tasks WHERE engagement_id = ? AND created_at > ?",
                (engagement_id, now - self.limits.task_creation_window_seconds),
            )
            if row and int(row["n"]) >= self.limits.max_task_creation_per_window:
                raise ResourceLimitError(
                    "task creation rate limit reached for this engagement",
                    limit="max_task_creation_per_window",
                )
            row = tx.one(
                "SELECT COUNT(*) AS n FROM coord_tasks WHERE engagement_id = ? "
                "AND status IN ('READY','PENDING','BLOCKED','RETRYING')",
                (engagement_id,),
            )
            if row and int(row["n"]) >= self.limits.max_queue_size:
                raise ResourceLimitError(
                    f"task queue is saturated at max_queue_size={self.limits.max_queue_size}",
                    limit="max_queue_size",
                )

        dep_ids = [str(d) for d in dict.fromkeys(str(x) for x in dependencies if str(x))]
        if len(dep_ids) > self.limits.max_dependency_edges:
            raise ResourceLimitError(
                "too many dependency edges on one task", limit="max_dependency_edges"
            )
        dep_statuses: list[str] = []
        for dep_id in dep_ids:
            dep = tx.one(
                "SELECT task_id, status FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
                (dep_id, engagement_id),
            )
            if not dep:
                raise CoordinationValidationError(
                    f"dependency {dep_id!r} does not exist in this engagement"
                )
            dep_statuses.append(str(dep["status"]))

        status = TaskStatus.READY.value
        failure_reason = None
        blocked_reason = None
        if dep_ids:
            failed = [
                d
                for d, s in zip(dep_ids, dep_statuses, strict=True)
                if s in (TaskStatus.FAILED.value, TaskStatus.CANCELLED.value)
            ]
            if failed:
                status = TaskStatus.FAILED.value
                failure_reason = "dependency_failed:" + ",".join(failed)
            elif all(s == TaskStatus.ACCEPTED.value for s in dep_statuses):
                status = TaskStatus.READY.value
            else:
                status = TaskStatus.BLOCKED.value
                blocked_reason = "waiting_dependencies"

        task_id = str(uuid.uuid4())
        retries = max(0, int(max_retries))
        params = (
            task_id,
            org_id,
            engagement_id,
            parent_task_id,
            objective_id,
            title,
            description,
            task_type,
            dumps(list(required_capabilities)),
            int(priority),
            status,
            1 if collaborative else 0,
            created_by_agent_id,
            now,
            None,
            None,
            None,
            None,
            None,
            0,
            retries,
            dumps(dict(retry_policy or {})),
            dumps(conditions),
            dumps(list(required_deliverables or [])),
            max(0, int(required_evidence)),
            contract_version,
            result_schema,
            work_kind,
            dumps(outcomes),
            failure_reason,
            blocked_reason,
            dedupe_key,
            depth,
            origin_note_id,
            origin_event,
            dumps(list(targets or [])),
            "{}",
            now,
            question or title,
        )
        row = tx.returning(
            "INSERT INTO coord_tasks "
            "(task_id, org_id, engagement_id, parent_task_id, objective_id, title, description, "
            " task_type, required_capabilities, priority, status, collaborative, created_by_agent_id, "
            " created_at, started_at, completed_at, lease_expires_at, lease_heartbeat_at, claim_token, "
            " fencing_version, max_retries, retry_policy, completion_conditions, required_deliverables, "
            " required_evidence, contract_version, result_schema, work_kind, required_outcomes, "
            " failure_reason, blocked_reason, dedupe_key, depth, origin_note_id, "
            " origin_event, targets, progress, last_progress_at, question) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT DO NOTHING RETURNING *",
            params,
        )
        if row is None:
            if not dedupe_key:
                raise CoordinationValidationError("task creation conflicted without a dedupe key")
            existing = tx.one(
                "SELECT * FROM coord_tasks WHERE engagement_id = ? AND dedupe_key = ?",
                (engagement_id, dedupe_key),
            )
            if existing:
                return _decode("tasks", existing), False  # type: ignore[return-value]
            raise CoordinationValidationError("task creation conflicted but no existing row was found")

        for dep_id in dep_ids:
            tx.run(
                "INSERT INTO coord_task_dependencies (engagement_id, task_id, depends_on_task_id, dependency_kind) "
                "VALUES (?, ?, ?, 'REQUIRED') ON CONFLICT (task_id, depends_on_task_id) DO NOTHING",
                (engagement_id, task_id, dep_id),
            )
        self.emit_event(
            tx,
            org_id=org_id,
            engagement_id=engagement_id,
            event_type=EV_TASK_CREATED,
            now=now,
            agent_id=created_by_agent_id,
            task_id=task_id,
            payload={
                "task_id": task_id,
                "parent_task_id": parent_task_id,
                "objective_id": objective_id,
                "task_type": task_type,
                "priority": int(priority),
                "status": status,
                "dependencies": dep_ids,
                "required_capabilities": list(required_capabilities),
                "origin_note_id": origin_note_id,
                "origin_event": origin_event,
                "dedupe_key": dedupe_key,
            },
        )
        if status == TaskStatus.FAILED.value:
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_FAILED,
                now=now,
                agent_id=created_by_agent_id,
                task_id=task_id,
                payload={"failure_reason": failure_reason},
            )
        return _decode("tasks", row), True  # type: ignore[return-value]

    def create_task(
        self,
        *,
        org_id: str,
        engagement_id: str,
        title: str,
        description: str = "",
        task_type: str = "investigation",
        objective_id: str | None = None,
        parent_task_id: str | None = None,
        required_capabilities: Iterable[str] | None = None,
        priority: int = 0,
        created_by_agent_id: str,
        completion_conditions: Iterable[Any] | None = None,
        required_deliverables: Iterable[str] | None = None,
        required_evidence: int = 0,
        max_retries: int | None = None,
        retry_policy: dict[str, Any] | None = None,
        targets: Iterable[str] | None = None,
        dedupe_key: str | None = None,
        collaborative: bool = False,
        origin_note_id: str | None = None,
        origin_event: str | None = None,
        dependencies: Iterable[str] | None = None,
        question: str | None = None,
        enforce_limits: bool = True,
        contract_version: str = "legacy.v0",
        result_schema: str = "legacy.v0",
        work_kind: str = "generic",
        required_outcomes: Iterable[dict[str, Any]] | None = None,
        now: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        stamp = self.now(now)
        caps = normalise_capabilities(required_capabilities)
        retries = self.limits.max_retries if max_retries is None else int(max_retries)
        retries = max(0, min(retries, self.limits.max_retries))
        with self._tx(True) as tx:
            return self._create_task_tx(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                title=title,
                description=description,
                task_type=task_type,
                objective_id=objective_id,
                parent_task_id=parent_task_id,
                required_capabilities=caps,
                priority=int(priority),
                created_by_agent_id=created_by_agent_id,
                completion_conditions=list(completion_conditions or []),
                required_deliverables=[str(k) for k in (required_deliverables or []) if str(k)],
                required_evidence=max(0, int(required_evidence)),
                max_retries=retries,
                retry_policy=dict(retry_policy or {}),
                targets=[str(t) for t in (targets or []) if str(t)],
                dedupe_key=dedupe_key,
                collaborative=collaborative,
                origin_note_id=origin_note_id,
                origin_event=origin_event,
                dependencies=list(dependencies or []),
                now=stamp,
                enforce_limits=enforce_limits,
                question=question,
                contract_version=contract_version,
                result_schema=result_schema,
                work_kind=work_kind,
                required_outcomes=list(required_outcomes or []),
            )

    def get_task(self, task_id: str, *, engagement_id: str | None = None) -> dict[str, Any] | None:
        with self._tx(False) as tx:
            if engagement_id is None:
                row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
            else:
                row = tx.one(
                    "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
                    (task_id, engagement_id),
                )
        return _decode("tasks", row)

    def list_tasks(
        self,
        engagement_id: str,
        *,
        statuses: Iterable[str] | None = None,
        owner_agent_id: str | None = None,
        parent_task_id: str | None = None,
        objective_id: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        wanted = [str(s) for s in (statuses or []) if str(s)]
        if wanted:
            clauses.append("status IN (" + ",".join("?" for _ in wanted) + ")")
            params.extend(wanted)
        if owner_agent_id is not None:
            clauses.append("owner_agent_id = ?")
            params.append(owner_agent_id)
        if parent_task_id is not None:
            clauses.append("parent_task_id = ?")
            params.append(parent_task_id)
        if objective_id is not None:
            clauses.append("objective_id = ?")
            params.append(objective_id)
        sql = (
            "SELECT * FROM coord_tasks WHERE "
            + " AND ".join(clauses)
            + " ORDER BY priority DESC, created_at ASC LIMIT ?"
        )
        params.append(_bound_limit(limit, 500, max(500, self.limits.max_tasks_per_engagement)))
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        return [_decode("tasks", row) for row in rows]  # type: ignore[misc]

    def count_tasks(
        self, engagement_id: str, *, statuses: Iterable[str] | None = None
    ) -> int:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        wanted = [str(s) for s in (statuses or []) if str(s)]
        if wanted:
            clauses.append("status IN (" + ",".join("?" for _ in wanted) + ")")
            params.extend(wanted)
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT COUNT(*) AS n FROM coord_tasks WHERE " + " AND ".join(clauses),
                tuple(params),
            )
        return int(row["n"]) if row else 0

    def task_dependencies(self, task_id: str) -> list[dict[str, Any]]:
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT d.depends_on_task_id, d.dependency_kind, t.status, t.title "
                "FROM coord_task_dependencies d LEFT JOIN coord_tasks t ON t.task_id = d.depends_on_task_id "
                "WHERE d.task_id = ? ORDER BY d.depends_on_task_id",
                (task_id,),
            )
        return [dict(r) for r in rows]

    def task_dependents(self, engagement_id: str, task_id: str) -> list[dict[str, Any]]:
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT d.task_id AS dependent_task_id, t.status, t.title "
                "FROM coord_task_dependencies d JOIN coord_tasks t ON t.task_id = d.task_id "
                "WHERE d.engagement_id = ? AND d.depends_on_task_id = ?",
                (engagement_id, task_id),
            )
        return [dict(r) for r in rows]

    def add_dependency(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        depends_on_task_id: str,
        actor_id: str,
        dependency_kind: str = "REQUIRED",
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        if task_id == depends_on_task_id:
            raise DependencyCycleError("a task cannot depend on itself")
        with self._tx(True) as tx:
            if self.is_postgres:
                # Lock both endpoints in deterministic order so two concurrent
                # edge additions cannot each miss the other and form a cycle.
                tx.all(
                    "SELECT task_id FROM coord_tasks WHERE engagement_id = ? "
                    "AND task_id IN (?, ?) ORDER BY task_id FOR UPDATE",
                    (engagement_id, task_id, depends_on_task_id),
                )
            task_sql = "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?"
            if self.is_postgres:
                task_sql += " FOR UPDATE"
            task = tx.one(task_sql, (task_id, engagement_id))
            dep = tx.one(
                "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
                (depends_on_task_id, engagement_id),
            )
            if not task or not dep:
                raise TaskNotFoundError("both tasks must exist in this engagement")
            if dependency_kind not in ("REQUIRED", "OPTIONAL"):
                raise CoordinationValidationError(
                    "dependency_kind must be REQUIRED or OPTIONAL"
                )
            # cycle check: walk forward from depends_on; if we reach task_id it is a cycle
            edges = tx.all(
                "SELECT task_id, depends_on_task_id FROM coord_task_dependencies WHERE engagement_id = ?",
                (engagement_id,),
            )
            graph: dict[str, list[str]] = {}
            for edge in edges:
                graph.setdefault(str(edge["task_id"]), []).append(str(edge["depends_on_task_id"]))
            graph.setdefault(task_id, []).append(depends_on_task_id)
            seen: set[str] = set()
            stack = [depends_on_task_id]
            while stack:
                node = stack.pop()
                if node == task_id:
                    raise DependencyCycleError(
                        f"dependency {task_id} -> {depends_on_task_id} would create a cycle"
                    )
                if node in seen:
                    continue
                seen.add(node)
                stack.extend(graph.get(node, []))
            if str(task.get("status")) in (
                TaskStatus.ACCEPTED.value,
                TaskStatus.FAILED.value,
                TaskStatus.CANCELLED.value,
            ):
                raise CoordinationValidationError(
                    "dependencies cannot be added to a terminal task"
                )
            existing_edge = tx.one(
                "SELECT 1 AS present FROM coord_task_dependencies "
                "WHERE engagement_id = ? AND task_id = ? AND depends_on_task_id = ?",
                (engagement_id, task_id, depends_on_task_id),
            )
            if not existing_edge:
                edge_row = tx.one(
                    "SELECT COUNT(*) AS n FROM coord_task_dependencies "
                    "WHERE engagement_id = ? AND task_id = ?",
                    (engagement_id, task_id),
                )
                if edge_row and int(edge_row["n"]) >= self.limits.max_dependency_edges:
                    raise ResourceLimitError(
                        "too many dependency edges on one task",
                        limit="max_dependency_edges",
                    )
            tx.run(
                "INSERT INTO coord_task_dependencies (engagement_id, task_id, depends_on_task_id, dependency_kind) "
                "VALUES (?, ?, ?, ?) ON CONFLICT (task_id, depends_on_task_id) DO NOTHING",
                (engagement_id, task_id, depends_on_task_id, dependency_kind),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_DEPENDENCY_ADDED,
                now=stamp,
                agent_id=actor_id,
                task_id=task_id,
                payload={"depends_on_task_id": depends_on_task_id, "kind": dependency_kind},
            )
            self._recompute_task_status_tx(
                tx, org_id=org_id, engagement_id=engagement_id, task_id=task_id, now=stamp
            )
            row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("tasks", row)  # type: ignore[return-value]

    def _recompute_task_status_tx(
        self, tx: Tx, *, org_id: str, engagement_id: str, task_id: str, now: float
    ) -> None:
        """Recompute a dependent task's status from its prerequisite states.

        Applies to ownerless PENDING/BLOCKED/READY tasks, so adding a dependency
        after creation (via ``add_dependency``) is enforced too. Emits
        ``task.unblocked`` only when the status actually changes to READY.
        """
        task = tx.one(
            "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
            (task_id, engagement_id),
        )
        if not task:
            return
        status = str(task["status"])
        if status not in (
            TaskStatus.PENDING.value,
            TaskStatus.BLOCKED.value,
            TaskStatus.READY.value,
        ):
            return
        if task.get("owner_agent_id"):
            return
        deps = tx.all(
            "SELECT d.depends_on_task_id, d.dependency_kind, t.status "
            "FROM coord_task_dependencies d LEFT JOIN coord_tasks t ON t.task_id = d.depends_on_task_id "
            "WHERE d.task_id = ?",
            (task_id,),
        )
        required = [d for d in deps if str(d.get("dependency_kind") or "REQUIRED") != "OPTIONAL"]
        if not required:
            if status != TaskStatus.READY.value:
                changed = tx.run(
                    "UPDATE coord_tasks SET status = ?, blocked_reason = NULL "
                    "WHERE task_id = ? AND owner_agent_id IS NULL "
                    "AND status IN ('PENDING','BLOCKED','READY')",
                    (TaskStatus.READY.value, task_id),
                )
                if changed:
                    self.emit_event(
                        tx, org_id=org_id, engagement_id=engagement_id, event_type=EV_TASK_UNBLOCKED,
                        now=now, task_id=task_id, payload={"reason": "no_dependencies"},
                    )
            return
        failed = [
            str(d["depends_on_task_id"])
            for d in required
            if str(d.get("status") or "") in (TaskStatus.FAILED.value, TaskStatus.CANCELLED.value)
        ]
        if failed:
            failed_rows = tx.run(
                "UPDATE coord_tasks SET status = ?, failure_reason = ?, completed_at = ?, "
                "claim_token = NULL, lease_expires_at = NULL, lease_heartbeat_at = NULL, "
                "fencing_version = fencing_version + 1, owner_agent_id = NULL, owner_role = NULL "
                "WHERE task_id = ? AND owner_agent_id IS NULL "
                "AND status IN ('PENDING','BLOCKED','READY')",
                (
                    TaskStatus.FAILED.value,
                    "dependency_failed:" + ",".join(failed),
                    now,
                    task_id,
                ),
            )
            if not failed_rows:
                return
            self._release_participants_tx(tx, task_id)
            self.emit_event(
                tx, org_id=org_id, engagement_id=engagement_id, event_type=EV_TASK_FAILED,
                now=now, task_id=task_id,
                payload={"failure_reason": "dependency_failed:" + ",".join(failed)},
            )
            self._propagate_dependents_tx(
                tx, org_id=org_id, engagement_id=engagement_id, changed_task_id=task_id, now=now
            )
            return
        if all(str(d.get("status") or "") == TaskStatus.ACCEPTED.value for d in required):
            if status != TaskStatus.READY.value:
                changed = tx.run(
                    "UPDATE coord_tasks SET status = ?, blocked_reason = NULL "
                    "WHERE task_id = ? AND owner_agent_id IS NULL "
                    "AND status IN ('PENDING','BLOCKED','READY')",
                    (TaskStatus.READY.value, task_id),
                )
                if changed:
                    self.emit_event(
                        tx, org_id=org_id, engagement_id=engagement_id, event_type=EV_TASK_UNBLOCKED,
                        now=now, task_id=task_id, payload={"reason": "dependencies_accepted"},
                    )
            return
        if status != TaskStatus.BLOCKED.value:
            tx.run(
                "UPDATE coord_tasks SET status = ?, blocked_reason = ? "
                "WHERE task_id = ? AND owner_agent_id IS NULL "
                "AND status IN ('PENDING','BLOCKED','READY')",
                (TaskStatus.BLOCKED.value, "waiting_dependencies", task_id),
            )

    def _propagate_dependents_tx(
        self, tx: Tx, *, org_id: str, engagement_id: str, changed_task_id: str, now: float
    ) -> None:
        queue = [changed_task_id]
        visited: set[str] = set()
        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            dependents = tx.all(
                "SELECT d.task_id FROM coord_task_dependencies d "
                "JOIN coord_tasks t ON t.task_id = d.task_id "
                "WHERE d.engagement_id = ? AND d.depends_on_task_id = ? "
                "AND t.status NOT IN ('ACCEPTED','FAILED','CANCELLED')",
                (engagement_id, current),
            )
            for dep in dependents:
                dep_id = str(dep["task_id"])
                before_status = tx.one(
                    "SELECT status FROM coord_tasks WHERE task_id = ?", (dep_id,)
                )
                self._recompute_task_status_tx(
                    tx, org_id=org_id, engagement_id=engagement_id, task_id=dep_id, now=now
                )
                after_status = tx.one(
                    "SELECT status FROM coord_tasks WHERE task_id = ?", (dep_id,)
                )
                if after_status and after_status["status"] == TaskStatus.FAILED.value:
                    queue.append(dep_id)
                elif (
                    before_status
                    and after_status
                    and before_status["status"] != after_status["status"]
                ):
                    queue.append(dep_id)

    def claim_task(
        self,
        *,
        org_id: str,
        engagement_id: str,
        agent_id: str,
        agent_role: str = "",
        capabilities: Iterable[str] | None = None,
        task_id: str | None = None,
        lease_seconds: int | float = 300,
        allow_any: bool = False,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        lease = self.limits.validate_lease_seconds(lease_seconds)
        stamp = self.now(now)
        caps = normalise_capabilities(capabilities)
        with self._tx(True) as tx:
            if task_id:
                existing = tx.one(
                    "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
                    (task_id, engagement_id),
                )
                if not existing:
                    raise TaskNotFoundError(f"task {task_id!r} does not exist")
                status = str(existing["status"])
                # Idempotent claim: the same live owner re-claiming returns its claim.
                if (
                    str(existing.get("owner_agent_id") or "") == agent_id
                    and status in (TaskStatus.RUNNING.value, TaskStatus.ASSIGNED.value)
                    and existing.get("lease_expires_at") is not None
                    and float(existing["lease_expires_at"]) > stamp
                ):
                    return _decode("tasks", existing)
                if status in (
                    TaskStatus.ACCEPTED.value,
                    TaskStatus.FAILED.value,
                    TaskStatus.CANCELLED.value,
                    TaskStatus.SUBMITTED.value,
                ):
                    return None
                if existing.get("collaborative") and status in (
                    TaskStatus.RUNNING.value,
                    TaskStatus.ASSIGNED.value,
                ):
                    live_participant = self._live_participant_tx(
                        tx, task_id, agent_id, stamp
                    )
                    if live_participant is not None:
                        out = _decode("tasks", existing) or {}
                        out["claim_token"] = live_participant.get("claim_token")
                        out["lease_expires_at"] = live_participant.get("lease_expires_at")
                        out["lease_heartbeat_at"] = live_participant.get("lease_heartbeat_at")
                        out["collaborator_agent_id"] = agent_id
                        out["claim_kind"] = "collaborator"
                        return out
                if (
                    existing.get("owner_agent_id")
                    and str(existing["owner_agent_id"]) != agent_id
                    and existing.get("lease_expires_at") is not None
                    and float(existing["lease_expires_at"]) > stamp
                    and not existing.get("collaborative")
                ):
                    return None

            # Concurrency bounds (central, not overridable by callers).
            active = tx.one(
                "SELECT COUNT(*) AS n FROM coord_tasks "
                "WHERE engagement_id = ? AND status IN ('ASSIGNED','RUNNING','WAITING','SUBMITTED')",
                (engagement_id,),
            )
            if active and int(active["n"]) >= self.limits.max_concurrent_tasks:
                raise ResourceLimitError(
                    f"max_concurrent_tasks={self.limits.max_concurrent_tasks} reached",
                    limit="max_concurrent_tasks",
                )
            agent_count_row = tx.one(
                "SELECT COUNT(DISTINCT agent_id) AS n FROM ("
                "SELECT owner_agent_id AS agent_id FROM coord_tasks "
                "WHERE engagement_id = ? AND status IN ('ASSIGNED','RUNNING','WAITING','SUBMITTED') "
                "AND owner_agent_id IS NOT NULL "
                "UNION "
                "SELECT agent_id FROM coord_task_participants "
                "WHERE engagement_id = ? AND status = 'ACTIVE' "
                "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?"
                ") AS active_agents",
                (engagement_id, engagement_id, stamp),
            )
            if agent_count_row and int(agent_count_row["n"]) >= self.limits.max_concurrent_agents:
                owned = tx.one(
                    "SELECT 1 AS present FROM coord_tasks WHERE engagement_id = ? AND owner_agent_id = ? "
                    "AND status IN ('ASSIGNED','RUNNING','WAITING','SUBMITTED') LIMIT 1",
                    (engagement_id, agent_id),
                ) or tx.one(
                    "SELECT 1 AS present FROM coord_task_participants WHERE engagement_id = ? "
                    "AND agent_id = ? AND status = 'ACTIVE' AND lease_expires_at IS NOT NULL "
                    "AND lease_expires_at > ? LIMIT 1",
                    (engagement_id, agent_id, stamp),
                )
                if not owned:
                    raise ResourceLimitError(
                        f"max_concurrent_agents={self.limits.max_concurrent_agents} reached",
                        limit="max_concurrent_agents",
                    )

            clauses = [
                "engagement_id = ?",
                "("
                "status IN ('READY','PENDING','RETRYING') OR "
                "(status IN ('RUNNING','ASSIGNED') AND (lease_expires_at IS NULL OR lease_expires_at <= ?)) OR "
                "(collaborative = 1 AND status IN ('RUNNING','ASSIGNED') "
                "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?)"
                ")",
            ]
            params: list[Any] = [engagement_id, stamp, stamp]
            if task_id:
                clauses.append("task_id = ?")
                params.append(task_id)
            else:
                clauses.append(
                    "NOT (owner_agent_id = ? AND status IN ('RUNNING','ASSIGNED') "
                    "AND lease_expires_at IS NOT NULL AND lease_expires_at > ?)"
                )
                params.extend([agent_id, stamp])
                clauses.append(
                    "NOT EXISTS (SELECT 1 FROM coord_task_participants p "
                    "WHERE p.task_id = coord_tasks.task_id AND p.agent_id = ? "
                    "AND p.status = 'ACTIVE' AND p.lease_expires_at IS NOT NULL "
                    "AND p.lease_expires_at > ?)"
                )
                params.extend([agent_id, stamp])
            sql = (
                "SELECT * FROM coord_tasks WHERE "
                + " AND ".join(clauses)
                + " ORDER BY priority DESC, created_at ASC LIMIT 50"
            )
            if self.is_postgres:
                sql += " FOR UPDATE SKIP LOCKED"
            candidates = tx.all(sql, tuple(params))
            for candidate in candidates:
                required = loads(candidate.get("required_capabilities"), [])
                if not allow_any and not capabilities_match(required, caps):
                    continue
                deps = tx.all(
                    "SELECT d.dependency_kind, t.status FROM coord_task_dependencies d "
                    "LEFT JOIN coord_tasks t ON t.task_id = d.depends_on_task_id WHERE d.task_id = ?",
                    (candidate["task_id"],),
                )
                if any(
                    str(d.get("dependency_kind") or "REQUIRED") != "OPTIONAL"
                    and str(d.get("status") or "") != TaskStatus.ACCEPTED.value
                    for d in deps
                ):
                    continue
                new_token = str(uuid.uuid4())
                expires = stamp + lease
                candidate_status = str(candidate.get("status") or "")
                primary_live = (
                    str(candidate.get("owner_agent_id") or "") != agent_id
                    and candidate.get("lease_expires_at") is not None
                    and float(candidate["lease_expires_at"]) > stamp
                )
                if (
                    candidate.get("collaborative")
                    and candidate_status in (TaskStatus.RUNNING.value, TaskStatus.ASSIGNED.value)
                    and primary_live
                ):
                    tx.run(
                        "INSERT INTO coord_task_participants "
                        "(task_id, engagement_id, agent_id, claim_token, lease_expires_at, "
                        " lease_heartbeat_at, status, joined_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?) "
                        "ON CONFLICT (task_id, agent_id) DO UPDATE SET "
                        " claim_token = excluded.claim_token, "
                        " lease_expires_at = excluded.lease_expires_at, "
                        " lease_heartbeat_at = excluded.lease_heartbeat_at, "
                        " status = 'ACTIVE', joined_at = excluded.joined_at",
                        (
                            candidate["task_id"],
                            engagement_id,
                            agent_id,
                            new_token,
                            expires,
                            stamp,
                            stamp,
                        ),
                    )
                    self.emit_event(
                        tx,
                        org_id=org_id,
                        engagement_id=engagement_id,
                        event_type=EV_TASK_COLLABORATOR_JOINED,
                        now=stamp,
                        agent_id=agent_id,
                        task_id=str(candidate["task_id"]),
                        payload={
                            "lease_expires_at": expires,
                            "owner_agent_id": candidate.get("owner_agent_id"),
                        },
                    )
                    self._touch_agent_progress_tx(
                        tx, engagement_id=engagement_id, agent_id=agent_id, now=stamp,
                        task_id=str(candidate["task_id"]), evidence=False,
                    )
                    out = _decode("tasks", candidate) or {}
                    out["claim_token"] = new_token
                    out["lease_expires_at"] = expires
                    out["lease_heartbeat_at"] = stamp
                    out["collaborator_agent_id"] = agent_id
                    out["claim_kind"] = "collaborator"
                    return out
                row = tx.returning(
                    "UPDATE coord_tasks SET status = ?, owner_agent_id = ?, owner_role = ?, "
                    "claim_token = ?, lease_expires_at = ?, lease_heartbeat_at = ?, "
                    "started_at = COALESCE(started_at, ?), attempt_count = attempt_count + 1, "
                    "fencing_version = fencing_version + 1, last_progress_at = ?, "
                    "failure_reason = NULL, blocked_reason = NULL, wait_reason = NULL, question = NULL "
                    "WHERE task_id = ? AND fencing_version = ? "
                    "AND (status IN ('READY','PENDING','RETRYING') "
                    "OR (status IN ('RUNNING','ASSIGNED') AND (lease_expires_at IS NULL OR lease_expires_at <= ?))) "
                    "RETURNING *",
                    (
                        TaskStatus.RUNNING.value,
                        agent_id,
                        agent_role,
                        new_token,
                        expires,
                        stamp,
                        stamp,
                        stamp,
                        candidate["task_id"],
                        int(candidate["fencing_version"]),
                        stamp,
                    ),
                )
                if row is None:
                    continue
                self._release_participants_tx(tx, str(row["task_id"]))
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_TASK_CLAIMED,
                    now=stamp,
                    agent_id=agent_id,
                    task_id=str(row["task_id"]),
                    payload={
                        "attempt": int(row["attempt_count"]),
                        "lease_expires_at": expires,
                        "fencing_version": int(row["fencing_version"]),
                    },
                )
                self._touch_agent_progress_tx(
                    tx, engagement_id=engagement_id, agent_id=agent_id, now=stamp,
                    task_id=str(row["task_id"]), evidence=False,
                )
                return _decode("tasks", row)
        return None

    def _live_participant_tx(
        self, tx: Tx, task_id: str, agent_id: str, now: float
    ) -> dict[str, Any] | None:
        return tx.one(
            "SELECT * FROM coord_task_participants WHERE task_id = ? AND agent_id = ? "
            "AND status = 'ACTIVE' AND lease_expires_at IS NOT NULL AND lease_expires_at > ?",
            (task_id, agent_id, now),
        )

    def _release_participants_tx(self, tx: Tx, task_id: str) -> None:
        tx.run(
            "UPDATE coord_task_participants SET status = 'RELEASED', claim_token = NULL, "
            "lease_expires_at = NULL, lease_heartbeat_at = NULL "
            "WHERE task_id = ? AND status = 'ACTIVE'",
            (task_id,),
        )

    def list_participants(self, task_id: str) -> list[dict[str, Any]]:
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT task_id, engagement_id, agent_id, lease_expires_at, "
                "lease_heartbeat_at, status, joined_at FROM coord_task_participants "
                "WHERE task_id = ? ORDER BY joined_at ASC",
                (task_id,),
            )
        return [dict(row) for row in rows]

    def has_live_participation(
        self, *, task_id: str, agent_id: str, now: float | None = None
    ) -> bool:
        stamp = self.now(now)
        with self._tx(False) as tx:
            row = self._live_participant_tx(tx, str(task_id), str(agent_id), stamp)
        return row is not None

    def agent_has_live_participation(
        self, *, engagement_id: str, agent_id: str, now: float | None = None
    ) -> bool:
        stamp = self.now(now)
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT 1 AS present FROM coord_task_participants WHERE engagement_id = ? "
                "AND agent_id = ? AND status = 'ACTIVE' AND lease_expires_at IS NOT NULL "
                "AND lease_expires_at > ? LIMIT 1",
                (str(engagement_id), str(agent_id), stamp),
            )
        return row is not None

    def _require_live_claim(
        self,
        tx: Tx,
        *,
        task_id: str,
        engagement_id: str | None,
        agent_id: str,
        claim_token: str | None,
        now: float,
        allow_states: tuple[str, ...] = (TaskStatus.RUNNING.value, TaskStatus.ASSIGNED.value),
    ) -> dict[str, Any]:
        task_sql = "SELECT * FROM coord_tasks WHERE task_id = ?"
        if self.is_postgres:
            # Lock the task row for the rest of this write transaction so a
            # concurrent recovery/acceptance cannot reassign it under us.
            task_sql += " FOR UPDATE"
        task = tx.one(task_sql, (task_id,))
        if not task or (engagement_id is not None and str(task["engagement_id"]) != str(engagement_id)):
            raise TaskNotFoundError(f"task {task_id!r} does not exist")
        stored_token = task.get("claim_token")
        status_ok = str(task.get("status")) in allow_states
        # 1) Primary owner path.
        if str(task.get("owner_agent_id") or "") == agent_id:
            if not claim_token or not stored_token or str(stored_token) != str(claim_token):
                raise ClaimLostError("the presented claim token does not own this task")
            if not status_ok:
                raise ClaimLostError(
                    f"task status {task.get('status')} does not accept this operation"
                )
            expires = task.get("lease_expires_at")
            if expires is None or float(expires) <= now:
                raise LeaseExpiredError("the claim lease has expired")
            out = dict(task)
            out["_claim_kind"] = "owner"
            return out
        # 2) Explicit collaborator path (only for collaborative tasks).
        if task.get("collaborative") and claim_token:
            participant = tx.one(
                "SELECT * FROM coord_task_participants WHERE task_id = ? AND agent_id = ? "
                "AND status = 'ACTIVE'",
                (task_id, agent_id),
            )
            if participant and str(participant.get("claim_token") or "") == str(claim_token):
                if not status_ok:
                    raise ClaimLostError(
                        f"task status {task.get('status')} does not accept this operation"
                    )
                expires = participant.get("lease_expires_at")
                if expires is None or float(expires) <= now:
                    raise LeaseExpiredError("the claim lease has expired")
                out = dict(task)
                out["_claim_kind"] = "collaborator"
                out["_participant"] = dict(participant)
                return out
            raise ClaimLostError("the presented claim token does not own this task")
        raise ClaimLostError("the task is not owned by this agent")

    def renew_lease(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        agent_id: str,
        claim_token: str,
        lease_seconds: int | float = 300,
        now: float | None = None,
    ) -> dict[str, Any]:
        lease = self.limits.validate_lease_seconds(lease_seconds)
        stamp = self.now(now)
        with self._tx(True) as tx:
            renew_sql = "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?"
            if self.is_postgres:
                renew_sql += " FOR UPDATE"
            task = tx.one(renew_sql, (task_id, engagement_id))
            if not task:
                raise TaskNotFoundError(f"task {task_id!r} does not exist")
            allowed_states = (
                TaskStatus.RUNNING.value,
                TaskStatus.ASSIGNED.value,
                TaskStatus.WAITING.value,
                TaskStatus.BLOCKED.value,
                TaskStatus.REJECTED.value,
            )
            new_expires = stamp + lease
            if str(task.get("owner_agent_id") or "") == agent_id:
                if str(task.get("claim_token") or "") != str(claim_token or ""):
                    raise ClaimLostError("the presented claim token does not own this task")
                if str(task.get("status")) not in allowed_states:
                    raise ClaimLostError(
                        f"task status {task.get('status')} cannot renew a lease"
                    )
                expires = task.get("lease_expires_at")
                if expires is None or float(expires) <= stamp:
                    raise LeaseExpiredError("the claim lease has expired")
                row = tx.returning(
                    "UPDATE coord_tasks SET lease_expires_at = ?, lease_heartbeat_at = ? "
                    "WHERE task_id = ? AND claim_token = ? AND owner_agent_id = ? "
                    "AND lease_expires_at IS NOT NULL AND lease_expires_at > ? RETURNING *",
                    (new_expires, stamp, task_id, claim_token, agent_id, stamp),
                )
                if row is None:
                    raise ClaimLostError(
                        "the claim was lost before the lease could be renewed"
                    )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_TASK_LEASE_RENEWED,
                    now=stamp,
                    agent_id=agent_id,
                    task_id=task_id,
                    payload={"lease_expires_at": new_expires},
                )
                return _decode("tasks", row)  # type: ignore[return-value]
            # Collaborator renewal: requires a live participant row for this agent.
            if task.get("collaborative"):
                participant = tx.one(
                    "SELECT * FROM coord_task_participants WHERE task_id = ? AND agent_id = ? "
                    "AND status = 'ACTIVE'",
                    (task_id, agent_id),
                )
                if not participant:
                    raise ClaimLostError("the task is not owned by this agent")
                if str(participant.get("claim_token") or "") != str(claim_token or ""):
                    raise ClaimLostError("the presented claim token does not own this task")
                if str(task.get("status")) not in allowed_states:
                    raise ClaimLostError(
                        f"task status {task.get('status')} cannot renew a lease"
                    )
                expires = participant.get("lease_expires_at")
                if expires is None or float(expires) <= stamp:
                    raise LeaseExpiredError("the claim lease has expired")
                updated = tx.returning(
                    "UPDATE coord_task_participants SET lease_expires_at = ?, lease_heartbeat_at = ? "
                    "WHERE task_id = ? AND agent_id = ? AND claim_token = ? AND status = 'ACTIVE' "
                    "AND lease_expires_at IS NOT NULL AND lease_expires_at > ? RETURNING *",
                    (new_expires, stamp, task_id, agent_id, claim_token, stamp),
                )
                if updated is None:
                    raise ClaimLostError(
                        "the claim was lost before the lease could be renewed"
                    )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_TASK_LEASE_RENEWED,
                    now=stamp,
                    agent_id=agent_id,
                    task_id=task_id,
                    payload={"lease_expires_at": new_expires, "collaborator": True},
                )
                out = _decode("tasks", task) or {}
                out["claim_token"] = claim_token
                out["lease_expires_at"] = new_expires
                out["lease_heartbeat_at"] = stamp
                out["collaborator_agent_id"] = agent_id
                out["claim_kind"] = "collaborator"
                return out
            raise ClaimLostError("the task is not owned by this agent")

    def _touch_agent_progress_tx(
        self,
        tx: Tx,
        *,
        engagement_id: str,
        agent_id: str,
        now: float,
        task_id: str | None = None,
        evidence: bool = False,
        note: str = "",
    ) -> None:
        agent = tx.one(
            "SELECT agent_id, lifecycle_state FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
            (engagement_id, agent_id),
        )
        if not agent:
            return
        if task_id:
            tx.run(
                "UPDATE coord_agents SET last_progress_at = ?, current_task_id = ?, "
                "last_progress_note = ?, last_evidence_at = CASE WHEN ? THEN ? ELSE last_evidence_at END, "
                "lifecycle_state = CASE WHEN lifecycle_state IN ('CREATED','INITIALIZING','WAITING','BLOCKED','STAGNANT','RECOVERING') THEN 'RUNNING' ELSE lifecycle_state END "
                "WHERE engagement_id = ? AND agent_id = ?",
                (now, task_id, note or None, bool(evidence), now, engagement_id, agent_id),
            )
        else:
            tx.run(
                "UPDATE coord_agents SET last_progress_at = ?, last_progress_note = ?, "
                "last_evidence_at = CASE WHEN ? THEN ? ELSE last_evidence_at END "
                "WHERE engagement_id = ? AND agent_id = ?",
                (now, note or None, bool(evidence), now, engagement_id, agent_id),
            )

    def progress_task(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        agent_id: str,
        claim_token: str,
        progress: dict[str, Any] | None = None,
        note: str = "",
        status: str | None = None,
        wait_reason: str | None = None,
        question: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        with self._tx(True) as tx:
            task = self._require_live_claim(
                tx,
                task_id=task_id,
                engagement_id=engagement_id,
                agent_id=agent_id,
                claim_token=claim_token,
                now=stamp,
                allow_states=(
                    TaskStatus.RUNNING.value,
                    TaskStatus.ASSIGNED.value,
                    TaskStatus.WAITING.value,
                    TaskStatus.BLOCKED.value,
                    TaskStatus.REJECTED.value,
                ),
            )
            claim_kind = task.get("_claim_kind", "owner")
            current = str(task["status"])
            target = str(status) if status else TaskStatus.RUNNING.value
            if target not in (
                TaskStatus.RUNNING.value,
                TaskStatus.WAITING.value,
                TaskStatus.BLOCKED.value,
            ):
                raise CoordinationValidationError(
                    "progress_task may only set RUNNING, WAITING or BLOCKED"
                )
            if target != current:
                validate_task_transition(current, target)
            merged = loads(task.get("progress"), {})
            if progress:
                merged.update(progress)
            params: list[Any] = [
                target,
                dumps(merged),
                stamp,
                wait_reason if target in (TaskStatus.WAITING.value, TaskStatus.BLOCKED.value) else None,
                question,
                target == TaskStatus.BLOCKED.value,
                wait_reason,
            ]
            if claim_kind == "collaborator":
                # Guard against a concurrent release/acceptance: the participant
                # row must still be live inside this same statement.
                params.extend([task_id, agent_id, claim_token, stamp])
                updated = tx.run(
                    "UPDATE coord_tasks SET status = ?, progress = ?, last_progress_at = ?, "
                    "wait_reason = ?, question = ?, blocked_reason = CASE WHEN ? THEN ? ELSE blocked_reason END "
                    "WHERE task_id = ? AND EXISTS ("
                    "SELECT 1 FROM coord_task_participants p WHERE p.task_id = coord_tasks.task_id "
                    "AND p.agent_id = ? AND p.claim_token = ? AND p.status = 'ACTIVE' "
                    "AND p.lease_expires_at IS NOT NULL AND p.lease_expires_at > ?)",
                    tuple(params),
                )
                if not updated:
                    raise ClaimLostError(
                        "the claim was lost before progress was recorded"
                    )
                tx.run(
                    "UPDATE coord_task_participants SET lease_heartbeat_at = ? "
                    "WHERE task_id = ? AND agent_id = ? AND status = 'ACTIVE'",
                    (stamp, task_id, agent_id),
                )
            else:
                params.extend([stamp, task_id, claim_token])
                updated = tx.run(
                    "UPDATE coord_tasks SET status = ?, progress = ?, last_progress_at = ?, "
                    "wait_reason = ?, question = ?, blocked_reason = CASE WHEN ? THEN ? ELSE blocked_reason END, "
                    "lease_heartbeat_at = ? "
                    "WHERE task_id = ? AND claim_token = ?",
                    tuple(params),
                )
                if not updated:
                    raise ClaimLostError(
                        "the claim was lost before progress was recorded"
                    )
            event_type = EV_TASK_PROGRESS
            if target == TaskStatus.WAITING.value:
                event_type = EV_TASK_WAITING
            elif target == TaskStatus.BLOCKED.value:
                event_type = EV_TASK_BLOCKED
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=event_type,
                now=stamp,
                agent_id=agent_id,
                task_id=task_id,
                payload={
                    "status": target,
                    "note": note[:500],
                    "wait_reason": wait_reason,
                    "claim_kind": claim_kind,
                },
            )
            self._touch_agent_progress_tx(
                tx, engagement_id=engagement_id, agent_id=agent_id, now=stamp,
                task_id=task_id, evidence=False, note=note[:200],
            )
            row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("tasks", row)  # type: ignore[return-value]

    def release_task(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        agent_id: str,
        claim_token: str,
        reason: str = "released",
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        with self._tx(True) as tx:
            task = self._require_live_claim(
                tx,
                task_id=task_id,
                engagement_id=engagement_id,
                agent_id=agent_id,
                allow_states=(
                    TaskStatus.RUNNING.value,
                    TaskStatus.ASSIGNED.value,
                    TaskStatus.WAITING.value,
                    TaskStatus.BLOCKED.value,
                    TaskStatus.REJECTED.value,
                ),
                claim_token=claim_token,
                now=stamp,
            )
            if task.get("_claim_kind") == "collaborator":
                released_rows = tx.run(
                    "UPDATE coord_task_participants SET status = 'RELEASED', claim_token = NULL, "
                    "lease_expires_at = NULL, lease_heartbeat_at = NULL "
                    "WHERE task_id = ? AND agent_id = ? AND claim_token = ? AND status = 'ACTIVE'",
                    (task_id, agent_id, claim_token),
                )
                if not released_rows:
                    raise ClaimLostError(
                        "the claim was lost before it could be released"
                    )
                tx.run(
                    "UPDATE coord_agents SET current_task_id = NULL "
                    "WHERE engagement_id = ? AND agent_id = ? AND current_task_id = ?",
                    (engagement_id, agent_id, task_id),
                )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_TASK_RELEASED,
                    now=stamp,
                    agent_id=agent_id,
                    task_id=task_id,
                    payload={
                        "reason": reason,
                        "status": str(task.get("status")),
                        "collaborator": True,
                    },
                )
                row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
                return _decode("tasks", row)  # type: ignore[return-value]
            deps = tx.all(
                "SELECT d.dependency_kind, t.status FROM coord_task_dependencies d "
                "LEFT JOIN coord_tasks t "
                "ON t.task_id = d.depends_on_task_id WHERE d.task_id = ?",
                (task_id,),
            )
            ready = all(
                str(d.get("dependency_kind") or "REQUIRED") == "OPTIONAL"
                or str(d.get("status") or "") == TaskStatus.ACCEPTED.value
                for d in deps
            )
            target = TaskStatus.READY.value if ready else TaskStatus.BLOCKED.value
            self._release_participants_tx(tx, task_id)
            released_primary = tx.run(
                "UPDATE coord_tasks SET status = ?, owner_agent_id = NULL, owner_role = NULL, "
                "claim_token = NULL, lease_expires_at = NULL, lease_heartbeat_at = NULL, "
                "fencing_version = fencing_version + 1, wait_reason = NULL, question = NULL, "
                "blocked_reason = CASE WHEN ? THEN NULL ELSE 'waiting_dependencies' END, last_progress_at = ? "
                "WHERE task_id = ? AND claim_token = ?",
                (
                    target,
                    ready,
                    stamp,
                    task_id,
                    claim_token,
                ),
            )
            if not released_primary:
                raise ClaimLostError(
                    "the claim was lost before it could be released"
                )
            tx.run(
                "UPDATE coord_agents SET current_task_id = NULL WHERE engagement_id = ? AND agent_id = ? AND current_task_id = ?",
                (engagement_id, agent_id, task_id),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_RELEASED,
                now=stamp,
                agent_id=agent_id,
                task_id=task_id,
                payload={"reason": reason, "status": target},
            )
            row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("tasks", row)  # type: ignore[return-value]

    def set_task_priority(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        priority: int,
        actor_id: str,
        reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        with self._tx(True) as tx:
            task_sql = "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?"
            if self.is_postgres:
                task_sql += " FOR UPDATE"
            task = tx.one(task_sql, (task_id, engagement_id))
            if not task:
                raise TaskNotFoundError(f"task {task_id!r} does not exist")
            tx.run(
                "UPDATE coord_tasks SET priority = ? WHERE task_id = ? AND engagement_id = ?",
                (int(priority), task_id, engagement_id),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_PRIORITY_CHANGED,
                now=stamp,
                agent_id=actor_id,
                task_id=task_id,
                payload={
                    "from": int(task.get("priority") or 0),
                    "to": int(priority),
                    "reason": reason,
                },
            )
            row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("tasks", row)  # type: ignore[return-value]

    def cancel_task(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        actor_id: str,
        reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        stamp = self.now(now)
        with self._tx(True) as tx:
            task_sql = "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?"
            if self.is_postgres:
                task_sql += " FOR UPDATE"
            task = tx.one(task_sql, (task_id, engagement_id))
            if not task:
                raise TaskNotFoundError(f"task {task_id!r} does not exist")
            status = str(task["status"])
            if status == TaskStatus.ACCEPTED.value:
                raise CoordinationValidationError("an accepted task cannot be cancelled")
            if status == TaskStatus.CANCELLED.value:
                return _decode("tasks", task)  # type: ignore[return-value]
            validate_task_transition(status, TaskStatus.CANCELLED.value)
            tx.run(
                "UPDATE coord_tasks SET status = ?, cancellation_reason = ?, completed_at = ?, "
                "owner_agent_id = NULL, owner_role = NULL, claim_token = NULL, lease_expires_at = NULL, "
                "lease_heartbeat_at = NULL, fencing_version = fencing_version + 1 "
                "WHERE task_id = ? AND engagement_id = ?",
                (TaskStatus.CANCELLED.value, reason, stamp, task_id, engagement_id),
            )
            self._release_participants_tx(tx, task_id)
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_CANCELLED,
                now=stamp,
                agent_id=actor_id,
                task_id=task_id,
                payload={"reason": reason, "previous_status": status},
            )
            self._propagate_dependents_tx(
                tx, org_id=org_id, engagement_id=engagement_id, changed_task_id=task_id, now=stamp
            )
            row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("tasks", row)  # type: ignore[return-value]

    # ── lease recovery / failure recovery ──────────────────────────────────

    def _recover_task_tx(
        self,
        tx: Tx,
        *,
        task: dict[str, Any],
        reason: str,
        org_id: str,
        engagement_id: str,
        now: float,
        allow_retry: bool = True,
        actor_id: str = "supervisor",
        extra_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return one abandoned/failed task to the queue or fail it terminally.

        The previous owner's fencing token is invalidated by bumping
        ``fencing_version``, so a stale process cannot renew, progress or submit
        under its old ownership once recovery has run. The status update is
        guarded on the task's ``fencing_version`` so a concurrent ownership
        change can never be overwritten by a stale recovery pass.
        """
        task_id = str(task["task_id"])
        status = str(task["status"])
        if status in (
            TaskStatus.ACCEPTED.value,
            TaskStatus.FAILED.value,
            TaskStatus.CANCELLED.value,
        ):
            return _decode("tasks", task)  # type: ignore[return-value]
        fencing = int(task.get("fencing_version") or 0)
        attempt = int(task.get("attempt_count") or 0)
        max_retries = int(task.get("max_retries") or 0)
        previous_owner = task.get("owner_agent_id")
        payload = {
            "reason": reason,
            "previous_owner": previous_owner,
            "attempt": attempt,
            "previous_status": status,
        }
        if extra_payload:
            payload.update(extra_payload)
        if allow_retry and attempt <= max_retries:
            updated = tx.run(
                "UPDATE coord_tasks SET status = ?, owner_agent_id = NULL, owner_role = NULL, "
                "claim_token = NULL, lease_expires_at = NULL, lease_heartbeat_at = NULL, "
                "fencing_version = fencing_version + 1, failure_reason = NULL, blocked_reason = NULL, "
                "wait_reason = NULL, question = NULL, last_progress_at = ? "
                "WHERE task_id = ? AND fencing_version = ?",
                (TaskStatus.READY.value, now, task_id, fencing),
            )
            if not updated:
                current = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
                return _decode("tasks", current)  # type: ignore[return-value]
            payload["new_status"] = TaskStatus.READY.value
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_LEASE_RECOVERED,
                now=now,
                agent_id=actor_id,
                task_id=task_id,
                payload=payload,
            )
        else:
            failure_reason = f"{reason}: retries_exhausted"
            updated = tx.run(
                "UPDATE coord_tasks SET status = ?, owner_agent_id = NULL, owner_role = NULL, "
                "claim_token = NULL, lease_expires_at = NULL, lease_heartbeat_at = NULL, "
                "fencing_version = fencing_version + 1, failure_reason = ?, completed_at = ?, "
                "last_progress_at = ? WHERE task_id = ? AND fencing_version = ?",
                (TaskStatus.FAILED.value, failure_reason, now, now, task_id, fencing),
            )
            if not updated:
                current = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
                return _decode("tasks", current)  # type: ignore[return-value]
            payload["new_status"] = TaskStatus.FAILED.value
            payload["failure_reason"] = failure_reason
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_LEASE_RECOVERED,
                now=now,
                agent_id=actor_id,
                task_id=task_id,
                payload=payload,
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_FAILED,
                now=now,
                agent_id=actor_id,
                task_id=task_id,
                payload={"failure_reason": failure_reason},
            )
            self._propagate_dependents_tx(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                changed_task_id=task_id,
                now=now,
            )
        self._release_participants_tx(tx, task_id)
        tx.run(
            "UPDATE coord_agents SET current_task_id = NULL "
            "WHERE engagement_id = ? AND current_task_id = ?",
            (engagement_id, task_id),
        )
        row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("tasks", row)  # type: ignore[return-value]

    def recover_expired_leases(
        self,
        engagement_id: str,
        *,
        org_id: str | None = None,
        now: float | None = None,
        limit: int = 100,
        actor_id: str = "supervisor",
    ) -> list[dict[str, Any]]:
        """Recover every task whose owner's lease has expired (or is missing)."""
        stamp = self.now(now)
        bounded = _bound_limit(limit, 100, self.limits.max_tasks_per_engagement)
        with self._tx(True) as tx:
            recover_sql = (
                "SELECT * FROM coord_tasks WHERE engagement_id = ? "
                "AND status IN ('RUNNING','ASSIGNED','WAITING','BLOCKED','REJECTED') "
                "AND owner_agent_id IS NOT NULL "
                "AND (lease_expires_at IS NULL OR lease_expires_at <= ?) "
                "ORDER BY created_at ASC LIMIT ?"
            )
            if self.is_postgres:
                recover_sql += " FOR UPDATE SKIP LOCKED"
            rows = tx.all(recover_sql, (engagement_id, stamp, bounded))
            recovered: list[dict[str, Any]] = []
            for row in rows:
                task_org = org_id or str(row.get("org_id") or "")
                recovered.append(
                    self._recover_task_tx(
                        tx,
                        task=row,
                        reason="lease_expired",
                        org_id=task_org,
                        engagement_id=engagement_id,
                        now=stamp,
                        allow_retry=True,
                        actor_id=actor_id,
                    )
                )
        return recovered

    def force_recover_task(
        self,
        *,
        task_id: str,
        org_id: str,
        engagement_id: str,
        reason: str,
        allow_retry: bool = True,
        actor_id: str = "supervisor",
        extra_payload: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Recover a task whose owner was declared stagnant/failed.

        Only the supervisor calls this, after the affected process tree has been
        confirmed terminated, so replacement execution cannot overlap with the
        old owner.
        """
        stamp = self.now(now)
        with self._tx(True) as tx:
            force_sql = "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ? AND org_id = ?"
            if self.is_postgres:
                force_sql += " FOR UPDATE"
            task = tx.one(force_sql, (task_id, engagement_id, org_id))
            if not task:
                raise TaskNotFoundError(f"task {task_id!r} does not exist")
            return self._recover_task_tx(
                tx,
                task=task,
                reason=reason,
                org_id=org_id,
                engagement_id=engagement_id,
                now=stamp,
                allow_retry=allow_retry,
                actor_id=actor_id,
                extra_payload=extra_payload,
            )

    # ── landed (landed domain) ─────────────────────────────────────────────

    def submit_landed(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        agent_id: str,
        claim_token: str,
        deliverable_summary: str = "",
        structured_output: dict[str, Any] | None = None,
        evidence_refs: Iterable[str] | None = None,
        graph_changes: Iterable[Any] | None = None,
        finding_ids: Iterable[str] | None = None,
        verification_refs: Iterable[str] | None = None,
        submission_key: str | None = None,
        contract_version: str = "legacy.v0",
        result_schema: str = "legacy.v0",
        now: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Record a submission under a live, fenced claim.

        The task moves to ``SUBMITTED``; acceptance is a separate review step so
        acceptance and security verification remain distinct (a landed record
        never writes a findings row or ``VERIFIED`` status).
        """
        stamp = self.now(now)
        with self._tx(True) as tx:
            if self.is_postgres:
                # Serialise concurrent submissions/recovery on the task row; the
                # submission key is checked after the lock so a concurrent retry
                # waits and then returns the original row idempotently.
                tx.one(
                    "SELECT task_id FROM coord_tasks WHERE task_id = ? FOR UPDATE",
                    (task_id,),
                )
            if submission_key:
                existing = tx.one(
                    "SELECT * FROM coord_landed WHERE engagement_id = ? AND submission_key = ?",
                    (engagement_id, submission_key),
                )
                if existing:
                    if (
                        str(existing.get("agent_id")) != str(agent_id)
                        or str(existing.get("task_id")) != str(task_id)
                    ):
                        raise CoordinationValidationError(
                            "submission key already belongs to another agent or task"
                        )
                    return _decode("landed", existing), False  # type: ignore[return-value]
            task = self._require_live_claim(
                tx,
                task_id=task_id,
                engagement_id=engagement_id,
                agent_id=agent_id,
                claim_token=claim_token,
                now=stamp,
                allow_states=(TaskStatus.RUNNING.value, TaskStatus.REJECTED.value),
            )
            if str(task["status"]) == TaskStatus.REJECTED.value:
                validate_task_transition(TaskStatus.REJECTED.value, TaskStatus.SUBMITTED.value)
            else:
                validate_task_transition(TaskStatus.RUNNING.value, TaskStatus.SUBMITTED.value)
            submission_id = str(uuid.uuid4())
            refs = [str(r) for r in (evidence_refs or []) if str(r)]
            if len(refs) > self.limits.max_evidence_refs_per_submission:
                raise ResourceLimitError(
                    "too many evidence references in one submission",
                    limit="max_evidence_refs_per_submission",
                )
            inserted = tx.returning(
                "INSERT INTO coord_landed "
                "(submission_id, org_id, engagement_id, task_id, agent_id, claim_token, attempt_number, "
                " deliverable_summary, structured_output, evidence_refs, graph_changes, finding_ids, "
                " verification_refs, contract_version, result_schema, submitted_at, acceptance_status, submission_key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT DO NOTHING RETURNING *",
                (
                    submission_id,
                    org_id,
                    engagement_id,
                    task_id,
                    agent_id,
                    claim_token,
                    int(task.get("attempt_count") or 0),
                    deliverable_summary,
                    dumps(dict(structured_output or {})),
                    dumps(refs),
                    dumps(list(graph_changes or [])),
                    dumps([str(f) for f in (finding_ids or []) if str(f)]),
                    dumps([str(v) for v in (verification_refs or []) if str(v)]),
                    contract_version,
                    result_schema,
                    stamp,
                    AcceptanceStatus.PENDING.value,
                    submission_key or None,
                ),
            )
            if inserted is None:
                # A concurrent submission with the same key committed first.
                existing = tx.one(
                    "SELECT * FROM coord_landed WHERE engagement_id = ? AND submission_key = ?",
                    (engagement_id, submission_key),
                )
                if existing and (
                    str(existing.get("agent_id")) == str(agent_id)
                    and str(existing.get("task_id")) == str(task_id)
                ):
                    return _decode("landed", existing), False  # type: ignore[return-value]
                raise CoordinationValidationError(
                    "submission key already belongs to another agent or task"
                )
            tx.run(
                "UPDATE coord_tasks SET status = ?, last_progress_at = ? WHERE task_id = ?",
                (TaskStatus.SUBMITTED.value, stamp, task_id),
            )
            tx.run(
                "UPDATE coord_agents SET last_progress_at = ?, last_evidence_at = CASE WHEN ? THEN ? ELSE last_evidence_at END "
                "WHERE engagement_id = ? AND agent_id = ?",
                (stamp, bool(refs), stamp, engagement_id, agent_id),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_SUBMITTED,
                now=stamp,
                agent_id=agent_id,
                task_id=task_id,
                payload={"submission_id": submission_id, "evidence_ref_count": len(refs)},
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_LANDED_SUBMITTED,
                now=stamp,
                agent_id=agent_id,
                task_id=task_id,
                payload={"submission_id": submission_id},
            )
            row = tx.one("SELECT * FROM coord_landed WHERE submission_id = ?", (submission_id,))
        return _decode("landed", row), True  # type: ignore[return-value]

    def get_submission(self, submission_id: str, *, engagement_id: str | None = None) -> dict[str, Any] | None:
        with self._tx(False) as tx:
            if engagement_id is None:
                row = tx.one("SELECT * FROM coord_landed WHERE submission_id = ?", (submission_id,))
            else:
                row = tx.one(
                    "SELECT * FROM coord_landed WHERE submission_id = ? AND engagement_id = ?",
                    (submission_id, engagement_id),
                )
        return _decode("landed", row)

    def list_submissions(
        self,
        engagement_id: str,
        *,
        task_id: str | None = None,
        acceptance_status: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if acceptance_status is not None:
            clauses.append("acceptance_status = ?")
            params.append(str(acceptance_status))
        sql = (
            "SELECT * FROM coord_landed WHERE "
            + " AND ".join(clauses)
            + " ORDER BY submitted_at ASC LIMIT ?"
        )
        params.append(_bound_limit(limit, 200))
        with self._tx(False) as tx:
            rows = tx.all(sql, tuple(params))
        return [_decode("landed", row) for row in rows]  # type: ignore[misc]

    def review_submission(
        self,
        submission_id: str,
        *,
        org_id: str,
        engagement_id: str,
        decision: str,
        reviewer_id: str,
        rejection_reason: str = "",
        checks: dict[str, Any] | None = None,
        rejection_grace_seconds: float = 300.0,
        now: float | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Apply an acceptance decision to a pending submission.

        Acceptance finishes the task and unlocks dependents. Rejection keeps the
        owner's claim alive for a bounded correction window so the same agent can
        fix the submission and resubmit; history is never deleted.
        """
        stamp = self.now(now)
        decision_value = str(decision).upper()
        if decision_value not in (AcceptanceStatus.ACCEPTED.value, AcceptanceStatus.REJECTED.value):
            raise CoordinationValidationError("decision must be ACCEPTED or REJECTED")
        with self._tx(True) as tx:
            submission_sql = (
                "SELECT * FROM coord_landed WHERE submission_id = ? AND engagement_id = ? AND org_id = ?"
            )
            if self.is_postgres:
                submission_sql += " FOR UPDATE"
            submission = tx.one(
                submission_sql,
                (submission_id, engagement_id, org_id),
            )
            if not submission:
                raise CoordinationValidationError(f"submission {submission_id!r} does not exist")
            if str(submission["acceptance_status"]) != AcceptanceStatus.PENDING.value:
                task = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (submission["task_id"],))
                return _decode("landed", submission), _decode("tasks", task)  # type: ignore[return-value]
            task_sql = "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?"
            if self.is_postgres:
                task_sql += " FOR UPDATE"
            task = tx.one(
                task_sql,
                (submission["task_id"], engagement_id),
            )
            if not task:
                raise TaskNotFoundError(f"task {submission['task_id']!r} does not exist")
            tx.run(
                "UPDATE coord_landed SET acceptance_status = ?, reviewer_id = ?, rejection_reason = ?, "
                "reviewed_at = ?, acceptance_checks = ? WHERE submission_id = ?",
                (
                    decision_value,
                    reviewer_id,
                    rejection_reason or None,
                    stamp,
                    dumps(dict(checks or {})),
                    submission_id,
                ),
            )
            contract_check = dict(checks or {}).get("result_contract") or {}
            if isinstance(contract_check, dict):
                tx.run(
                    "UPDATE coord_landed SET result_validated = ?, result_status = ?, "
                    "validation_errors = ? WHERE submission_id = ?",
                    (
                        bool(contract_check.get("valid")),
                        str(contract_check.get("result_status") or ""),
                        dumps(list(contract_check.get("errors") or [])),
                        submission_id,
                    ),
                )
            task_id = str(task["task_id"])
            if decision_value == AcceptanceStatus.ACCEPTED.value:
                validate_task_transition(str(task["status"]), TaskStatus.ACCEPTED.value)
                tx.run(
                    "UPDATE coord_tasks SET status = ?, completed_at = ?, claim_token = NULL, "
                    "lease_expires_at = NULL, lease_heartbeat_at = NULL, "
                    "fencing_version = fencing_version + 1 WHERE task_id = ?",
                    (TaskStatus.ACCEPTED.value, stamp, task_id),
                )
                self._release_participants_tx(tx, task_id)
                tx.run(
                    "UPDATE coord_agents SET current_task_id = NULL WHERE engagement_id = ? AND current_task_id = ?",
                    (engagement_id, task_id),
                )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_TASK_ACCEPTED,
                    now=stamp,
                    agent_id=reviewer_id,
                    task_id=task_id,
                    payload={"submission_id": submission_id},
                )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_LANDED_ACCEPTED,
                    now=stamp,
                    agent_id=reviewer_id,
                    task_id=task_id,
                    payload={"submission_id": submission_id},
                )
                self._propagate_dependents_tx(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    changed_task_id=task_id,
                    now=stamp,
                )
            else:
                validate_task_transition(str(task["status"]), TaskStatus.REJECTED.value)
                current_expiry = task.get("lease_expires_at")
                grace_expiry = stamp + float(rejection_grace_seconds)
                new_expiry = max(float(current_expiry or 0.0), grace_expiry)
                tx.run(
                    "UPDATE coord_tasks SET status = ?, lease_expires_at = ?, lease_heartbeat_at = ?, "
                    "last_progress_at = ? WHERE task_id = ?",
                    (TaskStatus.REJECTED.value, new_expiry, stamp, stamp, task_id),
                )
                tx.run(
                    "UPDATE coord_task_participants SET lease_expires_at = "
                    "CASE WHEN lease_expires_at IS NULL OR lease_expires_at < ? "
                    "THEN ? ELSE lease_expires_at END, lease_heartbeat_at = ? "
                    "WHERE task_id = ? AND status = 'ACTIVE'",
                    (new_expiry, new_expiry, stamp, task_id),
                )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_TASK_REJECTED,
                    now=stamp,
                    agent_id=reviewer_id,
                    task_id=task_id,
                    payload={"submission_id": submission_id, "reason": rejection_reason[:500]},
                )
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_LANDED_REJECTED,
                    now=stamp,
                    agent_id=reviewer_id,
                    task_id=task_id,
                    payload={"submission_id": submission_id, "reason": rejection_reason[:500]},
                )
            submission_row = tx.one("SELECT * FROM coord_landed WHERE submission_id = ?", (submission_id,))
            task_row = tx.one("SELECT * FROM coord_tasks WHERE task_id = ?", (task_id,))
        return _decode("landed", submission_row), _decode("tasks", task_row)  # type: ignore[return-value]

    # ── agents (registry, heartbeat, lifecycle) ────────────────────────────

    def register_agent(
        self,
        *,
        org_id: str,
        engagement_id: str,
        agent_id: str,
        role: str,
        capabilities: Iterable[str] | None = None,
        is_commander: bool = False,
        session_id: str = "",
        lifecycle: str = AgentLifecycle.RUNNING.value,
        now: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        stamp = self.now(now)
        caps = normalise_capabilities(capabilities)
        params = (
            engagement_id,
            agent_id,
            org_id,
            role,
            dumps(caps),
            str(lifecycle),
            stamp,
            stamp,
            stamp,
            1 if is_commander else 0,
            session_id or None,
        )
        with self._tx(True) as tx:
            row = tx.returning(
                "INSERT INTO coord_agents "
                "(engagement_id, agent_id, org_id, role, capabilities, lifecycle_state, registered_at, "
                " last_heartbeat_at, last_progress_at, is_commander, session_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (engagement_id, agent_id) DO NOTHING RETURNING *",
                params,
            )
            created = row is not None
            if row is None:
                tx.run(
                    "UPDATE coord_agents SET role = ?, capabilities = ?, org_id = ?, session_id = ?, "
                    "is_commander = ? WHERE engagement_id = ? AND agent_id = ?",
                    (role, dumps(caps), org_id, session_id or None, 1 if is_commander else 0, engagement_id, agent_id),
                )
                row = tx.one(
                    "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                    (engagement_id, agent_id),
                )
            else:
                self.emit_event(
                    tx,
                    org_id=org_id,
                    engagement_id=engagement_id,
                    event_type=EV_AGENT_REGISTERED,
                    now=stamp,
                    agent_id=agent_id,
                    payload={"role": role, "is_commander": bool(is_commander), "capabilities": caps},
                )
        return _decode("agents", row), created  # type: ignore[return-value]

    def get_agent(self, engagement_id: str, agent_id: str) -> dict[str, Any] | None:
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
        return _decode("agents", row)

    def list_agents(
        self,
        engagement_id: str,
        *,
        lifecycle_states: Iterable[str] | None = None,
        role: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        states = [str(s) for s in (lifecycle_states or []) if str(s)]
        if states:
            clauses.append("lifecycle_state IN (" + ",".join("?" for _ in states) + ")")
            params.extend(states)
        if role is not None:
            clauses.append("role = ?")
            params.append(role)
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT * FROM coord_agents WHERE " + " AND ".join(clauses) + " ORDER BY registered_at ASC",
                tuple(params),
            )
        return [_decode("agents", row) for row in rows]  # type: ignore[misc]

    def heartbeat_agent(
        self,
        engagement_id: str,
        agent_id: str,
        *,
        session_id: str | None = None,
        resource_usage: dict[str, Any] | None = None,
        current_task_id: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Liveness heartbeat only — it never resets ``last_progress_at``."""
        stamp = self.now(now)
        with self._tx(True) as tx:
            agent = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
            if not agent:
                return None
            usage = loads(agent.get("resource_usage"), {})
            if resource_usage:
                usage.update(resource_usage)
            tx.run(
                "UPDATE coord_agents SET last_heartbeat_at = ?, heartbeat_sequence = heartbeat_sequence + 1, "
                "session_id = COALESCE(?, session_id), resource_usage = ?, "
                "current_task_id = COALESCE(?, current_task_id) "
                "WHERE engagement_id = ? AND agent_id = ?",
                (stamp, session_id, dumps(usage), current_task_id, engagement_id, agent_id),
            )
            self.emit_event(
                tx,
                org_id=str(agent["org_id"]),
                engagement_id=engagement_id,
                event_type=EV_AGENT_HEARTBEAT,
                now=stamp,
                agent_id=agent_id,
                payload={"sequence": int(agent.get("heartbeat_sequence") or 0) + 1},
            )
            row = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
        return _decode("agents", row)

    def record_agent_progress(
        self,
        engagement_id: str,
        agent_id: str,
        *,
        note: str = "",
        evidence: bool = False,
        task_id: str | None = None,
        now: float | None = None,
    ) -> bool:
        stamp = self.now(now)
        with self._tx(True) as tx:
            agent = tx.one(
                "SELECT org_id FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
            if not agent:
                return False
            self._touch_agent_progress_tx(
                tx,
                engagement_id=engagement_id,
                agent_id=agent_id,
                now=stamp,
                task_id=task_id,
                evidence=evidence,
                note=note,
            )
            self.emit_event(
                tx,
                org_id=str(agent["org_id"]),
                engagement_id=engagement_id,
                event_type=EV_AGENT_PROGRESS,
                now=stamp,
                agent_id=agent_id,
                task_id=task_id or "",
                payload={"note": note[:200], "evidence": bool(evidence)},
            )
        return True

    def set_agent_lifecycle(
        self,
        engagement_id: str,
        agent_id: str,
        target: str,
        *,
        reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any] | None:
        from coordination.models import validate_agent_transition

        stamp = self.now(now)
        with self._tx(True) as tx:
            agent = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
            if not agent:
                return None
            current = str(agent["lifecycle_state"])
            if current == str(target):
                return _decode("agents", agent)
            validate_agent_transition(current, target)
            terminated = stamp if str(target) in (
                AgentLifecycle.TERMINATED.value,
                AgentLifecycle.COMPLETED.value,
            ) else None
            tx.run(
                "UPDATE coord_agents SET lifecycle_state = ?, terminated_at = COALESCE(?, terminated_at) "
                "WHERE engagement_id = ? AND agent_id = ?",
                (str(target), terminated, engagement_id, agent_id),
            )
            event_type = EV_AGENT_LIFECYCLE
            if str(target) == AgentLifecycle.STAGNANT.value:
                event_type = EV_AGENT_STAGNANT
            elif str(target) == AgentLifecycle.FAILED.value:
                event_type = EV_AGENT_FAILED
            elif str(target) == AgentLifecycle.RECOVERING.value:
                event_type = EV_AGENT_RECOVERED
            self.emit_event(
                tx,
                org_id=str(agent["org_id"]),
                engagement_id=engagement_id,
                event_type=event_type,
                now=stamp,
                agent_id=agent_id,
                payload={"from": current, "to": str(target), "reason": reason[:300]},
            )
            row = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
        return _decode("agents", row)

    def set_agent_cancellation(
        self,
        engagement_id: str,
        agent_id: str,
        state: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        stamp = self.now(now)
        with self._tx(True) as tx:
            agent = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
            if not agent:
                return None
            tx.run(
                "UPDATE coord_agents SET cancellation_state = ? WHERE engagement_id = ? AND agent_id = ?",
                (str(state), engagement_id, agent_id),
            )
            self.emit_event(
                tx,
                org_id=str(agent["org_id"]),
                engagement_id=engagement_id,
                event_type=EV_AGENT_CANCELLED,
                now=stamp,
                agent_id=agent_id,
                payload={"state": str(state)},
            )
            row = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
        return _decode("agents", row)

    # ── assistance requests (shared-state, not direct messaging) ───────────

    def create_assistance_request(
        self,
        *,
        org_id: str,
        engagement_id: str,
        task_id: str,
        requesting_agent_id: str,
        required_capability: str,
        description: str,
        evidence_refs: Iterable[str] | None = None,
        expected_deliverable: str = "",
        now: float | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Publish an assistance request AND a claimable follow-up subtask."""
        stamp = self.now(now)
        capability = str(required_capability or "").strip().lower()
        request_id = str(uuid.uuid4())
        with self._tx(True) as tx:
            task = tx.one(
                "SELECT * FROM coord_tasks WHERE task_id = ? AND engagement_id = ?",
                (task_id, engagement_id),
            )
            if not task:
                raise TaskNotFoundError(f"task {task_id!r} does not exist")
            refs = [str(r) for r in (evidence_refs or []) if str(r)]
            parent = _decode("tasks", task) or dict(task)
            parent_outcomes = list(parent.get("required_outcomes") or [])
            title = f"Assistance: {capability or 'investigation'} for {task['title']}"[:200]
            dedupe = "assist:" + hashlib.sha256(
                f"{task_id}|{capability}|{_norm_text(description)}|{requesting_agent_id}".encode()
            ).hexdigest()[:32]
            follow_up, created = self._create_task_tx(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                title=title,
                description=description,
                task_type="assistance",
                objective_id=task.get("objective_id"),
                parent_task_id=task_id,
                required_capabilities=[capability] if capability else [],
                priority=int(task.get("priority") or 0) + 1,
                created_by_agent_id=requesting_agent_id,
                completion_conditions=[
                    {"type": "contract_result_valid"},
                    {"type": "field_required", "field": "deliverable_summary"},
                ],
                required_deliverables=["deliverable_summary"],
                required_evidence=0,
                max_retries=int(task.get("max_retries") or self.limits.max_retries),
                retry_policy={},
                targets=[],
                dedupe_key=dedupe,
                collaborative=False,
                origin_note_id=None,
                origin_event="assistance_request",
                dependencies=[],
                now=stamp,
                enforce_limits=True,
                contract_version="1.0",
                result_schema="argus.specialist_result.v1",
                work_kind="specialist",
                required_outcomes=parent_outcomes,
            )
            if not created:
                existing_request = tx.one(
                    "SELECT * FROM coord_assistance_requests WHERE engagement_id = ? "
                    "AND follow_up_task_id = ? AND requesting_agent_id = ? AND status <> ? "
                    "ORDER BY created_at ASC LIMIT 1",
                    (
                        engagement_id,
                        follow_up["task_id"],
                        requesting_agent_id,
                        AssistanceStatus.CANCELLED.value,
                    ),
                )
                if existing_request:
                    return _decode("assistance", existing_request), _decode("tasks", follow_up)  # type: ignore[return-value]
            tx.run(
                "INSERT INTO coord_assistance_requests "
                "(request_id, org_id, engagement_id, task_id, requesting_agent_id, required_capability, "
                " description, evidence_refs, expected_deliverable, status, created_at, follow_up_task_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request_id,
                    org_id,
                    engagement_id,
                    task_id,
                    requesting_agent_id,
                    capability,
                    description,
                    dumps(refs),
                    expected_deliverable,
                    AssistanceStatus.OPEN.value,
                    stamp,
                    follow_up["task_id"],
                ),
            )
            tx.run(
                "UPDATE coord_tasks SET assistance_request_id = ?, wait_reason = COALESCE(wait_reason, 'assistance_requested') "
                "WHERE task_id = ? AND engagement_id = ?",
                (request_id, task_id, engagement_id),
            )
            self.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type=EV_TASK_ASSISTANCE_REQUESTED,
                now=stamp,
                agent_id=requesting_agent_id,
                task_id=task_id,
                payload={
                    "request_id": request_id,
                    "required_capability": capability,
                    "follow_up_task_id": follow_up["task_id"],
                },
            )
            request_row = tx.one(
                "SELECT * FROM coord_assistance_requests WHERE request_id = ?", (request_id,)
            )
        decoded_request = _decode("assistance", request_row)
        if decoded_request is not None:
            decoded_request["follow_up_task_created"] = created
        return decoded_request, follow_up  # type: ignore[return-value]

    def list_assistance_requests(
        self,
        engagement_id: str,
        *,
        status: str | None = AssistanceStatus.OPEN.value,
        required_capability: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(str(status))
        if required_capability:
            clauses.append("required_capability = ?")
            params.append(str(required_capability).strip().lower())
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT * FROM coord_assistance_requests WHERE "
                + " AND ".join(clauses)
                + " ORDER BY created_at ASC LIMIT ?",
                tuple(params) + (_bound_limit(limit, 100),),
            )
        return [_decode("assistance", row) for row in rows]  # type: ignore[misc]

    def get_assistance_request(self, request_id: str, *, engagement_id: str | None = None) -> dict[str, Any] | None:
        with self._tx(False) as tx:
            if engagement_id is None:
                row = tx.one("SELECT * FROM coord_assistance_requests WHERE request_id = ?", (request_id,))
            else:
                row = tx.one(
                    "SELECT * FROM coord_assistance_requests WHERE request_id = ? AND engagement_id = ?",
                    (request_id, engagement_id),
                )
        return _decode("assistance", row)

    def claim_assistance_request(
        self,
        request_id: str,
        *,
        engagement_id: str,
        org_id: str,
        agent_id: str,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        stamp = self.now(now)
        with self._tx(True) as tx:
            request = tx.one(
                "SELECT * FROM coord_assistance_requests WHERE request_id = ? AND engagement_id = ? AND org_id = ?",
                (request_id, engagement_id, org_id),
            )
            if not request:
                return None
            if str(request["status"]) != AssistanceStatus.OPEN.value:
                return _decode("assistance", request)
            tx.run(
                "UPDATE coord_assistance_requests SET status = ?, claimed_by = ?, claimed_at = ? "
                "WHERE request_id = ? AND status = ?",
                (AssistanceStatus.CLAIMED.value, agent_id, stamp, request_id, AssistanceStatus.OPEN.value),
            )
            row = tx.one("SELECT * FROM coord_assistance_requests WHERE request_id = ?", (request_id,))
        return _decode("assistance", row)

    # ── misc read helpers used by observability / commander ────────────────

    def count_agents(self, engagement_id: str, *, lifecycle_states: Iterable[str] | None = None) -> int:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        states = [str(s) for s in (lifecycle_states or []) if str(s)]
        if states:
            clauses.append("lifecycle_state IN (" + ",".join("?" for _ in states) + ")")
            params.extend(states)
        with self._tx(False) as tx:
            row = tx.one(
                "SELECT COUNT(*) AS n FROM coord_agents WHERE " + " AND ".join(clauses),
                tuple(params),
            )
        return int(row["n"]) if row else 0

    def list_dependencies(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._tx(False) as tx:
            rows = tx.all(
                "SELECT task_id, depends_on_task_id, dependency_kind FROM coord_task_dependencies "
                "WHERE engagement_id = ? ORDER BY task_id",
                (engagement_id,),
            )
        return [dict(r) for r in rows]

    def set_note_graph_ref(
        self, note_id: str, *, engagement_id: str, graph_ref: str
    ) -> dict[str, Any] | None:
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_notes SET graph_ref = ? WHERE note_id = ? AND engagement_id = ?",
                (graph_ref, note_id, engagement_id),
            )
            row = tx.one(
                "SELECT * FROM coord_notes WHERE note_id = ? AND engagement_id = ?",
                (note_id, engagement_id),
            )
        return _decode("notes", row)

    def claim_assistance_for_follow_up(
        self, *, engagement_id: str, follow_up_task_id: str, agent_id: str, now: float | None = None
    ) -> dict[str, Any] | None:
        """Mark the assistance request behind a claimed follow-up task as CLAIMED."""
        stamp = self.now(now)
        with self._tx(True) as tx:
            request = tx.one(
                "SELECT * FROM coord_assistance_requests WHERE engagement_id = ? "
                "AND follow_up_task_id = ?",
                (engagement_id, follow_up_task_id),
            )
            if not request:
                return None
            if str(request["status"]) == AssistanceStatus.OPEN.value:
                tx.run(
                    "UPDATE coord_assistance_requests SET status = ?, claimed_by = ?, claimed_at = ? "
                    "WHERE request_id = ?",
                    (
                        AssistanceStatus.CLAIMED.value,
                        agent_id,
                        stamp,
                        request["request_id"],
                    ),
                )
                request = tx.one(
                    "SELECT * FROM coord_assistance_requests WHERE request_id = ?",
                    (request["request_id"],),
                )
        return _decode("assistance", request)

    def record_agent_failure(
        self, engagement_id: str, agent_id: str, *, now: float | None = None
    ) -> dict[str, Any] | None:
        """Increment an agent's failure counter (supervision bookkeeping)."""
        del now  # failure counters are not time-scoped
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_agents SET failure_count = failure_count + 1 "
                "WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
            row = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
        return _decode("agents", row)

    def record_agent_retry(
        self, engagement_id: str, agent_id: str, *, now: float | None = None
    ) -> dict[str, Any] | None:
        """Increment an agent's retry counter (supervision bookkeeping)."""
        del now
        with self._tx(True) as tx:
            tx.run(
                "UPDATE coord_agents SET retry_count = retry_count + 1 "
                "WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
            row = tx.one(
                "SELECT * FROM coord_agents WHERE engagement_id = ? AND agent_id = ?",
                (engagement_id, agent_id),
            )
        return _decode("agents", row)

    def record_security_rejection(
        self,
        *,
        org_id: str,
        engagement_id: str,
        agent_id: str,
        code: str,
        detail: str = "",
        now: float | None = None,
    ) -> int:
        """Append an audit event for a refused coordination operation (best effort)."""
        from utils.logging_utils import redact_string

        stamp = self.now(now)
        with self._tx(True) as tx:
            return self.emit_event(
                tx,
                org_id=str(org_id or ""),
                engagement_id=str(engagement_id or ""),
                event_type=EV_SECURITY_REJECTION,
                now=stamp,
                agent_id=str(agent_id or ""),
                payload={
                    "code": str(code or "denied"),
                    "detail": redact_string(str(detail or ""))[:500],
                },
            )

    # END_MARKER



