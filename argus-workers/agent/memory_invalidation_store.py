"""Append-only record of invalidation decisions (Phase 3).

``memory_invalidation.py`` decides; this module remembers the decision. The
distinction matters: a decision that only exists in a process is not auditable,
and a decision that can be rewritten is not evidence. Both tables refuse
``UPDATE`` and ``DELETE`` in PostgreSQL, so "this knowledge was invalidated for
this reason, on this evidence" cannot be edited after the fact.

SQLite needs one more guard than PostgreSQL. ``INSERT OR REPLACE`` resolves a
primary-key conflict by deleting the existing row, and that implicit delete
does **not** fire a ``DELETE`` trigger unless ``recursive_triggers`` is on. A
duplicate-key ``BEFORE INSERT`` trigger therefore refuses any insert over an
existing verdict, and the writer inserts with ``WHERE NOT EXISTS`` instead of a
conflict clause, so re-evaluating the same record stays idempotent without ever
entering conflict resolution. Both audit tables have that guard too.

Five properties are enforced here:

* **Idempotent.** The primary key is ``(engagement_id, digest)``, where the
  digest is a canonical hash of the decision (state, reason, entry, evidence,
  policy). Re-evaluating the same memory under the same policy inserts nothing.
  A *different* verdict for the same entry is a new row, never an overwrite, so
  the sequence of verdicts stays visible.
* **Backend-symmetric.** PostgreSQL and SQLite implement the same reads, the
  same conflict behaviour and the same failure mode. Local mode has no
  PostgreSQL, and the invalidation model must work identically there.
* **Fail-closed on read.** An unreadable store raises
  :class:`InvalidationStoreUnavailable`; it never returns an empty list, because
  ``[]`` is a real answer ("no invalidations") and an outage is not.
* **No secrets.** Decisions carry finding identities, hosts and evidence
  references — the same class of data the journal already stores — and never a
  credential.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from agent.continuity_memory import ContinuityUnavailable
from agent.continuity_repository import default_local_journal_path
from agent.memory_invalidation import (
    STATE_INVALIDATED,
    STATE_SUPERSEDED,
    STATE_UNVERIFIABLE,
    STATE_VALID,
    InvalidationDecision,
    InvalidationError,
)

logger = logging.getLogger(__name__)

__all__ = [
    "INVALIDATION_TABLE",
    "MemoryInvalidationStore",
    "RETENTION_TABLE",
    "get_invalidation_store",
    "reset_invalidation_store",
]

INVALIDATION_TABLE = "agent_memory_invalidations"
RETENTION_TABLE = "agent_memory_retention"

#: Every state a stored decision may carry.
_STATES = frozenset({STATE_VALID, STATE_INVALIDATED, STATE_SUPERSEDED, STATE_UNVERIFIABLE})

#: Reasons that may accompany a stored decision. Kept in sync with
#: ``memory_invalidation.INVALIDATION_REASONS`` by the tests.
_REASONS = frozenset(
    {
        "",
        "expired",
        "authorization_changed",
        "disproved",
        "superseded",
        "evidence_missing",
        "unverifiable",
    }
)

_SQLITE_SCHEMA = f"""
    CREATE TABLE IF NOT EXISTS {INVALIDATION_TABLE} (
        engagement_id TEXT NOT NULL,
        digest TEXT NOT NULL,
        entry_kind TEXT NOT NULL,
        entry_key TEXT NOT NULL,
        state TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        sequence INTEGER NOT NULL DEFAULT 0,
        finding_id TEXT NOT NULL DEFAULT '',
        evidence_refs TEXT NOT NULL DEFAULT '[]',
        superseded_by TEXT NOT NULL DEFAULT '',
        recorded_at TEXT NOT NULL DEFAULT '',
        policy_fingerprint TEXT NOT NULL DEFAULT '',
        decided_by TEXT NOT NULL DEFAULT '',
        decided_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (engagement_id, digest)
    );
    CREATE INDEX IF NOT EXISTS idx_{INVALIDATION_TABLE}_entry
        ON {INVALIDATION_TABLE}(engagement_id, entry_kind, entry_key, decided_at DESC);
    CREATE TABLE IF NOT EXISTS {RETENTION_TABLE} (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL,
        action TEXT NOT NULL,
        deleted INTEGER NOT NULL DEFAULT 0,
        kept_sequences TEXT NOT NULL DEFAULT '[]',
        pruned_sequences TEXT NOT NULL DEFAULT '[]',
        reason TEXT NOT NULL DEFAULT '',
        decided_by TEXT NOT NULL DEFAULT '',
        decided_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_{RETENTION_TABLE}_engagement
        ON {RETENTION_TABLE}(engagement_id, decided_at DESC);
    CREATE TRIGGER IF NOT EXISTS {INVALIDATION_TABLE}_no_update
    BEFORE UPDATE ON {INVALIDATION_TABLE}
    BEGIN
        SELECT RAISE(ABORT, '{INVALIDATION_TABLE} is append-only: UPDATE denied');
    END;
    CREATE TRIGGER IF NOT EXISTS {INVALIDATION_TABLE}_no_delete
    BEFORE DELETE ON {INVALIDATION_TABLE}
    BEGIN
        SELECT RAISE(ABORT, '{INVALIDATION_TABLE} is append-only: DELETE denied');
    END;
    CREATE TRIGGER IF NOT EXISTS {INVALIDATION_TABLE}_no_duplicate
    BEFORE INSERT ON {INVALIDATION_TABLE}
    WHEN EXISTS (
        SELECT 1 FROM {INVALIDATION_TABLE}
        WHERE engagement_id = NEW.engagement_id AND digest = NEW.digest
    )
    BEGIN
        SELECT RAISE(ABORT, '{INVALIDATION_TABLE} is append-only: duplicate key denied');
    END;
    CREATE TRIGGER IF NOT EXISTS {RETENTION_TABLE}_no_update
    BEFORE UPDATE ON {RETENTION_TABLE}
    BEGIN
        SELECT RAISE(ABORT, '{RETENTION_TABLE} is append-only: UPDATE denied');
    END;
    CREATE TRIGGER IF NOT EXISTS {RETENTION_TABLE}_no_delete
    BEFORE DELETE ON {RETENTION_TABLE}
    BEGIN
        SELECT RAISE(ABORT, '{RETENTION_TABLE} is append-only: DELETE denied');
    END;
    CREATE TRIGGER IF NOT EXISTS {RETENTION_TABLE}_no_duplicate
    BEFORE INSERT ON {RETENTION_TABLE}
    WHEN EXISTS (SELECT 1 FROM {RETENTION_TABLE} WHERE id = NEW.id)
    BEGIN
        SELECT RAISE(ABORT, '{RETENTION_TABLE} is append-only: duplicate key denied');
    END;
"""


def _now_iso() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat()


def _json_list(value: Any) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        return [str(item) for item in value if str(item)]
    return []


def _decision(row: Mapping[str, Any]) -> InvalidationDecision:
    return InvalidationDecision(
        kind=str(row.get("entry_kind") or ""),
        key=str(row.get("entry_key") or ""),
        state=str(row.get("state") or ""),
        reason=str(row.get("reason") or ""),
        detail=str(row.get("detail") or ""),
        sequence=int(row.get("sequence") or 0),
        finding_id=str(row.get("finding_id") or ""),
        evidence_refs=tuple(_json_list(row.get("evidence_refs"))),
        superseded_by=str(row.get("superseded_by") or ""),
        recorded_at=str(row.get("recorded_at") or ""),
        policy_fingerprint=str(row.get("policy_fingerprint") or ""),
    )


class MemoryInvalidationStore:
    """Durable, append-only invalidation decisions for one process."""

    backend = "abstract"

    def record(
        self,
        engagement_id: str,
        decisions: Sequence[InvalidationDecision],
        *,
        decided_by: str,
        decided_at: str | None = None,
    ) -> int:
        """Append decisions. Returns the number of new rows; repeats insert none."""
        raise NotImplementedError

    def latest(self, engagement_id: str, *, limit: int = 5000) -> list[InvalidationDecision]:
        """Newest stored decision per entry, newest first.

        Returns ``(decisions, truncated)`` semantics through
        :meth:`latest_with_status`; this method raises when the read is capped,
        because a capped read presented as complete is exactly the silent
        partial answer this phase exists to prevent.
        """
        decisions, truncated = self.latest_with_status(engagement_id, limit=limit)
        if truncated:
            raise InvalidationStoreUnavailable(
                f"invalidation history for {engagement_id} exceeds {limit} rows; "
                "the complete set was not read"
            )
        return decisions

    def latest_with_status(
        self, engagement_id: str, *, limit: int = 5000
    ) -> tuple[list[InvalidationDecision], bool]:
        raise NotImplementedError

    def history(
        self, engagement_id: str, *, kind: str = "", key: str = "", limit: int = 200
    ) -> list[dict]:
        """Every stored decision for one entry or engagement, newest first."""
        raise NotImplementedError

    def record_retention(
        self,
        engagement_id: str,
        *,
        action: str,
        deleted: int,
        kept_sequences: Sequence[int],
        pruned_sequences: Sequence[int],
        reason: str,
        decided_by: str,
        decided_at: str | None = None,
    ) -> str:
        raise NotImplementedError

    def retention_history(self, engagement_id: str, *, limit: int = 100) -> list[dict]:
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - only SQLite holds a handle
        return None


class InvalidationStoreUnavailable(ContinuityUnavailable):
    """The invalidation record cannot be read or written right now."""


def _validate(engagement_id: str, decisions: Sequence[InvalidationDecision], decided_by: str) -> None:
    if not str(engagement_id or "").strip():
        raise InvalidationError("invalidation decisions must belong to an engagement")
    if not str(decided_by or "").strip():
        raise InvalidationError("invalidation decisions must name who decided them")
    for decision in decisions:
        if not isinstance(decision, InvalidationDecision):
            raise InvalidationError("decisions must be InvalidationDecision instances")
        if decision.state not in _STATES:
            raise InvalidationError(f"unknown state {decision.state!r}")
        if decision.reason not in _REASONS:
            raise InvalidationError(f"unknown reason {decision.reason!r}")


# --- PostgreSQL -----------------------------------------------------------


class _PostgresInvalidationStore(MemoryInvalidationStore):
    backend = "postgres"

    def record(
        self,
        engagement_id: str,
        decisions: Sequence[InvalidationDecision],
        *,
        decided_by: str,
        decided_at: str | None = None,
    ) -> int:
        from database.connection import db_cursor

        _validate(engagement_id, decisions, decided_by)
        if not decisions:
            return 0
        stamp = decided_at or _now_iso()
        inserted = 0
        try:
            with db_cursor() as cursor:
                for decision in decisions:
                    cursor.execute(
                        f"""
                        INSERT INTO {INVALIDATION_TABLE}
                            (engagement_id, digest, entry_kind, entry_key, state,
                             reason, detail, sequence, finding_id, evidence_refs,
                             superseded_by, recorded_at, policy_fingerprint,
                             decided_by, decided_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb,
                                %s, %s, %s, %s, %s)
                        ON CONFLICT (engagement_id, digest) DO NOTHING
                        """,
                        (
                            engagement_id,
                            decision.digest(),
                            decision.kind,
                            decision.key,
                            decision.state,
                            decision.reason,
                            decision.detail,
                            int(decision.sequence),
                            decision.finding_id,
                            json.dumps(list(decision.evidence_refs)),
                            decision.superseded_by,
                            decision.recorded_at,
                            decision.policy_fingerprint,
                            decided_by,
                            stamp,
                        ),
                    )
                    inserted += max(cursor.rowcount, 0)
        except InvalidationStoreUnavailable:
            raise
        except Exception as exc:
            raise _store_error("write", exc) from exc
        return inserted

    def latest_with_status(
        self, engagement_id: str, *, limit: int = 5000
    ) -> tuple[list[InvalidationDecision], bool]:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"""
                    SELECT DISTINCT ON (entry_kind, entry_key)
                           entry_kind, entry_key, state, reason, detail, sequence,
                           finding_id, evidence_refs, superseded_by, recorded_at,
                           policy_fingerprint
                    FROM {INVALIDATION_TABLE}
                    WHERE engagement_id = %s
                    ORDER BY entry_kind, entry_key, decided_at DESC, created_at DESC
                    """,
                    (engagement_id,),
                )
                columns = [description[0] for description in cursor.description]
                rows = [dict(zip(columns, row, strict=False)) for row in cursor.fetchall()]
        except InvalidationStoreUnavailable:
            raise
        except Exception as exc:
            raise _store_error("read", exc) from exc
        truncated = len(rows) > limit
        return [_decision(row) for row in rows[:limit]], truncated

    def history(
        self, engagement_id: str, *, kind: str = "", key: str = "", limit: int = 200
    ) -> list[dict]:
        from database.connection import db_cursor

        sql = (
            f"SELECT entry_kind, entry_key, state, reason, detail, sequence,"
            f" finding_id, evidence_refs, superseded_by, recorded_at,"
            f" policy_fingerprint, decided_by, decided_at"
            f" FROM {INVALIDATION_TABLE} WHERE engagement_id = %s"
        )
        params: list[Any] = [engagement_id]
        if kind:
            sql += " AND entry_kind = %s"
            params.append(kind)
        if key:
            sql += " AND entry_key = %s"
            params.append(key)
        sql += " ORDER BY decided_at DESC, created_at DESC LIMIT %s"
        params.append(int(limit))
        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(sql, tuple(params))
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row, strict=False)) for row in cursor.fetchall()]
        except Exception as exc:
            raise _store_error("read", exc) from exc

    def record_retention(
        self,
        engagement_id: str,
        *,
        action: str,
        deleted: int,
        kept_sequences: Sequence[int],
        pruned_sequences: Sequence[int],
        reason: str,
        decided_by: str,
        decided_at: str | None = None,
    ) -> str:
        from database.connection import db_cursor

        if action not in ("plan", "prune"):
            raise InvalidationError(f"unknown retention action {action!r}")
        record_id = uuid.uuid4().hex
        stamp = decided_at or _now_iso()
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"""
                    INSERT INTO {RETENTION_TABLE}
                        (id, engagement_id, action, deleted, kept_sequences,
                         pruned_sequences, reason, decided_by, decided_at)
                    VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                    """,
                    (
                        record_id,
                        engagement_id,
                        action,
                        int(deleted),
                        json.dumps([int(item) for item in kept_sequences]),
                        json.dumps([int(item) for item in pruned_sequences]),
                        reason,
                        decided_by,
                        stamp,
                    ),
                )
        except Exception as exc:
            raise _store_error("write", exc) from exc
        return record_id

    def retention_history(self, engagement_id: str, *, limit: int = 100) -> list[dict]:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT id, action, deleted, kept_sequences, pruned_sequences,"
                    f" reason, decided_by, decided_at FROM {RETENTION_TABLE}"
                    f" WHERE engagement_id = %s ORDER BY decided_at DESC, created_at DESC"
                    f" LIMIT %s",
                    (engagement_id, int(limit)),
                )
                columns = [description[0] for description in cursor.description]
                return [dict(zip(columns, row, strict=False)) for row in cursor.fetchall()]
        except Exception as exc:
            raise _store_error("read", exc) from exc


# --- SQLite ---------------------------------------------------------------


class _SQLiteInvalidationStore(MemoryInvalidationStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or default_local_journal_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
            with self._lock:
                self._conn.executescript(_SQLITE_SCHEMA)
        except sqlite3.Error as exc:
            raise InvalidationStoreUnavailable(
                f"could not open the local invalidation record at {self.db_path}: {exc}"
            ) from exc

    def _execute(self, sql: str, params: tuple) -> sqlite3.Cursor:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cursor = self._conn.execute(sql, params)
                self._conn.execute("COMMIT")
                return cursor
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise InvalidationStoreUnavailable(
                    f"could not write the local invalidation record at "
                    f"{self.db_path}: {exc}"
                ) from exc

    def _read(self, sql: str, params: tuple) -> list[sqlite3.Row]:
        with self._lock:
            try:
                self._conn.row_factory = sqlite3.Row
                return self._conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise InvalidationStoreUnavailable(
                    f"could not read the local invalidation record at "
                    f"{self.db_path}: {exc}"
                ) from exc

    def record(
        self,
        engagement_id: str,
        decisions: Sequence[InvalidationDecision],
        *,
        decided_by: str,
        decided_at: str | None = None,
    ) -> int:
        _validate(engagement_id, decisions, decided_by)
        if not decisions:
            return 0
        stamp = decided_at or _now_iso()
        inserted = 0
        for decision in decisions:
            cursor = self._execute(
                f"""
                INSERT INTO {INVALIDATION_TABLE}
                    (engagement_id, digest, entry_kind, entry_key, state, reason,
                     detail, sequence, finding_id, evidence_refs, superseded_by,
                     recorded_at, policy_fingerprint, decided_by, decided_at,
                     created_at)
                SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM {INVALIDATION_TABLE}
                    WHERE engagement_id = ? AND digest = ?
                )
                """,
                (
                    engagement_id,
                    decision.digest(),
                    decision.kind,
                    decision.key,
                    decision.state,
                    decision.reason,
                    decision.detail,
                    int(decision.sequence),
                    decision.finding_id,
                    json.dumps(list(decision.evidence_refs)),
                    decision.superseded_by,
                    decision.recorded_at,
                    decision.policy_fingerprint,
                    decided_by,
                    stamp,
                    stamp,
                    engagement_id,
                    decision.digest(),
                ),
            )
            inserted += max(cursor.rowcount, 0)
        return inserted

    def latest_with_status(
        self, engagement_id: str, *, limit: int = 5000
    ) -> tuple[list[InvalidationDecision], bool]:
        rows = self._read(
            f"SELECT entry_kind, entry_key, state, reason, detail, sequence,"
            f" finding_id, evidence_refs, superseded_by, recorded_at,"
            f" policy_fingerprint, decided_at FROM {INVALIDATION_TABLE}"
            f" WHERE engagement_id = ? ORDER BY decided_at ASC, rowid ASC",
            (engagement_id,),
        )
        newest: dict[tuple[str, str], InvalidationDecision] = {}
        for row in rows:
            record = dict(row)
            newest[(record["entry_kind"], record["entry_key"])] = _decision(record)
        decisions = list(newest.values())
        truncated = len(decisions) > limit
        return decisions[:limit], truncated

    def history(
        self, engagement_id: str, *, kind: str = "", key: str = "", limit: int = 200
    ) -> list[dict]:
        sql = (
            f"SELECT entry_kind, entry_key, state, reason, detail, sequence,"
            f" finding_id, evidence_refs, superseded_by, recorded_at,"
            f" policy_fingerprint, decided_by, decided_at FROM {INVALIDATION_TABLE}"
            " WHERE engagement_id = ?"
        )
        params: list[Any] = [engagement_id]
        if kind:
            sql += " AND entry_kind = ?"
            params.append(kind)
        if key:
            sql += " AND entry_key = ?"
            params.append(key)
        sql += " ORDER BY decided_at DESC, rowid DESC LIMIT ?"
        params.append(int(limit))
        return [dict(row) for row in self._read(sql, tuple(params))]

    def record_retention(
        self,
        engagement_id: str,
        *,
        action: str,
        deleted: int,
        kept_sequences: Sequence[int],
        pruned_sequences: Sequence[int],
        reason: str,
        decided_by: str,
        decided_at: str | None = None,
    ) -> str:
        if action not in ("plan", "prune"):
            raise InvalidationError(f"unknown retention action {action!r}")
        record_id = uuid.uuid4().hex
        stamp = decided_at or _now_iso()
        self._execute(
            f"""
            INSERT INTO {RETENTION_TABLE}
                (id, engagement_id, action, deleted, kept_sequences,
                 pruned_sequences, reason, decided_by, decided_at, created_at)
            SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            WHERE NOT EXISTS (SELECT 1 FROM {RETENTION_TABLE} WHERE id = ?)
            """,
            (
                record_id,
                engagement_id,
                action,
                int(deleted),
                json.dumps([int(item) for item in kept_sequences]),
                json.dumps([int(item) for item in pruned_sequences]),
                reason,
                decided_by,
                stamp,
                stamp,
                record_id,
            ),
        )
        return record_id

    def retention_history(self, engagement_id: str, *, limit: int = 100) -> list[dict]:
        return [
            dict(row)
            for row in self._read(
                f"SELECT id, action, deleted, kept_sequences, pruned_sequences,"
                f" reason, decided_by, decided_at FROM {RETENTION_TABLE}"
                f" WHERE engagement_id = ? ORDER BY decided_at DESC, rowid DESC LIMIT ?",
                (engagement_id, int(limit)),
            )
        ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _store_error(operation: str, exc: BaseException) -> InvalidationStoreUnavailable:
    pgcode = getattr(exc, "pgcode", "") or ""
    if pgcode in ("42P01", "3F000", "42703"):
        return InvalidationStoreUnavailable(
            "the memory invalidation table is missing; apply "
            f"database/migrations/050_memory_invalidation.sql (read failed: {exc})"
        )
    return InvalidationStoreUnavailable(
        f"could not access the memory invalidation record ({operation}): {exc}"
    )


_store: MemoryInvalidationStore | None = None
_store_lock = threading.Lock()


def get_invalidation_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> MemoryInvalidationStore:
    """Return the invalidation store matching the journal's backend choice."""
    from agent.continuity_repository import postgres_available

    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        if backend == "postgres":
            return _PostgresInvalidationStore()
        return _SQLiteInvalidationStore(db_path)
    global _store
    with _store_lock:
        if _store is None:
            _store = (
                _PostgresInvalidationStore()
                if backend == "postgres"
                else _SQLiteInvalidationStore()
            )
        return _store


def reset_invalidation_store() -> None:
    """Drop the process-wide store (tests, or switching backend)."""
    global _store
    with _store_lock:
        if _store is not None and _store.backend == "sqlite":
            try:
                _store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _store = None
