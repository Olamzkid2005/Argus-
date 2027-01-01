"""Durable record of engagement closeout attempts.

Phase 7 closeout has to be *visible and recoverable*, which needs a record that
outlives the process: which engagement was closed, from what execution outcome,
which teardown steps ran, which failed and why. Without it a failed cleanup is
indistinguishable from a cleanup that never happened.

Shape of the record:

* one row per ``(engagement_id, run_key)``. The default run key is ``final``, so
  a retried closeout *updates* the same row instead of appending a duplicate
  audit trail. A caller that wants separate attempts (for example "abandoned-run
  sweep") passes its own key;
* ``status`` is the **cleanup** status and nothing else: ``in_progress``,
  ``completed``, ``partial`` or ``failed``. It never claims the assessment
  succeeded;
* ``outcome`` is the **execution** outcome the caller reported (``completed``,
  ``failed``, ``cancelled``, ``interrupted``, ``unknown``). Cancellation stays
  visible as cancellation in the durable record;
* ``steps`` is a list of per-resource results, each with a name, status and
  detail. ``problems`` is the flat list a reader can alert on.

Two backends exist for the same reason the continuity journal has two: a local
run has no PostgreSQL engagement, and connecting would fail with a schema error
instead of saying what is actually wrong. Selection follows
``agent.continuity_repository`` exactly.

No secrets are stored here: step details are identifiers, counts and reasons.
The workspace and artifact stores remain the systems that hold evidence.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

STATUS_IN_PROGRESS = "in_progress"
STATUS_COMPLETED = "completed"
STATUS_PARTIAL = "partial"
STATUS_FAILED = "failed"

STATUSES: frozenset[str] = frozenset(
    {STATUS_IN_PROGRESS, STATUS_COMPLETED, STATUS_PARTIAL, STATUS_FAILED}
)

#: Execution outcomes a caller may report. Deliberately separate from cleanup
#: status: `outcome=cancelled` with `status=completed` means "cleanup finished
#: after a cancellation", which is not a successful assessment.
OUTCOMES: frozenset[str] = frozenset(
    {"completed", "failed", "cancelled", "interrupted", "unknown"}
)

DEFAULT_RUN_KEY = "final"


class CloseoutUnavailable(RuntimeError):
    """The closeout record could not be read or written."""


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class CloseoutRecord:
    """One closeout attempt for one engagement."""

    engagement_id: str
    run_key: str = DEFAULT_RUN_KEY
    outcome: str = "unknown"
    reason: str = ""
    status: str = STATUS_IN_PROGRESS
    steps: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    error: str = ""
    id: str = ""

    @property
    def complete(self) -> bool:
        return self.status == STATUS_COMPLETED

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "engagement_id": self.engagement_id,
            "run_key": self.run_key,
            "outcome": self.outcome,
            "reason": self.reason,
            "status": self.status,
            "steps": list(self.steps),
            "problems": list(self.problems),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
        }


def _validate(engagement_id: str, run_key: str, outcome: str, status: str) -> None:
    if not str(engagement_id or "").strip():
        raise ValueError("closeout requires an engagement id")
    if not str(run_key or "").strip():
        raise ValueError("closeout requires a run key")
    if outcome not in OUTCOMES:
        raise ValueError(
            f"unknown closeout outcome {outcome!r}; expected one of {sorted(OUTCOMES)}"
        )
    if status not in STATUSES:
        raise ValueError(
            f"unknown closeout status {status!r}; expected one of {sorted(STATUSES)}"
        )


# --- store interface --------------------------------------------------------


class CloseoutStore:
    """Read/write closeout records. Backends implement the same contract."""

    backend = "unknown"

    def begin(self, record: CloseoutRecord) -> CloseoutRecord:
        """Insert a record, or return the existing one for this run key."""
        raise NotImplementedError

    def finish(self, record: CloseoutRecord) -> CloseoutRecord:
        raise NotImplementedError

    def latest(self, engagement_id: str) -> CloseoutRecord | None:
        raise NotImplementedError

    def get(self, engagement_id: str, run_key: str) -> CloseoutRecord | None:
        raise NotImplementedError

    def history(self, engagement_id: str, limit: int = 10) -> list[CloseoutRecord]:
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - only SQLite holds a handle
        return None


def _from_row(row: Any) -> CloseoutRecord:
    """Build a record from a row whose column order is the SELECT below."""
    (
        record_id,
        engagement_id,
        run_key,
        outcome,
        reason,
        status,
        steps,
        problems,
        started_at,
        finished_at,
        error,
    ) = row
    return CloseoutRecord(
        id=str(record_id),
        engagement_id=str(engagement_id),
        run_key=str(run_key),
        outcome=str(outcome),
        reason=str(reason or ""),
        status=str(status),
        steps=_as_list(steps),
        problems=[str(item) for item in _as_list(problems)],
        started_at=str(started_at or ""),
        finished_at=str(finished_at or ""),
        error=str(error or ""),
    )


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return []
        return parsed if isinstance(parsed, list) else []
    return list(value)


_COLUMNS = (
    "id, engagement_id, run_key, outcome, reason, status, steps, problems, "
    "started_at, finished_at, error"
)


# --- PostgreSQL -------------------------------------------------------------


class PostgresCloseoutStore(CloseoutStore):
    backend = "postgres"

    def begin(self, record: CloseoutRecord) -> CloseoutRecord:
        from database.connection import db_cursor

        _validate(record.engagement_id, record.run_key, record.outcome, record.status)
        started_at = record.started_at or _now_iso()
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO engagement_closeouts
                        (engagement_id, run_key, outcome, reason, status, steps,
                         problems, started_at)
                    VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                    ON CONFLICT (engagement_id, run_key) DO NOTHING
                    """,
                    (
                        record.engagement_id,
                        record.run_key,
                        record.outcome,
                        record.reason,
                        record.status,
                        json.dumps(record.steps),
                        json.dumps(record.problems),
                        started_at,
                    ),
                )
        except Exception as exc:  # noqa: BLE001 — surfaced as unavailable
            raise CloseoutUnavailable(f"could not start closeout record: {exc}") from exc
        existing = self.get(record.engagement_id, record.run_key)
        if existing is None:  # pragma: no cover - insert+select in one transaction
            raise CloseoutUnavailable("closeout record was not persisted")
        return existing

    def finish(self, record: CloseoutRecord) -> CloseoutRecord:
        from database.connection import db_cursor

        _validate(record.engagement_id, record.run_key, record.outcome, record.status)
        finished_at = record.finished_at or _now_iso()
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE engagement_closeouts
                    SET outcome = %s, reason = %s, status = %s, steps = %s::jsonb,
                        problems = %s::jsonb, finished_at = %s, error = %s
                    WHERE engagement_id = %s AND run_key = %s
                    """,
                    (
                        record.outcome,
                        record.reason,
                        record.status,
                        json.dumps(record.steps),
                        json.dumps(record.problems),
                        finished_at,
                        record.error,
                        record.engagement_id,
                        record.run_key,
                    ),
                )
        except Exception as exc:  # noqa: BLE001
            raise CloseoutUnavailable(f"could not finish closeout record: {exc}") from exc
        return record

    def get(self, engagement_id: str, run_key: str) -> CloseoutRecord | None:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT {_COLUMNS} FROM engagement_closeouts "
                    "WHERE engagement_id = %s AND run_key = %s",
                    (engagement_id, run_key),
                )
                row = cursor.fetchone()
        except Exception as exc:  # noqa: BLE001
            raise CloseoutUnavailable(f"could not read closeout record: {exc}") from exc
        return _from_row(row) if row else None

    def latest(self, engagement_id: str) -> CloseoutRecord | None:
        records = self.history(engagement_id, limit=1)
        return records[0] if records else None

    def history(self, engagement_id: str, limit: int = 10) -> list[CloseoutRecord]:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT {_COLUMNS} FROM engagement_closeouts "
                    "WHERE engagement_id = %s ORDER BY started_at DESC LIMIT %s",
                    (engagement_id, int(limit)),
                )
                rows = cursor.fetchall()
        except Exception as exc:  # noqa: BLE001
            raise CloseoutUnavailable(f"could not read closeout history: {exc}") from exc
        return [_from_row(row) for row in rows]


# --- SQLite ----------------------------------------------------------------

_SQLITE_TABLE = "engagement_closeouts"

_SQLITE_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS {_SQLITE_TABLE} (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    run_key TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    steps TEXT NOT NULL DEFAULT '[]',
    problems TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    UNIQUE (engagement_id, run_key)
);
"""


class SQLiteCloseoutStore(CloseoutStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self._path = db_path or default_local_closeout_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self._path, check_same_thread=False, timeout=10.0
            )
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SQLITE_SCHEMA)
            self._conn.commit()
        except sqlite3.Error as exc:
            raise CloseoutUnavailable(
                f"could not open closeout store at {self._path}: {exc}"
            ) from exc

    def begin(self, record: CloseoutRecord) -> CloseoutRecord:
        _validate(record.engagement_id, record.run_key, record.outcome, record.status)
        record_id = record.id or str(uuid.uuid4())
        started_at = record.started_at or _now_iso()
        with self._lock:
            try:
                self._conn.execute(
                    f"""
                    INSERT INTO {_SQLITE_TABLE}
                        (id, engagement_id, run_key, outcome, reason, status, steps,
                         problems, started_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (engagement_id, run_key) DO NOTHING
                    """,
                    (
                        record_id,
                        record.engagement_id,
                        record.run_key,
                        record.outcome,
                        record.reason,
                        record.status,
                        json.dumps(record.steps),
                        json.dumps(record.problems),
                        started_at,
                    ),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                raise CloseoutUnavailable(
                    f"could not start closeout record: {exc}"
                ) from exc
        existing = self.get(record.engagement_id, record.run_key)
        if existing is None:  # pragma: no cover
            raise CloseoutUnavailable("closeout record was not persisted")
        return existing

    def finish(self, record: CloseoutRecord) -> CloseoutRecord:
        _validate(record.engagement_id, record.run_key, record.outcome, record.status)
        finished_at = record.finished_at or _now_iso()
        with self._lock:
            try:
                self._conn.execute(
                    f"""
                    UPDATE {_SQLITE_TABLE}
                    SET outcome = ?, reason = ?, status = ?, steps = ?,
                        problems = ?, finished_at = ?, error = ?
                    WHERE engagement_id = ? AND run_key = ?
                    """,
                    (
                        record.outcome,
                        record.reason,
                        record.status,
                        json.dumps(record.steps),
                        json.dumps(record.problems),
                        finished_at,
                        record.error,
                        record.engagement_id,
                        record.run_key,
                    ),
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                raise CloseoutUnavailable(
                    f"could not finish closeout record: {exc}"
                ) from exc
        return record

    def get(self, engagement_id: str, run_key: str) -> CloseoutRecord | None:
        with self._lock:
            try:
                row = self._conn.execute(
                    f"SELECT {_COLUMNS} FROM {_SQLITE_TABLE} "
                    "WHERE engagement_id = ? AND run_key = ?",
                    (engagement_id, run_key),
                ).fetchone()
            except sqlite3.Error as exc:
                raise CloseoutUnavailable(
                    f"could not read closeout record: {exc}"
                ) from exc
        return _from_row(row) if row else None

    def latest(self, engagement_id: str) -> CloseoutRecord | None:
        records = self.history(engagement_id, limit=1)
        return records[0] if records else None

    def history(self, engagement_id: str, limit: int = 10) -> list[CloseoutRecord]:
        with self._lock:
            try:
                rows = self._conn.execute(
                    f"SELECT {_COLUMNS} FROM {_SQLITE_TABLE} "
                    "WHERE engagement_id = ? ORDER BY started_at DESC LIMIT ?",
                    (engagement_id, int(limit)),
                ).fetchall()
            except sqlite3.Error as exc:
                raise CloseoutUnavailable(
                    f"could not read closeout history: {exc}"
                ) from exc
        return [_from_row(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:  # pragma: no cover - best effort
                pass


# --- selection --------------------------------------------------------------


def default_local_closeout_path() -> str:
    """Where a local-mode closeout record lives when no path is configured."""
    explicit = os.getenv("ARGUS_CLOSEOUT_DB") or os.getenv("ARGUS_LOCAL_DB")
    if explicit:
        return explicit
    try:
        from utils.argus_paths import argus_data_dir

        directory = argus_data_dir() / "assessments"
        directory.mkdir(parents=True, exist_ok=True)
        return str(directory / "assessments.db")
    except OSError:
        return ":memory:"


def postgres_available() -> bool:
    from database.connection import local_mode_active

    if local_mode_active():
        return False
    return bool(os.getenv("DATABASE_URL"))


_store: CloseoutStore | None = None
_store_lock = threading.Lock()


def get_closeout_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> CloseoutStore:
    """Return the process-wide closeout store.

    ``db_path``/``force_backend`` bypass the cache so tests never inherit a store
    pointed at another database.
    """
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        if backend == "postgres":
            return PostgresCloseoutStore()
        return SQLiteCloseoutStore(db_path)
    global _store
    with _store_lock:
        if _store is None:
            _store = (
                SQLiteCloseoutStore() if backend == "sqlite" else PostgresCloseoutStore()
            )
            logger.debug("Engagement closeout store backend: %s", _store.backend)
        return _store


def reset_closeout_store() -> None:
    """Drop the process-wide store (tests, or switching backend)."""
    global _store
    with _store_lock:
        if _store is not None:
            try:
                _store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _store = None
