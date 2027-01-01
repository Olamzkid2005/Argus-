"""Persistent metric counters shared by PostgreSQL and local SQLite (P0.3).

``metrics.increment_counter`` was imported by several call sites but never
defined, so every emission failed with an ``ImportError`` that callers
swallowed. This module restores the operation with one atomic upsert per
backend:

* PostgreSQL: ``metric_counters`` (migration 056), incremented inside the
  database with ``ON CONFLICT ... DO UPDATE SET value = value + EXCLUDED.value``
  so concurrent workers cannot lose an increment.
* SQLite (local mode): the same table in the local assessments database,
  updated inside ``BEGIN IMMEDIATE`` with a busy timeout so concurrent threads
  and processes serialize instead of dropping updates.

Persistence failures are logged and raised as :class:`MetricPersistenceError`.
Callers that treat telemetry as best-effort keep their existing try/except;
callers and tests that need to observe a failure can catch the error.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any, Literal

logger = logging.getLogger(__name__)

BackendName = Literal["auto", "postgres", "sqlite"]

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_TAG_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_SCALAR_TYPES = (str, int, float, bool, type(None))

_MEMORY_LOCK = threading.Lock()
_MEMORY_CONN: sqlite3.Connection | None = None

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS metric_counters (
    name TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '',
    value INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (name, tags)
)
"""


class MetricPersistenceError(RuntimeError):
    """Raised when a counter update cannot be persisted."""


class CounterIdentifierError(ValueError):
    """Raised when a counter name, amount or tag set is invalid."""


def _validate_name(name: Any) -> str:
    if not isinstance(name, str) or not name.strip():
        raise CounterIdentifierError("counter name must be a non-empty string")
    text = name.strip()
    if not _NAME_RE.match(text):
        raise CounterIdentifierError(
            "counter name must start with an alphanumeric character and contain "
            "only letters, digits, '_', '.', ':' or '-' (max 128 characters)"
        )
    return text


def _validate_amount(amount: Any) -> int:
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise CounterIdentifierError("counter increment must be an integer")
    if amount < 0:
        raise CounterIdentifierError("counter increment cannot be negative")
    return amount


def _canonical_tags(tags: dict[str, Any] | None) -> str:
    if tags is None:
        return ""
    if not isinstance(tags, dict):
        raise CounterIdentifierError("counter tags must be a mapping")
    normalized: dict[str, Any] = {}
    for key, value in tags.items():
        if not isinstance(key, str) or not _TAG_KEY_RE.match(key):
            raise CounterIdentifierError(
                "tag keys must be alphanumeric identifiers (max 64 characters)"
            )
        if not isinstance(value, _SCALAR_TYPES):
            raise CounterIdentifierError(
                f"tag value for {key!r} must be a scalar value"
            )
        normalized[key] = value
    if not normalized:
        return ""
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), default=str)


def default_local_db_path() -> str:
    """Path of the local SQLite database used by local mode.

    Mirrors the convention used by the SPEC store, continuity journal and
    closeout store: ``ARGUS_LOCAL_DB`` wins, then
    ``~/.argus/assessments/assessments.db``.
    """
    explicit = os.getenv("ARGUS_LOCAL_DB")
    if explicit:
        return explicit
    from utils.argus_paths import argus_data_dir

    return str(argus_data_dir() / "assessments" / "assessments.db")


def _resolve_backend(backend: BackendName, db_path: str | None) -> BackendName:
    if backend not in ("auto", "postgres", "sqlite"):
        raise CounterIdentifierError(
            f"unknown counter backend {backend!r}; expected auto, postgres or sqlite"
        )
    if backend != "auto":
        return backend
    if (
        db_path
        or os.getenv("ARGUS_LOCAL_DB")
        or os.getenv("ARGUS_LOCAL_MODE", "").lower() in ("1", "true")
        or not os.getenv("DATABASE_URL")
    ):
        return "sqlite"
    return "postgres"


def _connect_sqlite(path: str) -> sqlite3.Connection:
    if path == ":memory:":
        global _MEMORY_CONN
        with _MEMORY_LOCK:
            if _MEMORY_CONN is None:
                _MEMORY_CONN = sqlite3.connect(
                    ":memory:", timeout=30.0, isolation_level=None
                )
            conn = _MEMORY_CONN
        return conn
    target = Path(path).expanduser()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise MetricPersistenceError(
            f"could not create counter database directory {target.parent}: {exc}"
        ) from exc
    try:
        return sqlite3.connect(
            str(target), timeout=30.0, isolation_level=None
        )
    except sqlite3.Error as exc:
        raise MetricPersistenceError(
            f"could not open counter database {target}: {exc}"
        ) from exc


def _increment_sqlite(path: str, name: str, tags: str, amount: int) -> int:
    if path == ":memory:":
        global _MEMORY_LOCK
        with _MEMORY_LOCK:
            return _increment_sqlite_locked(path, name, tags, amount)
    return _increment_sqlite_locked(path, name, tags, amount)


def _increment_sqlite_locked(path: str, name: str, tags: str, amount: int) -> int:
    conn = _connect_sqlite(path)
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute(_SQLITE_SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                INSERT INTO metric_counters (name, tags, value, updated_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(name, tags) DO UPDATE SET
                    value = metric_counters.value + excluded.value,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (name, tags, amount),
            )
            row = conn.execute(
                "SELECT value FROM metric_counters WHERE name = ? AND tags = ?",
                (name, tags),
            ).fetchone()
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return int(row[0]) if row else amount
    except MetricPersistenceError:
        raise
    except sqlite3.Error as exc:
        logger.error(
            "metric counter %s could not be incremented in sqlite: %s", name, exc
        )
        raise MetricPersistenceError(
            f"could not increment metric counter {name!r} in SQLite: {exc}"
        ) from exc
    finally:
        if path != ":memory:":
            conn.close()


def _get_sqlite(path: str, name: str, tags: str) -> int:
    if path == ":memory:":
        with _MEMORY_LOCK:
            return _get_sqlite_unlocked(path, name, tags)
    return _get_sqlite_unlocked(path, name, tags)


def _get_sqlite_unlocked(path: str, name: str, tags: str) -> int:
    conn = _connect_sqlite(path)
    try:
        conn.execute(_SQLITE_SCHEMA)
        row = conn.execute(
            "SELECT value FROM metric_counters WHERE name = ? AND tags = ?",
            (name, tags),
        ).fetchone()
        return int(row[0]) if row else 0
    except sqlite3.Error as exc:
        logger.error("metric counter %s could not be read from sqlite: %s", name, exc)
        raise MetricPersistenceError(
            f"could not read metric counter {name!r} from SQLite: {exc}"
        ) from exc
    finally:
        if path != ":memory:":
            conn.close()


def _increment_postgres(name: str, tags: str, amount: int) -> int:
    from database.connection import db_cursor

    try:
        with db_cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO metric_counters (name, tags, value, updated_at)
                VALUES (%s, %s, %s, NOW())
                ON CONFLICT (name, tags) DO UPDATE SET
                    value = metric_counters.value + EXCLUDED.value,
                    updated_at = NOW()
                RETURNING value
                """,
                (name, tags, amount),
            )
            row = cursor.fetchone()
            return int(row[0]) if row else amount
    except Exception as exc:
        logger.error(
            "metric counter %s could not be incremented in postgres: %s", name, exc
        )
        raise MetricPersistenceError(
            f"could not increment metric counter {name!r} in PostgreSQL: {exc}"
        ) from exc


def _get_postgres(name: str, tags: str) -> int:
    from database.connection import db_cursor

    try:
        with db_cursor() as cursor:
            cursor.execute(
                "SELECT value FROM metric_counters WHERE name = %s AND tags = %s",
                (name, tags),
            )
            row = cursor.fetchone()
            return int(row[0]) if row else 0
    except Exception as exc:
        logger.error("metric counter %s could not be read from postgres: %s", name, exc)
        raise MetricPersistenceError(
            f"could not read metric counter {name!r} from PostgreSQL: {exc}"
        ) from exc


def increment_counter(
    name: str,
    amount: int = 1,
    *,
    tags: dict[str, Any] | None = None,
    backend: BackendName = "auto",
    db_path: str | None = None,
) -> int:
    """Atomically increment one persistent counter and return its new value.

    Args:
        name: Counter identifier (letters, digits, ``_ . : -``).
        amount: Non-negative integer increment (default 1).
        tags: Optional scalar tags forming part of the counter identity.
        backend: ``auto`` (default), ``postgres`` or ``sqlite``.
        db_path: SQLite path override (useful for local mode and tests).

    Raises:
        CounterIdentifierError: The counter identity or amount is invalid.
        MetricPersistenceError: The database could not persist the update.
    """
    counter = _validate_name(name)
    delta = _validate_amount(amount)
    canonical_tags = _canonical_tags(tags)
    selected = _resolve_backend(backend, db_path)
    if selected == "sqlite":
        return _increment_sqlite(
            db_path or default_local_db_path(), counter, canonical_tags, delta
        )
    return _increment_postgres(counter, canonical_tags, delta)


def get_counter(
    name: str,
    *,
    tags: dict[str, Any] | None = None,
    backend: BackendName = "auto",
    db_path: str | None = None,
) -> int:
    """Read one counter's current value (0 when the counter does not exist)."""
    counter = _validate_name(name)
    canonical_tags = _canonical_tags(tags)
    selected = _resolve_backend(backend, db_path)
    if selected == "sqlite":
        return _get_sqlite(db_path or default_local_db_path(), counter, canonical_tags)
    return _get_postgres(counter, canonical_tags)
