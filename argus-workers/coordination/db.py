"""Dialect-neutral database access for the coordination runtime.

One coordination code path runs on both engines without pretending they are the
same:

* **SQLite** (local mode + fast tests): explicit ``BEGIN IMMEDIATE`` write
  transactions with a busy timeout; the connection lock serialises in-process
  writers and SQLite's own write lock serialises across processes.
* **PostgreSQL** (deployments): standard ``READ COMMITTED`` transactions with
  ``SELECT ... FOR UPDATE SKIP LOCKED`` used by the atomic claim in
  :mod:`coordination.store`.

All SQL in this package is written with ``?`` placeholders and translated to
``%s`` for psycopg2, so there is one query string per operation rather than a
per-dialect copy. JSON columns are redacted JSON text; timestamps are epoch
seconds (``REAL`` / ``DOUBLE PRECISION``) so lease expiry can be compared with a
single injected ``now`` value in tests and in production.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from coordination.errors import StorageUnavailable

logger = logging.getLogger(__name__)

try:  # psycopg2 is optional for SQLite-only use
    import psycopg2
    from psycopg2.extras import RealDictCursor
except Exception:  # pragma: no cover - optional dependency
    psycopg2 = None  # type: ignore[assignment]
    RealDictCursor = None  # type: ignore[assignment]


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def loads(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return default
    return parsed if isinstance(parsed, type(default)) else default


class Tx:
    """One transaction's cursor wrapper with dict rows and dialect quads."""

    def __init__(self, backend: _Backend, cursor: Any) -> None:
        self._backend = backend
        self._cursor = cursor

    def _q(self, sql: str) -> str:
        return self._backend.translate(sql)

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        self._backend.record_query()
        self._cursor.execute(self._q(sql), params)
        row = self._cursor.fetchone()
        return dict(row) if row is not None else None

    def all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        self._backend.record_query()
        self._cursor.execute(self._q(sql), params)
        rows = self._cursor.fetchall() or []
        return [dict(row) for row in rows]

    def run(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        self._backend.record_query()
        self._cursor.execute(self._q(sql), params)
        return int(self._cursor.rowcount or 0)

    def returning(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        """Execute ``... RETURNING ...`` and return the first row as a dict."""
        self._backend.record_query()
        self._cursor.execute(self._q(sql), params)
        row = self._cursor.fetchone()
        return dict(row) if row is not None else None

    def is_unique_violation(self, exc: BaseException) -> bool:
        return self._backend.is_unique_violation(exc)


class _Backend:
    name = "abstract"

    def __init__(self) -> None:
        self.query_count = 0

    def record_query(self, count: int = 1) -> None:
        self.query_count += count

    def translate(self, sql: str) -> str:  # pragma: no cover - overridden
        return sql

    def is_unique_violation(self, exc: BaseException) -> bool:  # pragma: no cover
        return False


class _SQLiteBackend(_Backend):
    name = "sqlite"

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path or ":memory:"
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(
                self.path,
                check_same_thread=False,
                timeout=30.0,
                isolation_level=None,  # explicit transaction control
            )
        except sqlite3.Error as exc:  # pragma: no cover - unusual path failure
            raise StorageUnavailable(f"cannot open coordination sqlite database: {exc}") from exc
        self._conn.row_factory = sqlite3.Row
        try:
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=30000")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.Error:
            logger.debug("coordination sqlite pragma setup failed", exc_info=True)

    def translate(self, sql: str) -> str:
        return sql

    def is_unique_violation(self, exc: BaseException) -> bool:
        return isinstance(exc, sqlite3.IntegrityError)

    @contextmanager
    def transaction(self, write: bool) -> Iterator[Tx]:
        with self._lock:
            begin = "BEGIN IMMEDIATE" if write else "BEGIN"
            self._conn.execute(begin)
            try:
                cursor = self._conn.cursor()
                yield Tx(self, cursor)
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            else:
                self._conn.execute("COMMIT")

    def executescript(self, script: str) -> None:
        with self._lock:
            self._conn.executescript(script)

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:  # pragma: no cover
                pass


class _PostgresBackend(_Backend):
    name = "postgres"

    def __init__(self, dsn: str) -> None:
        super().__init__()
        if psycopg2 is None:  # pragma: no cover
            raise StorageUnavailable("psycopg2 is not installed")
        try:
            self._conn = psycopg2.connect(dsn, connect_timeout=10)
        except Exception as exc:  # pragma: no cover - requires a live server
            raise StorageUnavailable(f"cannot connect to coordination postgres: {exc}") from exc
        self._lock = threading.RLock()
        self._conn.autocommit = False

    def translate(self, sql: str) -> str:
        return sql.replace("?", "%s")

    def is_unique_violation(self, exc: BaseException) -> bool:
        return getattr(exc, "pgcode", "") == "23505"

    @contextmanager
    def transaction(self, write: bool) -> Iterator[Tx]:
        with self._lock:
            try:
                cursor = self._conn.cursor(cursor_factory=RealDictCursor)
                yield Tx(self, cursor)
            except BaseException:
                self._conn.rollback()
                raise
            else:
                self._conn.commit()
            finally:
                try:
                    cursor.close()
                except Exception:  # pragma: no cover
                    pass

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:  # pragma: no cover
                pass


class Database:
    """Owns one backend connection and exposes bounded transactions."""

    def __init__(self, *, sqlite_path: str | None = None, dsn: str | None = None) -> None:
        if sqlite_path and dsn:
            raise StorageUnavailable("choose exactly one of sqlite_path or dsn")
        if dsn:
            self.backend = _PostgresBackend(dsn)
        else:
            path = sqlite_path or os.environ.get("ARGUS_LOCAL_DB") or ":memory:"
            self.backend = _SQLiteBackend(path)

    @property
    def dialect(self) -> str:
        return self.backend.name

    @property
    def query_count(self) -> int:
        """Number of SQL statements executed on this connection (observability)."""
        return int(getattr(self.backend, "query_count", 0))

    def reset_query_count(self) -> None:
        self.backend.query_count = 0

    @contextmanager
    def transaction(self, write: bool = False) -> Iterator[Tx]:
        with self.backend.transaction(write) as tx:
            yield tx

    def executescript(self, script: str) -> None:
        fn = getattr(self.backend, "executescript", None)
        if fn is None:
            raise StorageUnavailable("executescript is only supported on sqlite")
        fn(script)

    def close(self) -> None:
        self.backend.close()


def now_epoch(injected: Any = None) -> float:
    """Current epoch seconds; an injected clock is used when provided."""
    if injected is not None:
        value = injected() if callable(injected) else injected
        return float(value)
    return time.time()


__all__ = ["Database", "Tx", "dumps", "loads", "now_epoch"]
