"""Storage and small shared utilities for the supervision services."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)",
    re.I,
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)\s*([:=])\s*([^\s'\";,}]+)"
)


class StoreUnavailable(RuntimeError):
    """The selected engagement store is not available for this operation."""


def utc_now() -> datetime:
    return datetime.now(UTC)


def now_iso(value: datetime | None = None) -> str:
    return (value or utc_now()).isoformat()


def parse_ts(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def epoch(value: Any, default: float = 0.0) -> float:
    parsed = parse_ts(value)
    return parsed.timestamp() if parsed else float(default)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4()}"


def load_json(value: Any, default: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if value in (None, ""):
        return default
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError):
        return default
    return parsed if isinstance(parsed, type(default)) else default


def dump_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def list_of_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                value = json.loads(text)
            except ValueError:
                value = [text]
        else:
            value = [text]
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    seen: set[str] = set()
    result: list[str] = []
    for item in value:
        text = " ".join(str(item or "").split())
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def redact_value(value: Any, depth: int = 0) -> Any:
    """Redact credential-shaped fields and token literals, never tool payloads.

    Supervision snapshots and checkpoints are state copies. This helper is
    applied only to values written into those state tables; executable tool
    arguments and inputs are never rewritten here.
    """
    if depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if _SECRET_KEY_RE.search(str(key)) and not str(key).lower().startswith(
                "token_"
            ):
                result[str(key)] = "__REDACTED__"
            else:
                result[str(key)] = redact_value(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_value(item, depth + 1) for item in value[:200]]
    if isinstance(value, str):
        text = _BEARER_RE.sub("Bearer __REDACTED__", value)
        text = _ASSIGNMENT_RE.sub(r"\1\2__REDACTED__", text)
        return text[:20000]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:2000]


def redact_text(text: Any, limit: int = 20000) -> str:
    value = _BEARER_RE.sub("Bearer __REDACTED__", str(text or ""))
    value = _ASSIGNMENT_RE.sub(r"\1\2__REDACTED__", value)
    return redact_value(value[:limit])


def default_db_path() -> Path:
    for name in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
    ):
        configured = (os.getenv(name) or "").strip()
        if configured:
            return Path(configured)
    from utils.argus_paths import argus_data_dir

    return argus_data_dir() / "assessments" / "assessments.db"


def postgres_mode() -> bool:
    if not (os.getenv("DATABASE_URL") or "").strip():
        return False
    try:
        from database.connection import local_mode_active

        return not local_mode_active()
    except Exception:
        return (os.getenv("ARGUS_LOCAL_MODE") or "").strip().lower() not in {
            "1",
            "true",
        }


def env_float(name: str, default: float) -> float:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return float(default)
    try:
        return float(raw)
    except ValueError:
        return float(default)


def env_int(name: str, default: int) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return int(default)
    try:
        return int(float(raw))
    except ValueError:
        return int(default)


class _Session:
    """Small DB-API facade so services can use the same SQL on SQLite/Postgres."""

    def __init__(self, backend: str, connection: Any, cursor: Any | None = None) -> None:
        self.backend = backend
        self.connection = connection
        self.cursor = cursor

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        statement = sql if self.backend == "sqlite" else sql.replace("?", "%s")
        if self.backend == "sqlite":
            cur = self.connection.execute(statement, tuple(params))
            rows = cur.fetchall()
            return [dict(row) for row in rows]
        assert self.cursor is not None
        self.cursor.execute(statement, tuple(params))
        if self.cursor.description is None:
            return []
        columns = [item[0] for item in self.cursor.description]
        return [dict(zip(columns, row, strict=False)) for row in self.cursor.fetchall()]

    def one(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        rows = self.execute(sql, params)
        return rows[0] if rows else None

    def insert(self, table: str, values: dict[str, Any]) -> None:
        columns = list(values)
        placeholders = ", ".join("?" for _ in columns)
        self.execute(
            f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})",
            [values[column] for column in columns],
        )

    def update(self, table: str, values: dict[str, Any], where: str, params: tuple[Any, ...]) -> None:
        assignments = ", ".join(f"{column}=?" for column in values)
        self.execute(
            f"UPDATE {table} SET {assignments} WHERE {where}",
            [*[values[column] for column in values], *params],
        )


class Store:
    """Resolved store for one operation.

    ``create=False`` is for read/optional paths (for example a brief built for a
    test with an intentionally nonexistent database path): a missing local file
    raises ``StoreUnavailable`` instead of creating an empty database.
    """

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        create: bool = True,
        read_only: bool = False,
    ) -> None:
        self.explicit = Path(db_path) if db_path else None
        self.backend = "postgres" if (db_path is None and postgres_mode()) else "sqlite"
        self.path: Path | None = None
        self.read_only = read_only
        if self.backend == "sqlite":
            path = self.explicit or default_db_path()
            if (not create or read_only) and not path.exists():
                raise StoreUnavailable(f"engagement store not found: {path}")
            self.path = path

    @contextmanager
    def tx(self) -> Iterator[_Session]:
        if self.backend == "postgres":
            from database.connection import db_cursor

            with db_cursor(commit=not self.read_only) as cursor:
                yield _Session("postgres", cursor.connection, cursor)
            return
        assert self.path is not None
        if self.read_only:
            conn = sqlite3.connect(
                f"{self.path.resolve().as_uri()}?mode=ro",
                uri=True,
                timeout=10.0,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 10000")
            try:
                yield _Session("sqlite", conn)
            finally:
                conn.close()
            return
        from database.sqlite_backend import _ensure_tables

        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        try:
            _ensure_tables(conn)
            yield _Session("sqlite", conn)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def store_for(
    db_path: Path | str | None = None,
    *,
    create: bool = True,
    read_only: bool = False,
) -> Store:
    return Store(db_path, create=create, read_only=read_only)


def emit_event(
    db: _Session,
    engagement_id: str,
    event_type: str,
    *,
    task_id: str = "",
    agent_id: str = "",
    parent_agent_id: str = "",
    payload: dict[str, Any] | None = None,
    evidence_ref: str = "",
    created_at: str | None = None,
) -> dict[str, Any]:
    """Append one structured supervision event."""
    event = {
        "id": new_id("evt"),
        "engagement_id": str(engagement_id or ""),
        "event_type": str(event_type or ""),
        "task_id": str(task_id or ""),
        "agent_id": str(agent_id or ""),
        "parent_agent_id": str(parent_agent_id or ""),
        "payload": dump_json(redact_value(payload or {})),
        "evidence_ref": str(evidence_ref or ""),
        "created_at": created_at or now_iso(),
    }
    db.insert("supervision_events", event)
    return {
        **event,
        "payload": load_json(event["payload"], {}),
    }
