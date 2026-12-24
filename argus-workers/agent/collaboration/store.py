"""Durable local store for the collaborative agent hierarchy.

The schema mirrors the PostgreSQL migration
``database/migrations/074_collaborative_agents.sql`` and uses portable SQLite
DDL.  A single ``BEGIN IMMEDIATE`` transaction covers the parent read,
child-count check and insert performed by the delegation authority, so two
concurrent requests can never both pass the limit check.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TABLES_SQL = """
CREATE TABLE IF NOT EXISTS collab_agents (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    parent_agent_id TEXT,
    root_agent_id TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    session_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    objective TEXT NOT NULL,
    task_type TEXT NOT NULL DEFAULT 'specialist',
    reason TEXT NOT NULL DEFAULT '',
    deliverables TEXT NOT NULL DEFAULT '[]',
    completion_conditions TEXT NOT NULL DEFAULT '[]',
    scope TEXT NOT NULL DEFAULT '[]',
    tool_authorization TEXT NOT NULL DEFAULT '[]',
    execution_mode TEXT NOT NULL DEFAULT 'conversation',
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    progress TEXT NOT NULL DEFAULT '',
    resource_budget TEXT NOT NULL DEFAULT '{}',
    budget_remaining TEXT NOT NULL DEFAULT '{}',
    result TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT NOT NULL DEFAULT '',
    completed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_collab_agents_engagement
    ON collab_agents(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_collab_agents_parent
    ON collab_agents(parent_agent_id);
CREATE INDEX IF NOT EXISTS idx_collab_agents_root
    ON collab_agents(root_agent_id, depth);

CREATE TABLE IF NOT EXISTS collab_messages (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    message_type TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '{}',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TEXT NOT NULL,
    delivered_at TEXT NOT NULL DEFAULT '',
    read_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_collab_messages_recipient
    ON collab_messages(engagement_id, recipient_id, created_at);
CREATE INDEX IF NOT EXISTS idx_collab_messages_correlation
    ON collab_messages(correlation_id);

CREATE TABLE IF NOT EXISTS collab_discoveries (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    origin_agent_id TEXT NOT NULL,
    discovery_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 0.5,
    status TEXT NOT NULL DEFAULT 'observed',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    provenance TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    conflict_of TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collab_discoveries_engagement
    ON collab_discoveries(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_collab_discoveries_fingerprint
    ON collab_discoveries(engagement_id, fingerprint);

CREATE TABLE IF NOT EXISTS collab_events (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collab_events_engagement
    ON collab_events(engagement_id, created_at);
"""

_JSON_COLUMNS = {
    "deliverables",
    "completion_conditions",
    "scope",
    "tool_authorization",
    "resource_budget",
    "budget_remaining",
    "result",
    "metadata",
    "payload",
    "evidence_refs",
    "provenance",
}


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def default_db_path() -> Path:
    for name in (
        "ARGUS_COLLABORATION_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
    ):
        configured = (os.getenv(name) or "").strip()
        if configured:
            return Path(configured)
    return Path.home() / ".argus" / "collaboration.db"


def _decode_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    for key, value in list(data.items()):
        if key in _JSON_COLUMNS and isinstance(value, str):
            try:
                data[key] = json.loads(value)
            except (TypeError, ValueError):
                data[key] = [] if key.endswith("s") else {}
    return data


class CollaborationStore:
    """Thread-safe SQLite store with atomic delegation transactions."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._explicit_path = str(db_path) if db_path is not None else None
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    @property
    def path(self) -> str:
        return self._explicit_path or str(default_db_path())

    def _connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        raw = self.path
        if raw != ":memory:":
            Path(raw).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            raw, timeout=15.0, check_same_thread=False, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.executescript(TABLES_SQL)
        self._conn = conn
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # ── agents ───────────────────────────────────────────────────────────
    def insert_agent(self, conn: sqlite3.Connection, row: dict[str, Any]) -> None:
        columns = list(row)
        placeholders = ", ".join("?" for _ in columns)
        values = [
            json.dumps(row[c], sort_keys=True, default=str)
            if c in _JSON_COLUMNS
            else row[c]
            for c in columns
        ]
        conn.execute(
            f"INSERT INTO collab_agents ({', '.join(columns)}) VALUES ({placeholders})",
            values,
        )

    def update_agent(
        self, conn: sqlite3.Connection, agent_id: str, **fields: Any
    ) -> None:
        if not fields:
            return
        assignments = []
        values = []
        for key, value in fields.items():
            assignments.append(f"{key} = ?")
            if key in _JSON_COLUMNS:
                value = json.dumps(value, sort_keys=True, default=str)
            values.append(value)
        values.append(agent_id)
        conn.execute(
            f"UPDATE collab_agents SET {', '.join(assignments)} WHERE id = ?",
            values,
        )

    def get_agent(
        self, agent_id: str, conn: sqlite3.Connection | None = None
    ) -> dict[str, Any] | None:
        if conn is not None:
            row = conn.execute(
                "SELECT * FROM collab_agents WHERE id = ?", (agent_id,)
            ).fetchone()
            return _decode_row(row)
        with self.transaction() as tx:
            return self.get_agent(agent_id, tx)

    def list_agents(
        self,
        *,
        engagement_id: str | None = None,
        root_agent_id: str | None = None,
        parent_agent_id: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if engagement_id is not None:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if root_agent_id is not None:
            clauses.append("root_agent_id = ?")
            params.append(root_agent_id)
        if parent_agent_id is not None:
            clauses.append("parent_agent_id = ?")
            params.append(parent_agent_id)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM collab_agents{where} ORDER BY created_at, id"
        if conn is not None:
            return [_decode_row(r) for r in conn.execute(sql, params).fetchall()]
        with self.transaction() as tx:
            return self.list_agents(
                engagement_id=engagement_id,
                root_agent_id=root_agent_id,
                parent_agent_id=parent_agent_id,
                conn=tx,
            )

    def count_children(
        self, conn: sqlite3.Connection, parent_agent_id: str
    ) -> int:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM collab_agents WHERE parent_agent_id = ?",
            (parent_agent_id,),
        ).fetchone()
        return int(row["n"] if row else 0)

    def find_child_by_dedupe(
        self, conn: sqlite3.Connection, parent_agent_id: str, dedupe_key: str
    ) -> dict[str, Any] | None:
        if not dedupe_key:
            return None
        row = conn.execute(
            "SELECT * FROM collab_agents WHERE parent_agent_id = ? AND dedupe_key = ? "
            "ORDER BY created_at LIMIT 1",
            (parent_agent_id, dedupe_key),
        ).fetchone()
        return _decode_row(row)

    def find_active_by_objective(
        self,
        conn: sqlite3.Connection,
        engagement_id: str,
        normalized_objective: str,
        exclude_agent_id: str = "",
    ) -> dict[str, Any] | None:
        rows = conn.execute(
            "SELECT * FROM collab_agents WHERE engagement_id = ? "
            "AND status IN ('created','running','waiting') ORDER BY created_at",
            (engagement_id,),
        ).fetchall()
        for raw in rows:
            row = _decode_row(raw)
            if not row or row["id"] == exclude_agent_id:
                continue
            existing = " ".join(str(row.get("objective") or "").lower().split())
            if existing == normalized_objective:
                return row
        return None

    # ── messages ─────────────────────────────────────────────────────────
    def insert_message(self, conn: sqlite3.Connection, row: dict[str, Any]) -> None:
        columns = list(row)
        placeholders = ", ".join("?" for _ in columns)
        values = [
            json.dumps(row[c], sort_keys=True, default=str)
            if c in _JSON_COLUMNS
            else row[c]
            for c in columns
        ]
        conn.execute(
            f"INSERT INTO collab_messages ({', '.join(columns)}) VALUES ({placeholders})",
            values,
        )

    def _message_query(
        self,
        conn: sqlite3.Connection,
        *,
        engagement_id: str,
        recipient_id: str | None = None,
        sender_id: str | None = None,
        unacknowledged: bool = True,
        message_types: list[str] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if recipient_id is not None:
            clauses.append("recipient_id = ?")
            params.append(recipient_id)
        if sender_id is not None:
            clauses.append("sender_id = ?")
            params.append(sender_id)
        if unacknowledged:
            clauses.append("status != 'read'")
        if message_types:
            clauses.append(
                f"message_type IN ({', '.join('?' for _ in message_types)})"
            )
            params.extend(message_types)
        params.append(max(1, min(int(limit), 500)))
        sql = (
            f"SELECT * FROM collab_messages WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at, id LIMIT ?"
        )
        return [_decode_row(r) for r in conn.execute(sql, params).fetchall()]

    def read_messages(
        self,
        engagement_id: str,
        *,
        recipient_id: str | None = None,
        sender_id: str | None = None,
        unacknowledged: bool = True,
        message_types: list[str] | None = None,
        limit: int = 100,
        mark_delivered: bool = True,
    ) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = self._message_query(
                conn,
                engagement_id=engagement_id,
                recipient_id=recipient_id,
                sender_id=sender_id,
                unacknowledged=unacknowledged,
                message_types=message_types,
                limit=limit,
            )
            if mark_delivered:
                stamp = now_iso()
                for row in rows:
                    if not row.get("delivered_at"):
                        conn.execute(
                            "UPDATE collab_messages SET delivered_at = ?, "
                            "status = CASE WHEN status = 'queued' THEN 'delivered' ELSE status END "
                            "WHERE id = ?",
                            (stamp, row["id"]),
                        )
                        row["delivered_at"] = stamp
                        row["status"] = (
                            "delivered" if row["status"] == "queued" else row["status"]
                        )
            return rows

    def acknowledge_messages(
        self, engagement_id: str, message_ids: list[str]
    ) -> int:
        if not message_ids:
            return 0
        stamp = now_iso()
        with self.transaction() as conn:
            count = 0
            for message_id in message_ids:
                cur = conn.execute(
                    "UPDATE collab_messages SET status = 'read', read_at = ?, "
                    "delivered_at = CASE WHEN delivered_at = '' THEN ? ELSE delivered_at END "
                    "WHERE id = ? AND engagement_id = ?",
                    (stamp, stamp, message_id, engagement_id),
                )
                count += cur.rowcount
            return count

    def all_messages(
        self, engagement_id: str, *, limit: int = 500
    ) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            return self._message_query(
                conn,
                engagement_id=engagement_id,
                unacknowledged=False,
                limit=limit,
            )

    # ── discoveries ──────────────────────────────────────────────────────
    def insert_discovery(self, conn: sqlite3.Connection, row: dict[str, Any]) -> None:
        columns = list(row)
        placeholders = ", ".join("?" for _ in columns)
        values = [
            json.dumps(row[c], sort_keys=True, default=str)
            if c in _JSON_COLUMNS
            else row[c]
            for c in columns
        ]
        conn.execute(
            f"INSERT INTO collab_discoveries ({', '.join(columns)}) VALUES ({placeholders})",
            values,
        )

    def find_discovery_by_content(
        self, conn: sqlite3.Connection, engagement_id: str, content_hash: str
    ) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT * FROM collab_discoveries WHERE engagement_id = ? AND content_hash = ? "
            "LIMIT 1",
            (engagement_id, content_hash),
        ).fetchone()
        return _decode_row(row)

    def find_discoveries_by_fingerprint(
        self, conn: sqlite3.Connection, engagement_id: str, fingerprint: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT * FROM collab_discoveries WHERE engagement_id = ? AND fingerprint = ? "
            "ORDER BY created_at",
            (engagement_id, fingerprint),
        ).fetchall()
        return [_decode_row(r) for r in rows]

    def query_discoveries(
        self,
        engagement_id: str,
        *,
        discovery_type: str | None = None,
        status: str | None = None,
        include_superseded: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if discovery_type:
            clauses.append("discovery_type = ?")
            params.append(discovery_type)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if not include_superseded:
            clauses.append("status != 'superseded'")
        params.append(max(1, min(int(limit), 500)))
        sql = (
            f"SELECT * FROM collab_discoveries WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at, id LIMIT ?"
        )
        with self.transaction() as conn:
            return [_decode_row(r) for r in conn.execute(sql, params).fetchall()]

    def get_discovery(self, discovery_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM collab_discoveries WHERE id = ?", (discovery_id,)
            ).fetchone()
            return _decode_row(row)

    def update_discovery(
        self, discovery_id: str, **fields: Any
    ) -> dict[str, Any] | None:
        if not fields:
            return self.get_discovery(discovery_id)
        assignments = []
        values = []
        for key, value in fields.items():
            assignments.append(f"{key} = ?")
            if key in _JSON_COLUMNS:
                value = json.dumps(value, sort_keys=True, default=str)
            values.append(value)
        values.append(discovery_id)
        with self.transaction() as conn:
            conn.execute(
                f"UPDATE collab_discoveries SET {', '.join(assignments)} WHERE id = ?",
                values,
            )
            row = conn.execute(
                "SELECT * FROM collab_discoveries WHERE id = ?", (discovery_id,)
            ).fetchone()
            return _decode_row(row)

    # ── events ───────────────────────────────────────────────────────────
    def append_event(
        self,
        engagement_id: str,
        agent_id: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        event_id = new_id("evt")
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO collab_events (id, engagement_id, agent_id, event_type, payload, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    event_id,
                    engagement_id,
                    agent_id or "",
                    event_type,
                    json.dumps(payload or {}, sort_keys=True, default=str),
                    now_iso(),
                ),
            )
        return event_id

    def list_events(
        self, engagement_id: str, *, limit: int = 500
    ) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM collab_events WHERE engagement_id = ? "
                "ORDER BY created_at, id LIMIT ?",
                (engagement_id, limit),
            ).fetchall()
            return [_decode_row(r) for r in rows]

    # Alias for stores used as swappable in-memory backends.
    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.transaction() as conn:
            yield conn
