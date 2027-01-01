"""SQLite-backed local graph persistence (F-06).

The production exploration graph (``database.graph_repository``) is
PostgreSQL-only. Local (SQLite) runs therefore had no graph tables: the dual
graph activator could not record assets, findings, hypotheses or evidence
links, and the planner saw no graph intelligence.

This module stores the same planning facts in the local SQLite assessment
store used by the rest of local mode:

* ``graph_assets`` — canonical assets and their relationships/metadata;
* ``graph_nodes`` — engagement-scoped investigation nodes (findings,
  hypotheses, evidence facts, objectives, boundaries);
* ``graph_edges`` — engagement-scoped edges between nodes;
* ``graph_anchors`` — node-to-asset anchors;
* ``attack_paths`` — serialized attack paths (``attack_graph_db``).

It is a local persistence adapter for the dispatcher-owned graph surface, not
a second authorization path: graph data is planning input only.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_LOCK = threading.RLock()


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _db_path(db_path: str | Path | None = None) -> Path:
    if db_path:
        return Path(db_path)
    from database.sqlite_backend import local_db_path

    return Path(local_db_path())


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS graph_assets (
            id TEXT PRIMARY KEY,
            canonical_key TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            display_value TEXT NOT NULL DEFAULT '',
            scope_id TEXT NOT NULL DEFAULT '',
            tenant_id TEXT,
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(canonical_key, asset_type, scope_id)
        );

        CREATE TABLE IF NOT EXISTS graph_nodes (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'open',
            payload TEXT NOT NULL DEFAULT '{}',
            priority INTEGER NOT NULL DEFAULT 0,
            owner TEXT,
            origin TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_graph_nodes_engagement
            ON graph_nodes(engagement_id, kind);

        CREATE TABLE IF NOT EXISTS graph_edges (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            source_node_id TEXT NOT NULL,
            target_node_id TEXT NOT NULL,
            edge_type TEXT NOT NULL DEFAULT 'related',
            created_at TEXT NOT NULL,
            UNIQUE(engagement_id, source_node_id, target_node_id, edge_type)
        );

        CREATE INDEX IF NOT EXISTS idx_graph_edges_engagement
            ON graph_edges(engagement_id);

        CREATE TABLE IF NOT EXISTS graph_anchors (
            id TEXT PRIMARY KEY,
            node_id TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'related',
            created_at TEXT NOT NULL,
            UNIQUE(node_id, asset_id, role)
        );

        CREATE TABLE IF NOT EXISTS attack_paths (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            path_nodes TEXT NOT NULL,
            risk_score REAL NOT NULL DEFAULT 0,
            normalized_severity REAL NOT NULL DEFAULT 0,
            chain_exploit_script TEXT,
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_attack_paths_engagement
            ON attack_paths(engagement_id);

        CREATE TABLE IF NOT EXISTS planner_todos (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            plan_id TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            payload TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_planner_todos_engagement
            ON planner_todos(engagement_id, status);

        CREATE TABLE IF NOT EXISTS planner_turns (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            trigger TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            planner_mode TEXT,
            planner_kind TEXT,
            events_consumed INTEGER NOT NULL DEFAULT 0,
            proposals_received INTEGER NOT NULL DEFAULT 0,
            intents_created INTEGER NOT NULL DEFAULT 0,
            duplicates_suppressed INTEGER NOT NULL DEFAULT 0,
            payload TEXT NOT NULL DEFAULT '{}',
            error TEXT,
            created_at TEXT NOT NULL,
            completed_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_planner_turns_engagement
            ON planner_turns(engagement_id, created_at);
        """
    )


@contextmanager
def _connect(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    path = _db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_schema(conn)
        yield conn
    finally:
        conn.close()


def _json_load(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _asset_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "canonical_key": row["canonical_key"],
        "asset_type": row["asset_type"],
        "display_value": row["display_value"],
        "scope_id": row["scope_id"],
        "tenant_id": row["tenant_id"],
        "metadata": _json_load(row["metadata"], {}),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _node_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "engagement_id": row["engagement_id"],
        "kind": row["kind"],
        "state": row["state"],
        "payload": _json_load(row["payload"], {}),
        "priority": row["priority"],
        "owner": row["owner"],
        "origin": row["origin"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _edge_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "engagement_id": row["engagement_id"],
        "source_node_id": row["source_node_id"],
        "target_node_id": row["target_node_id"],
        "edge_type": row["edge_type"],
        "created_at": row["created_at"],
    }


class SQLiteGraphRepository:
    """Local SQLite implementation of the planner-facing graph operations."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = db_path

    # ── assets ──

    def find_asset_by_identity(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        scope_id: str | None = None,
    ) -> dict[str, Any] | None:
        with _LOCK, _connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM graph_assets WHERE canonical_key = ? AND asset_type = ? "
                "AND scope_id = ?",
                (str(canonical_key), str(asset_type), str(scope_id or "")),
            ).fetchone()
        return _asset_dict(row) if row else None

    def find_assets_for_scope(
        self, scope_id: str, *, limit: int = 1000
    ) -> list[dict[str, Any]]:
        with _LOCK, _connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM graph_assets WHERE scope_id = ? "
                "ORDER BY created_at ASC, id ASC LIMIT ?",
                (str(scope_id), max(1, int(limit))),
            ).fetchall()
        return [_asset_dict(row) for row in rows]

    def upsert_asset(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        display_value: str | None = None,
        scope_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        scope = str(scope_id or "")
        stamp = _now()
        with _LOCK, _connect(self.db_path) as conn:
            existing = conn.execute(
                "SELECT * FROM graph_assets WHERE canonical_key = ? AND asset_type = ? "
                "AND scope_id = ?",
                (str(canonical_key), str(asset_type), scope),
            ).fetchone()
            if existing:
                merged_meta = _json_load(existing["metadata"], {})
                if isinstance(metadata, dict):
                    merged_meta.update(metadata)
                conn.execute(
                    "UPDATE graph_assets SET display_value = ?, metadata = ?, "
                    "tenant_id = COALESCE(?, tenant_id), updated_at = ? WHERE id = ?",
                    (
                        str(display_value or existing["display_value"] or canonical_key),
                        json.dumps(merged_meta, default=str),
                        tenant_id,
                        stamp,
                        existing["id"],
                    ),
                )
                asset_id = existing["id"]
            else:
                asset_id = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO graph_assets (id, canonical_key, asset_type, "
                    "display_value, scope_id, tenant_id, metadata, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        asset_id,
                        str(canonical_key),
                        str(asset_type),
                        str(display_value or canonical_key),
                        scope,
                        tenant_id,
                        json.dumps(dict(metadata or {}), default=str),
                        stamp,
                        stamp,
                    ),
                )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM graph_assets WHERE id = ?", (asset_id,)
            ).fetchone()
        return _asset_dict(row)

    # ── nodes ──

    def create_node(
        self,
        engagement_id: str,
        kind: str,
        *,
        payload: dict[str, Any] | None = None,
        state: str | None = None,
        priority: int = 0,
        owner: str | None = None,
        origin: str | None = None,
    ) -> dict[str, Any]:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        if not kind:
            raise ValueError("kind is required")
        node_id = str(uuid.uuid4())
        stamp = _now()
        with _LOCK, _connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO graph_nodes (id, engagement_id, kind, state, payload, "
                "priority, owner, origin, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    node_id,
                    str(engagement_id),
                    str(kind),
                    str(state or "open"),
                    json.dumps(dict(payload or {}), default=str),
                    int(priority or 0),
                    owner,
                    origin,
                    stamp,
                    stamp,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM graph_nodes WHERE id = ?", (node_id,)
            ).fetchone()
        return _node_dict(row)

    def find_nodes(
        self,
        engagement_id: str,
        *,
        kind: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        with _LOCK, _connect(self.db_path) as conn:
            if kind:
                rows = conn.execute(
                    "SELECT * FROM graph_nodes WHERE engagement_id = ? AND kind = ? "
                    "ORDER BY created_at ASC, rowid ASC LIMIT ?",
                    (str(engagement_id), str(kind), max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM graph_nodes WHERE engagement_id = ? "
                    "ORDER BY created_at ASC, rowid ASC LIMIT ?",
                    (str(engagement_id), max(1, int(limit))),
                ).fetchall()
        return [_node_dict(row) for row in rows]

    def merge_node_payload(
        self, engagement_id: str, node_id: str, payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        if not engagement_id or not node_id or not isinstance(payload, dict):
            raise ValueError("engagement_id, node_id and payload are required")
        with _LOCK, _connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM graph_nodes WHERE id = ? AND engagement_id = ?",
                (str(node_id), str(engagement_id)),
            ).fetchone()
            if not row:
                return None
            current = _json_load(row["payload"], {})
            if not isinstance(current, dict):
                current = {}
            current.update(payload)
            conn.execute(
                "UPDATE graph_nodes SET payload = ?, updated_at = ? WHERE id = ?",
                (json.dumps(current, default=str), _now(), str(node_id)),
            )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM graph_nodes WHERE id = ?", (str(node_id),)
            ).fetchone()
        return _node_dict(updated) if updated else None

    # ── edges ──

    def attach_edge(
        self,
        engagement_id: str,
        source_node_id: str,
        target_node_id: str,
        *,
        edge_type: str = "related",
    ) -> dict[str, Any]:
        if not engagement_id or not source_node_id or not target_node_id:
            raise ValueError(
                "engagement_id, source_node_id and target_node_id are required"
            )
        with _LOCK, _connect(self.db_path) as conn:
            existing = conn.execute(
                "SELECT * FROM graph_edges WHERE engagement_id = ? AND "
                "source_node_id = ? AND target_node_id = ? AND edge_type = ?",
                (
                    str(engagement_id),
                    str(source_node_id),
                    str(target_node_id),
                    str(edge_type or "related"),
                ),
            ).fetchone()
            if existing:
                return _edge_dict(existing)
            edge_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO graph_edges (id, engagement_id, source_node_id, "
                "target_node_id, edge_type, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    edge_id,
                    str(engagement_id),
                    str(source_node_id),
                    str(target_node_id),
                    str(edge_type or "related"),
                    _now(),
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM graph_edges WHERE id = ?", (edge_id,)
            ).fetchone()
        return _edge_dict(row)

    def find_edges_for_engagement(
        self,
        engagement_id: str,
        *,
        source_node_id: str | None = None,
        target_node_id: str | None = None,
        edge_type: str | None = None,
        limit: int = 2000,
    ) -> list[dict[str, Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [str(engagement_id)]
        if source_node_id:
            clauses.append("source_node_id = ?")
            params.append(str(source_node_id))
        if target_node_id:
            clauses.append("target_node_id = ?")
            params.append(str(target_node_id))
        if edge_type:
            clauses.append("edge_type = ?")
            params.append(str(edge_type))
        params.append(max(1, int(limit)))
        with _LOCK, _connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM graph_edges WHERE " + " AND ".join(clauses)
                + " ORDER BY created_at ASC, id ASC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [_edge_dict(row) for row in rows]

    # ── anchors ──

    def attach_anchor(
        self, node_id: str, asset_id: str, *, role: str = "related"
    ) -> dict[str, Any]:
        if not node_id or not asset_id:
            raise ValueError("node_id and asset_id are required")
        with _LOCK, _connect(self.db_path) as conn:
            existing = conn.execute(
                "SELECT * FROM graph_anchors WHERE node_id = ? AND asset_id = ? "
                "AND role = ?",
                (str(node_id), str(asset_id), str(role or "related")),
            ).fetchone()
            if existing:
                return dict(existing)
            anchor_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO graph_anchors (id, node_id, asset_id, role, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (anchor_id, str(node_id), str(asset_id), str(role or "related"), _now()),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM graph_anchors WHERE id = ?", (anchor_id,)
            ).fetchone()
        return dict(row)


    # ── planner-facing reads / turns ──

    def find_node_by_id(self, node_id: str) -> dict[str, Any] | None:
        with _LOCK, _connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM graph_nodes WHERE id = ?", (str(node_id),)
            ).fetchone()
        return _node_dict(row) if row else None

    def find_nodes_by_engagement(
        self, engagement_id: str, **kwargs: Any
    ) -> list[dict[str, Any]]:
        kind = kwargs.get("kind")
        limit = int(kwargs.get("limit") or 1000)
        return self.find_nodes(engagement_id, kind=kind, limit=limit)

    def find_todos_for_engagement(self, engagement_id: str) -> list[dict[str, Any]]:
        with _LOCK, _connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM planner_todos WHERE engagement_id = ? "
                "ORDER BY created_at ASC, id ASC",
                (str(engagement_id),),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "engagement_id": row["engagement_id"],
                "plan_id": row["plan_id"],
                "status": row["status"],
                "payload": _json_load(row["payload"], {}),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    def planner_overview(self, engagement_id: str) -> dict[str, Any]:
        """Local planner snapshot shaped like the PostgreSQL overview."""
        if not engagement_id:
            raise ValueError("engagement_id is required")
        from database.graph_goals import enrich_goals

        goals = [
            node
            for node in self.find_nodes(engagement_id, kind="goal", limit=1000)
            if node.get("state") != "cancelled"
        ]
        open_intents = [
            node
            for node in self.find_nodes(engagement_id, kind="intent", limit=1000)
            if node.get("state") in ("open", "running")
        ]
        facts = list(
            reversed(
                [
                    node
                    for node in self.find_nodes(
                        engagement_id, kind="fact", limit=1000
                    )
                    if node.get("state") != "cancelled"
                ][-100:]
            )
        )
        completion_facts = [
            node
            for node in self.find_nodes(engagement_id, kind="fact", limit=1000)
            if (node.get("payload") or {}).get("operational_complete") is True
        ]
        goals = enrich_goals(goals, completion_facts)
        with _LOCK, _connect(self.db_path) as conn:
            asset_rows = conn.execute(
                """SELECT a.* FROM graph_assets AS a
                   WHERE a.scope_id = ?
                     AND NOT EXISTS (
                         SELECT 1 FROM graph_anchors AS ga
                         JOIN graph_nodes AS n ON n.id = ga.node_id
                         WHERE ga.asset_id = a.id
                           AND n.state IN ('covered', 'concluded')
                     )
                   ORDER BY a.asset_type, a.canonical_key LIMIT 50""",
                (str(engagement_id),),
            ).fetchall()
            todo_rows = conn.execute(
                "SELECT * FROM planner_todos WHERE engagement_id = ? "
                "AND status IN ('open', 'in_progress') "
                "ORDER BY created_at ASC, id ASC LIMIT 500",
                (str(engagement_id),),
            ).fetchall()
        untested_assets = [
            {
                "id": row["id"],
                "canonical_key": row["canonical_key"],
                "asset_type": row["asset_type"],
                "display_value": row["display_value"],
                "parent_asset_id": None,
            }
            for row in asset_rows
        ]
        open_todos = [
            {
                "id": row["id"],
                "plan_id": row["plan_id"],
                "status": row["status"],
                "payload": _json_load(row["payload"], {}),
                "created_at": row["created_at"],
            }
            for row in todo_rows
        ]
        open_gap_keys = sorted(
            {
                str((row["payload"] or {}).get("coverage_gap_key"))
                for row in open_todos
                if isinstance(row.get("payload"), dict)
                and row["payload"].get("coverage_gap_key")
            }
        )
        return {
            "engagement_id": str(engagement_id),
            "goals": goals,
            "open_intents": open_intents,
            "facts": facts,
            "untested_assets": untested_assets,
            "open_todos": open_todos,
            "open_todo_count": len(open_todos),
            "open_gap_keys": open_gap_keys,
            "committed_plan_items": [],
        }

    def begin_planner_turn(
        self,
        engagement_id: str,
        *,
        trigger: str = "outbox",
        planner_mode: str | None = None,
    ) -> dict[str, Any]:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        turn_id = str(uuid.uuid4())
        stamp = _now()
        with _LOCK, _connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO planner_turns (id, engagement_id, trigger, status, "
                "planner_mode, created_at) VALUES (?, ?, ?, 'open', ?, ?)",
                (turn_id, str(engagement_id), str(trigger or ""), planner_mode, stamp),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM planner_turns WHERE id = ?", (turn_id,)
            ).fetchone()
        return dict(row)

    def consume_planner_events(
        self, engagement_id: str, turn_id: str, *, limit: int = 200
    ) -> list[dict[str, Any]]:
        del engagement_id, turn_id, limit
        return []

    def complete_planner_turn(
        self,
        turn_id: str,
        *,
        events_consumed: int = 0,
        proposals_received: int = 0,
        intents_created: int = 0,
        duplicates_suppressed: int = 0,
        planner_kind: str | None = None,
        planner_mode: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        stamp = _now()
        with _LOCK, _connect(self.db_path) as conn:
            conn.execute(
                "UPDATE planner_turns SET status = 'completed', events_consumed = ?, "
                "proposals_received = ?, intents_created = ?, duplicates_suppressed = ?, "
                "planner_kind = COALESCE(?, planner_kind), "
                "planner_mode = COALESCE(?, planner_mode), payload = ?, completed_at = ? "
                "WHERE id = ?",
                (
                    int(events_consumed),
                    int(proposals_received),
                    int(intents_created),
                    int(duplicates_suppressed),
                    planner_kind,
                    planner_mode,
                    json.dumps(extra or {}, default=str),
                    stamp,
                    str(turn_id),
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM planner_turns WHERE id = ?", (str(turn_id),)
            ).fetchone()
        return dict(row) if row else {"id": turn_id, "status": "completed"}

    def fail_planner_turn(self, turn_id: str, error: str) -> dict[str, Any]:
        stamp = _now()
        with _LOCK, _connect(self.db_path) as conn:
            conn.execute(
                "UPDATE planner_turns SET status = 'failed', error = ?, completed_at = ? "
                "WHERE id = ?",
                (str(error or "")[:1000], stamp, str(turn_id)),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM planner_turns WHERE id = ?", (str(turn_id),)
            ).fetchone()
        return dict(row) if row else {"id": turn_id, "status": "failed"}

    def find_planner_turns(
        self, engagement_id: str, *, limit: int = 20
    ) -> list[dict[str, Any]]:
        with _LOCK, _connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM planner_turns WHERE engagement_id = ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (str(engagement_id), max(1, int(limit))),
            ).fetchall()
        return [dict(row) for row in rows]

    def apply_intent_proposals(
        self, engagement_id: str, proposals: list[Any]
    ) -> dict[str, Any]:
        existing = {
            str((node.get("payload") or {}).get("objective") or "")
            for node in self.find_nodes(engagement_id, kind="intent", limit=1000)
            if node.get("state") in ("open", "running")
        }
        created: list[dict[str, Any]] = []
        suppressed: list[str] = []
        for proposal in proposals or []:
            if isinstance(proposal, dict):
                objective = str(proposal.get("objective") or "")
                target_ids = proposal.get("target_asset_ids") or []
                goal_id = str(proposal.get("goal_node_id") or "")
                priority = int(proposal.get("priority") or 0)
                rationale = str(proposal.get("rationale") or "")
            else:
                objective = str(getattr(proposal, "objective", "") or "")
                target_ids = list(getattr(proposal, "target_asset_ids", ()) or ())
                goal_id = str(getattr(proposal, "goal_node_id", "") or "")
                priority = int(getattr(proposal, "priority", 0) or 0)
                rationale = str(getattr(proposal, "rationale", "") or "")
            if not objective or objective in existing:
                suppressed.append(objective)
                continue
            node = self.create_node(
                engagement_id,
                "intent",
                payload={
                    "objective": objective,
                    "target_asset_ids": [str(item) for item in target_ids],
                    "goal_node_id": goal_id,
                    "rationale": rationale,
                },
                state="open",
                priority=priority,
                origin="exploration_planner",
            )
            existing.add(objective)
            created.append(node)
        return {
            "created": created,
            "suppressed": suppressed,
            "proposals_received": len(list(proposals or [])),
        }

    def apply_hypothesis_proposals(
        self, engagement_id: str, hypotheses: list[dict[str, Any]]
    ) -> dict[str, Any]:
        created: list[dict[str, Any]] = []
        for item in hypotheses or []:
            if not isinstance(item, dict):
                continue
            statement = str(
                item.get("statement") or item.get("description") or ""
            ).strip()
            if not statement:
                continue
            node = self.create_node(
                engagement_id,
                "hypothesis",
                payload={**item, "statement": statement},
                state=str(item.get("status") or "open").lower(),
                priority=int(item.get("priority") or 0),
                origin="hypothesis_proposal",
            )
            created.append(node)
        return {"created": created, "proposals_received": len(list(hypotheses or []))}


class LocalDispatcherGraph:
    """Local-mode stand-in for ``DispatcherGraph`` used by the dual graph.

    Exposes the dispatcher-owned methods ``DualGraphActivator`` calls, backed
    by :class:`SQLiteGraphRepository` in the local assessment database.
    """

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._repo = SQLiteGraphRepository(db_path)

    @property
    def repository(self) -> SQLiteGraphRepository:
        return self._repo

    def ensure_asset(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        display_value: str | None = None,
        scope_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        return self._repo.upsert_asset(
            canonical_key,
            asset_type,
            display_value=display_value,
            scope_id=scope_id,
            metadata=metadata,
            tenant_id=tenant_id,
        )

    def find_nodes_by_engagement(
        self, engagement_id: str, **kwargs: Any
    ) -> list[dict[str, Any]]:
        kind = kwargs.get("kind")
        limit = int(kwargs.get("limit") or 1000)
        return self._repo.find_nodes(engagement_id, kind=kind, limit=limit)

    def create_node(
        self,
        engagement_id: str,
        kind: str,
        *,
        payload: dict[str, Any] | None = None,
        state: str | None = None,
        priority: int = 0,
        owner: str | None = None,
        origin: str | None = None,
    ) -> dict[str, Any]:
        return self._repo.create_node(
            engagement_id,
            kind,
            payload=payload,
            state=state,
            priority=priority,
            owner=owner,
            origin=origin,
        )

    def merge_node_payload(
        self, engagement_id: str, node_id: str, payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        return self._repo.merge_node_payload(engagement_id, node_id, payload)

    def attach_anchor(
        self, node_id: str, asset_id: str, *, role: str = "related"
    ) -> dict[str, Any]:
        return self._repo.attach_anchor(node_id, asset_id, role=role)

    def attach_edge(
        self,
        engagement_id: str,
        source_node_id: str,
        target_node_id: str,
        *,
        edge_type: str = "related",
    ) -> dict[str, Any]:
        return self._repo.attach_edge(
            engagement_id,
            source_node_id,
            target_node_id,
            edge_type=edge_type,
        )

    def find_node_by_id(self, node_id: str) -> dict[str, Any] | None:
        return self._repo.find_node_by_id(node_id)

    def find_todos_for_engagement(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._repo.find_todos_for_engagement(engagement_id)

    def planner_overview(self, engagement_id: str) -> dict[str, Any]:
        return self._repo.planner_overview(engagement_id)

    def begin_planner_turn(self, engagement_id: str, *, trigger: str = "outbox", planner_mode: str | None = None) -> dict[str, Any]:
        return self._repo.begin_planner_turn(
            engagement_id, trigger=trigger, planner_mode=planner_mode
        )

    def consume_planner_events(self, engagement_id: str, turn_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        return self._repo.consume_planner_events(engagement_id, turn_id, limit=limit)

    def complete_planner_turn(self, turn_id: str, **kwargs: Any) -> dict[str, Any]:
        return self._repo.complete_planner_turn(turn_id, **kwargs)

    def fail_planner_turn(self, turn_id: str, error: str) -> dict[str, Any]:
        return self._repo.fail_planner_turn(turn_id, error)

    def find_planner_turns(self, engagement_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        return self._repo.find_planner_turns(engagement_id, limit=limit)

    def apply_intent_proposals(self, engagement_id: str, proposals: list[Any]) -> dict[str, Any]:
        return self._repo.apply_intent_proposals(engagement_id, proposals)

    def apply_hypothesis_proposals(self, engagement_id: str, hypotheses: list[dict[str, Any]]) -> dict[str, Any]:
        return self._repo.apply_hypothesis_proposals(engagement_id, hypotheses)

    def count_queued_outbox(self, engagement_id: str, *, scope_type: str = "graph") -> int:
        del engagement_id, scope_type
        return 0

    def enqueue_outbox(self, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        return {"queued": False, "local": True}

    def record_shadow_record(self, engagement_id: str, **kwargs: Any) -> dict[str, Any]:
        del engagement_id, kwargs
        return {"recorded": False, "local": True}

    def record_write_rejection(self, engagement_id: str, operation: str, reason: str, **kwargs: Any) -> None:
        del engagement_id, operation, reason, kwargs


# ── Attack paths (attack_graph_db local persistence) ─────────────────────


def replace_attack_paths(
    engagement_id: str, paths: list[dict[str, Any]], db_path: str | Path | None = None
) -> int:
    """Replace all stored attack paths for an engagement in local SQLite."""
    stamp = _now()
    with _LOCK, _connect(db_path) as conn:
        conn.execute(
            "DELETE FROM attack_paths WHERE engagement_id = ?", (str(engagement_id),)
        )
        for path in paths:
            conn.execute(
                "INSERT INTO attack_paths (id, engagement_id, path_nodes, risk_score, "
                "normalized_severity, chain_exploit_script, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    str(engagement_id),
                    json.dumps(path.get("path_nodes") or {}, default=str),
                    float(path.get("risk_score") or 0.0),
                    float(path.get("normalized_severity") or 0.0),
                    path.get("chain_exploit_script"),
                    stamp,
                ),
            )
        conn.commit()
    return len(paths)


def load_attack_paths(
    engagement_id: str, db_path: str | Path | None = None
) -> list[dict[str, Any]]:
    with _LOCK, _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT path_nodes, risk_score FROM attack_paths WHERE engagement_id = ? "
            "ORDER BY risk_score DESC, created_at ASC",
            (str(engagement_id),),
        ).fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        result.append(
            {
                "path_nodes": _json_load(row["path_nodes"], {}),
                "risk_score": row["risk_score"],
            }
        )
    return result


def delete_attack_paths(
    engagement_id: str, db_path: str | Path | None = None
) -> bool:
    with _LOCK, _connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM attack_paths WHERE engagement_id = ?", (str(engagement_id),)
        )
        conn.commit()
    return cursor.rowcount > 0


def count_attack_paths(engagement_id: str, db_path: str | Path | None = None) -> int:
    with _LOCK, _connect(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM attack_paths WHERE engagement_id = ?",
            (str(engagement_id),),
        ).fetchone()
    return int(row[0] if row else 0)


def load_local_attack_graph(
    engagement_id: str, db_path: str | Path | None = None
) -> Any | None:
    """Reconstruct an ``AttackGraph`` from local SQLite attack_paths rows."""
    from attack_graph import AttackGraph, Edge, Node, RelationshipType

    rows = load_attack_paths(engagement_id, db_path=db_path)
    if not rows:
        return None
    graph = AttackGraph(engagement_id)
    for row in rows:
        path_data = row.get("path_nodes") or {}
        for node_data in path_data.get("nodes", []):
            node_id = node_data.get("id", "")
            if node_id not in graph.nodes:
                graph.nodes[node_id] = Node(
                    node_id=node_id,
                    node_type=node_data.get("type", "vulnerability"),
                    data=node_data.get("data", {}),
                    cvss=node_data.get("cvss"),
                    confidence=node_data.get("confidence"),
                    prerequisites=node_data.get("prerequisites", []),
                    downstream_impacts=node_data.get("downstream_impacts", []),
                )
        existing_edges = {(e.from_node, e.to_node, e.type) for e in graph.edges}
        for edge_data in path_data.get("edges", []):
            edge_key = (
                edge_data.get("from_node", ""),
                edge_data.get("to_node", ""),
                edge_data.get("type", ""),
            )
            if edge_key in existing_edges:
                continue
            rel_type_str = edge_data.get("relationship_type", "independent")
            try:
                rel_type = RelationshipType(rel_type_str)
            except (ValueError, TypeError):
                rel_type = RelationshipType.INDEPENDENT
            graph.edges.append(
                Edge(
                    from_node=edge_key[0],
                    to_node=edge_key[1],
                    edge_type=edge_key[2],
                    correlation_factor=edge_data.get("correlation_factor", 1.0),
                    relationship_type=rel_type,
                )
            )
            existing_edges.add(edge_key)
    return graph


__all__ = [
    "LocalDispatcherGraph",
    "SQLiteGraphRepository",
    "count_attack_paths",
    "delete_attack_paths",
    "load_attack_paths",
    "load_local_attack_graph",
    "replace_attack_paths",
]
