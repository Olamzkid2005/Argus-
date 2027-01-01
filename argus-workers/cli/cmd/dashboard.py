"""``argus dashboard`` — source-controlled local dashboard snapshot (F-16).

The former ``argus-platform`` Next.js dashboard was removed during the v5
migration; its build artifacts read PostgreSQL only and local engagements were
invisible. This command reads the real state from the local SQLite stores:

* the TUI engagement root DB (``<data dir>/argus.db``) and each engagement DB
  (``<data dir>/engagements/<id>/engagement.db``);
* the Python local assessment DB (``local_db_path()``);
* when a PostgreSQL ``DATABASE_URL`` is configured outside local mode, the
  ``mv_org_dashboard`` materialized view is included as well.

Read-only and safe to run from any CLI/TUI surface.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any


def _data_root() -> Path:
    configured = (os.environ.get("ARGUS_DATA_DIR") or "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".argus"


def _connect(path: Path) -> sqlite3.Connection | None:
    if not path.exists():
        return None
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    try:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def _findings_counts(
    conn: sqlite3.Connection, engagement_id: str, *, status_column: bool = True
) -> dict[str, int]:
    if not _table_exists(conn, "findings"):
        return {"total": 0, "critical": 0, "confirmed": 0}
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN CAST(severity AS INTEGER) >= 4 OR UPPER(COALESCE(severity, '')) IN ('CRITICAL','HIGH') THEN 1 ELSE 0 END) AS critical, "
            "SUM(CASE WHEN UPPER(COALESCE(status, '')) IN ('CONFIRMED','FINALIZED','VERIFIED') THEN 1 ELSE 0 END) AS confirmed "
            "FROM findings WHERE engagement_id = ?"
            if status_column
            else "SELECT COUNT(*) AS total, 0 AS critical, 0 AS confirmed FROM findings WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
    except sqlite3.Error:
        return {"total": 0, "critical": 0, "confirmed": 0}
    return {
        "total": int(row["total"] or 0),
        "critical": int(row["critical"] or 0),
        "confirmed": int(row["confirmed"] or 0),
    }


def _read_ts_store(root: Path) -> list[dict[str, Any]]:
    root_db = _connect(root / "argus.db")
    if root_db is None:
        return []
    try:
        if not _table_exists(root_db, "engagements"):
            return []
        rows = root_db.execute(
            "SELECT id, target, workflow, status, created_at, updated_at "
            "FROM engagements ORDER BY updated_at DESC"
        ).fetchall()
    finally:
        root_db.close()

    items: list[dict[str, Any]] = []
    for row in rows:
        engagement_id = str(row["id"])
        counts = {"total": 0, "critical": 0, "confirmed": 0}
        eng_db = _connect(root / "engagements" / engagement_id / "engagement.db")
        if eng_db is not None:
            try:
                counts = _findings_counts(eng_db, engagement_id)
            finally:
                eng_db.close()
        if counts["total"] == 0:
            db = _connect(root / "argus.db")
            if db is not None:
                try:
                    counts = _findings_counts(db, engagement_id)
                finally:
                    db.close()
        items.append(
            {
                "id": engagement_id,
                "target": str(row["target"] or ""),
                "workflow": str(row["workflow"] or ""),
                "status": str(row["status"] or "").upper(),
                "findings": counts,
                "updated_at": row["updated_at"],
                "source": "tui-sqlite",
            }
        )
    return items


def _read_python_store(path: Path) -> list[dict[str, Any]]:
    conn = _connect(path)
    if conn is None:
        return []
    try:
        if not _table_exists(conn, "engagements"):
            return []
        try:
            rows = conn.execute(
                "SELECT id, target, status, created_at, updated_at FROM engagements "
                "ORDER BY updated_at DESC"
            ).fetchall()
        except sqlite3.Error:
            return []
        items: list[dict[str, Any]] = []
        for row in rows:
            engagement_id = str(row["id"])
            counts = _findings_counts(conn, engagement_id)
            row_keys = set(row.keys())
            items.append(
                {
                    "id": engagement_id,
                    "target": str(
                        row["target"]
                        if "target" in row_keys
                        else (row["target_url"] if "target_url" in row_keys else "")
                        or ""
                    ),
                    "workflow": "",
                    "status": str(row["status"] or "").upper(),
                    "findings": counts,
                    "updated_at": row["updated_at"],
                    "source": "python-sqlite",
                }
            )
        return items
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def _read_pg_dashboard() -> list[dict[str, Any]]:
    if (os.environ.get("ARGUS_LOCAL_MODE", "").lower() in ("1", "true")):
        return []
    dsn = (os.environ.get("DATABASE_URL") or "").strip()
    if not dsn:
        return []
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor
    except Exception:  # noqa: BLE001 - optional dependency
        return []
    try:
        conn = psycopg2.connect(dsn, connect_timeout=3)
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT * FROM mv_org_dashboard LIMIT 100")
                return [dict(row) for row in cur.fetchall()]
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - dashboard must not fail on an unavailable view
        return []


def build_dashboard_snapshot(
    *,
    db_path: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    root = _data_root()
    local_path = Path(db_path).expanduser() if db_path else None
    if local_path is None:
        from database.sqlite_backend import local_db_path

        local_path = Path(local_db_path())

    merged: dict[str, dict[str, Any]] = {}
    for source_rows in (_read_python_store(local_path), _read_ts_store(root)):
        for item in source_rows:
            existing = merged.get(item["id"])
            if existing is None or (
                existing.get("source") != "tui-sqlite" and item.get("source") == "tui-sqlite"
            ):
                merged[item["id"]] = item
            elif item["findings"]["total"] > existing["findings"]["total"]:
                existing["findings"] = item["findings"]

    engagements = sorted(
        merged.values(),
        key=lambda item: str(item.get("updated_at") or ""),
        reverse=True,
    )
    by_status: dict[str, int] = {}
    for item in engagements:
        status = str(item.get("status") or "UNKNOWN")
        by_status[status] = by_status.get(status, 0) + 1
    findings_total = sum(item["findings"]["total"] for item in engagements)
    findings_critical = sum(item["findings"]["critical"] for item in engagements)
    findings_confirmed = sum(item["findings"]["confirmed"] for item in engagements)

    return {
        "sources": {
            "python_sqlite": str(local_path) if local_path.exists() else "",
            "tui_sqlite": str(root / "argus.db") if (root / "argus.db").exists() else "",
        },
        "engagements_total": len(engagements),
        "engagements_by_status": by_status,
        "findings_total": findings_total,
        "findings_critical": findings_critical,
        "findings_confirmed": findings_confirmed,
        "recent": engagements[: max(1, int(limit or 20))],
        "org_dashboard": _read_pg_dashboard(),
    }


def format_dashboard(snapshot: dict[str, Any]) -> str:
    lines = [
        "Argus Dashboard",
        "=" * 60,
        f"Sources: python={snapshot['sources']['python_sqlite'] or '(none)'}; "
        f"tui={snapshot['sources']['tui_sqlite'] or '(none)'}",
        f"Engagements: {snapshot['engagements_total']}",
        "  Status: " + (", ".join(f"{k}={v}" for k, v in sorted(snapshot["engagements_by_status"].items())) or "none"),
        f"Findings: total={snapshot['findings_total']} critical={snapshot['findings_critical']} "
        f"confirmed={snapshot['findings_confirmed']}",
        "",
        "Recent engagements:",
    ]
    recent = snapshot.get("recent") or []
    if not recent:
        lines.append("  (none)")
    for item in recent:
        findings = item.get("findings") or {}
        lines.append(
            f"  {item['id']}  {item['status']}  {item.get('target', '')}  "
            f"findings={findings.get('total', 0)} "
            f"(critical={findings.get('critical', 0)}, confirmed={findings.get('confirmed', 0)}) "
            f"[{item.get('source', '')}]"
        )
    if snapshot.get("org_dashboard"):
        lines.extend(["", f"PostgreSQL mv_org_dashboard rows: {len(snapshot['org_dashboard'])}"])
    return "\n".join(lines)


def cmd_dashboard(args: argparse.Namespace) -> int:
    try:
        snapshot = build_dashboard_snapshot(
            db_path=getattr(args, "db", None),
            limit=int(getattr(args, "limit", None) or 20),
        )
    except Exception as exc:  # noqa: BLE001 - surfaced to the operator
        print(f"error: dashboard failed: {exc}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(snapshot, indent=2, sort_keys=True, default=str))
    else:
        print(format_dashboard(snapshot))
    return 0


__all__ = ["build_dashboard_snapshot", "cmd_dashboard", "format_dashboard"]
