"""Engagement-scoped TODO persistence for adaptive free-flow investigations.

The model-facing Todo list lives in the TUI session database. This module keeps
an engagement-scoped mirror in supervision storage so tasks survive session
restarts, are deduplicated by content, and can be inspected by replanning and
observability. Reuses the existing supervision store; no separate database.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .store import (
    dump_json,
    emit_event,
    new_id,
    now_iso,
    redact_text,
    store_for,
)

VALID_STATUSES = ("pending", "in_progress", "completed", "cancelled")
_STATUS_ALIASES = {
    "in-progress": "in_progress",
    "in progress": "in_progress",
    "active": "in_progress",
    "done": "completed",
    "complete": "completed",
    "canceled": "cancelled",
    "blocked": "pending",
}
PRIORITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_STATUS_RANK = {"in_progress": 0, "pending": 1, "completed": 2, "cancelled": 3}


def _normalize_space(value: Any) -> str:
    return " ".join(str(value or "").split())


def _dedupe_key(content: str) -> str:
    normalized = _normalize_space(content).lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]


def _normalize_status(value: Any, default: str = "pending") -> str:
    text = _normalize_space(value).lower()
    text = _STATUS_ALIASES.get(text, text)
    return text if text in VALID_STATUSES else default


def _normalize_priority(value: Any, default: str = "medium") -> str:
    text = _normalize_space(value).lower()
    return text if text in PRIORITY_RANK else default


def _row_to_task(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "task_id": str(row.get("task_id") or ""),
        "engagement_id": str(row.get("engagement_id") or ""),
        "session_id": str(row.get("session_id") or ""),
        "content": str(row.get("content") or ""),
        "status": str(row.get("status") or "pending"),
        "priority": str(row.get("priority") or "medium"),
        "source": str(row.get("source") or "brief"),
        "dedupe_key": str(row.get("dedupe_key") or ""),
        "created_at": str(row.get("created_at") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def sync_tasks(
    engagement_id: str,
    items: Any,
    *,
    session_id: str = "",
    source: str = "brief",
    db_path: Any = None,
    replace: bool = False,
    agent_id: str = "",
) -> dict[str, Any]:
    """Upsert engagement tasks from a brief or todowrite payload.

    Deduplication is engagement-scoped and based on normalised content, so a
    task suggested by the brief and then written through todowrite updates one
    record instead of creating duplicates. ``replace`` cancels open tasks that
    disappeared from an authoritative todo list.
    """
    engagement = str(engagement_id or "").strip()
    if not engagement:
        raise ValueError("engagement_id is required")
    incoming: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in items or []:
        if isinstance(item, str):
            raw: dict[str, Any] = {"content": item}
        elif isinstance(item, dict):
            raw = item
        else:
            continue
        content = redact_text(_normalize_space(raw.get("content") or raw.get("title")), 1000)
        if not content:
            continue
        key = _dedupe_key(content)
        if key in seen:
            continue
        seen.add(key)
        incoming.append(
            {
                "content": content,
                "status": _normalize_status(raw.get("status")),
                "priority": _normalize_priority(raw.get("priority")),
                "dedupe_key": key,
            }
        )

    stamp = now_iso()
    added = 0
    updated = 0
    unchanged = 0
    cancelled = 0
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing_rows = db.execute(
            "SELECT * FROM freeflow_tasks WHERE engagement_id = ?", (engagement,)
        )
        existing = {str(row["dedupe_key"]): row for row in existing_rows}
        for entry in incoming:
            current = existing.get(entry["dedupe_key"])
            if current is None:
                db.insert(
                    "freeflow_tasks",
                    {
                        "task_id": new_id("ftask"),
                        "engagement_id": engagement,
                        "session_id": str(session_id or ""),
                        "dedupe_key": entry["dedupe_key"],
                        "content": entry["content"],
                        "status": entry["status"],
                        "priority": entry["priority"],
                        "source": str(source or "brief"),
                        "metadata": dump_json({}),
                        "created_at": stamp,
                        "updated_at": stamp,
                    },
                )
                added += 1
                continue
            current_status = _normalize_status(current.get("status"))
            current_priority = _normalize_priority(current.get("priority"))
            new_status = entry["status"]
            new_priority = entry["priority"]
            # A completed task must not silently regress to pending when a brief
            # re-suggests the same content.
            if current_status == "completed" and new_status == "pending":
                new_status = "completed"
            if current_status == new_status and current_priority == new_priority:
                if session_id and not current.get("session_id"):
                    db.update(
                        "freeflow_tasks",
                        {"session_id": str(session_id), "updated_at": stamp},
                        "task_id = ?",
                        (str(current["task_id"]),),
                    )
                    updated += 1
                else:
                    unchanged += 1
                continue
            db.update(
                "freeflow_tasks",
                {
                    "status": new_status,
                    "priority": new_priority,
                    "session_id": str(session_id or current.get("session_id") or ""),
                    "source": str(source or current.get("source") or "brief"),
                    "updated_at": stamp,
                },
                "task_id = ?",
                (str(current["task_id"]),),
            )
            updated += 1
        if replace:
            for key, current in existing.items():
                if key in seen:
                    continue
                # The model-facing todo list is per session. Replacing one
                # session's list must not cancel open tasks owned by another
                # session/agent in the same engagement.
                row_session = str(current.get("session_id") or "")
                if session_id and row_session and row_session != str(session_id):
                    continue
                status = _normalize_status(current.get("status"))
                if status in {"pending", "in_progress"}:
                    db.update(
                        "freeflow_tasks",
                        {"status": "cancelled", "updated_at": stamp},
                        "task_id = ?",
                        (str(current["task_id"]),),
                    )
                    cancelled += 1
        if added or updated or cancelled:
            emit_event(
                db,
                engagement,
                "investigation.todo.updated",
                task_id="",
                agent_id=str(agent_id or ""),
                payload={
                    "source": str(source or "brief"),
                    "session_id": str(session_id or ""),
                    "added": added,
                    "updated": updated,
                    "cancelled": cancelled,
                },
            )
    tasks = list_tasks(engagement, session_id=session_id, db_path=db_path)
    return {
        "engagement_id": engagement,
        "session_id": str(session_id or ""),
        "added": added,
        "updated": updated,
        "unchanged": unchanged,
        "cancelled": cancelled,
        "count": len(tasks),
        "tasks": tasks,
    }


def list_tasks(
    engagement_id: str,
    *,
    session_id: str = "",
    db_path: Any = None,
    include_cancelled: bool = False,
) -> list[dict[str, Any]]:
    engagement = str(engagement_id or "").strip()
    if not engagement:
        return []
    store = store_for(db_path, create=False, read_only=True)
    with store.tx() as db:
        if session_id:
            rows = db.execute(
                "SELECT * FROM freeflow_tasks WHERE engagement_id = ? AND "
                "(session_id = ? OR session_id = '')",
                (engagement, str(session_id)),
            )
        else:
            rows = db.execute(
                "SELECT * FROM freeflow_tasks WHERE engagement_id = ?", (engagement,)
            )
    tasks = [_row_to_task(row) for row in rows]
    if not include_cancelled:
        tasks = [task for task in tasks if task["status"] != "cancelled"]
    tasks.sort(
        key=lambda task: (
            _STATUS_RANK.get(task["status"], 9),
            -PRIORITY_RANK.get(task["priority"], 0),
            task["created_at"],
        )
    )
    return tasks


def counts(tasks: list[dict[str, Any]]) -> dict[str, int]:
    result = {"total": len(tasks), "pending": 0, "in_progress": 0, "completed": 0, "cancelled": 0}
    for task in tasks:
        status = str(task.get("status") or "pending")
        if status in result:
            result[status] += 1
    return result
