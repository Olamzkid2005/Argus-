"""Live subagent supervision: progress, checkpoints, termination and handover."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from supervision.progress import (
    _activity_row,
    _record_activity_in_session,
    _resolve_ts,
    evaluate_investigation,
)
from supervision.store import (
    StoreUnavailable,
    dump_json,
    emit_event,
    env_float,
    list_of_strings,
    load_json,
    new_id,
    parse_ts,
    redact_text,
    redact_value,
    store_for,
)

ACTIVE_STATUSES = frozenset({"running", "replacing"})
TERMINAL_STATUSES = frozenset(
    {"completed", "cancelled", "replaced", "timed_out", "crashed", "stagnated"}
)
PROGRESS_LIST_FIELDS = (
    "tools_invoked",
    "endpoints_examined",
    "new_evidence",
    "findings",
    "hypotheses_rejected",
)
MAX_PROGRESS_LIST_ITEMS = 200
DEFAULT_LIMITS = {
    "heartbeat_seconds": 30.0,
    "evaluation_interval_seconds": 60.0,
    "soft_runtime_seconds": 600.0,
    "stagnation_seconds": 300.0,
    "checkpoint_grace_seconds": 30.0,
    "hard_runtime_seconds": 900.0,
}


def supervision_defaults(overrides: dict[str, Any] | None = None) -> dict[str, float]:
    """Return global defaults with environment and per-task overrides."""
    limits = {
        "heartbeat_seconds": max(
            0.0, env_float("ARGUS_SUBAGENT_HEARTBEAT_SECONDS", 30.0)
        ),
        "evaluation_interval_seconds": max(
            0.0, env_float("ARGUS_SUBAGENT_EVALUATION_INTERVAL_SECONDS", 60.0)
        ),
        "soft_runtime_seconds": max(
            0.0, env_float("ARGUS_SUBAGENT_SOFT_RUNTIME_SECONDS", 600.0)
        ),
        "stagnation_seconds": max(
            0.0,
            env_float(
                "ARGUS_SUBAGENT_STAGNATION_SECONDS",
                env_float("ARGUS_STAGNATION_REVIEW_SECONDS", 300.0),
            ),
        ),
        "checkpoint_grace_seconds": max(
            0.0, env_float("ARGUS_SUBAGENT_CHECKPOINT_GRACE_SECONDS", 30.0)
        ),
        "hard_runtime_seconds": max(
            0.0, env_float("ARGUS_SUBAGENT_HARD_RUNTIME_SECONDS", 900.0)
        ),
    }
    for key, value in (overrides or {}).items():
        if value is None:
            continue
        try:
            number = float(value)
        except (TypeError, ValueError):
            continue
        if key.endswith("_ms"):
            target = key[:-3] + "_seconds"
        else:
            target = key
        if target in limits:
            limits[target] = max(0.0, number / 1000.0 if target.endswith("_seconds") and key.endswith("_ms") else number)
    return limits


def _progress_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    for key in PROGRESS_LIST_FIELDS:
        item[key] = list_of_strings(load_json(item.get(key), []))
    item["runtime_seconds"] = float(item.get("runtime_seconds") or 0.0)
    item["remaining_budget_seconds"] = float(item.get("remaining_budget_seconds") or 0.0)
    item["revision"] = int(item.get("revision") or 0)
    item["last_meaningful_progress_at"] = str(item.get("last_meaningful_progress_at") or "")
    return item


def _lifecycle_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["metadata"] = load_json(item.get("metadata"), {})
    item["runtime_seconds"] = float(item.get("runtime_seconds") or 0.0)
    item["budget_seconds"] = float(item.get("budget_seconds") or 0.0)
    return item


def _checkpoint_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["snapshot"] = load_json(item.get("snapshot"), {})
    return item


def _event_row(row: dict[str, Any]) -> dict[str, Any]:
    item = dict(row)
    item["payload"] = load_json(item.get("payload"), {})
    return item


def _limits_for_lifecycle(lifecycle: dict[str, Any] | None, overrides: dict[str, Any] | None = None) -> dict[str, float]:
    merged: dict[str, Any] = {}
    if lifecycle:
        stored = (lifecycle.get("metadata") or {}).get("limits")
        if isinstance(stored, dict):
            merged.update(stored)
    if overrides:
        merged.update(overrides)
    return supervision_defaults(merged)


def _terminal_status_for_reason(reason: str) -> tuple[str, str]:
    text = str(reason or "cancelled").strip().lower().replace("-", "_").replace(" ", "_")
    mapping = {
        "completed": ("completed", "completed"),
        "graceful_completion": ("completed", "completed"),
        "success": ("completed", "completed"),
        "cancelled": ("cancelled", "cancelled"),
        "canceled": ("cancelled", "cancelled"),
        "cancel": ("cancelled", "cancelled"),
        "operator_terminated": ("cancelled", "operator_terminated"),
        "replaced": ("replaced", "replaced"),
        "replacement": ("replaced", "replaced"),
        "timeout": ("timed_out", "timeout"),
        "timed_out": ("timed_out", "timed_out"),
        "hard_runtime_limit": ("timed_out", "hard_runtime_limit"),
        "hard_limit": ("timed_out", "hard_runtime_limit"),
        "crash": ("crashed", "crash"),
        "crashed": ("crashed", "crashed"),
        "error": ("crashed", "child_error"),
        "child_error": ("crashed", "child_error"),
        "stagnant": ("stagnated", "stagnation"),
        "stagnation": ("stagnated", "stagnation"),
    }
    return mapping.get(text, ("cancelled", text or "cancelled"))


def _snapshot_lists(raw: dict[str, Any] | None) -> dict[str, list[str]]:
    raw = raw or {}
    return {key: list_of_strings(raw.get(key)) for key in PROGRESS_LIST_FIELDS}


def start_subagent(
    engagement_id: str,
    task_id: str,
    *,
    parent_agent_id: str = "",
    child_agent_id: str = "",
    child_session_id: str = "",
    agent: str = "",
    objective: str = "",
    expected_outcome: str = "",
    replacement_of: str = "",
    budget_seconds: float | None = None,
    limits: dict[str, Any] | None = None,
    authorization: dict[str, Any] | None = None,
    task: str = "",
    started_at: str = "",
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Register a child task and emit its start/progress events once."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"stored": False, "reason": "engagement_id and task_id are required"}
    now = _resolve_ts(started_at or now_ts)
    stamp = now.isoformat()
    store = store_for(db_path, create=True)
    with store.tx() as db:
        inherited_limits: dict[str, Any] = {}
        inherited_auth: dict[str, Any] = {}
        if replacement_of:
            old_before = _lifecycle_row(
                db.one(
                    "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
                    (engagement_id, replacement_of),
                )
            )
            if old_before is not None:
                old_meta = old_before.get("metadata") or {}
                if isinstance(old_meta.get("limits"), dict):
                    inherited_limits = dict(old_meta["limits"])
                if isinstance(old_meta.get("authorization"), dict):
                    inherited_auth = dict(old_meta["authorization"])
        resolved_limits = supervision_defaults({**inherited_limits, **(limits or {})})
        resolved_budget = float(
            budget_seconds if budget_seconds is not None else resolved_limits["hard_runtime_seconds"]
        )
        effective_auth: dict[str, Any] = {}
        if inherited_auth or authorization:
            effective_auth = {**inherited_auth, **redact_value(authorization or {})}
        existing = _lifecycle_row(
            db.one(
                "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        )
        if existing is not None:
            if existing["status"] in TERMINAL_STATUSES:
                progress = _progress_row(
                    db.one(
                        "SELECT * FROM subagent_progress WHERE engagement_id = ? AND task_id = ?",
                        (engagement_id, task_id),
                    )
                )
                return {
                    "stored": True,
                    "duplicate_start": True,
                    "lifecycle": existing,
                    "progress": progress,
                    "limits": _limits_for_lifecycle(existing),
                }
            meta = dict(existing.get("metadata") or {})
            if limits:
                meta["limits"] = resolved_limits
            if effective_auth:
                meta["authorization"] = effective_auth
            db.update(
                "subagent_lifecycle",
                {
                    "parent_agent_id": parent_agent_id or existing.get("parent_agent_id", ""),
                    "child_agent_id": child_agent_id or existing.get("child_agent_id", ""),
                    "child_session_id": child_session_id or existing.get("child_session_id", ""),
                    "agent": agent or existing.get("agent", ""),
                    "objective": objective or existing.get("objective", ""),
                    "expected_outcome": expected_outcome or existing.get("expected_outcome", ""),
                    "metadata": dump_json(meta),
                    "updated_at": stamp,
                },
                "engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
            lifecycle = _lifecycle_row(
                db.one(
                    "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
                    (engagement_id, task_id),
                )
            )
            progress = _progress_row(
                db.one(
                    "SELECT * FROM subagent_progress WHERE engagement_id = ? AND task_id = ?",
                    (engagement_id, task_id),
                )
            )
            return {
                "stored": True,
                "duplicate_start": False,
                "lifecycle": lifecycle,
                "progress": progress,
                "limits": _limits_for_lifecycle(lifecycle, limits),
            }

        # Direct starts with replacement_of must enforce the same constraints
        # as prepare_replacement: never replace completed work and never launch
        # a second active/successful replacement for the same old task.
        if replacement_of:
            if old_before is None:
                return {
                    "stored": False,
                    "reason": "replacement target not found",
                    "replacement_of": replacement_of,
                }
            if old_before["status"] == "completed":
                return {
                    "stored": False,
                    "reason": "task already completed; replacement would duplicate completed work",
                    "lifecycle": old_before,
                }
            replacement_rows = [
                item
                for item in (
                    _lifecycle_row(row)
                    for row in db.execute(
                        "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND replacement_of = ?",
                        (engagement_id, replacement_of),
                    )
                )
                if item is not None and item.get("task_id") != task_id
            ]
            retryable = {"cancelled", "crashed", "stagnated", "timed_out"}
            blocking = next(
                (item for item in replacement_rows if item["status"] not in retryable),
                None,
            )
            if blocking is not None:
                return {
                    "stored": False,
                    "duplicate_replacement": True,
                    "reason": "replacement already exists; duplicate launch prevented",
                    "replacement_task_id": blocking["task_id"],
                }

        meta: dict[str, Any] = {"limits": resolved_limits}
        if task:
            meta["task"] = " ".join(str(task).split())[:4000]
        if effective_auth:
            meta["authorization"] = effective_auth
        row = {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "parent_agent_id": str(parent_agent_id or ""),
            "child_agent_id": str(child_agent_id or ""),
            "child_session_id": str(child_session_id or ""),
            "agent": str(agent or ""),
            "objective": " ".join(str(objective or "").split())[:4000],
            "expected_outcome": " ".join(str(expected_outcome or "").split())[:2000],
            "status": "running",
            "termination_reason": "",
            "started_at": stamp,
            "ended_at": "",
            "runtime_seconds": 0.0,
            "budget_seconds": resolved_budget,
            "replacement_of": str(replacement_of or ""),
            "replaced_by": "",
            "metadata": dump_json(meta),
            "created_at": stamp,
            "updated_at": stamp,
        }
        db.insert("subagent_lifecycle", row)
        progress_row = {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "parent_agent_id": str(parent_agent_id or ""),
            "child_agent_id": str(child_agent_id or ""),
            "child_session_id": str(child_session_id or ""),
            "assigned_task": str(objective or task or "")[:4000],
            "expected_outcome": str(expected_outcome or "")[:2000],
            "current_objective": str(objective or "")[:2000],
            "current_hypothesis": "",
            "status": "running",
            "tools_invoked": dump_json([]),
            "endpoints_examined": dump_json([]),
            "new_evidence": dump_json([]),
            "findings": dump_json([]),
            "hypotheses_rejected": dump_json([]),
            "current_blocker": "",
            "last_meaningful_progress_at": stamp,
            "runtime_seconds": 0.0,
            "remaining_budget_seconds": resolved_budget,
            "next_proposed_action": "",
            "revision": 1,
            "created_at": stamp,
            "updated_at": stamp,
        }
        db.insert("subagent_progress", progress_row)
        db.insert(
            "subagent_progress_history",
            {
                "id": new_id("sph"),
                "engagement_id": engagement_id,
                "task_id": task_id,
                "revision": 1,
                "snapshot": dump_json(progress_row),
                "created_at": stamp,
            },
        )
        emit_event(
            db,
            engagement_id,
            "subagent.started",
            task_id=task_id,
            agent_id=child_agent_id or agent,
            parent_agent_id=parent_agent_id,
            payload={
                "task_id": task_id,
                "agent": agent,
                "objective": objective,
                "expected_outcome": expected_outcome,
                "limits": resolved_limits,
                "replacement_of": replacement_of,
                "authorization": effective_auth,
            },
        )
        if replacement_of:
            old = _lifecycle_row(
                db.one(
                    "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
                    (engagement_id, replacement_of),
                )
            )
            if old is not None:
                old_started = parse_ts(old.get("started_at")) or now
                old_runtime = max(0.0, (now - old_started).total_seconds())
                db.update(
                    "subagent_lifecycle",
                    {
                        "status": "replaced" if old["status"] not in TERMINAL_STATUSES else old["status"],
                        "termination_reason": "replaced"
                        if old["status"] not in TERMINAL_STATUSES
                        else old.get("termination_reason", ""),
                        "replaced_by": task_id,
                        "ended_at": old.get("ended_at") or stamp,
                        "runtime_seconds": old.get("runtime_seconds") or old_runtime,
                        "updated_at": stamp,
                    },
                    "engagement_id = ? AND task_id = ?",
                    (engagement_id, replacement_of),
                )
                if old["status"] not in TERMINAL_STATUSES:
                    db.execute(
                        "UPDATE subagent_progress SET status = ?, updated_at = ? "
                        "WHERE engagement_id = ? AND task_id = ?",
                        ("replaced", stamp, engagement_id, replacement_of),
                    )
                emit_event(
                    db,
                    engagement_id,
                    "subagent.recovered",
                    task_id=task_id,
                    agent_id=child_agent_id or agent,
                    parent_agent_id=parent_agent_id,
                    payload={
                        "old_task_id": replacement_of,
                        "new_task_id": task_id,
                        "replacement_task_id": task_id,
                    },
                )
        lifecycle = _lifecycle_row(
            db.one(
                "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        )
        progress = _progress_row(
            db.one(
                "SELECT * FROM subagent_progress WHERE engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        )
    return {
        "stored": True,
        "duplicate_start": False,
        "lifecycle": lifecycle,
        "progress": progress,
        "limits": resolved_limits,
    }


def publish_progress(
    engagement_id: str,
    task_id: str,
    snapshot: dict[str, Any] | None = None,
    *,
    db_path: Any = None,
    now_ts: Any = None,
    **fields: Any,
) -> dict[str, Any]:
    """Persist one structured progress snapshot and every new discovery.

    Repeated heartbeats do not count as new material progress. Only newly seen
    evidence, findings, endpoints or rejected hypotheses update the meaningful
    progress timestamp and activity ledger.
    """
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"stored": False, "reason": "engagement_id and task_id are required"}
    incoming = dict(snapshot or {})
    incoming.update({key: value for key, value in fields.items() if value is not None})
    now = _resolve_ts(now_ts)
    stamp = now.isoformat()
    store = store_for(db_path, create=True)
    with store.tx() as db:
        lifecycle = _lifecycle_row(
            db.one(
                "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        )
        if lifecycle is None:
            # A progress report without a prior start is still registered, so
            # no live task is invisible to the supervisor.
            lifecycle_row = {
                "engagement_id": engagement_id,
                "task_id": task_id,
                "parent_agent_id": str(incoming.get("parent_agent_id") or ""),
                "child_agent_id": str(incoming.get("child_agent_id") or ""),
                "child_session_id": str(incoming.get("child_session_id") or ""),
                "agent": str(incoming.get("agent") or incoming.get("child_agent_id") or ""),
                "objective": str(incoming.get("assigned_task") or incoming.get("current_objective") or "")[:4000],
                "expected_outcome": str(incoming.get("expected_outcome") or "")[:2000],
                "status": "running",
                "termination_reason": "",
                "started_at": stamp,
                "ended_at": "",
                "runtime_seconds": 0.0,
                "budget_seconds": supervision_defaults()["hard_runtime_seconds"],
                "replacement_of": "",
                "replaced_by": "",
                "metadata": dump_json({"limits": supervision_defaults()}),
                "created_at": stamp,
                "updated_at": stamp,
            }
            db.insert("subagent_lifecycle", lifecycle_row)
            lifecycle = _lifecycle_row(lifecycle_row)
            emit_event(
                db,
                engagement_id,
                "subagent.started",
                task_id=task_id,
                payload={"task_id": task_id, "source": "progress_without_start"},
            )
        prev = _progress_row(
            db.one(
                "SELECT * FROM subagent_progress WHERE engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        )
        limits = _limits_for_lifecycle(lifecycle)
        meta = lifecycle.get("metadata") or {}
        if isinstance(meta.get("limits"), dict):
            limits = supervision_defaults(meta["limits"])
        started = parse_ts(lifecycle.get("started_at")) or now
        runtime = (now - started).total_seconds()
        runtime = max(
            0.0,
            float(incoming["runtime_seconds"])
            if incoming.get("runtime_seconds") is not None
            else runtime,
        )
        remaining = (
            float(incoming["remaining_budget_seconds"])
            if incoming.get("remaining_budget_seconds") is not None
            else max(0.0, float(lifecycle.get("budget_seconds") or limits["hard_runtime_seconds"]) - runtime)
        )
        prev_lists = _snapshot_lists(prev)
        raw_incoming = _snapshot_lists(incoming)
        # Progress lists are cumulative: a later heartbeat snapshot cannot erase
        # discoveries that were already committed, and repeated items are kept
        # once. New items are computed before the storage window is capped so
        # no burst of discoveries is silently dropped from events/activity.
        full_lists = {
            key: list_of_strings(
                [
                    *prev_lists[key],
                    *[redact_text(item, 1000) for item in raw_incoming[key]],
                ]
            )
            for key in PROGRESS_LIST_FIELDS
        }
        new_items = {
            key: [item for item in full_lists[key] if item not in prev_lists[key]]
            for key in PROGRESS_LIST_FIELDS
        }
        incoming_lists = {
            key: full_lists[key][-MAX_PROGRESS_LIST_ITEMS:]
            for key in PROGRESS_LIST_FIELDS
        }
        material_new = bool(
            new_items["new_evidence"]
            or new_items["findings"]
            or new_items["endpoints_examined"]
            or new_items["hypotheses_rejected"]
        )
        last_meaningful = str(incoming.get("last_meaningful_progress_at") or "").strip()
        if not last_meaningful:
            if material_new:
                last_meaningful = stamp
            else:
                last_meaningful = str(
                    (prev or {}).get("last_meaningful_progress_at")
                    or lifecycle.get("started_at")
                    or stamp
                )
        status = str(incoming.get("status") or (prev or {}).get("status") or "running").strip().lower()
        if lifecycle.get("status") in TERMINAL_STATUSES:
            # A late heartbeat or final snapshot must never rewrite the progress
            # status of a terminal lifecycle. Its discoveries still merge below.
            terminal_progress_status = {
                "completed": "completed",
                "cancelled": "cancelled",
                "replaced": "replaced",
                "timed_out": "timed_out",
                "crashed": "error",
                "stagnated": "stagnated",
            }.get(str(lifecycle.get("status")), str(lifecycle.get("status")))
            prev_status = str((prev or {}).get("status") or "").strip().lower()
            if prev_status in {
                "completed", "error", "failed", "cancelled", "timed_out",
                "crashed", "replaced", "stagnated",
            }:
                status = prev_status
            else:
                status = terminal_progress_status
        revision = int((prev or {}).get("revision") or 0) + 1
        row = {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "parent_agent_id": str(
                incoming.get("parent_agent_id")
                or (prev or {}).get("parent_agent_id")
                or lifecycle.get("parent_agent_id")
                or ""
            ),
            "child_agent_id": str(
                incoming.get("child_agent_id")
                or (prev or {}).get("child_agent_id")
                or lifecycle.get("child_agent_id")
                or lifecycle.get("agent")
                or ""
            ),
            "child_session_id": str(
                incoming.get("child_session_id")
                or (prev or {}).get("child_session_id")
                or lifecycle.get("child_session_id")
                or ""
            ),
            "assigned_task": str(
                incoming.get("assigned_task")
                or (prev or {}).get("assigned_task")
                or lifecycle.get("objective")
                or ""
            )[:4000],
            "expected_outcome": str(
                incoming.get("expected_outcome")
                or (prev or {}).get("expected_outcome")
                or lifecycle.get("expected_outcome")
                or ""
            )[:2000],
            "current_objective": str(
                incoming.get("current_objective")
                or (prev or {}).get("current_objective")
                or lifecycle.get("objective")
                or ""
            )[:2000],
            "current_hypothesis": str(
                incoming.get("current_hypothesis")
                if incoming.get("current_hypothesis") is not None
                else (prev or {}).get("current_hypothesis") or ""
            )[:1000],
            "status": status,
            "tools_invoked": dump_json(incoming_lists["tools_invoked"]),
            "endpoints_examined": dump_json(incoming_lists["endpoints_examined"]),
            "new_evidence": dump_json(incoming_lists["new_evidence"]),
            "findings": dump_json(incoming_lists["findings"]),
            "hypotheses_rejected": dump_json(incoming_lists["hypotheses_rejected"]),
            "current_blocker": str(
                incoming.get("current_blocker")
                if incoming.get("current_blocker") is not None
                else (prev or {}).get("current_blocker") or ""
            )[:1000],
            "last_meaningful_progress_at": last_meaningful,
            "runtime_seconds": runtime,
            "remaining_budget_seconds": remaining,
            "next_proposed_action": str(
                incoming.get("next_proposed_action")
                if incoming.get("next_proposed_action") is not None
                else (prev or {}).get("next_proposed_action") or ""
            )[:1000],
            "revision": revision,
            "created_at": (prev or {}).get("created_at") or stamp,
            "updated_at": stamp,
        }
        for key, limit in (
            ("assigned_task", 4000),
            ("expected_outcome", 2000),
            ("current_objective", 2000),
            ("current_hypothesis", 1000),
            ("current_blocker", 1000),
            ("next_proposed_action", 1000),
        ):
            row[key] = redact_text(row[key], limit)
        if prev is None:
            db.insert("subagent_progress", row)
        else:
            db.update(
                "subagent_progress",
                {key: value for key, value in row.items() if key not in {"engagement_id", "task_id", "created_at"}},
                "engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        db.insert(
            "subagent_progress_history",
            {
                "id": new_id("sph"),
                "engagement_id": engagement_id,
                "task_id": task_id,
                "revision": revision,
                "snapshot": dump_json(redact_value(row)),
                "created_at": stamp,
            },
        )
        emit_event(
            db,
            engagement_id,
            "subagent.progress",
            task_id=task_id,
            agent_id=row["child_agent_id"],
            parent_agent_id=row["parent_agent_id"],
            payload={
                "revision": revision,
                "status": status,
                "current_objective": row["current_objective"],
                "current_hypothesis": row["current_hypothesis"],
                "current_blocker": row["current_blocker"],
                "tools_invoked": incoming_lists["tools_invoked"][-12:],
                "endpoints_examined": incoming_lists["endpoints_examined"][-12:],
                "new_evidence_count": len(incoming_lists["new_evidence"]),
                "findings_count": len(incoming_lists["findings"]),
                "hypotheses_rejected_count": len(incoming_lists["hypotheses_rejected"]),
                "runtime_seconds": runtime,
                "remaining_budget_seconds": remaining,
                "next_proposed_action": row["next_proposed_action"],
            },
        )
        for evidence in new_items["new_evidence"]:
            emit_event(
                db,
                engagement_id,
                "subagent.evidence.discovered",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                payload={"kind": "evidence", "evidence": evidence, "snapshot_revision": revision},
                evidence_ref=evidence if ":" in evidence or "/" in evidence else "",
            )
            _record_activity_in_session(
                db,
                engagement_id,
                "evidence",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                endpoint="",
                evidence_ref=evidence if ":" in evidence or "/" in evidence else "",
                signature=f"evidence:{evidence}",
                material=True,
                payload={"evidence": evidence, "source": "subagent_progress"},
                now_ts=now,
            )
        for finding in new_items["findings"]:
            emit_event(
                db,
                engagement_id,
                "subagent.evidence.discovered",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                payload={"kind": "finding", "finding": finding, "snapshot_revision": revision},
            )
            _record_activity_in_session(
                db,
                engagement_id,
                "finding",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                signature=f"finding:{finding}",
                material=True,
                payload={"finding": finding, "source": "subagent_progress"},
                now_ts=now,
            )
        for endpoint in new_items["endpoints_examined"]:
            _record_activity_in_session(
                db,
                engagement_id,
                "endpoint",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                endpoint=endpoint,
                signature=f"endpoint:{endpoint}",
                material=True,
                payload={"endpoint": endpoint, "source": "subagent_progress"},
                now_ts=now,
            )
        for rejected in new_items["hypotheses_rejected"]:
            emit_event(
                db,
                engagement_id,
                "subagent.hypothesis.rejected",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                payload={"hypothesis": rejected, "snapshot_revision": revision},
            )
            _record_activity_in_session(
                db,
                engagement_id,
                "hypothesis_rejected",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                signature=f"rejected:{rejected}",
                material=True,
                payload={"hypothesis": rejected, "source": "subagent_progress"},
                now_ts=now,
            )
        for tool_name in new_items["tools_invoked"]:
            _record_activity_in_session(
                db,
                engagement_id,
                "tool_call",
                task_id=task_id,
                agent_id=row["child_agent_id"],
                parent_agent_id=row["parent_agent_id"],
                tool=tool_name,
                signature=f"{tool_name}||",
                material=False,
                payload={"from_progress": True, "unsuccessful": False},
                now_ts=now,
            )
        progress = _progress_row(row)
    assert progress is not None
    return {
        "stored": True,
        "progress": progress,
        "new_items": new_items,
        "discoveries": {
            "new_evidence": new_items["new_evidence"],
            "findings": new_items["findings"],
            "hypotheses_rejected": new_items["hypotheses_rejected"],
            "endpoints_examined": new_items["endpoints_examined"],
        },
    }


def _read_lifecycle(db: Any, engagement_id: str, task_id: str) -> dict[str, Any] | None:
    return _lifecycle_row(
        db.one(
            "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND task_id = ?",
            (engagement_id, task_id),
        )
    )


def _read_progress(db: Any, engagement_id: str, task_id: str) -> dict[str, Any] | None:
    return _progress_row(
        db.one(
            "SELECT * FROM subagent_progress WHERE engagement_id = ? AND task_id = ?",
            (engagement_id, task_id),
        )
    )


def _is_descendant(parent_of: dict[str, str], task_id: str, root: str) -> bool:
    """Whether ``task_id`` sits below ``root`` in the recorded hierarchy.

    Walks the recorded parent links, so a grandchild is a descendant of the
    coordinator as well as of its direct parent. The walk stops on a cycle or
    a missing link and returns False (fail closed).
    """
    seen: set[str] = set()
    current = parent_of.get(task_id, "")
    while current and current not in seen:
        if current == root:
            return True
        seen.add(current)
        current = parent_of.get(current, "")
    return False


def list_subagents(
    engagement_id: str,
    *,
    active_only: bool = False,
    parent_agent_id: str = "",
    descendant_of: str = "",
    db_path: Any = None,
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return []
    with store.tx() as db:
        if descendant_of:
            # The full engagement tree is needed to resolve ancestry, so the
            # caller-scoping filter is applied after the rows are read.
            rows = db.execute(
                "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? "
                "ORDER BY started_at",
                (engagement_id,),
            )
        elif parent_agent_id:
            rows = db.execute(
                "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND parent_agent_id = ? "
                "ORDER BY started_at",
                (engagement_id, str(parent_agent_id)),
            )
        else:
            rows = db.execute(
                "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? ORDER BY started_at",
                (engagement_id,),
            )
        progress_rows = db.execute(
            "SELECT * FROM subagent_progress WHERE engagement_id = ?", (engagement_id,)
        )
    progress_by_task = {
        row["task_id"]: item for row in progress_rows if (item := _progress_row(row)) is not None
    }
    items = [item for raw in rows if (item := _lifecycle_row(raw)) is not None]
    if descendant_of:
        root = str(descendant_of)
        parent_of = {str(item["task_id"]): str(item.get("parent_agent_id") or "") for item in items}
        items = [item for item in items if _is_descendant(parent_of, str(item["task_id"]), root)]
    result: list[dict[str, Any]] = []
    for item in items:
        if active_only and item["status"] not in ACTIVE_STATUSES:
            continue
        item["progress"] = progress_by_task.get(item["task_id"])
        result.append(item)
    return result


def get_subagent_state(
    engagement_id: str,
    task_id: str,
    *,
    now_ts: Any = None,
    limits: dict[str, Any] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"found": False, "reason": "engagement_id and task_id are required"}
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {"found": False, "reason": "engagement store not found"}
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"found": False, "reason": "subagent not found"}
        progress = _read_progress(db, engagement_id, task_id)
        checkpoint = _checkpoint_row(
            db.one(
                "SELECT * FROM subagent_checkpoints WHERE engagement_id = ? AND task_id = ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (engagement_id, task_id),
            )
        )
        events = [
            _event_row(row)
            for row in db.execute(
                "SELECT * FROM supervision_events WHERE engagement_id = ? AND task_id = ? "
                "ORDER BY created_at DESC LIMIT 30",
                (engagement_id, task_id),
            )
        ]
        result_row = db.one(
            "SELECT * FROM subagent_results WHERE engagement_id = ? AND task_id = ?",
            (engagement_id, task_id),
        )
    supervision = supervise_subagent(
        engagement_id, task_id, now_ts=now_ts, limits=limits, db_path=db_path
    )
    return {
        "found": True,
        "lifecycle": lifecycle,
        "progress": progress,
        "latest_checkpoint": checkpoint,
        "events": events,
        "result": dict(result_row) if result_row else None,
        "supervision": supervision,
    }


def supervise_subagent(
    engagement_id: str,
    task_id: str,
    *,
    now_ts: Any = None,
    limits: dict[str, Any] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Evaluate runtime limits, stagnation and checkpoint state for one child."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"action": "none", "reason": "engagement_id and task_id are required"}
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {"action": "none", "reason": "engagement store not found", "found": False}
    now = _resolve_ts(now_ts)
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"action": "none", "reason": "subagent not found", "found": False}
        progress = _read_progress(db, engagement_id, task_id)
        checkpoint = _checkpoint_row(
            db.one(
                "SELECT * FROM subagent_checkpoints WHERE engagement_id = ? AND task_id = ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (engagement_id, task_id),
            )
        )
    resolved_limits = _limits_for_lifecycle(lifecycle, limits)
    started = parse_ts(lifecycle.get("started_at")) or now
    runtime = max(0.0, (now - started).total_seconds())
    remaining = max(0.0, float(lifecycle.get("budget_seconds") or resolved_limits["hard_runtime_seconds"]) - runtime)
    progress_status = str((progress or {}).get("status") or "running").lower()
    if lifecycle["status"] not in ACTIVE_STATUSES or progress_status in {
        "completed", "error", "failed", "cancelled", "timed_out", "crashed", "replaced", "stagnated"
    }:
        return {
            "found": True,
            "action": "none",
            "reason": "terminal",
            "status": lifecycle["status"],
            "progress_status": progress_status,
            "runtime_seconds": runtime,
            "remaining_budget_seconds": remaining,
            "limits": resolved_limits,
            "hard_limit_reached": False,
            "soft_limit_reached": False,
            "stagnant": False,
            "stagnation_reasons": [],
            "checkpoint_required": False,
        }
    last_meaningful = parse_ts(
        (progress or {}).get("last_meaningful_progress_at")
        or lifecycle.get("started_at")
    ) or started
    since_meaningful = max(0.0, (now - last_meaningful).total_seconds())
    try:
        evaluation = evaluate_investigation(
            engagement_id,
            task_id=task_id,
            now_ts=now,
            stagnation_seconds=resolved_limits["stagnation_seconds"],
            db_path=db_path,
        )
    except Exception as exc:  # noqa: BLE001
        evaluation = {"detected": False, "reasons": [], "reason": str(exc)[:200]}
    waiting = progress_status == "waiting" or (
        progress_status != "blocked" and bool(evaluation.get("waiting"))
    )
    stagnation_reasons: list[str] = []
    if not waiting:
        stagnation_limit = resolved_limits["stagnation_seconds"]
        if (
            stagnation_limit >= 0
            and since_meaningful >= stagnation_limit
            and (since_meaningful > 0 or stagnation_limit == 0)
        ):
            stagnation_reasons.append(
                f"no meaningful subagent progress for {int(since_meaningful)}s"
            )
        for reason in evaluation.get("reasons") or []:
            if reason not in stagnation_reasons:
                stagnation_reasons.append(str(reason))
    stagnant = bool(stagnation_reasons)
    hard = runtime >= resolved_limits["hard_runtime_seconds"]
    soft = runtime >= resolved_limits["soft_runtime_seconds"]
    chk_ts = parse_ts((checkpoint or {}).get("created_at"))
    checkpoint_after_stagnation = bool(chk_ts and chk_ts >= last_meaningful)
    checkpoint_age = (now - chk_ts).total_seconds() if chk_ts else None
    grace = resolved_limits["checkpoint_grace_seconds"]
    action = "continue"
    reason = "on_track"
    checkpoint_required = False
    if hard:
        action = "terminate"
        reason = "hard_runtime_limit"
        checkpoint_required = True
    elif stagnant:
        if not checkpoint_after_stagnation:
            action = "checkpoint"
            reason = "stagnation"
            checkpoint_required = True
        elif checkpoint_age is not None and checkpoint_age < grace:
            action = "continue"
            reason = "checkpoint_grace"
        else:
            action = "replace"
            reason = "stagnation"
            checkpoint_required = True
    elif soft:
        soft_start = started + timedelta(seconds=resolved_limits["soft_runtime_seconds"])
        checkpoint_after_soft = bool(chk_ts and chk_ts >= soft_start)
        if not checkpoint_after_soft:
            action = "checkpoint"
            reason = "soft_runtime_limit"
            checkpoint_required = True
        else:
            action = "continue"
            reason = "soft_runtime_limit_checkpointed"
    elif waiting:
        reason = "legitimate_wait"
    elif progress_status == "blocked":
        reason = "blocked_but_not_stagnant_yet"
    return {
        "found": True,
        "action": action,
        "reason": reason,
        "status": lifecycle["status"],
        "progress_status": progress_status,
        "runtime_seconds": round(runtime, 3),
        "remaining_budget_seconds": round(remaining, 3),
        "since_meaningful_progress_seconds": round(since_meaningful, 3),
        "limits": resolved_limits,
        "hard_limit_reached": hard,
        "soft_limit_reached": soft,
        "stagnant": stagnant,
        "waiting": waiting,
        "stagnation_reasons": stagnation_reasons,
        "stagnation_evaluation": evaluation,
        "checkpoint_required": checkpoint_required,
        "checkpoint_after_stagnation": checkpoint_after_stagnation,
        "latest_checkpoint_id": (checkpoint or {}).get("id", ""),
        "checkpoint_age_seconds": round(checkpoint_age, 3) if checkpoint_age is not None else None,
    }


def get_checkpoints(
    engagement_id: str, task_id: str, *, db_path: Any = None, limit: int = 20
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return []
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return []
    with store.tx() as db:
        rows = db.execute(
            "SELECT * FROM subagent_checkpoints WHERE engagement_id = ? AND task_id = ? "
            "ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (engagement_id, task_id, int(limit)),
        )
    return [item for item in (_checkpoint_row(row) for row in rows) if item]


def _subagent_results_row(db: Any, engagement_id: str, task_id: str) -> dict[str, Any] | None:
    row = db.one(
        "SELECT * FROM subagent_results WHERE engagement_id = ? AND task_id = ?",
        (engagement_id, task_id),
    )
    return dict(row) if row else None


def _collect_discoveries(
    db: Any, engagement_id: str, task_id: str, progress: dict[str, Any] | None
) -> dict[str, list[str]]:
    evidence: list[str] = []
    findings: list[str] = []
    rejected: list[str] = []
    endpoints: list[str] = []
    if progress:
        evidence.extend(progress.get("new_evidence") or [])
        findings.extend(progress.get("findings") or [])
        rejected.extend(progress.get("hypotheses_rejected") or [])
        endpoints.extend(progress.get("endpoints_examined") or [])

    def add(target: list[str], value: Any) -> None:
        text = " ".join(str(value or "").split())
        if text and text not in target:
            target.append(text[:1000])

    history_rows = db.execute(
        "SELECT snapshot FROM subagent_progress_history WHERE engagement_id = ? AND task_id = ? "
        "ORDER BY revision",
        (engagement_id, task_id),
    )
    for row in history_rows:
        snap = load_json(row.get("snapshot"), {})
        if not isinstance(snap, dict):
            continue
        for item in list_of_strings(snap.get("new_evidence")):
            add(evidence, item)
        for item in list_of_strings(snap.get("findings")):
            add(findings, item)
        for item in list_of_strings(snap.get("hypotheses_rejected")):
            add(rejected, item)
        for item in list_of_strings(snap.get("endpoints_examined")):
            add(endpoints, item)
    activity_rows = db.execute(
        "SELECT kind, endpoint, evidence_ref, payload FROM investigation_activity "
        "WHERE engagement_id = ? AND task_id = ? ORDER BY created_at",
        (engagement_id, task_id),
    )
    for row in activity_rows:
        payload = load_json(row.get("payload"), {})
        if not isinstance(payload, dict):
            payload = {}
        kind = str(row.get("kind") or "")
        if kind == "evidence":
            add(evidence, row.get("evidence_ref") or payload.get("evidence") or payload.get("title") or "")
        elif kind == "finding":
            add(findings, payload.get("finding") or payload.get("title") or row.get("evidence_ref") or "")
        elif kind == "hypothesis_rejected":
            add(rejected, payload.get("hypothesis_id") or payload.get("hypothesis") or "")
        elif kind == "endpoint":
            add(endpoints, row.get("endpoint") or payload.get("endpoint") or "")
    return {
        "new_evidence": evidence,
        "findings": findings,
        "hypotheses_rejected": rejected,
        "endpoints_examined": endpoints,
    }


def save_checkpoint(
    engagement_id: str,
    task_id: str,
    *,
    reason: str = "requested",
    snapshot: dict[str, Any] | None = None,
    status: str = "saved",
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Persist a durable operational checkpoint for one subagent."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"saved": False, "reason": "engagement_id and task_id are required"}
    now = _resolve_ts(now_ts)
    stamp = now.isoformat()
    store = store_for(db_path, create=True)
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"saved": False, "reason": "subagent not found"}
        progress = _read_progress(db, engagement_id, task_id)
        discoveries = _collect_discoveries(db, engagement_id, task_id, progress)
        result = _subagent_results_row(db, engagement_id, task_id)
        supplied = dict(snapshot or {})
        merged_lists = _snapshot_lists(
            {
                key: list_of_strings(
                    [
                        *(discoveries.get(key) or []),
                        *(
                            supplied.get(key)
                            if isinstance(supplied.get(key), list)
                            else []
                        ),
                    ]
                )[-MAX_PROGRESS_LIST_ITEMS:]
                for key in PROGRESS_LIST_FIELDS
            }
        )
        objectives_summary: list[dict[str, Any]] = []
        current_strategy: dict[str, Any] = {}
        hypotheses: list[dict[str, Any]] = []
        rejected_hypotheses: list[dict[str, Any]] = []
        authorization: dict[str, Any] = {}
        try:
            from supervision import objectives as obj_service

            goals = obj_service.get_goal(engagement_id, db_path=db_path) or {}
            authorization = {
                "scope": goals.get("scope") or [],
                "policy": goals.get("policy") or {},
                "grants_execution": False,
            }
            objectives_summary = [
                {
                    "id": item["id"],
                    "kind": item["kind"],
                    "description": item.get("description", ""),
                    "status": item["status"],
                    "evidence_refs": item.get("evidence_refs", []),
                }
                for item in obj_service.list_objectives(engagement_id, db_path=db_path)
            ]
        except Exception:
            pass
        try:
            from supervision import progress as progress_service

            current_strategy = progress_service.get_strategy_status(
                engagement_id, db_path=db_path
            )
            all_hyp = progress_service.list_hypotheses(engagement_id, db_path=db_path)
            hypotheses = [
                {
                    "id": item.get("id"),
                    "description": item.get("description", ""),
                    "status": item.get("status", ""),
                    "attempts": item.get("attempts", 0),
                }
                for item in all_hyp
                if str(item.get("status") or "").upper() not in {"REJECTED"}
            ]
            rejected_hypotheses = [
                {
                    "id": item.get("id"),
                    "description": item.get("description", ""),
                    "rationale": item.get("rejection_rationale", ""),
                    "reconsideration_conditions": item.get("reconsideration_conditions", ""),
                }
                for item in all_hyp
                if str(item.get("status") or "").upper() == "REJECTED"
            ]
        except Exception:
            pass
        next_actions: list[str] = []
        if supplied.get("next_actions"):
            next_actions = list_of_strings(supplied.get("next_actions"))
        elif supplied.get("next_proposed_action") or (progress or {}).get("next_proposed_action"):
            next_actions = [
                str(
                    supplied.get("next_proposed_action")
                    or (progress or {}).get("next_proposed_action")
                )
            ]
        checkpoint_snapshot = redact_value(
            {
                "task_id": task_id,
                "engagement_id": engagement_id,
                "reason": reason,
                "status": str(supplied.get("status") or (progress or {}).get("status") or lifecycle["status"]),
                "assigned_task": supplied.get("assigned_task")
                or (progress or {}).get("assigned_task")
                or lifecycle.get("objective", ""),
                "expected_outcome": supplied.get("expected_outcome")
                or (progress or {}).get("expected_outcome")
                or lifecycle.get("expected_outcome", ""),
                "current_objective": supplied.get("current_objective")
                or (progress or {}).get("current_objective")
                or lifecycle.get("objective", ""),
                "current_hypothesis": supplied.get("current_hypothesis")
                or (progress or {}).get("current_hypothesis")
                or "",
                "current_blocker": supplied.get("current_blocker")
                or (progress or {}).get("current_blocker")
                or "",
                "tools_invoked": merged_lists["tools_invoked"],
                "endpoints_examined": merged_lists["endpoints_examined"],
                "new_evidence": merged_lists["new_evidence"],
                "findings": merged_lists["findings"],
                "hypotheses_rejected": merged_lists["hypotheses_rejected"],
                "last_meaningful_progress_at": supplied.get("last_meaningful_progress_at")
                or (progress or {}).get("last_meaningful_progress_at")
                or lifecycle.get("started_at", ""),
                "runtime_seconds": supplied.get("runtime_seconds")
                if supplied.get("runtime_seconds") is not None
                else (progress or {}).get("runtime_seconds", lifecycle.get("runtime_seconds", 0)),
                "remaining_budget_seconds": supplied.get("remaining_budget_seconds")
                if supplied.get("remaining_budget_seconds") is not None
                else (progress or {}).get("remaining_budget_seconds", 0),
                "next_actions": next_actions,
                "next_proposed_action": supplied.get("next_proposed_action")
                or (progress or {}).get("next_proposed_action")
                or (next_actions[0] if next_actions else ""),
                "objectives": objectives_summary,
                "hypotheses": hypotheses,
                "rejected_hypotheses": rejected_hypotheses,
                "strategy": current_strategy,
                "authorization": authorization,
                "last_result": {
                    "status": result.get("status", ""),
                    "output": str(result.get("output") or "")[:4000],
                    "error": str(result.get("error") or "")[:2000],
                }
                if result
                else {},
                "checkpoint_at": stamp,
                "child_cannot_respond": bool(supplied.get("child_cannot_respond")),
                "supervisor_snapshot": supplied,
            }
        )
        row = {
            "id": new_id("chk"),
            "engagement_id": engagement_id,
            "task_id": task_id,
            "parent_agent_id": lifecycle.get("parent_agent_id", ""),
            "child_agent_id": lifecycle.get("child_agent_id", ""),
            "reason": str(reason or "requested")[:300],
            "status": str(status or "saved")[:50],
            "snapshot": dump_json(checkpoint_snapshot),
            "created_at": stamp,
        }
        db.insert("subagent_checkpoints", row)
        emit_event(
            db,
            engagement_id,
            "subagent.checkpoint.saved",
            task_id=task_id,
            agent_id=lifecycle.get("child_agent_id", ""),
            parent_agent_id=lifecycle.get("parent_agent_id", ""),
            payload={
                "checkpoint_id": row["id"],
                "reason": row["reason"],
                "status": row["status"],
                "evidence_count": len(checkpoint_snapshot["new_evidence"]),
                "findings_count": len(checkpoint_snapshot["findings"]),
                "rejected_hypotheses_count": len(checkpoint_snapshot["hypotheses_rejected"]),
                "next_actions": next_actions[:5],
            },
        )
        _record_activity_in_session(
            db,
            engagement_id,
            "checkpoint",
            task_id=task_id,
            material=False,
            signature=f"checkpoint:{row['id']}",
            payload={"checkpoint_id": row["id"], "reason": reason},
            now_ts=now,
        )
        checkpoint = _checkpoint_row(row)
    assert checkpoint is not None
    snapshot_data = checkpoint["snapshot"]
    return {
        "saved": True,
        **checkpoint,
        "checkpoint_id": checkpoint["id"],
        "current_objective": snapshot_data.get("current_objective", ""),
        "current_hypothesis": snapshot_data.get("current_hypothesis", ""),
        "current_blocker": snapshot_data.get("current_blocker", ""),
        "new_evidence": snapshot_data.get("new_evidence", []),
        "findings": snapshot_data.get("findings", []),
        "hypotheses_rejected": snapshot_data.get("hypotheses_rejected", []),
        "next_actions": snapshot_data.get("next_actions", []),
    }


def request_checkpoint(
    engagement_id: str,
    task_id: str,
    *,
    reason: str = "requested",
    snapshot: dict[str, Any] | None = None,
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Request a checkpoint; fall back to the last committed state when needed."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"saved": False, "reason": "engagement_id and task_id are required"}
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {"saved": False, "reason": "engagement store not found"}
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        progress = _read_progress(db, engagement_id, task_id)
        if lifecycle is None:
            return {"saved": False, "reason": "subagent not found"}
        emit_event(
            db,
            engagement_id,
            "subagent.checkpoint.requested",
            task_id=task_id,
            payload={"reason": reason, "has_live_snapshot": bool(snapshot)},
        )
    supplied = dict(snapshot or {})
    if not supplied:
        supplied = {
            "child_cannot_respond": True,
            "assigned_task": (progress or {}).get("assigned_task")
            or lifecycle.get("objective", ""),
            "current_objective": (progress or {}).get("current_objective")
            or lifecycle.get("objective", ""),
            "current_hypothesis": (progress or {}).get("current_hypothesis", ""),
            "current_blocker": (progress or {}).get("current_blocker", ""),
            "next_proposed_action": (progress or {}).get("next_proposed_action", ""),
            "status": (progress or {}).get("status", lifecycle.get("status", "running")),
        }
    return save_checkpoint(
        engagement_id,
        task_id,
        reason=reason,
        snapshot=supplied,
        db_path=db_path,
        now_ts=now_ts,
    )


def record_redirect(
    engagement_id: str,
    task_id: str,
    instruction: str,
    *,
    reason: str = "",
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    instruction = " ".join(str(instruction or "").split())[:2000]
    if not engagement_id or not task_id or not instruction:
        return {"recorded": False, "reason": "engagement_id, task_id and instruction are required"}
    now = _resolve_ts(now_ts)
    stamp = now.isoformat()
    store = store_for(db_path, create=True)
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"recorded": False, "reason": "subagent not found"}
        if lifecycle["status"] not in ACTIVE_STATUSES:
            return {"recorded": False, "reason": f"subagent is {lifecycle['status']}"}
        meta = dict(lifecycle.get("metadata") or {})
        redirects = list(meta.get("redirects") or [])
        redirects.append(
            {
                "instruction": redact_text(instruction, 1000),
                "reason": str(reason or "")[:500],
                "at": stamp,
            }
        )
        meta["redirects"] = redirects[-20:]
        db.update(
            "subagent_lifecycle",
            {"metadata": dump_json(meta), "updated_at": stamp},
            "engagement_id = ? AND task_id = ?",
            (engagement_id, task_id),
        )
        event = emit_event(
            db,
            engagement_id,
            "subagent.redirected",
            task_id=task_id,
            agent_id=lifecycle.get("child_agent_id", ""),
            parent_agent_id=lifecycle.get("parent_agent_id", ""),
            payload={
                "instruction": instruction,
                "reason": reason,
                "redirect_count": len(redirects),
            },
        )
        _record_activity_in_session(
            db,
            engagement_id,
            "redirect",
            task_id=task_id,
            material=False,
            signature=f"redirect:{event['id']}",
            payload={"instruction": instruction[:500], "reason": reason},
            now_ts=now,
        )
    return {
        "recorded": True,
        "task_id": task_id,
        "instruction": instruction,
        "event_id": event["id"],
        "event": event,
    }


def terminate_subagent(
    engagement_id: str,
    task_id: str,
    *,
    reason: str = "cancelled",
    detail: str = "",
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Record a distinct terminal state while preserving all committed state."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"terminated": False, "reason": "engagement_id and task_id are required"}
    now = _resolve_ts(now_ts)
    stamp = now.isoformat()
    target_status, termination_reason = _terminal_status_for_reason(reason)
    store = store_for(db_path, create=True)
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"terminated": False, "reason": "subagent not found"}
        progress = _read_progress(db, engagement_id, task_id)
        if lifecycle["status"] in TERMINAL_STATUSES:
            return {
                "terminated": False,
                "already_terminal": True,
                "task_id": task_id,
                "status": lifecycle["status"],
                "termination_reason": lifecycle.get("termination_reason", ""),
                "lifecycle": lifecycle,
            }
        emit_event(
            db,
            engagement_id,
            "subagent.termination.requested",
            task_id=task_id,
            agent_id=lifecycle.get("child_agent_id", ""),
            parent_agent_id=lifecycle.get("parent_agent_id", ""),
            payload={
                "reason": termination_reason,
                "requested_reason": reason,
                "detail": detail,
                "progress_revision": (progress or {}).get("revision", 0),
            },
        )
        started = parse_ts(lifecycle.get("started_at")) or now
        runtime = max(
            0.0,
            (now - started).total_seconds(),
            float((progress or {}).get("runtime_seconds") or 0.0),
        )
        meta = dict(lifecycle.get("metadata") or {})
        meta["termination_detail"] = redact_text(detail, 1000)
        meta["terminated_at"] = stamp
        db.update(
            "subagent_lifecycle",
            {
                "status": target_status,
                "termination_reason": termination_reason,
                "ended_at": stamp,
                "runtime_seconds": runtime,
                "metadata": dump_json(meta),
                "updated_at": stamp,
            },
            "engagement_id = ? AND task_id = ?",
            (engagement_id, task_id),
        )
        progress_status = {
            "completed": "completed",
            "cancelled": "cancelled",
            "replaced": "replaced",
            "timed_out": "timed_out",
            "crashed": "error",
            "stagnated": "stagnated",
        }.get(target_status, target_status)
        if progress is not None:
            db.update(
                "subagent_progress",
                {"status": progress_status, "updated_at": stamp},
                "engagement_id = ? AND task_id = ?",
                (engagement_id, task_id),
            )
        event = emit_event(
            db,
            engagement_id,
            "subagent.terminated",
            task_id=task_id,
            agent_id=lifecycle.get("child_agent_id", ""),
            parent_agent_id=lifecycle.get("parent_agent_id", ""),
            payload={
                "status": target_status,
                "termination_reason": termination_reason,
                "requested_reason": reason,
                "detail": detail,
                "runtime_seconds": runtime,
                "preserved": {
                    "evidence_count": len((progress or {}).get("new_evidence") or []),
                    "findings_count": len((progress or {}).get("findings") or []),
                    "rejected_hypotheses_count": len(
                        (progress or {}).get("hypotheses_rejected") or []
                    ),
                    "progress_revision": (progress or {}).get("revision", 0),
                },
            },
        )
        updated = _read_lifecycle(db, engagement_id, task_id)
        _record_activity_in_session(
            db,
            engagement_id,
            "subagent_status",
            task_id=task_id,
            material=False,
            signature=f"terminate:{task_id}:{target_status}",
            payload={
                "status": target_status,
                "termination_reason": termination_reason,
                "detail": detail,
            },
            now_ts=now,
        )
    return {
        "terminated": True,
        "already_terminal": False,
        "task_id": task_id,
        "status": target_status,
        "termination_reason": termination_reason,
        "lifecycle": updated,
        "progress_status": progress_status,
        "event_id": event["id"],
    }


def finish_from_result(
    engagement_id: str,
    task_id: str,
    *,
    status: str,
    parent_session_id: str = "",
    agent: str = "",
    objective: str = "",
    output: str = "",
    error: str = "",
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Synchronise lifecycle state when a final subagent result arrives."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"updated": False, "reason": "engagement_id and task_id are required"}
    normalized = str(status or "").strip().lower()
    if normalized in {"running", "in_progress", "started"}:
        try:
            existing = get_subagent_state(
                engagement_id, task_id, db_path=db_path
            )
            if not existing.get("found"):
                start_subagent(
                    engagement_id,
                    task_id,
                    parent_agent_id=parent_session_id,
                    child_agent_id=agent,
                    agent=agent,
                    objective=objective,
                    task=objective,
                    db_path=db_path,
                    now_ts=now_ts,
                )
        except Exception:
            pass
        return {"updated": True, "status": "running"}
    reason = {
        "completed": "completed",
        "success": "completed",
        "error": "child_error",
        "failed": "child_error",
        "timeout": "timeout",
        "timed_out": "timed_out",
        "cancelled": "cancelled",
        "canceled": "cancelled",
        "crashed": "crash",
        "crash": "crash",
    }.get(normalized, normalized or "completed")
    store = store_for(db_path, create=True)
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
    if lifecycle is None:
        start_subagent(
            engagement_id,
            task_id,
            parent_agent_id=parent_session_id,
            child_agent_id=agent,
            agent=agent,
            objective=objective,
            task=objective,
            db_path=db_path,
            now_ts=now_ts,
        )
    if lifecycle and lifecycle["status"] in TERMINAL_STATUSES:
        return {
            "updated": False,
            "already_terminal": True,
            "status": lifecycle["status"],
            "termination_reason": lifecycle.get("termination_reason", ""),
        }
    detail = " ".join(str(output or error or "").split())[:500]
    result = terminate_subagent(
        engagement_id,
        task_id,
        reason=reason,
        detail=detail,
        db_path=db_path,
        now_ts=now_ts,
    )
    return {"updated": bool(result.get("terminated")), **result}


def get_findings_evidence(
    engagement_id: str, task_id: str, *, db_path: Any = None
) -> dict[str, Any]:
    """Return all durable intermediate discoveries, including after a crash."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {
            "found": False,
            "reason": "engagement_id and task_id are required",
            "new_evidence": [],
            "findings": [],
            "hypotheses_rejected": [],
            "endpoints_examined": [],
        }
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {"found": False, "reason": "engagement store not found"}
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"found": False, "reason": "subagent not found"}
        progress = _read_progress(db, engagement_id, task_id)
        discoveries = _collect_discoveries(db, engagement_id, task_id, progress)
        checkpoints = [
            _checkpoint_row(row)
            for row in db.execute(
                "SELECT * FROM subagent_checkpoints WHERE engagement_id = ? AND task_id = ? "
                "ORDER BY created_at DESC LIMIT 5",
                (engagement_id, task_id),
            )
        ]
        result = _subagent_results_row(db, engagement_id, task_id)
    evidence_refs = list_of_strings(
        [
            *(discoveries.get("new_evidence") or []),
            *(
                ref
                for checkpoint in checkpoints
                if checkpoint
                for ref in (checkpoint.get("snapshot") or {}).get("new_evidence") or []
            ),
        ]
    )
    return {
        "found": True,
        "engagement_id": engagement_id,
        "task_id": task_id,
        "status": lifecycle.get("status", ""),
        "assigned_task": lifecycle.get("objective", ""),
        "new_evidence": discoveries["new_evidence"],
        "findings": discoveries["findings"],
        "hypotheses_rejected": discoveries["hypotheses_rejected"],
        "endpoints_examined": discoveries["endpoints_examined"],
        "evidence_refs": evidence_refs,
        "latest_checkpoint": checkpoints[0] if checkpoints else None,
        "checkpoints": checkpoints,
        "last_result": result,
        "persisted": True,
    }


def get_history(
    engagement_id: str, task_id: str, *, db_path: Any = None, limit: int = 200
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"found": False, "activity": [], "events": [], "tool_invocations": []}
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {"found": False, "reason": "engagement store not found"}
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"found": False, "reason": "subagent not found"}
        activity_raw = db.execute(
            "SELECT * FROM investigation_activity WHERE engagement_id = ? AND task_id = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (engagement_id, task_id, int(limit)),
        )
        event_rows = db.execute(
            "SELECT * FROM supervision_events WHERE engagement_id = ? AND task_id = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (engagement_id, task_id, int(limit)),
        )
        tool_raw = db.execute(
            "SELECT * FROM tool_invocations WHERE engagement_id = ? AND task_id = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (engagement_id, task_id, int(limit)),
        )
        progress_history = db.execute(
            "SELECT revision, created_at FROM subagent_progress_history "
            "WHERE engagement_id = ? AND task_id = ? ORDER BY revision",
            (engagement_id, task_id),
        )
        result = _subagent_results_row(db, engagement_id, task_id)
    activity = [
        item
        for row in activity_raw
        if (item := _activity_row(row)) is not None
    ]
    tool_counts: dict[str, int] = {}
    failures: list[dict[str, Any]] = []
    for row in activity:
        if row.get("kind") == "tool_call" and row.get("tool"):
            tool_counts[row["tool"]] = tool_counts.get(row["tool"], 0) + 1
        if row.get("kind") == "tool_call" and (
            str(row.get("outcome_class") or "").upper()
            in {"EXECUTION_FAILED", "TESTED_AND_NEGATIVE", "BLOCKED_BY_DEFENSE", "INCONCLUSIVE"}
            or str(row.get("response_class") or "")
            in {"rate_limited_429", "auth_401", "forbidden_403", "not_found_404", "server_5xx", "timeout", "tool_failure"}
        ):
            failures.append(
                {
                    "tool": row.get("tool", ""),
                    "endpoint": row.get("endpoint", ""),
                    "outcome_class": row.get("outcome_class", ""),
                    "response_class": row.get("response_class", ""),
                    "created_at": row.get("created_at", ""),
                }
            )
    tools = []
    for row in tool_raw:
        item = dict(row)
        for key in ("prerequisites", "missing_dependencies", "evidence_refs"):
            item[key] = load_json(item.get(key), [])
        for key in ("selected", "permitted", "started", "result_influenced"):
            item[key] = bool(item.get(key))
        tools.append(item)
    return {
        "found": True,
        "engagement_id": engagement_id,
        "task_id": task_id,
        "lifecycle": lifecycle,
        "activity": activity,
        "events": [_event_row(row) for row in event_rows],
        "tool_invocations": tools,
        "tools_used": tool_counts,
        "failures": failures,
        "progress_revisions": [dict(row) for row in progress_history],
        "last_result": result,
    }


def _merged_findings(*groups: Any) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for group in groups:
        for item in group or []:
            if isinstance(item, dict):
                key = str(item.get("id") or item.get("title") or item.get("type") or item)
                merged[key] = item
            else:
                text = " ".join(str(item or "").split())
                if text:
                    merged.setdefault(text, {"title": text, "status": "from_checkpoint"})
    return list(merged.values())


def build_handover(
    engagement_id: str,
    task_id: str = "",
    *,
    spec: dict[str, Any] | None = None,
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Compile the complete context a replacement subagent needs."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    now = _resolve_ts(now_ts)
    try:
        from supervision import capabilities as cap_service
        from supervision import objectives as obj_service
        from supervision import progress as progress_service

        canonical = obj_service.canonical_engagement_state(
            engagement_id, db_path=db_path
        )
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False,
            "reason": f"canonical engagement state unavailable: {exc}",
            "engagement_id": engagement_id,
            "task_id": task_id,
        }
    lifecycle: dict[str, Any] | None = None
    progress: dict[str, Any] | None = None
    checkpoint: dict[str, Any] | None = None
    if task_id:
        try:
            store = store_for(db_path, create=False)
            with store.tx() as db:
                lifecycle = _read_lifecycle(db, engagement_id, task_id)
                progress = _read_progress(db, engagement_id, task_id)
                checkpoint = _checkpoint_row(
                    db.one(
                        "SELECT * FROM subagent_checkpoints WHERE engagement_id = ? AND task_id = ? "
                        "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                        (engagement_id, task_id),
                    )
                )
        except Exception:
            pass
    try:
        strategy_status = progress_service.get_strategy_status(engagement_id, db_path=db_path)
    except Exception:
        strategy_status = {}
    if spec is None:
        try:
            spec = cap_service.spec_recall_for_engagement(
                engagement_id,
                objective=str(
                    canonical.get("original_objective")
                    or (lifecycle or {}).get("objective")
                    or "security assessment"
                ),
                target=str(canonical.get("target") or ""),
                ctf=bool((canonical.get("ctf") or {}).get("flags")),
                db_path=db_path,
            )
        except Exception:
            spec = {"available": False, "candidates": [], "packet": ""}
    loaded_skills = [
        {
            "skill_id": item.get("skill_id"),
            "skill_name": item.get("skill_name"),
            "reason": item.get("reason"),
            "mapped_tools": item.get("mapped_tools", []),
            "executed": item.get("executed", False),
            "instructions_excerpt": item.get("instructions_excerpt", ""),
        }
        for item in canonical.get("skill_invocations") or []
        if item.get("loaded")
    ]
    failures = [
        {
            "tool": item.get("tool"),
            "outcome": item.get("outcome"),
            "outcome_class": item.get("outcome_class"),
            "reason": item.get("reason"),
        }
        for item in canonical.get("tool_invocations") or []
        if str(item.get("outcome_class") or "").upper()
        in {"EXECUTION_FAILED", "BLOCKED_BY_DEFENSE", "INCONCLUSIVE"}
        or item.get("outcome") == "failed"
    ]
    discoveries = {
        "new_evidence": [
            ref
            for ref in canonical.get("evidence_references") or []
            if isinstance(ref, str)
        ],
        "findings": [
            {
                "id": item.get("id"),
                "type": item.get("type"),
                "title": item.get("title"),
                "status": item.get("status"),
                "has_proof": item.get("has_proof"),
                "endpoint": item.get("endpoint"),
            }
            for item in canonical.get("findings") or []
        ],
        "hypotheses_rejected": [
            {
                "id": item.get("id"),
                "description": item.get("description"),
                "rationale": item.get("rejection_rationale"),
                "reconsideration_conditions": item.get("reconsideration_conditions"),
            }
            for item in canonical.get("rejected_hypotheses") or []
        ],
    }
    checkpoint_snapshot = (checkpoint or {}).get("snapshot") or {}
    if checkpoint_snapshot:
        discoveries["new_evidence"] = list_of_strings(
            [*discoveries["new_evidence"], *checkpoint_snapshot.get("new_evidence", [])]
        )
        discoveries["findings"] = _merged_findings(
            discoveries["findings"], checkpoint_snapshot.get("findings", [])
        )
    blocked_objective = next(
        (
            item
            for item in (canonical.get("objectives") or [])
            if item.get("kind") == "blocker" and item.get("status") == "blocked"
        ),
        None,
    )
    completed_objectives = [
        item["id"]
        for item in (canonical.get("completed_work") or {}).get("objectives") or []
    ]
    completed_tasks = [
        item["task_id"]
        for item in (canonical.get("completed_work") or {}).get("subagents") or []
    ]
    return {
        "available": True,
        "engagement_id": engagement_id,
        "task_id": task_id,
        "generated_at": now.isoformat(),
        "original_objective": canonical.get("original_objective", ""),
        "target": canonical.get("target", ""),
        "original_task": {
            "objective": (lifecycle or {}).get("objective", ""),
            "expected_outcome": (lifecycle or {}).get("expected_outcome", ""),
            "task": ((lifecycle or {}).get("metadata") or {}).get("task", ""),
        },
        "current_plan": canonical.get("investigation_plan") or {},
        "strategy": strategy_status,
        "completed_work": canonical.get("completed_work") or {},
        "pending_work": canonical.get("pending_work") or {},
        "objectives": canonical.get("objectives") or [],
        "objective_audit": canonical.get("objective_audit") or {},
        "active_hypotheses": canonical.get("active_hypotheses") or [],
        "rejected_hypotheses": canonical.get("rejected_hypotheses") or [],
        "discoveries": discoveries,
        "evidence_references": canonical.get("evidence_references") or [],
        "verification_results": canonical.get("verification_results") or [],
        "spec_experiences": spec,
        "loaded_skills": loaded_skills,
        "tool_failures": failures,
        "negative_results": canonical.get("negative_results") or [],
        "blocker": blocked_objective
        or (strategy_status or {}).get("blocker"),
        "limits": {
            "remaining_runtime_seconds": (progress or {}).get("remaining_budget_seconds", 0),
            "supervision": _limits_for_lifecycle(lifecycle) if lifecycle else supervision_defaults(),
        },
        "resource_budgets": canonical.get("resource_budgets") or {},
        "authorization": canonical.get("authorization") or {"grants_execution": False},
        "last_checkpoint": checkpoint,
        "last_progress": progress,
        "do_not_repeat": {
            "completed_objective_ids": completed_objectives,
            "completed_task_ids": completed_tasks,
            "rejected_hypothesis_ids": [
                item.get("id") for item in canonical.get("rejected_hypotheses") or []
            ],
            "failed_tools": list_of_strings(
                [item.get("tool") for item in failures if item.get("tool")]
            ),
            "note": (
                "Do not repeat completed tasks or rejected hypotheses unless new material "
                "evidence explicitly reopens them. Stay inside engagement scope and policy."
            ),
        },
    }


def prepare_replacement(
    engagement_id: str,
    task_id: str,
    *,
    snapshot: dict[str, Any] | None = None,
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Check duplicate constraints, checkpoint, and return a handover package."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        return {"allowed": False, "reason": "engagement_id and task_id are required"}
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {"allowed": False, "reason": "engagement store not found"}
    with store.tx() as db:
        lifecycle = _read_lifecycle(db, engagement_id, task_id)
        if lifecycle is None:
            return {"allowed": False, "reason": "subagent not found"}
        result = _subagent_results_row(db, engagement_id, task_id)
        replacements = db.execute(
            "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? AND replacement_of = ? "
            "ORDER BY started_at DESC",
            (engagement_id, task_id),
        )
    replacements_rows = [
        item for item in (_lifecycle_row(row) for row in replacements) if item is not None
    ]
    if lifecycle["status"] == "completed":
        return {
            "allowed": False,
            "reason": "task already completed; replacement would duplicate completed work",
            "completed_result": result,
            "lifecycle": lifecycle,
        }
    replacement_by = str(lifecycle.get("replaced_by") or "").strip()
    if replacement_by:
        existing = next(
            (
                item
                for item in replacements_rows
                if item["task_id"] == replacement_by
                and item["status"] not in {"cancelled", "crashed", "stagnated", "timed_out"}
            ),
            None,
        )
        if existing is not None:
            return {
                "allowed": False,
                "reason": "replacement already exists; duplicate launch prevented",
                "replacement_task_id": replacement_by,
                "existing_replacement": existing,
                "handover": build_handover(
                    engagement_id, task_id, db_path=db_path, now_ts=now_ts
                ),
            }
    active_replacement = next(
        (
            item
            for item in replacements_rows
            if item["status"] in ACTIVE_STATUSES
        ),
        None,
    )
    if active_replacement is not None:
        return {
            "allowed": False,
            "reason": "an active replacement already exists; duplicate launch prevented",
            "replacement_task_id": active_replacement["task_id"],
            "existing_replacement": active_replacement,
            "handover": build_handover(
                engagement_id, task_id, db_path=db_path, now_ts=now_ts
            ),
        }
    checkpoint = request_checkpoint(
        engagement_id,
        task_id,
        reason="pre-replacement",
        snapshot=snapshot,
        db_path=db_path,
        now_ts=now_ts,
    )
    handover = build_handover(
        engagement_id, task_id, db_path=db_path, now_ts=now_ts
    )
    return {
        "allowed": True,
        "task_id": task_id,
        "lifecycle": lifecycle,
        "checkpoint": checkpoint,
        "handover": handover,
        "result": result,
    }
