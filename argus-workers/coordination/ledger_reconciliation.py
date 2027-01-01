"""Cross-ledger task reconciliation (F-15).

The TUI stores assessment tasks in its per-engagement SQLite database
(``assessment_tasks``), while the Python coordination runtime stores its tasks
in ``coord_tasks`` (SQLite in local mode, PostgreSQL in deployed mode). The two
ledgers were written independently and never compared, so divergence was
invisible to operators.

This module compares both ledgers for one engagement and returns a structured
report:

* matching keys: exact task id first, then non-empty ``dedupe_key``;
* status comparison uses a small alias map for lifecycle synonyms;
* unresolved rows are reported as ``only_in_tsqlite`` / ``only_in_coordination``;
* rows present in both with different canonical statuses are reported as
  ``status_mismatch``.

The reconciliation is read-only: it reports divergence and never rewrites
either ledger.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

#: Lifecycle synonyms across the two ledgers (canonical value on the right).
STATUS_ALIASES: dict[str, str] = {
    "IN_PROGRESS": "RUNNING",
    "ASSIGNED": "RUNNING",
    "CLAIMED": "RUNNING",
    "WAITING": "RUNNING",
    "SUBMITTED": "RUNNING",
    "RETRYING": "READY",
    "PENDING": "PENDING",
}


#: Statuses that end a task's lifecycle in either ledger.
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"ACCEPTED", "COMPLETED", "FAILED", "CANCELLED", "SKIPPED"}
)


def canonical_status(value: Any) -> str:
    status = str(value or "").strip().upper()
    return STATUS_ALIASES.get(status, status)


def terminal_outcome(value: Any) -> str:
    """Return the terminal outcome label for a task status, or ''."""
    canonical = canonical_status(value)
    return canonical if canonical in TERMINAL_STATUSES else ""


def read_tsqlite_tasks(
    engagement_db: str | Path | None, engagement_id: str
) -> list[dict[str, Any]]:
    """Read ``assessment_tasks`` rows from a TUI engagement SQLite database."""
    if not engagement_db:
        return []
    path = Path(engagement_db)
    if not path.exists():
        raise ValueError(f"engagement database not found: {path}")
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'assessment_tasks'"
        ).fetchone()
        if not exists:
            return []
        rows = conn.execute(
            "SELECT id, dedup_key, objective, status, source, phase_id, priority, "
            "attempt_count, created_at, updated_at FROM assessment_tasks "
            "WHERE engagement_id = ? ORDER BY priority DESC, created_at ASC",
            (str(engagement_id),),
        ).fetchall()
    finally:
        conn.close()
    return [
        {
            "id": str(row["id"]),
            "dedup_key": str(row["dedup_key"] or ""),
            "objective": str(row["objective"] or ""),
            "status": str(row["status"] or ""),
            "source": str(row["source"] or ""),
            "phase_id": str(row["phase_id"] or ""),
            "priority": row["priority"],
            "attempt_count": row["attempt_count"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        for row in rows
    ]


def _match_tasks(
    ts_tasks: list[dict[str, Any]], coord_tasks: list[dict[str, Any]]
) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str]], list[dict[str, Any]], list[dict[str, Any]]]:
    coord_by_id = {str(task.get("task_id") or ""): task for task in coord_tasks}
    coord_by_dedupe = {
        str(task.get("dedupe_key") or ""): task
        for task in coord_tasks
        if str(task.get("dedupe_key") or "")
    }
    matched: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    unmatched_ts: list[dict[str, Any]] = []
    used_coord_ids: set[str] = set()

    for ts_task in ts_tasks:
        coord = coord_by_id.get(str(ts_task["id"]))
        key_kind = "task_id"
        if coord is None:
            dedupe = str(ts_task.get("dedup_key") or "")
            if dedupe and dedupe in coord_by_dedupe:
                coord = coord_by_dedupe[dedupe]
                key_kind = "dedupe_key"
        if coord is None:
            unmatched_ts.append(ts_task)
            continue
        used_coord_ids.add(str(coord.get("task_id") or ""))
        matched.append((ts_task, coord, key_kind))

    unmatched_coord = [
        task for task in coord_tasks if str(task.get("task_id") or "") not in used_coord_ids
    ]
    return matched, unmatched_ts, unmatched_coord


def reconcile_task_ledgers(
    engagement_id: str,
    ts_tasks: Iterable[dict[str, Any]],
    coord_tasks: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Compare the TUI assessment ledger with the coordination task ledger.

    Reports per-phase divergence on status, attempt count and terminal
    outcome. Read-only: neither ledger is modified.
    """
    ts_list = list(ts_tasks)
    coord_list = list(coord_tasks)
    matched, unmatched_ts, unmatched_coord = _match_tasks(ts_list, coord_list)

    divergences: list[dict[str, Any]] = []
    comparisons: list[dict[str, Any]] = []
    by_phase: dict[str, dict[str, Any]] = {}
    in_sync = 0

    def phase_bucket(phase: str) -> dict[str, Any]:
        bucket = by_phase.get(phase)
        if bucket is None:
            bucket = {
                "phase": phase,
                "tsqlite_count": 0,
                "coordination_count": 0,
                "matched_count": 0,
                "in_sync_count": 0,
                "divergence_count": 0,
                "divergences": [],
            }
            by_phase[phase] = bucket
        return bucket

    def task_phase(ts_task: dict[str, Any] | None, coord: dict[str, Any] | None) -> str:
        for source in (ts_task, coord):
            if not source:
                continue
            value = source.get("phase_id") or source.get("phase")
            if value:
                return str(value)
        return "unphased"

    def record_divergence(item: dict[str, Any], phase: str) -> None:
        divergences.append(item)
        bucket = phase_bucket(phase)
        bucket["divergence_count"] += 1
        bucket["divergences"].append(item)

    for ts_task in ts_list:
        phase_bucket(task_phase(ts_task, None))["tsqlite_count"] += 1
    for coord in coord_list:
        phase_bucket(task_phase(None, coord))["coordination_count"] += 1

    for ts_task, coord, key_kind in matched:
        phase = task_phase(ts_task, coord)
        bucket = phase_bucket(phase)
        bucket["matched_count"] += 1
        ts_status = str(ts_task.get("status") or "").upper()
        coord_status = str(coord.get("status") or "").upper()
        same = canonical_status(ts_status) == canonical_status(coord_status)
        ts_attempts = int(ts_task.get("attempt_count") or 0)
        coord_attempts = int(coord.get("attempt_count") or 0)
        attempts_match = ts_attempts == coord_attempts
        ts_terminal = terminal_outcome(ts_status)
        coord_terminal = terminal_outcome(coord_status)
        terminal_match = ts_terminal == coord_terminal
        comparison = {
            "key_kind": key_kind,
            "phase": phase,
            "ts_task_id": ts_task.get("id"),
            "coord_task_id": coord.get("task_id"),
            "dedupe_key": ts_task.get("dedupe_key") or coord.get("dedupe_key") or "",
            "objective": ts_task.get("objective") or coord.get("title") or "",
            "ts_status": ts_status,
            "coord_status": coord_status,
            "status_match": same,
            "ts_attempt_count": ts_attempts,
            "coord_attempt_count": coord_attempts,
            "attempt_count_match": attempts_match,
            "ts_terminal_outcome": ts_terminal,
            "coord_terminal_outcome": coord_terminal,
            "terminal_outcome_match": terminal_match,
        }
        comparisons.append(comparison)
        if same and attempts_match and terminal_match:
            in_sync += 1
            bucket["in_sync_count"] += 1
        if not same:
            record_divergence(
                {
                    "kind": "status_mismatch",
                    "key_kind": key_kind,
                    "phase": phase,
                    "ts_task_id": ts_task.get("id"),
                    "coord_task_id": coord.get("task_id"),
                    "dedupe_key": ts_task.get("dedupe_key") or coord.get("dedupe_key") or "",
                    "objective": ts_task.get("objective") or coord.get("title") or "",
                    "ts_status": ts_status,
                    "coord_status": coord_status,
                },
                phase,
            )
        if not attempts_match:
            record_divergence(
                {
                    "kind": "attempt_count_mismatch",
                    "key_kind": key_kind,
                    "phase": phase,
                    "ts_task_id": ts_task.get("id"),
                    "coord_task_id": coord.get("task_id"),
                    "dedupe_key": ts_task.get("dedupe_key") or coord.get("dedupe_key") or "",
                    "ts_attempt_count": ts_attempts,
                    "coord_attempt_count": coord_attempts,
                },
                phase,
            )
        if not terminal_match:
            record_divergence(
                {
                    "kind": "terminal_outcome_mismatch",
                    "key_kind": key_kind,
                    "phase": phase,
                    "ts_task_id": ts_task.get("id"),
                    "coord_task_id": coord.get("task_id"),
                    "dedupe_key": ts_task.get("dedupe_key") or coord.get("dedupe_key") or "",
                    "ts_terminal_outcome": ts_terminal,
                    "coord_terminal_outcome": coord_terminal,
                },
                phase,
            )
    for ts_task in unmatched_ts:
        phase = task_phase(ts_task, None)
        record_divergence(
            {
                "kind": "only_in_tsqlite",
                "phase": phase,
                "ts_task_id": ts_task.get("id"),
                "dedupe_key": ts_task.get("dedupe_key") or "",
                "objective": ts_task.get("objective") or "",
                "ts_status": str(ts_task.get("status") or "").upper(),
                "ts_attempt_count": int(ts_task.get("attempt_count") or 0),
                "ts_terminal_outcome": terminal_outcome(ts_task.get("status")),
            },
            phase,
        )
    for coord in unmatched_coord:
        phase = task_phase(None, coord)
        record_divergence(
            {
                "kind": "only_in_coordination",
                "phase": phase,
                "coord_task_id": coord.get("task_id"),
                "dedupe_key": coord.get("dedupe_key") or "",
                "objective": coord.get("title") or coord.get("objective") or "",
                "coord_status": str(coord.get("status") or "").upper(),
                "coord_attempt_count": int(coord.get("attempt_count") or 0),
                "coord_terminal_outcome": terminal_outcome(coord.get("status")),
            },
            phase,
        )

    return {
        "engagement_id": str(engagement_id),
        "divergent": bool(divergences),
        "tsqlite_count": len(ts_list),
        "coordination_count": len(coord_list),
        "matched_count": len(matched),
        "in_sync_count": in_sync,
        "divergence_count": len(divergences),
        "comparisons": comparisons,
        "divergences": divergences,
        "by_phase": [by_phase[key] for key in sorted(by_phase)],
        "phase_divergence_count": sum(
            1 for bucket in by_phase.values() if bucket["divergence_count"] > 0
        ),
    }


def format_reconciliation(report: dict[str, Any]) -> str:
    lines = [
        f"Task ledger reconciliation for {report.get('engagement_id', '')}",
        f"  TUI SQLite assessment_tasks: {report.get('tsqlite_count', 0)}",
        f"  Coordination coord_tasks:    {report.get('coordination_count', 0)}",
        f"  Matched: {report.get('matched_count', 0)} "
        f"(in sync: {report.get('in_sync_count', 0)})",
        f"  Divergences: {report.get('divergence_count', 0)}",
        "",
        "IN SYNC" if not report.get("divergent") else "DIVERGENT",
    ]
    for bucket in report.get("by_phase") or []:
        lines.append(
            "  phase {phase}: ts={ts} coord={coord} matched={matched} "
            "in_sync={in_sync} divergences={div}".format(
                phase=bucket.get("phase"),
                ts=bucket.get("tsqlite_count", 0),
                coord=bucket.get("coordination_count", 0),
                matched=bucket.get("matched_count", 0),
                in_sync=bucket.get("in_sync_count", 0),
                div=bucket.get("divergence_count", 0),
            )
        )
    for item in report.get("divergences") or []:
        kind = item.get("kind")
        if kind == "status_mismatch":
            lines.append(
                f"  - status_mismatch: ts={item.get('ts_task_id')} ({item.get('ts_status')}) "
                f"vs coordination={item.get('coord_task_id')} ({item.get('coord_status')}) "
                f"dedupe={item.get('dedupe_key')}"
            )
        elif kind == "attempt_count_mismatch":
            lines.append(
                f"  - attempt_count_mismatch: ts={item.get('ts_task_id')} "
                f"(attempts={item.get('ts_attempt_count')}) vs coordination="
                f"{item.get('coord_task_id')} (attempts={item.get('coord_attempt_count')}) "
                f"phase={item.get('phase')}"
            )
        elif kind == "terminal_outcome_mismatch":
            lines.append(
                f"  - terminal_outcome_mismatch: ts={item.get('ts_task_id')} "
                f"({item.get('ts_terminal_outcome') or 'non-terminal'}) vs coordination="
                f"{item.get('coord_task_id')} ({item.get('coord_terminal_outcome') or 'non-terminal'}) "
                f"phase={item.get('phase')}"
            )
        elif kind == "only_in_tsqlite":
            lines.append(
                f"  - only_in_tsqlite: {item.get('ts_task_id')} ({item.get('ts_status')}) "
                f"dedupe={item.get('dedupe_key')}"
            )
        elif kind == "only_in_coordination":
            lines.append(
                f"  - only_in_coordination: {item.get('coord_task_id')} "
                f"({item.get('coord_status')}) dedupe={item.get('dedupe_key')}"
            )
        else:
            lines.append(f"  - {kind}: {item}")
    return "\n".join(lines)


__all__ = [
    "STATUS_ALIASES",
    "TERMINAL_STATUSES",
    "canonical_status",
    "format_reconciliation",
    "read_tsqlite_tasks",
    "reconcile_task_ledgers",
    "terminal_outcome",
]
