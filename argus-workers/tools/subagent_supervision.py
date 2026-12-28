#!/usr/bin/env python3
"""JSON command-line bridge for live subagent supervision.

Used by the TUI task supervisor and available to operators:

    python3 tools/subagent_supervision.py progress --json < payload.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)

from supervision import subagents  # noqa: E402


def _db_path(payload: dict[str, Any]) -> str | None:
    value = payload.get("db_path") or payload.get("db")
    return str(value) if value else None


def _limits(payload: dict[str, Any]) -> dict[str, Any] | None:
    limits = payload.get("limits")
    if isinstance(limits, dict):
        return limits
    collected: dict[str, Any] = {}
    for key in (
        "heartbeat_seconds",
        "evaluation_interval_seconds",
        "soft_runtime_seconds",
        "stagnation_seconds",
        "checkpoint_grace_seconds",
        "hard_runtime_seconds",
        "heartbeat_ms",
        "evaluation_interval_ms",
        "soft_runtime_ms",
        "stagnation_ms",
        "checkpoint_grace_ms",
        "hard_runtime_ms",
    ):
        if payload.get(key) is not None:
            collected[key] = payload[key]
    return collected or None


def dispatch(command: str, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = str(
        payload.get("engagement_id") or os.getenv("ARGUS_ENGAGEMENT_ID") or ""
    ).strip()
    task_id = str(payload.get("task_id") or payload.get("id") or "").strip()
    db_path = _db_path(payload)
    limits = _limits(payload)
    now_ts = payload.get("now_ts") or payload.get("now")
    if command == "start":
        return subagents.start_subagent(
            engagement_id,
            task_id,
            parent_agent_id=str(payload.get("parent_agent_id") or payload.get("parent_session_id") or ""),
            child_agent_id=str(payload.get("child_agent_id") or payload.get("agent") or ""),
            child_session_id=str(payload.get("child_session_id") or payload.get("session_id") or task_id),
            agent=str(payload.get("agent") or ""),
            objective=str(payload.get("objective") or payload.get("assigned_task") or ""),
            expected_outcome=str(payload.get("expected_outcome") or ""),
            replacement_of=str(payload.get("replacement_of") or ""),
            budget_seconds=payload.get("budget_seconds"),
            limits=limits,
            authorization=payload.get("authorization")
            if isinstance(payload.get("authorization"), dict)
            else None,
            task=str(payload.get("task") or ""),
            started_at=str(payload.get("started_at") or ""),
            db_path=db_path,
            now_ts=now_ts,
        )
    if command == "progress":
        snapshot = payload.get("snapshot")
        if not isinstance(snapshot, dict):
            snapshot = {
                key: value
                for key, value in payload.items()
                if key
                not in {
                    "engagement_id",
                    "task_id",
                    "db_path",
                    "db",
                    "now_ts",
                    "now",
                }
            }
        return subagents.publish_progress(
            engagement_id, task_id, snapshot, db_path=db_path, now_ts=now_ts
        )
    if command == "list":
        return {
            "subagents": subagents.list_subagents(
                engagement_id,
                active_only=bool(payload.get("active_only")),
                parent_agent_id=str(payload.get("parent_agent_id") or ""),
                descendant_of=str(payload.get("descendant_of") or ""),
                db_path=db_path,
            )
        }
    if command == "state":
        return subagents.get_subagent_state(
            engagement_id, task_id, now_ts=now_ts, limits=limits, db_path=db_path
        )
    if command == "findings":
        return subagents.get_findings_evidence(engagement_id, task_id, db_path=db_path)
    if command == "history":
        return subagents.get_history(
            engagement_id, task_id, db_path=db_path, limit=int(payload.get("limit") or 200)
        )
    if command == "redirect":
        return subagents.record_redirect(
            engagement_id,
            task_id,
            str(payload.get("instruction") or ""),
            reason=str(payload.get("reason") or ""),
            db_path=db_path,
            now_ts=now_ts,
        )
    if command == "checkpoint":
        snapshot = payload.get("snapshot")
        return subagents.request_checkpoint(
            engagement_id,
            task_id,
            reason=str(payload.get("reason") or "requested"),
            snapshot=snapshot if isinstance(snapshot, dict) else None,
            db_path=db_path,
            now_ts=now_ts,
        )
    if command == "terminate":
        return subagents.terminate_subagent(
            engagement_id,
            task_id,
            reason=str(payload.get("reason") or "cancelled"),
            detail=str(payload.get("detail") or ""),
            db_path=db_path,
            now_ts=now_ts,
        )
    if command == "supervise":
        return subagents.supervise_subagent(
            engagement_id, task_id, now_ts=now_ts, limits=limits, db_path=db_path
        )
    if command == "handover":
        return subagents.build_handover(
            engagement_id, task_id, db_path=db_path, now_ts=now_ts
        )
    if command == "prepare-replacement":
        snapshot = payload.get("snapshot")
        return subagents.prepare_replacement(
            engagement_id,
            task_id,
            snapshot=snapshot if isinstance(snapshot, dict) else None,
            db_path=db_path,
            now_ts=now_ts,
        )
    raise ValueError(f"unknown subagent supervision command: {command}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Argus subagent supervision bridge")
    parser.add_argument("command")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--db", default="")
    args = parser.parse_args()
    raw = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    try:
        payload = json.loads(raw) if raw else {}
    except ValueError as exc:
        print(json.dumps({"error": f"invalid JSON input: {exc}"}))
        return 1
    if not isinstance(payload, dict):
        print(json.dumps({"error": "input must be a JSON object"}))
        return 1
    if args.db:
        payload["db_path"] = args.db
    try:
        result = dispatch(args.command, payload)
    except Exception as exc:  # noqa: BLE001 - machine-readable error for the caller
        print(json.dumps({"error": str(exc)[:1000], "command": args.command}, default=str))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
