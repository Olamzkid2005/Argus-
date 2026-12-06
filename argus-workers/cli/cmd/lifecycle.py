"""``argus lifecycle`` — inspect and close out an engagement's execution state.

Phase 7, part J: the lifecycle must be understandable from the CLI.

Two subcommands, both explicit:

``argus lifecycle status <engagement>``
    The durable closeout record, whether teardown is still pending, and (with
    ``--stale``) non-terminal worker sessions older than the staleness window.
    Read-only.

``argus lifecycle closeout <engagement> --outcome <outcome>``
    Runs the teardown and prints what each step did. ``--dry-run`` prints the
    current state and the plan without touching anything.

The command never reports a cancelled or failed outcome as a completed
assessment: the printed block keeps ``outcome`` (what happened) and ``status``
(how the cleanup went) as separate lines, exactly as the record stores them.
"""

from __future__ import annotations

import argparse
import json
import logging

logger = logging.getLogger("cli.cmd")


def _print_status(payload: dict) -> None:
    latest = payload.get("latest") or {}
    print(f"Engagement : {payload.get('engagement_id')}")
    print(f"Closed     : {'yes' if payload.get('closed') else 'no'}")
    print(f"Teardown   : {'pending' if payload.get('pending_teardown') else 'done'}")
    if payload.get("unavailable"):
        print(f"Record     : unavailable — {payload['unavailable']}")
    if latest:
        print(f"Outcome    : {latest.get('outcome', 'unknown')}  (what happened)")
        print(f"Status     : {latest.get('status', 'unknown')}  (how cleanup went)")
        print(f"Started    : {latest.get('started_at', '')}")
        print(f"Finished   : {latest.get('finished_at', '') or '—'}")
        if latest.get("reason"):
            print(f"Reason     : {latest['reason']}")
        for step in latest.get("steps", []):
            print(f"  · {step.get('name', '?'):<16} {step.get('status', '?')}")
        for problem in latest.get("problems", []):
            print(f"  ! {problem}")
        if latest.get("error"):
            print(f"  ! {latest['error']}")
    stale = payload.get("stale_executions") or []
    if stale:
        print("Stale executions (reported, not modified):")
        for entry in stale:
            print(
                f"  · {entry.get('kind')} {entry.get('identifier')} "
                f"state={entry.get('state')} age={int(entry.get('age_seconds', 0))}s"
            )


def cmd_lifecycle(args: argparse.Namespace) -> int:
    """Dispatch the lifecycle subcommands."""
    from runtime.closeout import (
        EngagementCloseout,
        closeout_engagement,
        detect_stale_executions,
    )

    action = getattr(args, "lifecycle_action", None) or "status"
    engagement_id = getattr(args, "engagement_id", "") or ""
    if not engagement_id:
        print("error: an engagement id is required")
        return 2

    if action == "status":
        payload = EngagementCloseout().status(engagement_id)
        if getattr(args, "stale", False):
            try:
                stale = detect_stale_executions()
            except Exception as exc:  # noqa: BLE001 — reported, not hidden
                payload["stale_unavailable"] = str(exc)
                stale = []
            payload["stale_executions"] = [
                entry.to_dict()
                for entry in stale
                if entry.engagement_id == engagement_id
            ]
        if getattr(args, "json", False):
            print(json.dumps(payload, indent=2))
        else:
            _print_status(payload)
        return 0 if payload.get("closed") else 1

    outcome = getattr(args, "outcome", "unknown") or "unknown"
    reason = getattr(args, "reason", "") or ""
    if getattr(args, "dry_run", False):
        payload = EngagementCloseout().status(engagement_id)
        print(
            f"Would close out {engagement_id} with outcome={outcome}"
            + (f" (reason: {reason})" if reason else "")
        )
        _print_status(payload)
        return 0

    try:
        result = closeout_engagement(engagement_id, outcome=outcome, reason=reason)
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    payload = result.to_dict()
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2))
    else:
        _print_status({"engagement_id": engagement_id, "latest": payload,
                       "closed": result.status == "completed",
                       "pending_teardown": result.status != "completed"})
        if result.already_closed:
            print("(already closed; teardown was not repeated)")
    return 0 if result.status == "completed" else 1
