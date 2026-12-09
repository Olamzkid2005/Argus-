"""``argus lifecycle`` — inspect and close out an engagement's execution state.

Phase 7, part J: the lifecycle must be understandable from the CLI.

Three subcommands, all explicit:

``argus lifecycle status <engagement>``
    The durable closeout record, whether teardown is still pending, and (with
    ``--stale``) non-terminal worker sessions older than the staleness window.
    Read-only.

``argus lifecycle closeout <engagement> --outcome <outcome>``
    Runs the teardown and prints what each step did. ``--dry-run`` prints the
    current state and the plan without touching anything.

``argus lifecycle pre-gate <engagement> --target <target>``
    The read-only pre-gate: what is already done, which proposed steps repeat
    it. The output states whether the inspection was complete; when a source
    could not be read it says so explicitly and lists the reason. A partial
    inspection is never printed as a clean result.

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

    if action == "pre-gate":
        return _cmd_pre_gate(args, engagement_id)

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


def _print_pre_gate(payload: dict) -> None:
    print(f"Engagement  : {payload.get('engagement_id')}")
    print("Read-only   : yes (no active testing performed)")
    print(f"Authorized  : {'yes' if payload.get('authorized') else 'no'}"
          f"  ({payload.get('authorization_reason', '')})")
    complete = payload.get("inspection_complete", True)
    print(f"Inspection  : {'complete' if complete else 'INCOMPLETE — partial view only'}")
    for source in payload.get("sources", []):
        state = f"{source.get('rows', 0)} rows" if source.get("ok") else (
            f"UNAVAILABLE — {source.get('reason', '')}"
        )
        print(f"  · {source.get('name', '?'):<20} {state}")
    unavailable = payload.get("unavailable_sources") or []
    if unavailable:
        print("WARNING: this report cannot prove that no earlier work exists.")
        print("         Unreadable sources are listed above; nothing was found in")
        print("         the sources that were readable.")
    print(f"Prior work  : {payload.get('prior_work_count', 0)} record(s)")
    context = payload.get("observation_context") or {}
    if context.get("available"):
        tools = ", ".join(context.get("sources") or []) or "unknown"
        print(
            "Observations: "
            f"{context.get('durable_observations', 0)} durable "
            f"({context.get('corroborated', 0)} corroborated by 2+ sources, "
            f"{context.get('passes', 0)} pass(es); sources: {tools})"
        )
    elif context:
        # Optional enrichment: say it could not be read instead of printing a
        # zero that reads as "no durable observation exists".
        print(
            "Observations: durable context UNAVAILABLE — "
            f"{context.get('reason', '')}"
        )
    print(f"Duplicates  : {payload.get('duplicate_count', 0)}")
    for entry in payload.get("proposed_plan", []):
        verdict = "skip (already done)" if not entry.get("admitted") else "admitted"
        note = "" if entry.get("history_complete", True) else "  [history incomplete]"
        print(
            f"  · [{entry.get('index')}] {entry.get('tool', '?')} "
            f"{entry.get('endpoint', '') or entry.get('target', '')} — {verdict}{note}"
        )
        if entry.get("reason"):
            print(f"      {entry['reason']}")


def _cmd_pre_gate(args: argparse.Namespace, engagement_id: str) -> int:
    from runtime.pre_gate import (
        PreGateEvaluation,
        record_pre_gate_evaluation,
        run_pre_gate,
    )

    steps = []
    for raw in getattr(args, "step", None) or []:
        tool, _, endpoint = raw.partition(":")
        steps.append({"tool": tool, "arguments": {"endpoint": endpoint}})
    target = getattr(args, "target", "") or ""
    try:
        report = run_pre_gate(
            engagement_id,
            target=target,
            proposed_steps=steps,
        )
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        # Phase 11 / P-I: the same structured record the orchestrator writes, so
        # a failed evaluation is auditable from the CLI too. A non-zero exit here
        # is the fail-closed part: an evaluation that did not happen is not a
        # clean history.
        evaluation = PreGateEvaluation.failed(
            engagement_id,
            operation="cli.pre_gate",
            exc=exc,
            target=target,
        )
        record_pre_gate_evaluation(
            engagement_id, evaluation, enforcement_point="cli.pre_gate"
        )
        print(
            "error: pre-gate failed: "
            f"[{evaluation.category}] {evaluation.detail}"
        )
        return 2
    payload = report.to_dict()
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2))
    else:
        _print_pre_gate(payload)
    # A partial inspection is not a success: exit non-zero so a script cannot
    # treat an unreadable history as a clean result.
    return 0 if payload.get("inspection_complete", True) else 1
