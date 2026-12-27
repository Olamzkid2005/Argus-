#!/usr/bin/env python3
"""Native TUI bridge for the unified collaboration surface.

The TUI agent uses ``task`` to delegate subagent sessions. This helper exposes
the same durable collaboration layer to TUI forensics: shared discoveries,
structured agent messaging, hierarchy inspection and challenge/verification
records. Each TUI session maps to one collaboration agent (a subagent session
becomes a child of its parent session), so hierarchy and limits stay aligned.

Delegation itself is refused here when no executor is available; the TUI
``task`` tool owns subagent execution. Planning/coordination data only: this
helper grants no new scope or permissions.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)

# Tools that create a child requiring a real executor. The TUI task tool runs
# subagents; this helper has no executor, so it refuses these honestly.
_EXECUTION_TOOLS = frozenset(
    {"delegate_agent", "delegate_agents_parallel", "challenge_discovery"}
)


def _find_session_agent(
    authority: Any,
    engagement_id: str,
    session_key: str,
    session_id: str = "",
) -> dict[str, Any] | None:
    rows = authority.store.list_agents(engagement_id=engagement_id)

    def latest(matches: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not matches:
            return None
        return sorted(matches, key=lambda row: str(row.get("created_at") or ""))[-1]

    # Deterministic TUI agent ids are the native session id. Exact id and the
    # per-session metadata key are authoritative: child rows may inherit the
    # parent's session_id, so matching session_id first would select a sibling
    # or descendant instead of the intended parent agent.
    if session_id:
        exact = [row for row in rows if row.get("id") == session_id]
        if exact:
            return latest(exact)
    by_metadata = [
        row
        for row in rows
        if (row.get("metadata") or {}).get("tui_session_key") == session_key
    ]
    if by_metadata:
        return latest(by_metadata)
    return latest([row for row in rows if row.get("session_id") == session_key])


def resolve_handle(
    runtime: Any,
    engagement_id: str,
    session_id: str,
    parent_session_id: str = "",
    *,
    agent_id: str | None = None,
    objective: str | None = None,
    role: str | None = None,
    reason: str | None = None,
    execution_mode: str | None = None,
    tool_authorization: Any = None,
    agent_name: str = "",
    task_type: str = "specialist",
    resume_terminal: bool = True,
    replace_agent_id: str = "",
) -> Any:
    """Resolve (or create) the collaboration agent for one TUI session."""
    from agent.collaboration.models import ACTIVE_AGENT_STATUSES

    sid = str(session_id or "main").strip() or "main"
    session_key = f"tui:{sid}"
    chosen_id = str(agent_id or sid)
    existing = _find_session_agent(
        runtime.authority, engagement_id, session_key, session_id=sid
    )
    if existing is not None:
        if resume_terminal and existing.get("status") not in ACTIVE_AGENT_STATUSES:
            existing = runtime.authority.resume_agent(
                existing["id"], reason="TUI session resumed"
            )
        return runtime.handle(existing)

    if parent_session_id:
        parent_sid = str(parent_session_id).strip()
        parent_key = f"tui:{parent_sid}"
        parent_row = _find_session_agent(
            runtime.authority, engagement_id, parent_key, session_id=parent_sid
        )
        if parent_row is None:
            parent_handle = runtime.root_for_session(
                engagement_id,
                session_key=parent_key,
                role="Authority Coordinator",
                objective="TUI session coordination",
                execution_mode="conversation",
                tool_authorization=["*"],
                agent_id=parent_sid,
            )
        elif parent_row.get("status") not in ACTIVE_AGENT_STATUSES:
            resumed_parent = runtime.authority.resume_agent(
                parent_row["id"], reason="TUI parent session resumed"
            )
            parent_handle = runtime.handle(resumed_parent)
        else:
            parent_handle = runtime.handle(parent_row)
        metadata: dict[str, Any] = {
            "tui_session_key": session_key,
            "tui_parent_session": parent_key,
        }
        if agent_name:
            metadata["agent"] = agent_name
        child = runtime.authority.delegate(
            parent_handle.agent_id,
            objective=objective or f"TUI subagent session {sid}",
            role=role or "TUI Agent",
            task_type=task_type or "specialist",
            reason=reason or "TUI delegated session",
            execution_mode=execution_mode or "conversation",
            tool_authorization=tool_authorization,
            dedupe_key=f"tui-session:{sid}",
            reuse_dedupe=True,
            agent_id=chosen_id,
            metadata=metadata,
            replace_agent_id=replace_agent_id,
        )
        return runtime.handle(child)

    return runtime.root_for_session(
        engagement_id,
        session_key=session_key,
        role=role or "Authority Coordinator",
        objective=objective or "TUI session coordination",
        execution_mode=execution_mode or "conversation",
        tool_authorization=tool_authorization or ["*"],
        agent_id=chosen_id,
    )


def _session_agent(
    authority: Any, engagement_id: str, session_id: str
) -> dict[str, Any] | None:
    sid = str(session_id or "main").strip() or "main"
    return _find_session_agent(
        authority, engagement_id, f"tui:{sid}", session_id=sid
    )


def run_lifecycle_command(
    *,
    engagement_id: str,
    command: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Update the collaboration record owned by a native TUI task lifecycle."""
    from agent.collaboration.authority import CollaborationError
    from agent.collaboration.models import (
        ACTIVE_AGENT_STATUSES,
        TERMINAL_AGENT_STATUSES,
    )
    from agent.collaboration.runtime import CollaborativeRuntime

    engagement = str(engagement_id or "").strip()
    data = dict(payload or {})
    session_id = str(data.get("session_id") or "").strip()
    if not engagement:
        return {
            "success": False,
            "command": command,
            "error": "collaboration lifecycle commands require an engagement_id",
        }
    if not session_id:
        return {
            "success": False,
            "command": command,
            "error": "collaboration lifecycle commands require a session_id",
        }
    try:
        runtime = CollaborativeRuntime()
        authority = runtime.authority
        if command == "capacity":
            # Read-only: the effective delegation limits from the authority's own
            # configuration resolution and the current direct-child count from
            # the same persisted table the admission check counts. The prompt
            # must not compute capacity from a different source (session rows or
            # TUI settings) than enforcement uses.
            config = authority.limits()
            row = _session_agent(authority, engagement, session_id)
            count = 0
            if row is not None:
                with authority.store.transaction() as conn:
                    count = authority.store.count_children(conn, row["id"])
            # The persisted depth the authority itself uses for its
            # `child_depth = parent["depth"] + 1` check. The prompt must derive
            # the remaining delegation budget from THIS, not from a separate
            # walk of the OpenCode session tree that can undercount.
            depth = int(row.get("depth") or 0) if row is not None else None
            return {
                "success": True,
                "command": command,
                "max_depth": config.max_depth,
                "max_direct_children": config.max_direct_children,
                "config_source": config.source,
                "current_children": count,
                "remaining_direct_children": max(0, config.max_direct_children - count),
                # False when this bound session has NO collaboration record yet —
                # e.g. a root coordinator reaching its first prompt before its
                # first delegation creates the root record. The caller must decide
                # the effective depth from that state (the authority creates such
                # a root at depth 0) rather than treating it as "available, depth
                # omitted".
                "record_found": row is not None,
                "depth": depth,
                "remaining_depth": (
                    max(0, config.max_depth - depth) if depth is not None else None
                ),
                "agent_id": row["id"] if row is not None else "",
            }
        row = _session_agent(authority, engagement, session_id)
        if command == "register":
            if row is not None:
                # A real task launch may resume a terminal session; reopen the
                # record here, before any late lifecycle event can arrive.
                if row.get("status") in TERMINAL_AGENT_STATUSES:
                    row = authority.resume_agent(
                        row["id"], reason="TUI task resumed"
                    )
                return {
                    "success": True,
                    "command": command,
                    "created": False,
                    "agent_id": row["id"],
                    "status": row.get("status", ""),
                    "agent": row,
                }
            handle = resolve_handle(
                runtime,
                engagement,
                session_id,
                str(data.get("parent_session_id") or "").strip(),
                objective=str(data.get("objective") or ""),
                role=str(data.get("role") or "TUI Agent"),
                reason=str(data.get("reason") or "TUI task"),
                execution_mode=str(data.get("execution_mode") or "tui"),
                tool_authorization=data.get("tool_authorization"),
                agent_name=str(data.get("agent") or ""),
                task_type=str(data.get("task_type") or "tui_task"),
                resume_terminal=False,
                replace_agent_id=str(
                    data.get("replace_agent_id")
                    or data.get("replacement_of")
                    or ""
                ).strip(),
            )
            row = handle.refresh()
            return {
                "success": True,
                "command": command,
                "created": True,
                "agent_id": handle.agent_id,
                "status": row.get("status", ""),
                "agent": row,
            }
        if row is None:
            return {
                "success": False,
                "command": command,
                "error": f"TUI session {session_id!r} has no collaboration agent record",
            }
        handle = runtime.handle(row)
        if command == "lookup":
            return {
                "success": True,
                "command": command,
                "agent_id": row["id"],
                "status": row.get("status", ""),
                "agent": row,
            }
        if command == "running":
            # A late running event (for example racing a cancellation) must not
            # resurrect a terminal record. Reopening happens only in register
            # when a task is actually launched.
            if row.get("status") in TERMINAL_AGENT_STATUSES:
                return {
                    "success": True,
                    "command": command,
                    "ignored": True,
                    "agent_id": row["id"],
                    "status": row.get("status", ""),
                    "agent": row,
                }
            progress = str(data.get("progress") or "").strip()
            updated = handle.update_status(
                "running", progress=progress[:4000] if progress else None
            )
            if updated.get("status") in TERMINAL_AGENT_STATUSES:
                return {
                    "success": True,
                    "command": command,
                    "ignored": True,
                    "agent_id": updated["id"],
                    "status": updated.get("status", ""),
                    "agent": updated,
                }
            return {
                "success": True,
                "command": command,
                "agent_id": updated["id"],
                "status": updated["status"],
                "agent": updated,
            }
        if command == "progress":
            if row.get("status") not in ACTIVE_AGENT_STATUSES:
                return {
                    "success": True,
                    "command": command,
                    "ignored": True,
                    "agent_id": row["id"],
                    "status": row.get("status", ""),
                    "agent": row,
                }
            progress = str(data.get("progress") or "")[:4000]
            updated = handle.update_progress(
                progress,
                objective=str(data.get("objective") or "").strip() or None,
            )
            if updated.get("status") not in ACTIVE_AGENT_STATUSES:
                return {
                    "success": True,
                    "command": command,
                    "ignored": True,
                    "agent_id": updated["id"],
                    "status": updated.get("status", ""),
                    "agent": updated,
                }
            return {
                "success": True,
                "command": command,
                "agent_id": updated["id"],
                "status": updated["status"],
                "agent": updated,
            }
        if command == "completed":
            if row.get("status") == "completed":
                return {
                    "success": True,
                    "command": command,
                    "duplicate": True,
                    "agent_id": row["id"],
                    "status": row["status"],
                    "agent": row,
                }
            if row.get("status") in TERMINAL_AGENT_STATUSES:
                return {
                    "success": False,
                    "command": command,
                    "agent_id": row["id"],
                    "status": row.get("status", ""),
                    "error": f"agent is already {row.get('status')}",
                }
            summary = str(data.get("summary") or "")[:4000]
            result = data.get("result")
            result_dict = dict(result) if isinstance(result, dict) else {}
            result_dict.setdefault("summary", summary)
            if isinstance(result_dict.get("output"), str):
                result_dict["output"] = result_dict["output"][:20000]
            updated = handle.complete(summary=summary, result=result_dict)
            if updated.get("status") != "completed":
                return {
                    "success": False,
                    "command": command,
                    "agent_id": updated["id"],
                    "status": updated.get("status", ""),
                    "error": f"agent is already {updated.get('status')}",
                }
            return {
                "success": True,
                "command": command,
                "agent_id": updated["id"],
                "status": updated["status"],
                "agent": updated,
            }
        if command == "failed":
            if row.get("status") == "failed":
                return {
                    "success": True,
                    "command": command,
                    "duplicate": True,
                    "agent_id": row["id"],
                    "status": row["status"],
                    "agent": row,
                }
            if row.get("status") in TERMINAL_AGENT_STATUSES:
                return {
                    "success": False,
                    "command": command,
                    "agent_id": row["id"],
                    "status": row.get("status", ""),
                    "error": f"agent is already {row.get('status')}",
                }
            updated = handle.fail(
                str(data.get("error") or "task failed")[:4000]
            )
            if updated.get("status") != "failed":
                return {
                    "success": False,
                    "command": command,
                    "agent_id": updated["id"],
                    "status": updated.get("status", ""),
                    "error": f"agent is already {updated.get('status')}",
                }
            return {
                "success": True,
                "command": command,
                "agent_id": updated["id"],
                "status": updated["status"],
                "agent": updated,
            }
        if command == "cancelled":
            if row.get("status") == "cancelled":
                return {
                    "success": True,
                    "command": command,
                    "duplicate": True,
                    "cancelled": [],
                    "agent_id": row["id"],
                    "status": row["status"],
                    "agent": row,
                }
            if row.get("status") in TERMINAL_AGENT_STATUSES:
                return {
                    "success": False,
                    "command": command,
                    "agent_id": row["id"],
                    "status": row.get("status", ""),
                    "error": f"agent is already {row.get('status')}",
                }
            cancelled = handle.cancel(str(data.get("reason") or "cancelled"))
            updated = handle.refresh()
            if updated.get("status") != "cancelled":
                return {
                    "success": False,
                    "command": command,
                    "agent_id": updated["id"],
                    "status": updated.get("status", ""),
                    "error": f"agent is already {updated.get('status')}",
                }
            return {
                "success": True,
                "command": command,
                "cancelled": cancelled,
                "agent_id": updated["id"],
                "status": updated.get("status", ""),
                "agent": updated,
            }
        return {
            "success": False,
            "command": command,
            "error": f"Unknown collaboration lifecycle command: {command}",
        }
    except CollaborationError as exc:
        reason = getattr(exc, "reason", "")
        return {
            "success": False,
            "command": command,
            "error": str(exc),
            "reason": reason,
        }
    except Exception as exc:  # noqa: BLE001 - return a structured refusal
        return {"success": False, "command": command, "error": str(exc)}


def run_collaboration_tool(
    *,
    engagement_id: str,
    session_id: str,
    tool: str,
    arguments: dict[str, Any] | None = None,
    parent_session_id: str = "",
) -> dict[str, Any]:
    """Run one collaboration tool call for a TUI session."""
    from agent.collaboration.runtime import CollaborativeRuntime
    from agent.collaboration.tools import (
        COLLABORATION_TOOL_NAMES,
        dispatch_collaboration_tool,
    )

    if not str(engagement_id or "").strip():
        return {
            "success": False,
            "tool": tool,
            "error": "collaboration tools require an engagement_id",
        }
    if tool in _EXECUTION_TOOLS:
        return {
            "success": False,
            "tool": tool,
            "error": (
                f"collaboration tool '{tool}' is unavailable in the TUI helper: "
                "no agent executor is configured here. Use the task tool to "
                "spawn subagents, then use this tool for messaging, discoveries "
                "and hierarchy inspection."
            ),
        }
    if tool not in COLLABORATION_TOOL_NAMES:
        return {
            "success": False,
            "tool": tool,
            "error": f"Unknown collaboration tool: {tool}",
        }
    try:
        runtime = CollaborativeRuntime()
        handle = resolve_handle(
            runtime,
            str(engagement_id).strip(),
            str(session_id or "main").strip(),
            str(parent_session_id or "").strip(),
        )
        return dispatch_collaboration_tool(handle, tool, dict(arguments or {}))
    except Exception as exc:  # noqa: BLE001 - return a structured refusal
        return {"success": False, "tool": tool, "error": str(exc)}


def _parse_arguments(raw: str) -> dict[str, Any]:
    if not str(raw or "").strip():
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("arguments must be a JSON object")
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--session-id", default="main")
    parser.add_argument("--parent-session-id", default="")
    parser.add_argument("--tool", default="")
    parser.add_argument("--lifecycle-command", default="")
    parser.add_argument("--arguments", default="{}")
    args = parser.parse_args(argv)
    try:
        arguments = _parse_arguments(args.arguments)
    except ValueError as exc:
        print(
            json.dumps(
                {"success": False, "tool": args.tool, "error": f"Invalid arguments: {exc}"}
            )
        )
        return 0
    if args.lifecycle_command:
        outcome = run_lifecycle_command(
            engagement_id=args.engagement_id,
            command=args.lifecycle_command,
            payload=arguments,
        )
        print(json.dumps(outcome, default=str))
        return 0
    if not args.tool:
        print(
            json.dumps(
                {"success": False, "error": "--tool or --lifecycle-command is required"}
            )
        )
        return 0
    outcome = run_collaboration_tool(
        engagement_id=args.engagement_id,
        session_id=args.session_id,
        parent_session_id=args.parent_session_id,
        tool=args.tool,
        arguments=arguments,
    )
    print(json.dumps(outcome, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
