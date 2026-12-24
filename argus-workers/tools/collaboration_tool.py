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
    authority: Any, engagement_id: str, session_key: str
) -> dict[str, Any] | None:
    rows = authority.store.list_agents(engagement_id=engagement_id)
    matches = [
        row
        for row in rows
        if row.get("session_id") == session_key
        or (row.get("metadata") or {}).get("tui_session_key") == session_key
    ]
    if not matches:
        return None
    return sorted(matches, key=lambda row: str(row.get("created_at") or ""))[-1]


def resolve_handle(
    runtime: Any,
    engagement_id: str,
    session_id: str,
    parent_session_id: str = "",
) -> Any:
    """Resolve (or create) the collaboration agent for one TUI session."""
    from agent.collaboration.models import ACTIVE_AGENT_STATUSES

    session_key = f"tui:{session_id or 'main'}"
    existing = _find_session_agent(runtime.authority, engagement_id, session_key)
    if existing is not None:
        if existing.get("status") not in ACTIVE_AGENT_STATUSES:
            existing = runtime.authority.resume_agent(
                existing["id"], reason="TUI session resumed"
            )
        return runtime.handle(existing)

    if parent_session_id:
        parent_key = f"tui:{parent_session_id}"
        parent_row = _find_session_agent(runtime.authority, engagement_id, parent_key)
        if parent_row is None or parent_row.get("status") not in ACTIVE_AGENT_STATUSES:
            parent_handle = runtime.root_for_session(
                engagement_id,
                session_key=parent_key,
                role="Authority Coordinator",
                objective="TUI session coordination",
                execution_mode="conversation",
                tool_authorization=["*"],
            )
        else:
            parent_handle = runtime.handle(parent_row)
        child = runtime.authority.delegate(
            parent_handle.agent_id,
            objective=f"TUI subagent session {session_id}",
            role="TUI Agent",
            task_type="specialist",
            reason="TUI delegated session",
            execution_mode="conversation",
            dedupe_key=f"tui-session:{session_id}",
            reuse_dedupe=True,
            metadata={
                "tui_session_key": session_key,
                "tui_parent_session": parent_key,
            },
        )
        return runtime.handle(child)

    return runtime.root_for_session(
        engagement_id,
        session_key=session_key,
        role="Authority Coordinator",
        objective="TUI session coordination",
        execution_mode="conversation",
        tool_authorization=["*"],
    )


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
    parser.add_argument("--tool", required=True)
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
