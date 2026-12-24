"""``argus supervision`` — operator bridge for investigation supervision.

Dispatches to the investigation supervision JSON bridge
(``tools/investigation_supervision.py``) so objectives, replan decisions, skill
activation and tool receipts can be driven from the CLI as well as from
workflow tooling. Reads one optional JSON object from stdin (or ``--payload``)
and prints the JSON result.
"""

from __future__ import annotations

import json
import sys


def cmd_supervision(args) -> int:
    from tools.investigation_supervision import dispatch

    command = str(getattr(args, "supervision_command", "") or "").strip()
    if not command:
        print("error: a supervision command is required", file=sys.stderr)
        return 2
    raw = str(getattr(args, "payload", "") or "")
    if not raw:
        try:
            if not sys.stdin.isatty():
                raw = sys.stdin.read().strip()
        except Exception:  # noqa: BLE001 - no stdin available
            raw = ""
    try:
        payload = json.loads(raw) if raw else {}
    except ValueError as exc:
        print(json.dumps({"error": f"invalid JSON input: {exc}"}))
        return 1
    if not isinstance(payload, dict):
        print(json.dumps({"error": "input must be a JSON object"}))
        return 1
    if getattr(args, "db", None):
        payload["db_path"] = args.db
    try:
        result = dispatch(command, payload)
    except Exception as exc:  # noqa: BLE001 - reported as JSON, not hidden
        print(json.dumps({"error": str(exc)[:1000], "command": command}, default=str))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0


__all__ = ["cmd_supervision"]
