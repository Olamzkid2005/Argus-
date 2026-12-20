#!/usr/bin/env python3
"""Persist one subagent status and final answer from JSON on stdin."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Read one JSON object on stdin")
    args = parser.parse_args()
    try:
        payload = json.load(sys.stdin) if args.json else {}
        if not isinstance(payload, dict):
            raise ValueError("stdin must be a JSON object")
        engagement_id = str(
            payload.get("engagement_id") or os.environ.get("ARGUS_ENGAGEMENT_ID") or ""
        ).strip()
        task_id = str(payload.get("task_id") or "").strip()
        from tools.run_engagement import record_subagent_result

        result = record_subagent_result(
            engagement_id,
            task_id,
            parent_session_id=str(payload.get("parent_session_id") or ""),
            agent=str(payload.get("agent") or ""),
            objective=str(payload.get("objective") or ""),
            status=str(payload.get("status") or ""),
            output=str(payload.get("output") or ""),
            error=str(payload.get("error") or ""),
        )
    except Exception as exc:  # noqa: BLE001 - caller treats this as best effort
        print(f"record_subagent_result: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
