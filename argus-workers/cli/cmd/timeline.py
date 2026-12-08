"""``argus timeline`` — reconstruct an engagement's execution history.

This is an inspection command. It reads the append-only continuity journal and
renders the recorded order; it never re-executes a tool, repeats a command or
treats an interrupted action as successful. The JSON/Markdown exports carry
``read_only: true`` and ``replay_performed: false`` for the same reason.

A journal that cannot be read is an error, never an empty timeline: "no
history" and "history unavailable" are different answers.
"""

from __future__ import annotations

import argparse
import json
import sys


def _journal(args: argparse.Namespace):
    from agent.continuity_repository import get_continuity_journal

    local = bool(getattr(args, "local", False))
    if local:
        import cli._local_mode as local_mode

        db_path = local_mode._apply_local_mode(True, getattr(args, "db", None))
        # Local mode is explicitly SQLite, even if DATABASE_URL is exported.
        return get_continuity_journal(db_path, force_backend="sqlite")
    return get_continuity_journal(None)


def cmd_timeline(args: argparse.Namespace) -> int:
    from agent.continuity_repository import ContinuityUnavailable
    from agent.execution_timeline import build_execution_timeline

    engagement_id = str(getattr(args, "engagement_id", "") or "").strip()
    if not engagement_id:
        print("error: an engagement id is required", file=sys.stderr)
        return 2

    journal = None
    # Only an explicit local database path constructs an uncached, caller-owned
    # journal. The process-wide journal must stay open for other commands.
    owns_journal = bool(getattr(args, "local", False))
    try:
        journal = _journal(args)
        timeline = build_execution_timeline(engagement_id, journal)
    except ContinuityUnavailable as exc:
        print(f"error: continuity is unavailable: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        print(f"error: timeline reconstruction failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if journal is not None and owns_journal:
            try:
                journal.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass

    if getattr(args, "json", False):
        rendered = timeline.to_json()
    elif getattr(args, "markdown", False):
        rendered = timeline.to_markdown()
    else:
        rendered = timeline.to_markdown()

    output = getattr(args, "output", None)
    if output:
        try:
            with open(output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
                if not rendered.endswith("\n"):
                    handle.write("\n")
        except OSError as exc:
            print(f"error: could not write {output}: {exc}", file=sys.stderr)
            return 1
        print(f"Timeline exported to {output} ({'json' if args.json else 'markdown'})")
        print("Inspection only: no command was replayed.")
        return 0

    print(rendered, end="" if rendered.endswith("\n") else "\n")
    if not timeline.events:
        print(
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "events": 0,
                    "read_only": True,
                    "replay_performed": False,
                },
                indent=2,
            )
        )
    return 0
