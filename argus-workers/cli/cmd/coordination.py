"""``argus coordination`` — read-only operator view of the shared-state runtime.

Renders :class:`coordination.observability.CoordinationObservability` projections
directly from the authoritative coordination store (SQLite or PostgreSQL). This
is the operator-facing coordination dashboard surface in the existing CLI; it
never mutates coordination state.
"""

from __future__ import annotations

import argparse
import json
import sys


def _open_store(args: argparse.Namespace):
    from coordination.store import CoordinationStore

    db_path = getattr(args, "db", None)
    dsn = getattr(args, "dsn", None)
    if db_path and dsn:
        raise ValueError("choose either --db or --dsn, not both")
    if db_path:
        from pathlib import Path

        if not Path(str(db_path)).exists():
            raise ValueError(f"coordination database not found: {db_path}")
        return CoordinationStore(sqlite_path=str(db_path))
    if dsn:
        return CoordinationStore(dsn=str(dsn))
    return CoordinationStore.from_env()


def cmd_coordination(args: argparse.Namespace) -> int:
    from coordination.errors import StorageUnavailable
    from coordination.observability import CoordinationObservability

    engagement_id = str(getattr(args, "engagement_id", "") or "").strip()
    if not engagement_id:
        print("error: an engagement id is required", file=sys.stderr)
        return 2
    store = None
    try:
        store = _open_store(args)
        observability = CoordinationObservability(store)
        if getattr(args, "json", False):
            rendered = json.dumps(
                observability.snapshot(engagement_id),
                indent=2,
                sort_keys=True,
                default=str,
            )
        else:
            rendered = observability.markdown(engagement_id)
    except (StorageUnavailable, ValueError) as exc:
        print(f"error: coordination store unavailable: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        print(f"error: coordination view failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if store is not None:
            try:
                store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass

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
        print(
            f"Coordination view exported to {output} "
            f"({'json' if getattr(args, 'json', False) else 'markdown'})"
        )
        return 0

    print(rendered if rendered.endswith("\n") else rendered + "\n", end="")
    return 0


__all__ = ["cmd_coordination"]
