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
from typing import Any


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


def _reconcile_tasks(
    engagement_id: str, store: Any, engagement_db: str
) -> dict[str, Any]:
    from coordination.ledger_reconciliation import (
        read_tsqlite_tasks,
        reconcile_task_ledgers,
    )

    ts_tasks = read_tsqlite_tasks(engagement_db, engagement_id)
    limit = int(getattr(getattr(store, "limits", None), "max_tasks_per_engagement", 500) or 500)
    coord_tasks = store.list_tasks(engagement_id, limit=max(500, limit))
    return reconcile_task_ledgers(engagement_id, ts_tasks, coord_tasks)


def cmd_coordination(args: argparse.Namespace) -> int:
    from coordination.errors import StorageUnavailable
    from coordination.observability import CoordinationObservability

    engagement_id = str(getattr(args, "engagement_id", "") or "").strip()
    if not engagement_id:
        print("error: an engagement id is required", file=sys.stderr)
        return 2
    store = None
    reconcile_db = getattr(args, "reconcile_tasks", None)
    try:
        store = _open_store(args)
        if reconcile_db:
            from coordination.ledger_reconciliation import format_reconciliation

            report = _reconcile_tasks(engagement_id, store, str(reconcile_db))
            report["tsqlite_db"] = str(reconcile_db)
            report["coordination_dialect"] = str(getattr(store, "dialect", "") or "")
            if getattr(args, "json", False):
                rendered = json.dumps(
                    report, indent=2, sort_keys=True, default=str
                )
            else:
                rendered = format_reconciliation(report)
        else:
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
