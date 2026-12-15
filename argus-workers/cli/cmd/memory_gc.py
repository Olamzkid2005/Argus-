"""``argus memory-gc`` — plan or apply bounded memory retention.

The command is a surface over Phase 3's ``agent.memory_retention`` service. It
does not own deletion semantics: the default invocation is a read-only plan;
``--apply`` requires ``--confirm`` and prunes only superseded compaction
snapshots after the service has proved the journal can rebuild them. Journal
events, invalidation decisions and memory entries are never deleted.
"""

from __future__ import annotations

import argparse
import json

#: List fields the reducer maintains. Kept in sync with ``EngagementMemory``
#: by ``tests/test_phase4_cli_scope_memory_commands.py``.
MEMORY_LISTS = (
    "observations",
    "findings",
    "active_hypotheses",
    "rejected_hypotheses",
    "failed_approaches",
    "incomplete_actions",
    "completed_actions",
    "ambiguous_actions",
    "verification_results",
    "discovered_endpoints",
    "discovered_parameters",
    "auth_identities",
    "executed_tools",
    "unresolved_questions",
)


def _stores(args: argparse.Namespace):
    """Return ``(journal, store, snapshot_store)`` for this command's backend."""
    from agent.continuity_compactor import get_snapshot_store
    from agent.continuity_memory import get_memory_store
    from agent.continuity_repository import get_continuity_journal

    if getattr(args, "local", False):
        import cli._local_mode as local_mode

        local_mode._apply_local_mode(True, getattr(args, "db", None))
        db_path = getattr(args, "db", None)
        return (
            get_continuity_journal(db_path),
            get_memory_store(db_path),
            get_snapshot_store(db_path),
        )
    return (
        get_continuity_journal(),
        get_memory_store(),
        get_snapshot_store(),
    )


def inspect_engagement(
    engagement_id: str, journal, store, snapshot_store, *, db_path: str | None = None
) -> dict:
    """Build one engagement's memory report. Read-only."""
    from agent.continuity_memory import ContinuityMemory

    report: dict = {
        "engagement_id": engagement_id,
        "backend": getattr(journal, "backend", "unknown"),
        "journal_readable": True,
        "events": 0,
        "last_sequence": 0,
        "covered_through_sequence": 0,
        "uncompacted_events": 0,
        "snapshot_sequence": None,
        "reconstruction_incomplete": None,
        "empty": False,
        "problems": [],
        "notes": [],
        "lists": {},
        "candidates": [],
        "candidate_reason": (
            "retention plans superseded compaction snapshots; journal events and "
            "memory entries are never collectable"
        ),
    }
    try:
        report["events"] = int(journal.count(engagement_id))
        report["last_sequence"] = int(journal.last_sequence(engagement_id))
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        report["journal_readable"] = False
        report["problems"].append(f"journal unreadable: {exc}")

    try:
        snapshot = snapshot_store.latest(engagement_id)
        if snapshot is not None:
            report["snapshot_sequence"] = int(snapshot.covered_through_sequence)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        report["problems"].append(f"compaction snapshots unreadable: {exc}")

    try:
        reconstruction = ContinuityMemory(journal, store).reconstruct(engagement_id)
        memory = reconstruction.memory
        report["covered_through_sequence"] = int(
            getattr(memory, "covered_through_sequence", 0) or 0
        )
        report["reconstruction_incomplete"] = bool(reconstruction.incomplete)
        report["problems"].extend(str(problem) for problem in reconstruction.problems)
        for name in MEMORY_LISTS:
            value = getattr(memory, name, None)
            if isinstance(value, dict):
                report["lists"][name] = len(value)
            elif isinstance(value, (list, tuple, set)):
                report["lists"][name] = len(value)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        report["reconstruction_incomplete"] = True
        report["problems"].append(f"memory reconstruction failed: {exc}")

    if report["journal_readable"] and report["events"] == 0:
        # An engagement with no journal events is empty, not partially read:
        # nothing was missed because nothing was recorded. The reconstructor's
        # "incomplete" verdict describes the absence, so it is moved to notes
        # and the state is reported as empty.
        report["empty"] = True
        report["reconstruction_incomplete"] = False
        report["notes"] = list(report["problems"])
        report["problems"] = []

    report["uncompacted_events"] = max(
        0, report["last_sequence"] - report["covered_through_sequence"]
    )
    try:
        from agent.memory_retention import MemoryRetention

        if db_path:
            from agent.continuity_compactor import get_snapshot_store
            from agent.continuity_repository import get_continuity_journal

            retention = MemoryRetention(
                journal_factory=lambda: get_continuity_journal(db_path),
                snapshot_store=get_snapshot_store(db_path),
            )
        else:
            retention = MemoryRetention()
        plan = retention.plan(engagement_id)
        report["retention"] = plan.to_dict()
        report["candidates"] = list(plan.prune_sequences)
        report["candidate_reason"] = (
            plan.blocked_reason
            or "superseded compaction snapshots verified against the journal"
        )
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        report["retention"] = {"blocked": True, "blocked_reason": str(exc)}
        report["problems"].append(f"retention plan failed: {exc}")
    return report


def _print_report(report: dict) -> None:
    print(f"Engagement : {report['engagement_id']}")
    print(f"Backend    : {report['backend']}")
    if not report["journal_readable"]:
        print("Journal    : UNAVAILABLE — the journal could not be read")
    elif report["events"] == 0:
        print("Journal    : no events yet (nothing recorded for this engagement)")
    else:
        print(
            f"Journal    : {report['events']} event(s), "
            f"last sequence {report['last_sequence']}"
        )
    print(
        f"Memory     : covers through sequence {report['covered_through_sequence']} "
        f"({report['uncompacted_events']} uncompacted event(s))"
    )
    snapshot = report["snapshot_sequence"]
    print(f"Snapshot   : {'sequence ' + str(snapshot) if snapshot else 'none'}")
    complete = report["reconstruction_incomplete"]
    if report.get("empty"):
        print("Inspection : empty — no memory recorded for this engagement yet")
    elif complete is None:
        print("Inspection : INCOMPLETE — the memory could not be reconstructed")
    else:
        print(f"Inspection : {'INCOMPLETE — partial view only' if complete else 'complete'}")
    for name, count in report["lists"].items():
        print(f"  · {name:<24} {count}")
    print(f"Collectable: {len(report['candidates'])} — {report['candidate_reason']}")
    for problem in report["problems"]:
        print(f"  ! {problem}")
    for note in report.get("notes") or []:
        print(f"  · note: {note}")


def cmd_memory_gc(args: argparse.Namespace) -> int:
    """Report memory state; refuse to collect until Phase 3 defines expiry."""
    engagement_ids = [str(value) for value in (getattr(args, "engagement_id", []) or []) if value]
    if not engagement_ids:
        print(
            "error: at least one engagement id is required "
            "(this command never sweeps every engagement implicitly)"
        )
        return 2

    if getattr(args, "apply", False) and not getattr(args, "confirm", False):
        print(
            "error: --apply is destructive and requires --confirm. Re-run with "
            "both flags to prune verified superseded snapshots; the journal, "
            "invalidation records and memory entries are never deleted."
        )
        return 2

    try:
        journal, store, snapshot_store = _stores(args)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not open the continuity stores: {exc}")
        return 2

    reports = []
    for engagement_id in engagement_ids:
        try:
            reports.append(
                inspect_engagement(
                    engagement_id,
                    journal,
                    store,
                    snapshot_store,
                    db_path=getattr(args, "db", None) if getattr(args, "local", False) else None,
                )
            )
        except Exception as exc:  # noqa: BLE001 — reported, not hidden
            reports.append(
                {
                    "engagement_id": engagement_id,
                    "backend": getattr(journal, "backend", "unknown"),
                    "journal_readable": False,
                    "events": 0,
                    "last_sequence": 0,
                    "covered_through_sequence": 0,
                    "uncompacted_events": 0,
                    "snapshot_sequence": None,
                    "reconstruction_incomplete": True,
                    "empty": False,
                    "problems": [f"inspection failed: {exc}"],
                    "notes": [],
                    "lists": {},
                    "candidates": [],
                    "candidate_reason": "inspection failed",
                }
            )

    applied_results = []
    if getattr(args, "apply", False) and getattr(args, "confirm", False):
        from agent.memory_retention import MemoryRetention

        if getattr(args, "local", False):
            from agent.continuity_compactor import get_snapshot_store
            from agent.continuity_repository import get_continuity_journal

            db_path = getattr(args, "db", None)
            retention = MemoryRetention(
                journal_factory=lambda: get_continuity_journal(db_path),
                snapshot_store=get_snapshot_store(db_path),
            )
        else:
            retention = MemoryRetention()
        for engagement_id in engagement_ids:
            try:
                result = retention.apply(engagement_id, confirm=True)
                payload = result.to_dict()
                payload["engagement_id"] = engagement_id
                applied_results.append(payload)
            except Exception as exc:  # noqa: BLE001 - reported, not hidden
                applied_results.append(
                    {"engagement_id": engagement_id, "problems": [str(exc)]}
                )

    payload = {
        "engagements": reports,
        "apply": bool(applied_results),
        "read_only": not applied_results,
        "applied": applied_results,
        "incomplete": any(
            # An engagement with no journal events is empty, not partial: there
            # is nothing to have missed. An unreadable journal, or a partial
            # reconstruction of a journal that has events, is incomplete.
            (not report["journal_readable"])
            or (report["reconstruction_incomplete"] and report["events"] > 0)
            for report in reports
        ),
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        for index, report in enumerate(reports):
            if index:
                print("")
            _print_report(report)
        for result in applied_results:
            print("")
            print(f"Applied    : {result.get('engagement_id', '')}")
            print(f"Pruned     : {len(result.get('deleted') or [])} snapshot(s)")
            print(f"Plan row   : {result.get('plan_record_id') or 'none'}")
            print(f"Done row   : {result.get('completion_record_id') or 'none'}")
            for problem in result.get("problems") or []:
                print(f"  ! {problem}")
    applied_failed = any(result.get("problems") for result in applied_results)
    return 1 if payload["incomplete"] or applied_failed else 0
