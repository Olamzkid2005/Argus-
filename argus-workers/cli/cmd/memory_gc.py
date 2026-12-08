"""``argus memory-gc`` — report what an engagement's memory holds.

Phase 4 gives memory an inspection surface. It deliberately does **not** give it
a deletion policy.

The roadmap places *memory death conditions* (expiry, target-configuration
change, disproof, superseding evidence) in **Phase 3**, which lands after
Phase 10. Collecting entries before those conditions exist would mean inventing
a policy here — and the journal is append-only by design, so "garbage
collection" that deletes journal history would also break the recovery
guarantee that makes continuity worth having.

So this command reports:

* the journal backend, event count and last sequence,
* how much of the journal the stored memory snapshot covers,
* the latest compaction snapshot, if any,
* the size of every bounded memory list the reducer maintains,
* whether reconstruction is complete.

and refuses ``--apply`` with an explanation instead of pretending to collect.
When Phase 3 defines the invalidation model, ``--apply`` can implement it; the
report shape already names the categories it will act on.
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
    engagement_id: str, journal, store, snapshot_store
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
            "no invalidation model exists yet (Phase 3: expiry, target change, "
            "disproof, superseding evidence), so no entry can be classified as "
            "collectable"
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

    if getattr(args, "apply", False):
        print(
            "error: deletion is not implemented and will not be: memory death "
            "conditions (expiry, target change, disproof, superseding evidence) "
            "belong to the Phase 3 invalidation model, and the continuity journal "
            "is append-only so recovery keeps working. Re-run without --apply to "
            "see the current state."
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
                inspect_engagement(engagement_id, journal, store, snapshot_store)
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

    payload = {
        "engagements": reports,
        "apply": False,
        "read_only": True,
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
    return 1 if payload["incomplete"] else 0
