"""``argus memory-gc`` — plan or apply bounded memory retention.

The command is a surface over Phase 3's ``agent.memory_retention`` service. It
does not own deletion semantics: the default invocation is a read-only plan;
``--apply`` requires ``--confirm`` and prunes only superseded compaction
snapshots after the service has proved the journal can rebuild them. Journal
events, invalidation decisions and memory entries are never deleted.

``--verify`` adds the cold reader's first production caller. The report above
reconstructs memory through the stored snapshot; the cold read re-derives it
from the journal with fresh handles and compares the two, so a journal-level
disagreement is visible instead of being trusted. It is read-only: no memory is
promoted, no decision is persisted, and no record is deleted.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime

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
        "snapshot_readable": True,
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
        report["snapshot_readable"] = False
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


def _cold_reader(args: argparse.Namespace):
    """Build an independent reader over the database this command inspects.

    Fresh handles are the point: the reader must not reuse the process-wide
    journal or snapshot store that produced the record. Local mode binds the
    path explicitly so the check cannot silently read a different SQLite file
    than the report above.
    """
    from agent.continuity_compactor import open_snapshot_store
    from agent.continuity_repository import get_continuity_journal
    from agent.memory_cold_reader import ColdReader

    if getattr(args, "local", False):
        db_path = getattr(args, "db", None)
        return ColdReader(
            journal_factory=lambda: get_continuity_journal(
                db_path, force_backend="sqlite"
            ),
            snapshot_factory=lambda: open_snapshot_store(
                db_path, force_backend="sqlite"
            ),
        )
    return ColdReader()


def verify_engagement(
    engagement_id: str,
    *,
    inspection: dict | None = None,
    reader=None,
) -> dict:
    """Independently re-read one engagement and report what disagrees.

    The result is a verdict on the durable record, never the memory itself.
    ``persist`` is explicitly false: verification does not promote memory or
    record an invalidation decision. A read failure is reported as a failure,
    never as an empty or valid result.
    """
    from agent.memory_cold_reader import ColdReader

    reader = reader if reader is not None else ColdReader()
    try:
        report = reader.read(engagement_id, persist=False)
    except Exception as exc:  # noqa: BLE001 — reported, never hidden
        return {
            "status": "failed",
            "verified": False,
            "empty": False,
            "backend": "unknown",
            "read_at": datetime.now(UTC).isoformat(),
            "journal_events": 0,
            "last_sequence": 0,
            "snapshot_sequence": None,
            "notes": [],
            "problems": [f"cold read failed: {exc}"],
            "mismatches": [],
            "invalidations": {
                "counts": {},
                "problems": [],
                "authority_source": "",
                "authority_fingerprint": "",
            },
        }

    inspection = inspection or {}
    empty = bool(
        inspection.get("empty")
        and inspection.get("snapshot_sequence") is None
        and inspection.get("snapshot_readable") is not False
    )
    if report.inspection_complete:
        status = "verified"
    elif empty:
        status = "empty"
    else:
        status = "failed"

    problems = [str(problem) for problem in report.problems]
    notes: list[str] = []
    if status == "empty":
        # Nothing was recorded, so there is nothing to have missed. The cold
        # reader's "no events" message is an explanation, not a defect.
        notes, problems = problems, []
    elif status == "verified" and report.snapshot_sequence is None:
        notes.append("no compaction snapshot exists; the journal alone was verified")

    invalidations = report.invalidations
    invalidation_summary = invalidations.summary() if invalidations is not None else {}

    return {
        "status": status,
        "verified": bool(report.inspection_complete),
        "empty": status == "empty",
        "backend": report.backend,
        "read_at": report.read_at,
        "journal_events": report.journal_events,
        "last_sequence": report.last_sequence,
        "snapshot_sequence": report.snapshot_sequence,
        "notes": notes,
        "problems": problems,
        "mismatches": [item.to_dict() for item in report.mismatches],
        "invalidations": {
            "counts": dict(invalidation_summary.get("counts") or {}),
            "problems": list(invalidation_summary.get("problems") or []),
            "authority_source": str(
                invalidation_summary.get("authority_source") or ""
            ),
            "authority_fingerprint": str(
                invalidation_summary.get("authority_fingerprint") or ""
            ),
        },
    }


def _print_verification(verification: dict) -> None:
    snapshot = verification.get("snapshot_sequence")
    snapshot_text = f"snapshot sequence {snapshot}" if snapshot else "no snapshot"
    status = verification["status"]
    if status == "verified":
        print(
            "Verification: VERIFIED — the journal and stored projection agree "
            f"({verification['journal_events']} event(s), {snapshot_text})"
        )
    elif status == "empty":
        print(
            "Verification: EMPTY — no journal events and no snapshot; "
            "nothing to verify"
        )
    else:
        print(
            "Verification: FAILED — the independent cold read did not confirm "
            "this memory"
        )
        print(
            f"  · read: {verification['journal_events']} journal event(s), "
            f"last sequence {verification['last_sequence']}, {snapshot_text}"
        )
    for note in verification.get("notes") or []:
        print(f"  · note: {note}")
    for problem in verification.get("problems") or []:
        print(f"  ! {problem}")
    for mismatch in verification.get("mismatches") or []:
        print(
            f"  ! {mismatch['kind']} '{mismatch['key']}': {mismatch['detail']}"
        )
    counts = (verification.get("invalidations") or {}).get("counts") or {}
    if counts:
        print(
            "  · memory states: "
            f"valid={counts.get('valid', 0)} "
            f"invalidated={counts.get('invalidated', 0)} "
            f"superseded={counts.get('superseded', 0)} "
            f"unverifiable={counts.get('unverifiable', 0)}"
        )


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

    if getattr(args, "verify", False) and getattr(args, "apply", False):
        print(
            "error: --verify is read-only and cannot be combined with --apply. "
            "Run --verify first, then --apply in a separate invocation."
        )
        return 2

    try:
        journal, store, snapshot_store = _stores(args)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not open the continuity stores: {exc}")
        return 2

    cold_reader = _cold_reader(args) if getattr(args, "verify", False) else None

    reports = []
    for engagement_id in engagement_ids:
        try:
            report = inspect_engagement(
                engagement_id,
                journal,
                store,
                snapshot_store,
                db_path=getattr(args, "db", None) if getattr(args, "local", False) else None,
            )
        except Exception as exc:  # noqa: BLE001 — reported, not hidden
            report = {
                "engagement_id": engagement_id,
                "backend": getattr(journal, "backend", "unknown"),
                "journal_readable": False,
                "events": 0,
                "last_sequence": 0,
                "covered_through_sequence": 0,
                "uncompacted_events": 0,
                "snapshot_sequence": None,
                "snapshot_readable": False,
                "reconstruction_incomplete": True,
                "empty": False,
                "problems": [f"inspection failed: {exc}"],
                "notes": [],
                "lists": {},
                "candidates": [],
                "candidate_reason": "inspection failed",
            }
        if cold_reader is not None:
            report["verification"] = verify_engagement(
                engagement_id, inspection=report, reader=cold_reader
            )
        reports.append(report)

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

    verification_requested = bool(getattr(args, "verify", False))
    verification_failed = verification_requested and any(
        report.get("verification", {}).get("status") == "failed"
        for report in reports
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
    if verification_requested:
        payload["verify"] = True
        payload["verification_incomplete"] = verification_failed
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        for index, report in enumerate(reports):
            if index:
                print("")
            _print_report(report)
            if report.get("verification") is not None:
                _print_verification(report["verification"])
        for result in applied_results:
            print("")
            print(f"Applied    : {result.get('engagement_id', '')}")
            print(f"Pruned     : {len(result.get('deleted') or [])} snapshot(s)")
            print(f"Plan row   : {result.get('plan_record_id') or 'none'}")
            print(f"Done row   : {result.get('completion_record_id') or 'none'}")
            for problem in result.get("problems") or []:
                print(f"  ! {problem}")
    applied_failed = any(result.get("problems") for result in applied_results)
    return 1 if payload["incomplete"] or applied_failed or verification_failed else 0
