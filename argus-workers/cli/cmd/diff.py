"""``argus diff`` — compare findings between two engagements.

Phase 4. `ScanDiffEngine` (and its Celery task) already compute new / fixed /
regressed / persistent / severity-changed categories; the engine was never
exposed as a command.

The engine's own loaders read PostgreSQL. The CLI runs local-first, so this
command adds a small read-only adapter that feeds the *same* engine from the
SQLite finding repository. No fingerprinting or categorisation logic is
reimplemented: matching stays in `ScanDiffEngine`.

A failed load is never reported as a clean diff: the engine returns an
empty diff with a `_error` marker, and this command exits non-zero saying the
comparison could not be made.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from cli.cmd._findings import resolve_db_path

CATEGORIES = ("new", "fixed", "regressed", "persistent", "severity_changed")


def _local_engine(db_path: str):
    """A :class:`ScanDiffEngine` that loads findings from the SQLite store.

    Only the loader is replaced; fingerprinting and categorisation stay in the
    engine. Built lazily so importing this module never pulls the engine (or a
    database driver) into unrelated commands.
    """
    from scan_diff_engine import ScanDiffEngine

    class _Engine(ScanDiffEngine):
        def __init__(self, path: str) -> None:
            super().__init__(db_url=None)
            self._path = path

        def _load_findings(self, engagement_id: str) -> dict[str, dict]:
            from database.sqlite_backend import SQLiteFindingRepo

            repo = SQLiteFindingRepo(self._path)
            try:
                findings, _ = repo.get_findings_by_engagement(
                    engagement_id, limit=100000
                )
            finally:
                repo.close()
            return {self.fingerprint(finding): finding for finding in findings}

    return _Engine(db_path)


def build_diff(
    prev_id: str, curr_id: str, db_path: str
) -> tuple[dict[str, Any] | None, str]:
    """Run the engine; return ``(diff, error)`` with ``error`` empty on success.

    An engine-reported load failure is an error here: an empty diff that cannot
    be distinguished from "nothing changed" is exactly the mistake this command
    must not make.
    """
    engine = _local_engine(db_path)
    diff = engine.diff(prev_id, curr_id)
    summary = diff.get("summary") or {}
    if summary.get("_error") == "load_failure":
        return None, (
            "the comparison could not be made: findings for one or both "
            "engagements could not be read"
        )
    return diff, ""


def _print_diff(payload: dict[str, Any], prev_id: str, curr_id: str) -> None:
    summary = payload.get("summary") or {}
    print(f"Previous   : {prev_id}  ({summary.get('total_previous', 0)} finding(s))")
    print(f"Current    : {curr_id}  ({summary.get('total_current', 0)} finding(s))")
    print(
        "Action     : "
        + ("review required" if summary.get("action_required") else "none")
    )
    print(
        "Semantics  : 'fixed' means NOT OBSERVED in the current engagement; "
        "no remediation was verified"
    )
    for category in CATEGORIES:
        rows = payload.get(category) or []
        print(f"{category.replace('_', ' ').capitalize():<18}: {len(rows)}")
        for row in rows[:20]:
            # `severity_changed` entries wrap the finding; the other categories
            # are the finding itself.
            finding = row.get("finding", row) if category == "severity_changed" else row
            extra = ""
            if category == "severity_changed":
                extra = f" ({row.get('old_severity', '?')} -> {row.get('new_severity', '?')})"
            print(
                f"  · [{str(finding.get('severity') or 'INFO'):<8}] "
                f"{str(finding.get('type') or 'UNKNOWN'):<24} "
                f"{finding.get('endpoint', '')}{extra}"
            )
        if len(rows) > 20:
            print(f"  … {len(rows) - 20} more (use --json for the full set)")


def _require_engagement(engagement_id: str, db_path: str, role: str) -> None:
    """Refuse to diff an engagement that does not exist.

    Without this check an unknown id and an empty database both produce a diff
    of zero findings, which reads exactly like "nothing changed". A missing
    engagement is a lookup failure, and the message names the database that was
    searched so a wrong ``--db`` is visible.
    """
    from database.sqlite_backend import SQLiteEngagementRepo

    repo = SQLiteEngagementRepo(db_path)
    try:
        found = repo.find_by_id(engagement_id)
    finally:
        repo.close()
    if found is None:
        raise LookupError(
            f"{role} engagement {engagement_id} is not in {db_path}; "
            "pass --db for a different local database"
        )


def cmd_diff(args: argparse.Namespace) -> int:
    """Compare two engagements' findings with the existing diff engine."""
    prev_id = str(getattr(args, "previous_engagement", "") or "")
    curr_id = str(getattr(args, "current_engagement", "") or "")
    if not prev_id or not curr_id:
        print("error: two engagement ids are required (previous, current)")
        return 2
    if prev_id == curr_id:
        print("error: the previous and current engagement are the same")
        return 2

    db_path = resolve_db_path(args)
    try:
        _require_engagement(prev_id, db_path, "previous")
        _require_engagement(curr_id, db_path, "current")
    except LookupError as exc:
        print(f"error: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not read the engagement records: {exc}")
        return 2

    try:
        diff, error = build_diff(prev_id, curr_id, db_path)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: diff failed: {exc}")
        return 2
    if diff is None:
        print(f"error: {error}")
        return 1

    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "previous_engagement": prev_id,
                    "current_engagement": curr_id,
                    "diff": diff,
                    "category_semantics": {
                        "fixed": (
                            "present in the previous engagement and not observed "
                            "in the current one; this is absence of a sighting, "
                            "not a verified remediation (the failure-to-pass "
                            "gate is a Phase 10 capability)"
                        ),
                        "regressed": (
                            "observed now and previously marked fixed by the "
                            "profile; treated as a regression to review"
                        ),
                    },
                },
                indent=2,
                default=str,
            )
        )
    else:
        _print_diff(diff, prev_id, curr_id)
    # A regressed finding is the one case a script must not miss.
    return 1 if (diff.get("regressed") or []) else 0
