"""``argus diff`` — compare findings between two engagements of the same target.

Phase 4. `ScanDiffEngine` (and its Celery task) already compute new / fixed /
regressed / persistent / severity-changed categories; the engine was never
exposed as a command.

The engine's own loaders read PostgreSQL. The CLI runs local-first, so this
command adds a small read-only adapter that feeds the *same* engine from the
SQLite finding repository. No fingerprinting or categorisation logic is
reimplemented: matching stays in `ScanDiffEngine`.

Two guards keep the comparison meaningful:

* **Same target only.** The engine compares "scans of the same target"; two
  engagements for different systems would produce new/fixed categories that
  describe a change of system, not a change in a system. Both engagements'
  targets are normalised to ``(scheme, host, port)`` and must match, or the
  command refuses (exit 2).
* **Complete data only.** Findings are read page by page; if the read is capped
  or the paged total disagrees with the store's count, the comparison is
  reported as incomplete (exit 1) instead of presenting a partial dataset as a
  full diff.

A failed load is never reported as a clean diff: the engine returns an empty
diff with a `_error` marker, and this command exits non-zero saying the
comparison could not be made.
"""

from __future__ import annotations

import argparse
import json
from typing import Any
from urllib.parse import urlsplit

from cli.cmd._findings import resolve_db_path

CATEGORIES = ("new", "fixed", "regressed", "persistent", "severity_changed")

#: Findings read per page. Only the loader is paged; the engine sees one dict.
DIFF_PAGE_SIZE = 1000

#: Hard cap on findings loaded for one comparison. Hitting it is reported as an
#: incomplete comparison, never silently truncated.
MAX_FINDINGS_FOR_DIFF = 500_000

_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalized_target(engagement: dict[str, Any]) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` for an engagement's target, or ``None``.

    Case, a trailing slash and an explicit default port do not make two
    engagements different systems; a different scheme, host or non-default port
    does. An unparseable or empty target returns ``None``: sameness cannot be
    established, so the caller must refuse rather than guess.
    """
    raw = str(
        engagement.get("target_url") or engagement.get("target") or ""
    ).strip()
    if not raw:
        return None
    parsed = urlsplit(raw if "//" in raw else f"//{raw}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    scheme = (parsed.scheme or "").lower()
    port = parsed.port
    if port is None:
        port = _DEFAULT_PORTS.get(scheme, 0)
    return (scheme, host, int(port))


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
            self.loaded = 0
            self.reported_total = 0
            self.truncated = False
            self.truncation_detail = ""

        def _load_findings(self, engagement_id: str) -> dict[str, dict]:
            from database.sqlite_backend import SQLiteFindingRepo

            findings: dict[str, dict] = {}
            offset = 0
            total: int | None = None
            repo = SQLiteFindingRepo(self._path)
            try:
                while True:
                    page, reported = repo.get_findings_by_engagement(
                        engagement_id, limit=DIFF_PAGE_SIZE, offset=offset
                    )
                    if total is None:
                        total = int(reported)
                    for finding in page:
                        findings[self.fingerprint(finding)] = finding
                    offset += len(page)
                    if len(page) < DIFF_PAGE_SIZE:
                        break
                    if offset >= MAX_FINDINGS_FOR_DIFF:
                        self.truncated = True
                        self.truncation_detail = (
                            f"stopped after {offset} of {total} findings "
                            f"(cap {MAX_FINDINGS_FOR_DIFF})"
                        )
                        break
            finally:
                repo.close()
            self.loaded = offset
            self.reported_total = total or 0
            return findings

    return _Engine(db_path)


def _require_engagement(
    engagement_id: str, db_path: str, role: str
) -> dict[str, Any]:
    """Read an engagement, refusing an id that does not exist.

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
    return found


def build_diff(
    prev_id: str, curr_id: str, db_path: str
) -> tuple[dict[str, Any] | None, str]:
    """Run the engine; return ``(diff, error)`` with ``error`` empty on success.

    An incomplete read (cap reached, or the paged total disagrees with the
    store's count) is an error here: a partial dataset must not be presented as
    a full comparison. An engine-reported load failure is an error for the same
    reason — an empty diff that cannot be distinguished from "nothing changed"
    is exactly the mistake this command must not make.
    """
    engine = _local_engine(db_path)
    diff = engine.diff(prev_id, curr_id)
    summary = diff.get("summary") or {}
    if summary.get("_error") == "load_failure":
        return None, (
            "the comparison could not be made: findings for one or both "
            "engagements could not be read"
        )
    if engine.truncated:
        return None, (
            "the comparison is incomplete — "
            f"{engine.truncation_detail}; the dataset was not fully loaded, so "
            "new/fixed/persistent categories would be misleading. Nothing was "
            "reported as a diff"
        )
    if engine.loaded < engine.reported_total:
        return None, (
            "the comparison is incomplete — read "
            f"{engine.loaded} of {engine.reported_total} findings while the "
            "engagements were being compared (the store changed during the "
            "read). Re-run it; nothing was reported as a diff"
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
        previous = _require_engagement(prev_id, db_path, "previous")
        current = _require_engagement(curr_id, db_path, "current")
    except LookupError as exc:
        print(f"error: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not read the engagement records: {exc}")
        return 2

    prev_target = normalized_target(previous)
    curr_target = normalized_target(current)
    if prev_target is None or curr_target is None:
        print(
            "error: cannot compare: "
            + ("the previous engagement records no usable target"
               if prev_target is None
               else "the current engagement records no usable target")
            + "; the diff engine compares scans of the same target"
        )
        return 2
    if prev_target != curr_target:
        print(
            "error: the two engagements target different systems: "
            f"{prev_id} -> {prev_target[0]}://{prev_target[1]}:{prev_target[2]}, "
            f"{curr_id} -> {curr_target[0]}://{curr_target[1]}:{curr_target[2]}. "
            "A diff across different targets would describe a change of system, "
            "not a change in a system"
        )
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
                    "target": {
                        "scheme": curr_target[0],
                        "host": curr_target[1],
                        "port": curr_target[2],
                    },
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
