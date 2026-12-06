"""Security coverage command.

Two modes:

``argus coverage --registry``
    What Argus *can* assess, derived from the taxonomy and the Phase 8 tool
    registry. No engagement and no database needed.

``argus coverage --engagement <id>``
    What actually happened for that engagement, folded from persisted
    execution, finding and verification rows. Prints capability, execution,
    evidence-backed and verified coverage separately, plus the gaps.

An annotation (``--objective``/``--state``/``--reason``) records why an
objective was planned, blocked, not applicable or inconclusive. It cannot
record "executed" or "verified": those states require evidence, not a
declaration.
"""

from __future__ import annotations

import argparse
import json
import os

from security_coverage.aggregation import CoverageSummary
from security_coverage.reporting import (
    render_capability_markdown,
    render_markdown,
    render_text,
)
from security_coverage.repository import CoverageUnavailable
from security_coverage.service import CoverageService
from security_coverage.taxonomy import TaxonomyError


def _lookup_target(engagement_id: str) -> str:
    """Best-effort read of the engagement target for applicability inference."""
    if not os.getenv("DATABASE_URL"):
        return ""
    try:
        from database.connection import db_cursor
        from utils.validation import is_uuid

        if not is_uuid(engagement_id):
            return ""
        with db_cursor(commit=False) as cursor:
            cursor.execute(
                "SELECT COALESCE(NULLIF(target_url, ''), target) "
                "FROM engagements WHERE id = %s::uuid",
                (engagement_id,),
            )
            row = cursor.fetchone()
        return str(row[0]) if row and row[0] else ""
    except Exception:  # noqa: BLE001 - the report must not fail on a lookup
        return ""


def _render_capability_text(snapshot: dict) -> str:
    counts = snapshot["counts"]
    lines = [
        f"Capability coverage — taxonomy {snapshot['taxonomy_version']}",
        f"Tools: {snapshot['tool_registry']['tools']} | "
        f"capabilities: {snapshot['tool_registry']['capabilities']}",
        (
            f"Objectives: {counts['supported']} supported, "
            f"{counts['partial']} partial, {counts['planned']} planned, "
            f"{counts['unsupported']} unsupported, "
            f"{counts['unknown']} unknown"
        ),
        "",
    ]
    for domain_id, domain_counts in sorted(snapshot["domains"].items()):
        lines.append(
            f"  {domain_id:10} supported {domain_counts['supported']:>2}  "
            f"partial {domain_counts['partial']:>2}  "
            f"planned {domain_counts['planned']:>2}  "
            f"unsupported {domain_counts['unsupported']:>2}"
        )
    lines.append("")
    lines.append(
        "Capability availability is not assessment execution. Run with "
        "--engagement to see what was actually tested."
    )
    return "\n".join(lines)


def _print_summary(summary: CoverageSummary, args: argparse.Namespace) -> None:
    if args.json:
        print(json.dumps(summary.as_dict(), indent=2, default=str))
    elif args.markdown:
        print(render_markdown(summary))
    else:
        print(render_text(summary))


def cmd_coverage(args: argparse.Namespace) -> int:
    try:
        service = CoverageService.load()
    except TaxonomyError as exc:
        print(f"Coverage taxonomy is invalid: {exc}")
        return 1

    if args.registry:
        kinds = tuple(args.target_kind or ())
        try:
            snapshot = service.capability_snapshot(kinds or None)
        except ValueError as exc:
            print(str(exc))
            return 2
        if args.json:
            print(json.dumps(snapshot, indent=2, default=str))
        elif args.markdown:
            print(render_capability_markdown(snapshot))
        else:
            print(_render_capability_text(snapshot))
        return 0

    engagement_id = args.engagement
    if not engagement_id:
        print("--engagement is required (or use --registry)")
        return 2

    if args.objective or args.state or args.reason:
        if not (args.objective and args.state and args.reason):
            print("--objective, --state and --reason must be provided together")
            return 2
        try:
            from security_coverage.repository import record_annotation

            stored = record_annotation(
                engagement_id=engagement_id,
                run_id=args.run or "",
                objective_id=args.objective,
                state=args.state,
                reason=args.reason,
                taxonomy_version=service.taxonomy.version,
                recorded_by=args.recorded_by or "",
            )
        except ValueError as exc:
            print(f"Cannot record annotation: {exc}")
            return 2
        except Exception as exc:  # noqa: BLE001 - surface as a CLI failure
            print(f"Cannot record annotation: {exc}")
            return 1
        print(
            f"Recorded {stored['state']} for {stored['objective_id']} "
            f"(taxonomy {stored['taxonomy_version']}): {stored['reason']}"
        )
        return 0

    target = args.target or _lookup_target(engagement_id)
    try:
        summary = service.engagement_summary(
            engagement_id,
            target=target,
            target_kinds=tuple(args.target_kind) if args.target_kind else None,
            run_id=args.run or "",
        )
    except CoverageUnavailable as exc:
        print(
            "Coverage is unavailable for this engagement: "
            f"{exc.reason}. The taxonomy's capability view is still available "
            "with --registry."
        )
        return 2

    _print_summary(summary, args)

    if args.fail_on_gaps:
        counts = summary.overall.counts
        # The documented contract is about assessable objectives: it fails when
        # one was not assessed or when its execution lacks the declared
        # evidence. An unsupported capability is a statement about Argus's
        # coverage of the taxonomy, not a missing assessment of this target,
        # so it is reported separately and does not fail the gate.
        if summary.gaps.unassessed or summary.gaps.insufficient_evidence:
            print(
                "\nCoverage gaps present: "
                f"{len(summary.gaps.unassessed)} assessable but unassessed, "
                f"{len(summary.gaps.insufficient_evidence)} without sufficient "
                "evidence.",
            )
            if counts.capability_unsupported:
                print(
                    f"Also {counts.capability_unsupported} in-scope objective(s) "
                    "have no supported capability in this Argus build; that is a "
                    "capability limit, not missing coverage."
                )
            return 1
        if counts.capability_unsupported:
            print(
                f"\nNo assessment gaps. {counts.capability_unsupported} in-scope "
                "objective(s) are unsupported by this Argus build; they are "
                "listed under unsupported capabilities and are not counted as "
                "unassessed coverage."
            )
    return 0
