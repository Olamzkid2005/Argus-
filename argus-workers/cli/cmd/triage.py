"""``argus triage`` — rank an engagement's findings by confidence.

Phase 4. Scoring already existed (`models/confidence_scorer.py` plus the
`signal_quality` tier each tool declares in the registry); there was no command
that put the two together for an analyst.

The command does not change a finding: no severity edit, no status change, no
verification claim. It prints an ordering and the inputs it used, so a human
can disagree with it.

Tiers are thresholds on the existing scorer's output, documented here so they
are auditable rather than implied:

===========  ============
confidence   tier
===========  ============
>= 0.75      high
>= 0.50      medium
< 0.50       low
===========  ============
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from typing import Any

from cli.cmd._findings import (
    EngagementNotFound,
    endpoint_of,
    local_engagement,
    severity_rank,
)

DEFAULT_LIMIT = 5000

#: Scorer cut-points for the analyst-facing tier.
TIER_HIGH = 0.75
TIER_MEDIUM = 0.50


def confidence_tier(score: float) -> str:
    if score >= TIER_HIGH:
        return "high"
    if score >= TIER_MEDIUM:
        return "medium"
    return "low"


def signal_quality_of(source_tool: str) -> str:
    """The registry's declared signal tier for a tool, or ``unknown``.

    A tool that is not in the registry is reported as unknown rather than
    silently ranked as if it were trusted.
    """
    if not source_tool:
        return "unknown"
    try:
        from tool_definitions import TOOLS
    except Exception:  # noqa: BLE001 — a registry problem must not hide findings
        return "unknown"
    definition = TOOLS.get(str(source_tool))
    if definition is None:
        return "unknown"
    quality = getattr(definition, "signal_quality", None)
    return str(getattr(quality, "value", quality) or "unknown")


def _scorable_row(finding: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Fill the scorer's optional inputs when the stored row has NULL.

    ``ConfidenceScorer`` only substitutes a default when a key is *absent*; a
    row that stores ``tool_agreement_level = NULL`` makes it raise. A triage
    view must still rank that finding, so the documented neutral defaults are
    applied here and reported rather than hidden.
    """
    row = dict(finding)
    notes = []
    defaults = (
        ("tool_agreement_level", 0.7),
        ("evidence_strength", 0.7),
        ("fp_likelihood", 0.2),
    )
    for key, default in defaults:
        if row.get(key) in (None, ""):
            row[key] = default
            notes.append(f"{key} was unset; used {default}")
    return row, notes


def triage_findings(
    findings: list[dict[str, Any]],
    *,
    min_score: float = 0.0,
) -> list[dict[str, Any]]:
    """Score and order findings; deterministic for equal scores."""
    from models.confidence_scorer import ConfidenceScorer

    scorer = ConfidenceScorer()
    rows = []
    for finding in findings:
        row, notes = _scorable_row(finding)
        error = ""
        try:
            score = float(scorer.score(row))
        except Exception as exc:  # noqa: BLE001 — labelled, not dropped
            score = float("nan")
            error = f"{type(exc).__name__}: {exc}"
        rows.append(
            {
                "type": str(finding.get("type") or "UNKNOWN").upper(),
                "severity": str(finding.get("severity") or "").upper(),
                "endpoint": endpoint_of(finding),
                "source_tool": str(finding.get("source_tool") or ""),
                "signal_quality": signal_quality_of(finding.get("source_tool") or ""),
                "confidence": None if score != score else round(score, 4),
                "tier": "unscored" if score != score else confidence_tier(score),
                "score_inputs_defaulted": notes,
                "score_error": error,
            }
        )
    kept = [
        row for row in rows if row["confidence"] is None or row["confidence"] >= min_score
    ]
    kept.sort(
        key=lambda row: (
            -(row["confidence"] if row["confidence"] is not None else -1.0),
            -severity_rank(row["severity"]),
            row["endpoint"],
            row["type"],
        )
    )
    return kept


def _print_triage(payload: dict) -> None:
    rows = payload["findings"]
    print(f"Engagement : {payload['engagement_id']}")
    print(f"Target     : {payload['target'] or '—'}")
    print(
        "Scoring    : ConfidenceScorer (existing model) + registry signal_quality; "
        "no finding was modified"
    )
    print(
        f"Tiers      : high >= {TIER_HIGH}, medium >= {TIER_MEDIUM}, low below that"
    )
    counts = Counter(row["tier"] for row in rows)
    print(
        f"Findings   : {len(rows)} shown — "
        + ", ".join(f"{name} {counts.get(name, 0)}" for name in ("high", "medium", "low", "unscored"))
    )
    print("")
    print(
        f"{'conf':>6}  {'tier':<8} {'severity':<9} {'signal':<10} "
        f"{'type':<24} endpoint"
    )
    for row in rows:
        score = "  —   " if row["confidence"] is None else f"{row['confidence']:>6.2f}"
        print(
            f"{score}  {row['tier']:<8} {row['severity']:<9} "
            f"{row['signal_quality']:<10} {row['type'][:24]:<24} {row['endpoint']}"
        )
        if row["source_tool"]:
            print(f"          tool: {row['source_tool']}")
        if row["score_error"]:
            print(f"          not scored: {row['score_error']}")


def cmd_triage(args: argparse.Namespace) -> int:
    """Print a confidence-ranked view of one engagement's findings."""
    engagement_id = str(getattr(args, "engagement_id", "") or "")
    if not engagement_id:
        print("error: an engagement id is required")
        return 2
    limit = getattr(args, "limit", None)
    limit = DEFAULT_LIMIT if limit is None else int(limit)
    if limit < 1:
        # A negative SQLite LIMIT means "no limit"; the bound must be real.
        print("error: --limit must be a positive integer")
        return 2

    try:
        with local_engagement(args, engagement_id, limit=limit) as (
            engagement,
            findings,
            total,
        ):
            rows = triage_findings(
                findings, min_score=float(getattr(args, "min_confidence", 0.0) or 0.0)
            )
            top = int(getattr(args, "top", 0) or 0)
            if top > 0:
                rows = rows[:top]
            payload = {
                "engagement_id": engagement_id,
                "target": str(
                    engagement.get("target_url") or engagement.get("target") or ""
                ),
                "findings_total": total,
                "findings_read": len(findings),
                "findings": rows,
                "thresholds": {"high": TIER_HIGH, "medium": TIER_MEDIUM},
            }
    except EngagementNotFound:
        print(f"error: engagement {engagement_id} not found")
        return 2
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not triage findings: {exc}")
        return 2

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        _print_triage(payload)
        if payload["findings_read"] < payload["findings_total"]:
            print(
                f"\nTRUNCATED: read {payload['findings_read']} of "
                f"{payload['findings_total']} findings; raise --limit for the full set"
            )
    return 0
