"""Rendering for security coverage summaries.

Markdown and plain text only. Coverage is exposed through the existing CLI and
report surfaces rather than a new UI: the same summary object can be embedded
in a report, printed by ``argus coverage`` or serialised to JSON for a
dashboard. No renderer recomputes a number; it prints the aggregate it was
given.
"""

from __future__ import annotations

from security_coverage.aggregation import Aggregate, CoverageSummary, Dimension
from security_coverage.taxonomy import Taxonomy

_STATE_LABELS = {
    "not_started": "not started",
    "planned": "planned",
    "attempted": "attempted",
    "executed": "executed",
    "partially_completed": "partially completed",
    "verified": "verified",
    "blocked": "blocked",
    "failed": "failed",
    "inconclusive": "inconclusive",
    "not_applicable": "not applicable",
}


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _counts_cell(aggregate: Aggregate) -> str:
    counts = aggregate.counts
    return (
        f"{counts.in_scope} | {counts.capability_supported} | "
        f"{counts.capability_partial} | {counts.completed} | "
        f"{counts.evidence_backed} | {counts.verified}"
    )


def _dimension_rows(dimensions: dict[str, Dimension]) -> list[str]:
    rows = [
        "| Dimension | Covered | In scope | Ratio |",
        "|---|---:|---:|---:|",
    ]
    for name in (
        "capability",
        "capability_including_partial",
        "execution",
        "evidence_backed",
        "verified",
    ):
        dimension = dimensions.get(name)
        if dimension is None:
            continue
        rows.append(
            f"| {name} | {dimension.numerator} | {dimension.denominator} | "
            f"{_percent(dimension.ratio)} |"
        )
    return rows


def _gap_section(title: str, ids: tuple[str, ...]) -> list[str]:
    if not ids:
        return [f"**{title}:** none", ""]
    return [
        f"**{title} ({len(ids)}):** " + ", ".join(f"`{objective}`" for objective in ids),
        "",
    ]


def render_capability_markdown(snapshot: dict) -> str:
    """Render the taxonomy-wide capability view (``--registry``) as Markdown.

    This is the "what can Argus test?" report. It deliberately does not print a
    coverage percentage: availability is not assessment execution.
    """
    counts = snapshot.get("counts") or {}
    registry = snapshot.get("tool_registry") or {}
    lines: list[str] = [
        "# Argus capability coverage",
        "",
        f"- Taxonomy version: `{snapshot.get('taxonomy_version', 'unknown')}`",
        f"- Mapping version: `{snapshot.get('mapping_version', 'unknown')}`",
        f"- Tool registry: {registry.get('tools', 0)} tools, "
        f"{registry.get('capabilities', 0)} capabilities",
        f"- Target kinds: {', '.join(snapshot.get('target_kinds') or ()) or 'all'}",
        "",
        "## Availability",
        "",
        "| Availability | Objectives |",
        "|---|---:|",
    ]
    for state in ("supported", "partial", "unsupported", "planned", "unknown"):
        lines.append(f"| {state} | {counts.get(state, 0)} |")
    lines.extend(
        [
            "",
            "## Domains",
            "",
            "| Domain | Objectives | Supported | Partial | Unsupported | Planned | Unknown |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for domain_id, values in sorted((snapshot.get("domains") or {}).items()):
        lines.append(
            f"| {domain_id} | {values.get('objectives', 0)} | "
            f"{values.get('supported', 0)} | {values.get('partial', 0)} | "
            f"{values.get('unsupported', 0)} | {values.get('planned', 0)} | "
            f"{values.get('unknown', 0)} |"
        )
    lines.extend(
        [
            "",
            "Capability availability is not assessment execution. Run with "
            "`--engagement` to see what was actually tested.",
            "",
        ]
    )
    return "\n".join(lines)


def render_markdown(summary: CoverageSummary, taxonomy: Taxonomy | None = None) -> str:
    """Render a coverage summary as Markdown."""
    lines: list[str] = [
        "# Argus security coverage",
        "",
        f"- Engagement: `{summary.engagement_id}`",
        f"- Run: `{', '.join(summary.run_ids) or 'engagement-wide'}`",
        f"- Target: `{summary.target or 'unknown'}`",
        f"- Target kinds: {', '.join(summary.target_kinds) or 'unknown'}",
        f"- Taxonomy version(s): {', '.join(summary.taxonomy_versions)}",
        "",
        "Coverage is reported in four separate dimensions. There is no composite "
        "score: a domain can score highly on capability and poorly on verified "
        "coverage, and combining the two would hide that.",
        "",
        "## Dimensions",
        "",
        *_dimension_rows(summary.dimensions),
        "",
    ]

    for name in (
        "capability",
        "capability_including_partial",
        "execution",
        "execution_of_assessable",
        "evidence_backed",
        "verified",
    ):
        dimension = summary.dimensions.get(name)
        if dimension is not None:
            lines.append(f"- **{name}** — {dimension.methodology}")
    lines.append("")

    lines.extend(
        [
            "## Domain breakdown",
            "",
            "| Domain | In scope | Supported | Partial | Executed | Evidence-backed | Verified |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for domain in summary.domains:
        lines.append(f"| {domain.name} ({domain.id}) | {_counts_cell(domain)} |")
    overall = summary.overall
    lines.append(f"| **All objectives** | {_counts_cell(overall)} |")
    lines.extend(["", "## States", ""])
    counts = overall.counts
    state_rows = {
        "not_started": counts.state_not_started,
        "planned": counts.state_planned,
        "attempted": counts.state_attempted,
        "executed": counts.state_executed,
        "partially_completed": counts.state_partially_completed,
        "verified": counts.state_verified,
        "blocked": counts.state_blocked,
        "failed": counts.state_failed,
        "inconclusive": counts.state_inconclusive,
        "not_applicable": counts.state_not_applicable,
    }
    lines.append(
        " | ".join(
            f"{_STATE_LABELS[state]}: {value}" for state, value in state_rows.items()
        )
    )
    lines.extend(["", "## Gaps", ""])

    lines.extend(_gap_section("Unsupported capabilities", summary.gaps.unsupported_capability))
    lines.extend(_gap_section("Planned capabilities", summary.gaps.planned_capability))
    lines.extend(_gap_section("Unknown capability resolution", summary.gaps.unknown_capability))
    lines.extend(_gap_section("Assessable but unassessed", summary.gaps.unassessed))
    lines.extend(
        _gap_section(
            "Executed but without sufficient persisted evidence",
            summary.gaps.insufficient_evidence,
        )
    )
    lines.extend(_gap_section("Blocked", summary.gaps.blocked))
    lines.extend(_gap_section("Failed", summary.gaps.failed))
    lines.extend(_gap_section("Inconclusive", summary.gaps.inconclusive))
    lines.extend(_gap_section("Declared not applicable", summary.gaps.not_applicable))
    lines.extend(
        _gap_section(
            "Not applicable to this target kind", summary.gaps.out_of_applicability
        )
    )

    if summary.gaps.domain_ranking:
        lines.extend(["**Domains ranked by unassessed objectives:**", ""])
        for domain_id, unassessed, in_scope in summary.gaps.domain_ranking:
            lines.append(f"- `{domain_id}`: {unassessed} of {in_scope} in scope")
        lines.append("")

    if summary.limitations:
        lines.extend(["## Limitations", ""])
        for limitation in summary.limitations:
            lines.append(f"- {limitation}")
        lines.append("")

    if taxonomy is not None:
        supported = sum(
            1
            for objective in taxonomy.active_objectives()
            if objective.status == "supported"
        )
        planned = sum(
            1
            for objective in taxonomy.active_objectives()
            if objective.status == "planned"
        )
        unsupported = sum(
            1
            for objective in taxonomy.active_objectives()
            if objective.status == "unsupported"
        )
        lines.extend(
            [
                "## Taxonomy",
                "",
                f"- Version {taxonomy.version}: {len(taxonomy.active_objectives())} "
                f"objectives across {len(taxonomy.domains)} domains "
                f"({supported} supported, {planned} planned, {unsupported} unsupported).",
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"


def render_text(summary: CoverageSummary) -> str:
    """Render a compact terminal view."""
    lines = [
        f"Security coverage — engagement {summary.engagement_id}"
        + (f" run {summary.run_ids[0]}" if summary.run_ids else ""),
        f"Taxonomy {', '.join(summary.taxonomy_versions)} | "
        f"target {summary.target or 'unknown'} ({', '.join(summary.target_kinds)})",
        "",
    ]
    counts = summary.overall.counts
    lines.append(
        f"In scope: {counts.in_scope} objectives "
        f"({counts.out_of_applicability} not applicable to this target, "
        f"{counts.not_applicable} declared not applicable)"
    )
    header = f"{'Dimension':32} {'Covered':>8} {'In scope':>9} {'Ratio':>8}"
    lines.append(header)
    lines.append("-" * len(header))
    for name in (
        "capability",
        "capability_including_partial",
        "execution",
        "execution_of_assessable",
        "evidence_backed",
        "verified",
    ):
        dimension = summary.dimensions.get(name)
        if dimension is None:
            continue
        lines.append(
            f"{name:32} {dimension.numerator:>8} {dimension.denominator:>9} "
            f"{_percent(dimension.ratio):>8}"
        )
    lines.append("")
    lines.append(
        f"Assessment states: not started {counts.state_not_started}, "
        f"planned {counts.state_planned}, attempted {counts.state_attempted}, "
        f"failed {counts.state_failed}, executed {counts.state_executed}, "
        f"partially completed {counts.state_partially_completed}, "
        f"verified {counts.state_verified}, blocked {counts.state_blocked}, "
        f"inconclusive {counts.state_inconclusive}"
    )
    lines.append("")
    lines.append(
        f"Capability gaps: {len(summary.gaps.unsupported_capability)} unsupported, "
        f"{len(summary.gaps.planned_capability)} planned"
    )
    lines.append(
        f"Assessment gaps: {len(summary.gaps.unassessed)} assessable but unassessed, "
        f"{len(summary.gaps.insufficient_evidence)} executed without sufficient evidence"
    )
    if summary.limitations:
        lines.append("")
        lines.append("Limitations:")
        for limitation in summary.limitations:
            lines.append(f"  - {limitation}")
    lines.append("")
    lines.append(
        "No composite score is produced; the dimensions above are not "
        "interchangeable."
    )
    return "\n".join(lines)
