"""Coverage aggregation with explicit, defensible denominators.

There is no single "security score" here. A domain with high capability
coverage can have low execution coverage, and a single percentage would hide
exactly the distinction Phase 9 exists to expose. The summary reports four
dimensions side by side, each with its numerator, denominator and methodology.

Denominators
------------
``in_scope``
    Objectives whose ``applies_to`` matches the target and which were not
    explicitly declared ``not_applicable`` by an operator. This is the primary
    denominator: "of the security objectives that apply here, how many did we
    touch?".

``assessable``
    ``in_scope`` objectives whose capability state is ``supported`` or
    ``partial``. Reporting execution and evidence coverage against this
    denominator separates "we cannot test this" from "we did not test this".
    Both ratios are published so neither can be quoted alone.

Objectives that are ``planned`` or ``unsupported`` still appear in
``in_scope`` and in the gap lists. Removing them from the denominator would
inflate capacity coverage; leaving them in without exposing the assessable
sub-ratio would make Argus look negligent for capabilities it never claimed.

Aggregation across runs is a set union: an objective is covered if any run
covered it. Counts are never summed across runs, because the same objective
assessed twice is one objective with two attempts.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from security_coverage.engine import (
    ATTEMPTED,
    BLOCKED,
    EXECUTED,
    FAILED,
    INCONCLUSIVE,
    NOT_APPLICABLE,
    NOT_STARTED,
    PARTIALLY_COMPLETED,
    PLANNED,
    VERIFIED,
    CoverageRecord,
    CoverageResult,
)

DIMENSION_METHODOLOGY = {
    "capability": (
        "Objectives with a fully supported capability divided by in-scope "
        "objectives. A registered tool contributes only through a reviewed "
        "primary mapping."
    ),
    "capability_including_partial": (
        "Objectives with supported or partial capability divided by in-scope "
        "objectives. Partial means only contributing/supporting mappings exist "
        "or a mapped tool is unavailable."
    ),
    "execution": (
        "Objectives with at least one successful mapped-tool execution divided "
        "by in-scope objectives. A successful execution is not a verification."
    ),
    "execution_of_assessable": (
        "Objectives with a successful execution divided by assessable "
        "objectives (supported or partial capability). This isolates execution "
        "shortfall from capability shortfall."
    ),
    "evidence_backed": (
        "Objectives whose declared evidence requirements are all persisted "
        "divided by in-scope objectives. Discovery objectives count their "
        "execution row as the artifact; objectives that require a finding or "
        "verification do not get credit for a clean exit code."
    ),
    "verified": (
        "Objectives with a persisted reproduced verification attempt carrying "
        "an auditable request/response/artifact reference, divided by in-scope "
        "objectives. Claims, finding statuses and browser proofs outside the "
        "Python verification ledger are not counted."
    ),
}


@dataclass(frozen=True, slots=True)
class Counts:
    total: int = 0
    applicable: int = 0
    in_scope: int = 0
    not_applicable: int = 0
    out_of_applicability: int = 0
    assessable: int = 0
    capability_supported: int = 0
    capability_partial: int = 0
    capability_unsupported: int = 0
    capability_planned: int = 0
    capability_unknown: int = 0
    attempted: int = 0
    completed: int = 0
    evidence_backed: int = 0
    verified: int = 0
    state_not_started: int = 0
    state_planned: int = 0
    state_attempted: int = 0
    state_executed: int = 0
    state_partially_completed: int = 0
    state_verified: int = 0
    state_blocked: int = 0
    state_failed: int = 0
    state_inconclusive: int = 0
    state_not_applicable: int = 0


@dataclass(frozen=True, slots=True)
class Dimension:
    numerator: int
    denominator: int
    ratio: float | None
    methodology: str


@dataclass(frozen=True, slots=True)
class Aggregate:
    id: str
    level: str  # overall | domain | category
    name: str
    counts: Counts
    dimensions: dict[str, Dimension] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CoverageGaps:
    unsupported_capability: tuple[str, ...]
    planned_capability: tuple[str, ...]
    unknown_capability: tuple[str, ...]
    unassessed: tuple[str, ...]
    insufficient_evidence: tuple[str, ...]
    blocked: tuple[str, ...]
    failed: tuple[str, ...]
    inconclusive: tuple[str, ...]
    not_applicable: tuple[str, ...]
    out_of_applicability: tuple[str, ...]
    domain_ranking: tuple[tuple[str, int, int], ...]


@dataclass(frozen=True, slots=True)
class CoverageSummary:
    taxonomy_versions: tuple[str, ...]
    engagement_id: str
    run_ids: tuple[str, ...]
    target: str
    target_kinds: tuple[str, ...]
    overall: Aggregate
    domains: tuple[Aggregate, ...]
    categories: tuple[Aggregate, ...]
    gaps: CoverageGaps
    dimensions: dict[str, Dimension]
    limitations: tuple[str, ...]

    def as_dict(self) -> dict:
        def dimension(value: Dimension) -> dict:
            return {
                "numerator": value.numerator,
                "denominator": value.denominator,
                "ratio": value.ratio,
                "methodology": value.methodology,
            }

        def aggregate(value: Aggregate) -> dict:
            return {
                "id": value.id,
                "level": value.level,
                "name": value.name,
                "counts": _counts_dict(value.counts),
                "dimensions": {
                    key: dimension(dim) for key, dim in value.dimensions.items()
                },
            }

        return {
            "taxonomy_versions": list(self.taxonomy_versions),
            "engagement_id": self.engagement_id,
            "run_ids": list(self.run_ids),
            "target": self.target,
            "target_kinds": list(self.target_kinds),
            "dimensions": {
                key: dimension(dim) for key, dim in self.dimensions.items()
            },
            # Explicit denominators. Operator-declared exclusions and
            # target-kind inapplicability both leave the denominator, but they
            # are different facts and must not be conflated by a consumer.
            "denominators": {
                "in_scope": self.overall.counts.in_scope,
                "assessable": self.overall.counts.assessable,
                "operator_declared_not_applicable": self.overall.counts.not_applicable,
                "target_kind_inapplicable": self.overall.counts.out_of_applicability,
            },
            "overall": aggregate(self.overall),
            "domains": [aggregate(domain) for domain in self.domains],
            "categories": [aggregate(category) for category in self.categories],
            "gaps": {
                "unsupported_capability": list(self.gaps.unsupported_capability),
                "planned_capability": list(self.gaps.planned_capability),
                "unknown_capability": list(self.gaps.unknown_capability),
                "unassessed": list(self.gaps.unassessed),
                "insufficient_evidence": list(self.gaps.insufficient_evidence),
                "blocked": list(self.gaps.blocked),
                "failed": list(self.gaps.failed),
                "inconclusive": list(self.gaps.inconclusive),
                "not_applicable": list(self.gaps.not_applicable),
                "out_of_applicability": list(self.gaps.out_of_applicability),
                "domain_ranking": [
                    {"domain": domain, "unassessed": unassessed, "in_scope": total}
                    for domain, unassessed, total in self.gaps.domain_ranking
                ],
            },
            "limitations": list(self.limitations),
            "note": (
                "Coverage is reported as separate dimensions. There is no "
                "composite score; combining them would hide the difference "
                "between capability, execution and proof."
            ),
        }


def _counts_dict(counts: Counts) -> dict:
    return {
        "total": counts.total,
        "applicable": counts.applicable,
        "in_scope": counts.in_scope,
        "not_applicable": counts.not_applicable,
        "out_of_applicability": counts.out_of_applicability,
        "assessable": counts.assessable,
        "capability_supported": counts.capability_supported,
        "capability_partial": counts.capability_partial,
        "capability_unsupported": counts.capability_unsupported,
        "capability_planned": counts.capability_planned,
        "capability_unknown": counts.capability_unknown,
        "attempted": counts.attempted,
        "completed": counts.completed,
        "evidence_backed": counts.evidence_backed,
        "verified": counts.verified,
        "states": {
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
        },
    }


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _dimension(name: str, numerator: int, denominator: int) -> Dimension:
    return Dimension(
        numerator=numerator,
        denominator=denominator,
        ratio=_ratio(numerator, denominator),
        methodology=DIMENSION_METHODOLOGY[name],
    )


def _dimensions(counts: Counts) -> dict[str, Dimension]:
    return {
        "capability": _dimension(
            "capability", counts.capability_supported, counts.in_scope
        ),
        "capability_including_partial": _dimension(
            "capability_including_partial",
            counts.capability_supported + counts.capability_partial,
            counts.in_scope,
        ),
        "execution": _dimension("execution", counts.completed, counts.in_scope),
        "execution_of_assessable": _dimension(
            "execution_of_assessable", counts.completed, counts.assessable
        ),
        "evidence_backed": _dimension(
            "evidence_backed", counts.evidence_backed, counts.in_scope
        ),
        "verified": _dimension("verified", counts.verified, counts.in_scope),
    }


def _count(records: Iterable[CoverageRecord]) -> Counts:
    values = {
        "total": 0,
        "applicable": 0,
        "in_scope": 0,
        "not_applicable": 0,
        "out_of_applicability": 0,
        "capability_supported": 0,
        "capability_partial": 0,
        "capability_unsupported": 0,
        "capability_planned": 0,
        "capability_unknown": 0,
        "attempted": 0,
        "completed": 0,
        "evidence_backed": 0,
        "verified": 0,
        "state_not_started": 0,
        "state_planned": 0,
        "state_attempted": 0,
        "state_executed": 0,
        "state_partially_completed": 0,
        "state_verified": 0,
        "state_blocked": 0,
        "state_failed": 0,
        "state_inconclusive": 0,
        "state_not_applicable": 0,
    }
    state_buckets = {
        NOT_STARTED: "state_not_started",
        PLANNED: "state_planned",
        ATTEMPTED: "state_attempted",
        EXECUTED: "state_executed",
        PARTIALLY_COMPLETED: "state_partially_completed",
        VERIFIED: "state_verified",
        BLOCKED: "state_blocked",
        FAILED: "state_failed",
        INCONCLUSIVE: "state_inconclusive",
        NOT_APPLICABLE: "state_not_applicable",
    }
    for record in records:
        values["total"] += 1
        if not record.applicable:
            values["out_of_applicability"] += 1
        else:
            values["applicable"] += 1
            if record.in_scope:
                values["in_scope"] += 1
            else:
                values["not_applicable"] += 1
        if record.in_scope:
            availability = record.availability_state
            if availability == "supported":
                values["capability_supported"] += 1
            elif availability == "partial":
                values["capability_partial"] += 1
            elif availability == "unsupported":
                values["capability_unsupported"] += 1
            elif availability == "planned":
                values["capability_planned"] += 1
            else:
                values["capability_unknown"] += 1
            if record.attempted:
                values["attempted"] += 1
            if record.completed:
                values["completed"] += 1
            if record.evidence_backed:
                values["evidence_backed"] += 1
            if record.verified:
                values["verified"] += 1
        bucket = state_buckets.get(record.execution_state)
        if bucket:
            values[bucket] += 1
    values["assessable"] = values["capability_supported"] + values["capability_partial"]
    return Counts(**values)


def _aggregate(level: str, identifier: str, name: str, records: list[CoverageRecord]) -> Aggregate:
    counts = _count(records)
    return Aggregate(
        id=identifier,
        level=level,
        name=name,
        counts=counts,
        dimensions=_dimensions(counts),
    )


def _gap_lists(records: Sequence[CoverageRecord]) -> CoverageGaps:
    unsupported: list[str] = []
    planned: list[str] = []
    unknown: list[str] = []
    unassessed: list[str] = []
    insufficient: list[str] = []
    blocked: list[str] = []
    failed: list[str] = []
    inconclusive: list[str] = []
    not_applicable: list[str] = []
    out_of_applicability: list[str] = []

    for record in records:
        if not record.applicable:
            out_of_applicability.append(record.objective_id)
            continue
        if not record.in_scope:
            not_applicable.append(record.objective_id)
            continue
        if record.availability_state == "unsupported":
            unsupported.append(record.objective_id)
        elif record.availability_state == "planned":
            planned.append(record.objective_id)
        elif record.availability_state == "unknown":
            unknown.append(record.objective_id)
        if record.availability_state in {"supported", "partial"} and not record.completed:
            unassessed.append(record.objective_id)
        if record.completed and not record.evidence_backed:
            insufficient.append(record.objective_id)
        if record.execution_state == BLOCKED:
            blocked.append(record.objective_id)
        elif record.execution_state == FAILED:
            failed.append(record.objective_id)
        elif record.execution_state == INCONCLUSIVE:
            inconclusive.append(record.objective_id)

    return CoverageGaps(
        unsupported_capability=tuple(unsupported),
        planned_capability=tuple(planned),
        unknown_capability=tuple(unknown),
        unassessed=tuple(unassessed),
        insufficient_evidence=tuple(insufficient),
        blocked=tuple(blocked),
        failed=tuple(failed),
        inconclusive=tuple(inconclusive),
        not_applicable=tuple(not_applicable),
        out_of_applicability=tuple(out_of_applicability),
        domain_ranking=(),
    )


def _domain_ranking(
    domains: Sequence[Aggregate], records: Sequence[CoverageRecord]
) -> tuple[tuple[str, int, int], ...]:
    """Rank domains by unassessed in-scope objectives, deterministically."""
    unassessed = set(_gap_lists(records).unassessed)
    rows: list[tuple[str, int, int]] = []
    for domain in domains:
        domain_records = [r for r in records if r.domain_id == domain.id]
        in_scope = [r for r in domain_records if r.in_scope]
        gap_count = sum(1 for r in in_scope if r.objective_id in unassessed)
        rows.append((domain.id, gap_count, len(in_scope)))
    rows.sort(key=lambda row: (-row[1], -row[2], row[0]))
    return tuple(rows)


def aggregate_result(result: CoverageResult, taxonomy=None) -> CoverageSummary:
    """Aggregate one evaluation into overall, domain and category views."""
    records = list(result.records)

    domain_order = list(dict.fromkeys(record.domain_id for record in records))
    category_order = list(dict.fromkeys(record.category_id for record in records))

    domain_names: dict[str, str] = {}
    category_names: dict[str, str] = {}
    if taxonomy is not None:
        for domain in taxonomy.domains:
            domain_names[domain.id] = domain.name
            for category in domain.categories:
                category_names[category.id] = category.name

    domains = tuple(
        _aggregate(
            "domain",
            domain_id,
            domain_names.get(domain_id, domain_id),
            [record for record in records if record.domain_id == domain_id],
        )
        for domain_id in sorted(domain_order)
    )
    categories = tuple(
        _aggregate(
            "category",
            category_id,
            category_names.get(category_id, category_id),
            [record for record in records if record.category_id == category_id],
        )
        for category_id in sorted(category_order)
    )
    overall = _aggregate("overall", "overall", "all objectives", records)
    gaps = _gap_lists(records)
    gaps = CoverageGaps(
        **{**_gap_dataclass_dict(gaps), "domain_ranking": _domain_ranking(domains, records)}
    )
    return CoverageSummary(
        taxonomy_versions=(result.taxonomy_version,),
        engagement_id=result.engagement_id,
        run_ids=(result.run_id,) if result.run_id else (),
        target=result.target,
        target_kinds=result.target_kinds,
        overall=overall,
        domains=domains,
        categories=categories,
        gaps=gaps,
        dimensions=overall.dimensions,
        limitations=result.limitations,
    )


def _gap_dataclass_dict(gaps: CoverageGaps) -> dict:
    return {
        "unsupported_capability": gaps.unsupported_capability,
        "planned_capability": gaps.planned_capability,
        "unknown_capability": gaps.unknown_capability,
        "unassessed": gaps.unassessed,
        "insufficient_evidence": gaps.insufficient_evidence,
        "blocked": gaps.blocked,
        "failed": gaps.failed,
        "inconclusive": gaps.inconclusive,
        "not_applicable": gaps.not_applicable,
        "out_of_applicability": gaps.out_of_applicability,
        "domain_ranking": gaps.domain_ranking,
    }


def aggregate_results(results: Sequence[CoverageResult]) -> CoverageSummary:
    """Aggregate several runs of one engagement as a set union.

    For each objective the strongest evidence across runs wins: verified over
    completed over attempted. Counts are not summed, so assessing the same
    objective five times cannot look like five objectives of coverage.
    """
    if not results:
        raise ValueError("aggregate_results requires at least one result")

    merged: dict[str, CoverageRecord] = {}
    for result in results:
        for record in result.records:
            current = merged.get(record.objective_id)
            if current is None or _record_strength(record) > _record_strength(current):
                merged[record.objective_id] = record

    first = results[0]
    limitations: list[str] = []
    for result in results:
        limitations.extend(result.limitations)
    union = CoverageResult(
        taxonomy_version=first.taxonomy_version,
        engagement_id=first.engagement_id,
        run_id="",
        target=first.target,
        target_kinds=first.target_kinds,
        records=tuple(merged.values()),
        unattributed_verifications=tuple(
            item for result in results for item in result.unattributed_verifications
        ),
        limitations=tuple(dict.fromkeys(limitations)),
    )
    summary = aggregate_result(union)
    return CoverageSummary(
        taxonomy_versions=tuple(
            dict.fromkeys(result.taxonomy_version for result in results)
        ),
        engagement_id=summary.engagement_id,
        run_ids=tuple(
            dict.fromkeys(result.run_id for result in results if result.run_id)
        ),
        target=summary.target,
        target_kinds=summary.target_kinds,
        overall=summary.overall,
        domains=summary.domains,
        categories=summary.categories,
        gaps=summary.gaps,
        dimensions=summary.dimensions,
        limitations=summary.limitations,
    )


def _record_strength(record: CoverageRecord) -> tuple[int, int, int, int]:
    return (
        1 if record.verified else 0,
        1 if record.evidence_backed else 0,
        1 if record.completed else 0,
        1 if record.attempted else 0,
    )
