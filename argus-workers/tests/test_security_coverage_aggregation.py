"""Coverage aggregation: denominators, determinism and gap reporting."""

from __future__ import annotations

import pytest

from security_coverage.aggregation import aggregate_results
from tests.security_coverage_support import (
    annotation,
    evidence,
    execution,
    finding,
    service,
    verification,
)

pytestmark = pytest.mark.unit

SQLI = "WEB.INJECTION.SQL_INJECTION"


def _summary(evidence_snapshot):
    svc = service()
    return svc.summarise(svc.evaluate(evidence_snapshot))


def _verified_evidence(run_id: str = ""):
    return evidence(
        run_id=run_id,
        executions=(execution("sqlmap"),),
        findings=(finding("f1", "SQL_INJECTION"),),
        verifications=(verification("f1"),),
    )


def test_domain_counts_sum_to_the_overall_counts() -> None:
    summary = _summary(_verified_evidence())
    for field in ("in_scope", "completed", "evidence_backed", "verified", "assessable"):
        assert sum(getattr(domain.counts, field) for domain in summary.domains) == getattr(
            summary.overall.counts, field
        ), field


def test_category_counts_sum_within_their_domain() -> None:
    summary = _summary(_verified_evidence())
    for domain in summary.domains:
        categories = [
            category
            for category in summary.categories
            if category.id.startswith(f"{domain.id}.")
        ]
        assert sum(category.counts.in_scope for category in categories) == (
            domain.counts.in_scope
        ), domain.id


def test_ratios_use_the_in_scope_denominator_and_numerator_counts() -> None:
    summary = _summary(_verified_evidence())
    counts = summary.overall.counts
    for name, numerator in (
        ("capability", counts.capability_supported),
        ("execution", counts.completed),
        ("evidence_backed", counts.evidence_backed),
        ("verified", counts.verified),
    ):
        dimension = summary.dimensions[name]
        assert dimension.numerator == numerator
        assert dimension.denominator == counts.in_scope
        expected = round(numerator / counts.in_scope, 4)
        assert dimension.ratio == expected


def test_there_is_no_composite_score() -> None:
    payload = _summary(_verified_evidence()).as_dict()
    assert "score" not in payload
    assert "overall_score" not in payload
    assert "composite" in payload["note"]
    assert payload["overall"]["counts"]["in_scope"] == payload["overall"]["counts"]["in_scope"]
    assert "dimensions" in payload["overall"]


def test_explicit_not_applicable_is_excluded_from_the_denominator() -> None:
    baseline = _summary(evidence()).overall.counts.in_scope
    excluded = _summary(
        evidence(
            annotations=(
                annotation(
                    SQLI,
                    "not_applicable",
                    reason="the endpoint has no query parameters",
                ),
            )
        )
    ).overall.counts.in_scope
    assert excluded == baseline - 1


def test_out_of_applicability_objectives_are_excluded_and_listed() -> None:
    summary = _summary(evidence(target="https://example.com", target_kinds=("web",)))
    assert "API.SPEC.GRAPHQL_TESTING" in summary.gaps.out_of_applicability
    assert "API.SPEC.GRAPHQL_TESTING" not in [
        record.objective_id
        for record in service().evaluate(evidence()).records
        if record.in_scope
    ]


def test_empty_denominator_yields_none_not_zero() -> None:
    summary = _summary(evidence(target_kinds=()))
    assert summary.overall.counts.in_scope == 0
    for dimension in summary.dimensions.values():
        assert dimension.denominator == 0
        assert dimension.ratio is None


def test_executed_without_sufficient_evidence_is_a_gap() -> None:
    summary = _summary(evidence(executions=(execution("sqlmap"),)))
    assert SQLI in summary.gaps.insufficient_evidence
    assert SQLI not in summary.gaps.unassessed


def test_assessable_but_unassessed_is_a_gap() -> None:
    summary = _summary(evidence())
    assert "RECON.SURFACE.SUBDOMAIN_ENUM" in summary.gaps.unassessed
    assert "WEB.INJECTION.HTTP_REQUEST_SMUGGLING" not in summary.gaps.unassessed


def test_domain_ranking_is_deterministic_and_ordered_by_gap_size() -> None:
    summary = _summary(evidence())
    ranking = summary.gaps.domain_ranking
    assert ranking == _summary(evidence()).gaps.domain_ranking
    assert [row[1] for row in ranking] == sorted(
        (row[1] for row in ranking), reverse=True
    )


def test_two_successful_tools_for_one_objective_count_once() -> None:
    summary = _summary(
        evidence(executions=(execution("sqlmap"), execution("sqli_polyglot")))
    )
    assert summary.overall.counts.completed == 1


def test_duplicate_events_do_not_change_any_count() -> None:
    once = _summary(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(verification("f1"),),
        )
    ).overall.counts
    twice = _summary(
        evidence(
            executions=(execution("sqlmap"), execution("sqlmap")),
            findings=(finding("f1", "SQL_INJECTION"), finding("f1", "SQL_INJECTION")),
            verifications=(verification("f1"), verification("f1")),
        )
    ).overall.counts
    assert once.completed == twice.completed == 1
    assert once.evidence_backed == twice.evidence_backed == 1
    assert once.verified == twice.verified == 1


def test_aggregation_is_deterministic_for_identical_evidence() -> None:
    snapshot = evidence(
        executions=(execution("sqlmap"), execution("nmap")),
        findings=(finding("f1", "SQL_INJECTION"),),
        verifications=(verification("f1"),),
    )
    assert _summary(snapshot).as_dict() == _summary(snapshot).as_dict()


def test_engagement_aggregation_is_a_union_not_a_sum() -> None:
    svc = service()
    verified_result = svc.evaluate(_verified_evidence(run_id="run-1"))
    failed_result = svc.evaluate(
        evidence(
            run_id="run-2",
            executions=(execution("sqlmap", success=False),),
        )
    )
    verified_run = svc.summarise(verified_result)
    union = aggregate_results([failed_result, verified_result])
    assert union.overall.counts.in_scope == verified_run.overall.counts.in_scope
    assert union.overall.counts.verified == 1
    assert union.overall.counts.completed == 1
    assert union.run_ids == ("run-2", "run-1")


def test_empty_engagement_aggregation_is_rejected() -> None:
    with pytest.raises(ValueError):
        aggregate_results([])


def test_partially_supported_capability_is_visible_in_the_dimension_counts() -> None:
    summary = _summary(evidence())
    counts = summary.overall.counts
    assert counts.capability_partial >= 1
    assert (
        summary.dimensions["capability_including_partial"].numerator
        == counts.capability_supported + counts.capability_partial
    )


def test_denominators_keep_operator_exclusions_apart_from_target_inapplicability() -> None:
    """Both leave the denominator, but they are different facts."""
    summary = _summary(
        evidence(
            annotations=(
                annotation(
                    SQLI,
                    "not_applicable",
                    reason="the endpoint has no query parameters",
                ),
            )
        )
    )
    denominators = summary.as_dict()["denominators"]
    assert denominators["operator_declared_not_applicable"] == 1
    assert SQLI in summary.gaps.not_applicable
    assert SQLI not in summary.gaps.out_of_applicability

    assert "API.SPEC.GRAPHQL_TESTING" in summary.gaps.out_of_applicability
    assert "API.SPEC.GRAPHQL_TESTING" not in summary.gaps.not_applicable
    assert denominators["target_kind_inapplicable"] == len(
        summary.gaps.out_of_applicability
    )
    assert denominators["in_scope"] == summary.overall.counts.in_scope
    assert denominators["operator_declared_not_applicable"] == summary.overall.counts.not_applicable
    assert denominators["target_kind_inapplicable"] == summary.overall.counts.out_of_applicability
