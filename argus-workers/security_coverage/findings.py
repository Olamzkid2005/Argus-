"""Finding -> objective attribution.

Findings already carry a free-text ``type`` and Argus already normalises that
type into a canonical family (``models/finding_types.py``). This module uses
the same normalisation and the taxonomy's explicit selector lists. It does not
edit findings, invent a type or write anything: historical findings stay
readable exactly as they were stored.

A match is attribution, not coverage. A finding tells you an objective produced
an observation; it does not tell you the objective was comprehensively tested,
and an objective with no finding is not thereby "passed".
"""

from __future__ import annotations

from models.finding_types import TYPE_TO_FAMILY
from security_coverage.taxonomy import Taxonomy


def normalise_family(finding_type: str) -> str:
    return TYPE_TO_FAMILY.get(finding_type.strip().upper(), finding_type.strip().upper())


def objectives_for_finding(
    taxonomy: Taxonomy,
    *,
    finding_type: str,
    source_tool: str = "",
) -> tuple[str, ...]:
    """Return active objective ids the finding is attributable to."""
    family = normalise_family(finding_type)
    matches = [
        objective.id
        for objective in taxonomy.active_objectives()
        if objective.matches_finding(
            finding_type=finding_type,
            family=family,
            source_tool=source_tool,
        )
    ]
    return tuple(matches)


def finding_families(taxonomy: Taxonomy) -> dict[str, tuple[str, ...]]:
    """Map observation family -> objective ids for reporting."""
    result: dict[str, tuple[str, ...]] = {}
    for objective in taxonomy.active_objectives():
        for family in objective.finding_families:
            result[family] = (*result.get(family, ()), objective.id)
    return result
