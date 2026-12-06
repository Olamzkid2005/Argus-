"""Descriptive coverage intelligence for the planner.

This module returns *information*, never authority. The dict deliberately
carries ``authorization.grants_execution = False`` so a consumer cannot mistake
a taxonomy match for permission to run a tool. Target-scope validation,
engagement policy, risk classification, approval requirements and the AEE's
execution boundary are unchanged and remain the only gates.

The planner uses this to decide what is worth planning:

* which objectives are relevant to the target;
* which of those Argus can actually test;
* which are unsupported or planned, so it does not invent a tool for them;
* which have already been covered in the current evidence;
* which remain outstanding.

It must never use it to widen scope or to skip a gate. ``outstanding`` contains
objective ids only — no commands, arguments or targets.
"""

from __future__ import annotations

from security_coverage.capabilities import (
    CapabilityMap,
    ToolRegistry,
    evaluate_availability,
)
from security_coverage.engine import CoverageResult
from security_coverage.taxonomy import Taxonomy


def build_planner_context(
    *,
    taxonomy: Taxonomy,
    mappings: CapabilityMap,
    registry: ToolRegistry,
    target_kinds: tuple[str, ...],
    result: CoverageResult | None = None,
) -> dict:
    """Build the planner-facing coverage context for one target scope."""
    kinds = set(target_kinds)
    objectives: list[dict] = []
    supported: list[str] = []
    partial: list[str] = []
    unsupported: list[str] = []
    planned: list[str] = []
    relevant: list[str] = []

    by_id = {}
    if result is not None:
        by_id = {record.objective_id: record for record in result.records}

    for objective in taxonomy.active_objectives():
        applies = bool(set(objective.applies_to) & kinds)
        availability = evaluate_availability(
            objective, registry=registry, mappings=mappings
        )
        record = by_id.get(objective.id)
        if applies:
            relevant.append(objective.id)
        if availability.state == "supported":
            supported.append(objective.id)
        elif availability.state == "partial":
            partial.append(objective.id)
        elif availability.state == "unsupported":
            unsupported.append(objective.id)
        elif availability.state == "planned":
            planned.append(objective.id)
        objectives.append(
            {
                "id": objective.id,
                "domain": objective.domain_id,
                "category": objective.category_id,
                "applies_to": list(objective.applies_to),
                "relevant": applies,
                "availability": availability.state,
                "required_capabilities": list(objective.required_capabilities),
                "required_evidence": list(objective.required_evidence),
                "execution_state": record.execution_state if record else None,
                "completed": bool(record.completed) if record else False,
                "verified": bool(record.verified) if record else False,
            }
        )

    outstanding: list[str] = []
    covered: list[str] = []
    if result is not None:
        for record in result.records:
            if not record.in_scope:
                continue
            if record.completed:
                covered.append(record.objective_id)
            elif record.availability_state in {"supported", "partial"}:
                outstanding.append(record.objective_id)

    return {
        "schema_version": 1,
        "taxonomy_version": taxonomy.version,
        "target_kinds": list(target_kinds),
        "relevant_objective_ids": relevant,
        "supported_objective_ids": supported,
        "partial_objective_ids": partial,
        "unsupported_objective_ids": unsupported,
        "planned_objective_ids": planned,
        "outstanding_objective_ids": outstanding,
        "covered_objective_ids": covered,
        "objectives": objectives,
        "authorization": {
            "grants_execution": False,
            "note": (
                "Coverage metadata is descriptive. It does not authorize a tool, "
                "widen target scope, relax engagement policy or bypass a risk "
                "or approval gate."
            ),
        },
    }
