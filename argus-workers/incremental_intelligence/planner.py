"""Planner-directed consumers of Incremental Intelligence.

Intelligence only changes **priorities and hypotheses**. It never removes a
planned task, never widens scope, never marks a task authorized and never
bypasses an engagement-policy or scope gate. The executor remains the
authority for every action.
"""

from __future__ import annotations

import heapq
from typing import Any

from incremental_intelligence.service import RetrievalResult

HYPOTHESIS_STATUS = "historical_hypothesis"


def planning_brief(result: RetrievalResult | None) -> dict[str, Any]:
    """Deterministic planning view of one retrieval result."""
    if result is None:
        return {
            "available": False,
            "reason": "no retrieval result",
            "authorization": {"grants_execution": False},
        }
    hypotheses = [
        {
            "intelligence_id": evaluation.record.intelligence_id,
            "version": evaluation.record.version,
            "objective": evaluation.record.objective,
            "category": evaluation.record.category,
            "rationale": evaluation.record.rationale,
            "tool_sequence": list(evaluation.record.tool_sequence),
            "confidence": evaluation.record.confidence,
            "score": evaluation.score,
            "matched_context": list(evaluation.matched_context),
            "differences": list(evaluation.differences),
            "source_engagement_id": evaluation.record.source_engagement_id,
            "source_experience_id": evaluation.record.source_experience_id,
            "verified_at": evaluation.record.authoritative_verified_at(),
            "evidence_refs": list(
                evaluation.record.primary_provenance.evidence_refs
                if evaluation.record.primary_provenance
                else []
            ),
            "status": HYPOTHESIS_STATUS,
            "requires_independent_verification": True,
            "is_current_verified_finding": False,
            "authorization": {"grants_execution": False},
        }
        for evaluation in result.recommendations
    ]
    avoid = [
        {
            "intelligence_id": evaluation.record.intelligence_id,
            "objective": evaluation.record.objective,
            "tool_sequence": list(evaluation.record.tool_sequence),
            "reason": evaluation.record.change_reason,
            "source_engagement_id": evaluation.record.source_engagement_id,
            "status": "unverified_diagnostic",
            "authorization": {"grants_execution": False},
        }
        for evaluation in result.avoid
    ]
    return {
        "available": bool(result.available and result.authorized),
        "reason": result.reason,
        "hypotheses": hypotheses,
        "avoid": avoid,
        "recommended_tools": result.recommended_tools(),
        "ineffective_tools": result.ineffective_tools(),
        "excluded_count": len(result.excluded),
        "malformed_count": len(result.malformed),
        "incomplete_count": len(result.incomplete),
        "complete": result.available and result.authorized and not result.incomplete,
        "authorization": {
            "grants_execution": False,
            "note": (
                "Historical hypotheses are planning data only. Current scope, "
                "engagement policy and verification authorize every action."
            ),
        },
    }


def order_tasks_by_dependencies(
    tasks: list[Any],
    *,
    rank_key: Any = None,
    phase_name: str = "",
) -> list[Any]:
    """Topologically order tasks, using *rank_key(priority index, task)* as tie-break.

    Dependencies between tasks in the same phase always win over historical
    priority: a recommended task waits for its prerequisite, and a prerequisite
    marked ineffective still runs before its dependent. Bare tool names and
    ``phase_name:tool`` references resolve to siblings in this phase. External
    references — another phase's ``phase:tool`` or a bare phase name — are
    satisfied by phase-level ordering outside this helper; unknown, external or
    cyclic dependencies do not drop tasks: unresolved tasks fall back to a
    stable key order.
    """
    items = list(tasks)
    if len(items) <= 1:
        return items
    by_tool: dict[str, int] = {}
    for index, task in enumerate(items):
        name = str(getattr(task, "tool_name", "") or "")
        if name and name not in by_tool:
            by_tool[name] = index
    dependencies: list[set[int]] = [set() for _ in items]
    dependents: list[list[int]] = [[] for _ in items]
    for index, task in enumerate(items):
        for raw in getattr(task, "depends_on", None) or []:
            dependency = str(raw or "").strip()
            if not dependency:
                continue
            prereq: int | None = None
            if ":" in dependency:
                dep_phase, _, dep_tool = dependency.partition(":")
                if dep_phase == phase_name:
                    prereq = by_tool.get(dep_tool)
                # A dependency on another phase is enforced by phase ordering.
            elif dependency in by_tool:
                prereq = by_tool[dependency]
            # A bare phase name is enforced by phase ordering, not within-phase.
            if prereq is not None and prereq != index:
                dependencies[index].add(prereq)
    for index, prereqs in enumerate(dependencies):
        for prereq in prereqs:
            dependents[prereq].append(index)

    def key(index: int) -> tuple:
        if rank_key is None:
            return (index,)
        return (*tuple(rank_key(index, items[index])), index)

    indegree = [len(prereqs) for prereqs in dependencies]
    ready: list[tuple[tuple, int]] = [
        (key(index), index) for index, degree in enumerate(indegree) if degree == 0
    ]
    heapq.heapify(ready)
    ordered_indices: list[int] = []
    placed: set[int] = set()
    while ready:
        _task_key, index = heapq.heappop(ready)
        ordered_indices.append(index)
        placed.add(index)
        for dependent in dependents[index]:
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                heapq.heappush(ready, (key(dependent), dependent))
    if len(ordered_indices) < len(items):
        remaining = sorted(
            (index for index in range(len(items)) if index not in placed),
            key=key,
        )
        ordered_indices.extend(remaining)
    return [items[index] for index in ordered_indices]


def apply_to_plan(plan: Any, result: RetrievalResult | None) -> dict[str, Any]:
    """Attach the planning brief and reprioritize tasks on *plan* in place."""
    brief = planning_brief(result)
    if hasattr(plan, "intelligence_hypotheses"):
        plan.intelligence_hypotheses = list(brief.get("hypotheses") or [])
    if hasattr(plan, "intelligence_brief"):
        plan.intelligence_brief = dict(brief)
    if result is None or not result.available or not result.authorized:
        return brief
    recommended = {
        tool.lower(): rank
        for rank, tool in enumerate(brief.get("recommended_tools") or [])
    }
    ineffective = {
        tool.lower() for tool in (brief.get("ineffective_tools") or [])
    }
    if not recommended and not ineffective:
        return brief
    for phase in getattr(plan, "phases", None) or []:
        tasks = list(getattr(phase, "tools", None) or [])
        if not tasks:
            continue
        def rank_key(index: int, task: Any) -> tuple[int, int, int, int]:
            tool = str(getattr(task, "tool_name", "") or "").lower()
            priority = int(getattr(task, "priority", 0) or 0)
            if tool in recommended:
                return (0, recommended[tool], priority, index)
            if tool in ineffective:
                return (2, 0, priority, index)
            return (1, 0, priority, index)

        # Dependency-aware ordering: recommended/neutral/ineffective groups
        # only break ties among tasks whose prerequisites are satisfied.
        ordered = order_tasks_by_dependencies(
            tasks,
            rank_key=rank_key,
            phase_name=str(getattr(phase, "name", "") or ""),
        )
        # Recompute priorities from the ordered tasks so the order is stable
        # and idempotent (calling apply_to_plan twice keeps the same priorities)
        # and so recommended tasks come before neutral tasks even when those
        # already had priority 0.
        for rank, task in enumerate(ordered):
            task.priority = rank
            tool = str(getattr(task, "tool_name", "") or "").lower()
            if tool in recommended:
                description = str(getattr(task, "description", "") or "")
                marker = "[prioritized by historical hypothesis]"
                if marker not in description:
                    task.description = f"{description} {marker}".strip()
        phase.tools = ordered
    return brief


def rank_alternatives(
    alternatives: list[Any],
    result: RetrievalResult | None,
    *,
    phase_name: str = "",
) -> list[Any]:
    """Stable ordering of alternative tasks using a retrieval result.

    Recommended tools come first (in recommendation order), neutral tasks keep
    their relative priority, and previously ineffective tools come last. The
    list is never shortened and no task is authorized here.
    """
    if not alternatives or result is None or not result.available or not result.authorized:
        return list(alternatives)
    recommended_rank = {
        tool.lower(): index
        for index, tool in enumerate(result.recommended_tools())
    }
    ineffective = {tool.lower() for tool in result.ineffective_tools()}
    def rank_key(index: int, task: Any) -> tuple[int, int, int, int]:
        tool = str(getattr(task, "tool_name", "") or "").lower()
        if tool in recommended_rank:
            group = 0
            rank = recommended_rank[tool]
        elif tool in ineffective:
            group = 2
            rank = 0
        else:
            group = 1
            rank = 0
        return (group, rank, int(getattr(task, "priority", 100) or 0), index)

    return order_tasks_by_dependencies(
        alternatives, rank_key=rank_key, phase_name=phase_name
    )


def graph_hypotheses(
    result: RetrievalResult | None, *, limit: int = 3
) -> list[dict[str, Any]]:
    """Unverified investigation-graph hypotheses derived from retrieval."""
    if result is None or not result.available or not result.authorized:
        return []
    from spec.redaction import sanitize_text

    items: list[dict[str, Any]] = []
    for evaluation in result.recommendations[: max(0, int(limit))]:
        record = evaluation.record
        description = sanitize_text(
            f"Historical hypothesis from engagement {record.source_engagement_id}: "
            f"{record.objective}. Independently verify on this target; "
            "this is not a current finding."
        )
        items.append(
            {
                "hypothesis_id": (
                    f"intel:{record.intelligence_id}:v{record.version}"
                ),
                "description": description[:500],
                "verification_state": "unverified",
                "suggested_objective_ids": [],
                "source_intelligence_id": record.intelligence_id,
            }
        )
    return items


__all__ = [
    "HYPOTHESIS_STATUS",
    "apply_to_plan",
    "graph_hypotheses",
    "order_tasks_by_dependencies",
    "planning_brief",
    "rank_alternatives",
]
