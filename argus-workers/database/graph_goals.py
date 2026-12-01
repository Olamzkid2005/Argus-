"""Goal status: operational completion is not a proof (D5, Option B).

Argus must be able to say *what it finished doing* separately from *what it
proved*. A goal has exactly one evidence-backed conclusion authority —
``DispatcherGraph.prove_goal_from_findings`` — and the operational lifecycle
(control-plane bootstrap, reason → complete) records its completion as a fact
instead of writing ``goal.state``.

Statuses, in order of precedence:

``concluded``
    A verifier-proven finding concluded the goal through the authoritative gate.
``operationally_complete``
    The assigned work finished (one ``operational_complete`` fact exists for the
    goal), but no verifier-backed proof has concluded it.
``in_progress``
    Neither: work is still outstanding.
"""

from __future__ import annotations

from typing import Any

#: Key that marks the completion fact this module reads.
OPERATIONAL_COMPLETE_KEY = "operational_complete"

STATUS_IN_PROGRESS = "in_progress"
STATUS_OPERATIONALLY_COMPLETE = "operationally_complete"
STATUS_CONCLUDED = "concluded"


def operational_completion_fact(
    goal: dict[str, Any], facts: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """The completion fact recorded for *goal*, if the work was finished."""
    goal_id = str(goal.get("id") or "")
    if not goal_id:
        return None
    for fact in facts:
        payload = fact.get("payload") or {}
        if payload.get(OPERATIONAL_COMPLETE_KEY) is True and str(
            payload.get("goal_node_id") or ""
        ) == goal_id:
            return fact
    return None


def goal_status(goal: dict[str, Any], facts: list[dict[str, Any]]) -> str:
    """Classify one goal without ever inferring proof from completion."""
    if str(goal.get("state") or "") == STATUS_CONCLUDED:
        return STATUS_CONCLUDED
    if operational_completion_fact(goal, facts) is not None:
        return STATUS_OPERATIONALLY_COMPLETE
    return STATUS_IN_PROGRESS


def enrich_goal(goal: dict[str, Any], facts: list[dict[str, Any]]) -> dict[str, Any]:
    """Return *goal* with its operational-completion facts exposed."""
    fact = operational_completion_fact(goal, facts)
    payload = (fact or {}).get("payload") or {}
    enriched = dict(goal)
    enriched["operational_complete"] = fact is not None
    enriched["operational_completed_at"] = payload.get("completed_at")
    enriched["operational_completed_by"] = payload.get("source")
    enriched["status"] = goal_status(goal, facts)
    return enriched


def enrich_goals(
    goals: list[dict[str, Any]], facts: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    return [enrich_goal(goal, facts) for goal in goals]


def summarise(goals: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts and labels for reporting: done, proven, or still running."""
    concluded = [g for g in goals if g.get("status") == STATUS_CONCLUDED]
    operational_only = [
        g for g in goals if g.get("status") == STATUS_OPERATIONALLY_COMPLETE
    ]
    in_progress = [g for g in goals if g.get("status") == STATUS_IN_PROGRESS]
    return {
        "goals": goals,
        "concluded": len(concluded),
        "operationally_complete_unproven": len(operational_only),
        "in_progress": len(in_progress),
        # One sentence a report can print without inferring success.
        "summary": (
            f"{len(concluded)} goal(s) concluded from verifier proof, "
            f"{len(operational_only)} operationally complete but unproven, "
            f"{len(in_progress)} still in progress"
        ),
    }
