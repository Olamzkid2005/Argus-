"""Report-facing goal status: what the work finished vs. what was proven (D5).

A report must never imply that a goal was achieved merely because its work
finished. This module turns the enriched planner overview into the three
reportable categories, and it is safe to call when the graph is unavailable: the
report states that the status is unknown rather than assuming success.
"""

from __future__ import annotations

from database.graph_goals import summarise


def goal_report(engagement_id: str) -> dict:
    """Return the goal-status block for an engagement report."""
    if not engagement_id:
        return summarise([])
    try:
        from database.dispatcher_graph import DispatcherGraph
        from database.graph_repository import ExplorationGraphRepository

        overview = DispatcherGraph(ExplorationGraphRepository()).planner_overview(
            engagement_id
        )
    except Exception as exc:  # graph unavailable must not fail a report
        block = summarise([])
        block["unavailable"] = str(exc)[:200]
        return block

    # planner_overview already carries operational_complete + status per goal.
    return summarise(list(overview.get("goals") or []))
