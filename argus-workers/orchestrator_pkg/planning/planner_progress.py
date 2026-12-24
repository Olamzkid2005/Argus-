"""Goal-specific progress and hard-floor assessment.

The graph planner and the fact-intent reason protocol must agree on whether an
outstanding goal already has relevant scheduled work. Checking only "does the
engagement have any open todo" lets unrelated work mask a stalled goal, so this
module evaluates each unmet goal against the work that can actually advance it:

* open/running intents linked to the goal (or engagement-level intents with no
  conflicting goal link),
* scheduled todos / committed plan items explicitly linked to the goal,
* scheduled work whose objective or targets overlap the goal's vocabulary, and
* engagement-level prerequisite work (coverage gaps and gap-driven todos).

Work explicitly linked to a *different* goal never covers this goal.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "into",
        "across",
        "over",
        "under",
        "goal",
        "objective",
        "prove",
        "ensure",
        "establish",
        "verify",
        "engagement",
        "investigate",
        "work",
        "todo",
        "test",
        "tests",
        "testing",
        "asset",
        "assets",
    }
)


def _tokens(value: Any) -> set[str]:
    text = " ".join(str(value or "").lower().split())
    return {token for token in _TOKEN_RE.findall(text) if token not in _STOPWORDS}


def _unmet_goals(overview: Mapping[str, Any]) -> list[dict[str, Any]]:
    goals = overview.get("goals") or []
    result = []
    for goal in goals:
        if not isinstance(goal, Mapping):
            continue
        if goal.get("state") == "concluded":
            continue
        if goal.get("operational_complete"):
            continue
        result.append(dict(goal))
    return result


def _goal_payload(goal: Mapping[str, Any]) -> Mapping[str, Any]:
    payload = goal.get("payload")
    return payload if isinstance(payload, Mapping) else {}


def _goal_text(goal: Mapping[str, Any]) -> str:
    payload = _goal_payload(goal)
    parts = [
        goal.get("objective"),
        goal.get("id"),
        payload.get("objective"),
        payload.get("description"),
        payload.get("summary"),
        payload.get("intent"),
    ]
    return " ".join(str(part) for part in parts if part)


def _todo_text(item: Mapping[str, Any]) -> str:
    payload = item.get("payload")
    if not isinstance(payload, Mapping):
        payload = {}
    parts: list[Any] = [
        item.get("objective"),
        item.get("intent"),
        item.get("item_key"),
        item.get("stage"),
        item.get("phase"),
        payload.get("objective"),
        payload.get("intent"),
        payload.get("description"),
        payload.get("item_key"),
        payload.get("stage"),
        payload.get("phase"),
        payload.get("coverage_gap_key"),
        payload.get("gap_type"),
        payload.get("asset_type"),
    ]
    for field in ("targets",):
        for source in (item, payload):
            raw = source.get(field)
            if isinstance(raw, (list, tuple)):
                parts.extend(raw)
            elif raw:
                parts.append(raw)
    return " ".join(str(part) for part in parts if part)


def _todo_goal_link(item: Mapping[str, Any]) -> str | None:
    payload = item.get("payload")
    if isinstance(payload, Mapping):
        link = payload.get("goal_node_id") or payload.get("goal_id")
        if link:
            return str(link)
    link = item.get("goal_node_id") or item.get("goal_id")
    return str(link) if link else None


def _is_prerequisite_work(item: Mapping[str, Any]) -> bool:
    payload = item.get("payload")
    if not isinstance(payload, Mapping):
        payload = {}
    if payload.get("coverage_gap_key") or payload.get("gap_type"):
        return True
    if payload.get("engagement_level") is True:
        return True
    if str(payload.get("scope") or "").lower() in ("engagement", "global"):
        return True
    if str(item.get("todo_type") or "").lower() in ("expand", "recon"):
        return True
    return False


def _intent_text(intent: Mapping[str, Any]) -> str:
    payload = intent.get("payload")
    if not isinstance(payload, Mapping):
        payload = {}
    parts: list[Any] = [
        payload.get("objective"),
        payload.get("description"),
        payload.get("intent"),
        payload.get("scope"),
        payload.get("coverage_gap_key"),
        payload.get("gap_type"),
    ]
    targets = payload.get("targets") or payload.get("target_asset_ids")
    if isinstance(targets, (list, tuple)):
        parts.extend(targets)
    return " ".join(str(part) for part in parts if part)


def _intent_goal_link(intent: Mapping[str, Any]) -> str | None:
    payload = intent.get("payload")
    if isinstance(payload, Mapping):
        link = payload.get("goal_node_id") or payload.get("goal_id")
        if link:
            return str(link)
    link = intent.get("goal_node_id") or intent.get("goal_id")
    return str(link) if link else None


def _active_intents(overview: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [
        row
        for row in (overview.get("open_intents") or [])
        if isinstance(row, Mapping)
        and str(row.get("state") or "open").lower() in ("open", "running")
    ]


def _scheduled_items(overview: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    inactive = {"done", "superseded", "cancelled", "retired"}
    items: list[Mapping[str, Any]] = []
    for field in ("open_todos", "committed_plan_items"):
        for row in overview.get(field) or []:
            if not isinstance(row, Mapping):
                continue
            if str(row.get("status") or "open").lower() in inactive:
                continue
            items.append(row)
    return items


def goal_coverage(overview: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Assess relevant work per unmet goal.

    Returns a mapping of goal id to ``{covered, relevant_intents,
    relevant_todos, reasons}``. Non-empty ``uncovered`` is the hard-floor
    condition.
    """
    goals = _unmet_goals(overview)
    intents = _active_intents(overview)
    items = _scheduled_items(overview)

    # An explicit goal link on a work item narrows it to that goal.
    linked_goals = {
        link
        for link in (
            [_intent_goal_link(intent) for intent in intents]
            + [_todo_goal_link(item) for item in items]
        )
        if link
    }

    coverage: dict[str, dict[str, Any]] = {}
    for goal in goals:
        goal_id = str(goal.get("id") or "")
        goal_tokens = _tokens(_goal_text(goal))

        relevant_intents: list[str] = []
        reasons: list[str] = []
        for intent in intents:
            intent_id = str(intent.get("id") or "")
            link = _intent_goal_link(intent)
            if link == goal_id:
                relevant_intents.append(intent_id)
                continue
            if link is not None and link != goal_id:
                continue
            # An unlinked investigation only covers this goal when it is an
            # explicit engagement-level prerequisite or its objective shares
            # meaningful vocabulary with the goal. An unrelated investigation
            # must not mask an unfinished goal.
            if _is_prerequisite_work(intent):
                relevant_intents.append(intent_id)
                reasons.append("engagement_prerequisite_intent")
                continue
            if goal_tokens and (_tokens(_intent_text(intent)) & goal_tokens):
                relevant_intents.append(intent_id)
                reasons.append("goal_overlap")
                continue

        relevant_todos: list[str] = []
        for item in items:
            item_id = str(item.get("id") or item.get("item_key") or "")
            link = _todo_goal_link(item)
            if link is not None:
                if link == goal_id:
                    relevant_todos.append(item_id)
                    reasons.append("explicit_goal_link")
                continue
            if _is_prerequisite_work(item):
                relevant_todos.append(item_id)
                reasons.append("prerequisite_work")
                continue
            if goal_tokens and (_tokens(_todo_text(item)) & goal_tokens):
                relevant_todos.append(item_id)
                reasons.append("goal_overlap")
                continue
            # If the item is explicitly tied to another goal it was skipped
            # above; unlinked generic items with no overlap do not cover a goal.
            _ = linked_goals

        covered = bool(relevant_intents or relevant_todos)
        coverage[goal_id] = {
            "covered": covered,
            "relevant_intents": relevant_intents,
            "relevant_todos": relevant_todos,
            "reasons": sorted(set(reasons)),
        }
    return coverage


def uncovered_goals(overview: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the unmet goals that have no relevant active or scheduled work."""
    coverage = goal_coverage(overview)
    return [
        goal
        for goal in _unmet_goals(overview)
        if not coverage.get(str(goal.get("id") or ""), {}).get("covered")
    ]


def has_goal_coverage(overview: Mapping[str, Any]) -> bool:
    """True when every unmet goal has relevant active or scheduled work."""
    return not uncovered_goals(overview)
