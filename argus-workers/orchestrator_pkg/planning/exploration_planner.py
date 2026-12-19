"""
ExplorationPlanner (proposal-only).

The planner reads a persisted overview of the engagement graph and returns typed
intent proposals. It never writes graph state: the dispatcher validates and
persists proposals under C-18 ownership.

Hard floor (plan section 3.5): if a goal is unmet and no intent is open or
running, the planner must propose at least one intent. It returns an empty list
only when there is genuinely nothing to do; the dispatcher turns an empty turn in
that state into a loud ``PlannerHardFloorError`` rather than a silent no-op.
"""

from __future__ import annotations

from typing import Any

from database.graph_intents import IntentProposal

DEFAULT_MAX_INTENTS = 5


def _norm_target(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip("/")
    return text


def _target_matches_asset(target: Any, asset: dict[str, Any]) -> bool:
    target_text = _norm_target(target)
    if not target_text:
        return False
    keys = {
        _norm_target(asset.get("id")),
        _norm_target(asset.get("canonical_key")),
        _norm_target(asset.get("display")),
    }
    keys.discard("")
    if target_text in keys:
        return True
    if "://" in target_text:
        host = target_text.split("://", 1)[1].split("/", 1)[0]
        if host and host in keys:
            return True
    for key in keys:
        if target_text == key:
            return True
        if len(key) >= 4 and key in target_text:
            return True
        if len(target_text) >= 4 and target_text in key:
            return True
    return False


def _scheduled_work_index(
    overview: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Collect targets and objective text from committed and open todo work."""
    targets: list[str] = []
    texts: list[str] = []
    inactive = {"done", "superseded", "cancelled", "retired"}
    for field_name in ("committed_plan_items", "open_todos"):
        entries = overview.get(field_name) or []
        if not isinstance(entries, (list, tuple)):
            continue
        for item in entries:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "open").strip().lower()
            if status in inactive:
                continue
            payload = item.get("payload")
            if not isinstance(payload, dict):
                payload = {}
            raw_targets = item.get("targets") or payload.get("targets") or []
            if isinstance(raw_targets, str):
                raw_targets = [raw_targets]
            if isinstance(raw_targets, (list, tuple)):
                for target in raw_targets:
                    if isinstance(target, str) and target.strip():
                        targets.append(target)
            for key in ("target", "asset", "objective", "intent", "description"):
                for source in (item, payload):
                    value = source.get(key)
                    if isinstance(value, str) and value.strip():
                        texts.append(value.strip().lower())
    return targets, texts


def _covered_by_scheduled_work(
    asset: dict[str, Any], targets: list[str], texts: list[str]
) -> bool:
    if any(_target_matches_asset(target, asset) for target in targets):
        return True
    keys = {
        _norm_target(asset.get("canonical_key")),
        _norm_target(asset.get("display")),
    }
    keys.discard("")
    for text in texts:
        for key in keys:
            if len(key) >= 4 and key in text:
                return True
    return False


def _breadth_first(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Interleave asset classes so a capped frontier still covers every class.

    The overview is ordered by asset type and key, so taking the first ``N``
    would spend the whole budget on whichever class sorts first and leave the
    other untested classes unrepresented. One asset per class per pass matches
    the deterministic plan's class coverage before it goes deeper.
    """
    by_class: dict[str, list[dict[str, Any]]] = {}
    for asset in assets:
        by_class.setdefault(str(asset.get("asset_type") or "unknown"), []).append(asset)
    ordered: list[dict[str, Any]] = []
    index = 0
    while len(ordered) < len(assets):
        added = False
        for queue in by_class.values():
            if index < len(queue):
                ordered.append(queue[index])
                added = True
        if not added:
            break
        index += 1
    return ordered


class ExplorationPlanner:
    """Turn a planner overview into at most ``max_intents`` intent proposals."""

    def __init__(self, max_intents: int = DEFAULT_MAX_INTENTS) -> None:
        if max_intents < 1:
            raise ValueError("max_intents must be at least 1")
        self.max_intents = int(max_intents)

    def plan(self, overview: dict[str, Any]) -> list[IntentProposal]:
        # D5: operationally complete work is finished work. Only an
        # evidence-backed conclusion removes a goal from scheduling as *proven*;
        # completion removes it from scheduling as *outstanding*. Without this a
        # completed engagement kept proposing new intents forever.
        unmet_goals = [
            goal
            for goal in overview.get("goals", [])
            if goal.get("state") != "concluded" and not goal.get("operational_complete")
        ]
        if not unmet_goals:
            # Every operator goal is proven; planning has no work to add.
            return []

        open_intents = overview.get("open_intents", [])
        if open_intents:
            # A-09: open/running intents already cover the frontier.
            return []

        # Plan 3.5.5: consult the persistent todo list and do not duplicate work
        # the deterministic coverage scheduler already committed. A scheduled
        # ``untested_asset_class:<type>`` gap is that class's planned work.
        scheduled_classes = {
            gap_key.split(":", 1)[1]
            for gap_key in overview.get("open_gap_keys", [])
            if gap_key.startswith("untested_asset_class:")
        }

        scheduled_targets, scheduled_texts = _scheduled_work_index(overview)

        proposals: list[IntentProposal] = []
        active_goal = unmet_goals[0]
        for asset in _breadth_first(overview.get("untested_assets", [])):
            if asset.get("asset_type") in scheduled_classes:
                continue
            if _covered_by_scheduled_work(
                asset, scheduled_targets, scheduled_texts
            ):
                continue
            proposals.append(
                IntentProposal(
                    objective=(
                        f"test {asset['asset_type']} {asset['canonical_key']}"
                    ),
                    target_asset_ids=(str(asset["id"]),),
                    goal_node_id=str(active_goal["id"]),
                    priority=int(asset.get("priority") or 0),
                    rationale=(
                        "untested in-scope asset selected from the planner overview"
                    ),
                )
            )
            if len(proposals) >= self.max_intents:
                break
        return proposals
