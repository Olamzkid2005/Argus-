"""
Coverage-gap recon planner (A2).

``schedule_coverage_gaps`` writes approved-but-undiscovered targets and untested
asset classes onto the planner frontier as open todos. This module is the other
half of that loop: it claims the next gap through the dispatcher-owned
frontier/todo selection, derives recon targets from the gap, and dispatches the
existing recon task with the gap's todo id. When that recon pass finishes it
ingests its outcomes and calls :func:`complete_coverage_gap`, which closes the
todo, clears the frontier row and records coverage of the produced assets, so
recomputed coverage no longer reports the gap.

Dispatch goes through ``dispatch_task.dispatch_task`` (Celery ``send_task``).
The ``dispatch`` parameter exists because the recon run itself is outside this
process; production callers use the default.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from database.dispatcher_graph import DispatcherGraph
from database.graph_backend import create_dispatcher_graph
from orchestrator_pkg.planning.evidence_engine import EvidenceDrivenPlanningEngine
from orchestrator_pkg.planning.exploration_planner import ExplorationPlanner
from orchestrator_pkg.planning.llm_exploration_planner import (
    LLMExplorationPlanner,
    compare_proposals,
    llm_planner_shadow,
    resolve_exploration_planner,
    serialize_proposals,
)
from orchestrator_pkg.planning.planner_progress import uncovered_goals

# Worker processes and CI have the full task stack; the planner's selection,
# dispatch and completion helpers stay importable without it (e.g. a minimal
# Postgres-only test environment), so the Celery task is registered when the
# app is available.
try:
    from celery_app import app
except ImportError:  # pragma: no cover - exercised only without worker deps
    app = None

logger = logging.getLogger(__name__)

RECON_TASK_NAME = "tasks.recon.expand_recon"
_MAX_TARGETS = 25


class PlannerHardFloorError(RuntimeError):
    """A planning turn left an unmet goal with no open/running intent (A-07)."""


def _default_dispatch(task_name: str, args: list) -> dict:
    """Send recon work through the real Celery task dispatcher."""
    from dispatch_task import dispatch_task

    return dispatch_task(task_name, args)


def _scope_entry_target(entry_kind: str | None, entry_value: str | None) -> list[str]:
    """Turn an approved scope entry into a recon target."""
    value = (entry_value or "").strip()
    if not value:
        return []
    if entry_kind == "domain":
        if "://" in value:
            return [value]
        # A wildcard approval covers its apex for a first recon pass.
        host = value[2:] if value.startswith("*.") else value
        return [f"https://{host}"]
    # CIDR ranges are handed to recon unchanged; the tool/runner expands them.
    return [value]


def _class_targets(
    dispatcher: DispatcherGraph, engagement_id: str, asset_type: str
) -> list[str]:
    """Target the in-scope assets of an untested class that recon has not covered."""
    report = dispatcher.coverage_report(engagement_id)
    targets: list[str] = []
    for asset in report["assets"]:
        if asset["asset_type"] != asset_type or not asset["untested"]:
            continue
        value = asset.get("display_value") or asset["canonical_key"]
        if value and value not in targets:
            targets.append(value)
        if len(targets) >= _MAX_TARGETS:
            break
    return targets


def recon_targets_for_todo(
    dispatcher: DispatcherGraph, engagement_id: str, todo: dict
) -> list[str]:
    """Derive recon targets from a claimed coverage-gap todo."""
    payload = todo.get("payload") or {}
    gap_type = payload.get("gap_type")
    if gap_type == "approved_but_undiscovered":
        return _scope_entry_target(
            payload.get("entry_kind"), payload.get("entry_value")
        )
    if gap_type == "untested_asset_class":
        asset_type = payload.get("asset_type")
        if not asset_type:
            return []
        return _class_targets(dispatcher, engagement_id, asset_type)
    return []


def dispatch_next_coverage_gap(
    engagement_id: str,
    *,
    worker_id: str,
    dispatcher: DispatcherGraph | None = None,
    dispatch: Callable[[str, list], dict] | None = None,
    budget: dict | None = None,
    trace_id: str | None = None,
    lease_seconds: int = 300,
    gap_key: str | None = None,
) -> dict[str, Any]:
    """
    Claim one scheduled coverage gap and dispatch it as recon work.

    Returns ``{"status": "dispatched", ...}`` with the todo id, gap key, targets
    and dispatch result, ``{"status": "idle"}`` when the engagement has no
    claimable gap (including when the work belongs to another engagement), or
    ``{"status": "skipped"}`` when the gap no longer has targets.
    """
    if not engagement_id or not worker_id:
        return {"status": "error", "reason": "engagement_id and worker_id required"}

    dispatcher = dispatcher or create_dispatcher_graph()
    todo = dispatcher.claim_recon_todo(
        engagement_id,
        owner=worker_id,
        lease_seconds=lease_seconds,
        gap_key=gap_key,
    )
    if todo is None:
        return {"status": "idle", "engagement_id": engagement_id}

    payload = todo.get("payload") or {}
    targets = recon_targets_for_todo(dispatcher, engagement_id, todo)
    claim_token = todo.get("claim_token")
    if not targets:
        dispatcher.release_recon_todo(
            engagement_id,
            todo["id"],
            claim_token=claim_token,
            reason="no_recon_targets",
        )
        return {
            "status": "skipped",
            "reason": "no_recon_targets",
            "engagement_id": engagement_id,
            "todo_id": todo["id"],
            "gap_key": payload.get("coverage_gap_key"),
        }

    send = dispatch or _default_dispatch
    try:
        result = send(
            RECON_TASK_NAME,
            [
                engagement_id,
                targets,
                dict(budget or {}),
                trace_id,
                todo["id"],
                claim_token,
            ],
        )
    except Exception as exc:  # noqa: BLE001 - dispatch failure must release the claim
        logger.warning(
            "Dispatching coverage gap %s for engagement %s failed: %s",
            payload.get("coverage_gap_key"),
            engagement_id,
            exc,
        )
        dispatcher.release_recon_todo(
            engagement_id,
            todo["id"],
            claim_token=claim_token,
            reason=f"dispatch_failed: {exc}",
        )
        return {
            "status": "dispatch_failed",
            "engagement_id": engagement_id,
            "todo_id": todo["id"],
            "gap_key": payload.get("coverage_gap_key"),
            "error": str(exc),
        }

    logger.info(
        "Dispatched coverage gap %s for engagement %s as %s (todo=%s, targets=%s)",
        payload.get("coverage_gap_key"),
        engagement_id,
        RECON_TASK_NAME,
        todo["id"],
        targets,
    )
    return {
        "status": "dispatched",
        "engagement_id": engagement_id,
        "todo_id": todo["id"],
        "gap_key": payload.get("coverage_gap_key"),
        "gap_type": payload.get("gap_type"),
        "targets": targets,
        "claim_token": claim_token,
        "task_id": (result or {}).get("task_id"),
    }


def complete_coverage_gap(
    engagement_id: str,
    todo_id: str,
    *,
    claim_token: str | None = None,
    asset_ids: list[str] | None = None,
    dispatcher: DispatcherGraph | None = None,
) -> dict[str, Any]:
    """
    Close a dispatched coverage gap after its recon results were ingested.

    This is called by the recon task itself, so the completion always reuses the
    same dispatcher-owned path that claimed the todo, including its fencing token.
    """
    dispatcher = dispatcher or create_dispatcher_graph()
    return dispatcher.complete_recon_todo(
        engagement_id,
        todo_id,
        claim_token=claim_token,
        asset_ids=asset_ids,
    )


def protocol_owns_intent_creation() -> bool:
    """True when the fact-and-intent reason path owns intent creation.

    The graph planner and the control-plane reasoner must never both create
    intents: with ``ARGUS_FACT_INTENT_PROTOCOL=on`` the planner loop records
    its proposals but defers creation to the reason path, which validates
    through the reason contract and shares the cross-path duplicate key.
    """
    from orchestrator_pkg.planning.flags import flag_mode

    try:
        return flag_mode("fact_intent_protocol") == "on"
    except Exception:
        return False


def _has_scheduled_work(overview: dict[str, Any]) -> bool:
    """True when open intents, todos or committed plan items cover the frontier."""
    if overview.get("open_intents") or overview.get("open_todo_count"):
        return True
    inactive = {"done", "superseded", "cancelled", "retired"}
    for field_name in ("open_todos", "committed_plan_items"):
        entries = overview.get(field_name) or []
        if not isinstance(entries, (list, tuple)):
            continue
        for item in entries:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "open").strip().lower()
            if status not in inactive:
                return True
    return False


def _llm_planner_mode(planner_mode: str | None = None) -> str:
    """Resolve the evidence-driven planner mode (``off`` | ``shadow`` | ``on``)."""
    if planner_mode is not None:
        from orchestrator_pkg.planning.flags import parse_mode

        return parse_mode(planner_mode, name="ARGUS_LLM_GRAPH_PLANNER")
    from orchestrator_pkg.planning.flags import llm_graph_planner_mode

    return llm_graph_planner_mode()


def _norm_objective(value: Any) -> str:
    return " ".join(str(value or "").lower().split())[:300]


def _persist_local_investigation_reasoning(
    engagement_id: str,
    overview: dict[str, Any],
    proposals: list[Any],
    hypotheses: list[Any] | None = None,
    *,
    trigger: str = "outbox",
    planner_kind: str = "deterministic",
) -> dict[str, Any]:
    """Persist hypotheses, plan revision and decision for a local-mode turn (H1).

    Local runs do not have the PostgreSQL investigation store, so reasoning
    produced by the exploration planner was only present in the graph turn.
    This writes the same reasoning to the local investigation.db repository:
    observations revise hypotheses, proposals become a versioned plan, and the
    turn records its selection decision.
    """
    from database.connection import local_mode_active

    if not local_mode_active() or not engagement_id:
        return {}
    try:
        import hashlib
        import json

        from database.investigation_repository import InvestigationRepository
        from investigation_intelligence.contracts import ObjectiveContract
        from investigation_intelligence.offensive_hypotheses import (
            deterministic_hypotheses,
        )
        from investigation_intelligence.plan_service import InvestigationPlanService

        repo = InvestigationRepository()
        summary: dict[str, Any] = {
            "hypotheses_created": 0,
            "hypotheses_revised": 0,
            "plan_id": "",
            "decision_id": "",
        }

        observations = repo.list_observations(engagement_id, limit=1000)
        drafts = deterministic_hypotheses(observations, engagement_id)
        for draft in drafts:
            canonical_key = draft.canonical_key(engagement_id)
            existing = repo.find_hypothesis_by_canonical_key(
                engagement_id, canonical_key
            )
            source_ids = list(draft.source_observation_ids or ())
            evidence_refs = list(draft.supporting_evidence_refs or ())
            if existing is not None:
                if str(existing.get("status") or "") in {"REFUTED", "SUPERSEDED"}:
                    continue
                merged = dict(existing)
                merged_sources = list(
                    dict.fromkeys(
                        [*(existing.get("source_observation_ids") or ()), *source_ids]
                    )
                )
                merged_refs = list(
                    dict.fromkeys(
                        [
                            *(existing.get("supporting_evidence_refs") or ()),
                            *evidence_refs,
                        ]
                    )
                )
                changed = (
                    merged_sources != list(existing.get("source_observation_ids") or ())
                    or merged_refs
                    != list(existing.get("supporting_evidence_refs") or ())
                )
                confidence = max(
                    float(existing.get("confidence") or 0.0), float(draft.confidence)
                )
                if confidence != float(existing.get("confidence") or 0.0):
                    changed = True
                merged["source_observation_ids"] = merged_sources
                merged["supporting_evidence_refs"] = merged_refs
                merged["confidence"] = confidence
                # Observations revise the hypothesis lifecycle: enough supporting
                # evidence promotes a proposed hypothesis to supported.
                if confidence >= 0.7 and str(merged.get("status") or "").upper() in {
                    "PROPOSED",
                    "UNVERIFIED",
                }:
                    merged["status"] = "SUPPORTED"
                    changed = True
                if changed:
                    repo.save_hypothesis(engagement_id, merged)
                    summary["hypotheses_revised"] += 1
                continue
            hypothesis_id = "hyp-" + hashlib.sha256(
                canonical_key.encode("utf-8")
            ).hexdigest()[:20]
            repo.save_hypothesis(
                engagement_id,
                {
                    "hypothesis_id": hypothesis_id,
                    "statement": draft.statement,
                    "security_question": draft.security_question,
                    "suspected_behavior": draft.suspected_behavior,
                    "explanation": draft.explanation,
                    "target_entities": list(draft.target_entities),
                    "source_observation_ids": source_ids,
                    "supporting_evidence_refs": evidence_refs,
                    "supporting_criteria": list(draft.supporting_criteria),
                    "disconfirming_criteria": list(draft.disconfirming_criteria),
                    "uncertainty": draft.uncertainty,
                    "confidence": float(draft.confidence),
                    "status": "SUPPORTED" if draft.confidence >= 0.7 else "PROPOSED",
                    "canonical_key": canonical_key,
                    "created_by": draft.created_by,
                },
            )
            summary["hypotheses_created"] += 1

        # Persist a versioned plan revision for the objectives the planner
        # proposed this turn. Objectives already present are left untouched so
        # repeated turns do not duplicate work.
        existing_ids = {
            str(row.get("objective_id") or "")
            for row in repo.list_objectives(engagement_id)
            if row.get("objective_id")
        }
        latest = repo.latest_plan(engagement_id)
        contracts: list[ObjectiveContract] = []
        selected_objectives: list[str] = []
        candidates: list[dict[str, Any]] = []
        for proposal in proposals or []:
            if isinstance(proposal, dict):
                objective = str(proposal.get("objective") or "")
                target_ids = [str(item) for item in proposal.get("target_asset_ids") or ()]
                goal_id = str(proposal.get("goal_node_id") or "")
                priority_raw = proposal.get("priority", 0)
                rationale = str(proposal.get("rationale") or "")
            else:
                objective = str(getattr(proposal, "objective", "") or "")
                target_ids = [
                    str(item) for item in getattr(proposal, "target_asset_ids", ()) or ()
                ]
                goal_id = str(getattr(proposal, "goal_node_id", "") or "")
                priority_raw = getattr(proposal, "priority", 0)
                rationale = str(getattr(proposal, "rationale", "") or "")
            if not objective:
                continue
            candidates.append(
                {
                    "objective": objective,
                    "target_asset_ids": target_ids,
                    "goal_node_id": goal_id,
                    "rationale": rationale,
                }
            )
            digest = hashlib.sha256(
                json.dumps(
                    [engagement_id, objective], sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).hexdigest()[:20]
            objective_id = "obj:" + digest
            if objective_id in existing_ids:
                continue
            try:
                priority = float(priority_raw or 0)
            except (TypeError, ValueError):
                priority = 0.0
            if priority > 1.0:
                priority = priority / 100.0
            priority = max(0.0, min(1.0, priority))
            target_refs = target_ids or ([goal_id] if goal_id else [engagement_id])
            contracts.append(
                ObjectiveContract(
                    objective_id=objective_id,
                    engagement_id=engagement_id,
                    plan_id="",
                    title=objective[:200],
                    description=rationale or objective,
                    objective_type="coverage_satisfaction",
                    target_refs=tuple(target_refs),
                    priority=priority,
                    confidence=0.5,
                    status="PROPOSED",
                    evidence_requirements=(
                        {"evidence_type": "observation"},
                    ),
                    provenance={
                        "source": "exploration_planner",
                        "engagement_id": engagement_id,
                        "goal_node_id": goal_id,
                    },
                )
            )
            selected_objectives.append(objective_id)
        plan_id = str((latest or {}).get("plan_id") or "")
        if contracts:
            service = InvestigationPlanService(repo)
            committed = service.commit_plan(
                engagement_id,
                contracts,
                parent_plan_id=plan_id or None,
                trigger_event="exploration_planner_turn",
                reason=f"exploration planner ({trigger}, {planner_kind})",
                evidence_refs=[
                    str(item.get("evidence_ref") or "")
                    for item in observations
                    if item.get("evidence_ref")
                ][:50],
                emit_events=False,
            )
            plan_id = str(committed.get("plan_id") or plan_id)
        summary["plan_id"] = plan_id

        # Also keep LLM-proposed hypotheses (if any) in the local store.
        for item in hypotheses or []:
            if not isinstance(item, dict):
                continue
            statement = str(
                item.get("statement") or item.get("description") or ""
            ).strip()
            if not statement:
                continue
            hypothesis_id = str(
                item.get("hypothesis_id")
                or item.get("id")
                or ("hyp-" + hashlib.sha256(statement.encode("utf-8")).hexdigest()[:20])
            )
            if repo.get_hypothesis(engagement_id, hypothesis_id) is None:
                repo.save_hypothesis(
                    engagement_id,
                    {
                        **item,
                        "hypothesis_id": hypothesis_id,
                        "statement": statement,
                        "created_by": str(item.get("created_by") or "exploration_planner"),
                    },
                )
                summary["hypotheses_created"] += 1

        decision = repo.record_decision(
            engagement_id,
            {
                "trigger_event": f"exploration_planner_turn:{trigger}",
                "plan_id": plan_id,
                "candidates": candidates,
                "selected": {
                    "planner_kind": planner_kind,
                    "plan_id": plan_id,
                    "objectives": selected_objectives,
                    "proposals": len(candidates),
                },
                "rejected": [],
                "priority_calculation": {
                    "untested_assets": len(overview.get("untested_assets") or []),
                    "open_intents": len(overview.get("open_intents") or []),
                },
                "evidence_refs": [
                    str(item.get("id") or "")
                    for item in overview.get("untested_assets") or []
                    if item.get("id")
                ][:50],
                "policy_decisions": [
                    {
                        "gate": "planning",
                        "allowed": True,
                        "note": "reasoning recorded only; execution requires policy and scope gates",
                    }
                ],
            },
        )
        summary["decision_id"] = str(decision.get("decision_id") or "")
        return summary
    except Exception as exc:  # noqa: BLE001 - planning must survive, but log loudly
        logger.warning(
            "Local investigation reasoning persistence failed for engagement %s: %s",
            engagement_id,
            exc,
            exc_info=True,
        )
        return {"error": str(exc)}


def _shadow_comparison(
    deterministic: list[Any], outcome: Any
) -> dict[str, Any]:
    """Compute deterministic-vs-LLM comparison metrics for a shadow turn."""
    det_norms = {_norm_objective(p.objective) for p in deterministic}
    llm_proposals = list(getattr(outcome, "proposals", []) or [])
    llm_norms = {_norm_objective(p.objective) for p in llm_proposals}
    overlap = len(det_norms & llm_norms)
    duplicate_rate = (overlap / len(llm_norms)) if llm_norms else 0.0
    novel = sorted(llm_norms - det_norms)
    return {
        "duplicate_rate": duplicate_rate,
        "novel_directions": novel,
        "deterministic_objectives": sorted(det_norms),
        "llm_objectives": sorted(llm_norms),
    }


def planner_status(
    engagement_id: str,
    *,
    dispatcher: DispatcherGraph | None = None,
) -> dict[str, Any]:
    """Report the ACTUAL planner state for an engagement (not just the flag)."""
    from orchestrator_pkg.planning.flags import llm_graph_planner_mode

    dispatcher = dispatcher or create_dispatcher_graph()
    mode = llm_graph_planner_mode()
    turns = dispatcher.find_planner_turns(engagement_id, limit=1)
    latest = turns[0] if turns else None
    state = "idle"
    if mode == "off":
        state = "planner_disabled"
    elif mode == "shadow":
        state = "planner_shadow"
    elif latest is None:
        state = "idle"
    elif latest.get("status") == "failed":
        state = "planning_turn_failed"
    elif latest.get("planner_kind") == "deferred":
        state = "deferred_to_reason"
    elif latest.get("planner_kind") == "llm":
        state = "llm_planner_active"
    elif latest.get("planner_kind") == "fallback":
        failure = str(latest.get("failure_class") or "")
        if failure == "provider_unavailable":
            state = "llm_planner_unavailable"
        elif failure in ("invalid_proposal", "fabricated_reference"):
            state = "proposal_rejected"
        else:
            state = "deterministic_fallback_active"
    elif latest.get("planner_kind") == "deterministic":
        state = "deterministic"
    return {
        "engagement_id": engagement_id,
        "mode": mode,
        "state": state,
        "latest_turn": latest,
        "provider": (latest or {}).get("model_provider"),
        "model": (latest or {}).get("model_name"),
        "fallback_reason": (latest or {}).get("fallback_reason"),
        "failure_class": (latest or {}).get("failure_class"),
    }



def _run_exploration_planner_turn(
    engagement_id: str,
    *,
    dispatcher: DispatcherGraph,
    planner: Any | None,
    trigger: str,
    consume_events: bool,
    shadow: bool,
    defer_intent_creation: bool,
) -> dict[str, Any]:
    """Legacy ARGUS_LLM_PLANNER exploration-planner turn path."""
    explicit_planner = planner is not None
    if planner is None:
        planner = resolve_exploration_planner()
    planner_mode = "deterministic"
    if isinstance(planner, LLMExplorationPlanner):
        planner_mode = "llm_shadow" if llm_planner_shadow() else "llm"
        if not explicit_planner and llm_planner_shadow():
            shadow = True
    turn = dispatcher.begin_planner_turn(engagement_id, trigger=trigger)
    try:
        consumed = (
            dispatcher.consume_planner_events(engagement_id, turn["id"])
            if consume_events
            else []
        )
        if consume_events and not consumed:
            skipped = dispatcher.complete_planner_turn(
                turn["id"],
                events_consumed=0,
                proposals_received=0,
                intents_created=0,
                duplicates_suppressed=0,
            )
            return {
                "turn": skipped,
                "events_consumed": 0,
                "event_ids": [],
                "created": [],
                "suppressed": [],
                "shadow": shadow,
                "skipped": True,
                "reason": "no_events",
                "planner_mode": planner_mode,
            }

        overview = dispatcher.planner_overview(engagement_id)
        proposals = planner.plan(overview)
        local_reasoning = _persist_local_investigation_reasoning(
            engagement_id,
            overview,
            proposals,
            [],
            trigger=trigger,
            planner_kind=planner_mode,
        )
        deterministic_proposals: list = []
        shadow_comparison: dict[str, Any] | None = None
        retained_proposals: dict[str, Any] | None = None
        if planner_mode == "llm_shadow":
            deterministic_proposals = ExplorationPlanner().plan(overview)
            meta = dict(getattr(planner, "last_meta", {}) or {})
            shadow_comparison = compare_proposals(
                deterministic_proposals,
                proposals,
                overview=overview,
                meta=meta,
            )
            retained_proposals = {
                "llm": serialize_proposals(proposals),
                "deterministic": serialize_proposals(deterministic_proposals),
            }
        if shadow or defer_intent_creation:
            validated = [proposal.validated() for proposal in proposals]
            applied = {
                "created": [],
                "suppressed": [],
                "proposals_received": len(validated),
                "deferred_to_reason": bool(defer_intent_creation and not shadow),
            }
        else:
            applied = dispatcher.apply_intent_proposals(engagement_id, proposals)

        after = dispatcher.planner_overview(engagement_id)
        unmet_goals = [
            goal
            for goal in after["goals"]
            if goal.get("state") != "concluded"
            and not goal.get("operational_complete")
        ]
        if (
            not shadow
            and not defer_intent_creation
            and unmet_goals
            and not _has_scheduled_work(after)
        ):
            raise PlannerHardFloorError(
                "planner turn left unmet goal(s) "
                f"{sorted(str(goal['id']) for goal in unmet_goals)} with no open or "
                "running intent and no scheduled todo; the planner must propose "
                "applicable work or fail"
            )

        turn_extra: dict[str, Any] = {}
        if planner_mode != "deterministic":
            turn_extra["planner_mode"] = planner_mode
        if retained_proposals is not None:
            turn_extra["proposals"] = retained_proposals
        if shadow_comparison is not None:
            turn_extra["shadow_comparison"] = shadow_comparison
        completed = dispatcher.complete_planner_turn(
            turn["id"],
            events_consumed=len(consumed),
            proposals_received=applied["proposals_received"],
            intents_created=len(applied["created"]),
            duplicates_suppressed=len(applied["suppressed"]),
            **turn_extra,
        )
    except Exception as exc:
        dispatcher.fail_planner_turn(turn["id"], str(exc))
        raise

    result: dict[str, Any] = {
        "turn": completed,
        "events_consumed": len(consumed),
        "event_ids": [str(event["id"]) for event in consumed],
        "created": applied["created"],
        "suppressed": applied["suppressed"],
        "shadow": shadow,
        "skipped": False,
        "deferred_to_reason": bool(applied.get("deferred_to_reason", False)),
        "planner_mode": planner_mode,
    }
    if local_reasoning:
        result["local_reasoning"] = local_reasoning
    if shadow_comparison is not None:
        result["shadow_comparison"] = shadow_comparison
        if retained_proposals is not None:
            result["llm_proposals"] = retained_proposals["llm"]
            result["deterministic_proposals"] = retained_proposals[
                "deterministic"
            ]
    return result


def run_planner_turn(
    engagement_id: str,
    *,
    dispatcher: DispatcherGraph | None = None,
    planner: ExplorationPlanner | None = None,
    planning_engine: Any | None = None,
    trigger: str = "outbox",
    consume_events: bool = True,
    shadow: bool = False,
    defer_intent_creation: bool | None = None,
    planner_mode: str | None = None,
) -> dict[str, Any]:
    """
    Run one persisted planning turn.

    The turn consumes the engagement's current outbox burst as one batch, asks
    the evidence-driven planner (or a caller-supplied planner) for typed intent
    proposals, validates/persists them through the dispatcher, enforces the hard
    floor and records the turn's counts and planner telemetry. Any failure marks
    the turn failed before re-raising, so a bad turn is visible rather than a
    silent no-op.
    """
    dispatcher = dispatcher or create_dispatcher_graph()
    if defer_intent_creation is None:
        defer_intent_creation = protocol_owns_intent_creation()
    from orchestrator_pkg.planning.flags import llm_planner_mode as _expl_mode

    if planner is not None or _expl_mode() != "off":
        return _run_exploration_planner_turn(
            engagement_id,
            dispatcher=dispatcher,
            planner=planner,
            trigger=trigger,
            consume_events=consume_events,
            shadow=shadow,
            defer_intent_creation=defer_intent_creation,
        )

    resolved_mode = (
        _llm_planner_mode(planner_mode)
        if planner is None
        else "off"
    )
    turn = dispatcher.begin_planner_turn(
        engagement_id, trigger=trigger, planner_mode=resolved_mode
    )
    try:
        consumed = (
            dispatcher.consume_planner_events(engagement_id, turn["id"])
            if consume_events
            else []
        )
        if consume_events and not consumed:
            # Another drain won the race for this engagement's burst. Finish the
            # turn without planning, so a concurrent double drain neither
            # double-applies the wake nor plans against unchanged state.
            skipped = dispatcher.complete_planner_turn(
                turn["id"],
                events_consumed=0,
                proposals_received=0,
                intents_created=0,
                duplicates_suppressed=0,
                planner_kind="skipped",
                decision_summary={"reason": "no_events"},
            )
            return {
                "turn": skipped,
                "events_consumed": 0,
                "event_ids": [],
                "created": [],
                "suppressed": [],
                "shadow": shadow,
                "skipped": True,
                "reason": "no_events",
                "planner_mode": resolved_mode,
                "planner_kind": "skipped",
            }

        overview = dispatcher.planner_overview(engagement_id)
        unmet_goals = [
            goal
            for goal in overview.get("goals", [])
            if goal.get("state") != "concluded"
            and not goal.get("operational_complete")
        ]
        uncovered = uncovered_goals(overview)

        planner_kind = "deterministic"
        provider = None
        model = None
        fallback_reason = None
        failure_class = None
        latency_ms = None
        input_tokens = None
        output_tokens = None
        cost_usd = None
        decision_summary: dict[str, Any] = {}
        hypotheses: list[dict[str, Any]] = []
        outcome = None
        deterministic_proposals: list[Any] | None = None

        if defer_intent_creation and planner is None:
            # The fact-and-intent reason path is the authoritative intent
            # creator and invokes the shared evidence engine itself. Skipping
            # inference here prevents two model calls (and two decisions) for
            # the same engagement state.
            proposals = []
            planner_kind = "deferred"
            decision_summary = {"deferred_to_reason": True}
        elif planner is not None:
            proposals = planner.plan(overview)
            planner_kind = "deterministic"
        elif resolved_mode == "off":
            proposals = ExplorationPlanner().plan(overview)
            planner_kind = "deterministic"
        elif resolved_mode == "shadow":
            deterministic_proposals = ExplorationPlanner().plan(overview)
            engine = planning_engine or EvidenceDrivenPlanningEngine()
            outcome = engine.plan(overview)
            proposals = deterministic_proposals
            planner_kind = "shadow"
            provider = getattr(outcome, "provider", None)
            model = getattr(outcome, "model", None)
            latency_ms = getattr(outcome, "latency_ms", None)
            input_tokens = getattr(outcome, "input_tokens", None)
            output_tokens = getattr(outcome, "output_tokens", None)
            cost_usd = getattr(outcome, "cost_usd", None)
            failure_class = getattr(outcome, "failure_class", None)
            fallback_reason = getattr(outcome, "failure_reason", None)
            if not shadow:
                comparison = _shadow_comparison(
                    deterministic_proposals, outcome
                )
                dispatcher.record_shadow_record(
                    engagement_id,
                    planner_turn_id=turn["id"],
                    snapshot_digest=getattr(outcome, "snapshot_digest", "") or "",
                    deterministic_proposals=[
                        p.to_payload() for p in deterministic_proposals
                    ],
                    llm_proposals=[
                        p.to_payload()
                        for p in getattr(outcome, "proposals", []) or []
                    ],
                    model_provider=provider,
                    model_name=model,
                    validation_results={
                        "status": getattr(outcome, "status", "failed"),
                        "failure_class": failure_class,
                        "failure_reason": fallback_reason,
                        "duplicates_suppressed": getattr(
                            outcome, "duplicates_suppressed", 0
                        ),
                        "comparison": comparison,
                    },
                    evidence_references=getattr(
                        outcome, "evidence_references", []
                    ),
                    duplicate_rate=comparison["duplicate_rate"],
                    novel_directions=comparison["novel_directions"],
                    latency_ms=latency_ms,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost_usd=cost_usd,
                )
        else:
            engine = planning_engine or EvidenceDrivenPlanningEngine()
            outcome = engine.plan(overview)
            provider = getattr(outcome, "provider", None)
            model = getattr(outcome, "model", None)
            latency_ms = getattr(outcome, "latency_ms", None)
            input_tokens = getattr(outcome, "input_tokens", None)
            output_tokens = getattr(outcome, "output_tokens", None)
            cost_usd = getattr(outcome, "cost_usd", None)
            decision_summary = dict(getattr(outcome, "decision", {}) or {})
            if outcome.ok and (outcome.proposals or not unmet_goals or not uncovered):
                proposals = outcome.proposals
                hypotheses = outcome.hypotheses
                planner_kind = "llm"
            else:
                if outcome.ok:
                    # The model returned no work while unmet goals need work and
                    # nothing is scheduled: that is not a justified empty turn.
                    failure_class = "empty_model_decision"
                    fallback_reason = (
                        outcome.no_new_work_rationale
                        or "model returned no proposals while work is required"
                    )
                else:
                    failure_class = outcome.failure_class or "planner_error"
                    fallback_reason = outcome.failure_reason or "model planner failed"
                logger.warning(
                    "Evidence-driven planner fell back to deterministic planner "
                    "for engagement %s: class=%s reason=%s",
                    engagement_id,
                    failure_class,
                    fallback_reason,
                )
                proposals = ExplorationPlanner().plan(overview)
                planner_kind = "fallback"
                hypotheses = []

        # When exactly one goal is outstanding, attribute proposals that omit a
        # goal link to that goal so goal-specific progress accounting sees the
        # work the planner just scheduled. With several goals, attribution is
        # never guessed.
        if proposals and len(unmet_goals) == 1:
            sole_goal_id = str(unmet_goals[0]["id"])
            proposals = [
                proposal
                if getattr(proposal, "goal_node_id", None)
                else replace(proposal, goal_node_id=sole_goal_id)
                for proposal in proposals
            ]

        local_reasoning = _persist_local_investigation_reasoning(
            engagement_id,
            overview,
            proposals,
            hypotheses,
            trigger=trigger,
            planner_kind=planner_kind,
        )

        # Apply hypothesis creations/reassessments before intents (the reason
        # path owns both when intent creation is deferred).
        if hypotheses and not shadow and not defer_intent_creation:
            dispatcher.apply_hypothesis_proposals(engagement_id, hypotheses)

        if shadow or defer_intent_creation:
            # Shadow mode records what would have been proposed without creating
            # intents, dispatching work or tripping the live hard floor. The
            # same applies when creation is deferred to the reason path: the
            # proposals are recorded and validated, but only the reason path
            # may persist intents, so both flags on cannot double-dispatch.
            validated = [proposal.validated() for proposal in proposals]
            applied = {
                "created": [],
                "suppressed": [],
                "proposals_received": len(validated),
                "deferred_to_reason": bool(defer_intent_creation and not shadow),
            }
        else:
            applied = dispatcher.apply_intent_proposals(engagement_id, proposals)

        after = dispatcher.planner_overview(engagement_id)
        # D5: a goal whose operational work is complete is not a planning
        # failure, even though only verifier proof may mark it concluded.
        uncovered_after = uncovered_goals(after)
        if (
            not shadow
            and not defer_intent_creation
            and uncovered_after
        ):
            raise PlannerHardFloorError(
                "planner turn left unmet goal(s) "
                f"{sorted(str(goal['id']) for goal in uncovered_after)} with no "
                "relevant open/running intent and no relevant scheduled work; "
                "the planner must propose applicable work or fail"
            )

        completed = dispatcher.complete_planner_turn(
            turn["id"],
            events_consumed=len(consumed),
            proposals_received=applied["proposals_received"],
            intents_created=len(applied["created"]),
            duplicates_suppressed=len(applied["suppressed"]),
            planner_kind=planner_kind,
            model_provider=provider,
            model_name=model,
            fallback_reason=fallback_reason,
            failure_class=failure_class,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            decision_summary=decision_summary,
        )
    except Exception as exc:
        dispatcher.fail_planner_turn(turn["id"], str(exc))
        raise

    logger.info(
        "planner_turn engagement=%s kind=%s mode=%s provider=%s model=%s "
        "proposals=%d created=%d suppressed=%d fallback=%s",
        engagement_id,
        planner_kind,
        resolved_mode,
        provider,
        model,
        applied["proposals_received"],
        len(applied["created"]),
        len(applied["suppressed"]),
        fallback_reason,
    )
    return {
        "turn": completed,
        "events_consumed": len(consumed),
        "event_ids": [str(event["id"]) for event in consumed],
        "created": applied["created"],
        "suppressed": applied["suppressed"],
        "shadow": shadow,
        "skipped": False,
        "deferred_to_reason": bool(applied.get("deferred_to_reason", False)),
        "planner_mode": resolved_mode,
        "planner_kind": planner_kind,
        "provider": provider,
        "model": model,
        "fallback_reason": fallback_reason,
        "failure_class": failure_class,
        "latency_ms": latency_ms,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        **({"local_reasoning": local_reasoning} if local_reasoning else {}),
    }


def run_planner_loop(
    engagement_id: str,
    *,
    max_turns: int = 10,
    dispatcher: DispatcherGraph | None = None,
    planner: ExplorationPlanner | None = None,
    planning_engine: Any | None = None,
    shadow: bool = False,
    planner_mode: str | None = None,
) -> dict[str, Any]:
    """
    Consume queued outbox work in bounded, debounced planning turns.

    All events queued for the engagement at the start of a turn are coalesced into
    that one turn (the debounce is the batch boundary). The loop stops when no
    queued events remain or ``max_turns`` is reached, so a planner that keeps
    producing graph changes cannot spin forever; leftover rows stay queued for the
    next loop pass instead of being stranded.
    """
    if max_turns < 1:
        raise ValueError("max_turns must be at least 1")
    dispatcher = dispatcher or create_dispatcher_graph()

    turns = 0
    events_consumed = 0
    while turns < max_turns:
        if dispatcher.count_queued_outbox(engagement_id) == 0:
            return {
                "engagement_id": engagement_id,
                "turns": turns,
                "events_consumed": events_consumed,
                "stopped_reason": "idle",
            }
        result = run_planner_turn(
            engagement_id,
            dispatcher=dispatcher,
            planner=planner,
            planning_engine=planning_engine,
            shadow=shadow,
            planner_mode=planner_mode,
        )
        if result["skipped"]:
            # Lost the race for the burst; the winning drain owns this wake.
            return {
                "engagement_id": engagement_id,
                "turns": turns,
                "events_consumed": events_consumed,
                "stopped_reason": "contended",
            }
        turns += 1
        events_consumed += result["events_consumed"]

    return {
        "engagement_id": engagement_id,
        "turns": turns,
        "events_consumed": events_consumed,
        "stopped_reason": "max_turns",
    }


def _dispatch_coverage_gap(
    self,
    engagement_id: str,
    budget: dict | None = None,
    trace_id: str | None = None,
    worker_id: str | None = None,
):
    """Dispatch one scheduled coverage gap as recon work."""
    request_id = getattr(getattr(self, "request", None), "id", None)
    resolved_worker = worker_id or f"planner-{request_id or 'local'}"
    return dispatch_next_coverage_gap(
        engagement_id,
        worker_id=resolved_worker,
        budget=budget,
        trace_id=trace_id,
    )


dispatch_coverage_gap = (
    app.task(bind=True, name="tasks.graph.dispatch_coverage_gap")(
        _dispatch_coverage_gap
    )
    if app is not None
    else _dispatch_coverage_gap
)


def drain_planner_outbox(
    *,
    dispatcher: DispatcherGraph | None = None,
    planner: ExplorationPlanner | None = None,
    planning_engine: Any | None = None,
    max_engagement_turns: int = 10,
    mode: str | None = None,
) -> dict[str, Any]:
    """
    Consume every engagement's queued outbox work in bounded planning turns.

    This is the production entry point the Celery beat task calls. It is the
    floor that guarantees committed graph changes are never stranded: even if an
    immediate wake dispatch is missed, the next drain consumes the queue.

    ``mode`` follows the V2 flags: ``off`` is the rollback switch and does
    nothing, ``shadow`` records turns and proposals but creates no intents and
    dispatches no work, and ``on`` runs the live loop.
    """
    from orchestrator_pkg.planning.flags import (
        effective_mode,
        graph_exploration_mode,
        orchestration_mode,
        parse_mode,
    )

    resolved = parse_mode(mode, name="mode") if mode is not None else effective_mode()
    if resolved == "off":
        # A silent no-op here is indistinguishable from a broken queue. Say why
        # the loop is idle and how to turn it on, once per drain.
        logger.warning(
            "Planner loop is disabled (ARGUS_ORCHESTRATION_V2=%r, "
            "ARGUS_GRAPH_EXPLORATION=%r): queued graph work will not be drained. "
            "Set ARGUS_ORCHESTRATION_V2=on (and ARGUS_GRAPH_EXPLORATION=on) to "
            "run the loop, or shadow to record turns without dispatching.",
            orchestration_mode(),
            graph_exploration_mode(),
        )
        return {
            "mode": resolved,
            "engagements": 0,
            "turns": 0,
            "results": [],
            "skipped": True,
        }

    dispatcher = dispatcher or create_dispatcher_graph()

    results: list[dict[str, Any]] = []
    total_turns = 0
    for engagement_id in dispatcher.find_engagements_with_queued_outbox():
        try:
            loop = run_planner_loop(
                engagement_id,
                max_turns=max_engagement_turns,
                dispatcher=dispatcher,
                planner=planner,
                planning_engine=planning_engine,
                shadow=resolved == "shadow",
            )
        except PlannerHardFloorError as exc:
            logger.error(
                "Planner hard floor for engagement %s: %s", engagement_id, exc
            )
            results.append({"engagement_id": engagement_id, "error": str(exc)})
            continue
        total_turns += loop["turns"]
        results.append(
            {
                "engagement_id": engagement_id,
                "turns": loop["turns"],
                "events_consumed": loop["events_consumed"],
                "stopped_reason": loop["stopped_reason"],
            }
        )

    return {
        "mode": resolved,
        "engagements": len(results),
        "turns": total_turns,
        "results": results,
        "skipped": False,
    }


def _run_planner_loop_task(self, engagement_id: str, max_turns: int = 10):
    """Celery entry point: drain one engagement's queued outbox burst."""
    return run_planner_loop(engagement_id, max_turns=max_turns)


def _drain_planner_outbox_task(self, max_turns: int = 10):
    """Celery beat entry point: drain every engagement with queued wakes."""
    return drain_planner_outbox(max_engagement_turns=max_turns)


run_planner_loop_task = (
    app.task(
        bind=True,
        name="tasks.graph_planner.run_planner_loop",
        soft_time_limit=240,
        time_limit=300,
    )(_run_planner_loop_task)
    if app is not None
    else _run_planner_loop_task
)

drain_planner_outbox_task = (
    app.task(
        bind=True,
        name="tasks.graph_planner.drain_planner_outbox",
        soft_time_limit=240,
        time_limit=300,
    )(_drain_planner_outbox_task)
    if app is not None
    else _drain_planner_outbox_task
)
