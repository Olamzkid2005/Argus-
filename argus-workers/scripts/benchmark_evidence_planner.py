"""Frozen-snapshot benchmark: deterministic vs evidence-driven planner.

This benchmark runs both planners against identical frozen engagement snapshots.
The LLM decision is supplied by a scripted provider fixture so the benchmark is
reproducible in CI without a live model; the full model invocation path is
covered by the provider-boundary integration tests.

Run: python scripts/benchmark_evidence_planner.py [--output path.json]
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from llm_client import LLMResponse  # noqa: E402
from orchestrator_pkg.planning.evidence_engine import (  # noqa: E402
    EvidenceDrivenPlanningEngine,
)
from orchestrator_pkg.planning.exploration_planner import (  # noqa: E402
    ExplorationPlanner,
)

NS = uuid.UUID("11111111-2222-3333-4444-555555555555")


def _id(name: str) -> str:
    return str(uuid.uuid5(NS, name))


class ScriptedProvider:
    """Provider-boundary scripted model for a frozen snapshot."""

    provider = "benchmark-scripted"
    model = "scripted-oracle"

    def __init__(self, reply: dict[str, Any]) -> None:
        self.reply = reply
        self.calls = 0

    def is_available(self) -> bool:
        return True

    def chat_sync(self, messages, **kwargs):
        self.calls += 1
        return LLMResponse(
            text=json.dumps(self.reply),
            input_tokens=180,
            output_tokens=120,
            cost_usd=0.0004,
        )


def _goal(eng: str, *, state: str = "open", operational_complete: bool = False):
    payload = {"objective": "establish authorization boundary behaviour"}
    if operational_complete:
        payload["operational_complete"] = True
    return {
        "id": _id(f"{eng}:goal"),
        "kind": "goal",
        "state": state,
        "payload": payload,
        "operational_complete": operational_complete,
    }


def _asset(eng: str, name: str, asset_type: str = "subdomain", covered=False):
    return {
        "id": _id(f"{eng}:asset:{name}"),
        "canonical_key": f"{name}.example.com",
        "asset_type": asset_type,
        "display_value": f"{name}.example.com",
        "parent_asset_id": None,
        "covered": covered,
    }


def _fact(eng: str, key: str, summary: str):
    return {
        "id": _id(f"{eng}:fact:{key}"),
        "kind": "fact",
        "state": "open",
        "payload": {"summary": summary},
        "origin": "worker",
    }


def _intent(eng: str, key: str, objective: str, state: str = "open", **payload):
    return {
        "id": _id(f"{eng}:intent:{key}"),
        "kind": "intent",
        "state": state,
        "priority": 70,
        "payload": {"objective": objective, **payload},
    }


def _base_overview(eng: str, assets, facts=(), findings=(), hypotheses=(),
                   open_intents=(), history=(), todos=(), goals=(),
                   open_todo_count=None):
    return {
        "engagement_id": eng,
        "goals": goals or [_goal(eng)],
        "assets": list(assets),
        "untested_assets": [a for a in assets if not a.get("covered")],
        "facts": list(facts),
        "findings": list(findings),
        "hypotheses": list(hypotheses),
        "open_intents": list(open_intents),
        "investigation_history": list(history),
        "observations": [],
        "worker_debriefs": [],
        "lineage": [],
        "open_todos": list(todos),
        "committed_plan_items": [],
        "open_todo_count": open_todo_count if open_todo_count is not None else len(todos),
        "open_gap_keys": [],
        "engagement_id": eng,
    }


def frozen_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    # 1. Only untested assets exist.
    eng = _id("case:only_untested")
    asset = _asset("case:only_untested", "only")
    goal = _goal("case:only_untested")
    cases.append(
        {
            "name": "only_untested_assets",
            "overview": _base_overview("case:only_untested", [asset], goals=[goal]),
            "llm_decision": {
                "proposals": [
                    {
                        "objective": "Map the only untested web entry point and its reachable surface",
                        "target_asset_ids": [asset["id"]],
                        "goal_node_id": goal["id"],
                        "priority": 55,
                        "from_fact_ids": [],
                        "expected_yield": "establish the reachable surface of the untested entry point",
                        "rationale": "no evidence exists for the single untested target",
                    }
                ]
            },
        }
    )

    # 2. Several facts describe related behavior.
    eng = _id("case:related_facts")
    assets = [
        _asset("case:related_facts", "auth"),
        _asset("case:related_facts", "tenant"),
    ]
    fa = _fact(eng, "a", "authentication endpoint discovered")
    fb = _fact(eng, "b", "tenant-specific API endpoint discovered")
    fc = _fact(eng, "c", "session-related behavior observed")
    goal = _goal("case:related_facts")
    cases.append(
        {
            "name": "related_facts_correlation",
            "overview": _base_overview(
                "case:related_facts", assets, [fa, fb, fc], goals=[goal]
            ),
            "llm_decision": {
                "proposals": [
                    {
                        "objective": "Investigate whether session authorization is consistently enforced across the identified tenant-specific API boundary",
                        "target_asset_ids": [assets[1]["id"]],
                        "from_fact_ids": [fa["id"], fb["id"], fc["id"]],
                        "goal_node_id": goal["id"],
                        "priority": 85,
                        "expected_yield": "establish the actual authorization behavior across the tenant boundary",
                        "rationale": "three related observations identify a relationship that has not been independently investigated",
                    }
                ]
            },
        }
    )

    # 3. A promising investigation has already started.
    eng = _id("case:started")
    assets = [_asset("case:started", "api")]
    f1 = _fact(eng, "f1", "api endpoint discovered")
    running = _intent(eng, "run", "Investigate API authorization boundary", state="running")
    goal = _goal("case:started")
    cases.append(
        {
            "name": "promising_investigation_started",
            "overview": _base_overview(
                "case:started", assets, [f1], open_intents=[running], goals=[goal]
            ),
            "llm_decision": {
                "proposals": [],
                "no_new_work": True,
                "no_new_work_rationale": "the promising direction is already running",
            },
        }
    )

    # 4. An investigation has been exhausted.
    eng = _id("case:exhausted")
    assets = [_asset("case:exhausted", "api")]
    f1 = _fact(eng, "f1", "api endpoint discovered")
    concluded = _intent(
        eng, "done", "Enumerate API endpoints", state="concluded"
    )
    goal = _goal("case:exhausted")
    cases.append(
        {
            "name": "investigation_exhausted",
            "overview": _base_overview(
                "case:exhausted",
                assets,
                [f1],
                history=[concluded],
                goals=[goal],
                todos=[{"id": _id("case:exhausted:todo"), "status": "open", "payload": {"objective": "scheduled coverage"}}],
            ),
            "llm_decision": {
                "proposals": [],
                "no_new_work": True,
                "no_new_work_rationale": "the direction is exhausted and remaining work is scheduled",
            },
        }
    )

    # 5. An investigation timed out / failed.
    eng = _id("case:timedout")
    assets = [_asset("case:timedout", "api")]
    f1 = _fact(eng, "f1", "api endpoint discovered")
    failed = _intent(
        eng, "failed", "Verify session rotation", state="failed"
    )
    goal = _goal("case:timedout")
    cases.append(
        {
            "name": "investigation_timed_out",
            "overview": _base_overview(
                "case:timedout", assets, [f1], history=[failed], goals=[goal]
            ),
            "llm_decision": {
                "proposals": [
                    {
                        "objective": "Retry the session rotation check with a bounded alternative technique",
                        "target_asset_ids": [assets[0]["id"]],
                        "from_fact_ids": [f1["id"]],
                        "goal_node_id": goal["id"],
                        "priority": 70,
                        "expected_yield": "establish session rotation behaviour that the failed attempt did not cover",
                        "rationale": "the previous investigation failed without producing evidence",
                    }
                ]
            },
        }
    )

    # 6. A weak negative observation.
    eng = _id("case:weakneg")
    assets = [_asset("case:weakneg", "api")]
    neg = _fact(eng, "neg", "negative: authorization appeared enforced")
    goal = _goal("case:weakneg")
    cases.append(
        {
            "name": "weak_negative_observation",
            "overview": _base_overview("case:weakneg", assets, [neg], goals=[goal]),
            "llm_decision": {
                "proposals": [
                    {
                        "objective": "Verify the suspected authorization enforcement with a targeted differential check",
                        "target_asset_ids": [assets[0]["id"]],
                        "from_fact_ids": [neg["id"]],
                        "goal_node_id": goal["id"],
                        "priority": 65,
                        "expected_yield": "establish whether the enforcement observation is strong or an artifact",
                        "rationale": "the negative observation is weak and needs independent verification",
                    }
                ]
            },
        }
    )

    # 7. Several independent investigation directions exist.
    eng = _id("case:multi")
    assets = [
        _asset("case:multi", "auth"),
        _asset("case:multi", "files"),
    ]
    f1 = _fact(eng, "f1", "authentication endpoint discovered")
    f2 = _fact(eng, "f2", "file upload endpoint discovered")
    goal = _goal("case:multi")
    cases.append(
        {
            "name": "multiple_independent_directions",
            "overview": _base_overview("case:multi", assets, [f1, f2], goals=[goal]),
            "llm_decision": {
                "proposals": [
                    {
                        "objective": "Investigate authentication bypass on the login flow",
                        "target_asset_ids": [assets[0]["id"]],
                        "from_fact_ids": [f1["id"]],
                        "goal_node_id": goal["id"],
                        "priority": 80,
                        "expected_yield": "establish authentication enforcement",
                        "rationale": "independent authentication direction",
                    },
                    {
                        "objective": "Investigate file upload handling for unsafe processing",
                        "target_asset_ids": [assets[1]["id"]],
                        "from_fact_ids": [f2["id"]],
                        "goal_node_id": goal["id"],
                        "priority": 60,
                        "expected_yield": "establish upload handling safety",
                        "rationale": "independent upload direction",
                    },
                ]
            },
        }
    )

    # 8. Unmet goal with scheduled prerequisites.
    eng = _id("case:prereq")
    assets = [_asset("case:prereq", "api")]
    goal = _goal("case:prereq")
    todo = {
        "id": _id("case:prereq:todo"),
        "status": "open",
        "objective": "prerequisite coverage work",
        "payload": {"coverage_gap_key": "untested_asset_class:subdomain"},
    }
    cases.append(
        {
            "name": "unmet_goal_with_scheduled_prerequisites",
            "overview": _base_overview(
                "case:prereq", assets, goals=[goal], todos=[todo]
            ),
            "llm_decision": {
                "proposals": [],
                "no_new_work": True,
                "no_new_work_rationale": "prerequisite work is already scheduled",
            },
        }
    )

    # 9. No useful new investigation remains.
    eng = _id("case:none")
    assets = [_asset("case:none", "api", covered=True)]
    goal = _goal("case:none", operational_complete=True)
    cases.append(
        {
            "name": "no_useful_new_investigation",
            "overview": _base_overview("case:none", assets, goals=[goal]),
            "llm_decision": {
                "proposals": [],
                "no_new_work": True,
                "no_new_work_rationale": "all work is operationally complete",
            },
        }
    )
    return cases


def _objective_norm(value: str) -> str:
    return " ".join(str(value or "").lower().split())


def _valid_ids(overview: dict[str, Any]) -> tuple[set[str], set[str], set[str], set[str]]:
    assets = {str(a["id"]) for a in overview.get("assets", [])}
    facts = {str(f["id"]) for f in overview.get("facts", [])}
    goals = {str(g["id"]) for g in overview.get("goals", [])}
    existing = {
        _objective_norm((i.get("payload") or {}).get("objective", ""))
        for i in overview.get("open_intents", [])
        + overview.get("investigation_history", [])
    }
    return assets, facts, goals, existing


def _metrics(
    proposals: list[Any],
    overview: dict[str, Any],
    *,
    deterministic_objectives: set[str],
) -> dict[str, Any]:
    assets, facts, goals, existing = _valid_ids(overview)
    count = len(proposals)
    if count == 0:
        return {
            "proposal_count": 0,
            "evidence_utilization": 0.0,
            "multi_fact_rate": 0.0,
            "goal_relevance": 0.0,
            "specificity": 0.0,
            "scope_validity": 1.0,
            "duplicate_rate": 0.0,
            "novel_directions": 0,
            "mean_priority": 0.0,
            "expected_yield_rate": 0.0,
            "mean_objective_tokens": 0.0,
        }
    with_evidence = sum(1 for p in proposals if p.from_fact_ids)
    multi_fact = sum(1 for p in proposals if len(p.from_fact_ids) >= 2)
    goal_relevant = sum(1 for p in proposals if p.goal_node_id in goals)
    valid = 0
    duplicate = 0
    novel = 0
    for p in proposals:
        if all(t in assets for t in p.target_asset_ids) and all(
            f in facts for f in p.from_fact_ids
        ):
            valid += 1
        if _objective_norm(p.objective) in existing:
            duplicate += 1
        if _objective_norm(p.objective) not in deterministic_objectives:
            novel += 1
    generic = sum(
        1 for p in proposals if p.objective.lower().startswith("test ")
    )
    return {
        "proposal_count": count,
        "evidence_utilization": round(with_evidence / count, 3),
        "multi_fact_rate": round(multi_fact / count, 3),
        "goal_relevance": round(goal_relevant / count, 3),
        "specificity": round(1.0 - generic / count, 3),
        "scope_validity": round(valid / count, 3),
        "duplicate_rate": round(duplicate / count, 3),
        "novel_directions": novel,
        "mean_priority": round(sum(p.priority for p in proposals) / count, 1),
        "expected_yield_rate": round(
            sum(1 for p in proposals if p.expected_yield) / count, 3
        ),
        "mean_objective_tokens": round(
            sum(len(p.objective.split()) for p in proposals) / count, 1
        ),
    }


def run_benchmark() -> dict[str, Any]:
    deterministic = ExplorationPlanner()
    cases = frozen_cases()
    results = []
    totals = {
        "deterministic": {
            "evidence_utilization": 0.0,
            "specificity": 0.0,
            "goal_relevance": 0.0,
            "scope_validity": 0.0,
            "duplicate_rate": 0.0,
            "novel_directions": 0,
            "proposal_count": 0,
            "latency_ms": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
        },
        "llm": {
            "evidence_utilization": 0.0,
            "specificity": 0.0,
            "goal_relevance": 0.0,
            "scope_validity": 0.0,
            "duplicate_rate": 0.0,
            "novel_directions": 0,
            "proposal_count": 0,
            "latency_ms": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
        },
    }
    for case in cases:
        overview = case["overview"]
        det_proposals = deterministic.plan(overview)
        det_objectives = {_objective_norm(p.objective) for p in det_proposals}
        det_metrics = _metrics(
            det_proposals, overview, deterministic_objectives=set()
        )

        provider = ScriptedProvider(case["llm_decision"])
        engine = EvidenceDrivenPlanningEngine(client=provider)
        outcome = engine.plan(overview)
        if not outcome.ok:
            raise RuntimeError(
                f"benchmark case {case['name']} failed validation: "
                f"{outcome.failure_class} {outcome.failure_reason}"
            )
        llm_metrics = _metrics(
            outcome.proposals,
            overview,
            deterministic_objectives=det_objectives,
        )
        results.append(
            {
                "case": case["name"],
                "deterministic": det_metrics,
                "llm": llm_metrics,
                "deterministic_objectives": [p.objective for p in det_proposals],
                "llm_objectives": [p.objective for p in outcome.proposals],
                "llm_latency_ms": outcome.latency_ms,
                "llm_input_tokens": outcome.input_tokens,
                "llm_output_tokens": outcome.output_tokens,
                "llm_cost_usd": outcome.cost_usd,
                "model_provider": outcome.provider,
                "model": outcome.model,
            }
        )
        for planner_name, metrics in (
            ("deterministic", det_metrics),
            ("llm", llm_metrics),
        ):
            for key in (
                "proposal_count",
                "novel_directions",
            ):
                totals[planner_name][key] += metrics[key]
            for key in (
                "evidence_utilization",
                "specificity",
                "goal_relevance",
                "scope_validity",
                "duplicate_rate",
            ):
                totals[planner_name][key] += metrics[key]
        totals["llm"]["latency_ms"] = outcome.latency_ms
        totals["llm"]["input_tokens"] = outcome.input_tokens
        totals["llm"]["output_tokens"] = outcome.output_tokens
        totals["llm"]["cost_usd"] = outcome.cost_usd

    case_count = max(1, len(cases))
    for planner_name in ("deterministic", "llm"):
        for key in (
            "evidence_utilization",
            "specificity",
            "goal_relevance",
            "scope_validity",
            "duplicate_rate",
        ):
            totals[planner_name][key] = round(
                totals[planner_name][key] / case_count, 3
            )
    return {
        "benchmark": "evidence-driven-planner-frozen-snapshots",
        "model_note": (
            "LLM decisions are scripted provider fixtures for deterministic CI; "
            "the provider invocation path is tested separately."
        ),
        "cases": results,
        "aggregate": totals,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="")
    args = parser.parse_args()
    report = run_benchmark()
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).write_text(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
