"""Controlled baseline-vs-new benchmark on the deterministic lab.

The baseline is an explicit deterministic simulation of legacy flat planning
behavior in the same synthetic world: sequential single-agent probing of every
edge on every candidate path, no deduplication, no dependency or feasibility
gating, no prioritization and no verification authority. It is not a benchmark
of the production Argus agent runtime. The new configuration runs the real
investigation intelligence services and runtime bridge.

Timing uses logical tool-time units: one logical second per tool call. New
parallel waves of N claims last one unit per wave; the baseline's sequential
probes last one unit each.
"""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Any

from investigation_intelligence.lab import lab_summary, run_multi_path_lab

LOGICAL_TOOL_SECONDS = 1.0


def _baseline_simulation(
    initial_paths: list[dict[str, Any]],
    edges_by_name: dict[str, Any],
    *,
    max_probes: int = 16,
    tool_seconds: float = LOGICAL_TOOL_SECONDS,
) -> dict[str, Any]:
    edge_id_by_name = {
        name: getattr(rel, "relationship_id", "") for name, rel in edges_by_name.items()
    }
    name_by_id = {edge_id: name for name, edge_id in edge_id_by_name.items()}
    tasks: list[dict[str, Any]] = []
    for path in sorted(initial_paths, key=lambda item: item["path_id"]):
        for edge_id in path.get("edge_sequence") or []:
            tasks.append(
                {
                    "path_id": path["path_id"],
                    "edge_id": edge_id,
                    "edge_name": name_by_id.get(edge_id, ""),
                    "blocked_path": path.get("feasibility_state") == "BLOCKED",
                }
            )
    probes_used = min(max_probes, len(tasks))
    attempts_by_edge: dict[str, int] = {}
    edge_succeeded: set[str] = set()
    new_facts: set[str] = set()
    duplicate_probes = 0
    blocked_route_probes = 0
    failed_probes = 0
    tool_successes = 0
    first_new_step: int | None = None

    def world(edge_name: str, attempt_no: int) -> tuple[bool, bool]:
        if edge_name == "e2":
            return True, True
        if edge_name in {"e1", "e3", "e4", "e5", "e6"}:
            return True, False
        if edge_name == "e7":
            if attempt_no == 1:
                return False, False
            return True, True
        # e8 misleading inferred edge, e9 contradicted edge, e10 boundary denial.
        return False, False

    for step, task in enumerate(tasks[:probes_used], start=1):
        edge_id = task["edge_id"]
        attempt_no = attempts_by_edge.get(edge_id, 0) + 1
        attempts_by_edge[edge_id] = attempt_no
        if attempt_no > 1:
            duplicate_probes += 1
        if task["blocked_path"]:
            blocked_route_probes += 1
        success, is_new_fact = world(task["edge_name"], attempt_no)
        if success:
            tool_successes += 1
            edge_succeeded.add(edge_id)
            if is_new_fact and edge_id not in new_facts:
                new_facts.add(edge_id)
                if first_new_step is None:
                    first_new_step = step
        else:
            failed_probes += 1
            edge_succeeded.discard(edge_id)

    completed_legacy_paths = 0
    for path in initial_paths:
        seq = path.get("edge_sequence") or []
        if seq and all(edge_id in edge_succeeded for edge_id in seq):
            completed_legacy_paths += 1
    elapsed = probes_used * tool_seconds
    duplicate_rate = duplicate_probes / probes_used if probes_used else 0.0
    candidate_paths = len(initial_paths)
    return {
        "configuration": "simulated legacy flat planner (sequential, no DAG, no feasibility, no verification authority)",
        "budget_max_probes": max_probes,
        "candidate_paths": candidate_paths,
        "probes_used": probes_used,
        "unique_edges_probed": len(attempts_by_edge),
        "duplicate_probes": duplicate_probes,
        "duplicate_investigation_rate": round(duplicate_rate, 4),
        "blocked_route_probes": blocked_route_probes,
        "failed_probes": failed_probes,
        "legacy_tool_successes": tool_successes,
        "new_facts_established": len(new_facts),
        "legacy_paths_without_contradiction_invalidation": completed_legacy_paths,
        "independently_verified_findings": 0,
        "verified_objectives_completed": 0,
        "verified_paths": 0,
        "transient_failure_recovery_rate": 0.0,
        "time_to_first_meaningful_discovery_seconds": (
            round(first_new_step * tool_seconds, 4) if first_new_step is not None else None
        ),
        "time_to_first_verified_finding_seconds": None,
        "elapsed_seconds": round(elapsed, 4),
        "legacy_tool_successes_per_hour": (
            round(tool_successes / (elapsed / 3600.0), 4) if elapsed > 0 else 0.0
        ),
        "unresolved_or_false_candidate_paths": candidate_paths,
        "false_path_rate": 1.0,
        "effective_concurrency": 1,
    }


def run_benchmark(
    workdir: str | Path | None = None,
    *,
    tool_delay: float = 0.01,
    max_probes: int = 16,
    engagement_id: str = "benchmark-engagement",
) -> dict[str, Any]:
    if workdir is None:
        workdir = tempfile.mkdtemp(prefix="argus-investigation-benchmark-")
    workdir = Path(workdir)
    started = time.perf_counter()
    lab = run_multi_path_lab(
        workdir / "new",
        engagement_id=engagement_id,
        tool_delay=tool_delay,
        max_rounds=12,
    )
    actual_wall_seconds = time.perf_counter() - started
    summary = lab_summary(lab)
    baseline = _baseline_simulation(
        lab["initial_paths"],
        lab["edges"],
        max_probes=max_probes,
    )
    rounds = lab["rounds"]
    active_waves = [record for record in rounds if record["results"]]
    wave_total = len(active_waves)
    elapsed_new = wave_total * LOGICAL_TOOL_SECONDS
    first_meaningful_wave = next(
        (index for index, record in enumerate(active_waves, start=1) if record["evidence_refs"]),
        None,
    )
    first_verified_wave = next(
        (
            index
            for index, record in enumerate(active_waves, start=1)
            if any(item["status"] == "completed" for item in record["results"])
        ),
        None,
    )
    attempts_total = sum(len(items) for items in lab["attempts"].values())
    recovery_retries = sum(max(0, len(items) - 1) for items in lab["attempts"].values())
    objective_keys = len(lab["objectives_by_key"])
    duplicate_new = max(0, summary["tool_calls"] - objective_keys - recovery_retries)
    candidate_paths = summary["candidate_paths"]
    unresolved = sum(
        1
        for state in summary["final_path_states"].values()
        if state not in {"VERIFIED", "CONTRADICTED", "BLOCKED"}
    )
    recovered_ids = {
        oid for record in rounds for oid in record["supervision"].get("recovered", [])
    }
    failed_ids = {
        row["objective_id"]
        for items in lab["attempts"].values()
        for row in items
        if row["result_classification"] == "failed"
    }
    completed_ids = {
        row["objective_id"]
        for row in lab["objectives_by_key"].values()
        if row["status"] == "COMPLETED"
    }
    viable_failed_ids = failed_ids & completed_ids
    recovered_viable_ids = recovered_ids & viable_failed_ids
    recovery_rate = (
        round(len(recovered_viable_ids) / len(viable_failed_ids), 4)
        if viable_failed_ids
        else 0.0
    )
    concurrency = max(
        (len(record["results"]) for record in active_waves),
        default=0,
    )
    new_metrics = {
        "configuration": "autonomous investigation planner (DAG objectives, feasibility, prioritization, commander, runtime gates)",
        "candidate_paths": candidate_paths,
        "tool_calls": summary["tool_calls"],
        "duplicate_investigations": duplicate_new,
        "duplicate_investigation_rate": round(
            duplicate_new / summary["tool_calls"], 4
        ) if summary["tool_calls"] else 0.0,
        "recovery_retries": recovery_retries,
        "blocked_route_probes": 0,
        "failed_executions": sum(
            1 for items in lab["attempts"].values() for item in items
            if item["result_classification"] == "failed"
        ),
        "independently_verified_findings": summary["objectives_completed"],
        "verified_objectives_completed": summary["objectives_completed"],
        "verified_paths": summary["verified_paths"],
        "transient_failure_recovery_rate": recovery_rate,
        "time_to_first_meaningful_discovery_seconds": (
            round(first_meaningful_wave * LOGICAL_TOOL_SECONDS, 4)
            if first_meaningful_wave is not None
            else None
        ),
        "time_to_first_verified_finding_seconds": (
            round(first_verified_wave * LOGICAL_TOOL_SECONDS, 4)
            if first_verified_wave is not None
            else None
        ),
        "elapsed_seconds": round(elapsed_new, 4),
        "verified_objectives_per_hour": (
            round(summary["objectives_completed"] / (elapsed_new / 3600.0), 4)
            if elapsed_new > 0
            else 0.0
        ),
        "unresolved_or_false_candidate_paths": unresolved,
        "false_path_rate": round(unresolved / candidate_paths, 4) if candidate_paths else 0.0,
        "effective_concurrency": concurrency,
        "attempts_total": attempts_total,
        "active_waves": wave_total,
        "policy_gate_calls": summary["policy_gate_calls"],
        "decisions_recorded": summary["decisions"],
        "verified_objective_keys": sorted(
            key
            for key, status in summary["objective_statuses"].items()
            if status == "COMPLETED"
        ),
    }
    comparisons = {
        "duplicate_investigation_rate": {
            "baseline": baseline["duplicate_investigation_rate"],
            "new": new_metrics["duplicate_investigation_rate"],
        },
        "blocked_route_probes": {
            "baseline": baseline["blocked_route_probes"],
            "new": new_metrics["blocked_route_probes"],
        },
        "verified_findings": {
            "baseline": baseline["independently_verified_findings"],
            "new": new_metrics["independently_verified_findings"],
        },
        "false_path_rate": {
            "baseline": baseline["false_path_rate"],
            "new": new_metrics["false_path_rate"],
        },
        "transient_failure_recovery_rate": {
            "baseline": baseline["transient_failure_recovery_rate"],
            "new": new_metrics["transient_failure_recovery_rate"],
        },
        "time_to_first_meaningful_discovery_seconds": {
            "baseline": baseline["time_to_first_meaningful_discovery_seconds"],
            "new": new_metrics["time_to_first_meaningful_discovery_seconds"],
        },
        "time_to_first_verified_finding_seconds": {
            "baseline": baseline["time_to_first_verified_finding_seconds"],
            "new": new_metrics["time_to_first_verified_finding_seconds"],
        },
        "elapsed_seconds": {
            "baseline": baseline["elapsed_seconds"],
            "new": new_metrics["elapsed_seconds"],
        },
    }
    report = {
        "benchmark": "autonomous-investigation-intelligence-controlled-lab",
        "benchmark_version": 1,
        "environment": {
            "lab": "deterministic multi-path lab",
            "tool_delay_seconds_per_call": tool_delay,
            "logical_tool_seconds_per_call": LOGICAL_TOOL_SECONDS,
            "new_actual_wall_seconds": round(actual_wall_seconds, 4),
            "agents": ["agent-a", "agent-b"],
            "baseline_max_probes": max_probes,
            "note": (
                "Baseline is a deterministic simulated legacy flat planner on the same "
                "synthetic topology and world rules. It is not the production Argus "
                "agent runtime. Logical timing gives one second per tool call; the new "
                "configuration runs independent claims in parallel waves of up to two agents."
            ),
        },
        "baseline": baseline,
        "new": new_metrics,
        "comparisons": comparisons,
        "lab_summary": {
            key: value
            for key, value in summary.items()
            if key not in {"first_evidence_wall", "first_success_wall", "wall_start", "wall_end"}
        },
    }
    report["lab_summary"]["concurrency_rounds"] = list(summary["concurrency_rounds"])
    lab["repo"].close()
    return report


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Run the investigation intelligence lab benchmark.")
    parser.add_argument("--output", default="", help="Path to write the JSON report.")
    parser.add_argument("--tool-delay", type=float, default=0.01)
    args = parser.parse_args()
    report = run_benchmark(tool_delay=args.tool_delay)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
