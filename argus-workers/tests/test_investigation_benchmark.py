"""Controlled baseline-vs-new benchmark tests."""

from __future__ import annotations

import json

from investigation_intelligence.benchmark import run_benchmark


def _stable(report):
    copy = dict(report)
    environment = dict(copy["environment"])
    environment.pop("new_actual_wall_seconds", None)
    copy["environment"] = environment
    # Which rounds show observed wall-clock overlap depends on thread
    # scheduling; the logical metrics above are the deterministic part.
    summary = dict(copy.get("lab_summary") or {})
    summary.pop("concurrency_rounds", None)
    copy["lab_summary"] = summary
    return copy


def test_controlled_benchmark_reports_baseline_and_new_metrics(tmp_path):
    report = run_benchmark(tmp_path / "run", tool_delay=0.01, max_probes=16)
    baseline = report["baseline"]
    new = report["new"]
    comparisons = report["comparisons"]

    # Baseline deterministic simulation on the same topology.
    assert baseline["probes_used"] == 16
    assert baseline["unique_edges_probed"] == 10
    assert baseline["duplicate_probes"] == 6
    assert baseline["duplicate_investigation_rate"] > 0.3
    assert baseline["blocked_route_probes"] == 4
    assert baseline["failed_probes"] == 4
    assert baseline["legacy_tool_successes"] == 12
    assert baseline["new_facts_established"] == 1
    assert baseline["legacy_paths_without_contradiction_invalidation"] == 1
    assert baseline["independently_verified_findings"] == 0
    assert baseline["time_to_first_verified_finding_seconds"] is None
    assert baseline["transient_failure_recovery_rate"] == 0.0
    assert baseline["unresolved_or_false_candidate_paths"] == 5
    assert baseline["false_path_rate"] == 1.0
    assert baseline["elapsed_seconds"] == 16.0
    assert baseline["time_to_first_meaningful_discovery_seconds"] is not None

    # New configuration runs the real services on the lab.
    assert new["candidate_paths"] == 5
    assert new["verified_objectives_completed"] == 3
    assert new["verified_paths"] == 2
    assert new["independently_verified_findings"] == 3
    assert new["duplicate_investigations"] == 0
    assert new["duplicate_investigation_rate"] == 0.0
    assert new["blocked_route_probes"] == 0
    assert new["transient_failure_recovery_rate"] == 1.0
    assert new["time_to_first_verified_finding_seconds"] == 2.0
    assert new["time_to_first_meaningful_discovery_seconds"] == 1.0
    assert new["elapsed_seconds"] == 3.0
    assert new["verified_objectives_per_hour"] == 3600.0
    assert new["unresolved_or_false_candidate_paths"] == 0
    assert new["false_path_rate"] == 0.0
    assert new["effective_concurrency"] == 2
    assert new["failed_executions"] >= 2
    assert new["recovery_retries"] == 1
    assert new["policy_gate_calls"] > 0
    assert len(new["verified_objective_keys"]) == 3
    assert new["active_waves"] == 3

    # Comparisons improve in the expected direction.
    assert comparisons["duplicate_investigation_rate"]["new"] < comparisons["duplicate_investigation_rate"]["baseline"]
    assert comparisons["blocked_route_probes"]["new"] < comparisons["blocked_route_probes"]["baseline"]
    assert comparisons["verified_findings"]["new"] > comparisons["verified_findings"]["baseline"]
    assert comparisons["false_path_rate"]["new"] < comparisons["false_path_rate"]["baseline"]
    assert comparisons["transient_failure_recovery_rate"]["new"] > comparisons["transient_failure_recovery_rate"]["baseline"]
    assert comparisons["time_to_first_verified_finding_seconds"]["new"] is not None
    assert comparisons["time_to_first_verified_finding_seconds"]["baseline"] is None
    assert (
        comparisons["time_to_first_meaningful_discovery_seconds"]["new"]
        <= comparisons["time_to_first_meaningful_discovery_seconds"]["baseline"]
    )
    assert comparisons["elapsed_seconds"]["new"] < comparisons["elapsed_seconds"]["baseline"]
    # Full report is JSON serializable.
    encoded = json.dumps(report, sort_keys=True)
    assert "new_actual_wall_seconds" in encoded


def test_benchmark_metrics_are_deterministic(tmp_path):
    first = run_benchmark(tmp_path / "one", tool_delay=0.01, max_probes=16)
    second = run_benchmark(tmp_path / "two", tool_delay=0.01, max_probes=16)
    assert first["benchmark"] == second["benchmark"]
    assert first["baseline"] == second["baseline"]
    assert first["new"] == second["new"]
    assert first["comparisons"] == second["comparisons"]
    assert _stable(first)["lab_summary"] == _stable(second)["lab_summary"]
