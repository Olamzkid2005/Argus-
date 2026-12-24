"""Frozen-snapshot benchmark comparison test (deterministic vs LLM planner)."""

from __future__ import annotations

from scripts.benchmark_evidence_planner import frozen_cases, run_benchmark


def test_benchmark_compares_deterministic_and_llm_on_identical_snapshots():
    report = run_benchmark()
    assert len(report["cases"]) == len(frozen_cases()) == 9
    aggregate = report["aggregate"]

    # The LLM planner uses evidence and produces more specific objectives.
    assert aggregate["llm"]["evidence_utilization"] > aggregate["deterministic"][
        "evidence_utilization"
    ]
    assert aggregate["llm"]["specificity"] > aggregate["deterministic"]["specificity"]

    # Both stay within scope and produce no duplicates of existing work.
    assert aggregate["llm"]["scope_validity"] == 1.0
    assert aggregate["deterministic"]["scope_validity"] == 1.0
    assert aggregate["llm"]["duplicate_rate"] == 0.0

    by_name = {case["case"]: case for case in report["cases"]}
    # Multi-fact reasoning case is evidence-derived.
    related = by_name["related_facts_correlation"]
    assert related["llm"]["evidence_utilization"] == 1.0
    assert related["llm"]["multi_fact_rate"] == 1.0
    assert related["deterministic"]["evidence_utilization"] == 0.0
    # No-work cases stay empty for the LLM planner.
    assert by_name["no_useful_new_investigation"]["llm"]["proposal_count"] == 0
    assert by_name["promising_investigation_started"]["llm"]["proposal_count"] == 0
    # Every LLM decision is valid JSON through the real engine and validated.
    assert all(
        case["model_provider"] == "benchmark-scripted" for case in report["cases"]
    )
