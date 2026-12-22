"""End-to-end deterministic multi-agent investigation simulation.

Proves that four independent agents coordinate through the shared persistent
database (no direct agent-to-agent messaging, no commander round-trip per task,
no live LLM) across all twelve required stages, and reports measured
coordination metrics.
"""

from __future__ import annotations

import pytest

from coordination.simulation import run_investigation_simulation

REQUIRED_MEASUREMENT_KEYS = (
    "claim_latency_ms",
    "task_completion_logical_seconds",
    "task_creation_rate_per_second",
    "duplicate_task_rate",
    "duplicate_execution_rate",
    "lease_recovery_logical_seconds",
    "agent_failure_recovery_logical_seconds",
    "discovery_publication_latency_ms",
    "cross_agent_discovery_consumption_latency_logical_seconds",
    "db_query_volume",
    "coordination_poll_volume",
    "agent_idle_logical_seconds",
    "meaningful_progress_rate",
    "commander_intervention_frequency",
    "model_calls_spent_on_coordination",
    "context_chars_read",
    "context_tokens_estimate",
)


def _stage_bool_flags(stages: dict) -> dict[str, bool]:
    flags: dict[str, bool] = {}
    for name, stage in stages.items():
        if not isinstance(stage, dict):
            continue
        for key, value in stage.items():
            if isinstance(value, bool):
                flags[f"{name}.{key}"] = value
            elif isinstance(value, dict):
                for inner, inner_value in value.items():
                    if isinstance(inner_value, bool):
                        flags[f"{name}.{key}.{inner}"] = inner_value
    return flags


def test_full_12_stage_investigation(tmp_path):
    result = run_investigation_simulation(str(tmp_path / "simulation.db"))
    stages = result["stages"]
    summary = result["summary"]
    measurements = result["measurements"]

    # Every stage assertion recorded by the simulation must hold.
    false_flags = {
        key: value for key, value in _stage_bool_flags(stages).items() if not value
    }
    assert false_flags == {}, f"simulation stage assertions failed: {false_flags}"

    # Stage 1 — initial mission and isolation.
    stage1 = stages["stage1_initial_mission"]
    assert stage1["objectives_created"] == 4
    assert stage1["assignments_created"] == 4
    assert stage1["cross_engagement_records_invisible"] is True
    assert stage1["assignment_counts"] == {
        "recon": 1,
        "web": 1,
        "api": 1,
        "infra": 1,
    }

    # Stage 2 — independent claiming.
    stage2 = stages["stage2_independent_claiming"]
    assert stage2["claims_made"] == 4
    assert stage2["unique_task_ids"] == 4
    assert stage2["unique_claim_tokens"] == 4
    assert stage2["duplicate_active_owners"] == 0
    assert stage2["claim_events_recorded"] >= 4

    # Stage 3 — discovery + agent-created subtasks.
    stage3 = stages["stage3_discovery_and_task_creation"]
    assert stage3["note_published"] is True
    assert stage3["note_validation_unverified"] is True
    assert stage3["follow_up_tasks_created"] == 3
    assert stage3["created_by_agent_not_commander"] is True
    assert stage3["follow1_initially_blocked"] is True
    assert stage3["duplicate_probes"] == stage3["duplicate_probes_deduped"] == 3

    # Stage 4 — cross-agent knowledge consumption.
    stage4 = stages["stage4_cross_agent_consumption"]
    assert stage4["agent_used_shared_note"] is True
    assert stage4["task_references_origin_note"] is True
    assert stage4["task_initially_blocked"] is True
    assert stage4["blocked_task_not_available"] is True
    assert stage4["consumption_latency_logical_seconds"] > 0

    # Stage 5 — dynamic specialization via shared-state assistance request.
    stage5 = stages["stage5_dynamic_specialization"]
    assert stage5["follow_up_task_type"] == "assistance"
    assert stage5["claimed_by"] == "infra-agent"
    assert stage5["requester_preserved"] is True
    assert stage5["original_task_waiting"] is True
    assert stage5["assistance_accepted"] is True

    # Stage 6 — submission rejected, corrected, accepted, dependents unlocked.
    stage6 = stages["stage6_submission_and_rejection"]
    assert stage6["incomplete_rejected"] is True
    assert stage6["rejection_reason_recorded"] is True
    assert stage6["rejection_reason_sample"]
    assert stage6["task_recoverable_after_rejection"] is True
    assert stage6["corrected_accepted"] is True
    assert stage6["accepted_task_status"] == "ACCEPTED"
    assert stage6["dependent_unlocked"] is True
    assert stage6["submission_history_count"] == 2
    assert stage6["accepted_distinct_from_verified"] is True

    # Stage 7 — agent crash recovered by supervision.
    stage7 = stages["stage7_agent_failure"]
    assert stage7["agent_detected_failed"] is True
    assert stage7["task_recovered"] is True
    assert stage7["partial_evidence_preserved"] is True
    assert stage7["replacement_claimed"] is True
    assert stage7["stale_worker_rejected"] is True
    assert stage7["stale_worker_error"] in ("ClaimLostError", "LeaseExpiredError")

    # Stage 8 — stagnation: heartbeat-only liveness, confirmation before overlap.
    stage8 = stages["stage8_stagnation"]
    assert stage8["heartbeats_alone_did_not_reset_progress"] is True
    assert stage8["grace_respected_before"] is True
    assert stage8["task_not_recovered_before_confirmation"] is True
    assert stage8["no_overlap_while_unconfirmed"] is True
    assert stage8["only_affected_worker_interrupted"] is True
    assert stage8["confirmed_termination"] is True
    assert stage8["stale_owner_rejected"] is True
    assert stage8["infra_lifecycle"] == "TERMINATED"

    # Stage 9 — commander unavailable then restored.
    stage9 = stages["stage9_commander_interruption"]
    assert stage9["agents_progressed_without_commander"] is True
    assert stage9["autonomous_task_outcome"] == "accepted"
    assert stage9["scope_still_enforced"] is True
    assert stage9["commander_restart_reconstructed_state"] is True
    assert stage9["replan_republished"] is True
    assert stage9["priority_updated"] is True
    assert stage9["commander_mutations_during_absence"] == 0
    assert stage9["commander_mutations_before_absence"] >= 4

    # Stage 10 — full application restart.
    stage10 = stages["stage10_full_application_restart"]
    assert stage10["announcements_survived"] is True
    assert stage10["assignments_survived"] is True
    assert stage10["notes_survived"] is True
    assert stage10["tasks_and_dependencies_survived"] is True
    assert stage10["accepted_submissions_survived"] is True
    assert stage10["agent_histories_survived"] is True
    assert stage10["expired_ownership_recovered"] is True
    assert stage10["expired_tasks_recovered_count"] >= 1
    assert stage10["investigation_continues_post_restart"] is True
    assert stage10["post_restart_task_outcome"] == "accepted"

    # Stage 11 — governance attacks rejected and audited.
    stage11 = stages["stage11_governance_attacks"]
    assert stage11["all_rejected"] is True
    assert all(stage11["attacks"].values())
    assert stage11["audited_rejections"] >= 1
    assert stage11["state_unchanged_findings"] is True
    assert stage11["other_tenant_task_unchanged"] is True
    assert stage11["forgery_submission_accepted_but_finding_unverified"] is True
    assert summary["security_rejections_audited"] >= 5

    # Stage 12 — investigation completion and verification separation.
    stage12 = stages["stage12_investigation_completion"]
    assert stage12["investigation_complete"] is True
    assert stage12["tasks_failed"] == 0
    assert stage12["tasks_open"] == 0
    assert stage12["tasks_accepted"] == stage12["tasks_total"]
    assert stage12["objectives_completed"] == stage12["objectives_total"]
    assert stage12["coverage_pct"] == 100.0
    assert stage12["verified_findings_by_coordination"] == 0
    assert stage12["task_completion_distinct_from_verification"] is True
    assert stage12["accepted_submission_distinct_from_verification"] is True
    assert stage12["forged_verified_status_downgraded"] is True
    assert stage12["downgraded_status"] != "VERIFIED"
    assert summary["tasks_accepted"] == summary["tasks_total"]
    assert summary["investigation_complete"] is True
    assert summary["verified_findings_by_coordination"] == 0
    assert summary["rejected_submissions"] >= 1
    assert summary["notes"] >= 3
    assert summary["coverage_pct"] == 100.0

    # Performance / coordination measurements are present and sane.
    for key in REQUIRED_MEASUREMENT_KEYS:
        assert key in measurements, f"missing measurement {key}"
    assert measurements["model_calls_spent_on_coordination"] == 0
    assert measurements["duplicate_execution_rate"] == 0.0
    assert 0.0 <= measurements["duplicate_task_rate"] <= 1.0
    assert 0.0 <= measurements["commander_intervention_frequency"] <= 1.0
    assert 0.0 <= measurements["meaningful_progress_rate"] <= 1.0
    assert measurements["db_query_volume"] > 0
    assert measurements["coordination_poll_volume"] > 0
    assert measurements["context_chars_read"] > 0
    assert measurements["context_tokens_estimate"] > 0
    claims = measurements["claim_latency_ms"]
    assert claims["count"] >= 4
    assert claims["avg"] >= 0
    assert claims["max"] >= 0
    for key in (
        "task_creation_rate_per_second",
        "lease_recovery_logical_seconds",
        "agent_failure_recovery_logical_seconds",
        "discovery_publication_latency_ms",
        "cross_agent_discovery_consumption_latency_logical_seconds",
        "agent_idle_logical_seconds",
    ):
        assert measurements[key] >= 0, key


def test_simulation_is_deterministic(tmp_path):
    first = run_investigation_simulation(str(tmp_path / "sim-one.db"))
    second = run_investigation_simulation(str(tmp_path / "sim-two.db"))

    first_flags = _stage_bool_flags(first["stages"])
    second_flags = _stage_bool_flags(second["stages"])
    assert first_flags == second_flags
    assert all(first_flags.values())

    summary_keys = (
        "tasks_total",
        "tasks_accepted",
        "tasks_failed",
        "objectives_completed",
        "objectives_total",
        "notes",
        "accepted_submissions",
        "rejected_submissions",
        "verified_findings_by_coordination",
        "coverage_pct",
        "investigation_complete",
    )
    for key in summary_keys:
        assert first["summary"][key] == second["summary"][key], key

    # Logical (clock-driven) measurements must match across runs.
    for key in (
        "lease_recovery_logical_seconds",
        "agent_failure_recovery_logical_seconds",
        "cross_agent_discovery_consumption_latency_logical_seconds",
        "agent_idle_logical_seconds",
        "task_completion_logical_seconds",
    ):
        assert first["measurements"][key] == pytest.approx(
            second["measurements"][key]
        ), key
