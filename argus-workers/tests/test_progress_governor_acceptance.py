"""Section 14 scripted acceptance run for the progress-aware Blitz governor.

Deterministic fixture + controlled clock; real supervisor/agent/engine
authorization boundary; durable SQLite telemetry and execution/finding records.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent.blitz.telemetry import build_execution_timeline, load_events
from agent.continuity_repository import SQLiteContinuityJournal
from tests.blitz_acceptance_fixture import (
    ENGAGEMENT_ID,
    PHASE,
    reload_findings,
    run_acceptance,
)


def test_section_14_scripted_acceptance(tmp_path: Path):
    data = run_acceptance(tmp_path)
    result = data["result"]
    supervisor = data["supervisor"]
    executed_log = data["executed_log"]

    # 1. A bounded set of investigation agents was created (4 initial + 1 replan).
    assert result.activated is True
    assert len(result.waves) == 2
    assert len(result.reports) == 5
    assert len(result.waves[0].agents) == 4
    assert len(result.waves[1].agents) == 1
    assert len(result.reports) <= data["limits"].max_agents_per_phase
    assert data["limits"].max_agents_per_wave == 4

    by_id = {report.agent_id: report for report in result.reports}
    assert set(by_id) == {
        "blocked-agent",
        "clean-agent",
        "stalled-prober",
        "untested-agent",
        "jwt-analyst",
    }
    # 2. Each agent has a clear objective and an eligible tool set.
    for report in result.reports:
        assert report.objective
        assert report.role
        assert report.eligible_tools
    assert by_id["stalled-prober"].eligible_tools == ["httpx"]
    assert set(by_id["jwt-analyst"].eligible_tools) == {"httpx", "jwt_tool"}
    assert by_id["clean-agent"].eligible_tools == ["nuclei"]

    # 3. Tool calls and progress signals are recorded.
    events = supervisor._telemetry.events()
    kinds = {event["event"] for event in events}
    for required in (
        "blitz_started",
        "delegation_decision",
        "wave_started",
        "agent_created",
        "agent_started",
        "tool_eligibility",
        "tool_selected",
        "tool_execution_started",
        "tool_execution_completed",
        "agent_progress",
        "finding_accepted",
        "endpoint_discovered",
        "stagnation_review",
        "stagnation_intervention",
        "agent_interrupted",
        "replan_generated",
        "agent_replanned",
        "wave_completed",
        "blitz_completed",
    ):
        assert required in kinds, f"missing telemetry event {required}"
    created = [e for e in events if e["event"] == "agent_created"]
    assert len(created) == 5
    assert all(e["objective"] and e["eligible_tools"] is not None for e in created)

    # 4. The deliberately repeating agent is identified as stagnant/stalled.
    stalled_report = by_id["stalled-prober"]
    assert stalled_report.stalled is True
    assert stalled_report.status == "stalled"
    assert stalled_report.interrupted is True
    reviews = [e for e in events if e["event"] == "stagnation_review"]
    interventions = [e for e in events if e["event"] == "stagnation_intervention"]
    assert any(e["agent_id"] == "stalled-prober" for e in reviews)
    assert any(e["agent_id"] == "stalled-prober" for e in interventions)
    stalled_progress = [
        e
        for e in events
        if e["event"] == "agent_progress" and e.get("agent_id") == "stalled-prober"
    ]
    assert any(e.get("repeated") is True for e in stalled_progress)

    # 5. Its current execution stopped at a safe boundary; no tool was dispatched
    # after intervention and its previous evidence/finding were preserved.
    stalled_executions = [
        item for item in executed_log if item["session"] == "stalled-prober"
    ]
    assert len(stalled_executions) == 3
    assert len(stalled_report.tool_executions) == 3
    assert all(item["target"] == "https://target.test/login" for item in stalled_executions)
    assert stalled_report.findings
    assert stalled_report.findings[0]["title"] == "Login page reachable"
    preserved_ref = stalled_report.findings[0]["evidence_refs"][0]
    assert preserved_ref in {
        execution.execution_id for execution in stalled_report.tool_executions
    }
    assert any("safe boundary" in error for error in stalled_report.errors)

    # 6. The supervisor generated a materially different strategy.
    accepted = [entry for entry in result.replans if entry["status"] == "accepted"]
    assert len(accepted) == 1
    replan = accepted[0]
    assert replan["previous_agent_id"] == "stalled-prober"
    assert replan["replacement_agent_ids"] == ["jwt-analyst"]
    assert replan["recovered"] is True
    assert "objective_changed" in replan["differences"]
    assert "tool_sequence_changed" in replan["differences"]
    assert replan["why_different"]
    assert replan["new_fingerprints"] != [replan["previous_fingerprint"]]

    # 7. The replacement executes through the normal authorization boundary,
    # after the stalled agent stops, and never overlaps its work.
    stalled_last_at = max(item["at"] for item in stalled_executions)
    replacement_executions = [
        item for item in executed_log if item["session"] == "jwt-analyst"
    ]
    assert len(replacement_executions) == 1
    assert replacement_executions[0]["tool"] == "jwt_tool"
    assert replacement_executions[0]["at"] >= stalled_last_at
    assert by_id["jwt-analyst"].status == "completed"
    assert any(execution.success for execution in by_id["jwt-analyst"].tool_executions)
    # Out-of-scope call from the blocked agent was refused before dispatch.
    blocked_executions = by_id["blocked-agent"].tool_executions
    assert len(blocked_executions) == 1
    assert blocked_executions[0].success is False
    assert "out of scope" in blocked_executions[0].error.lower()
    assert not any(
        item["session"] == "blocked-agent" for item in executed_log
    ), "out-of-scope call must be blocked by the engine before the dispatcher"
    assert by_id["blocked-agent"].status == "blocked"

    # 8. Findings reconcile with persisted execution and finding records.
    persisted_executions = data["state_path"]
    from tests.blitz_acceptance_fixture import SqliteEngagementState

    stored_executions = SqliteEngagementState(persisted_executions).reload_executions()
    timeline = build_execution_timeline(
        ENGAGEMENT_ID, phase=PHASE, journal=data["journal"]
    )
    tool_events = [
        e
        for e in timeline["events"]
        if e["event"] == "tool_execution_completed"
    ]
    assert tool_events
    for event in tool_events:
        assert event["execution_id"] in stored_executions
        assert stored_executions[event["execution_id"]]["tool"] == event["tool"]
        assert stored_executions[event["execution_id"]]["success"] == (
            1 if event["success"] else 0
        )
    persisted_findings = reload_findings(data["findings_path"])
    assert len(result.findings) == 2
    assert {item["title"] for item in persisted_findings} == {
        "Login page reachable",
        "JWT signing behavior observed",
    }
    for finding in persisted_findings:
        assert finding["evidence_refs"]
        assert all(ref in stored_executions for ref in finding["evidence_refs"])
        assert all(
            any(
                event["event"] == "finding_accepted"
                and event.get("title") == finding["title"]
                for event in timeline["events"]
            )
            for _ in [0]
        )

    # 9. Execution telemetry survives reload from the durable SQLite journal.
    reopened = SQLiteContinuityJournal(str(data["journal_path"]))
    reloaded_events, meta = load_events(
        ENGAGEMENT_ID, phase=PHASE, journal=reopened
    )
    assert meta["available"] is True
    assert meta["journal_backend"] == "sqlite"
    assert len(reloaded_events) == len(timeline["events"])
    assert [e["event"] for e in reloaded_events] == [
        e["event"] for e in timeline["events"]
    ]
    assert all(e["engagement_id"] == ENGAGEMENT_ID for e in reloaded_events)
    assert all(e["phase"] == PHASE for e in reloaded_events)

    # 10. Artifacts are written and match the authoritative timeline.
    artifacts = result.artifacts
    assert Path(artifacts["timeline"]).name == "execution-timeline.json"
    assert Path(artifacts["analysis"]).name == "execution-analysis.md"
    document = json.loads(Path(artifacts["timeline"]).read_text(encoding="utf-8"))
    assert document["event_count"] == len(reloaded_events)
    assert [item["event"] for item in document["events"]] == [
        e["event"] for e in reloaded_events
    ]
    markdown = Path(artifacts["analysis"]).read_text(encoding="utf-8")
    assert "## Tool utilization" in markdown
    assert "## Agent productivity" in markdown
    assert "Stalled agents: stalled-prober" in markdown
    assert "Replans generated: 1" in markdown
    assert "unresolved objectives" in markdown.lower()

    # 11. Final report distinguishes completed, incomplete, blocked, untested.
    objectives = {item["objective_id"]: item for item in result.objectives}
    assert objectives["stalled-prober"]["status"] == "incomplete"
    assert objectives["stalled-prober"]["replaced_by"] == "jwt-analyst"
    assert objectives["jwt-analyst"]["status"] == "completed"
    assert objectives["clean-agent"]["status"] == "completed"
    assert objectives["blocked-agent"]["status"] == "blocked"
    assert objectives["untested-agent"]["status"] == "untested"
    objective_events = {
        e["event"] for e in timeline["events"] if e["event"].startswith("objective_")
    }
    assert {
        "objective_completed",
        "objective_blocked",
        "objective_unresolved",
        "objective_untested",
    } <= objective_events
    metrics = result.governor["metrics"]
    assert metrics["objectives"] == {
        "started": 5,
        "completed": 2,
        "blocked": 1,
        "unresolved": 1,
        "untested": 1,
        "known": 5,
    }
    assert metrics["verified_discoveries"]["value"] == 0
    assert metrics["time_to_first_verified_finding_seconds"]["available"] is False
    assert metrics["time_to_first_verified_finding_seconds"]["reason"] == "no_verified_finding"

    # 12. No fabricated verification or coverage claims are introduced.
    assert all(
        str(finding.get("verification_status") or "").lower() == "suspected"
        for finding in result.findings
    )
    assert result.synthesis["confirmed"] == 0
    assert all(
        finding["status"] not in ("CONFIRMED", "VERIFIED")
        for finding in persisted_findings
    )
    assert all(
        not finding["evidence_data"]
        or finding["evidence_data"].get("proof_status") != "reproduced"
        for finding in persisted_findings
    )
    assert not any(e["event"] == "verification_recorded" for e in timeline["events"])
    assert not any(
        event.get("tool") == "nmap" for event in timeline["events"]
        if event["event"] == "tool_execution_completed"
    )
    analysis = timeline["analysis"]
    assert "nmap" in {
        item["tool"] for item in analysis["tools"]["skipped"]
    }
    assert set(analysis["tools"]["executed"]) == {"httpx", "jwt_tool", "nuclei"}
    assert analysis["tools"]["utilization"] is not None
    assert 0 < analysis["tools"]["utilization"] <= 1
    # The untested objective never executed a tool and was not marked clean.
    assert by_id["untested-agent"].tool_executions == []
    assert objectives["untested-agent"]["evidence_refs"] == []
    assert metrics["evidence_completeness"]["value"] == 1.0
    assert metrics["verified_discoveries_per_minute"]["available"] is False
    assert metrics["tokens_used"]["available"] is False
    assert metrics["cost_usd"]["available"] is False
