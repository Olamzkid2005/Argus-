"""Workstream 1: execution telemetry time accounting and gap handling."""

from __future__ import annotations

import sys
from pathlib import Path

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from agent.blitz import telemetry
from agent.blitz.telemetry import (
    BlitzTelemetry,
    TIME_CATEGORIES,
    account_time,
    build_execution_timeline,
    render_execution_analysis,
)


def _ev(name: str, ts: float, **fields):
    return {"event": name, "ts": ts, "event_ts": ts, **fields}


def test_account_time_attributes_tool_execution_pair_and_leaves_gap_unexplained():
    events = [
        _ev("blitz_started", 1000.0),
        _ev("agent_created", 1000.1, agent_id="a1"),
        _ev("tool_execution_started", 1000.2, agent_id="a1", tool="httpx", fingerprint="fp1"),
        _ev(
            "tool_execution_completed",
            1030.2,
            agent_id="a1",
            tool="httpx",
            fingerprint="fp1",
            execution_id="exec-1",
            success=True,
        ),
        # 60 seconds of recorded silence, then another event.
        _ev("finding_accepted", 1090.2, agent_id="a1", execution_id="exec-1"),
    ]
    accounting = account_time(events)
    assert accounting["available"] is True
    totals = accounting["totals_seconds"]
    assert totals["tool_execution"] == 30.0
    # Nothing recorded between 1030.2 and 1090.2: must stay unexplained.
    assert accounting["unexplained_seconds"] == 90.2 - 30.0
    assert totals["idle_unexplained"] == accounting["unexplained_seconds"]
    assert accounting["span_seconds"] == 90.2
    assert accounting["gaps"], "the unexplained window must be listed as a gap"
    # Buckets are minute-resolution and reconcile with the totals.
    buckets = accounting["buckets"]
    assert len(buckets) == 2
    assert sum(bucket["unexplained_seconds"] for bucket in buckets) == accounting[
        "unexplained_seconds"
    ]
    assert buckets[1]["events"] == 1


def test_account_time_model_planning_and_verification_from_reported_durations():
    events = [
        _ev("blitz_started", 2000.0),
        _ev(
            "planner_call_completed",
            2010.0,
            call="plan_wave",
            duration_ms=4000,
            time_category="model_planning",
        ),
        _ev(
            "verification_recorded",
            2015.0,
            duration_ms=2500,
            time_category="verification",
            result="reproduced",
        ),
        _ev("blitz_completed", 2020.0),
    ]
    accounting = account_time(events)
    totals = accounting["totals_seconds"]
    assert totals["model_planning"] == 4.0
    assert totals["verification"] == 2.5
    assert accounting["unexplained_seconds"] == 20.0 - 6.5


def test_account_time_waiting_backoff_and_retry_delays_are_explicit():
    events = [
        _ev("blitz_started", 3000.0),
        _ev(
            "rate_limit_observed",
            3001.0,
            host="target.test",
            status=429,
            defer_seconds=12.0,
        ),
        _ev("retry_scheduled", 3020.0, delay_seconds=3.0, tool="httpx"),
        _ev("blitz_completed", 3030.0),
    ]
    accounting = account_time(events)
    assert accounting["totals_seconds"]["waiting_backoff"] == 12.0
    assert accounting["totals_seconds"]["retries"] == 3.0
    assert accounting["unexplained_seconds"] == 30.0 - 15.0


def test_account_time_overlap_priority_counts_one_second_once():
    events = [
        _ev("blitz_started", 4000.0),
        _ev("tool_execution_started", 4001.0, agent_id="a1", tool="httpx", fingerprint="fp"),
        _ev(
            "tool_execution_completed",
            4006.0,
            agent_id="a1",
            tool="httpx",
            fingerprint="fp",
            success=True,
        ),
        # A model call that overlaps the tool execution (parallel agent).
        _ev(
            "model_call_completed",
            4006.0,
            duration_ms=6000,
            time_category="model_planning",
            agent_id="a2",
        ),
        _ev("blitz_completed", 4010.0),
    ]
    accounting = account_time(events)
    totals = accounting["totals_seconds"]
    assert totals["tool_execution"] == 5.0
    assert totals["model_planning"] == 1.0
    assert accounting["accounted_seconds"] == 6.0
    assert accounting["unexplained_seconds"] == 4.0


def test_account_time_handles_missing_timestamps_without_inventing_activity():
    accounting = account_time([{"event": "blitz_started"}])
    assert accounting["available"] is False
    assert accounting["totals_seconds"]["idle_unexplained"] == 0.0
    assert accounting["buckets"] == []


def test_account_time_now_marks_unrecorded_tail_as_unexplained():
    events = [
        _ev("blitz_started", 5000.0),
        _ev("tool_execution_started", 5001.0, agent_id="a1", tool="httpx", fingerprint="fp"),
        _ev(
            "tool_execution_completed",
            5006.0,
            agent_id="a1",
            tool="httpx",
            fingerprint="fp",
            success=True,
        ),
    ]
    accounting = account_time(events, now=5120.0)
    assert accounting["span_seconds"] == 120.0
    assert accounting["totals_seconds"]["tool_execution"] == 5.0
    assert accounting["unexplained_seconds"] == 115.0


def test_timeline_and_markdown_expose_time_accounting_and_gaps():
    timeline = build_execution_timeline(
        "ENG-TIME",
        use_journal=False,
        fallback_events=[
            _ev("blitz_started", 6000.0),
            _ev("tool_execution_started", 6001.0, agent_id="a1", tool="httpx", fingerprint="fp"),
            _ev(
                "tool_execution_completed",
                6021.0,
                agent_id="a1",
                tool="httpx",
                fingerprint="fp",
                execution_id="exec-x",
                success=True,
            ),
            _ev("blitz_completed", 6100.0, agent_id="a1"),
        ],
    )
    accounting = timeline["analysis"]["time_accounting"]
    assert accounting["available"] is True
    assert accounting["totals_seconds"]["tool_execution"] == 20.0
    rendered = render_execution_analysis(timeline)
    assert "## Time accounting" in rendered
    assert "Unexplained gaps" in rendered
    assert "no recorded activity; unexplained" in rendered
    for category in TIME_CATEGORIES:
        assert category in rendered


def test_telemetry_records_correlation_fields_and_redacts_secrets(tmp_path):
    telemetry_instance = BlitzTelemetry(
        "ENG-CORR", "scan", emit_log=False, persist=False
    )
    event = telemetry_instance.record(
        "tool_execution_completed",
        agent_id="a1",
        wave=0,
        execution_id="exec-9",
        evidence_refs=["exec-9"],
        tool="httpx",
        duration_ms=1200,
        success=True,
        authorization="Bearer super-secret-token",
    )
    assert event["engagement_id"] == "ENG-CORR"
    assert event["agent_id"] == "a1"
    assert event["execution_id"] == "exec-9"
    assert event["evidence_refs"] == ["exec-9"]
    assert "super-secret-token" not in str(event)
    assert telemetry_instance.redaction_failed_count == 0
