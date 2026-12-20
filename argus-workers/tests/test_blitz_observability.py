"""Stage A observability tests: attribution, persistence, redaction, timeline."""

from __future__ import annotations

import json
from pathlib import Path

from agent.blitz.telemetry import (
    BlitzTelemetry,
    build_execution_timeline,
    default_artifact_dir,
    load_events,
    render_execution_analysis,
)
from agent.continuity_repository import SQLiteContinuityJournal

ENG = "ENG-OBS-001"
PHASE = "scan"


def _telemetry(tmp_path: Path, times: list[float] | None = None):
    journal = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    clock = (lambda: times.pop(0)) if times is not None else (lambda: 1_700_000_000.0)
    return BlitzTelemetry(ENG, PHASE, journal=journal, clock=clock), journal


def test_every_event_is_attributed_and_survives_persistence_and_reload(tmp_path):
    times = [
        1000.0,
        1000.0,
        1000.5,
        1001.0,
        1002.0,
        1003.0,
        1004.0,
        1005.0,
        1006.0,
        1006.0,
        1006.0,
        1006.0,
        1006.0,
    ]
    telemetry, journal = _telemetry(tmp_path, times)
    telemetry.record("blitz_started", target="https://target.test", limits={"max_agents_per_phase": 6})
    telemetry.record(
        "tool_eligibility",
        registered_tools=["httpx"],
        available_tools=["httpx"],
        eligible_tools=["httpx"],
        skipped_tools=[],
        missing_tools=[],
    )
    telemetry.record("wave_started", wave=0, agents=1, agent_ids=["a1"])
    telemetry.record(
        "agent_created",
        agent_id="a1",
        wave=0,
        role="Services Analyst",
        objective="Map exposed services",
        eligible_tools=["httpx"],
    )
    telemetry.record("agent_started", agent_id="a1", wave=0, role="Services Analyst", objective="Map services")
    telemetry.record("tool_selected", agent_id="a1", wave=0, tool="httpx", fingerprint="fp-1")
    telemetry.record(
        "tool_execution_started",
        agent_id="a1",
        wave=0,
        tool="httpx",
        fingerprint="fp-1",
    )
    telemetry.record(
        "tool_execution_completed",
        agent_id="a1",
        wave=0,
        tool="httpx",
        execution_id="exec-real-1",
        evidence_refs=["exec-real-1"],
        fingerprint="fp-1",
        success=True,
        status="success",
        duration_ms=120,
        findings=1,
    )
    telemetry.record(
        "agent_progress",
        agent_id="a1",
        wave=0,
        meaningful=True,
        kind="new_endpoint",
        state="PROGRESSING",
    )
    telemetry.record(
        "finding_accepted",
        agent_id="a1",
        wave=0,
        execution_id="exec-real-1",
        evidence_refs=["exec-real-1"],
        title="Exposed admin panel",
        type="EXPOSURE",
    )
    telemetry.record("agent_completed", agent_id="a1", wave=0, role="Services Analyst", state="COMPLETED")
    telemetry.record("objective_completed", agent_id="a1", wave=0, objective="Map services", state="completed")
    telemetry.record("blitz_completed", agents=1, waves=1, findings=1, duration_ms=6000)
    assert telemetry.persisted_count == 13

    # Reload with a brand-new journal object on the same SQLite file.
    reopened = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    events, meta = load_events(ENG, phase=PHASE, journal=reopened)
    assert meta["available"] is True
    assert meta["journal_backend"] == "sqlite"
    assert len(events) == 13
    assert {event["engagement_id"] for event in events} == {ENG}
    assert {event["phase"] for event in events} == {PHASE}
    assert all(event["timestamp"] for event in events)
    tool_completed = next(event for event in events if event["event"] == "tool_execution_completed")
    assert tool_completed["agent_id"] == "a1"
    assert tool_completed["wave"] == 0
    assert tool_completed["execution_id"] == "exec-real-1"
    assert tool_completed["evidence_refs"] == ["exec-real-1"]
    assert tool_completed["duration_ms"] == 120
    assert tool_completed["status"] == "success"
    assert tool_completed["findings"] == 1
    assert events[0]["event"] == "blitz_started"
    assert events[-1]["event"] == "blitz_completed"

    timeline = build_execution_timeline(ENG, phase=PHASE, journal=reopened)
    assert timeline["event_count"] == 13
    assert timeline["source"] == "continuity_journal"
    assert timeline["read_only"] is True
    assert timeline["replay_performed"] is False
    analysis = timeline["analysis"]
    assert analysis["tools"]["selected"] == ["httpx"]
    assert analysis["tools"]["executed"] == ["httpx"]
    assert analysis["tools"]["eligible_executed"] == ["httpx"]
    assert analysis["tools"]["utilization"] == 1.0
    assert analysis["agents"]["a1"]["tools_executed"] == 1
    assert analysis["agents"]["a1"]["findings"] == 1
    assert analysis["agents"]["a1"]["progress_updates"] >= 1
    assert analysis["agents"]["a1"]["final_state"] == "COMPLETED"
    assert analysis["evidence"]["attributed_execution_ids"] == ["exec-real-1"]
    assert analysis["evidence"]["tool_events_with_execution_id"] == 1
    assert analysis["evidence"]["tool_execution_events"] == 1
    assert analysis["evidence"]["completeness"] == 1.0
    assert analysis["duration_seconds"] == 6.0

    # Artifacts are generated from the authoritative recorded events.
    artifacts = telemetry.write_artifacts(tmp_path / "artifacts", timeline=timeline)
    timeline_path = Path(artifacts["timeline"])
    analysis_path = Path(artifacts["analysis"])
    assert timeline_path.name == "execution-timeline.json"
    assert analysis_path.name == "execution-analysis.md"
    document = json.loads(timeline_path.read_text(encoding="utf-8"))
    assert document["event_count"] == 13
    assert [item["event"] for item in document["events"]] == [item["event"] for item in events]
    markdown = analysis_path.read_text(encoding="utf-8")
    assert "## Tool utilization" in markdown
    assert "## Agent productivity" in markdown
    assert "## Repeated actions" in markdown
    assert "## Errors and limits" in markdown
    assert "## Unresolved objectives" in markdown
    assert "httpx" in markdown
    assert "a1" in markdown


def test_tool_execution_ids_are_never_invented_and_unattributed_are_flagged(tmp_path):
    telemetry, _journal = _telemetry(tmp_path)
    telemetry.record(
        "tool_execution_completed",
        agent_id="a1",
        tool="httpx",
        success=True,
        status="success",
        duration_ms=10,
    )
    telemetry.record(
        "tool_execution_completed",
        agent_id="a1",
        tool="nuclei",
        execution_id="exec-real-2",
        evidence_refs=["exec-real-2"],
        success=True,
        status="success",
        duration_ms=20,
    )
    telemetry.record(
        "tool_execution_completed",
        agent_id="a1",
        tool="katana",
        execution_id="unattributed-a1-0-deadbeef",
        success=True,
        status="success",
        duration_ms=30,
    )
    events, _ = load_events(ENG, phase=PHASE, journal=telemetry._journal)
    timeline = build_execution_timeline(ENG, phase=PHASE, journal=telemetry._journal)
    evidence = timeline["analysis"]["evidence"]
    assert evidence["attributed_execution_ids"] == ["exec-real-2"]
    assert evidence["unattributed_execution_ids"] == ["unattributed-a1-0-deadbeef"]
    assert evidence["tool_events_with_execution_id"] == 1
    assert evidence["tool_execution_events"] == 3
    assert evidence["completeness"] == 0.3333
    # No event gained an execution id it was not given.
    by_tool = {event["tool"]: event for event in events}
    assert by_tool["httpx"]["execution_id"] == ""
    assert by_tool["katana"]["execution_id"].startswith("unattributed-")


def test_secrets_are_redacted_before_persistence_and_in_artifacts(tmp_path):
    telemetry, journal = _telemetry(tmp_path)
    telemetry.record(
        "tool_execution_failed",
        agent_id="a1",
        tool="httpx",
        error=(
            "request failed Authorization: Bearer topsecretvalue123 "
            "password=hunter2hunter2"
        ),
        headers={
            "Authorization": "Bearer supersecretvalue",
            "Cookie": "sessionid=secretcookievalue",
            "X-Api-Key": "sk-secretapikey123456",
        },
        token="tok_abcdefghijklmno",
        nested={"client_secret": "clientsecretvalue123"},
        tokens_used=1234,
        input_tokens=456,
    )
    local = telemetry.events()[0]
    serialized_local = json.dumps(local)
    for secret in (
        "topsecretvalue123",
        "hunter2hunter2",
        "supersecretvalue",
        "secretcookievalue",
        "sk-secretapikey123456",
        "tok_abcdefghijklmno",
        "clientsecretvalue123",
    ):
        assert secret not in serialized_local
    assert local["tokens_used"] == 1234
    assert local["input_tokens"] == 456
    assert local["headers"]["Authorization"] == "[REDACTED]"
    assert local["headers"]["Cookie"] == "[REDACTED]"
    assert local["token"] == "[REDACTED]"
    assert local["nested"]["client_secret"] == "[REDACTED]"

    rows = journal.events(ENG, event_types=["blitz_event"])
    assert len(rows) == 1
    persisted = json.dumps(rows[0].to_dict())
    for secret in (
        "topsecretvalue123",
        "hunter2hunter2",
        "supersecretvalue",
        "secretcookievalue",
        "sk-secretapikey123456",
        "tok_abcdefghijklmno",
        "clientsecretvalue123",
    ):
        assert secret not in persisted
    assert rows[0].payload["event"] == "tool_execution_failed"

    artifacts = telemetry.write_artifacts(tmp_path / "artifacts")
    for path in artifacts.values():
        text = Path(path).read_text(encoding="utf-8")
        for secret in ("topsecretvalue123", "supersecretvalue", "secretcookievalue"):
            assert secret not in text


def test_redaction_failure_omits_payload_and_refuses_persistence(monkeypatch, tmp_path):
    import agent.blitz.telemetry as telemetry_module

    def broken(value):
        raise RuntimeError("redactor unavailable")

    monkeypatch.setattr(telemetry_module, "_redact_value", broken)
    telemetry, journal = _telemetry(tmp_path)
    event = telemetry.record(
        "tool_execution_failed",
        agent_id="a1",
        tool="httpx",
        error="Authorization: Bearer topsecretvalue123",
        token="tok_secret_value",
        headers={"Authorization": "Bearer supersecretvalue"},
    )
    assert event.get("redaction_failed") is True
    serialized = json.dumps(telemetry.events())
    for secret in ("topsecretvalue123", "tok_secret_value", "supersecretvalue"):
        assert secret not in serialized
    assert telemetry.persisted_count == 0
    assert telemetry.redaction_failed_count == 1
    assert journal.events(ENG, event_types=["blitz_event"]) == []


def test_timeline_never_claims_durable_persistence_when_disabled(tmp_path):
    telemetry = BlitzTelemetry(ENG, PHASE, persist=False)
    telemetry.record("blitz_started", target="https://target.test")
    telemetry.record("tool_execution_completed", tool="httpx", success=True)
    timeline = telemetry.timeline()
    assert timeline["source"] == "memory_fallback"
    assert timeline["persistence"]["available"] is False
    markdown = render_execution_analysis(timeline)
    assert "in-memory fallback" in markdown
    assert "did not survive a restart" in markdown


def test_timeline_for_unknown_engagement_is_empty_not_fabricated(tmp_path):
    journal = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    events, meta = load_events("ENG-NONE", journal=journal)
    assert events == []
    assert meta["available"] is True
    timeline = build_execution_timeline("ENG-NONE", journal=journal)
    assert timeline["event_count"] == 0
    assert timeline["analysis"]["tools"]["executed"] == []
    assert timeline["analysis"]["evidence"]["attributed_execution_ids"] == []


def test_unverified_rate_is_unavailable_not_zero(tmp_path):
    telemetry = BlitzTelemetry(ENG, PHASE, persist=False, emit_log=False)
    telemetry.record("blitz_started", timestamp=100.0)
    telemetry.record("tool_execution_completed", tool="httpx", success=True, timestamp=160.0)
    analysis = telemetry.timeline()["analysis"]
    assert analysis["productivity"]["verified_discoveries"] == 0
    assert analysis["productivity"]["verified_discoveries_per_minute"] is None


def test_default_artifact_dir_rejects_traversal(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_BLITZ_ARTIFACT_DIR", str(tmp_path))
    path = default_artifact_dir("..", "../../escape")
    assert path.resolve().is_relative_to(tmp_path.resolve())
    assert ".." not in path.parts
