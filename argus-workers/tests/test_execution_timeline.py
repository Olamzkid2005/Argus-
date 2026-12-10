"""Replayable execution timeline: ordering, identity, interruption, exports.

The journal is the only event store under test. Each test builds real continuity
events through the public writer, then reconstructs a timeline and checks what
the document claims — especially that a missing completion is never rendered as
success.
"""

from __future__ import annotations

import json
import sqlite3
import sys

import pytest

from agent.continuity_repository import (
    EGRESS_DECISION,
    TOOL_COMPLETED,
    SQLiteContinuityJournal,
)
from agent.continuity_session import ContinuitySession, resolve_identity
from agent.execution_timeline import (
    FAILED,
    INCONCLUSIVE,
    NOT_DISPATCHED,
    SUCCEEDED,
    TIMED_OUT,
    build_execution_timeline,
)

ENGAGEMENT = "eng-timeline-test"
CONTINUITY = "RUN-timeline-test"


@pytest.fixture()
def journal(tmp_path):
    store = SQLiteContinuityJournal(str(tmp_path / "timeline.db"))
    yield store
    store.close()


def _session(journal: SQLiteContinuityJournal) -> ContinuitySession:
    return ContinuitySession(resolve_identity(ENGAGEMENT, CONTINUITY), journal)


def _action(continuity: ContinuitySession, tool: str = "nuclei"):
    continuity.record_start(
        objective="assess the API",
        phase="recon",
        target="https://api.test",
        session_id="worker-1",
    )
    continuity.record_plan(
        plan_id="plan-1",
        steps=[{"tool": tool, "arguments": {"target": "https://api.test"}, "source": "llm"}],
        provenance="llm",
        phase="recon",
    )
    action = continuity.issue_action(
        plan_id="plan-1",
        step_index=0,
        tool=tool,
        arguments={"target": "https://api.test"},
        provenance="llm",
        phase="recon",
    )
    continuity.record_tool_started(action, phase="recon")
    return action


def _egress(
    journal, action_id: str, execution_id: str, decision: str = "allow", index: int = 0
):
    return journal.append(
        ENGAGEMENT,
        EGRESS_DECISION,
        phase="recon",
        action_id=action_id,
        tool="aee_execute_script",
        payload={
            "host": "api.test",
            "port": 443,
            "protocol": "https",
            "decision": decision,
            "reason": "authorized" if decision == "allow" else "not authorized",
            "resolved_ips": ["93.184.216.34"],
            "connected_ip": "93.184.216.34" if decision == "allow" else "",
            "execution_id": execution_id,
        },
        idempotency_key=f"egress:{execution_id}:{index}",
    )


def test_timeline_is_chronological_and_event_ids_are_stable(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
        duration_ms=1200,
        exit_code=0,
    )
    continuity.record_end(outcome="completed", reason="done")

    first = build_execution_timeline(ENGAGEMENT, journal)
    second = build_execution_timeline(ENGAGEMENT, journal)

    assert first.to_dict() == second.to_dict()
    assert [event["sequence"] for event in first.events] == list(
        range(1, len(first.events) + 1)
    )
    assert len({event["event_id"] for event in first.events}) == len(first.events)
    assert first.history_complete is True
    assert first.ordering_verified is True
    assert first.engagement_status == "completed"
    assert first.actions[0].status == SUCCEEDED
    assert first.actions[0].to_dict()["duration_ms"] == 1200
    assert first.actions[0].to_dict()["exit_code"] == 0


def test_idempotent_appends_keep_one_event_and_one_identity(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_started(action)  # retry of the same dispatch
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
    )
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert len(journal.events(ENGAGEMENT, event_types=["tool_started"])) == 1
    assert len(journal.events(ENGAGEMENT, event_types=["tool_completed"])) == 1
    assert len(timeline.events) == len(journal.events(ENGAGEMENT))
    assert timeline.actions[0].status == SUCCEEDED


def test_dispatched_action_without_completion_is_inconclusive(journal):
    continuity = _session(journal)
    _action(continuity)

    timeline = build_execution_timeline(ENGAGEMENT, journal)
    action = timeline.actions[0]

    assert action.status == INCONCLUSIVE
    assert "without a completion" in action.status_reason
    assert timeline.summary["inconclusive"] == 1
    assert timeline.summary["succeeded"] == 0
    assert "inconclusive" in timeline.to_markdown().lower()
    assert timeline.engagement_status == "open"


def test_completion_without_a_boolean_outcome_is_not_success(journal):
    continuity = _session(journal)
    action = _action(continuity)
    # A raw completion with no success field: the timeline must not coerce it.
    journal.append(
        ENGAGEMENT,
        TOOL_COMPLETED,
        action_id=action.action_id,
        tool="nuclei",
        payload={"summary": "worker died while writing the result"},
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert timeline.actions[0].status == INCONCLUSIVE
    assert "boolean" in timeline.actions[0].status_reason
    assert timeline.summary["succeeded"] == 0


def test_ambiguous_action_is_inconclusive_not_failed_or_successful(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_ambiguous(
        action_id=action.action_id,
        tool="nuclei",
        reason="worker restarted before the result was recorded",
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert timeline.actions[0].status == INCONCLUSIVE
    assert "restarted" in timeline.actions[0].status_reason
    assert timeline.summary["failed"] == 0


def test_a_failed_execution_is_failed_with_its_error(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=False,
        summary="connection refused",
        error="connection refused",
        duration_ms=50,
        exit_code=1,
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)
    action_view = timeline.actions[0]

    assert action_view.status == FAILED
    assert "connection refused" in action_view.status_reason
    assert action_view.to_dict()["exit_code"] == 1


def test_a_timeout_is_never_recorded_as_success(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="timed out",
        duration_ms=30000,
        timed_out=True,
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert timeline.actions[0].status == TIMED_OUT
    assert timeline.actions[0].completion["payload"]["success"] is False


def test_different_observation_batches_are_not_collapsed_by_index(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_observations(
        action.action_id, [{"kind": "finding", "value": "first"}]
    )
    continuity.record_observations(
        action.action_id, [{"kind": "finding", "value": "second"}]
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)
    values = [
        observation["payload"]["value"]
        for observation in timeline.actions[0].observations
    ]

    assert values == ["first", "second"]


def test_proxy_decisions_correlate_with_the_tool_execution(journal):
    continuity = _session(journal)
    action = _action(continuity)
    _egress(journal, action.action_id, "exec-123", "allow")
    _egress(journal, action.action_id, "exec-123", "deny", index=1)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="aee_execute_script",
        success=False,
        summary="script handled a denied destination",
        execution_id="exec-123",
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)
    action_view = timeline.actions[0]

    assert len(action_view.egress) == 2
    assert [item["payload"]["decision"] for item in action_view.egress] == [
        "allow",
        "deny",
    ]
    assert timeline.summary["egress_allowed"] == 1
    assert timeline.summary["egress_denied"] == 1
    assert "exec-123" in action_view.execution_ids


def test_unattributed_egress_correlates_by_execution_id(journal):
    continuity = _session(journal)
    action = _action(continuity)
    # The manager records broker verdicts after execution, before the driver's
    # observation carries the same execution id back onto the action.
    _egress(journal, "", "exec-xyz", "allow")
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="aee_execute_script",
        success=True,
        summary="ran",
        execution_id="exec-xyz",
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert len(timeline.actions[0].egress) == 1
    assert timeline.unattributed_egress == []


def test_findings_verification_and_evidence_are_attached(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="found BOLA",
        verification={"status": "confirmed", "verifier": "finding_verifier"},
        evidence_refs=[{"kind": "artifact", "path": "artifacts/report.json"}],
    )
    continuity.record_observations(
        action.action_id,
        [
            {
                "kind": "finding",
                "value": "BOLA on /api/users/{id}",
                "severity": "HIGH",
                "endpoint": "https://api.test/api/users/1",
                "evidence_refs": [{"kind": "artifact", "path": "artifacts/report.json"}],
            },
            {
                "kind": "verification",
                "value": json.dumps({"status": "confirmed"}),
            },
        ],
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)
    document = timeline.to_dict()

    assert document["summary"]["findings"] == 1
    assert document["summary"]["verification_records"] == 2
    assert timeline.actions[0].evidence_refs
    markdown = timeline.to_markdown()
    assert "BOLA on /api/users/{id}" in markdown
    assert "Verification decisions" in markdown


def test_pause_resume_and_end_are_part_of_the_history(journal):
    continuity = _session(journal)
    _action(continuity)
    continuity.record_paused(reason="waiting for operator input", phase="recon")
    continuity.record_resumed(
        covered_through_sequence=3, session_id="worker-2", phase="recon"
    )
    continuity.record_resumed(
        covered_through_sequence=3, session_id="worker-2", phase="recon"
    )
    continuity.record_end(outcome="cancelled", reason="operator stopped")

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert len(timeline.pauses) == 1
    assert len(timeline.resumes) == 1
    assert timeline.end is not None
    assert timeline.engagement_status == "cancelled"
    assert len(journal.events(ENGAGEMENT, event_types=["agent_resumed"])) == 1


def test_end_events_are_idempotent_per_closeout_record(journal):
    continuity = _session(journal)
    _action(continuity)

    first = continuity.record_end(outcome="completed", closeout_id="closeout-1")
    retry = continuity.record_end(outcome="completed", closeout_id="closeout-1")
    later = continuity.record_end(
        outcome="failed", reason="a later run failed", closeout_id="closeout-2"
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    # Retrying one closeout record dedupes; a different record is a real end.
    assert retry.sequence == first.sequence
    assert later.sequence > first.sequence
    assert len(journal.events(ENGAGEMENT, event_types=["agent_completed"])) == 2
    assert timeline.engagement_status == "failed"


def test_history_survives_a_new_journal_handle(journal, tmp_path):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
    )
    before = build_execution_timeline(ENGAGEMENT, journal).to_dict()
    journal.close()

    reopened = SQLiteContinuityJournal(str(tmp_path / "timeline.db"))
    try:
        after = build_execution_timeline(ENGAGEMENT, reopened).to_dict()
    finally:
        reopened.close()

    assert after == before
    assert after["summary"]["succeeded"] == 1


def test_a_missing_sequence_is_reported_not_hidden(journal, tmp_path):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
    )
    # Simulate storage damage / a lost append.
    with sqlite3.connect(str(tmp_path / "timeline.db")) as conn:
        conn.execute(
            "DELETE FROM agent_continuity_events WHERE engagement_id = ? AND sequence = 2",
            (ENGAGEMENT,),
        )
        conn.commit()

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert timeline.history_complete is False
    assert any("missing sequence" in problem for problem in timeline.problems)
    assert timeline.to_dict()["history_complete"] is False


def test_exports_are_faithful_and_never_claim_replay(journal):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
        duration_ms=10,
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)
    document = timeline.to_dict()
    parsed = json.loads(timeline.to_json())

    assert document["read_only"] is True
    assert document["replay_performed"] is False
    assert parsed == document
    markdown = timeline.to_markdown()
    for event in document["events"]:
        assert event["event_id"] in markdown
    assert "Inspection only" in markdown


def test_not_dispatched_decision_is_reported_as_such(journal):
    continuity = _session(journal)
    continuity.record_start(
        objective="assess",
        phase="recon",
        target="https://api.test",
        session_id="worker-1",
    )
    continuity.record_plan(
        plan_id="plan-1",
        steps=[{"tool": "nuclei", "arguments": {}, "source": "llm"}],
    )
    continuity.issue_action(
        plan_id="plan-1",
        step_index=0,
        tool="nuclei",
        arguments={},
        provenance="llm",
    )

    timeline = build_execution_timeline(ENGAGEMENT, journal)

    assert timeline.actions[0].status == NOT_DISPATCHED
    assert timeline.summary["not_dispatched"] == 1


def test_cli_empty_json_is_one_parseable_document(tmp_path, capsys, monkeypatch):
    from argparse import Namespace

    from cli.cmd.timeline import cmd_timeline

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "0")
    args = Namespace(
        engagement_id="ENG-empty",
        local=True,
        db=str(tmp_path / "empty-timeline.db"),
        json=True,
        markdown=False,
        output=None,
    )

    assert cmd_timeline(args) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["events"] == []
    assert document["read_only"] is True
    assert document["replay_performed"] is False


def test_cli_timeline_is_read_only(journal, monkeypatch, capsys, tmp_path):
    continuity = _session(journal)
    action = _action(continuity)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool="nuclei",
        success=True,
        summary="clean",
    )
    db_path = str(tmp_path / "timeline.db")
    journal.close()

    from cli.main import main

    monkeypatch.setattr(
        sys,
        "argv",
        ["argus", "timeline", ENGAGEMENT, "--local", "--db", db_path],
    )
    exit_code = main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Inspection only" in captured.out
    assert "agent_started" in captured.out
    assert "does not replay" in captured.out


# --- network request lifecycle ----------------------------------------------


def _network(journal, request_id: str, phase: str, **payload):
    return journal.append(
        ENGAGEMENT,
        "network_request",
        phase=phase,
        action_id="action-net",
        tool="web_scanner",
        payload={"network_request_id": request_id, **payload},
    )


class TestNetworkRequestLifecycle:
    """A request is only complete when a terminal step says so."""

    def test_attempted_without_terminal_result_is_inconclusive(self, journal):
        _network(journal, "req-1", "attempted", host="api.test", port=443)

        timeline = build_execution_timeline(ENGAGEMENT, journal)

        assert timeline.network_requests[0]["status"] == INCONCLUSIVE
        assert timeline.summary["network_incomplete"] == 1

    def test_allowed_without_terminal_result_is_inconclusive(self, journal):
        _network(journal, "req-1", "attempted", host="api.test", port=443)
        _network(
            journal, "req-1", "allowed", host="api.test", port=443, decision="allow"
        )

        timeline = build_execution_timeline(ENGAGEMENT, journal)

        assert timeline.network_requests[0]["status"] == INCONCLUSIVE
        assert timeline.network_requests[0]["decision"] == "allow"

    def test_completed_lifecycle_is_completed(self, journal):
        _network(journal, "req-1", "attempted", host="api.test", port=443)
        _network(
            journal, "req-1", "allowed", host="api.test", port=443, decision="allow"
        )
        _network(
            journal,
            "req-1",
            "completed",
            host="api.test",
            port=443,
            outcome="response_received",
            status_code=200,
        )

        timeline = build_execution_timeline(ENGAGEMENT, journal)

        item = timeline.network_requests[0]
        assert item["status"] == "completed"
        assert item["status_code"] == 200
        assert timeline.summary["network_incomplete"] == 0

    def test_denied_request_is_denied(self, journal):
        _network(journal, "req-1", "attempted", host="api.test", port=443)
        _network(
            journal, "req-1", "denied", host="api.test", port=443, decision="deny"
        )

        timeline = build_execution_timeline(ENGAGEMENT, journal)

        assert timeline.network_requests[0]["status"] == "denied"
        assert timeline.summary["network_denied"] == 1

    def test_legacy_egress_with_the_same_identity_is_deduplicated(self, journal):
        continuity = _session(journal)
        action = _action(continuity)
        # The legacy AEE verdict and its network_request counterpart are one
        # logical connection and must not be counted twice.
        journal.append(
            ENGAGEMENT,
            EGRESS_DECISION,
            phase="recon",
            action_id=action.action_id,
            tool="aee_execute_script",
            payload={
                "host": "api.test",
                "port": 443,
                "protocol": "https",
                "decision": "allow",
                "reason": "authorized",
                "network_request_id": "shared-id",
            },
        )
        _network(
            journal, "shared-id", "allowed", host="api.test", port=443, decision="allow"
        )
        _network(
            journal,
            "shared-id",
            "completed",
            host="api.test",
            port=443,
            outcome="connected",
        )

        timeline = build_execution_timeline(ENGAGEMENT, journal)

        assert len(timeline.actions[0].egress) == 0
        assert len(timeline.network_requests) == 1
        assert timeline.summary["egress_decisions"] == 0

    def test_building_the_timeline_does_not_mutate_the_journal(self, journal):
        _network(journal, "req-1", "attempted", host="api.test", port=443)
        before = len(journal.events(ENGAGEMENT))

        build_execution_timeline(ENGAGEMENT, journal)

        assert len(journal.events(ENGAGEMENT)) == before
