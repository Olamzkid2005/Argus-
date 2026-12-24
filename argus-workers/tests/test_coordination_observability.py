"""Read-only observability projections over authoritative coordination state."""

from __future__ import annotations

import argparse
import json

import pytest

from coordination.models import AssistanceStatus, TaskStatus
from coordination.observability import CoordinationObservability
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)


@pytest.fixture()
def harness(tmp_path):
    h = make_harness(tmp_path)
    yield h
    h.close()


def _seed_state(harness):
    team = standard_team(harness)
    assign_standard_team(harness, team)
    api = harness.api
    commander = team["commander"]

    directive = api.publish_announcement(
        commander,
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Assess web application",
        content="Focus on authentication",
        priority=10,
        requires_ack=True,
    )
    discovery_announcement = api.publish_announcement(
        team["recon"],
        announcement_type="NEW_DISCOVERY",
        title="Login page found",
        content="GET /login returns a login form",
        priority=5,
    )
    api.acknowledge_announcement(team["recon"], directive["announcement_id"])

    finding_id = harness.add_finding()
    note = api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        knowledge_type="ENDPOINT",
        title="Exposed login endpoint",
        content="GET /login returns an HTML form",
        evidence_refs=[finding_id],
        target="https://app.example.com/login",
        confidence=0.8,
        relevance=0.9,
    )

    root, _ = api.create_subtask(
        commander,
        title="Assess authentication",
        description="Map the authentication flow",
        objective_id="obj-auth",
        required_capabilities=["recon"],
        completion_conditions=[
            {"type": "field_required", "field": "deliverable_summary"}
        ],
    )
    root_claim = api.claim_subtask(team["recon"], task_id=root["task_id"])
    assert root_claim is not None

    child, _ = api.create_subtask(
        commander,
        title="Follow-up API checks",
        parent_task_id=root["task_id"],
        required_capabilities=["api"],
        dependencies=[root["task_id"]],
    )
    assert child["status"] == TaskStatus.BLOCKED.value

    root_submit = api.submit_landed_work(
        team["recon"],
        root["task_id"],
        root_claim["claim_token"],
        deliverable_summary="authentication flow mapped",
        structured_output={
            "status": "completed",
            "conclusion": "no_finding",
            "summary": "authentication flow mapped",
            "actions": [
                {
                    "action_id": "root-assessment-1",
                    "tool": "recon",
                    "outcome": "completed",
                    "evidence_refs": [finding_id],
                }
            ],
            "findings": [],
        },
        evidence_refs=[finding_id],
    )
    assert root_submit["accepted"] is True

    child_ready = harness.store.get_task(child["task_id"], engagement_id=harness.engagement_id)
    assert child_ready["status"] == TaskStatus.READY.value
    child_claim = api.claim_subtask(team["api"], task_id=child["task_id"])
    assert child_claim is not None

    blocked_root, _ = api.create_subtask(
        commander,
        title="Blocked objective",
        objective_id="obj-blocked",
        dependencies=[child["task_id"]],
    )
    assert blocked_root["status"] == TaskStatus.BLOCKED.value

    rejected_task, _ = api.create_subtask(
        team["web"],
        title="Needs evidence",
        required_capabilities=["web"],
        required_evidence=1,
        required_deliverables=["findings"],
        completion_conditions=[{"type": "min_evidence", "count": 1}],
    )
    rejected_claim = api.claim_subtask(team["web"], task_id=rejected_task["task_id"])
    assert rejected_claim is not None
    rejected_submit = api.submit_landed_work(
        team["web"],
        rejected_task["task_id"],
        rejected_claim["claim_token"],
        deliverable_summary="completed without evidence",
    )
    assert rejected_submit["accepted"] is False
    assert rejected_submit["task"]["status"] == TaskStatus.REJECTED.value

    assist_task, _ = api.create_subtask(
        team["api"],
        title="Inspect session handling",
        required_capabilities=["api"],
    )
    assist_claim = api.claim_subtask(team["api"], task_id=assist_task["task_id"])
    assert assist_claim is not None
    assistance = api.request_task_assistance(
        team["api"],
        assist_task["task_id"],
        assist_claim["claim_token"],
        required_capability="infra",
        description="Need infrastructure specialist for session store",
    )
    assert assistance["request"]["status"] == AssistanceStatus.OPEN.value
    follow_up = assistance["follow_up_task"]

    recover_task, _ = api.create_subtask(
        team["infra"],
        title="Recoverable task",
        required_capabilities=["infra"],
        max_retries=1,
    )
    recover_claim_one = api.claim_subtask(team["infra"], task_id=recover_task["task_id"])
    assert recover_claim_one is not None
    recovered = harness.store.force_recover_task(
        task_id=recover_task["task_id"],
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        reason="stagnant",
        allow_retry=True,
    )
    assert recovered["status"] == TaskStatus.READY.value
    recover_claim_two = api.claim_subtask(team["infra"], task_id=recover_task["task_id"])
    assert recover_claim_two is not None
    failed = harness.store.force_recover_task(
        task_id=recover_task["task_id"],
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        reason="stagnant_again",
        allow_retry=True,
    )
    assert failed["status"] == TaskStatus.FAILED.value

    return {
        "team": team,
        "directive": directive,
        "discovery_announcement": discovery_announcement,
        "note": note,
        "finding_id": finding_id,
        "root": root,
        "root_claim": root_claim,
        "child": child,
        "child_claim": child_claim,
        "blocked_root": blocked_root,
        "rejected_task": rejected_task,
        "rejected_claim": rejected_claim,
        "assist_task": assist_task,
        "assist_claim": assist_claim,
        "assistance": assistance,
        "follow_up": follow_up,
        "recover_task": recover_task,
    }


def _by_id(rows):
    return {str(row["task_id"]): row for row in rows}


def test_overview_agents_coordination_and_task_details_reflect_api_state(harness):
    state = _seed_state(harness)
    obs = CoordinationObservability(harness.store)
    engagement_id = harness.engagement_id

    harness.advance(30)
    harness.api.publish_agent_heartbeat(
        state["team"]["recon"],
        resource_usage={"cpu_seconds": 12, "llm_calls": 2},
    )
    harness.store.record_agent_failure(engagement_id, "recon-agent")
    harness.store.record_agent_retry(engagement_id, "recon-agent")
    harness.store.set_agent_cancellation(engagement_id, "recon-agent", "requested")

    # ── overview ───────────────────────────────────────────────────────────
    overview = obs.overview(engagement_id)
    counts = overview["task_counts"]
    assert counts["ACCEPTED"] == 1
    assert counts["RUNNING"] == 1
    assert counts["WAITING"] == 1
    assert counts["BLOCKED"] == 1
    assert counts["REJECTED"] == 1
    assert counts["READY"] == 1
    assert counts["FAILED"] == 1
    assert counts["SUBMITTED"] == 0
    assert sum(counts.values()) == 7

    assert overview["coverage"]["accepted"] == 1
    assert overview["coverage"]["total"] == 7
    assert overview["coverage"]["pct"] == pytest.approx(100.0 / 7, abs=0.01)

    expected_root_ids = {
        state["root"]["task_id"],
        state["blocked_root"]["task_id"],
        state["rejected_task"]["task_id"],
        state["assist_task"]["task_id"],
        state["recover_task"]["task_id"],
    }
    objectives = _by_id(overview["objectives"])
    assert set(objectives) == expected_root_ids
    assert objectives[state["root"]["task_id"]]["classification"] == "completed"
    assert objectives[state["blocked_root"]["task_id"]]["classification"] == "blocked"
    assert objectives[state["recover_task"]["task_id"]]["classification"] == "blocked"
    assert objectives[state["rejected_task"]["task_id"]]["classification"] == "active"
    assert objectives[state["assist_task"]["task_id"]]["classification"] == "active"

    assert {t["task_id"] for t in overview["ready_tasks"]} == {
        state["follow_up"]["task_id"]
    }
    assert {t["task_id"] for t in overview["blocked_tasks"]} == {
        state["blocked_root"]["task_id"]
    }
    assert {t["task_id"] for t in overview["claimed_tasks"]} == {
        state["child"]["task_id"],
        state["assist_task"]["task_id"],
    }
    assert overview["task_dag"]["nodes"] == 7
    assert overview["task_dag"]["edges"] == 2
    assert overview["task_dag"]["node_count"] == 7
    assert overview["task_dag"]["edge_count"] == 2

    # ── agents ─────────────────────────────────────────────────────────────
    agents = {row["agent_id"]: row for row in obs.agents(engagement_id)}
    assert {
        "commander",
        "recon-agent",
        "web-agent",
        "api-agent",
        "infra-agent",
    } <= set(agents)
    recon = agents["recon-agent"]
    for key in (
        "role",
        "lifecycle_state",
        "current_task_id",
        "last_heartbeat_at",
        "last_progress_at",
        "heartbeat_age",
        "meaningful_progress_age",
        "resource_usage",
        "failure_count",
        "retry_count",
        "cancellation_state",
    ):
        assert key in recon
    assert recon["role"] == "recon"
    assert recon["heartbeat_age"] == pytest.approx(0.0, abs=0.01)
    assert recon["meaningful_progress_age"] == pytest.approx(30.0, abs=0.01)
    assert recon["heartbeat_age"] != pytest.approx(
        recon["meaningful_progress_age"], abs=1.0
    )
    assert recon["resource_usage"]["cpu_seconds"] == 12
    assert recon["resource_usage"]["llm_calls"] == 2
    assert recon["failure_count"] == 1
    assert recon["retry_count"] == 1
    assert recon["cancellation_state"] == "requested"
    assert agents["api-agent"]["current_task_id"] in {
        state["child"]["task_id"],
        state["assist_task"]["task_id"],
    }

    # ── coordination ───────────────────────────────────────────────────────
    coordination = obs.coordination(engagement_id)
    announcements = coordination["announcements"]
    assert announcements["active_count"] == 2
    assert announcements["count"] == 2
    ann_by_id = {item["id"]: item for item in announcements["items"]}
    directive_item = ann_by_id[state["directive"]["announcement_id"]]
    assert directive_item["type"] == "ENGAGEMENT_DIRECTIVE"
    assert directive_item["title"] == "Assess web application"
    assert directive_item["priority"] == 10
    assert directive_item["active"] is True
    assert directive_item["acknowledged_count"] == 1
    discovery_item = ann_by_id[state["discovery_announcement"]["announcement_id"]]
    assert discovery_item["type"] == "NEW_DISCOVERY"
    assert discovery_item["acknowledged_count"] == 0

    assignments = coordination["assignments"]
    assert assignments["active_count"] == 4
    assert assignments["by_agent"] == {
        "recon-agent": 1,
        "web-agent": 1,
        "api-agent": 1,
        "infra-agent": 1,
    }

    assert coordination["notes"]["DISCOVERY"] == 1
    assert coordination["notes"]["total"] == 1
    assert coordination["tasks"] == {
        "available": 1,
        "claimed": 2,
        "submitted": 0,
        "accepted": 1,
        "rejected": 1,
        "failed": 1,
        "blocked": 1,
    }
    assert coordination["assistance_requests"]["open"] == 1
    assert coordination["assistance_requests"]["open_count"] == 1

    # ── task_details: parent/dependencies/lease/submissions/events ─────────
    root_details = obs.task_details(engagement_id, state["root"]["task_id"])
    assert root_details["parent_task"] is None
    assert root_details["parent"] is None
    assert root_details["objective_id"] == "obj-auth"
    assert root_details["dependencies"] == []
    assert any(
        row["dependent_task_id"] == state["child"]["task_id"]
        for row in root_details["dependents"]
    )
    assert {child["task_id"] for child in root_details["children"]} == {
        state["child"]["task_id"]
    }
    assert len(root_details["submissions"]) == 1
    root_submission = root_details["submissions"][0]
    assert root_submission["acceptance_status"] == "ACCEPTED"
    assert root_submission["reviewer_id"] == "coordination.acceptance"
    assert root_submission["reviewer"] == "coordination.acceptance"
    assert root_submission["rejection_reason"] is None
    assert root_submission["evidence_ref_count"] == 1
    root_event_types = [event["event_type"] for event in root_details["events"]]
    assert "task.created" in root_event_types
    assert "task.claimed" in root_event_types
    assert "task.submitted" in root_event_types
    assert "task.accepted" in root_event_types
    assert "claim_token" not in root_details["task"]

    child_details = obs.task_details(engagement_id, state["child"]["task_id"])
    assert child_details["parent_task"]["task_id"] == state["root"]["task_id"]
    assert child_details["objective_id"] == "obj-auth"
    assert child_details["dependencies"][0]["depends_on_task_id"] == state["root"]["task_id"]
    assert child_details["dependencies"][0]["status"] == "ACCEPTED"
    assert child_details["attempt_count"] == 1
    assert child_details["fencing_version"] >= 1
    assert child_details["lease_expires_at"] is not None
    assert child_details["task"]["status"] == "RUNNING"
    assert child_details["task"]["owner_agent_id"] == "api-agent"
    assert "claim_token" not in child_details["task"]
    assert state["child_claim"]["claim_token"] not in json.dumps(child_details)

    rejected_details = obs.task_details(
        engagement_id, state["rejected_task"]["task_id"]
    )
    assert rejected_details["required_evidence"] == 1
    assert rejected_details["required_deliverables"] == ["findings"]
    assert rejected_details["completion_conditions"] == [
        {"type": "min_evidence", "count": 1}
    ]
    rejected_submission = rejected_details["submissions"][0]
    assert rejected_submission["acceptance_status"] == "REJECTED"
    assert rejected_submission["reviewer_id"] == "coordination.acceptance"
    assert rejected_submission["rejection_reason"]
    assert rejected_submission["evidence_ref_count"] == 0
    assert "task.rejected" in [
        event["event_type"] for event in rejected_details["events"]
    ]

    blocked_details = obs.task_details(
        engagement_id, state["blocked_root"]["task_id"]
    )
    assert blocked_details["parent_task"] is None
    assert blocked_details["dependencies"][0]["depends_on_task_id"] == state["child"]["task_id"]
    assert blocked_details["dependencies"][0]["status"] == "RUNNING"

    # ── markdown ───────────────────────────────────────────────────────────
    markdown = obs.markdown(engagement_id)
    assert markdown.startswith("# Coordination Snapshot")
    assert "## Overview" in markdown
    assert "## Agents" in markdown
    assert "## Coordination" in markdown
    assert "## Timeline" in markdown
    assert "recon-agent" in markdown
    assert "Assess authentication" in markdown
    assert "accepted=1" in markdown
    assert state["child_claim"]["claim_token"] not in markdown


def test_event_timeline_is_ordered_and_reconstructable(harness):
    state = _seed_state(harness)
    obs = CoordinationObservability(harness.store)
    engagement_id = harness.engagement_id

    events = obs.event_timeline(engagement_id)
    assert events
    ids = [event["event_id"] for event in events]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)
    for event in events:
        assert {
            "event_id",
            "event_type",
            "agent_id",
            "task_id",
            "created_at",
            "payload",
        } <= set(event)

    event_types = {event["event_type"] for event in events}
    assert {
        "announcement.published",
        "announcement.acknowledged",
        "assignment.created",
        "note.published",
        "task.created",
        "task.claimed",
        "task.unblocked",
        "task.assistance_requested",
        "task.submitted",
        "task.accepted",
        "task.rejected",
        "task.lease_recovered",
        "task.failed",
    } <= event_types

    # Discovery publication is reconstructable with its note identity.
    assert any(
        event["event_type"] == "note.published"
        and event["payload"].get("note_id") == state["note"]["note_id"]
        for event in events
    )

    # Base task lifecycle ordering is preserved in the event stream.
    root_id = state["root"]["task_id"]
    root_types = [
        event["event_type"] for event in events if event["task_id"] == root_id
    ]
    assert root_types.index("task.created") < root_types.index("task.claimed")
    assert root_types.index("task.claimed") < root_types.index("task.submitted")
    assert root_types.index("task.submitted") < root_types.index("task.accepted")

    # Dependency resolution (task.unblocked) happens after the prerequisite is accepted.
    root_accepted = next(
        event
        for event in events
        if event["task_id"] == root_id and event["event_type"] == "task.accepted"
    )
    child_unblocked = next(
        event
        for event in events
        if event["task_id"] == state["child"]["task_id"]
        and event["event_type"] == "task.unblocked"
    )
    assert child_unblocked["event_id"] > root_accepted["event_id"]
    assert child_unblocked["payload"].get("reason") == "dependencies_accepted"

    # Assistance request links the requesting task to the follow-up task.
    assistance_event = next(
        event
        for event in events
        if event["event_type"] == "task.assistance_requested"
    )
    assert assistance_event["task_id"] == state["assist_task"]["task_id"]
    assert assistance_event["payload"]["required_capability"] == "infra"
    assert (
        assistance_event["payload"]["follow_up_task_id"]
        == state["follow_up"]["task_id"]
    )

    # Recovery then retry exhaustion are both visible via force_recover_task.
    recover_events = [
        event for event in events if event["task_id"] == state["recover_task"]["task_id"]
    ]
    recovered = [
        event
        for event in recover_events
        if event["event_type"] == "task.lease_recovered"
        and event["payload"].get("new_status") == "READY"
    ]
    exhausted = [
        event
        for event in recover_events
        if event["event_type"] == "task.lease_recovered"
        and event["payload"].get("new_status") == "FAILED"
    ]
    assert len(recovered) == 1
    assert len(exhausted) == 1
    assert recovered[0]["event_id"] < exhausted[0]["event_id"]
    assert any(
        event["event_type"] == "task.failed" for event in recover_events
    )

    # Filtering, cursor and bound semantics.
    accepted_only = obs.event_timeline(engagement_id, event_types=["task.accepted"])
    assert accepted_only
    assert all(event["event_type"] == "task.accepted" for event in accepted_only)
    tail = obs.event_timeline(engagement_id, after_event_id=ids[0])
    assert tail
    assert all(event["event_id"] > ids[0] for event in tail)
    assert obs.event_timeline(engagement_id, after_event_id=ids[-1]) == []

    bounded = obs.event_timeline(
        engagement_id, limit=harness.store.limits.max_poll_batch + 50
    )
    assert len(bounded) <= harness.store.limits.max_poll_batch


def test_snapshot_redacts_secrets_and_never_exposes_claim_token(harness):
    team = standard_team(harness)
    assign_standard_team(harness, team)
    api = harness.api
    obs = CoordinationObservability(harness.store)
    engagement_id = harness.engagement_id

    secret = "leak-token"
    note = api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        knowledge_type="ENDPOINT",
        title="Configuration leak",
        content=f"found password={secret} in config",
        target="https://app.example.com/config",
    )
    assert secret not in note["content"]
    assert "[REDACTED]" in note["content"]

    task, _ = api.create_subtask(
        team["commander"],
        title="Sensitive task",
        required_capabilities=["recon"],
    )
    claim = api.claim_subtask(team["recon"], task_id=task["task_id"])
    assert claim is not None
    claim_token = claim["claim_token"]
    assert claim_token

    event_secret = "event-s3cr3t-98765"
    payload_token = "payload-token-should-not-leak"
    api_key_secret = "ABCDEFGH12345678"
    with harness.store._tx(True) as tx:
        harness.store.emit_event(
            tx,
            org_id=harness.org_id,
            engagement_id=engagement_id,
            event_type="test.secret",
            now=harness.clock.now,
            task_id=task["task_id"],
            payload={
                "detail": f"password={event_secret}",
                "claim_token": payload_token,
                "nested": {"api_key": api_key_secret},
            },
        )

    timeline = obs.event_timeline(engagement_id)
    timeline_json = json.dumps(timeline)
    secret_event = next(
        event for event in timeline if event["event_type"] == "test.secret"
    )
    assert "[REDACTED]" in secret_event["payload"]["detail"]
    assert "claim_token" not in secret_event["payload"]
    assert secret not in timeline_json
    assert event_secret not in timeline_json
    assert payload_token not in timeline_json
    assert api_key_secret not in timeline_json
    assert "[REDACTED]" in timeline_json

    snapshot = obs.snapshot(engagement_id)
    snapshot_json = json.dumps(snapshot)
    assert secret not in snapshot_json
    assert event_secret not in snapshot_json
    assert claim_token not in snapshot_json
    assert payload_token not in snapshot_json
    assert api_key_secret not in snapshot_json
    assert "claim_token" not in snapshot_json
    assert "[REDACTED]" in snapshot_json
    snapshot_note = next(
        item for item in snapshot["notes"] if item["note_id"] == note["note_id"]
    )
    assert "[REDACTED]" in snapshot_note["content"]

    details = obs.task_details(engagement_id, task["task_id"])
    details_json = json.dumps(details)
    assert "claim_token" not in details["task"]
    assert "claim_token" not in details_json
    assert claim_token not in details_json
    assert event_secret not in details_json
    assert payload_token not in details_json
    assert api_key_secret not in details_json
    assert "[REDACTED]" in details_json
    assert secret not in details_json

    markdown = obs.markdown(engagement_id)
    assert secret not in markdown
    assert claim_token not in markdown
    assert "## Overview" in markdown


def test_snapshot_reflects_authoritative_store_changes(harness):
    team = standard_team(harness)
    assign_standard_team(harness, team)
    api = harness.api
    obs = CoordinationObservability(harness.store)
    engagement_id = harness.engagement_id

    task, _ = api.create_subtask(
        team["commander"],
        title="Direct-state task",
        required_capabilities=["recon"],
    )
    task_id = task["task_id"]

    before = obs.snapshot(engagement_id)
    assert before["coordination"]["tasks"]["available"] == 1
    assert before["coordination"]["tasks"]["claimed"] == 0
    assert before["overview"]["task_counts"]["READY"] == 1

    claimed = harness.store.claim_task(
        org_id=harness.org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        agent_role="recon",
        capabilities=["recon", "discovery"],
        task_id=task_id,
        now=harness.clock.now,
    )
    assert claimed is not None
    assert claimed["status"] == "RUNNING"

    during = obs.snapshot(engagement_id)
    assert during["coordination"]["tasks"]["claimed"] == 1
    assert during["coordination"]["tasks"]["available"] == 0
    assert during["overview"]["task_counts"]["RUNNING"] == 1
    assert task_id in {
        item["task_id"] for item in during["overview"]["claimed_tasks"]
    }
    recon = next(
        agent for agent in during["agents"] if agent["agent_id"] == "recon-agent"
    )
    assert recon["current_task_id"] == task_id
    assert claimed["claim_token"] not in json.dumps(during)
    assert "claim_token" not in json.dumps(during)

    submission, created = harness.store.submit_landed(
        org_id=harness.org_id,
        engagement_id=engagement_id,
        task_id=task_id,
        agent_id="recon-agent",
        claim_token=claimed["claim_token"],
        deliverable_summary="partial result awaiting review",
        now=harness.clock.now,
    )
    assert created is True
    assert submission["acceptance_status"] == "PENDING"

    after = obs.snapshot(engagement_id)
    assert after["coordination"]["tasks"]["submitted"] == 1
    assert after["overview"]["task_counts"]["SUBMITTED"] == 1
    details = obs.task_details(engagement_id, task_id)
    assert details["task"]["status"] == "SUBMITTED"
    assert details["submissions"][0]["acceptance_status"] == "PENDING"
    assert details["submissions"][0]["evidence_ref_count"] == 0
    assert claimed["claim_token"] not in json.dumps(after)
    assert claimed["claim_token"] not in json.dumps(details)


def test_operator_cli_coordination_view_reflects_authoritative_state(harness, capsys):
    from cli.cmd.coordination import cmd_coordination

    _seed_state(harness)
    args = argparse.Namespace(
        engagement_id=harness.engagement_id,
        json=True,
        markdown=False,
        output=None,
        db=harness.db_path,
        dsn=None,
    )
    assert cmd_coordination(args) == 0
    rendered = capsys.readouterr().out
    payload = json.loads(rendered)
    assert payload["engagement_id"] == harness.engagement_id
    assert sum(payload["overview"]["task_counts"].values()) >= 1
    assert payload["agents"]
    assert "coordination" in payload
    assert "timeline" in payload
    assert payload["overview"]["task_dag"]["nodes"] >= 1

    # The rendered view is the same authoritative projection the backend exposes.
    store_snapshot = CoordinationObservability(harness.store).snapshot(
        harness.engagement_id
    )
    assert payload["overview"]["task_counts"] == store_snapshot["overview"]["task_counts"]
    assert payload["coordination"]["notes"] == store_snapshot["coordination"]["notes"]
    assert payload["events"] == store_snapshot["events"]

    markdown_args = argparse.Namespace(
        engagement_id=harness.engagement_id,
        json=False,
        markdown=True,
        output=None,
        db=harness.db_path,
        dsn=None,
    )
    assert cmd_coordination(markdown_args) == 0
    rendered_markdown = capsys.readouterr().out
    assert harness.engagement_id in rendered_markdown
    assert "Coordination" in rendered_markdown or "coordination" in rendered_markdown
