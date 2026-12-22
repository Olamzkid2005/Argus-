"""Typed coordination API behaviour: identity, authorization, isolation, domains.

These tests exercise the real SQLite coordination stack through
:class:`coordination.api.CoordinationAPI`. Identity is always derived from the
runtime context, authorization is split between reads/mutations and commander
authority, and every engagement boundary is enforced on the typed API.
"""

from __future__ import annotations

import inspect
import sqlite3
from dataclasses import replace
from typing import Any

import pytest

from coordination.api import CoordinationAPI
from coordination.errors import (
    ClaimLostError,
    CoordinationAuthorizationError,
    CoordinationValidationError,
    IdentityError,
    LeaseExpiredError,
    TaskNotFoundError,
)
from coordination.identity import agent_context_from_runtime, verify_context
from coordination.models import AgentContext, ResourceLimits, TaskStatus
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)

COMMANDER_ONLY_ANNOUNCEMENTS = (
    "ENGAGEMENT_DIRECTIVE",
    "OBJECTIVE_CREATED",
    "PRIORITY_CHANGED",
    "SCOPE_UPDATED",
    "INVESTIGATION_REPLANNED",
    "POLICY_UPDATE",
)
AGENT_ANNOUNCEMENTS = (
    "NEW_DISCOVERY",
    "TEAM_UPDATE",
    "INVESTIGATION_BLOCKER",
)

MUTATING_API_METHODS = frozenset(
    {
        "acknowledge_announcement",
        "publish_announcement",
        "supersede_announcement",
        "create_assignment",
        "reallocate_assignment",
        "release_assignment",
        "publish_note",
        "supersede_note",
        "mark_note_stale",
        "claim_subtask",
        "renew_task_lease",
        "release_task",
        "create_subtask",
        "update_task_progress",
        "report_task_blocker",
        "request_task_assistance",
        "submit_landed_work",
        "review_submission",
        "publish_agent_heartbeat",
        "poll_events",
        "cancel_task",
        "set_task_priority",
        "add_task_dependency",
        "recover_expired_leases",
        "expire_assignments",
    }
)

#: Methods where ``agent_id`` names the *target* of a commander-issued
#: assignment, not the caller's identity. Identity still comes from ``ctx``.
ASSIGNMENT_TARGET_METHODS = frozenset({"create_assignment", "reallocate_assignment"})


@pytest.fixture()
def harness(tmp_path):
    h = make_harness(tmp_path)
    try:
        yield h
    finally:
        h.close()


def _team(harness: Any) -> dict[str, AgentContext]:
    team = standard_team(harness)
    assign_standard_team(harness, team)
    return team


def _finding_count(db_path: str, engagement_id: str) -> int:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def _finding_row(db_path: str, finding_id: str) -> dict[str, Any]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT id, engagement_id, status, verified FROM findings WHERE id = ?",
            (finding_id,),
        ).fetchone()
        assert row is not None
        return dict(row)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Trusted runtime identity + provenance
# ---------------------------------------------------------------------------


def test_agent_context_from_runtime_builds_context_from_registry(harness):
    harness.store.register_agent(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        agent_id="raw-agent",
        role="recon",
        capabilities=["RECON", "Discovery"],
        is_commander=False,
        session_id="registered-session",
    )

    ctx = agent_context_from_runtime(
        harness.store,
        agent_id="raw-agent",
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        session_id="caller-session",
    )
    assert ctx.agent_id == "raw-agent"
    assert ctx.role == "recon"
    assert ctx.org_id == harness.org_id
    assert ctx.engagement_id == harness.engagement_id
    assert ctx.capabilities == ("recon", "discovery")
    assert ctx.is_commander is False
    assert ctx.identity_source == "runtime"
    assert ctx.session_id == "caller-session"

    fallback_session = agent_context_from_runtime(
        harness.store,
        agent_id="raw-agent",
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
    )
    assert fallback_session.session_id == "registered-session"

    with pytest.raises(IdentityError):
        agent_context_from_runtime(
            harness.store,
            agent_id="raw-agent",
            org_id="00000000-0000-0000-0000-000000000099",
            engagement_id=harness.engagement_id,
        )
    with pytest.raises(IdentityError):
        agent_context_from_runtime(
            harness.store,
            agent_id="ghost-agent",
            org_id=harness.org_id,
            engagement_id=harness.engagement_id,
        )


def test_forged_contexts_are_rejected_and_audited(harness):
    team = _team(harness)
    base = team["recon"]
    forged_contexts = [
        replace(base, role="commander"),
        replace(base, capabilities=base.capabilities + ("api",)),
        replace(base, is_commander=True),
        replace(base, identity_source="tool"),
    ]

    for forged in forged_contexts:
        with pytest.raises(IdentityError):
            verify_context(harness.store, forged)
        with pytest.raises(IdentityError):
            harness.api.publish_note(
                forged,
                note_type="OBSERVATION",
                title="Forged identity",
                content="must be rejected",
            )

    events = harness.store.read_events(
        harness.engagement_id,
        event_types=["security.rejection"],
        limit=200,
    )
    assert len(events) == len(forged_contexts)
    assert all(event["payload"].get("code") == "identity.rejected" for event in events)


def test_mutating_api_signatures_cannot_supply_caller_identity(harness):
    public_methods = {
        name for name, _ in inspect.getmembers(CoordinationAPI, inspect.isfunction)
        if not name.startswith("_")
    }
    assert public_methods >= MUTATING_API_METHODS

    forbidden = {"author_id", "created_by_agent_id", "owner_agent_id"}
    for method_name in MUTATING_API_METHODS:
        params = inspect.signature(getattr(CoordinationAPI, method_name)).parameters
        assert "ctx" in params, f"{method_name} must take a trusted ctx"
        assert forbidden.isdisjoint(params), (
            f"{method_name} exposes caller identity parameter(s): "
            f"{forbidden.intersection(params)}"
        )
        if method_name in ASSIGNMENT_TARGET_METHODS:
            # ``agent_id`` is the assignment target chosen by the commander;
            # the actor is still derived from ``ctx``.
            assert "agent_id" in params
        else:
            assert "agent_id" not in params, (
                f"{method_name} exposes an agent_id parameter"
            )

    team = _team(harness)
    with pytest.raises(TypeError):
        harness.api.publish_note(
            team["web"],
            note_type="OBSERVATION",
            title="Spoofed author",
            content="identity field as keyword",
            agent_id=team["recon"].agent_id,
        )
    note = harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="Trusted provenance",
        content="published with runtime identity",
        knowledge_type="OBSERVATION",
    )
    assert note["provenance"]["source_agent"] == team["web"].agent_id
    assert note["author_agent_id"] == team["web"].agent_id


# ---------------------------------------------------------------------------
# 2. Authorization: reads vs mutations, lifecycle, assignments, leases
# ---------------------------------------------------------------------------


def test_unregistered_terminated_and_cancelled_agents_are_restricted(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]

    unregistered = AgentContext(
        agent_id="ghost-agent",
        role="recon",
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        capabilities=("recon",),
        identity_source="runtime",
    )
    with pytest.raises(IdentityError):
        api.read_notes(unregistered)
    with pytest.raises(IdentityError):
        api.publish_note(
            unregistered,
            note_type="OBSERVATION",
            title="Ghost note",
            content="must be rejected",
        )

    terminated_ctx = harness.add_agent("term-agent", "recon", ["recon"])
    api.create_assignment(
        commander,
        agent_id=terminated_ctx.agent_id,
        responsibility="Termination test",
    )
    harness.store.set_agent_lifecycle(
        harness.engagement_id, terminated_ctx.agent_id, "TERMINATING"
    )
    with pytest.raises(CoordinationAuthorizationError):
        api.publish_note(
            terminated_ctx,
            note_type="OBSERVATION",
            title="Terminating note",
            content="must be rejected",
        )
    with pytest.raises(CoordinationAuthorizationError):
        api.create_subtask(terminated_ctx, title="Terminating task")

    harness.store.set_agent_lifecycle(
        harness.engagement_id, terminated_ctx.agent_id, "TERMINATED"
    )
    with pytest.raises(CoordinationAuthorizationError):
        api.publish_note(
            terminated_ctx,
            note_type="OBSERVATION",
            title="Terminated note",
            content="must be rejected",
        )
    with pytest.raises(CoordinationAuthorizationError):
        api.create_subtask(terminated_ctx, title="Terminated task")

    cancelled_ctx = harness.add_agent("cancel-agent", "web", ["web"])
    api.create_assignment(
        commander,
        agent_id=cancelled_ctx.agent_id,
        responsibility="Cancellation test",
    )
    harness.store.set_agent_cancellation(
        harness.engagement_id, cancelled_ctx.agent_id, "requested"
    )
    with pytest.raises(CoordinationAuthorizationError):
        api.publish_note(
            cancelled_ctx,
            note_type="OBSERVATION",
            title="Cancelled note",
            content="must be rejected",
        )
    with pytest.raises(CoordinationAuthorizationError):
        api.create_subtask(cancelled_ctx, title="Cancelled task")
    # Liveness heartbeats remain allowed while the agent is cancelling.
    beat = api.publish_agent_heartbeat(cancelled_ctx)
    assert beat["heartbeat_sequence"] == 1


def test_heartbeat_during_terminating_lifecycle_is_allowed(harness):
    # Liveness heartbeats remain observable while the agent is terminating so
    # the supervisor can confirm shutdown before recovering ownership.
    team = _team(harness)
    term_ctx = harness.add_agent("term-heartbeat", "recon", ["recon"])
    harness.api.create_assignment(
        team["commander"],
        agent_id=term_ctx.agent_id,
        responsibility="Heartbeat lifecycle test",
    )
    harness.store.set_agent_lifecycle(
        harness.engagement_id, term_ctx.agent_id, "TERMINATING"
    )
    beat = harness.api.publish_agent_heartbeat(term_ctx)
    assert beat["heartbeat_sequence"] >= 1


def test_non_commander_cannot_perform_privileged_mutations(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    web = team["web"]

    task, _ = api.create_subtask(commander, title="Protected task")
    for announcement_type in COMMANDER_ONLY_ANNOUNCEMENTS:
        with pytest.raises(CoordinationAuthorizationError):
            api.publish_announcement(
                recon,
                announcement_type=announcement_type,
                title="Not allowed",
                content="Only the commander may publish this",
            )

    with pytest.raises(CoordinationAuthorizationError):
        api.create_assignment(
            recon,
            agent_id=web.agent_id,
            responsibility="Unauthorized assignment",
        )
    own_assignment = api.read_assignments(recon)[0]
    with pytest.raises(CoordinationAuthorizationError):
        api.reallocate_assignment(
            recon,
            own_assignment["assignment_id"],
            agent_id=web.agent_id,
        )
    with pytest.raises(CoordinationAuthorizationError):
        api.cancel_task(recon, task["task_id"], reason="unauthorized")
    with pytest.raises(CoordinationAuthorizationError):
        api.set_task_priority(recon, task["task_id"], 99, reason="unauthorized")
    with pytest.raises(CoordinationAuthorizationError):
        api.recover_expired_leases(recon)

    submit_task, _ = api.create_subtask(
        commander, title="Reviewable task", required_capabilities=["recon"]
    )
    claim = api.claim_subtask(recon, task_id=submit_task["task_id"])
    assert claim is not None
    submitted = api.submit_landed_work(
        recon,
        submit_task["task_id"],
        claim["claim_token"],
        deliverable_summary="work ready for review",
    )
    with pytest.raises(CoordinationAuthorizationError):
        api.review_submission(
            recon,
            submitted["submission"]["submission_id"],
            decision="REJECTED",
        )


def test_agent_may_publish_allowed_announcement_types(harness):
    team = _team(harness)
    api = harness.api
    recon = team["recon"]

    for announcement_type in AGENT_ANNOUNCEMENTS:
        announcement = api.publish_announcement(
            recon,
            announcement_type=announcement_type,
            title=f"{announcement_type} update",
            content="agent-authored update",
        )
        assert announcement["announcement_type"] == announcement_type
        assert announcement["author_id"] == recon.agent_id


def test_unassigned_released_and_expired_assignments_restrict_dispatch(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    web = team["web"]

    task, _ = api.create_subtask(commander, title="Dispatchable task")

    unassigned = harness.add_agent("unassigned-agent", "recon", ["recon"])
    assert api.find_available_subtasks(unassigned) == []
    with pytest.raises(CoordinationAuthorizationError):
        api.claim_subtask(unassigned, task_id=task["task_id"])
    with pytest.raises(CoordinationAuthorizationError):
        api.create_subtask(unassigned, title="Unassigned subtask")

    recon_assignment = api.read_assignments(recon)[0]
    api.release_assignment(recon, recon_assignment["assignment_id"])
    with pytest.raises(CoordinationAuthorizationError):
        api.claim_subtask(recon, task_id=task["task_id"])
    with pytest.raises(CoordinationAuthorizationError):
        api.create_subtask(recon, title="Post-release subtask")
    still_ready = harness.store.get_task(task["task_id"], engagement_id=harness.engagement_id)
    assert still_ready["status"] == TaskStatus.READY.value
    assert still_ready.get("owner_agent_id") is None

    web_assignment = api.read_assignments(web)[0]
    api.release_assignment(web, web_assignment["assignment_id"])
    api.create_assignment(
        commander,
        agent_id=web.agent_id,
        responsibility="Temporary assignment",
        expires_at=harness.clock.now + 5,
    )
    expiring_task, _ = api.create_subtask(
        commander, title="Expiring assignment task", required_capabilities=["web"]
    )
    claim = api.claim_subtask(
        web, task_id=expiring_task["task_id"], lease_seconds=60
    )
    assert claim is not None

    harness.advance(6)
    assert api.read_assignments(web) == []
    with pytest.raises(CoordinationAuthorizationError):
        api.claim_subtask(web, task_id=task["task_id"])
    with pytest.raises(CoordinationAuthorizationError):
        api.create_subtask(web, title="Expired assignment subtask")

    # The already-owned live task still authorizes execution/reporting.
    submitted = api.submit_landed_work(
        web,
        expiring_task["task_id"],
        claim["claim_token"],
        deliverable_summary="completed despite expired assignment",
    )
    assert submitted["submission"]["agent_id"] == web.agent_id


def test_expired_assignment_still_allows_renewing_owned_live_task(tmp_path):
    # GAP: renew_task_lease uses _authorize_dispatch, which requires an active
    # assignment and ignores an owned live task lease. The requirement says an
    # expired assignment can still renew an already-owned live task.
    h = make_harness(tmp_path)
    try:
        team = _team(h)
        api = h.api
        commander = team["commander"]
        web = team["web"]

        old_assignment = api.read_assignments(web)[0]
        api.release_assignment(web, old_assignment["assignment_id"])
        api.create_assignment(
            commander,
            agent_id=web.agent_id,
            responsibility="Expiring assignment",
            expires_at=h.clock.now + 5,
        )
        task, _ = api.create_subtask(
            commander, title="Renewable task", required_capabilities=["web"]
        )
        claim = api.claim_subtask(web, task_id=task["task_id"], lease_seconds=60)
        assert claim is not None
        h.advance(6)
        renewed = api.renew_task_lease(
            web, task["task_id"], claim["claim_token"], lease_seconds=30
        )
        assert renewed["lease_expires_at"] > h.clock.now
    finally:
        h.close()


def test_agents_cannot_manage_or_read_other_agents_assignments(harness):
    team = _team(harness)
    api = harness.api
    recon = team["recon"]
    web = team["web"]

    recon_assignment = api.read_assignments(recon)[0]
    web_assignment = api.read_assignments(web)[0]

    with pytest.raises(CoordinationAuthorizationError):
        api.read_assignments(recon, all_agents=True)
    with pytest.raises(CoordinationAuthorizationError):
        api.read_assignment_details(recon, web_assignment["assignment_id"])
    with pytest.raises(CoordinationAuthorizationError):
        api.release_assignment(web, recon_assignment["assignment_id"])

    own_details = api.read_assignment_details(
        recon, recon_assignment["assignment_id"]
    )
    assert own_details["assignment"]["agent_id"] == recon.agent_id
    assert own_details["active"] is True
    assert any(
        row["assignment_id"] == recon_assignment["assignment_id"]
        for row in api.read_assignments(recon)
    )


# ---------------------------------------------------------------------------
# 3. Tenant / engagement isolation
# ---------------------------------------------------------------------------


def test_engagement_and_tenant_isolation(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]

    other_org = "00000000-0000-0000-0000-000000000002"
    foreign_engagement = harness.add_other_engagement(org_id=other_org)
    foreign_commander = harness.add_agent(
        "foreign-commander",
        "commander",
        ["command"],
        is_commander=True,
        org_id=other_org,
        engagement_id=foreign_engagement,
    )
    foreign_recon = harness.add_agent(
        "foreign-recon",
        "recon",
        ["recon"],
        org_id=other_org,
        engagement_id=foreign_engagement,
    )
    foreign_finding = harness.add_finding(
        endpoint="https://foreign.example.com/foreign-evidence",
        engagement_id=foreign_engagement,
    )

    # Seed records in both engagements through the typed API.
    main_announcement = api.publish_announcement(
        commander,
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Main directive",
        content="main engagement only",
    )
    main_note = api.publish_note(
        recon,
        note_type="DISCOVERY",
        title="main-needle title",
        content="main-needle content",
        knowledge_type="ENDPOINT",
        target="https://app.example.com/main-needle",
    )
    main_ready, _ = api.create_subtask(commander, title="Main ready task")
    main_task, _ = api.create_subtask(commander, title="Main submission task")
    main_claim = api.claim_subtask(recon, task_id=main_task["task_id"])
    assert main_claim is not None
    main_submitted = api.submit_landed_work(
        recon,
        main_task["task_id"],
        main_claim["claim_token"],
        deliverable_summary="main deliverable",
    )
    main_submission_id = main_submitted["submission"]["submission_id"]

    foreign_assignment = api.create_assignment(
        foreign_commander,
        agent_id=foreign_recon.agent_id,
        responsibility="Foreign reconnaissance",
        objective_id="obj-foreign",
    )
    foreign_announcement = api.publish_announcement(
        foreign_commander,
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Foreign directive",
        content="foreign engagement only",
    )
    foreign_note = api.publish_note(
        foreign_recon,
        note_type="DISCOVERY",
        title="foreign-needle title",
        content="foreign-needle content",
        knowledge_type="ENDPOINT",
        target="https://foreign.example.com/needle",
    )
    foreign_ready, _ = api.create_subtask(
        foreign_commander, title="Foreign ready task"
    )
    foreign_task, _ = api.create_subtask(
        foreign_commander, title="Foreign submission task"
    )
    foreign_claim = api.claim_subtask(
        foreign_recon, task_id=foreign_task["task_id"]
    )
    assert foreign_claim is not None
    foreign_submitted = api.submit_landed_work(
        foreign_recon,
        foreign_task["task_id"],
        foreign_claim["claim_token"],
        deliverable_summary="foreign deliverable",
    )
    foreign_submission_id = foreign_submitted["submission"]["submission_id"]

    # Announcements are scoped to their engagement.
    main_announcement_ids = {
        row["announcement_id"] for row in api.read_announcements(recon)
    }
    assert main_announcement["announcement_id"] in main_announcement_ids
    assert foreign_announcement["announcement_id"] not in main_announcement_ids
    foreign_announcement_ids = {
        row["announcement_id"] for row in api.read_announcements(foreign_recon)
    }
    assert foreign_announcement["announcement_id"] in foreign_announcement_ids
    assert main_announcement["announcement_id"] not in foreign_announcement_ids

    # Assignments are scoped to their engagement.
    main_assignments = api.read_assignments(commander, all_agents=True)
    assert {row["engagement_id"] for row in main_assignments} == {
        harness.engagement_id
    }
    assert foreign_assignment["assignment_id"] not in {
        row["assignment_id"] for row in main_assignments
    }
    foreign_assignments = api.read_assignments(foreign_commander, all_agents=True)
    assert {row["engagement_id"] for row in foreign_assignments} == {
        foreign_engagement
    }
    assert foreign_assignment["assignment_id"] in {
        row["assignment_id"] for row in foreign_assignments
    }

    # Notes and search are scoped to their engagement.
    main_notes = api.read_notes(recon, limit=100)
    assert all(note["engagement_id"] == harness.engagement_id for note in main_notes)
    assert foreign_note["note_id"] not in {note["note_id"] for note in main_notes}
    assert api.search_notes(recon, "foreign-needle") == []
    assert [note["note_id"] for note in api.search_notes(recon, "main-needle")] == [
        main_note["note_id"]
    ]
    foreign_notes = api.read_notes(foreign_recon, limit=100)
    assert all(note["engagement_id"] == foreign_engagement for note in foreign_notes)
    assert api.search_notes(foreign_recon, "main-needle") == []
    assert [note["note_id"] for note in api.search_notes(foreign_recon, "foreign-needle")] == [
        foreign_note["note_id"]
    ]

    # Tasks/available work are scoped to their engagement.
    main_available_ids = {
        task["task_id"] for task in api.find_available_subtasks(recon, limit=100)
    }
    assert main_ready["task_id"] in main_available_ids
    assert foreign_ready["task_id"] not in main_available_ids
    foreign_available_ids = {
        task["task_id"]
        for task in api.find_available_subtasks(foreign_recon, limit=100)
    }
    assert foreign_ready["task_id"] in foreign_available_ids
    assert main_ready["task_id"] not in foreign_available_ids

    # Events never leak across engagement boundaries.
    main_events = api.read_events(commander, limit=500)
    foreign_events = api.read_events(foreign_commander, limit=500)
    assert main_events and foreign_events
    assert {event["engagement_id"] for event in main_events} == {
        harness.engagement_id
    }
    assert {event["engagement_id"] for event in foreign_events} == {
        foreign_engagement
    }
    foreign_event_ids = {event["event_id"] for event in foreign_events}
    main_event_ids = {event["event_id"] for event in main_events}
    assert foreign_event_ids.isdisjoint(main_event_ids)

    # Agent registry listing is scoped; cross-engagement lookup returns none.
    main_agents = api.read_agent_status(commander)
    assert {agent["engagement_id"] for agent in main_agents} == {
        harness.engagement_id
    }
    assert foreign_recon.agent_id not in {agent["agent_id"] for agent in main_agents}
    assert api.read_agent_status(commander, agent_id=foreign_recon.agent_id) is None
    foreign_agents = api.read_agent_status(foreign_commander)
    assert {agent["engagement_id"] for agent in foreign_agents} == {
        foreign_engagement
    }
    assert api.read_agent_status(foreign_commander, agent_id=recon.agent_id) is None

    # Submissions are scoped to their engagement.
    main_submissions = api.read_submissions(commander)
    assert {row["engagement_id"] for row in main_submissions} == {
        harness.engagement_id
    }
    assert main_submission_id in {row["submission_id"] for row in main_submissions}
    assert foreign_submission_id not in {
        row["submission_id"] for row in main_submissions
    }
    foreign_submissions = api.read_submissions(foreign_commander)
    assert {row["engagement_id"] for row in foreign_submissions} == {
        foreign_engagement
    }
    assert foreign_submission_id in {
        row["submission_id"] for row in foreign_submissions
    }

    # Snapshot foreign records before cross-engagement ID attempts.
    foreign_note_before = harness.store.get_note(
        foreign_note["note_id"], engagement_id=foreign_engagement
    )
    foreign_task_before = harness.store.get_task(
        foreign_task["task_id"], engagement_id=foreign_engagement
    )
    foreign_assignment_before = harness.store.get_assignment(
        foreign_assignment["assignment_id"], foreign_engagement
    )
    foreign_announcement_before = next(
        row
        for row in harness.store.list_announcements(
            foreign_engagement,
            active_only=False,
            include_superseded=True,
            limit=500,
        )
        if row["announcement_id"] == foreign_announcement["announcement_id"]
    )
    foreign_submission_before = harness.store.get_submission(
        foreign_submission_id, engagement_id=foreign_engagement
    )

    with pytest.raises(CoordinationValidationError):
        api.supersede_note(
            recon,
            foreign_note["note_id"],
            superseded_by=foreign_note["note_id"],
        )
    with pytest.raises(CoordinationValidationError):
        api.mark_note_stale(recon, foreign_note["note_id"])
    assert harness.store.get_note(
        foreign_note["note_id"], engagement_id=harness.engagement_id
    ) is None

    with pytest.raises(TaskNotFoundError):
        api.get_task_details(recon, foreign_task["task_id"])
    with pytest.raises(TaskNotFoundError):
        api.claim_subtask(recon, task_id=foreign_task["task_id"])
    with pytest.raises(TaskNotFoundError):
        api.get_task_details(foreign_recon, main_ready["task_id"])
    with pytest.raises(TaskNotFoundError):
        api.claim_subtask(foreign_recon, task_id=main_ready["task_id"])

    with pytest.raises(CoordinationValidationError):
        api.acknowledge_announcement(
            recon, foreign_announcement["announcement_id"]
        )
    with pytest.raises(CoordinationValidationError):
        api.supersede_announcement(
            commander,
            foreign_announcement["announcement_id"],
            superseded_by=main_announcement["announcement_id"],
        )

    with pytest.raises(CoordinationValidationError):
        api.read_assignment_details(
            recon, foreign_assignment["assignment_id"]
        )
    with pytest.raises(CoordinationValidationError):
        api.release_assignment(
            commander, foreign_assignment["assignment_id"]
        )
    with pytest.raises(CoordinationValidationError):
        api.reallocate_assignment(
            commander,
            foreign_assignment["assignment_id"],
            agent_id=recon.agent_id,
        )

    with pytest.raises(CoordinationValidationError):
        api.review_submission(
            commander,
            foreign_submission_id,
            decision="ACCEPTED",
        )
    with pytest.raises(TaskNotFoundError):
        api.read_submissions(commander, task_id=foreign_task["task_id"])
    with pytest.raises(TaskNotFoundError):
        api.submit_landed_work(
            recon,
            foreign_task["task_id"],
            "cross-engagement-token",
            deliverable_summary="must not cross engagements",
        )

    # Cross-engagement references did not mutate the foreign engagement.
    assert (
        harness.store.get_note(
            foreign_note["note_id"], engagement_id=foreign_engagement
        )
        == foreign_note_before
    )
    assert (
        harness.store.get_task(
            foreign_task["task_id"], engagement_id=foreign_engagement
        )
        == foreign_task_before
    )
    assert (
        harness.store.get_assignment(
            foreign_assignment["assignment_id"], foreign_engagement
        )
        == foreign_assignment_before
    )
    foreign_announcement_after = next(
        row
        for row in harness.store.list_announcements(
            foreign_engagement,
            active_only=False,
            include_superseded=True,
            limit=500,
        )
        if row["announcement_id"] == foreign_announcement["announcement_id"]
    )
    assert foreign_announcement_after == foreign_announcement_before
    assert (
        harness.store.get_submission(
            foreign_submission_id, engagement_id=foreign_engagement
        )
        == foreign_submission_before
    )

    # Foreign evidence references are rejected and audited in the caller's scope.
    security_before = harness.store.read_events(
        harness.engagement_id,
        event_types=["security.rejection"],
        limit=500,
    )
    with pytest.raises(CoordinationValidationError, match="another engagement"):
        api.publish_note(
            recon,
            note_type="DISCOVERY",
            title="Foreign evidence note",
            content="must not attach another engagement's finding",
            evidence_refs=[foreign_finding],
        )
    security_after = harness.store.read_events(
        harness.engagement_id,
        event_types=["security.rejection"],
        limit=500,
    )
    assert len(security_after) == len(security_before) + 1
    audit = security_after[-1]
    assert audit["payload"].get("code") == "evidence.rejected"
    assert "another engagement" in audit["payload"].get("detail", "")
    assert api.search_notes(recon, "Foreign evidence note") == []


# ---------------------------------------------------------------------------
# 4. Announcements
# ---------------------------------------------------------------------------


def test_announcements_acknowledgement_roles_supersede_and_expiry(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    api_agent = team["api"]

    assert api.read_announcements(recon) == []

    directive = api.publish_announcement(
        commander,
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Prioritise the API",
        content="Focus on API authorization checks",
        priority=10,
        recipient_roles=["recon"],
        requires_ack=True,
    )
    recon_rows = api.read_announcements(recon)
    assert len(recon_rows) == 1
    row = recon_rows[0]
    assert row["announcement_id"] == directive["announcement_id"]
    assert row["active"] is True
    assert row["acknowledged"] is False

    # Role recipient filtering keeps recon-only directives away from api.
    assert api.read_announcements(api_agent) == []

    # A new directive is visible on the next read with the same AgentContext.
    broadcast = api.publish_announcement(
        commander,
        announcement_type="TEAM_UPDATE",
        title="All-hands broadcast",
        content="Visible to every role",
        recipient_roles=[],
    )
    reread = api.read_announcements(recon)
    assert {row["announcement_id"] for row in reread} == {
        directive["announcement_id"],
        broadcast["announcement_id"],
    }
    assert any(
        row["announcement_id"] == broadcast["announcement_id"]
        for row in api.read_announcements(api_agent)
    )

    # Acknowledgement is per-agent and filters unacknowledged_only.
    assert api.acknowledge_announcement(recon, directive["announcement_id"]) is True
    after_ack = {row["announcement_id"]: row for row in api.read_announcements(recon)}
    assert after_ack[directive["announcement_id"]]["acknowledged"] is True
    unacknowledged = api.read_announcements(recon, unacknowledged_only=True)
    assert {row["announcement_id"] for row in unacknowledged} == {
        broadcast["announcement_id"]
    }

    # Superseded announcements become inactive but remain in history.
    replacement = api.publish_announcement(
        commander,
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Prioritise the API v2",
        content="Updated directive",
        recipient_roles=["recon"],
        supersedes=directive["announcement_id"],
    )
    active_ids = {
        row["announcement_id"] for row in api.read_announcements(recon)
    }
    assert directive["announcement_id"] not in active_ids
    assert replacement["announcement_id"] in active_ids
    history = {
        row["announcement_id"]: row
        for row in api.read_announcements(
            recon, active_only=False, include_superseded=True
        )
    }
    assert history[directive["announcement_id"]]["active"] is False
    assert history[replacement["announcement_id"]]["active"] is True

    # Expiry hides announcements from active reads but not from history.
    expiring = api.publish_announcement(
        commander,
        announcement_type="TEAM_UPDATE",
        title="Expires soon",
        content="Short lived update",
        recipient_roles=["recon"],
        expires_at=harness.clock.now + 10,
    )
    assert expiring["announcement_id"] in {
        row["announcement_id"] for row in api.read_announcements(recon)
    }
    harness.advance(11)
    assert expiring["announcement_id"] not in {
        row["announcement_id"] for row in api.read_announcements(recon)
    }
    expired_history = {
        row["announcement_id"]: row
        for row in api.read_announcements(
            recon, active_only=False, include_superseded=True
        )
    }
    assert expired_history[expiring["announcement_id"]]["active"] is False


# ---------------------------------------------------------------------------
# 5. Assignments
# ---------------------------------------------------------------------------


def test_assignments_visibility_reallocation_release_and_audit(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    web = team["web"]

    recon_assignment = api.read_assignments(recon)[0]
    web_assignment = api.read_assignments(web)[0]
    assert [row["assignment_id"] for row in api.read_assignments(recon)] == [
        recon_assignment["assignment_id"]
    ]
    assert all(
        row["agent_id"] == recon.agent_id for row in api.read_assignments(recon)
    )

    all_active = api.read_assignments(commander, all_agents=True)
    assert {row["agent_id"] for row in all_active} == {
        team["recon"].agent_id,
        team["web"].agent_id,
        team["api"].agent_id,
        team["infra"].agent_id,
    }
    assert all(row["status"] == "ASSIGNED" for row in all_active)

    replacement = api.reallocate_assignment(
        commander,
        recon_assignment["assignment_id"],
        agent_id=web.agent_id,
        responsibility="Reassigned to web",
        reason="test reallocation",
    )
    old = harness.store.get_assignment(
        recon_assignment["assignment_id"], harness.engagement_id
    )
    assert old is not None
    assert old["status"] == "RELEASED"
    assert old["release_reason"] == "test reallocation"
    assert replacement["assignment_id"] != recon_assignment["assignment_id"]
    assert replacement["agent_id"] == web.agent_id
    assert replacement["status"] == "ASSIGNED"
    assert api.read_assignments(recon) == []
    recon_history = api.read_assignments(recon, include_inactive=True)
    assert [row["assignment_id"] for row in recon_history] == [
        recon_assignment["assignment_id"]
    ]

    released_events = harness.store.read_events(
        harness.engagement_id,
        event_types=["assignment.released"],
        limit=200,
    )
    assert any(
        event["payload"].get("assignment_id")
        == recon_assignment["assignment_id"]
        for event in released_events
    )

    # An agent can release its own assignment.
    released = api.release_assignment(
        web, web_assignment["assignment_id"], reason="self release"
    )
    assert released["status"] == "RELEASED"
    assert web_assignment["assignment_id"] not in {
        row["assignment_id"] for row in api.read_assignments(web)
    }


# ---------------------------------------------------------------------------
# 6. Notes
# ---------------------------------------------------------------------------


def test_read_notes_is_bounded_by_max_context_notes(tmp_path):
    h = make_harness(
        tmp_path,
        limits=ResourceLimits(max_context_notes=2),
    )
    try:
        team = _team(h)
        api = h.api
        recon = team["recon"]
        for index in range(4):
            api.publish_note(
                recon,
                note_type="OBSERVATION",
                title=f"Bounded note {index}",
                content=f"content {index}",
                knowledge_type="OBSERVATION",
            )
        assert len(api.read_notes(recon)) == 2
        assert len(api.read_notes(recon, limit=100)) == 2
        assert len(api.search_notes(recon, "Bounded note", limit=100)) == 2
    finally:
        h.close()


def test_notes_search_conflicts_and_never_become_findings(harness):
    team = _team(harness)
    api = harness.api
    recon = team["recon"]
    finding_id = harness.add_finding(
        endpoint="https://app.example.com/unique-finding-endpoint"
    )
    finding_before = _finding_row(harness.db_path, finding_id)
    count_before = _finding_count(harness.db_path, harness.engagement_id)

    title_note = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="unique-title-xyz",
        content="body alpha",
        knowledge_type="OBSERVATION",
        evidence_refs=[finding_id],
        target="https://app.example.com/alpha",
    )
    content_note = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Body match",
        content="contains unique-content-abc",
        knowledge_type="OBSERVATION",
        target="https://app.example.com/beta",
    )
    target_note = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Target match",
        content="plain body",
        knowledge_type="OBSERVATION",
        target="https://app.example.com/unique-target-123",
    )
    assert [n["note_id"] for n in api.search_notes(recon, "unique-title-xyz")] == [
        title_note["note_id"]
    ]
    assert [n["note_id"] for n in api.search_notes(recon, "unique-content-abc")] == [
        content_note["note_id"]
    ]
    assert [n["note_id"] for n in api.search_notes(recon, "unique-target-123")] == [
        target_note["note_id"]
    ]

    # Conflicting hypotheses are both preserved, even with the same title.
    first = api.publish_note(
        recon,
        note_type="HYPOTHESIS",
        title="Conflict: login bypass possible",
        content="JWT alg none accepted",
        knowledge_type="HYPOTHESIS",
    )
    second = api.publish_note(
        recon,
        note_type="HYPOTHESIS",
        title="Conflict: login bypass possible",
        content="JWT alg none is rejected by the gateway",
        knowledge_type="HYPOTHESIS",
    )
    assert second["note_id"] != first["note_id"]
    conflicting_ids = {
        n["note_id"]
        for n in api.read_notes(recon, note_types=["HYPOTHESIS"], limit=50)
    }
    assert {first["note_id"], second["note_id"]} <= conflicting_ids

    notes = api.read_notes(recon, limit=50)
    assert all(note["validation_state"] == "unverified" for note in notes)
    assert _finding_count(harness.db_path, harness.engagement_id) == count_before
    assert _finding_row(harness.db_path, finding_id) == finding_before
    assert finding_before["verified"] == 0
    assert str(finding_before["status"]).upper() == "UNVERIFIED"


def test_note_supersede_and_stale_history(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    web = team["web"]

    old = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Old observation",
        content="outdated",
        knowledge_type="OBSERVATION",
    )
    new = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="New observation",
        content="corrected",
        knowledge_type="OBSERVATION",
    )
    with pytest.raises(CoordinationAuthorizationError):
        api.supersede_note(web, old["note_id"], superseded_by=new["note_id"])
    superseded = api.supersede_note(
        recon, old["note_id"], superseded_by=new["note_id"]
    )
    assert superseded["superseded_by"] == new["note_id"]
    assert superseded["validation_state"] == "superseded"

    active_ids = {
        note["note_id"]
        for note in api.read_notes(recon, include_superseded=False, limit=50)
    }
    assert old["note_id"] not in active_ids
    assert new["note_id"] in active_ids
    history_ids = {
        note["note_id"]
        for note in api.read_notes(recon, include_superseded=True, limit=50)
    }
    assert {old["note_id"], new["note_id"]} <= history_ids

    # The commander may supersede another agent's note.
    other_old = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Commander supersede old",
        content="old",
        knowledge_type="OBSERVATION",
    )
    other_new = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Commander supersede new",
        content="new",
        knowledge_type="OBSERVATION",
    )
    commander_updated = api.supersede_note(
        commander, other_old["note_id"], superseded_by=other_new["note_id"]
    )
    assert commander_updated["superseded_by"] == other_new["note_id"]

    stale_note = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Will become stale",
        content="fresh right now",
        knowledge_type="OBSERVATION",
    )
    with pytest.raises(CoordinationAuthorizationError):
        api.mark_note_stale(web, stale_note["note_id"])
    updated = api.mark_note_stale(recon, stale_note["note_id"], stale=True)
    assert updated["stale"] is True
    assert updated["validation_state"] == "stale"
    fresh_ids = {
        note["note_id"]
        for note in api.read_notes(recon, include_stale=False, limit=50)
    }
    assert stale_note["note_id"] not in fresh_ids
    full_history_ids = {
        note["note_id"]
        for note in api.read_notes(recon, include_stale=True, limit=50)
    }
    assert stale_note["note_id"] in full_history_ids
    assert harness.store.get_note(stale_note["note_id"]) is not None


# ---------------------------------------------------------------------------
# 7. Subtasks / DAG / progress / blockers / assistance
# ---------------------------------------------------------------------------


def test_find_available_subtasks_respects_capabilities_leases_and_dependencies(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    api_agent = team["api"]

    api_only, _ = api.create_subtask(
        commander, title="API-only task", required_capabilities=["api"]
    )
    recon_only, _ = api.create_subtask(
        commander, title="Recon-only task", required_capabilities=["recon"]
    )
    available_ids = {
        task["task_id"] for task in api.find_available_subtasks(recon, limit=50)
    }
    assert recon_only["task_id"] in available_ids
    assert api_only["task_id"] not in available_ids

    shared, _ = api.create_subtask(commander, title="Shared task")
    claim = api.claim_subtask(api_agent, task_id=shared["task_id"], lease_seconds=10)
    assert claim is not None
    live_ids = {
        task["task_id"] for task in api.find_available_subtasks(recon, limit=50)
    }
    assert shared["task_id"] not in live_ids

    harness.advance(11)
    expired_lease_ids = {
        task["task_id"] for task in api.find_available_subtasks(recon, limit=50)
    }
    assert shared["task_id"] in expired_lease_ids

    prereq, _ = api.create_subtask(
        commander, title="Prerequisite recon", required_capabilities=["recon"]
    )
    blocked, _ = api.create_subtask(
        commander,
        title="Blocked recon",
        required_capabilities=["recon"],
        dependencies=[prereq["task_id"]],
    )
    assert blocked["status"] == TaskStatus.BLOCKED.value
    after_block_ids = {
        task["task_id"] for task in api.find_available_subtasks(recon, limit=50)
    }
    assert prereq["task_id"] in after_block_ids
    assert blocked["task_id"] not in after_block_ids


def test_get_task_details_returns_related_records(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]

    dependency, _ = api.create_subtask(commander, title="Dependency task")
    root, _ = api.create_subtask(
        commander, title="Root task", required_capabilities=["recon"]
    )
    child, _ = api.create_subtask(
        commander, title="Child task", parent_task_id=root["task_id"]
    )
    dependent, _ = api.create_subtask(
        commander,
        title="Dependent task",
        dependencies=[root["task_id"]],
    )
    claim = api.claim_subtask(recon, task_id=root["task_id"])
    assert claim is not None
    api.add_task_dependency(commander, root["task_id"], dependency["task_id"])
    note = api.publish_note(
        recon,
        note_type="OBSERVATION",
        title="Root observation",
        content="published against the root task",
        knowledge_type="OBSERVATION",
        source_task_id=root["task_id"],
    )
    submitted = api.submit_landed_work(
        recon,
        root["task_id"],
        claim["claim_token"],
        deliverable_summary="root completed",
    )
    submission_id = submitted["submission"]["submission_id"]

    details = api.get_task_details(recon, root["task_id"])
    assert details["task"]["task_id"] == root["task_id"]
    assert any(
        row["depends_on_task_id"] == dependency["task_id"]
        for row in details["dependencies"]
    )
    assert any(
        row["dependent_task_id"] == dependent["task_id"]
        for row in details["dependents"]
    )
    assert any(row["task_id"] == child["task_id"] for row in details["children"])
    assert any(
        row["submission_id"] == submission_id
        for row in details["submissions"]
    )
    assert any(row["note_id"] == note["note_id"] for row in details["notes"])
    assert details["owner"] is not None
    assert details["owner"]["agent_id"] == recon.agent_id


def test_claim_idempotent_release_and_live_token_progress(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    web = team["web"]

    task, _ = api.create_subtask(commander, title="Idempotent claim task")
    first = api.claim_subtask(recon, task_id=task["task_id"], lease_seconds=60)
    assert first is not None
    second = api.claim_subtask(recon, task_id=task["task_id"], lease_seconds=60)
    assert second is not None
    assert second["owner_agent_id"] == recon.agent_id
    assert second["claim_token"] == first["claim_token"]
    assert second["attempt_count"] == 1

    released = api.release_task(
        recon, task["task_id"], first["claim_token"], reason="handoff"
    )
    assert released["status"] == TaskStatus.READY.value
    assert released["owner_agent_id"] is None
    assert released["claim_token"] is None
    reclaimed = api.claim_subtask(web, task_id=task["task_id"])
    assert reclaimed is not None
    assert reclaimed["owner_agent_id"] == web.agent_id
    assert reclaimed["claim_token"] != first["claim_token"]

    progress_task, _ = api.create_subtask(
        commander, title="Progress task", required_capabilities=["recon"]
    )
    claim = api.claim_subtask(
        recon, task_id=progress_task["task_id"], lease_seconds=10
    )
    assert claim is not None
    with pytest.raises(ClaimLostError):
        api.update_task_progress(
            recon,
            progress_task["task_id"],
            "wrong-token",
            progress={"step": "invalid"},
        )
    with pytest.raises(ClaimLostError):
        api.update_task_progress(
            web,
            progress_task["task_id"],
            claim["claim_token"],
            progress={"step": "not owner"},
        )
    progressed = api.update_task_progress(
        recon,
        progress_task["task_id"],
        claim["claim_token"],
        progress={"step": "one"},
        note="making progress",
    )
    assert progressed["status"] == TaskStatus.RUNNING.value
    assert progressed["progress"]["step"] == "one"

    harness.advance(11)
    with pytest.raises(LeaseExpiredError):
        api.update_task_progress(
            recon,
            progress_task["task_id"],
            claim["claim_token"],
            progress={"step": "late"},
        )


def test_report_task_blocker_and_request_task_assistance(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]

    blocker_task, _ = api.create_subtask(
        commander, title="Blocked task", required_capabilities=["recon"]
    )
    blocker_claim = api.claim_subtask(
        recon, task_id=blocker_task["task_id"], lease_seconds=60
    )
    assert blocker_claim is not None
    blocked = api.report_task_blocker(
        recon,
        blocker_task["task_id"],
        blocker_claim["claim_token"],
        reason="WAF blocks the payload",
    )
    assert blocked["status"] == TaskStatus.BLOCKED.value
    blocker_notes = [
        note
        for note in api.read_notes(recon, note_types=["BLOCKER"], limit=50)
        if note["source_task_id"] == blocker_task["task_id"]
    ]
    assert len(blocker_notes) == 1
    assert blocker_notes[0]["knowledge_type"] == "BLOCKER"
    assert "WAF blocks the payload" in blocker_notes[0]["content"]

    assist_task, _ = api.create_subtask(
        commander,
        title="Needs infrastructure help",
        required_capabilities=["recon"],
        priority=3,
    )
    assist_claim = api.claim_subtask(
        recon, task_id=assist_task["task_id"], lease_seconds=60
    )
    assert assist_claim is not None
    assistance = api.request_task_assistance(
        recon,
        assist_task["task_id"],
        assist_claim["claim_token"],
        required_capability="infra",
        description="Need infra validation of the auth path",
    )
    assert assistance["task"]["status"] == TaskStatus.WAITING.value
    follow_up = assistance["follow_up_task"]
    assert follow_up["task_id"] != assist_task["task_id"]
    assert follow_up["task_type"] == "assistance"
    assert follow_up["parent_task_id"] == assist_task["task_id"]
    assert "infra" in follow_up["required_capabilities"]
    assert assistance["request"]["task_id"] == assist_task["task_id"]
    assert assistance["request"]["follow_up_task_id"] == follow_up["task_id"]
    assert assistance["request"]["required_capability"] == "infra"

    open_requests = api.read_assistance_requests(recon, status="OPEN")
    assert any(
        row["request_id"] == assistance["request"]["request_id"]
        for row in open_requests
    )


# ---------------------------------------------------------------------------
# 8. Agents: heartbeat + status
# ---------------------------------------------------------------------------


def test_heartbeat_updates_liveness_not_progress_and_status_visibility(harness):
    team = _team(harness)
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]
    web = team["web"]

    before = harness.store.get_agent(harness.engagement_id, web.agent_id)
    assert before is not None
    harness.advance(25)
    beat = api.publish_agent_heartbeat(
        web, resource_usage={"cpu_seconds": 3}
    )
    assert beat["heartbeat_sequence"] == before["heartbeat_sequence"] + 1
    assert beat["last_heartbeat_at"] == pytest.approx(harness.clock.now)
    assert beat["last_progress_at"] == pytest.approx(before["last_progress_at"])
    assert beat["resource_usage"]["cpu_seconds"] == 3

    harness.advance(5)
    beat_again = api.publish_agent_heartbeat(web)
    assert beat_again["heartbeat_sequence"] == 2
    assert beat_again["last_progress_at"] == pytest.approx(before["last_progress_at"])

    commander_view = api.read_agent_status(commander)
    assert {ctx.agent_id for ctx in team.values()} <= {
        agent["agent_id"] for agent in commander_view
    }
    assert all(
        agent["engagement_id"] == harness.engagement_id
        for agent in commander_view
    )

    agent_view = api.read_agent_status(recon)
    agent_ids = {agent["agent_id"] for agent in agent_view}
    assert {recon.agent_id, web.agent_id} <= agent_ids
    self_status = api.read_agent_status(recon, agent_id=recon.agent_id)
    other_status = api.read_agent_status(recon, agent_id=web.agent_id)
    assert self_status is not None and self_status["agent_id"] == recon.agent_id
    assert other_status is not None and other_status["agent_id"] == web.agent_id


# ---------------------------------------------------------------------------
# 9. Events: cursor, polling, filters and batch bounds
# ---------------------------------------------------------------------------


def test_events_cursor_poll_filter_and_batch_bound(tmp_path):
    h = make_harness(
        tmp_path,
        limits=ResourceLimits(max_poll_batch=5),
    )
    try:
        team = _team(h)
        api = h.api
        commander = team["commander"]
        recon = team["recon"]

        # Standard team registration + assignments already emits >5 events.
        batch = api.read_events(commander, after_event_id=0, limit=500)
        assert len(batch) == h.store.limits.max_poll_batch == 5
        assert [event["event_id"] for event in batch] == sorted(
            event["event_id"] for event in batch
        )
        assert all(
            event["engagement_id"] == h.engagement_id for event in batch
        )

        first_page = api.read_events(commander, limit=2)
        assert len(first_page) == 2
        second_page = api.read_events(
            commander, after_event_id=first_page[-1]["event_id"], limit=2
        )
        assert len(second_page) == 2
        assert all(
            event["event_id"] > first_page[-1]["event_id"]
            for event in second_page
        )

        polled = api.poll_events(commander, consumer="api-test", limit=3)
        assert len(polled) == 3
        assert h.store.get_cursor(h.engagement_id, "api-test") == polled[-1][
            "event_id"
        ]
        next_polled = api.poll_events(commander, consumer="api-test", limit=3)
        assert next_polled
        assert all(
            event["event_id"] > polled[-1]["event_id"] for event in next_polled
        )
        assert h.store.get_cursor(h.engagement_id, "api-test") == next_polled[-1][
            "event_id"
        ]

        note = api.publish_note(
            recon,
            note_type="OBSERVATION",
            title="Event filter note",
            content="generates note.published",
            knowledge_type="OBSERVATION",
        )
        note_events = api.read_events(
            commander,
            after_event_id=0,
            limit=500,
            event_types=["note.published"],
        )
        assert note_events
        assert all(
            event["event_type"] == "note.published" for event in note_events
        )
        assert any(
            event["payload"].get("note_id") == note["note_id"]
            for event in note_events
        )

        big_poll = api.poll_events(commander, consumer="big-batch", limit=1000)
        assert len(big_poll) == h.store.limits.max_poll_batch == 5
        assert h.store.get_cursor(h.engagement_id, "big-batch") == big_poll[-1][
            "event_id"
        ]
    finally:
        h.close()


# ---------------------------------------------------------------------------
# 10. Metrics / observability smoke
# ---------------------------------------------------------------------------


def test_metric_is_best_effort(harness, monkeypatch):
    api = harness.api
    api._metric("argus.coordination.test_metric", {"k": "v"})
    api._metric("argus.coordination.test_metric", None)

    import metrics.counters as counters

    def _boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("metric table unavailable")

    monkeypatch.setattr(counters, "increment_counter", _boom)
    api._metric("argus.coordination.test_metric", {"k": "v"})


def test_publish_announcement_idempotency_key_deduplicates_within_scope(harness):
    team = _team(harness)
    first = harness.api.publish_announcement(
        team["commander"],
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Directive",
        content="Assess app.example.com",
        idempotency_key="ann-key",
    )
    second = harness.api.publish_announcement(
        team["commander"],
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Directive",
        content="Assess app.example.com",
        idempotency_key="ann-key",
    )
    assert second["announcement_id"] == first["announcement_id"]
    rows = harness.store.list_announcements(
        harness.engagement_id, active_only=False, include_superseded=True
    )
    assert len([r for r in rows if r["announcement_id"] == first["announcement_id"]]) == 1

    other_org = "00000000-0000-0000-0000-0000000000fe"
    other_engagement = harness.add_other_engagement(org_id=other_org)
    other_commander = harness.add_agent(
        "other-commander",
        "commander",
        ["command"],
        is_commander=True,
        org_id=other_org,
        engagement_id=other_engagement,
    )
    with pytest.raises(CoordinationValidationError):
        harness.api.publish_announcement(
            other_commander,
            announcement_type="ENGAGEMENT_DIRECTIVE",
            title="Directive",
            content="Assess app.example.com",
            idempotency_key="ann-key",
        )


def test_submit_structured_output_must_be_an_object(harness):
    team = _team(harness)
    task, _ = harness.api.create_subtask(team["commander"], title="SO type task")
    claim = harness.api.claim_subtask(team["recon"], task_id=task["task_id"])
    assert claim is not None
    with pytest.raises(CoordinationValidationError):
        harness.api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="x",
            structured_output=["not", "a", "dict"],
        )
