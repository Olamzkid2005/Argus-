"""Store-level tests for the shared-state coordination database.

These exercise :class:`coordination.store.CoordinationStore` directly against a
real SQLite database with an injected clock, covering persistence, state
transitions, idempotency keys, leases and the durable event log.
"""

from __future__ import annotations

import sqlite3

import pytest

from coordination.errors import (
    CoordinationValidationError,
    LeaseExpiredError,
)
from coordination.models import (
    AssignmentStatus,
    ResourceLimits,
    TaskStatus,
    validate_task_transition,
)
from coordination.schema_sqlite import COORDINATION_TABLES
from coordination.store import CoordinationStore
from tests.coordination_support import (
    Clock,
    assign_standard_team,
    make_harness,
    standard_team,
)


@pytest.fixture()
def harness(tmp_path):
    h = make_harness(tmp_path, clock=Clock())
    try:
        yield h
    finally:
        h.close()


def _ids(rows):
    return [row["note_id"] for row in rows]


def _announcement_ids(rows):
    return {row["announcement_id"] for row in rows}


def _findings_snapshot(db_path: str, engagement_id: str):
    conn = sqlite3.connect(db_path)
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM findings WHERE engagement_id = ? ORDER BY id",
            (engagement_id,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def test_schema_creation_is_idempotent(tmp_path):
    db_path = tmp_path / "schema.db"

    first = CoordinationStore(sqlite_path=str(db_path))
    first.ensure_schema()
    first.close()

    second = CoordinationStore(sqlite_path=str(db_path))
    second.ensure_schema()
    second.ensure_schema()
    second.close()

    conn = sqlite3.connect(str(db_path))
    try:
        table_counts = dict(
            conn.execute(
                "SELECT name, COUNT(*) FROM sqlite_master WHERE type = 'table' GROUP BY name"
            ).fetchall()
        )
        index_counts = dict(
            conn.execute(
                "SELECT name, COUNT(*) FROM sqlite_master "
                "WHERE type = 'index' AND name NOT LIKE 'sqlite_%' GROUP BY name"
            ).fetchall()
        )
    finally:
        conn.close()

    for table in COORDINATION_TABLES:
        assert table_counts.get(table) == 1, f"{table} should exist exactly once"
    assert index_counts
    assert all(count == 1 for count in index_counts.values())


def test_announcements_active_expired_superseded_filtering_and_ack(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    now = harness.clock.now

    active, created = store.create_announcement(
        org_id=org_id,
        engagement_id=engagement_id,
        author_id="commander",
        author_role="commander",
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Active directive",
        content="Investigate the target",
        priority=10,
        recipient_roles=["recon", "web"],
        expires_at=now + 100,
        requires_ack=True,
        now=now,
    )
    assert created is True

    expired, _ = store.create_announcement(
        org_id=org_id,
        engagement_id=engagement_id,
        author_id="commander",
        author_role="commander",
        announcement_type="TEAM_UPDATE",
        title="Expired update",
        content="Already expired",
        recipient_roles=["api"],
        expires_at=now + 10,
        now=now,
    )
    replacement, _ = store.create_announcement(
        org_id=org_id,
        engagement_id=engagement_id,
        author_id="commander",
        author_role="commander",
        announcement_type="TEAM_UPDATE",
        title="Broadcast replacement",
        content="Visible to everyone",
        recipient_roles=[],
        now=now,
    )
    superseded, _ = store.create_announcement(
        org_id=org_id,
        engagement_id=engagement_id,
        author_id="commander",
        author_role="commander",
        announcement_type="TEAM_UPDATE",
        title="Superseded update",
        content="Kept for audit",
        recipient_roles=["api"],
        now=now,
    )
    updated = store.supersede_announcement(
        superseded["announcement_id"],
        superseded_by=replacement["announcement_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        actor_id="commander",
        now=now,
    )
    assert updated is not None
    assert updated["superseded_by"] == replacement["announcement_id"]

    active_now = store.list_announcements(
        engagement_id, active_only=True, now=now + 50
    )
    active_ids = _announcement_ids(active_now)
    assert active["announcement_id"] in active_ids
    assert replacement["announcement_id"] in active_ids
    assert expired["announcement_id"] not in active_ids
    assert superseded["announcement_id"] not in active_ids

    unarchived = store.list_announcements(
        engagement_id, active_only=False, now=now + 50
    )
    unarchived_ids = _announcement_ids(unarchived)
    assert expired["announcement_id"] in unarchived_ids
    assert active["announcement_id"] in unarchived_ids
    assert replacement["announcement_id"] in unarchived_ids
    assert superseded["announcement_id"] not in unarchived_ids

    audited = store.list_announcements(
        engagement_id,
        active_only=False,
        include_superseded=True,
        now=now + 50,
    )
    audited_ids = _announcement_ids(audited)
    assert {
        active["announcement_id"],
        expired["announcement_id"],
        replacement["announcement_id"],
        superseded["announcement_id"],
    }.issubset(audited_ids)
    superseded_row = next(
        row
        for row in audited
        if row["announcement_id"] == superseded["announcement_id"]
    )
    assert superseded_row["superseded_by"] == replacement["announcement_id"]

    recon_visible = store.list_announcements(
        engagement_id,
        active_only=False,
        include_superseded=True,
        roles=["recon"],
        now=now + 50,
    )
    assert _announcement_ids(recon_visible) == {
        active["announcement_id"],
        replacement["announcement_id"],
    }
    api_visible = store.list_announcements(
        engagement_id,
        active_only=False,
        include_superseded=True,
        roles=["api"],
        now=now + 50,
    )
    assert _announcement_ids(api_visible) == {
        expired["announcement_id"],
        replacement["announcement_id"],
        superseded["announcement_id"],
    }

    assert (
        store.acknowledge_announcement(
            active["announcement_id"],
            agent_id="recon-agent",
            org_id=org_id,
            engagement_id=engagement_id,
            now=now + 1,
        )
        is True
    )
    assert (
        store.acknowledge_announcement(
            active["announcement_id"],
            agent_id="recon-agent",
            org_id=org_id,
            engagement_id=engagement_id,
            now=now + 2,
        )
        is False
    )
    assert active["announcement_id"] in store.acknowledged_announcements(
        engagement_id, "recon-agent"
    )
    assert active["announcement_id"] not in store.acknowledged_announcements(
        engagement_id, "web-agent"
    )


def test_assignments_active_release_and_expected_expiry(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    now = harness.clock.now

    expiring = store.create_assignment(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        role="recon",
        responsibility="Temporary recon",
        assigned_by="commander",
        expires_at=now + 10,
        now=now,
    )
    durable = store.create_assignment(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="web-agent",
        role="web",
        responsibility="Web assessment",
        assigned_by="commander",
        now=now,
    )

    active_ids = {
        a["assignment_id"]
        for a in store.list_assignments(engagement_id, active_only=True, now=now + 5)
    }
    assert expiring["assignment_id"] in active_ids
    assert durable["assignment_id"] in active_ids

    later_ids = {
        a["assignment_id"]
        for a in store.list_assignments(engagement_id, active_only=True, now=now + 11)
    }
    assert expiring["assignment_id"] not in later_ids
    assert durable["assignment_id"] in later_ids

    expired_count = store.expire_assignments(engagement_id, now=now + 11)
    assert expired_count == 1
    expired_row = store.get_assignment(expiring["assignment_id"], engagement_id)
    assert expired_row["status"] == AssignmentStatus.EXPIRED.value
    assert expired_row["released_at"] == pytest.approx(now + 11)
    assert expired_row["release_reason"] == "expired"

    released = store.release_assignment(
        durable["assignment_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        actor_id="commander",
        reason="completed",
        now=now + 12,
    )
    assert released["status"] == AssignmentStatus.RELEASED.value
    assert released["released_at"] == pytest.approx(now + 12)
    assert released["release_reason"] == "completed"
    assert store.list_assignments(engagement_id, active_only=True, now=now + 12) == []


def test_notes_lifecycle_provenance_duplicates_supersede_and_stale(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    now = harness.clock.now

    note = store.create_note(
        org_id=org_id,
        engagement_id=engagement_id,
        author_agent_id="recon-agent",
        author_role="recon",
        note_type="DISCOVERY",
        knowledge_type="ENDPOINT",
        title="Login endpoint",
        content="GET /api/login returns 200",
        source_task_id="task-recon",
        evidence_refs=["ev-1", "ev-2"],
        confidence=0.8,
        relevance=0.9,
        provenance={
            "source_agent": "recon-agent",
            "tool": "nuclei",
            "command": "nuclei -u https://app.example.com",
        },
        target="https://app.example.com/api/login",
        now=now,
    )
    fetched = store.get_note(note["note_id"], engagement_id=engagement_id)
    assert fetched is not None
    assert fetched["evidence_refs"] == ["ev-1", "ev-2"]
    assert fetched["provenance"]["tool"] == "nuclei"
    assert fetched["provenance"]["evidence_refs"] == ["ev-1", "ev-2"]
    assert fetched["validation_state"] == "unverified"

    other = store.create_note(
        org_id=org_id,
        engagement_id=engagement_id,
        author_agent_id="web-agent",
        author_role="web",
        note_type="OBSERVATION",
        knowledge_type="SERVICE",
        title="Admin panel",
        content="Hidden admin route /admin",
        source_task_id="task-web",
        target="https://app.example.com/admin",
        now=now + 1,
    )

    assert _ids(store.list_notes(engagement_id, note_types=["DISCOVERY"])) == [
        note["note_id"]
    ]
    assert _ids(store.list_notes(engagement_id, knowledge_types=["SERVICE"])) == [
        other["note_id"]
    ]
    assert _ids(
        store.list_notes(engagement_id, author_agent_id="recon-agent")
    ) == [note["note_id"]]
    assert _ids(
        store.list_notes(engagement_id, source_task_id="task-web")
    ) == [other["note_id"]]

    assert note["note_id"] in _ids(
        store.search_notes(engagement_id, "login endpoint")
    )
    assert note["note_id"] in _ids(
        store.search_notes(engagement_id, "returns 200")
    )
    assert note["note_id"] in _ids(
        store.search_notes(engagement_id, "app.example.com/api/login")
    )
    assert other["note_id"] in _ids(store.search_notes(engagement_id, "admin"))

    original = store.create_note(
        org_id=org_id,
        engagement_id=engagement_id,
        author_agent_id="recon-agent",
        author_role="recon",
        note_type="OBSERVATION",
        title="Shared finding",
        content="first report",
        dedupe_key="dedupe-shared",
        now=now + 2,
    )
    count_before_duplicate = store.count_notes(engagement_id)
    duplicate = store.create_note(
        org_id=org_id,
        engagement_id=engagement_id,
        author_agent_id="web-agent",
        author_role="web",
        note_type="OBSERVATION",
        title="Shared finding",
        content="second report from peer",
        dedupe_key="dedupe-shared",
        now=now + 3,
    )
    assert duplicate["duplicate_of"] == original["note_id"]
    assert original["note_id"] != duplicate["note_id"]
    assert store.get_note(original["note_id"])["content"] == "first report"
    assert store.get_note(duplicate["note_id"])["content"] == "second report from peer"
    assert store.count_notes(engagement_id) == count_before_duplicate + 1

    replacement = store.create_note(
        org_id=org_id,
        engagement_id=engagement_id,
        author_agent_id="recon-agent",
        author_role="recon",
        note_type="OBSERVATION",
        title="Replacement finding",
        content="corrected report",
        dedupe_key="dedupe-replacement",
        now=now + 4,
    )
    superseded = store.supersede_note(
        original["note_id"],
        superseded_by=replacement["note_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        actor_id="recon-agent",
        now=now + 5,
    )
    assert superseded["superseded_by"] == replacement["note_id"]
    assert superseded["validation_state"] == "superseded"
    active_note_ids = _ids(
        store.list_notes(engagement_id, include_superseded=False, limit=100)
    )
    assert original["note_id"] not in active_note_ids
    assert replacement["note_id"] in active_note_ids
    history_note_ids = _ids(
        store.list_notes(engagement_id, include_superseded=True, limit=100)
    )
    assert original["note_id"] in history_note_ids
    assert replacement["note_id"] in history_note_ids
    assert store.get_note(original["note_id"])["content"] == "first report"

    stale_note = store.create_note(
        org_id=org_id,
        engagement_id=engagement_id,
        author_agent_id="recon-agent",
        author_role="recon",
        note_type="OBSERVATION",
        knowledge_type="TECHNOLOGY",
        title="Old banner",
        content="server banner was nginx 1.18",
        dedupe_key="dedupe-stale",
        now=now + 6,
    )
    marked_stale = store.mark_note_stale(
        stale_note["note_id"],
        engagement_id=engagement_id,
        org_id=org_id,
        actor_id="recon-agent",
        now=now + 7,
    )
    assert marked_stale["stale"] is True
    assert marked_stale["validation_state"] == "stale"
    assert stale_note["note_id"] not in _ids(
        store.list_notes(engagement_id, include_stale=False, limit=100)
    )
    assert stale_note["note_id"] in _ids(
        store.list_notes(engagement_id, include_stale=True, limit=100)
    )


def test_tasks_dedupe_state_machine_and_claim_lifecycle(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    clock = harness.clock

    task, created = store.create_task(
        org_id=org_id,
        engagement_id=engagement_id,
        title="Investigate login",
        created_by_agent_id="commander",
        dedupe_key="dedupe-task-1",
        required_capabilities=["recon"],
        now=clock.now,
    )
    assert created is True
    duplicate, created_again = store.create_task(
        org_id=org_id,
        engagement_id=engagement_id,
        title="Investigate login",
        created_by_agent_id="commander",
        dedupe_key="dedupe-task-1",
        required_capabilities=["recon"],
        now=clock.now + 1,
    )
    assert created_again is False
    assert duplicate["task_id"] == task["task_id"]
    assert store.count_tasks(engagement_id) == 1

    with pytest.raises(CoordinationValidationError):
        validate_task_transition(
            TaskStatus.ACCEPTED.value, TaskStatus.RUNNING.value
        )
    with pytest.raises(CoordinationValidationError):
        validate_task_transition(
            TaskStatus.CANCELLED.value, TaskStatus.READY.value
        )
    assert (
        validate_task_transition(
            TaskStatus.RUNNING.value, TaskStatus.SUBMITTED.value
        )
        is True
    )

    claim = store.claim_task(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        agent_role="recon",
        capabilities=["recon"],
        task_id=task["task_id"],
        lease_seconds=30,
        now=clock.now,
    )
    assert claim is not None
    assert claim["status"] == TaskStatus.RUNNING.value
    assert claim["owner_agent_id"] == "recon-agent"
    assert claim["claim_token"]
    assert claim["fencing_version"] == 1
    assert claim["attempt_count"] == 1
    assert claim["lease_expires_at"] == pytest.approx(clock.now + 30)

    clock.advance(10)
    renewed = store.renew_lease(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        lease_seconds=40,
        now=clock.now,
    )
    assert renewed["claim_token"] == claim["claim_token"]
    assert renewed["lease_expires_at"] == pytest.approx(clock.now + 40)

    progressed = store.progress_task(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        progress={"step": 1},
        note="found endpoint",
        now=clock.now,
    )
    assert progressed["status"] == TaskStatus.RUNNING.value
    assert progressed["progress"] == {"step": 1}
    assert progressed["last_progress_at"] == pytest.approx(clock.now)

    waiting = store.progress_task(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        progress={"step": 2},
        note="waiting on peer",
        status=TaskStatus.WAITING.value,
        wait_reason="need credentials",
        now=clock.now,
    )
    assert waiting["status"] == TaskStatus.WAITING.value
    assert waiting["wait_reason"] == "need credentials"

    resumed = store.progress_task(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        progress={"step": 3},
        note="resumed",
        status=TaskStatus.RUNNING.value,
        now=clock.now,
    )
    assert resumed["status"] == TaskStatus.RUNNING.value
    assert resumed["progress"] == {"step": 3}

    released = store.release_task(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        reason="pausing",
        now=clock.now,
    )
    assert released["status"] == TaskStatus.READY.value
    assert released["owner_agent_id"] is None
    assert released["claim_token"] is None
    assert released["fencing_version"] == claim["fencing_version"] + 1

    second_claim = store.claim_task(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        agent_role="recon",
        capabilities=["recon"],
        task_id=task["task_id"],
        lease_seconds=10,
        now=clock.now,
    )
    assert second_claim is not None
    assert second_claim["attempt_count"] == 2
    assert second_claim["fencing_version"] == released["fencing_version"] + 1

    clock.advance(11)
    with pytest.raises(LeaseExpiredError):
        store.renew_lease(
            org_id=org_id,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="recon-agent",
            claim_token=second_claim["claim_token"],
            lease_seconds=10,
            now=clock.now,
        )
    with pytest.raises(LeaseExpiredError):
        store.progress_task(
            org_id=org_id,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="recon-agent",
            claim_token=second_claim["claim_token"],
            note="too late",
            now=clock.now,
        )

    recovered = store.recover_expired_leases(
        engagement_id, org_id=org_id, now=clock.now
    )
    assert len(recovered) == 1
    assert recovered[0]["task_id"] == task["task_id"]
    assert recovered[0]["status"] == TaskStatus.READY.value
    assert recovered[0]["owner_agent_id"] is None
    assert recovered[0]["fencing_version"] == second_claim["fencing_version"] + 1

    third_claim = store.claim_task(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        agent_role="recon",
        capabilities=["recon"],
        task_id=task["task_id"],
        lease_seconds=60,
        now=clock.now,
    )
    assert third_claim is not None
    assert third_claim["attempt_count"] == 3
    assert third_claim["fencing_version"] == recovered[0]["fencing_version"] + 1

    submission, submission_created = store.submit_landed(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=third_claim["claim_token"],
        deliverable_summary="investigation complete",
        structured_output={"answer": 42},
        submission_key="sub-key-1",
        now=clock.now,
    )
    assert submission_created is True
    assert submission["acceptance_status"] == "PENDING"
    assert (
        store.get_task(task["task_id"], engagement_id=engagement_id)["status"]
        == TaskStatus.SUBMITTED.value
    )

    reviewed_submission, accepted_task = store.review_submission(
        submission["submission_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        decision="ACCEPTED",
        reviewer_id="commander",
        checks={"manual": "ok"},
        now=clock.now,
    )
    assert reviewed_submission["acceptance_status"] == "ACCEPTED"
    assert accepted_task["status"] == TaskStatus.ACCEPTED.value
    assert accepted_task["completed_at"] == pytest.approx(clock.now)

    reviewed_again, task_again = store.review_submission(
        submission["submission_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        decision="ACCEPTED",
        reviewer_id="commander",
        now=clock.now + 100,
    )
    assert reviewed_again["acceptance_status"] == "ACCEPTED"
    assert reviewed_again["reviewed_at"] == reviewed_submission["reviewed_at"]
    assert task_again["status"] == TaskStatus.ACCEPTED.value

    with pytest.raises(CoordinationValidationError):
        store.cancel_task(
            org_id=org_id,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            actor_id="commander",
            reason="too late",
            now=clock.now,
        )


def test_priority_ordering_and_cancel_non_terminal_task(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    now = harness.clock.now

    low, _ = store.create_task(
        org_id=org_id,
        engagement_id=engagement_id,
        title="Low priority",
        priority=1,
        required_capabilities=["recon"],
        created_by_agent_id="commander",
        now=now,
    )
    high, _ = store.create_task(
        org_id=org_id,
        engagement_id=engagement_id,
        title="High priority",
        priority=10,
        required_capabilities=["recon"],
        created_by_agent_id="commander",
        now=now + 1,
    )

    claimed = store.claim_task(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        agent_role="recon",
        capabilities=["recon"],
        lease_seconds=30,
        now=now + 2,
    )
    assert claimed is not None
    assert claimed["task_id"] == high["task_id"]

    cancelled_ready = store.cancel_task(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=low["task_id"],
        actor_id="commander",
        reason="no longer needed",
        now=now + 3,
    )
    assert cancelled_ready["status"] == TaskStatus.CANCELLED.value
    assert cancelled_ready["cancellation_reason"] == "no longer needed"
    assert cancelled_ready["completed_at"] == pytest.approx(now + 3)

    cancelled_running = store.cancel_task(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=high["task_id"],
        actor_id="commander",
        reason="stop now",
        now=now + 4,
    )
    assert cancelled_running["status"] == TaskStatus.CANCELLED.value
    assert cancelled_running["owner_agent_id"] is None
    assert cancelled_running["claim_token"] is None
    assert cancelled_running["fencing_version"] == claimed["fencing_version"] + 1


def test_submissions_idempotency_rejection_grace_and_findings_untouched(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    clock = harness.clock

    finding_id = harness.add_finding(
        endpoint="https://app.example.com/api/users"
    )
    findings_before = _findings_snapshot(harness.db_path, engagement_id)
    assert any(row["id"] == finding_id for row in findings_before)

    task, _ = store.create_task(
        org_id=org_id,
        engagement_id=engagement_id,
        title="Submission lifecycle",
        created_by_agent_id="commander",
        dedupe_key="submission-lifecycle",
        required_capabilities=["recon"],
        completion_conditions=[
            {"type": "field_required", "field": "deliverable_summary"}
        ],
        now=clock.now,
    )
    claim = store.claim_task(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        agent_role="recon",
        capabilities=["recon"],
        task_id=task["task_id"],
        lease_seconds=30,
        now=clock.now,
    )
    assert claim is not None

    submission, created = store.submit_landed(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        deliverable_summary="",
        submission_key="submit-key",
        now=clock.now,
    )
    assert created is True
    assert submission["acceptance_status"] == "PENDING"

    old_expiry = claim["lease_expires_at"]
    rejected, rejected_task = store.review_submission(
        submission["submission_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        decision="REJECTED",
        reviewer_id="commander",
        rejection_reason="missing summary",
        rejection_grace_seconds=300,
        now=clock.now + 5,
    )
    assert rejected["acceptance_status"] == "REJECTED"
    assert rejected_task["status"] == TaskStatus.REJECTED.value
    assert rejected_task["lease_expires_at"] == pytest.approx(clock.now + 5 + 300)
    assert rejected_task["lease_expires_at"] > old_expiry

    rejected_again, rejected_task_again = store.review_submission(
        submission["submission_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        decision="REJECTED",
        reviewer_id="commander",
        rejection_reason="ignored duplicate review",
        rejection_grace_seconds=999,
        now=clock.now + 50,
    )
    assert rejected_again["acceptance_status"] == "REJECTED"
    assert rejected_again["reviewed_at"] == rejected["reviewed_at"]
    assert rejected_task_again["lease_expires_at"] == rejected_task["lease_expires_at"]
    assert rejected_task_again["status"] == TaskStatus.REJECTED.value

    # Duplicate submission under the same key while the task is REJECTED returns
    # the original record instead of inserting a second landed row.
    duplicate, duplicate_created = store.submit_landed(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        deliverable_summary="",
        submission_key="submit-key",
        now=clock.now + 6,
    )
    assert duplicate_created is False
    assert duplicate["submission_id"] == submission["submission_id"]
    assert len(store.list_submissions(engagement_id, task_id=task["task_id"])) == 1

    corrected, corrected_created = store.submit_landed(
        org_id=org_id,
        engagement_id=engagement_id,
        task_id=task["task_id"],
        agent_id="recon-agent",
        claim_token=claim["claim_token"],
        deliverable_summary="corrected summary",
        submission_key="submit-key-2",
        now=clock.now + 7,
    )
    assert corrected_created is True
    assert corrected["submission_id"] != submission["submission_id"]

    accepted, accepted_task = store.review_submission(
        corrected["submission_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        decision="ACCEPTED",
        reviewer_id="commander",
        now=clock.now + 8,
    )
    assert accepted["acceptance_status"] == "ACCEPTED"
    assert accepted_task["status"] == TaskStatus.ACCEPTED.value

    accepted_again, accepted_task_again = store.review_submission(
        corrected["submission_id"],
        org_id=org_id,
        engagement_id=engagement_id,
        decision="ACCEPTED",
        reviewer_id="commander",
        now=clock.now + 100,
    )
    assert accepted_again["acceptance_status"] == "ACCEPTED"
    assert accepted_again["reviewed_at"] == accepted["reviewed_at"]
    assert accepted_task_again["status"] == TaskStatus.ACCEPTED.value

    findings_after = _findings_snapshot(harness.db_path, engagement_id)
    assert findings_after == findings_before


def test_event_log_idempotency_bounds_filters_and_cursors():
    harness = make_harness(
        # No tmp_path here; use pytest's tmp_path via a local temporary dir below.
        __import__("pathlib").Path(__import__("tempfile").mkdtemp()),
        clock=Clock(),
        limits=ResourceLimits(max_poll_batch=3),
    )
    try:
        store = harness.store
        org_id = harness.org_id
        engagement_id = harness.engagement_id
        now = harness.clock.now

        with store._tx(True) as tx:
            first_id = store.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type="note.published",
                now=now,
                agent_id="recon-agent",
                payload={"n": 1},
                idempotency_key="idem-1",
            )
            duplicate_id = store.emit_event(
                tx,
                org_id=org_id,
                engagement_id=engagement_id,
                event_type="note.published",
                now=now,
                agent_id="recon-agent",
                payload={"n": 999},
                idempotency_key="idem-1",
            )
        assert first_id > 0
        assert duplicate_id == first_id

        ids = [first_id]
        for index in range(2, 6):
            event_type = "note.published" if index % 2 == 0 else "task.created"
            with store._tx(True) as tx:
                ids.append(
                    store.emit_event(
                        tx,
                        org_id=org_id,
                        engagement_id=engagement_id,
                        event_type=event_type,
                        now=now + index,
                        agent_id="recon-agent",
                        payload={"n": index},
                        idempotency_key=f"idem-{index}",
                    )
                )
        assert len(set(ids)) == 5
        assert store.last_event_id(engagement_id) == max(ids)

        bounded = store.read_events(engagement_id, limit=100)
        assert len(bounded) == harness.store.limits.max_poll_batch == 3
        assert [event["event_id"] for event in bounded] == ids[:3]

        after = store.read_events(engagement_id, after_event_id=ids[1], limit=2)
        assert [event["event_id"] for event in after] == ids[2:4]

        created_events = store.read_events(
            engagement_id, limit=10, event_types=["task.created"]
        )
        assert created_events
        assert all(
            event["event_type"] == "task.created" for event in created_events
        )

        assert store.get_cursor(engagement_id, "consumer-a") == 0
        store.set_cursor(engagement_id, "consumer-a", ids[0], now=now)
        assert store.get_cursor(engagement_id, "consumer-a") == ids[0]

        polled = store.poll_events(engagement_id, consumer="consumer-a", limit=2)
        assert [event["event_id"] for event in polled] == ids[1:3]
        assert store.get_cursor(engagement_id, "consumer-a") == ids[2]

        polled_next = store.poll_events(
            engagement_id, consumer="consumer-a", limit=2
        )
        assert [event["event_id"] for event in polled_next] == ids[3:5]
        assert store.get_cursor(engagement_id, "consumer-a") == ids[4]
        assert store.poll_events(engagement_id, consumer="consumer-a", limit=2) == []

        assert store.get_cursor(engagement_id, "consumer-b") == 0
        peeked = store.poll_events(
            engagement_id, consumer="consumer-b", limit=1, advance=False
        )
        assert [event["event_id"] for event in peeked] == [ids[0]]
        assert store.get_cursor(engagement_id, "consumer-b") == 0

        filtered_poll = store.poll_events(
            engagement_id,
            consumer="consumer-c",
            limit=10,
            event_types=["task.created"],
        )
        assert filtered_poll
        assert all(
            event["event_type"] == "task.created" for event in filtered_poll
        )
        assert len(filtered_poll) <= harness.store.limits.max_poll_batch
    finally:
        harness.close()


def test_agents_registration_heartbeat_progress_lifecycle_and_counters(harness):
    store = harness.store
    org_id = harness.org_id
    engagement_id = harness.engagement_id
    clock = harness.clock

    agent, created = store.register_agent(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        role="recon",
        capabilities=["recon", "DISCOVERY"],
        session_id="sess-1",
        now=clock.now,
    )
    assert created is True
    assert agent["capabilities"] == ["recon", "discovery"]
    assert agent["heartbeat_sequence"] == 0

    again, created_again = store.register_agent(
        org_id=org_id,
        engagement_id=engagement_id,
        agent_id="recon-agent",
        role="recon",
        capabilities=["recon"],
        session_id="sess-2",
        now=clock.now + 1,
    )
    assert created_again is False
    assert again["agent_id"] == "recon-agent"
    assert again["capabilities"] == ["recon"]
    assert again["session_id"] == "sess-2"
    assert store.count_agents(engagement_id) == 1
    last_progress = again["last_progress_at"]

    clock.advance(10)
    beat = store.heartbeat_agent(
        engagement_id,
        "recon-agent",
        session_id="sess-3",
        resource_usage={"cpu": 0.5},
        now=clock.now,
    )
    assert beat is not None
    assert beat["heartbeat_sequence"] == 1
    assert beat["last_heartbeat_at"] == pytest.approx(clock.now)
    assert beat["last_progress_at"] == pytest.approx(last_progress)
    assert beat["resource_usage"] == {"cpu": 0.5}

    beat_again = store.heartbeat_agent(
        engagement_id, "recon-agent", now=clock.now + 1
    )
    assert beat_again["heartbeat_sequence"] == 2
    assert beat_again["last_progress_at"] == pytest.approx(last_progress)

    progress_now = clock.now + 5
    assert (
        store.record_agent_progress(
            engagement_id,
            "recon-agent",
            note="found endpoint",
            evidence=True,
            now=progress_now,
        )
        is True
    )
    progressed = store.get_agent(engagement_id, "recon-agent")
    assert progressed["last_progress_at"] == pytest.approx(progress_now)
    assert progressed["last_progress_note"] == "found endpoint"
    assert progressed["last_evidence_at"] == pytest.approx(progress_now)
    assert progressed["last_heartbeat_at"] == pytest.approx(clock.now + 1)

    waiting = store.set_agent_lifecycle(
        engagement_id,
        "recon-agent",
        "WAITING",
        reason="waiting on peer",
        now=progress_now + 1,
    )
    assert waiting["lifecycle_state"] == "WAITING"
    same = store.set_agent_lifecycle(
        engagement_id, "recon-agent", "WAITING", now=progress_now + 2
    )
    assert same["lifecycle_state"] == "WAITING"

    with pytest.raises(CoordinationValidationError):
        store.set_agent_lifecycle(
            engagement_id, "recon-agent", "TERMINATED", now=progress_now + 3
        )

    store.set_agent_lifecycle(
        engagement_id, "recon-agent", "RUNNING", now=progress_now + 4
    )
    terminating = store.set_agent_lifecycle(
        engagement_id, "recon-agent", "TERMINATING", now=progress_now + 5
    )
    assert terminating["lifecycle_state"] == "TERMINATING"
    terminated = store.set_agent_lifecycle(
        engagement_id, "recon-agent", "TERMINATED", now=progress_now + 6
    )
    assert terminated["lifecycle_state"] == "TERMINATED"
    assert terminated["terminated_at"] == pytest.approx(progress_now + 6)

    failed = store.record_agent_failure(engagement_id, "recon-agent")
    assert failed["failure_count"] == 1
    failed_again = store.record_agent_failure(engagement_id, "recon-agent")
    assert failed_again["failure_count"] == 2

    retried = store.record_agent_retry(engagement_id, "recon-agent")
    assert retried["retry_count"] == 1
    retried_again = store.record_agent_retry(engagement_id, "recon-agent")
    assert retried_again["retry_count"] == 2


def test_query_count_tracks_and_resets(harness):
    store = harness.store
    store.reset_query_count()
    assert store.query_count == 0

    store.list_agents(harness.engagement_id)
    assert store.query_count >= 1
    after_list = store.query_count

    store.get_agent(harness.engagement_id, "missing-agent")
    assert store.query_count > after_list

    store.reset_query_count()
    assert store.query_count == 0
    store.list_notes(harness.engagement_id)
    assert store.query_count >= 1


def test_submission_key_idempotency_survives_acceptance_and_rejects_foreign_reuse(
    harness,
):
    team = standard_team(harness)
    assign_standard_team(harness, team)
    api = harness.api
    task, _ = api.create_subtask(team["commander"], title="Idempotent submission")
    claim = api.claim_subtask(team["recon"], task_id=task["task_id"])
    structured = {
        "status": "completed",
        "conclusion": "no_finding",
        "summary": "done",
        "actions": [
            {
                "action_id": "idem-action-1",
                "tool": "test-tool",
                "outcome": "completed",
                "evidence_refs": ["tool:test-tool:idem-action-1"],
            }
        ],
        "findings": [],
    }
    first = api.submit_landed_work(
        team["recon"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary="done",
        structured_output=structured,
        submission_key="sub-1",
    )
    assert first["accepted"] is True
    again = api.submit_landed_work(
        team["recon"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary="done",
        submission_key="sub-1",
    )
    assert again["submission"]["submission_id"] == first["submission"]["submission_id"]
    assert again["accepted"] is True
    assert (
        len(
            harness.store.list_submissions(
                harness.engagement_id, task_id=task["task_id"]
            )
        )
        == 1
    )

    other, _ = api.create_subtask(team["commander"], title="Other task")
    other_claim = api.claim_subtask(team["web"], task_id=other["task_id"])
    assert other_claim is not None
    with pytest.raises(CoordinationValidationError):
        api.submit_landed_work(
            team["web"],
            other["task_id"],
            other_claim["claim_token"],
            deliverable_summary="done",
            submission_key="sub-1",
        )


def test_announcement_idempotency_key_is_scoped_and_deduplicates(harness):
    first, created = harness.store.create_announcement(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        author_id="commander",
        author_role="commander",
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Directive",
        content="Assess app.example.com",
        idempotency_key="ann-key-1",
    )
    assert created is True
    second, created_again = harness.store.create_announcement(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        author_id="commander",
        author_role="commander",
        announcement_type="ENGAGEMENT_DIRECTIVE",
        title="Directive",
        content="Assess app.example.com",
        idempotency_key="ann-key-1",
    )
    assert created_again is False
    assert second["announcement_id"] == first["announcement_id"]
    published = harness.store.read_events(
        harness.engagement_id, event_types=["announcement.published"], limit=50
    )
    assert len(published) == 1

    other_engagement = harness.add_other_engagement()
    with pytest.raises(CoordinationValidationError):
        harness.store.create_announcement(
            org_id=harness.org_id,
            engagement_id=other_engagement,
            author_id="commander",
            author_role="commander",
            announcement_type="ENGAGEMENT_DIRECTIVE",
            title="Directive",
            content="Assess app.example.com",
            idempotency_key="ann-key-1",
        )


def test_latest_event_timestamp_returns_true_latest_beyond_poll_batch(tmp_path):
    limits = ResourceLimits(max_poll_batch=2)
    h = make_harness(tmp_path, limits=limits)
    try:
        team = standard_team(h)
        assign_standard_team(h, team)
        stamps = []
        for index in range(5):
            h.advance(10)
            stamps.append(h.clock.now)
            h.api.publish_note(
                team["recon"],
                note_type="OBSERVATION",
                title=f"note {index}",
                content="observation",
            )
        latest = h.store.latest_event_timestamp(
            h.engagement_id, event_types=["note.published"]
        )
        assert latest == stamps[-1]
        assert h.store.last_event_id(h.engagement_id) >= 9
        assert len(h.store.read_events(h.engagement_id, limit=100)) <= 2
        assert (
            h.store.latest_event_timestamp(
                h.engagement_id, event_types=["task.failed"]
            )
            is None
        )
    finally:
        h.close()
