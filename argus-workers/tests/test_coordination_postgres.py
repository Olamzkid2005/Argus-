"""PostgreSQL coordination tests against a real, isolated test database.

These tests use the shared ``pg_dsn`` fixture (which resolves an explicit test
DSN or starts a disposable pgserver cluster) and skip automatically when no
PostgreSQL is available. Every row created is keyed by a unique engagement id
and deleted in fixture teardown.
"""

from __future__ import annotations

import threading
import uuid
from typing import Any

import pytest

from coordination.errors import (
    ClaimLostError,
    DependencyCycleError,
    LeaseExpiredError,
    TaskNotFoundError,
)
from coordination.models import ResourceLimits, TaskStatus
from coordination.schema_sqlite import COORDINATION_TABLES
from coordination.store import CoordinationStore
from database.migrations.runner import run_migrations
from tests.continuity_support import active_dsn, reset_connection_pool
from tests.coordination_support import Clock

pytestmark = pytest.mark.requires_db

ORG_ID = "00000000-0000-0000-0000-000000000001"
BASE_NOW = 1_700_000_000.0
MIGRATION_065 = "065_shared_state_coordination.sql"


def _new_engagement() -> str:
    return f"ENG-coord-pg-{uuid.uuid4().hex[:12]}"


def _store(
    dsn: str,
    *,
    clock: Any = None,
    auto_schema: bool = True,
) -> CoordinationStore:
    return CoordinationStore(
        dsn=dsn,
        clock=clock,
        limits=ResourceLimits(),
        auto_schema=auto_schema,
    )


def _create_task(
    store: CoordinationStore,
    engagement_id: str,
    *,
    title: str = "PG coordination task",
    required_capabilities: list[str] | None = None,
    max_retries: int = 3,
    dedupe_key: str | None = None,
    now: float = BASE_NOW,
) -> tuple[dict[str, Any], bool]:
    return store.create_task(
        org_id=ORG_ID,
        engagement_id=engagement_id,
        title=title,
        description="postgres coordination test task",
        required_capabilities=required_capabilities or [],
        max_retries=max_retries,
        dedupe_key=dedupe_key,
        created_by_agent_id="commander",
        now=now,
    )


def _claim(
    store: CoordinationStore,
    engagement_id: str,
    *,
    agent_id: str,
    task_id: str | None,
    lease_seconds: int = 60,
    now: float = BASE_NOW,
) -> dict[str, Any] | None:
    return store.claim_task(
        org_id=ORG_ID,
        engagement_id=engagement_id,
        agent_id=agent_id,
        agent_role="analyst",
        capabilities=[],
        task_id=task_id,
        lease_seconds=lease_seconds,
        now=now,
    )


def _delete_engagements(dsn: str, engagement_ids: list[str]) -> None:
    """Best-effort deletion of every coordination row for these engagements."""
    if not engagement_ids:
        return
    import psycopg2

    ids = list(dict.fromkeys(engagement_ids))
    try:
        conn = psycopg2.connect(dsn, connect_timeout=10)
        try:
            with conn.cursor() as cursor:
                for table in COORDINATION_TABLES:
                    if table == "coord_announcement_acks":
                        cursor.execute(
                            "DELETE FROM coord_announcement_acks "
                            "WHERE announcement_id IN ("
                            "SELECT announcement_id FROM coord_announcements "
                            "WHERE engagement_id = ANY(%s))",
                            (ids,),
                        )
                    else:
                        cursor.execute(
                            f"DELETE FROM {table} WHERE engagement_id = ANY(%s)",
                            (ids,),
                        )
            conn.commit()
        finally:
            conn.close()
    except Exception:  # pragma: no cover - cleanup must not mask a test result
        pass


@pytest.fixture(scope="session")
def pg_coord_dsn(pg_dsn):
    """The session PostgreSQL test database with coordination migrations applied."""
    run_migrations(pg_dsn)
    return pg_dsn


@pytest.fixture()
def pg_coord(pg_coord_dsn):
    """Install the test DSN as DATABASE_URL and reset the process pool around a test."""
    with active_dsn(pg_coord_dsn):
        reset_connection_pool()
        yield pg_coord_dsn
    reset_connection_pool()


@pytest.fixture()
def pg_cleanup(pg_coord_dsn):
    """Delete every coordination row the test created, even on failure."""
    engagement_ids: list[str] = []
    yield engagement_ids
    _delete_engagements(pg_coord_dsn, engagement_ids)


def test_postgres_migration_creates_all_coordination_tables(pg_dsn):
    applied = run_migrations(pg_dsn)
    assert isinstance(applied, list)

    import psycopg2

    with active_dsn(pg_dsn):
        reset_connection_pool()
        conn = psycopg2.connect(pg_dsn, connect_timeout=10)
        try:
            with conn.cursor() as cursor:
                for table in sorted(COORDINATION_TABLES):
                    cursor.execute("SELECT to_regclass(%s)", (f"public.{table}",))
                    assert cursor.fetchone()[0] is not None, f"missing table {table}"
                cursor.execute(
                    "SELECT status FROM _migrations WHERE filename = %s",
                    (MIGRATION_065,),
                )
                row = cursor.fetchone()
                assert row is not None, f"{MIGRATION_065} was not recorded"
                assert row[0] == "applied"
        finally:
            conn.close()
        reset_connection_pool()


def test_postgres_concurrent_claim_same_task_has_exactly_one_winner(
    pg_coord, pg_cleanup
):
    dsn = pg_coord
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)

    setup = _store(dsn)
    try:
        task, created = _create_task(setup, engagement_id, title="Contended PG task")
        assert created is True
        task_id = task["task_id"]
    finally:
        setup.close()

    workers = 8
    stores = [_store(dsn) for _ in range(workers)]
    barrier = threading.Barrier(workers)
    results: list[dict[str, Any] | None] = [None] * workers
    errors: list[BaseException] = []

    def run(index: int) -> None:
        try:
            barrier.wait(timeout=20)
            results[index] = _claim(
                stores[index],
                engagement_id,
                agent_id=f"pg-agent-{index}",
                task_id=task_id,
                lease_seconds=60,
                now=BASE_NOW,
            )
        except BaseException as exc:  # pragma: no cover - failure diagnostic
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=40)
        assert all(not thread.is_alive() for thread in threads)
        assert not errors, errors

        winners = [row for row in results if row is not None]
        assert len(winners) == 1
        winner = winners[0]
        assert winner["task_id"] == task_id
        assert winner["claim_token"]
        assert winner["owner_agent_id"].startswith("pg-agent-")

        inspector = _store(dsn)
        try:
            tasks = inspector.list_tasks(engagement_id)
            assert len(tasks) == 1
            active = [
                row
                for row in tasks
                if row["status"]
                in (
                    TaskStatus.ASSIGNED.value,
                    TaskStatus.RUNNING.value,
                    TaskStatus.WAITING.value,
                    TaskStatus.SUBMITTED.value,
                )
            ]
            assert len(active) == 1
            assert active[0]["owner_agent_id"] == winner["owner_agent_id"]
            assert active[0]["claim_token"] == winner["claim_token"]
            assert active[0]["attempt_count"] == 1
            assert all(
                event["event_type"] != "task.claimed"
                for event in inspector.read_events(engagement_id, event_types=["task.claimed"])
                if event["task_id"] != task_id
            )
        finally:
            inspector.close()
    finally:
        for store in stores:
            store.close()


def test_postgres_lease_recovery_and_stale_token_rejection(pg_coord, pg_cleanup):
    dsn = pg_coord
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)
    clock = Clock(BASE_NOW)
    store = _store(dsn, clock=clock)
    try:
        task, created = _create_task(
            store,
            engagement_id,
            title="PG lease recovery task",
            max_retries=3,
            now=clock.now,
        )
        assert created is True
        task_id = task["task_id"]

        claimed = _claim(
            store,
            engagement_id,
            agent_id="pg-agent-old",
            task_id=task_id,
            lease_seconds=10,
            now=clock.now,
        )
        assert claimed is not None
        old_token = claimed["claim_token"]
        old_fencing = int(claimed["fencing_version"])
        assert claimed["attempt_count"] == 1

        clock.advance(11)
        recovered = store.recover_expired_leases(
            engagement_id,
            org_id=ORG_ID,
            now=clock.now,
        )
        assert len(recovered) == 1
        recovered_task = recovered[0]
        assert recovered_task["task_id"] == task_id
        assert recovered_task["status"] == TaskStatus.READY.value
        assert recovered_task["owner_agent_id"] is None
        assert recovered_task["claim_token"] is None
        assert recovered_task["lease_expires_at"] is None
        assert int(recovered_task["fencing_version"]) == old_fencing + 1
        assert int(recovered_task["attempt_count"]) == 1

        events = store.read_events(
            engagement_id, event_types=["task.lease_recovered"]
        )
        assert len(events) == 1
        assert events[0]["task_id"] == task_id
        assert events[0]["payload"]["previous_owner"] == "pg-agent-old"

        replacement = _claim(
            store,
            engagement_id,
            agent_id="pg-agent-new",
            task_id=task_id,
            lease_seconds=60,
            now=clock.now,
        )
        assert replacement is not None
        assert replacement["owner_agent_id"] == "pg-agent-new"
        assert replacement["claim_token"] != old_token
        assert int(replacement["attempt_count"]) == 2
        assert int(replacement["fencing_version"]) == old_fencing + 2

        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.renew_lease(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=task_id,
                agent_id="pg-agent-old",
                claim_token=old_token,
                lease_seconds=60,
                now=clock.now,
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.progress_task(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=task_id,
                agent_id="pg-agent-old",
                claim_token=old_token,
                note="stale progress",
                now=clock.now,
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.submit_landed(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=task_id,
                agent_id="pg-agent-old",
                claim_token=old_token,
                deliverable_summary="stale submission",
                now=clock.now,
            )

        after = store.get_task(task_id, engagement_id=engagement_id)
        assert after is not None
        assert after["owner_agent_id"] == "pg-agent-new"
        assert after["claim_token"] == replacement["claim_token"]
        assert store.list_submissions(engagement_id, task_id=task_id) == []
    finally:
        store.close()


def test_postgres_dedupe_unique_constraint_concurrency(pg_coord, pg_cleanup):
    dsn = pg_coord
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)

    workers = 2
    stores = [_store(dsn) for _ in range(workers)]
    barrier = threading.Barrier(workers)
    results: list[tuple[dict[str, Any], bool] | None] = [None] * workers
    errors: list[BaseException] = []

    def run(index: int) -> None:
        try:
            barrier.wait(timeout=20)
            results[index] = _create_task(
                stores[index],
                engagement_id,
                title="Concurrent dedupe task",
                dedupe_key="pg-dedupe-key",
                now=BASE_NOW,
            )
        except BaseException as exc:  # pragma: no cover - failure diagnostic
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=40)
        assert all(not thread.is_alive() for thread in threads)
        assert not errors, errors
        assert all(result is not None for result in results)

        rows = [result for result in results if result is not None]
        created_flags = sorted(bool(created) for _task, created in rows)
        assert created_flags == [False, True]
        task_ids = {task["task_id"] for task, _created in rows}
        assert len(task_ids) == 1

        inspector = _store(dsn)
        try:
            stored = inspector.list_tasks(engagement_id)
            assert len(stored) == 1
            assert stored[0]["task_id"] in task_ids
            assert stored[0]["dedupe_key"] == "pg-dedupe-key"
        finally:
            inspector.close()
    finally:
        for store in stores:
            store.close()


def test_postgres_connection_usable_after_failed_operation(pg_coord, pg_cleanup):
    dsn = pg_coord
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)
    store = _store(dsn, clock=Clock(BASE_NOW))
    try:
        # A failed read/mutation must roll back its transaction, not poison the
        # connection for the next operation.
        with pytest.raises(TaskNotFoundError):
            _claim(
                store,
                engagement_id,
                agent_id="pg-agent",
                task_id=str(uuid.uuid4()),
                now=BASE_NOW,
            )

        first, created = _create_task(
            store, engagement_id, title="Recovered after missing task", now=BASE_NOW
        )
        assert created is True
        assert first["task_id"]

        second, created_second = _create_task(
            store,
            engagement_id,
            title="Dependency source",
            now=BASE_NOW,
        )
        assert created_second is True

        # A cycle rejection happens inside a write transaction and rolls back.
        store.add_dependency(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=second["task_id"],
            depends_on_task_id=first["task_id"],
            actor_id="commander",
            now=BASE_NOW,
        )
        with pytest.raises(DependencyCycleError):
            store.add_dependency(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=first["task_id"],
                depends_on_task_id=second["task_id"],
                actor_id="commander",
                now=BASE_NOW,
            )
        edges = store.list_dependencies(engagement_id)
        assert {
            (row["task_id"], row["depends_on_task_id"]) for row in edges
        } == {(second["task_id"], first["task_id"])}

        claimed = _claim(
            store,
            engagement_id,
            agent_id="pg-agent",
            task_id=first["task_id"],
            lease_seconds=120,
            now=BASE_NOW,
        )
        assert claimed is not None
        token = claimed["claim_token"]

        # A failed fencing check rolls back, then the valid renewal succeeds.
        with pytest.raises(ClaimLostError):
            store.renew_lease(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=first["task_id"],
                agent_id="pg-agent",
                claim_token="wrong-token",
                lease_seconds=120,
                now=BASE_NOW + 5,
            )
        renewed = store.renew_lease(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=first["task_id"],
            agent_id="pg-agent",
            claim_token=token,
            lease_seconds=120,
            now=BASE_NOW + 5,
        )
        assert renewed["claim_token"] == token
        assert float(renewed["lease_expires_at"]) > float(claimed["lease_expires_at"])

        persisted = store.get_task(first["task_id"], engagement_id=engagement_id)
        assert persisted is not None
        assert persisted["status"] == TaskStatus.RUNNING.value
        assert persisted["claim_token"] == token
        assert float(persisted["lease_expires_at"]) == float(
            renewed["lease_expires_at"]
        )
    finally:
        store.close()


def test_postgres_progress_submit_accept_note_and_release_paths(pg_coord, pg_cleanup):
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)
    clock = Clock(BASE_NOW)
    store = _store(pg_coord, clock=clock)
    try:
        store.register_agent(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            agent_id="pg-agent",
            role="analyst",
            capabilities=["analyst"],
            now=BASE_NOW,
        )
        store.create_assignment(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            agent_id="pg-agent",
            role="analyst",
            responsibility="PG store path test",
            assigned_by="commander",
            now=BASE_NOW,
        )
        task, _ = store.create_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            title="PG submit path",
            created_by_agent_id="commander",
            now=BASE_NOW,
        )
        claimed = _claim(
            store,
            engagement_id,
            agent_id="pg-agent",
            task_id=task["task_id"],
            lease_seconds=120,
            now=BASE_NOW,
        )
        assert claimed is not None
        token = claimed["claim_token"]

        store.heartbeat_agent(
            engagement_id, "pg-agent", resource_usage={"cpu": 1}, now=BASE_NOW + 1
        )
        progressed = store.progress_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-agent",
            claim_token=token,
            progress={"step": 1},
            note="progress",
            now=BASE_NOW + 2,
        )
        assert progressed["status"] == TaskStatus.RUNNING.value

        note = store.create_note(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            author_agent_id="pg-agent",
            author_role="analyst",
            note_type="OBSERVATION",
            title="PG note",
            content="content",
            now=BASE_NOW + 3,
        )
        stale_note = store.mark_note_stale(
            note["note_id"],
            engagement_id=engagement_id,
            org_id=ORG_ID,
            actor_id="pg-agent",
            now=BASE_NOW + 4,
        )
        assert stale_note["stale"] is True
        replacement = store.create_note(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            author_agent_id="pg-agent",
            author_role="analyst",
            note_type="OBSERVATION",
            title="PG replacement note",
            content="content",
            now=BASE_NOW + 5,
        )
        superseded = store.supersede_note(
            note["note_id"],
            superseded_by=replacement["note_id"],
            org_id=ORG_ID,
            engagement_id=engagement_id,
            actor_id="pg-agent",
            mark_stale=True,
            now=BASE_NOW + 6,
        )
        assert superseded["superseded_by"] == replacement["note_id"]

        # Substring search must use the dialect's position function (strpos on
        # PostgreSQL, instr on SQLite) instead of a SQLite-only builtin.
        found_notes = store.search_notes(engagement_id, "REPLACEMENT")
        assert [row["note_id"] for row in found_notes] == [replacement["note_id"]]
        assert store.search_notes(engagement_id, "no-such-note-substring") == []

        submission, created = store.submit_landed(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-agent",
            claim_token=token,
            deliverable_summary="done",
            structured_output={"deliverable_summary": "done"},
            evidence_refs=["pg-ref"],
            finding_ids=[],
            submission_key="pg-sub-1",
            now=BASE_NOW + 7,
        )
        assert created is True
        reviewed, accepted_task = store.review_submission(
            submission["submission_id"],
            org_id=ORG_ID,
            engagement_id=engagement_id,
            decision="ACCEPTED",
            reviewer_id="commander",
            now=BASE_NOW + 8,
        )
        assert reviewed["acceptance_status"] == "ACCEPTED"
        assert accepted_task["status"] == TaskStatus.ACCEPTED.value

        retry, created_again = store.submit_landed(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-agent",
            claim_token=token,
            deliverable_summary="done",
            submission_key="pg-sub-1",
            now=BASE_NOW + 9,
        )
        assert created_again is False
        assert retry["submission_id"] == submission["submission_id"]

        second, _ = store.create_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            title="PG release path",
            created_by_agent_id="commander",
            now=BASE_NOW + 10,
        )
        second_claim = _claim(
            store,
            engagement_id,
            agent_id="pg-agent",
            task_id=second["task_id"],
            lease_seconds=120,
            now=BASE_NOW + 11,
        )
        assert second_claim is not None
        released = store.release_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=second["task_id"],
            agent_id="pg-agent",
            claim_token=second_claim["claim_token"],
            reason="pg release",
            now=BASE_NOW + 12,
        )
        assert released["status"] == TaskStatus.READY.value
        assert released["owner_agent_id"] is None
    finally:
        store.close()


def test_postgres_real_dual_graph_bridge_writes_asset_and_hypothesis(
    pg_coord, pg_cleanup
):
    """Live proof of AC-KNOW-08/09: a coordination note updates the real dual graph."""
    import uuid

    from coordination.api import CoordinationAPI
    from coordination.identity import agent_context_from_runtime, register_runtime_agent
    from coordination.knowledge import KnowledgeBridge, default_graph_port

    engagement_id = str(uuid.uuid4())
    pg_cleanup.append(engagement_id)
    org_id = "00000000-0000-0000-0000-0000000000aa"
    clock = Clock(BASE_NOW)
    store = CoordinationStore(
        dsn=pg_coord, clock=clock, limits=ResourceLimits(), auto_schema=True
    )
    try:
        register_runtime_agent(
            store,
            agent_id="commander",
            role="commander",
            org_id=org_id,
            engagement_id=engagement_id,
            capabilities=["command"],
            is_commander=True,
        )
        register_runtime_agent(
            store,
            agent_id="recon-agent",
            role="recon",
            org_id=org_id,
            engagement_id=engagement_id,
            capabilities=["recon"],
        )
        store.create_assignment(
            org_id=org_id,
            engagement_id=engagement_id,
            agent_id="recon-agent",
            role="recon",
            responsibility="Dual-graph bridge proof",
            assigned_by="commander",
            now=BASE_NOW,
        )
        recon = agent_context_from_runtime(
            store,
            agent_id="recon-agent",
            org_id=org_id,
            engagement_id=engagement_id,
        )
        port = default_graph_port(engagement_id)
        assert port is not None, "real DualGraphActivator port unavailable"
        api = CoordinationAPI(store, knowledge=KnowledgeBridge(port))

        asset_note = api.publish_note(
            recon,
            note_type="DISCOVERY",
            title="Exposed API v2 users endpoint",
            content="Found /api/v2/users on the authorized target",
            knowledge_type="ENDPOINT",
            target="https://app.example.com/api/v2/users",
            now=BASE_NOW,
        )
        assert asset_note["graph_ref"].startswith("graph:asset:")
        hypothesis_note = api.publish_note(
            recon,
            note_type="HYPOTHESIS",
            title="Authorization boundary hypothesis",
            content="The users endpoint may rely on a weak header check",
            knowledge_type="HYPOTHESIS",
            now=BASE_NOW + 1,
        )
        assert hypothesis_note["graph_ref"].startswith("graph:investigation:")

        persisted_asset = store.get_note(asset_note["note_id"], engagement_id=engagement_id)
        persisted_hyp = store.get_note(hypothesis_note["note_id"], engagement_id=engagement_id)
        assert persisted_asset is not None and persisted_asset["graph_ref"] == asset_note["graph_ref"]
        assert persisted_hyp is not None and persisted_hyp["graph_ref"] == hypothesis_note["graph_ref"]

        import psycopg2

        conn = psycopg2.connect(pg_coord, connect_timeout=10)
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT COUNT(*) FROM graph_assets WHERE scope_id = %s::uuid "
                    "AND asset_type = 'endpoint' AND canonical_key = %s",
                    (engagement_id, "https://app.example.com/api/v2/users"),
                )
                assert cursor.fetchone()[0] >= 1
                cursor.execute(
                    "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s::uuid "
                    "AND kind = 'hint' AND payload->>'type' = 'hypothesis' "
                    "AND payload->>'hypothesis_id' = %s",
                    (engagement_id, hypothesis_note["note_id"]),
                )
                assert cursor.fetchone()[0] >= 1
            conn.commit()
        finally:
            with conn.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM graph_nodes WHERE engagement_id = %s::uuid",
                    (engagement_id,),
                )
                cursor.execute(
                    "DELETE FROM graph_assets WHERE scope_id = %s::uuid",
                    (engagement_id,),
                )
            conn.commit()
            conn.close()
    finally:
        store.close()


def test_postgres_collaborative_participants_and_rejection_correction(
    pg_coord, pg_cleanup
):
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)
    clock = Clock(BASE_NOW)
    store = _store(pg_coord, clock=clock)
    try:
        for agent_id in ("pg-a1", "pg-a2"):
            store.register_agent(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                agent_id=agent_id,
                role="analyst",
                capabilities=[],
                now=BASE_NOW,
            )
        task, _ = store.create_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            title="PG collaborative task",
            created_by_agent_id="commander",
            collaborative=True,
            now=BASE_NOW,
        )
        primary = store.claim_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            agent_id="pg-a1",
            agent_role="analyst",
            capabilities=[],
            task_id=task["task_id"],
            lease_seconds=120,
            now=BASE_NOW,
        )
        assert primary is not None and primary["owner_agent_id"] == "pg-a1"
        participant = store.claim_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            agent_id="pg-a2",
            agent_role="analyst",
            capabilities=[],
            task_id=task["task_id"],
            lease_seconds=120,
            now=BASE_NOW + 1,
        )
        assert participant is not None
        assert participant["claim_kind"] == "collaborator"
        assert participant["collaborator_agent_id"] == "pg-a2"

        primary_token = primary["claim_token"]
        participant_token = participant["claim_token"]
        store.progress_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-a1",
            claim_token=primary_token,
            progress={"owner": 1},
            now=BASE_NOW + 2,
        )
        progressed = store.progress_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-a2",
            claim_token=participant_token,
            progress={"collab": 1},
            now=BASE_NOW + 3,
        )
        assert progressed["progress"] == {"owner": 1, "collab": 1}
        renewed = store.renew_lease(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-a2",
            claim_token=participant_token,
            lease_seconds=120,
            now=BASE_NOW + 4,
        )
        assert renewed["lease_expires_at"] > BASE_NOW + 4

        submission, created = store.submit_landed(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-a1",
            claim_token=primary_token,
            deliverable_summary="first pass",
            structured_output={"deliverable_summary": "first pass"},
            now=BASE_NOW + 5,
        )
        assert created is True
        reviewed, rejected_task = store.review_submission(
            submission["submission_id"],
            org_id=ORG_ID,
            engagement_id=engagement_id,
            decision="REJECTED",
            reviewer_id="commander",
            rejection_reason="needs more evidence",
            now=BASE_NOW + 6,
        )
        assert reviewed["acceptance_status"] == "REJECTED"
        assert rejected_task["status"] == TaskStatus.REJECTED.value

        # The collaborator keeps working during the correction grace window.
        corrected_progress = store.progress_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-a2",
            claim_token=participant_token,
            progress={"collab": 2},
            now=BASE_NOW + 7,
        )
        assert corrected_progress["progress"]["collab"] == 2

        # The collaborator submits the corrected work with their own token.
        submission2, created2 = store.submit_landed(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            task_id=task["task_id"],
            agent_id="pg-a2",
            claim_token=participant_token,
            deliverable_summary="corrected pass",
            structured_output={"deliverable_summary": "corrected pass"},
            submission_key="pg-collab-sub-2",
            now=BASE_NOW + 8,
        )
        assert created2 is True
        reviewed2, accepted = store.review_submission(
            submission2["submission_id"],
            org_id=ORG_ID,
            engagement_id=engagement_id,
            decision="ACCEPTED",
            reviewer_id="commander",
            now=BASE_NOW + 9,
        )
        assert reviewed2["acceptance_status"] == "ACCEPTED"
        assert accepted["status"] == TaskStatus.ACCEPTED.value
        with pytest.raises(ClaimLostError):
            store.progress_task(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=task["task_id"],
                agent_id="pg-a2",
                claim_token=participant_token,
                now=BASE_NOW + 10,
            )
    finally:
        store.close()


def test_postgres_concurrent_idempotent_submission_returns_same_row(
    pg_coord, pg_cleanup
):
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)
    setup = _store(pg_coord, clock=Clock(BASE_NOW))
    try:
        setup.register_agent(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            agent_id="pg-a1",
            role="analyst",
            capabilities=[],
            now=BASE_NOW,
        )
        task, _ = setup.create_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            title="PG idempotent submission",
            created_by_agent_id="commander",
            now=BASE_NOW,
        )
        claimed = setup.claim_task(
            org_id=ORG_ID,
            engagement_id=engagement_id,
            agent_id="pg-a1",
            agent_role="analyst",
            capabilities=[],
            task_id=task["task_id"],
            lease_seconds=120,
            now=BASE_NOW,
        )
        assert claimed is not None
        token = claimed["claim_token"]
    finally:
        setup.close()

    results: list[tuple[str, bool]] = []
    barrier = threading.Barrier(2)
    lock = threading.Lock()

    def submit_worker(index: int) -> None:
        store = _store(pg_coord, clock=Clock(BASE_NOW + index))
        try:
            barrier.wait(timeout=10)
            row, created = store.submit_landed(
                org_id=ORG_ID,
                engagement_id=engagement_id,
                task_id=task["task_id"],
                agent_id="pg-a1",
                claim_token=token,
                deliverable_summary="idempotent",
                structured_output={"deliverable_summary": "idempotent"},
                submission_key="pg-idem-submit-1",
                now=BASE_NOW + 1 + index,
            )
            with lock:
                results.append((row["submission_id"], created))
        finally:
            store.close()

    threads = [threading.Thread(target=submit_worker, args=(i,)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(results) == 2
    assert {submission_id for submission_id, _ in results} == {
        results[0][0]
    }
    assert sorted(created for _, created in results) == [False, True]
    verify = _store(pg_coord, clock=Clock(BASE_NOW + 5))
    try:
        submissions = verify.list_submissions(
            engagement_id, task_id=task["task_id"]
        )
        assert len(submissions) == 1
    finally:
        verify.close()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))


def test_postgres_evidence_validator_handles_non_uuid_reference_without_store_error(
    pg_coord, pg_cleanup
):
    """A non-UUID reference must resolve as unknown, not as a masked PG cast error."""
    engagement_id = _new_engagement()
    pg_cleanup.append(engagement_id)
    store = _store(pg_coord)
    try:
        from coordination.governance import ArgusGovernanceGate

        resolver = ArgusGovernanceGate(store).evidence_resolver()
        assert resolver is not None
        ok, reason = resolver.resolve(
            engagement_id=engagement_id,
            ref="definitely-not-a-uuid/artifact.png",
        )
        assert ok is False
        assert reason == "unknown evidence reference"
    finally:
        store.close()
