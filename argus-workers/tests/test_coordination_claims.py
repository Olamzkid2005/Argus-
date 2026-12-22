"""Shared-state coordination claim, lease and fencing tests (SQLite)."""

from __future__ import annotations

import threading
from typing import Any

import pytest

from coordination.errors import ClaimLostError, LeaseExpiredError
from coordination.models import ResourceLimits, TaskStatus
from coordination.store import CoordinationStore
from tests.coordination_support import Clock

ORG_ID = "00000000-0000-0000-0000-000000000001"
ENGAGEMENT_ID = "ENG-claims-test"
BASE_NOW = 1_700_000_000.0


def _store(path: str, *, clock: Any = None, auto_schema: bool = True) -> CoordinationStore:
    return CoordinationStore(
        sqlite_path=path,
        clock=clock,
        limits=ResourceLimits(),
        auto_schema=auto_schema,
    )


def _create_task(
    store: CoordinationStore,
    *,
    title: str = "Exclusive task",
    required_capabilities: list[str] | None = None,
    max_retries: int = 3,
    now: float = BASE_NOW,
) -> dict[str, Any]:
    task, created = store.create_task(
        org_id=ORG_ID,
        engagement_id=ENGAGEMENT_ID,
        title=title,
        description="claim test task",
        required_capabilities=required_capabilities or [],
        max_retries=max_retries,
        created_by_agent_id="commander",
        now=now,
    )
    assert created is True
    return task


def _claim(
    store: CoordinationStore,
    *,
    agent_id: str,
    task_id: str | None,
    capabilities: list[str] | None = None,
    lease_seconds: int = 60,
    allow_any: bool = False,
    now: float = BASE_NOW,
) -> dict[str, Any] | None:
    return store.claim_task(
        org_id=ORG_ID,
        engagement_id=ENGAGEMENT_ID,
        agent_id=agent_id,
        agent_role="analyst",
        capabilities=capabilities or [],
        task_id=task_id,
        lease_seconds=lease_seconds,
        allow_any=allow_any,
        now=now,
    )


def test_sqlite_concurrent_claim_same_task_has_exactly_one_winner(tmp_path):
    db_path = str(tmp_path / "claims.db")
    setup = _store(db_path)
    try:
        task = _create_task(setup, title="Contended exclusive task")
        task_id = task["task_id"]
    finally:
        setup.close()

    workers = 8
    stores = [_store(db_path, auto_schema=True) for _ in range(workers)]
    barrier = threading.Barrier(workers)
    results: list[dict[str, Any] | None] = [None] * workers
    errors: list[BaseException] = []

    def run(index: int) -> None:
        try:
            barrier.wait(timeout=15)
            results[index] = _claim(
                stores[index],
                agent_id=f"agent-{index}",
                task_id=task_id,
                now=BASE_NOW,
            )
        except BaseException as exc:  # pragma: no cover - failure diagnostic
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert not errors, errors

        winners = [row for row in results if row is not None]
        assert len(winners) == 1
        winner = winners[0]
        assert winner["task_id"] == task_id
        assert winner["claim_token"]
        assert winner["owner_agent_id"].startswith("agent-")

        inspector = _store(db_path)
        try:
            tasks = inspector.list_tasks(ENGAGEMENT_ID)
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
            assert active[0]["task_id"] == task_id
            assert active[0]["owner_agent_id"] == winner["owner_agent_id"]
            assert active[0]["claim_token"] == winner["claim_token"]
            assert active[0]["attempt_count"] == 1
            tokens = [row["claim_token"] for row in active if row.get("claim_token")]
            assert len(tokens) == len(set(tokens)) == 1
        finally:
            inspector.close()
    finally:
        for store in stores:
            store.close()


def test_sqlite_concurrent_claim_five_tasks_eight_agents_claimed_at_most_once(tmp_path):
    db_path = str(tmp_path / "claims-many.db")
    setup = _store(db_path)
    try:
        task_ids = {
            _create_task(setup, title=f"Contended task {i}")["task_id"]
            for i in range(5)
        }
        assert len(task_ids) == 5
    finally:
        setup.close()

    workers = 8
    stores = [_store(db_path, auto_schema=True) for _ in range(workers)]
    barrier = threading.Barrier(workers)
    results: list[dict[str, Any] | None] = [None] * workers
    errors: list[BaseException] = []

    def run(index: int) -> None:
        try:
            barrier.wait(timeout=15)
            results[index] = _claim(
                stores[index],
                agent_id=f"agent-{index}",
                task_id=None,
                now=BASE_NOW,
            )
        except BaseException as exc:  # pragma: no cover - failure diagnostic
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert not errors, errors

        winners = [row for row in results if row is not None]
        assert len(winners) == 5
        claimed_ids = [row["task_id"] for row in winners]
        assert len(claimed_ids) == len(set(claimed_ids))
        assert set(claimed_ids) == task_ids
        assert all(row["claim_token"] for row in winners)
        assert len({row["claim_token"] for row in winners}) == 5
        assert all(row["attempt_count"] == 1 for row in winners)

        inspector = _store(db_path)
        try:
            stored = inspector.list_tasks(ENGAGEMENT_ID)
            assert len(stored) == 5
            assert all(row["status"] == TaskStatus.RUNNING.value for row in stored)
            assert all(row["attempt_count"] == 1 for row in stored)
            assert len({row["owner_agent_id"] for row in stored}) == 5
        finally:
            inspector.close()
    finally:
        for store in stores:
            store.close()


def test_idempotent_claim_same_owner_and_different_agent_blocked_while_live(tmp_path):
    db_path = str(tmp_path / "idem.db")
    store = _store(db_path)
    try:
        task = _create_task(store, title="Idempotent claim task")
        task_id = task["task_id"]

        first = _claim(store, agent_id="agent-a", task_id=task_id, lease_seconds=120, now=BASE_NOW)
        assert first is not None
        assert first["attempt_count"] == 1
        assert first["fencing_version"] == 1

        again = _claim(
            store,
            agent_id="agent-a",
            task_id=task_id,
            lease_seconds=120,
            now=BASE_NOW + 10,
        )
        assert again is not None
        assert again["task_id"] == first["task_id"]
        assert again["claim_token"] == first["claim_token"]
        assert again["owner_agent_id"] == "agent-a"
        assert again["attempt_count"] == 1
        assert again["fencing_version"] == first["fencing_version"]

        other = _claim(
            store,
            agent_id="agent-b",
            task_id=task_id,
            lease_seconds=120,
            now=BASE_NOW + 10,
        )
        assert other is None
        stored = store.get_task(task_id, engagement_id=ENGAGEMENT_ID)
        assert stored is not None
        assert stored["owner_agent_id"] == "agent-a"
        assert stored["claim_token"] == first["claim_token"]
        assert stored["attempt_count"] == 1
    finally:
        store.close()


def test_claim_capabilities_match_mismatch_and_commander_allow_any(tmp_path):
    db_path = str(tmp_path / "caps.db")
    store = _store(db_path)
    try:
        task = _create_task(
            store,
            title="Capability gated task",
            required_capabilities=["web", "api"],
        )
        task_id = task["task_id"]

        mismatch = _claim(
            store,
            agent_id="agent-web-only",
            task_id=task_id,
            capabilities=["web"],
        )
        assert mismatch is None

        match = _claim(
            store,
            agent_id="agent-full",
            task_id=task_id,
            capabilities=["web", "api", "recon"],
        )
        assert match is not None
        assert match["owner_agent_id"] == "agent-full"
        assert match["required_capabilities"] == ["web", "api"]

        commander_task = _create_task(
            store,
            title="Commander override task",
            required_capabilities=["infra"],
        )
        commander_claim = _claim(
            store,
            agent_id="commander",
            task_id=commander_task["task_id"],
            capabilities=[],
            allow_any=True,
        )
        assert commander_claim is not None
        assert commander_claim["owner_agent_id"] == "commander"
        assert commander_claim["task_id"] == commander_task["task_id"]
    finally:
        store.close()


def test_lease_renewal_valid_wrong_token_wrong_agent_and_expiry(tmp_path):
    db_path = str(tmp_path / "renew.db")
    clock = Clock(BASE_NOW)
    store = _store(db_path, clock=clock)
    try:
        task = _create_task(store, title="Lease renewal task", now=clock.now)
        claimed = _claim(
            store,
            agent_id="agent-a",
            task_id=task["task_id"],
            lease_seconds=100,
            now=clock.now,
        )
        assert claimed is not None
        original_expiry = float(claimed["lease_expires_at"])
        assert original_expiry == pytest.approx(clock.now + 100)
        token = claimed["claim_token"]

        clock.advance(30)
        renewed = store.renew_lease(
            org_id=ORG_ID,
            engagement_id=ENGAGEMENT_ID,
            task_id=task["task_id"],
            agent_id="agent-a",
            claim_token=token,
            lease_seconds=300,
            now=clock.now,
        )
        assert float(renewed["lease_expires_at"]) == pytest.approx(clock.now + 300)
        assert float(renewed["lease_expires_at"]) > original_expiry
        assert float(renewed["lease_heartbeat_at"]) == pytest.approx(clock.now)
        assert renewed["claim_token"] == token

        with pytest.raises(ClaimLostError):
            store.renew_lease(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task["task_id"],
                agent_id="agent-a",
                claim_token="wrong-token",
                lease_seconds=300,
                now=clock.now,
            )

        with pytest.raises(ClaimLostError):
            store.renew_lease(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task["task_id"],
                agent_id="agent-b",
                claim_token=token,
                lease_seconds=300,
                now=clock.now,
            )

        clock.set(float(renewed["lease_expires_at"]) + 1)
        with pytest.raises(LeaseExpiredError):
            store.renew_lease(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task["task_id"],
                agent_id="agent-a",
                claim_token=token,
                lease_seconds=300,
                now=clock.now,
            )
    finally:
        store.close()


def test_lease_expiry_recovery_requeues_fences_and_blocks_old_owner(tmp_path):
    db_path = str(tmp_path / "recover.db")
    clock = Clock(BASE_NOW)
    store = _store(db_path, clock=clock)
    try:
        task = _create_task(store, title="Expiring lease task", max_retries=3, now=clock.now)
        task_id = task["task_id"]
        claimed = _claim(
            store,
            agent_id="agent-a",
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
            ENGAGEMENT_ID,
            org_id=ORG_ID,
            now=clock.now,
        )
        assert len(recovered) == 1
        recovered_task = recovered[0]
        assert recovered_task["task_id"] == task_id
        assert recovered_task["status"] == TaskStatus.READY.value
        assert recovered_task["owner_agent_id"] is None
        assert recovered_task["owner_role"] is None
        assert recovered_task["claim_token"] is None
        assert recovered_task["lease_expires_at"] is None
        assert recovered_task["fencing_version"] == old_fencing + 1
        assert recovered_task["attempt_count"] == 1

        recovery_events = store.read_events(
            ENGAGEMENT_ID, event_types=["task.lease_recovered"]
        )
        assert len(recovery_events) == 1
        assert recovery_events[0]["task_id"] == task_id
        assert recovery_events[0]["payload"]["previous_owner"] == "agent-a"
        assert recovery_events[0]["payload"]["new_status"] == TaskStatus.READY.value

        replacement = _claim(
            store,
            agent_id="agent-b",
            task_id=task_id,
            lease_seconds=60,
            now=clock.now,
        )
        assert replacement is not None
        assert replacement["owner_agent_id"] == "agent-b"
        assert replacement["claim_token"] != old_token
        assert replacement["attempt_count"] == 2
        assert replacement["fencing_version"] == old_fencing + 2

        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.renew_lease(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task_id,
                agent_id="agent-a",
                claim_token=old_token,
                lease_seconds=60,
                now=clock.now,
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.progress_task(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task_id,
                agent_id="agent-a",
                claim_token=old_token,
                note="stale progress",
                now=clock.now,
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.submit_landed(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task_id,
                agent_id="agent-a",
                claim_token=old_token,
                deliverable_summary="stale submission",
                now=clock.now,
            )

        after = store.get_task(task_id, engagement_id=ENGAGEMENT_ID)
        assert after is not None
        assert after["owner_agent_id"] == "agent-b"
        assert after["claim_token"] == replacement["claim_token"]
        assert store.list_submissions(ENGAGEMENT_ID, task_id=task_id) == []
    finally:
        store.close()


def test_fencing_version_increases_on_claim_release_and_recovery(tmp_path):
    db_path = str(tmp_path / "fencing.db")
    store = _store(db_path)
    try:
        task = _create_task(store, title="Fenced ownership task", now=BASE_NOW)
        task_id = task["task_id"]

        first = _claim(
            store,
            agent_id="agent-a",
            task_id=task_id,
            lease_seconds=10,
            now=BASE_NOW,
        )
        assert first is not None
        v1 = int(first["fencing_version"])

        released = store.release_task(
            org_id=ORG_ID,
            engagement_id=ENGAGEMENT_ID,
            task_id=task_id,
            agent_id="agent-a",
            claim_token=first["claim_token"],
            reason="handoff",
            now=BASE_NOW + 2,
        )
        assert released["status"] == TaskStatus.READY.value
        v2 = int(released["fencing_version"])
        assert v2 > v1

        second = _claim(
            store,
            agent_id="agent-b",
            task_id=task_id,
            lease_seconds=10,
            now=BASE_NOW + 2,
        )
        assert second is not None
        v3 = int(second["fencing_version"])
        assert v3 > v2

        recovered = store.recover_expired_leases(
            ENGAGEMENT_ID,
            org_id=ORG_ID,
            now=BASE_NOW + 20,
        )
        assert len(recovered) == 1
        v4 = int(recovered[0]["fencing_version"])
        assert v4 > v3

        third = _claim(
            store,
            agent_id="agent-c",
            task_id=task_id,
            lease_seconds=60,
            now=BASE_NOW + 20,
        )
        assert third is not None
        v5 = int(third["fencing_version"])
        assert v5 > v4
        assert [v1, v2, v3, v4, v5] == sorted({v1, v2, v3, v4, v5})

        # Old worker A cannot publish authoritative results after ownership
        # moved to C (via B and recovery).
        with pytest.raises(ClaimLostError):
            store.submit_landed(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task_id,
                agent_id="agent-a",
                claim_token=first["claim_token"],
                deliverable_summary="authoritative stale result",
                now=BASE_NOW + 21,
            )
        assert store.list_submissions(ENGAGEMENT_ID, task_id=task_id) == []
        after = store.get_task(task_id, engagement_id=ENGAGEMENT_ID)
        assert after is not None
        assert after["owner_agent_id"] == "agent-c"
        assert after["claim_token"] == third["claim_token"]
    finally:
        store.close()


def test_lease_expiry_no_duplicate_active_execution_and_accepts_new_owner_submission(tmp_path):
    db_path = str(tmp_path / "no-duplicate.db")
    clock = Clock(BASE_NOW)
    store = _store(db_path, clock=clock)
    try:
        task = _create_task(store, title="Single live execution task", now=clock.now)
        task_id = task["task_id"]
        old_claim = _claim(
            store,
            agent_id="agent-old",
            task_id=task_id,
            lease_seconds=10,
            now=clock.now,
        )
        assert old_claim is not None

        clock.advance(11)
        recovered = store.recover_expired_leases(
            ENGAGEMENT_ID, org_id=ORG_ID, now=clock.now
        )
        assert len(recovered) == 1
        new_claim = _claim(
            store,
            agent_id="agent-new",
            task_id=task_id,
            lease_seconds=60,
            now=clock.now,
        )
        assert new_claim is not None

        active = store.list_tasks(
            ENGAGEMENT_ID,
            statuses=[
                TaskStatus.ASSIGNED.value,
                TaskStatus.RUNNING.value,
                TaskStatus.WAITING.value,
                TaskStatus.SUBMITTED.value,
            ],
        )
        assert len(active) == 1
        assert active[0]["task_id"] == task_id
        assert active[0]["owner_agent_id"] == "agent-new"
        assert active[0]["claim_token"] == new_claim["claim_token"]
        assert active[0]["claim_token"] != old_claim["claim_token"]
        assert active[0]["attempt_count"] == 2

        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            store.submit_landed(
                org_id=ORG_ID,
                engagement_id=ENGAGEMENT_ID,
                task_id=task_id,
                agent_id="agent-old",
                claim_token=old_claim["claim_token"],
                deliverable_summary="old worker output",
                now=clock.now,
            )
        assert store.list_submissions(ENGAGEMENT_ID, task_id=task_id) == []

        submission, created = store.submit_landed(
            org_id=ORG_ID,
            engagement_id=ENGAGEMENT_ID,
            task_id=task_id,
            agent_id="agent-new",
            claim_token=new_claim["claim_token"],
            deliverable_summary="new owner output",
            now=clock.now,
        )
        assert created is True
        assert submission["agent_id"] == "agent-new"
        assert submission["task_id"] == task_id
        assert len(store.list_submissions(ENGAGEMENT_ID, task_id=task_id)) == 1

        reviewed, accepted_task = store.review_submission(
            submission["submission_id"],
            org_id=ORG_ID,
            engagement_id=ENGAGEMENT_ID,
            decision="ACCEPTED",
            reviewer_id="reviewer",
            now=clock.now,
        )
        assert reviewed["acceptance_status"] == "ACCEPTED"
        assert accepted_task["status"] == TaskStatus.ACCEPTED.value
        submissions = store.list_submissions(ENGAGEMENT_ID, task_id=task_id)
        assert len(submissions) == 1
        assert submissions[0]["agent_id"] == "agent-new"
        assert all(row["agent_id"] != "agent-old" for row in submissions)
    finally:
        store.close()


def test_claimed_task_has_ownership_metadata(tmp_path):
    db_path = str(tmp_path / "metadata.db")
    clock = Clock(BASE_NOW)
    store = _store(db_path, clock=clock)
    try:
        task = _create_task(store, title="Metadata task", required_capabilities=["recon"])
        claimed = _claim(
            store,
            agent_id="recon-agent",
            task_id=task["task_id"],
            capabilities=["recon"],
            lease_seconds=120,
            now=clock.now,
        )
        assert claimed is not None
        assert claimed["owner_agent_id"] == "recon-agent"
        assert claimed["owner_role"] == "analyst"
        assert claimed["lease_expires_at"] == pytest.approx(clock.now + 120)
        assert claimed["lease_heartbeat_at"] == pytest.approx(clock.now)
        assert claimed["started_at"] == pytest.approx(clock.now)
        assert claimed["attempt_count"] == 1
        assert claimed["claim_token"]
        assert isinstance(claimed["claim_token"], str)
        assert claimed["fencing_version"] == 1
        assert claimed["status"] == TaskStatus.RUNNING.value

        stored = store.get_task(task["task_id"], engagement_id=ENGAGEMENT_ID)
        assert stored is not None
        for field in (
            "owner_agent_id",
            "lease_expires_at",
            "attempt_count",
            "claim_token",
            "fencing_version",
            "status",
        ):
            assert stored[field] == claimed[field]
    finally:
        store.close()


def test_claim_and_lease_persist_across_store_restart(tmp_path):
    db_path = str(tmp_path / "restart.db")
    clock = Clock(BASE_NOW)
    first = _store(db_path, clock=clock)
    try:
        task = _create_task(first, title="Persisted claim task", now=clock.now)
        task_id = task["task_id"]
        claimed = _claim(
            first,
            agent_id="agent-a",
            task_id=task_id,
            lease_seconds=120,
            now=clock.now,
        )
        assert claimed is not None
        token = claimed["claim_token"]
        lease_expiry = float(claimed["lease_expires_at"])
    finally:
        first.close()

    reopened = _store(db_path, clock=clock, auto_schema=True)
    try:
        persisted = reopened.get_task(task_id, engagement_id=ENGAGEMENT_ID)
        assert persisted is not None
        assert persisted["status"] == TaskStatus.RUNNING.value
        assert persisted["owner_agent_id"] == "agent-a"
        assert persisted["claim_token"] == token
        assert float(persisted["lease_expires_at"]) == pytest.approx(lease_expiry)
        assert persisted["attempt_count"] == 1
        assert persisted["fencing_version"] == claimed["fencing_version"]

        blocked = _claim(
            reopened,
            agent_id="agent-b",
            task_id=task_id,
            lease_seconds=120,
            now=clock.now + 5,
        )
        assert blocked is None

        renewed = reopened.renew_lease(
            org_id=ORG_ID,
            engagement_id=ENGAGEMENT_ID,
            task_id=task_id,
            agent_id="agent-a",
            claim_token=token,
            lease_seconds=300,
            now=clock.now + 5,
        )
        assert renewed["claim_token"] == token
        assert float(renewed["lease_expires_at"]) == pytest.approx(clock.now + 305)
    finally:
        reopened.close()
