"""D4 regression: the hard timeout measures execution time, not record age.

At baseline ``_check_timeout`` used ``min(task start, engagements.created_at)``
and ``get_remaining_time`` used a third clock (``self.start_time``). A resumed
engagement, or one created earlier and run later, therefore timed out on its
first phase.

Execution time is now ``started_at`` (claimed once for the engagement, shared by
every phase and worker) and ``resumed_at`` (set by an explicit resume).
``created_at`` is never used and never rewritten.
"""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from config.constants import HARD_TIMEOUT_SECONDS
from orchestrator_pkg.orchestrator import Orchestrator


def _db_available() -> bool:
    url = os.getenv("DATABASE_URL", os.getenv("TEST_DATABASE_URL"))
    if not url:
        return False
    try:
        import psycopg2

        psycopg2.connect(url, connect_timeout=3)
        return True
    except Exception:
        return False


DB_AVAILABLE = _db_available()


class FakeEngagementRepo:
    """Records claims and returns whatever execution clock the test sets."""

    def __init__(self, **stamps):
        self.stamps = stamps
        self.claims = 0

    def claim_execution_start(self, _engagement_id):
        self.claims += 1
        return dict(self.stamps)


def _orchestrator(repo=None, engagement_id="eng-timeout", start_time=None):
    o = Orchestrator.__new__(Orchestrator)
    o.engagement_id = engagement_id
    o.start_time = start_time if start_time is not None else time.time()
    o._timeout_reference = None
    o.engagement_repo = repo
    return o


# ── unit: the clock itself ───────────────────────────────────────────────


def test_old_record_with_a_fresh_execution_start_does_not_time_out():
    repo = FakeEngagementRepo(
        created_at=datetime.now() - timedelta(hours=3),
        started_at=datetime.now(),
        resumed_at=None,
    )
    o = _orchestrator(repo)
    o._check_timeout()  # must not raise
    assert o._timeout_reference == pytest.approx(time.time(), abs=5)


def test_execution_past_the_hard_limit_times_out():
    repo = FakeEngagementRepo(
        created_at=datetime.now(),
        started_at=datetime.now() - timedelta(seconds=HARD_TIMEOUT_SECONDS + 60),
        resumed_at=None,
    )
    o = _orchestrator(repo)
    with pytest.raises(Exception) as excinfo:
        o._check_timeout()
    assert "hard timeout" in str(excinfo.value)


def test_resume_resets_the_clock():
    repo = FakeEngagementRepo(
        created_at=datetime.now() - timedelta(days=2),
        started_at=datetime.now() - timedelta(days=2),
        resumed_at=datetime.now(),
    )
    o = _orchestrator(repo)
    o._check_timeout()
    assert o.get_remaining_time() > HARD_TIMEOUT_SECONDS - 60


def test_created_at_is_never_the_reference():
    # The regression at baseline: a three-hour-old record was terminated even
    # though execution had just begun. created_at must not influence the clock.
    repo = FakeEngagementRepo(
        created_at=datetime.now() - timedelta(hours=3),
        started_at=datetime.now(),
        resumed_at=None,
    )
    o = _orchestrator(repo)
    o._check_timeout()
    assert o.get_elapsed_time() < 60


def test_no_repository_uses_the_task_clock():
    o = _orchestrator(repo=None, start_time=time.time() - 10)
    o._check_timeout()
    assert 9 <= o.get_elapsed_time() <= 60
    assert HARD_TIMEOUT_SECONDS - 60 < o.get_remaining_time() <= HARD_TIMEOUT_SECONDS


def test_claim_failure_falls_back_to_the_task_clock():
    class Broken:
        def claim_execution_start(self, _engagement_id):
            raise RuntimeError("database unavailable")

    o = _orchestrator(Broken())
    o._check_timeout()  # no raise: the task's own start time still bounds it
    assert o._timeout_reference == pytest.approx(o.start_time, abs=0.001)


def test_timeout_and_remaining_time_share_one_clock():
    o = _orchestrator(repo=None)
    o._timeout_reference = time.time() - 100
    assert o.get_remaining_time() == pytest.approx(
        HARD_TIMEOUT_SECONDS - 100, abs=2
    )
    o._timeout_reference = time.time() - HARD_TIMEOUT_SECONDS - 5
    assert o.get_remaining_time() == 0.0
    with pytest.raises(Exception):
        o._check_timeout()


def test_the_claim_is_resolved_once_per_orchestrator():
    repo = FakeEngagementRepo(started_at=datetime.now(), resumed_at=None)
    o = _orchestrator(repo)
    o._check_timeout()
    o._check_timeout()
    o.get_remaining_time()
    assert repo.claims == 1


# ── database: durability across phases and restarts ─────────────────────


@pytest.mark.skipif(not DB_AVAILABLE, reason="DATABASE_URL not reachable")
class TestExecutionClockPersistence:
    @pytest.fixture(autouse=True)
    def _cleanup(self):
        """Remove the engagements this test created.

        Other suites (the planner drain, active-engagement listing) read every
        running engagement, so leaving rows behind turns this file into
        cross-test contamination.
        """
        self._created: list[str] = []
        yield
        if not self._created:
            return
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    "DELETE FROM engagements WHERE id = ANY(%s::uuid[])",
                    (self._created,),
                )
        except Exception:
            pass

    def _insert(self, status="running", created_ago_hours=3):
        from database.connection import db_cursor

        engagement_id = str(uuid.uuid4())
        with db_cursor() as cursor:
            cursor.execute(
                "INSERT INTO engagements (id, target, target_url, status, created_at) "
                "VALUES (%s, %s, %s, %s, NOW() - (%s * INTERVAL '1 hour'))",
                (
                    engagement_id,
                    "http://lab.local",
                    "http://lab.local",
                    status,
                    created_ago_hours,
                ),
            )
        self._created.append(engagement_id)
        return engagement_id

    def _set_started(self, engagement_id, hours_ago):
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                "UPDATE engagements SET started_at = NOW() - (%s * INTERVAL '1 hour') "
                "WHERE id = %s",
                (hours_ago, engagement_id),
            )

    def _clock(self, engagement_id):
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                "SELECT created_at, started_at, resumed_at FROM engagements WHERE id = %s",
                (engagement_id,),
            )
            return cursor.fetchone()

    def test_old_record_gets_a_fresh_execution_start_and_does_not_time_out(self):
        from database.repositories.engagement_repository import EngagementRepository

        engagement_id = self._insert(created_ago_hours=3)
        repo = EngagementRepository()
        o = _orchestrator(repo, engagement_id=engagement_id)
        o._check_timeout()
        created_at, started_at, _resumed = self._clock(engagement_id)
        now = datetime.now(UTC)
        assert created_at < now - timedelta(hours=2)
        assert abs((started_at - now).total_seconds()) < 120

    def test_execution_clock_survives_a_new_worker_and_phases(self):
        from database.repositories.engagement_repository import EngagementRepository

        engagement_id = self._insert(created_ago_hours=3)
        repo = EngagementRepository()
        first = _orchestrator(repo, engagement_id=engagement_id)
        first._check_timeout()
        _created, started_first, _r = self._clock(engagement_id)

        # A new Orchestrator is what a later Celery phase (or a restarted
        # worker) builds: it must reuse the same clock, not reset it.
        second = _orchestrator(repo, engagement_id=engagement_id)
        second._check_timeout()
        _created2, started_second, _r2 = self._clock(engagement_id)
        assert started_first == started_second

    def test_execution_past_the_limit_times_out(self):
        engagement_id = self._insert(created_ago_hours=1)
        self._set_started(engagement_id, hours_ago=3)
        from database.repositories.engagement_repository import EngagementRepository

        o = _orchestrator(EngagementRepository(), engagement_id=engagement_id)
        with pytest.raises(Exception) as excinfo:
            o._check_timeout()
        assert "hard timeout" in str(excinfo.value)

    def test_explicit_resume_restarts_the_clock(self):
        from database.repositories.engagement_repository import EngagementRepository

        engagement_id = self._insert(created_ago_hours=1)
        self._set_started(engagement_id, hours_ago=3)
        repo = EngagementRepository()
        resumed = repo.resume_execution(engagement_id)
        assert resumed is not None and resumed["resumed_at"] is not None

        o = _orchestrator(repo, engagement_id=engagement_id)
        o._check_timeout()  # no raise after an explicit resume
        assert o.get_elapsed_time() < 60
