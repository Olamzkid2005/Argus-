"""Local engagement ids must not cost us the tool metric.

``tool_metrics.engagement_id`` is UUID-typed and nullable, but the CLI mints
local engagement ids (``ENG-mx4emgog-27``) that name a SQLite row, not a
PostgreSQL one. Handing one to the insert raised

    invalid input syntax for type uuid: "eng"

and the caller only *logged* it, so every tool execution in a local run lost its
metric. These tests pin the decision at the persistence boundary: the row is
still written, the engagement association becomes NULL, and genuine UUID ids
keep their association.

The last test exercises a real PostgreSQL when the environment provides one;
the rest are hermetic and always run.
"""

import os
import sys
import uuid
from contextlib import contextmanager

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from database.repositories.tool_metrics_repository import ToolMetricsRepository

LOCAL_ENGAGEMENT_ID = "ENG-mx4emgog-27"


class _FakeCursor:
    """Captures the INSERT without a database."""

    def __init__(self) -> None:
        self.executions: list[tuple[str, tuple]] = []

    def execute(self, sql, params=None):  # noqa: ANN001 - mirrors psycopg2
        self.executions.append((sql, params))

    def fetchone(self):
        # record_metric reads back the generated id
        return (self.executions[-1][1][0],) if self.executions else None


@pytest.fixture
def repository(monkeypatch):
    repo = ToolMetricsRepository("postgresql://unused/unused")
    cursor = _FakeCursor()

    @contextmanager
    def fake_db_operation(commit=True, cursor_factory=None):  # noqa: ANN001
        yield (None, cursor)

    monkeypatch.setattr(repo, "db_operation", fake_db_operation)
    return repo, cursor


def _inserted_engagement_id(cursor: _FakeCursor):
    """The 5th bind parameter of the single INSERT that ran."""
    assert len(cursor.executions) == 1, "record_metric must issue exactly one INSERT"
    return cursor.executions[0][1][4]


class TestLocalEngagementIdIsRecordedWithoutAnAssociation:
    def test_metric_survives_with_a_null_engagement(self, repository):
        repo, cursor = repository

        metric_id = repo.record_metric(
            tool_name="eslint",
            duration_ms=130,
            success=False,
            engagement_id=LOCAL_ENGAGEMENT_ID,
        )

        # The record exists — nothing was dropped.
        uuid.UUID(metric_id)
        assert _inserted_engagement_id(cursor) is None

    def test_the_insert_never_carries_the_local_id(self, repository):
        repo, cursor = repository

        repo.record_metric(
            tool_name="nuclei",
            duration_ms=12,
            success=True,
            engagement_id=LOCAL_ENGAGEMENT_ID,
        )

        params = cursor.executions[0][1]
        assert LOCAL_ENGAGEMENT_ID not in params
        assert _inserted_engagement_id(cursor) is None

    def test_an_empty_id_is_not_treated_as_a_uuid(self, repository):
        repo, cursor = repository

        repo.record_metric(tool_name="httpx", duration_ms=1, success=True, engagement_id="")

        assert _inserted_engagement_id(cursor) is None


class TestUuidEngagementsKeepTheirAssociation:
    def test_uuid_string_is_preserved(self, repository):
        repo, cursor = repository
        engagement_id = str(uuid.uuid4())

        repo.record_metric(
            tool_name="nuclei",
            duration_ms=1500,
            success=True,
            engagement_id=engagement_id,
        )

        assert _inserted_engagement_id(cursor) == engagement_id

    def test_uuid_instance_is_preserved(self, repository):
        repo, cursor = repository
        engagement_id = uuid.uuid4()

        repo.record_metric(
            tool_name="nuclei",
            duration_ms=1500,
            success=True,
            engagement_id=engagement_id,
        )

        assert _inserted_engagement_id(cursor) == str(engagement_id)


class TestMissingEngagementIdStaysSupported:
    def test_omitted_engagement_is_null(self, repository):
        repo, cursor = repository

        repo.record_metric(tool_name="nuclei", duration_ms=10, success=True)

        assert _inserted_engagement_id(cursor) is None

    def test_explicit_none_is_null(self, repository):
        repo, cursor = repository

        repo.record_metric(
            tool_name="nuclei", duration_ms=10, success=True, engagement_id=None
        )

        assert _inserted_engagement_id(cursor) is None


# --- real PostgreSQL -------------------------------------------------------

# Captured once, at import: DB_AVAILABLE-style decisions must not depend on an
# environment value that another test may still mutate mid-run.
DATABASE_URL_AT_IMPORT = os.getenv("DATABASE_URL") or os.getenv("TEST_DATABASE_URL")


def _database_url() -> str | None:
    return os.getenv("DATABASE_URL") or os.getenv("TEST_DATABASE_URL")


def _db_available() -> bool:
    url = DATABASE_URL_AT_IMPORT
    if not url:
        return False
    try:
        import psycopg2

        psycopg2.connect(url, connect_timeout=3).close()
        return True
    except Exception:
        return False


requires_db = pytest.mark.skipif(
    not _db_available(), reason="no reachable PostgreSQL (DATABASE_URL)"
)


@requires_db
class TestAgainstRealPostgres:
    """The column really is nullable, and the insert really succeeds."""

    def test_local_id_inserts_a_row_with_a_null_engagement(self):
        import psycopg2

        url = _database_url() or DATABASE_URL_AT_IMPORT
        if not url:
            pytest.skip("DATABASE_URL was removed during this session")
        repo = ToolMetricsRepository(url)
        tool_name = f"uuid-boundary-{uuid.uuid4().hex[:8]}"

        metric_id = repo.record_metric(
            tool_name=tool_name,
            duration_ms=7,
            success=False,
            engagement_id=LOCAL_ENGAGEMENT_ID,
        )

        try:
            with psycopg2.connect(url) as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT engagement_id, tool_name FROM tool_metrics WHERE id = %s",
                    (metric_id,),
                )
                row = cur.fetchone()
            assert row is not None, "the metric row must exist"
            assert row[0] is None, "a local engagement must not claim a UUID association"
            assert row[1] == tool_name
        finally:
            with psycopg2.connect(url) as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM tool_metrics WHERE id = %s", (metric_id,))
