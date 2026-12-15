"""P0.3: persistent metric counters.

These tests exercise the real SQLite backend, concurrent increments, a real
child-process restart, invalid identifiers, persistence failures, and the real
PostgreSQL backend when the pgserver fixture is available.
"""

from __future__ import annotations

import subprocess
import sys
import threading

import pytest

from metrics import (
    CounterIdentifierError,
    MetricPersistenceError,
    get_counter,
    increment_counter,
)


def test_first_time_counter_creation(tmp_path):
    db = str(tmp_path / "counters.db")
    assert increment_counter("test.created", db_path=db) == 1
    assert get_counter("test.created", db_path=db) == 1


def test_normal_increment_and_amount(tmp_path):
    db = str(tmp_path / "counters.db")
    assert increment_counter("test.events", db_path=db) == 1
    assert increment_counter("test.events", 4, db_path=db) == 5
    assert get_counter("test.events", db_path=db) == 5


def test_multiple_sequential_increments(tmp_path):
    db = str(tmp_path / "counters.db")
    for expected in range(1, 11):
        assert increment_counter("test.seq", db_path=db) == expected
    assert get_counter("test.seq", db_path=db) == 10


def test_concurrent_increments_do_not_lose_updates(tmp_path):
    db = str(tmp_path / "counters.db")
    threads_count = 8
    per_thread = 40
    barrier = threading.Barrier(threads_count)
    errors: list[BaseException] = []

    def worker():
        try:
            barrier.wait(timeout=10)
            for _ in range(per_thread):
                increment_counter("test.concurrent", db_path=db)
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(threads_count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not errors, errors
    assert get_counter("test.concurrent", db_path=db) == threads_count * per_thread


def test_counter_persists_across_application_restart(tmp_path):
    db = str(tmp_path / "counters.db")
    increment_counter("test.restart", 2, db_path=db)
    code = (
        "from metrics import increment_counter, get_counter; "
        f"print(increment_counter('test.restart', 3, db_path={db!r}))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "5"
    assert get_counter("test.restart", db_path=db) == 5


def test_tags_partition_counter_identity(tmp_path):
    db = str(tmp_path / "counters.db")
    increment_counter("test.tagged", tags={"engagement_id": "e1"}, db_path=db)
    increment_counter("test.tagged", 2, tags={"engagement_id": "e2"}, db_path=db)
    assert get_counter("test.tagged", tags={"engagement_id": "e1"}, db_path=db) == 1
    assert get_counter("test.tagged", tags={"engagement_id": "e2"}, db_path=db) == 2
    assert get_counter("test.tagged", db_path=db) == 0


def test_missing_or_invalid_counter_identifiers_are_rejected(tmp_path):
    db = str(tmp_path / "counters.db")
    for bad_name in ("", " ", None, 123, "bad name", "-leading", "x" * 200):
        with pytest.raises(CounterIdentifierError):
            increment_counter(bad_name, db_path=db)
    with pytest.raises(CounterIdentifierError):
        increment_counter("valid", -1, db_path=db)
    with pytest.raises(CounterIdentifierError):
        increment_counter("valid", True, db_path=db)
    with pytest.raises(CounterIdentifierError):
        increment_counter("valid", tags={"bad key": "x"}, db_path=db)
    with pytest.raises(CounterIdentifierError):
        increment_counter("valid", tags={"k": {"nested": 1}}, db_path=db)
    assert get_counter("valid", db_path=db) == 0


def test_database_failure_is_reported(tmp_path):
    # A directory cannot be opened as a SQLite database file.
    bad_path = tmp_path / "not-a-db"
    bad_path.mkdir()
    with pytest.raises(MetricPersistenceError):
        increment_counter("test.failure", db_path=str(bad_path))
    with pytest.raises(MetricPersistenceError):
        get_counter("test.failure", db_path=str(bad_path))


def test_postgres_failure_is_reported(monkeypatch):
    def broken_cursor(*args, **kwargs):
        raise RuntimeError("database is down")

    monkeypatch.setattr("database.connection.db_cursor", broken_cursor)
    with pytest.raises(MetricPersistenceError, match="database is down"):
        increment_counter("test.pg_failure", backend="postgres")


def test_postgres_uses_atomic_upsert_sql(monkeypatch):
    executed: list[tuple[str, tuple]] = []

    class _Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql, params=None):
            executed.append((sql, params))

        def fetchone(self):
            return (7,)

    monkeypatch.setattr(
        "database.connection.db_cursor", lambda *a, **k: _Cursor()
    )
    assert increment_counter("test.pg_sql", 3, backend="postgres") == 7
    assert get_counter("test.pg_sql", backend="postgres") == 7
    insert_sql, insert_params = executed[0]
    assert "ON CONFLICT (name, tags) DO UPDATE" in insert_sql
    assert "metric_counters.value + EXCLUDED.value" in insert_sql
    assert insert_params == ("test.pg_sql", "", 3)
    select_sql, select_params = executed[1]
    assert "SELECT value FROM metric_counters" in select_sql
    assert select_params == ("test.pg_sql", "")


@pytest.fixture(scope="module")
def pg_url(tmp_path_factory):
    pgserver = pytest.importorskip(
        "pgserver", reason="pgserver is not installed"
    )
    from tests.test_spec_postgres_live import _reset_connection_manager

    server = pgserver.get_server(str(tmp_path_factory.mktemp("metric-pgdata")))
    url = server.get_uri()
    _reset_connection_manager()
    try:
        yield url
    finally:
        _reset_connection_manager()
        server.cleanup()


def test_postgres_backend_compatibility_with_real_database(pg_url, monkeypatch):
    from database.migrations.runner import run_migrations
    from tests.test_spec_postgres_live import _reset_connection_manager

    monkeypatch.setenv("DATABASE_URL", pg_url)
    _reset_connection_manager()
    run_migrations(pg_url)
    assert increment_counter("test.pg.live", 2, backend="postgres") == 2
    assert increment_counter("test.pg.live", 3, backend="postgres") == 5
    assert get_counter("test.pg.live", backend="postgres") == 5
    assert (
        increment_counter(
            "test.pg.live", tags={"engagement_id": "e1"}, backend="postgres"
        )
        == 1
    )
    assert get_counter("test.pg.live", backend="postgres") == 5
