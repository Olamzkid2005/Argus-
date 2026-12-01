"""Shared helpers for the continuity durability tests.

Kept out of conftest.py so both the fixtures and the test modules can import
them. The important rule lives in `assert_isolated`: the connected database name
is read back from the server and checked against an explicit allowlist, so a
test run can never write to an unrelated database through an inherited
DATABASE_URL.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path

import pytest

# --- Real PostgreSQL for durability tests -----------------------------------

#
# Durability claims (sequence allocation under a lock, JSONB round trips, a
# cursor that cannot run ahead of its snapshot) are only worth anything against
# a real server. These helpers find one, and they refuse to write to anything
# that is not an explicitly disposable test database: the connected database
# name is read back from the server and checked against an allowlist, so a test
# run can never reach production data through an inherited DATABASE_URL.

TEST_ENGAGEMENT_PREFIX = "ENG-continuity-test-"
CONTINUITY_EMPTY_SCHEMA = "argus_continuity_empty"

#: The only databases tests may write to. Names ending in _test or _audit are
#: accepted too; "postgres" only for a throwaway cluster this run started.
ALLOWED_TEST_DATABASES = {"argus_audit", "argus_test", "test_db"}


def _dotenv_value(name: str) -> str:
    """Read one key from the repo's .env without importing the whole file."""
    workers_dir = Path(__file__).resolve().parent.parent
    for path in (workers_dir.parent / ".env", workers_dir / ".env"):
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            if key.strip() == name:
                return value.strip().strip('"').strip("'")
    return ""


def with_database(dsn: str, database: str) -> str:
    """Point a connection string at another database on the same server."""
    if "://" not in dsn:
        return dsn
    head, _, tail = dsn.partition("://")
    authority, _, rest = tail.partition("/")
    query = rest.split("?", 1)[1] if "?" in rest else ""
    rebuilt = f"{head}://{authority}/{database}"
    return f"{rebuilt}?{query}" if query else rebuilt


def with_options(dsn: str, options: str) -> str:
    """Append a libpq `options` parameter to a connection string."""
    separator = "&" if "?" in dsn else "?"
    return f"{dsn}{separator}options={options}"


def connected_database(dsn: str) -> str | None:
    """Ask the server which database this connection string actually reaches."""
    import psycopg2

    try:
        with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
            cursor.execute("SELECT current_database()")
            return cursor.fetchone()[0]
    except Exception:
        return None


def has_table(dsn: str, table: str) -> bool:
    import psycopg2

    try:
        with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
            cursor.execute("SELECT to_regclass(%s)", (f"public.{table}",))
            return cursor.fetchone()[0] is not None
    except Exception:
        return False


def _dsn_candidates() -> list[str]:
    """Explicit test DSN first, then the app's own, isolated copies preferred."""
    found: list[str] = []
    for dsn in (
        os.getenv("ARGUS_TEST_DATABASE_URL"),
        os.getenv("DATABASE_URL"),
        _dotenv_value("DATABASE_URL"),
    ):
        if not dsn or dsn in found:
            continue
        if "argus_audit" not in dsn and "_test" not in dsn:
            isolated = with_database(dsn, "argus_audit")
            if isolated not in found:
                found.append(isolated)
        if dsn not in found:
            found.append(dsn)
    return found


def start_ephemeral_server() -> str:
    """Start a throwaway pgserver cluster and migrate it."""
    try:
        import pgserver
    except ImportError:
        pytest.skip(
            "no reachable PostgreSQL with the continuity journal and pgserver is "
            "not installed; set ARGUS_TEST_DATABASE_URL or pip install pgserver"
        )
    from database.migrations.runner import run_migrations

    pgdata = os.path.join(tempfile.mkdtemp(prefix="argus-continuity-pg-"), "pgdata")
    dsn = pgserver.get_server(pgdata).get_uri()
    run_migrations(dsn)
    return dsn


def reset_connection_pool() -> None:
    """Drop the process-wide pool so a new DATABASE_URL takes effect."""
    import database.connection as connection

    if connection._db is not None:
        try:
            connection._db.close()
        except Exception:  # pragma: no cover - best-effort teardown
            pass
    connection._db = None
    connection.ConnectionManager._instance = None


@contextlib.contextmanager
def active_dsn(dsn: str):
    """Install `dsn` as this process's DATABASE_URL for the duration."""
    previous_url = os.environ.get("DATABASE_URL")
    previous_local = os.environ.pop("ARGUS_LOCAL_MODE", None)
    os.environ["DATABASE_URL"] = dsn
    reset_connection_pool()
    try:
        yield
    finally:
        reset_connection_pool()
        if previous_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = previous_url
        if previous_local is not None:
            os.environ["ARGUS_LOCAL_MODE"] = previous_local


def cleanup_continuity_engagements(dsn: str, prefix: str = TEST_ENGAGEMENT_PREFIX) -> None:
    """Delete this suite's journal and memory rows."""
    import psycopg2

    try:
        with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM agent_continuity_events WHERE engagement_id LIKE %s",
                (f"{prefix}%",),
            )
            cursor.execute(
                "DELETE FROM agent_continuity_memory WHERE engagement_id LIKE %s",
                (f"{prefix}%",),
            )
            cursor.execute(
                "DELETE FROM agent_continuity_compactions WHERE engagement_id LIKE %s",
                (f"{prefix}%",),
            )
            conn.commit()
    except Exception:  # pragma: no cover - cleanup must not fail a test
        pass


def assert_isolated(dsn: str, *, started_here: bool) -> str:
    """Refuse to run against anything that is not a disposable test database."""
    database = connected_database(dsn)
    if database is None:
        pytest.fail(f"could not connect to the test database at {_safe_dsn(dsn)}")
    allowed = database in ALLOWED_TEST_DATABASES or database.endswith(("_test", "_audit"))
    if database == "postgres" and started_here:
        return database
    if not allowed:
        pytest.fail(
            f"refusing to run durability tests against database '{database}': it is "
            f"not an explicit test database (allowed: {sorted(ALLOWED_TEST_DATABASES)} "
            "or names ending in _test/_audit). Set ARGUS_TEST_DATABASE_URL."
        )
    return database


def _safe_dsn(dsn: str) -> str:
    """A connection string with any password removed, for failure messages."""
    if "://" not in dsn:
        return dsn
    head, _, tail = dsn.partition("://")
    authority, slash, rest = tail.partition("/")
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    return f"{head}://{authority}/{rest}"


def resolve_test_dsn() -> tuple[str, bool]:
    """Return (dsn, started_here) for a migrated, isolated test database."""
    for candidate in _dsn_candidates():
        if has_table(candidate, "agent_continuity_memory"):
            return candidate, False
    dsn = start_ephemeral_server()
    if not has_table(dsn, "agent_continuity_memory"):
        pytest.fail("the ephemeral PostgreSQL cluster is missing the continuity schema")
    return dsn, True
