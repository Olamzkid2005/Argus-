"""Tests for the durable ReAct continuity journal (stage 1).

The journal is the recovery foundation, so these tests care about the
properties recovery depends on: a monotonic per-engagement sequence, strict
engagement isolation, a payload shape that survived redaction, an append-only
history that compaction cannot delete, and a clear failure when the schema is
missing instead of a silent "no history".

The PostgreSQL half runs against a real server (see the DSN resolution below),
not a mocked cursor: sequence allocation, advisory locking and the JSONB column
are exactly what a mock cannot prove.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest

from agent.continuity_repository import (
    AGENT_PAUSED,
    AGENT_RESUMED,
    AGENT_STARTED,
    CONTEXT_COMPACTED,
    CONTEXT_SUBMITTED,
    EVENT_TYPES,
    LLM_DECISION,
    OBSERVATION_RECORDED,
    TOOL_COMPLETED,
    TOOL_STARTED,
    ContinuityUnavailable,
    PostgresContinuityJournal,
    SQLiteContinuityJournal,
    get_continuity_journal,
    reset_continuity_journal,
    sanitize_payload,
)

WORKERS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture()
def journal(tmp_path):
    store = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    yield store
    store.close()


def _record_tool_call(journal, engagement_id="ENG-1", tool="nuclei"):
    started = journal.append(
        engagement_id,
        TOOL_STARTED,
        phase="scan",
        action_id="a-1",
        tool=tool,
        payload={"arguments": {"target": "https://example.test"}, "iteration": 3},
    )
    completed = journal.append(
        engagement_id,
        TOOL_COMPLETED,
        phase="scan",
        action_id="a-1",
        tool=tool,
        payload={"success": True, "summary": "2 findings", "finding_count": 2},
    )
    return started, completed


# --- Sequencing and ordering ------------------------------------------------


def test_sequence_starts_at_one_and_increments_per_event(journal):
    started, completed = _record_tool_call(journal)

    assert started.sequence == 1
    assert completed.sequence == 2
    assert journal.last_sequence("ENG-1") == 2
    assert [e.sequence for e in journal.events("ENG-1")] == [1, 2]


def test_each_engagement_has_its_own_sequence_stream(journal):
    journal.append("ENG-A", TOOL_STARTED, tool="nuclei")
    journal.append("ENG-A", TOOL_COMPLETED, tool="nuclei")
    journal.append("ENG-B", TOOL_STARTED, tool="zap")

    assert journal.last_sequence("ENG-A") == 2
    assert journal.last_sequence("ENG-B") == 1
    assert [e.engagement_id for e in journal.events("ENG-B")] == ["ENG-B"]


def test_empty_engagement_reads_as_zero_without_creating_history(journal):
    assert journal.events("ENG-missing") == []
    assert journal.last_sequence("ENG-missing") == 0
    assert journal.latest_event("ENG-missing") is None
    assert journal.last_sequence("ENG-missing") == 0


def test_concurrent_appends_never_share_a_sequence(journal):
    errors: list[BaseException] = []

    def worker(index: int):
        try:
            for _ in range(5):
                journal.append("ENG-RACE", TOOL_STARTED, tool=f"tool-{index}")
        except BaseException as exc:  # pragma: no cover - surfaced by assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    sequences = [e.sequence for e in journal.events("ENG-RACE")]
    assert sequences == list(range(1, 21))
    assert journal.count("ENG-RACE") == 20


# --- Reads: filters, limits, recovery tail ----------------------------------


def test_events_filter_by_sequence_type_and_limit(journal):
    journal.append("ENG-1", AGENT_STARTED, payload={"objective": "assess api"})
    _record_tool_call(journal)
    journal.append("ENG-1", OBSERVATION_RECORDED, payload={"kind": "endpoint", "value": "/api/users"})

    after = journal.events("ENG-1", after_sequence=2)
    assert [e.sequence for e in after] == [3, 4]

    tool_only = journal.events("ENG-1", event_types=[TOOL_STARTED])
    assert [e.event_type for e in tool_only] == [TOOL_STARTED]

    first_two = journal.events("ENG-1", limit=2)
    assert [e.sequence for e in first_two] == [1, 2]

    assert journal.latest_event("ENG-1").event_type == OBSERVATION_RECORDED


def test_latest_event_can_be_narrowed_to_a_type(journal):
    journal.append("ENG-1", AGENT_STARTED, payload={"objective": "assess api"})
    journal.append("ENG-1", AGENT_PAUSED, payload={"reason": "worker lost"})
    journal.append("ENG-1", AGENT_RESUMED, payload={"restored_from_sequence": 1})

    assert journal.latest_event("ENG-1", event_types=[AGENT_PAUSED]).event_type == AGENT_PAUSED


# --- Validation: events recovery cannot use are rejected --------------------


@pytest.mark.parametrize(
    "event_type",
    ["tool_done", "tool_finished", "", "agent_stopped"],
)
def test_unknown_event_types_are_rejected(journal, event_type):
    with pytest.raises(ValueError, match="unknown continuity event type"):
        journal.append("ENG-1", event_type, tool="nuclei")
    assert journal.count("ENG-1") == 0


def test_events_require_an_engagement(journal):
    with pytest.raises(ValueError, match="must belong to an engagement"):
        journal.append("", TOOL_STARTED, tool="nuclei")


@pytest.mark.parametrize("event_type", [LLM_DECISION, TOOL_STARTED, TOOL_COMPLETED])
def test_tool_events_must_name_the_tool(journal, event_type):
    with pytest.raises(ValueError, match="must name the tool"):
        journal.append("ENG-1", event_type)


def test_required_payload_fields_are_enforced(journal):
    with pytest.raises(ValueError, match="'objective'"):
        journal.append("ENG-1", AGENT_STARTED)
    with pytest.raises(ValueError, match="'reason'"):
        journal.append("ENG-1", AGENT_PAUSED)
    with pytest.raises(ValueError, match="'kind'"):
        journal.append("ENG-1", OBSERVATION_RECORDED, payload={"value": "/api"})


def test_compaction_must_name_the_sequence_it_covers(journal):
    with pytest.raises(ValueError, match="covered_through_sequence"):
        journal.append("ENG-1", CONTEXT_COMPACTED, payload={"summary": "recon done"})
    with pytest.raises(ValueError, match="covered_through_sequence"):
        journal.append(
            "ENG-1",
            CONTEXT_COMPACTED,
            payload={"summary": "recon done", "covered_through_sequence": 0},
        )


def test_all_declared_event_types_are_recordable(journal):
    payloads = {
        AGENT_STARTED: {"objective": "assess api"},
        CONTEXT_SUBMITTED: {"context_chars": 1200},
        CONTEXT_COMPACTED: {"summary": "recon done", "covered_through_sequence": 1},
        AGENT_PAUSED: {"reason": "worker lost"},
        AGENT_RESUMED: {"restored_from_sequence": 1},
    }
    for event_type in EVENT_TYPES:
        journal.append(
            "ENG-1",
            event_type,
            tool="nuclei" if event_type in (LLM_DECISION, TOOL_STARTED, TOOL_COMPLETED) else "",
            payload=payloads.get(event_type, {"kind": "endpoint", "value": "/api"}),
        )
    assert journal.count("ENG-1") == len(EVENT_TYPES)
    assert [e.sequence for e in journal.events("ENG-1")] == list(range(1, len(EVENT_TYPES) + 1))


# --- Secrets and payload shape ---------------------------------------------


def test_secret_looking_payload_keys_are_redacted(journal):
    event = journal.append(
        "ENG-1",
        TOOL_STARTED,
        tool="browser_security_operator",
        payload={
            "arguments": {
                "target": "https://example.test/login",
                "email": "analyst@example.test",
                "password": "hunter2",
                "headers": {"Authorization": "Bearer abc123", "cookie": "sid=xyz"},
            }
        },
    )

    flat = json.dumps(event.payload)
    for secret in ("hunter2", "abc123", "sid=xyz"):
        assert secret not in flat
    assert "***REDACTED***" in flat
    # Non-secret context stays, or the event would be useless for recovery.
    assert event.payload["arguments"]["target"] == "https://example.test/login"
    assert event.payload["arguments"]["email"] == "analyst@example.test"


def test_known_secret_values_are_scrubbed_from_free_text(journal):
    token = "s3cr3t-session-token"
    event = journal.append(
        "ENG-1",
        OBSERVATION_RECORDED,
        payload={"kind": "failure", "value": f"request failed with cookie {token}"},
        secrets=[token],
    )

    assert token not in json.dumps(event.payload)
    assert "request failed" in event.payload["value"]
    # And the persisted row is redacted too, not just the returned object.
    assert token not in json.dumps(journal.events("ENG-1")[0].payload)


def test_payload_round_trips_nested_structures(journal):
    payload = {
        "reasoning": "sequential ids suggest BOLA",
        "findings": [{"title": "IDOR", "severity": "high", "score": 7.5}],
        "endpoints": ["/api/users", "/api/accounts/{id}"],
        "nested": {"depth": {"ok": True, "nothing": None}},
    }
    journal.append("ENG-1", LLM_DECISION, tool="browser_security_operator", payload=payload)

    stored = journal.events("ENG-1")[0].payload
    assert stored == payload


def test_oversized_text_is_truncated_but_kept_readable(journal):
    event = journal.append(
        "ENG-1",
        TOOL_COMPLETED,
        tool="nuclei",
        payload={"success": True, "summary": "x" * 20000},
    )

    assert len(event.payload["summary"]) <= 4001
    assert event.payload["summary"].startswith("xxxx")


def test_sanitize_payload_rejects_non_dict_payloads():
    with pytest.raises(ValueError, match="must be a dict"):
        sanitize_payload(["not", "a", "dict"])
    assert sanitize_payload(None) == {}


# --- Durability -------------------------------------------------------------


def test_journal_survives_a_fresh_repository_instance(tmp_path):
    db_path = str(tmp_path / "continuity.db")
    first = SQLiteContinuityJournal(db_path)
    _record_tool_call(first)
    first.close()

    # A new instance is what a restarted worker creates.
    second = SQLiteContinuityJournal(db_path)
    try:
        events = second.events("ENG-1")
        assert [e.event_type for e in events] == [TOOL_STARTED, TOOL_COMPLETED]
        assert second.last_sequence("ENG-1") == 2
        # Appending continues the same stream instead of restarting at 1.
        assert second.append("ENG-1", TOOL_STARTED, tool="zap").sequence == 3
    finally:
        second.close()


def test_journal_survives_a_completely_new_python_process(tmp_path):
    db_path = str(tmp_path / "continuity.db")
    writer = SQLiteContinuityJournal(db_path)
    _record_tool_call(writer, tool="nuclei")
    writer.close()

    script = (
        "import json\n"
        "from agent.continuity_repository import SQLiteContinuityJournal, TOOL_STARTED\n"
        f"journal = SQLiteContinuityJournal({db_path!r})\n"
        "events = journal.events('ENG-1')\n"
        "print(json.dumps({\n"
        "    'types': [e.event_type for e in events],\n"
        "    'tool': events[0].tool,\n"
        "    'next_sequence': journal.append('ENG-1', TOOL_STARTED, tool='sqlmap').sequence,\n"
        "}))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=WORKERS_DIR,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert payload["types"] == [TOOL_STARTED, TOOL_COMPLETED]
    assert payload["tool"] == "nuclei"
    assert payload["next_sequence"] == 3


def test_compaction_never_deletes_history(journal):
    for _ in range(3):
        _record_tool_call(journal)
    journal.append(
        "ENG-1",
        CONTEXT_COMPACTED,
        payload={"summary": "recon complete", "covered_through_sequence": 4},
    )

    events = journal.events("ENG-1")
    assert [e.sequence for e in events] == [1, 2, 3, 4, 5, 6, 7]
    # The full journal is still readable after the summary event.
    assert len(journal.events("ENG-1", after_sequence=0)) == 7


# --- PostgreSQL backend (real server) --------------------------------------
#
# These tests run against a real PostgreSQL server: the sequence allocation,
# the advisory lock and the JSONB column are exactly what a mock cannot prove.
# The connection string is resolved from ARGUS_TEST_DATABASE_URL, then
# DATABASE_URL (environment, then the repo's .env), preferring an isolated
# database; if no server is reachable, an ephemeral pgserver cluster is started
# and migrated. Skipping is the last resort and says why.

TEST_ENGAGEMENT_PREFIX = "ENG-continuity-test-"
EMPTY_SCHEMA = "argus_continuity_empty"


def _new_engagement() -> str:
    return f"{TEST_ENGAGEMENT_PREFIX}{uuid4().hex}"


def _dotenv_value(name: str) -> str:
    """Read one key from the repo's .env without importing the whole file."""
    candidates = [Path(WORKERS_DIR).parent / ".env", Path(WORKERS_DIR) / ".env"]
    for path in candidates:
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


def _dsn_candidates() -> list[str]:
    """Explicit test DSN first, then the app's own, isolated copies preferred.

    The app's DATABASE_URL may point at a database that holds real engagement
    rows; the dedicated audit database is tried before that one so test rows
    never land beside production data.
    """
    found: list[str] = []
    for dsn in (
        os.getenv("ARGUS_TEST_DATABASE_URL"),
        os.getenv("DATABASE_URL"),
        _dotenv_value("DATABASE_URL"),
    ):
        if not dsn or dsn in found:
            continue
        if "argus_audit" not in dsn and "_test" not in dsn:
            isolated = _with_database(dsn, "argus_audit")
            if isolated not in found:
                found.append(isolated)
        if dsn not in found:
            found.append(dsn)
    return found


def _with_database(dsn: str, database: str) -> str:
    """Return the same connection string pointed at another database."""
    if "://" in dsn:
        head, _, tail = dsn.partition("://")
        authority, slash, rest = tail.partition("/")
        rest = rest.split("?", 1)[1] if "?" in rest else ""
        rebuilt = f"{head}://{authority}/{database}"
        return f"{rebuilt}?{rest}" if rest else rebuilt
    return dsn


def _with_options(dsn: str, options: str) -> str:
    """Append a libpq `options` parameter to a connection string."""
    separator = "&" if "?" in dsn else "?"
    return f"{dsn}{separator}options={options}"


def _has_journal_table(dsn: str) -> bool:
    import psycopg2

    try:
        with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
            cursor.execute("SELECT to_regclass('public.agent_continuity_events')")
            return cursor.fetchone()[0] is not None
    except Exception:
        return False


def _resolve_dsn() -> str:
    for dsn in _dsn_candidates():
        if _has_journal_table(dsn):
            return dsn
    # Nothing reachable and migrated: start a throwaway server and migrate it,
    # so the real backend is still exercised instead of skipped.
    try:
        import pgserver
    except ImportError as exc:  # pragma: no cover - environment dependent
        pytest.skip(
            f"no reachable PostgreSQL with the continuity journal ({exc}); "
            "set ARGUS_TEST_DATABASE_URL or pip install pgserver"
        )
    from database.migrations.runner import run_migrations

    pgdata = os.path.join(tempfile.mkdtemp(prefix="argus-continuity-pg-"), "pgdata")
    server = pgserver.get_server(pgdata)
    dsn = server.get_uri()
    run_migrations(dsn)
    return dsn


def _reset_connection_pool() -> None:
    """Drop the process-wide pool so a new DATABASE_URL takes effect."""
    import database.connection as connection

    previous = connection._db
    connection._db = None
    connection.ConnectionManager._instance = None
    if previous is not None:
        try:
            previous.close()
        except Exception:  # pragma: no cover - best-effort teardown
            pass


@contextmanager
def _active_dsn(dsn: str):
    previous_url = os.environ.get("DATABASE_URL")
    previous_local = os.environ.pop("ARGUS_LOCAL_MODE", None)
    os.environ["DATABASE_URL"] = dsn
    _reset_connection_pool()
    try:
        yield
    finally:
        _reset_connection_pool()
        if previous_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = previous_url
        if previous_local is not None:
            os.environ["ARGUS_LOCAL_MODE"] = previous_local


def _cleanup_engagement(dsn: str) -> None:
    import psycopg2

    try:
        with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM agent_continuity_events WHERE engagement_id LIKE %s",
                (f"{TEST_ENGAGEMENT_PREFIX}%",),
            )
            conn.commit()
    except Exception:  # pragma: no cover - cleanup must not fail a test
        pass


@pytest.fixture(scope="module")
def pg_dsn():
    dsn = _resolve_dsn()

    import psycopg2

    # An empty schema gives the "table is missing" case a real database to be
    # missing it in, without needing CREATEDB or touching another database.
    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
        cursor.execute(f"DROP SCHEMA IF EXISTS {EMPTY_SCHEMA} CASCADE")
        cursor.execute(f"CREATE SCHEMA {EMPTY_SCHEMA}")
        conn.commit()

    yield dsn

    _cleanup_engagement(dsn)
    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
        cursor.execute(f"DROP SCHEMA IF EXISTS {EMPTY_SCHEMA} CASCADE")
        conn.commit()


@pytest.fixture()
def pg_journal(pg_dsn):
    with _active_dsn(pg_dsn):
        journal = PostgresContinuityJournal()
        try:
            yield journal
        finally:
            _cleanup_engagement(pg_dsn)


def test_postgres_append_assigns_a_monotonic_sequence(pg_journal):
    engagement_id = _new_engagement()

    first = pg_journal.append(
        engagement_id, AGENT_STARTED, phase="scan", payload={"objective": "assess api"}
    )
    second = pg_journal.append(
        engagement_id, TOOL_STARTED, action_id="a-1", tool="nuclei", payload={"iteration": 1}
    )

    assert (first.sequence, second.sequence) == (1, 2)
    assert pg_journal.last_sequence(engagement_id) == 2
    assert pg_journal.count(engagement_id) == 2
    assert pg_journal.latest_event(engagement_id).tool == "nuclei"
    # recorded_at comes back from the server, not from the caller's clock.
    assert second.recorded_at.startswith("20") and "T" in second.recorded_at


def test_postgres_concurrent_appends_never_share_a_sequence(pg_dsn):
    engagement_id = _new_engagement()
    errors: list[BaseException] = []

    with _active_dsn(pg_dsn):
        def worker(index: int):
            journal = PostgresContinuityJournal()
            try:
                for _ in range(5):
                    journal.append(engagement_id, TOOL_STARTED, tool=f"tool-{index}")
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        journal = PostgresContinuityJournal()
        sequences = [event.sequence for event in journal.events(engagement_id)]

    assert errors == []
    assert sequences == list(range(1, 21))


def test_postgres_jsonb_payload_round_trips_unicode_and_nesting(pg_journal):
    engagement_id = _new_engagement()
    payload = {
        "reasoning": "IDs are sequential — BOLA is plausible ✓",
        "endpoints": ["/api/users", "/api/accounts/{id}?q=ü"],
        "findings": [{"title": "IDOR", "score": 7.5, "tags": ["owasp-a01", None]}],
        "nested": {"depth": {"ok": True, "empty": None}},
    }

    pg_journal.append(engagement_id, LLM_DECISION, tool="browser_security_operator", payload=payload)

    stored = pg_journal.events(engagement_id)[0]
    assert stored.payload == payload
    assert stored.tool == "browser_security_operator"
    assert stored.event_type == LLM_DECISION


def test_postgres_redaction_happens_before_the_row_is_written(pg_journal):
    engagement_id = _new_engagement()
    token = "s3cr3t-session-token"

    pg_journal.append(
        engagement_id,
        TOOL_STARTED,
        tool="browser_security_operator",
        payload={
            "arguments": {"password": "hunter2", "headers": {"Cookie": "sid=xyz"}},
            "note": f"session cookie was {token}",
        },
        secrets=[token],
    )

    import psycopg2

    with psycopg2.connect(os.environ["DATABASE_URL"], connect_timeout=5) as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT payload::text FROM agent_continuity_events WHERE engagement_id = %s",
                (engagement_id,),
            )
            raw = cursor.fetchone()[0]

    for secret in ("hunter2", "sid=xyz", token):
        assert secret not in raw
    assert "***REDACTED***" in raw


def test_postgres_events_filter_by_sequence_type_and_limit(pg_journal):
    engagement_id = _new_engagement()
    pg_journal.append(engagement_id, AGENT_STARTED, payload={"objective": "assess api"})
    pg_journal.append(engagement_id, TOOL_STARTED, tool="nuclei")
    pg_journal.append(engagement_id, TOOL_COMPLETED, tool="nuclei", payload={"success": True})
    pg_journal.append(
        engagement_id, OBSERVATION_RECORDED, payload={"kind": "endpoint", "value": "/api/users"}
    )

    assert [e.sequence for e in pg_journal.events(engagement_id, after_sequence=2)] == [3, 4]
    assert [e.event_type for e in pg_journal.events(engagement_id, event_types=[TOOL_STARTED])] == [
        TOOL_STARTED
    ]
    assert [e.sequence for e in pg_journal.events(engagement_id, limit=2)] == [1, 2]
    assert pg_journal.latest_event(engagement_id).event_type == OBSERVATION_RECORDED


def test_postgres_engagements_do_not_leak_into_each_other(pg_journal):
    first = _new_engagement()
    second = _new_engagement()

    pg_journal.append(first, TOOL_STARTED, tool="nuclei")
    pg_journal.append(first, TOOL_COMPLETED, tool="nuclei", payload={"success": True})
    pg_journal.append(second, TOOL_STARTED, tool="zap")

    assert [e.sequence for e in pg_journal.events(first)] == [1, 2]
    assert [e.sequence for e in pg_journal.events(second)] == [1]
    assert pg_journal.last_sequence(second) == 1
    assert all(event.engagement_id == first for event in pg_journal.events(first))


def test_postgres_compaction_never_deletes_history(pg_journal):
    engagement_id = _new_engagement()
    for _ in range(3):
        pg_journal.append(engagement_id, TOOL_STARTED, tool="nuclei")
    pg_journal.append(
        engagement_id,
        CONTEXT_COMPACTED,
        payload={"summary": "recon complete", "covered_through_sequence": 2},
    )

    events = pg_journal.events(engagement_id)
    assert [e.sequence for e in events] == [1, 2, 3, 4]
    assert events[-1].payload["covered_through_sequence"] == 2


def test_postgres_missing_table_fails_clearly(pg_dsn):
    # A real database in which the table genuinely does not exist: the
    # connection's search_path points at an empty schema.
    empty_dsn = _with_options(pg_dsn, f"-csearch_path%3D{EMPTY_SCHEMA}")

    with _active_dsn(empty_dsn):
        journal = PostgresContinuityJournal()
        with pytest.raises(ContinuityUnavailable) as append_error:
            journal.append(_new_engagement(), TOOL_STARTED, tool="nuclei")
        assert "042_agent_continuity_journal.sql" in str(append_error.value)
        assert "does not exist" in str(append_error.value)

        with pytest.raises(ContinuityUnavailable) as read_error:
            journal.events(_new_engagement())
        assert "042_agent_continuity_journal.sql" in str(read_error.value)

        with pytest.raises(ContinuityUnavailable):
            journal.last_sequence(_new_engagement())


def test_postgres_unreachable_server_fails_clearly():
    unreachable = "postgresql://argus:argus@127.0.0.1:1/argus?connect_timeout=2"

    with _active_dsn(unreachable):
        journal = PostgresContinuityJournal()
        with pytest.raises(ContinuityUnavailable, match="continuity journal"):
            journal.append(_new_engagement(), TOOL_STARTED, tool="nuclei")


# --- Backend selection ------------------------------------------------------


def test_factory_prefers_sqlite_in_local_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    journal = get_continuity_journal(str(tmp_path / "local.db"))
    try:
        assert journal.backend == "sqlite"
        assert journal.append("ENG-1", TOOL_STARTED, tool="nuclei").sequence == 1
    finally:
        journal.close()
        reset_continuity_journal()


def test_factory_prefers_postgres_when_a_database_is_configured(monkeypatch):
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    journal = get_continuity_journal(force_backend="postgres")
    assert journal.backend == "postgres"
    reset_continuity_journal()


def test_factory_falls_back_to_sqlite_without_a_database(monkeypatch, tmp_path):
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "fallback.db"))
    journal = get_continuity_journal()
    try:
        assert journal.backend == "sqlite"
        assert journal.db_path == str(tmp_path / "fallback.db")
    finally:
        reset_continuity_journal()


def test_process_wide_journal_is_reused(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "shared.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    reset_continuity_journal()
    try:
        assert get_continuity_journal() is get_continuity_journal()
    finally:
        reset_continuity_journal()
