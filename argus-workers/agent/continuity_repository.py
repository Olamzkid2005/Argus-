"""Durable ReAct continuity journal for the Argus agent.

Stage 1 of the ReAct Continuity design. `agent/session_store.py` is in-memory
and ephemeral: tool history, observations and the outstanding action are lost
with the MCP worker process. `agent_decisions` is an audit and cost record, and
an audit row is not a restorable interaction. This module is the missing
piece — an append-only, per-engagement ordered journal of what the agent did,
so a fresh worker can rebuild the interaction and continue.

What this module deliberately is not:

* not a conversation table. Prompts are rebuilt from the journal by the
  context reconstructor (stage 2); the journal stores events, not transcripts.
* not a replacement for `agent_decisions`, `EngagementObservationStore` or the
  engagement state machine. It records that those things happened.
* not a vector store. Recovery needs ordered facts, not similarity search.

Storage follows the same split as the rest of Argus: PostgreSQL when the
engagement lives there, SQLite when the run is local (`argus assess --local`),
because a local engagement has no PostgreSQL row to attach to. A missing table
raises `ContinuityUnavailable` instead of pretending continuity exists.

Typical use::

    journal = get_continuity_journal()
    journal.append(engagement_id, TOOL_STARTED, tool="nuclei", payload={...})
    for event in journal.events(engagement_id, after_sequence=0):
        ...
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from agent.auth_sessions import REDACTED, redact_arguments, redact_text

logger = logging.getLogger(__name__)


class ContinuityUnavailable(RuntimeError):
    """The continuity journal cannot be read or written.

    Raised instead of warning and returning empty results: a recovery path that
    silently reports "no history" would make a broken journal look like a fresh
    engagement, and the agent would repeat completed work.
    """


# --- Event vocabulary -------------------------------------------------------
#
# One constant per event type so call sites cannot invent near-duplicates
# ("tool_done", "tool_finished") that the reconstructor would have to guess at.

AGENT_STARTED = "agent_started"
#: The engagement/run ended, with the outcome its owner reported. Added rather
#: than inferred: a journal that simply stops is interrupted, not completed.
AGENT_COMPLETED = "agent_completed"
#: One broker verdict from the AEE target-only egress boundary. It carries the
#: destination and decision, never a request body or credential.
EGRESS_DECISION = "egress_decision"
#: One step of an outbound network request's lifecycle. The lifecycle phase is
#: the event's first-class ``phase`` field (attempted/allowed/denied/completed/
#: failed), not a payload duplicate. Payloads carry the network request identity
#: and the destination, never a header, body or credential.
NETWORK_REQUEST = "network_request"
#: Authorization for one tool launch, before any process exists. It is not a
#: connection: an invocation may make no network request at all, or many the
#: static check cannot see, so it never enters the network-request lifecycle.
TOOL_INVOCATION = "tool_invocation"
CONTEXT_SUBMITTED = "context_submitted"
LLM_DECISION = "llm_decision"
TOOL_STARTED = "tool_started"
TOOL_COMPLETED = "tool_completed"
OBSERVATION_RECORDED = "observation_recorded"
AGENT_PAUSED = "agent_paused"
CONTEXT_COMPACTED = "context_compacted"
AGENT_RESUMED = "agent_resumed"
HYPOTHESIS_RECORDED = "hypothesis_recorded"
BUDGET_RECORDED = "budget_recorded"
# Stage 3: the ordered plan is durable state, not a per-process cache.
PLAN_RECORDED = "plan_recorded"
PLAN_STEP_SKIPPED = "plan_step_skipped"
# Stage 3: what the model was actually given, so a recovery can prove it saw the
# same context (digest + provider/model identity; the packet itself lives in the
# continuity archive, outside the journal's text cap).
CONTEXT_RECORDED = "context_recorded"
# Stage 3: an action whose outcome nobody recorded. Distinct from failed: the
# tool may have run, and nothing about the target was proven either way.
ACTION_AMBIGUOUS = "action_ambiguous"
#: One structured Blitz orchestration/execution event. The payload carries the
#: Blitz event name and attribution; the journal's phase/tool/action columns
#: carry the phase, tool and real AEE execution id. No migration is needed.
BLITZ_EVENT = "blitz_event"

EVENT_TYPES: tuple[str, ...] = (
    AGENT_STARTED,
    AGENT_COMPLETED,
    EGRESS_DECISION,
    NETWORK_REQUEST,
    TOOL_INVOCATION,
    CONTEXT_SUBMITTED,
    LLM_DECISION,
    TOOL_STARTED,
    TOOL_COMPLETED,
    OBSERVATION_RECORDED,
    AGENT_PAUSED,
    CONTEXT_COMPACTED,
    AGENT_RESUMED,
    HYPOTHESIS_RECORDED,
    BUDGET_RECORDED,
    PLAN_RECORDED,
    PLAN_STEP_SKIPPED,
    CONTEXT_RECORDED,
    ACTION_AMBIGUOUS,
    BLITZ_EVENT,
)

#: Event types that must name the tool they concern.
_TOOL_EVENTS = frozenset(
    {LLM_DECISION, TOOL_STARTED, TOOL_COMPLETED, ACTION_AMBIGUOUS, TOOL_INVOCATION}
)

#: Payload keys every event of a type must carry to be useful for recovery.
_REQUIRED_PAYLOAD_KEYS: dict[str, tuple[str, ...]] = {
    AGENT_STARTED: ("objective",),
    AGENT_COMPLETED: ("outcome",),
    EGRESS_DECISION: ("decision", "host", "port"),
    TOOL_INVOCATION: ("invocation_id", "decision"),
    OBSERVATION_RECORDED: ("kind", "value"),
    AGENT_PAUSED: ("reason",),
    CONTEXT_COMPACTED: ("covered_through_sequence", "summary"),
    HYPOTHESIS_RECORDED: ("hypothesis",),
    PLAN_RECORDED: ("plan_id", "steps"),
    PLAN_STEP_SKIPPED: ("plan_id", "step_index", "reason"),
    CONTEXT_RECORDED: ("context_digest",),
    ACTION_AMBIGUOUS: ("reason",),
    BLITZ_EVENT: ("event",),
}

#: Longest text field kept verbatim. Tool output can be megabytes; a journal
#: row is a recovery pointer plus a readable summary, not a blob store.
MAX_TEXT_LENGTH = 4000

_TABLE = "agent_continuity_events"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _iso(value: Any) -> str:
    """Normalize a database timestamp to an ISO 8601 string."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.isoformat()
    return str(value or "")


# --- Redaction --------------------------------------------------------------

#: Request/response body fields are not journal material. The timeline needs to
#: know a dispatch happened and what it targeted, not the bytes it carried.
_BODY_KEYS = frozenset(
    {"body", "request_body", "response_body", "raw_body", "requestbody", "responsebody"}
)
_URL_CREDENTIALS = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"
)
_AUTH_VALUE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}")


def _redact_body_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): (
                REDACTED
                if str(key).lower().replace("-", "_") in _BODY_KEYS
                else _redact_body_keys(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_body_keys(item) for item in value]
    return value


def _scrub_tokens(text: str) -> str:
    text = _URL_CREDENTIALS.sub(rf"\1{REDACTED}@", text)
    return _AUTH_VALUE.sub(rf"\1 {REDACTED}", text)


def _scrub(value: Any, secrets: list[str] | tuple[str, ...] | None) -> Any:
    """Replace known secret values inside strings and normalize containers."""
    if isinstance(value, dict):
        return {str(key): _scrub(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(item, secrets) for item in value]
    if isinstance(value, str):
        text = _scrub_tokens(redact_text(value, secrets))
        return text if len(text) <= MAX_TEXT_LENGTH else text[:MAX_TEXT_LENGTH] + "…"
    return value


def sanitize_payload(
    payload: dict | None, secrets: list[str] | tuple[str, ...] | None = None
) -> dict:
    """Return the payload in the only shape the journal ever stores.

    Secret-looking keys are replaced by the canonical redaction marker, known
    secret values are scrubbed out of arbitrary text, and oversized strings are
    truncated. Callers therefore cannot journal a password by accident.
    """
    if not payload:
        return {}
    if not isinstance(payload, dict):
        raise ValueError("continuity payload must be a dict")
    return _scrub(_redact_body_keys(redact_arguments(payload)), secrets)


# --- Event record -----------------------------------------------------------


@dataclass(frozen=True)
class ContinuityEvent:
    """One entry in an engagement's continuity journal."""

    engagement_id: str
    sequence: int
    event_type: str
    recorded_at: str = field(default_factory=_now_iso)
    phase: str = ""
    session_id: str = ""
    action_id: str = ""
    tool: str = ""
    payload: dict = field(default_factory=dict)
    # Retry key the caller supplied, if any. Two appends with the same key in
    # one engagement are one logical event (see migration 043).
    idempotency_key: str = ""

    @property
    def event_id(self) -> str:
        """Stable identity across re-reads and worker restarts.

        The idempotency key is the logical identity of a write. Events written
        without one fall back to their append-only sequence, which is also
        stable once assigned. The id is derived, not stored: no migration and
        no second identifier that could drift from the journal row.
        """
        raw = (
            f"{self.engagement_id}|{self.idempotency_key}"
            if self.idempotency_key
            else f"{self.engagement_id}|sequence|{self.sequence}"
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
        return f"evt-{digest}"

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "engagement_id": self.engagement_id,
            "sequence": self.sequence,
            "event_type": self.event_type,
            "recorded_at": self.recorded_at,
            "phase": self.phase,
            "session_id": self.session_id,
            "action_id": self.action_id,
            "tool": self.tool,
            "payload": self.payload,
            "idempotency_key": self.idempotency_key,
        }


#: Events that describe one execution of one action. They are useless for
#: recovery without the action identity: a start and its completion have
#: different journal sequences, so `tool@sequence` cannot pair them.
_ACTION_EVENTS = frozenset({TOOL_STARTED, TOOL_COMPLETED, OBSERVATION_RECORDED})


#: Lifecycle phases a ``network_request`` event may carry in its ``phase`` field.
NETWORK_REQUEST_PHASES: tuple[str, ...] = (
    "attempted",
    "allowed",
    "denied",
    "completed",
    "failed",
)


def _validate_network_request(payload: dict, phase: str) -> None:
    """Phase-specific requirements for a network-request lifecycle event.

    ``attempted`` states only that a request was about to happen, so it needs no
    decision. A decision phase must carry the verdict it claims, and a terminal
    phase must carry an outcome: a ``completed`` without one would let a
    connection that was merely authorized be read back as a success.
    """
    if phase not in NETWORK_REQUEST_PHASES:
        raise ValueError(
            f"'network_request' events need a lifecycle phase in "
            f"{', '.join(NETWORK_REQUEST_PHASES)}; got {phase!r}"
        )
    request_id = payload.get("network_request_id")
    if not isinstance(request_id, str) or not request_id:
        raise ValueError(
            "'network_request' events must carry a 'network_request_id'"
        )
    if phase in ("allowed", "denied"):
        expected = "allow" if phase == "allowed" else "deny"
        if payload.get("decision") != expected:
            raise ValueError(
                f"a '{phase}' network_request must record decision "
                f"{expected!r}, not {payload.get('decision')!r}"
            )
    elif phase == "attempted":
        if payload.get("decision") not in (None, ""):
            raise ValueError(
                "an 'attempted' network_request precedes the decision; it must "
                "not carry one"
            )
    else:
        outcome = payload.get("outcome")
        if not isinstance(outcome, str) or not outcome:
            raise ValueError(
                f"a '{phase}' network_request must carry a terminal 'outcome'"
            )
    # A destination is either known (host and port) or explicitly unknown; a
    # fabricated host or port zero is never acceptable.
    if payload.get("destination_known") is False:
        for key in ("host", "port"):
            if payload.get(key) is not None:
                raise ValueError(
                    f"an unknown destination must not carry a '{key}'"
                )
    else:
        host = payload.get("host")
        port = payload.get("port")
        if not isinstance(host, str) or not host:
            raise ValueError(
                "'network_request' events must carry a host string, or "
                "destination_known=False"
            )
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError(
                "'network_request' events must carry an integer port in "
                "1-65535, or destination_known=False"
            )


def _validate(
    engagement_id: str,
    event_type: str,
    tool: str,
    payload: dict,
    action_id: str = "",
    phase: str = "",
) -> None:
    """Reject events that could not be used to recover the interaction."""
    if not engagement_id:
        raise ValueError("continuity events must belong to an engagement")
    if event_type not in EVENT_TYPES:
        raise ValueError(
            f"unknown continuity event type '{event_type}'; expected one of "
            f"{', '.join(EVENT_TYPES)}"
        )
    if event_type == NETWORK_REQUEST:
        _validate_network_request(payload, phase)
    if event_type == TOOL_INVOCATION:
        if payload.get("decision") not in ("allow", "deny"):
            raise ValueError(
                "'tool_invocation' events must record 'allow' or 'deny'; an "
                "unknown verdict cannot be replayed"
            )
        if payload.get("network_request_id"):
            # An invocation is a launch decision, not a connection. Carrying a
            # network identity would make the timeline count it as one.
            raise ValueError(
                "'tool_invocation' events must not carry a network_request_id"
            )
    if event_type in _TOOL_EVENTS and not tool:
        raise ValueError(f"'{event_type}' events must name the tool they concern")
    if event_type in _ACTION_EVENTS and not action_id:
        raise ValueError(
            f"'{event_type}' events must carry the action_id they belong to; "
            "without it an interrupted execution cannot be matched to its start"
        )
    for key in _REQUIRED_PAYLOAD_KEYS.get(event_type, ()):
        if payload.get(key) in (None, ""):
            raise ValueError(
                f"'{event_type}' events must carry a '{key}' payload field"
            )
    if event_type == EGRESS_DECISION:
        if payload.get("decision") not in ("allow", "deny"):
            raise ValueError(
                "'egress_decision' events must record 'allow' or 'deny'; an "
                "unknown verdict cannot be replayed"
            )
        port = payload.get("port")
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError(
                "'egress_decision' events must carry an integer port in 1-65535"
            )
        if not isinstance(payload.get("host"), str):
            raise ValueError("'egress_decision' events must carry a host string")
    if event_type == CONTEXT_COMPACTED:
        covered = payload.get("covered_through_sequence")
        if not isinstance(covered, int) or isinstance(covered, bool) or covered < 1:
            raise ValueError(
                "'context_compacted' needs an integer covered_through_sequence >= 1; "
                "a summary that does not name what it covers cannot be resumed from"
            )


# --- Base journal -----------------------------------------------------------


class ContinuityJournal:
    """Append-only per-engagement event journal (backend-agnostic surface)."""

    backend = "abstract"

    # -- writes --

    def append(
        self,
        engagement_id: str,
        event_type: str,
        *,
        phase: str = "",
        session_id: str = "",
        action_id: str = "",
        tool: str = "",
        payload: dict | None = None,
        secrets: list[str] | tuple[str, ...] | None = None,
        idempotency_key: str = "",
    ) -> ContinuityEvent:
        """Record one event and return it with its assigned sequence.

        The sequence is assigned by the backend inside a transaction, so
        concurrent appends to one engagement never share a position.

        `idempotency_key` makes the append retry-safe: a commit whose response
        was lost can be retried with the same key and returns the row that
        already exists instead of journaling the same event twice.
        """
        clean_payload = sanitize_payload(payload, secrets)
        _validate(engagement_id, event_type, tool, clean_payload, action_id, phase)
        event = ContinuityEvent(
            engagement_id=engagement_id,
            sequence=0,
            event_type=event_type,
            phase=phase or "",
            session_id=session_id or "",
            action_id=action_id or "",
            tool=tool or "",
            payload=clean_payload,
            idempotency_key=idempotency_key or "",
        )
        return self._insert(event)

    def _insert(self, event: ContinuityEvent) -> ContinuityEvent:
        raise NotImplementedError

    # -- reads --

    def events(
        self,
        engagement_id: str,
        *,
        after_sequence: int = 0,
        limit: int | None = None,
        event_types: list[str] | tuple[str, ...] | None = None,
    ) -> list[ContinuityEvent]:
        """Return this engagement's events in sequence order."""
        raise NotImplementedError

    def last_sequence(self, engagement_id: str) -> int:
        """Highest sequence recorded for the engagement, or 0 if none."""
        raise NotImplementedError

    def latest_event(
        self, engagement_id: str, event_types: list[str] | tuple[str, ...] | None = None
    ) -> ContinuityEvent | None:
        """Most recent event, or None. `limit` on `events` trims the tail of
        an ascending read, so the last element is the newest one."""
        events = self.events(engagement_id, event_types=event_types)
        return events[-1] if events else None

    def count(self, engagement_id: str) -> int:
        return len(self.events(engagement_id))

    def close(self) -> None:  # pragma: no cover - only SQLite holds a handle
        return None


# --- PostgreSQL backend -----------------------------------------------------


def _unavailable(operation: str, exc: BaseException) -> ContinuityUnavailable:
    """Turn a driver/schema failure into a recovery-safe, explicit error."""
    pgcode = getattr(exc, "pgcode", "") or ""
    if pgcode in ("42P01", "3F000", "42703"):
        return ContinuityUnavailable(
            "the agent continuity journal table is missing or out of date; "
            "apply database/migrations/042_agent_continuity_journal.sql and "
            "045_agent_continuity_memory.sql "
            f"({operation} failed: {exc})"
        )
    return ContinuityUnavailable(
        f"could not {operation} the agent continuity journal: {exc}"
    )


class PostgresContinuityJournal(ContinuityJournal):
    """Journal stored in PostgreSQL alongside the engagement."""

    backend = "postgres"

    def _insert(self, event: ContinuityEvent) -> ContinuityEvent:
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                # Serialize the per-engagement sequence calculation. Without
                # this, two workers computing MAX(sequence)+1 in parallel hit
                # the unique constraint or, worse, interleave their journals.
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (event.engagement_id,),
                )
                cursor.execute(
                    """
                    INSERT INTO agent_continuity_events
                        (engagement_id, sequence, event_type, phase, session_id,
                         action_id, tool, payload, idempotency_key)
                    SELECT %s,
                           COALESCE(MAX(sequence), 0) + 1,
                           %s, %s, %s, %s, %s, %s::jsonb, NULLIF(%s, '')
                    FROM agent_continuity_events
                    WHERE engagement_id = %s
                    ON CONFLICT DO NOTHING
                    RETURNING sequence, recorded_at
                    """,
                    (
                        event.engagement_id,
                        event.event_type,
                        event.phase,
                        event.session_id,
                        event.action_id,
                        event.tool,
                        json.dumps(event.payload),
                        event.idempotency_key,
                        event.engagement_id,
                    ),
                )
                row = cursor.fetchone()
                if not row and event.idempotency_key:
                    # A retry of an append that already committed: return that
                    # row rather than journaling a second copy of the event.
                    cursor.execute(
                        """
                        SELECT engagement_id, sequence, event_type, phase,
                               session_id, action_id, tool, payload, recorded_at,
                               COALESCE(idempotency_key, '')
                        FROM agent_continuity_events
                        WHERE engagement_id = %s AND idempotency_key = %s
                        """,
                        (event.engagement_id, event.idempotency_key),
                    )
                    existing = cursor.fetchone()
                    if existing:
                        return self._from_row(existing)
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _unavailable("append to", exc) from exc

        if not row:
            raise ContinuityUnavailable(
                "the journal insert returned no sequence; continuity cannot be "
                "guaranteed for this run"
            )
        return ContinuityEvent(
            engagement_id=event.engagement_id,
            sequence=int(row[0]),
            event_type=event.event_type,
            recorded_at=_iso(row[1]),
            phase=event.phase,
            session_id=event.session_id,
            action_id=event.action_id,
            tool=event.tool,
            payload=event.payload,
            idempotency_key=event.idempotency_key,
        )

    def events(
        self,
        engagement_id: str,
        *,
        after_sequence: int = 0,
        limit: int | None = None,
        event_types: list[str] | tuple[str, ...] | None = None,
    ) -> list[ContinuityEvent]:
        from database.connection import db_cursor

        sql = """
            SELECT engagement_id, sequence, event_type, phase, session_id,
                   action_id, tool, payload, recorded_at,
                   COALESCE(idempotency_key, '')
            FROM agent_continuity_events
            WHERE engagement_id = %s AND sequence > %s
        """
        params: list[Any] = [engagement_id, int(after_sequence or 0)]
        if event_types:
            sql += " AND event_type = ANY(%s)"
            params.append(list(event_types))
        sql += " ORDER BY sequence ASC"
        if limit:
            sql += " LIMIT %s"
            params.append(int(limit))
        try:
            with db_cursor() as cursor:
                cursor.execute(sql, tuple(params))
                rows = cursor.fetchall()
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _unavailable("read", exc) from exc
        return [self._from_row(row) for row in rows]

    def last_sequence(self, engagement_id: str) -> int:
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    "SELECT COALESCE(MAX(sequence), 0) FROM agent_continuity_events "
                    "WHERE engagement_id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _unavailable("read", exc) from exc
        return int(row[0]) if row and row[0] is not None else 0

    @staticmethod
    def _from_row(row: Any) -> ContinuityEvent:
        payload = row[7]
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                payload = {}
        return ContinuityEvent(
            engagement_id=row[0],
            sequence=int(row[1]),
            event_type=row[2],
            phase=row[3] or "",
            session_id=row[4] or "",
            action_id=row[5] or "",
            tool=row[6] or "",
            payload=payload or {},
            recorded_at=_iso(row[8]),
            idempotency_key=(row[9] or "") if len(row) > 9 else "",
        )


# --- SQLite backend ---------------------------------------------------------

_SQLITE_SCHEMA = f"""
    CREATE TABLE IF NOT EXISTS {_TABLE} (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        engagement_id TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        phase TEXT NOT NULL DEFAULT '',
        session_id TEXT NOT NULL DEFAULT '',
        action_id TEXT NOT NULL DEFAULT '',
        tool TEXT NOT NULL DEFAULT '',
        payload TEXT NOT NULL DEFAULT '{{}}',
        recorded_at TEXT NOT NULL,
        UNIQUE (engagement_id, sequence)
    );
    CREATE INDEX IF NOT EXISTS idx_{_TABLE}_engagement
        ON {_TABLE}(engagement_id, sequence);
    CREATE INDEX IF NOT EXISTS idx_{_TABLE}_type
        ON {_TABLE}(engagement_id, event_type, sequence);
"""

#: Columns added after the journal table first shipped. `CREATE TABLE IF NOT
#: EXISTS` cannot add a column to a local database created before it existed, so
#: every new column needs an explicit ALTER here or old local databases keep the
#: old shape (and any index naming the new column fails to build).
_SQLITE_ADDED_COLUMNS: dict[str, str] = {
    "idempotency_key": "TEXT",
}

#: Built after the column upgrades above, so it can name the new column.
_SQLITE_POST_UPGRADE_SCHEMA = f"""
    CREATE UNIQUE INDEX IF NOT EXISTS idx_{_TABLE}_idempotency
        ON {_TABLE}(engagement_id, idempotency_key)
        WHERE idempotency_key IS NOT NULL;
"""


def _ensure_sqlite_schema(conn: sqlite3.Connection) -> None:
    """Create the journal table in a local database and add new columns.

    Local databases are built by whichever component touches them first (the
    migration files are PostgreSQL-only), so an older local database has to be
    upgraded in place instead of recreated.
    """
    conn.executescript(_SQLITE_SCHEMA)
    existing = {
        row[1] for row in conn.execute(f"PRAGMA table_info({_TABLE})").fetchall()
    }
    for column, column_type in _SQLITE_ADDED_COLUMNS.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE {_TABLE} ADD COLUMN {column} {column_type}")
    conn.executescript(_SQLITE_POST_UPGRADE_SCHEMA)



class SQLiteContinuityJournal(ContinuityJournal):
    """Journal stored in the local SQLite database.

    Local mode (`argus assess --local`) keeps the engagement in SQLite and has
    no PostgreSQL row, so the journal lives beside it. The schema is created on
    open: migration files under database/migrations are PostgreSQL-only, and a
    local database is built by whichever component touches it first.
    """

    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or default_local_journal_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
        except sqlite3.Error as exc:
            raise ContinuityUnavailable(
                f"could not open the local continuity journal at "
                f"{self.db_path}: {exc}"
            ) from exc
        try:
            with self._lock:
                _ensure_sqlite_schema(self._conn)
        except sqlite3.Error as exc:
            self._conn.close()
            raise ContinuityUnavailable(
                f"could not create the continuity journal schema in "
                f"{self.db_path}: {exc}"
            ) from exc

    def _insert(self, event: ContinuityEvent) -> ContinuityEvent:
        recorded_at = _now_iso()
        with self._lock:
            try:
                # IMMEDIATE takes the write lock before the MAX() read, so two
                # writers cannot compute the same sequence.
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    f"SELECT COALESCE(MAX(sequence), 0) + 1 FROM {_TABLE} "
                    "WHERE engagement_id = ?",
                    (event.engagement_id,),
                ).fetchone()
                sequence = int(row[0])
                # OR IGNORE only ever fires on the idempotency index here: the
                # sequence was just computed under the write lock.
                inserted = self._conn.execute(
                    f"INSERT OR IGNORE INTO {_TABLE} (engagement_id, sequence,"
                    " event_type, phase, session_id, action_id, tool, payload,"
                    " recorded_at, idempotency_key)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event.engagement_id,
                        sequence,
                        event.event_type,
                        event.phase,
                        event.session_id,
                        event.action_id,
                        event.tool,
                        json.dumps(event.payload),
                        recorded_at,
                        event.idempotency_key or None,
                    ),
                )
                if inserted.rowcount == 0 and event.idempotency_key:
                    # Retry of an append that already committed: return that row.
                    existing = self._conn.execute(
                        f"SELECT engagement_id, sequence, event_type, phase,"
                        f" session_id, action_id, tool, payload, recorded_at,"
                        " idempotency_key"
                        f" FROM {_TABLE} WHERE engagement_id = ?"
                        " AND idempotency_key = ?",
                        (event.engagement_id, event.idempotency_key),
                    ).fetchone()
                    self._conn.execute("COMMIT")
                    if existing:
                        return self._from_row(existing)
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise ContinuityUnavailable(
                    f"could not append to the local continuity journal at "
                    f"{self.db_path}: {exc}"
                ) from exc
        return ContinuityEvent(
            engagement_id=event.engagement_id,
            sequence=sequence,
            event_type=event.event_type,
            recorded_at=recorded_at,
            phase=event.phase,
            session_id=event.session_id,
            action_id=event.action_id,
            tool=event.tool,
            payload=event.payload,
            idempotency_key=event.idempotency_key,
        )

    def events(
        self,
        engagement_id: str,
        *,
        after_sequence: int = 0,
        limit: int | None = None,
        event_types: list[str] | tuple[str, ...] | None = None,
    ) -> list[ContinuityEvent]:
        sql = (
            "SELECT engagement_id, sequence, event_type, phase, session_id,"
            f" action_id, tool, payload, recorded_at, idempotency_key FROM {_TABLE}"
            " WHERE engagement_id = ? AND sequence > ?"
        )
        params: list[Any] = [engagement_id, int(after_sequence or 0)]
        if event_types:
            placeholders = ", ".join("?" for _ in event_types)
            sql += f" AND event_type IN ({placeholders})"
            params.extend(event_types)
        sql += " ORDER BY sequence ASC"
        if limit:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self._lock:
            try:
                rows = self._conn.execute(sql, tuple(params)).fetchall()
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not read the local continuity journal at "
                    f"{self.db_path}: {exc}"
                ) from exc
        return [self._from_row(row) for row in rows]

    def last_sequence(self, engagement_id: str) -> int:
        with self._lock:
            try:
                row = self._conn.execute(
                    f"SELECT COALESCE(MAX(sequence), 0) FROM {_TABLE} "
                    "WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not read the local continuity journal at "
                    f"{self.db_path}: {exc}"
                ) from exc
        return int(row[0]) if row and row[0] is not None else 0

    @staticmethod
    def _from_row(row: Any) -> ContinuityEvent:
        try:
            payload = json.loads(row[7]) if row[7] else {}
        except ValueError:
            payload = {}
        return ContinuityEvent(
            engagement_id=row[0],
            sequence=int(row[1]),
            event_type=row[2],
            phase=row[3] or "",
            session_id=row[4] or "",
            action_id=row[5] or "",
            tool=row[6] or "",
            payload=payload,
            recorded_at=row[8] or "",
            idempotency_key=(row[9] or "") if len(row) > 9 else "",
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# --- Selection --------------------------------------------------------------


def default_local_journal_path() -> str:
    """Where a local-mode journal lives when no path is configured.

    `ARGUS_CONTINUITY_DB` wins so tests and the CLI can point the journal at a
    known file; otherwise it sits in the local assessment database next to the
    engagements. An unwritable home directory degrades to an in-memory database
    (ephemeral, which is what local mode already was) rather than crashing the
    run.
    """
    explicit = os.getenv("ARGUS_CONTINUITY_DB") or os.getenv("ARGUS_LOCAL_DB")
    if explicit:
        return explicit
    try:
        from utils.argus_paths import argus_data_dir

        directory = argus_data_dir() / "assessments"
        directory.mkdir(parents=True, exist_ok=True)
        return str(directory / "assessments.db")
    except OSError:
        return ":memory:"


def postgres_available() -> bool:
    """Whether this process should journal to PostgreSQL.

    A local run has no PostgreSQL engagement, and connecting would fail with a
    schema error instead of saying so; see `database.connection.local_mode_active`.
    """
    from database.connection import local_mode_active

    if local_mode_active():
        return False
    return bool(os.getenv("DATABASE_URL"))


_journal: ContinuityJournal | None = None
_journal_lock = threading.Lock()


def get_continuity_journal(
    db_path: str | None = None, *, force_backend: str | None = None
) -> ContinuityJournal:
    """Return the process-wide journal, choosing the engagement's store.

    Args:
        db_path: SQLite path override (tests, CLI).
        force_backend: "postgres" or "sqlite" to bypass detection.
    """
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        # Explicit construction bypasses the cache so tests never inherit a
        # journal pointed at another database.
        if backend == "postgres":
            return PostgresContinuityJournal()
        return SQLiteContinuityJournal(db_path)
    global _journal
    with _journal_lock:
        if _journal is None:
            _journal = SQLiteContinuityJournal() if backend == "sqlite" else PostgresContinuityJournal()
            logger.debug("Agent continuity journal backend: %s", _journal.backend)
        return _journal


def open_continuity_journal() -> ContinuityJournal:
    """Return an uncached journal the caller owns and must close.

    Read-only callers (engagement closeout, the pre-gate) should not populate or
    take ownership of the process-wide journal: doing so changes the store a
    running worker later resolves, which is a side effect a *read* must not
    have. Callers close the returned SQLite handle when they are done.

    Selection matches :func:`get_continuity_journal`: local mode or a missing
    ``DATABASE_URL`` means SQLite.
    """
    backend = "postgres" if postgres_available() else "sqlite"
    return (
        SQLiteContinuityJournal() if backend == "sqlite" else PostgresContinuityJournal()
    )


def reset_continuity_journal() -> None:
    """Drop the process-wide journal (tests, or switching backend)."""
    global _journal
    with _journal_lock:
        if _journal is not None and _journal.backend == "sqlite":
            try:
                _journal.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _journal = None
