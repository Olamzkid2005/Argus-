"""OpenTelemetry tracing — replaces custom ExecutionSpan."""

import json
import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter

from exceptions import TracingError as TracingError
from tool_core._compat import utc
from utils.validation import validate_engagement_id

logger = logging.getLogger(__name__)


# Module-level guard for idempotent setup_tracing().
# Both celery_app.py and mcp_server.py call setup_tracing() at import time.
# When both modules are imported in the same process (e.g. mcp_server
# importing celery internals), the second call would trigger OpenTelemetry's
# "Overriding of TracerProvider is not allowed" warning.
_tracing_initialized = False
_tracing_lock = threading.Lock()


def setup_tracing(service_name: str = "argus-workers"):
    """Set up OpenTelemetry tracing.

    Idempotent — only creates the TracerProvider once. Subsequent calls
    return the existing tracer without re-creating the provider, avoiding
    OpenTelemetry's "Overriding of TracerProvider is not allowed" warning
    when both celery_app.py and mcp_server.py call setup_tracing() at
    module level in the same process.

    Uses double-checked locking: the fast path reads the module-level flag
    without acquiring the lock; only the first call enters the critical
    section. The lock covers the entire provider setup so concurrent
    callers see either the fully-configured provider or none at all.
    """
    global _tracing_initialized
    if _tracing_initialized:
        logger.debug("TracerProvider already set — reusing existing tracer")
        return trace.get_tracer(__name__)

    with _tracing_lock:
        if _tracing_initialized:
            return trace.get_tracer(__name__)

        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)

        provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))

        endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        if endpoint:
            exporter = OTLPSpanExporter(endpoint=f"{endpoint}/v1/traces")
            provider.add_span_processor(BatchSpanProcessor(exporter))

        trace.set_tracer_provider(provider)
        _tracing_initialized = True
        return trace.get_tracer(__name__)


@dataclass
class ExecutionContext:
    trace_id: str
    engagement_id: str
    job_type: str
    start_time: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "engagement_id": self.engagement_id,
            "job_type": self.job_type,
            "start_time": self.start_time,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExecutionContext":
        return cls(
            trace_id=data["trace_id"],
            engagement_id=data["engagement_id"],
            job_type=data["job_type"],
            start_time=data.get("start_time", time.time()),
        )


class TraceContext:
    _local = threading.local()

    @classmethod
    def set_context(cls, context: ExecutionContext) -> None:
        cls._local.current_context = context

    @classmethod
    def get_context(cls) -> ExecutionContext | None:
        return getattr(cls._local, "current_context", None)

    @classmethod
    def get_trace_id(cls) -> str | None:
        context = cls.get_context()
        return context.trace_id if context else None

    @classmethod
    def clear_context(cls) -> None:
        cls._local.current_context = None

    @classmethod
    @contextmanager
    def with_context(cls, context: ExecutionContext):
        cls.set_context(context)
        try:
            yield context
        finally:
            cls.clear_context()


class StructuredLogger:
    EVENT_JOB_STARTED = "job_started"
    EVENT_TOOL_EXECUTED = "tool_executed"
    EVENT_PARSER_COMPLETED = "parser_completed"
    EVENT_INTELLIGENCE_DECISION = "intelligence_decision"

    def __init__(self, connection_string: str = None):
        self.connection_string = connection_string or os.getenv("DATABASE_URL")

    def log(self, event_type: str, message: str, metadata: dict = None) -> None:
        from utils.logging_utils import ScanLogger, redact_dict, redact_string

        trace_id = TraceContext.get_trace_id()
        context = TraceContext.get_context()
        slog = ScanLogger("tracing")

        # Redact at the boundary, before either console output or persistence.
        # `_store_log` redacts again as defence in depth.
        message = redact_string(str(message))
        metadata = redact_dict(metadata or {})

        if not trace_id:
            slog.info("[NO_TRACE] %s: %s", event_type, message)
            return

        log_entry = {
            "trace_id": trace_id,
            "engagement_id": context.engagement_id if context else None,
            "event_type": event_type,
            "message": message,
            "metadata": metadata,
            "created_at": datetime.now(utc).isoformat(),
        }

        self._store_log(log_entry)
        slog.info("[%s] %s: %s", trace_id[:8], event_type, message)

    def _store_log(self, log_entry: dict) -> None:
        from database.connection import local_mode_active

        if local_mode_active():
            _store_log_sqlite(log_entry)
            return
        if not self.connection_string:
            return
        engagement_id = log_entry.get("engagement_id")
        if engagement_id:
            try:
                engagement_id = validate_engagement_id(engagement_id, "engagement_id")
            except ValueError:
                logger.error(
                    "Failed to store log: invalid engagement_id UUID: '%s'",
                    engagement_id,
                )
                return
        try:
            from database.connection import get_db
            from utils.logging_utils import redact_dict, redact_string

            log_entry["message"] = redact_string(str(log_entry.get("message", "")))
            log_entry["metadata"] = redact_dict(log_entry.get("metadata") or {})
            db = get_db()
            conn = db.get_connection()
            cursor = conn.cursor()
            need_rollback = True
            try:
                cursor.execute(
                    """
                    INSERT INTO execution_logs
                    (engagement_id, trace_id, event_type, message, metadata, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """,
                    (
                        engagement_id,
                        log_entry["trace_id"],
                        log_entry["event_type"],
                        log_entry["message"],
                        json.dumps(log_entry.get("metadata", {})),
                        log_entry.get("created_at"),
                    ),
                )
                conn.commit()
                need_rollback = False
            finally:
                if need_rollback:
                    conn.rollback()
                cursor.close()
                db.release_connection(conn)
        except Exception as e:
            logger.error("Failed to store log: %s", e)

    def log_job_started(
        self, job_type: str, engagement_id: str, target: str = None
    ) -> None:
        self.log(
            self.EVENT_JOB_STARTED,
            f"Job started: {job_type}",
            {"job_type": job_type, "engagement_id": engagement_id, "target": target},
        )

    def log_tool_executed(
        self,
        tool_name: str,
        arguments: list,
        duration_ms: int,
        success: bool,
        return_code: int = None,
    ) -> None:
        from utils.logging_utils import redact_tool_arguments

        self.log(
            self.EVENT_TOOL_EXECUTED,
            f"Tool executed: {tool_name}",
            {
                "tool_name": tool_name,
                "arguments": redact_tool_arguments(arguments),
                "duration_ms": duration_ms,
                "success": success,
                "return_code": return_code,
            },
        )

    def log_parser_completed(
        self, tool_name: str, findings_count: int, parse_time_ms: int = None
    ) -> None:
        self.log(
            self.EVENT_PARSER_COMPLETED,
            f"Parser completed: {tool_name}",
            {
                "tool_name": tool_name,
                "findings_count": findings_count,
                "parse_time_ms": parse_time_ms,
            },
        )

    def log_intelligence_decision(
        self, actions: list, findings_analyzed: int, reasoning: str = None
    ) -> None:
        self.log(
            self.EVENT_INTELLIGENCE_DECISION,
            f"Intelligence decision: {len(actions)} actions generated",
            {
                "actions": actions,
                "findings_analyzed": findings_analyzed,
                "reasoning": reasoning,
            },
        )


def _serialize_attr(v: Any):
    from utils.logging_utils import redact_value

    redacted = redact_value(v)
    if isinstance(redacted, (bool, int, float)):
        return redacted
    if isinstance(redacted, (list, dict)):
        return json.dumps(redacted)
    return str(redacted)


class ExecutionSpan:
    SPAN_TOOL_EXECUTION = "tool_execution"
    SPAN_PARSING = "parsing"
    SPAN_INTELLIGENCE_EVALUATION = "intelligence_evaluation"
    SPAN_ORCHESTRATOR_STEP = "orchestrator_step"

    def __init__(self, connection_string: str = None, tracer=None):
        self.connection_string = connection_string or os.getenv("DATABASE_URL")
        self._tracer = tracer if tracer is not None else trace.get_tracer(__name__)

    @contextmanager
    def span(self, span_name: str, metadata: dict = None):
        from utils.logging_utils import ScanLogger, redact_dict

        slog = ScanLogger("tracing")

        trace_id = TraceContext.get_trace_id()
        start_time = time.time()
        metadata = redact_dict(metadata or {})

        with self._tracer.start_as_current_span(span_name) as otel_span:
            for k, v in metadata.items():
                otel_span.set_attribute(k, _serialize_attr(v))

            span_data = {
                "span_name": span_name,
                "trace_id": trace_id,
                "metadata": metadata,
                "start_time": start_time,
            }

            slog.info("SPAN START: %s", span_name)

            try:
                yield span_data
            finally:
                end_time = time.time()
                duration_ms = int((end_time - start_time) * 1000)

                # NOTE: _store_span() was removed 2026-06-04 as part of B.06.
                # OTel exporter (console + OTLP) is the only persistence path.
                # If you need DB-backed spans, configure an OTLP collector to
                # write to Postgres instead.

                otel_span.set_attribute("duration_ms", duration_ms)
                slog.info("SPAN END: %s (%dms)", span_name, duration_ms)

    # DEPRECATED: _store_span() removed 2026-06-04 (B.06).
    # The execution_spans table is preserved for backward compatibility
    # but is no longer written to. OTel exporter handles span persistence.
    # To re-enable DB-backed spans, configure an OTLP collector.
    #
    # The table definition in the database migration is marked @deprecated
    # and can be dropped once all deployments confirm they don't rely on it.

    def record_span(
        self, span_name: str, duration_ms: int, trace_id: str = None
    ) -> None:
        """Record a span duration. Span is exported via OTel, not written to DB."""
        from utils.logging_utils import ScanLogger

        slog = ScanLogger("tracing")
        slog.info("SPAN RECORD: %s (%dms)", span_name, duration_ms)


class TracingManager:
    def __init__(self, connection_string: str = None):
        self.connection_string = connection_string or os.getenv("DATABASE_URL")
        self.logger = StructuredLogger(self.connection_string)
        self.span_recorder = ExecutionSpan(self.connection_string)

    @staticmethod
    def generate_trace_id() -> str:
        return str(uuid.uuid4())

    def create_context(
        self, engagement_id: str, job_type: str, trace_id: str = None
    ) -> ExecutionContext:
        if not trace_id:
            trace_id = self.generate_trace_id()
        return ExecutionContext(
            trace_id=trace_id,
            engagement_id=engagement_id,
            job_type=job_type,
        )

    @contextmanager
    def trace_execution(self, engagement_id: str, job_type: str, trace_id: str = None):
        context = self.create_context(engagement_id, job_type, trace_id)
        with TraceContext.with_context(context):
            self.logger.log_job_started(
                job_type=job_type,
                engagement_id=engagement_id,
            )
            try:
                yield context
            finally:
                pass  # Context is cleared by TraceContext.with_context

    def log(self, event_type: str, message: str, metadata: dict = None) -> None:
        self.logger.log(event_type, message, metadata)

    def span(self, span_name: str, metadata: dict = None):
        return self.span_recorder.span(span_name, metadata)


def get_trace_id() -> str | None:
    return TraceContext.get_trace_id()


def get_logger(connection_string: str = None) -> StructuredLogger:
    return StructuredLogger(connection_string)


def get_span_recorder(connection_string: str = None) -> ExecutionSpan:
    return ExecutionSpan(connection_string)


def _sqlite_log_connection():
    """Open the local SQLite store and make sure execution_logs exists."""
    import sqlite3

    from database.sqlite_backend import local_db_path

    path = local_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS execution_logs (
            id TEXT PRIMARY KEY,
            engagement_id TEXT,
            trace_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            message TEXT NOT NULL,
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_execution_logs_engagement "
        "ON execution_logs(engagement_id, created_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_execution_logs_trace "
        "ON execution_logs(trace_id)"
    )
    return conn


def _store_log_sqlite(log_entry: dict) -> None:
    """Persist a structured log row to the local SQLite execution_logs table."""
    try:
        from utils.logging_utils import redact_dict, redact_string

        message = redact_string(str(log_entry.get("message", "")))
        metadata = redact_dict(log_entry.get("metadata") or {})
        engagement_id = log_entry.get("engagement_id")
        conn = _sqlite_log_connection()
        try:
            conn.execute(
                "INSERT INTO execution_logs "
                "(id, engagement_id, trace_id, event_type, message, metadata, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    str(engagement_id) if engagement_id else None,
                    str(log_entry.get("trace_id") or ""),
                    str(log_entry.get("event_type") or ""),
                    message,
                    json.dumps(metadata, default=str),
                    str(log_entry.get("created_at") or datetime.now(utc).isoformat()),
                ),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - logging must never break a run
        logger.error("Failed to store log in local SQLite: %s", exc)


def read_execution_logs(
    engagement_id: str | None = None,
    *,
    trace_id: str | None = None,
    event_type: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Read persisted execution_logs rows, newest first.

    Reads from PostgreSQL when it is the active backend and falls back to the
    local SQLite store. This is the reader half of the structured execution
    log (the writer is StructuredLogger._store_log).
    """
    from database.connection import local_mode_active

    capped = max(1, min(int(limit or 200), 2000))
    if not local_mode_active() and os.getenv("DATABASE_URL"):
        try:
            from database.connection import get_db

            clauses: list[str] = []
            params: list[Any] = []
            if engagement_id:
                clauses.append("engagement_id = %s")
                params.append(engagement_id)
            if trace_id:
                clauses.append("trace_id = %s")
                params.append(trace_id)
            if event_type:
                clauses.append("event_type = %s")
                params.append(event_type)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(capped)
            db = get_db()
            conn = db.get_connection()
            try:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT id::text AS id, engagement_id::text AS engagement_id, "
                        "trace_id, event_type, message, metadata, created_at "
                        f"FROM execution_logs {where} "
                        "ORDER BY created_at DESC LIMIT %s",
                        tuple(params),
                    )
                    rows = cursor.fetchall()
                    columns = [d[0] for d in cursor.description]
            finally:
                db.release_connection(conn)
            result = []
            for row in rows:
                item = dict(zip(columns, row, strict=False))
                if isinstance(item.get("metadata"), str):
                    try:
                        item["metadata"] = json.loads(item["metadata"])
                    except (TypeError, ValueError):
                        item["metadata"] = {}
                if item.get("created_at") is not None:
                    item["created_at"] = str(item["created_at"])
                result.append(item)
            return result
        except Exception as exc:  # noqa: BLE001 - fall back to local SQLite
            logger.debug("Postgres execution_logs read failed, trying SQLite: %s", exc)

    try:
        from database.sqlite_backend import local_db_path

        path = local_db_path()
        if not path.exists():
            return []
        conn = _sqlite_log_connection()
        try:
            clauses = []
            params = []
            if engagement_id:
                clauses.append("engagement_id = ?")
                params.append(str(engagement_id))
            if trace_id:
                clauses.append("trace_id = ?")
                params.append(str(trace_id))
            if event_type:
                clauses.append("event_type = ?")
                params.append(str(event_type))
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(capped)
            rows = conn.execute(
                "SELECT id, engagement_id, trace_id, event_type, message, metadata, created_at "
                f"FROM execution_logs {where} "
                "ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                try:
                    item["metadata"] = json.loads(item.get("metadata") or "{}")
                except (TypeError, ValueError):
                    item["metadata"] = {}
                result.append(item)
            return result
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - reader must not break callers
        logger.debug("SQLite execution_logs read failed: %s", exc)
        return []


def get_tracing_manager(connection_string: str = None) -> TracingManager:
    return TracingManager(connection_string)
