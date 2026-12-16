"""
DecisionCheckpoint — Replay-safe decision persistence.

Every agent decision is persisted as a DecisionCheckpoint so that Celery
retries replay the original LLM decision rather than re-prompting the model.

Retry Rules:
1. Retries MUST replay the original decision — never re-prompt the LLM.
2. Only failed execution is replayed; reasoning state remains frozen.
3. Agent re-planning only occurs AFTER execution completion, timeout,
   or fatal failure.
"""

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class DecisionCheckpoint:
    """Persistent record of a single agent decision."""

    action_id: str
    observation_hash: str
    reasoning_hash: str
    selected_tool: str
    arguments: dict
    timestamp: float
    state_version: int
    tool_cost_usd: float = 0.0
    engagement_id: str = ""
    checkpoint_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    execution_success: bool | None = None
    execution_error: str = ""

    @staticmethod
    def compute_hash(data: str) -> str:
        """Compute a stable hash of string data."""
        return hashlib.sha256(data.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def from_action(
        cls,
        action: Any,
        observation_context: str,
        reasoning: str,
        state_version: int,
        engagement_id: str = "",
    ) -> "DecisionCheckpoint":
        """Create a checkpoint from an AgentAction and current context."""
        return cls(
            action_id=getattr(action, "action_id", str(uuid.uuid4())),
            observation_hash=cls.compute_hash(observation_context),
            reasoning_hash=cls.compute_hash(reasoning),
            selected_tool=action.tool if hasattr(action, "tool") else str(action),
            arguments=action.arguments if hasattr(action, "arguments") else {},
            timestamp=time.time(),
            state_version=state_version,
            tool_cost_usd=getattr(action, "cost_usd", 0.0),
            engagement_id=engagement_id,
        )

    def to_dict(self) -> dict:
        """Serialize to dict for DB storage."""
        d = asdict(self)
        d["arguments"] = json.dumps(d["arguments"])
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "DecisionCheckpoint":
        """Deserialize from a DB row dict.

        The loaders select ``created_at`` as ``timestamp``; a row written before
        that column existed (or any caller that omits it) must still deserialize
        — the checkpoint's purpose is replay after a restart, and refusing to
        load one is worse than falling back to now.
        """
        data = dict(d)
        created_at = data.pop("created_at", None)
        if data.get("timestamp") is None:
            if hasattr(created_at, "timestamp"):
                data["timestamp"] = float(created_at.timestamp())
            else:
                data["timestamp"] = time.time()
        if isinstance(data.get("arguments"), str):
            try:
                data["arguments"] = json.loads(data["arguments"])
            except (json.JSONDecodeError, TypeError):
                data["arguments"] = {}
        return cls(**data)


def _sqlite_backend() -> str | None:
    """Path of the local SQLite database when decision checkpoints are local.

    ``None`` means the PostgreSQL backend is active. An empty string means
    local mode is active but no database path was published, so checkpoint
    replay is disabled (returns no rows, writes are no-ops) instead of trying
    to reach PostgreSQL.
    """
    from database.connection import local_mode_active

    if not local_mode_active():
        return None
    return os.getenv("ARGUS_LOCAL_DB", "")


def _sqlite_connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_decision_log (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            action_id TEXT NOT NULL,
            observation_hash TEXT NOT NULL,
            reasoning_hash TEXT NOT NULL,
            selected_tool TEXT NOT NULL,
            arguments TEXT DEFAULT '{}',
            tool_cost_usd REAL DEFAULT 0,
            state_version INTEGER DEFAULT 0,
            created_at REAL NOT NULL,
            execution_success INTEGER,
            execution_error TEXT DEFAULT ''
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_agent_decision_log_engagement "
        "ON agent_decision_log(engagement_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_agent_decision_log_action "
        "ON agent_decision_log(action_id)"
    )
    return conn


def _row_to_checkpoint(row: Any) -> DecisionCheckpoint:
    cols = [
        "checkpoint_id",
        "engagement_id",
        "action_id",
        "observation_hash",
        "reasoning_hash",
        "selected_tool",
        "arguments",
        "tool_cost_usd",
        "state_version",
        "execution_success",
        "execution_error",
        "timestamp",
    ]
    data = dict(zip(cols, tuple(row), strict=False))
    if data.get("execution_success") is not None:
        data["execution_success"] = bool(data["execution_success"])
    return DecisionCheckpoint.from_dict(data)


class DecisionCheckpointRepository:
    """Persists and retrieves DecisionCheckpoints from PostgreSQL or local SQLite."""

    def __init__(self, connection_string: str | None = None):
        self.connection_string = connection_string

    def save(self, checkpoint: DecisionCheckpoint) -> bool:
        """Persist a checkpoint to the decision log."""
        sqlite_path = _sqlite_backend()
        if sqlite_path is not None:
            if not sqlite_path:
                return False
            try:
                with contextlib.closing(_sqlite_connect(sqlite_path)) as conn:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO agent_decision_log
                            (id, engagement_id, action_id, observation_hash,
                             reasoning_hash, selected_tool, arguments,
                             tool_cost_usd, state_version, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            checkpoint.checkpoint_id,
                            checkpoint.engagement_id,
                            checkpoint.action_id,
                            checkpoint.observation_hash,
                            checkpoint.reasoning_hash,
                            checkpoint.selected_tool,
                            json.dumps(checkpoint.arguments),
                            checkpoint.tool_cost_usd,
                            checkpoint.state_version,
                            time.time(),
                        ),
                    )
                    conn.commit()
                return True
            except Exception as e:
                logger.warning("Failed to save DecisionCheckpoint: %s", e)
                return False
        try:
            from database.connection import db_cursor

            with db_cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO agent_decision_log
                        (id, engagement_id, action_id, observation_hash,
                         reasoning_hash, selected_tool, arguments,
                         tool_cost_usd, state_version, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (
                        checkpoint.checkpoint_id,
                        checkpoint.engagement_id,
                        checkpoint.action_id,
                        checkpoint.observation_hash,
                        checkpoint.reasoning_hash,
                        checkpoint.selected_tool,
                        json.dumps(checkpoint.arguments),
                        checkpoint.tool_cost_usd,
                        checkpoint.state_version,
                    ),
                )
            return True
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, "Failed to save DecisionCheckpoint", e)
            return False

    def get_by_action_id(self, action_id: str) -> DecisionCheckpoint | None:
        """Retrieve a checkpoint by action_id."""
        sqlite_path = _sqlite_backend()
        if sqlite_path is not None:
            if not sqlite_path:
                return None
            try:
                with contextlib.closing(_sqlite_connect(sqlite_path)) as conn:
                    row = conn.execute(
                        """
                        SELECT id AS checkpoint_id, engagement_id, action_id,
                               observation_hash, reasoning_hash, selected_tool,
                               arguments, tool_cost_usd, state_version,
                               execution_success, execution_error,
                               created_at AS timestamp
                        FROM agent_decision_log
                        WHERE action_id = ?
                        ORDER BY created_at DESC
                        LIMIT 1
                        """,
                        (action_id,),
                    ).fetchone()
                return _row_to_checkpoint(row) if row else None
            except Exception as e:
                logger.warning("Failed to load DecisionCheckpoint: %s", e)
                return None
        try:
            from database.connection import db_cursor

            with db_cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id AS checkpoint_id, engagement_id, action_id,
                           observation_hash, reasoning_hash, selected_tool,
                           arguments, tool_cost_usd, state_version,
                           execution_success, execution_error,
                           EXTRACT(EPOCH FROM created_at) AS timestamp
                    FROM agent_decision_log
                    WHERE action_id = %s
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (action_id,),
                )
                row = cursor.fetchone()
                if row:
                    return _row_to_checkpoint(row)
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, "Failed to load DecisionCheckpoint", e)
        return None

    def get_latest_for_engagement(
        self, engagement_id: str, limit: int = 20
    ) -> list[DecisionCheckpoint]:
        """Get the most recent checkpoints for an engagement."""
        sqlite_path = _sqlite_backend()
        if sqlite_path is not None:
            if not sqlite_path:
                return []
            try:
                with contextlib.closing(_sqlite_connect(sqlite_path)) as conn:
                    rows = conn.execute(
                        """
                        SELECT id AS checkpoint_id, engagement_id, action_id,
                               observation_hash, reasoning_hash, selected_tool,
                               arguments, tool_cost_usd, state_version,
                               execution_success, execution_error,
                               created_at AS timestamp
                        FROM agent_decision_log
                        WHERE engagement_id = ?
                        ORDER BY created_at DESC
                        LIMIT ?
                        """,
                        (engagement_id, limit),
                    ).fetchall()
                return [_row_to_checkpoint(row) for row in rows]
            except Exception as e:
                logger.warning("Failed to load checkpoints for engagement: %s", e)
                return []
        try:
            from database.connection import db_cursor

            with db_cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id AS checkpoint_id, engagement_id, action_id,
                           observation_hash, reasoning_hash, selected_tool,
                           arguments, tool_cost_usd, state_version,
                           execution_success, execution_error,
                           EXTRACT(EPOCH FROM created_at) AS timestamp
                    FROM agent_decision_log
                    WHERE engagement_id = %s
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (engagement_id, limit),
                )
                return [_row_to_checkpoint(row) for row in cursor.fetchall()]
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, "Failed to load checkpoints for engagement", e)
        return []

    def mark_execution_result(
        self, checkpoint_id: str, success: bool, error: str = ""
    ) -> bool:
        """Mark a checkpoint's execution as success or failure."""
        sqlite_path = _sqlite_backend()
        if sqlite_path is not None:
            if not sqlite_path:
                return False
            try:
                with contextlib.closing(_sqlite_connect(sqlite_path)) as conn:
                    conn.execute(
                        """
                        UPDATE agent_decision_log
                        SET execution_success = ?, execution_error = ?
                        WHERE id = ?
                        """,
                        (1 if success else 0, error[:500], checkpoint_id),
                    )
                    conn.commit()
                return True
            except Exception as e:
                logger.warning("Failed to mark checkpoint result: %s", e)
                return False
        try:
            from database.connection import db_cursor

            with db_cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE agent_decision_log
                    SET execution_success = %s, execution_error = %s
                    WHERE id = %s
                    """,
                    (success, error[:500], checkpoint_id),
                )
            return True
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, "Failed to mark checkpoint result", e)
            return False
