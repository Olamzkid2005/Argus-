"""Explicit bug-bounty submission and outcome records (Phase 9).

A finding is never "paid" because it exists, because Argus produced a report, or
because a local label says so. The only rewarded state is an explicit row that
names an external submission and an external outcome reference. Everything else
is ``unsubmitted`` or an honest intermediate status.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

__all__ = [
    "BOUNTY_STATUSES",
    "BountyOutcome",
    "BountyStore",
    "get_bounty_store",
    "reset_bounty_store",
]

TABLE = "bounty_outcomes"

BOUNTY_STATUSES = frozenset(
    {
        "unsubmitted",
        "submitted",
        "triaged",
        "duplicate",
        "rejected",
        "informative",
        "paid",
    }
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def default_local_bounty_path() -> str:
    from agent.continuity_repository import default_local_journal_path

    return default_local_journal_path()


@dataclass(frozen=True)
class BountyOutcome:
    engagement_id: str
    finding_id: str
    platform: str
    status: str
    submission_ref: str = ""
    outcome_ref: str = ""
    recorded_by: str = ""
    recorded_at: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        if self.status not in BOUNTY_STATUSES:
            raise ValueError(f"unknown bounty status {self.status!r}")
        if self.status == "paid" and (not self.submission_ref or not self.outcome_ref):
            raise ValueError(
                "a paid outcome requires both an external submission reference "
                "and an external outcome reference"
            )
        if self.status in {"submitted", "triaged", "paid"} and not self.submission_ref:
            raise ValueError(f"{self.status} requires a submission reference")

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "finding_id": self.finding_id,
            "platform": self.platform,
            "status": self.status,
            "submission_ref": self.submission_ref,
            "outcome_ref": self.outcome_ref,
            "recorded_by": self.recorded_by,
            "recorded_at": self.recorded_at or _now(),
            "note": self.note,
        }


class _SQLiteBountyStore:
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self._path = db_path or default_local_bounty_path()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {TABLE} (
                engagement_id TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                platform TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                submission_ref TEXT NOT NULL DEFAULT '',
                outcome_ref TEXT NOT NULL DEFAULT '',
                recorded_by TEXT NOT NULL DEFAULT '',
                recorded_at TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (engagement_id, finding_id)
            )
            """
        )
        self._conn.commit()

    def record(self, outcome: BountyOutcome) -> dict:
        data = outcome.to_dict()
        with self._lock:
            self._conn.execute(
                f"""
                INSERT INTO {TABLE}
                (engagement_id, finding_id, platform, status, submission_ref,
                 outcome_ref, recorded_by, recorded_at, note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, finding_id) DO UPDATE SET
                    platform=excluded.platform,
                    status=excluded.status,
                    submission_ref=excluded.submission_ref,
                    outcome_ref=excluded.outcome_ref,
                    recorded_by=excluded.recorded_by,
                    recorded_at=excluded.recorded_at,
                    note=excluded.note
                """,
                (
                    data["engagement_id"],
                    data["finding_id"],
                    data["platform"],
                    data["status"],
                    data["submission_ref"],
                    data["outcome_ref"],
                    data["recorded_by"],
                    data["recorded_at"],
                    data["note"],
                ),
            )
            self._conn.commit()
        return data

    def for_engagement(self, engagement_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {TABLE} WHERE engagement_id = ? "
                "ORDER BY recorded_at DESC",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _PostgresBountyStore:
    backend = "postgres"

    def record(self, outcome: BountyOutcome) -> dict:
        from database.connection import db_cursor

        data = outcome.to_dict()
        with db_cursor() as cursor:
            cursor.execute(
                f"""
                INSERT INTO {TABLE}
                (engagement_id, finding_id, platform, status, submission_ref,
                 outcome_ref, recorded_by, recorded_at, note)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (engagement_id, finding_id) DO UPDATE SET
                    platform=EXCLUDED.platform,
                    status=EXCLUDED.status,
                    submission_ref=EXCLUDED.submission_ref,
                    outcome_ref=EXCLUDED.outcome_ref,
                    recorded_by=EXCLUDED.recorded_by,
                    recorded_at=EXCLUDED.recorded_at,
                    note=EXCLUDED.note
                """,
                (
                    data["engagement_id"],
                    data["finding_id"],
                    data["platform"],
                    data["status"],
                    data["submission_ref"],
                    data["outcome_ref"],
                    data["recorded_by"],
                    data["recorded_at"],
                    data["note"],
                ),
            )
        return data

    def for_engagement(self, engagement_id: str) -> list[dict]:
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                f"SELECT * FROM {TABLE} WHERE engagement_id = %s "
                "ORDER BY recorded_at DESC",
                (engagement_id,),
            )
            columns = [description[0] for description in cursor.description]
            rows = cursor.fetchall()
        return [dict(zip(columns, row, strict=False)) for row in rows]

    def close(self) -> None:
        return None


class BountyStore:
    def __init__(self, backend: Any) -> None:
        self._backend = backend

    @property
    def backend(self) -> str:
        return self._backend.backend

    def record(self, outcome: BountyOutcome) -> dict:
        return self._backend.record(outcome)

    def for_engagement(self, engagement_id: str) -> list[dict]:
        return self._backend.for_engagement(str(engagement_id or "").strip())

    def close(self) -> None:
        self._backend.close()


_store: BountyStore | None = None
_store_lock = threading.Lock()


def _postgres_available() -> bool:
    try:
        from agent.continuity_repository import postgres_available

        return bool(postgres_available())
    except Exception:  # noqa: BLE001
        return False


def get_bounty_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> BountyStore:
    global _store
    backend = force_backend or (
        "postgres"
        if (not db_path and os.getenv("ARGUS_LOCAL_MODE", "").lower() not in {"1", "true"})
        and _postgres_available()
        else "sqlite"
    )
    if db_path is not None or force_backend is not None:
        return BountyStore(
            _SQLiteBountyStore(db_path) if backend == "sqlite" else _PostgresBountyStore()
        )
    with _store_lock:
        if _store is None:
            _store = BountyStore(
                _SQLiteBountyStore() if backend == "sqlite" else _PostgresBountyStore()
            )
        return _store


def reset_bounty_store() -> None:
    global _store
    with _store_lock:
        if _store is not None:
            try:
                _store.close()
            except Exception:  # pragma: no cover
                pass
        _store = None
