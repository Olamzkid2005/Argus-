"""Durable per-engagement rate budget shared across tool processes/subagents.

The in-process ``PER_HOST_LIMITER`` only coordinates tools inside one Python
process. In the free-form TUI each tool call (and each subagent) can run in a
separate process, so they all started with their own full rate window and hit
the target's shared IP bucket together. This module keeps one sliding-window
ledger in a small SQLite file keyed by ``(engagement_id, host)`` and uses
``BEGIN IMMEDIATE`` so concurrent processes cannot both spend the same slot.

Backpressure (429 responses) is stored alongside the budget, so a rate drop
seen by one subagent slows every other worker on the same engagement/host.
The state is advisory to the security controls: it can only slow dispatch, and
it never widens scope or grants authorization.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def default_rate_budget_path() -> Path:
    configured = (os.getenv("ARGUS_RATE_BUDGET_DB") or "").strip()
    if configured:
        return Path(configured)
    data_dir = (os.getenv("ARGUS_DATA_DIR") or "").strip()
    root = Path(data_dir) if data_dir else Path.home() / ".argus"
    return root / "rate-budget.sqlite"


class SharedEngagementRateBudget:
    """Cross-process sliding-window budget for one engagement and host."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.path = Path(path) if path is not None else default_rate_budget_path()
        self._clock = clock or time.time
        self._sleep = sleep or time.sleep
        self._lock = threading.Lock()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=5.0)
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS rate_budget_slots (
                engagement_id TEXT NOT NULL,
                host TEXT NOT NULL,
                ts REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_rate_budget_lookup
                ON rate_budget_slots(engagement_id, host, ts);
            CREATE TABLE IF NOT EXISTS rate_budget_backpressure (
                engagement_id TEXT NOT NULL,
                host TEXT NOT NULL,
                consecutive_429s INTEGER NOT NULL DEFAULT 0,
                current_rps REAL NOT NULL DEFAULT 0,
                window_end REAL NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (engagement_id, host)
            );
            """
        )
        return conn

    def _effective_rps(self, conn: sqlite3.Connection, engagement_id: str, host: str, base_rps: float) -> float:
        row = conn.execute(
            """SELECT consecutive_429s, current_rps, window_end
               FROM rate_budget_backpressure
               WHERE engagement_id = ? AND host = ?""",
            (engagement_id, host),
        ).fetchone()
        if row is None:
            return float(base_rps)
        _consecutive, current_rps, window_end = row
        now = self._clock()
        if window_end and now > float(window_end):
            conn.execute(
                """DELETE FROM rate_budget_backpressure
                   WHERE engagement_id = ? AND host = ?""",
                (engagement_id, host),
            )
            return float(base_rps)
        if float(current_rps or 0) <= 0:
            return float(base_rps)
        return min(float(base_rps), float(current_rps))

    def acquire(self, engagement_id: str, host: str, base_rps: float) -> bool:
        """Wait for one slot shared by every process on this engagement/host."""
        engagement_id = str(engagement_id or "").strip()
        host = str(host or "").strip().lower()
        if not engagement_id or not host or float(base_rps) <= 0:
            return False
        with self._lock:
            while True:
                conn = self._connect()
                try:
                    now = self._clock()
                    conn.execute("BEGIN IMMEDIATE")
                    effective_rps = self._effective_rps(
                        conn, engagement_id, host, float(base_rps)
                    )
                    window_start = now - 1.0
                    conn.execute(
                        """DELETE FROM rate_budget_slots
                           WHERE engagement_id = ? AND host = ? AND ts <= ?""",
                        (engagement_id, host, window_start),
                    )
                    rows = conn.execute(
                        """SELECT ts FROM rate_budget_slots
                           WHERE engagement_id = ? AND host = ?
                           ORDER BY ts ASC""",
                        (engagement_id, host),
                    ).fetchall()
                    limit = max(1, int(effective_rps))
                    if len(rows) < limit:
                        conn.execute(
                            """INSERT INTO rate_budget_slots
                               (engagement_id, host, ts) VALUES (?, ?, ?)""",
                            (engagement_id, host, now),
                        )
                        conn.commit()
                        return True
                    oldest = float(rows[0][0])
                    wait = max(0.01, oldest + 1.0 - now)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()
                self._sleep(min(wait, 1.0))

    def record_backpressure(self, engagement_id: str, host: str, base_rps: float) -> float:
        engagement_id = str(engagement_id or "").strip()
        host = str(host or "").strip().lower()
        if not engagement_id or not host:
            return 0.0
        with self._lock:
            conn = self._connect()
            try:
                now = self._clock()
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """SELECT consecutive_429s FROM rate_budget_backpressure
                       WHERE engagement_id = ? AND host = ?""",
                    (engagement_id, host),
                ).fetchone()
                consecutive = int(row[0] or 0) + 1 if row else 1
                if consecutive >= 3:
                    current = max(1.0, float(base_rps) * 0.1)
                elif consecutive >= 2:
                    current = max(1.0, float(base_rps) * 0.25)
                else:
                    current = max(1.0, float(base_rps) * 0.5)
                conn.execute(
                    """INSERT INTO rate_budget_backpressure
                       (engagement_id, host, consecutive_429s, current_rps,
                        window_end, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(engagement_id, host) DO UPDATE SET
                           consecutive_429s=excluded.consecutive_429s,
                           current_rps=excluded.current_rps,
                           window_end=excluded.window_end,
                           updated_at=excluded.updated_at""",
                    (
                        engagement_id,
                        host,
                        consecutive,
                        current,
                        now + 60.0,
                        now,
                    ),
                )
                conn.commit()
                return current
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def clear_backpressure(self, engagement_id: str, host: str) -> None:
        engagement_id = str(engagement_id or "").strip()
        host = str(host or "").strip().lower()
        if not engagement_id or not host:
            return
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """DELETE FROM rate_budget_backpressure
                       WHERE engagement_id = ? AND host = ?""",
                    (engagement_id, host),
                )
                conn.commit()
            finally:
                conn.close()

    def status(self, engagement_id: str, host: str, base_rps: float) -> dict[str, Any]:
        conn = self._connect()
        try:
            effective = self._effective_rps(
                conn, str(engagement_id or ""), str(host or "").lower(), float(base_rps)
            )
            now = self._clock()
            used = conn.execute(
                """SELECT COUNT(*) FROM rate_budget_slots
                   WHERE engagement_id = ? AND host = ? AND ts > ?""",
                (str(engagement_id or ""), str(host or "").lower(), now - 1.0),
            ).fetchone()[0]
            return {
                "engagement_id": str(engagement_id or ""),
                "host": str(host or "").lower(),
                "base_rps": float(base_rps),
                "effective_rps": effective,
                "used_in_window": int(used or 0),
            }
        finally:
            conn.close()


_SHARED_BUDGET: SharedEngagementRateBudget | None = None
_SHARED_LOCK = threading.Lock()


def shared_engagement_budget() -> SharedEngagementRateBudget:
    global _SHARED_BUDGET
    with _SHARED_LOCK:
        if _SHARED_BUDGET is None:
            _SHARED_BUDGET = SharedEngagementRateBudget()
        return _SHARED_BUDGET


def reset_shared_budget(path: Path | str | None = None) -> SharedEngagementRateBudget:
    """Replace the process singleton (tests, or a changed budget path)."""
    global _SHARED_BUDGET
    with _SHARED_LOCK:
        _SHARED_BUDGET = SharedEngagementRateBudget(path)
        return _SHARED_BUDGET
