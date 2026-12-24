"""SQLite backend for standalone/local mode.

Provides SQLite-based implementations of the core repository interfaces
(EngagementRepository, FindingRepository) so Argus can run without Postgres.

Usage:
    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    eng_repo = SQLiteEngagementRepo(":memory:")
    finding_repo = SQLiteFindingRepo(":memory:")
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)


def _now() -> str:
    """Return ISO 8601 timestamp string."""
    return datetime.now(UTC).isoformat()


def _merge_stored_threat_intel(
    conn: sqlite3.Connection,
    *,
    engagement_id: str,
    endpoint: str,
    finding_type: str,
    source_tool: str,
    evidence: dict,
) -> dict:
    """Carry the stored threat-intel block into *evidence* before the upsert.

    Called inside the batch write transaction. A scan that re-emits a finding
    without its old block keeps the stored block, and a refreshed block is
    merged with the stored history, so neither intelligence nor retrieval
    history is erased by the whole-evidence replacement.
    """
    if not isinstance(evidence, dict):
        return evidence
    row = conn.execute(
        """SELECT evidence FROM findings
           WHERE engagement_id = ? AND endpoint = ? AND type = ?
             AND source_tool = ?""",
        (engagement_id, endpoint, finding_type, source_tool),
    ).fetchone()
    if row is None:
        return evidence
    stored = row["evidence"]
    if isinstance(stored, str):
        try:
            stored = json.loads(stored)
        except (json.JSONDecodeError, TypeError):
            stored = {}
    if not isinstance(stored, dict):
        return evidence
    stored_intel = stored.get("threat_intel")
    if not isinstance(stored_intel, dict):
        return evidence

    from detection.cve import merge_blocks

    merged = dict(evidence)
    merged["threat_intel"] = merge_blocks(
        stored_intel, evidence.get("threat_intel")
    )
    return merged


def _ensure_tables(conn: sqlite3.Connection) -> None:
    """Create tables if they don't exist."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS engagements (
            id TEXT PRIMARY KEY,
            org_id TEXT,
            target TEXT,
            target_url TEXT,
            status TEXT DEFAULT 'created',
            scan_type TEXT DEFAULT 'url',
            authorization_proof TEXT,
            authorized_scope TEXT,
            created_by TEXT,
            metadata TEXT DEFAULT '{}',
            created_at TEXT,
            updated_at TEXT,
            completed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            type TEXT DEFAULT '',
            title TEXT DEFAULT '',
            severity TEXT DEFAULT 'INFO',
            confidence REAL DEFAULT 0.5,
            endpoint TEXT DEFAULT '',
            evidence TEXT DEFAULT '{}',
            source_tool TEXT DEFAULT '',
            cvss_score REAL,
            owasp_category TEXT,
            cwe_id TEXT,
            evidence_strength TEXT,
            tool_agreement_level TEXT,
            fp_likelihood REAL,
            status TEXT DEFAULT 'UNVERIFIED',
            verified INTEGER DEFAULT 0,
            llm_reviewed INTEGER DEFAULT 0,
            created_at TEXT,
            updated_at TEXT,
            last_seen_at TEXT,
            UNIQUE(engagement_id, endpoint, type, source_tool)
        );

        CREATE TABLE IF NOT EXISTS hypotheses (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            description TEXT,
            root_cause_key TEXT,
            source_finding_id TEXT,
            confidence REAL DEFAULT 0.5,
            status TEXT DEFAULT 'UNVERIFIED',
            verification_steps TEXT DEFAULT '[]',
            finding_ids TEXT DEFAULT '[]',
            supporting_finding_ids TEXT DEFAULT '[]',
            refuting_finding_ids TEXT DEFAULT '[]',
            suggested_tools TEXT DEFAULT '[]',
            created_at TEXT,
            updated_at TEXT
        );

        CREATE TABLE IF NOT EXISTS ctf_objectives (
            engagement_id TEXT PRIMARY KEY,
            objective TEXT NOT NULL DEFAULT '',
            flag_format TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            declared_flags INTEGER NOT NULL DEFAULT 0,
            created_at TEXT,
            updated_at TEXT
        );

        CREATE TABLE IF NOT EXISTS ctf_flags (
            engagement_id TEXT NOT NULL,
            flag_id TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'not_started',
            value TEXT NOT NULL DEFAULT '',
            evidence_ref TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT,
            updated_at TEXT,
            captured_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (engagement_id, flag_id)
        );

        CREATE TABLE IF NOT EXISTS investigation_progress_snapshots (
            engagement_id TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            checks INTEGER NOT NULL DEFAULT 1,
            stable_since REAL NOT NULL,
            last_checked REAL NOT NULL,
            stagnation_announced INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS tool_run_outcomes (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            tool TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT '',
            outcome_class TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            evidence_file TEXT NOT NULL DEFAULT '',
            finding_count INTEGER NOT NULL DEFAULT 0,
            hypotheses_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT,
            updated_at TEXT
        );

        CREATE TABLE IF NOT EXISTS subagent_results (
            engagement_id TEXT NOT NULL,
            task_id TEXT NOT NULL,
            parent_session_id TEXT NOT NULL DEFAULT '',
            agent TEXT NOT NULL DEFAULT '',
            objective TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT '',
            output TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            created_at TEXT,
            updated_at TEXT,
            PRIMARY KEY (engagement_id, task_id)
        );

        CREATE INDEX IF NOT EXISTS idx_findings_engagement
            ON findings(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_hypotheses_engagement
            ON hypotheses(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_ctf_flags_engagement
            ON ctf_flags(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_tool_run_outcomes_engagement
            ON tool_run_outcomes(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_subagent_results_engagement
            ON subagent_results(engagement_id);
    """)

    _ctf_columns = {
        row[1] for row in conn.execute("PRAGMA table_info(ctf_objectives)").fetchall()
    }
    if _ctf_columns and "flag_format" not in _ctf_columns:
        conn.execute(
            "ALTER TABLE ctf_objectives ADD COLUMN flag_format TEXT NOT NULL DEFAULT ''"
        )

    # Additive migrations for databases created before a column existed.
    # CREATE TABLE IF NOT EXISTS does not alter an existing table, so every new
    # column needs an explicit ALTER here or local-mode databases silently keep
    # the old shape (which is how findings lost their titles).
    _existing_columns = {
        row[1] for row in conn.execute("PRAGMA table_info(findings)").fetchall()
    }
    if "title" not in _existing_columns:
        conn.execute("ALTER TABLE findings ADD COLUMN title TEXT DEFAULT ''")
        logger.info("Migrated SQLite findings table: added 'title' column")
    if "status" not in _existing_columns:
        conn.execute(
            "ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'UNVERIFIED'"
        )
        logger.info("Migrated SQLite findings table: added 'status' column")

    # Autonomous investigation supervision tables and additive hypothesis state.
    from supervision.schema import ensure_sqlite_schema

    ensure_sqlite_schema(conn)


class SQLiteEngagementRepo:
    """SQLite-backed EngagementRepository for standalone mode.

    Thread-safe via per-operation lock. Uses ``concurrent=False`` SQLite
    mode (one write at a time, which is fine for single-user local use).
    """

    def __init__(self, db_path: str = ":memory:"):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        with self._lock:
            _ensure_tables(self._conn)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._conn.close()
            self._closed = True

    def _to_dict(self, row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        d = dict(row)
        # Parse JSON string fields
        for key in ("metadata",):
            if isinstance(d.get(key), str):
                try:
                    d[key] = json.loads(d[key])
                except (json.JSONDecodeError, TypeError):
                    pass
        return d

    def create(self, engagement_data: dict) -> dict:
        with self._lock:
            eng_id = str(uuid.uuid4())
            now = _now()
            metadata = engagement_data.get("metadata", {})
            if isinstance(metadata, str):
                try:
                    metadata = json.loads(metadata)
                except (json.JSONDecodeError, TypeError):
                    metadata = {}
            target_url = engagement_data.get("target_url") or engagement_data.get("target", "")
            self._conn.execute(
                """INSERT INTO engagements
                   (id, org_id, target, target_url, status, scan_type,
                    authorization_proof, authorized_scope, created_by,
                    metadata, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    eng_id,
                    engagement_data.get("org_id"),
                    target_url,
                    target_url,
                    engagement_data.get("status", "created"),
                    engagement_data.get("scan_type", "url"),
                    engagement_data.get("authorization_proof"),
                    engagement_data.get("authorized_scope"),
                    engagement_data.get("created_by"),
                    json.dumps(metadata),
                    now,
                    now,
                ),
            )
            self._conn.commit()
            cursor = self._conn.execute("SELECT * FROM engagements WHERE id = ?", (eng_id,))
            return self._to_dict(cursor.fetchone()) or {}

    def find_by_id(self, id: str) -> dict | None:
        with self._lock:
            cursor = self._conn.execute("SELECT * FROM engagements WHERE id = ?", (id,))
            return self._to_dict(cursor.fetchone())

    def update_status(self, engagement_id: str, status: str) -> dict | None:
        with self._lock:
            now = _now()
            self._conn.execute(
                "UPDATE engagements SET status = ?, updated_at = ? WHERE id = ?",
                (status, now, engagement_id),
            )
            self._conn.commit()
            cursor = self._conn.execute(
                "SELECT * FROM engagements WHERE id = ?", (engagement_id,)
            )
            return self._to_dict(cursor.fetchone())

    def update_by_id(self, id: str, updates: dict) -> dict | None:
        with self._lock:
            if not updates:
                return self.find_by_id(id)
            now = _now()
            updates["updated_at"] = now
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            values = list(updates.values()) + [id]
            # Serialize dict fields to JSON (iterate over items so k is defined)
            values = [
                json.dumps(v) if isinstance(v, dict) and k != "id" else v
                for k, v in updates.items()
            ] + [id]
            self._conn.execute(
                f"UPDATE engagements SET {set_clause} WHERE id = ?", values
            )
            self._conn.commit()
            cursor = self._conn.execute(
                "SELECT * FROM engagements WHERE id = ?", (id,)
            )
            return self._to_dict(cursor.fetchone())

    def find_by_org(
        self, org_id: str, limit: int = 100, offset: int = 0
    ) -> list[dict]:
        with self._lock:
            cursor = self._conn.execute(
                "SELECT * FROM engagements WHERE org_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (org_id, limit, offset),
            )
            return [self._to_dict(row) for row in cursor.fetchall()]


class SQLiteFindingRepo:
    """SQLite-backed FindingRepository for standalone mode."""

    def __init__(self, db_path: str = ":memory:"):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._closed = False
        with self._lock:
            _ensure_tables(self._conn)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._conn.close()
            self._closed = True

    def _to_dict(self, row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        d = dict(row)
        # Parse JSON string evidence back to dict
        if isinstance(d.get("evidence"), str):
            try:
                d["evidence"] = json.loads(d["evidence"])
            except (json.JSONDecodeError, TypeError):
                pass
        # Convert int booleans back
        for key in ("verified", "llm_reviewed"):
            if key in d:
                d[key] = bool(d[key])
        return d

    def create_finding(
        self,
        engagement_id: str,
        finding_type: str,
        severity: str,
        endpoint: str,
        evidence: dict,
        confidence: float,
        source_tool: str,
        cvss_score: float | None = None,
        owasp_category: str | None = None,
        cwe_id: str | None = None,
        evidence_strength: str | None = None,
        tool_agreement_level: str | None = None,
        fp_likelihood: float | None = None,
        title: str = "",
        status: str | None = None,
    ) -> str:
        finding_id = str(uuid.uuid4())
        now = _now()
        # P6/D1: a status is a claim until its evidence records a verification.
        # The same rule as the PostgreSQL store, so local mode cannot persist a
        # CONFIRMED row the graph would refuse.
        from database.verification_provenance import guard_persisted_status

        status = guard_persisted_status(status, evidence, source_tool=source_tool)
        verified = 1 if str(status or "").strip().upper() in ("CONFIRMED", "VERIFIED") else 0
        with self._lock:
            # Upsert: try update first, then insert
            cursor = self._conn.execute(
                """UPDATE findings SET severity=?, confidence=?, evidence=?,
                   cvss_score=?, owasp_category=?, cwe_id=?,
                   title=COALESCE(NULLIF(?, ''), title),
                   status=CASE
                       WHEN status IN ('CONFIRMED', 'VERIFIED') THEN status
                       ELSE COALESCE(?, status)
                   END,
                   verified=CASE
                       WHEN status IN ('CONFIRMED', 'VERIFIED') THEN 1
                       WHEN ? IN ('CONFIRMED', 'VERIFIED') THEN 1
                       ELSE verified
                   END,
                   updated_at=?
                   WHERE engagement_id=? AND endpoint=? AND type=? AND source_tool=?
                   RETURNING id""",
                (
                    severity, confidence, json.dumps(evidence) if isinstance(evidence, dict) else evidence,
                    cvss_score, owasp_category, cwe_id,
                    title or "", status, status, now,
                    engagement_id, endpoint or "", finding_type or "", source_tool or "",
                ),
            )
            row = cursor.fetchone()
            if row:
                return str(row["id"])

            self._conn.execute(
                """INSERT INTO findings
                   (id, engagement_id, type, title, severity, confidence, endpoint,
                    evidence, source_tool, cvss_score, owasp_category, cwe_id,
                    evidence_strength, tool_agreement_level, fp_likelihood,
                    verified, created_at, updated_at, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                           COALESCE(?, 'UNVERIFIED'))""",
                (
                    finding_id, engagement_id, finding_type or "", title or "", severity,
                    confidence, endpoint or "",
                    json.dumps(evidence) if isinstance(evidence, dict) else evidence,
                    source_tool or "", cvss_score, owasp_category, cwe_id,
                    evidence_strength, tool_agreement_level, fp_likelihood,
                    verified, now, now, status,
                ),
            )
            self._conn.commit()
            return finding_id

    def batch_create_or_update_findings(
        self, engagement_id: str, findings: list[dict],
    ) -> tuple[int, int]:
        now = _now()
        from database.verification_provenance import guard_persisted_status

        with self._lock:
            if not self._conn.in_transaction:
                # Lock the database before the read+write so a concurrent
                # writer cannot slip a store between the merge and the upsert.
                self._conn.execute("BEGIN IMMEDIATE")
            for f in findings:
                f_id = str(uuid.uuid4())
                f_type = f.get("type", "UNKNOWN")
                f_severity = f.get("severity", "INFO")
                f_endpoint = f.get("endpoint", "")
                f_evidence = f.get("evidence", {})
                f_confidence = f.get("confidence", 0.5)
                f_tool = f.get("source_tool", "")
                f_cvss = f.get("cvss_score")
                f_title = f.get("title", "") or ""
                f_evidence = _merge_stored_threat_intel(
                    self._conn,
                    engagement_id=engagement_id,
                    endpoint=f_endpoint,
                    finding_type=f_type,
                    source_tool=f_tool,
                    evidence=f_evidence,
                )
                f_status = guard_persisted_status(
                    f.get("status"), f_evidence, source_tool=f_tool or None
                )
                f_verified = 1 if str(f_status or "").strip().upper() in ("CONFIRMED", "VERIFIED") else 0
                f_authoritative = 1 if f.get("status_authoritative") else 0

                # Upsert — SQLite doesn't distinguish insert vs update
                # (no xmax equivalent), so we return approximate counts.
                self._conn.execute(
                    """INSERT INTO findings
                       (id, engagement_id, type, title, severity, confidence, endpoint,
                        evidence, source_tool, cvss_score, verified, created_at,
                        updated_at, status)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                               COALESCE(?, 'UNVERIFIED'))
                       ON CONFLICT(engagement_id, endpoint, type, source_tool)
                       DO UPDATE SET
                           severity=excluded.severity,
                           confidence=excluded.confidence,
                           -- A re-report without intelligence must not
                           -- erase the stored block; the transaction
                           -- already merged it, this is the write guard.
                           evidence=CASE
                               WHEN json_extract(
                                   excluded.evidence, '$.threat_intel'
                               ) IS NOT NULL
                                   THEN excluded.evidence
                               WHEN json_extract(
                                   findings.evidence, '$.threat_intel'
                               ) IS NOT NULL
                                   THEN json_set(
                                       COALESCE(excluded.evidence, '{}'),
                                       '$.threat_intel',
                                       json_extract(
                                           findings.evidence, '$.threat_intel'
                                       )
                                   )
                               ELSE excluded.evidence
                           END,
                           cvss_score=excluded.cvss_score,
                           title=COALESCE(NULLIF(excluded.title, ''), title),
                           -- A scanner re-report with no verdict keeps a
                           -- verifier's verdict. An authoritative verifier
                           -- result may replace it, including a newer
                           -- PENDING/REJECTED verdict.
                           status=CASE
                               WHEN ? = 1 THEN COALESCE(excluded.status, status)
                               WHEN excluded.status IN ('CONFIRMED', 'VERIFIED') THEN excluded.status
                               WHEN status IN ('CONFIRMED', 'VERIFIED') THEN status
                               ELSE COALESCE(excluded.status, status)
                           END,
                           verified=CASE
                               WHEN ? = 1 THEN CASE
                                   WHEN COALESCE(excluded.status, status) IN ('CONFIRMED', 'VERIFIED') THEN 1 ELSE 0
                               END
                               WHEN excluded.status IN ('CONFIRMED', 'VERIFIED') THEN 1
                               WHEN status IN ('CONFIRMED', 'VERIFIED') THEN 1
                               ELSE CASE
                                   WHEN COALESCE(excluded.status, status) IN ('CONFIRMED', 'VERIFIED') THEN 1 ELSE 0
                               END
                           END,
                           updated_at=excluded.updated_at""",
                    (
                        f_id, engagement_id, f_type, f_title, f_severity, f_confidence,
                        f_endpoint,
                        json.dumps(f_evidence) if isinstance(f_evidence, dict) else f_evidence,
                        f_tool, f_cvss, f_verified, now, now, f_status,
                        f_authoritative, f_authoritative,
                    ),
                )
                saved = self._conn.execute(
                    "SELECT id FROM findings "
                    "WHERE engagement_id = ? AND endpoint = ? AND type = ? AND source_tool = ?",
                    (engagement_id, f_endpoint, f_type, f_tool),
                ).fetchone()
                if saved is not None:
                    saved_id = str(saved["id"])
                    f["_saved_id"] = saved_id
                    # Verification and the report gate link by finding id;
                    # keep it equal to the persisted row id (on conflict, the
                    # existing row's id, not the freshly generated one).
                    f["id"] = saved_id
            self._conn.commit()
        # Return (0, len(findings)) — exact counts aren't critical for
        # callers (they only check if failures == total for abort decision)
        return 0, len(findings)

    def merge_threat_intel(self, finding_id: str, intel: dict) -> bool:
        """Merge a threat-intel block into evidence, preserving the rest.

        Only ``evidence.threat_intel`` is replaced; every other evidence key
        and every severity/status/verification column is left untouched. The
        caller passes the already-merged block (including its retrieval
        history), so a refresh appends rather than overwrites.

        Args:
            finding_id: Finding ID.
            intel: The merged ``threat_intel`` block for that finding.

        Returns:
            True when the finding exists and was updated.

        Raises:
            ValueError: ``intel`` is not a dict.
        """
        if not isinstance(intel, dict):
            raise ValueError("threat intel must be a dict")
        with self._lock:
            row = self._conn.execute(
                "SELECT evidence FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            if row is None:
                return False
            evidence = row["evidence"]
            if isinstance(evidence, str):
                try:
                    evidence = json.loads(evidence)
                except (json.JSONDecodeError, TypeError):
                    evidence = {}
            if not isinstance(evidence, dict):
                evidence = {}
            evidence["threat_intel"] = intel
            self._conn.execute(
                "UPDATE findings SET evidence = ?, updated_at = ? WHERE id = ?",
                (json.dumps(evidence), _now(), finding_id),
            )
            self._conn.commit()
            return True

    def get_findings_by_engagement(
        self,
        engagement_id: str,
        limit: int = 100,
        offset: int = 0,
        severity: str | None = None,
        finding_type: str | None = None,
    ) -> tuple[list[dict], int]:
        with self._lock:
            where = "WHERE engagement_id = ?"
            params: list[Any] = [engagement_id]
            if severity:
                where += " AND severity = ?"
                params.append(severity)
            if finding_type:
                where += " AND type = ?"
                params.append(finding_type)

            count_row = self._conn.execute(
                f"SELECT COUNT(*) as cnt FROM findings {where}", params
            ).fetchone()
            total = count_row["cnt"] if count_row else 0

            cursor = self._conn.execute(
                f"SELECT * FROM findings {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            )
            return [self._to_dict(row) for row in cursor.fetchall()], total

    def get_summary_by_engagement(self, engagement_id: str) -> dict:
        with self._lock:
            cursor = self._conn.execute(
                """SELECT severity, COUNT(*) as count, AVG(confidence) as avg_confidence
                   FROM findings WHERE engagement_id = ? GROUP BY severity""",
                (engagement_id,),
            )
            summary = {}
            for row in cursor.fetchall():
                summary[row["severity"]] = {
                    "count": row["count"],
                    "avg_confidence": float(row["avg_confidence"] or 0),
                    "avg_cvss": 0,
                }
            return summary

    def get_top_findings_for_hypothesis(
        self, engagement_id: str, limit: int = 5000,
    ) -> list[dict]:
        with self._lock:
            cursor = self._conn.execute(
                """SELECT * FROM findings WHERE engagement_id = ?
                   ORDER BY
                       CASE severity
                           WHEN 'CRITICAL' THEN 0
                           WHEN 'HIGH' THEN 1
                           WHEN 'MEDIUM' THEN 2
                           WHEN 'LOW' THEN 3
                           WHEN 'INFO' THEN 4
                           ELSE 5
                       END,
                       confidence DESC
                   LIMIT ?""",
                (engagement_id, limit),
            )
            return [self._to_dict(row) for row in cursor.fetchall()]

    def find_high_confidence(
        self, engagement_id: str, threshold: float = 0.7
    ) -> list[dict]:
        with self._lock:
            cursor = self._conn.execute(
                """SELECT * FROM findings
                   WHERE engagement_id = ? AND confidence >= ?
                   ORDER BY confidence DESC LIMIT 500""",
                (engagement_id, threshold),
            )
            return [self._to_dict(row) for row in cursor.fetchall()]
