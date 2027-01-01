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


def local_db_path():
    """The local SQLite store used by the engagement and verification writers.

    The order matches ``tools.run_engagement.default_db_path`` so a finding and
    its verification result always land in the same file.
    """
    import os
    from pathlib import Path

    for name in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
    ):
        configured = (os.getenv(name) or "").strip()
        if configured:
            return Path(configured)
    from utils.argus_paths import argus_data_dir

    return argus_data_dir() / "assessments" / "assessments.db"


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

        CREATE TABLE IF NOT EXISTS tool_execution_log (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            target_type TEXT NOT NULL DEFAULT 'unknown',
            capability TEXT NOT NULL DEFAULT '',
            succeeded INTEGER NOT NULL DEFAULT 0,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            target TEXT NOT NULL DEFAULT '',
            outcome_class TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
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

        -- Production-shaped verification store for local mode. Columns and
        -- the unique digest key mirror the PostgreSQL migration so the same
        -- VerificationRepository contract can use either backend.
        CREATE TABLE IF NOT EXISTS verification_results (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            finding_id TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT '',
            asset_id TEXT NOT NULL DEFAULT '',
            contract_id TEXT NOT NULL DEFAULT '',
            contract_version TEXT NOT NULL DEFAULT '',
            verifier_id TEXT NOT NULL DEFAULT '',
            verifier_version TEXT NOT NULL DEFAULT '',
            proof_status TEXT NOT NULL,
            reproduced INTEGER,
            supported INTEGER NOT NULL DEFAULT 1,
            completed INTEGER NOT NULL DEFAULT 1,
            evidence_refs TEXT NOT NULL DEFAULT '[]',
            control_refs TEXT NOT NULL DEFAULT '[]',
            artifacts TEXT NOT NULL DEFAULT '[]',
            evidence TEXT NOT NULL DEFAULT '{}',
            error TEXT,
            blocked_reason TEXT,
            scope_context TEXT NOT NULL DEFAULT '{}',
            authorization_context TEXT NOT NULL DEFAULT '{}',
            payload_digest TEXT NOT NULL,
            assessment_pass_id TEXT,
            objective_id TEXT NOT NULL DEFAULT '',
            work_item_id TEXT NOT NULL DEFAULT '',
            producer_agent_id TEXT NOT NULL DEFAULT '',
            verifier_agent_id TEXT NOT NULL DEFAULT '',
            proof_state TEXT NOT NULL DEFAULT 'unverified',
            work_contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
            proof_reference TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            UNIQUE(engagement_id, finding_id, contract_id, contract_version, payload_digest)
        );

        CREATE TABLE IF NOT EXISTS execution_logs (
            id TEXT PRIMARY KEY,
            engagement_id TEXT,
            trace_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            message TEXT NOT NULL,
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_findings_engagement
            ON findings(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_hypotheses_engagement
            ON hypotheses(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_ctf_flags_engagement
            ON ctf_flags(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_tool_run_outcomes_engagement
            ON tool_run_outcomes(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_tool_execution_log_engagement
            ON tool_execution_log(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_tool_execution_log_tool
            ON tool_execution_log(tool_name);
        CREATE INDEX IF NOT EXISTS idx_subagent_results_engagement
            ON subagent_results(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_execution_logs_engagement
            ON execution_logs(engagement_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_execution_logs_trace
            ON execution_logs(trace_id);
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

    # A local database may already carry a partial compatibility
    # verification_results table (created by an older read-only path). Add the
    # columns the production writer needs. A fresh table already has them.
    _verification_columns = {
        row[1]
        for row in conn.execute("PRAGMA table_info(verification_results)").fetchall()
    }
    for column, definition in (
        ("assessment_pass_id", "TEXT"),
        ("objective_id", "TEXT NOT NULL DEFAULT ''"),
        ("work_item_id", "TEXT NOT NULL DEFAULT ''"),
        ("producer_agent_id", "TEXT NOT NULL DEFAULT ''"),
        ("verifier_agent_id", "TEXT NOT NULL DEFAULT ''"),
        ("proof_state", "TEXT NOT NULL DEFAULT 'unverified'"),
        ("work_contract_version", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
        ("proof_reference", "TEXT NOT NULL DEFAULT '{}'"),
    ):
        if _verification_columns and column not in _verification_columns:
            conn.execute(
                f"ALTER TABLE verification_results ADD COLUMN {column} {definition}"
            )
            logger.info(
                "Migrated SQLite verification_results table: added %r column",
                column,
            )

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
        status_authoritative: bool = False,
    ) -> str:
        finding_id = str(uuid.uuid4())
        now = _now()
        # P6/D1: a status is a claim until its evidence records a verification.
        # The same rule as the PostgreSQL store, so local mode cannot persist a
        # CONFIRMED row the graph would refuse. The verified flag is computed
        # from the same proof rule, never from the status word alone.
        from database.verification_provenance import persistable_verification

        status, verified_flag = persistable_verification(
            status, evidence, source_tool=source_tool
        )
        verified = 1 if verified_flag else 0
        authoritative = 1 if status_authoritative else 0
        with self._lock:
            # Upsert: try update first, then insert
            cursor = self._conn.execute(
                """UPDATE findings SET severity=?, confidence=?, evidence=?,
                   cvss_score=?, owasp_category=?, cwe_id=?,
                   title=COALESCE(NULLIF(?, ''), title),
                   status=CASE
                       WHEN ? = 1 THEN COALESCE(?, status)
                       WHEN status IN ('CONFIRMED', 'VERIFIED') THEN status
                       ELSE COALESCE(?, status)
                   END,
                   verified=CASE
                       WHEN ? = 1 THEN ?
                       WHEN ? IN ('CONFIRMED', 'VERIFIED') THEN ?
                       ELSE verified
                   END,
                   updated_at=?
                   WHERE engagement_id=? AND endpoint=? AND type=? AND source_tool=?
                   RETURNING id""",
                (
                    severity, confidence, json.dumps(evidence) if isinstance(evidence, dict) else evidence,
                    cvss_score, owasp_category, cwe_id,
                    title or "",
                    authoritative, status, status,
                    authoritative, verified, status, verified,
                    now,
                    engagement_id, endpoint or "", finding_type or "", source_tool or "",
                ),
            )
            row = cursor.fetchone()
            if row:
                self._conn.commit()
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

    def update_finding(
        self,
        finding_id: str,
        *,
        engagement_id: str | None = None,
        evidence: dict | str | None = None,
        confidence: float | None = None,
        severity: str | None = None,
        title: str | None = None,
    ) -> bool:
        """Update one existing finding by id and commit the change."""
        assignments: list[str] = []
        params: list[Any] = []
        if severity is not None:
            assignments.append("severity = ?")
            params.append(severity)
        if confidence is not None:
            assignments.append("confidence = ?")
            params.append(confidence)
        if evidence is not None:
            assignments.append("evidence = ?")
            params.append(json.dumps(evidence) if isinstance(evidence, dict) else evidence)
        if title is not None:
            assignments.append("title = ?")
            params.append(title)
        if not assignments:
            return False
        assignments.append("updated_at = ?")
        params.append(_now())
        where = "id = ?"
        params.append(str(finding_id))
        if engagement_id is not None:
            where += " AND engagement_id = ?"
            params.append(str(engagement_id))
        with self._lock:
            cursor = self._conn.execute(
                f"UPDATE findings SET {', '.join(assignments)} WHERE {where}",
                params,
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def batch_create_or_update_findings(
        self, engagement_id: str, findings: list[dict],
    ) -> tuple[int, int]:
        now = _now()
        from database.verification_provenance import persistable_verification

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
                f_status, f_verified_flag = persistable_verification(
                    f.get("status"), f_evidence, source_tool=f_tool or None
                )
                f_verified = 1 if f_verified_flag else 0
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
                               WHEN ? = 1 THEN ?
                               WHEN excluded.status IN ('CONFIRMED', 'VERIFIED') THEN excluded.verified
                               WHEN status IN ('CONFIRMED', 'VERIFIED') THEN verified
                               ELSE excluded.verified
                           END,
                           updated_at=excluded.updated_at""",
                    (
                        f_id, engagement_id, f_type, f_title, f_severity, f_confidence,
                        f_endpoint,
                        json.dumps(f_evidence) if isinstance(f_evidence, dict) else f_evidence,
                        f_tool, f_cvss, f_verified, now, now, f_status,
                        f_authoritative, f_authoritative, f_verified,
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


class SQLiteVerificationRepo:
    """SQLite implementation of the production ``VerificationRepository`` API.

    It stores the same columns and uses the same payload digest as PostgreSQL,
    so a local run has the complete verification lifecycle without a server.
    JSON columns are stored as text and decoded on read; SQLite 0/1 booleans
    are returned as Python booleans, matching the PostgreSQL driver.
    """

    _JSON_KEYS = (
        "evidence_refs",
        "control_refs",
        "artifacts",
        "evidence",
        "scope_context",
        "authorization_context",
        "proof_reference",
    )

    def __init__(self, db_path: str = ":memory:"):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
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

    @classmethod
    def _to_dict(cls, row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        record = dict(row)
        for key in cls._JSON_KEYS:
            value = record.get(key)
            if isinstance(value, str) and value.strip():
                try:
                    record[key] = json.loads(value)
                except (json.JSONDecodeError, TypeError):
                    pass
        for key in ("reproduced", "supported", "completed"):
            if record.get(key) in (0, 1):
                record[key] = bool(record[key])
        return record

    def record(
        self,
        *,
        engagement_id: str,
        finding_id: str = "",
        target: str = "",
        asset_id: str = "",
        contract: Any | None = None,
        proof_status: str,
        reproduced: bool | None,
        evidence_refs: list[str] | tuple[str, ...] = (),
        control_refs: list[str] | tuple[str, ...] = (),
        evidence: dict[str, Any] | None = None,
        error: str | None = None,
        blocked_reason: str = "",
        scope_context: dict[str, Any] | None = None,
        authorization_context: dict[str, Any] | None = None,
        supported: bool | None = None,
        completed: bool | None = None,
    ) -> str | None:
        from database.repositories.verification_repository import (
            PROOF_STATUSES,
            _digest,
        )

        if not engagement_id:
            return None
        status = str(proof_status or "").strip().lower()
        if status not in PROOF_STATUSES:
            logger.warning(
                "verification result rejected: unknown proof_status %r", proof_status
            )
            return None
        contract_id = getattr(contract, "contract_id", "") if contract else ""
        contract_version = getattr(contract, "version", "") if contract else ""
        verifier_id = getattr(contract, "verifier_id", "") if contract else ""
        verifier_version = getattr(contract, "verifier_version", "") if contract else ""
        if status == "reproduced" and not (
            contract_id and contract_version and verifier_id and verifier_version
        ):
            logger.warning(
                "verification result rejected: a reproduced status requires "
                "contract and verifier provenance"
            )
            return None
        if supported is None:
            supported = bool(contract_id)
        if completed is None:
            completed = status not in ("inconclusive", "blocked")

        refs = [str(ref) for ref in evidence_refs if ref]
        controls = [str(ref) for ref in control_refs if ref]
        package = dict(evidence or {})
        artifacts = package.get("artifacts") or []
        digest = _digest(
            {
                "engagement_id": engagement_id,
                "finding_id": finding_id,
                "target": target,
                "asset_id": asset_id,
                "contract_id": contract_id,
                "contract_version": contract_version,
                "verifier_id": verifier_id,
                "verifier_version": verifier_version,
                "proof_status": status,
                "reproduced": reproduced,
                "evidence_refs": refs,
                "control_refs": controls,
                "error": error,
                "blocked_reason": blocked_reason,
            }
        )
        record_id = str(uuid.uuid4())
        now = _now()
        try:
            with self._lock:
                cursor = self._conn.execute(
                    """INSERT INTO verification_results (
                        id, engagement_id, finding_id, target, asset_id,
                        contract_id, contract_version, verifier_id, verifier_version,
                        proof_status, reproduced, supported, completed,
                        evidence_refs, control_refs, artifacts, evidence,
                        error, blocked_reason, scope_context, authorization_context,
                        payload_digest, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, finding_id, contract_id, contract_version, payload_digest)
                    DO UPDATE SET
                        evidence_refs = excluded.evidence_refs,
                        control_refs = excluded.control_refs,
                        artifacts = excluded.artifacts,
                        evidence = excluded.evidence
                    RETURNING id""",
                    (
                        record_id,
                        engagement_id,
                        finding_id,
                        target,
                        asset_id,
                        contract_id,
                        contract_version,
                        verifier_id,
                        verifier_version,
                        status,
                        None if reproduced is None else int(bool(reproduced)),
                        int(bool(supported)),
                        int(bool(completed)),
                        json.dumps(refs),
                        json.dumps(controls),
                        json.dumps(artifacts),
                        json.dumps(package),
                        error,
                        blocked_reason or None,
                        json.dumps(dict(scope_context or {})),
                        json.dumps(dict(authorization_context or {})),
                        digest,
                        now,
                    ),
                )
                row = cursor.fetchone()
                self._conn.commit()
                return str(row["id"]) if row else None
        except Exception as exc:
            logger.warning(
                "local verification result persistence failed for engagement %s, "
                "finding %s: %s",
                engagement_id,
                finding_id or "unknown",
                exc,
            )
            return None

    def load_by_id(self, verification_result_id: str) -> dict | None:
        if not verification_result_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM verification_results WHERE id = ?",
                (verification_result_id,),
            ).fetchone()
            return self._to_dict(row)

    def load_for_finding(self, engagement_id: str, finding_id: str) -> list[dict]:
        if not engagement_id or not finding_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                """SELECT * FROM verification_results
                   WHERE engagement_id = ? AND finding_id = ?
                   ORDER BY created_at DESC""",
                (engagement_id, finding_id),
            ).fetchall()
            return [self._to_dict(row) or {} for row in rows]

    def latest_for_finding(self, engagement_id: str, finding_id: str) -> dict | None:
        rows = self.load_for_finding(engagement_id, finding_id)
        return rows[0] if rows else None

    def load_for_engagement(self, engagement_id: str, *, limit: int = 100) -> list[dict]:
        if not engagement_id:
            return []
        bounded = max(1, min(int(limit), 1000))
        with self._lock:
            rows = self._conn.execute(
                """SELECT * FROM verification_results
                   WHERE engagement_id = ?
                   ORDER BY created_at DESC LIMIT ?""",
                (engagement_id, bounded),
            ).fetchall()
            return [self._to_dict(row) or {} for row in rows]

    def count_by_status(self, engagement_id: str) -> dict[str, int]:
        if not engagement_id:
            return {}
        with self._lock:
            rows = self._conn.execute(
                """SELECT proof_status, COUNT(*) AS total
                   FROM verification_results WHERE engagement_id = ?
                   GROUP BY proof_status""",
                (engagement_id,),
            ).fetchall()
            return {str(row["proof_status"]): int(row["total"]) for row in rows}
