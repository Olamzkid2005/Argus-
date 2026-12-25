"""Durable verification results (P6).

A verification verdict lived only on the in-memory finding, so a restart lost
the proof and the graph could not audit it. This repository writes one row per
attempt to ``verification_results`` with its contract, verifier identity,
canonical proof status, evidence/control references and scope context.

The row is execution history, not authoritative knowledge: findings and the
graph remain the knowledge store. ``payload_digest`` makes a replay of the same
result idempotent (the unique key includes it), while a changed result with the
same contract is kept as a distinct attempt rather than overwriting history.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from psycopg2.extras import Json, RealDictCursor

from database.repositories.base import BaseRepository

logger = logging.getLogger(__name__)

#: Canonical proof vocabulary accepted by the table's CHECK constraint.
PROOF_STATUSES = frozenset(
    {
        "suspected",
        "reproduced",
        "not_reproduced",
        "inconclusive",
        "unsupported",
        "blocked",
    }
)


def _digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class VerificationRepository(BaseRepository):
    """Persistence for verification attempts and their provenance.

    In PostgreSQL mode this uses the production table and driver. In local
    mode it delegates to the SQLite implementation of the same contract, so
    the verification pipeline writes and reads the same shape without a
    server.
    """

    table_name = "verification_results"
    id_column = "id"

    def __init__(self, connection=None):
        super().__init__(connection)
        self._local = None
        if connection is None:
            from database.connection import local_mode_active

            if local_mode_active():
                from database.sqlite_backend import (
                    SQLiteVerificationRepo,
                    local_db_path,
                )

                self._local = SQLiteVerificationRepo(str(local_db_path()))

    def close(self) -> None:
        """Close the local SQLite connection owned by this repository."""
        local = getattr(self, "_local", None)
        if local is not None:
            local.close()
            self._local = None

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
        """Persist one verification attempt; return its row id or None.

        Args:
            engagement_id: Engagement the verification belongs to.
            finding_id: Finding the result is about (empty when unknown).
            target: The authorized target the verifier actually contacted.
            asset_id: Asset identity when the finding is linked to one.
            contract: The :class:`VerificationContract` that ran, or None for
                an unsupported category.
            proof_status: Canonical proof value.
            reproduced: Verifier's own reproduction signal.
            evidence_refs: Captured request/response/artifact references.
            control_refs: Captured control comparisons.
            evidence: The collected evidence package (secret-safe).
            error: Failure detail when the verifier did not complete.
            blocked_reason: Why verification could not proceed.
            scope_context / authorization_context: What the verifier was
                authorized to touch when it made the claim.
            supported / completed: Explicit booleans; derived from the status
                when omitted so a caller cannot accidentally claim completion.

        Returns:
            The inserted row id, or None on failure (never raises: a scan must
            not fail because its verification history could not be written).
        """
        if self._local is not None:
            return self._local.record(
                engagement_id=engagement_id,
                finding_id=finding_id,
                target=target,
                asset_id=asset_id,
                contract=contract,
                proof_status=proof_status,
                reproduced=reproduced,
                evidence_refs=evidence_refs,
                control_refs=control_refs,
                evidence=evidence,
                error=error,
                blocked_reason=blocked_reason,
                scope_context=scope_context,
                authorization_context=authorization_context,
                supported=supported,
                completed=completed,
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

        try:
            with self.db_operation(
                commit=True, cursor_factory=RealDictCursor
            ) as (conn, cursor):
                cursor.execute(
                    """
                    INSERT INTO verification_results (
                        engagement_id, finding_id, target, asset_id,
                        contract_id, contract_version, verifier_id, verifier_version,
                        proof_status, reproduced, supported, completed,
                        evidence_refs, control_refs, artifacts, evidence,
                        error, blocked_reason, scope_context, authorization_context,
                        payload_digest
                    ) VALUES (
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s
                    )
                    ON CONFLICT ON CONSTRAINT verification_results_unique
                    DO UPDATE SET
                        evidence_refs = EXCLUDED.evidence_refs,
                        control_refs = EXCLUDED.control_refs,
                        artifacts = EXCLUDED.artifacts,
                        evidence = EXCLUDED.evidence
                    RETURNING id
                    """,
                    (
                        engagement_id,
                        finding_id,
                        target,
                        asset_id,
                        contract_id,
                        contract_version,
                        verifier_id,
                        verifier_version,
                        status,
                        reproduced,
                        supported,
                        completed,
                        Json(refs),
                        Json(controls),
                        Json(artifacts),
                        Json(package),
                        error,
                        blocked_reason or None,
                        Json(dict(scope_context or {})),
                        Json(dict(authorization_context or {})),
                        digest,
                    ),
                )
                row = cursor.fetchone()
                return str(row["id"]) if row else None
        except Exception as exc:
            logger.warning(
                "verification result persistence failed for engagement %s, "
                "finding %s: %s",
                engagement_id,
                finding_id or "unknown",
                exc,
            )
            return None

    def load_by_id(self, verification_result_id: str) -> dict[str, Any] | None:
        """Load one persisted verification attempt by its authoritative id."""
        if self._local is not None:
            return self._local.load_by_id(verification_result_id)
        if not verification_result_id:
            return None
        try:
            with self.db_operation(cursor_factory=RealDictCursor) as (_conn, cursor):
                cursor.execute(
                    "SELECT * FROM verification_results WHERE id = %s",
                    (verification_result_id,),
                )
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as exc:
            logger.warning(
                "verification result %s could not be loaded: %s",
                verification_result_id,
                exc,
            )
            return None

    def load_for_finding(
        self, engagement_id: str, finding_id: str
    ) -> list[dict[str, Any]]:
        """Return the verification attempts recorded for one finding."""
        if self._local is not None:
            return self._local.load_for_finding(engagement_id, finding_id)
        if not engagement_id or not finding_id:
            return []
        try:
            with self.db_operation(cursor_factory=RealDictCursor) as (_conn, cursor):
                cursor.execute(
                    """
                    SELECT * FROM verification_results
                    WHERE engagement_id = %s AND finding_id = %s
                    ORDER BY created_at DESC
                    """,
                    (engagement_id, finding_id),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as exc:
            logger.warning(
                "verification results could not be loaded for %s/%s: %s",
                engagement_id,
                finding_id,
                exc,
            )
            return []

    def latest_for_finding(
        self, engagement_id: str, finding_id: str
    ) -> dict[str, Any] | None:
        rows = self.load_for_finding(engagement_id, finding_id)
        return rows[0] if rows else None

    def load_for_engagement(
        self, engagement_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Return recent verification attempts for an engagement."""
        if self._local is not None:
            return self._local.load_for_engagement(engagement_id, limit=limit)
        if not engagement_id:
            return []
        bounded = max(1, min(int(limit), 1000))
        try:
            with self.db_operation(cursor_factory=RealDictCursor) as (_conn, cursor):
                cursor.execute(
                    """
                    SELECT * FROM verification_results
                    WHERE engagement_id = %s
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (engagement_id, bounded),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as exc:
            logger.warning(
                "verification results could not be loaded for %s: %s",
                engagement_id,
                exc,
            )
            return []

    def count_by_status(self, engagement_id: str) -> dict[str, int]:
        """Count attempts per canonical status for one engagement."""
        if self._local is not None:
            return self._local.count_by_status(engagement_id)
        if not engagement_id:
            return {}
        try:
            with self.db_operation(cursor_factory=RealDictCursor) as (_conn, cursor):
                cursor.execute(
                    """
                    SELECT proof_status, COUNT(*) AS total
                    FROM verification_results
                    WHERE engagement_id = %s
                    GROUP BY proof_status
                    """,
                    (engagement_id,),
                )
                return {str(row["proof_status"]): int(row["total"]) for row in cursor.fetchall()}
        except Exception:
            return {}
