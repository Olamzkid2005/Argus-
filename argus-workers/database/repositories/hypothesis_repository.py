"""Hypothesis repository for database operations on hypotheses."""

import json
import logging
import uuid
from datetime import datetime

from psycopg2.extras import Json, RealDictCursor

from database.repositories.base import BaseRepository
from tool_core._compat import utc

logger = logging.getLogger(__name__)


class HypothesisRepository(BaseRepository):
    """Repository for hypotheses table CRUD operations.

    Follows the BaseRepository pattern and uses direct SQL for
    create/read/update operations since the hypotheses table has
    JSONB columns that need special handling.
    """

    table_name = "hypotheses"
    id_column = "id"

    _JSON_COLUMNS = {
        "verification_steps",
        "finding_ids",
        "supporting_finding_ids",
        "refuting_finding_ids",
        "suggested_tools",
        "target_entities",
        "source_observation_ids",
        "supporting_observation_ids",
        "refuting_observation_ids",
        "supporting_evidence_refs",
        "refuting_evidence_refs",
        "supporting_criteria",
        "disconfirming_criteria",
        "objective_ids",
    }
    _ALLOWED_UPDATE_COLUMNS = {
        "description", "root_cause_key", "source_finding_id",
        "confidence", "status", "verification_steps", "finding_ids",
        "supporting_finding_ids", "refuting_finding_ids",
        "suggested_tools", "hypothesis_ref", "statement",
        "security_question", "suspected_behavior", "explanation",
        "target_entities", "source_observation_ids",
        "supporting_observation_ids", "refuting_observation_ids",
        "supporting_evidence_refs", "refuting_evidence_refs",
        "supporting_criteria", "disconfirming_criteria", "uncertainty",
        "objective_ids", "created_by", "family", "mission_id", "session_id",
    }

    @staticmethod
    def normalize_identifier(
        hypothesis_id,
        engagement_id: str,
        fallback_key: str = "",
        description: str = "",
    ) -> tuple[str, str]:
        """Return (UUID primary key, readable reference).

        PostgreSQL declares ``hypotheses.id`` as UUID. Any prefixed textual id
        (for example ``hyp:...`` or ``hyp-h-...``) is converted to a stable
        UUIDv5 so retries stay idempotent, and the original text is preserved
        in ``hypothesis_ref``.
        """
        raw = str(hypothesis_id or "").strip()
        if raw:
            try:
                return str(uuid.UUID(raw)), raw
            except (ValueError, AttributeError, TypeError):
                seed = f"argus:hypothesis:{engagement_id}:{fallback_key or raw}"
                return str(uuid.uuid5(uuid.NAMESPACE_URL, seed)), raw
        seed = f"argus:hypothesis:{engagement_id}:{fallback_key or description}"
        return str(uuid.uuid5(uuid.NAMESPACE_URL, seed)), fallback_key

    def create(self, hypothesis: dict) -> dict | None:
        """Insert a hypothesis using INSERT ... ON CONFLICT DO NOTHING.

        The unique indexes on (engagement_id, root_cause_key) and
        (engagement_id, source_finding_id) prevent duplicate rows from
        concurrent run_analysis() calls.

        Returns the created dict, or None if a conflicting row exists.
        """
        now = datetime.now(utc).isoformat()
        db_id, ref = self.normalize_identifier(
            hypothesis.get("id"),
            str(hypothesis.get("engagement_id") or ""),
            fallback_key=str(
                hypothesis.get("root_cause_key") or hypothesis.get("canonical_key") or ""
            ),
            description=str(hypothesis.get("description") or ""),
        )
        if not hypothesis.get("hypothesis_ref"):
            hypothesis = {**hypothesis, "hypothesis_ref": ref}
        with self.db_operation(commit=True,
                               cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO hypotheses (
                    id, hypothesis_ref, engagement_id, description, root_cause_key,
                    source_finding_id, confidence, status,
                    verification_steps, finding_ids,
                    supporting_finding_ids, refuting_finding_ids,
                    suggested_tools, statement, security_question,
                    suspected_behavior, explanation, target_entities,
                    source_observation_ids, supporting_observation_ids,
                    refuting_observation_ids, supporting_evidence_refs,
                    refuting_evidence_refs, supporting_criteria,
                    disconfirming_criteria, uncertainty, objective_ids,
                    created_by, family, mission_id, session_id,
                    created_at, updated_at
                ) VALUES (
                    %(id)s, %(hypothesis_ref)s, %(engagement_id)s, %(description)s, %(root_cause_key)s,
                    %(source_finding_id)s, %(confidence)s, %(status)s,
                    %(verification_steps)s, %(finding_ids)s,
                    %(supporting_finding_ids)s, %(refuting_finding_ids)s,
                    %(suggested_tools)s, %(statement)s, %(security_question)s,
                    %(suspected_behavior)s, %(explanation)s, %(target_entities)s,
                    %(source_observation_ids)s, %(supporting_observation_ids)s,
                    %(refuting_observation_ids)s, %(supporting_evidence_refs)s,
                    %(refuting_evidence_refs)s, %(supporting_criteria)s,
                    %(disconfirming_criteria)s, %(uncertainty)s, %(objective_ids)s,
                    %(created_by)s, %(family)s, %(mission_id)s, %(session_id)s,
                    %(created_at)s, %(updated_at)s
                )
                ON CONFLICT DO NOTHING
                RETURNING *
                """,
                {
                    "id": db_id,
                    "hypothesis_ref": str(hypothesis.get("hypothesis_ref") or ref),
                    "engagement_id": hypothesis.get("engagement_id"),
                    "description": hypothesis.get("description", ""),
                    "root_cause_key": hypothesis.get("root_cause_key"),
                    "source_finding_id": hypothesis.get("source_finding_id"),
                    "confidence": hypothesis.get("confidence", 0.5),
                    "status": hypothesis.get("status", "UNVERIFIED"),
                    "verification_steps": Json(
                        hypothesis.get("verification_steps", [])),
                    "finding_ids": Json(hypothesis.get("finding_ids", [])),
                    "supporting_finding_ids": Json(
                        hypothesis.get("supporting_finding_ids", [])),
                    "refuting_finding_ids": Json(
                        hypothesis.get("refuting_finding_ids", [])),
                    "suggested_tools": Json(
                        hypothesis.get("suggested_tools", [])),
                    "statement": hypothesis.get("statement", ""),
                    "security_question": hypothesis.get("security_question", ""),
                    "suspected_behavior": hypothesis.get("suspected_behavior", ""),
                    "explanation": hypothesis.get("explanation", ""),
                    "target_entities": Json(hypothesis.get("target_entities", [])),
                    "source_observation_ids": Json(
                        hypothesis.get("source_observation_ids", [])),
                    "supporting_observation_ids": Json(
                        hypothesis.get("supporting_observation_ids", [])),
                    "refuting_observation_ids": Json(
                        hypothesis.get("refuting_observation_ids", [])),
                    "supporting_evidence_refs": Json(
                        hypothesis.get("supporting_evidence_refs", [])),
                    "refuting_evidence_refs": Json(
                        hypothesis.get("refuting_evidence_refs", [])),
                    "supporting_criteria": Json(
                        hypothesis.get("supporting_criteria", [])),
                    "disconfirming_criteria": Json(
                        hypothesis.get("disconfirming_criteria", [])),
                    "uncertainty": hypothesis.get("uncertainty", ""),
                    "objective_ids": Json(hypothesis.get("objective_ids", [])),
                    "created_by": hypothesis.get("created_by", ""),
                    "family": hypothesis.get("family", ""),
                    "mission_id": hypothesis.get("mission_id", ""),
                    "session_id": hypothesis.get("session_id", ""),
                    "created_at": hypothesis.get("created_at", now),
                    "updated_at": hypothesis.get("updated_at", now),
                },
            )
            row = cursor.fetchone()
            if row:
                return dict(row)
            # Conflicting row exists — fetch and return it for an idempotent retry
            if hypothesis.get("root_cause_key"):
                cursor.execute(
                    """
                    SELECT * FROM hypotheses
                    WHERE engagement_id = %s AND root_cause_key = %s
                    """,
                    (hypothesis.get("engagement_id"),
                     hypothesis.get("root_cause_key")),
                )
            else:
                cursor.execute(
                    """
                    SELECT * FROM hypotheses
                    WHERE engagement_id = %s AND id = %s
                    """,
                    (hypothesis.get("engagement_id"), db_id),
                )
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_by_engagement(
        self,
        engagement_id: str,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[dict]:
        """Get hypotheses for an engagement, optionally filtered by status.

        Returns hypotheses sorted by confidence descending.
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            if status:
                cursor.execute(
                    """
                    SELECT * FROM hypotheses
                    WHERE engagement_id = %s AND status = %s
                    ORDER BY confidence DESC
                    """,
                    (engagement_id, status),
                )
            else:
                cursor.execute(
                    """
                    SELECT * FROM hypotheses
                    WHERE engagement_id = %s
                    ORDER BY confidence DESC
                    """,
                    (engagement_id,),
                )
            rows = cursor.fetchall()
            if limit is not None:
                rows = rows[: max(0, int(limit))]
            return [dict(row) for row in rows]

    def update(self, hypothesis_id: str, updates: dict) -> dict | None:
        """Update a hypothesis by ID.

        Supports partial updates. Always sets updated_at to NOW().
        Returns the updated dict, or None if the row was not found.

        Raises ValueError if updates contain invalid column names.
        """
        # Build SET clause from updates dict
        allowed_columns = self._ALLOWED_UPDATE_COLUMNS
        invalid = [k for k in updates if k not in allowed_columns]
        if invalid:
            raise ValueError(
                f"Invalid columns for hypotheses update: {invalid}")
        if "status" in updates and str(updates["status"]).upper() not in {
            "PROPOSED", "UNVERIFIED", "ACTIVE", "TESTING", "SUPPORTED",
            "CONFIRMED", "REFUTED", "REJECTED", "INCONCLUSIVE", "SUPERSEDED",
        }:
            raise ValueError(
                f"Invalid hypothesis status: {updates['status']}")

        if not updates:
            return self.find_by_id(hypothesis_id)

        # The UPDATE targets the UUID primary key. A caller may pass the
        # human-readable reference; resolve it to the stored UUID first.
        resolved_id = hypothesis_id
        try:
            resolved_id = str(uuid.UUID(str(hypothesis_id)))
        except (ValueError, AttributeError, TypeError):
            resolved_id = hypothesis_id

        set_items = []
        values = []
        for key, value in updates.items():
            if key in self._JSON_COLUMNS:
                set_items.append(f"{key} = %s::jsonb")
                values.append(json.dumps(value) if not isinstance(value, str)
                              else value)
            else:
                set_items.append(f"{key} = %s")
                values.append(value)
        set_items.append("updated_at = NOW()")
        values.append(resolved_id)

        with self.db_operation(commit=True,
                               cursor_factory=RealDictCursor) as (conn, cursor):
            query = (
                f"UPDATE hypotheses SET "
                f"{', '.join(set_items)} "
                f"WHERE id = %s RETURNING *"
            )
            cursor.execute(query, values)
            row = cursor.fetchone()
            return dict(row) if row else None

    def delete_by_engagement(self, engagement_id: str) -> int:
        """Delete all hypotheses for an engagement.

        Returns the number of deleted rows.
        """
        with self.db_operation(commit=True) as (conn, cursor):
            cursor.execute(
                "DELETE FROM hypotheses WHERE engagement_id = %s",
                (engagement_id,),
            )
            return cursor.rowcount
