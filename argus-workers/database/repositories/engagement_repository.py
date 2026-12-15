"""
Engagement repository for database operations on engagements
"""

from psycopg2.extras import Json, RealDictCursor

from database.repositories.base import BaseRepository


class EngagementRepository(BaseRepository):
    """
    Repository for engagements

    Provides specialized queries for engagement data access.
    """

    table_name = "engagements"
    id_column = "id"

    def create(self, engagement_data: dict) -> dict:
        """
        Create a new engagement

        Args:
            engagement_data: Dictionary with engagement data

        Returns:
            Created engagement dictionary
        """
        import uuid

        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (
            conn,
            cursor,
        ):
            engagement_id = str(uuid.uuid4())

            # Phase 5.1.1: Use direct columns for target_url, authorization_proof,
            # authorized_scope, created_by, scan_type. These columns now exist
            # on the engagements table (migration 022). Fall back to metadata
            # for backward compatibility with pre-migration data.
            metadata = dict(engagement_data.get("metadata", {}) or {})
            target_url = engagement_data.get("target_url") or engagement_data.get("target", "")
            authorization_proof = (
                engagement_data.get("authorization_proof")
                or engagement_data.get("authorization")
            )
            authorized_scope = engagement_data.get("authorized_scope")
            created_by = engagement_data.get("created_by")
            scan_type = engagement_data.get("scan_type", "url")

            # Still store in metadata for backward compat with pre-migration code
            if target_url and not metadata.get("_target_url"):
                metadata["_target_url"] = target_url
            if authorization_proof and not metadata.get("_authorization_proof"):
                metadata["_authorization_proof"] = authorization_proof
            if authorized_scope and not metadata.get("_authorized_scope"):
                metadata["_authorized_scope"] = authorized_scope
            if created_by and not metadata.get("_created_by"):
                metadata["_created_by"] = created_by

            cursor.execute(
                """
                INSERT INTO engagements (
                    id, org_id, target, target_url, status, scan_type,
                    authorization_proof, authorized_scope, created_by,
                    metadata, created_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW()
                )
                RETURNING *
                """,
                (
                    engagement_id,
                    engagement_data.get("org_id"),
                    target_url,
                    target_url,
                    engagement_data.get("status", "created"),
                    scan_type,
                    authorization_proof,
                    Json(authorized_scope)
                    if isinstance(authorized_scope, (dict, list))
                    else authorized_scope,
                    created_by,
                    Json(metadata),
                ),
            )
            row = cursor.fetchone()
            return dict(row)

    def find_by_org(self, org_id: str, limit: int = 100, offset: int = 0) -> list[dict]:
        """
        Find all engagements for an organization with pagination.

        Args:
            org_id: Organization ID
            limit: Maximum number of records
            offset: Number of records to skip

        Returns:
            List of engagement dictionaries
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                """
                SELECT
                    e.*,
                    COALESCE(f.findings_count, 0) as findings_count
                FROM engagements e
                LEFT JOIN (
                    SELECT engagement_id, COUNT(*) as findings_count
                    FROM findings
                    GROUP BY engagement_id
                ) f ON e.id = f.engagement_id
                WHERE e.org_id = %s
                ORDER BY e.created_at DESC
                LIMIT %s OFFSET %s
                """,
                (org_id, limit, offset),
            )
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def find_active_by_org(
        self, org_id: str, limit: int = 100, offset: int = 0
    ) -> list[dict]:
        """
        Find active engagements for an organization

        Args:
            org_id: Organization ID
            limit: Maximum number of records
            offset: Number of records to skip

        Returns:
            List of active engagement dictionaries
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                """
                SELECT
                    e.*,
                    COALESCE(f.findings_count, 0) as findings_count
                FROM engagements e
                LEFT JOIN (
                    SELECT engagement_id, COUNT(*) as findings_count
                    FROM findings
                    GROUP BY engagement_id
                ) f ON e.id = f.engagement_id
                WHERE e.org_id = %s AND e.status NOT IN ('complete', 'failed')
                ORDER BY e.created_at DESC
                LIMIT %s OFFSET %s
                """,
                (org_id, limit, offset),
            )
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def update_status(self, engagement_id: str, status: str) -> dict | None:
        """
        Update engagement status

        Args:
            engagement_id: Engagement ID
            status: New status

        Returns:
            Updated engagement dictionary or None
        """
        return self.update_by_id(engagement_id, {"status": status})

    def claim_execution_start(self, engagement_id: str) -> dict | None:
        """Return the engagement's execution clock, claiming it on first use.

        ``created_at`` is the age of the record; execution time is
        ``started_at`` (set once, preserved across phases and worker restarts)
        and ``resumed_at`` (set by an explicit resume). D4: the hard timeout
        used ``created_at``, so any engagement older than the timeout was
        terminated on its first phase.

        The claim is a single UPDATE so two workers starting the same
        engagement concurrently agree on one start time instead of each
        writing its own.
        """
        if not engagement_id:
            return None
        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (
            conn,
            cursor,
        ):
            cursor.execute(
                """
                UPDATE engagements
                   SET started_at = COALESCE(started_at, NOW()),
                       updated_at = NOW()
                 WHERE id = %s
                RETURNING created_at, started_at, resumed_at, status
                """,
                (engagement_id,),
            )
            row = cursor.fetchone()
        return dict(row) if row else None

    def resume_execution(self, engagement_id: str) -> dict | None:
        """Restart the execution clock after an explicit resume.

        Used when an engagement leaves ``paused``/``failed`` and starts running
        again: without it, a resume would inherit the original execution start
        and be terminated by the hard timeout immediately.
        """
        if not engagement_id:
            return None
        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (
            conn,
            cursor,
        ):
            cursor.execute(
                """
                UPDATE engagements
                   SET started_at = NOW(),
                       resumed_at = NOW(),
                       updated_at = NOW()
                 WHERE id = %s
                RETURNING created_at, started_at, resumed_at, status
                """,
                (engagement_id,),
            )
            row = cursor.fetchone()
        return dict(row) if row else None

    def find_by_status(
        self, status: str, org_id: str, limit: int = 100, offset: int = 0
    ) -> list[dict]:
        """
        Find engagements by status, scoped to an organization.

        Args:
            status: Status to filter by
            org_id: Organization ID (required — prevents cross-org data leak, H-v3-08)
            limit: Maximum number of records
            offset: Number of records to skip

        Returns:
            List of engagement dictionaries
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM engagements
                WHERE status = %s AND org_id = %s
                ORDER BY created_at DESC
                LIMIT %s OFFSET %s
                """,
                (status, org_id, limit, offset),
            )
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
