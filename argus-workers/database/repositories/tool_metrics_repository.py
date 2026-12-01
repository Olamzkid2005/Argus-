"""
Tool Metrics Repository - Records and queries tool performance metrics

Requirements: 22.1, 22.2
"""

import logging
import uuid

from psycopg2.extras import RealDictCursor

from database.repositories.base import BaseRepository
from utils.validation import is_uuid

logger = logging.getLogger(__name__)


class ToolMetricsRepository(BaseRepository):
    """
    Repository for tool_metrics table operations.

    Records tool execution metrics and calculates performance statistics.
    """

    table_name = "tool_metrics"
    id_column = "id"

    @staticmethod
    def _engagement_fk(engagement_id: str | uuid.UUID | None) -> str | None:
        """Map an engagement identifier onto ``tool_metrics.engagement_id``.

        That column is UUID-typed, while the CLI mints local engagement ids such
        as ``ENG-mx4emgog-27`` that live in the TypeScript SQLite store and have
        no PostgreSQL row. Passing one through made every metric insert fail with
        ``invalid input syntax for type uuid``, and the caller only logged it —
        so a local run silently lost its entire tool execution history.

        A metric is worth keeping whether or not it can be attributed to a
        PostgreSQL engagement, so a non-UUID id is recorded as NULL instead of
        being dropped or forced into the column. A real UUID is preserved
        verbatim, and a missing id stays missing.
        """
        if engagement_id is None:
            return None
        if is_uuid(engagement_id):
            return str(engagement_id)
        logger.debug(
            "tool_metrics: engagement %r is a local id, not a UUID; recording the "
            "metric without an engagement association",
            engagement_id,
        )
        return None

    def record_metric(
        self, tool_name: str, duration_ms: int, success: bool, engagement_id: str = None
    ) -> str:
        """
        Record a tool execution metric

        Args:
            tool_name: Name of the tool (e.g., 'nuclei', 'httpx')
            duration_ms: Execution duration in milliseconds
            success: Whether the execution succeeded
            engagement_id: Optional engagement ID for org-scoped metrics. A
                local (non-UUID) id is stored as NULL so the metric survives
                without an invalid UUID insert; see ``_engagement_fk``.

        Returns:
            The ID of the created metric record
        """
        stored_engagement_id = self._engagement_fk(engagement_id)

        with self.db_operation(commit=True) as (conn, cursor):
            metric_id = str(uuid.uuid4())

            cursor.execute(
                """
                INSERT INTO tool_metrics (id, tool_name, duration_ms, success, engagement_id, created_at)
                VALUES (%s, %s, %s, %s, %s, NOW())
                RETURNING id
                """,
                (metric_id, tool_name, duration_ms, success, stored_engagement_id),
            )

            result = cursor.fetchone()
            return result[0] if result else metric_id

    def get_recent_executions(self, tool_name: str, limit: int = 100) -> list[dict]:
        """
        Get recent executions for a specific tool

        Args:
            tool_name: Name of the tool
            limit: Maximum number of records to return

        Returns:
            List of execution records
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                """
                SELECT id, tool_name, duration_ms, success, created_at
                FROM tool_metrics
                WHERE tool_name = %s
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (tool_name, limit),
            )

            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def get_performance_stats(
        self, days: int = 1, org_id: str | None = None
    ) -> list[dict]:
        """
        Get performance statistics for all tools within the specified period.

        Args:
            days: Number of days to look back
            org_id: Optional org ID to scope results (prevents cross-org data
                    leakage). H-v3-18.

        Returns:
            List of tool performance stat dictionaries
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            if org_id:
                cursor.execute(
                    """
                    SELECT
                        tm.tool_name,
                        COUNT(*) AS total_executions,
                        SUM(CASE WHEN tm.success THEN 1 ELSE 0 END) AS success_count,
                        AVG(tm.duration_ms) AS avg_duration_ms,
                        ROUND(100.0 * SUM(CASE WHEN tm.success THEN 1 ELSE 0 END) / COUNT(*), 2) AS success_rate
                    FROM tool_metrics tm
                    JOIN engagements e ON tm.engagement_id = e.id
                    WHERE tm.created_at >= NOW() - INTERVAL '%s days'
                      AND e.org_id = %s
                    GROUP BY tm.tool_name
                    ORDER BY tm.tool_name
                    """,
                    (days, org_id),
                )
            else:
                cursor.execute(
                    """
                    SELECT
                        tool_name,
                        COUNT(*) AS total_executions,
                        SUM(CASE WHEN success THEN 1 ELSE 0 END) AS success_count,
                        AVG(duration_ms) AS avg_duration_ms,
                        ROUND(100.0 * SUM(CASE WHEN success THEN 1 ELSE 0 END) / COUNT(*), 2) AS success_rate
                    FROM tool_metrics
                    WHERE created_at >= NOW() - INTERVAL '%s days'
                    GROUP BY tool_name
                    ORDER BY tool_name
                    """,
                    (days,),
                )

            return [dict(row) for row in cursor.fetchall()]

    def get_tool_stats(
        self, tool_name: str, days: int = 1, org_id: str | None = None
    ) -> dict | None:
        """
        Get performance statistics for a specific tool.

        Args:
            tool_name: Name of the tool
            days: Number of days to look back
            org_id: Optional org ID to scope results (prevents cross-org data
                    leakage). H-v3-18.

        Returns:
            Tool performance stat dictionary, or None if no data
        """
        with self.db_operation(cursor_factory=RealDictCursor) as (conn, cursor):
            if org_id:
                cursor.execute(
                    """
                    SELECT
                        tm.tool_name,
                        COUNT(*) AS total_executions,
                        SUM(CASE WHEN tm.success THEN 1 ELSE 0 END) AS success_count,
                        AVG(tm.duration_ms) AS avg_duration_ms,
                        ROUND(100.0 * SUM(CASE WHEN tm.success THEN 1 ELSE 0 END) / COUNT(*), 2) AS success_rate
                    FROM tool_metrics tm
                    JOIN engagements e ON tm.engagement_id = e.id
                    WHERE tm.tool_name = %s
                      AND tm.created_at >= NOW() - INTERVAL '%s days'
                      AND e.org_id = %s
                    GROUP BY tm.tool_name
                    """,
                    (tool_name, days, org_id),
                )
            else:
                cursor.execute(
                    """
                    SELECT
                        tool_name,
                        COUNT(*) AS total_executions,
                        SUM(CASE WHEN success THEN 1 ELSE 0 END) AS success_count,
                        AVG(duration_ms) AS avg_duration_ms,
                        ROUND(100.0 * SUM(CASE WHEN success THEN 1 ELSE 0 END) / COUNT(*), 2) AS success_rate
                    FROM tool_metrics
                    WHERE tool_name = %s AND created_at >= NOW() - INTERVAL '%s days'
                    GROUP BY tool_name
                    """,
                    (tool_name, days),
                )

            row = cursor.fetchone()
            return dict(row) if row else None

    def cleanup_old_metrics(self, days: int = 30) -> int:
        """
        Delete metrics older than specified days

        Args:
            days: Delete metrics older than this many days

        Returns:
            Number of deleted records
        """
        with self.db_operation(commit=True) as (conn, cursor):
            cursor.execute(
                """
                DELETE FROM tool_metrics
                WHERE created_at < NOW() - INTERVAL '%s days'
                """,
                (days,),
            )

            deleted_count = cursor.rowcount
            return deleted_count
