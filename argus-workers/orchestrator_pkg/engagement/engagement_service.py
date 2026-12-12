"""EngagementService — DB queries for engagement state and configuration.

Extracted from Orchestrator to reduce orchestrator.py's scope.
All methods are @staticmethod taking ``engagement_id`` as the first parameter.
"""

from __future__ import annotations

import json
import logging

from config.constants import HARD_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)


def parse_persisted_scope(value):
    """One parser for a persisted ``authorized_scope`` value.

    The authoritative column is JSONB and holds either an object
    (``{"domains": [...], "ipRanges": [...]}``) or ``[]`` for "no scope
    recorded". Migration 022 also documents a legacy *list of allowed
    targets*, so a non-empty list is read as those domains rather than
    discarded: ignoring a recorded restriction is the one outcome that must
    never happen. Anything unparseable returns ``None``, which callers treat as
    "no scope recorded" and then fail closed on.
    """
    if value is None or value == "":
        return None
    if isinstance(value, (bytes, bytearray)):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None
    if isinstance(value, dict):
        domains = value.get("domains") or []
        ip_ranges = value.get("ipRanges") or []
        if not isinstance(domains, (list, tuple)):
            domains = [domains]
        if not isinstance(ip_ranges, (list, tuple)):
            ip_ranges = [ip_ranges]
        # An object that authorizes nothing is the same answer as ``[]``: there
        # is no recorded restriction to honour, so callers fall through to the
        # next source instead of treating it as a decision.
        if not domains and not ip_ranges:
            return None
        return value
    if isinstance(value, list):
        domains = [item for item in value if isinstance(item, str) and item.strip()]
        if not domains:
            return None
        return {"domains": domains, "ipRanges": []}
    return None


class EngagementService:
    """Static service for engagement-level DB queries and state checks.

    Every method is a pure function of ``engagement_id`` with no
    dependency on Orchestrator instance state.
    """

    @staticmethod
    def load_priority_vuln_classes(engagement_id: str) -> list[str]:
        """Load priority_vuln_classes from the engagement record."""
        from utils.validation import is_uuid

        # A local id has no PostgreSQL row: an empty priority list is the true
        # answer, and querying would log a failure for every local run.
        if not is_uuid(engagement_id):
            return []

        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    "SELECT priority_vuln_classes FROM engagements WHERE id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
                if row and row[0]:
                    return list(row[0])
                return []
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(
                logger, f"Failed to load priority_vuln_classes for {engagement_id}", e
            )
            return []

    @staticmethod
    def get_scan_state(engagement_id: str) -> str:
        """Return the current status of the engagement."""
        from utils.validation import is_uuid

        # No PostgreSQL row exists for a local id; defaulting is the same answer
        # an absent row gives, without a failed query.
        if not is_uuid(engagement_id):
            return "recon"

        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    "SELECT status FROM engagements WHERE id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
                return row[0] if row else "recon"
        except (ValueError, OSError, KeyError) as e:
            logger.warning(
                "State check failed for engagement %s: %s — defaulting to 'failed'",
                engagement_id,
                e,
            )
            return "failed"

    @staticmethod
    def load_authorized_scope(engagement_id: str) -> dict | None:
        """Load the authorized scope from the engagement record.

        The authoritative source is the ``authorized_scope`` JSONB column added
        by migration 022. Two legacy locations are still honoured for rows
        written before it: ``metadata->>'authorized_scope'`` and
        ``metadata->>'_authorized_scope'``.

        Reading the column first is what makes a *persisted* scope decisive.
        When this method only read ``metadata`` it returned ``None`` for every
        engagement created through ``EngagementRepository`` (which writes the
        column), so callers fell through to the environment allowlist or to
        ``ARGUS_ALLOW_UNSCOPED`` even though the engagement had a recorded
        scope. Precedence is column → ``metadata.authorized_scope`` →
        ``metadata._authorized_scope``.

        Returns the parsed scope dict or ``None`` if the engagement
        has no explicit scope configured.

        A local engagement id (``ENG-mx4emgog-27``, minted by the CLI and stored
        in the TypeScript SQLite database) cannot name a PostgreSQL row, so the
        query is not attempted: it was 61 failed round-trips per run, each one
        logged as a scope-load failure. Returning ``None`` is the same answer a
        missing row gives, and every caller already falls back to the published
        run scope / environment allowlist — scope enforcement is unchanged.
        """
        from utils.validation import is_uuid

        if not is_uuid(engagement_id):
            return None

        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    "SELECT authorized_scope, "
                    "metadata->>'authorized_scope', "
                    "metadata->>'_authorized_scope' "
                    "FROM engagements WHERE id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
                if not row:
                    return None

                for value in row:
                    parsed = parse_persisted_scope(value)
                    if parsed:
                        return parsed
                return None
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, f"Failed to load authorized_scope for {engagement_id}", e)
            return None

    @staticmethod
    def store_scope_config(engagement_id: str, scope_config: dict, repo=None) -> None:
        """Persist scope config to the engagement record.

        Stores the scope payload dict as ``metadata->'scope_config'`` in the
        engagements JSONB column. This is a separate key from the legacy
        ``metadata->'authorized_scope'`` (which stores ``domains``/``ipRanges``
        for the ScopeValidator agent path).

        The stored format matches the job payload::

            {"mode": "allowlist", "allowed_targets": [...], "blocked_targets": [...]}

        Once persisted, ``load_scope_config()`` can retrieve it across worker
        restarts and phase boundaries (recon → scan).

        Args:
            engagement_id: Engagement UUID
            scope_config: Scope dict from the job payload
            repo: Optional engagement repository. The local/SQLite path passes the
                repo it is already using, so the scope lands in the engagement
                record that run reads (its ``metadata`` column). Without a repo
                the Postgres JSONB statement below is used, which is how the
                Docker path persists — and which fails wherever that column is
                absent, which is why the fallback exists.
        """
        if not scope_config or not isinstance(scope_config, dict):
            return
        import json

        if repo is not None:
            try:
                metadata = (repo.find_by_id(engagement_id) or {}).get("metadata") or {}
                if isinstance(metadata, str):
                    metadata = json.loads(metadata)
                metadata["scope_config"] = scope_config
                repo.update_by_id(engagement_id, {"metadata": metadata})
                logger.info(
                    "Scope config persisted to the engagement record (local backend): "
                    "mode=%s",
                    scope_config.get("mode", "unknown"),
                )
            except Exception as e:
                from database.connection import log_db_skip

                log_db_skip(
                    logger,
                    f"Failed to persist scope config for {engagement_id}",
                    e,
                )
            return

        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE engagements
                    SET metadata = jsonb_set(
                        COALESCE(metadata, '{}'::jsonb),
                        '{scope_config}',
                        %s::jsonb
                    )
                    WHERE id = %s
                    """,
                    (json.dumps(scope_config), engagement_id),
                )
                logger.info(
                    "Scope config persisted for engagement %s: mode=%s",
                    engagement_id,
                    scope_config.get("mode", "unknown"),
                )
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, f"Failed to persist scope config for {engagement_id}", e)

    @staticmethod
    def load_scope_config(engagement_id: str, repo=None) -> dict | None:
        """Load the scope config from the engagement record.

        Reads ``metadata->'scope_config'`` from the engagements JSONB column.
        This is the scope payload format (``mode``/``allowed_targets``/``blocked_targets``),
        distinct from the legacy ``authorized_scope`` format (``domains``/``ipRanges``).

        Args:
            engagement_id: Engagement UUID
            repo: Optional engagement repository (see ``store_scope_config``); the
                local/SQLite path reads back from the repo it persisted into.

        Returns:
            The parsed scope dict or ``None`` if no scope config was stored.
        """
        import json

        if repo is not None:
            try:
                stored = ((repo.find_by_id(engagement_id) or {}).get("metadata") or {}).get(
                    "scope_config"
                )
                if isinstance(stored, str):
                    stored = json.loads(stored)
                return dict(stored) if isinstance(stored, dict) else None
            except Exception as e:
                from database.connection import log_db_skip

                log_db_skip(
                    logger, f"Failed to load scope config for {engagement_id}", e
                )
                return None

        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    "SELECT metadata->'scope_config' FROM engagements WHERE id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
                if row and row[0] is not None:
                    raw = row[0]
                    if isinstance(raw, str):
                        return json.loads(raw)
                    if isinstance(raw, dict):
                        return dict(raw)
                return None
        except Exception as e:
            from database.connection import log_db_skip

            log_db_skip(logger, f"Failed to load scope config for {engagement_id}", e)
            return None

    @staticmethod
    def log_timeout_event(engagement_id: str, elapsed_seconds: float) -> None:
        """Log a hard timeout event for the engagement."""
        logger.warning(
            "Engagement %s exceeded hard timeout. Elapsed: %.2fs, Limit: %ds",
            engagement_id,
            elapsed_seconds,
            HARD_TIMEOUT_SECONDS,
        )
