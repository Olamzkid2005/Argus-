"""Phase 6: retention rules must govern every cleanup path that deletes evidence.

These tests use a small fake cursor so the SQL each task issues can be inspected:
what matters is which engagement ids are excluded and whether a failed lookup or
a missing audit record stops the delete.
"""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest

# Importing the Celery app runs ``load_dotenv()``, which can set
# ARGUS_ALLOW_UNSCOPED=1 from a developer's .env file for the rest of the
# process — silently turning every later scope test into an unscoped run. Undo
# exactly that side effect so this module cannot change another test's world.
_ALLOW_UNSCOPED_BEFORE_IMPORT = os.environ.get("ARGUS_ALLOW_UNSCOPED")

from tasks import maintenance  # noqa: E402

if _ALLOW_UNSCOPED_BEFORE_IMPORT is None:
    os.environ.pop("ARGUS_ALLOW_UNSCOPED", None)
else:
    os.environ["ARGUS_ALLOW_UNSCOPED"] = _ALLOW_UNSCOPED_BEFORE_IMPORT
from tasks.maintenance import (
    cleanup_checkpoints as _cleanup_checkpoints_task,
)
from tasks.maintenance import (
    cleanup_failed_engagements as _cleanup_failed_engagements_task,
)
from tasks.maintenance import (
    cleanup_old_results as _cleanup_old_results_task,
)

cleanup_old_results = _cleanup_old_results_task._orig_run
cleanup_failed_engagements = _cleanup_failed_engagements_task._orig_run
cleanup_checkpoints = _cleanup_checkpoints_task._orig_run

POLICY_QUERY = "FROM engagements WHERE metadata ? 'engagement_policy'"
AUDIT_INSERT = "INSERT INTO audit_log"


class FakeCursor:
    """Records every statement and serves the policy lookup rows."""

    def __init__(self, rows=None, *, fail_lookup=False, fail_audit=False):
        self.rows = rows or []
        self.fail_lookup = fail_lookup
        self.fail_audit = fail_audit
        self.statements: list[tuple[str, object]] = []
        self.rowcount = 3
        self._result = []

    def execute(self, sql, params=None):
        self.statements.append((sql, params))
        if AUDIT_INSERT in sql and self.fail_audit:
            raise RuntimeError("audit log unavailable")
        if POLICY_QUERY in sql:
            if self.fail_lookup:
                raise RuntimeError("database is down")
            self._result = self.rows
        else:
            self._result = []
        return None

    def fetchall(self):
        return self._result

    def fetchone(self):
        return self._result[0] if self._result else None

    # convenience
    def deletes(self) -> list[tuple[str, object]]:
        return [(sql, params) for sql, params in self.statements if sql.lstrip().upper().startswith("DELETE")]


def _policy_rows(*pairs):
    """(engagement_id, policy document) rows, exactly as psycopg2 returns JSONB.

    The driver hands back a parsed object, not a string; the code under test
    receives the same shape here.
    """
    return [(engagement_id, document) for engagement_id, document in pairs]


def _doc(**retention):
    return {"schema_version": 1, "evidence_retention": retention}


class TestRetentionWindows:
    def test_evidence_inside_its_retention_period_is_protected(self):
        cursor = FakeCursor(_policy_rows(("ENG-90", _doc(retention_days=90))))
        protected = maintenance._retention_protected_engagements(
            cursor, table="checkpoints", ttl_days=30
        )
        assert protected == ["ENG-90"]

    def test_evidence_past_its_retention_period_is_deletable(self):
        cursor = FakeCursor(_policy_rows(("ENG-10", _doc(retention_days=10))))
        protected = maintenance._retention_protected_engagements(
            cursor, table="checkpoints", ttl_days=30
        )
        assert protected == []

    def test_engagement_without_a_retention_policy_is_unchanged(self):
        cursor = FakeCursor(_policy_rows(("ENG-PLAIN", _doc())))
        assert (
            maintenance._retention_protected_engagements(
                cursor, table="checkpoints", ttl_days=30
            )
            == []
        )

    def test_cleanup_forbidden_protects_the_engagement(self):
        cursor = FakeCursor(_policy_rows(("ENG-KEEP", _doc(cleanup_allowed=False))))
        assert maintenance._retention_protected_engagements(
            cursor, table="raw_outputs", ttl_days=30
        ) == ["ENG-KEEP"]

    def test_preserve_until_protects_the_engagement(self):
        from datetime import UTC, datetime, timedelta

        until = (datetime.now(UTC) + timedelta(days=30)).isoformat()
        cursor = FakeCursor(_policy_rows(("ENG-UNTIL", _doc(preserve_until=until))))
        assert maintenance._retention_protected_engagements(
            cursor, table="checkpoints", ttl_days=30
        ) == ["ENG-UNTIL"]


class TestFailClosedCleanup:
    def test_policy_lookup_failure_prevents_every_delete(self):
        cursor = FakeCursor(fail_lookup=True)
        with pytest.raises(maintenance.RetentionLookupUnavailable):
            maintenance._delete_expired(cursor, "checkpoints", object(), 30)
        assert cursor.deletes() == []

    def test_cleanup_task_refuses_when_policies_are_unreadable(self):
        cursor = FakeCursor(fail_lookup=True)
        with patch.object(maintenance, "db_cursor") as db_cursor:
            cm = MagicMock()
            cm.__enter__.return_value = cursor
            db_cursor.return_value = cm
            result = cleanup_old_results()
        assert result["status"] == "refused"
        assert result["deleted"] == 0
        assert cursor.deletes() == []

    def test_required_audit_record_failure_prevents_deletion(self):
        cursor = FakeCursor(
            _policy_rows(("ENG-AUDIT", _doc(require_audit_record=True))), fail_audit=True
        )
        protected = maintenance._retention_protected_engagements(
            cursor, table="checkpoints", ttl_days=30
        )
        assert protected == ["ENG-AUDIT"]

    def test_required_audit_record_is_written_before_deletion(self):
        cursor = FakeCursor(_policy_rows(("ENG-AUDIT", _doc(require_audit_record=True))))
        maintenance._delete_expired(cursor, "checkpoints", object(), 30)
        audit = [sql for sql, _ in cursor.statements if AUDIT_INSERT in sql]
        assert audit, "the audit record must be written before the rows are removed"
        first_audit = next(
            index for index, (sql, _) in enumerate(cursor.statements) if AUDIT_INSERT in sql
        )
        first_delete = next(
            index
            for index, (sql, _) in enumerate(cursor.statements)
            if sql.lstrip().upper().startswith("DELETE")
        )
        assert first_audit < first_delete, "the record must precede the deletion"

    def test_the_audit_record_carries_no_target_or_credential_data(self):
        """An audit trail is not a place to copy engagement data into."""
        import json

        cursor = FakeCursor(_policy_rows(("ENG-AUDIT", _doc(require_audit_record=True))))
        maintenance._delete_expired(cursor, "checkpoints", object(), 30)
        rows = [
            params
            for sql, params in cursor.statements
            if AUDIT_INSERT in sql and isinstance(params, tuple)
        ]
        assert rows, "expected an audit insert"
        engagement_id, event_type, message, metadata = rows[0]
        assert engagement_id == "ENG-AUDIT"
        assert event_type == "evidence_retention.cleanup"
        assert "password" not in message.lower() and "token" not in message.lower()
        payload = json.loads(metadata)
        assert set(payload) == {"table", "ttl_days", "policy"}
        assert "ENG-AUDIT" not in metadata


class TestEveryCleanupPath:
    def test_protected_checkpoints_survive_the_checkpoint_task(self):
        cursor = FakeCursor(_policy_rows(("ENG-KEEP", _doc(cleanup_allowed=False))))
        with patch.object(maintenance, "db_cursor") as db_cursor:
            cm = MagicMock()
            cm.__enter__.return_value = cursor
            db_cursor.return_value = cm
            result = cleanup_checkpoints()
        assert result["status"] == "completed"
        deletes = cursor.deletes()
        assert deletes, "the task should still run its deletes"
        for _sql, params in deletes:
            assert params and params[1] == ["ENG-KEEP"]

    def test_protected_failed_engagement_keeps_its_rows(self):
        cursor = FakeCursor(_policy_rows(("ENG-KEEP", _doc(cleanup_allowed=False))))
        with patch.object(maintenance, "db_cursor") as db_cursor:
            cm = MagicMock()
            cm.__enter__.return_value = cursor
            db_cursor.return_value = cm
            result = cleanup_failed_engagements()
        assert result["status"] == "completed"
        deletes = cursor.deletes()
        assert deletes
        for sql, params in deletes:
            assert "ENG-KEEP" in str(params), sql

    def test_unprotected_engagement_is_deleted_as_before(self):
        cursor = FakeCursor(_policy_rows(("ENG-OLD", _doc(retention_days=1))))
        with patch.object(maintenance, "db_cursor") as db_cursor:
            cm = MagicMock()
            cm.__enter__.return_value = cursor
            db_cursor.return_value = cm
            result = cleanup_old_results()
        assert result["status"] == "completed"
        deletes = cursor.deletes()
        assert deletes
        for _sql, params in deletes:
            assert "ENG-OLD" not in str(params), "nothing protects this engagement"
