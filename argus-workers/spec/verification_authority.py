"""Resolve the authoritative persisted verification a SPEC proof cites.

SPEC is not a verification system: ``verification_results`` (migration 048) is
the authority on what one verification established. A submission that carries a
complete-looking metadata bundle is only experience if the row it names actually
exists in that store, belongs to the same engagement/tenant, and still says what
the submission claims.

Local (SQLite) mode has no ``verification_results`` table by design: the
authoritative verification store is the PostgreSQL engagement store. The loader
therefore returns *unresolved* for local mode instead of inventing a parallel
trust mechanism. Callers must treat that as a refusal (fail closed): a local
submission may be recorded as diagnostic history, never promoted to reusable
experience.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)


class VerificationRecordUnavailable(RuntimeError):
    """The authoritative verification record could not be resolved."""


def _local_record(verification_result_id: str) -> dict[str, Any] | None:
    """Read a local ``verification_results`` row when the table exists.

    The table does not exist in the supported local schema, so this returns
    ``None`` there. It is kept as a read-only compatibility path for a local
    database that was provisioned with the PostgreSQL schema, never as a place
    SPEC writes proof.
    """
    import os
    import sqlite3

    path = (
        os.getenv("ARGUS_SPEC_DB")
        or os.getenv("ARGUS_CONTINUITY_DB")
        or os.getenv("ARGUS_LOCAL_DB")
    )
    if not path:
        return None
    try:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='verification_results'"
            ).fetchone()
            if exists is None:
                return None
            row = conn.execute(
                "SELECT * FROM verification_results WHERE id = ?",
                (verification_result_id,),
            ).fetchone()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - unreadable store is unresolved
        logger.debug("local verification lookup failed: %s", exc)
        return None
    return dict(row) if row else None


def load_verification_record(verification_result_id: str) -> dict[str, Any]:
    """Load the persisted verification row, or raise.

    Raises:
        VerificationRecordUnavailable: no id, unknown backend, unreadable store,
            or no matching row. The caller must fail closed.
    """
    identifier = str(verification_result_id or "").strip()
    if not identifier:
        raise VerificationRecordUnavailable(
            "the submission cites no persisted verification result"
        )

    from database.connection import local_mode_active

    if local_mode_active():
        record = _local_record(identifier)
        if record is None:
            raise VerificationRecordUnavailable(
                "local mode has no authoritative verification_results record; "
                "reusable experience cannot be established"
            )
        return record

    try:
        from database.repositories.verification_repository import (
            VerificationRepository,
        )

        record = VerificationRepository().load_by_id(identifier)
    except Exception as exc:  # noqa: BLE001 - unreadable authority is a refusal
        raise VerificationRecordUnavailable(
            f"the verification store could not be read: {exc}"
        ) from exc
    if record is None:
        raise VerificationRecordUnavailable(
            f"verification result {identifier!r} does not exist in the "
            "authoritative store"
        )
    return record


def _value(record: dict[str, Any], key: str) -> str:
    return str(record.get(key) or "").strip()


def _timestamp(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def validate_record(
    record: dict[str, Any],
    *,
    engagement_id: str,
    tenant_id: str,
    proof_status: str,
    contract_id: str,
    contract_version: str,
    verifier_id: str,
    verifier_version: str,
    evidence_refs: list[str],
) -> str | None:
    """Explain why a persisted row cannot back this submission (None when it can).

    The checks are deliberately about the *record*, not the caller's copy of
    it: the engagement must be the submitting/evidence engagement, the status
    must be the canonical reproduction, and the provenance must agree with the
    shared catalogue. Evidence references may be a subset of the row's captured
    references, but every one the submission cites must belong to that row.
    """
    record_engagement = _value(record, "engagement_id")
    if not record_engagement:
        return "the verification record names no engagement"
    if record_engagement != str(engagement_id or "").strip():
        return (
            "the verification record belongs to a different engagement than "
            "the submission claims"
        )

    record_status = _value(record, "proof_status").lower()
    if record_status != str(proof_status or "").strip().lower():
        return (
            f"the persisted proof status {record_status!r} does not match the "
            f"submitted {proof_status!r}"
        )
    if record_status != "reproduced":
        return f"the persisted proof status {record_status!r} is not 'reproduced'"

    for field, submitted in (
        ("contract_id", contract_id),
        ("contract_version", contract_version),
        ("verifier_id", verifier_id),
        ("verifier_version", verifier_version),
    ):
        persisted = _value(record, field)
        if persisted != str(submitted or "").strip():
            return (
                f"the persisted {field} {persisted!r} does not match the "
                f"submitted {submitted!r}"
            )
        if not persisted:
            return f"the verification record has no {field}"

    timestamp = _timestamp(record.get("created_at"))
    if not timestamp:
        return "the verification record has no verification timestamp"
    try:
        datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return f"the verification timestamp {timestamp!r} is not an ISO-8601 instant"

    persisted_refs = {
        str(ref)
        for ref in (record.get("evidence_refs") or [])
        if ref
    }
    persisted_refs |= {
        str(ref)
        for ref in (record.get("control_refs") or [])
        if ref
    }
    for ref in evidence_refs or []:
        if str(ref) not in persisted_refs:
            return (
                f"evidence reference {ref!r} does not belong to the persisted "
                "verification"
            )
    if not persisted_refs:
        return "the persisted verification captured no evidence reference"

    return None
