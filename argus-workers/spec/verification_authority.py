"""Resolve the authoritative persisted verification a SPEC proof cites.

SPEC is not a verification system: ``verification_results`` (migration 048) is
the authority on what one verification established. A submission that carries a
complete-looking metadata bundle is only experience if the row it names actually
exists in that store, belongs to the same engagement/tenant, and still says what
the submission claims.

PostgreSQL is the production authority. Local (SQLite) mode has the same
production-shaped ``verification_results`` table (``database/sqlite_backend``),
written by :class:`VerificationRepository`; this module reads that table
directly and normalises SQLite boolean columns before validation. A local
database without the table (or without the row) is still unresolved, so the
caller fails closed.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)


class VerificationRecordUnavailable(RuntimeError):
    """The authoritative verification record could not be resolved."""


def _normalize_local_record(record: dict[str, Any]) -> dict[str, Any]:
    """Normalise SQLite 0/1 columns and JSON text to the PostgreSQL shape."""
    import json

    # SQLite has no boolean type; the production driver returns Python bools.
    for key in ("reproduced", "supported", "completed"):
        if record.get(key) in (0, 1):
            record[key] = bool(record[key])
    for key in (
        "evidence_refs",
        "control_refs",
        "artifacts",
        "evidence",
        "scope_context",
        "authorization_context",
        "proof_reference",
    ):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            try:
                record[key] = json.loads(value)
            except (TypeError, ValueError):
                pass
    return record


def _local_path() -> str:
    """The local SQLite store, using the same resolution as the writers."""
    from database.sqlite_backend import local_db_path

    return str(local_db_path())


def _local_record(verification_result_id: str) -> dict[str, Any] | None:
    """Read a local ``verification_results`` row, or ``None`` when absent.

    The local schema creates this table with the production column shape, so a
    row written by the verification pipeline resolves here. A database that
    predates that schema returns ``None`` and the caller fails closed.
    """
    import sqlite3
    from pathlib import Path

    path = _local_path()
    if not path or not Path(path).is_file():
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
    if not row:
        return None
    # Normalise the compatibility row so the authority validator judges the
    # same values, not the storage representation.
    return _normalize_local_record(dict(row))


def _local_verification_for_finding(
    engagement_id: str, finding_id: str
) -> dict[str, Any] | None:
    """Read the latest local compatibility row for one engagement/finding."""
    import sqlite3
    from pathlib import Path

    path = _local_path()
    if not path or not Path(path).is_file():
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
                "SELECT * FROM verification_results "
                "WHERE engagement_id = ? AND finding_id = ? "
                "ORDER BY created_at DESC LIMIT 1",
                (engagement_id, finding_id),
            ).fetchone()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - unreadable store is unresolved
        logger.debug("local verification lookup failed: %s", exc)
        return None
    return _normalize_local_record(dict(row)) if row else None


def load_verification_for_finding(
    engagement_id: str, finding_id: str
) -> dict[str, Any] | None:
    """Return the latest authoritative verification row for a finding."""
    engagement = str(engagement_id or "").strip()
    finding = str(finding_id or "").strip()
    if not engagement or not finding:
        return None

    from database.connection import local_mode_active

    if local_mode_active():
        return _local_verification_for_finding(engagement, finding)

    try:
        from database.repositories.verification_repository import (
            VerificationRepository,
        )

        repo = VerificationRepository()
        try:
            return repo.latest_for_finding(engagement, finding)
        finally:
            close = getattr(repo, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - close failure is non-fatal
                    logger.debug("Verification repository close failed", exc_info=True)
    except Exception as exc:  # noqa: BLE001 - unreadable store is unresolved
        logger.warning("verification lookup failed for %s/%s: %s", engagement, finding, exc)
        return None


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

        repo = VerificationRepository()
        try:
            record = repo.load_by_id(identifier)
        finally:
            close = getattr(repo, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - close failure is non-fatal
                    logger.debug("Verification repository close failed", exc_info=True)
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


def _mapping(value: Any) -> dict[str, Any]:
    """Read a JSONB column as a mapping, whatever the driver returned."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        import json

        try:
            decoded = json.loads(value)
        except ValueError:
            return {}
        return decoded if isinstance(decoded, dict) else {}
    return {}


def _sequence(value: Any) -> list[Any]:
    """Read a JSONB array column as a list, whatever the driver returned."""
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, str) and value.strip():
        import json

        try:
            decoded = json.loads(value)
        except ValueError:
            return []
        return list(decoded) if isinstance(decoded, (list, tuple)) else []
    return []


def _iso_instant(value: Any) -> datetime | None:
    text = _timestamp(value)
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def validate_record(
    record: dict[str, Any],
    *,
    engagement_id: str,
    finding_id: str | None = None,
    tenant_id: str = "",
    proof_status: str,
    contract_id: str,
    contract_version: str,
    verifier_id: str,
    verifier_version: str,
    evidence_refs: list[str],
    verification_timestamp: str = "",
) -> str | None:
    """Explain why a persisted row cannot back this submission (None when it can).

    The checks are deliberately about the *record*, not the caller's copy of
    it: the engagement must be the submitting/evidence engagement, the row must
    itself record a completed, supported, real-target reproduction that was
    authorized, and its provenance must agree with the shared catalogue. A
    submitted metadata bundle cannot override a missing or contradictory value
    in the authoritative row.

    Evidence references may be a subset of the row's captured references, but
    every one the submission cites must belong to that row. The row's captured
    references are its ``evidence_refs``, its ``control_refs`` and the paths of
    its persisted ``artifacts`` records, because the production promoter cites
    the artifacts it collected.

    ``tenant_id`` is accepted for call-site clarity; the row carries no tenant
    column. Ownership is established from the engagement by the caller.
    """
    del tenant_id  # ownership is resolved from the engagement, not the row

    record_engagement = _value(record, "engagement_id")
    if not record_engagement:
        return "the verification record names no engagement"
    if record_engagement != str(engagement_id or "").strip():
        return (
            "the verification record belongs to a different engagement than "
            "the submission claims"
        )

    if finding_id is not None:
        record_finding = _value(record, "finding_id")
        if not record_finding:
            return "the verification record names no finding"
        if record_finding != str(finding_id or "").strip():
            return (
                "the verification record belongs to a different finding than "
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

    # The row must say the reproduction actually happened. A submitted bundle
    # cannot supply this: reproduced/supported/completed are the verifier's own
    # outcome, recorded by the writer.
    if record.get("reproduced") is not True:
        return (
            "the persisted verification did not record a reproduction "
            f"(reproduced={record.get('reproduced')!r})"
        )
    if record.get("supported") is not True:
        return (
            "the persisted verification was not supported "
            f"(supported={record.get('supported')!r})"
        )
    if record.get("completed") is not True:
        return (
            "the persisted verification did not complete "
            f"(completed={record.get('completed')!r})"
        )
    if _value(record, "blocked_reason"):
        return (
            "the persisted verification was blocked: "
            f"{_value(record, 'blocked_reason')}"
        )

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

    # The persisted evidence package records the same facts the row does. When
    # it carries them, they must agree: a caller cannot point at a reproduced
    # row while submitting the proof fields of a different attempt. Every
    # identity field must be present, not merely non-contradictory when
    # supplied, so an incomplete package cannot be mistaken for agreement.
    package = _mapping(record.get("evidence"))
    if not package:
        return "the verification record has no captured evidence package"
    if package.get("real_http") is not True:
        return (
            "the persisted verification did not attest a real target "
            f"interaction (real_http={package.get('real_http')!r})"
        )
    for field in (
        "proof_status",
        "contract_id",
        "contract_version",
        "verifier_id",
        "verifier_version",
    ):
        packaged = str(package.get(field) or "").strip()
        if not packaged:
            return f"the persisted evidence package has no {field}"
        mismatch = (
            packaged.lower() != _value(record, field).lower()
            if field == "proof_status"
            else packaged != _value(record, field)
        )
        if mismatch:
            return (
                f"the persisted evidence package says {field}={packaged!r} "
                f"but the row says {_value(record, field)!r}"
            )
    if package.get("reproduced") is not None and package.get("reproduced") is not True:
        return "the persisted evidence package did not record a reproduction"

    # Authorization is part of the proof: a blocked or unauthorized attempt is
    # never reusable experience, even when it somehow reproduced a weakness.
    authorization = _mapping(record.get("authorization_context"))
    if not authorization:
        return "the verification record has no authorization context"
    if authorization.get("authorized") is not True:
        return (
            "the persisted verification was not authorized "
            f"(authorized={authorization.get('authorized')!r})"
        )

    created = _iso_instant(record.get("created_at"))
    if created is None:
        return (
            "the verification record has no valid verification timestamp "
            f"({_timestamp(record.get('created_at'))!r})"
        )
    # The submitted timestamp records when the verifier reported the result and
    # the row records when it was persisted; they are not required to be equal,
    # but a submission that carries an unparseable instant is not provenance.
    if str(verification_timestamp or "").strip() and _iso_instant(
        verification_timestamp
    ) is None:
        return (
            f"the submitted verification timestamp {verification_timestamp!r} "
            "is not an ISO-8601 instant"
        )

    persisted_refs = {str(ref) for ref in _sequence(record.get("evidence_refs")) if ref}
    persisted_refs |= {str(ref) for ref in _sequence(record.get("control_refs")) if ref}
    for artifact in _sequence(record.get("artifacts")):
        if isinstance(artifact, dict) and artifact.get("path"):
            persisted_refs.add(str(artifact["path"]))
    if not persisted_refs:
        return "the persisted verification captured no evidence reference"
    for ref in evidence_refs or []:
        if str(ref) not in persisted_refs:
            return (
                f"evidence reference {ref!r} does not belong to the persisted "
                "verification"
            )

    return None
