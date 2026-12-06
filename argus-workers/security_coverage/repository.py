"""Read/write access for security coverage.

Reads are strictly read-only and reuse existing tables: ``tool_metrics``,
``findings`` and ``verification_results``. The only new persistable fact is an
operator annotation (planned / blocked / not-applicable / inconclusive), which
cannot be derived from execution records; it lives in
``coverage_objective_states`` (migration 049).

Design decisions that matter:

* **No derived coverage is stored.** Folding rows on read means a coverage
  number can never disagree with the evidence it claims to summarise, and
  duplicate or contradictory derived rows cannot exist.
* **No second evidence store.** Evidence references and artifact paths are read
  from ``verification_results``; nothing is copied.
* **Annotations are idempotent.** The unique key is
  (engagement, run, objective, taxonomy version), so re-recording the same
  declaration updates it instead of appending a contradictory row.
* **Local mode is reported, not guessed.** A SQLite-only engagement has no
  PostgreSQL execution history; the loader says so instead of returning zeros
  for objectives that did happen to run locally.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from security_coverage.evidence import (
    ANNOTATION_STATES,
    CoverageAnnotation,
    CoverageEvidence,
    FindingRecord,
    ToolExecution,
    VerificationRecord,
)

logger = logging.getLogger(__name__)

#: Reason codes a caller may surface verbatim.
REASON_LOCAL_MODE = "local_mode_has_no_coverage_ledger"
REASON_NO_DATABASE = "database_not_configured"
REASON_NON_UUID_ENGAGEMENT = "engagement_id_is_not_a_uuid"
REASON_ANNOTATIONS_TABLE_MISSING = "coverage_annotations_table_missing"
REASON_RUN_SCOPE_NOT_AVAILABLE = "run_id_does_not_scope_execution_rows"

_TOOL_SQL = """
    SELECT tool_name, success, duration_ms, created_at
    FROM tool_metrics
    WHERE engagement_id = %s::uuid
    ORDER BY created_at ASC, tool_name ASC
"""

_FINDING_SQL = """
    SELECT id::text AS id, type, source_tool, endpoint, evidence, created_at
    FROM findings
    WHERE engagement_id = %s::uuid
    ORDER BY created_at ASC, id ASC
"""

_VERIFICATION_SQL = """
    SELECT finding_id, contract_id, contract_version, proof_status,
           evidence_refs, artifacts, created_at
    FROM verification_results
    WHERE engagement_id = %s
    ORDER BY created_at ASC, finding_id ASC
"""

_ANNOTATION_SQL = """
    SELECT objective_id, state, reason, taxonomy_version, evidence_refs,
           recorded_by, created_at
    FROM coverage_objective_states
    WHERE engagement_id = %s
      AND (%s = '' OR run_id = %s)
    ORDER BY created_at ASC
"""

_UPSERT_ANNOTATION_SQL = """
    INSERT INTO coverage_objective_states (
        engagement_id, run_id, objective_id, taxonomy_version, state, reason,
        evidence_refs, recorded_by
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
    ON CONFLICT (engagement_id, run_id, objective_id, taxonomy_version)
    DO UPDATE SET
        state = EXCLUDED.state,
        reason = EXCLUDED.reason,
        evidence_refs = EXCLUDED.evidence_refs,
        recorded_by = EXCLUDED.recorded_by,
        updated_at = NOW()
    RETURNING id::text, engagement_id, run_id, objective_id, taxonomy_version,
              state, reason, recorded_by, created_at, updated_at
"""


class CoverageUnavailable(RuntimeError):
    """Coverage cannot be computed for this engagement; ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def _as_sequence(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item) for item in value if item)
    return ()


def _artifact_paths(value: Any) -> tuple[str, ...]:
    paths: list[str] = []
    if not isinstance(value, (list, tuple)):
        return ()
    for item in value:
        if isinstance(item, dict):
            path = item.get("path") or item.get("artifact") or item.get("ref")
            if path:
                paths.append(str(path))
        elif item:
            paths.append(str(item))
    return tuple(paths)


def _finding_evidence_present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, dict):
        return bool(value)
    if isinstance(value, (list, tuple)):
        return bool(value)
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _row_to_execution(row: Iterable[Any]) -> ToolExecution:
    tool_name, success, duration_ms, created_at = tuple(row)[:4]
    return ToolExecution(
        tool_name=str(tool_name),
        success=bool(success),
        duration_ms=int(duration_ms or 0),
        created_at=created_at if isinstance(created_at, datetime) else None,
    )


def _row_to_finding(row: Iterable[Any]) -> FindingRecord:
    finding_id, finding_type, source_tool, endpoint, evidence, created_at = tuple(row)[:6]
    return FindingRecord(
        id=str(finding_id),
        finding_type=str(finding_type or ""),
        source_tool=str(source_tool or ""),
        endpoint=str(endpoint or ""),
        evidence_present=_finding_evidence_present(evidence),
        created_at=created_at if isinstance(created_at, datetime) else None,
    )


def _row_to_verification(row: Iterable[Any]) -> VerificationRecord:
    (
        finding_id,
        contract_id,
        contract_version,
        proof_status,
        evidence_refs,
        artifacts,
        created_at,
    ) = tuple(row)[:7]
    return VerificationRecord(
        finding_id=str(finding_id or ""),
        contract_id=str(contract_id or ""),
        contract_version=str(contract_version or ""),
        proof_status=str(proof_status or ""),
        evidence_refs=_as_sequence(evidence_refs),
        artifact_paths=_artifact_paths(artifacts),
        created_at=created_at if isinstance(created_at, datetime) else None,
    )


def _row_to_annotation(row: Iterable[Any]) -> CoverageAnnotation:
    (
        objective_id,
        state,
        reason,
        taxonomy_version,
        evidence_refs,
        recorded_by,
        created_at,
    ) = tuple(row)[:7]
    return CoverageAnnotation(
        objective_id=str(objective_id),
        state=str(state),
        reason=str(reason),
        taxonomy_version=str(taxonomy_version),
        evidence_refs=_as_sequence(evidence_refs),
        recorded_by=str(recorded_by or ""),
        recorded_at=created_at if isinstance(created_at, datetime) else None,
    )


def _annotations_table_missing(exc: Exception) -> bool:
    try:
        import psycopg2
    except Exception:  # noqa: BLE001
        return False
    return isinstance(exc, getattr(psycopg2.errors, "UndefinedTable", ())) or (
        getattr(exc, "pgcode", None) == "42P01"
    )


def load_evidence(
    engagement_id: str,
    *,
    target: str = "",
    target_kinds: tuple[str, ...] | None = None,
    run_id: str = "",
    taxonomy_version: str = "",
) -> CoverageEvidence:
    """Build :class:`CoverageEvidence` for *engagement_id* from existing rows.

    Raises :class:`CoverageUnavailable` when there is no ledger to read (local
    mode or no database). A non-UUID engagement id (the CLI's local ids) is
    accepted for the TEXT-keyed verification and annotation tables, but the
    UUID-keyed execution and finding tables cannot be read; that is recorded as
    a limitation rather than reported as "nothing ran".
    """
    from database.connection import db_cursor, local_mode_active
    from utils.validation import is_uuid

    if local_mode_active():
        raise CoverageUnavailable(REASON_LOCAL_MODE)
    import os

    if not os.getenv("DATABASE_URL"):
        raise CoverageUnavailable(REASON_NO_DATABASE)

    limitations: list[str] = []
    executions: tuple[ToolExecution, ...] = ()
    findings: tuple[FindingRecord, ...] = ()

    uuid_engagement = is_uuid(engagement_id)
    if not uuid_engagement:
        limitations.append(
            f"{REASON_NON_UUID_ENGAGEMENT}: execution and finding rows are "
            "UUID-keyed, so only verification attempts and annotations are "
            "available for this engagement"
        )

    with db_cursor(commit=False) as cursor:
        if uuid_engagement:
            cursor.execute(_TOOL_SQL, (engagement_id,))
            executions = tuple(_row_to_execution(row) for row in cursor.fetchall())
            cursor.execute(_FINDING_SQL, (engagement_id,))
            findings = tuple(_row_to_finding(row) for row in cursor.fetchall())

        cursor.execute(_VERIFICATION_SQL, (engagement_id,))
        verifications = tuple(
            _row_to_verification(row) for row in cursor.fetchall()
        )

        annotations: tuple[CoverageAnnotation, ...] = ()
        try:
            cursor.execute(_ANNOTATION_SQL, (engagement_id, run_id, run_id))
            annotations = tuple(
                _row_to_annotation(row) for row in cursor.fetchall()
            )
        except Exception as exc:  # noqa: BLE001 - pre-migration deployments
            if _annotations_table_missing(exc):
                limitations.append(REASON_ANNOTATIONS_TABLE_MISSING)
            else:
                raise

    if run_id:
        limitations.append(
            f"{REASON_RUN_SCOPE_NOT_AVAILABLE}: run_id scopes annotations only; "
            "execution, finding and verification rows carry no run column"
        )

    return CoverageEvidence(
        engagement_id=engagement_id,
        target=target,
        target_kinds=target_kinds or ("web",),
        run_id=run_id,
        tool_executions=executions,
        findings=findings,
        verifications=verifications,
        annotations=annotations,
        limitations=tuple(limitations),
    )


def record_annotation(
    *,
    engagement_id: str,
    objective_id: str,
    state: str,
    reason: str,
    taxonomy_version: str,
    run_id: str = "",
    evidence_refs: Iterable[str] = (),
    recorded_by: str = "",
) -> dict[str, Any]:
    """Persist (idempotently) an explicit coverage annotation.

    The annotation can only explain why an objective was not assessed. States
    that assert coverage (``executed``, ``verified``) are rejected here *and* by
    the table's CHECK constraint: a declaration must never be able to manufacture
    proof.
    """
    if state not in ANNOTATION_STATES:
        raise ValueError(
            f"annotation state {state!r} is not one of {sorted(ANNOTATION_STATES)}"
        )
    if not reason or not reason.strip():
        raise ValueError("an annotation requires a non-empty reason")
    if not taxonomy_version.strip():
        raise ValueError("an annotation requires the taxonomy version it refers to")

    import json

    from database.connection import db_cursor

    refs = [str(ref) for ref in evidence_refs if ref]
    with db_cursor(commit=True) as cursor:
        cursor.execute(
            _UPSERT_ANNOTATION_SQL,
            (
                engagement_id,
                run_id,
                objective_id,
                taxonomy_version,
                state,
                reason,
                json.dumps(refs),
                recorded_by,
            ),
        )
        row = cursor.fetchone()
    if not row:
        raise RuntimeError("annotation upsert returned no row")
    return {
        "id": row[0],
        "engagement_id": row[1],
        "run_id": row[2],
        "objective_id": row[3],
        "taxonomy_version": row[4],
        "state": row[5],
        "reason": row[6],
        "recorded_by": row[7],
        "created_at": row[8],
        "updated_at": row[9],
    }
