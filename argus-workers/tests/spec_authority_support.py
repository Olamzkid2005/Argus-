"""Test support for SPEC's authoritative verification boundary.

SPEC promotes a submission to reusable experience only when it cites a row in
``verification_results`` that itself records a reproduced, supported, completed,
real-target, authorized verification. Local (SQLite) mode has no such table by
design, so a learner test cannot produce a genuine row.

These helpers build exactly the row shape the production writer writes and
serve it through the authority loader for the test. Ids the test did not
register are delegated to the *real* loader, so "missing row" and "local mode
has no table" cases still fail closed instead of being mocked away.

The real PostgreSQL writer/loader/validator path is covered separately by
``test_spec_postgres_live.py``.
"""

from __future__ import annotations

import sqlite3
import uuid
from typing import Any

#: id -> persisted ``verification_results`` row shape for the current test.
RECORDS: dict[str, dict[str, Any]] = {}


def persisted_record(
    submission: Any,
    *,
    verified: bool = True,
    real_http: bool = True,
    authorized: bool = True,
    **overrides: Any,
) -> dict[str, Any]:
    """Build the authoritative row a real verification would have written."""
    engagement = submission.evidence_engagement_id or submission.engagement_id
    refs = list(submission.evidence_refs)
    artifacts = [
        {"path": ref, "type": "response", "hash": "0000000000000000"}
        for ref in refs
    ]
    record: dict[str, Any] = {
        "id": submission.verification_result_id,
        "engagement_id": engagement,
        "finding_id": "",
        "target": "https://example.com",
        "asset_id": "",
        "contract_id": submission.verification_contract_id,
        "contract_version": submission.verification_contract_version,
        "verifier_id": submission.verifier_id,
        "verifier_version": submission.verifier_version,
        "proof_status": submission.proof_status,
        "reproduced": verified,
        "supported": True,
        "completed": True,
        "evidence_refs": refs,
        "control_refs": [],
        "artifacts": artifacts,
        "evidence": {
            "proof_status": submission.proof_status,
            "contract_id": submission.verification_contract_id,
            "contract_version": submission.verification_contract_version,
            "verifier_id": submission.verifier_id,
            "verifier_version": submission.verifier_version,
            "reproduced": verified,
            "real_http": real_http,
            "artifacts": artifacts,
        },
        "error": None,
        "blocked_reason": "",
        "scope_context": {"engagement_id": engagement, "mode": "engagement"},
        "authorization_context": {"authorized": authorized, "reason": ""},
        "created_at": "2026-12-01T00:00:00+00:00",
    }
    record.update(overrides)
    return record


def persist(submission: Any, **overrides: Any) -> Any:
    """Give *submission* a persisted id and register its authoritative row."""
    if not str(submission.verification_result_id or "").strip():
        submission.verification_result_id = f"vr-{uuid.uuid4()}"
    RECORDS[submission.verification_result_id] = persisted_record(
        submission, **overrides
    )
    return submission


def learn(service: Any, submission: Any, *, tenant_id: str, **kwargs: Any) -> Any:
    """Register proof for an inline submission, then drive the real service."""
    persist(submission)
    return service.learn_now(tenant_id=tenant_id, submission=submission, **kwargs)


def register_finding(finding: dict[str, Any], *, engagement_id: str) -> dict[str, Any]:
    """Give a promoted-finding dict a persisted row the learner will accept."""
    from types import SimpleNamespace

    identifier = f"vr-{uuid.uuid4()}"
    refs = [str(ref) for ref in (finding.get("proof_evidence_refs") or []) if ref]
    proof = SimpleNamespace(
        engagement_id=engagement_id,
        evidence_engagement_id=engagement_id,
        evidence_refs=refs,
        verification_contract_id=str(finding.get("verification_contract_id") or ""),
        verification_contract_version=str(
            finding.get("verification_contract_version") or ""
        ),
        verifier_id=str(finding.get("verifier_id") or ""),
        verifier_version=str(finding.get("verifier_version") or ""),
        proof_status=str(finding.get("proof_status") or ""),
        verification_result_id=identifier,
    )
    RECORDS[identifier] = persisted_record(proof)
    finding["verification_result_id"] = identifier
    return finding


def install(monkeypatch: Any) -> None:
    """Serve registered rows, delegating unknown ids to the real loader."""
    import spec.verification_authority as authority

    real_loader = authority.load_verification_record

    def load(identifier: str) -> dict[str, Any]:
        registered = RECORDS.get(str(identifier or "").strip())
        if registered is not None:
            return registered
        return real_loader(identifier)

    monkeypatch.setattr(authority, "load_verification_record", load)


def clear() -> None:
    RECORDS.clear()


def seed_engagement(db_path: str, engagement_id: str, org_id: str) -> str:
    """Insert a fixed-id local engagement so tests can name it directly."""
    from database.sqlite_backend import SQLiteEngagementRepo

    SQLiteEngagementRepo(db_path).close()  # ensure the schema exists
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """INSERT OR REPLACE INTO engagements
               (id, org_id, target, target_url, status, metadata, created_at, updated_at)
               VALUES (?, ?, ?, ?, 'running', '{}', datetime('now'), datetime('now'))""",
            (
                engagement_id,
                org_id,
                f"https://{engagement_id.lower()}.example.com",
                f"https://{engagement_id.lower()}.example.com",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return engagement_id
