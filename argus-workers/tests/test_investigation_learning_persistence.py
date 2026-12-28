"""Verified experience from the adaptive path survives a real store.

This drives the production runtime against a real SQLite SPEC store and a real
``verification_results`` compatibility row. It does not mock the learner gate or
the canonical verifier authority: the same row checks run, and the same
reproduced/authorized/real-HTTP requirements must pass.

The last step recalls the stored procedure in its own engagement and confirms
another engagement in the same tenant cannot recall it. SPEC stays
engagement-scoped; cross-engagement reuse belongs to Incremental Intelligence.
"""

from __future__ import annotations

import json
import sqlite3

import pytest

from database.sqlite_backend import SQLiteEngagementRepo
from orchestrator_pkg.orchestrator import Orchestrator
from orchestrator_pkg.planning.adaptive_planner import AdaptiveWorkflowPlanner
from orchestrator_pkg.planning.engagement_intelligence import (
    EngagementIntelligenceRuntime,
)
from spec.service import SpecService
from spec.store import _SQLiteSpecStore
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-00000000a101"


@pytest.fixture()
def db_path(tmp_path, monkeypatch) -> str:
    path = str(tmp_path / "spec-live.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_CONTINUITY_DB", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)
    monkeypatch.delenv("ARGUS_RUN_DB", raising=False)
    return path


def _engagement(path: str) -> str:
    created = SQLiteEngagementRepo(path).create(
        {
            "org_id": TENANT,
            "target": "https://example.com",
            "target_url": "https://example.com",
            "status": "running",
        }
    )
    return str(created["id"])


def _verification_row(
    path: str,
    *,
    engagement_id: str,
    result_id: str,
    contract: object,
    evidence_ref: str,
) -> None:
    """Write the exact row the PostgreSQL verification writer persists."""
    evidence = {
        "proof_status": "reproduced",
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "reproduced": True,
        "real_http": True,
        "artifacts": [{"path": evidence_ref, "type": "response"}],
    }
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS verification_results (
                id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                finding_id TEXT NOT NULL DEFAULT '',
                target TEXT NOT NULL DEFAULT '',
                asset_id TEXT NOT NULL DEFAULT '',
                contract_id TEXT NOT NULL,
                contract_version TEXT NOT NULL,
                verifier_id TEXT NOT NULL,
                verifier_version TEXT NOT NULL,
                proof_status TEXT NOT NULL,
                reproduced INTEGER NOT NULL DEFAULT 0,
                supported INTEGER NOT NULL DEFAULT 0,
                completed INTEGER NOT NULL DEFAULT 0,
                evidence_refs TEXT NOT NULL DEFAULT '[]',
                control_refs TEXT NOT NULL DEFAULT '[]',
                artifacts TEXT NOT NULL DEFAULT '[]',
                evidence TEXT NOT NULL DEFAULT '{}',
                error TEXT,
                blocked_reason TEXT NOT NULL DEFAULT '',
                scope_context TEXT NOT NULL DEFAULT '{}',
                authorization_context TEXT NOT NULL DEFAULT '{}',
                payload_digest TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """INSERT INTO verification_results (
                id, engagement_id, target, contract_id, contract_version,
                verifier_id, verifier_version, proof_status, reproduced,
                supported, completed, evidence_refs, control_refs, artifacts,
                evidence, blocked_reason, scope_context,
                authorization_context, payload_digest, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result_id,
                engagement_id,
                "https://example.com",
                contract.contract_id,
                contract.version,
                contract.verifier_id,
                contract.verifier_version,
                "reproduced",
                1,
                1,
                1,
                json.dumps([evidence_ref]),
                json.dumps([]),
                json.dumps(evidence["artifacts"]),
                json.dumps(evidence),
                "",
                json.dumps({"engagement_id": engagement_id}),
                json.dumps({"authorized": True}),
                "test-payload-digest",
                "2026-12-19T10:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _finding(
    *,
    contract: object,
    result_id: str,
    evidence_ref: str,
    category: str = "privilege-escalation",
) -> dict:
    return {
        "id": "f-live-1",
        "type": category,
        "source_tool": contract.verifier_id,
        "phase": "verification",
        "verification_status": "CONFIRMED",
        "_verified": True,
        "verification": {
            "verified": True,
            "proof_status": "reproduced",
            "verification_result_id": result_id,
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "verification_timestamp": "2026-12-19T10:00:00+00:00",
            "real_http": True,
            "evidence_refs": [evidence_ref],
        },
    }


def test_verified_adaptive_outcome_is_persisted_and_recalled(db_path):
    contract = contracts()[0]
    first_engagement = _engagement(db_path)
    second_engagement = _engagement(db_path)
    result_id = "vr-live-1"
    evidence_ref = "/tmp/argus-proof-live.json"
    _verification_row(
        db_path,
        engagement_id=first_engagement,
        result_id=result_id,
        contract=contract,
        evidence_ref=evidence_ref,
    )

    store = _SQLiteSpecStore(db_path)
    service = SpecService(store, queue_size=8)
    runtime = EngagementIntelligenceRuntime(
        first_engagement,
        AdaptiveWorkflowPlanner([]),
        spec_service=service,
    )
    objective = "privilege escalation via misconfigured sudo rule"
    try:
        # Drive the production orchestrator entry point, not only the runtime
        # method, so its adaptive verification path is what persists the row.
        orchestrator = object.__new__(Orchestrator)
        orchestrator.engagement_id = first_engagement
        orchestrator._intelligence_runtime = runtime
        report = Orchestrator._learn_from_investigation(
            orchestrator,
            findings=[
                _finding(
                    contract=contract,
                    result_id=result_id,
                    evidence_ref=evidence_ref,
                )
            ],
            replanning={},
            job={"objective": objective},
        )
        assert report["attempted"] == 1
        assert report["submitted"] == 1
        # Queue acceptance is not storage: the asynchronous submission is
        # reported as queued until the worker learns it.
        assert report["accepted"] == 0
        assert report["queued"] == 1
        assert report["verified_submissions"] == 0
        assert service.drain(timeout=10)

        stored = [
            row
            for row in store.list_all(TENANT, limit=20)
            if row.verification_result_id == result_id
        ]
        assert len(stored) == 1
        record = stored[0]
        assert record.state == "verified"
        assert record.independently_verified is True
        assert record.is_reusable
        assert record.source_engagement_id == first_engagement

        recalled = service.recall_for_objective(
            record.objective,
            category=record.category,
            environment=record.environment,
            available_tools=list(record.tool_sequence),
            engagement_id=first_engagement,
        )
        assert any(
            match.record.experience_id == record.experience_id
            for match in recalled.applicable
        ), recalled.reason
        # Same tenant, different engagement: SPEC does not carry the procedure
        # across engagements.
        other_engagement = service.recall_for_objective(
            record.objective,
            category=record.category,
            environment=record.environment,
            available_tools=list(record.tool_sequence),
            engagement_id=second_engagement,
        )
        assert all(
            match.record.experience_id != record.experience_id
            for match in other_engagement.matches
        )
        assert not other_engagement.applicable

        # A second component (for example ReAct or deterministic MCP execution)
        # may observe the same persisted verification with a different action
        # identity and procedure. It must not record a second experience.
        other_view = _finding(
            contract=contract,
            result_id=result_id,
            evidence_ref=evidence_ref,
        )
        other_view["source_tool"] = "finding_verifier"
        other_view["phase"] = "cross_path"
        again = runtime.record_investigation_outcomes(
            findings=[other_view],
            objective="re-verify the same finding from another component",
            synchronous=True,
        )
        assert again.decisions[0]["relation"] == "duplicate"
        assert len(
            [
                row
                for row in store.list_all(TENANT, limit=20)
                if row.verification_result_id == result_id
            ]
        ) == 1
    finally:
        service.stop(timeout=5)
        store.close()


def test_legacy_verified_submission_key_is_recognized_and_backfilled(db_path):
    """Rows written before verification-key identity still dedupe on replay."""
    import spec.learner as learner_mod

    contract = contracts()[0]
    engagement_id = _engagement(db_path)
    result_id = "vr-legacy-1"
    evidence_ref = "/tmp/argus-proof-legacy.json"
    _verification_row(
        db_path,
        engagement_id=engagement_id,
        result_id=result_id,
        contract=contract,
        evidence_ref=evidence_ref,
    )
    store = _SQLiteSpecStore(db_path)
    service = SpecService(store, queue_size=4)
    runtime = EngagementIntelligenceRuntime(
        engagement_id,
        AdaptiveWorkflowPlanner([]),
        spec_service=service,
    )
    try:
        finding = _finding(
            contract=contract,
            result_id=result_id,
            evidence_ref=evidence_ref,
        )
        first = runtime.record_investigation_outcomes(
            findings=[finding],
            objective="legacy objective",
            synchronous=True,
        )
        assert first.decisions[0]["relation"] == "new"
        record = next(
            row
            for row in store.list_all(TENANT, limit=10)
            if row.verification_result_id == result_id
        )
        # Rewrite the row as an older build would have stored it: the legacy
        # (engagement, action, procedure_digest) key instead of the new key.
        from spec.learner import submission_key

        old_submission = learner_mod.OutcomeSubmission(
            engagement_id=record.source_engagement_id,
            action_id="legacy-action",
            category=record.category,
            objective=record.objective,
            environment=record.environment,
        )
        old_key = submission_key(old_submission, record.procedure_digest())
        record.submission_key = old_key
        store.update(record)

        replay = runtime.record_investigation_outcomes(
            findings=[finding],
            objective="legacy objective",
            synchronous=True,
        )
        assert replay.decisions[0]["relation"] == "duplicate"
        backfilled = store.get(TENANT, record.experience_id)
        assert backfilled is not None
        assert backfilled.submission_key != old_key
        assert len(
            [
                row
                for row in store.list_all(TENANT, limit=10)
                if row.verification_result_id == result_id
            ]
        ) == 1
    finally:
        service.stop(timeout=5)
        store.close()


def test_normalize_local_record_coerces_sqlite_booleans():
    from spec.verification_authority import _normalize_local_record

    record = {
        "id": "vr-1",
        "reproduced": 1,
        "supported": 0,
        "completed": 1,
        "engagement_id": "eng-1",
    }
    normalized = _normalize_local_record(record)
    assert normalized["reproduced"] is True
    assert normalized["supported"] is False
    assert normalized["completed"] is True
    assert normalized["engagement_id"] == "eng-1"
