"""Evidence-gated memory at the model-context boundary (Phase 3 P3-1..P3-3)."""

from __future__ import annotations

from dataclasses import replace

import pytest

from agent.continuity_compactor import get_snapshot_store
from agent.continuity_context import (
    ContextReconstructor,
    MemoryContextUnavailable,
)
from agent.continuity_memory import EngagementMemory, ReconstructionResult
from agent.continuity_repository import get_continuity_journal
from agent.continuity_session import ContinuitySession, resolve_identity
from agent.memory_invalidation import (
    ENTRY_FINDING,
    InvalidationDecision,
    InvalidationReport,
)
from tools.effective_scope import SOURCE_ENVIRONMENT, EffectiveScope


def _memory_with_finding(finding_id: str = "f-1") -> EngagementMemory:
    memory = EngagementMemory(engagement_id="ENG-memory-gate", continuity_id="RUN-1")
    memory.findings = [
        {
            "finding_id": finding_id,
            "title": "stale SQL injection",
            "endpoint": "https://api.test/item?id=1",
            "sequence": 1,
            "confirmed": True,
            "verification_status": "CONFIRMED",
            "proof_status": "reproduced",
            "evidence_refs": ["evidence:1"],
        }
    ]
    memory.covered_through_sequence = 1
    return memory


def _result(memory: EngagementMemory) -> ReconstructionResult:
    return ReconstructionResult(
        memory=memory,
        from_sequence=0,
        high_water_mark=memory.covered_through_sequence,
        events_applied=memory.covered_through_sequence,
        incomplete=False,
    )


def _invalidated_report(memory: EngagementMemory) -> InvalidationReport:
    return InvalidationReport(
        engagement_id=memory.engagement_id,
        policy_fingerprint="policy-fp",
        inspection_complete=True,
        decisions=[
            InvalidationDecision(
                kind=ENTRY_FINDING,
                key="id:f-1",
                state="invalidated",
                reason="disproved",
                detail="a later verification did not reproduce it",
                sequence=1,
                finding_id="f-1",
            )
        ],
    )


class TestFilteredRendering:
    def test_invalidated_finding_is_not_rendered(self):
        memory = _memory_with_finding()
        packet = ContextReconstructor().render(
            _result(memory),
            invalidations=_invalidated_report(memory),
            require_filtered=True,
        )
        assert "stale SQL injection" not in packet
        assert "INVALIDATED MEMORY" in packet

    def test_require_filtered_without_a_report_raises(self):
        with pytest.raises(MemoryContextUnavailable):
            ContextReconstructor().render(
                _result(_memory_with_finding()),
                invalidations=None,
                require_filtered=True,
            )

    def test_incomplete_report_is_refused(self):
        memory = _memory_with_finding()
        report = _invalidated_report(memory)
        report.inspection_complete = False
        with pytest.raises(MemoryContextUnavailable):
            ContextReconstructor().render(
                _result(memory), invalidations=report, require_filtered=True
            )

    def test_filtered_usable_memory_has_no_invalidated_entry(self):
        memory = _memory_with_finding()
        usable = _invalidated_report(memory).usable_memory(memory)
        assert usable.findings == []


class TestSnapshotIntegrity:
    @pytest.fixture()
    def session(self, tmp_path):
        db_path = tmp_path / "continuity.db"
        journal = get_continuity_journal(str(db_path), force_backend="sqlite")
        store = get_snapshot_store(str(db_path), force_backend="sqlite")
        identity = resolve_identity("ENG-snapshot-gate", "RUN-1")
        scope = EffectiveScope(
            engagement_id="ENG-snapshot-gate",
            policy="test",
            source=SOURCE_ENVIRONMENT,
            scope={"authorized_domains": ["api.test"]},
            fingerprint="fp-test",
        )
        session = ContinuitySession(
            identity, journal, store, scope=scope
        )
        session.record_start(
            objective="assess",
            phase="recon",
            target="https://api.test",
            session_id="session-1",
        )
        return session

    def test_snapshot_that_differs_from_the_journal_is_rejected(self, session):
        first = session.compactor.compact(
            session.identity.engagement_id, force=True
        )
        snapshot = first.snapshot
        tampered_memory = dict(snapshot.memory)
        tampered_memory["findings"] = [
            {
                "finding_id": "invented",
                "title": "not in the journal",
                "sequence": 1,
                "confirmed": True,
            }
        ]
        tampered = replace(snapshot, memory=tampered_memory)
        ok, problems = session.compactor.verify_snapshot(tampered)
        assert ok is False
        assert any("differs" in p or "missing" in p for p in problems)

    def test_recovery_does_not_trust_a_tampered_snapshot(self, session, monkeypatch):
        first = session.compactor.compact(
            session.identity.engagement_id, force=True
        )
        tampered = replace(
            first.snapshot,
            memory={
                **first.snapshot.memory,
                "findings": [
                    {
                        "finding_id": "invented",
                        "title": "not in the journal",
                        "sequence": 1,
                        "confirmed": True,
                    }
                ],
            },
        )
        monkeypatch.setattr(
            session.snapshot_store, "latest", lambda engagement_id: tampered
        )
        outcome = session.recover()
        assert outcome.snapshot_verified is False
        assert outcome.snapshot_problems
        # Recovery came from the journal, not from the rejected projection.
        assert outcome.recovered is True
        assert outcome.result is not None
        assert outcome.result.covered_through_sequence >= 1

    def test_valid_snapshot_is_accepted(self, session):
        first = session.compactor.compact(
            session.identity.engagement_id, force=True
        )
        ok, problems = session.compactor.verify_snapshot(first.snapshot)
        assert ok is True, problems


def test_recovery_exposes_a_filtered_packet_only():
    """A resumed session must not expose raw memory when invalidation fails."""
    from agent.continuity_session import RecoveryOutcome

    outcome = RecoveryOutcome(
        identity=resolve_identity("ENG-memory-gate", "RUN-1"),
        recovered=True,
        incomplete=False,
        reason="ready",
        memory=_memory_with_finding(),
        result=None,
        scope=EffectiveScope(
            engagement_id="ENG-memory-gate",
            policy="test",
            source=SOURCE_ENVIRONMENT,
            fingerprint="fp-test",
        ),
        authorization_ok=True,
        authorization_reason="authorization unchanged",
        usable_memory=None,
        memory_context=None,
        invalidation_complete=False,
    )
    assert outcome.memory_context is None
    assert outcome.usable_memory is None
    assert outcome.to_dict()["memory_context_available"] is False
