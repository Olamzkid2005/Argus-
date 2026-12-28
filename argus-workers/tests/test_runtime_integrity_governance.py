"""Regression tests for the runtime-integrity remediation (WS4-WS9).

Each test pins one defect traced from the December 28, 2026 Tarnblisset
assessment. The tests use real local SQLite stores; no network or PostgreSQL
is required.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.offensive_engine import OffensiveInvestigationEngine
from investigation_intelligence.offensive_hypotheses import (
    HypothesisDraft,
    _dedupe_drafts,
)
from supervision import objectives
from tools.ctf_ledger import apply_updates
from tools.run_engagement import create_engagement
from tools.run_intel_brief import _spec_recall_block


def test_ws4_lease_recovery_at_graph_sync_bound_is_terminal(tmp_path):
    """A crashed worker at the attempt ceiling must not get a free retry."""
    base = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    now = {"value": base}
    repo = InvestigationRepository(db_path=str(tmp_path / "graph.db"))
    engagement_id = "eng-ws4"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=["alice", "bob"],
        context={},
        canonical_graph=object(),
        clock=lambda: now["value"],
        auto_recover=False,
        graph_sync_max_attempts=3,
    )
    repo.mark_graph_sync_pending(
        engagement_id, "observation", "missing-entity", now=base
    )
    # Two workers claim and crash without finishing, leaving expired leases.
    assert len(
        repo.claim_due_graph_sync(
            engagement_id, now=base, lease_owner="crashed", lease_seconds=1.0
        )
    ) == 1
    second = base + timedelta(seconds=5)
    assert len(
        repo.claim_due_graph_sync(
            engagement_id, now=second, lease_owner="crashed", lease_seconds=1.0
        )
    ) == 1
    row = repo.get_graph_sync(engagement_id, "observation", "missing-entity")
    assert row is not None and row["attempts"] == 2

    now["value"] = second + timedelta(seconds=5)
    result = engine.process_due_graph_sync()

    assert result["exhausted"] == 1
    assert result["synced"] == 0
    row = repo.get_graph_sync(engagement_id, "observation", "missing-entity")
    assert row is not None
    assert row["status"] == "failed"
    assert row["next_retry_at"] is None


def test_ws5_changed_flag_proof_updates_verified_objective(tmp_path):
    """A corrected flag capture must not leave a stale verified objective."""
    db = tmp_path / "ctf.db"
    engagement_id = create_engagement("https://lab.example.test", db_path=db)
    objective = "Capture 1 CTF flag"
    objectives.set_original_goal(
        engagement_id, objective, target="https://lab.example.test", db_path=db
    )
    apply_updates(
        engagement_id,
        objective=objective,
        flags_total=1,
        flag_format="BBCTF{...}",
        flag_updates=[
            {
                "flag_id": "flag-1",
                "status": "captured",
                "value": "BBCTF{old-value}",
                "evidence_ref": "evidence/old.txt",
            }
        ],
        db_path=db,
    )
    flag_objective = next(
        item
        for item in objectives.list_objectives(
            engagement_id, kind="ctf_flag", db_path=db
        )
        if item.get("flag_id") == "flag-1"
    )
    assert flag_objective["status"] == "verified"
    assert flag_objective["flag_value"] == "BBCTF{old-value}"

    apply_updates(
        engagement_id,
        flag_updates=[
            {
                "flag_id": "flag-1",
                "status": "captured",
                "value": "BBCTF{new-value}",
                "evidence_ref": "evidence/new.txt",
            }
        ],
        db_path=db,
    )

    updated = next(
        item
        for item in objectives.list_objectives(
            engagement_id, kind="ctf_flag", db_path=db
        )
        if item.get("flag_id") == "flag-1"
    )
    assert updated["status"] == "verified"
    assert updated["flag_value"] == "BBCTF{new-value}"
    assert "evidence/new.txt" in updated["evidence_refs"]
    audit = objectives.objective_audit(engagement_id, db_path=db)
    assert audit["ctf"]["consistent"] is True, audit

    # Re-seeding an unchanged ledger must not re-verify or re-emit the proof.
    def verified_event_count() -> int:
        conn = sqlite3.connect(str(db))
        try:
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM supervision_events "
                    "WHERE engagement_id = ? AND event_type = 'objective.verified'",
                    (engagement_id,),
                ).fetchone()[0]
            )
        finally:
            conn.close()

    before = verified_event_count()
    objectives.seed_ctf_objectives(engagement_id, db_path=db)
    assert verified_event_count() == before


def test_ws6_local_recall_without_tenant_fails_closed(tmp_path, monkeypatch):
    """Local SPEC recall must refuse, not fall through to the default store."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    db = tmp_path / "brief.db"
    engagement_id = create_engagement("https://lab.example.test", db_path=db)
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            "UPDATE engagements SET org_id = ? WHERE id = ?",
            ("", engagement_id),
        )
        conn.commit()
    finally:
        conn.close()

    result = _spec_recall_block(
        engagement_id,
        objective="test access control",
        target="https://lab.example.test",
        db_path=db,
    )

    assert result["available"] is False
    assert "no owning tenant" in result["reason"]
    assert result["packet"] == ""


def test_ws7_duplicate_hypothesis_drafts_merge_evidence():
    """Same-question drafts merge support instead of dropping the second."""
    first = HypothesisDraft(
        statement="Users may read another user's record.",
        security_question="Can a user read another user's record?",
        suspected_behavior="Object-level authorization bypass",
        explanation="First observation showed a mismatch.",
        target_entities=("https://lab.example.test/records/1",),
        source_observation_ids=("obs-1",),
        supporting_evidence_refs=("evidence/obs-1.json",),
        supporting_criteria=("B returns A's record",),
        disconfirming_criteria=("B receives 403",),
        confidence=0.4,
        family="authorization_differential",
    )
    second = HypothesisDraft(
        statement="Same question with stronger evidence.",
        security_question="Can a user read another user's record?",
        suspected_behavior="Object-level authorization bypass",
        explanation="Second observation confirmed the mismatch.",
        target_entities=("https://lab.example.test/records/1",),
        source_observation_ids=("obs-2",),
        supporting_evidence_refs=("evidence/obs-2.json",),
        supporting_criteria=("B returns record 1 on second identity",),
        disconfirming_criteria=("B receives 404",),
        uncertainty="Needs a negative control.",
        confidence=0.8,
        family="authorization_differential",
    )

    merged = _dedupe_drafts([first, second])

    assert len(merged) == 1
    record = merged[0]
    assert record.source_observation_ids == ("obs-1", "obs-2")
    assert record.supporting_evidence_refs == (
        "evidence/obs-1.json",
        "evidence/obs-2.json",
    )
    assert record.supporting_criteria == (
        "B returns A's record",
        "B returns record 1 on second identity",
    )
    assert record.disconfirming_criteria == (
        "B receives 403",
        "B receives 404",
    )
    assert record.confidence == 0.8
    assert record.uncertainty == "Needs a negative control."


def test_ws9_blocked_finalization_clears_stale_completed_at(tmp_path):
    """A completed engagement that fails a later audit must not keep completed_at."""
    db = tmp_path / "complete.db"
    engagement_id = create_engagement("https://lab.example.test", db_path=db)
    objective = "Capture 1 CTF flag"
    objectives.set_original_goal(
        engagement_id, objective, target="https://lab.example.test", db_path=db
    )
    apply_updates(
        engagement_id,
        objective=objective,
        flags_total=1,
        flag_format="BBCTF{...}",
        flag_updates=[
            {
                "flag_id": "flag-1",
                "status": "captured",
                "value": "BBCTF{value}",
                "evidence_ref": "evidence/flag-1.txt",
            }
        ],
        db_path=db,
    )
    done = objectives.finalize_engagement(engagement_id, db_path=db)
    assert done["completed"] is True, done
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT status, completed_at FROM engagements WHERE id = ?",
            (engagement_id,),
        ).fetchone()
    finally:
        conn.close()
    assert row["status"] == "completed"
    assert row["completed_at"]

    # The ledger no longer supports the capture, so the objective audit fails.
    apply_updates(
        engagement_id,
        flag_updates=[
            {"flag_id": "flag-1", "status": "in_progress", "note": "retracted"}
        ],
        db_path=db,
    )
    blocked = objectives.finalize_engagement(engagement_id, db_path=db)
    assert blocked["completed"] is False, blocked

    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT status, completed_at FROM engagements WHERE id = ?",
            (engagement_id,),
        ).fetchone()
    finally:
        conn.close()
    assert row["status"] != "completed"
    assert row["completed_at"] is None
