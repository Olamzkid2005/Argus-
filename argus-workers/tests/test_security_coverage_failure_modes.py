"""Phase 9 failure-mode and bounty accounting contracts."""

from __future__ import annotations

import pytest

from security_coverage.agentic_failure_modes import (
    FAILURE_MODES,
    build_failure_mode_report,
)
from security_coverage.bounty import BountyOutcome, BountyStore, _SQLiteBountyStore


def test_six_failure_modes_are_reported_with_honest_support():
    report = build_failure_mode_report()
    assert {mode["mode_id"] for mode in report["modes"]} == {
        "memory",
        "hallucinations",
        "tool_use",
        "anchoring",
        "automation_bias",
        "loops",
    }
    assert report["note"].startswith("Failure-mode support is descriptive")
    for mode in report["modes"]:
        assert mode["aggregate_support"] in {"supported", "partial", "unsupported"}
        for control in mode["controls"]:
            assert control["location"]
            if control["support"] == "unsupported":
                assert mode["aggregate_support"] == "unsupported"


def test_browser_proof_ingestion_is_a_supported_control():
    automation = next(m for m in FAILURE_MODES if m.mode_id == "automation_bias")
    assert automation.support == "supported"
    assert not any(control.support == "unsupported" for control in automation.controls)
    assert any(
        control.name == "Browser proof ingestion" and control.support == "supported"
        for control in automation.controls
    )


def test_bounty_unsubmitted_is_not_paid():
    outcome = BountyOutcome(
        engagement_id="ENG-1",
        finding_id="F-1",
        platform="hackerone",
        status="unsubmitted",
    )
    assert outcome.to_dict()["status"] == "unsubmitted"


def test_bounty_paid_requires_external_submission_and_outcome():
    with pytest.raises(ValueError):
        BountyOutcome(
            engagement_id="ENG-1",
            finding_id="F-1",
            platform="hackerone",
            status="paid",
            submission_ref="H1-123",
        )
    with pytest.raises(ValueError):
        BountyOutcome(
            engagement_id="ENG-1",
            finding_id="F-1",
            platform="hackerone",
            status="paid",
            outcome_ref="H1-123-paid",
        )


def test_bounty_store_persists_explicit_paid_outcome(tmp_path):
    store = BountyStore(_SQLiteBountyStore(str(tmp_path / "bounty.db")))
    store.record(
        BountyOutcome(
            engagement_id="ENG-1",
            finding_id="F-1",
            platform="hackerone",
            status="submitted",
            submission_ref="H1-123",
        )
    )
    store.record(
        BountyOutcome(
            engagement_id="ENG-1",
            finding_id="F-1",
            platform="hackerone",
            status="paid",
            submission_ref="H1-123",
            outcome_ref="H1-123-paid",
        )
    )
    rows = store.for_engagement("ENG-1")
    assert len(rows) == 1
    assert rows[0]["status"] == "paid"
    assert rows[0]["submission_ref"] == "H1-123"
    assert rows[0]["outcome_ref"] == "H1-123-paid"
    store.close()
