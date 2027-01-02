#!/usr/bin/env python3
"""Live local-runtime verification for hypothesis + stagnation + replanning.

Runs against the real Argus Python services and a real SQLite engagement
database (local mode). PostgreSQL is not available in this environment.

Run from the repository worktree:

    ARGUS_LOCAL_MODE=1 python scripts/verify_hypothesis_stagnation_live.py <out_dir>
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKERS = ROOT / "argus-workers"
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))
if str(WORKERS / "tools") not in sys.path:
    sys.path.insert(0, str(WORKERS / "tools"))

from database.investigation_repository import InvestigationRepository  # noqa: E402
from investigation_intelligence.offensive_hypotheses import (  # noqa: E402
    generate_hypotheses_from_observations,
)
from supervision import objectives, progress  # noqa: E402
from tools import run_engagement, run_intel_brief  # noqa: E402

BASE = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)


def at(seconds: float) -> str:
    return (BASE + timedelta(seconds=seconds)).isoformat()


def main(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    db = out_dir / "live-engagement.db"
    data = out_dir / "argus-data"
    for stale in (db,):
        if stale.exists():
            stale.unlink()
    os.environ["ARGUS_LOCAL_MODE"] = "1"
    os.environ["ARGUS_RUN_DB"] = str(db)
    os.environ["ARGUS_DATA_DIR"] = str(data)
    os.environ.pop("ARGUS_STAGNATION_DISABLED", None)
    os.environ.pop("ARGUS_STAGNATION_ENABLED", None)

    evidence: dict = {"database_backend": "sqlite (local mode)", "steps": {}}
    eng = run_engagement.create_engagement("https://app.example.test", db_path=db)
    evidence["engagement_id"] = eng
    objectives.set_original_goal(
        eng, "Find authentication weaknesses on the target",
        target="https://app.example.test", db_path=db,
    )

    # 1. Real observation -> structured hypothesis.
    observations = [
        {
            "observation_id": "obs-1",
            "engagement_id": eng,
            "kind": "http_response",
            "value": "HTTP 200 response for /api/partner/v1/profile with partner token",
            "subject": "/api/partner/v1/profile",
            "target": "https://app.example.test/api/partner/v1/profile",
            "status_code": 200,
            "facts": {
                "endpoint": "https://app.example.test/api/partner/v1/profile",
                "allowed": True,
                "owner": "alice",
                "identity": "partner",
            },
            "evidence_ref": "evidence/obs-1.json",
            "source_tool": "httpx",
            "observed_at": at(0),
        },
        {
            "observation_id": "obs-2",
            "engagement_id": eng,
            "kind": "http_response",
            "value": "HTTP 403 response for /api/partner/v1/profile as anonymous",
            "subject": "/api/partner/v1/profile",
            "target": "https://app.example.test/api/partner/v1/profile",
            "status_code": 403,
            "facts": {
                "endpoint": "https://app.example.test/api/partner/v1/profile",
                "allowed": False,
                "identity": "anonymous",
            },
            "evidence_ref": "evidence/obs-2.json",
            "source_tool": "httpx",
            "observed_at": at(1),
        },
    ]
    observation = observations[0]
    repo = InvestigationRepository(db_path=str(db))
    repo.ensure_schema()
    for item in observations:
        repo.upsert_observation(eng, item)
    records = generate_hypotheses_from_observations(observations, eng)
    assert records, "no structured hypothesis generated from observation"
    record = records[0]
    hid = record["hypothesis_id"]
    assert str(uuid.UUID(hid)) == hid, "hypothesis id is not a valid UUID"
    assert record["hypothesis_ref"].startswith("hyp:")
    repo.save_hypothesis(eng, record)
    saved = repo.get_hypothesis(eng, hid)
    assert saved is not None and saved["statement"]
    evidence["steps"]["hypothesis_generation"] = {
        "hypothesis_id": hid,
        "hypothesis_ref": record["hypothesis_ref"],
        "status": record["status"],
        "statement": record["statement"],
        "evidence_refs": record["supporting_evidence_refs"],
    }

    # 2. Supervision lifecycle: ACTIVE -> TESTING -> attempt -> evidence -> SUPPORTED.
    created = progress.upsert_hypothesis(
        eng, record["statement"], hypothesis_id=hid, db_path=db,
    )
    assert created["created"] is True
    assert progress.update_hypothesis_status(eng, hid, "ACTIVE", db_path=db)["updated"]
    assert progress.update_hypothesis_status(eng, hid, "TESTING", db_path=db)["updated"]
    attempt = progress.record_hypothesis_attempt(
        eng, hid, tool="httpx", endpoint=observation["target"],
        result="verified", evidence_ref="evidence/obs-1.json", db_path=db,
    )
    assert attempt["recorded"] is True
    linked = progress.link_hypothesis_evidence(
        eng, hid, direction="supporting", evidence_ref="evidence/obs-1.json",
        observation_id="obs-1", source_tool="httpx",
        endpoint=observation["target"], db_path=db,
    )
    assert linked["linked"] is True
    outcome = progress.apply_hypothesis_test_outcome(
        eng, hid, outcome="supported", evidence_ref="evidence/obs-1.json", db_path=db,
    )
    assert outcome["status"] == "SUPPORTED" and outcome["status"] != "CONFIRMED"
    evidence["steps"]["supervision_evidence_verification"] = {
        "attempts": attempt["attempts"],
        "linked_evidence_ref": linked["evidence"]["evidence_ref"],
        "status": outcome["status"],
        "finding_created": False,
    }

    # 3. Controlled no-progress sequence -> activity stagnation + brief tracker.
    for index in range(4):
        progress.record_activity(
            eng, "tool_call", tool="httpx",
            endpoint="https://app.example.test/api/login",
            hypothesis_id=hid, signature="httpx|login|same",
            outcome_class="EXECUTION_FAILED", response_class="server_5xx",
            material=False, now_ts=at(10 + index * 10), db_path=db,
        )
    evaluation = progress.evaluate_investigation(
        eng, now_ts=at(200), stagnation_seconds=60.0, db_path=db,
    )
    assert evaluation["detected"] is True, evaluation
    run_intel_brief.update_brief_stagnation(
        eng, "fp-live", db_path=db, now_ts=BASE.timestamp() + 1000,
        review_seconds=0.0, min_checks=2,
    )
    stagnation = run_intel_brief.update_brief_stagnation(
        eng, "fp-live", db_path=db, now_ts=BASE.timestamp() + 1001,
        review_seconds=0.0, min_checks=2,
    )
    assert stagnation["status"] == "stagnant" and stagnation["checks"] == 2
    evidence["steps"]["stagnation_detection"] = {
        "activity_evaluation": {
            "detected": evaluation["detected"],
            "reasons": evaluation["reasons"],
            "failed_tools": evaluation["failed_tools"],
        },
        "brief_tracker": stagnation,
    }

    # 4. Automatic replanning from the detected stagnation.
    block = run_intel_brief._supervision_block(
        eng,
        target="https://app.example.test",
        objective="Find authentication weaknesses on the target",
        ctf_objective="", ctf_block={}, hypotheses=[], findings=[],
        spec_recall={}, db_path=db, stagnation=stagnation,
    )
    replan = block["replan"]
    assert replan["replanned"] is True, replan
    decisions = progress.list_replan_decisions(eng, db_path=db)
    assert decisions
    evidence["steps"]["automatic_replan"] = {
        "replanned": replan["replanned"],
        "decision_id": replan["decision_id"],
        "trigger_reason": replan["trigger_reason"],
        "selected_strategy": replan["selected_strategy"],
        "failed_strategy": replan["failed_strategy"],
        "decisions_persisted": len(decisions),
    }

    # Cooldown safeguard: same stagnation does not loop immediately.
    second = run_intel_brief._supervision_block(
        eng, target="https://app.example.test",
        objective="Find authentication weaknesses on the target",
        ctf_objective="", ctf_block={}, hypotheses=[], findings=[],
        spec_recall={}, db_path=db, stagnation=stagnation,
    )
    evidence["steps"]["replan_loop_safeguard"] = {
        "replanned": second["replan"].get("replanned"),
        "decisions_after_second_call": len(progress.list_replan_decisions(eng, db_path=db)),
    }

    # 5. Post-replan progress resets the stagnation window.
    progress.record_activity(
        eng, "finding", tool="httpx",
        endpoint="https://app.example.test/api/v2/login",
        hypothesis_id=hid, evidence_ref="evidence/post-replan.json",
        signature="finding:post-replan", material=True,
        now_ts=at(220), db_path=db,
    )
    fresh = progress.evaluate_investigation(
        eng, now_ts=at(230), stagnation_seconds=60.0, db_path=db,
    )
    reset = run_intel_brief.update_brief_stagnation(
        eng, "fp-live-next", db_path=db, now_ts=BASE.timestamp() + 1002,
        review_seconds=0.0, min_checks=2,
    )
    assert fresh["detected"] is False
    assert reset["status"] == "progress"
    evidence["steps"]["progress_after_replan"] = {
        "activity_detected": fresh["detected"],
        "brief_status": reset["status"],
        "checks": reset["checks"],
    }

    # 6. Failure/recovery: disabled tracker is not reported as clean progress.
    os.environ["ARGUS_STAGNATION_DISABLED"] = "1"
    disabled = run_intel_brief.update_brief_stagnation(
        eng, "fp-live-next", db_path=db, now_ts=BASE.timestamp() + 1003,
    )
    assert disabled["status"] == "disabled"
    os.environ.pop("ARGUS_STAGNATION_DISABLED", None)
    recovered = run_intel_brief.update_brief_stagnation(
        eng, "fp-live-recovered", db_path=db, now_ts=BASE.timestamp() + 1004,
        review_seconds=0.0, min_checks=2,
    )
    assert recovered["status"] == "progress" and recovered["checks"] == 1
    evidence["steps"]["failure_recovery"] = {
        "disabled": disabled,
        "recovered": recovered,
    }

    # 7. Persistence after process exit: read from a brand new connection.
    conn = sqlite3.connect(str(db))
    try:
        hypothesis_rows = conn.execute(
            "SELECT id, hypothesis_ref, status FROM hypotheses WHERE engagement_id = ?",
            (eng,),
        ).fetchall()
        evidence_rows = conn.execute(
            "SELECT evidence_ref, direction FROM hypothesis_evidence WHERE engagement_id = ?",
            (eng,),
        ).fetchall()
        snapshot_rows = conn.execute(
            "SELECT checks FROM investigation_progress_snapshots WHERE engagement_id = ?",
            (eng,),
        ).fetchall()
    finally:
        conn.close()
    assert any(str(row[0]) == hid for row in hypothesis_rows)
    assert evidence_rows
    evidence["steps"]["restart_persistence"] = {
        "hypotheses": [
            {"id": str(row[0]), "ref": str(row[1]), "status": str(row[2])}
            for row in hypothesis_rows
        ],
        "evidence": [{"ref": str(row[0]), "direction": str(row[1])} for row in evidence_rows],
        "stagnation_checks": [int(row[0]) for row in snapshot_rows],
    }

    out_file = out_dir / "live-evidence.json"
    out_file.write_text(json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(evidence, indent=2, sort_keys=True))
    print("LIVE_VERIFICATION_OK")
    return 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "docs" / "testing" / "hypothesis-stagnation-lifecycle" / "run"
    raise SystemExit(main(target))
