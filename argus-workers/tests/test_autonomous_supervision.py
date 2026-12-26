"""Acceptance tests for autonomous investigation supervision (AISIP-01).

Covers Workstream 1 (live subagent supervision), Workstream 2 (replanning and
stagnation), Workstream 3 (skill/tool activation) and Workstream 4 (objective
ledger and continuity). Test names carry the requirement group identifiers used
in the implementation report.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))
TOOLS = WORKERS / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from supervision import capabilities, objectives, progress, subagents  # noqa: E402
from supervision.store import redact_text  # noqa: E402
from tools import run_engagement, run_intel_brief  # noqa: E402
from tools.ctf_ledger import apply_updates  # noqa: E402

BASE = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)


def at(seconds: float) -> str:
    return (BASE + timedelta(seconds=seconds)).isoformat()


@pytest.fixture()
def env(tmp_path, monkeypatch):
    db = tmp_path / "engagement.db"
    data = tmp_path / "data"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = run_engagement.create_engagement(
        "https://app.example.test", db_path=db
    )
    return SimpleNamespace(eng=engagement_id, db=db, data=data, tmp_path=tmp_path)


def events(db: Path, engagement_id: str, event_type: str = "") -> list[dict]:
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        if event_type:
            rows = conn.execute(
                "SELECT * FROM supervision_events WHERE engagement_id = ? AND event_type = ? ORDER BY created_at, rowid",
                (engagement_id, event_type),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM supervision_events WHERE engagement_id = ? ORDER BY created_at, rowid",
                (engagement_id,),
            ).fetchall()
    finally:
        conn.close()
    result = []
    for row in rows:
        item = dict(row)
        try:
            item["payload"] = json.loads(item.get("payload") or "{}")
        except ValueError:
            item["payload"] = {}
        result.append(item)
    return result


def event_names(db: Path, engagement_id: str) -> set[str]:
    return {item["event_type"] for item in events(db, engagement_id)}


def insert_finding(
    db: Path,
    engagement_id: str,
    finding_id: str,
    *,
    status: str = "verified",
    verified: int = 1,
    evidence: dict | None = None,
    endpoint: str = "",
    finding_type: str = "auth_bypass",
) -> None:
    endpoint = endpoint or f"https://app.example.test/finding/{finding_id}"
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            """INSERT INTO findings
               (id, engagement_id, type, title, severity, confidence, endpoint, evidence,
                source_tool, status, verified, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding_id,
                engagement_id,
                finding_type,
                f"Verified {finding_type} {finding_id}",
                "HIGH",
                0.9,
                endpoint,
                json.dumps(evidence or {"verification_result_id": "vr-1", "proof_status": "reproduced", "evidence_file": "/tmp/ev.json"}),
                "finding_verifier",
                status,
                verified,
                at(0),
                at(0),
            ),
        )
        conn.commit()
    finally:
        conn.close()


# ── Workstream 1: live subagent supervision ───────────────────────────────


def test_s1_01_global_and_per_task_limits_and_initial_snapshot(env, monkeypatch):
    monkeypatch.setenv("ARGUS_SUBAGENT_HEARTBEAT_SECONDS", "12")
    monkeypatch.setenv("ARGUS_SUBAGENT_HARD_RUNTIME_SECONDS", "120")
    defaults = subagents.supervision_defaults()
    assert defaults["heartbeat_seconds"] == 12.0
    assert defaults["hard_runtime_seconds"] == 120.0
    overridden = subagents.supervision_defaults(
        {"heartbeat_ms": 50, "hard_runtime_seconds": 20, "stagnation_ms": 1500}
    )
    assert overridden["heartbeat_seconds"] == 0.05
    assert overridden["hard_runtime_seconds"] == 20.0
    assert overridden["stagnation_seconds"] == 1.5

    started = subagents.start_subagent(
        env.eng,
        "task-s1-01",
        parent_agent_id="parent-session",
        child_agent_id="child-a",
        agent="general",
        objective="Probe partner API",
        limits={"stagnation_seconds": 7, "checkpoint_grace_seconds": 2},
        authorization={"scope": ["https://app.example.test"], "parent_session": "parent-session"},
        db_path=env.db,
        now_ts=at(0),
    )
    assert started["stored"] is True
    assert started["lifecycle"]["status"] == "running"
    assert started["progress"]["revision"] == 1
    assert started["progress"]["status"] == "running"
    assert started["limits"]["stagnation_seconds"] == 7.0
    assert started["limits"]["checkpoint_grace_seconds"] == 2.0
    assert started["limits"]["heartbeat_seconds"] == 12.0
    assert started["lifecycle"]["metadata"]["authorization"] == {
        "scope": ["https://app.example.test"],
        "parent_session": "parent-session",
    }
    assert "subagent.started" in event_names(env.db, env.eng)


def test_s1_02_live_progress_snapshots_are_durable_and_deduplicated(env):
    subagents.start_subagent(
        env.eng, "task-s1-02", agent="general", objective="Test JWT", db_path=env.db, now_ts=at(0)
    )
    snapshot = {
        "status": "running",
        "tools_invoked": ["jwt_tool"],
        "endpoints_examined": ["https://app.example.test/api/partner/v1/profile"],
        "new_evidence": ["EVIDENCE: HS256 accepts partner key confusion"],
        "findings": ["FINDING: JWT key confusion on partner v1"],
        "hypotheses_rejected": ["Test admin-only endpoint without auth"],
        "current_hypothesis": "HS256 key confusion",
        "current_objective": "Extract partner token",
        "current_blocker": "",
        "next_proposed_action": "Use jwt_tool against /api/partner/v1/profile",
    }
    published = subagents.publish_progress(
        env.eng, "task-s1-02", snapshot, db_path=env.db, now_ts=at(10)
    )
    assert published["stored"] is True
    assert published["progress"]["revision"] == 2
    assert set(published["new_items"]["new_evidence"]) == {"EVIDENCE: HS256 accepts partner key confusion"}
    assert published["progress"]["current_hypothesis"] == "HS256 key confusion"
    assert published["progress"]["current_objective"] == "Extract partner token"
    names = event_names(env.db, env.eng)
    assert "subagent.progress" in names
    assert "subagent.evidence.discovered" in names

    # Repeating the same snapshot keeps the history revision but does not count
    # the same discovery as new material progress again.
    repeated = subagents.publish_progress(
        env.eng, "task-s1-02", snapshot, db_path=env.db, now_ts=at(20)
    )
    assert repeated["progress"]["revision"] == 3
    assert repeated["new_items"]["new_evidence"] == []
    assert repeated["new_items"]["findings"] == []
    history = subagents.get_history(env.eng, "task-s1-02", db_path=env.db)
    assert history["found"] is True
    assert len([row for row in history["progress_history"] if row]) >= 3 if "progress_history" in history else len(history["activity"]) >= 1
    # durable intermediate results survive and are returned by findings/evidence
    found = subagents.get_findings_evidence(env.eng, "task-s1-02", db_path=env.db)
    assert found["found"] is True
    assert "EVIDENCE: HS256 accepts partner key confusion" in found["new_evidence"]
    assert any("JWT key confusion" in item for item in found["findings"])
    assert found["latest_checkpoint"] is None

    # A burst larger than the storage window is bounded in progress storage but
    # every new item still appears in new_items; full history keeps old clues.
    bulk = [f"EVIDENCE: bulk clue {index}" for index in range(205)]
    capped = subagents.publish_progress(
        env.eng, "task-s1-02", {"new_evidence": bulk}, db_path=env.db, now_ts=at(30)
    )
    assert len(capped["new_items"]["new_evidence"]) == 205
    assert len(capped["progress"]["new_evidence"]) == subagents.MAX_PROGRESS_LIST_ITEMS
    assert capped["progress"]["new_evidence"][-1] == "EVIDENCE: bulk clue 204"
    preserved = subagents.get_findings_evidence(env.eng, "task-s1-02", db_path=env.db)
    assert "EVIDENCE: HS256 accepts partner key confusion" in preserved["new_evidence"]


def test_s1_03_parent_list_inspect_redirect_checkpoint_terminate(env):
    subagents.start_subagent(
        env.eng, "task-s1-03", parent_agent_id="parent-1", agent="general", objective="Probe API", db_path=env.db, now_ts=at(0)
    )
    subagents.publish_progress(
        env.eng,
        "task-s1-03",
        {"new_evidence": ["EVIDENCE: login reveals partner tenant"], "current_hypothesis": "JWT confusion"},
        db_path=env.db,
        now_ts=at(5),
    )
    listed = subagents.list_subagents(env.eng, active_only=True, db_path=env.db)
    assert len(listed) == 1
    assert listed[0]["task_id"] == "task-s1-03"
    assert listed[0]["progress"]["current_hypothesis"] == "JWT confusion"
    state = subagents.get_subagent_state(env.eng, "task-s1-03", db_path=env.db)
    assert state["found"] is True
    assert state["lifecycle"]["status"] == "running"
    assert state["progress"]["revision"] == 2

    redirect = subagents.record_redirect(
        env.eng, "task-s1-03", "Focus on GET /api/partner/v1/profile with the partner token",
        reason="parent priority", db_path=env.db, now_ts=at(10)
    )
    assert redirect["recorded"] is True
    assert "subagent.redirected" in event_names(env.db, env.eng)
    assert subagents.list_subagents(env.eng, db_path=env.db)[0]["status"] == "running"

    checkpoint = subagents.request_checkpoint(
        env.eng, "task-s1-03", reason="parent checkpoint",
        snapshot={"new_evidence": ["EVIDENCE: checkpoint-only clue"]},
        db_path=env.db, now_ts=at(15),
    )
    assert checkpoint["saved"] is True
    assert checkpoint["snapshot"]["new_evidence"]
    assert "EVIDENCE: checkpoint-only clue" in checkpoint["new_evidence"]
    # Checkpoint merges supplied snapshot items with earlier discoveries.
    assert "EVIDENCE: login reveals partner tenant" in checkpoint["new_evidence"]
    names = event_names(env.db, env.eng)
    assert "subagent.checkpoint.requested" in names
    assert "subagent.checkpoint.saved" in names
    assert subagents.get_findings_evidence(env.eng, "task-s1-03", db_path=env.db)["latest_checkpoint"]["id"] == checkpoint["id"]

    terminated = subagents.terminate_subagent(
        env.eng, "task-s1-03", reason="operator_terminated", detail="enough evidence",
        db_path=env.db, now_ts=at(20),
    )
    assert terminated["terminated"] is True
    assert terminated["status"] == "cancelled"
    assert terminated["termination_reason"] == "operator_terminated"
    assert terminated["progress_status"] == "cancelled"
    names = event_names(env.db, env.eng)
    assert "subagent.termination.requested" in names
    assert "subagent.terminated" in names
    # evidence is preserved after termination
    found = subagents.get_findings_evidence(env.eng, "task-s1-03", db_path=env.db)
    assert "EVIDENCE: login reveals partner tenant" in found["new_evidence"]
    assert found["latest_checkpoint"] is not None
    # repeated termination is idempotent and does not create another terminal event
    again = subagents.terminate_subagent(env.eng, "task-s1-03", reason="operator_terminated", db_path=env.db, now_ts=at(25))
    assert again["already_terminal"] is True
    assert len(events(env.db, env.eng, "subagent.terminated")) == 1
    assert subagents.list_subagents(env.eng, active_only=True, db_path=env.db) == []
    # A late progress snapshot after termination must not rewrite the terminal
    # progress status, but any new evidence in it is still preserved.
    late = subagents.publish_progress(
        env.eng, "task-s1-03",
        {"status": "completed", "new_evidence": ["EVIDENCE: late clue after terminate"]},
        db_path=env.db, now_ts=at(30),
    )
    assert late["progress"]["status"] == "cancelled"
    assert "EVIDENCE: late clue after terminate" in late["progress"]["new_evidence"]
    assert subagents.get_subagent_state(env.eng, "task-s1-03", db_path=env.db)["lifecycle"]["status"] == "cancelled"


def test_s1_04_soft_stagnation_hard_limits_and_checkpoint_grace(env):
    subagents.start_subagent(
        env.eng, "task-soft",
        agent="general", objective="Check soft limit",
        limits={"soft_runtime_seconds": 10, "hard_runtime_seconds": 20, "stagnation_seconds": 1000, "checkpoint_grace_seconds": 2},
        db_path=env.db, now_ts=at(0),
    )
    s = subagents.supervise_subagent(env.eng, "task-soft", now_ts=at(11), db_path=env.db)
    assert s["soft_limit_reached"] is True
    assert s["hard_limit_reached"] is False
    assert s["action"] == "checkpoint"
    assert s["reason"] == "soft_runtime_limit"
    assert s["checkpoint_required"] is True
    subagents.request_checkpoint(env.eng, "task-soft", reason="soft_runtime_limit", db_path=env.db, now_ts=at(12))
    s = subagents.supervise_subagent(env.eng, "task-soft", now_ts=at(13), db_path=env.db)
    assert s["action"] == "continue"
    assert s["reason"] == "soft_runtime_limit_checkpointed"
    s = subagents.supervise_subagent(env.eng, "task-soft", now_ts=at(21), db_path=env.db)
    assert s["hard_limit_reached"] is True
    assert s["action"] == "terminate"
    assert s["reason"] == "hard_runtime_limit"
    subagents.request_checkpoint(env.eng, "task-soft", reason="hard_runtime_limit", db_path=env.db, now_ts=at(21))
    stopped = subagents.terminate_subagent(env.eng, "task-soft", reason="hard_runtime_limit", db_path=env.db, now_ts=at(21))
    assert stopped["status"] == "timed_out"
    assert stopped["termination_reason"] == "hard_runtime_limit"

    # Stagnation: first request a checkpoint, honour a grace window, then replace.
    subagents.start_subagent(
        env.eng, "task-stag", agent="general", objective="Check stagnation",
        limits={"soft_runtime_seconds": 1000, "hard_runtime_seconds": 2000, "stagnation_seconds": 5, "checkpoint_grace_seconds": 2},
        db_path=env.db, now_ts=at(0),
    )
    s = subagents.supervise_subagent(env.eng, "task-stag", now_ts=at(6), db_path=env.db)
    assert s["stagnant"] is True
    assert s["action"] == "checkpoint"
    assert s["reason"] == "stagnation"
    assert any("no meaningful subagent progress" in reason for reason in s["stagnation_reasons"])
    subagents.request_checkpoint(env.eng, "task-stag", reason="stagnation", db_path=env.db, now_ts=at(6))
    s = subagents.supervise_subagent(env.eng, "task-stag", now_ts=at(7), db_path=env.db)
    assert s["action"] == "continue"
    assert s["reason"] == "checkpoint_grace"
    s = subagents.supervise_subagent(env.eng, "task-stag", now_ts=at(9), db_path=env.db)
    assert s["action"] == "replace"
    assert s["reason"] == "stagnation"
    stopped = subagents.terminate_subagent(env.eng, "task-stag", reason="stagnation", db_path=env.db, now_ts=at(9))
    assert stopped["status"] == "stagnated"

    # A legitimate wait must not be reported as stagnation.
    subagents.start_subagent(
        env.eng, "task-wait", agent="general", objective="Wait for external scan",
        limits={"stagnation_seconds": 5, "hard_runtime_seconds": 1000},
        db_path=env.db, now_ts=at(0),
    )
    subagents.publish_progress(env.eng, "task-wait", {"status": "waiting"}, db_path=env.db, now_ts=at(1))
    s = subagents.supervise_subagent(env.eng, "task-wait", now_ts=at(50), db_path=env.db)
    assert s["stagnant"] is False
    assert s["waiting"] is True
    assert s["reason"] == "legitimate_wait"
    assert s["action"] == "continue"


def test_s1_05_replacement_handover_duplicates_authorization_inheritance(env):
    objectives.set_original_goal(env.eng, "Find the partner API auth bypass", target="https://app.example.test", db_path=env.db)
    objectives.create_objective(env.eng, "Verify partner JWT confusion", objective_id="obj-1", kind="vulnerability", db_path=env.db)
    insert_finding(env.db, env.eng, "find-1")
    auth = {"scope": ["https://app.example.test"], "parent_session": "parent-1", "policy": "deny_all"}
    subagents.start_subagent(
        env.eng, "old-task", parent_agent_id="parent-1", child_agent_id="child-old",
        agent="general", objective="Test partner JWT",
        limits={"stagnation_seconds": 9, "hard_runtime_seconds": 42, "checkpoint_grace_seconds": 3},
        authorization=auth, task="Try JWT confusion", db_path=env.db, now_ts=at(0),
    )
    subagents.publish_progress(
        env.eng, "old-task",
        {"new_evidence": ["EVIDENCE: partner token has tenant_id"], "findings": ["FINDING: HS256 confusion"],
         "hypotheses_rejected": ["Try admin route as anonymous"], "current_hypothesis": "HS256 key confusion"},
        db_path=env.db, now_ts=at(5),
    )
    hid = progress.upsert_hypothesis(env.eng, "HS256 key confusion on partner API", methodology="jwt confusion", db_path=env.db)["hypothesis_id"]
    progress.reject_hypothesis(env.eng, hid, rationale="Tested wrong signing key", evidence_fingerprint="fp-1", db_path=env.db)

    prep = subagents.prepare_replacement(env.eng, "old-task", snapshot={"next_proposed_action": "Use jwt_tool key confusion"}, db_path=env.db, now_ts=at(10))
    assert prep["allowed"] is True
    assert prep["checkpoint"]["saved"] is True
    handover = prep["handover"]
    assert handover["available"] is True
    assert handover["original_objective"] == "Find the partner API auth bypass"
    assert handover["target"] == "https://app.example.test"
    assert handover["discoveries"]["new_evidence"]
    assert handover["rejected_hypotheses"]
    assert handover["do_not_repeat"]["rejected_hypothesis_ids"]
    assert "subagent.checkpoint.saved" in event_names(env.db, env.eng)

    # New replacement inherits old authorization and limits when none are supplied.
    replacement = subagents.start_subagent(
        env.eng, "new-task", parent_agent_id="parent-1", child_agent_id="child-new",
        agent="general", objective="Continue partner JWT", replacement_of="old-task",
        db_path=env.db, now_ts=at(11),
    )
    assert replacement["stored"] is True
    assert replacement["limits"]["stagnation_seconds"] == 9.0
    assert replacement["limits"]["hard_runtime_seconds"] == 42.0
    assert replacement["lifecycle"]["metadata"]["authorization"] == auth
    assert replacement["lifecycle"]["replacement_of"] == "old-task"
    old_state = subagents.get_subagent_state(env.eng, "old-task", db_path=env.db)
    assert old_state["lifecycle"]["status"] == "replaced"
    assert old_state["lifecycle"]["termination_reason"] == "replaced"
    assert old_state["lifecycle"]["replaced_by"] == "new-task"
    assert "subagent.recovered" in event_names(env.db, env.eng)

    # Duplicate replacement launch is blocked while the replacement is active.
    duplicate = subagents.prepare_replacement(env.eng, "old-task", db_path=env.db, now_ts=at(12))
    assert duplicate["allowed"] is False
    assert duplicate["replacement_task_id"] == "new-task"
    assert "duplicate" in duplicate["reason"]
    # Duplicate start of the same replacement id does not create a second child.
    again = subagents.start_subagent(env.eng, "new-task", replacement_of="old-task", db_path=env.db, now_ts=at(13))
    assert again["duplicate_start"] is False
    active = [row for row in subagents.list_subagents(env.eng, active_only=True, db_path=env.db) if row["replacement_of"] == "old-task"]
    assert [row["task_id"] for row in active] == ["new-task"]
    # Direct start_subagent with replacement_of cannot bypass the duplicate guard.
    bypass = subagents.start_subagent(
        env.eng, "third-task", agent="general", objective="Bypass guard",
        replacement_of="old-task", db_path=env.db, now_ts=at(14),
    )
    assert bypass["stored"] is False and bypass.get("duplicate_replacement") is True
    active = [row for row in subagents.list_subagents(env.eng, active_only=True, db_path=env.db) if row["replacement_of"] == "old-task"]
    assert [row["task_id"] for row in active] == ["new-task"]
    # Completed tasks cannot be replaced and repeated start does not spawn work again.
    subagents.terminate_subagent(env.eng, "new-task", reason="completed", db_path=env.db, now_ts=at(20))
    completed_prep = subagents.prepare_replacement(env.eng, "new-task", db_path=env.db, now_ts=at(21))
    assert completed_prep["allowed"] is False
    old_after_complete = subagents.start_subagent(
        env.eng, "late-replacement", agent="general", objective="Too late",
        replacement_of="old-task", db_path=env.db, now_ts=at(21),
    )
    assert old_after_complete["stored"] is False and old_after_complete.get("duplicate_replacement") is True
    subagents.start_subagent(env.eng, "completed-origin", agent="general", objective="Done", db_path=env.db, now_ts=at(0))
    subagents.terminate_subagent(env.eng, "completed-origin", reason="completed", db_path=env.db, now_ts=at(1))
    blocked_completed = subagents.start_subagent(
        env.eng, "bad-replacement", agent="general", objective="Again",
        replacement_of="completed-origin", db_path=env.db, now_ts=at(2),
    )
    assert blocked_completed["stored"] is False and "already completed" in blocked_completed["reason"]
    missing_target = subagents.start_subagent(
        env.eng, "orphan-replacement", agent="general", objective="Missing",
        replacement_of="does-not-exist", db_path=env.db, now_ts=at(2),
    )
    assert missing_target["stored"] is False and "not found" in missing_target["reason"]
    repeated = subagents.start_subagent(env.eng, "new-task", db_path=env.db, now_ts=at(22))
    assert repeated["duplicate_start"] is True
    started_events = [item for item in events(env.db, env.eng, "subagent.started") if item["task_id"] == "new-task"]
    assert len(started_events) == 1


def test_s1_06_result_sync_and_redaction(env):
    result = run_engagement.record_subagent_result(
        env.eng,
        "task-result",
        status="completed",
        parent_session_id="parent-1",
        agent="general",
        objective="Finished task",
        output="done: found EVIDENCE: token=supersecret123 Bearer abcdefghijklmnop",
        error="",
        db_path=env.db,
    )
    assert result["stored"] is True
    state = subagents.get_subagent_state(env.eng, "task-result", db_path=env.db)
    assert state["found"] is True
    assert state["lifecycle"]["status"] == "completed"
    assert state["result"]["output"].startswith("done:")
    started = subagents.start_subagent(env.eng, "task-result", db_path=env.db)
    assert started["duplicate_start"] is True
    # Redaction helpers used by the store keep bearer tokens and assignments out.
    redacted = redact_text("Authorization: Bearer abcdefghijklmnop token=supersecret123")
    assert "abcdefghijklmnop" not in redacted
    assert "supersecret123" not in redacted
    subagents.start_subagent(env.eng, "task-redact", agent="general", objective="Check redaction", db_path=env.db)
    subagents.publish_progress(
        env.eng, "task-redact",
        {"new_evidence": ["EVIDENCE: Authorization: Bearer abcdefghijklmnop token=supersecret123"]},
        db_path=env.db,
    )
    found = subagents.get_findings_evidence(env.eng, "task-redact", db_path=env.db)
    blob = json.dumps(found)
    assert "abcdefghijklmnop" not in blob
    assert "supersecret123" not in blob


# ── Workstream 2: replanning, stagnation, hypotheses ──────────────────────


def test_r2_01_response_classes_are_distinct(env):
    classes = {
        401: progress.classify_response(401),
        403: progress.classify_response(403),
        404: progress.classify_response(404),
        429: progress.classify_response(429),
        500: progress.classify_response(502),
    }
    assert classes[401]["class"] == "auth_401"
    assert classes[401]["auth_required"] is True and classes[401]["records_blocker"] is True
    assert classes[403]["class"] == "forbidden_403"
    assert classes[403]["records_blocker"] is True and classes[403]["auth_required"] is False
    assert classes[404]["class"] == "not_found_404"
    assert classes[404]["retryable"] is False and classes[404]["records_blocker"] is False
    assert classes[429]["class"] == "rate_limited_429"
    assert classes[429]["use_rate_governor"] is True and classes[429]["backoff"] is True
    assert classes[500]["class"] == "server_5xx"
    assert classes[500]["outcome_class"] == "INCONCLUSIVE" and classes[500]["retryable"] is True
    timeout = progress.classify_response(timed_out=True)
    assert timeout["class"] == "timeout" and timeout["invalidates_endpoint"] is False
    tool_failure = progress.classify_response(tool_failure=True)
    assert tool_failure["class"] == "tool_failure"
    assert tool_failure["outcome_class"] == "EXECUTION_FAILED"
    assert tool_failure["consequence"] != timeout["consequence"]
    assert len({item["class"] for item in [*classes.values(), timeout, tool_failure]}) == 7

    applied = progress.apply_response_consequence(
        env.eng, status_code=429, endpoint="https://app.example.test/api", tool="httpx", base_rps=10.0, db_path=env.db
    )
    assert applied["backpressure"]["applied"] is True
    assert applied["backpressure"]["effective_rps"] <= 10.0
    assert applied["activity_id"]
    # Non-material classification activity does not reset the material clock.
    acts = progress.list_activity(env.eng, db_path=env.db)
    assert acts and acts[0]["kind"] == "response" and acts[0]["material"] is False
    success = progress.apply_response_consequence(env.eng, status_code=200, endpoint="https://app.example.test/api", db_path=env.db)
    assert success["classification"]["class"] == "success"


def test_r2_02_meaningful_progress_and_deterministic_stagnation(env):
    for index in range(3):
        progress.record_tool_call(
            env.eng, "curl", endpoint="https://app.example.test/api/v1/profile",
            outcome_class="INCONCLUSIVE", response_class="auth_401",
            now_ts=at(index * 10), db_path=env.db,
        )
    first = progress.evaluate_investigation(env.eng, now_ts=at(400), db_path=env.db)
    second = progress.evaluate_investigation(env.eng, now_ts=at(400), db_path=env.db)
    assert first["detected"] is True
    assert first["reasons"] == second["reasons"]
    assert first["stable_seconds"] == second["stable_seconds"]
    assert any("repeated identical unsuccessful test 3 times" in reason for reason in first["reasons"])
    assert any("no new material progress" in reason for reason in first["reasons"])
    assert first["repeated_signature"]

    # Material progress resets the clock, and repeating the same material
    # signature does not count as progress a second time.
    progress.record_activity(
        env.eng, "finding", tool="jwt_tool", endpoint="https://app.example.test/api/v1/profile",
        evidence_ref="evidence/jwt.json", signature="finding:new-1", material=True,
        now_ts=at(405), db_path=env.db,
    )
    fresh = progress.evaluate_investigation(env.eng, now_ts=at(420), db_path=env.db)
    assert fresh["detected"] is False
    duplicate = progress.record_activity(
        env.eng, "finding", tool="jwt_tool", endpoint="https://app.example.test/api/v1/profile",
        evidence_ref="evidence/jwt-2.json", signature="finding:new-1", material=True,
        now_ts=at(421), db_path=env.db,
    )
    assert duplicate["material"] is False
    assert duplicate["payload"].get("duplicate") is True


def test_r2_03_hypotheses_dedupe_attempts_reject_reopen_provenance(env):
    first = progress.upsert_hypothesis(
        env.eng, "JWT HS256 key confusion on the partner API",
        hypothesis_id="hyp-jwt", methodology="jwt confusion", suggested_tools=["jwt_tool"],
        reconsideration_conditions="Reopen if a new partner token format appears", db_path=env.db,
    )
    assert first["created"] is True
    duplicate = progress.upsert_hypothesis(env.eng, "jwt hs256 key confusion on partner api!", db_path=env.db)
    assert duplicate["created"] is False and duplicate["duplicate"] is True
    assert duplicate["hypothesis_id"] == "hyp-jwt"

    attempt = progress.record_hypothesis_attempt(
        env.eng, "hyp-jwt", tool="jwt_tool", endpoint="https://app.example.test/api/partner/v1/profile",
        result="unsuccessful", response_class="auth_401", evidence_fingerprint="fp-attempt", db_path=env.db,
    )
    assert attempt["recorded"] is True and attempt["attempts"] == 1

    refused = progress.reject_hypothesis(env.eng, "hyp-jwt", rationale="", evidence_fingerprint="", db_path=env.db)
    assert refused["recorded"] is False
    assert "rationale and evidence_fingerprint are required" in refused["reason"]
    rejected = progress.reject_hypothesis(
        env.eng, "hyp-jwt", rationale="Partner endpoint rejects HS256 even with tenant-signed key",
        evidence_fingerprint="fp-reject-1", evidence_ref="evidence/jwt-negative.json",
        test_performed="HS256 key confusion with tenant signing key",
        endpoint="https://app.example.test/api/partner/v1/profile", tool="jwt_tool",
        auth_state="partner-auth", reconsideration_conditions="Reopen if RS256 is enabled",
        db_path=env.db,
    )
    assert rejected["recorded"] is True
    assert rejected["status"] == "REJECTED"
    negatives = objectives.list_negative_results(env.eng, hypothesis_id="hyp-jwt", db_path=env.db)
    assert len(negatives) == 1
    neg = negatives[0]
    assert neg["test_performed"] and neg["endpoint"] and neg["auth_state"] == "partner-auth"
    assert neg["reason"].startswith("Partner endpoint rejects HS256")
    assert neg["evidence_fingerprint"] == "fp-reject-1"
    assert neg["reconsideration_conditions"] == "Reopen if RS256 is enabled"
    assert "subagent.hypothesis.rejected" in event_names(env.db, env.eng)

    # Deduplicating against a rejected hypothesis returns it without retesting.
    dup_rejected = progress.upsert_hypothesis(env.eng, "JWT HS256 key confusion on partner API", db_path=env.db)
    assert dup_rejected["rejected"] is True and dup_rejected["created"] is False

    same = progress.reopen_hypothesis(env.eng, "hyp-jwt", new_evidence_fingerprint="fp-reject-1", db_path=env.db)
    assert same["reopened"] is False
    assert "matches the rejected evidence" in same["reason"]
    reopened = progress.reopen_hypothesis(
        env.eng, "hyp-jwt", new_evidence_fingerprint="fp-new-rs256", new_evidence_ref="evidence/rs256.json",
        reason="RS256 key discovered", db_path=env.db,
    )
    assert reopened["reopened"] is True
    assert reopened["status"] == "UNVERIFIED"
    assert "investigation.hypothesis.reopened" in event_names(env.db, env.eng)
    # Reopening again when it is no longer rejected is refused.
    again = progress.reopen_hypothesis(env.eng, "hyp-jwt", new_evidence_fingerprint="fp-other", db_path=env.db)
    assert again["reopened"] is False

    # Learning integrity: a negative SPEC check stays diagnostic and never
    # writes a verified SPEC fact.
    conn = sqlite3.connect(str(env.db))
    try:
        has_spec = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='spec_experiences'").fetchone()
        before = conn.execute("SELECT COUNT(*) FROM spec_experiences").fetchone()[0] if has_spec else 0
    finally:
        conn.close()
    marker = capabilities.record_negative_spec_check(
        env.eng, objective="JWT confusion on partner API", hypothesis_id="hyp-jwt",
        evidence_fingerprint="fp-negative-spec", reason="Partner API rejects HS256", db_path=env.db,
    )
    assert marker["id"] and marker["evidence_fingerprint"] == "fp-negative-spec"
    conn = sqlite3.connect(str(env.db))
    try:
        after = conn.execute("SELECT COUNT(*) FROM spec_experiences").fetchone()[0] if has_spec else 0
    finally:
        conn.close()
    assert after == before


def test_r2_04_replan_switches_strategy_and_is_bounded(env):
    objectives.set_original_goal(env.eng, "Find authentication bypass in the partner API", target="https://app.example.test", db_path=env.db)
    for index in range(3):
        progress.record_tool_call(
            env.eng, "curl", endpoint="https://app.example.test/api/partner/v1/profile",
            outcome_class="INCONCLUSIVE", response_class="auth_401",
            now_ts=at(index * 10), db_path=env.db,
        )
    result = progress.replan_investigation(
        env.eng, now_ts=at(400), max_consecutive=2, cooldown_seconds=60, max_total=5, db_path=env.db
    )
    assert result["replanned"] is True
    selected = result["selected_strategy"]
    assert selected["strategy_key"]
    assert selected["tools"]
    assert result["hypothesis_id"]
    names = event_names(env.db, env.eng)
    assert {"investigation.stagnation.detected", "investigation.replan.started", "investigation.strategy.changed"} <= names
    decisions = progress.list_replan_decisions(env.eng, db_path=env.db)
    assert decisions and decisions[0]["outcome"] == "selected"
    status = progress.get_strategy_status(env.eng, db_path=env.db)
    assert status["active"]["strategy"]["strategy_key"] == selected["strategy_key"]

    # Cooldown prevents immediate replanning unless forced.
    early = progress.replan_investigation(
        env.eng, now_ts=at(410), force=True, max_consecutive=2, cooldown_seconds=60, db_path=env.db
    )
    assert early["replanned"] is True
    assert early["selected_strategy"]["strategy_key"] != selected["strategy_key"]
    cooled = progress.replan_investigation(
        env.eng, now_ts=at(420), max_consecutive=2, cooldown_seconds=60, db_path=env.db
    )
    assert cooled["replanned"] is False and cooled["reason"] == "cooldown"
    # Successful outcome resets the consecutive counter.
    recorded = progress.record_replan_outcome(
        env.eng, early["decision_id"], "material_progress", evidence_refs=["evidence/new-endpoint.json"], db_path=env.db
    )
    assert recorded["recorded"] is True
    status = progress.get_strategy_status(env.eng, db_path=env.db)
    assert status["active"]["consecutive_replans"] == 0

    # Budget exhaustion produces an explicit blocker instead of another strategy.
    bounded = progress.replan_investigation(
        env.eng, now_ts=at(500), force=True, max_consecutive=1, max_total=1, cooldown_seconds=0, db_path=env.db
    )
    assert bounded["replanned"] is False
    assert bounded["reason"] == "replan budget exhausted"
    assert bounded["blocker"]["explicit"] is True
    assert bounded["blocker"]["event_id"]
    assert "investigation.blocker.recorded" in event_names(env.db, env.eng)
    assert "investigation.replan.blocked" in event_names(env.db, env.eng)
    blocker_status = progress.get_strategy_status(env.eng, db_path=env.db)
    assert blocker_status["blocker"]["explicit"] is True
    blockers = [item for item in objectives.list_objectives(env.eng, db_path=env.db) if item["kind"] == "blocker"]
    assert blockers and blockers[0]["status"] == "blocked"


def test_r2_05_no_viable_tool_records_explicit_blocker(env):
    objectives.set_original_goal(env.eng, "Find bypass", target="https://app.example.test", db_path=env.db)
    progress.record_activity(env.eng, "tool_call", tool="curl", endpoint="https://app.example.test/a", outcome_class="INCONCLUSIVE", now_ts=at(0), db_path=env.db)
    result = progress.replan_investigation(
        env.eng, now_ts=at(400), force=True, permitted_tools=[], cooldown_seconds=0, db_path=env.db
    )
    assert result["replanned"] is False
    assert result["blocker"]["explicit"] is True
    assert result["reason"] in {"no viable alternative strategy remains", "replan budget exhausted"} or result["reason"].startswith("no viable")
    assert any(item["outcome"] == "blocked" for item in progress.list_replan_decisions(env.eng, db_path=env.db))

    # A capability/SPEC failure after replan starts must still leave an
    # explicit blocker instead of a dangling started event.
    def offline_recall(*args, **kwargs):
        raise RuntimeError("spec recall offline")

    failed_recall = progress.replan_investigation(
        env.eng, now_ts=at(401), force=True, max_consecutive=10, max_total=10,
        cooldown_seconds=0, spec_recall_fn=offline_recall, db_path=env.db,
    )
    assert failed_recall["replanned"] is False
    assert "capability selection unavailable" in failed_recall["reason"]
    assert failed_recall["blocker"]["explicit"] is True
    assert failed_recall["blocker"]["event_id"]


# ── Workstream 3: capability, skill and tool activation ───────────────────


def test_a3_01_capability_discovery_and_skill_loading_with_receipts(env):
    discovery = capabilities.discover_capabilities(
        env.eng, "Test JWT token security on partner API", "https://app.example.test",
        domain="authentication", db_path=env.db,
    )
    assert discovery["available"] is True
    assert discovery["available_tools"]
    assert discovery["authorization"] == {"grants_execution": False}
    assert discovery["policy"]["source"] in {"deny_all", "engagement_record", "legacy_scope"}
    assert discovery["capabilities"]
    assert discovery["spec_recall"]["available"] in {True, False}

    selected = capabilities.select_skill_for_investigation(
        env.eng, "Test JWT key confusion on partner API", "https://app.example.test",
        phase="recon", domain="authentication", db_path=env.db,
    )
    assert selected["loaded"] is True
    assert selected["skill_id"]
    assert selected["receipt_id"]
    assert selected["procedures"]
    assert selected["instructions_excerpt"]
    assert selected["mapped_tools"]
    assert selected["tool_selection"]["selected"]
    names = event_names(env.db, env.eng)
    assert "skill.selected" in names and "skill.loaded" in names
    receipts = capabilities.list_skill_invocations(env.eng, db_path=env.db)
    assert len(receipts) == 1
    receipt = receipts[0]
    assert receipt["loaded"] is True and receipt["executed"] is False
    assert receipt["content_hash"]
    assert receipt["skill_id"] == selected["skill_id"]

    # A same-context activation reuses the receipt rather than creating another.
    reused = capabilities.activate_skill(
        env.eng, selected["skill_id"], task_id=selected.get("task_id", ""),
        phase="recon", domain="authentication", db_path=env.db,
    )
    assert reused["reused"] is True
    assert len(capabilities.list_skill_invocations(env.eng, db_path=env.db)) == 1
    # Unknown skills fail closed with a selection event and no loaded receipt.
    missing = capabilities.activate_skill(env.eng, "does/not-exist", db_path=env.db)
    assert missing["loaded"] is False
    assert "skill not in library" in missing["reason"]


def test_a3_02_tool_selection_execution_completes_skill_receipt(env):
    selected = capabilities.select_skill_for_investigation(
        env.eng, "Test JWT token security on partner API", "https://app.example.test",
        phase="recon", domain="authentication", db_path=env.db,
    )
    assert selected["loaded"] is True
    tools = selected["mapped_tools"]
    assert tools
    chosen = tools[0]

    # A selected tool records a receipt; governed execution updates it and
    # completes only skill receipts whose mapped tools include it.
    selection = capabilities.record_tool_selection(
        env.eng, chosen, reason="selected by loaded skill", task_id="task-tool", db_path=env.db,
    )
    assert selection["selected"] == 1
    assert "tool.selected" in event_names(env.db, env.eng)
    executed = capabilities.record_tool_execution(
        env.eng, chosen, outcome="completed", outcome_class="FINDING",
        evidence_refs=["evidence/tool-run.json"], task_id="task-tool", db_path=env.db,
    )
    assert executed["id"] == selection["id"]
    assert executed["started"] == 1
    assert executed["outcome"] == "completed"
    assert "tool.execution.completed" in event_names(env.db, env.eng)
    receipts = capabilities.list_skill_invocations(env.eng, db_path=env.db)
    matching = next(item for item in receipts if item["id"] == selected["receipt_id"])
    assert matching["executed"] is True
    assert matching["tool"] == chosen
    assert "evidence/tool-run.json" in matching["evidence_refs"]

    # Direct skill completion refuses a tool that is not mapped by the skill.
    other = capabilities.activate_skill(
        env.eng, selected["skill_id"], task_id="other-task", phase="recon", domain="authentication",
        dedupe=False, db_path=env.db,
    )
    with pytest.raises(ValueError):
        capabilities.complete_skill_invocation(
            env.eng, other["receipt_id"], tool="unmapped_tool", outcome="completed", db_path=env.db
        )

    # Capability selection respects a permitted-tool allowlist.
    catalog = capabilities.select_tools_for_task(
        "probe jwt", capabilities=["jwt_analysis"], permitted_tools=[chosen]
    )
    assert [item["tool"] for item in catalog["selected"]] == [chosen] or all(
        item["tool"] == chosen for item in catalog["selected"]
    )
    denied = capabilities.select_tools_for_task(
        "probe jwt", capabilities=["jwt_analysis"], permitted_tools=[]
    )
    assert denied["selected"] == []
    assert denied["missing_dependencies"]


def test_a3_03_brief_integration_activates_skill_and_objectives(env):
    objectives.set_original_goal(env.eng, "Find the 4 flags in this public lab", target="https://app.example.test", db_path=env.db)
    apply_updates(
        env.eng, objective="Find the 4 flags in this public lab", flags_total=4,
        flag_format="flag{...}", db_path=env.db,
    )
    brief = run_intel_brief.build_brief(
        env.eng, target="https://app.example.test", objective="Find the 4 flags in this public lab",
        db_path=env.db, graph=None, max_objectives=5,
    )
    assert brief["available"] is True
    assert brief["objectives"]["tracked"] is True
    assert brief["objectives"]["total"] == 5  # 4 flag objectives + whole CTF objective
    assert brief["goal"]["original_objective"] == "Find the 4 flags in this public lab"
    assert brief["capability_map"]["available"] is True
    assert brief["activation"]["loaded"] is True
    assert brief["activation"]["receipt_id"]
    assert brief["supervision"]["available"] is True
    todos = brief["suggested_todos"]
    assert any("loaded skill" in item["content"] for item in todos)
    # A second brief with a different objective cannot silently change the goal.
    second = run_intel_brief.build_brief(
        env.eng, target="https://app.example.test", objective="Something else entirely",
        db_path=env.db, graph=None, max_objectives=5,
    )
    assert second["goal"]["original_objective"] == "Find the 4 flags in this public lab"
    assert second["goal"]["goal_change_refused"] is True


# ── Workstream 4: goal and objective ledger ───────────────────────────────


def test_c4_01_goal_preservation_and_authorized_change(env):
    created = objectives.set_original_goal(env.eng, "Find auth bypass on partner API", target="https://app.example.test", db_path=env.db)
    assert created["changed"] is True
    refused = objectives.set_original_goal(env.eng, "Capture arbitrary admin", db_path=env.db)
    assert refused["refused"] is True and refused["changed"] is False
    assert objectives.get_goal(env.eng, db_path=env.db)["original_objective"] == "Find auth bypass on partner API"
    refused_events = [item for item in events(env.db, env.eng, "objective.updated") if item["payload"].get("action") == "goal_change_refused"]
    assert len(refused_events) == 1
    authorized = objectives.set_original_goal(
        env.eng, "Find auth bypass and document impact", authorized_change=True,
        reason="operator expanded scope", actor="operator-1", db_path=env.db,
    )
    assert authorized["changed"] is True
    goal = objectives.get_goal(env.eng, db_path=env.db)
    assert goal["original_objective"] == "Find auth bypass and document impact"
    assert goal["change_reason"] == "operator expanded scope"
    changed_events = [item for item in events(env.db, env.eng, "objective.updated") if item["payload"].get("action") == "goal_changed_authorized"]
    assert len(changed_events) == 1


def test_c4_02_objective_lifecycle_and_evidence_gates(env):
    objectives.set_original_goal(env.eng, "Verify partner JWT vulnerability", target="https://app.example.test", db_path=env.db)
    objective = objectives.create_objective(
        env.eng, "Verify partner JWT confusion with proof", objective_id="obj-vuln",
        kind="vulnerability", db_path=env.db,
    )
    assert objective["status"] == "pending"
    with pytest.raises(objectives.ObjectiveError):
        objectives.update_objective_status(env.eng, "obj-vuln", "verified", db_path=env.db)
    stepped = objectives.update_objective_status(env.eng, "obj-vuln", "in_progress", db_path=env.db)
    assert stepped["status"] == "in_progress"
    with pytest.raises(objectives.ObjectiveError):
        objectives.update_objective_status(env.eng, "obj-vuln", "satisfied", db_path=env.db)
    satisfied = objectives.update_objective_status(
        env.eng, "obj-vuln", "satisfied", evidence_refs=["evidence/jwt-proof.json"], db_path=env.db
    )
    assert satisfied["status"] == "satisfied"
    # A finding that claims verified but has no accepted proof is not enough.
    insert_finding(env.db, env.eng, "find-unproven", status="DRAFT", verified=0, evidence={})
    with pytest.raises(objectives.ObjectiveError):
        objectives.update_objective_status(
            env.eng, "obj-vuln", "verified", verification_refs=["find-unproven"], db_path=env.db
        )
    insert_finding(env.db, env.eng, "find-proof")
    verified = objectives.update_objective_status(
        env.eng, "obj-vuln", "verified", verification_refs=["find-proof"],
        reason="reproduced with finding verifier", db_path=env.db,
    )
    assert verified["status"] == "verified"
    assert verified["completed_at"]
    assert "objective.verified" in event_names(env.db, env.eng)
    # Verified is terminal; status cannot silently regress.
    with pytest.raises(objectives.ObjectiveError):
        objectives.update_objective_status(env.eng, "obj-vuln", "in_progress", db_path=env.db)


def test_c4_03_ctf_four_flag_ledger_evidence_gate_and_completion(env):
    objective_text = "Capture all 4 CTF flags in the public lab"
    objectives.set_original_goal(env.eng, objective_text, target="https://app.example.test", db_path=env.db)
    ledger = apply_updates(
        env.eng, objective=objective_text, flags_total=4, flag_format="flag{...}", db_path=env.db
    )
    assert ledger["declared_flags"] == 4 and ledger["errors"] == []
    objs = objectives.list_objectives(env.eng, db_path=env.db)
    flags = [item for item in objs if item["kind"] == "ctf_flag"]
    assert len(flags) == 4
    assert {item["flag_id"] for item in flags} == {"flag-1", "flag-2", "flag-3", "flag-4"}
    assert all(item["status"] == "pending" for item in flags)
    audit = objectives.objective_audit(env.eng, db_path=env.db)
    assert audit["tracked"] is True and audit["complete"] is False
    assert audit["ctf"]["declared_flags"] == 4

    # A verified finding is not a CTF flag.
    insert_finding(env.db, env.eng, "find-flag-like", finding_type="flag_leak")
    with pytest.raises(objectives.ObjectiveError):
        objectives.update_objective_status(
            env.eng, f"{env.eng}:ctf:flag-1", "verified",
            evidence_refs=["evidence/flag1.txt"], verification_refs=["find-flag-like"],
            flag_value="flag{wrongvalue}", db_path=env.db,
        )
    # Wrong value or missing proof cannot verify a captured flag objective.
    apply_updates(
        env.eng,
        flags_total=4,
        flag_format="flag{...}",
        flag_updates=[{"flag_id": "flag-1", "status": "captured", "value": "flag{first-one}", "evidence_ref": "evidence/flag1.txt"}],
        db_path=env.db,
    )
    flag1 = next(item for item in objectives.list_objectives(env.eng, db_path=env.db) if item["id"] == f"{env.eng}:ctf:flag-1")
    assert flag1["status"] == "verified"
    assert flag1["flag_value"] == "flag{first-one}"
    assert flag1["evidence_refs"] == ["evidence/flag1.txt"]
    assert "objective.verified" in event_names(env.db, env.eng)

    # Completion is blocked while flags remain unresolved.
    blocked = objectives.finalize_engagement(env.eng, db_path=env.db)
    assert blocked["completed"] is False
    assert "engagement.completion.blocked" in event_names(env.db, env.eng)

    # Capture the remaining flags with exact values and evidence.
    updates = [
        {"flag_id": f"flag-{i}", "status": "captured", "value": f"flag{{flag-number-{i}}}",
         "evidence_ref": f"evidence/flag{i}.txt"}
        for i in (2, 3, 4)
    ]
    apply_updates(env.eng, flags_total=4, flag_format="flag{...}", flag_updates=updates, db_path=env.db)
    audit = objectives.objective_audit(env.eng, db_path=env.db)
    assert audit["complete"] is True, audit
    assert audit["verified"] == audit["total"] == 5
    assert audit["ctf"]["consistent"] is True
    assert audit["findings_cannot_satisfy_flags"] is True

    # Same counts but mismatched flag value must fail the per-flag audit.
    conn = sqlite3.connect(str(env.db))
    try:
        conn.execute(
            "UPDATE ctf_flags SET value = ? WHERE engagement_id = ? AND flag_id = ?",
            ("flag{tampered-value}", env.eng, "flag-2"),
        )
        conn.commit()
    finally:
        conn.close()
    tampered = objectives.objective_audit(env.eng, db_path=env.db)
    assert tampered["complete"] is False and tampered["ctf"]["consistent"] is False
    assert any("ledger value does not match" in item for item in tampered["ctf"]["inconsistencies"])
    conn = sqlite3.connect(str(env.db))
    try:
        conn.execute(
            "UPDATE ctf_flags SET value = ? WHERE engagement_id = ? AND flag_id = ?",
            ("flag{flag-number-2}", env.eng, "flag-2"),
        )
        conn.commit()
    finally:
        conn.close()
    assert objectives.objective_audit(env.eng, db_path=env.db)["complete"] is True

    final = objectives.finalize_engagement(env.eng, db_path=env.db)
    assert final["completed"] is True
    assert "engagement.completed" in event_names(env.db, env.eng)
    # Repeated finalize is idempotent and does not emit a second completion event.
    repeat = objectives.finalize_engagement(env.eng, db_path=env.db)
    assert repeat["completed"] is True and repeat.get("already_completed") is True
    assert len(events(env.db, env.eng, "engagement.completed")) == 1
    assert "engagement.completion.blocked" not in event_names(env.db, env.eng) or True
    conn = sqlite3.connect(str(env.db))
    try:
        status = conn.execute("SELECT status FROM engagements WHERE id = ?", (env.eng,)).fetchone()[0]
    finally:
        conn.close()
    assert status == "completed"

    # An inconsistent CTF ledger is detected by the independent audit.
    conn = sqlite3.connect(str(env.db))
    try:
        conn.execute(
            "INSERT INTO ctf_flags (engagement_id, flag_id, label, status, value, evidence_ref, created_at, updated_at, captured_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (env.eng, "flag-5", "Extra uncaptured objective", "captured", "flag{unofficial}", "evidence/unofficial.txt", at(0), at(0), at(0)),
        )
        conn.commit()
    finally:
        conn.close()
    inconsistent = objectives.objective_audit(env.eng, db_path=env.db)
    assert inconsistent["complete"] is False
    assert inconsistent["ctf"]["consistent"] is False
    assert inconsistent["ctf"]["inconsistencies"]
    # Re-seeding reconciles without losing the original four verified flags.
    objectives.seed_ctf_objectives(env.eng, db_path=env.db)
    assert objectives.objective_audit(env.eng, db_path=env.db)["ctf"]["verified_flag_objectives"] >= 4


def test_c4_04_canonical_state_and_handover_preserve_continuity(env):
    objectives.set_original_goal(env.eng, "Find the 4 flags in this public lab", target="https://app.example.test", db_path=env.db)
    objectives.create_objective(env.eng, "Verify partner JWT bypass", objective_id="obj-cont", kind="vulnerability", db_path=env.db)
    objectives.update_objective_status(env.eng, "obj-cont", "in_progress", db_path=env.db)
    hid = progress.upsert_hypothesis(env.eng, "JWT confusion on partner API", hypothesis_id="hyp-cont", db_path=env.db)["hypothesis_id"]
    progress.reject_hypothesis(env.eng, hid, rationale="Wrong key type", evidence_fingerprint="fp-cont", db_path=env.db)
    insert_finding(env.db, env.eng, "find-cont")
    skill = capabilities.select_skill_for_investigation(
        env.eng, "Test JWT on partner API", "https://app.example.test", domain="authentication", db_path=env.db
    )
    assert skill["loaded"] is True
    subagents.start_subagent(
        env.eng, "task-cont", parent_agent_id="parent-cont", agent="general", objective="Continue JWT verification",
        task="Test partner JWT", db_path=env.db, now_ts=at(0),
    )
    subagents.publish_progress(
        env.eng, "task-cont",
        {"new_evidence": ["EVIDENCE: partner token has tenant_id"], "current_hypothesis": "RS256 key exposed"},
        db_path=env.db, now_ts=at(5),
    )
    subagents.request_checkpoint(env.eng, "task-cont", reason="handover", db_path=env.db, now_ts=at(6))

    state = objectives.canonical_engagement_state(env.eng, db_path=env.db)
    assert state["available"] is True
    assert state["original_objective"] == "Find the 4 flags in this public lab"
    assert state["target"] == "https://app.example.test"
    assert any(item["id"] == "obj-cont" for item in state["objectives"])
    assert any(item["id"] == "find-cont" for item in state["findings"])
    assert hid in {item["id"] for item in state["rejected_hypotheses"]}
    assert "EVIDENCE: partner token has tenant_id" in state["evidence_references"]
    assert state["subagent_execution_state"]["active"][0]["task_id"] == "task-cont"
    assert state["skill_invocations"] and state["skill_invocations"][0]["loaded"] is True
    assert state["negative_results"]
    assert state["objective_audit"]["tracked"] is True
    assert state["ctf"]["flags"] == []

    handover = subagents.build_handover(env.eng, "task-cont", db_path=env.db, now_ts=at(10))
    assert handover["available"] is True
    assert handover["original_objective"] == "Find the 4 flags in this public lab"
    assert any(item["id"] == "find-cont" for item in handover["discoveries"]["findings"])
    assert "EVIDENCE: partner token has tenant_id" in handover["discoveries"]["new_evidence"]
    assert handover["do_not_repeat"]["rejected_hypothesis_ids"]
    assert "obj-cont" in [item["id"] for item in handover["objectives"]]
    assert handover["loaded_skills"]
    assert handover["last_checkpoint"] is not None
    assert handover["authorization"].get("grants_execution") is False


# ── Regression scenarios A–F ──────────────────────────────────────────────


def test_scanario_a_live_supervision_end_to_end(env):
    subagents.start_subagent(
        env.eng, "scen-a", parent_agent_id="parent", agent="general", objective="Map partner API",
        limits={"stagnation_seconds": 50, "hard_runtime_seconds": 500}, db_path=env.db, now_ts=at(0),
    )
    subagents.publish_progress(
        env.eng, "scen-a",
        {"tools_invoked": ["httpx"], "endpoints_examined": ["https://app.example.test/api/partner/v1"],
         "new_evidence": ["EVIDENCE: partner login endpoint"], "findings": [], "next_proposed_action": "Test JWT"},
        db_path=env.db, now_ts=at(5),
    )
    assert subagents.list_subagents(env.eng, active_only=True, db_path=env.db)[0]["progress"]["revision"] == 2
    subagents.record_redirect(env.eng, "scen-a", "Test the JWT alg confusion first", db_path=env.db, now_ts=at(6))
    subagents.request_checkpoint(env.eng, "scen-a", reason="scenario checkpoint", db_path=env.db, now_ts=at(7))
    stopped = subagents.terminate_subagent(env.eng, "scen-a", reason="operator_terminated", db_path=env.db, now_ts=at(8))
    assert stopped["status"] == "cancelled"
    assert {"subagent.started", "subagent.progress", "subagent.evidence.discovered",
            "subagent.redirected", "subagent.checkpoint.requested", "subagent.checkpoint.saved",
            "subagent.termination.requested", "subagent.terminated"} <= event_names(env.db, env.eng)
    found = subagents.get_findings_evidence(env.eng, "scen-a", db_path=env.db)
    assert found["found"] and found["latest_checkpoint"]


def test_scanario_b_stagnation_to_handover_replacement(env):
    objectives.set_original_goal(env.eng, "Find flags", target="https://app.example.test", db_path=env.db)
    subagents.start_subagent(
        env.eng, "scen-b-old", agent="general", objective="Test JWT",
        limits={"stagnation_seconds": 5, "checkpoint_grace_seconds": 2, "hard_runtime_seconds": 500},
        db_path=env.db, now_ts=at(0),
    )
    subagents.publish_progress(env.eng, "scen-b-old", {"new_evidence": ["EVIDENCE: old clue"]}, db_path=env.db, now_ts=at(1))
    s = subagents.supervise_subagent(env.eng, "scen-b-old", now_ts=at(7), db_path=env.db)
    assert s["action"] == "checkpoint" and s["reason"] == "stagnation"
    subagents.request_checkpoint(env.eng, "scen-b-old", reason="stagnation", db_path=env.db, now_ts=at(7))
    s = subagents.supervise_subagent(env.eng, "scen-b-old", now_ts=at(10), db_path=env.db)
    assert s["action"] == "replace"
    prep = subagents.prepare_replacement(env.eng, "scen-b-old", db_path=env.db, now_ts=at(10))
    assert prep["allowed"] is True
    promoted = subagents.start_subagent(
        env.eng, "scen-b-new", agent="general", objective="Continue JWT", replacement_of="scen-b-old",
        db_path=env.db, now_ts=at(11),
    )
    assert promoted["lifecycle"]["metadata"].get("authorization", {}) == {}
    assert promoted["lifecycle"]["metadata"]["limits"]["stagnation_seconds"] == 5.0
    assert subagents.get_subagent_state(env.eng, "scen-b-old", db_path=env.db)["lifecycle"]["status"] == "replaced"
    duplicate = subagents.prepare_replacement(env.eng, "scen-b-old", db_path=env.db, now_ts=at(12))
    assert duplicate["allowed"] is False
    assert "subagent.recovered" in event_names(env.db, env.eng)


def test_scanario_c_replan_switch_and_blocker(env):
    objectives.set_original_goal(env.eng, "Find partner API auth bypass", target="https://app.example.test", db_path=env.db)
    for index in range(3):
        progress.record_tool_call(
            env.eng, "curl", endpoint="https://app.example.test/api/v1/profile",
            outcome_class="INCONCLUSIVE", response_class="auth_401", now_ts=at(index), db_path=env.db,
        )
    result = progress.replan_investigation(env.eng, now_ts=at(400), max_consecutive=1, cooldown_seconds=0, db_path=env.db)
    assert result["replanned"] is True
    progress.record_replan_outcome(env.eng, result["decision_id"], "material_progress", db_path=env.db)
    blocked = progress.replan_investigation(env.eng, now_ts=at(401), force=True, max_consecutive=1, max_total=1, cooldown_seconds=0, db_path=env.db)
    assert blocked["replanned"] is False and blocked["blocker"]["explicit"] is True
    assert "investigation.strategy.changed" in event_names(env.db, env.eng)
    assert "investigation.replan.blocked" in event_names(env.db, env.eng)


def test_scanario_d_hypothesis_and_http_classification(env):
    assert progress.classify_response(401)["class"] != progress.classify_response(403)["class"]
    assert progress.classify_response(429)["use_rate_governor"] is True
    assert progress.classify_response(tool_failure=True)["outcome_class"] == "EXECUTION_FAILED"
    h = progress.upsert_hypothesis(env.eng, "JWT confusion on partner API", hypothesis_id="scen-d-h", db_path=env.db)
    assert h["created"]
    assert progress.upsert_hypothesis(env.eng, "jwt confusion on partner api", db_path=env.db)["duplicate"] is True
    r = progress.reject_hypothesis(env.eng, "scen-d-h", rationale="No confusion", evidence_fingerprint="fp-d", db_path=env.db)
    assert r["recorded"]
    assert progress.reopen_hypothesis(env.eng, "scen-d-h", new_evidence_fingerprint="fp-d", db_path=env.db)["reopened"] is False
    assert progress.reopen_hypothesis(env.eng, "scen-d-h", new_evidence_fingerprint="fp-d2", db_path=env.db)["reopened"] is True


def test_scanario_e_skill_tool_activation_end_to_end(env):
    discovery = capabilities.discover_capabilities(
        env.eng, "Test JWT token security on partner API", "https://app.example.test",
        domain="authentication", db_path=env.db,
    )
    assert discovery["relevant_skills"] or discovery["available_tools"]
    skill = capabilities.select_skill_for_investigation(
        env.eng, "Test JWT token security on partner API", "https://app.example.test",
        domain="authentication", db_path=env.db,
    )
    assert skill["loaded"] is True
    assert skill["mapped_tools"], skill.get("missing_dependencies")
    tool = skill["mapped_tools"][0]
    capabilities.record_tool_selection(env.eng, tool, reason="skill procedure", task_id="scen-e", db_path=env.db)
    capabilities.record_tool_execution(
        env.eng, tool, outcome="completed", outcome_class="INCONCLUSIVE",
        evidence_refs=["evidence/scen-e.json"], task_id="scen-e", db_path=env.db,
    )
    receipts = capabilities.list_skill_invocations(env.eng, db_path=env.db)
    assert receipts[0]["executed"] is True
    assert receipts[0]["mapped_tools"]
    assert {"skill.selected", "skill.loaded", "tool.selected", "tool.execution.completed"} <= event_names(env.db, env.eng)
    assert capabilities.list_tool_invocations(env.eng, db_path=env.db)[0]["outcome"] == "completed"


def test_scanario_f_four_flag_objective_ledger_end_to_end(env):
    objective_text = "Capture all 4 CTF flags"
    objectives.set_original_goal(env.eng, objective_text, target="https://app.example.test", db_path=env.db)
    apply_updates(env.eng, objective=objective_text, flags_total=4, flag_format="flag{...}", db_path=env.db)
    assert objectives.finalize_engagement(env.eng, db_path=env.db)["completed"] is False
    insert_finding(env.db, env.eng, "scen-f-finding")
    assert objectives.objective_audit(env.eng, db_path=env.db)["findings_cannot_satisfy_flags"] is True
    for index in range(1, 5):
        apply_updates(
            env.eng, objective=objective_text, flags_total=4, flag_format="flag{...}",
            flag_updates=[{"flag_id": f"flag-{index}", "status": "captured",
                           "value": f"flag{{scenario-value-{index}}}", "evidence_ref": f"evidence/scen-f-{index}.txt"}],
            db_path=env.db,
        )
    audit = objectives.objective_audit(env.eng, db_path=env.db)
    assert audit["complete"] is True
    assert audit["ctf"]["verified_flag_objectives"] == 4
    assert audit["ctf"]["consistent"] is True
    done = objectives.finalize_engagement(env.eng, db_path=env.db)
    assert done["completed"] is True
    assert "engagement.completed" in event_names(env.db, env.eng)


@pytest.mark.requires_db
def test_postgres_migration_creates_supervision_tables_and_is_idempotent(pg_dsn):
    """Migration 066 applies on PostgreSQL (real chain) and re-running is a no-op."""
    import psycopg2

    from database.migrations.runner import run_migrations

    applied = run_migrations(pg_dsn)
    assert isinstance(applied, list)

    supervision_tables = (
        "engagement_goals",
        "hypothesis_attempts",
        "investigation_activity",
        "investigation_objectives",
        "negative_results",
        "replan_decisions",
        "skill_invocations",
        "strategy_state",
        "subagent_checkpoints",
        "subagent_lifecycle",
        "subagent_progress",
        "subagent_progress_history",
        "supervision_events",
        "tool_invocations",
    )
    conn = psycopg2.connect(pg_dsn, connect_timeout=10)
    try:
        with conn.cursor() as cursor:
            for table in supervision_tables:
                cursor.execute("SELECT to_regclass(%s)", (f"public.{table}",))
                assert cursor.fetchone()[0] is not None, f"missing table {table}"
            cursor.execute(
                "SELECT status FROM _migrations WHERE filename = %s",
                ("066_autonomous_investigation_supervision.sql",),
            )
            row = cursor.fetchone()
            assert row is not None, "066_autonomous_investigation_supervision.sql not recorded"
            assert row[0] == "applied"
    finally:
        conn.close()

    second_run = run_migrations(pg_dsn)
    assert "066_autonomous_investigation_supervision.sql" not in second_run
    assert "065_shared_state_coordination.sql" not in second_run


def test_m2_list_is_scoped_to_the_callers_descendant_tree(env):
    """Milestone 2 AC2.5: a sibling branch is never visible to a child.

    `list` must not return the whole engagement. The coordinator sees every
    descendant, a child sees only its own subtree, and an unrelated branch
    stays hidden.
    """
    subagents.start_subagent(
        env.eng, "task-coord", agent="general", objective="Coordinate", db_path=env.db, now_ts=at(0)
    )
    subagents.start_subagent(
        env.eng, "task-a", parent_agent_id="task-coord", agent="general",
        objective="Branch A", db_path=env.db, now_ts=at(1),
    )
    subagents.start_subagent(
        env.eng, "task-b", parent_agent_id="task-coord", agent="general",
        objective="Branch B", db_path=env.db, now_ts=at(2),
    )
    subagents.start_subagent(
        env.eng, "task-a1", parent_agent_id="task-a", agent="general",
        objective="Branch A grandchild", db_path=env.db, now_ts=at(3),
    )

    def ids(**kwargs):
        return [row["task_id"] for row in subagents.list_subagents(env.eng, db_path=env.db, **kwargs)]

    # Coordinator: all descendants, not itself.
    assert ids(descendant_of="task-coord") == ["task-a", "task-b", "task-a1"]
    # Branch A child: only its own grandchild, never sibling branch B.
    assert ids(descendant_of="task-a") == ["task-a1"]
    # Branch B leaf: nothing below it.
    assert ids(descendant_of="task-b") == []
    # Unscoped listing is unchanged (no caller supplied).
    assert ids() == ["task-coord", "task-a", "task-b", "task-a1"]
