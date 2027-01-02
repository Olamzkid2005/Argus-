"""Hypothesis lifecycle, UUID persistence, canonical evidence and stagnation tests."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from database.repositories.hypothesis_repository import HypothesisRepository
from supervision import objectives, progress
from tools import run_engagement, run_intel_brief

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
    monkeypatch.delenv("ARGUS_STAGNATION_DISABLED", raising=False)
    monkeypatch.delenv("ARGUS_STAGNATION_ENABLED", raising=False)
    engagement_id = run_engagement.create_engagement(
        "https://app.example.test", db_path=db
    )
    return SimpleNamespace(eng=engagement_id, db=db, data=data, tmp_path=tmp_path)


# ── stagnation tracker states ─────────────────────────────────────────────


def test_stagnation_tracker_distinguishes_no_data_disabled_unavailable(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_STAGNATION_DISABLED", raising=False)
    monkeypatch.delenv("ARGUS_STAGNATION_ENABLED", raising=False)

    missing = tmp_path / "missing.db"
    result = run_intel_brief.update_brief_stagnation(
        "eng-x", "fp-1", db_path=missing, now_ts=100.0, review_seconds=0.0
    )
    assert result["status"] == "no_data"
    assert result["tracked"] is False
    assert result["detected"] is False
    assert result["progress_confirmed"] is False
    assert "not found" in result["reason"]

    monkeypatch.setenv("ARGUS_STAGNATION_DISABLED", "1")
    disabled = run_intel_brief.update_brief_stagnation(
        "eng-x", "fp-1", db_path=missing, now_ts=100.0
    )
    assert disabled["status"] == "disabled"
    assert disabled["tracked"] is False
    assert disabled["progress_confirmed"] is False
    monkeypatch.delenv("ARGUS_STAGNATION_DISABLED")

    # A directory path cannot be opened as SQLite: the failure must surface as
    # unavailable, not as a clean "not stagnating" result.
    broken = tmp_path / "directory-not-db"
    broken.mkdir()
    unavailable = run_intel_brief.update_brief_stagnation(
        "eng-x", "fp-1", db_path=broken, now_ts=100.0
    )
    assert unavailable["status"] == "unavailable"
    assert unavailable["tracked"] is False
    assert unavailable["detected"] is False
    assert unavailable["checks"] == 0
    assert unavailable["progress_confirmed"] is False
    assert "unavailable" in unavailable["reason"]


def test_stagnation_threshold_checks_and_persistence(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_STAGNATION_DISABLED", raising=False)
    path = tmp_path / "progress.db"
    path.touch()

    first = run_intel_brief.update_brief_stagnation(
        "eng-s", "fp-a", db_path=path, now_ts=100.0, review_seconds=0.0, min_checks=2
    )
    assert first["status"] == "progress"
    assert first["checks"] == 1
    assert first["tracked"] is True
    assert first["progress_confirmed"] is True

    second = run_intel_brief.update_brief_stagnation(
        "eng-s", "fp-a", db_path=path, now_ts=101.0, review_seconds=0.0, min_checks=2
    )
    assert second["status"] == "stagnant"
    assert second["detected"] is True
    assert second["checks"] == 2
    assert second["new_event"] is True
    assert second["progress_confirmed"] is False
    assert "no new findings" in second["reason"]

    # The check count and detection survive a restart (new call, same DB).
    third = run_intel_brief.update_brief_stagnation(
        "eng-s", "fp-a", db_path=path, now_ts=102.0, review_seconds=0.0, min_checks=2
    )
    assert third["checks"] == 3
    assert third["detected"] is True
    assert third["new_event"] is False

    # Genuine progress resets the window.
    reset = run_intel_brief.update_brief_stagnation(
        "eng-s", "fp-b", db_path=path, now_ts=103.0, review_seconds=0.0, min_checks=2
    )
    assert reset["status"] == "progress"
    assert reset["checks"] == 1
    assert reset["detected"] is False


# ── hypothesis UUID identifiers ───────────────────────────────────────────


def test_hypothesis_default_id_is_uuid_and_ref_is_separate(env):
    created = progress.upsert_hypothesis(
        env.eng, "Partner JWT HS256 key confusion may allow seeded access",
        methodology="jwt confusion", db_path=env.db,
    )
    assert created["created"] is True
    hid = created["hypothesis_id"]
    assert str(uuid.UUID(hid)) == hid
    hyp = created["hypothesis"]
    assert hyp["hypothesis_ref"].startswith("hyp-")

    # Idempotent retry and retrieval keep the same UUID.
    duplicate = progress.upsert_hypothesis(
        env.eng, "Partner JWT HS256 key confusion may allow seeded access", db_path=env.db,
    )
    assert duplicate["duplicate"] is True
    assert duplicate["hypothesis_id"] == hid
    listed = progress.list_hypotheses(env.eng, db_path=env.db)
    assert [item["id"] for item in listed] == [hid]
    assert listed[0]["hypothesis_ref"] == hyp["hypothesis_ref"]

    # Attempts resolve by UUID after restart.
    attempt = progress.record_hypothesis_attempt(
        env.eng, hid, tool="jwt_tool", result="blocked", db_path=env.db,
    )
    assert attempt["recorded"] is True and attempt["attempts"] == 1


def test_repository_normalizes_prefixed_hypothesis_ids():
    db_id, ref = HypothesisRepository.normalize_identifier(
        "hyp-h-274239a6-1ad2-4080-94b8-466a81d4149b", "eng-1", "key-1"
    )
    assert str(uuid.UUID(db_id)) == db_id
    assert ref == "hyp-h-274239a6-1ad2-4080-94b8-466a81d4149b"
    # Deterministic for retried writes.
    again, _ = HypothesisRepository.normalize_identifier(
        "hyp-h-274239a6-1ad2-4080-94b8-466a81d4149b", "eng-1", "key-1"
    )
    assert again == db_id
    # Valid UUID passes through unchanged.
    explicit = "11111111-2222-4333-8444-555555555555"
    assert HypothesisRepository.normalize_identifier(explicit, "eng-1")[0] == explicit


# ── lifecycle and canonical evidence ──────────────────────────────────────


def test_hypothesis_lifecycle_transitions_and_evidence_persist(env):
    created = progress.upsert_hypothesis(
        env.eng, "SQL injection style parameter bypass on search", db_path=env.db,
    )
    hid = created["hypothesis_id"]
    assert created["status"] == "UNVERIFIED"

    active = progress.update_hypothesis_status(
        env.eng, hid, "ACTIVE", rationale="selected for testing", db_path=env.db
    )
    assert active["updated"] is True
    testing = progress.update_hypothesis_status(
        env.eng, hid, "TESTING", rationale="scheduled probe", db_path=env.db
    )
    assert testing["updated"] is True

    supporting = progress.link_hypothesis_evidence(
        env.eng, hid, direction="supporting", evidence_ref="evidence/probe-1.json",
        source_tool="httpx", endpoint="https://app.example.test/search", db_path=env.db,
    )
    assert supporting["linked"] is True
    duplicate = progress.link_hypothesis_evidence(
        env.eng, hid, direction="supporting", evidence_ref="evidence/probe-1.json",
        db_path=env.db,
    )
    assert duplicate["duplicate"] is True

    contradicting = progress.link_hypothesis_evidence(
        env.eng, hid, direction="contradicting", evidence_ref="evidence/probe-2.json",
        db_path=env.db,
    )
    assert contradicting["linked"] is True

    # Evidence survives a fresh call (restart).
    evidence = progress.list_hypothesis_evidence(env.eng, hid, db_path=env.db)
    assert {item["evidence_ref"] for item in evidence} == {
        "evidence/probe-1.json", "evidence/probe-2.json",
    }
    directions = {item["evidence_ref"]: item["direction"] for item in evidence}
    assert directions["evidence/probe-1.json"] == "supporting"
    assert directions["evidence/probe-2.json"] == "contradicting"

    # A blocked tool test is inconclusive and never refutes the hypothesis.
    blocked = progress.apply_hypothesis_test_outcome(
        env.eng, hid, outcome="blocked", rationale="policy denied tool", db_path=env.db,
    )
    assert blocked["updated"] is True
    assert blocked["status"] == "INCONCLUSIVE"

    # Refutation requires canonical evidence.
    refused = progress.apply_hypothesis_test_outcome(
        env.eng, hid, outcome="refuted", db_path=env.db,
    )
    assert refused["updated"] is False and "evidence" in refused["reason"]

    # A supported outcome is not CONFIRMED.
    retest = progress.update_hypothesis_status(
        env.eng, hid, "TESTING", rationale="retest with evidence", db_path=env.db,
    )
    assert retest["updated"] is True
    supported = progress.apply_hypothesis_test_outcome(
        env.eng, hid, outcome="supported", evidence_ref="evidence/probe-1.json",
        db_path=env.db,
    )
    assert supported["status"] == "SUPPORTED"
    stored = progress.list_hypotheses(env.eng, db_path=env.db)[0]
    assert stored["status"] == "SUPPORTED"
    assert stored["supporting_evidence_refs"] == ["evidence/probe-1.json"]
    assert stored["refuting_evidence_refs"] == ["evidence/probe-2.json"]

    # Invalid transitions are refused; superseded is terminal.
    stale = progress.update_hypothesis_status(env.eng, hid, "SUPERSEDED", db_path=env.db)
    assert stale["updated"] is True
    terminal = progress.update_hypothesis_status(env.eng, hid, "ACTIVE", db_path=env.db)
    assert terminal["updated"] is False
    assert "invalid hypothesis transition" in terminal["reason"]

    # History is retained across the whole lifecycle.
    conn = sqlite3.connect(str(env.db))
    try:
        history = conn.execute(
            "SELECT from_status, to_status FROM hypothesis_history WHERE engagement_id = ? ORDER BY rowid",
            (env.eng,),
        ).fetchall()
    finally:
        conn.close()
    assert ("UNVERIFIED", "ACTIVE") in history
    assert ("ACTIVE", "TESTING") in history
    assert ("TESTING", "INCONCLUSIVE") in history
    assert ("TESTING", "SUPPORTED") in history
    assert ("SUPPORTED", "SUPERSEDED") in history


def test_cross_engagement_evidence_is_rejected(env):
    created = progress.upsert_hypothesis(
        env.eng, "Cross-engagement evidence guard", db_path=env.db,
    )
    conn = sqlite3.connect(str(env.db))
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS investigation_observations (
                   observation_id TEXT NOT NULL, engagement_id TEXT NOT NULL,
                   kind TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '',
                   target TEXT NOT NULL DEFAULT '', source_tool TEXT NOT NULL DEFAULT '',
                   action_id TEXT NOT NULL DEFAULT '', status_code INTEGER,
                   facts TEXT NOT NULL DEFAULT '{}', evidence_ref TEXT NOT NULL DEFAULT '',
                   observed_at TEXT NOT NULL, created_at TEXT NOT NULL,
                   PRIMARY KEY (engagement_id, observation_id))"""
        )
        conn.execute(
            """INSERT INTO investigation_observations
               (observation_id, engagement_id, kind, evidence_ref, observed_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            ("obs-other", "eng-other", "http", "evidence/other.json", at(0), at(0)),
        )
        conn.commit()
    finally:
        conn.close()
    refused = progress.link_hypothesis_evidence(
        env.eng, created["hypothesis_id"], direction="supporting",
        evidence_ref="observation:obs-other", observation_id="obs-other", db_path=env.db,
    )
    assert refused["linked"] is False
    assert "different engagement" in refused["reason"]
    bad = progress.link_hypothesis_evidence(
        env.eng, created["hypothesis_id"], direction="supporting",
        evidence_ref="evidence/x.json", evidence_engagement_id="eng-other", db_path=env.db,
    )
    assert bad["linked"] is False


# ── stagnation triggers persisted replanning ──────────────────────────────


def test_brief_stagnation_triggers_persisted_replan_with_cooldown(env, monkeypatch):
    objectives.set_original_goal(
        env.eng, "Find authentication weaknesses on the target",
        target="https://app.example.test", db_path=env.db,
    )
    # Seed activity that genuinely looks stagnant (repeated unsuccessful calls
    # with no material progress).
    for index in range(4):
        progress.record_activity(
            env.eng, "tool_call", tool="httpx",
            endpoint="https://app.example.test/api/login",
            hypothesis_id="hyp-auth",
            signature="httpx|login|same",
            outcome_class="EXECUTION_FAILED", response_class="server_5xx",
            material=False, now_ts=at(index * 10), db_path=env.db,
        )
    run_intel_brief.update_brief_stagnation(
        env.eng, "fp-stagnant", db_path=env.db,
        now_ts=BASE.timestamp() + 1000, review_seconds=0.0, min_checks=2,
    )
    stagnation = run_intel_brief.update_brief_stagnation(
        env.eng, "fp-stagnant", db_path=env.db,
        now_ts=BASE.timestamp() + 1001, review_seconds=0.0, min_checks=2,
    )
    assert stagnation["status"] == "stagnant"

    block = run_intel_brief._supervision_block(
        env.eng,
        target="https://app.example.test",
        objective="Find authentication weaknesses on the target",
        ctf_objective="",
        ctf_block={},
        hypotheses=[],
        findings=[],
        spec_recall={},
        db_path=env.db,
        stagnation=stagnation,
    )
    assert block["available"] is True
    replan = block["replan"]
    assert replan["replanned"] is True
    assert replan["decision_id"]
    selected = replan.get("selected_strategy") or {}
    assert selected.get("name")
    assert selected.get("strategy_key") != "httpx|login|same"

    decisions = progress.list_replan_decisions(env.eng, db_path=env.db)
    assert decisions
    decision = decisions[-1]
    assert decision["trigger_reason"]
    assert decision["selected_strategy"]["strategy_key"] == selected["strategy_key"]
    # The failed attempt and the old plan remain available.
    assert decision["failed_strategy"]
    events = []
    conn = sqlite3.connect(str(env.db))
    try:
        rows = conn.execute(
            "SELECT event_type FROM supervision_events WHERE engagement_id = ?",
            (env.eng,),
        ).fetchall()
        events = [row[0] for row in rows]
    finally:
        conn.close()
    assert "investigation.stagnation.detected" in events
    assert "investigation.replan.started" in events

    # Stagnation persists, but the replan now has a cooldown: it must not loop.
    again = run_intel_brief._supervision_block(
        env.eng,
        target="https://app.example.test",
        objective="Find authentication weaknesses on the target",
        ctf_objective="",
        ctf_block={},
        hypotheses=[],
        findings=[],
        spec_recall={},
        db_path=env.db,
        stagnation=stagnation,
    )
    assert again["replan"].get("replanned") in (False, None)
    assert len(progress.list_replan_decisions(env.eng, db_path=env.db)) == len(decisions)
