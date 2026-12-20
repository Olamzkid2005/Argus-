"""Shared per-engagement rate budget and response provenance tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runtime.engagement_rate import SharedEngagementRateBudget
from runtime.response_provenance import classify_response_provenance


@pytest.fixture()
def store(tmp_path, monkeypatch):
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    return db


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_rate_budget_is_shared_across_limiter_instances(tmp_path):
    clock = FakeClock()
    path = tmp_path / "rate-budget.sqlite"
    first = SharedEngagementRateBudget(path, clock=clock.time, sleep=clock.sleep)
    second = SharedEngagementRateBudget(path, clock=clock.time, sleep=clock.sleep)

    assert first.acquire("eng-1", "target.test", 2) is True
    assert second.acquire("eng-1", "target.test", 2) is True
    # Both slots in the one-second window are spent across the two processes.
    assert second.acquire("eng-1", "target.test", 2) is True
    assert clock.sleeps, "the third request must wait for the shared window"
    assert clock.now >= 0.9

    # A different engagement has its own budget.
    assert first.acquire("eng-2", "target.test", 2) is True
    assert len(clock.sleeps) == 1

    # A different host has its own budget.
    assert first.acquire("eng-1", "other.test", 2) is True


def test_rate_budget_shares_backpressure_and_recovers(tmp_path):
    clock = FakeClock()
    budget = SharedEngagementRateBudget(
        tmp_path / "rate-budget.sqlite", clock=clock.time, sleep=clock.sleep
    )
    assert budget.status("eng-1", "target.test", 10)["effective_rps"] == 10
    assert budget.record_backpressure("eng-1", "target.test", 10) == 5
    assert budget.status("eng-1", "target.test", 10)["effective_rps"] == 5
    assert budget.record_backpressure("eng-1", "target.test", 10) == 2.5
    status = budget.status("eng-1", "target.test", 10)
    assert status["effective_rps"] == 2.5
    budget.clear_backpressure("eng-1", "target.test")
    assert budget.status("eng-1", "target.test", 10)["effective_rps"] == 10


def test_response_provenance_distinguishes_origin_edge_and_challenge():
    origin = classify_response_provenance(
        {"status_code": 404, "headers": {"Server": "nginx"}, "body_preview": "not found"}
    )
    assert origin["layer"] == "origin"
    assert origin["origin_reached"] is True
    assert origin["challenge"] is False

    edge = classify_response_provenance(
        {
            "status_code": 200,
            "headers": {"Server": "cloudflare", "CF-RAY": "abc-123"},
            "body_preview": "{\"ok\":true}",
        }
    )
    assert edge["layer"] == "edge"
    assert edge["edge_reached"] is True
    assert edge["origin_reached"] is True
    assert edge["challenge"] is False

    challenge = classify_response_provenance(
        {
            "status_code": 403,
            "headers": {"Server": "cloudflare", "CF-Mitigated": "challenge"},
            "body_preview": "Just a moment...",
        }
    )
    assert challenge["layer"] == "challenge"
    assert challenge["edge_reached"] is True
    assert challenge["origin_reached"] is False
    assert challenge["challenge"] is True
    assert "just a moment" in challenge["challenge_marker"]


def test_attach_run_records_response_provenance_in_evidence(store):
    import run_engagement

    engagement_id = run_engagement.create_engagement("https://target.test")
    attached = run_engagement.attach_run(
        engagement_id,
        "httpx",
        "https://target.test",
        [
            {
                "title": "Blocked probe",
                "type": "WAF_BLOCK",
                "severity": "INFO",
                "endpoint": "https://target.test/api",
                "evidence": {
                    "http_response": {
                        "status_code": 403,
                        "headers": {
                            "Server": "cloudflare",
                            "CF-RAY": "abc-123",
                            "CF-Mitigated": "challenge",
                        },
                        "body_preview": "Just a moment...",
                    }
                },
            }
        ],
    )
    stored = json.loads(Path(attached["evidence_file"]).read_text(encoding="utf-8"))
    assert stored["response_provenance"][0]["layer"] == "challenge"
    from database.sqlite_backend import SQLiteFindingRepo

    repo = SQLiteFindingRepo(str(store))
    try:
        rows, _ = repo.get_findings_by_engagement(engagement_id)
    finally:
        repo.close()
    evidence = rows[0]["evidence"]
    if isinstance(evidence, str):
        evidence = json.loads(evidence)
    assert evidence["response_provenance"]["layer"] == "challenge"
    assert evidence["response_provenance"]["origin_reached"] is False
