"""Stagnation tracking and application dependency model tests."""

from __future__ import annotations

from pathlib import Path

from tools.run_intel_brief import (
    _application_dependency_model,
    update_brief_stagnation,
)


def _seed_engagement(db_path: Path, engagement_id: str = "eng-progress") -> None:
    db_path.touch()


def test_stagnation_tracker_detects_repeated_unchanged_briefs(tmp_path):
    db_path = tmp_path / "progress.db"
    _seed_engagement(db_path)

    first = update_brief_stagnation(
        "eng-progress", "fp-1", db_path=db_path, now_ts=100.0, review_seconds=300.0
    )
    assert first["tracked"] is True
    assert first["checks"] == 1
    assert first["detected"] is False

    second = update_brief_stagnation(
        "eng-progress", "fp-1", db_path=db_path, now_ts=200.0, review_seconds=300.0
    )
    assert second["checks"] == 2
    assert second["detected"] is False

    third = update_brief_stagnation(
        "eng-progress", "fp-1", db_path=db_path, now_ts=400.0, review_seconds=300.0
    )
    assert third["checks"] == 3
    assert third["detected"] is True
    assert third["new_event"] is True
    assert third["stable_seconds"] == 300.0
    assert "no new findings" in third["reason"]
    assert "Change strategy" in third["suggestion"]

    # The event is announced once; it stays detected on later unchanged checks.
    fourth = update_brief_stagnation(
        "eng-progress", "fp-1", db_path=db_path, now_ts=500.0, review_seconds=300.0
    )
    assert fourth["detected"] is True
    assert fourth["new_event"] is False

    # New evidence resets the stable window.
    changed = update_brief_stagnation(
        "eng-progress", "fp-2", db_path=db_path, now_ts=600.0, review_seconds=300.0
    )
    assert changed["checks"] == 1
    assert changed["detected"] is False
    assert changed["new_event"] is False


def test_application_dependency_model_links_components_and_hypotheses():
    findings = [
        {
            "id": "f-1",
            "type": "JWT_KEY_CONFUSION",
            "endpoint": "https://app.example.test/api/partner/v1/commissions",
            "source_tool": "verification_agent",
        },
        {
            "id": "f-2",
            "type": "JWT_KEY_CONFUSION",
            "endpoint": "https://app.example.test/api/partner/v1/keys",
            "source_tool": "httpx",
        },
    ]
    hypotheses = [
        {
            "id": "hyp-1",
            "description": "v1 accepts HS256 signed with the public PEM",
            "suggested_objective_ids": ["JWT_KEY_CONFUSION"],
        }
    ]
    model = _application_dependency_model(findings, hypotheses)
    assert model["available"] is True
    assert model["component_count"] >= 6
    assert model["dependency_count"] >= 5
    components = {item["id"]: item for item in model["components"]}
    assert "finding_type:jwt_key_confusion" in components
    assert any(
        item["kind"] == "host" and item["label"] == "app.example.test"
        for item in model["components"]
    )
    assert any(
        item["kind"] == "endpoint"
        and item["label"].endswith("/api/partner/v1/commissions")
        for item in model["components"]
    )
    edges = {(edge["from"], edge["to"], edge["type"]) for edge in model["dependencies"]}
    assert (
        "endpoint:https://app.example.test/api/partner/v1/commissions",
        "path:app.example.test/api/partner/v1",
        "depends_on",
    ) in edges
    assert (
        "path:app.example.test/api/partner/v1",
        "path:app.example.test/api/partner",
        "depends_on",
    ) in edges
    assert (
        "hypothesis:hyp-1",
        "objective:JWT_KEY_CONFUSION",
        "targets",
    ) in edges


def test_application_dependency_model_handles_empty_state():
    model = _application_dependency_model([], [])
    assert model["available"] is True
    assert model["component_count"] == 0
    assert model["dependency_count"] == 0
    assert model["components"] == []
    assert model["dependencies"] == []
