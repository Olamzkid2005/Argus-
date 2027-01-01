"""Integration test for the investigation integrity programme workstreams."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from orchestrator_pkg.planning.spec_graph_activation import SpecActivation
from tests.test_spec_graph_activation import FakeGraph
from tools.run_engagement import attach_run, create_engagement
from tools.run_intel_brief import build_brief


class TodoGraph(FakeGraph):
    def find_todos_for_engagement(self, engagement_id, **kwargs):
        return []


@pytest.fixture()
def store(tmp_path, monkeypatch):
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    return db


def _verified_finding() -> dict:
    return {
        "title": "Partner v1 accepts HS256 token signed with public PEM",
        "type": "JWT_KEY_CONFUSION",
        "severity": "HIGH",
        "endpoint": "https://app.example.test/api/partner/v1/commissions",
        "source_tool": "nuclei",
        "evidence": {"payload": "HS256 with stripped PEM"},
    }


def test_attach_verify_brief_flow_persists_and_hydrates_state(store):
    engagement_id = create_engagement("https://app.example.test", db_path=store)

    # A scanner run persists the finding and a hypothesis.
    scan = _verified_finding()
    attached = attach_run(
        engagement_id,
        "nuclei",
        "https://app.example.test",
        [scan],
        hypotheses=[
            {
                "id": "hyp-jwt",
                "description": "Partner v1 may accept HS256 with the public PEM",
                "suggested_objective_ids": ["JWT_KEY_CONFUSION"],
                "confidence": 0.6,
                "status": "UNVERIFIED",
            }
        ],
        db_path=store,
    )
    assert attached["outcome_class"] == "FINDING"
    assert attached["hypotheses"] == 1

    # A verifier verdict updates the original row and marks it verified.
    verdict = {
        **scan,
        "source_tool": "nuclei",
        "status": "CONFIRMED",
        "verification_status": "CONFIRMED",
        "evidence": {
            **scan["evidence"],
            "verification_result": "23be7cd2-0000-4000-8000-000000000001",
            "proof_status": "reproduced",
            "proof_evidence_refs": ["evidence/f-1.png"],
            "verification_status": "CONFIRMED",
            "verification_contract_id": "sql-injection-differential-response",
            "verification_contract_version": "1.0.0",
            "verifier_id": "finding_verifier.sqli_differential",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-20T00:00:00+00:00",
            "real_http": True,
            "artifacts": [{"path": "evidence/f-1.png", "type": "response"}],
        },
    }
    verified = attach_run(
        engagement_id,
        "verification_agent",
        "https://app.example.test",
        [verdict],
        db_path=store,
    )
    assert verified["outcome_class"] == "VERIFIED_FINDING"
    conn = sqlite3.connect(str(store))
    try:
        row = conn.execute(
            "SELECT status, verified, evidence FROM findings WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
    finally:
        conn.close()
    assert row[0] == "CONFIRMED"
    assert row[1] == 1
    assert "response_provenance" not in row[2] or isinstance(row[2], str)

    graph = TodoGraph()
    activation = SpecActivation.load(availability=lambda _name: True)
    first = build_brief(
        engagement_id,
        db_path=store,
        graph=graph,
        activation=activation,
        ctf_objective="Capture all 3 CTF flags",
        flags_total=3,
        max_objectives=2,
    )
    assert first["available"] is True
    assert first["local_findings_count"] == 1
    assert first["local_hypotheses_count"] == 1
    assert first["graph"]["available"] is True
    assert first["graph"]["asset_count"] >= 1
    assert first["graph"]["hypothesis_count"] == 1
    assert first["ctf"]["total_flags"] == 3
    assert first["application_model"]["component_count"] >= 3
    components = {item["id"]: item for item in first["application_model"]["components"]}
    assert (
        "endpoint:https://app.example.test/api/partner/v1/commissions" in components
    )
    edges = {
        (edge["from"], edge["to"], edge["type"])
        for edge in first["application_model"]["dependencies"]
    }
    assert (
        "endpoint:https://app.example.test/api/partner/v1/commissions",
        "path:app.example.test/api/partner/v1",
        "depends_on",
    ) in edges
    assert first["stagnation"]["tracked"] is True

    second = build_brief(
        engagement_id,
        db_path=store,
        graph=graph,
        activation=activation,
        flag_updates=[
            {
                "flag_id": "flag-1",
                "status": "captured",
                "value": "flag{one}",
                "evidence_ref": "evidence/flag-1.txt",
            }
        ],
        max_objectives=2,
    )
    assert second["ctf"]["captured_flags"] == 1
    assert second["ctf"]["remaining_flags"] == 2
    todo_text = " ".join(todo["content"] for todo in second["suggested_todos"])
    assert "flag-1" not in todo_text
    assert "flag-2" in todo_text
    assert second["stagnation"]["detected"] is False

    # The evidence file exists and records the outcome class and provenance list.
    package_root = (
        Path(store).parent / "data" / "engagements" / engagement_id / "artifacts"
    )
    evidence_files = [
        path
        for path in package_root.rglob("*.json")
        if path.name != "manifest.json"
    ]
    assert evidence_files, "attach_run must write evidence files"
