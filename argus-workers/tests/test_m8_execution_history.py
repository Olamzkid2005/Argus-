"""Milestone 8: persisted execution-history bridge (free-flow + collaboration)."""

from __future__ import annotations

from agent.collaboration.authority import DelegationAuthority
from agent.collaboration.store import CollaborationStore
from supervision import freeflow_tasks
from tools import investigation_supervision


def test_execution_history_aggregates_freeflow_tasks_and_collaboration(tmp_path, monkeypatch):
    db_path = tmp_path / "assessments.db"
    collab_db = tmp_path / "collab.db"
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(collab_db))

    freeflow_tasks.sync_tasks(
        "eng-m8",
        [{"task_id": "task-1", "content": "Map endpoints", "status": "pending"}],
        session_id="sess-m8",
        db_path=db_path,
    )

    authority = DelegationAuthority(store=CollaborationStore(collab_db), journal=None)
    root = authority.create_root(
        "eng-m8",
        role="Authority Coordinator",
        objective="Investigate https://m8.example.test",
        session_id="sess-m8",
        scope=["m8.example.test"],
        target="https://m8.example.test",
    )
    child = authority.delegate(root["id"], objective="recon", reason="map surface")
    discovery = authority.publish_discovery(
        child["id"],
        "endpoint",
        "Discovered /internal/admin",
        payload={"method": "GET"},
        evidence_refs=["ev-m8-disc"],
    )

    result = investigation_supervision.dispatch(
        "execution-history",
        {
            "engagement_id": "eng-m8",
            "session_id": "sess-m8",
            "db_path": str(db_path),
        },
    )

    assert result["engagement_id"] == "eng-m8"
    assert result["session_id"] == "sess-m8"
    assert result["freeflow_tasks"]
    assert result["freeflow_tasks"][0]["content"] == "Map endpoints"
    assert result["freeflow_task_counts"]["pending"] == 1

    collab = result["collaboration"]
    assert collab["available"] is True
    agent_ids = {agent["id"] for agent in collab["agents"]}
    assert {root["id"], child["id"]} <= agent_ids
    assert any(item["id"] == discovery["id"] for item in collab["discoveries"])
    assert collab["events"]
    assert isinstance(collab["messages"], list)
    assert isinstance(collab["verification_assignments"], list)


def test_execution_history_reports_missing_collaboration_store(tmp_path, monkeypatch):
    db_path = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "missing-collab.db"))
    freeflow_tasks.sync_tasks(
        "eng-m8-missing",
        ["Check headers"],
        db_path=db_path,
    )

    result = investigation_supervision.dispatch(
        "execution-history",
        {"engagement_id": "eng-m8-missing", "db_path": str(db_path)},
    )

    assert result["freeflow_tasks"]
    assert result["collaboration"]["available"] is False
    assert "not found" in result["collaboration"]["reason"]
