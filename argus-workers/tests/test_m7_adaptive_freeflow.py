"""Milestone 7: adaptive free-flow tasks, discoveries and failure replanning."""

from __future__ import annotations

import sqlite3

from agent.collaboration.authority import DelegationAuthority
from agent.collaboration.store import CollaborationStore
from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.planning.spec_graph_activation import SpecActivation
from supervision import freeflow_tasks, progress
from tools.run_intel_brief import build_brief


def _activation():
    return SpecActivation.load(availability=lambda _name: True)


def _seed(tmp_path, monkeypatch):
    db_path = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db_path))
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "collab.db"))
    for name in ("ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.delenv(name, raising=False)
    findings = SQLiteFindingRepo(str(db_path))
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """INSERT INTO engagements (id, org_id, target, target_url, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    "eng-m7",
                    "local",
                    "https://m7.example.test",
                    "https://m7.example.test",
                    "active",
                ),
            )
            conn.commit()
        finally:
            conn.close()
        findings.create_finding(
            "eng-m7",
            "xss",
            "MEDIUM",
            "https://m7.example.test/search",
            {"evidence_file": "/tmp/evidence/m7-xss.json"},
            0.8,
            "nuclei",
            title="Reflected XSS",
        )
    finally:
        findings.close()
    return db_path


def test_brief_persists_deduplicated_engagement_tasks(tmp_path, monkeypatch):
    db_path = _seed(tmp_path, monkeypatch)
    brief = build_brief(
        "eng-m7",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-m7",
    )
    assert brief["available"] is True
    persisted = brief["freeflow_tasks"]
    assert persisted["persisted"] is True
    assert persisted["count"] >= 1
    content = brief["suggested_todos"][0]["content"]

    # A todowrite update advances the same engagement task instead of adding a
    # duplicate, and a later brief does not regress a completed task.
    synced = freeflow_tasks.sync_tasks(
        "eng-m7",
        [{"content": content, "status": "completed", "priority": "high"}],
        session_id="sess-m7",
        source="todo",
        replace=True,
        db_path=db_path,
    )
    assert synced["added"] == 0
    assert synced["updated"] == 1
    tasks = freeflow_tasks.list_tasks("eng-m7", db_path=db_path)
    matches = [task for task in tasks if task["content"].lower() == content.lower()]
    assert len(matches) == 1
    assert matches[0]["status"] == "completed"

    second = build_brief(
        "eng-m7",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-m7",
    )
    assert second["freeflow_tasks"]["persisted"] is True
    after = [
        task
        for task in freeflow_tasks.list_tasks("eng-m7", db_path=db_path)
        if task["content"].lower() == content.lower()
    ]
    assert len(after) == 1
    assert after[0]["status"] == "completed"

    # Session todo sync replaced the old pending list with the completed item;
    # no open duplicate remains.
    assert all(
        task["status"] != "pending" or task["content"].lower() != content.lower()
        for task in freeflow_tasks.list_tasks("eng-m7", db_path=db_path)
    )


def test_child_discovery_influences_coordinator_brief_and_tasks(tmp_path, monkeypatch):
    db_path = _seed(tmp_path, monkeypatch)
    collab_db = tmp_path / "collab.db"
    authority = DelegationAuthority(store=CollaborationStore(collab_db))
    root = authority.create_root(
        "eng-m7",
        role="Authority Coordinator",
        objective="Investigate https://m7.example.test",
        session_id="sess-m7",
        scope=["m7.example.test"],
        target="https://m7.example.test",
    )
    child = authority.delegate(root["id"], objective="recon", reason="map surface")
    discovery = authority.publish_discovery(
        child["id"],
        "endpoint",
        "Discovered hidden admin route /internal/admin",
        payload={"method": "GET"},
        evidence_refs=["ev-m7-disc"],
    )
    brief = build_brief(
        "eng-m7",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-m7",
    )
    assert brief["collaboration_discoveries"]["available"] is True
    ids = [item["id"] for item in brief["collaboration_discoveries"]["discoveries"]]
    assert discovery["id"] in ids
    assert brief["plan_influence"]["collaboration_discoveries"]["count"] >= 1
    assert any(
        "/internal/admin" in str(todo.get("content") or "")
        for todo in brief["suggested_todos"]
    )
    assert any(
        "/internal/admin" in task["content"]
        for task in freeflow_tasks.list_tasks("eng-m7", db_path=db_path)
    )


def test_unavailable_tool_forces_replan_and_alternative_todo(tmp_path, monkeypatch):
    db_path = _seed(tmp_path, monkeypatch)
    goal = progress.replan_investigation(
        "eng-m7",
        objective="Investigate https://m7.example.test",
        target="https://m7.example.test",
        force=True,
        permitted_tools=["httpx", "nuclei", "sqlmap", "ffuf"],
        db_path=db_path,
    )
    assert goal["replanned"] is True
    progress.record_tool_call(
        "eng-m7",
        "sqlmap",
        endpoint="https://m7.example.test/search",
        error="sqlmap binary not installed",
        unsuccessful=True,
        db_path=db_path,
    )
    brief = build_brief(
        "eng-m7",
        target="https://m7.example.test",
        objective="Investigate https://m7.example.test",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-m7",
    )
    evaluation = brief["evaluation"]
    assert "sqlmap" in evaluation.get("failed_tools", [])
    assert "sqlmap" in str(brief["suggested_todos"])
    assert any(
        "failure" in str(todo.get("content") or "").lower() or "alternative" in str(todo.get("content") or "").lower()
        for todo in brief["suggested_todos"]
    )
    tasks = freeflow_tasks.list_tasks("eng-m7", db_path=db_path)
    assert any("failure" in task["content"].lower() or "alternative" in task["content"].lower() for task in tasks)
    # A second brief must not force a duplicate replan for the same failure.
    decisions_before = progress.list_replan_decisions("eng-m7", db_path=db_path)
    second = build_brief(
        "eng-m7",
        target="https://m7.example.test",
        objective="Investigate https://m7.example.test",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-m7",
    )
    assert second["available"] is True
    decisions_after = progress.list_replan_decisions("eng-m7", db_path=db_path)
    assert len(decisions_after) == len(decisions_before)


def test_todo_replace_does_not_cancel_another_sessions_tasks(tmp_path, monkeypatch):
    db_path = _seed(tmp_path, monkeypatch)
    freeflow_tasks.sync_tasks(
        "eng-m7",
        [{"content": "Coordinator task", "status": "pending", "priority": "high"}],
        session_id="sess-a",
        source="brief",
        db_path=db_path,
    )
    freeflow_tasks.sync_tasks(
        "eng-m7",
        [{"content": "Child task", "status": "pending", "priority": "high"}],
        session_id="sess-b",
        source="brief",
        db_path=db_path,
    )
    synced = freeflow_tasks.sync_tasks(
        "eng-m7",
        [{"content": "Child task", "status": "in_progress", "priority": "high"}],
        session_id="sess-b",
        source="todo",
        replace=True,
        db_path=db_path,
    )
    assert synced["cancelled"] == 0
    tasks = freeflow_tasks.list_tasks("eng-m7", include_cancelled=True, db_path=db_path)
    by_content = {task["content"]: task for task in tasks}
    assert by_content["Coordinator task"]["status"] == "pending"
    assert by_content["Child task"]["status"] == "in_progress"


def test_brief_reads_default_collab_store_without_env_override(tmp_path, monkeypatch):
    db_path = _seed(tmp_path, monkeypatch)
    monkeypatch.delenv("ARGUS_COLLABORATION_DB", raising=False)
    collab_path = tmp_path / "default-collab.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(collab_path))
    authority = DelegationAuthority(store=CollaborationStore(collab_path))
    root = authority.create_root(
        "eng-m7",
        role="Authority Coordinator",
        objective="Investigate https://m7.example.test",
        session_id="sess-m7",
        scope=["m7.example.test"],
        target="https://m7.example.test",
    )
    child = authority.delegate(root["id"], role="recon", objective="map surface", reason="map surface")
    discovery = authority.publish_discovery(
        child["id"],
        "endpoint",
        "Discovered default-store route /internal/default",
        payload={"method": "GET"},
        evidence_refs=["ev-m7-default"],
    )
    brief = build_brief(
        "eng-m7",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-m7",
    )
    ids = [item["id"] for item in brief["collaboration_discoveries"]["discoveries"]]
    assert discovery["id"] in ids
