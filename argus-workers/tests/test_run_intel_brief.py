"""Free-form intelligence brief helper tests."""

from __future__ import annotations

import sqlite3
import uuid

import pytest

from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.planning.spec_graph_activation import (
    DualGraphActivator,
    SpecActivation,
)
from tests.test_spec_graph_activation import FakeGraph
from tools.run_intel_brief import _suggested_todos, build_brief


class TodoGraph(FakeGraph):
    def __init__(self, todos):
        super().__init__()
        self._todos = list(todos)

    def find_todos_for_engagement(self, engagement_id, **kwargs):
        return [dict(row, engagement_id=engagement_id) for row in self._todos]


def _activation():
    return SpecActivation.load(availability=lambda _name: True)


def _seed_db(tmp_path):
    db_path = tmp_path / "assessments.db"
    findings = SQLiteFindingRepo(str(db_path))
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """INSERT INTO engagements (id, org_id, target, target_url, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    "eng-brief",
                    "local",
                    "https://app.example.test",
                    "https://app.example.test",
                    "active",
                ),
            )
            conn.commit()
        finally:
            conn.close()
        findings.create_finding(
            "eng-brief",
            "xss",
            "MEDIUM",
            "https://app.example.test/search",
            {"evidence_file": "/tmp/evidence/xss.json"},
            0.8,
            "nuclei",
            title="Reflected XSS",
        )
    finally:
        findings.close()
    return db_path


def test_build_brief_exposes_spec_and_suggested_todos(tmp_path):
    db_path = _seed_db(tmp_path)

    brief = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=3,
    )

    assert brief["available"] is True
    assert brief["engagement_id"] == "eng-brief"
    assert brief["target"] == "https://app.example.test"
    assert brief["local_findings_count"] == 1
    assert brief["spec"]["available"] is True
    assert brief["spec"]["summary"]["applicable_count"] > 0
    objectives = brief["spec"]["outstanding_objectives"]
    assert 1 <= len(objectives) <= 3
    assert all(item["usable_tools"] for item in objectives)
    todos = brief["suggested_todos"]
    assert todos
    assert any(todo["content"].startswith("SPEC ") for todo in todos)
    assert all(todo["status"] == "pending" for todo in todos)
    assert brief["authorization"]["grants_execution"] is False


def test_build_brief_attaches_local_findings_to_available_graph(tmp_path):
    db_path = _seed_db(tmp_path)
    graph = TodoGraph([])

    brief = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=graph,
        activation=_activation(),
        max_objectives=2,
    )

    assert brief["graph"]["available"] is True
    assert brief["graph"]["finding_count"] == 1
    findings = brief["graph"]["findings"]
    assert findings[0]["title"] == "Reflected XSS"
    assert findings[0]["source_tool"] == "nuclei"
    assert findings[0]["evidence_refs"] == ["/tmp/evidence/xss.json"]
    assert brief["local_findings_count"] == 1


def test_build_brief_prioritizes_graph_hypotheses_and_planner_todos():
    graph = TodoGraph(
        [
            {
                "status": "open",
                "todo_type": "coverage_gap",
                "payload": {"objective": "Verify exposed admin panel"},
            }
        ]
    )
    activator = DualGraphActivator(graph, "eng-graph")
    activator.record_hypothesis(
        "H-1",
        "Login may be vulnerable to SQL injection",
        suggested_objective_ids=["WEB.INJECTION.SQL_INJECTION"],
    )

    brief = build_brief(
        "eng-graph",
        target="https://app.example.test",
        objective="quick recon",
        db_path="/nonexistent/assessments.db",
        graph=graph,
        activation=_activation(),
        max_objectives=2,
    )

    assert brief["focus"] == "quick recon"
    assert brief["graph"]["available"] is True
    assert brief["graph"]["hypothesis_count"] == 1
    assert brief["graph"]["suggested_objective_ids"] == [
        "WEB.INJECTION.SQL_INJECTION"
    ]
    assert brief["planner_todos"][0]["content"] == "Verify exposed admin panel"
    todos = brief["suggested_todos"]
    assert todos[0]["content"].startswith("Test hypothesis H-1")
    assert todos[0]["priority"] == "high"
    assert any(todo["content"] == "Verify exposed admin panel" for todo in todos)
    # The graph-hinted objective should be first among SPEC objectives.
    spec = brief["spec"]["outstanding_objectives"]
    assert spec and spec[0]["objective_id"] == "WEB.INJECTION.SQL_INJECTION"


def test_build_brief_tracks_ctf_flags_across_restarts(tmp_path):
    db_path = _seed_db(tmp_path)

    first = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        ctf_objective="Capture all 4 CTF flags on the target",
        flags_total=4,
        max_objectives=2,
    )
    assert first["available"] is True
    ctf = first["ctf"]
    assert ctf["tracked"] is True
    assert ctf["total_flags"] == 4
    assert ctf["captured_flags"] == 0
    assert ctf["complete"] is False
    assert [flag["status"] for flag in ctf["flags"]] == ["not_started"] * 4
    assert any("flag-1" in todo["content"] for todo in first["suggested_todos"])

    # The objective string alone also creates the ledger and seeds the flags.
    auto = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        objective="Capture 4 CTF flags",
        max_objectives=2,
    )
    assert auto["ctf"]["total_flags"] == 4

    updated = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        flag_updates=[
            {
                "flag_id": "flag-1",
                "label": "Key confusion",
                "status": "captured",
                "value": "flag{one}",
                "evidence_ref": "evidence/flag-1.txt",
            },
            {"flag_id": "flag-2", "status": "in_progress"},
        ],
        max_objectives=2,
    )
    assert updated["ctf"]["update"]["errors"] == []
    assert updated["ctf"]["captured_flags"] == 1
    assert updated["ctf"]["remaining_flags"] == 3
    captured_todos = [todo["content"] for todo in updated["suggested_todos"]]
    assert not any("flag-1" in content for content in captured_todos)
    assert any("flag-2" in content for content in captured_todos)

    # A new brief call reads the same durable SQLite ledger.
    reloaded = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
    )
    ctf = reloaded["ctf"]
    assert ctf["captured_flags"] == 1
    flag = next(item for item in ctf["flags"] if item["flag_id"] == "flag-1")
    assert flag["status"] == "captured"
    assert flag["value"] == "flag{one}"
    assert flag["evidence_ref"] == "evidence/flag-1.txt"
    assert "update" in ctf


def test_build_brief_refuses_ctf_capture_without_proof(tmp_path):
    db_path = _seed_db(tmp_path)
    brief = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        ctf_objective="Capture 2 CTF flags",
        flag_updates=[{"flag_id": "flag-1", "status": "captured"}],
        max_objectives=1,
    )
    assert brief["ctf"]["update"]["errors"]
    assert brief["ctf"]["captured_flags"] == 0
    assert brief["ctf"]["complete"] is False


def test_build_brief_requires_engagement_id():
    brief = build_brief("", graph=None)
    assert brief["available"] is False
    assert brief["reason"] == "engagement_id is required"


def test_suggested_todos_dedupes_and_caps():
    hypotheses = [
        {
            "hypothesis_id": f"H-{i}",
            "description": "same" if i else "Check XSS",
            "verification_state": "unverified",
        }
        for i in range(20)
    ]
    todos = _suggested_todos(
        hypotheses=hypotheses,
        selected_objectives=[
            {"objective_id": "OBJ-1", "name": "SQL injection", "usable_tools": ["sqlmap"]}
        ],
        planner_todos=[{"content": "Check XSS", "status": "pending", "priority": "medium"}],
    )
    assert len(todos) <= 12
    contents = [todo["content"] for todo in todos]
    assert "Check XSS" not in contents  # hypothesis content is prefixed and kept once
    assert len(contents) == len(set(contents))
    # A verified hypothesis is planning data already handled, not a new todo.
    verified = _suggested_todos(
        hypotheses=[
            {
                "hypothesis_id": "H-OK",
                "description": "Already confirmed",
                "verification_state": "verified",
            }
        ],
        selected_objectives=[],
        planner_todos=[],
    )
    assert verified == []


try:
    import pgserver  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    pgserver = None


def _reset_connection_manager():
    import database.connection as connection

    if connection._db is not None:
        connection._db.close()
    connection._db = None


@pytest.fixture(scope="module")
def pg_url_brief(tmp_path_factory):
    if pgserver is None:
        pytest.skip("pgserver unavailable for PostgreSQL intelligence brief test")
    server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata_intel_brief")))
    url = server.get_uri()
    _reset_connection_manager()
    from database.migrations.runner import run_migrations

    run_migrations(url)
    yield url
    _reset_connection_manager()
    server.cleanup()


def test_build_brief_reads_postgres_target_and_findings(pg_url_brief, monkeypatch):
    from database.repositories.engagement_repository import EngagementRepository
    from database.repositories.finding_repository import FindingRepository

    monkeypatch.setenv("DATABASE_URL", pg_url_brief)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    _reset_connection_manager()
    try:
        created = EngagementRepository().create(
            {
                "org_id": str(uuid.uuid4()),
                "target": "https://pg-brief.example.test",
                "target_url": "https://pg-brief.example.test",
                "status": "active",
            }
        )
        engagement_id = str(created["id"])
        FindingRepository().create_finding(
            engagement_id,
            "xss",
            "MEDIUM",
            "https://pg-brief.example.test/search",
            {"evidence_file": "/tmp/evidence/pg-xss.json"},
            0.8,
            "nuclei",
        )

        brief = build_brief(
            engagement_id,
            target="",
            db_path=None,
            graph=None,
            activation=_activation(),
            max_objectives=2,
        )

        assert brief["available"] is True
        assert brief["target"] == "https://pg-brief.example.test"
        assert brief["local_findings_count"] == 1
        assert brief["spec"]["available"] is True
    finally:
        _reset_connection_manager()
