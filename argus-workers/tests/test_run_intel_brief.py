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
from tools.run_intel_brief import _spec_recall_block, _suggested_todos, build_brief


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
    assert brief["graph"]["asset_count"] >= 1
    assert any(
        asset.get("display_value") == "https://app.example.test/search"
        for asset in brief["graph"]["assets"]
    )
    assert brief["graph"]["finding_count"] == 1
    findings = brief["graph"]["findings"]
    assert findings[0]["title"] == "Reflected XSS"
    assert findings[0]["source_tool"] == "nuclei"
    assert findings[0]["evidence_refs"] == ["/tmp/evidence/xss.json"]
    assert brief["local_findings_count"] == 1


def test_build_brief_hydrates_persisted_hypotheses_into_graph(tmp_path):
    db_path = _seed_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """INSERT INTO hypotheses
               (id, engagement_id, description, confidence, status,
                suggested_tools, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "hyp-1",
                "eng-brief",
                "Partner JWT key confusion may allow seeded partner access",
                0.8,
                "UNVERIFIED",
                '["jwt-tool", "verification-agent"]',
                "2026-12-20T00:00:00+00:00",
                "2026-12-20T00:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    graph = TodoGraph([])
    brief = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=graph,
        activation=_activation(),
        max_objectives=1,
    )
    assert brief["local_hypotheses_count"] == 1
    assert brief["graph"]["hypothesis_count"] == 1
    hypothesis = brief["graph"]["hypotheses"][0]
    assert hypothesis["description"].startswith("Partner JWT key confusion")
    assert hypothesis["suggested_objective_ids"] == ["jwt-tool", "verification-agent"]


def test_build_brief_includes_spec_recall_and_suggested_experience(monkeypatch, tmp_path):
    db_path = _seed_db(tmp_path)

    def fake_recall(*args, **kwargs):
        return {
            "available": True,
            "objective": "jwt key confusion",
            "reason": "1 applicable experience(s)",
            "applicable_count": 1,
            "candidates": [
                {
                    "experience_id": "exp-1",
                    "category": "jwt",
                    "objective": "jwt key confusion",
                    "applicable": True,
                }
            ],
            "packet": "Use the public RSA PEM as HS256 secret on v1",
            "intents": [],
        }

    monkeypatch.setattr(
        "tools.run_intel_brief._spec_recall_block", fake_recall
    )
    brief = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        ctf_objective="Capture 4 CTF flags",
        max_objectives=1,
    )
    assert brief["spec_recall"]["available"] is True
    assert brief["spec_recall"]["packet"] == "Use the public RSA PEM as HS256 secret on v1"
    contents = [todo["content"] for todo in brief["suggested_todos"]]
    assert any("Apply SPEC experience" in content and "exp-1" in content for content in contents)


def test_spec_recall_block_handles_service_result_and_failure(monkeypatch):
    monkeypatch.setattr("tools.run_intel_brief._postgres_mode", lambda: True)

    class FakeResult:
        def to_dict(self):
            return {
                "objective": "jwt key confusion",
                "reason": "1 applicable experience(s)",
                "applicable": 1,
                "candidates": [
                    {
                        "experience_id": "exp-1",
                        "category": "jwt",
                        "objective": "jwt key confusion",
                        "applicable": True,
                        "score": 0.9,
                        "state": "verified",
                        "exclusion_reasons": [],
                        "evidence_refs": ["evidence/fm-01.json"],
                    }
                ],
                "packet": "verified procedure",
                "intents": [],
            }

    class FakeService:
        def __init__(self, *args, **kwargs):
            pass

        def recall_for_objective(self, query, **kwargs):
            assert "jwt" in query
            assert kwargs["engagement_id"] == "eng-1"
            return FakeResult()

    monkeypatch.setattr("spec.service.SpecService", FakeService)
    block = _spec_recall_block(
        "eng-1",
        objective="jwt key confusion",
        target="https://ctf.example.test",
    )
    assert block["available"] is True
    assert block["applicable_count"] == 1
    assert block["candidates"][0]["experience_id"] == "exp-1"
    assert block["packet"] == "verified procedure"

    class BrokenService:
        def __init__(self, *args, **kwargs):
            pass

        def recall_for_objective(self, *args, **kwargs):
            raise RuntimeError("store offline")

    monkeypatch.setattr("spec.service.SpecService", BrokenService)
    failed = _spec_recall_block(
        "eng-1", objective="jwt", target="https://ctf.example.test"
    )
    assert failed["available"] is False
    assert "store offline" in failed["reason"]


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


def test_build_brief_automatically_learns_verified_finding(tmp_path, monkeypatch):
    """argus-intelligence writes SPEC from persisted verified findings itself.

    A free-form session does not run the orchestrator's verification-close
    pass, so the brief must sweep the engagement's local findings and their
    canonical verification_results rows into the same learner. The learner
    still re-validates the persisted row; this test proves the row is paired
    and stored as reusable experience without an explicit CLI/tool write.
    """
    import json

    from database.sqlite_backend import SQLiteEngagementRepo
    from spec.service import reset_spec_service
    from spec.store import _SQLiteSpecStore
    from tools.verification.contracts import contracts

    db_path = tmp_path / "spec-live.db"
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db_path))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_CONTINUITY_DB", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)
    monkeypatch.delenv("ARGUS_RUN_DB", raising=False)

    tenant = "00000000-0000-0000-0000-00000000a101"
    created = SQLiteEngagementRepo(str(db_path)).create(
        {
            "org_id": tenant,
            "target": "https://example.com",
            "target_url": "https://example.com",
            "status": "running",
        }
    )
    engagement_id = str(created["id"])
    contract = contracts()[0]
    evidence_ref = "/tmp/argus-proof-intel.json"
    result_id = "vr-intel-1"

    findings = SQLiteFindingRepo(str(db_path))
    try:
        finding_id = findings.create_finding(
            engagement_id,
            "xss",
            "MEDIUM",
            "https://example.com/search",
            {
                "proof_status": "reproduced",
                "real_http": True,
                "proof_evidence_refs": [evidence_ref],
            },
            0.9,
            contract.verifier_id,
            title="Reflected XSS",
        )
    finally:
        findings.close()

    evidence = {
        "proof_status": "reproduced",
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "reproduced": True,
        "real_http": True,
        "artifacts": [{"path": evidence_ref, "type": "response"}],
    }
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """INSERT INTO verification_results (
                id, engagement_id, finding_id, target, contract_id, contract_version,
                verifier_id, verifier_version, proof_status, reproduced, supported,
                completed, evidence_refs, control_refs, artifacts, evidence,
                blocked_reason, scope_context, authorization_context,
                payload_digest, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result_id,
                engagement_id,
                finding_id,
                "https://example.com",
                contract.contract_id,
                contract.version,
                contract.verifier_id,
                contract.verifier_version,
                "reproduced",
                1,
                1,
                1,
                json.dumps([evidence_ref]),
                json.dumps([]),
                json.dumps(evidence["artifacts"]),
                json.dumps(evidence),
                "",
                json.dumps({"engagement_id": engagement_id}),
                json.dumps({"authorized": True}),
                "test-payload-digest",
                "2026-12-19T10:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    reset_spec_service()
    try:
        brief = build_brief(
            engagement_id,
            objective="reflected xss",
            db_path=db_path,
            graph=None,
            activation=_activation(),
            max_objectives=2,
        )

        learning = brief["spec_learning"]
        assert learning["available"] is True
        assert learning["attempted"] == 1
        assert learning["accepted"] == 1
        assert learning["verified_submissions"] == 1

        store = _SQLiteSpecStore(str(db_path))
        try:
            rows = store.list_all(tenant, limit=20)
            assert any(
                row.verification_result_id == result_id for row in rows
            ), "the verified finding was not written to SPEC"
        finally:
            store.close()
    finally:
        reset_spec_service()


def test_build_brief_learns_supervision_replan_decisions_once(tmp_path, monkeypatch):
    """Free-form replan_decisions are adapted and learned as SPEC diagnostics."""
    from database.sqlite_backend import SQLiteEngagementRepo
    from spec.service import reset_spec_service
    from spec.store import _SQLiteSpecStore
    from supervision import progress

    db_path = tmp_path / "spec-replan.db"
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db_path))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_CONTINUITY_DB", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)
    monkeypatch.delenv("ARGUS_RUN_DB", raising=False)

    tenant = "00000000-0000-0000-0000-00000000b202"
    created = SQLiteEngagementRepo(str(db_path)).create(
        {
            "org_id": tenant,
            "target": "https://example.com",
            "target_url": "https://example.com",
            "status": "running",
        }
    )
    engagement_id = str(created["id"])
    progress.record_tool_call(
        engagement_id,
        "sqlmap",
        endpoint="https://example.com/?id=1",
        outcome_class="INCONCLUSIVE",
        response_class="auth_401",
        db_path=db_path,
    )
    replanned = progress.replan_investigation(
        engagement_id,
        objective="confirm SQL injection",
        target="https://example.com",
        force=True,
        db_path=db_path,
    )
    assert replanned["replanned"] is True
    decision_id = replanned["decision_id"]
    rows = progress.list_replan_decisions(engagement_id, db_path=db_path)
    assert any(
        row["id"] == decision_id
        and row["failed_strategy"].get("failed_tools") == ["sqlmap"]
        for row in rows
    )

    reset_spec_service()
    try:
        brief = build_brief(
            engagement_id,
            objective="confirm SQL injection",
            db_path=db_path,
            graph=None,
            activation=_activation(),
            max_objectives=2,
        )
        learning = brief["spec_learning"]
        assert learning["available"] is True
        assert learning["replan_decisions"] >= 1
        assert learning["replan_decisions_learned"] >= 1
        assert learning["diagnostic_submissions"] >= 1

        store = _SQLiteSpecStore(str(db_path))
        try:
            spec_rows = store.list_all(tenant, limit=50)
            diagnostics = [
                row for row in spec_rows if row.record_kind == "diagnostic"
            ]
            assert any(
                row.tool_sequence == ["sqlmap"]
                and row.objective == "confirm SQL injection"
                for row in diagnostics
            ), "the supervision replan decision was not written to SPEC"
            before = len(spec_rows)

            # A later brief must not re-learn the same decision row.
            second = build_brief(
                engagement_id,
                objective="confirm SQL injection",
                db_path=db_path,
                graph=None,
                activation=_activation(),
                max_objectives=2,
            )
            assert second["spec_learning"]["replan_decisions"] == 0
            assert len(store.list_all(tenant, limit=50)) == before
        finally:
            store.close()
    finally:
        reset_spec_service()


def test_build_brief_exposes_offensive_investigation_objectives(tmp_path):
    from database.investigation_repository import InvestigationRepository
    from investigation_intelligence.offensive_engine import (
        OffensiveInvestigationEngine,
    )

    db_path = _seed_db(tmp_path)
    repo = InvestigationRepository(db_path=str(db_path))
    try:
        engine = OffensiveInvestigationEngine(repo, engagement_id="eng-brief")
        objective = engine._insert_objective(
            objective_type="hypothesis_test",
            title="Check cross-identity object access",
            statement="Compare two identities on the same object.",
            security_question="Can another identity read this object?",
            rationale="Observation-driven objective for brief exposure.",
            target_refs=["resource:object-1"],
            canonical_key="brief:offensive-objective",
            supporting_evidence_refs=["evidence/brief-objective.json"],
            required_capabilities=["http_request"],
            priority=0.8,
            confidence=0.6,
            created_by="test",
        )
        assert objective is not None
        objective_id = objective["objective_id"]
    finally:
        repo.close()

    brief = build_brief(
        "eng-brief",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
    )

    offensive = brief["offensive_investigation"]
    assert offensive["available"] is True
    assert any(
        item["objective_id"] == objective_id
        and item["security_question"] == "Can another identity read this object?"
        for item in offensive["objectives"]
    )
    assert any(
        "Check cross-identity object access" in todo["content"]
        for todo in brief["suggested_todos"]
    )
