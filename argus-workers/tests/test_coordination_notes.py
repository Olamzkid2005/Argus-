"""Shared discovery notes, provenance, redaction and dual-graph integration."""

from __future__ import annotations

import sqlite3

import pytest

from coordination.api import CoordinationAPI
from coordination.errors import CoordinationValidationError
from coordination.knowledge import KnowledgeBridge
from coordination.models import ResourceLimits
from coordination.schema_sqlite import COORDINATION_TABLES
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)


@pytest.fixture()
def harness(tmp_path):
    h = make_harness(tmp_path)
    yield h
    h.close()


class FakeGraphPort:
    """Duck-typed dual-graph port tracking calls without touching Postgres."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.recon_assets: list[dict] = []
        self.hypotheses: list[dict] = []
        self.links: list[dict] = []

    def record_recon_asset(self, asset_type, value, *, source, evidence_ref):
        if self.fail:
            raise RuntimeError("graph port unavailable")
        entry = {
            "asset_type": asset_type,
            "value": value,
            "source": source,
            "evidence_ref": evidence_ref,
        }
        self.recon_assets.append(entry)
        return {"asset_id": "asset-1"}

    def record_hypothesis(self, hypothesis_id, description, *, evidence_refs=()):
        if self.fail:
            raise RuntimeError("graph port unavailable")
        self.hypotheses.append(
            {
                "hypothesis_id": hypothesis_id,
                "description": description,
                "evidence_refs": tuple(evidence_refs),
            }
        )
        return {"node_id": "node-1"}

    def link_evidence_to_entity(self, *args, **kwargs):
        if self.fail:
            raise RuntimeError("graph port unavailable")
        self.links.append({"args": args, "kwargs": kwargs})
        return {"id": "link-1"}


def _team_with_assignments(harness):
    team = standard_team(harness)
    assign_standard_team(harness, team)
    return team


def _finding_count(db_path: str, engagement_id: str) -> int:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def test_cross_agent_discovery_visibility_with_provenance(harness):
    team = _team_with_assignments(harness)
    finding_id = harness.add_finding(
        endpoint="https://app.example.com/api/users", finding_type="info-leak"
    )
    published = harness.api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        title="Exposed user API endpoint",
        content="GET /api/users returns a JSON user list",
        knowledge_type="ENDPOINT",
        evidence_refs=[finding_id],
        confidence=0.72,
        relevance=0.8,
        target="https://app.example.com/api/users",
    )

    seen = harness.api.read_notes(team["web"], note_types=["DISCOVERY"])
    assert [note["note_id"] for note in seen] == [published["note_id"]]
    note = seen[0]
    assert note["author_agent_id"] == team["recon"].agent_id
    assert note["engagement_id"] == harness.engagement_id
    assert note["org_id"] == harness.org_id
    assert note["evidence_refs"] == [finding_id]
    assert note["confidence"] == pytest.approx(0.72)
    assert note["validation_state"] == "unverified"
    provenance = note["provenance"]
    assert provenance["source_agent"] == team["recon"].agent_id
    assert provenance["source_role"] == "recon"
    assert provenance["engagement_id"] == harness.engagement_id
    assert provenance["org_id"] == harness.org_id
    assert provenance["evidence_refs"] == [finding_id]
    assert provenance["note_type"] == "DISCOVERY"
    assert provenance["knowledge_type"] == "ENDPOINT"

    searched = harness.api.search_notes(
        team["api"], "user list", note_types=["DISCOVERY"]
    )
    assert [item["note_id"] for item in searched] == [published["note_id"]]
    assert searched[0]["provenance"]["source_agent"] == team["recon"].agent_id


def test_task_relevant_retrieval_without_full_history_bounded_by_max_notes(tmp_path):
    harness = make_harness(tmp_path, limits=ResourceLimits(max_context_notes=2))
    try:
        team = _team_with_assignments(harness)
        commander = team["commander"]
        task_one, _ = harness.api.create_subtask(
            commander,
            title="Investigate login",
            description="",
            task_type="investigation",
            objective_id="obj-1",
        )
        task_two, _ = harness.api.create_subtask(
            commander,
            title="Enumerate API",
            description="",
            task_type="investigation",
            objective_id="obj-2",
        )
        finding_id = harness.add_finding()
        for index in range(3):
            harness.api.publish_note(
                team["web"],
                note_type="OBSERVATION",
                title=f"login observation {index}",
                content=f"sqlmap observed response variant {index}",
                knowledge_type="OBSERVATION",
                source_task_id=task_one["task_id"],
                evidence_refs=[finding_id],
                confidence=0.5,
            )
        harness.api.publish_note(
            team["web"],
            note_type="FAILED_APPROACH",
            title="sqlmap failed on login",
            content="sqlmap found no injectable parameter",
            knowledge_type="OBSERVATION",
            source_task_id=task_one["task_id"],
            evidence_refs=[finding_id],
            confidence=0.6,
        )
        other_task_note = harness.api.publish_note(
            team["api"],
            note_type="DISCOVERY",
            title="API docs exposed",
            content="GET /swagger.json documents endpoints",
            knowledge_type="ENDPOINT",
            source_task_id=task_two["task_id"],
            evidence_refs=[finding_id],
            target="https://app.example.com/swagger.json",
        )

        task_scoped = harness.api.read_notes(
            team["web"], source_task_id=task_one["task_id"], limit=10
        )
        assert len(task_scoped) == 2
        assert all(
            note["source_task_id"] == task_one["task_id"] for note in task_scoped
        )
        assert other_task_note["note_id"] not in {
            note["note_id"] for note in task_scoped
        }

        failed = harness.api.read_notes(
            team["web"],
            note_types=["FAILED_APPROACH"],
            source_task_id=task_one["task_id"],
            limit=10,
        )
        assert len(failed) == 1
        assert failed[0]["note_type"] == "FAILED_APPROACH"

        searched = harness.api.search_notes(
            team["web"], "sqlmap", note_types=["OBSERVATION"], limit=10
        )
        assert len(searched) == harness.store.limits.max_context_notes == 2
        assert all(
            note["note_type"] == "OBSERVATION"
            and note["source_task_id"] == task_one["task_id"]
            for note in searched
        )

        other_search = harness.api.search_notes(team["web"], "swagger", limit=10)
        assert [note["note_id"] for note in other_search] == [other_task_note["note_id"]]
    finally:
        harness.close()


def test_conflicts_duplicates_stale_and_superseded_notes_preserved(harness):
    team = _team_with_assignments(harness)
    finding_id = harness.add_finding()
    author = team["web"]

    open_note = harness.api.publish_note(
        author,
        note_type="OBSERVATION",
        title="Port 8080 appears open",
        content="port 8080 returned HTTP 200",
        knowledge_type="SERVICE",
        evidence_refs=[finding_id],
        target="app.example.com:8080",
    )
    closed_note = harness.api.publish_note(
        author,
        note_type="OBSERVATION",
        title="Port 8080 appears closed",
        content="port 8080 refused every connection",
        knowledge_type="SERVICE",
        evidence_refs=[finding_id],
        target="app.example.com:8080",
    )
    assert open_note["note_id"] != closed_note["note_id"]
    assert open_note["content"] != closed_note["content"]
    assert harness.store.get_note(open_note["note_id"]) is not None
    assert harness.store.get_note(closed_note["note_id"]) is not None

    duplicate = harness.api.publish_note(
        author,
        note_type="OBSERVATION",
        title="Port 8080 appears open",
        content="port 8080 returned HTTP 200",
        knowledge_type="SERVICE",
        evidence_refs=[finding_id],
        target="app.example.com:8080",
    )
    assert duplicate["duplicate_of"] == open_note["note_id"]
    assert duplicate["note_id"] != open_note["note_id"]
    assert harness.store.get_note(open_note["note_id"]) is not None
    assert harness.store.get_note(duplicate["note_id"]) is not None

    stale_note = harness.api.publish_note(
        author,
        note_type="OBSERVATION",
        title="Old banner observation",
        content="server banner was nginx 1.18",
        knowledge_type="TECHNOLOGY",
        evidence_refs=[finding_id],
    )
    harness.api.mark_note_stale(author, stale_note["note_id"])
    stale_stored = harness.store.get_note(stale_note["note_id"])
    assert stale_stored is not None
    assert stale_stored["stale"] is True
    assert stale_stored["validation_state"] == "stale"
    active_notes = harness.api.read_notes(author, include_stale=False, limit=20)
    assert stale_note["note_id"] not in {note["note_id"] for note in active_notes}
    audited_notes = harness.api.read_notes(author, include_stale=True, limit=20)
    assert stale_note["note_id"] in {note["note_id"] for note in audited_notes}

    original = harness.api.publish_note(
        author,
        note_type="OBSERVATION",
        title="Superseded route finding",
        content="/old-admin exists",
        knowledge_type="ENDPOINT",
        evidence_refs=[finding_id],
    )
    replacement = harness.api.publish_note(
        author,
        note_type="OBSERVATION",
        title="Replacement route finding",
        content="/new-admin exists instead",
        knowledge_type="ENDPOINT",
        evidence_refs=[finding_id],
    )
    superseded = harness.api.supersede_note(
        author, original["note_id"], superseded_by=replacement["note_id"]
    )
    assert superseded["validation_state"] == "superseded"
    assert superseded["superseded_by"] == replacement["note_id"]
    active_after = harness.api.read_notes(
        author, include_superseded=False, include_stale=True, limit=20
    )
    assert original["note_id"] not in {note["note_id"] for note in active_after}
    with_history = harness.api.read_notes(
        author, include_superseded=True, include_stale=True, limit=20
    )
    assert {original["note_id"], replacement["note_id"]}.issubset(
        {note["note_id"] for note in with_history}
    )
    assert harness.store.get_note(original["note_id"])["superseded_by"] == (
        replacement["note_id"]
    )
    assert harness.api.search_notes(author, "old-admin", limit=20) == []


def test_note_secret_redaction_is_persisted(harness):
    team = _team_with_assignments(harness)
    finding_id = harness.add_finding()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl"
    password = "supersecretpass123"
    content = (
        f"Authorization: Bearer {jwt} captured; password={password} leads to admin"
    )
    note = harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="Captured credential header",
        content=content,
        knowledge_type="AUTH_MECHANISM",
        evidence_refs=[finding_id],
    )
    assert note["redacted"] is True
    assert jwt not in note["content"]
    assert password not in note["content"]
    assert "[REDACTED]" in note["content"]
    stored = harness.store.get_note(note["note_id"])
    assert stored is not None
    assert stored["redacted"] is True
    assert jwt not in stored["content"]
    assert password not in stored["content"]
    assert "[REDACTED]" in stored["content"]


def test_publish_note_never_creates_verified_finding(harness):
    team = _team_with_assignments(harness)
    before = _finding_count(harness.db_path, harness.engagement_id)
    note = harness.api.publish_note(
        team["web"],
        note_type="DISCOVERY",
        title="Confirmed SQL injection observed",
        content="tool output suggests a confirmed SQL injection",
        knowledge_type="OBSERVATION",
        confidence=0.95,
    )
    assert note["validation_state"] == "unverified"
    assert _finding_count(harness.db_path, harness.engagement_id) == before
    assert harness.store.get_note(note["note_id"])["validation_state"] == "unverified"


def test_note_evidence_references_enforced_by_authoritative_engagement(harness):
    team = _team_with_assignments(harness)
    valid_finding = harness.add_finding(endpoint="https://app.example.com/valid")
    accepted = harness.api.publish_note(
        team["web"],
        note_type="DISCOVERY",
        title="Valid evidence note",
        content="backed by a real engagement finding",
        knowledge_type="OBSERVATION",
        evidence_refs=[valid_finding],
    )
    assert accepted["evidence_refs"] == [valid_finding]

    other_engagement = harness.add_other_engagement()
    foreign_finding = harness.add_finding(
        endpoint="https://app.example.com/foreign",
        engagement_id=other_engagement,
    )
    with pytest.raises(CoordinationValidationError, match="another engagement"):
        harness.api.publish_note(
            team["web"],
            note_type="DISCOVERY",
            title="Foreign evidence note",
            content="must be refused",
            knowledge_type="OBSERVATION",
            evidence_refs=[foreign_finding],
        )

    with pytest.raises(CoordinationValidationError, match="unknown evidence"):
        harness.api.publish_note(
            team["web"],
            note_type="DISCOVERY",
            title="Unknown evidence note",
            content="must be refused",
            knowledge_type="OBSERVATION",
            evidence_refs=["evidence-does-not-exist"],
        )


def test_dual_graph_integration_records_assets_and_hypotheses_through_port(harness):
    fake_port = FakeGraphPort()
    harness.api = CoordinationAPI(
        harness.store,
        governance=harness.api.governance,
        knowledge=KnowledgeBridge(fake_port),
    )
    team = _team_with_assignments(harness)
    finding_id = harness.add_finding()

    endpoint_note = harness.api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        title="API endpoint discovered",
        content="GET /api/users is reachable",
        knowledge_type="ENDPOINT",
        target="https://app.example.com/api/users",
        evidence_refs=[finding_id],
    )
    assert len(fake_port.recon_assets) == 1
    assert fake_port.recon_assets[0] == {
        "asset_type": "endpoint",
        "value": "https://app.example.com/api/users",
        "source": f"agent:{team['recon'].agent_id}",
        "evidence_ref": finding_id,
    }
    assert endpoint_note["graph_ref"] == "graph:asset:asset-1"
    assert harness.store.get_note(endpoint_note["note_id"])["graph_ref"] == (
        "graph:asset:asset-1"
    )

    hypothesis_note = harness.api.publish_note(
        team["web"],
        note_type="HYPOTHESIS",
        title="IDOR hypothesis",
        content="The user id parameter may allow IDOR",
        knowledge_type="HYPOTHESIS",
        evidence_refs=[finding_id],
    )
    assert len(fake_port.hypotheses) == 1
    assert fake_port.hypotheses[0] == {
        "hypothesis_id": hypothesis_note["note_id"],
        "description": "The user id parameter may allow IDOR",
        "evidence_refs": (finding_id,),
    }
    assert hypothesis_note["graph_ref"] == "graph:investigation:node-1"
    assert harness.store.get_note(hypothesis_note["note_id"])["graph_ref"] == (
        "graph:investigation:node-1"
    )

    assert not any(
        "graph" in table for table in COORDINATION_TABLES
    ), "coordination must not duplicate graph tables"
    conn = sqlite3.connect(harness.db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        conn.close()
    assert "graph_assets" not in tables
    assert "graph_nodes" not in tables


def test_graph_port_failure_does_not_block_note_publication(harness):
    failing_port = FakeGraphPort(fail=True)
    harness.api = CoordinationAPI(
        harness.store,
        governance=harness.api.governance,
        knowledge=KnowledgeBridge(failing_port),
    )
    team = _team_with_assignments(harness)
    finding_id = harness.add_finding()

    note = harness.api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        title="Endpoint despite graph outage",
        content="GET /api/health is reachable",
        knowledge_type="ENDPOINT",
        target="https://app.example.com/api/health",
        evidence_refs=[finding_id],
    )
    assert note["note_id"]
    assert not note.get("graph_ref")
    stored = harness.store.get_note(note["note_id"])
    assert stored is not None
    assert stored["content"] == "GET /api/health is reachable"
    assert failing_port.recon_assets == []
    assert stored["validation_state"] == "unverified"
