"""Integration of the coordination runtime with existing SPEC / intelligence.

These tests use the real SQLite services and the real authoritative verification
helper. No learning engine is introduced by coordination: every durable
experience is still produced by ``SpecService`` and every cross-engagement
record is still served by ``IncrementalIntelligenceService``.
"""

from __future__ import annotations

import inspect
import sqlite3

import pytest

from coordination import integration as integration_module
from coordination.integration import (
    CoordinationIntelligence,
    build_coordination_intelligence,
)
from coordination.schema_sqlite import COORDINATION_TABLES, SCHEMA_SQL
from coordination.store import CoordinationStore
from incremental_intelligence.service import (
    IncrementalIntelligenceService,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    _SQLiteIncrementalIntelligenceStore,
    reset_incremental_store,
)
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import incremental_support as helper
from tests import spec_authority_support as support
from tests.coordination_support import DEFAULT_ORG, make_harness
from tools.verification.contracts import contracts

OTHER_TENANT = "00000000-0000-0000-0000-000000000002"
OBJECTIVE = "bypass a login form using default administrative credentials"
CATEGORY = "authentication-weakness"


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def harness(tmp_path, monkeypatch):
    monkeypatch.setattr("spec.service.spec_enabled", lambda: True)
    monkeypatch.setattr(
        "incremental_intelligence.service.incremental_intelligence_enabled",
        lambda: True,
    )
    reset_spec_store()
    reset_incremental_store()
    reset_incremental_service()
    h = make_harness(tmp_path, engagement_metadata=helper.login_context_metadata())
    yield h
    h.close()
    reset_incremental_service()
    reset_spec_store()


@pytest.fixture()
def contract():
    return contracts()[0]


@pytest.fixture()
def spec(harness):
    store = _SQLiteSpecStore(harness.db_path)
    service = SpecService(store)
    yield service
    service.stop()


@pytest.fixture()
def intelligence(harness, spec):
    store = _SQLiteIncrementalIntelligenceStore(harness.db_path)
    service = IncrementalIntelligenceService(store=store, spec_store=spec.store)
    yield service
    store.close()


def _engagement(harness, *, tenant=DEFAULT_ORG, extra=None, scope=None) -> str:
    metadata = helper.login_context_metadata(extra=extra)
    return helper.new_engagement(
        harness.db_path,
        org_id=tenant,
        metadata=metadata,
        authorized_scope=scope
        or {"domains": ["app.example.com"], "ipRanges": []},
    )


def _ctx(harness, engagement_id, *, agent_id, tenant=DEFAULT_ORG):
    return harness.add_agent(
        agent_id,
        "analyst",
        ["recon"],
        org_id=tenant,
        engagement_id=engagement_id,
    )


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


def test_spec_recall_is_tenant_scoped_and_cross_engagement_within_tenant(
    harness, spec, contract
):
    record = helper.learn_verified(
        spec,
        tenant_id=DEFAULT_ORG,
        engagement_id=harness.engagement_id,
        contract=contract,
        action_id="coord-spec-source",
    )
    same_tenant_engagement = _engagement(harness)
    other_tenant_engagement = _engagement(harness, tenant=OTHER_TENANT)

    source_ctx = _ctx(
        harness,
        harness.engagement_id,
        agent_id="source-agent",
        tenant=DEFAULT_ORG,
    )
    same_tenant_ctx = _ctx(
        harness,
        same_tenant_engagement,
        agent_id="same-tenant-agent",
        tenant=DEFAULT_ORG,
    )
    other_tenant_ctx = _ctx(
        harness,
        other_tenant_engagement,
        agent_id="other-tenant-agent",
        tenant=OTHER_TENANT,
    )
    adapter = build_coordination_intelligence(spec_service=spec)

    source_recall = adapter.recall_spec(
        source_ctx,
        OBJECTIVE,
        category=CATEGORY,
        environment=helper.default_environment(),
        available_tools=["httpx", "hydra"],
    )
    assert source_recall["enabled"] is True
    assert source_recall["count"] == len(source_recall["experiences"]) == 1
    assert source_recall["experiences"][0]["experience_id"] == record.experience_id

    same_recall = adapter.recall_spec(
        same_tenant_ctx,
        OBJECTIVE,
        category=CATEGORY,
        environment=helper.default_environment(),
        available_tools=["httpx", "hydra"],
    )
    assert same_recall["enabled"] is True
    assert same_recall["count"] == 1
    assert same_recall["experiences"][0]["experience_id"] == record.experience_id

    isolated = adapter.recall_spec(
        other_tenant_ctx,
        OBJECTIVE,
        category=CATEGORY,
        environment=helper.default_environment(),
        available_tools=["httpx", "hydra"],
    )
    assert isolated == {"enabled": True, "experiences": [], "count": 0}


def test_incremental_retrieve_respects_tenant_project_and_access_gates(
    harness, spec, intelligence, contract
):
    source = _engagement(harness, extra={"project_id": "proj-a"})
    same_project = _engagement(harness, extra={"project_id": "proj-a"})
    other_project = _engagement(harness, extra={"project_id": "proj-b"})
    other_tenant = _engagement(harness, tenant=OTHER_TENANT, extra={"project_id": "proj-a"})
    disabled = _engagement(
        harness,
        extra={"project_id": "proj-a", "intelligence_access": False},
    )

    helper.learn_verified(
        spec,
        tenant_id=DEFAULT_ORG,
        engagement_id=source,
        contract=contract,
        action_id="coord-intel-source",
    )
    accumulated = intelligence.accumulate_for_engagement(source)
    assert accumulated.created == 1
    intelligence_id = accumulated.records[0]["intelligence_id"]

    adapter = CoordinationIntelligence(intelligence_service=intelligence)
    same_ctx = _ctx(
        harness, same_project, agent_id="intel-same", tenant=DEFAULT_ORG
    )
    other_project_ctx = _ctx(
        harness, other_project, agent_id="intel-other-project", tenant=DEFAULT_ORG
    )
    other_tenant_ctx = _ctx(
        harness, other_tenant, agent_id="intel-other-tenant", tenant=OTHER_TENANT
    )
    disabled_ctx = _ctx(
        harness, disabled, agent_id="intel-disabled", tenant=DEFAULT_ORG
    )

    visible = adapter.retrieve_intelligence(
        same_ctx, objective=OBJECTIVE, limit=3
    )
    assert visible["enabled"] is True
    assert visible["available"] and visible["authorized"]
    assert visible["count"] == len(visible["records"]) == 1
    assert visible["records"][0]["intelligence_id"] == intelligence_id
    assert visible["records"][0]["role"] == "recommendation"

    for ctx in (other_project_ctx, other_tenant_ctx):
        hidden = adapter.retrieve_intelligence(ctx, objective=OBJECTIVE, limit=3)
        assert hidden["records"] == []
        assert hidden["count"] == 0

    blocked = adapter.retrieve_intelligence(disabled_ctx, objective=OBJECTIVE, limit=3)
    assert blocked["records"] == []
    assert blocked["count"] == 0
    assert blocked["authorized"] is False
    assert "disabled" in blocked["reason"]


def test_submit_spec_candidate_requires_authoritative_verification(
    harness, spec, contract
):
    commander = harness.add_commander("commander")
    adapter = CoordinationIntelligence(spec_service=spec)

    # A missing record fails closed and records nothing.
    missing = adapter.submit_spec_candidate(
        commander,
        verification_result_id="vr-missing",
        proof_status="reproduced",
        contract_id=contract.contract_id,
        contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        evidence_refs=["evidence/missing.json"],
        objective=OBJECTIVE,
    )
    assert missing["submitted"] is False
    assert "authoritative verification record" in missing["reason"]

    # A persisted record that did not reproduce is invalid.
    invalid_sub = helper.verified_submission(
        engagement_id=harness.engagement_id,
        contract=contract,
        action_id="coord-invalid",
        category=CATEGORY,
        objective=OBJECTIVE,
        persist=False,
    )
    support.persist(invalid_sub, verified=False)
    invalid = adapter.submit_spec_candidate(
        commander,
        verification_result_id=invalid_sub.verification_result_id,
        proof_status=invalid_sub.proof_status,
        contract_id=invalid_sub.verification_contract_id,
        contract_version=invalid_sub.verification_contract_version,
        verifier_id=invalid_sub.verifier_id,
        verifier_version=invalid_sub.verifier_version,
        evidence_refs=list(invalid_sub.evidence_refs),
        objective=OBJECTIVE,
    )
    assert invalid["submitted"] is False
    assert "reproduction" in invalid["reason"]

    # A record from another engagement/tenant is refused.
    other_engagement = _engagement(harness, tenant=OTHER_TENANT)
    foreign_sub = helper.verified_submission(
        engagement_id=other_engagement,
        contract=contract,
        action_id="coord-foreign",
        category=CATEGORY,
        objective=OBJECTIVE,
        persist=True,
    )
    foreign = adapter.submit_spec_candidate(
        commander,
        verification_result_id=foreign_sub.verification_result_id,
        proof_status=foreign_sub.proof_status,
        contract_id=foreign_sub.verification_contract_id,
        contract_version=foreign_sub.verification_contract_version,
        verifier_id=foreign_sub.verifier_id,
        verifier_version=foreign_sub.verifier_version,
        evidence_refs=list(foreign_sub.evidence_refs),
        objective=OBJECTIVE,
    )
    assert foreign["submitted"] is False
    assert "engagement" in foreign["reason"] or "tenant" in foreign["reason"]
    assert spec.list_experiences(DEFAULT_ORG) == []

    # A real verified record is accepted through the existing authority helper.
    verified_sub = helper.verified_submission(
        engagement_id=harness.engagement_id,
        contract=contract,
        action_id="coord-verified",
        category=CATEGORY,
        objective=OBJECTIVE,
        persist=True,
    )
    accepted = adapter.submit_spec_candidate(
        commander,
        verification_result_id=verified_sub.verification_result_id,
        proof_status=verified_sub.proof_status,
        contract_id=verified_sub.verification_contract_id,
        contract_version=verified_sub.verification_contract_version,
        verifier_id=verified_sub.verifier_id,
        verifier_version=verified_sub.verifier_version,
        evidence_refs=list(verified_sub.evidence_refs),
        source_tool=verified_sub.source_tool,
        objective=OBJECTIVE,
        procedure=[step.to_dict() for step in verified_sub.steps],
        environment=verified_sub.environment,
    )
    assert accepted["submitted"] is True, accepted
    assert spec.drain_engagement(harness.engagement_id, timeout=10) is True

    experiences = spec.list_experiences(DEFAULT_ORG)
    assert len(experiences) == 1
    record = experiences[0]
    assert record.is_reusable
    assert record.state == "verified"
    assert record.verification_result_id == verified_sub.verification_result_id
    assert record.objective == OBJECTIVE
    assert record.category == contract.category

    # The same verification row cannot be learned twice.
    replay = adapter.submit_spec_candidate(
        commander,
        verification_result_id=verified_sub.verification_result_id,
        proof_status=verified_sub.proof_status,
        contract_id=verified_sub.verification_contract_id,
        contract_version=verified_sub.verification_contract_version,
        verifier_id=verified_sub.verifier_id,
        verifier_version=verified_sub.verifier_version,
        evidence_refs=list(verified_sub.evidence_refs),
        objective=OBJECTIVE,
        procedure=[step.to_dict() for step in verified_sub.steps],
        environment=verified_sub.environment,
    )
    assert replay["submitted"] is True
    assert spec.drain_engagement(harness.engagement_id, timeout=10) is True
    assert len(spec.list_experiences(DEFAULT_ORG)) == 1


def test_published_note_cannot_become_durable_intelligence(
    harness, spec, intelligence
):
    commander = harness.add_commander("commander")
    finding_id = harness.add_finding()
    note = harness.api.publish_note(
        commander,
        note_type="FAILED_APPROACH",
        title="sqlmap failed on login form",
        content="sqlmap could not find an injectable parameter",
        knowledge_type="OBSERVATION",
        evidence_refs=[finding_id],
        confidence=0.8,
    )
    adapter = CoordinationIntelligence(
        spec_service=spec, intelligence_service=intelligence
    )

    refusal = adapter.propose_note_lesson(commander, note["note_id"])
    assert refusal == {
        "submitted": False,
        "reason": (
            "raw coordination notes require authoritative verification before "
            "becoming durable intelligence"
        ),
    }
    assert spec.drain_engagement(harness.engagement_id, timeout=10) is True
    assert spec.list_experiences(DEFAULT_ORG) == []
    assert intelligence.accumulate_for_engagement(harness.engagement_id).created == 0
    assert list(intelligence.list_intelligence(harness.engagement_id)) == []
    stored = harness.store.get_note(note["note_id"])
    assert stored is not None and stored["validation_state"] == "unverified"


def test_failed_approach_note_recallable_in_engagement_not_cross_engagement_verified(
    harness, spec, intelligence
):
    commander = harness.add_commander("commander")
    task, _ = harness.api.create_subtask(
        commander,
        title="Probe login form",
        description="Try automated login attacks",
        task_type="investigation",
        objective_id="obj-login",
    )
    finding_id = harness.add_finding()
    note = harness.api.publish_note(
        commander,
        note_type="FAILED_APPROACH",
        title="sqlmap failed on login form",
        content="sqlmap returned no injectable parameters",
        knowledge_type="OBSERVATION",
        source_task_id=task["task_id"],
        evidence_refs=[finding_id],
        confidence=0.7,
    )
    # Another failed-approach note on the same task, to exercise bounding.
    harness.api.publish_note(
        commander,
        note_type="FAILED_APPROACH",
        title="hydra lockout after five attempts",
        content="hydra triggered account lockout",
        knowledge_type="OBSERVATION",
        source_task_id=task["task_id"],
        evidence_refs=[finding_id],
        confidence=0.6,
    )

    adapter = CoordinationIntelligence(
        spec_service=spec, intelligence_service=intelligence
    )
    task_notes = adapter.retrieve_notes_for_task(
        commander, task["task_id"], query="sqlmap", limit=1
    )
    assert len(task_notes) == 1
    assert task_notes[0]["note_id"] == note["note_id"]
    assert task_notes[0]["validation_state"] == "unverified"
    assert task_notes[0]["note_type"] == "FAILED_APPROACH"

    searched = harness.api.search_notes(
        commander, "sqlmap", note_types=["FAILED_APPROACH"]
    )
    assert [item["note_id"] for item in searched] == [note["note_id"]]

    # It is stored as coordination knowledge only, never verified intelligence.
    other_engagement = _engagement(harness)
    other_ctx = _ctx(
        harness, other_engagement, agent_id="cross-engagement", tenant=DEFAULT_ORG
    )
    recall = adapter.recall_spec(
        other_ctx,
        "sqlmap failed on login form",
        environment=helper.default_environment(),
    )
    assert recall["experiences"] == []
    retrieved = adapter.retrieve_intelligence(
        other_ctx, objective="sqlmap failed on login form"
    )
    assert retrieved["records"] == []
    assert spec.list_experiences(DEFAULT_ORG) == []


def test_retrieve_notes_for_task_is_bounded_and_excludes_inactive_notes(harness):
    commander = harness.add_commander("commander")
    task, _ = harness.api.create_subtask(
        commander,
        title="Enumerate endpoints",
        description="",
        task_type="investigation",
        objective_id="obj-enum",
    )
    finding_id = harness.add_finding()
    notes = [
        harness.api.publish_note(
            commander,
            note_type="OBSERVATION",
            title=f"endpoint observation {index}",
            content="endpoint /api/users observed",
            knowledge_type="ENDPOINT",
            source_task_id=task["task_id"],
            evidence_refs=[finding_id],
            confidence=0.5,
        )
        for index in range(4)
    ]
    stale_note = harness.api.publish_note(
        commander,
        note_type="OBSERVATION",
        title="stale endpoint mention",
        content="endpoint /api/old",
        knowledge_type="ENDPOINT",
        source_task_id=task["task_id"],
        evidence_refs=[finding_id],
    )
    harness.api.mark_note_stale(commander, stale_note["note_id"])

    adapter = CoordinationIntelligence(store=harness.store)
    bounded = adapter.retrieve_notes_for_task(commander, task["task_id"], limit=2)
    assert len(bounded) == 2
    ids = [note["note_id"] for note in bounded]
    assert stale_note["note_id"] not in ids
    assert set(ids).issubset({note["note_id"] for note in notes})

    unbounded = adapter.retrieve_notes_for_task(commander, task["task_id"])
    assert len(unbounded) == 4
    assert len(unbounded) <= min(10, harness.store.limits.max_context_notes)


def test_feature_flags_disable_adapters_without_raising(harness, spec, intelligence, monkeypatch):
    ctx = harness.add_commander("commander")
    disabled_feature = CoordinationIntelligence(
        spec_service=spec, intelligence_service=intelligence, enabled=False
    )
    assert disabled_feature.recall_spec(ctx, OBJECTIVE) == {
        "enabled": False,
        "experiences": [],
        "count": 0,
    }
    assert disabled_feature.retrieve_intelligence(ctx, objective=OBJECTIVE) == {
        "enabled": False,
        "records": [],
        "count": 0,
    }

    monkeypatch.setattr("spec.service.spec_enabled", lambda: False)
    monkeypatch.setattr(
        "incremental_intelligence.service.incremental_intelligence_enabled",
        lambda: False,
    )
    flagged_off = build_coordination_intelligence(
        spec_service=spec, intelligence_service=intelligence, enabled=True
    )
    assert flagged_off.recall_spec(ctx, OBJECTIVE)["enabled"] is False
    assert flagged_off.retrieve_intelligence(ctx, objective=OBJECTIVE)["enabled"] is False


def test_no_duplicate_learning_engine_or_extra_tables(tmp_path):
    assert all(table.startswith("coord_") for table in COORDINATION_TABLES)
    lowered = SCHEMA_SQL.lower()
    for forbidden in (
        "spec_",
        "intelligence",
        "graph_assets",
        "graph_nodes",
    ):
        assert forbidden not in lowered

    integration_source = inspect.getsource(integration_module).lower()
    assert "create table" not in integration_source
    assert not hasattr(integration_module, "SpecLearner")

    db_path = tmp_path / "coord-only.db"
    store = CoordinationStore(sqlite_path=str(db_path))
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        finally:
            conn.close()
    finally:
        store.close()
    user_tables = {name for name in tables if not name.startswith("sqlite_")}
    assert user_tables == set(COORDINATION_TABLES)
    assert not any(
        "spec" in name or "intelligence" in name or "graph" in name
        for name in tables
    )
