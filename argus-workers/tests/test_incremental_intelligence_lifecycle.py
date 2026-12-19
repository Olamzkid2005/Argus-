"""Retrieval, accumulation and knowledge-evolution tests.

These exercise the real service + SQLite store + SPEC service. Each verified
discovery comes from the real SPEC learner against a registered authoritative
verification row; no fabricated records are inserted into the serving path.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from incremental_intelligence.models import (
    KIND_INEFFECTIVE_APPROACH,
    KIND_VERIFIED_ANGLE,
    STATE_CONFLICTED,
    STATE_CURRENT,
    STATE_INVALIDATED,
    STATE_STALE,
    STATE_SUPERSEDED,
)
from incremental_intelligence.planner import planning_brief
from incremental_intelligence.service import (
    IncrementalIntelligenceService,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    IncrementalIntelligenceStore,
    IncrementalIntelligenceStoreUnavailable,
    MalformedIntelligenceRecord,
    _SQLiteIncrementalIntelligenceStore,
    reset_incremental_store,
)
from spec.models import ProcedureStep
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import incremental_support as helper
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-0000000b0001"
OBJECTIVE = "bypass a login form using default administrative credentials"
CATEGORY = "authentication-weakness"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "incremental-lifecycle.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    reset_incremental_store()
    reset_incremental_service()
    yield path
    reset_incremental_service()
    reset_spec_store()


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def spec_store(db_path):
    return _SQLiteSpecStore(db_path)


@pytest.fixture()
def spec(spec_store):
    service = SpecService(spec_store)
    yield service
    service.stop()


@pytest.fixture()
def contract():
    return contracts()[0]


@pytest.fixture()
def intelligence(db_path, spec_store):
    store = _SQLiteIncrementalIntelligenceStore(db_path)
    service = IncrementalIntelligenceService(store=store, spec_store=spec_store)
    yield service
    store.close()


def _engagement(db_path, **metadata_overrides) -> str:
    metadata = (
        helper.login_context_metadata(**metadata_overrides)
        if metadata_overrides
        else helper.login_context_metadata()
    )
    return helper.new_engagement(db_path, org_id=TENANT, metadata=metadata)


def _retrieve(intelligence, engagement_id, **kwargs):
    params = {"objective": OBJECTIVE, "category": CATEGORY, "limit": 5}
    params.update(kwargs)
    return intelligence.retrieve(engagement_id, **params)


# ── Cross-engagement retrieval ──────────────────────────────────────────


def test_relevant_intelligence_is_retrieved_with_context(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(
        db_path, technologies=["nginx", "php", "mysql", "redis"]
    )
    learned = helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="rel-a",
        objective=OBJECTIVE,
        category=CATEGORY,
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1
    intel_id = acc.records[0]["intelligence_id"]

    result = _retrieve(intelligence, eng_b, available_tools=["httpx", "hydra"])
    assert result.available and result.authorized
    assert result.recommended_ids() == [intel_id]
    evaluation = result.recommendations[0]
    assert evaluation.record.source_experience_id == learned.experience_id
    assert any(item.startswith("technology:") for item in evaluation.matched_context)
    assert any("platform matches" in item for item in evaluation.matched_context)
    assert evaluation.record.confidence >= 0.6
    assert evaluation.record.confidence_basis
    assert result.context_digest
    # Usage history was recorded for B only, not as an A usage.
    usage_b = intelligence.usage_history(eng_b, intelligence_id=intel_id)
    assert len(usage_b) == 1
    assert usage_b[0]["purpose"] == "retrieval"
    assert usage_b[0]["decision"] == "retrieved"
    # record_usage=False produces no new event.
    intelligence.retrieve(
        eng_b,
        objective=OBJECTIVE,
        category=CATEGORY,
        record_usage=False,
    )
    assert len(intelligence.usage_history(eng_b, intelligence_id=intel_id)) == 1


def test_irrelevant_objective_is_not_recommended(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="rel-1",
        objective=OBJECTIVE,
        category=CATEGORY,
    )
    assert intelligence.accumulate_for_engagement(eng_a).created == 1
    result = intelligence.retrieve(
        eng_b,
        objective="enumerate DNS subdomains and zone transfers",
        category="dns-enumeration",
    )
    assert result.recommendations == []
    assert result.available and result.authorized
    assert result.packet == ""
    assert result.excluded
    reasons = " ".join(
        " ".join(item.exclusions) for item in result.excluded
    )
    assert "objective" in reasons or "category" in reasons


def test_same_technology_with_materially_different_context_is_distinguished(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="ctx-1",
    )
    assert intelligence.accumulate_for_engagement(eng_a).created == 1

    # Same technologies, architecture differs.
    eng_arch = _engagement(
        db_path, architecture=["single-page api gateway"]
    )
    res_arch = _retrieve(intelligence, eng_arch)
    assert res_arch.recommendations == []
    assert any(
        "architecture context differs" in " ".join(item.exclusions)
        for item in res_arch.excluded
    )

    # Same technologies, security control differs.
    eng_controls = _engagement(
        db_path, security_controls=["rate limiting enforced"]
    )
    res_controls = _retrieve(intelligence, eng_controls)
    assert res_controls.recommendations == []
    assert any(
        "security control context differs" in " ".join(item.exclusions)
        for item in res_controls.excluded
    )

    # Same technologies, environment platform differs.
    eng_env = _engagement(
        db_path,
        environment={
            "platform": "windows",
            "operating_system": "windows server 2019",
            "service": "nginx",
            "initial_access": "unauthenticated assessment",
            "privileges": ["network access"],
        },
    )
    res_env = _retrieve(intelligence, eng_env)
    assert res_env.recommendations == []
    assert any(
        "platform" in " ".join(item.exclusions) for item in res_env.excluded
    )

    # Required condition is absent in a declared different environment.
    eng_condition = _engagement(
        db_path,
        conditions=["sso required for all accounts"],
        vulnerability_classes=["authentication-weakness"],
    )
    res_cond = _retrieve(intelligence, eng_condition)
    assert res_cond.recommendations == []
    assert any(
        "environmental conditions differ" in " ".join(item.exclusions)
        for item in res_cond.excluded
    )

    # Same technology name only, no other contextual signal: not enough.
    eng_tech_only = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata={
            "intelligence_context": {
                "technologies": ["nginx", "php", "mysql"],
            }
        },
    )
    res_tech_only = intelligence.retrieve(
        eng_tech_only, objective="", category=""
    )
    assert res_tech_only.recommendations == []
    assert any(
        "technology name alone is not enough" in " ".join(item.exclusions)
        for item in res_tech_only.excluded
    )


def test_tool_availability_alone_is_not_contextual_similarity(
    db_path, spec, contract, intelligence
):
    tools_environment = {"available_tools": ["httpx", "hydra"]}
    eng_a = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata={
            "intelligence_context": {"environment": tools_environment}
        },
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="tools-only",
        environment=helper.default_environment(
            platform="",
            operating_system="",
            service="",
            service_version="",
            initial_access="",
            privileges=[],
            available_tools=["httpx", "hydra"],
        ),
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1, acc.to_dict()
    eng_b = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata={
            "intelligence_context": {"environment": tools_environment}
        },
    )
    result = intelligence.retrieve(eng_b, objective=OBJECTIVE, category="")
    assert result.available and result.authorized
    assert result.recommendations == []
    assert result.packet == ""
    reasons = " ".join(
        " ".join(item.exclusions) for item in result.excluded
    )
    assert "no contextual similarity confirmed" in reasons
    matched = [
        match
        for item in result.excluded
        for match in item.matched_context
    ]
    assert "all required tools are available" in matched


def test_multiple_previous_engagements_contribute_useful_knowledge(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    eng_c = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="multi-a",
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="multi-b",
        tool_sequence=["httpx", "ffuf", "hydra"],
        steps=[
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"}),
            ProcedureStep(
                stage="enumerate",
                tool="ffuf",
                parameters={"wordlist": "common-passwords"},
            ),
            ProcedureStep(
                stage="brute-force",
                tool="hydra",
                parameters={"service": "http-post-form"},
            ),
        ],
        expected_result="an authenticated session",
    )
    assert intelligence.accumulate_for_engagement(eng_a).created == 1
    assert intelligence.accumulate_for_engagement(eng_b).created == 1
    result = _retrieve(intelligence, eng_c, limit=5)
    assert len(result.recommendations) == 2
    sources = {item.record.source_engagement_id for item in result.recommendations}
    assert sources == {eng_a, eng_b}
    # Scores are deterministic and sorted descending.
    scores = [item.score for item in result.recommendations]
    assert scores == sorted(scores, reverse=True)
    assert result.packet.count("provenance: engagement") >= 2


# ── Accumulation / knowledge evolution ──────────────────────────────────


def test_duplicate_discovery_dedupes_version_and_preserves_history(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    learned_a = helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="dup-a",
    )
    acc_a = intelligence.accumulate_for_engagement(eng_a)
    assert acc_a.created == 1
    intel_id = acc_a.records[0]["intelligence_id"]
    head_v1 = intelligence.get_intelligence(eng_a, intel_id)
    assert head_v1.version == 1
    assert len(head_v1.provenance) == 1
    confidence_v1 = head_v1.confidence

    # Equivalent procedure verified independently in B -> same canonical key,
    # new SPEC instance, merged provenance instead of a duplicate record.
    learned_b = helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="dup-b",
        objective=OBJECTIVE,
        category=CATEGORY,
        evidence_refs=[f"evidence/{eng_b}/login-proof.json"],
    )
    assert learned_b.experience_id != learned_a.experience_id
    # The same procedure in the same environment is an instance in SPEC.
    acc_b = intelligence.accumulate_for_engagement(eng_b)
    assert acc_b.updated == 1, acc_b.to_dict()
    assert acc_b.created == 0
    head_v2 = intelligence.get_intelligence(eng_b, intel_id)
    assert head_v2.version == 2
    assert head_v2.state == STATE_CURRENT
    assert len(head_v2.provenance) == 2
    assert {
        item.source_engagement_id for item in head_v2.provenance
    } == {eng_a, eng_b}
    assert head_v2.confidence > confidence_v1
    assert "2 independent source discovery" in head_v2.confidence_basis
    assert head_v2.provenance[0].source_experience_id == learned_a.experience_id
    assert head_v2.provenance[1].source_experience_id == learned_b.experience_id
    # Append-only history: v1 remains exactly as it was, v2 adds provenance.
    history = intelligence.history(eng_b, intel_id)
    assert [item.version for item in history] == [1, 2]
    assert history[0].state == STATE_CURRENT
    assert len(history[0].provenance) == 1
    assert history[0].confidence == confidence_v1
    assert len(history[1].provenance) == 2
    # Replaying either source engagement does not create more versions.
    again_b = intelligence.accumulate_for_engagement(eng_b)
    assert again_b.duplicate == 1
    again_a = intelligence.accumulate_for_engagement(eng_a)
    assert again_a.duplicate == 1
    assert len(intelligence.history(eng_b, intel_id)) == 2
    server_1 = intelligence.store.query_heads_reporting(TENANT)[0]
    assert len([r for r in server_1 if r.intelligence_id == intel_id]) == 1


def test_conflicting_discoveries_preserve_provenance_and_are_not_recommended(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    eng_c = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="conf-a",
        expected_result="an authenticated session",
    )
    acc_a = intelligence.accumulate_for_engagement(eng_a)
    intel_id = acc_a.records[0]["intelligence_id"]
    # Same key (same procedure) but B's independent verification disagrees on
    # the expected result.
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="conf-b",
        expected_result="a password reset token",
        evidence_refs=[f"evidence/{eng_b}/conflict-proof.json"],
    )
    acc_b = intelligence.accumulate_for_engagement(eng_b)
    assert acc_b.conflicted == 1, acc_b.to_dict()
    head = intelligence.get_intelligence(eng_b, intel_id)
    assert head.state == STATE_CONFLICTED
    assert len(head.provenance) == 2
    assert {
        item.source_engagement_id for item in head.provenance
    } == {eng_a, eng_b}
    assert head.conflict_details
    detail = head.conflict_details[-1]
    assert detail["existing_expected_result"] == "an authenticated session"
    assert detail["conflicting_expected_result"] == "a password reset token"
    assert detail["existing_sources"]
    history = intelligence.history(eng_b, intel_id)
    assert [item.version for item in history] == [1, 2]
    assert history[0].expected_result == "an authenticated session"
    assert history[0].state == STATE_CURRENT
    assert history[1].state == STATE_CONFLICTED
    # A conflicted head is not current verified knowledge for C.
    result = _retrieve(intelligence, eng_c)
    assert result.recommendations == []
    assert any(
        "conflicted" in " ".join(item.exclusions) for item in result.excluded
    )
    # Re-accumulating either source does not append duplicate conflicts.
    assert intelligence.accumulate_for_engagement(eng_b).duplicate == 1
    assert intelligence.accumulate_for_engagement(eng_a).duplicate == 1
    assert len(intelligence.history(eng_c, intel_id)) == 2


def test_stale_knowledge_is_identified_marked_and_excluded(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path, extra={"intelligence_mutation": True})
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="stale-a",
    )
    intel_id = intelligence.accumulate_for_engagement(eng_a).records[0][
        "intelligence_id"
    ]
    future = datetime.now(UTC) + timedelta(days=400)
    assert _retrieve(intelligence, eng_b, now=future).recommendations == []
    stale = intelligence.identify_stale(eng_b, now=future)
    assert any(item["intelligence_id"] == intel_id for item in stale)
    marked = intelligence.apply_staleness(eng_b, now=future)
    assert any(item["intelligence_id"] == intel_id for item in marked)
    head = intelligence.get_intelligence(eng_b, intel_id)
    assert head.state == STATE_STALE
    assert head.version == 2
    history = intelligence.history(eng_b, intel_id)
    assert [item.version for item in history] == [1, 2]
    assert history[0].state == STATE_CURRENT
    assert history[1].state == STATE_STALE
    result = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY, now=future
    )
    assert result.recommendations == []
    assert result.packet == ""


def test_invalidated_knowledge_is_excluded_and_history_preserved(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path, extra={"intelligence_mutation": True})
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="inv-a",
    )
    intel_id = intelligence.accumulate_for_engagement(eng_a).records[0][
        "intelligence_id"
    ]
    decision = intelligence.invalidate_intelligence(
        eng_b,
        intel_id,
        reason="the endpoint was removed",
        evidence_refs=["evidence/removal-check"],
    )
    assert decision.recorded and decision.record.state == STATE_INVALIDATED
    assert decision.record.version == 2
    assert decision.record.primary_provenance.source_engagement_id == eng_a
    assert len(decision.record.provenance) == 1
    event = decision.record.lifecycle_events[-1]
    assert event["new_state"] == STATE_INVALIDATED
    assert event["actor_engagement_id"] == eng_b
    assert event["reason"] == "the endpoint was removed"
    # A caller-supplied reference with no authoritative row is preserved as
    # an operator-requested invalidation, not an evidence-backed one.
    assert event["basis"] == "operator_requested_invalidation"
    assert event["evidence_backed"] is False
    assert event["evidence_refs"] == ["evidence/removal-check"]
    assert event["validated_evidence_refs"] == []
    # Duplicate invalidation is idempotent.
    again = intelligence.invalidate_intelligence(
        eng_b, intel_id, reason="the endpoint was removed"
    )
    assert again.recorded and again.relation == "duplicate"
    assert intelligence.get_intelligence(eng_b, intel_id).version == 2
    result = _retrieve(intelligence, eng_b)
    assert result.recommendations == []
    assert any(
        "invalidated" in " ".join(item.exclusions) for item in result.excluded
    )
    # A new verified discovery for an invalidated head becomes conflicted
    # rather than silently resurrecting it as current.
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="inv-b",
        evidence_refs=[f"evidence/{eng_b}/recheck.json"],
    )
    acc_b = intelligence.accumulate_for_engagement(eng_b)
    assert acc_b.conflicted == 1, acc_b.to_dict()
    head = intelligence.get_intelligence(eng_b, intel_id)
    assert head.state == STATE_CONFLICTED
    assert head.version == 3
    assert len(head.provenance) >= 2
    assert [item.version for item in intelligence.history(eng_b, intel_id)] == [
        1,
        2,
        3,
    ]


def test_superseded_knowledge_points_forward_and_is_not_current(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    eng_c = _engagement(db_path, extra={"intelligence_mutation": True})
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="sup-a",
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="sup-b",
        tool_sequence=["httpx", "ffuf", "hydra"],
        steps=[
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"}),
            ProcedureStep(stage="enumerate", tool="ffuf", parameters={"mode": "small"}),
            ProcedureStep(
                stage="brute-force",
                tool="hydra",
                parameters={"service": "http-post-form"},
            ),
        ],
    )
    intel_a = intelligence.accumulate_for_engagement(eng_a).records[0][
        "intelligence_id"
    ]
    intel_b = intelligence.accumulate_for_engagement(eng_b).records[0][
        "intelligence_id"
    ]
    # Marking superseded requires a current, visible target record.
    bad = intelligence.mark_superseded(
        eng_c, intel_a, superseded_by=intel_a, reason="self"
    )
    assert not bad.recorded
    missing = intelligence.mark_superseded(
        eng_c, intel_a, superseded_by="missing-id", reason="missing"
    )
    assert not missing.recorded
    decision = intelligence.mark_superseded(
        eng_c,
        intel_a,
        superseded_by=intel_b,
        reason="a more efficient procedure replaced it",
    )
    assert decision.recorded and decision.record is not None
    assert decision.record.state == STATE_SUPERSEDED
    assert decision.record.superseded_by == intel_b
    assert decision.record.version == 2
    supersede_event = decision.record.lifecycle_events[-1]
    assert supersede_event["actor_engagement_id"] == eng_c
    assert supersede_event["reason"] == "a more efficient procedure replaced it"
    assert supersede_event["basis"] == "approved_supersession"
    assert supersede_event["superseded_by"] == intel_b
    result = _retrieve(intelligence, eng_c, limit=5)
    assert intel_a not in result.recommended_ids()
    assert intel_b in result.recommended_ids()
    excluded = {
        item.record.intelligence_id: " ".join(item.exclusions)
        for item in result.excluded
    }
    assert "superseded" in excluded[intel_a]
    history = intelligence.history(eng_c, intel_a)
    assert [item.version for item in history] == [1, 2]
    assert history[0].state == STATE_CURRENT and history[1].state == STATE_SUPERSEDED


def test_ineffective_approach_is_diagnostic_only_and_never_verified(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path, extra={"intelligence_mutation": True})
    # A failed diagnostic SPEC record for this engagement (never verified).
    from spec.learner import OutcomeSubmission

    submission = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="diag-1",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="hydra",
        tool_sequence=["hydra"],
        environment=helper.default_environment(),
        error="the login endpoint rejected every candidate credential (http 401)",
        actual_result="no valid credential found",
        failed=True,
    )
    support.persist(submission)
    decision = spec.learn_now(tenant_id=TENANT, submission=submission)
    assert decision.record is not None
    assert decision.record.record_kind == "diagnostic"
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1, acc.to_dict()
    rec = intelligence.get_intelligence(eng_a, acc.records[0]["intelligence_id"])
    assert rec.kind == KIND_INEFFECTIVE_APPROACH
    assert rec.verification_status == "diagnostic_unverified"
    assert rec.state == STATE_CURRENT
    assert rec.has_verified_provenance is False
    assert rec.is_recommendable is False
    public = rec.to_public_dict()
    assert public["historical"] is True
    assert public["is_current_verified_finding"] is False
    result = intelligence.retrieve(
        eng_b,
        objective=OBJECTIVE,
        category=CATEGORY,
        available_tools=["hydra"],
    )
    assert result.recommendations == []
    assert [item.record.intelligence_id for item in result.avoid] == [
        rec.intelligence_id
    ]
    assert "Previously ineffective approaches" in result.packet
    assert "HISTORICAL HYPOTHESES" in result.packet
    # Diagnostic head becomes conflicted when a conflicting state is forced
    # by invalidation; never promoted to verified.
    assert intelligence.invalidate_intelligence(
        eng_b, rec.intelligence_id, reason="context changed"
    ).recorded
    assert intelligence.get_intelligence(eng_b, rec.intelligence_id).state == STATE_INVALIDATED


def test_unverified_spec_intents_and_attempts_are_not_accumulated(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    from spec.learner import OutcomeSubmission

    # An observed but unverified attempt/intent never becomes intelligence.
    unverified = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="unverified-1",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="hydra",
        tool_sequence=["hydra"],
        environment=helper.default_environment(),
        independently_verified=False,
        proof_status="",
        actual_result="maybe the admin account exists",
    )
    decision = spec.learn_now(tenant_id=TENANT, submission=unverified)
    assert decision.relation in ("observed", "attempted", "diagnostic", "queued")
    acc = intelligence.accumulate_for_engagement(eng_a)
    verified = [
        entry
        for entry in acc.records
        if intelligence.get_intelligence(eng_a, entry["intelligence_id"]).kind
        == KIND_VERIFIED_ANGLE
    ]
    assert verified == []
    assert acc.created == 0
    result = _retrieve(intelligence, eng_a)
    assert result.recommendations == []


# ── Storage guards / failure handling ───────────────────────────────────


def test_version_history_is_append_only_and_head_moves_forward_only(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="guard-a",
    )
    intel_id = intelligence.accumulate_for_engagement(eng_a).records[0][
        "intelligence_id"
    ]
    assert intelligence.mark_stale_intelligence(
        eng_a, intel_id, reason="test guard"
    ).recorded
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE incremental_intelligence_versions SET state = 'current'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM incremental_intelligence_versions")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM incremental_intelligence")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE incremental_intelligence SET org_id = 'other-tenant'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE incremental_intelligence SET version = 0")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE incremental_intelligence SET intelligence_key = 'changed'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO incremental_intelligence_links "
                "(org_id, from_intelligence_id, to_intelligence_id, relation, detail, created_at) "
                "VALUES (?, ?, ?, 'variant_of', '', 'now')",
                (TENANT, intel_id, "no-such-record"),
            )
        conn.rollback()
    finally:
        conn.close()
    # The stored record is unchanged after the refused statements.
    head = intelligence.get_intelligence(eng_a, intel_id)
    assert head.state == STATE_STALE and head.version == 2


def test_malformed_stored_record_is_reported_and_skipped(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="mal-a",
    )
    intel_id = intelligence.accumulate_for_engagement(eng_a).records[0][
        "intelligence_id"
    ]
    conn = sqlite3.connect(db_path)
    try:
        # The head guard allows a forward version; the JSON body is corrupt.
        conn.execute(
            "UPDATE incremental_intelligence SET record = '{not-json', "
            "version = version + 1 WHERE intelligence_id = ?",
            (intel_id,),
        )
        conn.commit()
    finally:
        conn.close()
    result = _retrieve(intelligence, eng_b)
    assert result.available and result.authorized
    assert result.recommendations == []
    assert result.malformed
    assert intel_id in " ".join(result.malformed)
    assert result.incomplete == []
    assert result.complete is True
    summary = intelligence.summary(eng_b)
    assert summary["malformed_rows"] == 1
    assert summary["incomplete"] is False
    assert summary["incomplete_errors"] == []
    with pytest.raises(MalformedIntelligenceRecord):
        intelligence.store.get_head(TENANT, intel_id)
    assert intelligence.get_intelligence(eng_b, intel_id) is None
    assert intelligence.history(eng_b, intel_id) == []
    # A malformed head must not be overwritten by accumulation.
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 0 and acc.updated == 0
    assert acc.errors
    assert "malformed" in " ".join(acc.errors).lower()


def test_incomplete_head_read_is_exposed_and_not_reported_as_malformed(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="incomplete-base",
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1
    intel_id = acc.records[0]["intelligence_id"]
    real_head = intelligence.store.get_head(TENANT, intel_id)
    assert real_head is not None

    class LegacyHeadStore(IncrementalIntelligenceStore):
        """Implements legacy paging only; inherits the page stub unchanged."""

        backend = "legacy"

        def get_head(self, tenant_id, intelligence_id):
            return intelligence.store.get_head(tenant_id, intelligence_id)

        def query_heads_reporting(
            self,
            tenant_id,
            *,
            states=(),
            kinds=(),
            limit=500,
            after_created_at=None,
            after_intelligence_id="",
        ):
            return [real_head] * 500, ["malformed row fixture"]

        def usage_for(self, *args, **kwargs):
            return []

    service = IncrementalIntelligenceService(
        store=LegacyHeadStore(), spec_store=spec
    )
    listed = service.list_intelligence(eng_b)
    assert len(listed) == 500
    assert listed.complete is False
    assert listed.malformed == ["malformed row fixture"]
    assert listed.incomplete
    assert "keyset" in " ".join(listed.incomplete)

    summary = service.summary(eng_b)
    assert summary["available"] is True
    assert summary["totals"]["records"] == 500
    assert summary["malformed_rows"] == 1
    assert summary["incomplete"] is True
    assert summary["incomplete_errors"]

    retrieved = service.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY, record_usage=False
    )
    assert retrieved.available and retrieved.authorized
    assert retrieved.complete is False
    assert retrieved.malformed == ["malformed row fixture"]
    assert retrieved.incomplete
    assert retrieved.to_dict()["complete"] is False


def test_failed_head_pages_mark_results_incomplete(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="page-failure-base",
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1
    intel_id = acc.records[0]["intelligence_id"]
    real_head = intelligence.store.get_head(TENANT, intel_id)
    assert real_head is not None

    class FailingPageStore(IncrementalIntelligenceStore):
        backend = "failing-pages"

        def __init__(self, fail_after_first: bool):
            self.fail_after_first = fail_after_first
            self.calls = 0

        def get_head(self, tenant_id, intelligence_id):
            return intelligence.store.get_head(tenant_id, intelligence_id)

        def query_heads_reporting_page(self, *args, **kwargs):
            self.calls += 1
            if self.fail_after_first and self.calls == 1:
                return (
                    [real_head] * 500,
                    [],
                    ("2026-12-01T00:00:00+00:00", "cursor-1"),
                )
            raise RuntimeError("page read exploded")

        def usage_for(self, *args, **kwargs):
            return []

    for fail_after_first in (False, True):
        service = IncrementalIntelligenceService(
            store=FailingPageStore(fail_after_first), spec_store=spec
        )
        result = service.retrieve(
            eng_b, objective=OBJECTIVE, category=CATEGORY, record_usage=False
        )
        assert result.available is False
        assert result.complete is False
        assert result.incomplete
        assert "unavailable" in " ".join(result.incomplete)
        assert result.to_dict()["complete"] is False

        brief = planning_brief(result)
        assert brief["available"] is False
        assert brief["complete"] is False
        assert brief["incomplete_count"] == len(result.incomplete)

        service.store.calls = 0
        listed = service.list_intelligence(eng_b)
        assert listed.available is False
        assert listed.complete is False
        assert listed.incomplete
        if fail_after_first:
            assert len(listed) == 500

        service.store.calls = 0
        summary = service.summary(eng_b)
        assert summary["available"] is False
        assert summary.get("incomplete") is True
        assert summary["incomplete_errors"]


def test_summary_and_usage_history_expose_usage_read_failures(
    db_path, spec, contract, intelligence, monkeypatch
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="usage-failure-base",
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1

    def failing_usage_for(*args, **kwargs):
        raise RuntimeError("usage store exploded")

    monkeypatch.setattr(intelligence.store, "usage_for", failing_usage_for)
    summary = intelligence.summary(eng_b)
    assert summary["available"] is True
    assert summary["incomplete"] is True
    assert any(
        "usage history" in error for error in summary["incomplete_errors"]
    )
    assert summary["usage"]["events_for_engagement"] == 0

    history = intelligence.usage_history(eng_b)
    assert history == []
    assert history.available is False
    assert history.complete is False
    assert history.incomplete
    assert any("usage store exploded" in error for error in history.incomplete)


def test_usage_page_failures_on_first_and_later_pages_are_exposed(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="usage-page-failure-base",
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1
    intel_id = acc.records[0]["intelligence_id"]

    class FailingUsagePageStore(IncrementalIntelligenceStore):
        backend = "failing-usage-pages"

        def __init__(self, fail_after_first: bool):
            self.fail_after_first = fail_after_first
            self.calls = 0

        def get_head(self, tenant_id, intelligence_id):
            return intelligence.store.get_head(tenant_id, intelligence_id)

        def query_heads_reporting_page(self, *args, **kwargs):
            return intelligence.store.query_heads_reporting_page(*args, **kwargs)

        def usage_for(self, *args, **kwargs):
            self.calls += 1
            if self.fail_after_first and self.calls == 1:
                return [
                    {
                        "usage_id": index + 1,
                        "intelligence_id": intel_id,
                        "engagement_id": eng_b,
                        "purpose": "retrieval",
                        "decision": "retrieved",
                        "created_at": "2026-12-01T00:00:00+00:00",
                    }
                    for index in range(500)
                ]
            raise RuntimeError("usage page exploded")

    for fail_after_first in (False, True):
        service = IncrementalIntelligenceService(
            store=FailingUsagePageStore(fail_after_first), spec_store=spec
        )
        history = service.usage_history(eng_b, limit=1000)
        assert history.available is False
        assert history.complete is False
        assert any("usage page exploded" in error for error in history.incomplete)

        summary = service.summary(eng_b)
        assert summary["available"] is True
        assert summary["incomplete"] is True
        assert any(
            "usage history could not be read" in error
            for error in summary["incomplete_errors"]
        )


def test_legacy_usage_store_partial_history_is_marked_incomplete(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="legacy-usage-base",
    )
    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 1
    intel_id = acc.records[0]["intelligence_id"]

    class LegacyUsageStore(IncrementalIntelligenceStore):
        backend = "legacy-usage"

        def get_head(self, tenant_id, intelligence_id):
            return intelligence.store.get_head(tenant_id, intelligence_id)

        def usage_for(
            self,
            tenant_id,
            *,
            engagement_id="",
            intelligence_id="",
            limit=100,
        ):
            events = []
            for index in range(min(max(1, int(limit)), 500)):
                events.append(
                    {
                        "usage_id": index + 1,
                        "intelligence_id": intel_id,
                        "engagement_id": eng_b,
                        "purpose": "retrieval",
                        "decision": "retrieved",
                        "created_at": f"2026-12-01T00:00:{index:02d}+00:00",
                    }
                )
            return events

    service = IncrementalIntelligenceService(
        store=LegacyUsageStore(), spec_store=spec
    )
    history = service.usage_history(eng_b, limit=1000)
    assert len(history) == 500
    assert history.complete is False
    assert history.available is True
    assert any("keyset" in error for error in history.incomplete)


def test_store_unavailable_is_safe_for_retrieval_and_accumulation(
    db_path, spec_store, contract
):
    class FailingStore:
        backend = "fake"

        def query_heads_reporting(self, *args, **kwargs):
            raise IncrementalIntelligenceStoreUnavailable("database is down")

        def find_by_key(self, *args, **kwargs):
            raise IncrementalIntelligenceStoreUnavailable("database is down")

        def get_head(self, *args, **kwargs):
            raise IncrementalIntelligenceStoreUnavailable("database is down")

        def get_history(self, *args, **kwargs):
            raise IncrementalIntelligenceStoreUnavailable("database is down")

        def record_usage(self, *args, **kwargs):
            raise IncrementalIntelligenceStoreUnavailable("database is down")

        def usage_for(self, *args, **kwargs):
            raise IncrementalIntelligenceStoreUnavailable("database is down")

        def links_for(self, *args, **kwargs):
            return []

    # Real engagement rows are needed so the boundary resolves before the
    # failing store is reached.
    eng = helper.new_engagement(db_path, org_id=TENANT)
    service = IncrementalIntelligenceService(
        store=FailingStore(), spec_store=spec_store
    )
    result = service.retrieve(eng, objective=OBJECTIVE, category=CATEGORY)
    assert result.available is False
    assert result.authorized is True
    assert "unavailable" in result.reason
    assert result.recommendations == []
    assert result.packet == ""
    assert service.summary(eng)["available"] is False
    assert service.list_intelligence(eng) == []

    class FailingSpecStore:
        def query(self, *args, **kwargs):
            raise RuntimeError("SPEC database is down")

    service2 = IncrementalIntelligenceService(
        store=FailingStore(), spec_store=FailingSpecStore()
    )
    acc = service2.accumulate_for_engagement(eng)
    assert acc.available is False
    assert "unavailable" in acc.reason
    assert acc.created == 0


def test_lifecycle_state_events_do_not_inflate_verified_confidence(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path, extra={"intelligence_mutation": True})
    eng_c = _engagement(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="conf-a",
    )
    acc_a = intelligence.accumulate_for_engagement(eng_a)
    assert acc_a.created == 1
    intel_id = acc_a.records[0]["intelligence_id"]
    original = intelligence.get_intelligence(eng_a, intel_id)
    assert original.confidence == 0.6
    assert "1 independent source discovery" in original.confidence_basis

    # Engagement B changes lifecycle state; that event is an audit record,
    # not another verified discovery.
    marked = intelligence.mark_stale_intelligence(
        eng_b, intel_id, reason="B review marked it stale"
    )
    assert marked.recorded and marked.record is not None
    assert marked.record.state == STATE_STALE
    assert len(marked.record.provenance) == 1
    assert marked.record.confidence == original.confidence
    event = marked.record.lifecycle_events[-1]
    assert event["actor_engagement_id"] == eng_b
    assert event["reason"] == "B review marked it stale"
    assert event["basis"] == "operator_requested_staleness"

    # The same discovery from A revalidates the stale head; B's stale event
    # must not increase the independent verification count.
    revalidated = intelligence.accumulate_for_engagement(eng_a)
    assert revalidated.updated == 1, revalidated.to_dict()
    head = intelligence.get_intelligence(eng_a, intel_id)
    assert head.state == STATE_CURRENT
    assert len(head.provenance) == 1
    assert head.confidence == 0.6
    assert "1 independent source discovery" in head.confidence_basis
    assert [
        item["actor_engagement_id"] for item in head.lifecycle_events
    ] == [eng_b]

    # A new verified discovery from C increases the count to exactly 2.
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_c,
        contract=contract,
        action_id="conf-c",
        evidence_refs=[f"evidence/{eng_c}/conf-c.json"],
    )
    merged = intelligence.accumulate_for_engagement(eng_c)
    assert merged.updated == 1, merged.to_dict()
    head = intelligence.get_intelligence(eng_c, intel_id)
    assert {p.source_engagement_id for p in head.provenance} == {eng_a, eng_c}
    assert eng_b not in {p.source_engagement_id for p in head.provenance}
    assert head.confidence == 0.72
    assert "2 independent source discovery" in head.confidence_basis
    assert "3 independent source discovery" not in head.confidence_basis


def test_read_failure_reasons_are_propagated(db_path, spec_store):
    eng = _engagement(db_path)

    class FailingStore(IncrementalIntelligenceStore):
        backend = "failing"

        def query_heads_reporting(self, *args, **kwargs):
            raise RuntimeError("heads down")

        def query_heads_reporting_page(self, *args, **kwargs):
            raise RuntimeError("heads down")

        def usage_for(self, *args, **kwargs):
            raise RuntimeError("usage down")

        def get_head(self, *args, **kwargs):
            return None

    service = IncrementalIntelligenceService(
        store=FailingStore(), spec_store=spec_store
    )
    listed = service.list_intelligence(eng)
    assert listed.available is False
    assert listed.reason == "intelligence store unavailable: heads down"
    assert listed.incomplete == ["intelligence store unavailable: heads down"]

    history = service.usage_history(eng)
    assert history.available is False
    assert history.reason == "usage history could not be read: usage down"
    assert history.incomplete == ["usage history could not be read: usage down"]
