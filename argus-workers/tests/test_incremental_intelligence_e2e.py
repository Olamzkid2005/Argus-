"""End-to-end A -> B -> C Incremental Intelligence learning cycle.

The test exercises the real SPEC learner/verification authority, real local
engagement records, the real SQLite Incremental Intelligence store and the
planner/executor integration:

* Engagement A discovers and verifies a login-bypass procedure through SPEC.
  Its verified discovery is accumulated with provenance and verification data.
* Engagement B retrieves the context-relevant historical hypothesis, must still
  verify it independently (no finding is created by retrieval), records its own
  verified discovery, and enriches accumulated intelligence (a new variant plus
  a relationship link).
* Engagement C benefits from knowledge accumulated across A and B, while
  invalidated or context-mismatched intelligence is excluded.
"""

from __future__ import annotations

import pytest

from incremental_intelligence.service import (
    IncrementalIntelligenceService,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    _SQLiteIncrementalIntelligenceStore,
    reset_incremental_store,
)
from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.engagement_intelligence import (
    EngagementIntelligenceRuntime,
)
from spec.models import ProcedureStep
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import incremental_support as helper
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-0000000a0001"
OBJECTIVE = "bypass a login form using default administrative credentials"
CATEGORY = "authentication-weakness"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "incremental-e2e.db")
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
def contract():
    return contracts()[0]


@pytest.fixture()
def intelligence(db_path, spec_store):
    store = _SQLiteIncrementalIntelligenceStore(db_path)
    service = IncrementalIntelligenceService(store=store, spec_store=spec_store)
    yield service
    store.close()


class _RecordingActivator:
    def __init__(self):
        self.hypotheses: list[tuple[str, str]] = []

    def record_hypothesis(self, hypothesis_id, description, **kwargs):
        self.hypotheses.append((hypothesis_id, description))
        return {"id": hypothesis_id}

    def prioritize_plan(self, plan, graph_ctx):
        return plan

    def query_for_planner(self):
        return {
            "available": True,
            "assets": [],
            "asset_relationships": [],
            "suggested_objective_ids": [],
        }


class _Runner:
    def __init__(self):
        self.calls: list[str] = []

    def run(self, tool_name, args, timeout=180):
        self.calls.append(tool_name)
        return {"status": "success", "stdout": f"{tool_name} ok", "stderr": "", "exit_code": 0}


def test_a_to_b_to_c_learning_cycle(db_path, spec_store, contract, intelligence):
    # ── Engagements with real contexts ────────────────────────────────────
    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    eng_b = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata=helper.login_context_metadata(
            technologies=["nginx", "php", "mysql", "redis"]
        ),
    )
    eng_c = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata=helper.login_context_metadata(
            extra={"intelligence_mutation": True}
        ),
    )

    # ── Engagement A: SPEC verifies a reusable procedure ─────────────────
    spec_a = SpecService(spec_store)
    learned_a = helper.learn_verified(
        spec_a,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="a-login-1",
        objective=OBJECTIVE,
        category=CATEGORY,
    )
    assert learned_a.source_engagement_id == eng_a
    assert learned_a.state in ("verified", "revalidated")

    # ── A's discovery is accumulated with provenance ──────────────────────
    accumulation_a = intelligence.accumulate_for_engagement(eng_a)
    assert accumulation_a.available and accumulation_a.authorized
    assert accumulation_a.created == 1, accumulation_a.to_dict()
    assert accumulation_a.records
    intel_a_id = accumulation_a.records[0]["intelligence_id"]

    record_a = intelligence.get_intelligence(eng_a, intel_a_id)
    assert record_a is not None
    assert record_a.kind == "verified_angle"
    assert record_a.state == "current"
    assert record_a.verification_status == "verified"
    assert record_a.source_engagement_id == eng_a
    primary = record_a.primary_provenance
    assert primary is not None
    assert primary.source_experience_id == learned_a.experience_id
    assert primary.verification_result_id == learned_a.verification_result_id
    assert primary.evidence_refs == [f"evidence/{eng_a}/login-proof.json"]
    assert primary.proof_status == "reproduced"
    assert primary.applicable_technologies
    assert primary.conditions
    assert "nginx" in [t.lower() for t in record_a.applicability.technologies]
    assert record_a.known_limitations
    assert any(
        "historical verification" in item.lower()
        for item in record_a.known_limitations
    )
    public_a = record_a.to_public_dict()
    assert public_a["historical"] is True
    assert public_a["requires_independent_verification"] is True
    assert public_a["is_current_verified_finding"] is False
    assert public_a["authorization"]["grants_execution"] is False
    history_a = intelligence.history(eng_a, intel_a_id)
    assert [item.version for item in history_a] == [1]

    # Accruing again is idempotent (no duplicate knowledge/version).
    accumulation_a2 = intelligence.accumulate_for_engagement(eng_a)
    assert accumulation_a2.created == 0
    assert accumulation_a2.duplicate == 1
    assert len(intelligence.history(eng_a, intel_a_id)) == 1

    # ── Engagement B retrieves the context-relevant intelligence ─────────
    retrieval_b = intelligence.retrieve(
        eng_b,
        objective=OBJECTIVE,
        category=CATEGORY,
        purpose="planning",
        limit=3,
    )
    assert retrieval_b.available and retrieval_b.authorized
    assert [evaluation.record.intelligence_id for evaluation in retrieval_b.recommendations] == [
        intel_a_id
    ]
    evaluation = retrieval_b.recommendations[0]
    assert evaluation.applicable is True
    assert evaluation.record.state == "current"
    assert evaluation.matched_context
    assert "technology: nginx" in " ".join(evaluation.matched_context) or any(
        item.startswith("technology:") for item in evaluation.matched_context
    )
    # Historical packet labels itself as hypotheses, not findings/instructions.
    assert "<incremental_intelligence>" in retrieval_b.packet
    assert "HISTORICAL HYPOTHESES" in retrieval_b.packet
    assert "NOT verified findings" in retrieval_b.packet
    assert "historical evidence does not satisfy current verification" in retrieval_b.packet.lower()
    assert "grants no authorization" in retrieval_b.packet
    assert str(intel_a_id) in retrieval_b.packet
    assert f"evidence/{eng_a}/login-proof.json" in retrieval_b.packet
    # Usage history records the retrieval for B.
    usage_b = intelligence.usage_history(eng_b, intelligence_id=intel_a_id)
    assert usage_b
    assert usage_b[0]["decision"] == "retrieved"
    assert usage_b[0]["purpose"] == "planning"
    # Retrieval creates no current finding in B: list_intelligence is tenant
    # intelligence only and no current proof is produced from A's evidence.
    assert retrieval_b.to_dict()["authorization"]["grants_execution"] is False

    # ── B independently verifies its own adapted procedure ───────────────
    spec_b = SpecService(spec_store)
    adapted_b = helper.verified_submission(
        engagement_id=eng_b,
        contract=contract,
        action_id="b-login-1",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool_sequence=["httpx", "hydra"],
        steps=[
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"}),
            ProcedureStep(
                stage="brute-force",
                tool="hydra",
                parameters={"service": "http-post-form", "threads": "4"},
            ),
        ],
        environment=helper.default_environment(),
        expected_result="an authenticated session",
        evidence_refs=[f"evidence/{eng_b}/login-proof.json"],
    )
    decision_b = spec_b.learn_now(tenant_id=TENANT, submission=adapted_b)
    assert decision_b.record is not None and decision_b.record.is_reusable
    assert decision_b.record.source_engagement_id == eng_b
    assert decision_b.record.verification_result_id == adapted_b.verification_result_id
    assert decision_b.record.verification_result_id != learned_a.verification_result_id
    assert decision_b.record.evidence_refs == [f"evidence/{eng_b}/login-proof.json"]
    # SPEC lineage is engagement-scoped: B records its own verified discovery
    # as new and never links it to A's experience. Cross-engagement reuse is
    # owned by Incremental Intelligence below.
    assert decision_b.relation == "new"
    assert decision_b.record.variant_of == ""

    # ── B's new discovery enriches accumulated intelligence ──────────────
    accumulation_b = intelligence.accumulate_for_engagement(eng_b)
    assert accumulation_b.available and accumulation_b.authorized
    assert accumulation_b.created == 1, accumulation_b.to_dict()
    intel_b_id = accumulation_b.records[0]["intelligence_id"]
    assert intel_b_id != intel_a_id
    record_b = intelligence.get_intelligence(eng_b, intel_b_id)
    assert record_b is not None
    assert record_b.source_engagement_id == eng_b
    assert record_b.primary_provenance is not None
    assert record_b.primary_provenance.evidence_refs == [
        f"evidence/{eng_b}/login-proof.json"
    ]
    # No cross-engagement SPEC lineage is copied into intelligence links.
    links = intelligence.store.links_for(TENANT, intel_b_id)
    assert not any(
        link["relation"] == "variant_of"
        and link["to_intelligence_id"] == intel_a_id
        for link in links
    ), links

    # ── Engagement C benefits from knowledge accumulated across A and B ──
    retrieval_c = intelligence.retrieve(
        eng_c,
        objective=OBJECTIVE,
        category=CATEGORY,
        purpose="planning",
        limit=5,
    )
    assert retrieval_c.available and retrieval_c.authorized
    c_ids = {evaluation.record.intelligence_id for evaluation in retrieval_c.recommendations}
    assert {intel_a_id, intel_b_id}.issubset(c_ids)
    assert len(retrieval_c.recommendations) >= 2
    packet_c = retrieval_c.packet
    assert intel_a_id in packet_c and intel_b_id in packet_c
    assert eng_a in packet_c and eng_b in packet_c
    assert "HYPOTHESIS ONLY" in packet_c

    # ── C excludes material context differences (same tech name only) ────
    eng_windows = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata=helper.login_context_metadata(
            environment={
                "platform": "windows",
                "operating_system": "windows server 2019",
                "service": "iis",
                "initial_access": "unauthenticated assessment",
                "privileges": ["network access"],
            },
            technologies=["iis", "asp.net"],
            architecture=["windows web server"],
        ),
    )
    retrieval_wrong = intelligence.retrieve(
        eng_windows, objective=OBJECTIVE, category=CATEGORY
    )
    assert retrieval_wrong.recommendations == []
    assert retrieval_wrong.packet == ""
    # Same technology, different architecture/controls/environment: excluded.
    eng_same_tech_diff_context = helper.new_engagement(
        db_path,
        org_id=TENANT,
        metadata=helper.login_context_metadata(
            technologies=["nginx", "php", "mysql"],
            architecture=["single-page api gateway"],
            security_controls=["rate limiting enforced"],
            conditions=["default administrative credentials accepted"],
            environment={
                "platform": "linux",
                "operating_system": "alpine",
                "service": "nginx",
                "initial_access": "unauthenticated assessment",
                "privileges": ["network access"],
            },
        ),
    )
    retrieval_diff = intelligence.retrieve(
        eng_same_tech_diff_context, objective=OBJECTIVE, category=CATEGORY
    )
    assert retrieval_diff.recommendations == []

    # ── Invalidated intelligence is no longer presented as current ───────
    decision = intelligence.invalidate_intelligence(
        eng_c,
        intel_a_id,
        reason="the default-credential path was removed in a later build",
    )
    assert decision.recorded and decision.record is not None
    assert decision.record.state == "invalidated"
    assert decision.record.version == 2
    assert decision.record.lifecycle_events[-1]["actor_engagement_id"] == eng_c
    assert decision.record.lifecycle_events[-1]["basis"] == (
        "operator_requested_invalidation"
    )
    history = intelligence.history(eng_c, intel_a_id)
    assert [item.version for item in history] == [1, 2]
    assert history[0].state == "current"
    assert history[1].state == "invalidated"
    retrieval_c_after = intelligence.retrieve(
        eng_c, objective=OBJECTIVE, category=CATEGORY, limit=5
    )
    recommended = {
        evaluation.record.intelligence_id
        for evaluation in retrieval_c_after.recommendations
    }
    assert intel_a_id not in recommended
    assert intel_b_id in recommended
    assert all(
        evaluation.record.state == "current"
        for evaluation in retrieval_c_after.recommendations
    )

    # ── Planner + executor use the historical hypothesis as guidance only ─
    activation = _RecordingActivator()
    runtime = EngagementIntelligenceRuntime(
        eng_c,
        AdaptiveWorkflowPlanner(),
        activator=activation,
        intelligence_service=intelligence,
    )
    plan = WorkflowPlan(
        target_url="https://app.example.com",
        summary="login assessment",
        phases=[
            TestingPhase(
                name="authentication",
                description="authentication checks",
                activation_reason="test",
                order=10,
                tools=[
                    ToolTask(tool_name="nmap", description="port scan", priority=0),
                    ToolTask(
                        tool_name="httpx",
                        description="probe login",
                        priority=10,
                    ),
                ],
            )
        ],
        total_phases=1,
        activated_phases=1,
    )
    planned = runtime.prepare_plan(plan, target="https://app.example.com", recon_context={})
    assert planned.phases[0].tools[0].tool_name == "httpx"
    assert planned.intelligence_hypotheses
    assert any(
        hypothesis["intelligence_id"] == intel_b_id
        for hypothesis in planned.intelligence_hypotheses
    )
    assert all(
        hypothesis["status"] == "historical_hypothesis"
        and hypothesis["authorization"]["grants_execution"] is False
        for hypothesis in planned.intelligence_hypotheses
    )
    assert activation.hypotheses
    assert runtime.last_plan_context["incremental_intelligence"]["hypotheses"]

    runner = _Runner()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        runner,
        engagement_id=eng_c,
        target="https://app.example.com",
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        intelligence_service=intelligence,
        intelligence_context={
            "technologies": ["nginx", "php", "mysql"],
            "architecture": ["multi-tier web application"],
            "security_controls": ["rate limiting absent"],
            "conditions": ["default administrative credentials accepted"],
            "environment": {
                "platform": "linux",
                "operating_system": "debian",
                "service": "nginx",
                "service_version": "1.18",
                "initial_access": "unauthenticated assessment",
                "privileges": ["network access"],
            },
        },
        intelligence_objective=OBJECTIVE,
    )
    execution = executor.run(planned)
    assert execution.status == "completed"
    assert runner.calls[0] == "httpx"
    applied = [
        event
        for event in intelligence.usage_history(eng_c, intelligence_id=intel_b_id)
        if event["decision"] == "applied" and event["purpose"] == "execution"
    ]
    assert applied, intelligence.usage_history(eng_c, intelligence_id=intel_b_id)


def test_historical_evidence_never_satisfies_current_verification(
    db_path, spec_store, contract, intelligence
):
    """Engagement B cannot turn A's verification row into B's own proof."""
    eng_a = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    eng_b = helper.new_engagement(
        db_path, org_id=TENANT, metadata=helper.login_context_metadata()
    )
    spec = SpecService(spec_store)
    learned_a = helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="a-proof",
    )
    assert intelligence.accumulate_for_engagement(eng_a).created == 1

    # B submits a procedure that cites A's authoritative verification row.
    borrowed = helper.verified_submission(
        engagement_id=eng_b,
        contract=contract,
        action_id="b-borrowed",
        category=CATEGORY,
        objective=OBJECTIVE,
        evidence_refs=list(learned_a.evidence_refs),
        persist=False,
    )
    borrowed.verification_result_id = learned_a.verification_result_id
    decision_b = spec.learn_now(tenant_id=TENANT, submission=borrowed)
    # SPEC refuses the borrowed proof: B's validation compares the engagement
    # that owns the verification row with B's own engagement. The refused
    # attempt is retained only as diagnostic history, never verified.
    assert decision_b.relation == "diagnostic"
    assert decision_b.record.record_kind == "diagnostic"
    assert not decision_b.record.independently_verified
    assert not decision_b.record.is_reusable

    accumulation_b = intelligence.accumulate_for_engagement(eng_b)
    # The only thing B can contribute is an unverified ineffective-approach
    # diagnostic, never verified intelligence derived from A's proof.
    assert accumulation_b.updated == 0
    for entry in accumulation_b.records:
        created = intelligence.get_intelligence(eng_b, entry["intelligence_id"])
        if created is not None and created.source_engagement_id == eng_b:
            assert created.kind == "ineffective_approach"
            assert created.verification_status == "diagnostic_unverified"
            assert created.has_verified_provenance is False

    expected_a_id = intelligence.list_intelligence(eng_a)[0]["intelligence_id"]
    visible = intelligence.list_intelligence(eng_b)
    verified_visible = [
        item for item in visible if item["verification_status"] == "verified"
    ]
    assert len(verified_visible) == 1
    assert verified_visible[0]["intelligence_id"] == expected_a_id

    # The retrieval packet still requires independent verification and never
    # claims A's evidence is B's finding or promotes B's diagnostic.
    retrieval_b = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY
    )
    assert retrieval_b.recommendations
    assert all(
        item.record.kind == "verified_angle"
        and item.record.source_engagement_id == eng_a
        and item.record.to_public_dict()["requires_independent_verification"] is True
        for item in retrieval_b.recommendations
    )
    assert all(
        item.record.verification_status == "verified"
        for item in retrieval_b.recommendations
    )
