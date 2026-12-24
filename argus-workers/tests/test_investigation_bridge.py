"""Tests for BRIDGE-01..08: path-to-objective generation and traceability."""

from __future__ import annotations

from typing import Any

from investigation_intelligence.attack_paths import AttackPathAnalysisService
from investigation_intelligence.commander import InvestigationCommander
from investigation_intelligence.contracts import ObjectiveContract
from investigation_intelligence.objective_generation import (
    ObjectiveGenerationService,
    spec_for_opportunity,
)
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.plan_service import InvestigationPlanService
from investigation_intelligence.relationship_graph import (
    NodeType,
    RelationshipGraph,
)
from investigation_intelligence.scheduler import ObjectiveScheduler
from tests.investigation_support import make_scheduler, open_repo


def access_fixture(tmp_path, engagement_id: str = "eng-1"):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph(engagement_id, repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:external")
    app = graph.add_node(NodeType.APPLICATION, "app:web")
    db = graph.add_node(NodeType.SERVICE, "service:db", label="Database A")
    graph.add_relationship(
        entry.node_id,
        "EXPOSES",
        app.node_id,
        state="OBSERVED",
        evidence_refs=["ev:expose"],
        origin="scanner",
    )
    graph.add_relationship(
        app.node_id,
        "CONNECTS_TO",
        db.node_id,
        state="OBSERVED",
        evidence_refs=["ev:connect"],
        origin="scanner",
    )
    service = AttackPathAnalysisService(repo, engagement_id=engagement_id)
    discovered = service.discover_and_persist(
        graph, sources=[entry.node_id], targets=[db.node_id]
    )
    return {
        "repo": repo,
        "graph": graph,
        "entry": entry,
        "app": app,
        "db": db,
        "service": service,
        "path": discovered["paths"][0],
    }


def unknown_condition(
    cid: str,
    kind: str,
    key: str,
    *,
    edge: str = "e1",
    src: str = "app:syn",
    dst: str = "resource:data",
    rtype: str = "",
    hint: str | None = None,
) -> dict[str, Any]:
    return {
        "condition_id": cid,
        "kind": kind,
        "description": f"condition {cid} is established",
        "status": "UNKNOWN",
        "required": True,
        "edge_id": edge,
        "node_id": "",
        "evidence_refs": [],
        "details": {
            "missing_fact_key": key,
            "capability": "placeholder",
            "capabilities": [],
            "investigation_hint": hint or f"Establish {kind} for {key}",
            "source_node": src,
            "target_node": dst,
            "relationship_type": rtype,
        },
    }


def synthetic_path(
    path_id: str,
    conditions: list[dict[str, Any]],
    *,
    edge_sequence: list[str] | None = None,
    target: str = "resource:data",
    impact: float = 0.9,
    confidence: float = 0.8,
) -> dict[str, Any]:
    edges = edge_sequence or ["e1", "e2", "e3"][: len(conditions)] or ["e1"]
    return {
        "path_id": path_id,
        "engagement_id": "eng-1",
        "source_node": "entry:external",
        "target_node": target,
        "node_sequence": ["entry:external", "app:syn", target],
        "edge_sequence": edges,
        "required_conditions": [c["condition_id"] for c in conditions],
        "confirmed_conditions": [],
        "unknown_conditions": [c["condition_id"] for c in conditions],
        "contradicted_conditions": [],
        "condition_details": conditions,
        "conditions": conditions,
        "feasibility_state": "PARTIALLY_SUPPORTED",
        "confidence": confidence,
        "impact": impact,
        "evidence_refs": [],
        "blocked_reasons": [],
        "path_meta": {},
    }


def complete_generated(
    repo,
    engagement_id: str,
    objective_id: str,
    *,
    agent_id: str = "agent-a",
    verified: bool = True,
):
    service = ObjectiveContractService(repo)
    row = repo.get_objective(engagement_id, objective_id)
    assert row is not None
    if row["status"] == "PROPOSED":
        ok, reason = service.evaluate_readiness(engagement_id, objective_id, promote=True)
        assert ok, reason
        row = repo.get_objective(engagement_id, objective_id)
    assert row["status"] == "READY", row["status"]
    row = repo.claim_objective(engagement_id, objective_id, agent_id)
    assert row is not None
    row = service.transition(
        engagement_id, objective_id, "RUNNING", expected_version=row["version"]
    )
    contract = row.get("completion_contract") or {}
    evidence_types = [
        str(cond.get("evidence_type"))
        for cond in contract.get("conditions") or []
        if cond.get("type") == "evidence_exists"
    ]
    evidence_type = evidence_types[0] if evidence_types else "investigation_observation"
    attempt = service.record_attempt(
        engagement_id,
        objective_id,
        agent_id=agent_id,
        result_classification="completed",
        status="completed",
    )
    service.record_evidence(
        engagement_id,
        objective_id=objective_id,
        attempt_id=attempt["attempt_id"],
        evidence_id=f"ev-{objective_id}",
        evidence_type=evidence_type,
        source=agent_id,
        target_ref="canonical:target",
        content_digest="sha256:digest",
        verification_status="verified" if verified else "unverified",
        provenance=(
            {
                "verifier_id": "verifier-1",
                "contract_id": "contract-1",
                "contract_version": "1",
                "proof_status": "verified",
            }
            if verified
            else {}
        ),
    )
    row = repo.get_objective(engagement_id, objective_id)
    row = service.transition(
        engagement_id,
        objective_id,
        "AWAITING_VERIFICATION",
        expected_version=row["version"],
    )
    return service.verify_completion(engagement_id, objective_id)


def test_bridge01_candidate_paths_generate_objective_proposals(tmp_path):
    fixture = access_fixture(tmp_path)
    repo = fixture["repo"]
    path = fixture["path"]
    generator = ObjectiveGenerationService(repo)
    result = generator.generate_for_paths("eng-1", [path])
    assert len(result["proposals"]) == 1
    contract = result["proposals"][0]
    assert isinstance(contract, ObjectiveContract)
    assert contract.validate() == []
    assert contract.status == "PROPOSED"
    assert contract.engagement_id == "eng-1"
    assert path["path_id"] in contract.candidate_path_refs
    provenance = contract.provenance
    assert provenance["source"] == "attack_path_analysis"
    assert provenance["path_id"] == path["path_id"]
    assert provenance["missing_fact_key"].startswith("access_authorization:")
    assert provenance["condition_id"] in path["unknown_conditions"]
    assert provenance["edge_id"]
    assert provenance["reason"]
    assert contract.required_capabilities == ("authorization_testing",)
    assert contract.objective_type == "hypothesis_test"
    assert 0.0 <= contract.priority <= 1.0
    assert result["links"] and result["links"][0]["objective_id"] == contract.objective_id
    repo.close()


def test_bridge02_missing_conditions_map_to_capabilities(tmp_path):
    repo = open_repo(tmp_path)
    generator = ObjectiveGenerationService(repo)
    cases = [
        ("access_authorization", "", "authorization_testing", "hypothesis_test"),
        (
            "effective_permission",
            "",
            "permission_enumeration",
            "hypothesis_test",
        ),
        (
            "resource_access_validation",
            "",
            "access_validation",
            "attack_path_prerequisite",
        ),
        ("runtime_identity", "", "identity_observation", "identity_establishment"),
        ("relationship", "RUNS_ON", "relationship_validation", "relationship_observation"),
        ("relationship", "CONNECTS_TO", "network_observation", "relationship_observation"),
        ("relationship", "HAS_PERMISSION", "permission_enumeration", "relationship_observation"),
    ]
    for index, (kind, rtype, capability, objective_type) in enumerate(cases):
        key = f"{kind}:{rtype or 'x'}:{index}"
        condition = unknown_condition(
            f"c{index}", kind, key, rtype=rtype, edge=f"e{index}"
        )
        path = synthetic_path(f"path:map-{index}", [condition], edge_sequence=[f"e{index}"])
        result = generator.generate_for_paths("eng-map", [path])
        assert len(result["proposals"]) == 1, kind
        contract = result["proposals"][0]
        assert contract.objective_type == objective_type
        assert capability in contract.required_capabilities
        assert contract.validate() == []
    # Pure mapping helper agrees.
    spec = spec_for_opportunity(
        {"kind": "access_authorization", "missing_fact_key": "x"}
    )
    assert spec.required_capabilities == ("authorization_testing",)
    repo.close()


def test_bridge03_objectives_contain_completion_and_evidence_contracts(tmp_path):
    repo = open_repo(tmp_path)
    generator = ObjectiveGenerationService(repo)
    auth_condition = unknown_condition(
        "c-auth", "access_authorization", "access_authorization:app->db"
    )
    auth_result = generator.generate_for_paths(
        "eng-1", [synthetic_path("path:auth", [auth_condition])]
    )
    auth_contract = auth_result["proposals"][0]
    auth_completion = auth_contract.completion_contract
    assert auth_completion["contract_version"] == 1
    assert auth_completion["all_conditions_required"] is True
    assert auth_completion["conditions"] == [
        {
            "type": "evidence_exists",
            "evidence_type": "authorization_observation",
            "required": True,
            "require_verified": True,
        }
    ]
    assert auth_contract.evidence_requirements
    assert auth_contract.evidence_requirements[0]["evidence_type"] == "authorization_observation"
    assert auth_contract.evidence_requirements[0]["required"] is True
    assert auth_contract.evidence_requirements[0]["verification_required"] is True

    access_condition = unknown_condition(
        "c-access",
        "resource_access_validation",
        "resource_access_validation:identity->db",
    )
    access_result = generator.generate_for_paths(
        "eng-1", [synthetic_path("path:access", [access_condition])]
    )
    access_contract = access_result["proposals"][0]
    condition_types = [
        cond["type"] for cond in access_contract.completion_contract["conditions"]
    ]
    assert condition_types == ["evidence_exists", "verification_record_exists"]
    assert access_contract.evidence_requirements[0]["verification_required"] is True
    assert access_contract.validate() == []
    repo.close()


def test_bridge04_dependencies_reflect_prerequisite_relationships(tmp_path):
    repo = open_repo(tmp_path)
    generator = ObjectiveGenerationService(repo)
    conditions = [
        unknown_condition(
            "c-id",
            "runtime_identity",
            "runtime_identity:app->db",
            edge="e1",
            src="app:syn",
            dst="service:db",
        ),
        unknown_condition(
            "c-perm",
            "effective_permission",
            "effective_permission:identity-a->db",
            edge="e2",
            src="identity:a",
            dst="service:db",
        ),
        unknown_condition(
            "c-access",
            "resource_access_validation",
            "resource_access_validation:identity-a->db",
            edge="e3",
            src="identity:a",
            dst="service:db",
        ),
    ]
    path = synthetic_path(
        "path:chain", conditions, edge_sequence=["e1", "e2", "e3"]
    )
    result = generator.generate_for_paths("eng-1", [path])
    proposals = {c.provenance["missing_fact_key"]: c for c in result["proposals"]}
    assert len(proposals) == 3
    identity = proposals["runtime_identity:app->db"]
    perm = proposals["effective_permission:identity-a->db"]
    access = proposals["resource_access_validation:identity-a->db"]
    assert identity.dependencies == ()
    assert perm.dependencies == (identity.objective_id,)
    assert access.dependencies == (perm.objective_id,)

    plan_service = InvestigationPlanService(repo)
    plan = plan_service.commit_plan(
        "eng-1", result["proposals"], plan_id="plan-bridge", reason="bridge chain"
    )
    dag = plan_service.plan_state("eng-1")["dag"]
    assert dag.valid is True
    scheduler = make_scheduler(repo, capabilities_by_agent={"agent-a": {"*"}})
    promoted = scheduler.promote_ready()
    assert promoted["ready"] == [identity.objective_id]
    first = scheduler.claim_next("agent-a")
    assert first is not None and first["objective_id"] == identity.objective_id
    assert scheduler.claim_next("agent-b") is None
    assert repo.get_objective("eng-1", perm.objective_id)["status"] != "READY"
    repo.close()


def test_bridge05_duplicate_proposals_are_suppressed(tmp_path):
    fixture = access_fixture(tmp_path)
    repo = fixture["repo"]
    path = fixture["path"]
    generator = ObjectiveGenerationService(repo)
    first = generator.generate_for_paths("eng-1", [path])
    contract = first["proposals"][0]
    InvestigationPlanService(repo).commit_plan(
        "eng-1", first["proposals"], plan_id="plan-b5", reason="initial"
    )
    generator.link_traceability("eng-1", first["links"])

    second = generator.generate_for_paths("eng-1", [path])
    assert second["proposals"] == []
    assert any(
        item["reason"] == "existing_open"
        and item["existing_objective_id"] == contract.objective_id
        for item in second["suppressed"]
    )

    # Two paths sharing one missing fact produce one deduplicated objective.
    shared_conditions_a = [
        unknown_condition(
            "c-shared",
            "effective_permission",
            "effective_permission:identity-a->db",
            edge="e1",
            src="identity:a",
            dst="service:db",
        )
    ]
    shared_conditions_b = [
        unknown_condition(
            "c-shared-b",
            "effective_permission",
            "effective_permission:identity-a->db",
            edge="e9",
            src="identity:a",
            dst="service:db",
        )
    ]
    shared = generator.generate_for_paths(
        "eng-shared",
        [
            synthetic_path("path:shared-a", shared_conditions_a, edge_sequence=["e1"]),
            synthetic_path("path:shared-b", shared_conditions_b, edge_sequence=["e9"]),
        ],
    )
    assert len(shared["proposals"]) == 1
    shared_contract = shared["proposals"][0]
    assert set(shared_contract.candidate_path_refs) == {"path:shared-a", "path:shared-b"}
    assert set(shared_contract.provenance["path_ids"]) == {"path:shared-a", "path:shared-b"}
    assert len(shared["links"]) == 2

    # Completed objectives suppress regeneration.
    completed = complete_generated(repo, "eng-1", contract.objective_id)
    assert completed["satisfied"] is True
    third = generator.generate_for_paths("eng-1", [path])
    assert third["proposals"] == []
    assert any(
        item["reason"] == "existing_completed"
        and item["existing_objective_id"] == contract.objective_id
        for item in third["suppressed"]
    )

    # Failed objectives need new evidence before another proposal is generated.
    fixture2 = access_fixture(tmp_path / "second")
    repo2 = fixture2["repo"]
    path2 = fixture2["path"]
    generator2 = ObjectiveGenerationService(repo2)
    generated = generator2.generate_for_paths("eng-1", [path2])
    failed_contract = generated["proposals"][0]
    InvestigationPlanService(repo2).commit_plan(
        "eng-1", generated["proposals"], plan_id="plan-fail", reason="initial"
    )
    service = ObjectiveContractService(repo2)
    ok, reason = service.evaluate_readiness(
        "eng-1", failed_contract.objective_id, promote=True
    )
    assert ok, reason
    claimed = repo2.claim_objective("eng-1", failed_contract.objective_id, "agent-a")
    assert claimed is not None
    row = service.transition(
        "eng-1",
        failed_contract.objective_id,
        "RUNNING",
        expected_version=claimed["version"],
    )
    service.record_attempt(
        "eng-1",
        failed_contract.objective_id,
        agent_id="agent-a",
        result_classification="failed",
        status="failed",
        errors=["tool failed"],
    )
    row = repo2.get_objective("eng-1", failed_contract.objective_id)
    service.transition(
        "eng-1",
        failed_contract.objective_id,
        "FAILED",
        expected_version=row["version"],
        reason="attempt failed",
    )
    suppressed = generator2.generate_for_paths("eng-1", [path2])
    assert suppressed["proposals"] == []
    assert any(
        item["reason"] == "existing_failed_requires_new_evidence"
        for item in suppressed["suppressed"]
    )
    retried = generator2.generate_for_paths(
        "eng-1", [path2], context={"new_evidence_refs": ["ev:new-environment"]}
    )
    assert len(retried["proposals"]) == 1
    retry_contract = retried["proposals"][0]
    assert retry_contract.objective_id != failed_contract.objective_id
    assert retry_contract.objective_id.startswith(failed_contract.objective_id + ":r")
    assert retry_contract.provenance["retry_of"] == failed_contract.objective_id
    repo.close()
    repo2.close()


def test_bridge06_failed_assumptions_supersede_obsolete_downstream_work(tmp_path):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:external")
    app = graph.add_node(NodeType.APPLICATION, "app:web")
    mid = graph.add_node(NodeType.SERVICE, "service:mid")
    db = graph.add_node(NodeType.RESOURCE, "resource:db")
    app2 = graph.add_node(NodeType.APPLICATION, "app:alt")
    graph.add_relationship(
        entry.node_id, "EXPOSES", app.node_id, state="OBSERVED", evidence_refs=["ev:e1"]
    )
    e_connect = graph.add_relationship(
        app.node_id, "CONNECTS_TO", mid.node_id, state="OBSERVED", evidence_refs=["ev:e2"]
    )
    graph.add_relationship(
        mid.node_id, "HAS_PERMISSION", db.node_id, state="OBSERVED", evidence_refs=["ev:e3"]
    )
    graph.add_relationship(
        entry.node_id, "EXPOSES", app2.node_id, state="OBSERVED", evidence_refs=["ev:e4"]
    )
    graph.add_relationship(
        app2.node_id, "CONNECTS_TO", db.node_id, state="OBSERVED", evidence_refs=["ev:e5"]
    )
    analyzer = AttackPathAnalysisService(repo, engagement_id="eng-1")
    discovered = analyzer.discover_and_persist(
        graph,
        sources=[entry.node_id],
        targets=[db.node_id],
        max_paths=10,
    )
    assert len(discovered["paths"]) == 2
    path1 = next(
        row for row in discovered["paths"] if app.node_id in row["node_sequence"]
    )
    path2 = next(
        row for row in discovered["paths"] if app2.node_id in row["node_sequence"]
    )
    assert len(path1["unknown_conditions"]) == 2
    generator = ObjectiveGenerationService(repo)
    generated = generator.generate_for_paths(
        "eng-1", [path1, path2], path_scores={}
    )
    plan_service = InvestigationPlanService(repo)
    plan_service.commit_plan(
        "eng-1", generated["proposals"], plan_id="plan-b6", reason="bridge 06"
    )
    objectives = repo.list_objectives("eng-1")
    path1_objs = [
        row for row in objectives if path1["path_id"] in (row.get("candidate_path_refs") or [])
    ]
    path2_objs = [
        row for row in objectives if path2["path_id"] in (row.get("candidate_path_refs") or [])
    ]
    assert len(path1_objs) == 2
    assert len(path2_objs) == 1
    # Complete the first objective on path1; the second is still active.
    first = next(
        row
        for row in path1_objs
        if row["status"] == "PROPOSED"
        and not row.get("dependencies")
    )
    downstream = next(row for row in path1_objs if row["objective_id"] != first["objective_id"])
    completed = complete_generated(repo, "eng-1", first["objective_id"])
    assert completed["satisfied"] is True
    assert repo.get_objective("eng-1", downstream["objective_id"])["status"] == "PROPOSED"

    graph.contradict(e_connect.relationship_id, reason="link does not exist")
    recalc = analyzer.recalculate_for_relationship_change(
        graph,
        [e_connect.relationship_id],
        sources=[entry.node_id],
        targets=[db.node_id],
    )
    assert repo.get_attack_path("eng-1", path1["path_id"])["feasibility_state"] == "CONTRADICTED"
    assert repo.get_attack_path("eng-1", path2["path_id"])["feasibility_state"] == "PARTIALLY_SUPPORTED"
    superseded = generator.supersede_for_invalidation(
        "eng-1",
        plan_service=plan_service,
        contradicted_path_ids=[path1["path_id"]],
        evidence_refs=["ev:contradiction"],
    )
    assert downstream["objective_id"] in superseded["superseded"]
    assert first["objective_id"] not in superseded["superseded"]
    assert repo.get_objective("eng-1", first["objective_id"])["status"] == "COMPLETED"
    assert repo.get_objective("eng-1", downstream["objective_id"])["status"] == "SUPERSEDED"
    assert repo.get_objective("eng-1", path2_objs[0]["objective_id"])["status"] == "PROPOSED"
    plans = repo.list_plans("eng-1")
    assert len(plans) >= 2
    repo.close()


def test_bridge07_objective_provenance_links_back_to_originating_paths(tmp_path):
    fixture = access_fixture(tmp_path)
    repo = fixture["repo"]
    graph = fixture["graph"]
    path = fixture["path"]
    commander = InvestigationCommander(
        repo,
        "eng-1",
        graph=graph,
        capabilities_by_agent={"agent-a": {"*"}},
        policy_gate=lambda objective, targets: (True, ""),
        scope_check=lambda target: True,
    )
    result = commander.reassess("initial")
    assert result["plan"]["committed"] is True
    objective_ids = result["plan"]["plan"]["objectives"] if isinstance(
        result["plan"]["plan"], dict
    ) and "objectives" in result["plan"]["plan"] else [
        row["objective_id"]
        for row in repo.list_objectives("eng-1")
    ]
    assert objective_ids
    objective_id = result["plan"]["proposals"][0].objective_id
    links = repo.paths_for_objective("eng-1", objective_id)
    assert len(links) == 1
    link = links[0]
    assert link["path_id"] == path["path_id"]
    assert link["condition_id"] in path["unknown_conditions"]
    assert link["edge_id"]
    assert link["reason"]
    reverse = repo.objectives_for_path("eng-1", path["path_id"])
    assert any(item["objective_id"] == objective_id for item in reverse)
    row = repo.get_objective("eng-1", objective_id)
    assert path["path_id"] in (row.get("candidate_path_refs") or [])
    assert row["provenance"]["path_id"] == path["path_id"]
    assert row["provenance"]["required_evidence"] == ["authorization_observation"]
    assert row["provenance"]["priority_explanation"]
    assert row["evidence_requirements"][0]["evidence_type"] == "authorization_observation"

    explanation = commander.explain_objective(objective_id)
    stages = [stage["stage"] for stage in explanation["chain"]]
    assert stages == [
        "security_objective",
        "candidate_attack_path",
        "unresolved_condition",
        "investigation_objective",
        "evidence_and_verification",
        "updated_intelligence_and_next_decision",
    ]
    assert any(item["path_id"] == path["path_id"] for item in explanation["candidate_paths"])
    assert explanation["unresolved_conditions"]
    assert explanation["investigation_objective"]["objective_id"] == objective_id
    assert explanation["links"]
    repo.close()


def test_bridge08_evidence_updates_originating_path_feedback_loop(tmp_path):
    fixture = access_fixture(tmp_path)
    repo = fixture["repo"]
    graph = fixture["graph"]
    path = fixture["path"]
    app = fixture["app"]
    db = fixture["db"]
    commander = InvestigationCommander(
        repo,
        "eng-1",
        graph=graph,
        capabilities_by_agent={"agent-a": {"*"}},
        policy_gate=lambda objective, targets: (True, ""),
        scope_check=lambda target: True,
    )
    result = commander.reassess("initial")
    objective_id = result["plan"]["proposals"][0].objective_id
    assert repo.get_objective("eng-1", objective_id)["status"] == "PROPOSED"
    completed = complete_generated(repo, "eng-1", objective_id)
    assert completed["satisfied"] is True
    evidence = repo.list_evidence("eng-1", objective_id=objective_id)
    assert len(evidence) == 1
    evidence_id = evidence[0]["evidence_id"]

    # Applying verified evidence updates the infrastructure relationship graph.
    access_edge = graph.add_relationship(
        app.node_id,
        "CAN_ACCESS",
        db.node_id,
        state="OBSERVED",
        evidence_refs=[evidence_id],
        origin="objective-execution",
        confidence=0.9,
    )
    updated = commander.reassess(
        "evidence_applied",
        graph=graph,
        changed_relationship_ids=[access_edge.relationship_id],
        evidence_refs=[evidence_id],
    )
    stored_path = repo.get_attack_path("eng-1", path["path_id"])
    assert stored_path["feasibility_state"] == "FEASIBLE_FOR_VALIDATION"
    assert stored_path["unknown_conditions"] == []
    assert stored_path["blocked_reasons"] == []
    assert path["path_id"] in updated["relationship_change"]["recalculated_path_ids"]
    assert updated["decision"]["selected"]["trigger_event"] == "evidence_applied"
    assert repo.get_objective("eng-1", objective_id)["status"] == "COMPLETED"
    explanation = commander.explain_objective(objective_id)
    assert explanation["evidence_and_verification"]["verified_evidence_count"] == 1
    assert explanation["updated_intelligence_and_next_decision"]["paths_now"][0][
        "feasibility_state"
    ] == "FEASIBLE_FOR_VALIDATION"
    assert any(
        item["missing_fact_key"] == "access_authorization:"
        + f"{app.node_id}->{db.node_id}"
        for item in explanation["unresolved_conditions"]
    ) or explanation["unresolved_conditions"] == []
    assert any(
        stage["stage"] == "updated_intelligence_and_next_decision"
        for stage in explanation["chain"]
    )
    repo.close()
