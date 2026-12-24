"""Tests for PRIORITY-01..08."""

from __future__ import annotations

from investigation_intelligence.prioritization import (
    DEFAULT_WEIGHTS,
    AttackPathPrioritizationService,
    PrioritizationConfig,
)


def condition(
    condition_id: str,
    *,
    status: str = "CONFIRMED",
    missing_fact_key: str = "",
    kind: str = "relationship",
) -> dict:
    return {
        "condition_id": condition_id,
        "kind": kind,
        "description": f"condition {condition_id}",
        "status": status,
        "required": True,
        "edge_id": "",
        "node_id": "",
        "evidence_refs": [],
        "details": {
            "missing_fact_key": missing_fact_key or condition_id,
            "capability": "relationship_validation",
            "investigation_hint": "observe with evidence",
        },
    }


def make_path(
    path_id: str,
    *,
    engagement_id: str = "eng-1",
    impact: float = 0.8,
    feasibility_state: str = "FEASIBLE_FOR_VALIDATION",
    confidence: float = 0.8,
    conditions: list[dict] | None = None,
    required_conditions: list[str] | None = None,
    unknown_conditions: list[str] | None = None,
    edge_count: int = 2,
    path_meta: dict | None = None,
) -> dict:
    conditions = conditions or [condition("c1"), condition("c2")]
    unknown_ids = [
        item["condition_id"] for item in conditions if item.get("status") == "UNKNOWN"
    ]
    meta = {
        "edge_states": {
            f"e{index}": "CONFIRMED" for index in range(1, edge_count + 1)
        }
    }
    meta.update(path_meta or {})
    return {
        "path_id": path_id,
        "engagement_id": engagement_id,
        "source_node": "entry",
        "target_node": "resource",
        "node_sequence": ["entry"] + [f"n{i}" for i in range(edge_count - 1)] + ["resource"],
        "edge_sequence": [f"e{i}" for i in range(1, edge_count + 1)],
        "required_conditions": required_conditions
        if required_conditions is not None
        else [item["condition_id"] for item in conditions],
        "confirmed_conditions": [
            item["condition_id"]
            for item in conditions
            if item.get("status") == "CONFIRMED"
        ],
        "unknown_conditions": unknown_conditions
        if unknown_conditions is not None
        else unknown_ids,
        "contradicted_conditions": [],
        "condition_details": conditions,
        "feasibility_state": feasibility_state,
        "confidence": confidence,
        "impact": impact,
        "evidence_refs": ["ev:1"],
        "blocked_reasons": [],
        "path_meta": meta,
    }


def test_priority01_ranking_uses_multiple_explainable_factors():
    service = AttackPathPrioritizationService()
    path = make_path(
        "path:one",
        impact=0.8,
        feasibility_state="FEASIBLE_FOR_VALIDATION",
        confidence=0.8,
    )
    breakdown = service.score_paths([path])[0]
    expected = (
        DEFAULT_WEIGHTS["impact"] * 0.8
        + DEFAULT_WEIGHTS["feasibility"] * 0.85
        + DEFAULT_WEIGHTS["reachability"] * 1.0
        + DEFAULT_WEIGHTS["confidence"] * 0.8
        + DEFAULT_WEIGHTS["investigation_value"] * 0.0
        - DEFAULT_WEIGHTS["cost"] * breakdown.cost
    )
    assert breakdown.score == round(expected, 6)
    assert breakdown.components == {
        "impact": 0.8,
        "feasibility": 0.85,
        "reachability": 1.0,
        "confidence": 0.8,
        "investigation_value": 0.0,
        "cost": breakdown.cost,
    }
    rationale = "\n".join(breakdown.rationale)
    for factor in (
        "impact=",
        "feasibility=",
        "reachability=",
        "confidence=",
        "investigation_value=",
        "cost=",
        "policy_eligible=",
    ):
        assert factor in rationale
    assert service.config.formula().startswith("S(P)=0.25I+0.20F+0.15R+0.15C+0.15V-0.10K")
    custom = AttackPathPrioritizationService(
        config={"impact": 0.30, "feasibility": 0.15, "reachability": 0.15,
                "confidence": 0.15, "investigation_value": 0.25, "cost": 0.10}
    )
    assert "0.30I" in custom.config.formula()


def test_priority02_policy_eligibility_is_a_hard_gate():
    service = AttackPathPrioritizationService()
    forbidden = make_path(
        "path:forbidden",
        impact=1.0,
        feasibility_state="VERIFIED",
        confidence=1.0,
        path_meta={"policy_eligible": False, "policy_reason": "out of scope"},
    )
    allowed = make_path(
        "path:allowed",
        impact=0.2,
        feasibility_state="CANDIDATE",
        confidence=0.2,
        conditions=[condition("c1", status="UNKNOWN"), condition("c2", status="UNKNOWN")],
    )
    result = service.rank_investigations([forbidden, allowed])
    by_id = {item["path_id"]: item for item in result["scores"]}
    assert by_id["path:forbidden"]["policy_eligible"] is False
    assert by_id["path:forbidden"]["score"] is None
    assert by_id["path:forbidden"]["raw_score"] > (by_id["path:allowed"]["score"] or 0)
    assert [item["path_id"] for item in result["path_priority"]] == ["path:allowed"]
    assert [item["path_id"] for item in result["investigation_value"]] == ["path:allowed"]
    assert [row["path_id"] for row in result["ineligible"]] == ["path:forbidden"]
    assert result["ineligible"][0]["policy_reason"] == "out of scope"

    # A policy checker is also a hard gate.
    denied = service.rank_investigations(
        [allowed], policy_checker=lambda path: (False, "testing window closed")
    )
    assert denied["path_priority"] == []
    assert denied["scores"][0]["policy_eligible"] is False
    assert denied["scores"][0]["policy_reason"] == "testing window closed"

    # Readiness excludes ineligible and non-ready objectives.
    ready = [
        {"objective_id": "obj-a", "status": "READY", "priority": 0.9, "policy_eligible": True},
        {
            "objective_id": "obj-denied",
            "status": "READY",
            "priority": 1.0,
            "policy_requirements": {"denied": True, "reason": "approval required"},
        },
        {"objective_id": "obj-blocked", "status": "BLOCKED", "priority": 1.0},
    ]
    readiness = service.rank_investigations([allowed], ready_objectives=ready)
    assert [item["objective_id"] for item in readiness["execution_readiness"]] == ["obj-a"]
    assert readiness["execution_readiness"][0]["rank"] == 1


def test_priority03_impact_and_feasibility_are_independent():
    service = AttackPathPrioritizationService()
    low_impact = make_path("path:low-impact", impact=0.2)
    high_impact = make_path("path:high-impact", impact=0.9)
    low_bd, high_bd = service.score_paths([low_impact, high_impact])
    if low_bd.path_id == "path:high-impact":
        low_bd, high_bd = high_bd, low_bd
    assert low_bd.impact == 0.2 and high_bd.impact == 0.9
    assert low_bd.feasibility == high_bd.feasibility == 0.85
    assert high_bd.score > low_bd.score

    contradicted = make_path("path:contradicted", feasibility_state="CONTRADICTED")
    verified = make_path("path:verified", feasibility_state="VERIFIED")
    bd = {item.path_id: item for item in service.score_paths([contradicted, verified])}
    assert bd["path:contradicted"].impact == bd["path:verified"].impact == 0.8
    assert bd["path:contradicted"].feasibility == 0.0
    assert bd["path:verified"].feasibility == 1.0
    assert bd["path:verified"].score > bd["path:contradicted"].score


def test_priority04_investigation_value_reflects_uncertainty_reduction():
    service = AttackPathPrioritizationService()
    resolved = make_path(
        "path:resolved",
        feasibility_state="FEASIBLE_FOR_VALIDATION",
        conditions=[condition("c1"), condition("c2")],
    )
    uncertain = make_path(
        "path:uncertain",
        feasibility_state="PARTIALLY_SUPPORTED",
        conditions=[
            condition("c1"),
            condition("c2", status="UNKNOWN", missing_fact_key="relationship:edge-2"),
        ],
    )
    more_uncertain = make_path(
        "path:more-uncertain",
        feasibility_state="PARTIALLY_SUPPORTED",
        conditions=[
            condition("c1"),
            condition("c2", status="UNKNOWN", missing_fact_key="relationship:edge-2"),
            condition("c3", status="UNKNOWN", missing_fact_key="relationship:edge-3"),
            condition("c4", status="UNKNOWN", missing_fact_key="relationship:edge-4"),
        ],
    )
    bd = {
        item.path_id: item
        for item in service.score_paths([resolved, uncertain, more_uncertain])
    }
    assert bd["path:resolved"].investigation_value == 0.0
    assert bd["path:uncertain"].investigation_value > 0.0
    assert (
        bd["path:more-uncertain"].investigation_value
        > bd["path:uncertain"].investigation_value
    )
    ranking = service.rank_investigations([resolved, uncertain, more_uncertain])
    values = [item["path_id"] for item in ranking["investigation_value"]]
    assert values.index("path:resolved") > values.index("path:uncertain")
    assert values[0] == "path:more-uncertain"


def test_priority05_shared_prerequisites_increase_investigation_value():
    service = AttackPathPrioritizationService()
    shared_key = "effective_permission:identity-a->database-a"
    path_one = make_path(
        "path:one",
        feasibility_state="PARTIALLY_SUPPORTED",
        conditions=[
            condition("c1"),
            condition("c2", status="UNKNOWN", missing_fact_key=shared_key, kind="effective_permission"),
        ],
    )
    path_two = make_path(
        "path:two",
        feasibility_state="PARTIALLY_SUPPORTED",
        conditions=[
            condition("c1"),
            condition("c3", status="UNKNOWN", missing_fact_key=shared_key, kind="effective_permission"),
        ],
    )
    unique = make_path(
        "path:unique",
        feasibility_state="PARTIALLY_SUPPORTED",
        conditions=[
            condition("c1"),
            condition("c2", status="UNKNOWN", missing_fact_key="relationship:unique-edge"),
        ],
    )
    alone = service.score_paths([path_one])[0]
    together = {
        item.path_id: item
        for item in service.score_paths([path_one, path_two, unique])
    }
    assert together["path:one"].shared_prerequisite_count == 1
    assert together["path:two"].shared_prerequisite_count == 1
    assert together["path:unique"].shared_prerequisite_count == 0
    assert together["path:one"].investigation_value > alone.investigation_value
    assert (
        together["path:one"].investigation_value
        > together["path:unique"].investigation_value
    )


def test_priority06_estimated_cost_influences_prioritization():
    service = AttackPathPrioritizationService()
    cheap = make_path("path:cheap", path_meta={"estimated_cost": 0.1})
    expensive = make_path("path:expensive", path_meta={"estimated_cost": 0.9})
    bd = {item.path_id: item for item in service.score_paths([cheap, expensive])}
    assert bd["path:cheap"].cost == 0.1
    assert bd["path:expensive"].cost == 0.9
    assert bd["path:cheap"].score > bd["path:expensive"].score
    ranking = service.rank_investigations([expensive, cheap])
    assert ranking["path_priority"][0]["path_id"] == "path:cheap"
    # Context override also works.
    override = service.score_paths(
        [expensive], context={"cost_overrides": {"path:expensive": 0.05}}
    )[0]
    assert override.cost == 0.05


def test_priority07_ranking_decisions_are_reproducible():
    service = AttackPathPrioritizationService()
    paths = [
        make_path("path:b", impact=0.7),
        make_path("path:a", impact=0.7),
        make_path(
            "path:c",
            feasibility_state="PARTIALLY_SUPPORTED",
            conditions=[condition("c1", status="UNKNOWN"), condition("c2")],
        ),
    ]
    first = service.rank_investigations(paths)
    second = service.rank_investigations(list(reversed(paths)))
    assert first == second
    # Equal scores break ties deterministically by path_id.
    tied = [item for item in first["path_priority"] if item["path_id"] in {"path:a", "path:b"}]
    assert [item["path_id"] for item in tied] == ["path:a", "path:b"]
    assert [item["rank"] for item in first["path_priority"]] == [1, 2, 3]


def test_priority08_commander_receives_separate_rankings():
    service = AttackPathPrioritizationService()
    feasible = make_path(
        "path:feasible",
        impact=0.7,
        feasibility_state="FEASIBLE_FOR_VALIDATION",
        confidence=0.8,
        conditions=[condition("c1"), condition("c2"), condition("c3"), condition("c4")],
    )
    uncertain = make_path(
        "path:uncertain",
        impact=0.7,
        feasibility_state="PARTIALLY_SUPPORTED",
        confidence=0.8,
        conditions=[
            condition("c1"),
            condition("c2"),
            condition(
                "c3",
                status="UNKNOWN",
                missing_fact_key="effective_permission:identity->db",
                kind="effective_permission",
            ),
            condition(
                "c4",
                status="UNKNOWN",
                missing_fact_key="runtime_identity:app->db",
                kind="runtime_identity",
            ),
        ],
    )
    blocked_high_impact = make_path(
        "path:blocked-high-impact",
        impact=1.0,
        feasibility_state="CONTRADICTED",
        confidence=0.2,
        conditions=[condition("c1"), condition("c2")],
    )
    ready_objectives = [
        {
            "objective_id": "obj-high",
            "title": "Establish effective permission",
            "status": "READY",
            "priority": 0.95,
            "candidate_path_refs": ["path:uncertain"],
        },
        {
            "objective_id": "obj-low",
            "title": "Refresh topology",
            "status": "READY",
            "priority": 0.2,
            "candidate_path_refs": ["path:feasible"],
        },
        {
            "objective_id": "obj-waiting",
            "title": "Validate resource access",
            "status": "BLOCKED",
            "priority": 1.0,
            "candidate_path_refs": ["path:blocked-high-impact"],
        },
    ]
    result = service.rank_investigations(
        [feasible, uncertain, blocked_high_impact],
        ready_objectives=ready_objectives,
    )
    assert set(result) >= {
        "path_priority",
        "investigation_value",
        "execution_readiness",
        "scores",
        "ineligible",
    }
    assert result["path_priority"][0]["path_id"] == "path:feasible"
    assert result["investigation_value"][0]["path_id"] == "path:uncertain"
    assert result["investigation_value"][0]["investigation_value"] > 0
    assert [row["objective_id"] for row in result["execution_readiness"]] == [
        "obj-high",
        "obj-low",
    ]
    assert result["execution_readiness"][0]["originating_path_ids"] == ["path:uncertain"]
    assert result["execution_readiness"][0]["rank"] == 1
    blocked_entry = next(
        item for item in result["path_priority"] if item["path_id"] == "path:blocked-high-impact"
    )
    assert blocked_entry["feasibility_state"] == "CONTRADICTED"
    assert all(
        "path:blocked-high-impact" not in item.get("originating_path_ids", [])
        for item in result["execution_readiness"]
    )
    assert all(item.get("objective_id") for item in result["execution_readiness"])


def test_prioritization_config_validation():
    try:
        PrioritizationConfig(weights={"impact": 0.9})
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_policy_checker_errors_fail_closed():
    service = AttackPathPrioritizationService()
    paths = [
        {
            "path_id": "path:x",
            "feasibility_state": "FEASIBLE_FOR_VALIDATION",
            "impact": 1.0,
            "confidence": 0.9,
            "required_conditions": ["c1"],
            "condition_details": [
                {
                    "condition_id": "c1",
                    "kind": "access_authorization",
                    "status": "UNKNOWN",
                    "required": True,
                    "details": {"missing_fact_key": "access_authorization:a->b"},
                }
            ],
        }
    ]

    def exploding_path_checker(path):
        raise RuntimeError("policy backend unavailable")

    result = service.rank_investigations(paths, policy_checker=exploding_path_checker)
    assert result["path_priority"] == []
    assert result["investigation_value"] == []
    assert result["ineligible"]
    assert "policy checker failed" in result["ineligible"][0]["policy_reason"]

    objectives = [
        {
            "objective_id": "obj-ready",
            "title": "ready work",
            "status": "READY",
            "priority": 1.0,
        }
    ]

    def exploding_objective_checker(objective):
        raise RuntimeError("policy backend unavailable")

    readiness = service.rank_investigations(
        [],
        ready_objectives=objectives,
        objective_policy_checker=exploding_objective_checker,
    )
    assert readiness["execution_readiness"] == []


def test_prioritization_with_repository_linked_objectives(tmp_path):
    from database.investigation_repository import InvestigationRepository
    from investigation_intelligence.attack_paths import AttackPathAnalysisService
    from investigation_intelligence.relationship_graph import (
        NodeType,
        RelationshipGraph,
    )

    repo = InvestigationRepository(db_path=str(tmp_path / "prio.db"))
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:e")
    app = graph.add_node(NodeType.APPLICATION, "app:a")
    target = graph.add_node(NodeType.RESOURCE, "resource:r")
    graph.add_relationship(
        entry.node_id,
        "EXPOSES",
        app.node_id,
        state="OBSERVED",
        evidence_refs=["ev:1"],
    )
    graph.add_relationship(
        app.node_id,
        "CONNECTS_TO",
        target.node_id,
        state="OBSERVED",
        evidence_refs=["ev:2"],
    )
    paths = AttackPathAnalysisService(repo, engagement_id="eng-1").discover_and_persist(
        graph, sources=[entry.node_id], targets=[target.node_id]
    )["paths"]
    path_id = paths[0]["path_id"]
    repo.link_path_objective("eng-1", path_id, "obj-linked", reason="missing access")
    service = AttackPathPrioritizationService(repo)
    breakdown = service.score_paths(paths, engagement_id="eng-1")[0]
    assert breakdown.linked_objective_count == 1
    assert breakdown.investigation_value > 0
    repo.close()


def test_stale_conditions_raise_investigation_value():
    service = AttackPathPrioritizationService()
    stale = make_path(
        "path-stale",
        feasibility_state="STALE",
        conditions=[
            condition("c1", status="STALE", missing_fact_key="fact:stale")
        ],
    )
    breakdown = service.score_paths([stale])[0]
    assert breakdown.policy_eligible is True
    assert breakdown.investigation_value > 0


def test_policy_gate_rejects_unsupported_truthy_decision():
    service = AttackPathPrioritizationService()
    path = make_path(
        "path-gate-object",
        conditions=[condition("c1", status="UNKNOWN", missing_fact_key="fact:x")],
    )
    breakdown = service.score_paths(
        [path], policy_checker=lambda item: object()
    )[0]
    assert breakdown.policy_eligible is False
    assert breakdown.score is None
    readiness = service.rank_investigations(
        [],
        ready_objectives=[
            {"objective_id": "obj-ready", "status": "READY", "priority": 1.0}
        ],
        objective_policy_checker=lambda objective: object(),
    )
    assert readiness["execution_readiness"] == []
