"""Tests for CMD-01..09: Investigation Commander behaviour."""

from __future__ import annotations

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.attack_paths import AttackPathAnalysisService
from investigation_intelligence.commander import InvestigationCommander
from investigation_intelligence.contracts import ObjectiveStatus
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.relationship_graph import NodeType, RelationshipGraph
from tests.investigation_support import (
    claim_ready,
    commit_plan,
    make_contract,
    open_repo,
)


def make_fixture(
    tmp_path,
    *,
    policy_gate=None,
    scope_check=None,
    clock=None,
    max_replans=6,
    path_policy_checker=None,
):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:external")
    app = graph.add_node(NodeType.APPLICATION, "app:web")
    db = graph.add_node(
        NodeType.SERVICE, "service:db", label="Database A", metadata={"impact": 0.95}
    )
    graph.add_relationship(
        entry.node_id,
        "EXPOSES",
        app.node_id,
        state="OBSERVED",
        evidence_refs=["ev:expose"],
        origin="scanner",
    )
    connect = graph.add_relationship(
        app.node_id,
        "CONNECTS_TO",
        db.node_id,
        state="OBSERVED",
        evidence_refs=["ev:connect"],
        origin="scanner",
    )
    analyzer = AttackPathAnalysisService(repo, engagement_id="eng-1")
    discovered = analyzer.discover_and_persist(
        graph, sources=[entry.node_id], targets=[db.node_id]
    )
    now_state = [1000.0]
    if clock is None:
        def clock():
            return now_state[0]
    commander = InvestigationCommander(
        repo,
        "eng-1",
        graph=graph,
        clock=clock,
        capabilities_by_agent={"agent-a": {"*"}, "agent-b": {"*"}},
        policy_gate=policy_gate or (lambda objective, targets: (True, "")),
        scope_check=scope_check or (lambda target: True),
        max_replans=max_replans,
        path_policy_checker=path_policy_checker,
    )
    return {
        "repo": repo,
        "graph": graph,
        "entry": entry,
        "app": app,
        "db": db,
        "connect": connect,
        "analyzer": analyzer,
        "path": discovered["paths"][0],
        "commander": commander,
        "clock": clock,
        "now": now_state,
    }


def complete_objective(repo, objective_id, *, engagement_id="eng-1"):
    service = ObjectiveContractService(repo)
    row = repo.get_objective(engagement_id, objective_id)
    assert row is not None
    if row["status"] == ObjectiveStatus.PROPOSED.value:
        ok, reason = service.evaluate_readiness(engagement_id, objective_id, promote=True)
        assert ok, reason
        row = repo.get_objective(engagement_id, objective_id)
    assert row["status"] == ObjectiveStatus.READY.value, row["status"]
    row = repo.claim_objective(engagement_id, objective_id, "agent-a")
    assert row is not None
    row = service.transition(
        engagement_id, objective_id, "RUNNING", expected_version=row["version"]
    )
    evidence_type = next(
        (
            str(cond.get("evidence_type"))
            for cond in (row.get("completion_contract") or {}).get("conditions", [])
            if cond.get("type") == "evidence_exists"
        ),
        "investigation_observation",
    )
    attempt = service.record_attempt(
        engagement_id,
        objective_id,
        agent_id="agent-a",
        result_classification="completed",
        status="completed",
    )
    service.record_evidence(
        engagement_id,
        objective_id=objective_id,
        attempt_id=attempt["attempt_id"],
        evidence_id=f"ev-{objective_id}",
        evidence_type=evidence_type,
        source="agent-a",
        target_ref="canonical:target",
        content_digest="sha256:digest",
        verification_status="verified",
        provenance={
            "verifier_id": "verifier-1",
            "contract_id": "contract-1",
            "contract_version": "1",
            "proof_status": "verified",
        },
    )
    row = repo.get_objective(engagement_id, objective_id)
    row = service.transition(
        engagement_id,
        objective_id,
        "AWAITING_VERIFICATION",
        expected_version=row["version"],
    )
    result = service.verify_completion(engagement_id, objective_id)
    assert result["satisfied"] is True
    return result["objective"]


def add_route(fixture, suffix: str):
    graph = fixture["graph"]
    entry = fixture["entry"]
    db = fixture["db"]
    app = graph.add_node(NodeType.APPLICATION, f"application:{suffix}")
    graph.add_relationship(
        entry.node_id,
        "EXPOSES",
        app.node_id,
        state="OBSERVED",
        evidence_refs=[f"ev:expose-{suffix}"],
        origin="scanner",
    )
    graph.add_relationship(
        app.node_id,
        "CONNECTS_TO",
        db.node_id,
        state="OBSERVED",
        evidence_refs=[f"ev:connect-{suffix}"],
        origin="scanner",
    )
    fixture["analyzer"].discover_and_persist(
        graph, sources=[entry.node_id], targets=[db.node_id]
    )
    return app


def test_cmd01_commander_consumes_current_graph_and_execution_state(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    snapshot = commander.observe()
    assert snapshot["paths"] and snapshot["nodes"] and snapshot["relationships"]
    assert snapshot["plan_id"] == ""
    assert snapshot["state_digest"]
    analysis = commander.analyze(snapshot)
    assert len(analysis["viable_paths"]) == 1
    assert analysis["blocked_paths"] == []
    assert len(analysis["missing_evidence"]) == 1
    assert analysis["missing_evidence"][0]["kind"] == "access_authorization"
    assert analysis["coverage_gaps"]
    ranked = commander.prioritize(snapshot, analysis)
    assert ranked["path_priority"] and ranked["investigation_value"]
    assert ranked["execution_readiness"] == []
    result = commander.reassess("cycle")
    assert result["plan"]["committed"] is True
    assert result["plan"]["plan_action"] == "created"
    after = commander.observe()
    assert after["plan_id"] != ""
    assert after["objective_counts"].get("PROPOSED") == 1
    assert after["state_digest"] != snapshot["state_digest"]
    assert result["decision"]["trigger_event"] == "cycle"
    assert result["decision"]["plan_id"] == after["plan_id"]
    fixture["repo"].close()


def test_cmd02_new_verified_evidence_triggers_reassessment(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    commander.reassess("cycle")
    access_edge = fixture["graph"].add_relationship(
        fixture["app"].node_id,
        "CAN_ACCESS",
        fixture["db"].node_id,
        state="OBSERVED",
        evidence_refs=["ev:verified-access"],
        origin="evidence-applier",
        confidence=0.95,
    )
    result = commander.reassess(
        "relationship_confirmed",
        graph=fixture["graph"],
        changed_relationship_ids=[access_edge.relationship_id],
        evidence_refs=["ev:verified-access"],
    )
    stored = fixture["repo"].get_attack_path("eng-1", fixture["path"]["path_id"])
    assert stored["feasibility_state"] == "FEASIBLE_FOR_VALIDATION"
    assert stored["unknown_conditions"] == []
    assert fixture["path"]["path_id"] in result["relationship_change"]["recalculated_path_ids"]
    assert result["analysis"]["missing_evidence"] == []
    assert result["prioritized"]["investigation_value"][0]["investigation_value"] == 0.0
    triggers = [row["trigger_event"] for row in fixture["repo"].list_decisions("eng-1")]
    assert "relationship_confirmed" in triggers
    assert result["decision"]["trigger_event"] == "relationship_confirmed"
    fixture["repo"].close()


def test_cmd03_contradictory_evidence_triggers_path_and_plan_revision(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    repo = fixture["repo"]
    initial = commander.reassess("cycle")
    objective_id = initial["plan"]["proposals"][0].objective_id
    initial_plan_id = repo.latest_plan("eng-1")["plan_id"]
    fixture["graph"].contradict(
        fixture["connect"].relationship_id,
        contradiction_ref="contradiction:1",
        reason="packet capture contradicts connection",
    )
    result = commander.reassess(
        "relationship_contradicted",
        graph=fixture["graph"],
        changed_relationship_ids=[fixture["connect"].relationship_id],
        evidence_refs=["ev:contradiction"],
    )
    repo = fixture["repo"]
    stored = repo.get_attack_path("eng-1", fixture["path"]["path_id"])
    assert stored["feasibility_state"] == "CONTRADICTED"
    assert "RELATIONSHIP_CONTRADICTED" in stored["blocked_reasons"]
    assert repo.get_objective("eng-1", objective_id)["status"] == "SUPERSEDED"
    assert objective_id in result["relationship_change"]["supersession"]["superseded"]
    assert result["relationship_change"]["contradicted_path_ids"] == [
        fixture["path"]["path_id"]
    ]
    plans = repo.list_plans("eng-1")
    assert len(plans) == 2
    assert repo.latest_plan("eng-1")["plan_id"] != initial_plan_id
    latest = repo.latest_plan("eng-1")
    assert latest.get("trigger_event") == "relationship_contradicted"
    assert result["decision"]["selected"]["superseded"] == [objective_id]
    assert commander.scheduler.promote_ready()["ready"] == []
    assert commander.scheduler.claim_next("agent-a") is None
    fixture["repo"].close()


def test_cmd04_stalled_work_triggers_bounded_strategy_changes(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    repo = fixture["repo"]
    service = ObjectiveContractService(repo)
    initial = commander.reassess("cycle")
    objective_id = initial["plan"]["proposals"][0].objective_id
    now = fixture["now"]

    def run_again():
        promoted = commander.scheduler.promote_ready()
        assert objective_id in promoted["ready"]
        claimed = commander.scheduler.claim_next("agent-a")
        assert claimed is not None and claimed["objective_id"] == objective_id
        service.transition(
            "eng-1", objective_id, "RUNNING", expected_version=claimed["version"]
        )

    run_again()
    now[0] = 1400.0
    first = commander.supervise()
    assert first["stalled"] == [objective_id]
    assert first["recovered"] == [objective_id]
    assert first["bounded"] == []
    assert repo.get_objective("eng-1", objective_id)["status"] == "READY"
    assert first["decision"]["trigger_event"] == "objective_stalled"
    assert first["decision"]["selected"]["recovered"] == [objective_id]

    run_again()
    now[0] = 1800.0
    second = commander.supervise()
    assert second["recovered"] == [objective_id]
    assert repo.get_objective("eng-1", objective_id)["status"] == "READY"

    run_again()
    now[0] = 2200.0
    third = commander.supervise()
    assert third["stalled"] == [objective_id]
    assert third["recovered"] == []
    assert any(item["objective_id"] == objective_id for item in third["bounded"])
    assert repo.get_objective("eng-1", objective_id)["status"] == "STALLED"
    assert commander.scheduler.claim_next("agent-a") is None

    fourth = commander.supervise()
    assert fourth["recovered"] == []
    assert any(item["objective_id"] == objective_id for item in fourth["bounded"])
    assert repo.get_objective("eng-1", objective_id)["status"] == "STALLED"
    stall_decisions = [
        row
        for row in repo.list_decisions("eng-1")
        if row["trigger_event"] == "objective_stalled"
    ]
    assert len(stall_decisions) == 3
    fixture["repo"].close()


def test_cmd05_completed_objectives_are_preserved_during_replanning(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    repo = fixture["repo"]
    initial = commander.reassess("cycle")
    completed_id = initial["plan"]["proposals"][0].objective_id
    complete_objective(repo, completed_id)
    assert repo.get_objective("eng-1", completed_id)["status"] == "COMPLETED"
    add_route(fixture, "second")
    result = commander.reassess("new_path_discovered")
    assert result["plan"]["plan_action"] == "revised"
    assert len(repo.list_plans("eng-1")) == 2
    assert repo.get_objective("eng-1", completed_id)["status"] == "COMPLETED"
    new_ids = [
        contract.objective_id for contract in result["plan"]["proposals"]
    ]
    assert len(new_ids) == 1 and new_ids[0] != completed_id
    assert repo.get_objective("eng-1", new_ids[0])["status"] == "PROPOSED"
    latest = repo.latest_plan("eng-1")
    assert completed_id in (latest.get("retained_completed") or [])
    plan_state = commander.plans.plan_state("eng-1")
    assert plan_state["dag"].valid is True
    assert len(repo.list_objectives("eng-1")) == 2
    fixture["repo"].close()


def test_cmd06_duplicate_work_is_not_generated_on_repeated_cycles(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    repo = fixture["repo"]
    first = commander.reassess("cycle")
    assert first["plan"]["committed"] is True
    second = commander.reassess("cycle")
    assert second["plan"]["plan_action"] == "no_change"
    assert second["plan"]["proposals"] == []
    assert any(
        item["reason"] == "existing_open"
        for item in second["plan"]["suppressed"]
    )
    third = commander.reassess("cycle")
    assert third["plan"]["proposals"] == []
    assert len(repo.list_objectives("eng-1")) == 1
    assert len(repo.list_plans("eng-1")) == 1
    assert len(repo.list_attack_paths("eng-1")) == 1
    triggers = [row["trigger_event"] for row in repo.list_decisions("eng-1")]
    assert triggers.count("cycle") >= 3
    fixture["repo"].close()


def test_cmd07_commander_decisions_persist_and_are_explainable(tmp_path):
    fixture = make_fixture(tmp_path)
    commander = fixture["commander"]
    repo = fixture["repo"]
    result = commander.reassess("cycle")
    decisions = repo.list_decisions("eng-1")
    assert len(decisions) >= 2
    plan_decision = next(
        row
        for row in decisions
        if row["trigger_event"] == "cycle"
        and row["selected"].get("action") == "created"
    )
    assert plan_decision["state_digest"]
    assert plan_decision["candidates"]
    assert plan_decision["selected"]["plan_id"]
    assert plan_decision["priority_calculation"]["formula"]
    assert "path_priority" in plan_decision["priority_calculation"]
    assert "investigation_value" in plan_decision["priority_calculation"]
    assert isinstance(plan_decision["rejected"], list)
    assert plan_decision["policy_decisions"][0]["policy_eligible"] is True
    events = repo.list_events("eng-1")
    recorded = [
        row for row in events if row["event_type"] == "COMMANDER_DECISION_RECORDED"
    ]
    assert len(recorded) >= len(decisions)
    assert result["decision"]["decision_id"]
    assert any(row["decision_id"] == result["decision"]["decision_id"] for row in repo.list_decisions("eng-1"))

    objective_id = result["plan"]["proposals"][0].objective_id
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
    assert explanation["security_objective"][0]["canonical_key"] == "service:db"
    assert explanation["security_objective"][0]["impact"] == 0.95
    assert explanation["unresolved_conditions"]
    assert explanation["investigation_objective"]["objective_id"] == objective_id
    assert explanation["updated_intelligence_and_next_decision"]["latest_decision"]

    reopened = InvestigationRepository(db_path=str(tmp_path / "investigation.db"))
    persisted_ids = {row["decision_id"] for row in reopened.list_decisions("eng-1")}
    assert result["decision"]["decision_id"] in persisted_ids
    assert reopened.get_objective("eng-1", objective_id) is not None
    reopened.close()
    fixture["repo"].close()


def test_cmd08_replanning_cannot_bypass_policy_enforcement(tmp_path):
    denied = make_fixture(
        tmp_path / "denied",
        policy_gate=lambda objective, targets: (False, "out of scope: policy denies dispatch"),
    )
    commander = denied["commander"]
    repo = denied["repo"]
    initial = commander.reassess("cycle")
    objective_id = initial["plan"]["proposals"][0].objective_id
    assert repo.get_objective("eng-1", objective_id)["priority"] >= 0.5
    delegation = commander.delegate(["agent-a", "agent-b"], max_per_agent=2)
    assert delegation["claims"] == []
    row = repo.get_objective("eng-1", objective_id)
    assert row["status"] not in {"ASSIGNED", "RUNNING"}
    assert row["assigned_agent_id"] in (None, "")
    decisions = repo.list_decisions("eng-1")
    assert any(row["trigger_event"] == "dispatch_policy_denied" for row in decisions)
    denied_decision = next(
        row for row in decisions if row["trigger_event"] == "dispatch_policy_denied"
    )
    assert denied_decision["policy_decisions"][0]["allowed"] is False
    assert "policy" in str(denied_decision["policy_decisions"][0]).lower()
    # Reassessment with the policy still closed still yields no execution.
    reassessed = commander.reassess("policy_changed")
    assert reassessed["claims"] == []
    assert repo.get_objective("eng-1", objective_id)["status"] not in {
        "ASSIGNED",
        "RUNNING",
    }
    assert commander.scheduler.claim_next("agent-a") is None
    repo.close()

    blocked = make_fixture(
        tmp_path / "pathdenied",
        path_policy_checker=lambda path: (False, "path excluded by scope policy"),
    )
    result = blocked["commander"].reassess("cycle")
    assert result["plan"]["proposals"] == []
    assert result["plan"]["plan_action"] == "created_empty"
    assert result["prioritized"]["ineligible"]
    assert result["prioritized"]["ineligible"][0]["policy_reason"] == "path excluded by scope policy"
    assert result["prioritized"]["path_priority"] == []
    assert any(
        item["reason"] == "path excluded by scope policy"
        for item in result["decision"]["rejected"]
    )
    assert blocked["repo"].list_objectives("eng-1") == []
    assert blocked["commander"].delegate(["agent-a"])["claims"] == []
    blocked["repo"].close()


def test_cmd09_replanning_is_bounded_and_terminates_safely(tmp_path):
    fixture = make_fixture(tmp_path, max_replans=1)
    commander = fixture["commander"]
    repo = fixture["repo"]
    initial = commander.reassess("cycle")
    assert initial["plan"]["plan_action"] == "created"
    add_route(fixture, "second")
    revised = commander.reassess("new_path_discovered")
    assert revised["plan"]["plan_action"] == "revised"
    assert revised["plan"]["replan_bounded"] is False
    assert len(repo.list_plans("eng-1")) == 2
    assert len(repo.list_objectives("eng-1")) == 2

    add_route(fixture, "third")
    bounded = commander.reassess("new_path_discovered")
    assert bounded["bounded"] is True
    assert bounded["plan"] is None
    assert bounded["claims"] == []
    assert bounded["decision"]["trigger_event"] == "replan_bounded"
    assert bounded["decision"]["selected"]["action"] == "terminated_bounded"
    assert len(repo.list_plans("eng-1")) == 2
    assert len(repo.list_objectives("eng-1")) == 2
    assert any(
        row["trigger_event"] == "replan_bounded"
        for row in repo.list_decisions("eng-1")
    )
    final = commander.reassess("cycle")
    assert final["bounded"] is True
    assert final["claims"] == []
    assert final["decision"]["trigger_event"] == "replan_bounded"
    assert len(repo.list_plans("eng-1")) == 2
    assert len(repo.list_objectives("eng-1")) == 2
    fixture["repo"].close()


def test_relationship_change_reassessment_works_without_passed_graph(tmp_path):
    fixture = make_fixture(tmp_path)
    repo = fixture["repo"]
    initial = fixture["commander"].reassess("cycle")
    objective_id = initial["plan"]["proposals"][0].objective_id
    fixture["graph"].contradict(
        fixture["connect"].relationship_id,
        contradiction_ref="contradiction:no-graph",
        reason="connection contradicted",
    )
    commander = InvestigationCommander(
        repo,
        "eng-1",
        graph=None,
        clock=fixture["clock"],
        capabilities_by_agent={"agent-a": {"*"}, "agent-b": {"*"}},
        policy_gate=lambda objective, targets: (True, ""),
        scope_check=lambda target: True,
    )
    result = commander.reassess(
        "relationship_contradicted",
        changed_relationship_ids=[fixture["connect"].relationship_id],
        evidence_refs=["ev:contradiction"],
    )
    assert result["relationship_change"] is not None
    stored = repo.get_attack_path("eng-1", fixture["path"]["path_id"])
    assert stored["feasibility_state"] == "CONTRADICTED"
    assert repo.get_objective("eng-1", objective_id)["status"] == "SUPERSEDED"
    repo.close()


def test_verify_awaiting_passes_context_evidence(tmp_path):
    repo = open_repo(tmp_path)
    contract = make_contract(
        objective_id="obj-context",
        completion_contract={
            "contract_version": 1,
            "all_conditions_required": True,
            "conditions": [
                {
                    "type": "evidence_exists",
                    "evidence_type": "http_observation",
                    "require_verified": True,
                }
            ],
        },
    )
    commit_plan(repo, [contract])
    service = ObjectiveContractService(repo)
    claim = claim_ready(repo, "obj-context")
    row = service.transition(
        "eng-1", "obj-context", "RUNNING", expected_version=claim["version"]
    )
    service.transition(
        "eng-1",
        "obj-context",
        "AWAITING_VERIFICATION",
        expected_version=row["version"],
    )
    commander = InvestigationCommander(
        repo,
        "eng-1",
        graph=None,
        clock=lambda: 1000.0,
        capabilities_by_agent={"agent-a": {"*"}},
        policy_gate=lambda objective, targets: (True, ""),
        scope_check=lambda target: True,
    )
    outcomes = commander.verify_awaiting(
        context={
            "evidence": [
                {
                    "evidence_type": "http_observation",
                    "verification_status": "verified",
                }
            ]
        }
    )
    assert len(outcomes) == 1
    assert outcomes[0]["satisfied"] is True
    assert repo.get_objective("eng-1", "obj-context")["status"] == "COMPLETED"
    repo.close()


def test_recovery_budget_survives_commander_restart(tmp_path):
    fixture = make_fixture(tmp_path)
    repo = fixture["repo"]
    commander = fixture["commander"]
    service = ObjectiveContractService(repo)
    initial = commander.reassess("cycle")
    objective_id = initial["plan"]["proposals"][0].objective_id
    now = fixture["now"]

    def run_and_stall(at):
        promoted = commander.scheduler.promote_ready()
        assert objective_id in promoted["ready"]
        claimed = commander.scheduler.claim_next("agent-a")
        assert claimed is not None and claimed["objective_id"] == objective_id
        service.transition(
            "eng-1", objective_id, "RUNNING", expected_version=claimed["version"]
        )
        now[0] = at
        return commander.supervise()

    assert run_and_stall(1400.0)["recovered"] == [objective_id]
    assert run_and_stall(1800.0)["recovered"] == [objective_id]

    restarted = InvestigationCommander(
        repo,
        "eng-1",
        graph=fixture["graph"],
        clock=fixture["clock"],
        capabilities_by_agent={"agent-a": {"*"}, "agent-b": {"*"}},
        policy_gate=lambda objective, targets: (True, ""),
        scope_check=lambda target: True,
    )
    promoted = restarted.scheduler.promote_ready()
    assert objective_id in promoted["ready"]
    claimed = restarted.scheduler.claim_next("agent-a")
    assert claimed is not None and claimed["objective_id"] == objective_id
    service.transition(
        "eng-1", objective_id, "RUNNING", expected_version=claimed["version"]
    )
    now[0] = 2200.0
    third = restarted.supervise()
    assert third["recovered"] == []
    assert any(item["objective_id"] == objective_id for item in third["bounded"])
    assert repo.get_objective("eng-1", objective_id)["status"] == "STALLED"
    repo.close()


def test_relationship_supersession_respects_replan_budget(tmp_path):
    fixture = make_fixture(tmp_path, max_replans=1)
    repo = fixture["repo"]
    commander = fixture["commander"]
    initial = commander.reassess("cycle")
    objective_id = initial["plan"]["proposals"][0].objective_id
    fixture["graph"].contradict(
        fixture["connect"].relationship_id,
        contradiction_ref="contradiction:budget",
        reason="connection contradicted",
    )
    first = commander.reassess(
        "relationship_contradicted",
        graph=fixture["graph"],
        changed_relationship_ids=[fixture["connect"].relationship_id],
        evidence_refs=["ev:contradiction"],
    )
    assert first["relationship_change"]["contradicted_path_ids"] == [
        fixture["path"]["path_id"]
    ]
    assert repo.get_objective("eng-1", objective_id)["status"] == "SUPERSEDED"
    assert len(repo.list_plans("eng-1")) == 2
    second = commander.reassess(
        "relationship_contradicted",
        graph=fixture["graph"],
        changed_relationship_ids=[fixture["connect"].relationship_id],
        evidence_refs=["ev:contradiction"],
    )
    assert second["bounded"] is True
    assert second["decision"]["trigger_event"] == "replan_bounded"
    assert len(repo.list_plans("eng-1")) == 2
    repo.close()
