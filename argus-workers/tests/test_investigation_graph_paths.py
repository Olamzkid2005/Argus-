"""Tests for GRAPH-01..10 and PATH-01..10."""

from __future__ import annotations

import pytest

from database.investigation_repository import InvestigationRepository, to_iso
from investigation_intelligence.attack_paths import (
    AttackPathAnalysisService,
    ConditionStatus,
    FeasibilityContext,
    FeasibilityState,
    candidate_path_id,
    missing_evidence_opportunities,
)
from investigation_intelligence.relationship_graph import (
    NodeType,
    RelationshipGraph,
    RelationshipState,
    RelationshipType,
    authoritative_verification_proof,
    relationship_implies,
)
from tests.investigation_support import open_repo

PROOF = {
    "verifier_id": "verifier-1",
    "contract_id": "contract:relationship",
    "proof_status": "verified",
    "evidence_refs": ["ev:verification"],
}


def observed(
    graph: RelationshipGraph,
    source: str,
    relationship_type: str,
    target: str,
    *,
    evidence: str = "ev:observation",
    origin: str = "lab-scanner",
    confidence: float = 0.8,
    ttl: int | None = None,
    observed_at: str | None = None,
):
    return graph.add_relationship(
        source,
        relationship_type,
        target,
        state=RelationshipState.OBSERVED.value,
        evidence_refs=[evidence],
        origin=origin,
        confidence=confidence,
        freshness_ttl_seconds=ttl,
        observed_at=observed_at,
    )


def confirmed(
    graph: RelationshipGraph,
    source: str,
    relationship_type: str,
    target: str,
    *,
    evidence: str = "ev:confirmed",
    proof: dict | None = None,
):
    return graph.add_relationship(
        source,
        relationship_type,
        target,
        state=RelationshipState.CONFIRMED.value,
        evidence_refs=[evidence],
        origin="lab-verifier",
        confidence=0.95,
        verification_proof=proof or PROOF,
    )


def simple_route_graph(repo: InvestigationRepository | None = None, engagement_id: str = "eng-1"):
    graph = RelationshipGraph(engagement_id, repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:external", label="External entry")
    app = graph.add_node(NodeType.APPLICATION, "application:web")
    target = graph.add_node(
        NodeType.RESOURCE, "resource:protected", metadata={"impact": 0.9}
    )
    e1 = observed(graph, entry.node_id, RelationshipType.EXPOSES.value, app.node_id, evidence="ev:expose")
    e2 = observed(graph, app.node_id, RelationshipType.CONTAINS.value, target.node_id, evidence="ev:contain")
    return graph, entry, app, target, e1, e2


def two_route_graph(repo: InvestigationRepository | None = None):
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:external")
    app_a = graph.add_node(NodeType.APPLICATION, "application:a")
    app_b = graph.add_node(NodeType.APPLICATION, "application:b")
    target = graph.add_node(NodeType.RESOURCE, "resource:protected")
    entry_a = observed(graph, entry.node_id, "EXPOSES", app_a.node_id, evidence="ev:expose-a")
    to_target_a = observed(graph, app_a.node_id, "CONTAINS", target.node_id, evidence="ev:contain-a")
    entry_b = observed(graph, entry.node_id, "EXPOSES", app_b.node_id, evidence="ev:expose-b")
    to_target_b = observed(graph, app_b.node_id, "CONTAINS", target.node_id, evidence="ev:contain-b")
    return {
        "graph": graph,
        "entry": entry,
        "app_a": app_a,
        "app_b": app_b,
        "target": target,
        "entry_a": entry_a,
        "to_target_a": to_target_a,
        "entry_b": entry_b,
        "to_target_b": to_target_b,
    }


class TestTypedRelationshipGraph:
    def test_graph01_typed_nodes_use_canonical_identities(self, tmp_path):
        repo = open_repo(tmp_path)
        graph = RelationshipGraph("eng-1", repository=repo)
        node = graph.add_node(NodeType.ASSET, "asset:host-1", label="Host 1")
        again = graph.add_node("ASSET", "asset:host-1")
        assert node.node_id == again.node_id
        assert node.canonical_key == "asset:host-1"
        assert node.node_type == "ASSET"
        assert node.engagement_id == "eng-1"
        persisted = repo.get_node("eng-1", node.node_id)
        assert persisted is not None
        assert persisted["canonical_key"] == "asset:host-1"
        assert persisted["node_type"] == "ASSET"

        seen_types = set()
        for index, node_type in enumerate(NodeType):
            other = graph.add_node(node_type, f"canonical:{index}")
            seen_types.add(other.node_type)
            assert other.canonical_key == f"canonical:{index}"
        assert seen_types == {item.value for item in NodeType}
        with pytest.raises(ValueError):
            graph.add_node("UNKNOWN_TYPE", "canonical:bad")
        with pytest.raises(ValueError):
            graph.add_node("ASSET", "")
        repo.close()

    def test_graph02_typed_directed_relationships_supported(self, tmp_path):
        graph = RelationshipGraph("eng-1")
        nodes = {
            "asset": graph.add_node("ASSET", "asset:host"),
            "service": graph.add_node("SERVICE", "service:web"),
            "identity": graph.add_node("IDENTITY", "identity:svc"),
            "application": graph.add_node("APPLICATION", "app:web"),
            "endpoint": graph.add_node("ENDPOINT", "endpoint:admin"),
            "resource": graph.add_node("RESOURCE", "resource:db"),
            "boundary": graph.add_node("SECURITY_BOUNDARY", "boundary:internal"),
            "entry": graph.add_node("ENTRY_POINT", "entry:public"),
            "objective": graph.add_node("OBJECTIVE", "objective:data"),
        }
        pairs = {
            "EXPOSES": ("entry", "service"),
            "HOSTS": ("asset", "service"),
            "RUNS_ON": ("service", "asset"),
            "CONNECTS_TO": ("application", "resource"),
            "AUTHENTICATES_TO": ("application", "identity"),
            "TRUSTS": ("boundary", "identity"),
            "RUNS_AS": ("service", "identity"),
            "HAS_PERMISSION": ("identity", "resource"),
            "CAN_ACCESS": ("application", "resource"),
            "DEPENDS_ON": ("service", "resource"),
            "CONTAINS": ("boundary", "asset"),
            "CONTROLS": ("identity", "endpoint"),
            "MEMBER_OF": ("resource", "objective"),
            "REACHABLE_FROM": ("endpoint", "entry"),
        }
        assert set(pairs) == {item.value for item in RelationshipType}
        for rel_type, (source_key, target_key) in pairs.items():
            rel = observed(
                graph,
                nodes[source_key].node_id,
                rel_type,
                nodes[target_key].node_id,
                evidence=f"ev:{rel_type}",
            )
            assert rel.relationship_type == rel_type
            assert rel.source_node == nodes[source_key].node_id
            assert rel.target_node == nodes[target_key].node_id
        outgoing_application = {
            rel.relationship_type for rel in graph.outgoing(nodes["application"].node_id)
        }
        assert outgoing_application == {"CONNECTS_TO", "AUTHENTICATES_TO", "CAN_ACCESS"}
        assert all(
            rel.relationship_type != "CONNECTS_TO"
            for rel in graph.outgoing(nodes["resource"].node_id)
        )
        with pytest.raises(ValueError):
            graph.add_relationship(
                nodes["asset"].node_id, "INVALID", nodes["service"].node_id
            )
        with pytest.raises(ValueError):
            graph.add_relationship(
                nodes["asset"].node_id, "CONNECTS_TO", nodes["asset"].node_id
            )
        graph.add_relationship(
            nodes["asset"].node_id, "CONNECTS_TO", "assert:missing"
        ) if False else None

    def test_graph03_every_relationship_has_provenance(self, tmp_path):
        repo = open_repo(tmp_path)
        graph = RelationshipGraph("eng-1", repository=repo)
        a = graph.add_node("ASSET", "asset:a")
        b = graph.add_node("SERVICE", "service:b")
        with pytest.raises(ValueError):
            graph.add_relationship(
                a.node_id, "HOSTS", b.node_id, state="OBSERVED", evidence_refs=[]
            )
        rel = graph.add_relationship(
            a.node_id,
            "HOSTS",
            b.node_id,
            state="OBSERVED",
            evidence_refs=["ev:1", "ev:1"],
            origin="nmap",
            confidence=0.7,
            freshness_ttl_seconds=120,
        )
        assert rel.evidence_refs == ["ev:1"]
        assert rel.origin == "nmap"
        assert rel.confidence == 0.7
        assert rel.first_observed_at
        assert rel.last_observed_at
        assert rel.freshness_ttl_seconds == 120
        stored = repo.get_relationship("eng-1", rel.relationship_id)
        assert stored is not None
        assert stored["origin"] == "nmap"
        assert stored["evidence_refs"] == ["ev:1"]
        assert stored["state"] == "OBSERVED"
        assert stored["verification"] == {}
        assert stored["contradiction_refs"] == []
        assert stored["invalidation_reason"] == ""
        inferred = graph.add_relationship(a.node_id, "DEPENDS_ON", b.node_id)
        assert inferred.state == "INFERRED"
        assert inferred.evidence_refs == []
        assert repo.get_relationship("eng-1", inferred.relationship_id)["state"] == "INFERRED"
        repo.close()

    def test_graph04_inferred_cannot_become_confirmed_automatically(self):
        graph = RelationshipGraph("eng-1")
        a = graph.add_node("ASSET", "asset:a")
        b = graph.add_node("SERVICE", "service:b")
        inferred = graph.add_relationship(
            a.node_id, "RUNS_ON", b.node_id, confidence=1.0
        )
        assert inferred.state == "INFERRED"
        inferred = graph.observe(
            inferred.relationship_id, evidence_refs=["ev:scan"], confidence=1.0
        )
        assert inferred.state == "OBSERVED"
        assert inferred.confidence == 1.0
        with pytest.raises(ValueError):
            graph.confirm(inferred.relationship_id, verification_proof={})
        with pytest.raises(ValueError):
            graph.confirm(
                inferred.relationship_id,
                verification_proof={
                    "verifier_id": "v1",
                    "contract_id": "c1",
                    "proof_status": "pending",
                },
            )
        with pytest.raises(ValueError):
            graph.add_relationship(
                a.node_id,
                "TRUSTS",
                b.node_id,
                state="CONFIRMED",
                confidence=1.0,
                evidence_refs=["ev:scan"],
            )
        assert authoritative_verification_proof(PROOF) is not None
        confirmed_rel = graph.confirm(
            inferred.relationship_id, verification_proof=PROOF, evidence_refs=["ev:verify"]
        )
        assert confirmed_rel.state == "CONFIRMED"
        assert "ev:verification" in confirmed_rel.evidence_refs
        assert "ev:verify" in confirmed_rel.evidence_refs
        # Further observations never downgrade a confirmed relationship.
        graph.observe(confirmed_rel.relationship_id, evidence_refs=["ev:again"])
        assert graph.get_relationship(confirmed_rel.relationship_id).state == "CONFIRMED"

    def test_graph05_connectivity_is_distinct_from_access(self):
        assert relationship_implies("CONNECTS_TO", "CAN_ACCESS") is False
        assert relationship_implies("AUTHENTICATES_TO", "HAS_PERMISSION") is False
        assert relationship_implies("HAS_PERMISSION", "CAN_ACCESS") is False
        assert relationship_implies("HAS_PERMISSION", "VERIFIED_ACCESS_TO_RESOURCE") is False
        assert relationship_implies("CONNECTS_TO", "CONNECTS_TO") is True

        graph = RelationshipGraph("eng-1")
        entry = graph.add_node("ENTRY_POINT", "entry:external")
        app = graph.add_node("APPLICATION", "app:web")
        bridge = graph.add_node("SERVICE", "service:proxy")
        resource = graph.add_node("RESOURCE", "resource:db")
        observed(graph, entry.node_id, "EXPOSES", app.node_id)
        observed(graph, app.node_id, "CONNECTS_TO", bridge.node_id)
        observed(graph, bridge.node_id, "CONNECTS_TO", resource.node_id)
        service = AttackPathAnalysisService()
        pair_a = f"{app.node_id}->{bridge.node_id}"
        pair_b = f"{bridge.node_id}->{resource.node_id}"
        result = service.search(
            graph, sources=[entry.node_id], targets=[resource.node_id]
        )
        assert len(result.paths) == 1
        path = result.paths[0]
        assert path.feasibility_state == "PARTIALLY_SUPPORTED"
        assert len(path.unknown_conditions) == 2
        kinds = [
            cond["kind"]
            for cond in path.condition_details
            if cond["status"] == ConditionStatus.UNKNOWN.value
        ]
        assert kinds == ["access_authorization", "access_authorization"]
        with_access = service.search(
            graph,
            sources=[entry.node_id],
            targets=[resource.node_id],
            context={"access_grants": [pair_a, pair_b]},
        ).paths[0]
        assert with_access.feasibility_state == "FEASIBLE_FOR_VALIDATION"
        assert not with_access.unknown_conditions

        # AUTHENTICATES_TO never implies effective permission.
        graph2 = RelationshipGraph("eng-1")
        ident = graph2.add_node("IDENTITY", "identity:app")
        db = graph2.add_node("RESOURCE", "resource:db")
        observed(graph2, ident.node_id, "AUTHENTICATES_TO", db.node_id, evidence="ev:auth")
        auth_path = AttackPathAnalysisService().search(
            graph2, sources=[ident.node_id], targets=[db.node_id]
        ).paths[0]
        assert auth_path.feasibility_state == "PARTIALLY_SUPPORTED"
        perm_kinds = [
            cond["kind"]
            for cond in auth_path.condition_details
            if cond["status"] == ConditionStatus.UNKNOWN.value
        ]
        assert perm_kinds == ["effective_permission"]

        # HAS_PERMISSION never implies verified resource access.
        graph3 = RelationshipGraph("eng-1")
        ident3 = graph3.add_node("IDENTITY", "identity:svc")
        db3 = graph3.add_node("RESOURCE", "resource:data")
        confirmed(graph3, ident3.node_id, "HAS_PERMISSION", db3.node_id)
        permission_path = AttackPathAnalysisService().search(
            graph3, sources=[ident3.node_id], targets=[db3.node_id]
        ).paths[0]
        assert permission_path.feasibility_state == "PARTIALLY_SUPPORTED"
        unknown_kinds = [
            cond["kind"]
            for cond in permission_path.condition_details
            if cond["status"] == ConditionStatus.UNKNOWN.value
        ]
        assert unknown_kinds == ["resource_access_validation"]
        verified = AttackPathAnalysisService().search(
            graph3,
            sources=[ident3.node_id],
            targets=[db3.node_id],
            context={"verified_access": [f"{ident3.node_id}->{db3.node_id}"]},
        ).paths[0]
        assert verified.feasibility_state == "FEASIBLE_FOR_VALIDATION"

    def test_graph06_contradictory_evidence_is_preserved(self, tmp_path):
        repo = open_repo(tmp_path)
        graph = RelationshipGraph("eng-1", repository=repo)
        a = graph.add_node("ASSET", "asset:a")
        b = graph.add_node("SERVICE", "service:b")
        rel = observed(graph, a.node_id, "CONNECTS_TO", b.node_id, evidence="ev:first")
        graph.observe(rel.relationship_id, evidence_refs=["ev:second"])
        graph.contradict(
            rel.relationship_id,
            contradiction_ref="contradiction:1",
            evidence_refs=["ev:counter"],
            reason="packet capture shows no connection",
        )
        stored = repo.get_relationship("eng-1", rel.relationship_id)
        assert stored["state"] == "CONTRADICTED"
        assert set(stored["evidence_refs"]) == {"ev:first", "ev:second", "ev:counter"}
        assert stored["contradiction_refs"] == ["contradiction:1"]
        assert stored["invalidation_reason"] == "packet capture shows no connection"
        history = repo.list_relationship_history("eng-1", rel.relationship_id)
        events = [row["event_type"] for row in history]
        assert "observed" in events
        assert "contradicted" in events
        # Contradiction never erases the earlier provenance.
        assert any("ev:first" in str(row.get("details") or "") for row in history)
        graph2 = RelationshipGraph("eng-1")
        n1 = graph2.add_node("ENTRY_POINT", "entry:e")
        n2 = graph2.add_node("RESOURCE", "resource:r")
        observed(graph2, n1.node_id, "EXPOSES", n2.node_id)
        rel2 = graph2.get_relationship(
            [item.relationship_id for item in graph2.list_relationships()][0]
        )
        graph2.contradict(rel2.relationship_id, reason="wrong direction")
        path = AttackPathAnalysisService().search(
            graph2, sources=[n1.node_id], targets=[n2.node_id]
        ).paths[0]
        assert path.feasibility_state == "CONTRADICTED"
        assert "RELATIONSHIP_CONTRADICTED" in path.blocked_reasons
        repo.close()

    def test_graph07_stale_evidence_changes_status(self, tmp_path):
        repo = open_repo(tmp_path)
        graph = RelationshipGraph("eng-1", repository=repo)
        a = graph.add_node("ASSET", "asset:a")
        b = graph.add_node("SERVICE", "service:b")
        observed_at = to_iso(1000.0)
        rel = observed(
            graph, a.node_id, "CONNECTS_TO", b.node_id, ttl=60, observed_at=observed_at
        )
        assert rel.is_fresh(1000.0) is True
        assert rel.is_fresh(1100.0) is False
        changed = graph.refresh_freshness(1100.0)
        assert changed == [rel.relationship_id]
        assert rel.state == "STALE"
        stored = repo.get_relationship("eng-1", rel.relationship_id)
        assert stored["state"] == "STALE"
        history = repo.list_relationship_history("eng-1", rel.relationship_id)
        assert any(row["event_type"] == "stale" for row in history)
        entry = graph.add_node("ENTRY_POINT", "entry:e")
        res = graph.add_node("RESOURCE", "resource:r")
        fresh_rel = observed(graph, entry.node_id, "EXPOSES", res.node_id)
        graph.observe(
            fresh_rel.relationship_id,
            evidence_refs=["ev:refresh"],
            observed_at=to_iso(1000.0),
        )
        path = AttackPathAnalysisService().search(
            graph, sources=[entry.node_id], targets=[res.node_id], context={"now": 1000.0}
        ).paths[0]
        assert path.feasibility_state != "STALE"
        graph.contradict(rel.relationship_id, reason="stale")
        repo.close()

    def test_graph08_duplicate_observations_do_not_duplicate_edges(self, tmp_path):
        repo = open_repo(tmp_path)
        graph = RelationshipGraph("eng-1", repository=repo)
        a = graph.add_node("ASSET", "asset:a")
        b = graph.add_node("SERVICE", "service:b")
        first = observed(graph, a.node_id, "HOSTS", b.node_id, evidence="ev:same")
        second = observed(graph, a.node_id, "HOSTS", b.node_id, evidence="ev:same")
        assert first.relationship_id == second.relationship_id
        third = observed(graph, a.node_id, "HOSTS", b.node_id, evidence="ev:same")
        assert third.relationship_id == first.relationship_id
        assert len(graph.relationships) == 1
        assert (third.evidence_refs).count("ev:same") == 1
        rows = repo.list_relationships("eng-1")
        assert len(rows) == 1
        history = repo.list_relationship_history("eng-1", first.relationship_id)
        assert len(history) >= 1
        repo.close()

    def test_graph09_graph_changes_trigger_affected_path_recalculation(self, tmp_path):
        repo = open_repo(tmp_path)
        graph, entry, app, target, e1, e2 = simple_route_graph(repo)
        service = AttackPathAnalysisService(repo, engagement_id="eng-1")
        first = service.discover_and_persist(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        assert len(first["paths"]) == 1
        path = first["paths"][0]
        assert path["feasibility_state"] == "FEASIBLE_FOR_VALIDATION"

        # Changing the graph changes feasibility of the affected path.
        graph.observe(e2.relationship_id, evidence_refs=["ev:new"])  # stays observed
        graph.contradict(e2.relationship_id, reason="lab contradiction")
        recalculated = service.recalculate_for_relationship_change(
            graph, [e2.relationship_id], sources=[entry.node_id], targets=[target.node_id]
        )
        assert path["path_id"] in recalculated["recalculated_path_ids"]
        stored = repo.get_attack_path("eng-1", path["path_id"])
        assert stored["feasibility_state"] == "CONTRADICTED"
        assert "RELATIONSHIP_CONTRADICTED" in stored["blocked_reasons"]

        # Adding a new route is discovered by recalculation.
        app2 = graph.add_node("APPLICATION", "application:second")
        observed(graph, entry.node_id, "EXPOSES", app2.node_id, evidence="ev:expose2")
        new_edge = observed(
            graph, app2.node_id, "CONTAINS", target.node_id, evidence="ev:contain2"
        )
        recalculated2 = service.recalculate_for_relationship_change(
            graph, [new_edge.relationship_id], sources=[entry.node_id], targets=[target.node_id]
        )
        assert len(recalculated2["discovered"]) == 1
        assert len(repo.list_attack_paths("eng-1")) == 2
        repo.close()

    def test_graph10_engagement_and_tenant_isolation(self, tmp_path):
        repo = open_repo(tmp_path)
        graph_a = RelationshipGraph("eng-a", repository=repo)
        graph_b = RelationshipGraph("eng-b", repository=repo)
        node_a = graph_a.add_node("ENTRY_POINT", "entry:shared")
        node_b = graph_b.add_node("ENTRY_POINT", "entry:shared")
        assert node_a.node_id != node_b.node_id
        res_a = graph_a.add_node("RESOURCE", "resource:shared")
        res_b = graph_b.add_node("RESOURCE", "resource:shared")
        rel_a = observed(graph_a, node_a.node_id, "EXPOSES", res_a.node_id)
        rel_b = observed(graph_b, node_b.node_id, "EXPOSES", res_b.node_id)
        assert rel_a.relationship_id != rel_b.relationship_id
        assert [n["node_id"] for n in repo.list_nodes("eng-a")] == sorted(
            [node_a.node_id, res_a.node_id]
        )
        assert [n["node_id"] for n in repo.list_nodes("eng-b")] == sorted(
            [node_b.node_id, res_b.node_id]
        )
        assert [r["relationship_id"] for r in repo.list_relationships("eng-a")] == [
            rel_a.relationship_id
        ]
        assert [r["relationship_id"] for r in repo.list_relationships("eng-b")] == [
            rel_b.relationship_id
        ]
        with pytest.raises(KeyError):
            graph_a.add_relationship(node_a.node_id, "EXPOSES", res_b.node_id)

        service_a = AttackPathAnalysisService(repo, engagement_id="eng-a")
        result = service_a.discover_and_persist(
            graph_a, sources=[node_a.node_id], targets=[res_a.node_id]
        )
        path_id = result["paths"][0]["path_id"]
        assert repo.get_attack_path("eng-a", path_id) is not None
        assert repo.get_attack_path("eng-b", path_id) is None
        assert repo.list_attack_paths("eng-b") == []
        with pytest.raises(ValueError):
            AttackPathAnalysisService(repo, engagement_id="eng-b").discover_and_persist(
                graph_a, sources=[node_a.node_id], targets=[res_a.node_id]
            )
        loaded_b = RelationshipGraph.load(repo, "eng-b")
        assert node_a.node_id not in loaded_b.nodes
        assert rel_a.relationship_id not in loaded_b.relationships
        assert node_b.node_id in loaded_b.nodes
        repo.close()


class TestAttackPathFeasibility:
    def test_path01_paths_generated_from_typed_relationships(self):
        graph, entry, app, target, e1, e2 = simple_route_graph()
        result = AttackPathAnalysisService().search(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        assert len(result.paths) == 1
        path = result.paths[0]
        assert path.engagement_id == "eng-1"
        assert path.source_node == entry.node_id
        assert path.target_node == target.node_id
        assert path.node_sequence == [entry.node_id, app.node_id, target.node_id]
        assert path.edge_sequence == [e1.relationship_id, e2.relationship_id]
        assert path.required_conditions
        assert path.feasibility_state == "FEASIBLE_FOR_VALIDATION"
        assert path.impact == 0.9
        assert path.confidence > 0
        assert set(path.evidence_refs) == {"ev:expose", "ev:contain"}
        assert path.blocked_reasons == []
        assert path.last_recalculated_at
        assert path.path_id == candidate_path_id(
            "eng-1",
            entry.node_id,
            target.node_id,
            path.node_sequence,
            path.edge_sequence,
        )
        assert all(cond["edge_id"] in path.edge_sequence for cond in path.condition_details)

    def test_path02_multiple_candidate_routes_supported(self):
        fixture = two_route_graph()
        graph = fixture["graph"]
        result = AttackPathAnalysisService().search(
            graph, sources=[fixture["entry"].node_id], targets=[fixture["target"].node_id]
        )
        assert len(result.paths) == 2
        assert len({path.path_id for path in result.paths}) == 2
        sequences = {tuple(path.node_sequence) for path in result.paths}
        assert (fixture["entry"].node_id, fixture["app_a"].node_id, fixture["target"].node_id) in sequences
        assert (fixture["entry"].node_id, fixture["app_b"].node_id, fixture["target"].node_id) in sequences

    def test_path03_cycles_do_not_cause_infinite_traversal(self):
        graph = RelationshipGraph("eng-1")
        entry = graph.add_node("ENTRY_POINT", "entry:e")
        app = graph.add_node("APPLICATION", "app:a")
        db = graph.add_node("SERVICE", "service:db")
        res = graph.add_node("RESOURCE", "resource:r")
        observed(graph, entry.node_id, "EXPOSES", app.node_id)
        observed(graph, app.node_id, "CONNECTS_TO", db.node_id)
        observed(graph, db.node_id, "CONNECTS_TO", app.node_id)  # cycle
        observed(graph, app.node_id, "CONTAINS", res.node_id)
        observed(graph, db.node_id, "CONTAINS", res.node_id)
        result = AttackPathAnalysisService().search(
            graph, sources=[entry.node_id], targets=[res.node_id], max_depth=6
        )
        assert len(result.paths) == 2
        for path in result.paths:
            assert len(set(path.node_sequence)) == len(path.node_sequence)
            assert len(path.edge_sequence) <= 6
        assert result.expansions < 20
        assert len(result.paths) < 10

    def test_path04_unknown_prerequisites_remain_unknown(self):
        graph = RelationshipGraph("eng-1")
        entry = graph.add_node("ENTRY_POINT", "entry:e")
        app = graph.add_node("APPLICATION", "app:a")
        res = graph.add_node("RESOURCE", "resource:r")
        observed(graph, entry.node_id, "EXPOSES", app.node_id)
        observed(graph, app.node_id, "CONNECTS_TO", res.node_id)
        service = AttackPathAnalysisService()
        path = service.search(
            graph, sources=[entry.node_id], targets=[res.node_id]
        ).paths[0]
        assert path.feasibility_state == "PARTIALLY_SUPPORTED"
        assert len(path.unknown_conditions) == 1
        unknown = [
            cond
            for cond in path.condition_details
            if cond["status"] == ConditionStatus.UNKNOWN.value
        ][0]
        assert unknown["kind"] == "access_authorization"
        pair = f"{app.node_id}->{res.node_id}"
        assert unknown["details"]["missing_fact_key"] == f"access_authorization:{pair}"
        assert "MISSING_EVIDENCE:access_authorization:" + pair in path.blocked_reasons
        opportunities = missing_evidence_opportunities(path.to_dict())
        assert len(opportunities) == 1
        assert opportunities[0]["capability"] == "authorization_testing"
        assert opportunities[0]["missing_fact_key"] == f"access_authorization:{pair}"
        assert opportunities[0]["investigation_hint"]

        # All-inferred route stays CANDIDATE, never assumed true.
        graph2 = RelationshipGraph("eng-1")
        e2 = graph2.add_node("ENTRY_POINT", "entry:e")
        r2 = graph2.add_node("RESOURCE", "resource:r")
        graph2.add_relationship(e2.node_id, "CONNECTS_TO", r2.node_id)
        candidate = service.search(
            graph2, sources=[e2.node_id], targets=[r2.node_id]
        ).paths[0]
        assert candidate.feasibility_state == "CANDIDATE"
        assert len(candidate.unknown_conditions) == 2

    def test_path05_contradicted_relationships_invalidate_affected_routes(self, tmp_path):
        repo = open_repo(tmp_path)
        graph, entry, app, target, e1, e2 = simple_route_graph(repo)
        service = AttackPathAnalysisService(repo, engagement_id="eng-1")
        discovered = service.discover_and_persist(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        path_id = discovered["paths"][0]["path_id"]
        graph.contradict(e2.relationship_id, reason="contradicted in lab")
        result = service.recalculate_for_relationship_change(
            graph, [e2.relationship_id], sources=[entry.node_id], targets=[target.node_id]
        )
        stored = repo.get_attack_path("eng-1", path_id)
        assert stored["feasibility_state"] == "CONTRADICTED"
        assert "RELATIONSHIP_CONTRADICTED" in stored["blocked_reasons"]
        assert stored["contradicted_conditions"]
        assert path_id in result["recalculated_path_ids"]
        events = repo.list_events("eng-1")
        event_types = [event["event_type"] for event in events]
        assert "ATTACK_PATH_BLOCKED" in event_types
        assert "ATTACK_PATH_RECALCULATED" in event_types
        repo.close()

    def test_path06_stale_evidence_changes_feasibility(self):
        graph, entry, app, target, e1, e2 = simple_route_graph()
        # Re-create edges with an explicit freshness policy.
        graph2 = RelationshipGraph("eng-1")
        n_entry = graph2.add_node("ENTRY_POINT", "entry:e")
        n_app = graph2.add_node("APPLICATION", "app:a")
        n_res = graph2.add_node("RESOURCE", "resource:r")
        observed_at = to_iso(1000.0)
        observed(graph2, n_entry.node_id, "EXPOSES", n_app.node_id, ttl=60, observed_at=observed_at)
        observed(graph2, n_app.node_id, "CONTAINS", n_res.node_id, ttl=60, observed_at=observed_at)
        service = AttackPathAnalysisService()
        fresh = service.search(
            graph2,
            sources=[n_entry.node_id],
            targets=[n_res.node_id],
            context={"now": 1030.0},
        ).paths[0]
        assert fresh.feasibility_state == "FEASIBLE_FOR_VALIDATION"
        stale = service.search(
            graph2,
            sources=[n_entry.node_id],
            targets=[n_res.node_id],
            context={"now": 1100.0},
        ).paths[0]
        assert stale.feasibility_state == "STALE"
        assert "RELATIONSHIP_STALE" in stale.blocked_reasons
        changed = graph2.refresh_freshness(1100.0)
        assert len(changed) == 2
        refreshed = service.search(
            graph2,
            sources=[n_entry.node_id],
            targets=[n_res.node_id],
            context={"now": 1100.0},
        ).paths[0]
        assert refreshed.feasibility_state == "STALE"
        for rel in graph2.list_relationships():
            graph2.observe(
                rel.relationship_id,
                evidence_refs=["ev:fresh-observation"],
                observed_at=to_iso(1105.0),
            )
        recovered = service.search(
            graph2,
            sources=[n_entry.node_id],
            targets=[n_res.node_id],
            context={"now": 1100.0},
        ).paths[0]
        assert recovered.feasibility_state == "FEASIBLE_FOR_VALIDATION"

    def test_path07_blocked_reasons_are_explainable(self):
        graph = RelationshipGraph("eng-1")
        entry = graph.add_node("ENTRY_POINT", "entry:e")
        app = graph.add_node("APPLICATION", "app:a")
        res = graph.add_node("RESOURCE", "resource:r")
        observed(graph, entry.node_id, "EXPOSES", app.node_id)
        observed(graph, app.node_id, "CONNECTS_TO", res.node_id)
        service = AttackPathAnalysisService()
        pair = f"{app.node_id}->{res.node_id}"
        denied = service.search(
            graph,
            sources=[entry.node_id],
            targets=[res.node_id],
            context={"access_denials": [pair]},
        ).paths[0]
        assert denied.feasibility_state == "BLOCKED"
        assert denied.blocked_reasons == ["ACCESS_DENIED"]
        denied_condition = [
            cond for cond in denied.condition_details if cond["status"] == "BLOCKED"
        ][0]
        assert denied_condition["details"]["reason_code"] == "ACCESS_DENIED"
        assert denied_condition["details"]["explanation"]
        unreachable = service.search(
            graph,
            sources=[entry.node_id],
            targets=[res.node_id],
            context={"unreachable": [pair]},
        ).paths[0]
        assert unreachable.feasibility_state == "BLOCKED"
        assert unreachable.blocked_reasons == ["UNREACHABLE"]
        unknown = service.search(
            graph, sources=[entry.node_id], targets=[res.node_id]
        ).paths[0]
        assert any(
            reason.startswith("MISSING_EVIDENCE:access_authorization:")
            for reason in unknown.blocked_reasons
        )

    def test_path08_computation_respects_configured_budgets(self):
        graph = RelationshipGraph("eng-1")
        entry = graph.add_node("ENTRY_POINT", "entry:e")
        res = graph.add_node("RESOURCE", "resource:r")
        for index in range(4):
            app = graph.add_node("APPLICATION", f"app:{index}")
            observed(graph, entry.node_id, "EXPOSES", app.node_id, evidence=f"ev:e{index}")
            observed(graph, app.node_id, "CONTAINS", res.node_id, evidence=f"ev:c{index}")
        service = AttackPathAnalysisService()
        limited = service.search(
            graph, sources=[entry.node_id], targets=[res.node_id], max_paths=2
        )
        assert len(limited.paths) == 2
        assert limited.truncated is True
        assert len(limited.uncovered_frontier) >= 1
        assert any(item["reason"] == "max_paths" for item in limited.uncovered_frontier)
        expansion_limited = service.search(
            graph,
            sources=[entry.node_id],
            targets=[res.node_id],
            max_expansions=1,
        )
        assert expansion_limited.truncated is True
        assert expansion_limited.expansions <= 1
        assert any(
            item["reason"] == "max_expansions"
            for item in expansion_limited.uncovered_frontier
        )
        shallow = service.search(
            graph, sources=[entry.node_id], targets=[res.node_id], max_depth=1
        )
        assert shallow.paths == []
        with pytest.raises(ValueError):
            service.search(graph, max_depth=99)

    def test_path09_path_identities_are_deterministic_and_deduplicated(self, tmp_path):
        repo = open_repo(tmp_path)
        graph, entry, app, target, e1, e2 = simple_route_graph(repo)
        service = AttackPathAnalysisService(repo, engagement_id="eng-1")
        first = service.search(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        second = service.search(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        assert [p.path_id for p in first.paths] == [p.path_id for p in second.paths]
        assert first.paths[0].to_dict()["path_id"] == second.paths[0].path_id
        # Duplicate observation does not create a duplicate edge or path.
        observed(graph, entry.node_id, "EXPOSES", app.node_id, evidence="ev:expose")
        third = service.search(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        assert len(third.paths) == 1
        assert third.paths[0].path_id == first.paths[0].path_id
        persisted_first = service.discover_and_persist(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        persisted_second = service.discover_and_persist(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        assert persisted_first["paths"][0]["path_id"] == persisted_second["paths"][0]["path_id"]
        rows = repo.list_attack_paths("eng-1")
        assert len(rows) == 1
        assert rows[0]["path_version"] >= 2
        discovered_events = [
            event
            for event in repo.list_events("eng-1")
            if event["event_type"] == "ATTACK_PATH_DISCOVERED"
        ]
        assert len(discovered_events) == 1
        repo.close()

    def test_path10_recalculation_updates_affected_paths(self, tmp_path):
        repo = open_repo(tmp_path)
        fixture = two_route_graph(repo)
        graph = fixture["graph"]
        entry = fixture["entry"]
        app_a = fixture["app_a"]
        app_b = fixture["app_b"]
        target = fixture["target"]
        e_a = fixture["to_target_a"]
        service = AttackPathAnalysisService(repo, engagement_id="eng-1")
        discovered = service.discover_and_persist(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )
        assert len(discovered["paths"]) == 2
        path_a = next(
            row
            for row in discovered["paths"]
            if e_a.relationship_id in row["edge_sequence"]
        )
        path_b = next(
            row
            for row in discovered["paths"]
            if fixture["to_target_b"].relationship_id in row["edge_sequence"]
        )

        graph.contradict(e_a.relationship_id, reason="route A contradicted")
        result = service.recalculate_for_relationship_change(
            graph, [e_a.relationship_id], sources=[entry.node_id], targets=[target.node_id]
        )
        assert path_a["path_id"] in result["recalculated_path_ids"]
        updated_a = repo.get_attack_path("eng-1", path_a["path_id"])
        updated_b = repo.get_attack_path("eng-1", path_b["path_id"])
        assert updated_a["feasibility_state"] == "CONTRADICTED"
        assert updated_b["feasibility_state"] == "FEASIBLE_FOR_VALIDATION"

        app_c = graph.add_node("APPLICATION", "application:c")
        observed(graph, entry.node_id, "EXPOSES", app_c.node_id, evidence="ev:expose-c")
        new_edge = observed(
            graph, app_c.node_id, "CONTAINS", target.node_id, evidence="ev:contain-c"
        )
        result2 = service.recalculate_for_relationship_change(
            graph, [new_edge.relationship_id], sources=[entry.node_id], targets=[target.node_id]
        )
        assert len(result2["discovered"]) == 1
        new_path = result2["discovered"][0]
        assert app_c.node_id in new_path["node_sequence"]
        assert new_path["feasibility_state"] == "FEASIBLE_FOR_VALIDATION"
        assert len(repo.list_attack_paths("eng-1")) == 3
        repo.close()

    def test_path_verification_requires_authoritative_proof(self, tmp_path):
        repo = open_repo(tmp_path)
        graph, entry, app, target, e1, e2 = simple_route_graph(repo)
        service = AttackPathAnalysisService(repo, engagement_id="eng-1")
        row = service.discover_and_persist(
            graph, sources=[entry.node_id], targets=[target.node_id]
        )["paths"][0]
        path_id = row["path_id"]
        with pytest.raises(ValueError):
            service.apply_path_verification("eng-1", path_id, {"proof_status": "verified"})
        verified = service.apply_path_verification(
            "eng-1",
            path_id,
            {
                "verifier_id": "verifier-1",
                "contract_id": "contract:path",
                "proof_status": "verified",
                "evidence_refs": ["ev:path-verification"],
            },
        )
        assert verified["feasibility_state"] == "VERIFIED"
        assert "ev:path-verification" in verified["evidence_refs"]
        assert verified["path_meta"]["verification"]["verifier_id"] == "verifier-1"
        repo.close()


def test_path_persistence_resolves_clock_to_iso_timestamps(tmp_path):
    repo = open_repo(tmp_path)
    clock = lambda: 1700000000.0
    graph = RelationshipGraph("eng-1", repository=repo, clock=clock)
    entry = graph.add_node("ENTRY_POINT", "entry:e")
    app = graph.add_node("APPLICATION", "app:a")
    target = graph.add_node("RESOURCE", "resource:r")
    graph.add_relationship(
        entry.node_id, "EXPOSES", app.node_id, state="OBSERVED", evidence_refs=["ev:1"]
    )
    graph.add_relationship(
        app.node_id, "RUNS_AS", target.node_id, state="OBSERVED", evidence_refs=["ev:2"]
    )
    service = AttackPathAnalysisService(repo, engagement_id="eng-1", clock=clock)
    row = service.discover_and_persist(
        graph, sources=[entry.node_id], targets=[target.node_id]
    )["paths"][0]
    expected_prefix = "2023-11-14T22:13:20"
    assert row["created_at"].startswith(expected_prefix)
    assert row["updated_at"].startswith(expected_prefix)
    assert row["last_recalculated_at"].startswith(expected_prefix)
    assert "function" not in row["created_at"]
    for condition in row["conditions"]:
        assert condition["created_at"].startswith(expected_prefix)
        assert condition["updated_at"].startswith(expected_prefix)
        assert "function" not in condition["created_at"]
    verified = service.apply_path_verification(
        "eng-1",
        row["path_id"],
        {
            "verifier_id": "verifier-1",
            "contract_id": "contract:path",
            "proof_status": "verified",
            "evidence_refs": ["ev:path-verification"],
        },
    )
    assert verified["feasibility_state"] == "VERIFIED"
    assert verified["last_recalculated_at"].startswith(expected_prefix)
    assert verified["updated_at"].startswith(expected_prefix)
    assert "function" not in verified["updated_at"]
    repo.close()


def test_stale_path_cannot_be_marked_verified(tmp_path):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node("ENTRY_POINT", "entry:e")
    app = graph.add_node("APPLICATION", "app:a")
    target = graph.add_node("RESOURCE", "resource:r")
    graph.add_relationship(
        entry.node_id,
        "EXPOSES",
        app.node_id,
        state="OBSERVED",
        evidence_refs=["ev:old-1"],
        observed_at="2026-01-01T00:00:00+00:00",
        freshness_ttl_seconds=10,
    )
    graph.add_relationship(
        app.node_id,
        "RUNS_AS",
        target.node_id,
        state="OBSERVED",
        evidence_refs=["ev:old-2"],
        observed_at="2026-01-01T00:00:00+00:00",
        freshness_ttl_seconds=10,
    )
    service = AttackPathAnalysisService(repo, engagement_id="eng-1")
    row = service.discover_and_persist(
        graph,
        sources=[entry.node_id],
        targets=[target.node_id],
        context={"now": "2026-01-01T00:10:00+00:00"},
    )["paths"][0]
    assert row["feasibility_state"] == "STALE"
    assert not row["unknown_conditions"]
    assert not row.get("blocked_conditions", [])
    assert not row["contradicted_conditions"]
    assert all(
        condition["status"] == "STALE" for condition in row["condition_details"]
    )
    with pytest.raises(ValueError):
        service.apply_path_verification(
            "eng-1",
            row["path_id"],
            {
                "verifier_id": "verifier-1",
                "contract_id": "contract:path",
                "proof_status": "verified",
                "evidence_refs": ["ev:path-verification"],
            },
        )
    repo.close()


def test_add_relationship_confirms_existing_inferred_edge_with_proof(tmp_path):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    source = graph.add_node("IDENTITY", "identity:a")
    target = graph.add_node("RESOURCE", "resource:r")
    initial = graph.add_relationship(source.node_id, "CAN_ACCESS", target.node_id)
    assert initial.state == "INFERRED"
    proof = {
        "verifier_id": "verifier-1",
        "contract_id": "contract:access",
        "proof_status": "verified",
        "evidence_refs": ["ev:verified-access"],
    }
    confirmed = graph.add_relationship(
        source.node_id,
        "CAN_ACCESS",
        target.node_id,
        state="CONFIRMED",
        evidence_refs=["ev:verified-access"],
        verification_proof=proof,
    )
    assert confirmed.relationship_id == initial.relationship_id
    assert confirmed.state == "CONFIRMED"
    assert confirmed.verification["verifier_id"] == "verifier-1"
    stored = repo.get_relationship("eng-1", initial.relationship_id)
    assert stored["state"] == "CONFIRMED"
    assert stored["verification"]["proof_status"] == "verified"
    repo.close()


def test_verified_path_survives_rediscovery_and_unrelated_change(tmp_path):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node("ENTRY_POINT", "entry:e")
    app = graph.add_node("APPLICATION", "app:a")
    target = graph.add_node("RESOURCE", "resource:r")
    graph.add_relationship(
        entry.node_id, "EXPOSES", app.node_id, state="OBSERVED", evidence_refs=["ev:1"]
    )
    graph.add_relationship(
        app.node_id, "RUNS_AS", target.node_id, state="OBSERVED", evidence_refs=["ev:2"]
    )
    service = AttackPathAnalysisService(repo, engagement_id="eng-1")
    row = service.discover_and_persist(
        graph, sources=[entry.node_id], targets=[target.node_id]
    )["paths"][0]
    proof = {
        "verifier_id": "verifier-1",
        "contract_id": "contract:path",
        "proof_status": "verified",
        "evidence_refs": ["ev:path-verification"],
    }
    verified = service.apply_path_verification("eng-1", row["path_id"], proof)
    assert verified["feasibility_state"] == "VERIFIED"

    # Rediscovering the same route must not downgrade a verified path.
    rediscovered = service.discover_and_persist(
        graph, sources=[entry.node_id], targets=[target.node_id]
    )["paths"][0]
    assert rediscovered["feasibility_state"] == "VERIFIED"
    assert rediscovered["path_meta"]["verification"]["verifier_id"] == "verifier-1"
    assert rediscovered["confidence"] >= 0.95

    # Unrelated graph changes trigger recalculation/discovery; proof survives.
    side_a = graph.add_node("ASSET", "asset:side-a")
    side_b = graph.add_node("SERVICE", "service:side-b")
    unrelated = graph.add_relationship(
        side_a.node_id,
        "CONNECTS_TO",
        side_b.node_id,
        state="OBSERVED",
        evidence_refs=["ev:side"],
    )
    recalculated = service.recalculate_for_relationship_change(
        graph, [unrelated.relationship_id]
    )
    stored = repo.get_attack_path("eng-1", row["path_id"])
    assert stored is not None
    assert stored["feasibility_state"] == "VERIFIED"
    assert stored["path_meta"]["verification"]["contract_id"] == "contract:path"
    assert "ev:path-verification" in stored["evidence_refs"]
    assert row["path_id"] in recalculated["paths"] or any(
        item["path_id"] == row["path_id"] for item in recalculated["paths"]
    )
    repo.close()


def test_path_blocked_conditions_and_condition_timestamps_persist(tmp_path):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    entry = graph.add_node("ENTRY_POINT", "entry:e")
    app = graph.add_node("APPLICATION", "app:a")
    target = graph.add_node("RESOURCE", "resource:r")
    graph.add_relationship(
        entry.node_id, "EXPOSES", app.node_id, state="OBSERVED", evidence_refs=["ev:1"]
    )
    graph.add_relationship(
        app.node_id, "RUNS_AS", target.node_id, state="OBSERVED", evidence_refs=["ev:2"]
    )
    service = AttackPathAnalysisService(repo, engagement_id="eng-1")
    row = service.discover_and_persist(
        graph, sources=[entry.node_id], targets=[target.node_id]
    )["paths"][0]
    condition_ids = [
        item["condition_id"]
        for item in row["conditions"]
    ]
    assert condition_ids
    before = {
        item["condition_id"]: item["created_at"] for item in row["conditions"]
    }
    blocked = dict(row)
    blocked["blocked_conditions"] = condition_ids[:1]
    blocked["blocked_reasons"] = ["ACCESS_DENIED:c1"]
    blocked["feasibility_state"] = "BLOCKED"
    first = repo.save_attack_path("eng-1", blocked, now="2030-01-01T00:00:00+00:00")
    assert first["blocked_conditions"] == condition_ids[:1]
    second = repo.save_attack_path("eng-1", first, now="2030-01-02T00:00:00+00:00")
    assert second["blocked_conditions"] == condition_ids[:1]
    assert second["created_at"] == first["created_at"]
    after = {
        item["condition_id"]: item["created_at"] for item in second["conditions"]
    }
    assert after == before
    repo.close()


def test_stale_observation_clears_reason_and_contradicted_confirm_needs_new_evidence(tmp_path):
    repo = open_repo(tmp_path)
    graph = RelationshipGraph("eng-1", repository=repo)
    source = graph.add_node("ASSET", "asset:a")
    target = graph.add_node("SERVICE", "service:b")
    rel = observed(
        graph,
        source.node_id,
        "CONNECTS_TO",
        target.node_id,
        evidence="ev:first",
        ttl=60,
        observed_at=to_iso(1000.0),
    )
    assert graph.refresh_freshness(1100.0) == [rel.relationship_id]
    stale = graph.get_relationship(rel.relationship_id)
    assert stale is not None and stale.state == "STALE"
    assert stale.invalidation_reason
    refreshed = graph.observe(
        rel.relationship_id,
        evidence_refs=["ev:refresh"],
        observed_at=to_iso(1200.0),
    )
    assert refreshed.state == "OBSERVED"
    assert refreshed.invalidation_reason == ""
    graph.contradict(
        rel.relationship_id,
        evidence_refs=["ev:counter"],
        reason="counter-evidence",
    )
    old_proof = {
        "verifier_id": "verifier-1",
        "contract_id": "contract:connect",
        "proof_status": "verified",
        "evidence_refs": ["ev:refresh"],
    }
    with pytest.raises(ValueError):
        graph.confirm(rel.relationship_id, verification_proof=old_proof)
    new_proof = {
        **old_proof,
        "evidence_refs": ["ev:new-proof"],
    }
    confirmed = graph.confirm(
        rel.relationship_id,
        verification_proof=new_proof,
        evidence_refs=["ev:new-proof"],
    )
    assert confirmed.state == "CONFIRMED"
    assert confirmed.invalidation_reason == ""
    assert confirmed.contradiction_refs == []
    assert "ev:new-proof" in confirmed.evidence_refs
    repo.close()
