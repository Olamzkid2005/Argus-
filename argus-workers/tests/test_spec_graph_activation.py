"""P2.4 — SPEC and dual-graph intelligence drive real planning safely."""

from __future__ import annotations

import copy
import time
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from models.recon_context import ReconContext
from orchestrator_pkg.planning.adaptive_planner import (
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.spec_graph_activation import (
    DualGraphActivator,
    SpecActivation,
    SpecEvidenceTracker,
)
from security_coverage.evidence import CoverageEvidence

SQLI = "WEB.INJECTION.SQL_INJECTION"


@pytest.fixture(scope="module")
def spec_service():
    from security_coverage.service import CoverageService

    return CoverageService.load(availability=lambda _name: True)


class FakeGraph:
    """In-memory stand-in for the dispatcher-owned graph port."""

    def __init__(self):
        self.assets = {}
        self.nodes = {}
        self.edges = []
        self.anchors = []
        self.repository = self

    def ensure_asset(
        self,
        canonical_key,
        asset_type,
        *,
        display_value=None,
        scope_id=None,
        metadata=None,
        tenant_id=None,
    ):
        key = (scope_id, canonical_key, asset_type)
        existing = self.assets.get(key)
        asset_id = existing["id"] if existing else uuid.uuid4().hex
        row = {
            "id": asset_id,
            "canonical_key": canonical_key,
            "asset_type": asset_type,
            "display_value": display_value or canonical_key,
            "scope_id": scope_id,
            "metadata": copy.deepcopy(metadata or {}),
            "tenant_id": tenant_id,
        }
        self.assets[key] = row
        return copy.deepcopy(row)

    def find_asset_by_identity(self, canonical_key, asset_type, *, scope_id=None):
        row = self.assets.get((scope_id, canonical_key, asset_type))
        return copy.deepcopy(row) if row else None

    def find_assets_for_scope(self, scope_id, *, limit=1000):
        return [
            copy.deepcopy(row)
            for (s, _, _), row in self.assets.items()
            if s == scope_id
        ][:limit]

    def create_node(
        self,
        engagement_id,
        kind,
        *,
        payload=None,
        state=None,
        priority=0,
        owner=None,
        origin=None,
    ):
        node_id = uuid.uuid4().hex
        row = {
            "id": node_id,
            "engagement_id": engagement_id,
            "kind": kind,
            "payload": copy.deepcopy(payload or {}),
            "state": state or "open",
            "priority": priority,
            "owner": owner,
            "origin": origin,
        }
        self.nodes[node_id] = row
        return copy.deepcopy(row)

    def find_nodes_by_engagement(
        self, engagement_id, *, kind=None, state=None, limit=1000, offset=0
    ):
        rows = [
            copy.deepcopy(n)
            for n in self.nodes.values()
            if n["engagement_id"] == engagement_id
            and (kind is None or n["kind"] == kind)
            and (state is None or n["state"] == state)
        ]
        return rows[offset : offset + limit]

    def attach_edge(
        self, engagement_id, source_node_id, target_node_id, *, edge_type="related"
    ):
        for node_id in (source_node_id, target_node_id):
            node = self.nodes.get(node_id)
            if node is None or node["engagement_id"] != engagement_id:
                raise ValueError("edge endpoints must belong to the engagement")
        row = {
            "id": uuid.uuid4().hex,
            "engagement_id": engagement_id,
            "source_node_id": source_node_id,
            "target_node_id": target_node_id,
            "edge_type": edge_type,
        }
        self.edges.append(row)
        return row

    def find_edges_for_engagement(
        self,
        engagement_id,
        *,
        source_node_id=None,
        target_node_id=None,
        edge_type=None,
        limit=2000,
    ):
        return [
            copy.deepcopy(e)
            for e in self.edges
            if e["engagement_id"] == engagement_id
            and (source_node_id is None or e["source_node_id"] == source_node_id)
            and (target_node_id is None or e["target_node_id"] == target_node_id)
            and (edge_type is None or e["edge_type"] == edge_type)
        ][:limit]

    def attach_anchor(self, node_id, asset_id, *, role="related"):
        row = {"node_id": node_id, "asset_id": asset_id, "role": role}
        self.anchors.append(row)
        return row

    def merge_node_payload(self, engagement_id, node_id, payload):
        node = self.nodes.get(node_id)
        if node is None or node["engagement_id"] != engagement_id:
            return None
        merged = copy.deepcopy(node.get("payload") or {})
        merged.update(copy.deepcopy(payload))
        node["payload"] = merged
        return copy.deepcopy(node)


def _empty_evidence(target_kinds=("web",)):
    return CoverageEvidence(
        engagement_id="eng-spec", target="https://example.test", target_kinds=target_kinds
    )


def test_spec_selects_applicable_outstanding_objectives_and_associates_tools(
    spec_service,
):
    activation = SpecActivation(spec_service)
    selected = activation.select_objectives(_empty_evidence(), max_objectives=100)
    ids = [item["objective_id"] for item in selected]
    assert SQLI in ids
    # Unsupported objectives are not selected as executable work.
    assert all(
        item["availability"] in {"supported", "partial"} for item in selected
    )
    assert all(item["applicable"] and item["in_scope"] for item in selected)

    plan = activation.build_plan(
        _empty_evidence(), target="https://example.test", max_objectives=100
    )
    assert plan.phases
    assert len(plan.phases) == len(selected)
    sqli_phase = next(p for p in plan.phases if p.name == SQLI)
    assert sqli_phase.objective_id == SQLI
    tools = [t.tool_name for t in sqli_phase.tools]
    assert "sqlmap" in tools
    assert all(t.objective_id == SQLI for t in sqli_phase.tools)
    assert all(t.args_template == ["{target}"] for t in sqli_phase.tools)


def test_graph_hypothesis_influences_spec_objective_selection_and_prioritization(
    spec_service,
):
    activation = SpecActivation(spec_service)
    evidence = _empty_evidence()
    baseline = activation.select_objectives(evidence, max_objectives=10)
    baseline_ids = [item["objective_id"] for item in baseline]
    target = baseline_ids[-1]
    graph_context = {
        "hypotheses": [
            {
                "hypothesis_id": "h-1",
                "verification_state": "unverified",
                "suggested_objective_ids": [target],
            }
        ]
    }
    ordered = activation.select_objectives(
        evidence, max_objectives=10, graph_context=graph_context
    )
    assert [item["objective_id"] for item in ordered][0] == target

    plan = activation.build_plan(evidence, max_objectives=3)
    second = plan.phases[1]
    prioritized = activation.build_plan(
        evidence,
        max_objectives=3,
        graph_context={
            "suggested_objective_ids": [second.objective_id],
            "hypotheses": [
                {
                    "verification_state": "unverified",
                    "suggested_objective_ids": [second.objective_id],
                }
            ],
        },
    )
    assert prioritized.phases[0].objective_id == second.objective_id


def test_spec_tool_execution_alone_is_not_objective_completion(spec_service):
    tracker = SpecEvidenceTracker(spec_service, "eng-spec")
    tracker.record_execution("sqlmap", success=True)
    status = tracker.objective_status(SQLI, target_kinds=("web",))
    assert status["executed"] is True
    assert status["completed"] is False
    assert status["verified"] is False
    assert status["status"] in {"partially_completed", "executed_pending_evidence"}

    # The objective remains selectable until its evidence requirements are met.
    activation = SpecActivation(spec_service)
    evidence = tracker.evidence(target_kinds=("web",))
    selected = activation.select_objectives(evidence, max_objectives=100)
    assert SQLI in [item["objective_id"] for item in selected]


def test_spec_finding_update_preserves_omitted_fields(spec_service):
    tracker = SpecEvidenceTracker(spec_service, "eng-spec")
    initial = tracker.record_finding(
        "f-keep",
        "SQL_INJECTION",
        source_tool="sqlmap",
        endpoint="/search?q=1",
        evidence_present=True,
        evidence_refs=["artifact:/tmp/sqli-1.json"],
    )
    updated = tracker.record_finding(
        "f-keep",
        "SQL_INJECTION",
        evidence_present=True,
        evidence_refs=["artifact:/tmp/sqli-2.json"],
    )
    assert updated.source_tool == "sqlmap"
    assert updated.endpoint == "/search?q=1"
    assert updated.finding_type == "SQL_INJECTION"
    assert updated.created_at == initial.created_at
    assert updated.evidence_present is True
    assert len(tracker.findings) == 1


def test_spec_evidence_linking_and_verified_completion_and_coverage(spec_service):
    tracker = SpecEvidenceTracker(spec_service, "eng-spec")
    tracker.record_execution("sqlmap", success=True)
    tracker.record_finding(
        "f-1",
        "SQL_INJECTION",
        source_tool="sqlmap",
        endpoint="/search?q=1",
        evidence_present=True,
        evidence_refs=["artifact:/tmp/sqli-request.json"],
    )
    tracker.record_finding(
        "f-2",
        "XSS",
        source_tool="dalfox",
        evidence_present=True,
        evidence_refs=["artifact:/tmp/xss.json"],
    )
    tracker.link_evidence(
        SQLI, "f-1", ["artifact:/tmp/sqli-request.json", "evidence:req-1"]
    )
    tracker.record_verification(
        "f-1",
        "sql-injection-differential-response",
        "reproduced",
        evidence_refs=["evidence/req-1"],
    )
    result = tracker.evaluate(target_kinds=("web",))
    record = result.by_id(SQLI)
    assert record is not None and record.verified is True
    status = tracker.objective_status(SQLI, target_kinds=("web",))
    assert status["status"] == "verified"
    assert status["completed"] is True
    assert status["verified"] is True
    assert "f-1" in status["finding_ids"]
    assert "artifact:/tmp/sqli-request.json" in status["evidence_refs"]
    assert "evidence:req-1" in status["evidence_refs"]
    assert status["reasons"] == [] or "missing_required_evidence" not in " ".join(
        status["reasons"]
    )

    report = SpecActivation(spec_service).coverage_report(
        tracker.evidence(target_kinds=("web",)), objective_ids=[SQLI]
    )
    assert report["taxonomy_version"]
    assert SQLI in report["taxonomy_ids"]
    assert report["applicable_count"] == 1
    assert report["completed_count"] == 1
    assert report["verified_count"] == 1
    assert report["coverage_pct"] == 1.0
    assert report["covered_objective_ids"] == [SQLI]
    assert report["uncovered_objective_ids"] == []

    # A tool execution without its finding/verification is not "completed" by
    # the activation semantics exposed to planning/reporting.
    tracker2 = SpecEvidenceTracker(spec_service, "eng-spec")
    tracker2.record_execution("sqlmap", success=True)
    report2 = SpecActivation(spec_service).coverage_report(
        tracker2.evidence(target_kinds=("web",)), objective_ids=[SQLI]
    )
    assert report2["completed_count"] == 0
    assert report2["uncovered_objective_ids"] == [SQLI]


def test_asset_graph_updates_and_recon_relationships_are_separate_from_investigation():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-1")
    asset = activator.record_recon_asset(
        "subdomain", "api.example.test", source="subfinder", evidence_ref="evidence:recon-1"
    )
    assert asset["canonical_key"] == "api.example.test"
    assert asset["metadata"]["engagement_id"] == "eng-1"
    assert asset["metadata"]["evidence_refs"] == ["evidence:recon-1"]
    relationship = activator.record_asset_relationship(
        "example.test",
        "domain",
        "api.example.test",
        "subdomain",
        relationship="resolves_to",
        evidence_ref="evidence:recon-2",
    )
    assert relationship["relation"]["from"] == "example.test"
    assert relationship["relation"]["type"] == "resolves_to"
    assert relationship["child"]["metadata"]["relationships"][0]["to"] == "api.example.test"

    context = activator.query_for_planner()
    asset_keys = {a["canonical_key"] for a in context["assets"]}
    assert "api.example.test" in asset_keys
    assert context["investigation_nodes"] == []
    assert context["asset_relationships"]
    assert context["authorization"]["grants_execution"] is False


def test_investigation_graph_updates_finding_evidence_and_plan_prioritization():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-1")
    activator.record_recon_asset("endpoint", "https://example.test")
    finding = activator.record_finding(
        "f-1",
        "SQL injection",
        evidence_refs=["evidence:req-1"],
        source_tool="sqlmap",
        asset_key="https://example.test",
    )
    assert finding["kind"] == "finding"
    assert finding["payload"]["verification_state"] == "unverified"
    hypothesis = activator.record_hypothesis(
        "h-1",
        "The login endpoint may be vulnerable to SQL injection",
        suggested_objective_ids=[SQLI],
        evidence_refs=["evidence:req-2"],
    )
    assert hypothesis["payload"]["verification_state"] == "unverified"
    activator.record_hypothesis_evidence("h-1", "evidence:req-2", supports=True)
    activator.link_investigation_entities(
        hypothesis["id"], finding["id"], edge_type="related_to"
    )
    context = activator.query_for_planner()
    assert context["suggested_objective_ids"] == [SQLI]
    hyp = next(h for h in context["hypotheses"] if h["hypothesis_id"] == "h-1")
    assert hyp["verification_state"] == "unverified"
    assert context["investigation_edges"]
    assert any(
        n["id"] == finding["id"] and n["payload"]["verification_state"] == "unverified"
        for n in context["investigation_nodes"]
    )

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="obj-a",
                tools=[ToolTask(tool_name="a", objective_id="OBJ.A")],
                objective_id="OBJ.A",
            ),
            TestingPhase(
                name="obj-b",
                tools=[ToolTask(tool_name="b", priority=50, objective_id=SQLI)],
                objective_id=SQLI,
            ),
        ],
        target_url="https://example.test",
    )
    prioritized = activator.prioritize_plan(plan, context)
    sqli_task = prioritized.phases[1].tools[0]
    assert sqli_task.priority == 0
    assert "prioritized by graph hypothesis" in sqli_task.description
    assert prioritized.phases[0].tools[0].priority == 100


def test_contradictory_and_outdated_relationships_are_identified():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-1")
    activator.record_hypothesis("h-contra", "contradictory hypothesis")
    activator.record_hypothesis_evidence("h-contra", "evidence:for-1", supports=True)
    activator.record_hypothesis_evidence("h-contra", "evidence:against-1", supports=False)
    contradictions = activator.find_contradictions()
    assert len(contradictions) == 1
    assert contradictions[0]["hypothesis_id"] == "h-contra"
    assert contradictions[0]["status"] == "contradictory"
    context = activator.query_for_planner()
    assert context["contradictions"] == contradictions

    # An asset relationship stored without evidence is flagged as outdated.
    graph.ensure_asset(
        "legacy.example.test",
        "subdomain",
        scope_id="eng-1",
        metadata={
            "engagement_id": "eng-1",
            "relationships": [{"from": "example.test", "to": "legacy.example.test", "type": "contains"}],
        },
    )
    outdated = activator.find_outdated_relationships()
    assert outdated and outdated[0]["relationship"]["to"] == "legacy.example.test"
    assert "no supporting evidence" in outdated[0]["reason"]


def test_cross_engagement_graph_isolation():
    graph = FakeGraph()
    one = DualGraphActivator(graph, "eng-1")
    two = DualGraphActivator(graph, "eng-2")
    one.record_recon_asset("endpoint", "https://one.example.test", evidence_ref="evidence:1")
    two.record_recon_asset("endpoint", "https://two.example.test", evidence_ref="evidence:2")
    one.record_hypothesis("h-1", "one hypothesis", suggested_objective_ids=[SQLI])
    two.record_hypothesis("h-2", "two hypothesis", suggested_objective_ids=["OTHER"])
    two.record_hypothesis_evidence("h-2", "evidence:2", supports=True)

    context_one = one.query_for_planner()
    context_two = two.query_for_planner()
    assert {a["canonical_key"] for a in context_one["assets"]} == {
        "https://one.example.test"
    }
    assert {a["canonical_key"] for a in context_two["assets"]} == {
        "https://two.example.test"
    }
    assert [h["hypothesis_id"] for h in context_one["hypotheses"]] == ["h-1"]
    assert [h["hypothesis_id"] for h in context_two["hypotheses"]] == ["h-2"]
    assert all(e["engagement_id"] == "eng-1" for e in context_one["investigation_edges"])
    assert all(e["engagement_id"] == "eng-2" for e in context_two["investigation_edges"])
    # One engagement cannot link a node from another engagement.
    node_one = next(n for n in context_one["investigation_nodes"] if n["kind"] == "hint")
    node_two = next(n for n in context_two["investigation_nodes"] if n["kind"] == "hint")
    with pytest.raises(ValueError):
        one.link_investigation_entities(node_one["id"], node_two["id"])


def test_graph_state_persists_and_restores_in_new_activator_instance():
    graph = FakeGraph()
    first = DualGraphActivator(graph, "eng-persist")
    first.record_recon_asset("endpoint", "https://persist.example.test", evidence_ref="evidence:p1")
    finding = first.record_finding("f-p1", "finding", evidence_refs=["evidence:p2"])
    first.record_hypothesis("h-p1", "hypothesis", suggested_objective_ids=[SQLI])

    restored = DualGraphActivator(graph, "eng-persist")
    context = restored.query_for_planner()
    assert {a["canonical_key"] for a in context["assets"]} == {
        "https://persist.example.test"
    }
    assert any(n["id"] == finding["id"] for n in context["investigation_nodes"])
    assert context["suggested_objective_ids"] == [SQLI]
    assert len(context["investigation_edges"]) >= 1


def test_spec_zero_and_negative_objective_limits_select_nothing(spec_service):
    activation = SpecActivation(spec_service)
    evidence = _empty_evidence()
    assert activation.select_objectives(evidence, max_objectives=0) == []
    assert activation.select_objectives(evidence, max_objectives=-3) == []
    assert activation.build_plan(evidence, max_objectives=0).phases == []


def test_spec_does_not_plan_objectives_without_usable_tools():
    from security_coverage.service import CoverageService

    activation = SpecActivation(CoverageService.load(availability=lambda _name: False))
    evidence = _empty_evidence()
    assert activation.select_objectives(evidence, max_objectives=100) == []
    plan = activation.build_plan(evidence, max_objectives=100)
    assert plan.phases == []


def test_spec_objective_status_uses_same_target_kinds_for_evidence_refs(
    spec_service,
):
    tracker = SpecEvidenceTracker(spec_service, "eng-code")
    tracker.record_execution("trivy", success=True)
    tracker.record_finding(
        "f-dep",
        "VULNERABLE_DEPENDENCY",
        source_tool="trivy",
        evidence_present=True,
        evidence_refs=["artifact:sbom.json"],
    )
    status = tracker.objective_status(
        "CODE.DEPS.VULNERABLE_DEPENDENCIES", target_kinds=("code",)
    )
    assert status["finding_ids"] == ["f-dep"]
    assert status["evidence_refs"] == ["artifact:sbom.json"]
    assert tracker.objective_status("UNKNOWN.OBJECTIVE")["status"] == "unknown"


def test_graph_prioritization_is_idempotent_and_ignores_verified_hypotheses():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-prio")
    activator.record_hypothesis("h-1", "hypothesis", suggested_objective_ids=[SQLI])
    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="o",
                tools=[ToolTask(tool_name="t", priority=50, objective_id=SQLI)],
                objective_id=SQLI,
            )
        ]
    )
    activator.prioritize_plan(plan)
    activator.prioritize_plan(plan)
    description = plan.phases[0].tools[0].description
    assert description.count("[prioritized by graph hypothesis]") == 1
    assert plan.phases[0].tools[0].priority == 0

    for node in graph.nodes.values():
        if node["payload"].get("hypothesis_id") == "h-1":
            node["payload"]["verification_state"] = "verified"
    activator.record_hypothesis("h-1", "hypothesis", suggested_objective_ids=[SQLI])
    context = activator.query_for_planner()
    assert context["suggested_objective_ids"] == []
    assert context["hypotheses"][0]["verification_state"] == "verified"


def test_graph_coverage_gap_hint_is_not_an_investigation_hypothesis():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-hints")
    activator.record_hypothesis("h-real", "real hypothesis", suggested_objective_ids=[SQLI])
    graph.create_node(
        "eng-hints",
        "hint",
        payload={
            "objective": "test discovered assets",
            "gap_type": "untested_asset_class",
            "coverage_gap_key": "untested_asset_class:endpoint",
        },
    )
    context = activator.query_for_planner()
    assert [h["hypothesis_id"] for h in context["hypotheses"]] == ["h-real"]
    assert context["suggested_objective_ids"] == [SQLI]
    assert len(context["investigation_nodes"]) == 2


def test_graph_updates_do_not_duplicate_nodes_or_outdated_relationships():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-dedupe")
    finding = activator.record_finding(
        "f-1", "title", evidence_refs=["evidence:1"], verification_status="unverified"
    )
    updated = activator.record_finding(
        "f-1",
        "title",
        evidence_refs=["evidence:1", "evidence:2"],
        verification_status="reproduced",
    )
    assert updated["id"] == finding["id"]
    finding_nodes = [n for n in graph.nodes.values() if n["kind"] == "finding"]
    assert len(finding_nodes) == 1
    assert finding_nodes[0]["payload"]["verification_state"] == "reproduced"
    assert finding_nodes[0]["payload"]["evidence_refs"] == [
        "evidence:1",
        "evidence:2",
    ]
    assert len(graph.edges) == 2

    hypothesis = activator.record_hypothesis(
        "h-1", "hyp", suggested_objective_ids=[SQLI], evidence_refs=["evidence:1"]
    )
    assert any(
        edge["target_node_id"] == hypothesis["id"]
        and edge["edge_type"] == "supports"
        for edge in graph.edges
    )
    again = activator.record_hypothesis(
        "h-1",
        "hyp",
        suggested_objective_ids=[SQLI],
        evidence_refs=["evidence:1", "evidence:2"],
    )
    assert again["id"] == hypothesis["id"]
    assert sum(1 for n in graph.nodes.values() if n["kind"] == "hint") == 1

    activator.record_asset_relationship(
        "example.test", "root_domain", "api.example.test", "subdomain"
    )
    activator.record_asset_relationship(
        "example.test",
        "root_domain",
        "api.example.test",
        "subdomain",
        evidence_ref="evidence:rel-1",
    )
    relationships = activator.query_for_planner()["asset_relationships"]
    assert len(relationships) == 1
    assert relationships[0]["evidence_refs"] == ["evidence:rel-1"]
    assert activator.find_outdated_relationships() == []


def test_graph_finding_anchors_to_all_asset_types():
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-anchor")
    activator.record_recon_asset("ip", "203.0.113.10")
    activator.record_finding("f-ip", "finding", asset_key="203.0.113.10")
    assert graph.anchors
    assert graph.anchors[-1]["role"] == "observed_on"


def test_engagement_runtime_merges_later_evidence_and_repeats_plan_safely(
    spec_service,
):
    from orchestrator_pkg.planning.adaptive_planner import AdaptiveWorkflowPlanner
    from orchestrator_pkg.planning.engagement_intelligence import (
        EngagementIntelligenceRuntime,
    )

    runtime = EngagementIntelligenceRuntime(
        "eng-merge",
        AdaptiveWorkflowPlanner(),
        activation=SpecActivation(spec_service),
        max_objectives=2,
    )
    runtime.record_findings(
        [
            {
                "id": "f-1",
                "type": "SQL_INJECTION",
                "source_tool": "sqlmap",
                "endpoint": TARGET,
            }
        ]
    )
    assert runtime.tracker.findings[0].evidence_present is False
    runtime.record_findings(
        [
            {
                "id": "f-1",
                "type": "SQL_INJECTION",
                "source_tool": "sqlmap",
                "endpoint": TARGET,
                "evidence_refs": ["artifact:sqli"],
            }
        ]
    )
    assert len(runtime.tracker.findings) == 1
    assert runtime.tracker.findings[0].evidence_present is True
    assert runtime.tracker.evidence_by_finding["f-1"] == ["artifact:sqli"]

    runtime.record_verification_outcome(
        "f-1",
        proof_status="reproduced",
        finding={"artifact_refs": "artifact:single"},
        evidence_refs=["evidence:1"],
    )
    assert runtime.tracker.verifications[-1].artifact_paths == ("artifact:single",)
    runtime.record_verification_outcome(
        "f-1",
        proof_status="reproduced",
        finding={"artifact_refs": ["artifact:second"]},
        evidence_refs=["evidence:2"],
    )
    assert len(runtime.tracker.verifications) == 1
    verification = runtime.tracker.verifications[0]
    assert verification.evidence_refs == ("evidence:1", "evidence:2")
    assert verification.artifact_paths == ("artifact:single", "artifact:second")

    plan = runtime.prepare_plan(None, target=TARGET)
    first_ids = list(runtime.last_plan_context["spec_objective_ids"])
    first_summary = plan.summary
    assert first_ids
    again = runtime.prepare_plan(plan, target=TARGET)
    assert runtime.last_plan_context["spec_objective_ids"] == first_ids
    assert again.summary == first_summary


def test_engagement_runtime_reports_persisted_and_local_coverage_evidence(
    spec_service, monkeypatch
):
    from orchestrator_pkg.planning.adaptive_planner import AdaptiveWorkflowPlanner
    from orchestrator_pkg.planning.engagement_intelligence import (
        EngagementIntelligenceRuntime,
    )
    from security_coverage.evidence import (
        CoverageEvidence,
        FindingRecord,
        ToolExecution,
        VerificationRecord,
    )

    def fake_load_evidence(engagement_id, **kwargs):
        return CoverageEvidence(
            engagement_id=engagement_id,
            target=kwargs.get("target", ""),
            target_kinds=tuple(kwargs.get("target_kinds") or ("web",)),
            tool_executions=(ToolExecution(tool_name="sqlmap", success=True),),
            findings=(
                FindingRecord(
                    id="f-sqli-ledger",
                    finding_type="SQL_INJECTION",
                    source_tool="sqlmap",
                    endpoint=TARGET,
                    evidence_present=True,
                ),
            ),
            verifications=(
                VerificationRecord(
                    finding_id="f-sqli-ledger",
                    contract_id="sql-injection-differential-response",
                    contract_version="1",
                    proof_status="reproduced",
                    evidence_refs=("evidence/req-1",),
                ),
            ),
        )

    monkeypatch.setattr(
        "security_coverage.repository.load_evidence", fake_load_evidence
    )
    runtime = EngagementIntelligenceRuntime(
        "eng-ledger",
        AdaptiveWorkflowPlanner(),
        activation=SpecActivation(spec_service),
    )
    runtime.tracker.record_finding(
        "f-xss-local",
        "XSS",
        source_tool="dalfox",
        evidence_present=True,
        evidence_refs=["artifact:xss"],
    )
    report = runtime.reporting_snapshot(target=TARGET)["spec_coverage"]
    assert report["available"] is True
    sqli = next(
        record
        for record in report["objectives"]
        if record["objective_id"] == SQLI
    )
    assert sqli["verified"] is True
    assert sqli["completed"] is True


# ── Orchestrator runtime integration ───────────────────────────────────

TARGET = "https://app.example.com"


class _RecordingRunner:
    def __init__(self):
        self.calls = []

    def run(self, tool_name, args, timeout=180):
        self.calls.append((tool_name, list(args)))
        return {
            "status": "success",
            "stdout": "ok",
            "stderr": "",
            "exit_code": 0,
        }


def _runtime_orchestrator(engagement, graph, activation, runner):
    from orchestrator_pkg.orchestrator import Orchestrator
    from runtime.engagement_policy import clear_policy_cache

    clear_policy_cache()
    orch = object.__new__(Orchestrator)
    orch.engagement_id = engagement
    orch.start_time = time.time()
    orch.trace_id = None
    orch.logger = MagicMock()
    orch.finding_repo = None
    orch.llm_client = None
    orch.llm_payload_generator = None
    orch.bug_bounty_mode = False
    orch.state = None
    orch.allowed_targets = [TARGET]
    orch._check_timeout = MagicMock()
    orch._save_findings = MagicMock(return_value=0)
    orch._maybe_run_browser_scanner = MagicMock(return_value=[])
    orch._run_deterministic_pipeline = MagicMock(return_value=[])
    orch.run_verification = MagicMock(return_value={"findings_to_verify": 0})
    orch._normalize_finding = lambda raw, tool: {**raw, "source_tool": tool}
    orch.tool_runner = runner
    orch.parser = MagicMock()
    orch.parser.parse.return_value = []
    orch.normalizer = MagicMock()
    orch._execution_engine = None
    orch._intelligence_runtime = None
    Orchestrator._initialize_intelligence_runtime(
        orch,
        graph=graph,
        activation=activation,
        max_objectives=1,
    )
    return orch


def _run_scan(orch, monkeypatch, parser_findings=None):
    from orchestrator_pkg.orchestrator import Orchestrator
    from runtime import pre_gate

    def _boom(*_args, **_kwargs):
        raise RuntimeError("no database in test")

    monkeypatch.setattr(pre_gate, "run_pre_gate", _boom)
    if parser_findings is not None:
        orch.parser.parse.return_value = parser_findings
    job = {
        "type": "scan",
        "targets": [TARGET],
        "target": TARGET,
        "budget": {"max_tasks": 4},
        "recon_context": ReconContext(target_url=TARGET),
        "scan_mode": "deterministic",
        "adaptive_execution": True,
        "adaptive_runner": orch.tool_runner,
        "spec_max_objectives": 1,
        "aggressiveness": "moderate",
        "auth_config": {},
    }
    with (
        patch("orchestrator_pkg.custom_rules.CustomRulesService"),
        patch("orchestrator_pkg.orchestrator.ScanLogger"),
        patch("orchestrator_pkg.orchestrator.emit_thinking"),
        patch("feature_flags.is_enabled", return_value=False),
        patch(
            "orchestrator_pkg.engagement.EngagementService.load_scope_config",
            return_value=None,
        ),
    ):
        return Orchestrator.run_scan(orch, job)


def test_orchestrator_runtime_uses_graph_hint_and_spec_to_drive_execution(
    spec_service, monkeypatch, tmp_path
):
    from orchestrator_pkg.orchestrator import Orchestrator
    from runtime.engagement_policy import clear_policy_cache

    monkeypatch.setenv("ARGUS_ADAPTIVE_ARTIFACT_DIR", str(tmp_path))
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: {
            "schema_version": 1,
            "targets": {"authorized_domains": ["app.example.com"]},
        },
    )
    monkeypatch.setattr(
        "tools.scope_validator.build_execution_scope_validator",
        lambda _engagement_id: SimpleNamespace(
            validate_target=lambda _target: None
        ),
    )
    clear_policy_cache()

    # Baseline: SPEC objectives are enabled, but the graph has no hypothesis.
    baseline_runner = _RecordingRunner()
    baseline_orch = _runtime_orchestrator(
        "eng-spec-runtime-baseline",
        FakeGraph(),
        SpecActivation(spec_service),
        baseline_runner,
    )
    baseline_result = _run_scan(baseline_orch, monkeypatch)
    assert baseline_result["status"] == "completed"
    assert baseline_runner.calls
    baseline_first_tool = baseline_runner.calls[0][0]
    assert baseline_first_tool == "ai-surface"

    # Graph hypothesis suggests SQL injection; SPEC selects that objective
    # first and the real adaptive executor runs its mapped tool.
    graph = FakeGraph()
    activator = DualGraphActivator(graph, "eng-spec-runtime-graph")
    activator.record_hypothesis(
        "h-sqli",
        "The search parameter may be vulnerable to SQL injection",
        suggested_objective_ids=[SQLI],
        evidence_refs=["evidence:h-sqli"],
    )
    graph_runner = _RecordingRunner()
    activation = SpecActivation(spec_service)
    graph_orch = _runtime_orchestrator(
        "eng-spec-runtime-graph", graph, activation, graph_runner
    )
    finding = {
        "id": "f-sqli-1",
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "endpoint": TARGET,
        "title": "SQL injection in search parameter",
        "evidence_refs": ["artifact:sqli-proof"],
    }
    result = _run_scan(graph_orch, monkeypatch, parser_findings=[finding])
    assert result["status"] == "completed"
    assert any(
        phase.objective_id == SQLI for phase in graph_orch._adaptive_plan.phases
    )
    assert graph_orch._intelligence_plan["spec_objective_ids"][0] == SQLI
    assert graph_orch._intelligence_plan["graph_suggested_objective_ids"] == [SQLI]
    assert graph_runner.calls
    assert graph_runner.calls[0][0] == "llm_polyglot"
    assert graph_runner.calls[0][0] != baseline_first_tool

    runtime = graph_orch._intelligence_runtime
    assert any(
        execution.tool_name == "llm_polyglot"
        for execution in runtime.tracker.executions
    )
    assert any(f.id == "f-sqli-1" for f in runtime.tracker.findings)
    context = activator.query_for_planner()
    assert any(asset["canonical_key"] == TARGET for asset in context["assets"])
    assert context["findings"]
    assert context["suggested_objective_ids"] == [SQLI]

    snapshot = runtime.reporting_snapshot(target=TARGET)
    assert snapshot["spec_coverage"]["available"] is True
    assert snapshot["spec_coverage"]["taxonomy_ids"]
    assert any(
        record["objective_id"] == SQLI
        for record in snapshot["spec_coverage"]["objectives"]
    )
    assert snapshot["graph_intelligence"]["available"] is True
    assert snapshot["graph_intelligence"]["suggested_objective_ids"] == [SQLI]
    assert snapshot["graph_intelligence"]["finding_count"] >= 1

    # The reporting phase persists the same SPEC and graph data in its report.
    with (
        patch("orchestrator_pkg.reporting.TargetProfileService"),
        patch(
            "orchestrator_pkg.reporting.goal_status.goal_report",
            return_value={"summary": "stub", "goals": []},
        ),
        patch("orchestrator_pkg.orchestrator.emit_thinking"),
    ):
        report = Orchestrator.run_reporting(graph_orch, {"target": TARGET})
    report_data = report["report"]
    assert report_data["spec_coverage"]["available"] is True
    assert any(
        record["objective_id"] == SQLI
        for record in report_data["spec_coverage"]["objectives"]
    )
    assert report_data["graph_intelligence"]["suggested_objective_ids"] == [SQLI]


# ── Real PostgreSQL persistence test ────────────────────────────────────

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
def pg_url(tmp_path_factory):
    if pgserver is None:
        pytest.skip("pgserver unavailable for SPEC/graph persistence test")
    server = pgserver.get_server(str(tmp_path_factory.mktemp("pgdata_spec_graph")))
    url = server.get_uri()
    _reset_connection_manager()
    from database.migrations.runner import run_migrations

    run_migrations(url)
    yield url
    _reset_connection_manager()
    server.cleanup()


def test_merge_node_payload_collision_returns_existing_merged_node(pg_url, monkeypatch):
    from database.dispatcher_graph import DispatcherGraph
    from database.graph_repository import ExplorationGraphRepository

    monkeypatch.setenv("DATABASE_URL", pg_url)
    _reset_connection_manager()
    try:
        dispatcher = DispatcherGraph(ExplorationGraphRepository())
        engagement = uuid.uuid4().hex
        node_a = dispatcher.create_node(
            engagement,
            "hint",
            payload={"finding_id": "f-col", "evidence_refs": ["e1"]},
        )
        node_b = dispatcher.create_node(
            engagement,
            "hint",
            payload={"finding_id": "f-col", "evidence_refs": ["e1", "e2"]},
        )
        merged = dispatcher.merge_node_payload(
            engagement,
            node_a["id"],
            {"evidence_refs": ["e1", "e2"]},
        )
        assert merged is not None
        assert str(merged["id"]) == str(node_b["id"])
        assert merged["payload"] == {
            "finding_id": "f-col",
            "evidence_refs": ["e1", "e2"],
        }
    finally:
        _reset_connection_manager()


def test_dual_graph_persistence_isolation_in_real_postgres(pg_url, monkeypatch):
    from database.dispatcher_graph import DispatcherGraph
    from database.graph_repository import ExplorationGraphRepository

    monkeypatch.setenv("DATABASE_URL", pg_url)
    _reset_connection_manager()
    try:
        repo = ExplorationGraphRepository()
        graph = DispatcherGraph(repo)
        engagement = str(uuid.uuid4())
        other = str(uuid.uuid4())
        activator = DualGraphActivator(graph, engagement)
        activator.record_recon_asset(
            "endpoint", "https://pg.example.test", evidence_ref="evidence:pg-1"
        )
        activator.record_asset_relationship(
            "pg.example.test",
            "subdomain",
            "https://pg.example.test",
            "endpoint",
            relationship="resolves_to",
            evidence_ref="evidence:pg-2",
        )
        finding = activator.record_finding(
            "f-pg", "PG finding", evidence_refs=["evidence:pg-3"]
        )
        hypothesis = activator.record_hypothesis(
            "h-pg", "PG hypothesis", suggested_objective_ids=[SQLI]
        )
        activator.record_hypothesis_evidence("h-pg", "evidence:pg-4", supports=True)
        activator.link_investigation_entities(
            hypothesis["id"], finding["id"], edge_type="related_to"
        )
        assert repo.find_asset_by_identity(
            "https://pg.example.test", "endpoint", scope_id=engagement
        ) is not None

        # New repository/dispatcher instances read the same persisted state.
        restored = DualGraphActivator(
            DispatcherGraph(ExplorationGraphRepository()), engagement
        )
        context = restored.query_for_planner()
        asset_keys = {a["canonical_key"] for a in context["assets"]}
        assert "https://pg.example.test" in asset_keys
        assert "pg.example.test" in asset_keys
        assert any(n["id"] == finding["id"] for n in context["investigation_nodes"])
        assert context["suggested_objective_ids"] == [SQLI]
        assert any(e["edge_type"] == "supports" for e in context["investigation_edges"])
        assert context["asset_relationships"]

        # Another engagement sees none of this graph.
        other_context = DualGraphActivator(
            DispatcherGraph(ExplorationGraphRepository()), other
        ).query_for_planner()
        assert other_context["assets"] == []
        assert other_context["investigation_nodes"] == []
        assert other_context["investigation_edges"] == []
    finally:
        _reset_connection_manager()
