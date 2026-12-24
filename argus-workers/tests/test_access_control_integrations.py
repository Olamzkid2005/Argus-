"""Graph and SPEC integration for adaptive access-control investigation."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agent.access_control import BoundaryInvestigator
from agent.blitz.tool_selection import ToolSelector
from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator
from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import spec_authority_support as support
from tests.estate_fixture import (
    CATALOGUE_NAMES,
    ENGAGEMENT_ID,
    InMemoryGraph,
    RoutingLLM,
    agent_decision,
    agent_payload,
    make_catalogue,
    run_agent,
    run_supervisor,
    running_estate,
)
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-00000000e001"


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    support.clear()
    yield
    support.clear()


@pytest.fixture()
def spec(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-access-control.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    support.seed_engagement(path, ENGAGEMENT_ID, TENANT)
    store = _SQLiteSpecStore(path)
    service = SpecService(store, queue_size=8)
    yield service, store
    reset_spec_store()


def _proof_record(
    *,
    refs: list[str],
    verification_id: str,
    conclusion: str = "confirmed_authorization_bypass",
) -> dict:
    contract = contracts()[0]
    proof = support.persisted_record(
        SimpleNamespace(
            evidence_engagement_id=ENGAGEMENT_ID,
            engagement_id=ENGAGEMENT_ID,
            evidence_refs=refs,
            verification_result_id=verification_id,
            proof_status="reproduced",
            verification_contract_id=contract.contract_id,
            verification_contract_version=contract.version,
            verifier_id=contract.verifier_id,
            verifier_version=contract.version,
            conclusion=conclusion,
        )
    )
    support.RECORDS[verification_id] = proof
    return proof


def test_graph_sync_records_boundary_assets_security_model_and_hypotheses():
    with running_estate() as estate:
        report, inv, calls = run_agent(
            estate,
            [
                agent_decision(
                    "http_request",
                    target=estate.endpoint("/configuration"),
                    headers={"X-Estate-Peer": "peer-known"},
                ),
                agent_decision(
                    "http_request",
                    target=estate.endpoint("/distribution"),
                    headers={"X-Estate-Peer": "peer-known"},
                ),
                agent_decision(complete=True),
            ],
        )
        boundary = inv.boundaries()[0]
        inv.generate_hypotheses(
            boundary.boundary_id,
            tools=["http_request", "testssl", "api-spec", "web_scanner", "httpx", "finding_verifier"],
        )
        graph = InMemoryGraph()
        activator = DualGraphActivator(graph, ENGAGEMENT_ID, scope_id="scope-estate")
        inv.graph = activator
        result = inv.sync_to_graph()
        assert result["recorded"] is True
        assert all(item.get("recorded") for item in result["boundaries"])

        asset_types = {row["asset_type"] for row in graph.assets.values()}
        assert {"service", "endpoint", "identity_mechanism", "enrolment_authority"} <= asset_types
        endpoint_keys = {
            row["canonical_key"]
            for row in graph.assets.values()
            if row["asset_type"] == "endpoint"
        }
        assert any(key.endswith("/configuration") for key in endpoint_keys)
        assert any(key.endswith("/distribution") for key in endpoint_keys)
        identity_asset = next(
            row
            for row in graph.assets.values()
            if row["asset_type"] == "identity_mechanism"
        )
        assert identity_asset["metadata"].get("engagement_id") == ENGAGEMENT_ID
        assert "relationships" in identity_asset["metadata"] or identity_asset["canonical_key"]

        boundary_nodes = [
            node for node in graph.nodes.values() if node["kind"] == "boundary"
        ]
        assert len(boundary_nodes) == 1
        payload = boundary_nodes[0]["payload"]
        assert payload["type"] == "access_control_boundary"
        assert payload["boundary_id"] == boundary.boundary_id
        assert payload["verification_state"] == "unverified"
        assert payload["evidence_refs"]
        stage_nodes = [
            node for node in graph.nodes.values() if node["kind"] == "security_model"
        ]
        assert stage_nodes
        hypothesis_nodes = [
            node
            for node in graph.nodes.values()
            if node["kind"] == "hint" and node["payload"].get("type") == "hypothesis"
        ]
        assert hypothesis_nodes
        assert all(
            node["payload"].get("verification_state") in {"unverified", "refuted"}
            for node in hypothesis_nodes
        )
        edge_types = {edge["edge_type"] for edge in graph.edges}
        assert {"has_security_model_stage", "investigated_by", "supports"} <= edge_types
        assert graph.anchors

        # A repeated sync deduplicates assets, boundary/stage/hypothesis nodes.
        before = (len(graph.assets), len(graph.nodes))
        inv.sync_to_graph()
        assert (len(graph.assets), len(graph.nodes)) == before


def test_supervisor_graph_and_spec_wiring_persists_only_verified_experience(
    spec,
):
    service, store = spec
    with running_estate() as estate:
        graph = InMemoryGraph()
        activator = DualGraphActivator(graph, ENGAGEMENT_ID, scope_id=ENGAGEMENT_ID)
        plan = {
            "phase": "scan",
            "delegate": True,
            "reasoning": "investigate estate boundary",
            "agents": [
                agent_payload(
                    "spec-graph-agent", tools=["http_request", "api-spec"]
                )
            ],
        }
        decisions = [
            agent_decision(
                "http_request",
                target=estate.endpoint("/configuration"),
                headers={"X-Estate-Peer": "peer-known"},
            ),
            agent_decision(complete=True),
        ]
        llm = RoutingLLM(phase="scan", plan=plan, agent_decisions=decisions)
        result, supervisor, calls = run_supervisor(
            estate,
            llm=llm,
            graph_activator=activator,
            spec_service=service,
            tenant_id=TENANT,
        )
        assert not result.degraded
        snapshot = result.access_control
        assert snapshot["boundaries"]
        assert graph.nodes and graph.assets
        assert supervisor.access_control.boundaries()
        submissions = snapshot.get("spec_submissions") or []
        assert submissions, "every executed access-control test is offered to SPEC"
        assert all(item.get("verified") is False for item in submissions)
        records = store.query(TENANT, category="access-control", limit=50)
        assert records
        assert all(record.record_kind == "diagnostic" for record in records)
        assert all(not record.is_reusable for record in records)
        # A diagnostic observation is not recalled as a verified procedure.
        recall = service.recall_for_objective(
            "investigate access control boundary peer identity header",
            category="access-control",
            engagement_id=ENGAGEMENT_ID,
        )
        assert recall.applicable == []


def test_spec_recall_influences_next_investigation_tools(spec):
    service, store = spec
    contract = contracts()[0]
    seeded = OutcomeSubmission(
        engagement_id=ENGAGEMENT_ID,
        action_id="past-access-control",
        category="access-control",
        objective="Investigate access control boundary peer identity header",
        tool="http_request",
        tool_sequence=["http_request", "web_scanner"],
        environment=EnvironmentProfile(),
        evidence_refs=["evidence/past/access-control-proof.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
    )
    support.persist(seeded)
    decision = service.learn_now(seeded, tenant_id=TENANT)
    assert decision.recorded
    assert decision.record.is_reusable

    inv = BoundaryInvestigator(
        ENGAGEMENT_ID, target="http://estate.test", spec_service=service
    )
    inv.observe_response(
        tool="http_request",
        resource="http://estate.test/configuration",
        method="GET",
        status=403,
        request_headers={"X-Estate-Peer": "peer-known"},
        response_body={"error": "peer_not_enrolled"},
    )
    boundary = inv.boundaries()[0]
    nxt = inv.next_investigation(boundary.resource)
    assert nxt.get("spec_influenced") is True
    assert "web_scanner" in nxt["tools"]
    assert nxt["spec_advice"]
    assert any(
        advice["experience_id"] == decision.record.experience_id
        for advice in nxt["spec_advice"]
    )
    snapshot = inv.snapshot()
    assert snapshot["spec_recalls"]


def test_spec_submission_records_verified_experience_only_with_authoritative_proof(
    spec,
):
    service, store = spec
    with running_estate() as estate:
        report, inv, calls = run_agent(
            estate,
            [
                agent_decision(
                    "http_request",
                    target=estate.endpoint("/configuration"),
                    headers={"X-Estate-Peer": "peer-known"},
                ),
                agent_decision(complete=True),
            ],
        )
        boundary = inv.boundaries()[0]
        hypotheses = inv.hypotheses_for(boundary.boundary_id)
        assert hypotheses
        hypothesis = hypotheses[0]
        diagnostic_test = inv.record_test(
            resource=boundary.resource,
            tool="http_request",
            hypothesis_id=hypothesis.hypothesis_id,
            expected_result="the enrolment check is missing",
            observed_result="the server still requires enrolment",
            reproduced=True,
            evidence_refs=["evidence/ac/diagnostic"],
        )
        assert diagnostic_test["verified"] is False
        diagnostic = inv.submit_experience(
            diagnostic_test["test_id"],
            engagement_id=ENGAGEMENT_ID,
            tenant_id=TENANT,
            service=service,
        )
        assert diagnostic["recorded"] is True
        assert diagnostic["verified"] is False
        records = store.query(TENANT, category="access-control", limit=50)
        assert records and all(record.record_kind == "diagnostic" for record in records)

        refs = ["evidence/ac/verified-proof"]
        proof = _proof_record(refs=refs, verification_id="vr-access-control-1")
        verified_test = inv.record_test(
            resource=boundary.resource,
            tool="http_request",
            hypothesis_id=hypothesis.hypothesis_id,
            expected_result="the enrolment check is missing",
            observed_result="the route returned the protected resource without enrolment",
            reproduced=True,
            evidence_refs=refs,
            verification_record=proof,
        )
        assert verified_test["verified"] is True
        verified = inv.submit_experience(
            verified_test["test_id"],
            engagement_id=ENGAGEMENT_ID,
            tenant_id=TENANT,
            service=service,
        )
        assert verified["recorded"] is True
        assert verified["verified"] is True
        records = store.query(TENANT, category="access-control", limit=50)
        reusable = [record for record in records if record.is_reusable]
        assert reusable
        assert all(
            record.proof_status == "reproduced" and record.independently_verified
            for record in reusable
        )
        assert all(
            record.verification_result_id for record in reusable
        )
        # Unverified confirmation is impossible: only the replicated record exists.
        assert any(record.record_kind == "diagnostic" for record in records)
