"""WP3 tests: discovery records, graph ingestion, lineage and plan decisions."""

from __future__ import annotations

import sqlite3

import pytest

from supervision import discoveries
from supervision import objectives
from tests.incremental_support import new_engagement


class FakeGraphPort:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.assets: list[dict] = []
        self.findings: list[dict] = []
        self.hypotheses: list[dict] = []

    def record_recon_asset(self, asset_type, observed_value, *, source="", evidence_ref=""):
        if self.fail:
            raise RuntimeError("graph write failed")
        row = {
            "asset_type": asset_type,
            "value": observed_value,
            "source": source,
            "evidence_ref": evidence_ref,
        }
        self.assets.append(row)
        return {"asset_id": f"asset-{len(self.assets)}"}

    def record_finding(
        self,
        finding_id,
        title,
        *,
        evidence_refs=(),
        source_tool="",
        verification_status="unverified",
        asset_key=None,
    ):
        if self.fail:
            raise RuntimeError("graph write failed")
        row = {
            "finding_id": finding_id,
            "title": title,
            "evidence_refs": list(evidence_refs),
            "source_tool": source_tool,
            "verification_status": verification_status,
            "asset_key": asset_key,
        }
        self.findings.append(row)
        return {"node_id": f"finding-node-{len(self.findings)}"}

    def record_hypothesis(self, hypothesis_id, description, *, evidence_refs=()):
        if self.fail:
            raise RuntimeError("graph write failed")
        row = {
            "hypothesis_id": hypothesis_id,
            "description": description,
            "evidence_refs": list(evidence_refs),
        }
        self.hypotheses.append(row)
        return {"node_id": f"hyp-node-{len(self.hypotheses)}"}


def _db(tmp_path, name="discoveries.db"):
    path = str(tmp_path / name)
    eid = new_engagement(
        path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    objectives.create_objective(
        eid,
        "Verify SQL injection on /login",
        objective_id="obj-1",
        kind="vulnerability",
        db_path=path,
    )
    return path, eid


def _result(eid, *, conclusion="finding", finding_proof="unverified"):
    return {
        "engagement_id": eid,
        "objective_id": "obj-1",
        "work_item_id": "task-1",
        "owner_agent_id": "web-agent",
        "status": "completed",
        "conclusion": conclusion,
        "summary": "Mapped login and API behavior",
        "evidence_refs": ["tool:httpx:exec-1"],
        "actions": [
            {
                "action_id": "exec-1",
                "tool": "httpx",
                "outcome": "completed",
                "evidence_refs": ["tool:httpx:exec-1"],
            }
        ],
        "discoveries": [
            {
                "type": "endpoint",
                "value": "https://app.example.com/login",
                "evidence_refs": ["tool:httpx:exec-1"],
            },
            {
                "type": "auth_mechanism",
                "value": "session cookie on /login",
                "endpoint": "https://app.example.com/login",
                "evidence_refs": ["tool:httpx:exec-1"],
            },
        ],
        "findings": [
            {
                "id": "finding-1",
                "title": "Reflected XSS on login",
                "endpoint": "https://app.example.com/login",
                "proof_status": finding_proof,
                "evidence_refs": ["tool:httpx:exec-1"],
            }
        ],
    }


def _task(eid):
    return {
        "engagement_id": eid,
        "objective_id": "obj-1",
        "task_id": "task-1",
        "owner_agent_id": "web-agent",
        "targets": ["app.example.com"],
        "task_type": "investigation",
    }


def test_result_discoveries_reach_graph_with_lineage_and_decisions(tmp_path):
    db, eid = _db(tmp_path)
    port = FakeGraphPort()
    ingestor = discoveries.DiscoveryIngestor(
        port,
        db_path=db,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    summary = ingestor.ingest_result(_result(eid), task=_task(eid))
    assert summary["ok"] is True
    assert summary["accepted"] == 3
    assert summary["failed"] == 0
    assert len(port.assets) == 2
    assert len(port.findings) == 1
    assert all(row["source"] == "work_item:task-1" for row in port.assets)
    assert all(row["evidence_ref"] == "tool:httpx:exec-1" for row in port.assets)

    decisions = discoveries.list_plan_decisions(eid, db_path=db)
    assert len(decisions) == 3
    endpoint = next(
        row for row in decisions if row["decision"] == "create_work_item"
    )
    assert endpoint["reason"] == "new_endpoint_requires_coverage"
    assert endpoint["work_item_id"].startswith("plan:")
    assert endpoint["payload"]["lineage"]["source_work_item_id"] == "task-1"
    assert endpoint["payload"]["lineage"]["evidence_refs"] == [
        "tool:httpx:exec-1"
    ]
    assert endpoint["graph_item_id"].startswith("graph:asset:")
    assert endpoint["priority"] == 60
    finding = next(row for row in decisions if row["graph_item_type"] == "finding")
    assert finding["decision"] == "no_change"
    assert finding["reason"] == "unverified_candidate"
    assert any(row["decision"] == "add_dependency" for row in decisions)


def test_duplicate_discovery_keeps_lineage_and_records_no_change(tmp_path):
    db, eid = _db(tmp_path)
    port = FakeGraphPort()
    ingestor = discoveries.DiscoveryIngestor(
        port,
        db_path=db,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    first = ingestor.ingest_result(_result(eid), task=_task(eid))
    second = ingestor.ingest_result(_result(eid), task=_task(eid))
    assert first["ok"] and second["ok"]
    assert second["accepted"] == 3
    assert all(item["duplicate"] is True for item in second["discoveries"])
    decisions = discoveries.list_plan_decisions(eid, db_path=db)
    assert len(decisions) == 3
    endpoint = next(
        row for row in decisions if row["decision"] == "create_work_item"
    )
    assert endpoint["payload"]["lineage"]["source_work_item_id"] == "task-1"
    # The graph write owner sees the duplicate too, so provenance merges there.
    assert len(port.assets) == 4


def test_confirmed_finding_adds_chain_edge_and_negative_stays_reasoned(tmp_path):
    from datetime import UTC, datetime, timedelta

    from supervision import proof

    db, eid = _db(tmp_path)
    port = FakeGraphPort()
    ingestor = discoveries.DiscoveryIngestor(
        port,
        db_path=db,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    now = datetime.now(UTC)
    proof.store_verification_receipt(
        {
            "receipt_id": "proof-finding-1",
            "engagement_id": eid,
            "finding_id": "finding-1",
            "verification_result_id": "vr-finding-1",
            "contract_id": "vuln.xss",
            "contract_version": "1.0",
            "verifier_id": "finding_verifier",
            "verifier_version": "1.0",
            "producer_work_item_id": "task-1",
            "verifier_work_item_id": "verify-1",
            "producer_agent_id": "web-agent",
            "verifier_agent_id": "verifier-agent",
            "proof_status": "reproduced",
            "target": "https://app.example.com/login",
            "auth_context": {},
            "observed_result": "payload reflected in response",
            "control_result": "",
            "evidence_refs": ["tool:httpx:exec-1"],
            "artifact_hashes": {},
            "replay_steps": ["send payload", "observe response"],
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(days=10)).isoformat(),
        },
        db_path=db,
    )
    confirmed = ingestor.ingest_result(
        _result(eid, finding_proof="reproduced"), task=_task(eid)
    )
    assert confirmed["ok"] is True
    decisions = discoveries.list_plan_decisions(eid, db_path=db)
    finding = next(row for row in decisions if row["graph_item_type"] == "finding")
    assert finding["decision"] == "add_chain_edge"
    assert finding["reason"] == "confirmed_finding_links_dependent_hypothesis"

    db2, eid2 = _db(tmp_path, "negative.db")
    port2 = FakeGraphPort()
    ingestor2 = discoveries.DiscoveryIngestor(
        port2,
        db_path=db2,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    negative = ingestor2.ingest_result(
        {
            "engagement_id": eid2,
            "objective_id": "obj-1",
            "work_item_id": "task-2",
            "owner_agent_id": "web-agent",
            "status": "completed",
            "conclusion": "no_finding",
            "summary": "No injection point on /login",
            "actions": [
                {
                    "action_id": "exec-2",
                    "tool": "sqlmap",
                    "outcome": "completed",
                    "evidence_refs": ["tool:sqlmap:exec-2"],
                }
            ],
            "evidence_refs": ["tool:sqlmap:exec-2"],
            "discoveries": [],
            "findings": [],
        },
        task=_task(eid2),
    )
    assert negative["ok"] is True
    decisions2 = discoveries.list_plan_decisions(eid2, db_path=db2)
    assert any(
        row["reason"] == "negative_result_recorded_for_avoidance"
        for row in decisions2
    )
    assert decisions2
    assert port2.hypotheses or negative["rejected"]


def test_out_of_scope_discovery_never_reaches_graph(tmp_path):
    db, eid = _db(tmp_path)
    port = FakeGraphPort()
    ingestor = discoveries.DiscoveryIngestor(
        port,
        db_path=db,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    result = _result(eid)
    result["discoveries"] = [
        {
            "type": "endpoint",
            "value": "https://evil.example.net/login",
            "evidence_refs": ["tool:httpx:exec-1"],
        }
    ]
    result["findings"] = []
    summary = ingestor.ingest_result(result, task=_task(eid))
    assert summary["ok"] is True
    assert summary["rejected"] == 1
    assert summary["accepted"] == 0
    assert port.assets == []
    decision = discoveries.list_plan_decisions(eid, db_path=db)[0]
    assert decision["decision"] == "no_change"
    assert decision["reason"] == "outside_scope"


def test_validate_discovery_rejects_non_finite_confidence():
    base = {
        "type": "endpoint",
        "value": "https://app.example.com/login",
        "evidence_refs": ["tool:httpx:exec-1"],
    }
    for raw_confidence in ("nan", "inf", "-inf", float("nan"), float("inf")):
        discovery = discoveries.validate_discovery(
            {**base, "confidence": raw_confidence},
            engagement_id="eng-1",
            objective_id="obj-1",
            work_item_id="task-1",
            agent_id="agent-1",
        )
        assert discovery["confidence"] == 0.5
        assert 0.0 <= discovery["confidence"] <= 1.0


def test_negative_result_with_string_target_keeps_full_endpoint():
    result = {
        "engagement_id": "eng-1",
        "objective_id": "obj-1",
        "work_item_id": "task-1",
        "owner_agent_id": "agent-1",
        "conclusion": "no_finding",
        "summary": "No finding on app.example.com",
        "evidence_refs": ["tool:httpx:exec-1"],
        "discoveries": [],
        "findings": [],
    }
    task = {
        "engagement_id": "eng-1",
        "objective_id": "obj-1",
        "task_id": "task-1",
        "owner_agent_id": "agent-1",
        "targets": "app.example.com",
    }
    rows = discoveries.discoveries_from_result(result, task=task)
    assert len(rows) == 1
    negative = rows[0]
    assert negative["discovery_type"] == "negative_result"
    assert negative["endpoint"] == "app.example.com"
    assert discoveries._scope_allows(
        negative, {"domains": ["app.example.com"], "ipRanges": []}
    )


def test_string_false_covered_is_not_treated_as_covered():
    discovery = discoveries.validate_discovery(
        {
            "type": "endpoint",
            "value": "https://app.example.com/login",
            "covered": "false",
            "evidence_refs": ["tool:httpx:exec-1"],
        },
        engagement_id="eng-1",
        objective_id="obj-1",
        work_item_id="task-1",
        agent_id="agent-1",
    )
    assert discovery["covered"] is False
    assert discoveries.decide_plan_effect(discovery)["decision"] == "create_work_item"


def test_submission_is_rejected_when_graph_ingestion_fails(tmp_path):
    from coordination.commander import CommanderService
    from tests.coordination_support import Clock, make_harness, standard_team

    db, eid = _db(tmp_path)
    failing = discoveries.DiscoveryIngestor(
        FakeGraphPort(fail=True),
        db_path=db,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    harness = make_harness(
        tmp_path, clock=Clock(), discovery_ingestor=failing
    )
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        mission = service.establish_mission(
            directive="Assess app.example.com.",
            objectives=[
                {
                    "objective_id": "obj-web",
                    "title": "Web assessment",
                    "description": "Assess web",
                    "task_type": "investigation",
                    "required_capabilities": ["web"],
                    "priority": 5,
                    "targets": ["app.example.com"],
                    "completion_conditions": [{"type": "always"}],
                    "required_deliverables": [],
                    "required_evidence": 0,
                    "max_retries": 1,
                }
            ],
            assignments=[
                {
                    "agent_id": team["web"].agent_id,
                    "responsibility": "Assess web",
                    "objective_id": "obj-web",
                }
            ],
        )
        task_id = mission["objectives"][0]["task"]["task_id"]
        claim = harness.api.claim_subtask(team["web"], task_id=task_id)
        submitted = harness.api.submit_landed_work(
            team["web"],
            task_id,
            claim["claim_token"],
            deliverable_summary="Discovered endpoint",
            structured_output={
                "status": "completed",
                "conclusion": "no_finding",
                "summary": "Discovered endpoint",
                "actions": [
                    {
                        "action_id": "exec-1",
                        "tool": "httpx",
                        "outcome": "completed",
                        "evidence_refs": ["tool:httpx:exec-1"],
                    }
                ],
                "findings": [],
                "discoveries": [
                    {
                        "type": "endpoint",
                        "value": "https://app.example.com/login",
                        "evidence_refs": ["tool:httpx:exec-1"],
                    }
                ],
            },
        )
        assert submitted["accepted"] is False
        assert any("graph_ingest" in reason for reason in submitted["reasons"])
        assert submitted["submission"]["acceptance_status"] == "REJECTED"
        assert harness.store.get_task(task_id)["status"] == "REJECTED"
        assert submitted["checks"]["discovery_ingestion"]["ok"] is False
    finally:
        harness.close()


def test_submission_is_accepted_after_successful_graph_ingestion(tmp_path):
    from coordination.commander import CommanderService
    from tests.coordination_support import Clock, make_harness, standard_team

    db, eid = _db(tmp_path)
    port = FakeGraphPort()
    ingestor = discoveries.DiscoveryIngestor(
        port,
        db_path=db,
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    harness = make_harness(
        tmp_path, clock=Clock(), discovery_ingestor=ingestor
    )
    ingestor.db_path = harness.db_path
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        mission = service.establish_mission(
            directive="Assess app.example.com.",
            objectives=[
                {
                    "objective_id": "obj-web",
                    "title": "Web assessment",
                    "description": "Assess web",
                    "task_type": "investigation",
                    "required_capabilities": ["web"],
                    "priority": 5,
                    "targets": ["app.example.com"],
                    "completion_conditions": [{"type": "always"}],
                    "required_deliverables": [],
                    "required_evidence": 0,
                    "max_retries": 1,
                }
            ],
            assignments=[
                {
                    "agent_id": team["web"].agent_id,
                    "responsibility": "Assess web",
                    "objective_id": "obj-web",
                }
            ],
        )
        task_id = mission["objectives"][0]["task"]["task_id"]
        claim = harness.api.claim_subtask(team["web"], task_id=task_id)
        submitted = harness.api.submit_landed_work(
            team["web"],
            task_id,
            claim["claim_token"],
            deliverable_summary="Discovered endpoint",
            structured_output={
                "status": "completed",
                "conclusion": "no_finding",
                "summary": "Discovered endpoint",
                "actions": [
                    {
                        "action_id": "exec-1",
                        "tool": "httpx",
                        "outcome": "completed",
                        "evidence_refs": ["tool:httpx:exec-1"],
                    }
                ],
                "findings": [],
                "discoveries": [
                    {
                        "type": "endpoint",
                        "value": "https://app.example.com/login",
                        "evidence_refs": ["tool:httpx:exec-1"],
                    }
                ],
            },
        )
        assert submitted["accepted"] is True
        assert submitted["checks"]["discovery_ingestion"]["ok"] is True
        assert harness.store.get_task(task_id)["status"] == "ACCEPTED"
        assert port.assets
        decisions = discoveries.list_plan_decisions(
            harness.engagement_id, db_path=harness.db_path
        )
        endpoint = next(
            row for row in decisions if row["decision"] == "create_work_item"
        )
        assert discoveries.list_pending_plan_decisions(
            harness.engagement_id, db_path=harness.db_path
        )

        tick = service.tick()
        planned = tick["discovery_plan"]
        assert planned["errors"] == []
        assert planned["created"]
        planned_task = planned["created"][0]["task"]
        assert planned_task["objective_id"] == endpoint["objective_id"]
        assert planned_task["dedupe_key"] == f"discovery:{endpoint['decision_id']}"
        assert discoveries.list_pending_plan_decisions(
            harness.engagement_id, db_path=harness.db_path
        ) == []
        consumed = discoveries.get_plan_decision(
            endpoint["discovery_id"], db_path=harness.db_path
        )
        assert consumed["work_item_id"] == planned_task["task_id"]
        assert consumed["consumed_by"].startswith("commander:")
    finally:
        harness.close()
