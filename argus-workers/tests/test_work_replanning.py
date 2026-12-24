"""WP2 tests: failures become attempt records, replan requests, alternatives or blockers.

The tests exercise the shared durable replanning service and the four creation
paths: commander tick, Blitz, delegation and free-form swarm/agent results.
"""

from __future__ import annotations

import json
import sqlite3

import pytest

from supervision import contract as work_contract
from supervision import objectives, replanning
from supervision.objectives import update_objective_status
from tests.incremental_support import new_engagement


def _new_db(tmp_path, name="replan.db"):
    path = str(tmp_path / name)
    engagement_id = new_engagement(
        path,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    objectives.create_objective(
        engagement_id,
        "Verify SQL injection on /login",
        objective_id="obj-1",
        kind="vulnerability",
        db_path=path,
    )
    return path, engagement_id


def _status(db_path: str, engagement_id: str, objective_id: str) -> str:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT status FROM investigation_objectives WHERE id = ? AND engagement_id = ?",
            (objective_id, engagement_id),
        ).fetchone()
        return str(row[0]) if row else ""
    finally:
        conn.close()


def _approach(**overrides):
    payload = {
        "hypothesis": "SQL injection on /login",
        "objective": "obj-1",
        "tool": "sqlmap",
        "input_class": "query_parameters",
        "endpoint": "https://app.example.com/login",
        "parameter": "id",
        "auth_context": "default",
        "target": "app.example.com",
        "work_item_id": "work-1",
    }
    payload.update(overrides)
    payload["fingerprint"] = work_contract.approach_fingerprint(payload)
    return payload


def _record(db_path, engagement_id, *, attempt_limit=None, occurrence="occ-1", **overrides):
    values = {
        "engagement_id": engagement_id,
        "objective_id": "obj-1",
        "work_item_id": "work-1",
        "agent_id": "agent-1",
        "outcome": "failed",
        "failure_class": "tool_error",
        "reason": "tool crashed with a connection reset",
        "observed_result": "tool crashed with a connection reset",
        "hypothesis": "SQL injection on /login",
        "expected_signal": "SQL error or a clean negative",
        "technique_fingerprint": _approach(),
        "evidence_refs": ["tool:sqlmap:exec-1"],
        "source": "test",
        "occurrence_key": occurrence,
        "attempt_limit": attempt_limit,
        "db_path": db_path,
    }
    values.update(overrides)
    return replanning.record_failure_and_replan(**values)


def test_failure_records_attempt_request_and_needs_replan_with_dedupe(tmp_path):
    db, eid = _new_db(tmp_path)
    first = _record(db, eid)
    assert first["created"] is True
    assert first["attempt"]["outcome"] == "failed"
    assert first["request"]["status"] == "open"
    assert first["request"]["objective_id"] == "obj-1"
    assert first["request"]["attempt_id"] == first["attempt"]["attempt_id"]
    assert _status(db, eid, "obj-1") == "needs_replan"
    assert len(replanning.list_attempts(eid, db_path=db)) == 1
    assert len(replanning.list_replan_requests(eid, db_path=db)) == 1

    duplicate = _record(db, eid)
    assert duplicate["created"] is False
    assert duplicate["attempt"]["attempt_id"] == first["attempt"]["attempt_id"]
    assert duplicate["request"]["request_id"] == first["request"]["request_id"]
    assert len(replanning.list_attempts(eid, db_path=db)) == 1
    assert len(replanning.list_replan_requests(eid, db_path=db)) == 1


def test_duplicate_occurrence_after_limit_preserves_limit_reached(tmp_path):
    db, eid = _new_db(tmp_path)
    first = _record(db, eid, attempt_limit=1, occurrence="limit-occ")
    assert first["created"] is True
    assert first["limit_reached"] is True
    assert first["request"]["status"] == "limit_reached"

    duplicate = _record(db, eid, attempt_limit=1, occurrence="limit-occ")
    assert duplicate["created"] is False
    assert duplicate["limit_reached"] is True
    assert duplicate["request"]["request_id"] == first["request"]["request_id"]
    assert len(replanning.list_attempts(eid, db_path=db)) == 1
    assert len(replanning.list_replan_requests(eid, db_path=db)) == 1


def test_alternative_approach_cannot_reuse_failed_work_item_id(tmp_path):
    db, eid = _new_db(tmp_path)
    recorded = _record(db, eid)
    request_id = recorded["request"]["request_id"]
    changed_tool = _approach(
        work_item_id="work-1",
        tool="commix",
        input_class="json_body",
        endpoint="https://app.example.com/api/login",
        parameter="username",
        auth_context="fresh_session",
    )
    with pytest.raises(replanning.ReplanningError, match="new work item"):
        replanning.resolve_replan_request(
            request_id,
            alternative_work_item_id="work-1",
            alternative_approach=changed_tool,
            db_path=db,
        )
    assert replanning.get_replan_request(request_id, db_path=db)["status"] == "open"


def test_missing_request_row_for_existing_attempt_is_recreated(tmp_path):
    db, eid = _new_db(tmp_path)
    first = _record(db, eid)
    assert first["created"] is True
    conn = sqlite3.connect(db)
    try:
        conn.execute("DELETE FROM work_replan_requests")
        conn.commit()
    finally:
        conn.close()

    second = _record(db, eid)
    assert second["created"] is True
    assert second["attempt"]["attempt_id"] == first["attempt"]["attempt_id"]
    attempts = replanning.list_attempts(eid, db_path=db)
    requests = replanning.list_replan_requests(eid, db_path=db)
    assert len(attempts) == 1
    assert len(requests) == 1
    assert requests[0]["attempt_id"] == attempts[0]["attempt_id"]


def test_resolution_accepts_material_change_and_rejects_same_fingerprint(tmp_path):
    db, eid = _new_db(tmp_path)
    recorded = _record(db, eid)
    request_id = recorded["request"]["request_id"]

    same = _approach(work_item_id="work-2")
    with pytest.raises(replanning.ReplanningError, match="not materially different|repeats"):
        replanning.resolve_replan_request(
            request_id,
            alternative_work_item_id="work-2",
            alternative_approach=same,
            db_path=db,
        )
    assert replanning.get_replan_request(request_id, db_path=db)["status"] == "open"

    changed_tool = _approach(
        work_item_id="work-2",
        tool="commix",
        input_class="json_body",
        endpoint="https://app.example.com/api/login",
        parameter="username",
        auth_context="fresh_session",
    )
    resolved = replanning.resolve_replan_request(
        request_id,
        alternative_work_item_id="work-2",
        alternative_approach=changed_tool,
        resolution_note="use commix on the JSON login endpoint naming failed attempt",
        db_path=db,
    )
    assert resolved["request"]["status"] == "resolved"
    assert resolved["request"]["decision"] == "alternative"
    assert resolved["request"]["next_work_item_id"] == "work-2"
    assert resolved["request"]["alternative_fingerprint"] == changed_tool["fingerprint"]
    attempts = replanning.list_attempts(eid, db_path=db)
    assert attempts[0]["next_work_item_id"] == "work-2"
    assert attempts[0]["replan_request_id"] == request_id


def test_blocker_must_be_valid_and_limit_keeps_partial_without_blocker(tmp_path):
    db, eid = _new_db(tmp_path)
    recorded = _record(db, eid)
    request_id = recorded["request"]["request_id"]
    invalid = {
        "code": "target_unavailable",
        "summary": "login service is down",
        "observed_evidence": "503 for every request",
        "evidence_refs": ["tool:httpx:exec-2"],
        "unblock_condition": "",
    }
    with pytest.raises(replanning.ReplanningError, match="invalid blocker"):
        replanning.resolve_replan_request(
            request_id, blocker=invalid, db_path=db
        )
    assert replanning.get_replan_request(request_id, db_path=db)["status"] == "open"

    valid = dict(invalid, unblock_condition="login endpoint responds again")
    blocked = replanning.resolve_replan_request(
        request_id, blocker=valid, db_path=db
    )
    assert blocked["request"]["status"] == "blocked"
    assert blocked["request"]["decision"] == "blocker"
    assert blocked["blocker"]["blocker_id"]
    assert _status(db, eid, "obj-1") == "blocked"

    # Attempt limit without a valid blocker -> partially_completed.
    db2, eid2 = _new_db(tmp_path, "limit.db")
    first = _record(db2, eid2, attempt_limit=2, occurrence="one")
    assert first["limit_reached"] is False
    second = _record(db2, eid2, attempt_limit=2, occurrence="two")
    assert second["limit_reached"] is True
    assert second["request"]["status"] == "limit_reached"
    assert second["request"]["decision"] == "partial"
    assert _status(db2, eid2, "obj-1") == "partially_completed"


def test_limit_with_existing_valid_blocker_blocks_instead_of_partial(tmp_path):
    db, eid = _new_db(tmp_path)
    replanning.create_blocker_record(
        engagement_id=eid,
        objective_id="obj-1",
        work_item_id="work-1",
        agent_id="agent-1",
        code="target_unavailable",
        summary="login service is down",
        observed_evidence="503 for every request",
        evidence_refs=["tool:httpx:exec-2"],
        unblock_condition="login endpoint responds again",
        db_path=db,
    )
    _record(db, eid, attempt_limit=2, occurrence="one")
    second = _record(db, eid, attempt_limit=2, occurrence="two")
    assert second["limit_reached"] is True
    assert second["request"]["status"] == "blocked"
    assert second["request"]["decision"] == "blocker"
    assert _status(db, eid, "obj-1") == "blocked"


def test_accepted_work_that_settles_objective_prevents_needs_replan(tmp_path):
    db, eid = _new_db(tmp_path)
    update_objective_status(
        eid, "obj-1", "in_progress", reason="work started", db_path=db
    )
    update_objective_status(
        eid,
        "obj-1",
        "satisfied",
        evidence_refs=["tool:httpx:exec-accepted"],
        reason="accepted work settled this objective",
        db_path=db,
    )
    _record(db, eid)
    assert _status(db, eid, "obj-1") == "satisfied"


def test_contract_rejects_attempt_without_replan_or_blocker():
    raw = {
        "attempt_id": "attempt-1",
        "engagement_id": "e-1",
        "objective_id": "obj-1",
        "work_item_id": "w-1",
        "agent_id": "a-1",
        "attempt_number": 1,
        "outcome": "failed",
        "technique_fingerprint": _approach(),
        "hypothesis": "SQLi",
        "expected_signal": "SQL error",
        "observed_result": "connection reset",
        "failure_class": "tool_error",
        "evidence_refs": ["tool:sqlmap:1"],
        "next_work_item_id": "",
        "blocker_id": "",
        "replan_request_id": "",
    }
    with pytest.raises(work_contract.ContractViolation):
        work_contract.validate_attempt(raw)
    raw["replan_request_id"] = "replan-1"
    work_contract.validate_attempt(raw)


# ── commander tick ───────────────────────────────────────────────────────


def _mission(harness, service, team, *, task_type="investigation", max_retries=1):
    mission = service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[
            {
                "objective_id": "obj-web",
                "title": "Web assessment",
                "description": "Assess web",
                "task_type": task_type,
                "required_capabilities": ["web"],
                "priority": 5,
                "targets": ["app.example.com"],
                "completion_conditions": [{"type": "always"}],
                "required_deliverables": [],
                "required_evidence": 0,
                "max_retries": max_retries,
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
    return mission["objectives"][0]["task"]["task_id"]


def test_commander_tick_turns_failed_task_into_one_distinct_alternative(tmp_path):
    from coordination.commander import CommanderService
    from tests.coordination_support import Clock, make_harness, standard_team

    harness = make_harness(tmp_path, clock=Clock())
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        task_id = _mission(
            harness, service, team, task_type="investigation", max_retries=0
        )
        claimed = harness.api.claim_subtask(team["web"], task_id=task_id)
        assert claimed is not None
        harness.advance(10000)
        recovered = harness.api.recover_expired_leases(team["commander"])
        assert any(row.get("task_id") == task_id for row in recovered)
        assert harness.store.get_task(task_id)["status"] == "FAILED"

        tick = service.tick()
        requests = replanning.list_replan_requests(
            harness.engagement_id, db_path=harness.db_path
        )
        attempts = replanning.list_attempts(
            harness.engagement_id, db_path=harness.db_path
        )
        assert len(attempts) == 1
        assert len(requests) == 1
        assert requests[0]["status"] == "resolved"
        assert requests[0]["decision"] == "alternative"
        assert requests[0]["source"] == "commander_tick"
        assert requests[0]["next_work_item_id"]
        assert requests[0]["next_work_item_id"] != task_id
        alternative = harness.store.get_task(requests[0]["next_work_item_id"])
        assert alternative is not None
        assert alternative["objective_id"] == "obj-web"
        assert alternative["status"] == "READY"
        assert requests[0]["attempt_id"] in alternative["description"]
        assert alternative["title"].startswith("Alternative")
        assert tick["replanned"] is True

        # The same failed technique cannot retry as an alternative.
        failed_attempt = replanning.list_attempts(
            harness.engagement_id, objective_id="obj-web", db_path=harness.db_path
        )[0]
        failed_approach = dict(failed_attempt["technique_fingerprint"])
        with pytest.raises(work_contract.ContractViolation):
            work_contract.validate_alternative_approach(
                failed_approach,
                [failed_approach],
                failed_attempt=failed_approach,
            )
    finally:
        harness.close()


def test_commander_rejected_verification_creates_new_verification_approach(tmp_path):
    from coordination.commander import CommanderService
    from tests.coordination_support import Clock, make_harness, standard_team

    harness = make_harness(tmp_path, clock=Clock())
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        task_id = _mission(
            harness, service, team, task_type="verification", max_retries=1
        )
        claimed = harness.api.claim_subtask(team["web"], task_id=task_id)
        rejected = harness.api.submit_landed_work(
            team["web"],
            task_id,
            claimed["claim_token"],
            deliverable_summary="Done",
            structured_output={"status": "completed", "summary": "no evidence"},
        )
        assert rejected["accepted"] is False
        harness.advance(5)
        service.tick()
        requests = replanning.list_replan_requests(
            harness.engagement_id, db_path=harness.db_path
        )
        assert len(requests) == 1
        assert requests[0]["failure_class"] == "rejected"
        assert requests[0]["status"] == "resolved"
        alternative = harness.store.get_task(requests[0]["next_work_item_id"])
        assert alternative["task_type"] == "verification"
        assert alternative["title"].startswith("Alternative verification")
        assert requests[0]["attempt_id"] in alternative["description"]
        assert "browser_replay" in alternative["description"]
    finally:
        harness.close()


def test_worker_rejection_then_commander_tick_creates_one_request_and_alternative(tmp_path):
    from coordination.commander import CommanderService
    from coordination.worker_loop import AutonomousAgent, ExecutorResult
    from tests.coordination_support import Clock, make_harness, standard_team

    harness = make_harness(tmp_path, clock=Clock())
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        task_id = _mission(harness, service, team)

        def rejecting_executor(ctx, claimed):
            return ExecutorResult(
                deliverable_summary="no action evidence",
                structured_output={
                    "status": "completed",
                    "conclusion": "no_finding",
                    "summary": "no action evidence",
                    "actions": [],
                    "findings": [],
                },
            )

        outcome = AutonomousAgent(
            harness.api, team["web"], rejecting_executor
        ).run_once()
        assert outcome["outcome"] in {"rejected", "contract_rejected"}
        harness.advance(5)
        service.tick()
        requests = replanning.list_replan_requests(
            harness.engagement_id, db_path=harness.db_path
        )
        attempts = replanning.list_attempts(
            harness.engagement_id, db_path=harness.db_path
        )
        assert len(attempts) == 1
        assert len(requests) == 1
        assert requests[0]["failure_class"] == "rejected"
        assert requests[0]["status"] == "resolved"
        assert requests[0]["next_work_item_id"]
        assert requests[0]["next_work_item_id"] != task_id
    finally:
        harness.close()


def test_commander_discovery_reprioritise_is_not_a_replan(tmp_path):
    from coordination.commander import CommanderService
    from tests.coordination_support import Clock, make_harness, standard_team

    harness = make_harness(tmp_path, clock=Clock())
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        _mission(harness, service, team)
        harness.add_finding(endpoint="https://app.example.com/api/admin")
        harness.advance(5)
        tick = service.tick()
        assert tick["replanned"] is False
        assert replanning.list_replan_requests(
            harness.engagement_id, db_path=harness.db_path
        ) == []
    finally:
        harness.close()


# ── Blitz ────────────────────────────────────────────────────────────────


def _blitz_fixture(tmp_path):
    from agent.blitz.models import (
        BlitzAgentReport,
        BlitzAgentSpec,
        BlitzPhaseResult,
        BlitzPlan,
    )
    from tests.test_blitz_governor import (
        HandlerLLM,
        make_supervisor,
    )

    db = str(tmp_path / "blitz.db")
    supervisor = make_supervisor(
        HandlerLLM(lambda system, user: {}),
        lambda *args: None,
    )
    supervisor.replan_db_path = db
    spec = BlitzAgentSpec(
        id="old",
        role="SQLi Specialist",
        objective="Probe login with sqlmap",
        instructions="Probe login with sqlmap",
        tools=("sqlmap",),
    )
    report = BlitzAgentReport(
        agent_id="old",
        role="SQLi Specialist",
        phase="scan",
        objective=spec.objective,
        status="timeout",
        errors=["agent timed out after budget"],
        objective_id="obj-blitz",
        work_item_id="old",
    )
    return db, supervisor, spec, report, BlitzPhaseResult(
        phase="scan", engagement_id="ENG-GOV"
    ), BlitzAgentSpec, BlitzPlan, BlitzAgentReport


@pytest.mark.parametrize("mode", ["distinct", "same", "blocker"])
def test_blitz_failure_records_request_and_alternatives_or_blocker(tmp_path, mode):
    db, supervisor, spec, report, result, AgentSpec, BlitzPlan, Report = (
        _blitz_fixture(tmp_path)
    )

    new_spec = AgentSpec(
        id="new",
        role="SQLi Specialist",
        objective="Probe login with commix on a JSON body",
        instructions="Probe login with commix",
        tools=("commix",),
    )
    if mode == "distinct":
        plan = BlitzPlan(
            phase="scan",
            delegate=True,
            reasoning="switch tool and input class",
            agents=(new_spec,),
            wave=1,
        )
    elif mode == "same":
        plan = BlitzPlan(
            phase="scan",
            delegate=True,
            reasoning="retry the same thing",
            agents=(
                AgentSpec(
                    id="new",
                    role=spec.role,
                    objective=spec.objective,
                    instructions=spec.instructions,
                    tools=spec.tools,
                ),
            ),
            wave=1,
        )
    else:
        plan = BlitzPlan(
            phase="scan",
            delegate=False,
            reasoning="no viable alternative",
            agents=(),
            wave=1,
        )

    class FakePlanner:
        def replan_wave(self, *args, **kwargs):
            return plan

    supervisor._planner = FakePlanner()
    pending: dict = {}
    accepted = supervisor._maybe_replan(
        result,
        supervisor._context(),
        [report],
        0,
        {"old"},
        {"old": spec},
        pending,
    )
    requests = replanning.list_replan_requests("ENG-GOV", db_path=db)
    attempts = replanning.list_attempts("ENG-GOV", db_path=db)
    assert len(attempts) == 1
    assert len(requests) == 1
    assert attempts[0]["outcome"] == "timeout"
    assert attempts[0]["technique_fingerprint"]["tool"] == "sqlmap"

    if mode == "distinct":
        assert accepted is not None
        assert [item.id for item in accepted.agents] == ["new"]
        assert requests[0]["status"] == "resolved"
        assert requests[0]["decision"] == "alternative"
        assert requests[0]["next_work_item_id"] == "new"
        assert (
            requests[0]["alternative_fingerprint"]
            != requests[0]["failed_fingerprint"]
        )
        assert result.replans[-1]["status"] == "accepted"
        assert attempts[0]["attempt_id"] in accepted.agents[0].instructions
        assert requests[0]["request_id"] in accepted.agents[0].instructions
    elif mode == "same":
        assert accepted is None
        assert requests[0]["status"] == "open"
        assert result.replans[-1]["status"] == "rejected"
        assert "not materially different" in " ".join(result.errors)
    else:
        assert accepted is None
        assert requests[0]["status"] == "blocked"
        assert requests[0]["decision"] == "blocker"
        assert requests[0]["blocker_id"]
        assert replanning.list_blockers("ENG-GOV", db_path=db)


def test_blitz_attempt_limit_reports_partial_not_blocked(tmp_path):
    db, supervisor, spec, report, result, AgentSpec, BlitzPlan, _Report = (
        _blitz_fixture(tmp_path)
    )
    supervisor.attempt_limit = 1
    new_spec = AgentSpec(
        id="new",
        role="SQLi Specialist",
        objective="Probe login with commix on a JSON body",
        instructions="Probe login with commix",
        tools=("commix",),
    )
    plan = BlitzPlan(
        phase="scan",
        delegate=True,
        reasoning="switch tool",
        agents=(new_spec,),
        wave=1,
    )

    class FakePlanner:
        def replan_wave(self, *args, **kwargs):
            return plan

    supervisor._planner = FakePlanner()
    accepted = supervisor._maybe_replan(
        result,
        supervisor._context(),
        [report],
        0,
        {"old"},
        {"old": spec},
        {},
    )
    assert accepted is None
    request = replanning.list_replan_requests("ENG-GOV", db_path=db)[0]
    assert request["status"] == "limit_reached"
    assert request["decision"] == "partial"
    assert result.replans[-1]["status"] == "limit_reached"
    assert result.replans[-1]["decision"] == "partial"
    assert not replanning.list_blockers("ENG-GOV", db_path=db)


# ── delegation ───────────────────────────────────────────────────────────


class _FakeDelegationStore:
    def __init__(self, task_id, rows):
        self.task_id = task_id
        self.rows = [dict(row) for row in rows]
        self.next_id = 1

    def find_subtasks(self, task_id):
        assert task_id == self.task_id
        return [dict(row) for row in self.rows]

    def apply_plan(self, task_id, items, **kwargs):
        assert task_id == self.task_id
        existing = {str(row["id"]): row for row in self.rows}
        updated = []
        for item in items:
            if item.id is None or item.id not in existing:
                row = {
                    "id": f"alt-{self.next_id}",
                    "task_id": task_id,
                    "title": item.title,
                    "description": item.description,
                    "status": item.status,
                    "depends_on": list(item.depends_on),
                    "tool": item.tool,
                    "arguments": dict(item.arguments or {}),
                    "work_kind": item.work_kind,
                    "objective_id": "obj-1",
                    "engagement_id": "eng-delegate",
                }
                self.next_id += 1
                updated.append(row)
            else:
                row = dict(existing[item.id])
                row.update(
                    {
                        "title": item.title,
                        "description": item.description,
                        "status": item.status,
                        "tool": item.tool,
                        "arguments": dict(item.arguments or {}),
                        "work_kind": item.work_kind,
                    }
                )
                updated.append(row)
        self.rows = updated
        return {"subtasks": [dict(row) for row in updated], "applied": True}


class _BrokenRefiner:
    def refine_after(self, *args, **kwargs):
        raise RuntimeError("refiner unavailable")


def test_delegation_failed_subtask_gets_fallback_even_when_refiner_fails(tmp_path):
    from agent.delegation.worker import TaskWorker

    db = str(tmp_path / "delegation.db")
    eid = new_engagement(
        db,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    objectives.create_objective(
        eid,
        "Verify SQL injection on /login",
        objective_id="obj-1",
        kind="vulnerability",
        db_path=db,
    )
    task_id = "task-1"
    failed = {
        "id": "sub-1",
        "task_id": task_id,
        "title": "Probe SQL injection",
        "description": "Probe SQL injection on the login endpoint",
        "status": "FINISHED",
        "objective_id": "obj-1",
        "engagement_id": eid,
        "tool": "sqlmap",
        "arguments": {
            "target": "https://app.example.com",
            "endpoint": "https://app.example.com/login",
            "parameter": "id",
            "input_class": "query_parameters",
        },
        "work_kind": "specialist",
        "retry_count": 0,
    }
    task = {
        "id": task_id,
        "objective_id": "obj-1",
        "engagement_id": eid,
        "objective": "Verify SQL injection on /login",
    }
    store = _FakeDelegationStore(task_id, [failed])
    worker = TaskWorker(
        store,
        executor=lambda request: {},
        refiner=_BrokenRefiner(),
        replan_db_path=db,
    )
    outcome = worker._failed_step_outcome(task, task_id, failed, "sqlmap crashed")
    assert outcome["status"] == "failed"
    assert outcome.get("alternative_work_item_id")
    request = replanning.get_replan_request(
        outcome["replan_request_id"], db_path=db
    )
    assert request["status"] == "resolved"
    assert request["decision"] == "alternative"
    assert request["next_work_item_id"] == outcome["alternative_work_item_id"]
    assert request["source"] == "delegation"
    rows = store.find_subtasks(task_id)
    assert len(rows) == 2
    alternative = rows[-1]
    assert alternative["id"] == outcome["alternative_work_item_id"]
    assert alternative["tool"] != "sqlmap"
    assert alternative["title"].startswith("Alternative approach")
    assert outcome["attempt_id"] in alternative["description"]
    assert outcome["replan_request_id"] in alternative["description"]
    assert alternative["arguments"]["replan_request_id"] == outcome["replan_request_id"]
    assert _status(db, eid, "obj-1") == "needs_replan"


# ── free-form swarm and ReAct ────────────────────────────────────────────


def test_swarm_failed_specialist_records_request_and_distinct_alternative(tmp_path, monkeypatch):
    import agent.swarm as swarm_module
    from agent.swarm import SwarmOrchestrator

    db = str(tmp_path / "swarm.db")
    eid = new_engagement(
        db,
        org_id="00000000-0000-0000-0000-000000000001",
        authorized_scope={"domains": ["app.example.com"], "ipRanges": []},
    )
    objectives.create_objective(
        eid,
        "Verify SQL injection on /login",
        objective_id="obj-swarm",
        kind="vulnerability",
        db_path=db,
    )
    for name in (
        "emit_swarm_agent_started",
        "emit_swarm_merge_complete",
        "emit_swarm_metrics",
        "_agent_complete",
        "_emit_swarm_event",
    ):
        if hasattr(swarm_module, name):
            monkeypatch.setattr(swarm_module, name, lambda *a, **k: None)

    class FakeSpecialist:
        DOMAIN = "api"
        PRIORITY_TOOLS = ["api_scanner"]

        def __init__(self):
            self.engagement_id = eid
            self.recon_context = None
            self.tools_attempted = {"api_scanner"}
            self.tools_executed = set()

        def should_activate(self):
            return True

        def run(self):
            return []

    orch = SwarmOrchestrator.__new__(SwarmOrchestrator)
    orch.agents = [FakeSpecialist()]
    orch.auth_config = {}
    orch.bug_bounty_mode = False
    orch.objective_id = "obj-swarm"
    orch.swarm_memory = None
    orch.replan_db_path = db
    orch.attempt_limit = None
    orch.attempts = []
    orch.replan_requests = []
    orch.replan_alternatives = []
    orch.contract_results = {}
    orch.rejected_specialists = []
    orch._swarm_attempts_by_objective = {}

    findings, _tools = orch.run(timeout=5)
    assert findings == []
    assert len(orch.attempts) == 1
    assert len(orch.replan_requests) == 1
    assert orch.replan_alternatives
    alternative = orch.replan_alternatives[-1]
    assert alternative["resolved"] is True
    assert alternative["alternative_work_item_id"] != "swarm:api"
    assert alternative["alternative_approach"]["tool"] != "api_scanner"
    requests = replanning.list_replan_requests(
        eid, objective_id="obj-swarm", db_path=db
    )
    assert len(requests) == 1
    assert requests[0]["status"] == "resolved"
    assert requests[0]["decision"] == "alternative"
    assert requests[0]["source"].startswith("swarm")
    assert (
        requests[0]["alternative_fingerprint"]
        != requests[0]["failed_fingerprint"]
    )
    # A later swarm run is a new failure, not a duplicate of the first one.
    orch.run(timeout=5)
    assert len(orch.attempts) == 2
    assert len(orch.replan_requests) == 2
    assert len(replanning.list_attempts(eid, objective_id="obj-swarm", db_path=db)) == 2
    assert len(replanning.list_replan_requests(eid, objective_id="obj-swarm", db_path=db)) == 2


def _react_registry():
    from agent.agent_result import AgentResult
    from agent.tool_registry import ToolRegistry

    registry = ToolRegistry()
    for name in ("sqlmap", "httpx"):
        registry.register(
            name,
            lambda **_kw: AgentResult(tool=name, success=True, output="ok"),
            {
                "name": name,
                "description": f"{name} tool",
                "parameters": [{"name": "target", "required": False}],
            },
        )
    return registry


def test_free_form_inconclusive_review_creates_durable_request_and_alternative(tmp_path):
    from agent.agent_action import AgentAction
    from agent.agent_result import AgentResult
    from agent.react_agent import ReActAgent

    class ChatClient:
        model = "test-model"
        provider = "test"

        def __init__(self):
            self.calls = []

        def is_available(self):
            return True

        def chat_sync(self, messages, **kwargs):
            self.calls.append(messages)
            return json.dumps(
                {
                    "verdict": "inconclusive",
                    "reason": "tool returned no discriminating output",
                    "confidence_delta": 0.0,
                }
            )

    db = str(tmp_path / "react.db")
    client = ChatClient()
    agent = ReActAgent(
        _react_registry(),
        llm_client=client,
        engagement_id="eng-freeform",
        replan_db_path=db,
    )
    action = AgentAction(
        "sqlmap",
        {
            "target": "https://app.example.com",
            "endpoint": "https://app.example.com/login",
            "parameter": "id",
        },
        "verify SQLi",
        source="llm",
        hypothesis_tested="SQL injection on /login",
        expected_result="SQL error or a clean negative",
    )
    result = AgentResult(
        tool="sqlmap", success=True, output="empty output", findings=[]
    )
    review = agent._review_result_against_expectation(action, result, [])
    assert review["verdict"] == "inconclusive"
    assert agent._replan_required is True
    assert agent._free_form_replans
    record = agent._free_form_replans[-1]
    assert record["alternative_work_item_id"]
    assert record["alternative_approach"]["tool"] != "sqlmap"
    assert record["resolved"] is True

    attempts = replanning.list_attempts(
        "eng-freeform", db_path=db
    )
    requests = replanning.list_replan_requests("eng-freeform", db_path=db)
    assert len(attempts) == 1
    assert attempts[0]["outcome"] == "inconclusive"
    assert len(requests) == 1
    assert requests[0]["status"] == "resolved"
    assert requests[0]["decision"] == "alternative"
    assert requests[0]["source"] == "free_form"


def test_free_form_failed_result_without_review_creates_one_request(tmp_path):
    from agent.agent_action import AgentAction
    from agent.agent_result import AgentResult
    from agent.react_agent import ReActAgent

    db = str(tmp_path / "react-outcome.db")
    agent = ReActAgent(
        _react_registry(),
        llm_client=None,
        engagement_id="eng-freeform-outcome",
        replan_db_path=db,
    )
    action = AgentAction(
        "sqlmap",
        {
            "target": "https://app.example.com",
            "endpoint": "https://app.example.com/login",
            "parameter": "id",
        },
        "probe SQLi",
        source="llm",
    )
    result = AgentResult(
        tool="sqlmap", success=False, output="", error="tool timed out"
    )
    agent._record_outcome_and_stagnation(action, result, "tool timed out")
    agent._record_inconclusive_replan(action, result, {"reason": "tool timed out"})
    attempts = replanning.list_attempts("eng-freeform-outcome", db_path=db)
    requests = replanning.list_replan_requests("eng-freeform-outcome", db_path=db)
    assert len(attempts) == 1
    assert attempts[0]["outcome"] == "timeout"
    assert len(requests) == 1
    assert requests[0]["status"] in {"resolved", "blocked"}


def test_no_alternative_resolves_with_exhausted_blocker(tmp_path):
    db, eid = _new_db(tmp_path)
    recorded = _record(db, eid)
    blocked = replanning.block_request_without_alternative(
        recorded["request"]["request_id"],
        reason="all generated alternative candidates repeated the failed approach",
        db_path=db,
    )
    assert blocked["resolved"] is False
    assert blocked["blocker"]["blocker_id"]
    assert blocked["blocker"]["code"] == "approaches_exhausted"
    assert blocked["request"]["status"] == "blocked"
    assert blocked["request"]["decision"] == "blocker"
    assert _status(db, eid, "obj-1") == "blocked"
