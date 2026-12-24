"""WP1: enforcement of objective, ownership, acceptance and results at dispatch."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent.delegation.generator import validate_generated_plan
from agent.delegation.models import DelegationError, PlanValidationError, SubtaskStatus
from agent.delegation.primary import PrimaryAgent
from agent.delegation.registry import SpecialistRegistry
from agent.delegation.tool_executor import RealToolExecutor, ToolCallSpecialistRunner
from agent.delegation.worker import TaskWorker
from coordination.errors import CoordinationValidationError
from coordination.worker_loop import AutonomousAgent
from supervision import contract as work_contract
from supervision import objectives
from tests.coordination_support import assign_standard_team, make_harness, standard_team
from tools import run_engagement


def _structured_result(**overrides) -> dict[str, Any]:
    payload = {
        "status": "completed",
        "conclusion": "no_finding",
        "summary": "checked the login endpoint and observed a normal rejection",
        "actions": [
            {
                "action_id": "act-1",
                "tool": "httpx",
                "outcome": "completed",
                "evidence_refs": ["tool:httpx:act-1"],
            }
        ],
        "findings": [],
        "evidence_refs": ["tool:httpx:act-1"],
    }
    payload.update(overrides)
    return payload


@pytest.fixture()
def harness(tmp_path):
    h = make_harness(tmp_path)
    team = standard_team(h)
    assign_standard_team(h, team)
    yield h, team
    h.close()


# ── coordination ─────────────────────────────────────────────────────────


def test_coordination_creation_requires_a_real_resolved_objective(harness):
    h, team = harness
    commander = team["commander"]
    primary = objectives.primary_objective(h.engagement_id, db_path=h.db_path)
    assert primary is not None

    with pytest.raises(CoordinationValidationError) as exc:
        h.api.create_subtask(commander, title="bad root", objective_id="root")
    assert "synthetic" in str(exc.value) or "real objective_id" in str(exc.value)

    with pytest.raises(CoordinationValidationError) as exc:
        h.api.create_subtask(commander, title="bad unknown", objective_id="obj-ghost")
    assert "does not exist" in str(exc.value)

    task, created = h.api.create_subtask(commander, title="Inherit primary objective")
    assert created is True
    assert task["objective_id"] == primary["id"]
    assert task["contract_version"] == work_contract.CONTRACT_VERSION
    assert task["result_schema"] == work_contract.WORK_RESULT_SCHEMA
    assert task["completion_conditions"]

    parent, _ = h.api.create_subtask(
        commander, title="Parent work", objective_id="obj-web"
    )
    child, _ = h.api.create_subtask(
        commander, title="Child inherits parent", parent_task_id=parent["task_id"]
    )
    assert child["objective_id"] == "obj-web"
    child_other, _ = h.api.create_subtask(
        commander,
        title="Child names another real objective",
        parent_task_id=parent["task_id"],
        objective_id="obj-api",
    )
    assert child_other["objective_id"] == "obj-api"


def test_coordination_store_persistence_rejects_missing_objective(harness):
    h, _team = harness
    with pytest.raises(CoordinationValidationError):
        h.store.create_task(
            org_id=h.org_id,
            engagement_id=h.engagement_id,
            title="Ghost objective",
            objective_id="obj-ghost",
            created_by_agent_id="commander",
            completion_conditions=[{"type": "contract_result_valid"}],
            contract_version=work_contract.CONTRACT_VERSION,
            result_schema=work_contract.WORK_RESULT_SCHEMA,
        )
    with pytest.raises(CoordinationValidationError):
        h.store.create_task(
            org_id=h.org_id,
            engagement_id=h.engagement_id,
            title="Root objective",
            objective_id="root",
            created_by_agent_id="commander",
            completion_conditions=[{"type": "contract_result_valid"}],
            contract_version=work_contract.CONTRACT_VERSION,
            result_schema=work_contract.WORK_RESULT_SCHEMA,
        )


def test_coordination_claim_requires_current_contract_and_persists_owner(harness):
    h, team = harness
    legacy, created = h.store.create_task(
        org_id=h.org_id,
        engagement_id=h.engagement_id,
        title="Legacy unversioned task",
        objective_id="obj-web",
        required_capabilities=["web"],
        created_by_agent_id="commander",
        completion_conditions=[{"type": "always"}],
        contract_version="legacy.v0",
        result_schema="legacy.v0",
    )
    assert created is True
    with pytest.raises(CoordinationValidationError) as exc:
        h.api.claim_subtask(team["web"], task_id=legacy["task_id"])
    assert "contract" in str(exc.value)
    row = h.store.get_task(legacy["task_id"], engagement_id=h.engagement_id)
    assert row["status"] == "READY"
    assert not row.get("owner_agent_id")
    assert not row.get("claim_token")

    current, _ = h.api.create_subtask(
        team["commander"],
        title="Current web work",
        objective_id="obj-web",
        required_capabilities=["web"],
    )
    claimed = h.api.claim_subtask(team["web"], task_id=current["task_id"])
    assert claimed["owner_agent_id"] == "web-agent"
    stored = h.store.get_task(current["task_id"], engagement_id=h.engagement_id)
    assert stored["owner_agent_id"] == "web-agent"


def test_coordination_acceptance_rejects_summary_only_and_persists_valid_result(
    harness,
):
    h, team = harness
    task, _ = h.api.create_subtask(
        team["commander"],
        title="Accept contract result",
        objective_id="obj-api",
        required_capabilities=["api"],
    )
    claim = h.api.claim_subtask(team["api"], task_id=task["task_id"])

    rejected = h.api.submit_landed_work(
        team["api"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary="Done, nothing else to add.",
    )
    assert rejected["accepted"] is False
    checks = {
        item["name"]: item
        for item in rejected["submission"]["acceptance_checks"]["checks"]
    }
    assert checks["result_contract"]["passed"] is False
    assert checks["objective_contract"]["passed"] is True
    assert checks["owner_contract"]["passed"] is True
    assert rejected["submission"]["result_validated"] is False
    assert rejected["submission"]["validation_errors"]

    h.advance(1)
    accepted = h.api.submit_landed_work(
        team["api"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary=_structured_result()["summary"],
        structured_output=_structured_result(),
    )
    assert accepted["accepted"] is True, accepted
    submission = accepted["submission"]
    assert submission["result_validated"] is True
    assert submission["result_status"] == "completed"
    assert submission["validation_errors"] == []
    assert accepted["task"]["status"] == "ACCEPTED"


def test_coordination_acceptance_rejects_proof_fields_in_candidate_findings(harness):
    h, team = harness
    task, _ = h.api.create_subtask(
        team["commander"],
        title="Reject forged verification",
        objective_id="obj-web",
        required_capabilities=["web"],
    )
    claim = h.api.claim_subtask(team["web"], task_id=task["task_id"])
    forged = _structured_result(
        conclusion="finding",
        findings=[
            {
                "title": "SQL injection",
                "verified": True,
                "verification_status": "confirmed",
                "evidence_refs": ["evidence:web:1"],
            }
        ],
    )
    rejected = h.api.submit_landed_work(
        team["web"],
        task["task_id"],
        claim["claim_token"],
        deliverable_summary=forged["summary"],
        structured_output=forged,
    )
    assert rejected["accepted"] is False
    checks = {
        item["name"]: item
        for item in rejected["submission"]["acceptance_checks"]["checks"]
    }
    assert checks["result_contract"]["passed"] is False
    assert "cannot set verified" in rejected["submission"]["rejection_reason"]


def test_new_engagement_without_objective_rejects_task_creation(tmp_path):
    db = tmp_path / "no-objective.db"
    import os

    old = {k: os.environ.get(k) for k in ("ARGUS_LOCAL_MODE", "ARGUS_LOCAL_DB", "ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB")}
    try:
        os.environ["ARGUS_LOCAL_MODE"] = "1"
        for key in ("ARGUS_LOCAL_DB", "ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB"):
            os.environ[key] = str(db)
        from tests.incremental_support import new_engagement
        from coordination.store import CoordinationStore
        from coordination.api import CoordinationAPI
        from coordination.identity import register_runtime_agent
        from tests.coordination_support import DEFAULT_ORG, DEFAULT_SCOPE, Clock

        engagement_id = new_engagement(
            str(db), org_id=DEFAULT_ORG, authorized_scope=DEFAULT_SCOPE
        )
        store = CoordinationStore(sqlite_path=str(db), clock=Clock())
        try:
            api = CoordinationAPI(store)
            ctx = register_runtime_agent(
                store,
                agent_id="commander",
                role="commander",
                org_id=DEFAULT_ORG,
                engagement_id=engagement_id,
                capabilities=["command"],
                is_commander=True,
            )
            with pytest.raises(CoordinationValidationError) as exc:
                api.create_subtask(ctx, title="No goal work")
            assert "objective" in str(exc.value)
        finally:
            store.close()
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_worker_loop_rejects_claimed_work_item_without_contract_before_executor():
    from types import SimpleNamespace

    class FakeAPI:
        def __init__(self):
            self.released: list[dict[str, Any]] = []

        def claim_subtask(self, ctx, *, task_id, lease_seconds=300, now=None):
            return {
                "task_id": task_id,
                "engagement_id": ctx.engagement_id,
                "objective_id": "obj-web",
                "owner_agent_id": ctx.agent_id,
                "task_type": "web",
                "status": "RUNNING",
                "contract_version": "legacy.v0",
                "result_schema": "legacy.v0",
                "completion_conditions": [{"type": "always"}],
                "question": "Check the login endpoint",
                "claim_token": "claim-1",
            }

        def release_task(self, ctx, task_id, token, *, reason="", now=None):
            self.released.append(
                {"task_id": task_id, "token": token, "reason": reason}
            )
            return {"task_id": task_id, "status": "READY"}

    calls: list[Any] = []

    def executor(ctx, task):
        calls.append(task)
        return {}

    api = FakeAPI()
    ctx = SimpleNamespace(
        agent_id="web-agent",
        engagement_id="eng-1",
        capabilities=["web"],
        is_commander=False,
    )
    loop = AutonomousAgent(api, ctx, executor, clock=100.0)
    result = loop.execute_task("task-1")
    assert result["outcome"] == "contract_rejected"
    assert result["reasons"]
    assert any("contract_version" in reason for reason in result["reasons"])
    assert calls == []
    assert api.released[0]["reason"] == "contract_rejected"


# ── delegation generator, primary and worker ─────────────────────────────


def test_generator_requires_real_objective_and_emits_contract_fields():
    raw = {
        "subtasks": [
            {
                "title": "Inspect the login endpoint",
                "description": "Send a request and record the response status.",
                "tool": "httpx",
                "arguments": {"argv": ["-u", "https://app.example.com/login"]},
            }
        ]
    }
    plan = validate_generated_plan(
        raw, objective_id="obj-login", engagement_id="eng-1"
    )
    draft = plan.drafts[0]
    assert draft.objective_id == "obj-login"
    assert draft.acceptance_conditions == ({"type": "contract_result_valid"},)
    assert draft.contract_version == work_contract.CONTRACT_VERSION
    assert draft.result_schema == work_contract.SPECIALIST_RESULT_SCHEMA

    for bad_objective in ("", "root"):
        with pytest.raises(PlanValidationError):
            validate_generated_plan(
                raw, objective_id=bad_objective, engagement_id="eng-1"
            )
    with pytest.raises(PlanValidationError):
        validate_generated_plan(
            raw, objective_id="root", engagement_id="eng-1"
        )
    for field, value in (
        ("acceptance_conditions", []),
        ("result_schema", "argus.unknown.v1"),
        ("contract_version", "legacy.v0"),
    ):
        broken = {"subtasks": [{**raw["subtasks"][0], field: value}]}
        with pytest.raises(PlanValidationError):
            validate_generated_plan(
                broken, objective_id="obj-login", engagement_id="eng-1"
            )


class _Runner:
    def __init__(self, payload: dict[str, Any]):
        self.payload = payload
        self.requests: list[dict[str, Any]] = []

    def run(self, request: dict[str, Any]) -> dict[str, Any]:
        self.requests.append(dict(request))
        return dict(self.payload)


def _subtask(**overrides):
    subtask = {
        "id": "subtask-1",
        "title": "Inspect login",
        "description": "Check the login response",
        "objective_id": "obj-login",
        "owner_agent_id": "worker-1",
        "contract_version": work_contract.CONTRACT_VERSION,
        "result_schema": work_contract.SPECIALIST_RESULT_SCHEMA,
        "acceptance_conditions": [{"type": "contract_result_valid"}],
        "depends_on": [],
        "tool": "httpx",
        "arguments": {"argv": ["-u", "https://app.example.com/login"]},
    }
    subtask.update(overrides)
    return subtask


def test_primary_agent_validates_dispatch_and_specialist_result_contract():
    valid = _structured_result()
    registry = SpecialistRegistry()
    runner = _Runner(valid)
    registry.register("web-specialist", {"web"}, runner)
    agent = PrimaryAgent(registry)
    outcome = agent.handle(
        _subtask(),
        capabilities={"web"},
        engagement_id="eng-1",
        authorized_targets=["https://app.example.com"],
        allowed_tools=["httpx"],
    )
    assert outcome.status == "completed"
    assert outcome.actions[0]["action_id"] == "act-1"
    assert runner.requests[0]["objective_id"] == "obj-login"
    assert runner.requests[0]["owner_agent_id"] == "worker-1"

    with pytest.raises(DelegationError):
        agent.handle(
            _subtask(objective_id="root"),
            capabilities={"web"},
            engagement_id="eng-1",
        )

    bad_registry = SpecialistRegistry()
    bad_registry.register("web-specialist", {"web"}, _Runner({"summary": "done"}))
    with pytest.raises(DelegationError):
        PrimaryAgent(bad_registry).handle(
            _subtask(), capabilities={"web"}, engagement_id="eng-1"
        )

    missing_owner = _subtask(owner_agent_id="")
    with pytest.raises(DelegationError):
        PrimaryAgent(registry).handle(
            missing_owner, capabilities={"web"}, engagement_id="eng-1"
        )


class _FakeStore:
    def __init__(self, task: dict[str, Any], subtask: dict[str, Any]):
        self.task = task
        self.subtask = subtask
        self.transitions: list[dict[str, Any]] = []

    def find_task(self, task_id: str):
        return dict(self.task) if task_id == self.task["id"] else None

    def claim_next_subtask(self, task_id: str, *, agent_id: str = ""):
        if self.subtask.get("status") == "running":
            return None, "all_terminal"
        owner = self.subtask.get("owner_agent_id") or agent_id
        self.subtask = dict(self.subtask, status="running", owner_agent_id=owner)
        return dict(self.subtask), "started"

    def find_actions(self, subtask_id: str):
        return []

    def find_subtasks(self, task_id: str):
        return [dict(self.subtask)]

    def transition_subtask(
        self,
        subtask_id: str,
        status: str,
        *,
        result: dict[str, Any] | None = None,
        result_ref: str | None = None,
        message_chain_ref: str | None = None,
        last_error: str | None = None,
        increment_retry: bool = False,
    ):
        self.transitions.append(
            {
                "status": str(status),
                "result": result,
                "result_ref": result_ref,
                "last_error": last_error,
                "increment_retry": increment_retry,
            }
        )
        self.subtask = dict(
            self.subtask,
            status=str(status),
            result=result,
            last_error=last_error,
        )
        return dict(self.subtask)

    def finalize_task(self, task_id: str):
        return dict(self.task, status="finished")


class _Executor:
    def __init__(self, output: dict[str, Any]):
        self.output = output
        self.requests: list[dict[str, Any]] = []

    def execute(self, request: dict[str, Any]):
        self.requests.append(request)
        return dict(self.output)


def _task():
    return {
        "id": "task-1",
        "engagement_id": "eng-1",
        "objective_id": "obj-login",
        "contract_version": work_contract.CONTRACT_VERSION,
        "result_schema": work_contract.SPECIALIST_RESULT_SCHEMA,
        "acceptance_conditions": [{"type": "contract_result_valid"}],
        "title": "Inspect the login endpoint",
        "owner_agent_id": "worker-1",
    }


def test_worker_validates_dispatch_owner_and_result_before_finishing():
    store = _FakeStore(_task(), _subtask())
    worker = TaskWorker(store, _Executor({"summary": "done"}), agent_id="worker-1")
    failed = worker.step("task-1")
    assert failed["status"] == "failed"
    assert store.transitions[-1]["status"] == SubtaskStatus.FAILED
    assert "contract" in (store.transitions[-1]["last_error"] or "")

    valid_output = {
        "status": "completed",
        "conclusion": "no_finding",
        "summary": "login rejected the request with 401",
        "actions": [
            {
                "action_id": "act-1",
                "tool": "httpx",
                "outcome": "completed",
                "evidence_refs": ["tool:httpx:act-1"],
            }
        ],
        "findings": [],
    }
    store2 = _FakeStore(_task(), _subtask())
    worker2 = TaskWorker(store2, _Executor(valid_output), agent_id="worker-1")
    finished = worker2.step("task-1")
    assert finished["status"] == "subtask_finished"
    persisted = store2.transitions[-1]["result"]
    assert persisted["owner_agent_id"] == "worker-1"
    assert persisted["objective_id"] == "obj-login"
    assert persisted["contract_version"] == work_contract.CONTRACT_VERSION
    assert persisted["actions"][0]["evidence_refs"] == ["tool:httpx:act-1"]

    store3 = _FakeStore(_task(), _subtask(owner_agent_id="other-worker"))
    worker3 = TaskWorker(store3, _Executor(valid_output), agent_id="worker-1")
    rejected_owner = worker3.step("task-1")
    assert rejected_owner["status"] == "failed"
    assert "owner" in (store3.transitions[-1]["last_error"] or "")


# ── production tool executor ─────────────────────────────────────────────


class _ToolResult:
    def __init__(
        self,
        *,
        status: str = "success",
        findings: list[dict[str, Any]] | None = None,
        stdout: str = "ok",
    ):
        self.status = status
        self.success = status in ("success", "success_empty")
        self.findings = findings or []
        self.stdout = stdout
        self.stderr = "" if self.success else "denied"
        self.error_type = "scope" if status == "scope_error" else ""
        self.error_message = "" if self.success else "denied by policy"
        self.exit_code = 0 if self.success else 1


class _FakeToolRunner:
    def __init__(self, result: _ToolResult):
        self.result = result
        self.calls: list[tuple[str, list[str]]] = []

    def run(self, tool, argv, *, timeout=None, cache_mode=None):
        self.calls.append((tool, list(argv)))
        return self.result


class _Governance:
    def __init__(self, allowed: bool = True, reason: str = ""):
        self.allowed = allowed
        self.reason = reason

    def check(self, request):
        return self.allowed, self.reason


def _executor_request(**subtask_overrides):
    subtask = {
        "id": "subtask-exec",
        "title": "Run httpx",
        "description": "Fetch the login endpoint",
        "objective_id": "obj-login",
        "owner_agent_id": "worker-1",
        "contract_version": work_contract.CONTRACT_VERSION,
        "result_schema": work_contract.WORK_RESULT_SCHEMA,
        "acceptance_conditions": [{"type": "contract_result_valid"}],
        "tool": "httpx",
        "arguments": {"argv": ["-u", "https://app.example.com/login"]},
    }
    subtask.update(subtask_overrides)
    return {
        "task": {
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "contract_version": work_contract.CONTRACT_VERSION,
            "result_schema": work_contract.WORK_RESULT_SCHEMA,
        },
        "subtask": subtask,
    }


def test_real_tool_executor_emits_contract_shaped_success_and_refusals():
    fake_runner = _FakeToolRunner(
        _ToolResult(findings=[{"title": "Header finding", "severity": "LOW"}])
    )
    executor = RealToolExecutor(
        tool_runner_factory=lambda: fake_runner,
        governance_factory=lambda engagement_id: _Governance(True),
    )
    output = executor.execute(_executor_request())
    validated = work_contract.validate_result(
        output,
        context={
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-exec",
            "owner_agent_id": "worker-1",
        },
    )
    assert validated["status"] == "completed"
    assert validated["conclusion"] == "finding"
    assert validated["actions"][0]["tool"] == "httpx"
    assert validated["actions"][0]["evidence_refs"]

    approval_executor = RealToolExecutor(
        tool_runner_factory=lambda: fake_runner,
        governance_factory=lambda engagement_id: _Governance(True),
    )
    approval = approval_executor.execute(
        _executor_request(
            tool="nmap",
            arguments={"argv": ["-p", "443", "app.example.com"]},
        )
    )
    approved_valid = work_contract.validate_result(
        approval,
        context={
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-exec",
            "owner_agent_id": "worker-1",
        },
    )
    assert approved_valid["status"] == "blocked"
    assert approved_valid["blockers"][0]["code"] == "operator_input_required"

    scope_executor = RealToolExecutor(
        tool_runner_factory=lambda: _FakeToolRunner(_ToolResult(status="scope_error")),
        governance_factory=lambda engagement_id: _Governance(True),
    )
    refused = scope_executor.execute(_executor_request())
    refused_valid = work_contract.validate_result(
        refused,
        context={
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-exec",
            "owner_agent_id": "worker-1",
        },
    )
    assert refused_valid["status"] == "blocked"
    assert refused_valid["blockers"][0]["code"] == "scope_denied"

    budget_executor = RealToolExecutor(
        tool_runner_factory=lambda: fake_runner,
        governance_factory=lambda engagement_id: _Governance(False, "budget exhausted"),
    )
    budget = budget_executor.execute(_executor_request())
    budget_valid = work_contract.validate_result(
        budget,
        context={
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-exec",
            "owner_agent_id": "worker-1",
        },
    )
    assert budget_valid["status"] == "failed"
    assert budget_valid["blockers"] == []
    assert budget_valid["actions"][0]["outcome"] == "refused"


def test_tool_call_specialist_runner_validates_scope_before_running():
    runner = ToolCallSpecialistRunner(
        "static-analyzer",
        {"semgrep"},
        lambda: _FakeToolRunner(_ToolResult()),
    )
    allowed = runner.run(
        {
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-1",
            "owner_agent_id": "worker-1",
            "tool": "semgrep",
            "argv": ["--version"],
            "allowed_tools": ["semgrep"],
            "authorized_targets": ["https://app.example.com"],
            "target": "https://app.example.com",
        }
    )
    validated = work_contract.validate_result(
        allowed,
        context={
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-1",
            "owner_agent_id": "worker-1",
        },
    )
    assert validated["status"] == "completed"
    assert validated["actions"][0]["evidence_refs"] == ["specialist:static-analyzer:semgrep"]

    refused = runner.run(
        {
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-1",
            "owner_agent_id": "worker-1",
            "tool": "semgrep",
            "argv": ["--version"],
            "allowed_tools": ["semgrep"],
            "authorized_targets": ["https://app.example.com"],
            "target": "https://evil.example.com",
        }
    )
    refused_valid = work_contract.validate_result(
        refused,
        context={
            "engagement_id": "eng-1",
            "objective_id": "obj-login",
            "work_item_id": "subtask-1",
            "owner_agent_id": "worker-1",
        },
    )
    assert refused_valid["status"] == "blocked"
    assert refused_valid["blockers"][0]["code"] == "scope_denied"
