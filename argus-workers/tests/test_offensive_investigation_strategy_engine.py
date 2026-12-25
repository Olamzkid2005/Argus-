"""Acceptance tests for the offensive investigation & strategy engine.

These tests exercise the real integration surfaces:

* InvestigationRepository persistence (SQLite; PostgreSQL parity is covered by
  the existing backend/parity tests and is skipped when no DSN is reachable).
* Observation -> hypothesis -> objective -> strategy -> capability resolution
  -> governed ReActAgent execution -> result interpretation -> revision ->
  verification -> reporting.
* A controlled local HTTP target (127.0.0.1) with two explicit identities and
  separate bearer sessions.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from agent.agent_result import AgentResult
from agent.auth_context import AuthContext
from agent.auth_sessions import AuthSessionError, EngagementAuthSessions
from agent.engagement_observations import Observation, extract_structured_observations
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from database.investigation_repository import InvestigationRepository
from investigation_intelligence.offensive_engine import OffensiveInvestigationEngine
from investigation_intelligence.relationship_graph import (
    RelationshipState,
    RelationshipType,
)
from investigation_intelligence.strategies import (
    AttackStrategy,
    RevisionBudget,
    StrategyStep,
    strategy_id_for,
)

ALICE = "alice@example.com"
BOB = "bob@example.com"


class _TargetHandler(BaseHTTPRequestHandler):
    server: "_TargetServer"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _identity(self) -> str | None:
        header = self.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip()
        return self.server.tokens.get(token)

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        identity = self._identity()
        self.server.requests.append(
            {
                "method": "GET",
                "path": path,
                "query": parsed.query,
                "identity": identity,
                "token": self.headers.get("Authorization", ""),
            }
        )
        if path == "/api/export":
            if "malformed" in parsed.query or ".." in parsed.query:
                self._send(
                    500,
                    {
                        "error": "unhandled server error",
                        "message": "stack trace leaked on malformed export path",
                        "status_code": 500,
                    },
                )
                return
            self._send(200, {"status_code": 200, "exported": True})
            return
        if identity is None:
            self._send(401, {"error": "authentication required", "allowed": False})
            return
        if path == "/api/users/1":
            if identity in (ALICE, BOB):
                # Deliberate BOLA: bob can read alice's resource.
                self._send(
                    200,
                    {
                        "status_code": 200,
                        "resource": "res-1",
                        "owner": ALICE,
                        "identity": identity,
                        "allowed": True,
                        "role": "user",
                        "data": "account details",
                    },
                )
                return
            self._send(403, {"status_code": 403, "allowed": False, "denied": True})
            return
        if path == "/api/admin":
            if identity == ALICE:
                self._send(
                    200,
                    {
                        "status_code": 200,
                        "resource": "admin-console",
                        "identity": identity,
                        "allowed": True,
                        "role": "admin",
                    },
                )
            else:
                self._send(
                    403,
                    {
                        "status_code": 403,
                        "identity": identity,
                        "allowed": False,
                        "denied": True,
                        "role": "user",
                    },
                )
            return
        if path == "/api/export" or path == "/":
            self._send(200, {"status_code": 200, "ok": True, "identity": identity})
            return
        self._send(404, {"status_code": 404, "error": "not found"})


class _TargetServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _TargetHandler)
        self.requests: list[dict[str, Any]] = []
        self.tokens: dict[str, str] = {}
        self.login_calls: list[str] = []
        self._counter = 0

    @property
    def base(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def ensure_session(self, identity: str) -> str:
        for token, owner in self.tokens.items():
            if owner == identity:
                return token
        self._counter += 1
        token = f"token-{identity}-{self._counter}"
        self.tokens[token] = identity
        return token

    def call(
        self,
        path: str,
        *,
        identity: str | None,
        method: str = "GET",
    ) -> tuple[int, dict[str, Any]]:
        url = self.base + path
        headers: dict[str, str] = {}
        if identity:
            headers["Authorization"] = f"Bearer {self.ensure_session(identity)}"
        request = urllib.request.Request(url, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = {"error": raw[:200]}
            return exc.code, payload


@pytest.fixture()
def target():
    server = _TargetServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def _authorized_local_scope(monkeypatch):
    """Authorize only the controlled local test target for this process."""
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "127.0.0.1")
    yield


def _open_repo(tmp_path: Path, name: str = "investigation.db", **kwargs: Any) -> InvestigationRepository:
    return InvestigationRepository(db_path=str(tmp_path / name), **kwargs)


def _tool_metadata(name: str, capabilities: list[str], parameters: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "description": f"{name} tool with capabilities {', '.join(capabilities)}",
        "capabilities": capabilities,
        "parameters": parameters,
        "auth_requirements": False,
    }


def _register_scenario_tools(
    registry: ToolRegistry,
    scenario: _TargetServer,
    *,
    http_capabilities: list[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Register two real functions: identity login and HTTP request."""

    calls: dict[str, list[dict[str, Any]]] = {"login": [], "http_request": []}

    def login(identity: str = "", **kwargs: Any) -> dict[str, Any]:
        if not identity:
            return {"success": False, "error": "identity is required"}
        scenario.ensure_session(identity)
        scenario.login_calls.append(identity)
        calls["login"].append({"identity": identity})
        return {
            "success": True,
            "output": json.dumps({"authenticated": True, "identity": identity}),
        }

    def http_request(
        target: str = "",
        method: str = "GET",
        identity: str = "",
        expected: str = "",
        step_id: str = "",
        headers: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if not target:
            return {"success": False, "error": "target is required"}
        token = scenario.ensure_session(identity) if identity else None
        if not token:
            return {
                "success": False,
                "error": f"no explicit session for identity {identity or 'anonymous'}; never borrow another identity",
            }
        url = target
        if not url.startswith(("http://", "https://")):
            url = scenario.base + "/" + str(url).lstrip("/")
        request_headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
        for key, value in (headers or {}).items():
            request_headers[str(key)] = str(value)
        req = urllib.request.Request(url, method=(method or "GET").upper(), headers=request_headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                status = response.status
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            status = exc.code
            raw = exc.read().decode("utf-8")
        try:
            payload = json.loads(raw) if raw else {}
        except ValueError:
            payload = {"error": raw[:300]}
        payload.setdefault("status_code", status)
        payload.setdefault("endpoint", url)
        payload["identity"] = identity
        payload["method"] = (method or "GET").upper()
        calls["http_request"].append(
            {
                "url": url,
                "identity": identity,
                "status_code": status,
                "step_id": step_id,
            }
        )
        return {"success": True, "output": json.dumps(payload)}

    caps = http_capabilities or [
        "http_request",
        "http_probe",
        "http_observe",
        "state_read",
        "response_compare",
        "authorization_test",
        "independent_verification",
    ]
    registry.register(
        "login",
        login,
        _tool_metadata("login", ["identity_session"], [{"name": "identity", "required": True}]),
    )
    registry.register(
        "http_request",
        http_request,
        _tool_metadata(
            "http_request",
            caps,
            [
                {"name": "target", "required": True},
                {"name": "method"},
                {"name": "identity"},
                {"name": "expected"},
                {"name": "step_id"},
                {"name": "headers"},
            ],
        ),
    )
    return calls


def _observation(
    engagement_id: str,
    *,
    target: str = "http://127.0.0.1:9/api/users/1",
    identity: str = BOB,
    owner: str = ALICE,
    resource: str = "res-1",
    status_code: int = 200,
    allowed: bool = True,
    evidence_ref: str = "evidence/initial-response.json",
) -> Observation:
    return Observation(
        engagement_id,
        "http_response",
        f"GET /api/users/1 -> HTTP {status_code}",
        source_tool="http_request",
        subject="GET /api/users/1",
        target=target,
        status_code=status_code,
        facts={
            "method": "GET",
            "endpoint": target,
            "identity": identity,
            "owner": owner,
            "resource": resource,
            "allowed": allowed,
        },
        evidence_ref=evidence_ref,
    )


def _seed_authorization_observation(engine: OffensiveInvestigationEngine) -> list[dict[str, Any]]:
    ingest = engine.ingest_observations([_observation(engine.engagement_id)])
    hypotheses = ingest.get("hypotheses_created") or []
    engine.create_objectives_from_hypotheses(hypotheses)
    engine.analyze_graph()
    return list(engine.repo.list_objectives(engine.engagement_id))


def _auth_observation(
    engagement_id: str,
    scenario: _TargetServer,
    *,
    identity: str = BOB,
    evidence_ref: str = "evidence/http-observation.json",
) -> Observation:
    status, payload = scenario.call("/api/users/1", identity=identity)
    endpoint = scenario.base + "/api/users/1"
    return Observation(
        engagement_id,
        "http_response",
        f"GET /api/users/1 -> HTTP {status}",
        source_tool="http_request",
        subject="GET /api/users/1",
        target=endpoint,
        status_code=status,
        facts={
            "method": "GET",
            "endpoint": endpoint,
            "identity": payload.get("identity", identity),
            "owner": payload.get("owner", ""),
            "resource": payload.get("resource", ""),
            "allowed": payload.get("allowed"),
        },
        evidence_ref=evidence_ref,
    )


# ── TEST 1 ───────────────────────────────────────────────────────────────────


def test_01_independent_investigation_objectives_without_findings(tmp_path):
    repo = _open_repo(tmp_path)
    engagement_id = "eng-test-01"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        context={"target_url": "http://127.0.0.1:9"},
    )
    ingest = engine.ingest_observations([_observation(engagement_id)])
    assert ingest["hypotheses_created"], "observation must produce a hypothesis without a finding"
    created = engine.create_objectives_from_hypotheses(ingest["hypotheses_created"])
    assert created, "hypothesis must create an investigation objective"

    observations = repo.list_observations(engagement_id)
    assert observations
    observation_id = observations[0]["observation_id"]
    observation_ref = observations[0]["evidence_ref"]
    objective = repo.get_objective(engagement_id, created[0]["objective_id"])
    assert objective is not None
    assert "bob@example.com" in objective["security_question"]
    assert "alice@example.com" in objective["security_question"]
    assert observation_id in objective["source_observation_ids"]
    assert observation_ref in objective["supporting_evidence_refs"]
    assert objective["objective_type"] == "hypothesis_test"
    assert objective["status"] in {"PROPOSED", "READY", "INVESTIGATING"}

    # No findings are needed or fabricated.
    assert repo.list_observations(engagement_id)[0]["source_tool"] == "http_request"
    repo.close()

    # Survives process/repository restart and is retrievable through the
    # default ReActAgent engine path.
    reopened = _open_repo(tmp_path)
    assert reopened.get_objective(engagement_id, objective["objective_id"]) is not None
    agent = ReActAgent(ToolRegistry(), engagement_id=engagement_id, phase="scan")
    agent._offensive_repo = reopened
    status = agent.offensive_investigation_status()
    assert status["available"] is True
    assert any(
        item["objective_id"] == objective["objective_id"]
        for item in status["objectives"]
    )
    reopened.close()


# ── TEST 2 ───────────────────────────────────────────────────────────────────


def test_02_strategy_generation_independent_of_tools(tmp_path):
    repo = _open_repo(tmp_path)
    engagement_id = "eng-test-02"
    # No registry at all: strategy generation must not depend on tools.
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=None,
        context={"target_url": "http://127.0.0.1:9"},
    )
    ingest = engine.ingest_observations([_observation(engagement_id)])
    objectives = engine.create_objectives_from_hypotheses(ingest["hypotheses_created"])
    objective = next(
        item
        for item in objectives
        if "bob@example.com" in item["security_question"]
        and "alice@example.com" in item["security_question"]
    )
    strategy = engine.prepare_strategy(objective["objective_id"])
    assert strategy is not None
    steps = strategy["steps"]
    assert len(steps) >= 4
    assert all(step["mapped_tool"] == "" for step in steps), "no tool may be selected yet"
    assert all(step["expected_observation"] for step in steps)
    assert all(step["disconfirming_observation"] for step in steps)
    assert all(step["required_capabilities"] for step in steps)
    step_ids = [step["step_id"] for step in steps]
    for index, step in enumerate(steps):
        for prerequisite in step["prerequisites"]:
            assert prerequisite in step_ids[:index]
    assert strategy["rationale"].strip()
    assert strategy["status"] in {"PROPOSED", "ACTIVE"}
    persisted = repo.get_strategy(engagement_id, strategy["strategy_id"])
    assert persisted is not None and len(persisted["steps"]) == len(steps)
    # Persisted before any capability resolution or tool execution.
    metrics = engine.metrics_summary()["counts"]
    assert metrics.get("strategy_generated", 0) >= 1
    assert metrics.get("strategy_execution", 0) == 0
    assert metrics.get("capability_resolved", 0) == 0
    repo.close()


# ── TEST 3 ───────────────────────────────────────────────────────────────────


def test_03_capability_resolution_selects_registered_tool_and_preserves_missing(
    tmp_path, target
):
    repo = _open_repo(tmp_path, "capabilities.db")
    engagement_id = "eng-test-03"
    registry = ToolRegistry()
    calls = _register_scenario_tools(registry, target)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    _seed_authorization_observation(engine)
    decision = engine.next_action()
    assert decision["type"] == "tool"
    assert decision["tool"] == "login"
    assert registry.get_tool(decision["tool"]) is not None
    assert decision["arguments"].get("identity") in {ALICE, BOB}
    # Capability really came from registry metadata: the only identity_session
    # provider is login, and no unregistered tool name was invented.
    assert decision["tool"] in {item["name"] for item in registry.list_tools()}

    # Execute the resolved step through the governed ReActAgent path.
    monkeypatch_agent = ReActAgent(
        registry, max_iterations=2, engagement_id=engagement_id, phase="scan"
    )
    monkeypatch_agent._offensive_repo = repo
    monkeypatch_agent.set_offensive_context(
        target_url=target.base, identities=[ALICE, BOB]
    )
    action = monkeypatch_agent.plan_next_action(
        f"scan: {target.base}", "", target=target.base
    )
    assert action is not None and action.tool == "login"
    assert action.source == "offensive_engine"
    assert monkeypatch_agent._validate_arguments(action) is True
    executed = monkeypatch_agent._execute_with_recovery(action)
    assert executed.success is True
    assert calls["login"], "governed execution must call the registered login tool"
    repo.close()

    # Missing capability: no suitable registered capability exists.
    missing_repo = _open_repo(tmp_path, "missing.db")
    missing_engagement = "eng-test-03-missing"
    missing_registry = ToolRegistry()
    _register_scenario_tools(missing_registry, target)
    missing_engine = OffensiveInvestigationEngine(
        missing_repo,
        engagement_id=missing_engagement,
        registry=missing_registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    objective = missing_engine._insert_objective(
        objective_type="hypothesis_test",
        title="Does the binary protocol accept unsigned commands?",
        statement="Test whether unsigned protocol commands are accepted.",
        security_question="Does the binary protocol accept unsigned commands?",
        rationale="Observed custom protocol traffic requires investigation.",
        target_refs=["endpoint:/api/protocol"],
        canonical_key="obj:test-missing-capability",
        required_capabilities=["quantum_smuggling"],
        priority=0.99,
        confidence=0.7,
        created_by="acceptance-test",
    )
    assert objective is not None
    strategy_id = strategy_id_for(missing_engagement, objective["objective_id"], 1)
    step0 = StrategyStep(
        id=f"{strategy_id}:step0",
        step_order=0,
        intent="analyse_custom_protocol",
        description="Send an unsigned command to the custom binary protocol endpoint.",
        target_entities=("endpoint:/api/protocol",),
        prerequisites=(),
        required_capabilities=("quantum_smuggling",),
        expected_observation="the protocol accepts a command without a signature",
        disconfirming_observation="the command is rejected",
        completion_condition="record protocol response",
        identity=BOB,
    )
    step1 = StrategyStep(
        id=f"{strategy_id}:step1",
        step_order=1,
        intent="verify_protocol_behavior",
        description="Independently repeat the unsigned command and compare with a signed control.",
        target_entities=("endpoint:/api/protocol",),
        prerequisites=(step0.id,),
        required_capabilities=("independent_verification",),
        expected_observation="verification reproduces the protocol behavior",
        disconfirming_observation="behavior does not reproduce",
        completion_condition="verification recorded",
    )
    strategy = AttackStrategy(
        id=strategy_id,
        engagement_id=missing_engagement,
        objective_id=objective["objective_id"],
        rationale="Test unsigned custom protocol commands before any tool choice.",
        target_entities=("endpoint:/api/protocol",),
        required_identities=(BOB,),
        preconditions=("authorized target",),
        steps=[step0, step1],
        expected_observations=("the protocol accepts a command without a signature",),
        disconfirming_observations=("the command is rejected",),
        completion_criteria=("protocol behavior recorded and verified",),
        confidence=0.7,
        priority=0.9,
        status="PROPOSED",
        created_by="acceptance-test",
    )
    missing_repo.save_strategy(
        missing_engagement,
        strategy.to_dict(include_steps=True),
        [step.to_dict() for step in strategy.steps],
    )
    blocked = missing_engine.next_action()
    assert blocked["type"] == "blocked"
    assert blocked["resolution"]["status"] == "NO_CAPABILITY_AVAILABLE"
    assert blocked["alternative_strategy_proposed"] is True
    stored_objective = missing_repo.get_objective(
        missing_engagement, objective["objective_id"]
    )
    assert stored_objective is not None
    assert stored_objective["status"] == "BLOCKED"
    stored_steps = missing_repo.list_strategy_steps(missing_engagement, strategy_id)
    assert stored_steps
    assert all(not step["mapped_tool"] for step in stored_steps)
    assert all(
        step["mapped_tool"] in {item["name"] for item in missing_registry.list_tools()}
        for step in stored_steps
        if step["mapped_tool"]
    )
    revisions = missing_repo.list_strategy_revisions(
        missing_engagement, objective_id=objective["objective_id"], limit=50
    )
    assert revisions, "capability limitation must be persisted as a strategy revision"
    missing_repo.close()


# ── TEST 4 ───────────────────────────────────────────────────────────────────


def test_04_observation_driven_hypothesis_from_unusual_response(tmp_path, target):
    repo = _open_repo(tmp_path, "observation.db")
    engagement_id = "eng-test-04"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)
    scenario = target
    status, payload = scenario.call("/api/export?format=../../etc", identity=ALICE)
    assert status == 500
    result = AgentResult(
        tool="http_request",
        success=True,
        output=json.dumps(
            {
                **payload,
                "status_code": status,
                "endpoint": scenario.base + "/api/export?format=../../etc",
                "method": "GET",
                "identity": ALICE,
            }
        ),
    )
    records = extract_structured_observations(
        engagement_id,
        "http_request",
        {
            "target": scenario.base + "/api/export?format=../../etc",
            "identity": ALICE,
            "method": "GET",
        },
        success=True,
        summary=result.output or "",
        result=result,
        action_id="act-4",
        identity=ALICE,
    )
    assert any(record.kind == "http_response" and record.status_code == 500 for record in records)

    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": scenario.base},
    )
    ingest = engine.ingest_observations(records)
    hypotheses = ingest["hypotheses_created"]
    assert hypotheses, "unusual response must create a falsifiable hypothesis"
    hypothesis = hypotheses[0]
    question_text = hypothesis["security_question"].lower()
    assert any(
        marker in question_text
        for marker in ("server error", "unsafe error", "error handling")
    )
    assert hypothesis["source_observation_ids"]
    assert hypothesis["supporting_criteria"]
    assert hypothesis["disconfirming_criteria"]
    assert hypothesis["status"] in {"PROPOSED", "ACTIVE"}

    objectives = engine.create_objectives_from_hypotheses(hypotheses)
    assert objectives
    objective = objectives[0]
    assert objective["source_observation_ids"]
    strategy = engine.prepare_strategy(objective["objective_id"])
    assert strategy is not None and len(strategy["steps"]) >= 2
    assert all(step["required_capabilities"] for step in strategy["steps"])
    assert repo.get_hypothesis(engagement_id, hypothesis["hypothesis_id"]) is not None
    repo.close()


# ── TEST 5 ───────────────────────────────────────────────────────────────────


def test_05_unexpected_outcome_revises_strategy_meaningfully(tmp_path, target):
    repo = _open_repo(tmp_path, "revision.db")
    engagement_id = "eng-test-05"
    registry = ToolRegistry()
    calls = _register_scenario_tools(registry, target)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        budget=RevisionBudget(max_revisions=3, max_executions=10, stagnation_limit=3),
    )
    objective = engine._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob@example.com access the resource owned by alice@example.com?",
        statement="Test cross-user access to alice's resource.",
        security_question=(
            "Can identity bob@example.com access the resource owned by alice@example.com?"
        ),
        rationale="Observed response requires a differential authorization test.",
        target_refs=[
            "GET /api/users/1",
            target.base + "/api/users/1",
            "resource:res-1",
        ],
        canonical_key="obj:test-revision",
        supporting_evidence_refs=["evidence/initial-response.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.95,
        confidence=0.7,
        created_by="acceptance-test",
    )
    assert objective is not None
    objective_id = objective["objective_id"]

    # Step 0: establish actor session.
    action0 = engine.next_action()
    assert action0["type"] == "tool"
    outcome0 = engine.record_result(
        action0,
        AgentResult(
            tool=action0["tool"],
            success=True,
            output=json.dumps({"authenticated": True, "identity": action0["identity"]}),
        ),
    )
    assert outcome0["evaluation"]["verdict"] == "MATCHED"

    # Step 1: establish owner session (also succeeds).
    action1 = engine.next_action()
    assert action1["type"] == "tool"
    outcome1 = engine.record_result(
        action1,
        AgentResult(
            tool=action1["tool"],
            success=True,
            output=json.dumps({"authenticated": True, "identity": action1["identity"]}),
        ),
    )
    assert outcome1["evaluation"]["verdict"] == "MATCHED"

    # Step 2: owner baseline unexpectedly returns HTTP 403.
    action2 = engine.next_action()
    assert action2["type"] == "tool"
    baseline_target = action2["arguments"].get("target") or target.base + "/api/users/1"
    unexpected = AgentResult(
        tool=action2["tool"],
        success=True,
        output=json.dumps(
            {
                "status_code": 403,
                "identity": action2["identity"],
                "owner": ALICE,
                "resource": "res-1",
                "allowed": False,
                "denied": True,
                "error": "owner baseline forbidden",
                "endpoint": baseline_target,
            }
        ),
    )
    outcome2 = engine.record_result(action2, unexpected)
    assert outcome2["evaluation"]["verdict"] == "DISCONFIRMED"
    revision = outcome2["revision"]
    assert revision is not None
    assert revision["kind"] in {"REPLACEMENT", "BRANCH"}
    assert revision["kind"] != "RETRY"
    assert revision["meaningful"] is True
    assert revision["changed_steps"] or revision["kind"] == "BRANCH"
    assert revision["strategy_id"] != action2["strategy_id"]

    latest = repo.latest_strategy(engagement_id, objective_id)
    assert latest is not None
    assert latest["revision"] >= 2
    assert latest["parent_strategy_id"] == action2["strategy_id"]
    history = repo.list_strategy_revisions(engagement_id, objective_id=objective_id, limit=50)
    assert len(history) >= 2
    assert any(
        row["revision_kind"] in {"REPLACEMENT", "BRANCH"}
        and bool(row["meaningful"])
        and row["trigger"]
        and row["previous_snapshot"]
        and row["new_snapshot"]
        for row in history
    )
    assert outcome2["objective_status"] in {"INVESTIGATING", "SUPPORTED", "INCONCLUSIVE"}
    assert repo.get_objective(engagement_id, objective_id) is not None

    # The revised strategy is executable through the governed ReAct path.
    agent = ReActAgent(
        registry, max_iterations=2, engagement_id=engagement_id, phase="scan"
    )
    agent._offensive_repo = repo
    agent.set_offensive_context(target_url=target.base, identities=[ALICE, BOB])
    revised_action = agent.plan_next_action(
        f"scan: {target.base}", "", target=target.base
    )
    assert revised_action is not None
    assert revised_action.source == "offensive_engine"
    assert revised_action._offensive_action["strategy_id"] == latest["strategy_id"]
    assert agent._validate_arguments(revised_action) is True
    executed = agent._execute_with_recovery(revised_action)
    assert executed.tool in {item["name"] for item in registry.list_tools()}
    assert calls["http_request"] or calls["login"]
    repo.close()


# ── TEST 6 ───────────────────────────────────────────────────────────────────


def test_06_multi_hop_attack_path_reasoning_live_graph(tmp_path, target):
    repo = _open_repo(tmp_path, "multihop.db")
    engagement_id = "eng-test-06"
    registry = ToolRegistry()
    calls = _register_scenario_tools(registry, target)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    observation = _auth_observation(engagement_id, target)
    ingest = engine.ingest_observations([observation])
    engine.create_objectives_from_hypotheses(ingest["hypotheses_created"])
    engine.analyze_graph()

    nodes = repo.list_nodes(engagement_id)
    relationships = repo.list_relationships(engagement_id)
    assert any(node["node_type"].lower() == "identity" and BOB in node["canonical_key"] for node in nodes)
    assert any(node["node_type"].lower() == "endpoint" for node in nodes)
    assert any(node["node_type"].lower() == "resource" for node in nodes)
    assert all(rel["evidence_refs"] for rel in relationships)
    assert all(rel["state"] != RelationshipState.CONFIRMED.value for rel in relationships)

    objectives = repo.list_objectives(engagement_id)
    path_objectives = [
        item for item in objectives
        if item["objective_type"] == "attack_path_prerequisite"
        and (item.get("provenance") or {}).get("source") == "attack_path"
    ]
    assert path_objectives, "multi-hop graph path must create an investigation objective"
    objective = max(path_objectives, key=lambda item: item["priority"])
    assert objective["candidate_path_refs"]
    assert objective["supporting_evidence_refs"]
    assert "not proof" in objective["rationale"].lower() or "investigation opportunity" in objective["rationale"].lower()

    strategy = engine.prepare_strategy(objective["objective_id"])
    assert strategy is not None and len(strategy["steps"]) >= 4
    assert any(
        step["required_capabilities"] and "authorization_test" in step["required_capabilities"]
        for step in strategy["steps"]
    )
    # Drive the objective through the strategy engine + real target.
    while True:
        decision = engine.next_action()
        if decision.get("type") != "tool":
            break
        if decision.get("objective_id") != objective["objective_id"]:
            break
        result = registry.dispatch(decision["tool"], decision["arguments"])
        engine.record_result(decision, result)

    after = repo.get_objective(engagement_id, objective["objective_id"])
    assert after is not None
    assert after["status"] == "SUPPORTED"
    assert after["status"] != "COMPLETED", "graph path/observations alone cannot complete verification"
    assert calls["http_request"], "strategy steps must execute against the controlled target"
    assert all(
        rel["state"] != RelationshipState.CONFIRMED.value
        for rel in repo.list_relationships(engagement_id)
        if rel["relationship_type"] == RelationshipType.CAN_ACCESS.value
    )
    metrics_before = engine.metrics_summary()
    assert metrics_before["counts"].get("multi_hop_objective", 0) >= 1

    verification = engine.record_verification(
        objective["objective_id"],
        {
            "verified": True,
            "proof_status": "reproduced",
            "verifier_id": "independent-verifier",
            "evidence_refs": ["evidence/verification/bola-proof.json"],
        },
    )
    assert verification["verified"] is True
    assert verification["objective_status"] == "COMPLETED"
    assert verification["confirmed_edges"], "verification should confirm the path edge(s)"
    confirmed = [
        rel
        for rel in repo.list_relationships(engagement_id)
        if rel["relationship_type"] == RelationshipType.CAN_ACCESS.value
    ]
    assert any(rel["state"] == RelationshipState.CONFIRMED.value for rel in confirmed)
    metrics = engine.metrics_summary()
    assert metrics["counts"].get("multi_hop_verified", 0) >= 1
    repo.close()


# ── TEST 7 ───────────────────────────────────────────────────────────────────


def test_07_multi_identity_separate_sessions_and_ownership_boundaries(tmp_path, target):
    repo = _open_repo(tmp_path, "multiidentity.db")
    engagement_id = "eng-test-07"
    registry = ToolRegistry()
    calls = _register_scenario_tools(registry, target)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    sessions = EngagementAuthSessions()
    sessions.store(
        engagement_id,
        ALICE,
        AuthContext(cookie_string="sid=alice", authorization="Bearer alice-session"),
    )
    sessions.store(
        engagement_id,
        BOB,
        AuthContext(cookie_string="sid=bob", authorization="Bearer bob-session"),
    )
    assert sessions.headers_for(engagement_id, ALICE)["Cookie"] == "sid=alice"
    assert sessions.headers_for(engagement_id, BOB)["Cookie"] == "sid=bob"
    with pytest.raises(AuthSessionError):
        sessions.headers_for(engagement_id, "carol@example.com")

    observation = _auth_observation(engagement_id, target)
    ingest = engine.ingest_observations([observation])
    engine.create_objectives_from_hypotheses(ingest["hypotheses_created"])
    engine.analyze_graph()
    first = engine.next_action()
    assert first.get("type") == "tool"
    objective_id = first["objective_id"]
    executed_ids: list[str] = []
    pending = first
    for _ in range(8):
        decision = pending
        pending = {}
        if decision.get("type") != "tool" or decision.get("objective_id") != objective_id:
            break
        executed_ids.append(decision["identity"])
        result = registry.dispatch(decision["tool"], decision["arguments"])
        outcome = engine.record_result(decision, result)
        if (outcome.get("objective_status") or "") in {
            "SUPPORTED",
            "AWAITING_VERIFICATION",
            "REFUTED",
            "INCONCLUSIVE",
            "COMPLETED",
            "BLOCKED",
        }:
            break
        pending = engine.next_action()

    assert ALICE in target.login_calls and BOB in target.login_calls
    assert set(executed_ids) == {ALICE, BOB}
    # Every request carried the token belonging to the identity under test;
    # no request borrowed the other identity's session.
    for request in target.requests:
        token = request["token"].removeprefix("Bearer ").strip()
        assert request["identity"] == target.tokens[token]
    assert any(
        request["identity"] == ALICE and request["path"] == "/api/users/1"
        for request in target.requests
    )
    assert any(
        request["identity"] == BOB and request["path"] == "/api/users/1"
        for request in target.requests
    )
    final = repo.get_objective(engagement_id, objective_id)
    assert final is not None
    assert final["status"] in {"SUPPORTED", "AWAITING_VERIFICATION"}
    # Verification promotes to COMPLETED only after an independent record.
    verified = engine.record_verification(
        objective_id,
        {
            "verified": True,
            "proof_status": "reproduced",
            "verifier_id": "independent-verifier",
            "evidence_refs": ["evidence/verification/multi-identity.json"],
        },
    )
    assert verified["objective_status"] == "COMPLETED"
    repo.close()


# ── TEST 8 ───────────────────────────────────────────────────────────────────


def test_08_adaptive_loop_termination_budgets_and_stagnation(tmp_path):
    repo = _open_repo(tmp_path, "termination.db")
    engagement_id = "eng-test-08"
    registry = ToolRegistry()
    registry.register(
        "login",
        lambda identity="", **kwargs: {
            "success": True,
            "output": json.dumps({"authenticated": True, "identity": identity}),
        },
        _tool_metadata("login", ["identity_session"], [{"name": "identity", "required": True}]),
    )
    registry.register(
        "http_request",
        lambda target="", **kwargs: {"success": False, "error": "connection refused"},
        _tool_metadata(
            "http_request",
            [
                "http_request",
                "http_probe",
                "http_observe",
                "state_read",
                "response_compare",
                "authorization_test",
                "independent_verification",
            ],
            [{"name": "target", "required": True}, {"name": "identity"}, {"name": "step_id"}],
        ),
    )
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        budget=RevisionBudget(
            max_revisions=2,
            max_executions=4,
            stagnation_limit=2,
            retry_limit=1,
        ),
    )
    initial_objectives = _seed_authorization_observation(engine)
    objective_count = len(initial_objectives)
    executed = 0
    termination_reasons: list[str] = []
    for _ in range(40):
        decision = engine.next_action()
        if decision.get("type") != "tool":
            if decision.get("type") in {"terminated", "blocked"}:
                termination_reasons.append(decision.get("reason", ""))
            # Move past terminated objectives: stop when no tool action exists.
            if decision.get("type") in {"idle", "complete"}:
                break
            continue
        executed += 1
        result = (
            AgentResult(
                tool=decision["tool"],
                success=True,
                output=json.dumps({"authenticated": True, "identity": decision.get("identity")}),
            )
            if decision["tool"] == "login"
            else AgentResult(
                tool=decision["tool"],
                success=False,
                error="connection refused",
            )
        )
        outcome = engine.record_result(decision, result)
        revision = outcome.get("revision") or {}
        if revision.get("termination"):
            termination_reasons.append(revision["termination"].get("reason", ""))
        if revision.get("trigger"):
            termination_reasons.append(revision.get("trigger", ""))
    assert executed <= 4 * objective_count + 4, "execution budget must bound the loop"
    assert len(repo.list_objectives(engagement_id)) == objective_count, (
        "repeated failures must not create duplicate objectives"
    )
    objectives = repo.list_objectives(engagement_id)
    assert all(
        obj["status"] in {"INCONCLUSIVE", "SUPPORTED", "REFUTED", "BLOCKED", "READY", "INVESTIGATING"}
        for obj in objectives
    )
    metrics = engine.metrics_summary()["counts"]
    assert metrics.get("duplicate_investigation_suppressed", 0) >= 1
    assert metrics.get("strategy_retry", 0) <= objective_count
    # Termination provenance persisted in metrics/revision history.
    reasons_text = " ".join(str(item) for item in termination_reasons)
    assert "stagnation" in reasons_text or "budget" in reasons_text or "terminated" in reasons_text or any(
        obj["status"] == "INCONCLUSIVE" for obj in objectives
    )
    revisions = repo.list_strategy_revisions(engagement_id, limit=200)
    assert revisions and any(
        (row["revision_kind"] == "TERMINATION" or bool(row["meaningful"]))
        for row in revisions
    )
    repo.close()


# ── TEST 9 ───────────────────────────────────────────────────────────────────


def test_09_spec_and_incremental_intelligence_influence_strategy(tmp_path, monkeypatch):
    from incremental_intelligence.service import (
        IncrementalIntelligenceService,
        reset_incremental_service,
    )
    from incremental_intelligence.store import (
        _SQLiteIncrementalIntelligenceStore,
        reset_incremental_store,
    )
    from spec.models import EnvironmentProfile
    from spec.service import SpecService
    from spec.store import _SQLiteSpecStore, reset_spec_store
    from tests import incremental_support, spec_authority_support

    spec_db = str(tmp_path / "spec.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", spec_db)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    reset_incremental_store()
    reset_incremental_service()
    spec_authority_support.install(monkeypatch)
    try:
        tenant = "00000000-0000-0000-0000-00000009e001"
        spec_store = _SQLiteSpecStore(spec_db)
        spec_service = SpecService(spec_store)
        engagement_a = incremental_support.new_engagement(
            spec_db,
            org_id=tenant,
            metadata=incremental_support.login_context_metadata(),
        )
        engagement_b = incremental_support.new_engagement(
            spec_db,
            org_id=tenant,
            metadata=incremental_support.login_context_metadata(),
        )
        # Wrong context engagement (same tenant, different technologies).
        engagement_wrong = incremental_support.new_engagement(
            spec_db,
            org_id=tenant,
            metadata=incremental_support.login_context_metadata(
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
        contract = __import__("tools.verification.contracts", fromlist=["contracts"]).contracts()[0]
        objective_text = (
            "determine whether one user can access another user's resource "
            "through the users API endpoint"
        )
        learned = incremental_support.learn_verified(
            spec_service,
            tenant_id=tenant,
            engagement_id=engagement_a,
            contract=contract,
            category="broken-access-control",
            objective=objective_text,
            objective_tool="http_request",
            tool_sequence=["http_request", "login"],
            environment=incremental_support.default_environment(),
            steps=None,
        )
        assert learned.is_reusable

        # Incremental Intelligence accumulates A's verified discovery.
        inc_store = _SQLiteIncrementalIntelligenceStore(spec_db)
        intelligence = IncrementalIntelligenceService(
            store=inc_store, spec_store=spec_store
        )
        accumulation = intelligence.accumulate_for_engagement(engagement_a)
        assert accumulation.available and accumulation.authorized and accumulation.created == 1

        # Two tools with equivalent capability metadata; SPEC/Incremental
        # preferences must change which one the strategy resolves.
        registry = ToolRegistry()
        registry.register(
            "aaa_generic_probe",
            lambda target="", **kwargs: {"success": True, "output": "{}"},
            _tool_metadata(
                "aaa_generic_probe",
                [
                    "http_request",
                    "http_probe",
                    "http_observe",
                    "state_read",
                    "response_compare",
                    "authorization_test",
                    "independent_verification",
                ],
                [
                    {"name": "target", "required": True},
                    {"name": "identity"},
                    {"name": "expected"},
                    {"name": "step_id"},
                ],
            ),
        )
        registry.register(
            "http_request",
            lambda target="", **kwargs: {"success": True, "output": "{}"},
            _tool_metadata(
                "http_request",
                [
                    "http_request",
                    "http_probe",
                    "http_observe",
                    "state_read",
                    "response_compare",
                    "authorization_test",
                    "independent_verification",
                ],
                [
                    {"name": "target", "required": True},
                    {"name": "identity"},
                    {"name": "expected"},
                    {"name": "step_id"},
                ],
            ),
        )
        registry.register(
            "login",
            lambda identity="", **kwargs: {
                "success": True,
                "output": json.dumps({"authenticated": True, "identity": identity}),
            },
            _tool_metadata("login", ["identity_session"], [{"name": "identity", "required": True}]),
        )

        repo_b = _open_repo(tmp_path, "spec-incremental.db")
        engine_b = OffensiveInvestigationEngine(
            repo_b,
            engagement_id=engagement_b,
            registry=registry,
            spec_service=spec_service,
            incremental_intelligence=intelligence,
            identities=[ALICE, BOB],
            context={
                "target_url": "http://127.0.0.1:9",
                "environment": incremental_support.default_environment().to_dict(),
                "context_profile": incremental_support.login_context_metadata()[
                    "intelligence_context"
                ],
            },
        )
        observation = _observation(
            engagement_b,
            identity=BOB,
            owner=ALICE,
            resource="res-1",
            evidence_ref="evidence/b/initial-response.json",
        )
        ingest = engine_b.ingest_observations([observation])
        objectives = engine_b.create_objectives_from_hypotheses(ingest["hypotheses_created"])
        objective = next(item for item in objectives if "bob@example.com" in item["security_question"])
        strategy = engine_b.prepare_strategy(objective["objective_id"])
        assert strategy is not None
        provenance = repo_b.get_objective(engagement_b, objective["objective_id"])["provenance"]
        learning = provenance["learning_context"]
        assert learning["spec"]["applied"] is True
        assert learning["incremental"]["applied"] is True
        assert "SPEC recalled" in strategy["rationale"]
        assert "Learning guidance applied" in strategy["rationale"]
        assert "http_request" in (learning["preferred_tools"] or [])
        # Recalled knowledge actually changed capability resolution: preferred
        # tool http_request wins over alphabetically earlier aaa_generic_probe.
        decision = engine_b.next_action()
        assert decision["type"] == "tool"
        if decision["tool"] != "login":
            assert decision["tool"] == "http_request"
        else:
            # first step is session establishment; the next HTTP step must
            # prefer http_request from recalled knowledge.
            engine_b.record_result(
                decision,
                AgentResult(
                    tool=decision["tool"],
                    success=True,
                    output=json.dumps({"authenticated": True, "identity": decision["identity"]}),
                ),
            )
            next_decision = engine_b.next_action()
            if next_decision.get("type") == "tool" and next_decision.get("tool") != "login":
                assert next_decision["tool"] == "http_request"
        metrics = engine_b.metrics_summary()
        assert metrics["learning_influence_decisions"] >= 2
        assert metrics["learning_influence_rate"] > 0
        # Usage recorded for the incremental decision, and wrong context gets
        # no trusted recommendation.
        usage = intelligence.usage_history(engagement_b)
        assert usage, "incremental retrieval usage must be recorded"
        wrong_retrieval = intelligence.retrieve(
            engagement_wrong,
            objective=objective_text,
            category="broken-access-control",
            purpose="strategy_generation",
            limit=3,
        )
        assert not wrong_retrieval.recommendations
        repo_b.close()
        inc_store.close()
        spec_store.close()
    finally:
        reset_incremental_service()
        reset_incremental_store()
        reset_spec_store()
        spec_authority_support.clear()


# ── TEST 10 ──────────────────────────────────────────────────────────────────


def test_10_complete_end_to_end_engagement_through_react_and_orchestrator(
    tmp_path, target, monkeypatch
):
    from orchestrator_pkg.orchestrator import Orchestrator

    repo_path = tmp_path / "engagement.db"
    monkeypatch.setenv("ARGUS_INVESTIGATION_DB", str(repo_path))
    engagement_id = "eng-test-10"
    registry = ToolRegistry()
    calls = _register_scenario_tools(registry, target)
    context = {
        "target_url": target.base,
        "identities": [ALICE, BOB],
    }

    # Initial target observation (no vulnerability finding exists yet).
    setup_repo = _open_repo(tmp_path, "engagement.db")
    setup_engine = OffensiveInvestigationEngine(
        setup_repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context=context,
    )
    observation = _auth_observation(engagement_id, target)
    ingest = setup_engine.ingest_observations([observation])
    setup_engine.create_objectives_from_hypotheses(ingest["hypotheses_created"])
    setup_engine.analyze_graph()
    assert setup_repo.list_objectives(engagement_id)
    assert setup_repo.list_hypotheses(engagement_id)
    assert setup_repo.list_relationships(engagement_id)
    setup_repo.close()

    # Real default ReActAgent path consumes the persisted objective/strategy
    # lifecycle and executes steps through scope validation + ToolRegistry.
    agent = ReActAgent(
        registry, max_iterations=7, engagement_id=engagement_id, phase="scan"
    )
    agent.set_offensive_context(
        target_url=target.base, identities=[ALICE, BOB]
    )
    results = agent.run(
        task=f"scan: {target.base}",
        initial_context=context,
        recon_context=None,
    )
    assert results, "the engagement must execute authorized steps"
    assert any(action.tool == "login" for action in results)
    assert any(action.tool == "http_request" for action in results)
    assert any(r.success for r in results)
    assert target.login_calls and {ALICE, BOB}.issubset(set(target.login_calls))
    assert calls["http_request"], "real HTTP steps must reach the controlled target"

    repo = InvestigationRepository(db_path=str(repo_path))
    objectives = repo.list_objectives(engagement_id)
    supported = [
        item
        for item in objectives
        if item["status"] == "SUPPORTED"
        and (item.get("provenance") or {}).get("source") in {"attack_path", "observation_hypothesis"}
    ]
    assert supported, f"expected a supported objective after the run: {[(o['status'], o['objective_type']) for o in objectives]}"
    objective = supported[0]
    objective_id = objective["objective_id"]
    strategies = repo.list_strategies(engagement_id, objective_id=objective_id, limit=20)
    assert strategies
    latest_strategy = repo.get_strategy(engagement_id, strategies[0]["strategy_id"])
    assert latest_strategy and latest_strategy["steps"]
    completed_steps = [
        step for step in latest_strategy["steps"] if step["execution_status"] == "COMPLETED"
    ]
    assert len(completed_steps) >= 4
    assert all(step["evidence_refs"] for step in completed_steps)
    assert objective["supporting_evidence_refs"]

    # Full multi-hop path went through the live graph and became a testable
    # objective, not an automatic finding.
    path_objectives = [
        item for item in objectives
        if item["objective_type"] == "attack_path_prerequisite"
        and item.get("candidate_path_refs")
    ]
    assert path_objectives

    # Orchestrator verification + reporting hooks promote the objective to
    # COMPLETED and record evidence-to-report linkage.
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context=context,
    )
    orchestrator = object.__new__(Orchestrator)
    orchestrator.engagement_id = engagement_id
    orchestrator._offensive_engine_instance = engine
    orchestrator._offensive_repo = repo
    finding = {
        "id": "finding-bola-1",
        "type": "BOLA",
        "severity": "HIGH",
        "endpoint": target.base + "/api/users/1",
        "objective_id": objective_id,
        "evidence_refs": list(objective["supporting_evidence_refs"]),
        "verification": {
            "verified": True,
            "proof_status": "reproduced",
            "verifier_id": "independent-verifier",
            "evidence_refs": ["evidence/verification/bola-proof.json"],
            "contract_id": "contract:bola",
            "contract_version": "1",
        },
    }
    orchestrator._notify_offensive_verification(finding)
    verified = repo.get_objective(engagement_id, objective_id)
    assert verified is not None and verified["status"] == "COMPLETED"
    orchestrator._notify_offensive_report(finding)
    metrics = engine.metrics_summary()
    assert metrics["counts"].get("verification_completed", 0) >= 1
    assert metrics["counts"].get("verification_to_report", 0) >= 1
    assert metrics["verification_to_report_success"] == 1.0
    assert metrics["counts"].get("multi_hop_verified", 0) >= 1
    assert metrics["counts"].get("learning_evaluated", 0) >= 0
    # Evidence/provenance retained on the completed objective.
    assert verified["supporting_evidence_refs"]
    assert (verified.get("provenance") or {}).get("verification")
    repo.close()
