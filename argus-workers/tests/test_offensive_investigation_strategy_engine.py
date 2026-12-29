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

from agent.agent_action import AgentAction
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
    server: _TargetServer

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

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/login":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except Exception:
            body = {}
        email = str(body.get("email") or body.get("username") or "")
        password = str(body.get("password") or "")
        if not email or self.server.credentials.get(email) != password:
            self._send(401, {"error": "invalid credentials"})
            return
        token = self.server.ensure_session(email)
        self.server.login_calls.append(email)
        self._send(200, {"token": token, "identity": email})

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
        self.credentials: dict[str, str] = {}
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


def _authoritative_verification(
    monkeypatch,
    tmp_path: Path,
    *,
    engagement_id: str,
    finding_id: str,
    evidence_refs: tuple[str, ...] = ("evidence/verification/bola-proof.json",),
    target: str = "",
    contract_id: str = "contract:bola",
    contract_version: str = "1",
    verifier_id: str = "independent-verifier",
    verifier_version: str = "1",
    proof_status: str = "reproduced",
    reproduced: bool = True,
    supported: bool = True,
    completed: bool = True,
    real_http: bool = True,
    authorized: bool = True,
    blocked_reason: str = "",
    stale: bool = False,
    package_overrides: dict[str, Any] | None = None,
) -> tuple[str | None, dict[str, Any]]:
    """Persist a real verification_results row in local mode and return payload."""
    from types import SimpleNamespace

    from database.repositories.verification_repository import VerificationRepository

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    db_path = tmp_path / "verification_authority.db"
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db_path))
    contract = SimpleNamespace(
        contract_id=contract_id,
        version=contract_version,
        verifier_id=verifier_id,
        verifier_version=verifier_version,
    )
    refs = list(evidence_refs)
    evidence: dict[str, Any] = {
        "finding_id": finding_id,
        "real_http": real_http,
        "proof_status": proof_status,
        "contract_id": contract_id,
        "contract_version": contract_version,
        "verifier_id": verifier_id,
        "verifier_version": verifier_version,
        "reproduced": reproduced,
        "artifacts": [{"path": ref} for ref in refs],
    }
    if package_overrides:
        evidence.update(package_overrides)
    repo = VerificationRepository()
    try:
        result_id = repo.record(
            engagement_id=engagement_id,
            finding_id=finding_id,
            target=target,
            contract=contract,
            proof_status=proof_status,
            reproduced=reproduced,
            evidence_refs=refs,
            evidence=evidence,
            scope_context={"engagement_id": engagement_id, "mode": "http"},
            authorization_context={"authorized": authorized},
            supported=supported,
            completed=completed,
            blocked_reason=blocked_reason,
        )
    finally:
        close = getattr(repo, "close", None)
        if callable(close):
            close()
    if stale and result_id:
        import sqlite3

        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "UPDATE verification_results SET created_at = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", result_id),
        )
        conn.commit()
        conn.close()
    payload = {
        "verification_result_id": result_id,
        "finding_id": finding_id,
        "proof_status": proof_status,
        "contract_id": contract_id,
        "contract_version": contract_version,
        "verifier_id": verifier_id,
        "verifier_version": verifier_version,
        "evidence_refs": refs,
    }
    return result_id, payload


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
    monkeypatch_agent._offensive_engine = engine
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
    assert outcome2["objective_status"] in {
        "INVESTIGATING",
        "ASSIGNED",
        "RUNNING",
        "SUPPORTED",
        "INCONCLUSIVE",
    }
    assert repo.get_objective(engagement_id, objective_id) is not None

    # The revised strategy is executable through the governed ReAct path.
    agent = ReActAgent(
        registry, max_iterations=2, engagement_id=engagement_id, phase="scan"
    )
    agent._offensive_repo = repo
    agent._offensive_engine = engine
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


def test_06_multi_hop_attack_path_reasoning_live_graph(tmp_path, target, monkeypatch):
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

    _result_id, proof_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-multihop-1",
        target=target.base + "/api/users/1",
    )
    verification = engine.record_verification(
        objective["objective_id"], proof_payload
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


def test_07_multi_identity_separate_sessions_and_ownership_boundaries(tmp_path, target, monkeypatch):
    repo = _open_repo(tmp_path, "multiidentity.db")
    engagement_id = "eng-test-07"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)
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
    # Verification promotes to COMPLETED only after an independent persisted record.
    _result_id, proof_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-multi-identity-1",
        evidence_refs=("evidence/verification/multi-identity.json",),
        target=target.base + "/api/users/1",
    )
    verified = engine.record_verification(objective_id, proof_payload)
    assert verified["verified"] is True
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
        # SPEC recall is engagement-scoped. Seed B with its own verified
        # experience for this objective so the strategy exercises both SPEC
        # recall and cross-engagement Incremental Intelligence retrieval.
        learned_b = incremental_support.learn_verified(
            spec_service,
            tenant_id=tenant,
            engagement_id=engagement_b,
            contract=contract,
            action_id="b-spec-seed",
            category="broken-access-control",
            objective=objective_text,
            objective_tool="http_request",
            tool_sequence=["http_request", "login"],
            environment=incremental_support.default_environment(),
            steps=None,
        )
        assert learned_b.is_reusable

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
    _result_id, proof_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-bola-1",
        target=target.base + "/api/users/1",
    )
    finding = {
        "id": "finding-bola-1",
        "type": "BOLA",
        "severity": "HIGH",
        "endpoint": target.base + "/api/users/1",
        "objective_id": objective_id,
        "evidence_refs": list(objective["supporting_evidence_refs"]),
        "verification": {
            **proof_payload,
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


# ---------------------------------------------------------------------------
# Remediation tests A-F (review findings F-01 to F-09)
# ---------------------------------------------------------------------------


def test_a_verification_integrity_requires_authoritative_record(
    tmp_path, target, monkeypatch
):
    repo = _open_repo(tmp_path, "verification-integrity.db")
    engagement_id = "eng-test-A"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    observation = _observation(
        engagement_id,
        target=target.base + "/api/users/1",
        status_code=200,
        allowed=True,
    )
    engine.ingest_observations([observation])
    objective = engine._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob@example.com access alice@example.com's resource?",
        statement="Test cross-user access to resource res-1.",
        security_question=(
            "Can bob@example.com access the resource res-1 owned by alice@example.com?"
        ),
        rationale="Observed response requires a differential authorization test.",
        target_refs=["identity:bob@example.com", "resource:res-1"],
        canonical_key="A:verification-integrity",
        supporting_evidence_refs=["evidence/initial-response.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.9,
        confidence=0.7,
        created_by="acceptance-test",
    )
    assert objective is not None
    objective_id = objective["objective_id"]

    assert engine.record_verification(objective_id, {"status": "success"})["verified"] is False
    assert engine.record_verification(objective_id, {"verified": True})["verified"] is False

    _rid, wrong_finding = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-other",
        target=target.base + "/wrong-finding",
    )
    mismatch = dict(wrong_finding)
    mismatch["finding_id"] = "finding-A"
    assert engine.record_verification(objective_id, mismatch)["verified"] is False

    _rid, stale = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-A",
        target=target.base + "/stale",
        stale=True,
    )
    assert engine.record_verification(objective_id, stale)["verified"] is False

    _rid, incomplete = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-A",
        target=target.base + "/incomplete",
        completed=False,
    )
    assert engine.record_verification(objective_id, incomplete)["verified"] is False

    _rid, no_http = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-A",
        target=target.base + "/no-http",
        real_http=False,
    )
    assert engine.record_verification(objective_id, no_http)["verified"] is False

    _rid, wrong_target = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-A",
        target=target.base + "/wrong-target",
    )
    assert engine.record_verification(objective_id, wrong_target)["verified"] is False

    _rid, good = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-A",
        target=target.base + "/good",
        evidence_refs=("evidence/verification/bola-proof.json",),
        package_overrides={"resource": "res-1", "identity": BOB},
    )
    bad_ref = dict(good)
    bad_ref["evidence_refs"] = ["evidence/not-in-record.json"]
    assert engine.record_verification(objective_id, bad_ref)["verified"] is False

    tampered = dict(good)
    tampered["verifier_id"] = "invented-verifier"
    assert engine.record_verification(objective_id, tampered)["verified"] is False

    rejected = repo.get_objective(engagement_id, objective_id)
    assert rejected is not None and rejected["status"] != "COMPLETED"
    assert all(
        rel["state"] != RelationshipState.CONFIRMED.value
        for rel in repo.list_relationships(engagement_id)
    )

    accepted = engine.record_verification(objective_id, good)
    assert accepted["verified"] is True
    assert accepted["objective_status"] == "COMPLETED"
    assert accepted["confirmed_edges"]


def _register_production_identity_tools(
    registry: ToolRegistry,
    scenario: _TargetServer,
    engagement_id: str,
) -> dict[str, list[dict[str, Any]]]:
    """Tools with production login/http_request parameter schemas and session use."""
    from agent.auth_sessions import get_engagement_sessions, persist_auth_context
    from tool_core.base import ToolContext
    from tool_core.result import ToolStatus
    from tools.http_request import HttpRequestTool

    calls: dict[str, list[dict[str, Any]]] = {"login": [], "http_request": []}

    def login(target: str = "", extra: str = "", **kwargs: Any) -> dict[str, Any]:
        try:
            payload = json.loads(extra or "{}")
        except Exception:
            payload = {}
        email = str(payload.get("email") or payload.get("username") or "")
        password = str(payload.get("password") or "")
        if not email or not password:
            return {"success": False, "error": "credentials required"}
        parsed_target = urllib.parse.urlsplit(str(target))
        login_url = (
            f"{parsed_target.scheme}://{parsed_target.netloc}/login"
            if parsed_target.scheme and parsed_target.netloc
            else str(target).rstrip("/") + "/login"
        )
        request = urllib.request.Request(
            login_url,
            data=json.dumps({"email": email, "password": password}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return {"success": False, "error": f"login failed HTTP {exc.code}"}
        token = str(data.get("token") or "")
        if not token:
            return {"success": False, "error": "login returned no token"}
        context = AuthContext(
            session=object(), authorization=f"Bearer {token}", email=email
        )
        persist_auth_context(
            engagement_id,
            context,
            identity=email,
            sessions=get_engagement_sessions(engagement_id),
        )
        calls["login"].append({"email": email, "token": token})
        return {
            "success": True,
            "output": json.dumps({"authenticated": True, "identity": email}),
        }

    def http_request(
        target: str = "",
        method: str = "GET",
        headers: Any = "",
        body: Any = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        context = ToolContext(target=target, engagement_id=engagement_id)
        context._headers = headers
        context._method = method
        context._body = body
        calls["http_request"].append(
            {"target": target, "method": method, "headers": headers}
        )
        result = HttpRequestTool().execute(context)
        if result.status not in {ToolStatus.SUCCESS, ToolStatus.SUCCESS_EMPTY}:
            return {
                "success": False,
                "error": str(getattr(result, "error_message", "") or result.status),
            }
        return {"success": True, "output": result.stdout}

    registry.register(
        "login",
        login,
        _tool_metadata(
            "login",
            ["identity_session"],
            [{"name": "target", "required": True}, {"name": "extra"}],
        ),
    )
    registry.register(
        "http_request",
        http_request,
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
                {"name": "method"},
                {"name": "headers"},
                {"name": "body"},
            ],
        ),
    )
    return calls


def test_b_production_identity_separation_and_fail_closed(
    tmp_path, target, monkeypatch
):
    from agent.auth_sessions import clear_engagement_sessions, get_engagement_sessions

    engagement_id = "eng-test-B"
    target.credentials = {ALICE: "pw-alice", BOB: "pw-bob"}
    clear_engagement_sessions(engagement_id)
    repo = _open_repo(tmp_path, "identity.db")
    registry = ToolRegistry()
    calls = _register_production_identity_tools(registry, target, engagement_id)
    credentials = {
        ALICE: {"email": ALICE, "password": "pw-alice"},
        BOB: {"email": BOB, "password": "pw-bob"},
    }
    context = {
        "target_url": target.base,
        "identities": [ALICE, BOB],
        "identity_credentials": credentials,
    }
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context=context,
    )
    objective = engine._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob@example.com access alice@example.com's resource?",
        statement="Test cross-user access to resource res-1.",
        security_question=(
            "Can bob@example.com access the resource res-1 owned by alice@example.com?"
        ),
        rationale="Need authenticated owner and non-owner probes.",
        target_refs=[target.base + "/api/users/1", "resource:res-1"],
        canonical_key="B:identity",
        supporting_evidence_refs=["evidence/seed.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.95,
        confidence=0.7,
        provenance={"owner": ALICE, "actor": BOB, "resource": "res-1"},
        created_by="acceptance-test",
    )
    assert objective is not None and objective["status"] == "READY"
    agent = ReActAgent(
        registry, max_iterations=8, engagement_id=engagement_id, phase="scan"
    )
    agent._offensive_repo = repo
    agent.set_offensive_context(
        target_url=target.base,
        identities=[ALICE, BOB],
        identity_credentials=credentials,
    )
    results = agent.run(
        task=f"scan: {target.base}", initial_context=context, recon_context=None
    )
    assert any(result.success for result in results)

    sessions = get_engagement_sessions(engagement_id)
    alice_headers = sessions.headers_for(engagement_id, ALICE)
    bob_headers = sessions.headers_for(engagement_id, BOB)
    assert alice_headers.get("Authorization")
    assert bob_headers.get("Authorization")
    assert alice_headers["Authorization"] != bob_headers["Authorization"]
    assert ALICE in target.login_calls and BOB in target.login_calls

    seen_identities = set()
    for request in target.requests:
        if request["path"] != "/api/users/1":
            continue
        header = str(request.get("token") or "")
        token = header.removeprefix("Bearer ").strip()
        assert token in target.tokens
        authenticated = target.tokens[token]
        assert request["identity"] == authenticated
        seen_identities.add(authenticated)
    assert seen_identities == {ALICE, BOB}
    assert calls["http_request"]

    # Missing secondary identity is required, never silently mapped to the primary.
    step = StrategyStep(
        id="s:secondary-probe",
        step_order=0,
        intent="probe_cross_identity_access",
        description="Compare access across identities",
        required_capabilities=("http_request",),
        identity="secondary",
    )
    missing_identity_engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE],
        context=context,
    )
    resolution = missing_identity_engine.resolver.resolve(
        step, target=target.base + "/api/users/1", identity=""
    )
    assert resolution.status == "REQUIRES_OPERATOR_INPUT"
    identity_resolution = missing_identity_engine._identity_resolution("secondary")
    assert identity_resolution.status == "REQUIRES_OPERATOR_INPUT"
    assert identity_resolution.identity == ""

    # Configured secondary identity without credentials fails closed before any tool runs.
    clear_engagement_sessions("eng-test-B3")
    repo3 = _open_repo(tmp_path, "identity3.db")
    registry3 = ToolRegistry()
    calls3 = _register_production_identity_tools(registry3, target, "eng-test-B3")
    context3 = {
        "target_url": target.base,
        "identities": [ALICE, BOB],
        "identity_credentials": {ALICE: {"email": ALICE, "password": "pw-alice"}},
    }
    engine3 = OffensiveInvestigationEngine(
        repo3,
        engagement_id="eng-test-B3",
        registry=registry3,
        identities=[ALICE, BOB],
        context=context3,
    )
    objective3 = engine3._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob@example.com access alice@example.com's resource?",
        statement="Test cross-user access to resource res-1.",
        security_question=(
            "Can bob@example.com access the resource res-1 owned by alice@example.com?"
        ),
        rationale="Need authenticated owner and non-owner probes.",
        target_refs=[target.base + "/api/users/1", "resource:res-1"],
        canonical_key="B3:identity",
        supporting_evidence_refs=["evidence/seed.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.95,
        confidence=0.7,
        provenance={"owner": ALICE, "actor": BOB, "resource": "res-1"},
        created_by="acceptance-test",
    )
    assert objective3 is not None and objective3["status"] == "READY"
    agent3 = ReActAgent(
        registry3, max_iterations=3, engagement_id="eng-test-B3", phase="scan"
    )
    agent3._offensive_repo = repo3
    agent3.set_offensive_context(
        target_url=target.base,
        identities=[ALICE, BOB],
        identity_credentials=context3["identity_credentials"],
    )
    login_before = len(target.login_calls)
    results3 = agent3.run(
        task=f"scan: {target.base}", initial_context=context3, recon_context=None
    )
    assert any("REQUIRES_OPERATOR_INPUT" in str(r.error or "") for r in results3)
    assert len(target.login_calls) == login_before
    assert not calls3["http_request"]


def _http_observation(
    index: int,
    identity: str,
    *,
    endpoint: str,
    status_code: int = 200,
    allowed: bool = True,
    owner: str | None = ALICE,
    resource: str | None = "res-1",
) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "method": "GET",
        "endpoint": endpoint,
        "identity": identity,
        "allowed": allowed,
    }
    if owner is not None:
        facts["owner"] = owner
    if resource is not None:
        facts["resource"] = resource
    return {
        "observation_id": f"obs-{index}",
        "engagement_id": "eng-test-C",
        "kind": "http_response",
        "summary": f"GET {endpoint} -> HTTP {status_code}",
        "target": endpoint,
        "status_code": status_code,
        "evidence_ref": f"evidence/c-{index}.json",
        "facts": facts,
        "source_tool": "http_request",
    }


def test_c_hypothesis_evaluation_correlates_evidence_and_avoids_bogus_bola(tmp_path):
    repo = _open_repo(tmp_path, "hypothesis-evaluation.db")
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id="eng-test-C",
        identities=[ALICE, BOB],
        context={"target_url": "http://target.invalid"},
    )
    endpoint_a = "http://target.invalid/api/users/1"
    endpoint_b = "http://target.invalid/api/users/2"
    hypothesis = {
        "statement": "bob@example.com can read alice@example.com's resource",
        "security_question": (
            "Can bob@example.com access the resource res-1 owned by alice@example.com?"
        ),
        "target_entities": [endpoint_a, "resource:res-1"],
    }

    def assess(observations: list[dict[str, Any]]) -> dict[str, Any]:
        return engine._assess_hypothesis_against_observations(
            hypothesis, observations
        )

    owner_ok = _http_observation(1, ALICE, endpoint=endpoint_a, allowed=True)
    actor_ok = _http_observation(2, BOB, endpoint=endpoint_a, allowed=True)
    actor_denied = _http_observation(3, BOB, endpoint=endpoint_a, status_code=403, allowed=False)
    owner_denied = _http_observation(4, ALICE, endpoint=endpoint_a, status_code=403, allowed=False)
    anon_denied = _http_observation(5, "", endpoint=endpoint_a, status_code=401, allowed=False)
    unrelated_ok = _http_observation(
        6, BOB, endpoint=endpoint_b, allowed=True, owner="carol@example.com", resource="res-2"
    )
    actor_ok_no_owner_facts = _http_observation(
        7, BOB, endpoint=endpoint_a, allowed=True, owner=None, resource=None
    )

    assert assess([owner_ok])["status"] == "INCONCLUSIVE"
    assert assess([owner_ok, unrelated_ok])["status"] == "INCONCLUSIVE"
    assert assess([owner_ok, actor_ok])["status"] == "SUPPORTED"
    assert assess([owner_ok, actor_denied])["status"] == "REFUTED"
    assert assess([owner_denied, actor_denied])["status"] == "INCONCLUSIVE"
    assert assess([owner_ok, actor_ok_no_owner_facts])["status"] == "INCONCLUSIVE"
    assert assess([owner_ok, actor_ok, actor_denied])["status"] == "INCONCLUSIVE"

    anonymous_hypothesis = {
        "statement": "anonymous requests can read the protected resource",
        "security_question": (
            "Can an anonymous or unauthenticated request access the protected "
            "resource at /api/users/1 owned by alice@example.com?"
        ),
        "target_entities": [endpoint_a, "resource:res-1"],
    }
    anonymous_ok = _http_observation(8, "", endpoint=endpoint_a, allowed=True)

    def assess_anonymous(observations: list[dict[str, Any]]) -> dict[str, Any]:
        return engine._assess_hypothesis_against_observations(
            anonymous_hypothesis, observations
        )

    assert assess_anonymous([owner_ok, anon_denied])["status"] == "REFUTED"
    assert assess_anonymous([anon_denied])["status"] == "INCONCLUSIVE"
    assert assess_anonymous([owner_ok, anonymous_ok])["status"] == "SUPPORTED"
    assert assess_anonymous([anonymous_ok])["status"] == "INCONCLUSIVE"
    assert assess([owner_ok, actor_ok, actor_denied])["status"] == "INCONCLUSIVE"
    assert assess([owner_ok, actor_ok, owner_denied])["status"] == "INCONCLUSIVE"


def test_d_genuine_llm_reasoning_produces_proposals_outside_templates(tmp_path, target):
    from investigation_intelligence.llm_proposer import build_llm_proposer
    from llm_client import LLMResponse

    class _FakeLLMClient:
        model = "fake-reasoner"
        api_key = "test-key"

        def __init__(self) -> None:
            self.calls: list[Any] = []

        def is_available(self) -> bool:
            return True

        def chat_sync(self, *, messages, **kwargs):
            self.calls.append(messages)
            payload = json.loads(messages[-1]["content"])
            if "objective" in payload:
                result = {
                    "reasoning": "Compare cached exports across identities.",
                    "steps": [
                        {
                            "intent": "establish_cache_context",
                            "description": "Request the export endpoint and record cache headers.",
                            "required_capabilities": ["http_request"],
                            "expected_observation": "Response includes cache headers.",
                            "disconfirming_observation": "Response has no cache headers.",
                            "identity": "primary",
                            "target_entities": [],
                        },
                        {
                            "intent": "compare_identity_cache",
                            "description": "Request the same export endpoint as the other identity.",
                            "required_capabilities": ["http_request", "authorization_test"],
                            "expected_observation": "Other identity receives the same cached export.",
                            "disconfirming_observation": "Different export or cache miss.",
                            "identity": "secondary",
                            "target_entities": [],
                        },
                    ],
                }
            else:
                obs = payload["observations"][-1]
                subject = str(obs.get("subject") or obs.get("target") or "export")
                result = {
                    "hypotheses": [
                        {
                            "statement": (
                                f"Cacheable response for {subject} may leak another "
                                "identity's export"
                            ),
                            "suspected_behavior": "cross-user cache exposure",
                            "explanation": (
                                "An unusual public cache header on a per-user export "
                                "endpoint may create a shared-cache leak."
                            ),
                            "security_question": (
                                f"Does the shared cache for {subject} serve one "
                                "identity's export to another identity?"
                            ),
                            "target_entities": [str(obs.get("target") or subject)],
                            "source_observation_ids": [obs["observation_id"]],
                            "supporting_criteria": ["Another identity receives the same cached export."],
                            "disconfirming_criteria": ["Cache is partitioned by identity."],
                            "uncertainty": "low confidence",
                            "confidence": 0.6,
                        }
                    ]
                }
            return LLMResponse(
                text=json.dumps(result),
                cost_usd=0.0,
                input_tokens=1,
                output_tokens=1,
            )

    def build_engine(db_name: str, client: _FakeLLMClient):
        repo = _open_repo(tmp_path, db_name)
        registry = ToolRegistry()
        _register_scenario_tools(registry, target)
        engine = OffensiveInvestigationEngine(
            repo,
            engagement_id="eng-test-D",
            registry=registry,
            identities=[ALICE, BOB],
            context={"target_url": target.base},
            llm_proposer=build_llm_proposer(llm_client=client),
        )
        return repo, registry, engine

    client_one = _FakeLLMClient()
    repo, registry, engine = build_engine("llm-one.db", client_one)
    observation_one = Observation(
        "eng-test-D",
        "http_response",
        "GET /api/export -> HTTP 200 cache HIT",
        source_tool="http_request",
        subject="GET /api/export",
        target=target.base + "/api/export",
        status_code=200,
        facts={
            "method": "GET",
            "endpoint": target.base + "/api/export",
            "identity": ALICE,
            "cache_control": "public, max-age=3600",
            "cache_status": "HIT",
        },
        evidence_ref="evidence/cache-export.json",
    )
    ingest = engine.ingest_observations([observation_one])
    llm_hypotheses = [h for h in ingest["hypotheses_created"] if h.get("created_by") == "llm_validated"]
    assert llm_hypotheses, "LLM proposer must create a validated hypothesis outside templates"
    assert "Cacheable response for GET /api/export" in llm_hypotheses[0]["statement"]
    assert observation_one.observation_id in llm_hypotheses[0]["source_observation_ids"]
    objective = engine.create_objectives_from_hypotheses([llm_hypotheses[0]])[0]
    assert "Cacheable response for GET /api/export" in objective["statement"]
    strategy = engine.prepare_strategy(objective["objective_id"])
    assert strategy is not None
    assert strategy.get("reasoning_mode") == "llm_validated"
    step_intents = [step["intent"] for step in strategy["steps"]]
    assert step_intents == ["establish_cache_context", "compare_identity_cache"]
    action = engine.next_action()
    assert action["type"] == "tool"
    assert action["step_intent"] == "establish_cache_context"
    assert action["identity"] == ALICE

    # Same observation leads to a different proposal when the observation differs.
    client_two = _FakeLLMClient()
    repo2, _registry2, engine2 = build_engine("llm-two.db", client_two)
    observation_two = Observation(
        "eng-test-D",
        "http_response",
        "POST /api/billing/export -> HTTP 200 cache HIT",
        source_tool="http_request",
        subject="POST /api/billing/export",
        target=target.base + "/api/billing/export",
        status_code=200,
        facts={
            "method": "POST",
            "endpoint": target.base + "/api/billing/export",
            "identity": ALICE,
            "cache_control": "public, max-age=3600",
            "cache_status": "HIT",
        },
        evidence_ref="evidence/cache-billing.json",
    )
    ingest_two = engine2.ingest_observations([observation_two])
    llm_two = [h for h in ingest_two["hypotheses_created"] if h.get("created_by") == "llm_validated"]
    assert llm_two
    assert "POST /api/billing/export" in llm_two[0]["statement"]
    assert llm_two[0]["statement"] != llm_hypotheses[0]["statement"]
    assert len(client_one.calls) >= 1 and len(client_two.calls) >= 1

    # Invalid evidence references are rejected and never persisted as validated.
    class _InvalidClient(_FakeLLMClient):
        def chat_sync(self, *, messages, **kwargs):
            payload = json.loads(messages[-1]["content"])
            if "objective" in payload:
                return super().chat_sync(messages=messages, **kwargs)
            return LLMResponse(
                text=json.dumps(
                    {
                        "hypotheses": [
                            {
                                "statement": "Invented finding",
                                "source_observation_ids": ["obs-does-not-exist"],
                                "evidence_refs": ["evidence/fake.json"],
                            }
                        ]
                    }
                ),
                cost_usd=0.0,
                input_tokens=1,
                output_tokens=1,
            )

    _repo3, _registry3, engine3 = build_engine("llm-invalid.db", _InvalidClient())
    ingest_three = engine3.ingest_observations([observation_one])
    assert not [
        h for h in ingest_three["hypotheses_created"] if h.get("created_by") == "llm_validated"
    ]


def test_e_dynamic_graph_feedback_discovers_and_executes_path_objective(
    tmp_path, target, monkeypatch
):
    monkeypatch.setenv("ARGUS_INVESTIGATION_DB", str(tmp_path / "dynamic.db"))
    engagement_id = "eng-test-E"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)
    repo = _open_repo(tmp_path, "dynamic.db")
    setup = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    objective = setup._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob@example.com access alice@example.com's resource?",
        statement="Test cross-user access to resource res-1.",
        security_question=(
            "Can bob@example.com access the resource res-1 owned by alice@example.com?"
        ),
        rationale="Investigate cross-identity access to the resource endpoint.",
        target_refs=[target.base + "/api/users/1", "resource:res-1"],
        canonical_key="E:dynamic-root",
        supporting_evidence_refs=["evidence/dynamic-seed.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.9,
        confidence=0.6,
        provenance={"source": "manual_seed", "owner": ALICE, "actor": BOB, "resource": "res-1"},
        created_by="acceptance-test",
    )
    assert objective is not None and objective["status"] == "READY"
    assert not [
        item
        for item in repo.list_objectives(engagement_id)
        if item["objective_type"] == "attack_path_prerequisite"
    ]
    setup.prepare_strategy(objective["objective_id"])
    repo.close()

    agent = ReActAgent(
        registry, max_iterations=12, engagement_id=engagement_id, phase="scan"
    )
    agent.set_offensive_context(target_url=target.base, identities=[ALICE, BOB])
    results = agent.run(
        task=f"scan: {target.base}",
        initial_context={"target_url": target.base, "identities": [ALICE, BOB]},
        recon_context=None,
    )
    assert any(result.success for result in results)

    repo2 = InvestigationRepository(db_path=str(tmp_path / "dynamic.db"))
    objectives = repo2.list_objectives(engagement_id)
    path_objectives = [
        item
        for item in objectives
        if item["objective_type"] == "attack_path_prerequisite"
        and (item.get("provenance") or {}).get("source") == "attack_path"
    ]
    assert path_objectives, (
        "ReAct execution must create a graph-path objective without manual seeding"
    )
    executed_path_steps: list[str] = []
    for path_objective in path_objectives:
        strategy = repo2.latest_strategy(
            engagement_id, path_objective["objective_id"]
        )
        for step in (strategy or {}).get("steps") or []:
            if step.get("execution_status") == "COMPLETED" and step.get("evidence_refs"):
                executed_path_steps.append(step["step_id"])
    assert executed_path_steps, (
        "the newly discovered path objective must be executed through the strategy lifecycle"
    )


def test_f_concurrent_workers_fencing_recovery_and_idempotency(tmp_path, target):
    from datetime import UTC, datetime, timedelta

    repo = _open_repo(tmp_path, "concurrency.db")
    engagement_id = "eng-test-F"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)
    clock_now = [datetime(2026, 1, 1, tzinfo=UTC)]

    def clock():
        return clock_now[0]

    def make_engine(agent_id: str) -> OffensiveInvestigationEngine:
        return OffensiveInvestigationEngine(
            repo,
            engagement_id=engagement_id,
            registry=registry,
            identities=[ALICE, BOB],
            context={"target_url": target.base, "objective_lease_seconds": 5},
            agent_id=agent_id,
            clock=clock,
        )

    setup = make_engine("setup")
    objective = setup._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob@example.com access alice@example.com's resource?",
        statement="Test cross-user access to resource res-1.",
        security_question=(
            "Can bob@example.com access the resource res-1 owned by alice@example.com?"
        ),
        rationale="Concurrent workers must not duplicate the same action.",
        target_refs=[target.base + "/api/users/1", "resource:res-1"],
        canonical_key="F:claims",
        supporting_evidence_refs=["evidence/concurrency-seed.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.9,
        confidence=0.6,
        provenance={"owner": ALICE, "actor": BOB, "resource": "res-1"},
        created_by="acceptance-test",
    )
    assert objective is not None
    objective_id = objective["objective_id"]
    setup.prepare_strategy(objective_id)

    worker_one = make_engine("worker-1")
    worker_two = make_engine("worker-2")
    action_one = worker_one.next_action()
    assert action_one["type"] == "tool"
    assert action_one["claim_token"]
    claimed = repo.get_objective(engagement_id, objective_id)
    assert claimed is not None
    assert claimed["assigned_agent_id"] == worker_one.execution_owner_id
    assert claimed["assigned_agent_id"].startswith("worker-1:")
    assert claimed["status"] in {"ASSIGNED", "RUNNING"}

    busy = worker_two.next_action()
    assert busy["type"] == "busy"

    # Worker 1 executes the external tool, then terminates before recording the result.
    tool_result = registry.dispatch(action_one["tool"], action_one["arguments"])
    assert getattr(tool_result, "success", False) is True

    # Lease expires and worker 2 takes over with a new fenced claim.
    clock_now[0] = clock_now[0] + timedelta(seconds=30)
    recovery = worker_two.next_action()
    assert recovery["type"] == "recovery_required"
    assert recovery["execution_id"] == action_one["execution_id"]
    assert recovery["claim_token"]

    stale = worker_one.record_result(action_one, tool_result)
    assert stale.get("fenced") is True or stale.get("error") == "claim_lost"

    observations_before = len(repo.list_observations(engagement_id, limit=1000))
    recovered = worker_two.record_result(recovery, tool_result)
    assert recovered.get("duplicate") is not True
    assert recovered.get("objective_id") == objective_id
    observations_after = len(repo.list_observations(engagement_id, limit=1000))
    assert observations_after > observations_before

    replay = worker_two.record_result(recovery, tool_result)
    assert replay.get("duplicate") is True
    assert len(repo.list_observations(engagement_id, limit=1000)) == observations_after


# ---------------------------------------------------------------------------
# Third remediation pass tests (F-10 to F-18)
# ---------------------------------------------------------------------------


def test_f10_execution_owner_identity_is_unique_and_fences_claims(tmp_path, target):
    repo = _open_repo(tmp_path, "f10.db")
    engagement_id = "eng-test-F10"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)
    context = {"target_url": target.base}
    worker_a = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context=context,
        agent_id="react-agent",
    )
    worker_b = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        registry=registry,
        identities=[ALICE, BOB],
        context=context,
        agent_id="react-agent",
    )
    assert worker_a.execution_owner_id != worker_b.execution_owner_id
    assert worker_a.execution_owner_id.startswith("react-agent:")
    assert worker_b.execution_owner_id.startswith("react-agent:")

    objective = worker_a._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob access alice resource?",
        statement="Test cross-user access.",
        security_question="Can bob access alice resource res-1?",
        rationale="Claim ownership test.",
        target_refs=[target.base + "/api/users/1", "resource:res-1"],
        canonical_key="F10:claims",
        supporting_evidence_refs=["evidence/f10.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.9,
        confidence=0.6,
        provenance={"owner": ALICE, "actor": BOB, "resource": "res-1"},
        created_by="acceptance-test",
    )
    assert objective is not None
    objective_id = objective["objective_id"]
    worker_a.prepare_strategy(objective_id)
    action = worker_a.next_action()
    assert action["type"] == "tool"
    claimed = repo.get_objective(engagement_id, objective_id)
    assert claimed is not None
    assert claimed["assigned_agent_id"] == worker_a.execution_owner_id
    assert worker_a._owned_claim_tokens.get(objective_id) == action["claim_token"]
    # A second worker with the same logical agent name must not heartbeat or
    # steal the live claim.
    assert worker_b._owned_claim_tokens.get(objective_id) is None
    busy = worker_b.next_action()
    assert busy["type"] == "busy"
    assert repo.get_objective(engagement_id, objective_id)["assigned_agent_id"] == worker_a.execution_owner_id


def test_f11_llm_context_and_proposer_strip_secrets_and_record_budget():
    from investigation_intelligence.context_safety import project_llm_request
    from investigation_intelligence.llm_proposer import LLMProposer, build_llm_proposer
    from runtime.engagement_budget import BudgetUsage, EngagementBudgetLedger

    secret = "super-secret-value-123"
    request = {
        "engagement_id": "eng-llm",
        "observations": [
            {
                "observation_id": "obs-1",
                "kind": "http_response",
                "status_code": 200,
                "evidence_ref": "evidence/obs-1.json",
                "facts": {
                    "identity": BOB,
                    "endpoint": "https://target.test/api/users/1",
                    "authorization": f"Bearer {secret}",
                    "password": secret,
                    "headers": {"Cookie": f"sid={secret}"},
                },
            }
        ],
        "context": {
            "target_url": "https://target.test",
            "objective_statement": f"GET /api/users/1 Authorization: Bearer {secret}",
            "identity_credentials": {BOB: {"password": secret}},
            "credentials": {"token": secret},
            "headers": {"Authorization": f"Bearer {secret}"},
            "password": secret,
            "identities": [ALICE, BOB],
        },
    }
    projected = project_llm_request(request)
    projected_text = json.dumps(projected)
    assert secret not in projected_text
    assert "identity_credentials" not in projected.get("context", {})
    assert "headers" not in projected.get("context", {})
    assert "password" not in projected["observations"][0]["facts"]
    assert projected["context"]["target_url"] == "https://target.test"

    class FakeLLM:
        def __init__(self):
            self.calls = []
            self.last_input_tokens = 120
            self.last_output_tokens = 30
            self.last_cost_usd = 0.002

        def is_available(self):
            return True

        def chat_json(self, system, user, **kwargs):
            self.calls.append(user)
            return {"hypotheses": [{"statement": "probe"}]}

    service = FakeLLM()
    budget = EngagementBudgetLedger("eng-llm", usage=BudgetUsage("eng-llm"))
    proposer = LLMProposer(service, budget=budget)
    result = proposer(request)
    assert result is not None
    assert len(service.calls) == 1
    assert secret not in service.calls[0]
    assert "identity_credentials" not in service.calls[0]
    assert "authorization" not in service.calls[0].lower() or "redacted" in service.calls[0].lower()
    assert budget.usage.llm_calls == 1
    assert budget.usage.input_tokens == 120
    assert budget.usage.output_tokens == 30
    assert budget.usage.cost_usd == pytest.approx(0.002)

    stopped_service = FakeLLM()
    stopped_budget = EngagementBudgetLedger(
        "eng-llm-stopped",
        usage=BudgetUsage("eng-llm-stopped", llm_calls=1),
        max_llm_calls=1,
    )
    stopped = LLMProposer(stopped_service, budget=stopped_budget)
    assert stopped(request) is None
    assert stopped_service.calls == []
    assert stopped_budget.usage.llm_fallbacks == 1
    assert build_llm_proposer(llm_service=stopped_service, budget=stopped_budget).budget is stopped_budget


def test_f12_orchestrator_and_agent_keep_credentials_out_of_context_history(tmp_path):
    from orchestrator_pkg.orchestrator import Orchestrator

    orchestrator = object.__new__(Orchestrator)
    orchestrator._assessment_identities = {
        "bob": {"email": BOB, "password": "assessment-secret"}
    }
    auth_config = {"email": BOB, "password": "auth-secret"}
    dual_auth_config = {
        "owner": {"username": ALICE, "password": "owner-secret"},
        "actor": {"identity": BOB, "token": "actor-token-secret"},
    }
    labels = Orchestrator._offensive_identities_from_auth(auth_config, dual_auth_config)
    assert ALICE in labels and BOB in labels
    assert all("secret" not in label and "token" not in label for label in labels)

    credentials = orchestrator._offensive_credentials_from_auth(auth_config, dual_auth_config)
    assert credentials[BOB]["password"] == "auth-secret"
    assert credentials[BOB]["token"] == "actor-token-secret"
    assert credentials[ALICE]["password"] == "owner-secret"

    agent = ReActAgent(
        ToolRegistry(), max_iterations=0, engagement_id="eng-test-F12", phase="scan"
    )
    agent._offensive_engine_disabled = True
    agent.set_offensive_context(identity_credentials=credentials)
    assert agent._offensive_credentials_for(BOB)["password"] == "auth-secret"
    assert agent._offensive_credentials_for(ALICE)["password"] == "owner-secret"

    history_secret = "history-auth-secret"
    initial_context = {
        "target": "http://127.0.0.1:9",
        "target_url": "http://127.0.0.1:9",
        "identity_credentials": credentials,
        "auth_config": {"email": BOB, "password": history_secret},
    }
    agent.run(task="scan: http://127.0.0.1:9", initial_context=initial_context)
    history_text = json.dumps(agent.history)
    assert "http://127.0.0.1:9" in history_text
    for secret in (
        history_secret,
        "auth-secret",
        "owner-secret",
        "actor-token-secret",
        "assessment-secret",
    ):
        assert secret not in history_text
    assert "identity_credentials" not in history_text


def test_f13_execution_ledger_replays_once_and_resumes_after_mid_phase_failure(
    tmp_path, target
):
    repo = _open_repo(tmp_path, "f13.db")
    engagement_id = "eng-test-F13"
    registry = ToolRegistry()
    _register_scenario_tools(registry, target)

    def make_engine() -> OffensiveInvestigationEngine:
        return OffensiveInvestigationEngine(
            repo,
            engagement_id=engagement_id,
            registry=registry,
            identities=[ALICE, BOB],
            context={"target_url": target.base},
            agent_id="worker",
        )

    setup = make_engine()
    objective = setup._insert_objective(
        objective_type="hypothesis_test",
        title="Can bob access alice resource?",
        statement="Test cross-user access to resource res-1.",
        security_question="Can bob access resource res-1 owned by alice?",
        rationale="Ledger recovery test.",
        target_refs=[target.base + "/api/users/1", "resource:res-1"],
        canonical_key="F13:ledger",
        supporting_evidence_refs=["evidence/f13.json"],
        required_capabilities=["http_request", "authorization_test"],
        priority=0.95,
        confidence=0.7,
        provenance={"owner": ALICE, "actor": BOB, "resource": "res-1"},
        created_by="acceptance-test",
    )
    assert objective is not None
    objective_id = objective["objective_id"]
    setup.prepare_strategy(objective_id)
    engine = make_engine()
    action = engine.next_action()
    assert action["type"] == "tool"
    execution_id = action["execution_id"]
    result = AgentResult(
        tool=action["tool"],
        success=True,
        output=json.dumps(
            {
                "authenticated": True,
                "identity": action.get("identity") or BOB,
                "status_code": 200,
                "owner": ALICE,
                "resource": "res-1",
                "allowed": True,
                "endpoint": target.base + "/api/users/1",
            }
        ),
    )

    # A live processing ledger row held by another worker blocks duplicate work.
    live = repo.claim_execution_result(
        engagement_id,
        execution_id,
        objective_id=objective_id,
        strategy_id=action["strategy_id"],
        step_id=action["step_id"],
        owner_id="other-worker",
        lease_seconds=60,
    )
    assert live and live.get("acquired") is True
    busy = engine.record_result(action, result)
    assert busy.get("error") == "execution_in_progress"
    repo.fail_execution_result(
        engagement_id,
        execution_id,
        claim_token=live["claim_token"],
        error="released for test",
    )

    original_update = engine._update_hypotheses_and_objective

    def explode(*args, **kwargs):
        raise RuntimeError("simulated mid-phase failure")

    engine._update_hypotheses_and_objective = explode
    with pytest.raises(RuntimeError):
        engine.record_result(action, result)
    row = dict(
        repo._fetchone(
            "SELECT * FROM investigation_execution_results "
            "WHERE engagement_id = ? AND execution_id = ?",
            (engagement_id, execution_id),
        )
    )
    assert row["status"] == "processing"
    phases = json.loads(row["phases"]) if isinstance(row["phases"], str) else row["phases"]
    assert phases.get("observations") is True
    assert phases.get("step_update") is True
    assert not phases.get("hypotheses_objective")
    observations_before = len(repo.list_observations(engagement_id, limit=1000))

    # A new worker resumes only unfinished phases; persisted observations are
    # not duplicated.
    engine._update_hypotheses_and_objective = original_update
    recovered = make_engine().record_result(action, result)
    assert recovered.get("duplicate") is not True
    assert len(repo.list_observations(engagement_id, limit=1000)) == observations_before
    completed = dict(
        repo._fetchone(
            "SELECT * FROM investigation_execution_results "
            "WHERE engagement_id = ? AND execution_id = ?",
            (engagement_id, execution_id),
        )
    )
    assert completed["status"] == "completed"
    assert int(completed["attempts"]) >= 2
    replay = make_engine().record_result(action, result)
    assert replay.get("duplicate") is True
    assert len(repo.list_observations(engagement_id, limit=1000)) == observations_before


def test_f14_evaluator_canonical_target_and_state_change_strictness():
    from investigation_intelligence.hypothesis_evaluation import assess_evidence

    target_url = "http://127.0.0.1:8080/api/users/1"

    def http_obs(
        identity: str,
        *,
        target: str = target_url,
        method: str = "GET",
        status: int = 200,
        **facts: Any,
    ) -> dict[str, Any]:
        return {
            "observation_id": f"obs-{identity}-{target}-{method}",
            "kind": "http_response",
            "subject": f"{method} /api/users/1",
            "target": target,
            "status_code": status,
            "evidence_ref": "evidence/f14.json",
            "facts": {
                "method": method,
                "identity": identity,
                "owner": ALICE,
                "resource": "res-1",
                "allowed": status < 400,
                **facts,
            },
        }

    owner = http_obs(ALICE)
    prefix_actor = http_obs(BOB, target="http://127.0.0.1:8080/api/users/10")
    prefix = assess_evidence(
        question="Can bob access owner resource?",
        observations=[owner, prefix_actor],
        targets=[f"GET {target_url}"],
        owner=ALICE,
        actor=BOB,
        resource="res-1",
    )
    assert prefix["status"] == "INCONCLUSIVE"

    wrong_host = http_obs(BOB, target="http://127.0.0.1:8081/api/users/1")
    host_result = assess_evidence(
        question="Can bob access owner resource?",
        observations=[owner, wrong_host],
        targets=[f"GET {target_url}"],
        owner=ALICE,
        actor=BOB,
        resource="res-1",
    )
    assert host_result["status"] == "INCONCLUSIVE"

    wrong_method = http_obs(BOB, method="POST")
    method_result = assess_evidence(
        question="Can bob access owner resource?",
        observations=[owner, wrong_method],
        targets=[f"GET {target_url}"],
        owner=ALICE,
        actor=BOB,
        resource="res-1",
    )
    assert method_result["status"] == "INCONCLUSIVE"

    state_without_change = assess_evidence(
        question="Did a workflow state transition occur?",
        observations=[owner, http_obs(BOB)],
        targets=[f"GET {target_url}"],
        owner=ALICE,
        actor=BOB,
        resource="res-1",
    )
    assert state_without_change["status"] == "INCONCLUSIVE"
    state_with_flag = assess_evidence(
        question="Did a workflow state transition occur?",
        observations=[owner, http_obs(BOB, state_changed=True)],
        targets=[f"GET {target_url}"],
        owner=ALICE,
        actor=BOB,
        resource="res-1",
    )
    assert state_with_flag["status"] == "SUPPORTED"
    state_before_after = assess_evidence(
        question="Did a workflow state transition occur?",
        observations=[owner, http_obs(BOB, state_before="pending", state_after="approved")],
        targets=[f"GET {target_url}"],
        owner=ALICE,
        actor=BOB,
        resource="res-1",
    )
    assert state_before_after["status"] == "SUPPORTED"


def test_f15_failed_hypothesis_writes_queue_retry_and_keep_cursor_safe(
    tmp_path, monkeypatch
):
    import investigation_intelligence.offensive_engine as offensive_engine_module

    repo = _open_repo(tmp_path, "f15.db")
    engagement_id = "eng-test-F15"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.0,
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15.json",
    )
    real_generate = offensive_engine_module.generate_hypotheses_from_observations
    attempts = {"n": 0}

    def fail_first(*args, **kwargs):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("simulated hypothesis write failure")
        return real_generate(*args, **kwargs)

    monkeypatch.setattr(
        offensive_engine_module, "generate_hypotheses_from_observations", fail_first
    )
    ingest = engine.ingest_observations([observation])
    assert ingest.get("hypotheses_created") == []
    retries = repo.list_observation_retries(engagement_id)
    assert len(retries) == 1
    assert retries[0]["observation_id"] == observation.observation_id

    # The retry run creates the hypothesis and clears the durable queue entry.
    created = engine._process_new_observations()
    assert created
    assert repo.list_observation_retries(engagement_id) == []
    assert repo.list_hypotheses(engagement_id)
    cursor_after = repo.get_observation_cursor(
        engagement_id, engine.observation_cursor_name
    )
    assert cursor_after["observation_id"] == observation.observation_id

    # If even queueing fails, the cursor must stop before the failed
    # observation instead of advancing past unprocessed evidence.
    repo2 = _open_repo(tmp_path, "f15-unhandled.db")
    engagement2 = "eng-test-F15-unhandled"
    engine2 = OffensiveInvestigationEngine(
        repo2,
        engagement_id=engagement2,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
    )
    observation2 = _observation(
        engagement2,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15-unhandled.json",
    )

    def always_fail(*args, **kwargs):
        raise RuntimeError("simulated generation failure")

    def queue_fail(*args, **kwargs):
        raise RuntimeError("simulated queue failure")

    monkeypatch.setattr(
        offensive_engine_module, "generate_hypotheses_from_observations", always_fail
    )
    monkeypatch.setattr(repo2, "enqueue_observation_retry", queue_fail)
    engine2.ingest_observations([observation2])
    cursor2 = repo2.get_observation_cursor(
        engagement2, engine2.observation_cursor_name
    )
    assert str(cursor2.get("observation_id") or "") == ""
    assert str(cursor2.get("observed_at") or "") == ""


class _CanonicalGraph:
    """Minimal in-memory graph port for canonical dual-graph activation tests."""

    def __init__(self):
        self.assets: dict[tuple[Any, str, str], dict[str, Any]] = {}
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: list[dict[str, Any]] = []
        self.anchors: list[dict[str, Any]] = []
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
        asset_id = existing["id"] if existing else f"asset-{len(self.assets) + 1}"
        row = {
            "id": asset_id,
            "canonical_key": canonical_key,
            "asset_type": asset_type,
            "display_value": display_value or canonical_key,
            "scope_id": scope_id,
            "metadata": dict(metadata or {}),
            "tenant_id": tenant_id,
        }
        self.assets[key] = row
        return dict(row)

    def find_asset_by_identity(self, canonical_key, asset_type, *, scope_id=None):
        for (scope, key, kind), row in self.assets.items():
            if scope == scope_id and key == canonical_key and kind == asset_type:
                return dict(row)
        return None

    def find_assets_for_scope(self, scope_id, limit=1000):
        return [
            dict(row)
            for (scope, _key, _kind), row in self.assets.items()
            if scope == scope_id
        ][:limit]

    def create_node(self, engagement_id, kind, *, payload=None, state="open", origin=""):
        node_id = f"node-{len(self.nodes) + 1}"
        row = {
            "id": node_id,
            "engagement_id": engagement_id,
            "kind": kind,
            "state": state,
            "origin": origin,
            "payload": dict(payload or {}),
        }
        self.nodes[node_id] = row
        return dict(row)

    def find_nodes_by_engagement(
        self, engagement_id, *, kind=None, state=None, limit=1000
    ):
        return [
            {**node, "payload": dict(node.get("payload") or {})}
            for node in self.nodes.values()
            if node["engagement_id"] == engagement_id
            and (kind is None or node["kind"] == kind)
            and (state is None or node["state"] == state)
        ][:limit]

    def attach_edge(self, engagement_id, source_node_id, target_node_id, *, edge_type="related"):
        row = {
            "id": f"edge-{len(self.edges) + 1}",
            "engagement_id": engagement_id,
            "source_node_id": source_node_id,
            "target_node_id": target_node_id,
            "edge_type": edge_type,
        }
        self.edges.append(row)
        return dict(row)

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
            dict(edge)
            for edge in self.edges
            if edge["engagement_id"] == engagement_id
            and (source_node_id is None or edge["source_node_id"] == source_node_id)
            and (target_node_id is None or edge["target_node_id"] == target_node_id)
            and (edge_type is None or edge["edge_type"] == edge_type)
        ][:limit]

    def attach_anchor(self, node_id, asset_id, *, role="related"):
        row = {"node_id": node_id, "asset_id": asset_id, "role": role}
        self.anchors.append(row)
        return row

    def merge_node_payload(self, engagement_id, node_id, payload):
        node = self.nodes.get(node_id)
        if node is None or node["engagement_id"] != engagement_id:
            return None
        merged = dict(node.get("payload") or {})
        merged.update(dict(payload or {}))
        node["payload"] = merged
        return {**node, "payload": dict(merged)}


def test_f16_canonical_relationships_feed_planner_and_links_sync(tmp_path, target):
    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f16.db")
    engagement_id = "eng-test-F16"
    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    endpoint = target.base + "/api/users/1"
    canonical.record_recon_asset(
        "endpoint", endpoint, source="recon", evidence_ref="evidence/canon-endpoint.json"
    )
    canonical.record_recon_asset(
        "resource", "res-1", source="recon", evidence_ref="evidence/canon-resource.json"
    )
    canonical.record_asset_relationship(
        endpoint,
        "endpoint",
        "res-1",
        "resource",
        relationship="contains",
        evidence_ref="evidence/canon-contains.json",
    )
    canonical.record_recon_asset(
        "identity", BOB, source="recon", evidence_ref="evidence/canon-identity.json"
    )
    canonical.record_asset_relationship(
        BOB,
        "identity",
        "res-1",
        "resource",
        relationship="can_access",
        evidence_ref="evidence/canon-access.json",
    )
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        canonical_graph=canonical,
    )
    analysis = engine.analyze_graph()
    assert any(
        item.get("objective_type") == "attack_path_prerequisite"
        or item.get("objective_id")
        for item in analysis.get("objectives") or []
    )
    local_relationships = engine.graph.list_relationships()
    assert any(
        rel.relationship_type == RelationshipType.CAN_ACCESS.value
        and rel.origin == "canonical_graph"
        for rel in local_relationships
    )
    assert any(
        rel.relationship_type == RelationshipType.CONTAINS.value
        and rel.origin == "canonical_graph"
        for rel in local_relationships
    )

    ingest = engine.ingest_observations(
        [
            _observation(
                engagement_id,
                target=endpoint,
                evidence_ref="evidence/f16-observation.json",
            )
        ]
    )
    hypotheses = ingest.get("hypotheses_created") or []
    assert hypotheses
    objectives = engine.create_objectives_from_hypotheses(hypotheses)
    assert objectives
    objective_id = objectives[0]["objective_id"]
    planner_context = canonical.query_for_planner()
    hypothesis = next(
        item
        for item in planner_context.get("hypotheses") or []
        if item.get("hypothesis_id") == hypotheses[0]["hypothesis_id"]
    )
    assert objective_id in hypothesis.get("suggested_objective_ids") or []
    assert any(
        edge.get("edge_type") == "supports"
        for edge in planner_context.get("investigation_edges") or []
    )


def test_f17_prerequisite_facts_separate_configuration_authentication_and_ownership(
    tmp_path,
):
    repo = _open_repo(tmp_path, "f17.db")
    engagement_id = "eng-test-F17"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={
            "target_url": "http://127.0.0.1:9",
            "owner_identity": ALICE,
            "authenticated_identities": [BOB],
        },
    )
    facts = engine._prerequisite_context()["facts"]
    assert facts.get(f"identity_configured:{ALICE}") is True
    assert facts.get(f"identity_configured:{BOB}") is True
    assert facts.get(f"identity_authenticated:{BOB}") is True
    assert f"identity_authenticated:{ALICE}" not in facts
    assert "owner_verified" not in facts
    assert "resource_owner_established" not in facts
    prerequisites = engine._identity_prerequisites(owner=ALICE, actor=BOB)
    keys = [item["key"] for item in prerequisites["all"]]
    assert keys == [
        f"identity_configured:{ALICE}",
        f"identity_configured:{BOB}",
    ]
    assert all("authenticated" not in key and "verified" not in key for key in keys)

    engine.ingest_observations(
        [
            _observation(
                engagement_id,
                target="http://127.0.0.1:9/api/users/1",
                identity=ALICE,
                owner=ALICE,
                resource="res-1",
                status_code=200,
                allowed=True,
                evidence_ref="evidence/f17-owner-control.json",
            )
        ]
    )
    facts_after = engine._prerequisite_context()["facts"]
    assert facts_after.get(f"owner_verified:{ALICE}") is True
    assert facts_after.get("owner_verified") is True
    assert facts_after.get("resource_owner_established:res-1") is True
    assert facts_after.get("resource_owner_established") is True
    assert f"identity_authenticated:{ALICE}" not in facts_after


def test_f18_verification_binding_and_report_gate(tmp_path, target, monkeypatch):
    from orchestrator_pkg.orchestrator import Orchestrator

    repo = _open_repo(tmp_path, "f18.db")
    engagement_id = "eng-test-F18"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
    )
    bound = engine._insert_objective(
        objective_type="hypothesis_test",
        title="Bound objective",
        statement="Explicit finding binding.",
        security_question="Can bob access resource res-1?",
        rationale="Explicit finding binding test.",
        target_refs=["resource:res-1"],
        canonical_key="F18:bound",
        supporting_evidence_refs=["evidence/f18-bound.json"],
        required_capabilities=["http_request"],
        priority=0.9,
        confidence=0.7,
        provenance={"finding_id": "finding-bound-1"},
        created_by="acceptance-test",
    )
    assert bound is not None
    _rid, bound_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-bound-1",
        target=target.base + "/unrelated-path",
    )
    bound_result = engine.record_verification(bound["objective_id"], bound_payload)
    assert bound_result["verified"] is True
    assert bound_result["proof"]["objective_binding"]["kind"] == "finding_id"
    bound_after = repo.get_objective(engagement_id, bound["objective_id"])
    assert bound_after["provenance"]["finding_id"] == "finding-bound-1"

    question = "Does the export workflow allow an unauthorized state change?"
    question_objective = engine._insert_objective(
        objective_type="hypothesis_test",
        title="Question-bound objective",
        statement=question,
        security_question=question,
        rationale="Security-question binding test.",
        target_refs=[],
        canonical_key="F18:question",
        supporting_evidence_refs=["evidence/f18-question.json"],
        required_capabilities=["http_request"],
        priority=0.8,
        confidence=0.6,
        provenance={},
        created_by="acceptance-test",
    )
    assert question_objective is not None
    _rid, mismatch_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-question-wrong",
        target=target.base + "/wrong-question-target",
    )
    assert engine.record_verification(
        question_objective["objective_id"], mismatch_payload
    )["verified"] is False
    _rid, question_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-question-1",
        target=target.base + "/question-target",
        package_overrides={"security_question": question},
    )
    question_result = engine.record_verification(
        question_objective["objective_id"], question_payload
    )
    assert question_result["verified"] is True
    assert question_result["proof"]["objective_binding"]["kind"] == "security_question"

    report_objective = engine._insert_objective(
        objective_type="hypothesis_test",
        title="Report-bound objective",
        statement="Report gate test.",
        security_question="Can bob access resource res-1?",
        rationale="Report gate test.",
        target_refs=["resource:res-1"],
        canonical_key="F18:report",
        supporting_evidence_refs=["evidence/f18-report.json"],
        required_capabilities=["http_request"],
        priority=0.7,
        confidence=0.6,
        provenance={"finding_id": "finding-report-1"},
        created_by="acceptance-test",
    )
    assert report_objective is not None
    orchestrator = object.__new__(Orchestrator)
    orchestrator.engagement_id = engagement_id
    orchestrator._offensive_engine_instance = engine
    orchestrator._offensive_repo = repo
    _rid, report_payload = _authoritative_verification(
        monkeypatch,
        tmp_path,
        engagement_id=engagement_id,
        finding_id="finding-report-1",
        target=target.base + "/report-target",
    )
    finding = {
        "id": "finding-report-1",
        "type": "BOLA",
        "severity": "HIGH",
        "endpoint": target.base + "/report-target",
        "objective_id": report_objective["objective_id"],
        "evidence_refs": ["evidence/f18-report.json"],
        "verification": dict(report_payload),
    }
    assert orchestrator._notify_offensive_report(finding) is False
    assert engine.metrics_summary()["counts"].get("verification_to_report", 0) == 0
    assert orchestrator._notify_offensive_verification(finding) is True
    assert orchestrator._notify_offensive_report(finding) is True
    assert engine.metrics_summary()["counts"].get("verification_to_report", 0) == 1


def test_f15_retry_drains_on_restart_without_new_observations(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    import investigation_intelligence.offensive_engine as offensive_engine_module

    repo = _open_repo(tmp_path, "f15-restart.db")
    engagement_id = "eng-test-F15-restart"
    now = {"value": datetime(2026, 1, 1, tzinfo=UTC)}
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        clock=lambda: now["value"],
        retry_base_delay_seconds=5.0,
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15-restart.json",
    )
    real_generate = offensive_engine_module.generate_hypotheses_from_observations

    def fail_once(*args, **kwargs):
        raise RuntimeError("simulated hypothesis write failure")

    monkeypatch.setattr(
        offensive_engine_module, "generate_hypotheses_from_observations", fail_once
    )
    ingest = engine.ingest_observations([observation])
    assert ingest.get("hypotheses_created") == []
    queued = repo.list_observation_retries(engagement_id)
    assert len(queued) == 1
    assert queued[0]["status"] == "pending"

    # Restarting before the backoff time does not process the retry.
    monkeypatch.setattr(
        offensive_engine_module,
        "generate_hypotheses_from_observations",
        real_generate,
    )
    OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        clock=lambda: now["value"],
        retry_base_delay_seconds=5.0,
    )
    assert repo.list_hypotheses(engagement_id) == []
    assert len(repo.list_observation_retries(engagement_id)) == 1

    # Restart after the backoff time, with zero new observations ingested.
    now["value"] = now["value"] + timedelta(seconds=6)
    OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        clock=lambda: now["value"],
        retry_base_delay_seconds=5.0,
    )
    assert repo.list_hypotheses(engagement_id)
    assert repo.list_observation_retries(engagement_id) == []


def test_f15_independent_worker_recovers_after_temporary_failure(
    tmp_path, monkeypatch
):
    import time

    import investigation_intelligence.offensive_engine as offensive_engine_module

    repo = _open_repo(tmp_path, "f15-worker.db")
    engagement_id = "eng-test-F15-worker"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.01,
        retry_max_delay_seconds=0.05,
        retry_poll_interval_seconds=0.01,
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15-worker.json",
    )
    ingest = engine.ingest_observations(
        [observation], generate_hypotheses=False
    )
    stored = ingest["observations"][0]
    observation_id = str(stored["observation_id"])
    repo.enqueue_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        observation_id,
        observed_at=str(stored.get("observed_at") or ""),
        error="initial failure",
        next_retry_at=None,
    )
    real_generate = offensive_engine_module.generate_hypotheses_from_observations
    state = {"fail": True, "calls": 0}

    def flaky_generate(*args, **kwargs):
        state["calls"] += 1
        if state["fail"]:
            raise RuntimeError("dependency temporarily unavailable")
        return real_generate(*args, **kwargs)

    monkeypatch.setattr(
        offensive_engine_module,
        "generate_hypotheses_from_observations",
        flaky_generate,
    )
    assert engine.start_retry_worker(poll_interval=0.02) is True
    try:
        deadline = time.monotonic() + 3.0
        row = None
        while time.monotonic() < deadline:
            row = repo.get_observation_retry(
                engagement_id,
                engine.observation_cursor_name,
                observation_id,
            )
            if row and int(row.get("attempts") or 0) >= 1 and row.get("status") == "pending":
                break
            time.sleep(0.02)
        assert row is not None
        assert int(row.get("attempts") or 0) >= 1
        state["fail"] = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if repo.list_hypotheses(engagement_id) and not repo.list_observation_retries(engagement_id):
                break
            time.sleep(0.02)
        assert repo.list_hypotheses(engagement_id)
        assert repo.list_observation_retries(engagement_id) == []
        assert state["calls"] >= 2
    finally:
        engine.stop_retry_worker()


def test_f15_expired_lease_is_recovered_after_crash(tmp_path):
    from datetime import UTC, datetime, timedelta

    repo = _open_repo(tmp_path, "f15-lease.db")
    engagement_id = "eng-test-F15-lease"
    now = {"value": datetime(2026, 1, 1, tzinfo=UTC)}
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        clock=lambda: now["value"],
        retry_base_delay_seconds=0.0,
        retry_lease_seconds=30.0,
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15-lease.json",
    )
    ingest = engine.ingest_observations(
        [observation], generate_hypotheses=False
    )
    stored = ingest["observations"][0]
    observation_id = str(stored["observation_id"])
    repo.enqueue_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        observation_id,
        observed_at=str(stored.get("observed_at") or ""),
        error="initial failure",
        next_retry_at=None,
        now=now["value"],
    )
    claimed = repo.claim_due_observation_retries(
        engagement_id,
        engine.observation_cursor_name,
        now=now["value"],
        lease_owner="crashed-worker",
        lease_seconds=30.0,
    )
    assert len(claimed) == 1
    assert claimed[0]["status"] == "processing"
    # While the lease is live, another worker cannot claim the same retry.
    assert (
        repo.claim_due_observation_retries(
            engagement_id,
            engine.observation_cursor_name,
            now=now["value"],
            lease_owner="other-worker",
            lease_seconds=30.0,
        )
        == []
    )
    # The worker crashed without completing. After lease expiry a new worker
    # recovers and processes the retry.
    now["value"] = now["value"] + timedelta(seconds=31)
    result = engine.process_due_retries()
    assert result["processed"] >= 1
    assert repo.list_hypotheses(engagement_id)
    assert repo.list_observation_retries(engagement_id) == []


def test_f15_multiple_workers_do_not_process_same_retry(tmp_path, monkeypatch):
    import time

    import investigation_intelligence.offensive_engine as offensive_engine_module

    repo = _open_repo(tmp_path, "f15-multi.db")
    engagement_id = "eng-test-F15-multi"
    worker_a = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.0,
        auto_recover=False,
    )
    worker_b = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.0,
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15-multi.json",
    )
    ingest = worker_a.ingest_observations(
        [observation], generate_hypotheses=False
    )
    stored = ingest["observations"][0]
    observation_id = str(stored["observation_id"])
    repo.enqueue_observation_retry(
        engagement_id,
        worker_a.observation_cursor_name,
        observation_id,
        observed_at=str(stored.get("observed_at") or ""),
        error="initial failure",
        next_retry_at=None,
    )
    real_generate = offensive_engine_module.generate_hypotheses_from_observations
    calls = {"n": 0}
    lock = threading.Lock()

    def slow_generate(*args, **kwargs):
        with lock:
            calls["n"] += 1
        time.sleep(0.1)
        return real_generate(*args, **kwargs)

    monkeypatch.setattr(
        offensive_engine_module,
        "generate_hypotheses_from_observations",
        slow_generate,
    )
    threads = [
        threading.Thread(target=engine.process_due_retries)
        for engine in (worker_a, worker_b)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5.0)
    assert all(not thread.is_alive() for thread in threads)
    assert calls["n"] == 1
    hypotheses = repo.list_hypotheses(engagement_id)
    assert hypotheses
    assert len({item["hypothesis_id"] for item in hypotheses}) == len(hypotheses)
    assert repo.list_observation_retries(engagement_id) == []


def test_f15_exhausted_retries_are_retained_for_inspection(
    tmp_path, monkeypatch
):
    import investigation_intelligence.offensive_engine as offensive_engine_module

    repo = _open_repo(tmp_path, "f15-exhaust.db")
    engagement_id = "eng-test-F15-exhaust"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.0,
        retry_max_attempts=2,
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target="http://127.0.0.1:9/api/users/1",
        evidence_ref="evidence/f15-exhaust.json",
    )
    ingest = engine.ingest_observations(
        [observation], generate_hypotheses=False
    )
    stored = ingest["observations"][0]
    observation_id = str(stored["observation_id"])
    repo.enqueue_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        observation_id,
        observed_at=str(stored.get("observed_at") or ""),
        error="initial failure",
        next_retry_at=None,
    )

    def always_fail(*args, **kwargs):
        raise RuntimeError("persistent dependency failure")

    monkeypatch.setattr(
        offensive_engine_module,
        "generate_hypotheses_from_observations",
        always_fail,
    )
    for _ in range(3):
        engine.process_due_retries()
    rows = repo.list_observation_retries(engagement_id)
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "failed"
    assert int(row["attempts"]) == 2
    assert "persistent dependency failure" in row["last_error"]
    assert row.get("next_retry_at") is None
    # Terminal rows are not claimed or silently deleted on later cycles.
    assert engine.process_due_retries()["claimed"] == 0
    rows_after = repo.list_observation_retries(engagement_id)
    assert len(rows_after) == 1
    assert rows_after[0]["status"] == "failed"


def _canonical_planner_index(canonical):
    context = canonical.query_for_planner()
    assets = {
        (str(item.get("asset_type") or ""), str(item.get("canonical_key") or ""))
        for item in context.get("assets") or []
    }
    relationships = {
        (
            str(item.get("from") or ""),
            str(item.get("from_type") or ""),
            str(item.get("to") or ""),
            str(item.get("to_type") or ""),
            str(item.get("type") or ""),
        )
        for item in context.get("asset_relationships") or []
    }
    return context, assets, relationships


def test_f16_canonical_graph_backfills_records_saved_before_attachment(
    tmp_path, target
):
    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f16-backfill.db")
    engagement_id = "eng-test-F16-backfill"
    endpoint = target.base + "/api/users/1"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target=endpoint,
        evidence_ref="evidence/f16-backfill.json",
    )
    ingest = engine.ingest_observations([observation])
    hypotheses = ingest.get("hypotheses_created") or []
    assert hypotheses
    objectives = engine.create_objectives_from_hypotheses(hypotheses)
    assert objectives

    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    result = engine.attach_canonical_graph(canonical)
    assert result["attached"] is True
    assert result["failed"] == 0
    assert result["converged"] is True, result
    context, assets, relationships = _canonical_planner_index(canonical)
    hypothesis_id = hypotheses[0]["hypothesis_id"]
    objective_id = objectives[0]["objective_id"]
    assert any(
        item.get("hypothesis_id") == hypothesis_id
        for item in context.get("hypotheses") or []
    )
    assert any(
        item.get("objective_id") == objective_id
        for item in context.get("objectives") or []
    )
    assert ("endpoint", endpoint) in assets
    assert ("resource", "res-1") in assets
    assert ("identity", BOB) in assets
    assert ("identity", ALICE) in assets
    assert (endpoint, "endpoint", "res-1", "resource", "contains") in relationships
    assert (BOB, "identity", "res-1", "resource", "can_access") in relationships
    assert (ALICE, "identity", "res-1", "resource", "controls") in relationships
    assert any(
        edge.get("edge_type") == "suggests_objective"
        for edge in context.get("investigation_edges") or []
    )


def test_f16_crash_after_commit_before_graph_sync_recovers(
    tmp_path, target, monkeypatch
):
    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f16-crash.db")
    engagement_id = "eng-test-F16-crash"
    endpoint = target.base + "/api/users/1"
    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        canonical_graph=canonical,
        auto_recover=False,
    )

    def crash_observation_sync(*args, **kwargs):
        raise RuntimeError("simulated crash before graph sync")

    monkeypatch.setattr(
        engine, "_apply_observation_sync", crash_observation_sync
    )
    observation = _observation(
        engagement_id,
        target=endpoint,
        evidence_ref="evidence/f16-crash.json",
    )
    ingest = engine.ingest_observations(
        [observation], generate_hypotheses=False
    )
    stored = ingest["observations"][0]
    observation_id = str(stored["observation_id"])
    # The database commit succeeded, and interrupted graph work is recorded.
    assert repo.get_observation(engagement_id, observation_id) is not None
    sync_row = repo.get_graph_sync(engagement_id, "observation", observation_id)
    assert sync_row is not None
    assert sync_row["status"] == "failed"
    _context, assets, _relationships = _canonical_planner_index(canonical)
    assert ("endpoint", endpoint) not in assets

    # Restart: the new engine reconciles persisted state at startup.
    restarted = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        canonical_graph=canonical,
    )
    convergence = restarted.verify_canonical_graph_convergence()
    assert convergence["converged"] is True, convergence
    _context, assets, relationships = _canonical_planner_index(canonical)
    assert ("endpoint", endpoint) in assets
    assert (endpoint, "endpoint", "res-1", "resource", "contains") in relationships
    assert (
        repo.get_graph_sync(engagement_id, "observation", observation_id)[
            "status"
        ]
        == "synced"
    )


def test_f16_mid_sync_failure_replay_is_idempotent(
    tmp_path, target, monkeypatch
):
    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f16-replay.db")
    engagement_id = "eng-test-F16-replay"
    endpoint = target.base + "/api/users/1"
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        auto_recover=False,
    )
    observation = _observation(
        engagement_id,
        target=endpoint,
        evidence_ref="evidence/f16-replay.json",
    )
    ingest = engine.ingest_observations([observation])
    hypotheses = ingest.get("hypotheses_created") or []
    assert hypotheses
    objectives = engine.create_objectives_from_hypotheses(hypotheses)
    assert objectives

    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    engine.attach_canonical_graph(canonical, reconcile=False)
    original_record_asset = canonical.record_recon_asset
    state = {"calls": 0}

    def flaky_record_asset(*args, **kwargs):
        state["calls"] += 1
        if state["calls"] == 2:
            raise RuntimeError("simulated mid-sync failure")
        return original_record_asset(*args, **kwargs)

    monkeypatch.setattr(canonical, "record_recon_asset", flaky_record_asset)
    first = engine.reconcile_canonical_graph()
    assert first["failed"] >= 1
    assert first["converged"] is False
    assert any(
        item.startswith("observation:")
        for item in first["failed_entities"]
    )

    monkeypatch.setattr(canonical, "record_recon_asset", original_record_asset)
    second = engine.reconcile_canonical_graph()
    assert second["failed"] == 0
    assert second["converged"] is True, second
    context, assets, relationships = _canonical_planner_index(canonical)
    assert ("endpoint", endpoint) in assets
    assert ("resource", "res-1") in assets
    assert ("identity", BOB) in assets
    relation_list = [
        (
            str(item.get("from") or ""),
            str(item.get("from_type") or ""),
            str(item.get("to") or ""),
            str(item.get("to_type") or ""),
            str(item.get("type") or ""),
        )
        for item in context.get("asset_relationships") or []
    ]
    assert len(relation_list) == len(set(relation_list))
    assert (endpoint, "endpoint", "res-1", "resource", "contains") in relationships
    assert (BOB, "identity", "res-1", "resource", "can_access") in relationships
    assert (ALICE, "identity", "res-1", "resource", "controls") in relationships

    # Repeated reconciliation updates existing records and creates no duplicates.
    assets_before = len(canonical_graph.assets)
    nodes_before = len(canonical_graph.nodes)
    edges_before = len(canonical_graph.edges)
    third = engine.reconcile_canonical_graph()
    assert third["converged"] is True, third
    assert len(canonical_graph.assets) == assets_before
    assert len(canonical_graph.nodes) == nodes_before
    assert len(canonical_graph.edges) == edges_before
    assert engine.verify_canonical_graph_convergence()["converged"] is True


def test_f19_incomplete_database_read_never_reports_convergence(
    tmp_path, target, monkeypatch
):
    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f19-read.db")
    engagement_id = "eng-test-F19-read"
    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        canonical_graph=canonical,
        auto_recover=False,
    )
    ingest = engine.ingest_observations(
        [
            _observation(
                engagement_id,
                target=target.base + "/api/users/1",
                evidence_ref="evidence/f19-read.json",
            )
        ]
    )
    assert ingest.get("hypotheses_created")
    engine.create_objectives_from_hypotheses(ingest["hypotheses_created"])
    reconciled = engine.reconcile_canonical_graph()
    assert reconciled["converged"] is True, reconciled
    assert engine.verify_canonical_graph_convergence()["converged"] is True

    real_list_observations = repo.list_observations_after

    def failing_observations(*args, **kwargs):
        raise RuntimeError("simulated observation read failure")

    monkeypatch.setattr(repo, "list_observations_after", failing_observations)
    verify = engine.verify_canonical_graph_convergence()
    assert verify["converged"] is False
    assert verify["read_errors"]
    assert any(
        "observation enumeration failed" in item for item in verify["read_errors"]
    )
    assert any(
        "read_error:" in item for item in verify["missing"]
    )
    reconcile = engine.reconcile_canonical_graph()
    assert reconcile["converged"] is False
    assert reconcile["read_errors"]
    monkeypatch.setattr(repo, "list_observations_after", real_list_observations)

    real_list_hypotheses = repo.list_hypotheses

    def failing_hypotheses(*args, **kwargs):
        raise RuntimeError("simulated hypothesis read failure")

    monkeypatch.setattr(repo, "list_hypotheses", failing_hypotheses)
    verify = engine.verify_canonical_graph_convergence()
    assert verify["converged"] is False
    assert any(
        "hypothesis enumeration failed" in item for item in verify["read_errors"]
    )
    monkeypatch.setattr(repo, "list_hypotheses", real_list_hypotheses)

    real_list_objectives = repo.list_objectives

    def failing_objectives(*args, **kwargs):
        raise RuntimeError("simulated objective read failure")

    monkeypatch.setattr(repo, "list_objectives", failing_objectives)
    verify = engine.verify_canonical_graph_convergence()
    assert verify["converged"] is False
    assert any(
        "objective enumeration failed" in item for item in verify["read_errors"]
    )
    monkeypatch.setattr(repo, "list_objectives", real_list_objectives)

    assert engine.verify_canonical_graph_convergence()["converged"] is True


def test_f20_convergence_requires_evidence_links_and_synced_ledger(
    tmp_path, target, monkeypatch
):
    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f20-evidence.db")
    engagement_id = "eng-test-F20-evidence"
    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        canonical_graph=canonical,
        auto_recover=False,
    )
    real_record_evidence = canonical.record_hypothesis_evidence
    state = {"fail": True}

    def flaky_record_evidence(*args, **kwargs):
        if state["fail"]:
            raise RuntimeError("simulated evidence link failure")
        return real_record_evidence(*args, **kwargs)

    monkeypatch.setattr(
        canonical, "record_hypothesis_evidence", flaky_record_evidence
    )
    ingest = engine.ingest_observations(
        [
            _observation(
                engagement_id,
                target=target.base + "/api/users/1",
                evidence_ref="evidence/f20-evidence.json",
            )
        ]
    )
    hypotheses = ingest.get("hypotheses_created") or []
    assert hypotheses
    hypothesis_id = hypotheses[0]["hypothesis_id"]
    context = canonical.query_for_planner()
    assert any(
        item.get("hypothesis_id") == hypothesis_id
        for item in context.get("hypotheses") or []
    )
    sync_row = repo.get_graph_sync(
        engagement_id, "hypothesis", hypothesis_id
    )
    assert sync_row is not None
    assert sync_row["status"] == "failed"

    verify = engine.verify_canonical_graph_convergence()
    assert verify["converged"] is False
    assert any(
        "hypothesis" in item or "hypothesis_evidence" in item
        for item in verify["missing"]
    )

    state["fail"] = False
    reconciled = engine.reconcile_canonical_graph()
    assert reconciled["converged"] is True, reconciled
    verify = engine.verify_canonical_graph_convergence()
    assert verify["converged"] is True, verify
    sync_row = repo.get_graph_sync(
        engagement_id, "hypothesis", hypothesis_id
    )
    assert sync_row["status"] == "synced"


def test_f21_graph_sync_worker_retries_failed_write_while_worker_is_alive(
    tmp_path, target, monkeypatch
):
    import time

    from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

    repo = _open_repo(tmp_path, "f21-graph-worker.db")
    engagement_id = "eng-test-F21-graph-worker"
    endpoint = target.base + "/api/users/1"
    canonical_graph = _CanonicalGraph()
    canonical = DualGraphActivator(canonical_graph, engagement_id)
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": target.base},
        canonical_graph=canonical,
        retry_base_delay_seconds=0.01,
        retry_max_delay_seconds=0.05,
        retry_lease_seconds=1.0,
        retry_poll_interval_seconds=0.01,
        auto_recover=False,
    )
    real_record_asset = canonical.record_recon_asset
    state = {"fail": True}

    def flaky_record_asset(*args, **kwargs):
        if state["fail"]:
            raise RuntimeError("temporary canonical graph outage")
        return real_record_asset(*args, **kwargs)

    monkeypatch.setattr(canonical, "record_recon_asset", flaky_record_asset)
    assert engine.start_retry_worker(poll_interval=0.02) is True
    try:
        ingest = engine.ingest_observations(
            [
                _observation(
                    engagement_id,
                    target=endpoint,
                    evidence_ref="evidence/f21-graph-worker.json",
                )
            ],
            generate_hypotheses=False,
        )
        observation_id = str(ingest["observations"][0]["observation_id"])
        deadline = time.monotonic() + 3.0
        row = None
        while time.monotonic() < deadline:
            row = repo.get_graph_sync(
                engagement_id, "observation", observation_id
            )
            if (
                row is not None
                and row.get("status") == "failed"
                and int(row.get("attempts") or 0) >= 1
            ):
                break
            time.sleep(0.02)
        assert row is not None
        assert row["status"] == "failed"
        assert row["attempts"] >= 1

        state["fail"] = False
        deadline = time.monotonic() + 3.0
        synced = False
        while time.monotonic() < deadline:
            row = repo.get_graph_sync(
                engagement_id, "observation", observation_id
            )
            if row is not None and row.get("status") == "synced":
                synced = True
                break
            time.sleep(0.02)
        assert synced is True
        convergence = engine.verify_canonical_graph_convergence()
        assert convergence["converged"] is True, convergence
        _context, assets, relationships = _canonical_planner_index(canonical)
        assert ("endpoint", endpoint) in assets
        assert (
            endpoint,
            "endpoint",
            "res-1",
            "resource",
            "contains",
        ) in relationships
    finally:
        engine.stop_retry_worker()


def test_f22_observation_retry_lease_renewal_and_stale_owner_fencing(tmp_path):
    from datetime import UTC, datetime, timedelta

    repo = _open_repo(tmp_path, "f22-renew.db")
    engagement_id = "eng-test-F22-renew"
    now = {"value": datetime(2026, 1, 1, tzinfo=UTC)}
    engine = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        clock=lambda: now["value"],
        retry_base_delay_seconds=0.0,
        retry_lease_seconds=30.0,
        auto_recover=False,
    )
    repo.enqueue_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        observed_at="2026-01-01T00:00:00+00:00",
        error="initial failure",
        next_retry_at=None,
        now=now["value"],
    )
    claimed = repo.claim_due_observation_retries(
        engagement_id,
        engine.observation_cursor_name,
        now=now["value"],
        lease_owner="worker-a",
        lease_seconds=30.0,
    )
    assert len(claimed) == 1
    owner_a = claimed[0]["lease_owner"]
    assert repo.renew_observation_retry_lease(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        lease_owner="wrong-owner",
        lease_seconds=30.0,
        now=now["value"],
    ) is False

    # Renewal extends the lease from the current time.
    now["value"] = now["value"] + timedelta(seconds=20)
    assert repo.renew_observation_retry_lease(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        lease_owner=owner_a,
        lease_seconds=30.0,
        now=now["value"],
    ) is True
    # Past the original expiry but inside the renewed lease: no takeover.
    now["value"] = now["value"] + timedelta(seconds=15)
    assert (
        repo.claim_due_observation_retries(
            engagement_id,
            engine.observation_cursor_name,
            now=now["value"],
            lease_owner="worker-b",
            lease_seconds=30.0,
        )
        == []
    )
    # Past the renewed expiry: worker-b recovers the retry.
    now["value"] = now["value"] + timedelta(seconds=20)
    reclaimed = repo.claim_due_observation_retries(
        engagement_id,
        engine.observation_cursor_name,
        now=now["value"],
        lease_owner="worker-b",
        lease_seconds=30.0,
    )
    assert len(reclaimed) == 1
    owner_b = reclaimed[0]["lease_owner"]
    assert owner_b != owner_a
    # The stale owner cannot renew, complete or fail the retry any more.
    assert repo.renew_observation_retry_lease(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        lease_owner=owner_a,
        lease_seconds=30.0,
        now=now["value"],
    ) is False
    assert repo.complete_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        lease_owner=owner_a,
        now=now["value"],
    ) is False
    assert repo.fail_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        lease_owner=owner_a,
        error="stale failure",
        now=now["value"],
    ) is False
    assert repo.complete_observation_retry(
        engagement_id,
        engine.observation_cursor_name,
        "obs-f22-renew",
        lease_owner=owner_b,
        now=now["value"],
    ) is True


def test_f22_long_running_retry_renews_lease_and_prevents_takeover(
    tmp_path, monkeypatch
):
    import time

    import investigation_intelligence.offensive_engine as offensive_engine_module

    repo = _open_repo(tmp_path, "f22-long.db")
    engagement_id = "eng-test-F22-long"
    worker_a = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.0,
        retry_lease_seconds=0.15,
        auto_recover=False,
    )
    worker_b = OffensiveInvestigationEngine(
        repo,
        engagement_id=engagement_id,
        identities=[ALICE, BOB],
        context={"target_url": "http://127.0.0.1:9"},
        retry_base_delay_seconds=0.0,
        retry_lease_seconds=0.15,
        auto_recover=False,
    )
    ingest = worker_a.ingest_observations(
        [
            _observation(
                engagement_id,
                target="http://127.0.0.1:9/api/users/1",
                evidence_ref="evidence/f22-long.json",
            )
        ],
        generate_hypotheses=False,
    )
    stored = ingest["observations"][0]
    observation_id = str(stored["observation_id"])
    repo.enqueue_observation_retry(
        engagement_id,
        worker_a.observation_cursor_name,
        observation_id,
        observed_at=str(stored.get("observed_at") or ""),
        error="initial failure",
        next_retry_at=None,
    )
    real_generate = offensive_engine_module.generate_hypotheses_from_observations
    started = threading.Event()
    calls = {"n": 0}
    lock = threading.Lock()

    def long_generate(*args, **kwargs):
        with lock:
            calls["n"] += 1
        started.set()
        time.sleep(0.45)
        return real_generate(*args, **kwargs)

    monkeypatch.setattr(
        offensive_engine_module,
        "generate_hypotheses_from_observations",
        long_generate,
    )
    thread_a = threading.Thread(target=worker_a.process_due_retries)
    thread_a.start()
    assert started.wait(timeout=2.0)
    # More than one lease period passes while worker-a is still working.
    time.sleep(0.25)
    result_b = worker_b.process_due_retries()
    assert result_b["claimed"] == 0
    thread_a.join(timeout=5.0)
    assert not thread_a.is_alive()
    assert calls["n"] == 1
    hypotheses = repo.list_hypotheses(engagement_id)
    assert hypotheses
    assert len({item["hypothesis_id"] for item in hypotheses}) == len(hypotheses)
    assert repo.list_observation_retries(engagement_id) == []


def test_objective_linkage_propagates_from_react_result_through_normalization():
    from orchestrator_pkg.normalizer_utils import normalize_finding
    from parsers.normalizer import FindingNormalizer

    class FakeEngine:
        def __init__(self):
            self.recorded = []

        def record_result(self, carried, result):
            self.recorded.append((dict(carried), result))
            return {
                "objective_id": carried.get("objective_id"),
                "objective_status": "SUPPORTED",
                "evaluation": {"verdict": "matched"},
            }

        def create_objectives_from_hypotheses(self, hypotheses):
            return []

        def analyze_graph(self):
            return {}

    engine = FakeEngine()
    agent = ReActAgent(
        ToolRegistry(), max_iterations=0, engagement_id="eng-link", phase="scan"
    )
    agent._offensive_engine = engine
    agent._offensive_actions = {}
    action = AgentAction(tool="http_request", arguments={}, reasoning="test")
    action._offensive_action = {
        "objective_id": "obj-link",
        "strategy_id": "strategy-link",
        "step_id": "step-link",
        "tool": "http_request",
        "arguments": {},
    }
    result = AgentResult(
        tool="http_request",
        success=True,
        output="{}",
        findings=[
            {
                "type": "BOLA",
                "severity": "HIGH",
                "endpoint": "https://app.example.test/api/users/1",
                "evidence": {},
            }
        ],
    )
    summary = agent._offensive_after_result(action, result)
    assert summary["objective_id"] == "obj-link"
    assert engine.recorded
    assert result.objective_id == "obj-link"
    assert result.findings[0]["objective_id"] == "obj-link"
    assert result.findings[0]["strategy_id"] == "strategy-link"
    assert result.findings[0]["step_id"] == "step-link"
    assert result.findings[0]["evidence"]["objective_id"] == "obj-link"

    norm = normalize_finding(FindingNormalizer(), result.findings[0], "http_request")
    assert norm is not None
    assert norm["objective_id"] == "obj-link"
    assert norm["strategy_id"] == "strategy-link"
    assert norm["step_id"] == "step-link"
    assert norm["evidence"]["objective_id"] == "obj-link"


def test_promoted_verification_keeps_objective_and_hydrates_engine_payload():
    from orchestrator_pkg.orchestrator import Orchestrator

    target = {
        "id": "f-link-1",
        "type": "BOLA",
        "severity": "HIGH",
        "endpoint": "https://app.example.test/api/users/1",
        "objective_id": "obj-link-1",
        "strategy_id": "strategy-link-1",
        "step_id": "step-link-1",
        "evidence": {"objective_id": "obj-link-1", "baseline": "captured"},
        "confidence": 0.5,
        "status": "PENDING",
        "source_tool": "http_request",
    }
    promoted = {
        "id": "f-link-1",
        "type": "BOLA",
        "severity": "HIGH",
        "endpoint": "https://app.example.test/api/users/1",
        "confidence": 0.9,
        "source_tool": "http_request",
        "status": "CONFIRMED",
        "verification_status": "CONFIRMED",
        "status_authoritative": True,
        "verification_result_id": "vr-link-1",
        "objective_id": "obj-link-1",
        "strategy_id": "strategy-link-1",
        "step_id": "step-link-1",
        "evidence": {
            "verification_result_id": "vr-link-1",
            "proof_status": "reproduced",
            "verification_contract_id": "bola-object-access",
            "verification_contract_version": "1.0.0",
            "verifier_id": "bola.BOLAVerifier",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-19T10:00:00+00:00",
            "proof_evidence_refs": ["/tmp/argus-proof-link.json"],
            "real_http": True,
        },
    }
    updated = Orchestrator._merge_promoted_findings([target], [promoted])
    assert updated[0] is target
    assert target["status"] == "CONFIRMED"
    assert target["verification_result_id"] == "vr-link-1"
    assert target["objective_id"] == "obj-link-1"
    assert target["evidence"]["objective_id"] == "obj-link-1"
    assert target["evidence"]["baseline"] == "captured"
    assert target["evidence"]["proof_status"] == "reproduced"

    orchestrator = object.__new__(Orchestrator)
    payload = orchestrator._offensive_verification_payload(target)
    assert payload is not None
    assert payload["verification_result_id"] == "vr-link-1"
    assert payload["finding_id"] == "f-link-1"
    assert payload["proof_status"] == "reproduced"
    assert payload["contract_id"] == "bola-object-access"
    assert payload["contract_version"] == "1.0.0"
    assert payload["verifier_id"] == "bola.BOLAVerifier"
    assert payload["verifier_version"] == "1.0.0"
    assert payload["evidence_refs"] == ["/tmp/argus-proof-link.json"]
    assert payload["real_http"] is True


def test_report_hook_loads_persisted_findings_and_objective_linkage(tmp_path):
    from database.sqlite_backend import SQLiteFindingRepo
    from orchestrator_pkg.orchestrator import Orchestrator

    repo = SQLiteFindingRepo(str(tmp_path / "report-link.db"))
    try:
        repo.create_finding(
            "eng-report-link",
            "BOLA",
            "HIGH",
            "https://app.example.test/api/users/1",
            {
                "objective_id": "obj-report-1",
                "verification_result_id": "vr-report-1",
                "proof_status": "reproduced",
                "verification_contract_id": "bola-object-access",
                "verification_contract_version": "1.0.0",
                "verifier_id": "bola.BOLAVerifier",
                "verifier_version": "1.0.0",
                "verification_timestamp": "2026-12-19T10:00:00+00:00",
                "proof_evidence_refs": ["/tmp/argus-proof-report.json"],
                "real_http": True,
            },
            0.9,
            "http_request",
        )
        orchestrator = object.__new__(Orchestrator)
        orchestrator.engagement_id = "eng-report-link"
        orchestrator.finding_repo = repo
        rows = orchestrator._findings_for_offensive_hooks({})
        assert len(rows) == 1
        assert rows[0]["objective_id"] == "obj-report-1"
        payload = orchestrator._offensive_verification_payload(rows[0])
        assert payload is not None
        assert payload["verification_result_id"] == "vr-report-1"
        assert payload["contract_id"] == "bola-object-access"
    finally:
        repo.close()
