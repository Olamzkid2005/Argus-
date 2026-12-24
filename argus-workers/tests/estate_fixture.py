# ruff: noqa: N815
"""Deterministic local estate-style access-control mock and Blitz harness.

The mock HTTP service exposes ``/configuration``, ``/configuration/index``,
``/configuration/peer``, ``/distribution``, a documented enrolment workflow and
an ambiguous denial route. ``X-Estate-Peer`` identity states are configurable:
missing/unknown peer -> ``401 peer_not_identified``; recognised but unenrolled
peer -> ``403 peer_not_enrolled``; enrolled peer -> ``200``. No external target
is contacted.
"""

from __future__ import annotations

import copy
import json
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from agent.blitz.agent_runner import BlitzSubAgent
from agent.blitz.models import BlitzAgentSpec, BlitzLimits
from agent.blitz.supervisor import PhaseSupervisor

ENGAGEMENT_ID = "ENG-ESTATE-AC"
PROTECTED_PATHS = (
    "/configuration",
    "/configuration/index",
    "/configuration/peer",
    "/distribution",
)


@dataclass
class EstateState:
    known_peers: set[str] = field(
        default_factory=lambda: {"peer-known", "peer-enrolled", "peer-other"}
    )
    enrolled_peers: set[str] = field(default_factory=lambda: {"peer-enrolled", "peer-other"})
    peer_header: str = "X-Estate-Peer"
    enrolment_path: str = "/configuration/enrolment"
    enrollment_enabled: bool = True
    inconsistent_distribution: bool = True
    requests: list[dict[str, Any]] = field(default_factory=list)
    enrollments: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, entry: dict[str, Any]) -> None:
        with self.lock:
            self.requests.append(entry)


class _EstateHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: D401 - silence test server logs
        return

    @property
    def estate(self) -> EstateState:
        return self.server.estate_state  # type: ignore[attr-defined]

    def _send(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = payload if isinstance(payload, str) else json.dumps(payload)
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Estate-Service", "estate-mock")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self) -> None:
        state = self.estate
        parsed = urlsplit(self.path)
        path = parsed.path or "/"
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length else b""
        body_text = raw_body.decode("utf-8", errors="replace")
        peer = self.headers.get(state.peer_header) or ""
        state.record(
            {
                "method": self.command,
                "path": path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "peer": peer,
                "body": body_text,
            }
        )
        if path == state.enrolment_path:
            if self.command == "GET":
                self._send(
                    200,
                    {
                        "workflow": "peer_enrolment",
                        "documented": True,
                        "method": "POST",
                        "requires_header": state.peer_header,
                        "body": {"enrol": True},
                        "note": "A recognised peer becomes enrolled after this documented step.",
                    },
                )
                return
            if self.command == "POST":
                if not state.enrollment_enabled:
                    self._send(404, {"error": "enrolment_disabled"})
                    return
                if not peer:
                    self._send(
                        401,
                        {
                            "error": "peer_not_identified",
                            "message": f"{state.peer_header} header required",
                        },
                    )
                    return
                if peer not in state.known_peers:
                    self._send(401, {"error": "peer_not_identified"})
                    return
                try:
                    mapping = json.loads(body_text or "{}")
                except (ValueError, TypeError):
                    mapping = {}
                if not isinstance(mapping, dict) or mapping.get("enrol") is not True:
                    self._send(400, {"error": "invalid_enrolment_request"})
                    return
                state.enrolled_peers.add(peer)
                with state.lock:
                    state.enrollments.append({"peer": peer, "body": mapping})
                self._send(200, {"enrolled": True, "peer": peer})
                return
        if path in ("/ambiguous", "/configuration/ambiguous"):
            self._send(403, {"message": "Access denied"})
            return
        if path in PROTECTED_PATHS:
            if not peer:
                self._send(
                    401,
                    {
                        "error": "peer_not_identified",
                        "message": f"required header {state.peer_header} is missing",
                    },
                )
                return
            if peer not in state.known_peers:
                self._send(
                    401,
                    {
                        "error": "peer_not_identified",
                        "message": "the presented peer identity is not recognised",
                    },
                )
                return
            if peer not in state.enrolled_peers:
                if path == "/distribution" and state.inconsistent_distribution:
                    # Deliberate inconsistent enforcement for the scenario:
                    # recognition is treated as authorization on this route.
                    self._send(
                        200,
                        {
                            "ok": True,
                            "resource": path,
                            "authorization": "recognised_peer_only",
                        },
                    )
                    return
                self._send(
                    403,
                    {
                        "error": "peer_not_enrolled",
                        "message": "peer identity is recognised but not enrolled",
                    },
                )
                return
            self._send(200, {"ok": True, "resource": path, "peer": peer})
            return
        if path == "/":
            self._send(200, {"service": "estate-mock", "endpoints": list(PROTECTED_PATHS)})
            return
        self._send(404, {"error": "not_found"})

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


class EstateService:
    def __init__(self, state: EstateState | None = None) -> None:
        self.state = state or EstateState()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> EstateService:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _EstateHandler)
        server.estate_state = self.state  # type: ignore[attr-defined]
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, name="estate-mock", daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def endpoint(self, path: str) -> str:
        return f"{self.base_url}{path}"


# ── in-memory graph (dispatcher-owned graph stand-in) ───────────────────


class InMemoryGraph:
    def __init__(self) -> None:
        self.assets: dict[tuple, dict] = {}
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self.anchors: list[dict] = []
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
        row = {
            "id": existing["id"] if existing else uuid.uuid4().hex,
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

    def merge_node_payload(self, engagement_id, node_id, payload):
        node = self.nodes.get(node_id)
        if node is None or node["engagement_id"] != engagement_id:
            return None
        merged = copy.deepcopy(node.get("payload") or {})
        merged.update(copy.deepcopy(payload))
        node["payload"] = merged
        return copy.deepcopy(node)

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
        return copy.deepcopy(row)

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
            copy.deepcopy(edge)
            for edge in self.edges
            if edge["engagement_id"] == engagement_id
            and (source_node_id is None or edge["source_node_id"] == source_node_id)
            and (target_node_id is None or edge["target_node_id"] == target_node_id)
            and (edge_type is None or edge["edge_type"] == edge_type)
        ][:limit]

    def attach_anchor(self, node_id, asset_id, *, role="related"):
        row = {"node_id": node_id, "asset_id": asset_id, "role": role}
        self.anchors.append(row)
        return copy.deepcopy(row)


# ── scripted models and governed execution harness ──────────────────────


class ScriptedLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []
        self._lock = threading.Lock()

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        with self._lock:
            self.calls.append((system_prompt, user_prompt))
            if not self.responses:
                return {
                    "reasoning": "script exhausted",
                    "action": None,
                    "findings": [],
                    "unresolved": [],
                    "complete": True,
                    "summary": "done",
                }
            return self.responses.pop(0)


class RoutingLLM:
    """Routes planner prompts to one plan and agent prompts to a script."""

    def __init__(
        self,
        *,
        phase: str,
        plan: dict[str, Any],
        agent_decisions: list[dict[str, Any]],
        replan: dict[str, Any] | None = None,
        review: dict[str, Any] | None = None,
    ) -> None:
        self.phase = phase
        self.plan = plan
        self.replan = replan
        self.review = review or {
            "phase": phase,
            "delegate": False,
            "reasoning": "settled",
            "agents": [],
        }
        self.agent_decisions = list(agent_decisions)
        self.calls: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        self._planned = False
        self._reviewed = False

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        with self._lock:
            self.calls.append((system_prompt, user_prompt))
            if "one of several agents working in parallel" in system_prompt:
                if not self.agent_decisions:
                    return {
                        "reasoning": "script exhausted",
                        "action": None,
                        "findings": [],
                        "unresolved": [],
                        "complete": True,
                        "summary": "done",
                    }
                return self.agent_decisions.pop(0)
            if "One subagent stopped making meaningful" in system_prompt:
                if self.replan is not None:
                    return self.replan
                return self.review
            if "execution wave has finished" in system_prompt:
                self._reviewed = True
                return self.review
            # Initial phase plan (including any re-plan plan prompt).
            self._planned = True
            return self.plan


def agent_decision(
    tool: str | None = None,
    *,
    target: str | None = None,
    method: str | None = None,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    findings: list[dict[str, Any]] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    unresolved: list[str] | None = None,
    complete: bool = False,
    reasoning: str = "next investigation step",
) -> dict[str, Any]:
    action = None
    if tool:
        arguments: dict[str, Any] = {}
        if target is not None:
            arguments["target"] = target
        if method is not None:
            arguments["method"] = method
        if headers is not None:
            arguments["headers"] = headers
        if body is not None:
            arguments["body"] = body
        action = {"tool": tool, "arguments": arguments}
    return {
        "reasoning": reasoning,
        "action": action,
        "findings": findings or [],
        "hypotheses": hypotheses or [],
        "unresolved": unresolved or [],
        "complete": complete,
        "summary": "objective settled with the available evidence" if complete else "",
    }


def agent_payload(
    agent_id: str,
    *,
    objective: str = "Investigate the access-control boundary on the estate configuration service",
    tools: tuple[str, ...] | list[str] = (
        "http_request",
        "httpx",
        "api-spec",
        "testssl",
        "web_scanner",
        "finding_verifier",
    ),
) -> dict[str, Any]:
    return {
        "id": agent_id,
        "role": "Access Control Analyst",
        "objective": objective,
        "instructions": (
            "Investigate the protected estate service and its identity/enrolment "
            "lifecycle within scope. Do not repeat equivalent requests."
        ),
        "context": ["Authorized CTF estate service with access-control boundary"],
        "deliverables": ["evidence-backed findings or unresolved questions"],
        "tools": list(tools),
        "depends_on": [],
        "priority": 1,
    }


CATALOGUE_NAMES = (
    "http_request",
    "httpx",
    "api-spec",
    "testssl",
    "whatweb",
    "web_scanner",
    "jwt_tool",
    "session_hijack",
    "finding_verifier",
    "browser_security_operator",
    "nuclei",
)


def make_catalogue(names: tuple[str, ...] | list[str] | None = None) -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "name": name,
            "description": f"{name} tool for access-control investigation",
            "parameters": [
                {"name": "target", "type": "string", "required": True},
                {"name": "method", "type": "string", "required": False},
                {"name": "headers", "type": "string", "required": False},
                {"name": "body", "type": "string", "required": False},
            ],
        }
        for name in (names or CATALOGUE_NAMES)
    )


class StrictScope:
    def __init__(self, allowed_hosts: set[str] | list[str] | None = None) -> None:
        self.allowed_hosts = set(allowed_hosts or {"127.0.0.1", "localhost"})

    def validate_safe_target(self, value: str) -> None:
        host = (urlsplit(str(value)).hostname or "").lower()
        if host not in self.allowed_hosts:
            raise ValueError(f"out of scope: {value}")


class FakeState:
    def __init__(self) -> None:
        self.records: list[Any] = []

    def record_tool_execution(self, record) -> None:
        self.records.append(record)


def default_limits(**overrides: Any) -> BlitzLimits:
    base = {
        "max_concurrent_agents": 1,
        "max_agents_per_wave": 2,
        "max_agents_per_phase": 4,
        "max_waves_per_phase": 2,
        "tool_budget_per_agent": 8,
        "max_equivalent_requests": 2,
        "max_attempts_per_hypothesis": 3,
        "max_attempts_per_boundary": 24,
        "max_state_changing_attempts": 1,
        "agent_timeout_seconds": 20.0,
        "agent_wall_clock_seconds": 60.0,
        "stagnation_review_seconds": 300.0,
        "stagnation_intervention_seconds": 600.0,
    }
    base.update(overrides)
    return BlitzLimits(**base)


def _execute_http_probe(
    target: str,
    *,
    engagement_id: str,
    method: str = "GET",
    headers: Any = None,
    body: Any = None,
    timeout: float = 10.0,
):
    from tool_core.base import ToolContext
    from tools.http_request import HttpRequestTool

    ctx = ToolContext(target=target, engagement_id=engagement_id, timeout=int(timeout))
    ctx._method = method
    ctx._headers = headers
    ctx._body = body
    return HttpRequestTool().execute(ctx)


def make_dispatcher(
    estate: EstateService,
    engagement_id: str = ENGAGEMENT_ID,
    *,
    fail_tools: dict[str, int] | None = None,
    calls: list[dict[str, Any]] | None = None,
):
    """Build the governed tool executor used by the real ExecutionEngine."""
    failing = dict(fail_tools or {})
    recorded_calls = calls if calls is not None else []

    def dispatch(tool: str, _args: list, kwargs: dict, timeout: float | None):
        recorded_calls.append({"tool": tool, "arguments": dict(kwargs)})
        if failing.get(tool, 0) > 0:
            failing[tool] -= 1
            from tool_core.result import ToolStatus, UnifiedToolResult

            return UnifiedToolResult(
                tool_name=tool,
                target=str(kwargs.get("target") or ""),
                status=ToolStatus.TIMEOUT,
                stderr="simulated tool timeout",
                error_message="simulated tool timeout",
            )
        if tool in ("http_request", "httpx"):
            target = str(kwargs.get("url") or kwargs.get("target") or "")
            headers = kwargs.get("headers")
            if isinstance(headers, str):
                try:
                    headers = json.loads(headers)
                except (ValueError, TypeError):
                    headers = {}
            return _execute_http_probe(
                target,
                engagement_id=engagement_id,
                method=str(kwargs.get("method") or "GET"),
                headers=headers,
                body=kwargs.get("body"),
                timeout=float(timeout or 10.0),
            )
        from tool_core.result import ToolStatus, UnifiedToolResult

        payload: dict[str, Any] = {"tool": tool, "target": kwargs.get("target")}
        if tool == "testssl":
            payload["tls"] = {
                "protocol": "TLSv1.3",
                "peer_certificate_present": True,
                "certificate": {"subject": "CN=estate-peer", "issuer": "CN=Estate CA"},
            }
        elif tool == "api-spec":
            payload["documented"] = True
            payload["endpoints"] = list(PROTECTED_PATHS)
        return UnifiedToolResult(
            tool_name=tool,
            target=str(kwargs.get("target") or ""),
            status=ToolStatus.SUCCESS,
            stdout=json.dumps(payload),
        )

    return dispatch, recorded_calls


def make_engine(
    estate: EstateService,
    engagement_id: str = ENGAGEMENT_ID,
    *,
    allowed_hosts: set[str] | list[str] | None = None,
    fail_tools: dict[str, int] | None = None,
    calls: list[dict[str, Any]] | None = None,
):
    from runtime.execution_engine import ExecutionEngine

    dispatch, recorded_calls = make_dispatcher(
        estate, engagement_id, fail_tools=fail_tools, calls=calls
    )
    engine = ExecutionEngine(
        dispatcher=dispatch,
        scope_validator=StrictScope(allowed_hosts),
        engagement_state=FakeState(),
    )
    return engine, recorded_calls


def run_agent(
    estate: EstateService,
    decisions: list[dict[str, Any]],
    *,
    objective: str = (
        "Investigate the access-control boundary on the estate configuration service"
    ),
    tools: tuple[str, ...] | list[str] = (
        "http_request",
        "httpx",
        "api-spec",
        "testssl",
        "web_scanner",
        "finding_verifier",
    ),
    limits: BlitzLimits | None = None,
    investigator: Any = None,
    engagement_id: str = ENGAGEMENT_ID,
    fail_tools: dict[str, int] | None = None,
    allowed_hosts: set[str] | list[str] | None = None,
    target: str | None = None,
    agent_id: str = "estate-agent",
):
    limits = limits or default_limits()
    engine, calls = make_engine(
        estate,
        engagement_id,
        allowed_hosts=allowed_hosts,
        fail_tools=fail_tools,
    )
    if investigator is None:
        from agent.access_control import AccessControlLimits, BoundaryInvestigator

        investigator = BoundaryInvestigator(
            engagement_id,
            target=target or estate.base_url,
            limits=AccessControlLimits.from_blitz_limits(limits),
        )
    spec = BlitzAgentSpec(
        id=agent_id,
        role="Access Control Analyst",
        objective=objective,
        instructions="Investigate the access-control boundary within scope.",
        tools=tuple(tools),
        deliverables=("evidence",),
    )
    agent = BlitzSubAgent(
        spec=spec,
        phase="scan",
        engagement_id=engagement_id,
        target=target or estate.base_url,
        llm_service=ScriptedLLM(decisions),
        engine=engine,
        tool_catalogue={item["name"]: item for item in make_catalogue()},
        limits=limits,
        telemetry=None,
        access_control=investigator,
    )
    report = agent.run()
    return report, investigator, calls


def run_supervisor(
    estate: EstateService,
    *,
    llm: RoutingLLM,
    capabilities: tuple[str, ...] = ("vulnerability_scanning", "auth_detection", "api_probing"),
    limits: BlitzLimits | None = None,
    engagement_id: str = ENGAGEMENT_ID,
    catalogue_names: tuple[str, ...] | list[str] | None = None,
    fail_tools: dict[str, int] | None = None,
    allowed_hosts: set[str] | list[str] | None = None,
    graph_activator: Any = None,
    spec_service: Any = None,
    tenant_id: str = "",
):
    limits = limits or default_limits()
    dispatch, calls = make_dispatcher(
        estate, engagement_id, fail_tools=fail_tools
    )
    supervisor = PhaseSupervisor(
        engagement_id=engagement_id,
        phase="scan",
        target=estate.base_url,
        llm_service=llm,
        tool_executor=lambda name, kwargs, timeout: dispatch(name, [], kwargs, timeout),
        tool_catalogue=make_catalogue(catalogue_names),
        scope_validator=StrictScope(allowed_hosts),
        engagement_state=FakeState(),
        capabilities=tuple(capabilities),
        limits=limits,
        graph_activator=graph_activator,
        spec_service=spec_service,
        tenant_id=tenant_id,
    )
    result = supervisor.run()
    return result, supervisor, calls


@contextmanager
def running_estate(state: EstateState | None = None):
    with EstateService(state) as service:
        yield service
