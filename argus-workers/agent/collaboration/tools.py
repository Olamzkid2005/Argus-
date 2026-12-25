"""Tool-call surface exposing collaboration capabilities to agents."""

from __future__ import annotations

import json
from typing import Any

from .authority import CollaborationError
from .runtime import AgentHandle

COLLABORATION_TOOL_NAMES = frozenset(
    {
        "delegate_agent",
        "delegate_agents_parallel",
        "wait_for_agent",
        "list_agent_children",
        "send_agent_message",
        "read_agent_messages",
        "acknowledge_agent_messages",
        "publish_discovery",
        "query_discoveries",
        "challenge_discovery",
        "request_verification",
        "submit_verification_result",
        "collaboration_hierarchy",
        "update_agent_progress",
        "cancel_agent_subtree",
    }
)

_METADATA = {
    "delegate_agent": {
        "name": "delegate_agent",
        "description": (
            "Delegate a bounded investigation to a child agent with its own "
            "context. The child inherits this agent's authorization and can "
            "itself delegate within configured limits."
        ),
        "parameters": [
            {"name": "objective", "type": "string", "required": True},
            {"name": "role", "type": "string", "required": False},
            {"name": "reason", "type": "string", "required": False},
            {"name": "deliverables", "type": "string", "required": False},
            {"name": "tool_authorization", "type": "string", "required": False},
            {"name": "target", "type": "string", "required": False},
            {"name": "wait", "type": "string", "required": False},
        ],
    },
    "delegate_agents_parallel": {
        "name": "delegate_agents_parallel",
        "description": "Launch multiple independent specialist children concurrently.",
        "parameters": [
            {"name": "tasks", "type": "string", "required": True},
            {"name": "reason", "type": "string", "required": False},
            {"name": "wait", "type": "string", "required": False},
        ],
    },
    "wait_for_agent": {
        "name": "wait_for_agent",
        "description": "Collect the result of a delegated child by agent id.",
        "parameters": [
            {"name": "agent_id", "type": "string", "required": True},
            {"name": "timeout", "type": "number", "required": False},
        ],
    },
    "list_agent_children": {
        "name": "list_agent_children",
        "description": "List direct children of this agent and their status.",
        "parameters": [],
    },
    "send_agent_message": {
        "name": "send_agent_message",
        "description": "Send a structured message to a related agent.",
        "parameters": [
            {"name": "recipient_id", "type": "string", "required": True},
            {"name": "message_type", "type": "string", "required": False},
            {"name": "payload", "type": "string", "required": False},
            {"name": "correlation_id", "type": "string", "required": False},
            {"name": "evidence_refs", "type": "string", "required": False},
        ],
    },
    "read_agent_messages": {
        "name": "read_agent_messages",
        "description": "Read queued/unacknowledged messages addressed to this agent.",
        "parameters": [
            {"name": "message_types", "type": "string", "required": False},
            {"name": "limit", "type": "integer", "required": False},
        ],
    },
    "acknowledge_agent_messages": {
        "name": "acknowledge_agent_messages",
        "description": "Acknowledge processed messages by id.",
        "parameters": [
            {"name": "message_ids", "type": "string", "required": True},
        ],
    },
    "publish_discovery": {
        "name": "publish_discovery",
        "description": "Publish a provenance-preserving discovery to shared engagement memory.",
        "parameters": [
            {"name": "discovery_type", "type": "string", "required": True},
            {"name": "summary", "type": "string", "required": True},
            {"name": "payload", "type": "string", "required": False},
            {"name": "confidence", "type": "number", "required": False},
            {"name": "status", "type": "string", "required": False},
            {"name": "evidence_refs", "type": "string", "required": False},
        ],
    },
    "query_discoveries": {
        "name": "query_discoveries",
        "description": "Retrieve relevant discoveries shared by other agents in the engagement.",
        "parameters": [
            {"name": "query", "type": "string", "required": False},
            {"name": "discovery_type", "type": "string", "required": False},
            {"name": "status", "type": "string", "required": False},
            {"name": "limit", "type": "integer", "required": False},
        ],
    },
    "challenge_discovery": {
        "name": "challenge_discovery",
        "description": (
            "Challenge another agent's discovery and launch an independent "
            "verification task for it."
        ),
        "parameters": [
            {"name": "discovery_id", "type": "string", "required": True},
            {"name": "reason", "type": "string", "required": True},
            {"name": "wait", "type": "string", "required": False},
        ],
    },
    "request_verification": {
        "name": "request_verification",
        "description": "Ask an independent peer agent to verify a discovery.",
        "parameters": [
            {"name": "discovery_id", "type": "string", "required": True},
            {"name": "verifier_agent_id", "type": "string", "required": False},
            {"name": "reason", "type": "string", "required": False},
        ],
    },
    "submit_verification_result": {
        "name": "submit_verification_result",
        "description": "Record the outcome of an independent verification task.",
        "parameters": [
            {"name": "discovery_id", "type": "string", "required": True},
            {"name": "outcome", "type": "string", "required": True},
            {"name": "evidence_refs", "type": "string", "required": False},
            {"name": "notes", "type": "string", "required": False},
        ],
    },
    "collaboration_hierarchy": {
        "name": "collaboration_hierarchy",
        "description": "Inspect the complete agent hierarchy, statuses and objectives.",
        "parameters": [],
    },
    "update_agent_progress": {
        "name": "update_agent_progress",
        "description": "Record this agent's current progress and objective.",
        "parameters": [
            {"name": "progress", "type": "string", "required": True},
            {"name": "objective", "type": "string", "required": False},
        ],
    },
    "cancel_agent_subtree": {
        "name": "cancel_agent_subtree",
        "description": "Cancel this agent or a descendant, and all active descendants.",
        "parameters": [
            {"name": "reason", "type": "string", "required": False},
            {"name": "agent_id", "type": "string", "required": False},
        ],
    },
}


def collaboration_tool_definitions() -> list[dict[str, Any]]:
    """MCP ``tools/list`` entries for the collaboration tool surface.

    Collaboration tools are dispatched by name interception in
    ``mcp_server.call_tool`` rather than through the subprocess tool registry,
    so they must be advertised explicitly; otherwise a model/planner cannot
    discover them via ``tools/list``. They declare the ``collaboration``
    capability and are agent capabilities, never planner-scheduled scanners.
    """
    definitions: list[dict[str, Any]] = []
    for name in sorted(COLLABORATION_TOOL_NAMES):
        meta = _METADATA[name]
        properties: dict[str, Any] = {}
        required: list[str] = []
        for param in meta.get("parameters", []):
            properties[param["name"]] = {
                "type": param.get("type", "string"),
                "description": param.get("description", "") or f"{param['name']} parameter",
            }
            if param.get("required"):
                required.append(param["name"])
        definitions.append(
            {
                "name": name,
                "description": meta.get("description", ""),
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
                "capabilities": ["collaboration"],
                "signal_quality": "CANDIDATE",
                "requires": {},
                "priority": 0,
                "cost": "low",
                "credential_roles": [],
                "risk_level": "low",
                "target_kind": "any",
                "required_env": [],
                "optional_env": [],
                "dependencies": [],
                "disabled": False,
                "pipeline_step": False,
                "available": True,
            }
        )
    return definitions


def _parse_json_arg(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(str(value))
    except (TypeError, ValueError):
        return default


def _as_list_arg(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    text = str(value).strip()
    if text.startswith("["):
        parsed = _parse_json_arg(text, [])
        if isinstance(parsed, list):
            return [str(item) for item in parsed]
    return [part.strip() for part in text.split(",") if part.strip()]


def _as_bool_arg(value: Any, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _result(tool: str, payload: dict[str, Any], *, success: bool = True, error: str = ""):
    from agent.agent_result import AgentResult

    findings = payload.get("findings") if isinstance(payload, dict) else None
    return AgentResult(
        tool=tool,
        success=success,
        output=json.dumps(payload, default=str),
        error=error,
        findings=findings if isinstance(findings, list) else None,
    )


def build_collaboration_tool_callables(handle: AgentHandle) -> dict[str, Any]:
    """Build the callable surface bound to one agent handle."""

    def delegate_agent(
        objective: str,
        role: str = "Specialist",
        reason: str = "",
        deliverables: str = "",
        tool_authorization: str = "",
        target: str = "",
        wait: Any = False,
    ):
        wait_flag = _as_bool_arg(wait, False)
        try:
            result = handle.delegate(
                objective,
                role=role or "Specialist",
                reason=reason or f"{handle.record.get('role', 'agent')} requested specialist support",
                deliverables=_as_list_arg(deliverables),
                tool_authorization=_as_list_arg(tool_authorization) or None,
                target=target,
                execute=True,
                wait=wait_flag,
            )
            child = result.get("child")
            status = result.get("status")
            error = str(result.get("error") or "")
            payload = {
                "status": status,
                "agent_id": result.get("agent_id"),
                "summary": result.get("summary", ""),
                "findings": result.get("findings", []),
                "evidence_refs": result.get("evidence_refs", []),
            }
            if error:
                payload["error"] = error
            if child is not None:
                payload["depth"] = child.depth
            if not wait_flag:
                payload["note"] = (
                    "child is running asynchronously; collect its result with "
                    "wait_for_agent or read its parent messages"
                )
            failed = status in {"failed", "unavailable"} or bool(error)
            return _result(
                "delegate_agent",
                payload,
                success=not failed,
                error=error if failed else "",
            )
        except CollaborationError as exc:
            return _result("delegate_agent", {"error": str(exc)}, success=False, error=str(exc))

    def delegate_agents_parallel(tasks: str, reason: str = "", wait: Any = False):
        parsed = _parse_json_arg(tasks, None)
        if not isinstance(parsed, list) or not parsed:
            return _result(
                "delegate_agents_parallel",
                {"error": "tasks must be a JSON array of objectives"},
                success=False,
                error="invalid tasks",
            )
        wait_flag = _as_bool_arg(wait, False)
        launched = []
        rejected = []
        # The central authority enforces the per-agent child limit; this loop
        # reports each refusal instead of hardcoding a smaller batch size.
        for item in parsed:
            if isinstance(item, str):
                entry = {"objective": item}
            elif isinstance(item, dict):
                entry = dict(item)
            else:
                continue
            objective = str(entry.get("objective") or "").strip()
            if not objective:
                continue
            try:
                result = handle.delegate(
                    objective,
                    role=str(entry.get("role") or "Specialist"),
                    reason=str(entry.get("reason") or reason or "parallel specialist request"),
                    deliverables=_as_list_arg(entry.get("deliverables")),
                    tool_authorization=_as_list_arg(entry.get("tool_authorization")) or None,
                    target=str(entry.get("target") or ""),
                    execute=True,
                    wait=False,
                )
                launched.append(
                    {"agent_id": result["agent_id"], "objective": objective}
                )
            except CollaborationError as exc:
                rejected.append({"objective": objective, "error": str(exc)})
        if not launched:
            return _result(
                "delegate_agents_parallel",
                {"error": rejected[0]["error"] if rejected else "no valid tasks", "rejected": rejected},
                success=False,
                error=str(rejected[0]["error"]) if rejected else "no valid tasks",
            )
        if wait_flag:
            collected = []
            for item in launched:
                collected.append(
                    {"objective": item["objective"], **handle.wait_for(item["agent_id"])}
                )
            payload = {"children": collected, "count": len(collected)}
        else:
            payload = {
                "children": [
                    {
                        "objective": item["objective"],
                        "agent_id": item["agent_id"],
                        "status": "running",
                    }
                    for item in launched
                ],
                "count": len(launched),
                "note": "children are running asynchronously; collect results with wait_for_agent",
            }
        if rejected:
            payload["rejected"] = rejected
        return _result("delegate_agents_parallel", payload)

    def wait_for_agent(agent_id: str, timeout: float | None = None):
        try:
            result = handle.wait_for(
                agent_id, timeout=float(timeout) if timeout not in (None, "") else None
            )
        except CollaborationError as exc:
            return _result(
                "wait_for_agent", {"error": str(exc)}, success=False, error=str(exc)
            )
        status = result.get("status")
        error = str(result.get("error") or "")
        payload = {
            "agent_id": agent_id,
            "status": status,
            "summary": result.get("summary", ""),
            "result": result.get("result") or result,
        }
        if error:
            payload["error"] = error
        failed = status in {"failed", "unavailable"} or bool(error)
        return _result(
            "wait_for_agent",
            payload,
            success=not failed,
            error=error if failed else "",
        )

    def list_agent_children():
        rows = handle.authority.list_children(handle.agent_id)
        return _result(
            "list_agent_children",
            {
                "children": [
                    {
                        "id": row["id"],
                        "role": row["role"],
                        "objective": row["objective"],
                        "status": row["status"],
                        "depth": row["depth"],
                    }
                    for row in rows
                ]
            },
        )

    def send_agent_message(
        recipient_id: str,
        message_type: str = "INFORMATION",
        payload: str = "",
        correlation_id: str = "",
        evidence_refs: str = "",
    ):
        try:
            message = handle.send(
                recipient_id=recipient_id,
                message_type=message_type or "INFORMATION",
                payload=_parse_json_arg(payload, {})
                if isinstance(_parse_json_arg(payload, {}), dict)
                else {"value": payload},
                correlation_id=correlation_id,
                evidence_refs=_as_list_arg(evidence_refs),
            )
            return _result("send_agent_message", {"message": message})
        except CollaborationError as exc:
            return _result(
                "send_agent_message", {"error": str(exc)}, success=False, error=str(exc)
            )

    def read_agent_messages(message_types: str = "", limit: int = 100):
        rows = handle.receive(
            unacknowledged=True,
            message_types=_as_list_arg(message_types) or None,
            limit=int(limit or 100),
        )
        return _result("read_agent_messages", {"messages": rows})

    def acknowledge_agent_messages(message_ids: str):
        ids = _as_list_arg(message_ids)
        count = handle.acknowledge(ids)
        return _result("acknowledge_agent_messages", {"acknowledged": count})

    def publish_discovery(
        discovery_type: str,
        summary: str,
        payload: str = "",
        confidence: float = 0.5,
        status: str = "observed",
        evidence_refs: str = "",
    ):
        parsed = _parse_json_arg(payload, {})
        try:
            record = handle.publish_discovery(
                discovery_type,
                summary,
                payload=parsed if isinstance(parsed, dict) else {"value": parsed},
                confidence=float(confidence),
                status=status or "observed",
                evidence_refs=_as_list_arg(evidence_refs),
            )
            payload_out = {"discovery": record}
            if record.get("findings"):
                payload_out["findings"] = record["findings"]
            return _result("publish_discovery", payload_out)
        except CollaborationError as exc:
            return _result(
                "publish_discovery", {"error": str(exc)}, success=False, error=str(exc)
            )

    def query_discoveries(
        query: str = "",
        discovery_type: str = "",
        status: str = "",
        limit: int = 50,
    ):
        rows = handle.query_discoveries(
            query=query or "",
            discovery_type=discovery_type or None,
            status=status or None,
            limit=int(limit or 50),
        )
        return _result("query_discoveries", {"discoveries": rows})

    def challenge_discovery(discovery_id: str, reason: str, wait: Any = False):
        wait_flag = _as_bool_arg(wait, False)
        try:
            result = handle.challenge_discovery(
                discovery_id,
                reason,
                execute=True,
                wait=wait_flag,
            )
        except CollaborationError as exc:
            return _result(
                "challenge_discovery",
                {"error": str(exc)},
                success=False,
                error=str(exc),
            )
        status = result.get("status")
        error = str(result.get("error") or "")
        payload = {
            "discovery_id": discovery_id,
            "verification_agent_id": result.get("agent_id"),
            "status": status,
            "summary": result.get("summary", ""),
            "challenge_message_id": (result.get("challenge") or {}).get("id", ""),
        }
        if result.get("verification") is not None:
            payload["verification"] = result["verification"]
        if error:
            payload["error"] = error
        failed = status in {"failed", "unavailable"} or bool(error)
        return _result(
            "challenge_discovery",
            payload,
            success=not failed,
            error=error if failed else "",
        )

    def request_verification(
        discovery_id: str,
        verifier_agent_id: str = "",
        reason: str = "",
    ):
        try:
            result = handle.request_verification(
                discovery_id,
                verifier_agent_id=verifier_agent_id or None,
                reason=reason,
            )
        except CollaborationError as exc:
            return _result(
                "request_verification",
                {"error": str(exc)},
                success=False,
                error=str(exc),
            )
        return _result(
            "request_verification",
            {
                "request": result.get("request"),
                "verifier_agent_id": result.get("verifier_agent_id"),
            },
        )

    def submit_verification_result(
        discovery_id: str,
        outcome: str,
        evidence_refs: str = "",
        notes: str = "",
    ):
        try:
            result = handle.submit_verification_result(
                discovery_id,
                outcome,
                evidence_refs=_as_list_arg(evidence_refs),
                notes=notes or "",
            )
        except CollaborationError as exc:
            return _result(
                "submit_verification_result",
                {"error": str(exc)},
                success=False,
                error=str(exc),
            )
        return _result(
            "submit_verification_result",
            {
                "discovery": result.get("discovery"),
                "verification_status": result.get("verification_status"),
                "message_id": (result.get("message") or {}).get("id", ""),
            },
        )

    def collaboration_hierarchy():
        hierarchy = handle.hierarchy()
        return _result("collaboration_hierarchy", {"hierarchy": hierarchy})

    def update_agent_progress(progress: str, objective: str = ""):
        updated = handle.update_progress(progress, objective=objective or None)
        return _result(
            "update_agent_progress",
            {"agent_id": updated["id"], "progress": updated.get("progress", "")},
        )

    def cancel_agent_subtree(reason: str = "cancelled", agent_id: str = ""):
        target = handle
        requested = str(agent_id or "").strip()
        if requested and requested != handle.agent_id:
            row = handle.authority.get_agent(requested)
            allowed_ids = {handle.agent_id} | {
                item["id"] for item in handle.authority.descendants(handle.agent_id)
            }
            if row is None or requested not in allowed_ids:
                error = (
                    f"agent {requested!r} is not this agent or one of its descendants"
                )
                return _result(
                    "cancel_agent_subtree",
                    {"error": error},
                    success=False,
                    error=error,
                )
            target = handle.runtime.handle(row)
        cancelled = target.cancel(reason or "cancelled")
        return _result(
            "cancel_agent_subtree",
            {"cancelled": cancelled, "root_agent_id": target.agent_id},
        )

    return {
        "delegate_agent": delegate_agent,
        "delegate_agents_parallel": delegate_agents_parallel,
        "wait_for_agent": wait_for_agent,
        "list_agent_children": list_agent_children,
        "send_agent_message": send_agent_message,
        "read_agent_messages": read_agent_messages,
        "acknowledge_agent_messages": acknowledge_agent_messages,
        "publish_discovery": publish_discovery,
        "query_discoveries": query_discoveries,
        "challenge_discovery": challenge_discovery,
        "request_verification": request_verification,
        "submit_verification_result": submit_verification_result,
        "collaboration_hierarchy": collaboration_hierarchy,
        "update_agent_progress": update_agent_progress,
        "cancel_agent_subtree": cancel_agent_subtree,
    }


def register_collaboration_tools(agent: Any, handle: AgentHandle) -> None:
    """Register collaboration tools on a ReAct agent's registry (idempotent)."""
    callables = build_collaboration_tool_callables(handle)
    for name, func in callables.items():
        if agent.registry.get_tool(name) is None:
            def _wrapped(*args, _func=func, timeout=None, **kwargs):
                # The ReAct loop only sees what dispatch returns; the result
                # must be propagated, never discarded.
                return _func(*args, **kwargs)

            agent.registry.register(name, _wrapped, dict(_METADATA[name]))


def dispatch_collaboration_tool(
    handle: AgentHandle, name: str, arguments: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Dispatch a collaboration tool call from an MCP/runtime boundary."""
    callables = build_collaboration_tool_callables(handle)
    func = callables.get(name)
    if func is None:
        return {"success": False, "error": f"Unknown collaboration tool: {name}"}
    try:
        result = func(**(arguments or {}))
    except TypeError as exc:
        return {"success": False, "error": f"Invalid arguments: {exc}"}
    except CollaborationError as exc:
        return {"success": False, "error": str(exc)}
    return {
        "success": bool(getattr(result, "success", True)),
        "tool": name,
        "output": getattr(result, "output", ""),
        "error": getattr(result, "error", ""),
        "findings": getattr(result, "findings", []) or [],
    }
