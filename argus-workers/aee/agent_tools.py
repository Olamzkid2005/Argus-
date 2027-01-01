"""Structured AEE tools exposed to the ReAct agent.

The agent never receives a shell. It requests an environment, submits a
script, inspects the structured result, and finalizes the task. Every tool
requires the engagement id, and the manager checks that the session belongs to
the engagement and task named in the call.

Output handed back to the model is bounded here, independently of the larger
profile bound used for persistence, so a chatty script cannot consume the
agent's context window.
"""

from __future__ import annotations

import json
from typing import Any

from agent.agent_result import AgentResult

from .contracts import (
    AEEError,
    EnvironmentSession,
    ExecutionRequest,
    PolicyViolation,
    ScriptRequest,
    new_id,
)
from .manager import get_aee_manager

#: Bound for stdout/stderr returned in a tool observation.
LLM_OUTPUT_LIMIT = 8 * 1024

TOOL_NAMES = (
    "aee_request_environment",
    "aee_execute_script",
    "aee_inspect_session",
    "aee_collect_artifacts",
    "aee_finalize_task",
    "aee_traffic",
    "aee_replay_request",
)


def _bounded(text: str, limit: int = LLM_OUTPUT_LIMIT) -> tuple[str, bool]:
    encoded = (text or "").encode("utf-8")
    if len(encoded) <= limit:
        return text or "", False
    return encoded[:limit].decode("utf-8", errors="ignore"), True


def _ok(tool: str, payload: dict[str, Any]) -> AgentResult:
    return AgentResult(tool=tool, success=True, output=json.dumps(payload, default=str))


def _fail(tool: str, error: str, *, retryable: bool | None = None) -> AgentResult:
    return AgentResult(
        tool=tool,
        success=False,
        error=error,
        retryable=retryable,
    )


def _split(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items = value.replace("\n", ",").split(",")
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        return (str(value),)
    return tuple(str(item).strip() for item in items if str(item).strip())


def _owned_session(
    manager: Any, session_id: str, engagement_id: str, task_id: str = ""
) -> EnvironmentSession:
    if not str(engagement_id or "").strip():
        raise PolicyViolation("engagement identity is required")
    session = manager.get_session(session_id)
    if session.engagement_id != engagement_id:
        raise PolicyViolation(
            f"session {session_id} belongs to another engagement"
        )
    if task_id and session.task_id != task_id:
        raise PolicyViolation(f"session {session_id} belongs to another task")
    return session


def aee_request_environment(
    engagement_id: str = "",
    task_id: str = "",
    agent_id: str = "",
    objective: str = "",
    authorized_targets: Any = None,
    capabilities: Any = None,
    require_enforced_isolation: Any = None,
    timeout_seconds: int = 120,
    correlation_id: str = "",
) -> AgentResult:
    """Request a task-scoped environment; AEE selects the profile."""
    tool = "aee_request_environment"
    try:
        if not str(engagement_id or "").strip():
            raise PolicyViolation("engagement identity is required")
        if not str(task_id or "").strip():
            raise PolicyViolation("task identity is required")
        request = ExecutionRequest(
            engagement_id=engagement_id,
            task_id=task_id,
            agent_id=agent_id,
            objective=objective,
            authorized_targets=_split(authorized_targets),
            requested_capabilities=_split(capabilities),
            require_enforced_isolation=_split(require_enforced_isolation),
            timeout_seconds=int(timeout_seconds or 120),
            correlation_id=correlation_id,
        )
        session = get_aee_manager().request_environment(request)
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    except (TypeError, ValueError) as exc:
        return _fail(tool, f"invalid execution request: {exc}", retryable=False)
    return _ok(
        tool,
        {
            "session_id": session.session_id,
            "state": session.state.value,
            "profile": session.profile.profile_id,
            "runtime": session.profile.runtime,
            "network_policy": session.profile.network_policy.value,
            "timeout_limit": session.profile.timeout_limit,
            "approved_executables": list(session.profile.approved_executables),
            "capabilities": get_aee_manager().capabilities(),
        },
    )


def aee_execute_script(
    engagement_id: str = "",
    task_id: str = "",
    agent_id: str = "",
    session_id: str = "",
    filename: str = "",
    content: str = "",
    purpose: str = "",
    timeout_seconds: int = 0,
    environment: Any = None,
) -> AgentResult:
    """Execute a generated script in the session's workspace."""
    tool = "aee_execute_script"
    try:
        if not str(task_id or "").strip():
            raise PolicyViolation("task identity is required")
        manager = get_aee_manager()
        session = _owned_session(manager, session_id, engagement_id, task_id)
        script = ScriptRequest(
            script_id=new_id("script"),
            task_id=session.task_id,
            agent_id=agent_id or session.agent_id,
            filename=filename,
            runtime=session.profile.runtime,
            content=content,
            purpose=purpose,
            authorized_targets=session.authorized_targets,
            environment=environment if isinstance(environment, dict) else {},
            # Deliberately empty. This path runs arbitrary model-written Python,
            # and nothing in the request proves which registered tool produced
            # it. purpose, content and environment are all model-controlled, so
            # none of them may be promoted to an identity: a script that cannot
            # be classified is refused while the engagement restricts methods.
            tool_identity="",
        )
        result = manager.execute_script(session.session_id, script)
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    except (TypeError, ValueError) as exc:
        return _fail(tool, f"invalid script request: {exc}", retryable=False)

    stdout, stdout_cut = _bounded(result.stdout)
    stderr, stderr_cut = _bounded(result.stderr)
    payload = {
        "session_id": session.session_id,
        "execution_id": result.execution_id,
        "script_version": result.script_version,
        "status": result.status.value,
        "exit_code": result.exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_truncated": result.stdout_truncated or stdout_cut,
        "stderr_truncated": result.stderr_truncated or stderr_cut,
        "duration_ms": result.duration_ms,
        "errors": list(result.errors),
        "persisted": result.persisted,
        "persistence_error": result.persistence_error,
        "artifact_refs": [
            str(ref.get("path", "")) for ref in result.artifact_refs if ref
        ],
        "egress": {
            "enforced": bool(
                result.isolation.get("target_only_network_enforced")
            ),
            "mechanism": result.isolation.get("egress_enforcement", "unavailable"),
            "decisions": int(result.isolation.get("egress_decisions", 0) or 0),
            "allowed": int(result.isolation.get("egress_allowed", 0) or 0),
            "denied": int(result.isolation.get("egress_denied", 0) or 0),
        },
    }
    if not result.persisted:
        return AgentResult(
            tool=tool,
            success=False,
            output=json.dumps(payload, default=str),
            error=result.persistence_error or "execution result was not persisted",
            retryable=False,
        )
    return _ok(tool, payload)


def aee_inspect_session(
    engagement_id: str = "",
    session_id: str = "",
) -> AgentResult:
    """Inspect lifecycle state, active processes and backend capabilities."""
    tool = "aee_inspect_session"
    try:
        manager = get_aee_manager()
        _owned_session(manager, session_id, engagement_id)
        payload = manager.inspect_session(session_id)
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    text = json.dumps(payload, default=str)
    bounded, truncated = _bounded(text, LLM_OUTPUT_LIMIT * 2)
    data = json.loads(bounded) if not truncated else {"truncated": bounded}
    if truncated:
        data["output_truncated"] = True
    return _ok(tool, data)


def aee_collect_artifacts(
    engagement_id: str = "",
    session_id: str = "",
) -> AgentResult:
    """Return the durable manifest for the task."""
    tool = "aee_collect_artifacts"
    try:
        manager = get_aee_manager()
        _owned_session(manager, session_id, engagement_id)
        manifest = manager.collect_artifacts(session_id)
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    return _ok(tool, manifest.to_dict())


def aee_finalize_task(
    engagement_id: str = "",
    session_id: str = "",
) -> AgentResult:
    """Persist, verify and destroy the task's environment."""
    tool = "aee_finalize_task"
    try:
        manager = get_aee_manager()
        _owned_session(manager, session_id, engagement_id)
        result = manager.finalize_task(session_id)
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    payload = result.to_dict()
    if not result.ok:
        return AgentResult(
            tool=tool,
            success=False,
            output=json.dumps(payload, default=str),
            error="; ".join(result.failure_details) or "finalization incomplete",
            retryable=False,
        )
    return _ok(tool, payload)


def aee_traffic(engagement_id: str = "", limit: int = 50) -> AgentResult:
    """Return egress enforcement status and recent recorded network activity."""
    tool = "aee_traffic"
    try:
        if not str(engagement_id or "").strip():
            raise PolicyViolation("engagement identity is required")
        from .traffic import traffic_snapshot

        snapshot = traffic_snapshot(engagement_id, limit=int(limit or 50))
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    except Exception as exc:  # noqa: BLE001 - surfaced as a tool failure
        return _fail(tool, str(exc), retryable=False)
    return _ok(tool, snapshot)


def aee_replay_request(
    engagement_id: str = "",
    network_request_id: str = "",
    path: str = "",
    method: str = "GET",
    timeout_seconds: int = 10,
) -> AgentResult:
    """Replay one recorded HTTP GET/HEAD request under the current policy."""
    tool = "aee_replay_request"
    try:
        if not str(engagement_id or "").strip():
            raise PolicyViolation("engagement identity is required")
        from .traffic import replay_captured_request

        result = replay_captured_request(
            engagement_id,
            network_request_id,
            path=path,
            method=method,
            timeout_seconds=int(timeout_seconds or 10),
        )
    except AEEError as exc:
        return _fail(tool, str(exc), retryable=False)
    except Exception as exc:  # noqa: BLE001 - surfaced as a tool failure
        return _fail(tool, str(exc), retryable=False)
    if not result.get("replayed"):
        return AgentResult(
            tool=tool,
            success=False,
            output=json.dumps(result, default=str),
            error=str(result.get("error") or "replay refused"),
            retryable=False,
        )
    return _ok(tool, result)


def _parameters(*specs: tuple[str, str, str, bool]) -> list[dict[str, Any]]:
    return [
        {"name": name, "type": kind, "description": description, "required": required}
        for name, kind, description, required in specs
    ]


def build_aee_tools() -> dict[str, tuple[Any, dict[str, Any]]]:
    """Tool functions and metadata for ``ToolRegistry.register``."""
    return {
        "aee_request_environment": (
            aee_request_environment,
            {
                "name": "aee_request_environment",
                "description": (
                    "Request a temporary, task-scoped execution workspace. "
                    "Describe the objective and capabilities; AEE selects an "
                    "approved profile. Never provides a host shell."
                ),
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("task_id", "string", "Task id", True),
                    ("agent_id", "string", "Calling agent id", True),
                    ("objective", "string", "What the task needs to accomplish", True),
                    (
                        "authorized_targets",
                        "array",
                        "Targets authorized for this task",
                        False,
                    ),
                    (
                        "capabilities",
                        "array",
                        "Capabilities such as http, static_analysis, web_assessment",
                        False,
                    ),
                    (
                        "require_enforced_isolation",
                        "array",
                        (
                            "Isolation the backend must actually enforce, such as "
                            "target_only_network; the request is refused when it is "
                            "unavailable"
                        ),
                        False,
                    ),
                    ("timeout_seconds", "integer", "Requested timeout", False),
                    ("correlation_id", "string", "Correlation id", False),
                ),
            },
        ),
        "aee_execute_script": (
            aee_execute_script,
            {
                "name": "aee_execute_script",
                "description": (
                    "Execute a generated Python script in the session workspace "
                    "and return its exit code, bounded stdout/stderr and "
                    "persistence status."
                ),
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("task_id", "string", "Task id", True),
                    ("agent_id", "string", "Calling agent id", False),
                    ("session_id", "string", "Session from aee_request_environment", True),
                    ("filename", "string", "Script filename ending in .py", True),
                    ("content", "string", "Exact script contents", True),
                    ("purpose", "string", "Why this script exists", False),
                    ("timeout_seconds", "integer", "Requested timeout", False),
                    ("environment", "object", "Allowlisted environment values", False),
                ),
            },
        ),
        "aee_inspect_session": (
            aee_inspect_session,
            {
                "name": "aee_inspect_session",
                "description": "Inspect session state, processes and capabilities.",
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("session_id", "string", "Session id", True),
                ),
            },
        ),
        "aee_collect_artifacts": (
            aee_collect_artifacts,
            {
                "name": "aee_collect_artifacts",
                "description": "Return the durable artifact manifest for the task.",
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("session_id", "string", "Session id", True),
                ),
            },
        ),
        "aee_finalize_task": (
            aee_finalize_task,
            {
                "name": "aee_finalize_task",
                "description": (
                    "Terminate processes, verify artifacts and destroy the "
                    "task workspace. Safe to call twice."
                ),
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("session_id", "string", "Session id", True),
                ),
            },
        ),
        "aee_traffic": (
            aee_traffic,
            {
                "name": "aee_traffic",
                "description": (
                    "Read recorded assessment traffic: path egress statuses and "
                    "recent network requests as a readable list with method, URL, "
                    "host, port, allow/deny verdict, outcome and network_request_id "
                    "for replay."
                ),
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("limit", "integer", "Maximum recorded requests to return", False),
                ),
            },
        ),
        "aee_replay_request": (
            aee_replay_request,
            {
                "name": "aee_replay_request",
                "description": (
                    "Replay one recorded network request as an idempotent GET/HEAD "
                    "under the current engagement policy and target scope. Limits: "
                    "only recorded HTTP GET/HEAD requests that were allowed are "
                    "replayable; CONNECT tunnels and denied attempts are refused, "
                    "and other methods must use the governed http_request tool."
                ),
                "parameters": _parameters(
                    ("engagement_id", "string", "Engagement id", True),
                    ("network_request_id", "string", "Recorded network request id", True),
                    ("path", "string", "URL path to replay (default: captured path)", False),
                    ("method", "string", "GET or HEAD (default: GET)", False),
                    ("timeout_seconds", "integer", "Request timeout", False),
                ),
            },
        ),
    }
