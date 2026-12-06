"""MCP-facing entry point for a Blitz-governed assessment phase.

The worker exposes this as the ``blitz_phase`` RPC. The handler is thin; this
module resolves the same authorization, execution boundary, LLM service and
checkpoint store the rest of the worker uses, so Blitz adds orchestration and
nothing else.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from .models import BlitzLimits, BlitzPhaseResult
from .supervisor import PhaseSupervisor

logger = logging.getLogger(__name__)

#: Engagements whose Blitz phase an operator cancelled. The cancel RPC is the
#: same one the ReAct agent loop honours, so cancellation has one source.
_CANCELLED: set[str] = set()
_CANCEL_LOCK = threading.Lock()


def request_blitz_cancel(engagement_id: str) -> None:
    if engagement_id:
        with _CANCEL_LOCK:
            _CANCELLED.add(engagement_id)


def clear_blitz_cancel(engagement_id: str) -> None:
    with _CANCEL_LOCK:
        _CANCELLED.discard(engagement_id)


def blitz_cancelled(engagement_id: str) -> bool:
    with _CANCEL_LOCK:
        return engagement_id in _CANCELLED


def _tool_catalogue(
    server: Any,
    phase: str,
    allowed_tools: tuple[str, ...],
) -> tuple[dict[str, Any], ...]:
    """Permitted tools for this phase, narrowed by the caller when it says so."""
    tools = getattr(server, "_tools", {}) or {}
    allowed = set(allowed_tools)
    catalogue: list[dict[str, Any]] = []
    for name, definition in tools.items():
        if allowed and name not in allowed:
            continue
        phases = tuple(getattr(definition, "phases", ()) or ())
        if not allowed and phases and phase not in phases:
            continue
        catalogue.append(
            {
                "name": name,
                "description": getattr(definition, "description", "") or "",
                "phases": list(phases),
                "parameters": [
                    {
                        "name": getattr(param, "name", ""),
                        "type": getattr(param, "type", "string"),
                        "description": getattr(param, "description", ""),
                        "required": bool(getattr(param, "required", False)),
                    }
                    for param in (getattr(definition, "parameters", None) or ())
                ],
            }
        )
    return tuple(catalogue)


def _mcp_payload_to_result(name: str, target: str, payload: Any):
    """Adapt the MCP tool result to the platform's UnifiedToolResult shape."""
    from tool_core.result import ToolStatus, UnifiedToolResult

    if not isinstance(payload, dict):
        return UnifiedToolResult(
            tool_name=name,
            target=target,
            status=ToolStatus.EXCEPTION,
            error_message=f"tool returned {type(payload).__name__}, not a result object",
        )
    meta = payload.get("meta") or {}
    success = bool(meta.get("success")) and not payload.get("isError")
    content = payload.get("content") or ()
    text = "\n".join(
        str(item.get("text") or "")
        for item in content
        if isinstance(item, dict) and item.get("text")
    )
    data = meta.get("data") if isinstance(meta.get("data"), dict) else {}
    structured = data.get("structured") if isinstance(data, dict) else None
    findings = structured if isinstance(structured, list) else []
    status = ToolStatus.SUCCESS if success else ToolStatus.NONZERO_EXIT
    return UnifiedToolResult(
        tool_name=name,
        target=str(data.get("target") or target or ""),
        status=status,
        stdout=text,
        stderr="" if success else text,
        error_message="" if success else text[:500],
        findings=[dict(f) for f in findings if isinstance(f, dict)],
    )


def _scope_validator(engagement_id: str):
    from mcp_server import scope_validator_for_engagement

    return scope_validator_for_engagement(engagement_id)


def run_blitz_phase(server: Any, params: dict) -> dict[str, Any]:
    """Execute one phase through the adaptive supervisor.

    Required params: ``engagement_id``, ``phase``, ``target``.
    Everything else (capabilities, allowed_tools, findings, recon, notes,
    phase index/total) is optional context the driver may supply.
    """
    engagement_id = str(params.get("engagement_id") or "")
    phase = str(params.get("phase") or "")
    target = str(params.get("target") or "")
    if not engagement_id or not phase or not target:
        return {
            "error": "engagement_id, phase and target are required",
            "activated": False,
            "degraded": True,
            "degraded_reason": "blitz_phase called without its required context",
            "findings": [],
        }

    allowed_tools = tuple(
        str(name) for name in (params.get("allowed_tools") or ()) if str(name).strip()
    )
    capabilities = tuple(
        str(cap) for cap in (params.get("capabilities") or ()) if str(cap).strip()
    )
    prior_findings = params.get("findings")
    if not isinstance(prior_findings, list):
        prior_findings = []
    notes = params.get("notes")
    if not isinstance(notes, list):
        notes = []
    recon = params.get("recon")
    if not isinstance(recon, dict):
        recon = {}

    limits = BlitzLimits.from_env()
    overrides = params.get("limits")
    if isinstance(overrides, dict):
        limits = BlitzLimits(
            max_agents_per_phase=int(
                overrides.get("max_agents_per_phase", limits.max_agents_per_phase)
            ),
            max_waves=int(overrides.get("max_waves", limits.max_waves)),
            max_concurrent_agents=int(
                overrides.get("max_concurrent_agents", limits.max_concurrent_agents)
            ),
            tool_budget_per_agent=int(
                overrides.get("tool_budget_per_agent", limits.tool_budget_per_agent)
            ),
            agent_timeout_seconds=float(
                overrides.get("agent_timeout_seconds", limits.agent_timeout_seconds)
            ),
            phase_timeout_seconds=float(
                overrides.get("phase_timeout_seconds", limits.phase_timeout_seconds)
            ),
            max_tool_executions=int(
                overrides.get("max_tool_executions", limits.max_tool_executions)
            ),
        )

    try:
        scope_validator = _scope_validator(engagement_id)
    except Exception as exc:  # noqa: BLE001 — no authorization, no dispatch
        return {
            "error": f"authorization could not be resolved: {exc}",
            "activated": False,
            "degraded": True,
            "degraded_reason": (
                "authorization could not be resolved for the engagement; Blitz "
                "refused to dispatch agents"
            ),
            "findings": [],
        }

    try:
        from llm_client import LLMClient
        from llm_service import LLMService

        llm_service = LLMService(llm_client=LLMClient())
    except Exception as exc:  # noqa: BLE001 — planning needs a model
        return {
            "error": f"LLM service unavailable: {exc}",
            "activated": False,
            "degraded": True,
            "degraded_reason": (
                "LLM unavailable — the phase ran without adaptive delegation"
            ),
            "findings": [],
        }

    from runtime import EngagementState
    from runtime.rate_limiter import PER_HOST_LIMITER

    try:
        from checkpoint_manager import CheckpointManager

        checkpoint_manager = CheckpointManager()
    except Exception as exc:  # noqa: BLE001 — checkpointing is not a precondition
        logger.debug("Blitz checkpointing unavailable: %s", exc)
        checkpoint_manager = None

    try:
        from agent.swarm_memory import SwarmMemory

        memory = SwarmMemory()
    except Exception:  # noqa: BLE001
        memory = None

    catalogue = _tool_catalogue(server, phase, allowed_tools)

    def _execute(name: str, arguments: dict[str, Any], timeout: float) -> Any:
        payload = server.call_tool(
            name,
            dict(arguments),
            timeout=int(timeout),
            cache_mode=params.get("cache_mode"),
            engagement_id=engagement_id,
            scope_validator=scope_validator,
        )
        return _mcp_payload_to_result(name, target, payload)

    supervisor = PhaseSupervisor(
        engagement_id=engagement_id,
        phase=phase,
        target=target,
        llm_service=llm_service,
        tool_executor=_execute,
        tool_catalogue=catalogue,
        scope_validator=scope_validator,
        engagement_state=EngagementState(engagement_id),
        rate_limiter=PER_HOST_LIMITER,
        recon=recon,
        prior_findings=tuple(f for f in prior_findings if isinstance(f, dict)),
        notes=tuple(str(note) for note in notes if str(note).strip()),
        capabilities=capabilities,
        limits=limits,
        memory=memory,
        checkpoint_manager=checkpoint_manager,
        should_cancel=lambda: blitz_cancelled(engagement_id),
        phase_index=int(params.get("phase_index") or 0),
        phase_total=int(params.get("phase_total") or 0),
        cache_mode=params.get("cache_mode"),
    )
    try:
        result: BlitzPhaseResult = supervisor.run()
    except Exception as exc:  # noqa: BLE001 — report the degradation, do not crash
        logger.exception("Blitz phase %s failed", phase)
        return {
            "phase": phase,
            "engagement_id": engagement_id,
            "activated": False,
            "degraded": True,
            "degraded_reason": f"blitz orchestration failed: {exc}",
            "findings": [],
            "errors": [str(exc)],
        }
    finally:
        clear_blitz_cancel(engagement_id)
    return result.as_dict()
