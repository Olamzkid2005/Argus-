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

from .models import BlitzLimits, BlitzPhaseResult, UsageMeter
from .supervisor import PhaseSupervisor
from .telemetry import BlitzTelemetry, default_artifact_dir

logger = logging.getLogger(__name__)

#: Engagements whose Blitz phase an operator cancelled. The cancel RPC is the
#: same one the ReAct agent loop honours, so cancellation has one source.
_CANCELLED: set[str] = set()
_CANCEL_LOCK = threading.Lock()

#: One shared token allowance per Blitz run. Phases of the same run (identified
#: by the driver's run id) draw from the same meter, so the allowance covers the
#: whole assessment rather than resetting per phase.
_METERS: dict[str, UsageMeter] = {}
_METERS_LOCK = threading.Lock()


def _meter_for(
    run_id: Any, engagement_id: str, limits: BlitzLimits
) -> UsageMeter:
    key = str(run_id or engagement_id or "blitz")
    with _METERS_LOCK:
        meter = _METERS.get(key)
        if meter is None or meter.max_total_tokens != limits.max_total_tokens:
            meter = UsageMeter.for_limits(limits)
            _METERS[key] = meter
        return meter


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
    allowed_tools: tuple[str, ...] | None,
) -> tuple[dict[str, Any], ...]:
    """Permitted tools for this phase.

    ``allowed_tools is None`` means the caller supplied no allowlist, so the
    phase-compatible tools are used. An explicit allowlist (including an empty
    one) is authoritative and fails closed: an empty list permits no tools.
    """
    tools = getattr(server, "_tools", {}) or {}
    allowed = None if allowed_tools is None else set(allowed_tools)
    catalogue: list[dict[str, Any]] = []
    for name, definition in tools.items():
        phases = tuple(getattr(definition, "phases", ()) or ())
        if allowed is not None:
            if name not in allowed:
                continue
        elif phases and phase not in phases:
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


def _verify_finding_for_blitz(finding: dict[str, Any], engagement_id: str):
    """Independent verification hook used before SPEC submission."""
    from tools.finding_verifier import verify_finding

    return verify_finding(finding, engagement_id)


def _attach_blitz_experience_services(supervisor: Any) -> None:
    """Attach SPEC and Incremental Intelligence through the shared feature gate.

    Blitz used to construct its supervisor with neither service: verified
    outcomes never reached the configured SPEC service and planning never saw
    recalled experience or authorized historical hypotheses. ``attach_spec`` is
    the same gate every ReActAgent construction path uses, so feature flags and
    fail-closed tenant checks stay in one place. When SPEC is off or cannot be
    initialised, submission is disabled instead of constructing a fallback.
    """
    try:
        from spec.service import attach_spec

        attach_spec(supervisor)
    except Exception as exc:  # noqa: BLE001 - experience is an optimisation
        logger.debug("Blitz experience services unavailable: %s", exc)
    supervisor.spec_learning_enabled = (
        getattr(supervisor, "spec_service", None) is not None
    )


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

    raw_allowed = params.get("allowed_tools")
    # Distinguish "no allowlist supplied" (None) from "explicitly empty" (()).
    if "allowed_tools" in params and raw_allowed is not None:
        allowed_tools: tuple[str, ...] | None = tuple(
            str(name) for name in raw_allowed if str(name).strip()
        )
    else:
        allowed_tools = None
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
        base = limits.as_dict()
        updates: dict[str, Any] = {}
        for key, current in base.items():
            if key not in overrides:
                continue
            try:
                updates[key] = (
                    int(overrides[key])
                    if isinstance(current, int)
                    else float(overrides[key])
                )
            except (TypeError, ValueError):
                continue
        limits = BlitzLimits(**{**base, **updates})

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

    # Adopt the operator-selected model the driver handed down. The hybrid path
    # does this in agent_init; Blitz must use the same configured provider and
    # model instead of silently falling back to the worker's env default.
    llm_block = params.get("llm")
    if llm_block is not None:
        try:
            from config.llm_env import set_worker_llm_config

            set_worker_llm_config(llm_block)
        except Exception as exc:  # noqa: BLE001 — fall back to worker config
            logger.warning(
                "Ignoring invalid Blitz llm block; using this worker's LLM "
                "configuration: %s",
                exc,
            )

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
    usage = _meter_for(params.get("run_id"), engagement_id, limits)
    telemetry = BlitzTelemetry(engagement_id, phase)
    artifact_dir = params.get("artifact_dir") or str(
        default_artifact_dir(engagement_id, phase)
    )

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

    try:
        from supervision.store import default_db_path

        replan_db_path = str(default_db_path())
    except Exception:  # noqa: BLE001 - durable replan path is best effort
        replan_db_path = None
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
        usage=usage,
        memory=memory,
        checkpoint_manager=checkpoint_manager,
        should_cancel=lambda: blitz_cancelled(engagement_id),
        phase_index=int(params.get("phase_index") or 0),
        phase_total=int(params.get("phase_total") or 0),
        cache_mode=params.get("cache_mode"),
        telemetry=telemetry,
        artifact_dir=artifact_dir,
        finding_verifier=_verify_finding_for_blitz,
        replan_db_path=replan_db_path,
        phase_objective=str(params.get("objective") or ""),
    )
    _attach_blitz_experience_services(supervisor)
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
