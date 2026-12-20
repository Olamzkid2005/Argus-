"""Observability for Blitz adaptive orchestration.

Two channels, both already consumed by the platform:

* a structured ``[BLITZ_EVENT]`` JSON log line for operators and live-fire
  harnesses, and
* the existing swarm event helpers, so the TUI's concurrent-agent display
  works for Blitz agents without a second UI pipeline.

The swarm helpers are reused deliberately: a Blitz agent is exactly the thing
those events describe (an agent started, selected a tool, completed), and the
domain string carries the Blitz identity.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from streaming import (
    emit_swarm_agent_action,
    emit_swarm_agent_complete,
    emit_swarm_agent_started,
    emit_swarm_merge_complete,
)

logger = logging.getLogger(__name__)


def domain_for(role: str) -> str:
    """Domain label an agent is shown under: ``blitz:<role-slug>``."""
    slug = "-".join(str(role or "agent").lower().split())[:40]
    return f"blitz:{slug or 'agent'}"


def emit_blitz_event(
    engagement_id: str, phase: str, event: str, **fields: Any
) -> None:
    """One structured, log-parsable Blitz event."""
    payload = {
        "engagement_id": engagement_id,
        "phase": phase,
        "event": event,
        **fields,
    }
    logger.info("[BLITZ_EVENT] %s", json.dumps(payload, sort_keys=True, default=str))


def emit_phase_started(
    engagement_id: str, phase: str, target: str, limits: dict[str, Any]
) -> None:
    emit_blitz_event(
        engagement_id, phase, "blitz_started", target=target, limits=limits
    )


def emit_decision(
    engagement_id: str,
    phase: str,
    *,
    wave: int,
    delegate: bool,
    agent_count: int,
    reasoning: str,
    roles: list[str] | None = None,
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        "delegation_decision",
        wave=wave,
        delegate=delegate,
        agents=agent_count,
        roles=list(roles or ()),
        reasoning=(reasoning or "")[:500],
    )


def emit_agent_started(
    engagement_id: str, phase: str, agent_id: str, role: str, objective: str
) -> None:
    emit_swarm_agent_started(engagement_id, domain_for(role))
    emit_blitz_event(
        engagement_id,
        phase,
        "agent_started",
        agent_id=agent_id,
        role=role,
        objective=objective[:300],
    )


def emit_agent_action(
    engagement_id: str,
    phase: str,
    agent_id: str,
    role: str,
    tool: str,
    reasoning: str,
    iteration: int = 0,
) -> None:
    emit_swarm_agent_action(
        engagement_id,
        domain_for(role),
        tool,
        reasoning=reasoning or f"{agent_id} selected {tool}",
        iteration=iteration,
    )


def emit_agent_finished(
    engagement_id: str,
    phase: str,
    agent_id: str,
    role: str,
    *,
    status: str,
    findings_count: int,
    evidence_refs: int = 0,
    tools_executed: int = 0,
    error: str = "",
) -> None:
    emit_swarm_agent_complete(engagement_id, domain_for(role), findings_count)
    emit_blitz_event(
        engagement_id,
        phase,
        "agent_completed",
        agent_id=agent_id,
        role=role,
        status=status,
        findings=findings_count,
        evidence_refs=evidence_refs,
        tools_executed=tools_executed,
        **({"error": error[:300]} if error else {}),
    )


def emit_wave(
    engagement_id: str,
    phase: str,
    *,
    wave: int,
    agent_count: int,
    reason: str,
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        "wave_started",
        wave=wave,
        agents=agent_count,
        reason=reason[:300],
    )


def emit_synthesis(
    engagement_id: str,
    phase: str,
    synthesis: dict[str, Any],
) -> None:
    emit_swarm_merge_complete(
        engagement_id,
        int(synthesis.get("findings_total", 0)),
        int(synthesis.get("duplicates_removed", 0)),
    )
    emit_blitz_event(
        engagement_id,
        phase,
        "synthesis",
        agents=int(synthesis.get("agents", 0)),
        findings=int(synthesis.get("findings_total", 0)),
        confirmed=int(synthesis.get("confirmed", 0)),
        suspected=int(synthesis.get("suspected", 0)),
        conflicts=len(synthesis.get("conflicts") or ()),
        duplicates_removed=int(synthesis.get("duplicates_removed", 0)),
        gaps=len(synthesis.get("gaps") or ()),
    )


def emit_degraded(engagement_id: str, phase: str, reason: str) -> None:
    logger.warning(
        "[BLITZ_EVENT] %s",
        json.dumps(
            {
                "engagement_id": engagement_id,
                "phase": phase,
                "event": "blitz_degraded",
                "reason": reason[:500],
            },
            sort_keys=True,
            default=str,
        ),
    )


def emit_phase_completed(
    engagement_id: str,
    phase: str,
    *,
    agents: int,
    waves: int,
    findings: int,
    duration_ms: int,
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        "blitz_completed",
        agents=agents,
        waves=waves,
        findings=findings,
        duration_ms=duration_ms,
    )


def emit_phase_interrupted(
    engagement_id: str,
    phase: str,
    *,
    reason: str,
    duration_ms: int = 0,
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        "blitz_interrupted",
        reason=reason[:500],
        duration_ms=duration_ms,
    )


def emit_phase_failed(engagement_id: str, phase: str, reason: str) -> None:
    emit_blitz_event(engagement_id, phase, "blitz_failed", reason=reason[:500])


def emit_wave_completed(
    engagement_id: str,
    phase: str,
    *,
    wave: int,
    agents: int,
    findings: int,
    duration_ms: int,
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        "wave_completed",
        wave=wave,
        agents=agents,
        findings=findings,
        duration_ms=duration_ms,
    )


def emit_agent_created(
    engagement_id: str, phase: str, agent_id: str, role: str, objective: str
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        "agent_created",
        agent_id=agent_id,
        role=role,
        objective=objective[:300],
    )


def emit_tool_event(
    engagement_id: str,
    phase: str,
    event: str,
    *,
    agent_id: str = "",
    execution_id: str = "",
    tool: str = "",
    **fields: Any,
) -> None:
    emit_blitz_event(
        engagement_id,
        phase,
        event,
        agent_id=agent_id,
        execution_id=execution_id,
        tool=tool,
        **fields,
    )
