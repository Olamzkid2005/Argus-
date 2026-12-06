"""Validated data model for adaptive Blitz assessment.

Blitz is an LLM-directed multi-agent execution mode. A phase supervisor asks
the model how much work a phase needs, receives a structured plan, validates it
here, dispatches independent subagents, and synthesises their evidence.

Nothing in this module hardcodes how many agents a phase gets. The only agent
ceilings are system-wide resource safeguards (``BlitzLimits``), configurable
through the environment, and they run *after* the LLM has decided the shape of
the work.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

#: Bound on free-text fields carried into a subagent prompt.
MAX_TEXT = 4000
#: Bound on how many catalogue tools one agent assignment may name.
MAX_AGENT_TOOLS = 40
#: Default system-wide safeguards. They are resource limits, not a plan shape:
#: a phase that genuinely needs thirty agents still gets them.
DEFAULT_MAX_AGENTS_PER_PHASE = 32
DEFAULT_MAX_WAVES = 4
DEFAULT_MAX_CONCURRENT_AGENTS = 8
DEFAULT_TOOL_BUDGET_PER_AGENT = 10
DEFAULT_AGENT_TIMEOUT_SECONDS = 600.0
DEFAULT_PHASE_TIMEOUT_SECONDS = 1800.0
DEFAULT_MAX_TOOL_EXECUTIONS = 240


class BlitzPlanError(ValueError):
    """A delegation plan was rejected before anything could be dispatched."""


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.getenv(name, "")
    if raw == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def _env_float(name: str, default: float, *, minimum: float = 1.0) -> float:
    raw = os.getenv(name, "")
    if raw == "":
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


@dataclass(frozen=True)
class BlitzLimits:
    """System-wide safeguards for one Blitz phase.

    ``0`` means "no ceiling" for the agent/execution counts: an operator can
    raise the safeguards, but the LLM still chooses the logical amount of work.
    Timeouts and concurrency always apply so a runaway worker cannot hang the
    assessment forever.
    """

    max_agents_per_phase: int = DEFAULT_MAX_AGENTS_PER_PHASE
    max_waves: int = DEFAULT_MAX_WAVES
    max_concurrent_agents: int = DEFAULT_MAX_CONCURRENT_AGENTS
    tool_budget_per_agent: int = DEFAULT_TOOL_BUDGET_PER_AGENT
    agent_timeout_seconds: float = DEFAULT_AGENT_TIMEOUT_SECONDS
    phase_timeout_seconds: float = DEFAULT_PHASE_TIMEOUT_SECONDS
    max_tool_executions: int = DEFAULT_MAX_TOOL_EXECUTIONS

    @classmethod
    def from_env(cls) -> BlitzLimits:
        return cls(
            max_agents_per_phase=_env_int(
                "ARGUS_BLITZ_MAX_AGENTS_PER_PHASE", DEFAULT_MAX_AGENTS_PER_PHASE
            ),
            max_waves=_env_int("ARGUS_BLITZ_MAX_WAVES", DEFAULT_MAX_WAVES, minimum=1),
            max_concurrent_agents=_env_int(
                "ARGUS_BLITZ_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENT_AGENTS, minimum=1
            ),
            tool_budget_per_agent=_env_int(
                "ARGUS_BLITZ_TOOL_BUDGET", DEFAULT_TOOL_BUDGET_PER_AGENT, minimum=1
            ),
            agent_timeout_seconds=_env_float(
                "ARGUS_BLITZ_AGENT_TIMEOUT_SECONDS", DEFAULT_AGENT_TIMEOUT_SECONDS
            ),
            phase_timeout_seconds=_env_float(
                "ARGUS_BLITZ_PHASE_TIMEOUT_SECONDS", DEFAULT_PHASE_TIMEOUT_SECONDS
            ),
            max_tool_executions=_env_int(
                "ARGUS_BLITZ_MAX_TOOL_EXECUTIONS", DEFAULT_MAX_TOOL_EXECUTIONS
            ),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "max_agents_per_phase": self.max_agents_per_phase,
            "max_waves": self.max_waves,
            "max_concurrent_agents": self.max_concurrent_agents,
            "tool_budget_per_agent": self.tool_budget_per_agent,
            "agent_timeout_seconds": self.agent_timeout_seconds,
            "phase_timeout_seconds": self.phase_timeout_seconds,
            "max_tool_executions": self.max_tool_executions,
        }


def _clean_text(value: Any, *, label: str, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BlitzPlanError(f"agent field {label!r} must be a non-empty string")
    return value.strip()[:limit]


def _clean_list(value: Any, *, limit: int = 40, item_limit: int = 500) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return ()
    cleaned: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            text = item.strip()[:item_limit]
            if text not in cleaned:
                cleaned.append(text)
        if len(cleaned) >= limit:
            break
    return tuple(cleaned)


@dataclass(frozen=True)
class BlitzAgentSpec:
    """One subagent's complete, independent assignment."""

    id: str
    role: str
    objective: str
    instructions: str
    context: tuple[str, ...] = ()
    deliverables: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    priority: int = 3

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.role,
            "objective": self.objective,
            "instructions": self.instructions,
            "context": list(self.context),
            "deliverables": list(self.deliverables),
            "tools": list(self.tools),
            "depends_on": list(self.depends_on),
            "priority": self.priority,
        }


@dataclass(frozen=True)
class BlitzPlan:
    """A validated delegation plan for one execution wave of a phase."""

    phase: str
    delegate: bool
    reasoning: str
    agents: tuple[BlitzAgentSpec, ...] = ()
    wave: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "delegate": self.delegate,
            "reasoning": self.reasoning,
            "wave": self.wave,
            "agents": [agent.as_dict() for agent in self.agents],
        }

    @property
    def agent_ids(self) -> tuple[str, ...]:
        return tuple(agent.id for agent in self.agents)


def _agent_from_payload(
    raw: Any,
    *,
    index: int,
    phase: str,
    allowed_tools: frozenset[str],
    seen_ids: set[str],
) -> BlitzAgentSpec:
    if not isinstance(raw, dict):
        raise BlitzPlanError(f"agents[{index}] must be an object")
    agent_id = str(raw.get("id") or "").strip()
    if not agent_id:
        raise BlitzPlanError(f"agents[{index}] is missing an 'id'")
    if not all(ch.isalnum() or ch in "-_." for ch in agent_id):
        raise BlitzPlanError(
            f"agents[{index}] id {agent_id!r} must be alnum plus - _ . characters"
        )
    if agent_id in seen_ids:
        raise BlitzPlanError(f"duplicate agent id {agent_id!r}")
    seen_ids.add(agent_id)

    role = _clean_text(raw.get("role"), label=f"agents[{index}].role", limit=200)
    objective = _clean_text(raw.get("objective"), label=f"agents[{index}].objective", limit=600)
    instructions = _clean_text(
        raw.get("instructions"), label=f"agents[{index}].instructions"
    )
    tools = _clean_list(raw.get("tools"), limit=MAX_AGENT_TOOLS, item_limit=120)
    if allowed_tools:
        rejected = [tool for tool in tools if tool not in allowed_tools]
        if rejected:
            raise BlitzPlanError(
                f"agents[{index}] ({agent_id}) requested tools outside the permitted "
                f"set: {', '.join(rejected[:8])}"
            )
    priority = raw.get("priority", 3)
    try:
        priority_value = int(priority)
    except (TypeError, ValueError):
        priority_value = 3
    dependencies = _clean_list(raw.get("depends_on"), limit=MAX_AGENT_TOOLS, item_limit=120)
    if agent_id in dependencies:
        raise BlitzPlanError(f"agents[{index}] ({agent_id}) depends on itself")
    return BlitzAgentSpec(
        id=agent_id,
        role=role,
        objective=objective,
        instructions=instructions,
        context=_clean_list(raw.get("context"), limit=20),
        deliverables=_clean_list(raw.get("deliverables"), limit=20),
        tools=tools,
        depends_on=dependencies,
        priority=max(1, min(5, priority_value)),
    )


def _check_dependencies(phase: str, agents: tuple[BlitzAgentSpec, ...]) -> None:
    """Reject unknown dependencies and cycles before any agent is dispatched."""
    known = {agent.id for agent in agents}
    graph: dict[str, tuple[str, ...]] = {}
    for agent in agents:
        unknown = [dep for dep in agent.depends_on if dep not in known]
        if unknown:
            raise BlitzPlanError(
                f"agent {agent.id!r} depends on unknown agent(s): {', '.join(unknown)}"
            )
        graph[agent.id] = agent.depends_on

    visiting: set[str] = set()
    done: set[str] = set()

    def visit(node: str, trail: tuple[str, ...]) -> None:
        if node in done:
            return
        if node in visiting:
            raise BlitzPlanError(
                f"dependency cycle in phase {phase}: {' -> '.join(trail + (node,))}"
            )
        visiting.add(node)
        for dep in graph.get(node, ()):
            visit(dep, trail + (node,))
        visiting.discard(node)
        done.add(node)

    for agent in agents:
        visit(agent.id, ())


def parse_plan(
    payload: Any,
    *,
    phase: str,
    allowed_tools: frozenset[str] = frozenset(),
    existing_ids: set[str] | None = None,
    limits: BlitzLimits | None = None,
    wave: int = 0,
) -> BlitzPlan:
    """Validate an LLM delegation plan.

    Raises :class:`BlitzPlanError` when the plan is malformed, contradicts
    itself, names tools the phase does not permit, or would exceed the
    configured safeguards. An invalid plan never reaches dispatch.
    """
    limits = limits or BlitzLimits.from_env()
    if not isinstance(payload, dict):
        raise BlitzPlanError(
            f"delegation plan must be an object, got {type(payload).__name__}"
        )
    band = str(payload.get("phase") or phase).strip()
    if band != phase:
        raise BlitzPlanError(
            f"delegation plan targets phase {band!r}, expected {phase!r}"
        )
    raw_agents = payload.get("agents")
    if raw_agents is None:
        raw_agents = []
    if not isinstance(raw_agents, (list, tuple)):
        raise BlitzPlanError("delegation plan 'agents' must be a list")
    delegate = payload.get("delegate")
    if delegate is None:
        delegate = bool(raw_agents)
    if not isinstance(delegate, bool):
        raise BlitzPlanError("delegation plan 'delegate' must be a boolean")
    if delegate and not raw_agents:
        raise BlitzPlanError("plan asks to delegate but requests no agents")
    if not delegate and raw_agents:
        raise BlitzPlanError(
            "plan says delegation is unnecessary but still requests agents"
        )
    if limits.max_agents_per_phase and len(raw_agents) > limits.max_agents_per_phase:
        raise BlitzPlanError(
            f"plan requests {len(raw_agents)} agents, above the configured "
            f"resource safeguard of {limits.max_agents_per_phase} "
            "(ARGUS_BLITZ_MAX_AGENTS_PER_PHASE)"
        )
    seen: set[str] = set(existing_ids or ())
    agents = tuple(
        _agent_from_payload(
            raw,
            index=index,
            phase=phase,
            allowed_tools=allowed_tools,
            seen_ids=seen,
        )
        for index, raw in enumerate(raw_agents)
    )
    if agents:
        _check_dependencies(phase, agents)
    reasoning = payload.get("reasoning")
    return BlitzPlan(
        phase=phase,
        delegate=delegate,
        reasoning=reasoning.strip()[:MAX_TEXT] if isinstance(reasoning, str) else "",
        agents=agents,
        wave=wave,
    )


@dataclass(frozen=True)
class BlitzToolExecution:
    """Evidence record for one tool a subagent actually executed."""

    execution_id: str
    tool: str
    args: tuple[str, ...] = ()
    target: str = ""
    success: bool = False
    status: str = ""
    duration_ms: int = 0
    findings_count: int = 0
    output_snippet: str = ""
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "tool": self.tool,
            "args": list(self.args),
            "target": self.target,
            "success": self.success,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "findings_count": self.findings_count,
            "output_snippet": self.output_snippet,
            "error": self.error,
        }


@dataclass
class BlitzAgentReport:
    """A subagent's structured report back to the phase supervisor."""

    agent_id: str
    role: str
    phase: str
    objective: str
    status: str = "completed"
    summary: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    tool_executions: list[BlitzToolExecution] = field(default_factory=list)
    target: str = ""
    verification_status: str = "suspected"
    confidence: float = 0.0
    coverage: dict[str, Any] = field(default_factory=dict)
    unresolved: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    rejected_findings: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: int = 0

    @property
    def succeeded(self) -> bool:
        return self.status in ("completed", "partial")

    def as_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "phase": self.phase,
            "objective": self.objective,
            "status": self.status,
            "summary": self.summary,
            "findings": [dict(finding) for finding in self.findings],
            "evidence_refs": list(self.evidence_refs),
            "tool_executions": [item.as_dict() for item in self.tool_executions],
            "target": self.target,
            "verification_status": self.verification_status,
            "confidence": self.confidence,
            "coverage": dict(self.coverage),
            "unresolved": list(self.unresolved),
            "errors": list(self.errors),
            "rejected_findings": [dict(item) for item in self.rejected_findings],
            "duration_ms": self.duration_ms,
        }


@dataclass
class BlitzPhaseResult:
    """Everything the main orchestrator needs from one Blitz-governed phase."""

    phase: str
    engagement_id: str = ""
    activated: bool = False
    degraded: bool = False
    degraded_reason: str = ""
    cancelled: bool = False
    decision: BlitzPlan | None = None
    waves: list[BlitzPlan] = field(default_factory=list)
    reports: list[BlitzAgentReport] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    synthesis: dict[str, Any] = field(default_factory=dict)
    tools_executed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "engagement_id": self.engagement_id,
            "activated": self.activated,
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "cancelled": self.cancelled,
            "decision": self.decision.as_dict() if self.decision else None,
            "waves": [plan.as_dict() for plan in self.waves],
            "reports": [report.as_dict() for report in self.reports],
            "findings": [dict(finding) for finding in self.findings],
            "synthesis": dict(self.synthesis),
            "tools_executed": list(self.tools_executed),
            "errors": list(self.errors),
            "duration_ms": self.duration_ms,
        }
