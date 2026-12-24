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
import threading
from dataclasses import dataclass, field
from typing import Any

from supervision import contract as work_contract

#: Bound on free-text fields carried into a subagent prompt.
MAX_TEXT = 4000
#: Bound on how many catalogue tools one agent assignment may name.
MAX_AGENT_TOOLS = 40
#: Shared *token* allowance for a whole Blitz assessment. This is the only
#: usage limit: the LLM decides how many agents and waves the work needs, and
#: every LLM call (planner, review, subagents) draws from the same allowance.
#: A generous default; ``0`` means uncapped.
DEFAULT_MAX_TOTAL_TOKENS = 5_000_000
DEFAULT_MAX_CONCURRENT_AGENTS = 4
DEFAULT_MAX_AGENTS_PER_WAVE = 6
DEFAULT_MAX_AGENTS_PER_PHASE = 6
DEFAULT_MAX_WAVES_PER_PHASE = 2
DEFAULT_TOOL_BUDGET_PER_AGENT = 5
DEFAULT_AGENT_TIMEOUT_SECONDS = 600.0
DEFAULT_AGENT_WALL_CLOCK_SECONDS = 900.0
DEFAULT_PHASE_TIMEOUT_SECONDS = 1800.0
DEFAULT_EXECUTION_DEADLINE_SECONDS = 14400.0
DEFAULT_STAGNATION_REVIEW_SECONDS = 300.0
DEFAULT_STAGNATION_INTERVENTION_SECONDS = 600.0
DEFAULT_REPEATED_ERROR_REVIEW_COUNT = 3
DEFAULT_MAX_EQUIVALENT_REQUESTS = 2
DEFAULT_MAX_HYPOTHESIS_ATTEMPTS = 3
DEFAULT_MAX_BOUNDARY_ATTEMPTS = 24
DEFAULT_MAX_STATE_CHANGING_ATTEMPTS = 1
DEFAULT_BOUNDARY_STAGNATION_SECONDS = 300.0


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
    """Resource safeguards, bounded delegation and progress thresholds.

    The LLM still decides the shape of the investigation, but every plan is
    bounded by configurable agent-per-wave, agent-per-phase, wave-per-phase,
    agent wall-clock and per-agent tool limits. Per-tool execution timeout and
    the phase/engagement deadlines remain in force. Reaching a limit is
    recorded and partial work is preserved; the assessment is never silently
    downgraded.
    """

    max_total_tokens: int = DEFAULT_MAX_TOTAL_TOKENS
    max_concurrent_agents: int = DEFAULT_MAX_CONCURRENT_AGENTS
    max_agents_per_wave: int = DEFAULT_MAX_AGENTS_PER_WAVE
    max_agents_per_phase: int = DEFAULT_MAX_AGENTS_PER_PHASE
    max_waves_per_phase: int = DEFAULT_MAX_WAVES_PER_PHASE
    tool_budget_per_agent: int = DEFAULT_TOOL_BUDGET_PER_AGENT
    agent_timeout_seconds: float = DEFAULT_AGENT_TIMEOUT_SECONDS
    agent_wall_clock_seconds: float = DEFAULT_AGENT_WALL_CLOCK_SECONDS
    phase_timeout_seconds: float = DEFAULT_PHASE_TIMEOUT_SECONDS
    execution_deadline_seconds: float = DEFAULT_EXECUTION_DEADLINE_SECONDS
    stagnation_review_seconds: float = DEFAULT_STAGNATION_REVIEW_SECONDS
    stagnation_intervention_seconds: float = DEFAULT_STAGNATION_INTERVENTION_SECONDS
    repeated_error_review_count: int = DEFAULT_REPEATED_ERROR_REVIEW_COUNT
    #: Bounded access-control investigation limits. They complement the phase
    #: and engagement budgets; they never replace them.
    max_equivalent_requests: int = DEFAULT_MAX_EQUIVALENT_REQUESTS
    max_attempts_per_hypothesis: int = DEFAULT_MAX_HYPOTHESIS_ATTEMPTS
    max_attempts_per_boundary: int = DEFAULT_MAX_BOUNDARY_ATTEMPTS
    max_state_changing_attempts: int = DEFAULT_MAX_STATE_CHANGING_ATTEMPTS
    boundary_stagnation_seconds: float = DEFAULT_BOUNDARY_STAGNATION_SECONDS

    @classmethod
    def from_env(cls) -> BlitzLimits:
        return cls(
            max_total_tokens=_env_int(
                "ARGUS_BLITZ_MAX_TOTAL_TOKENS", DEFAULT_MAX_TOTAL_TOKENS
            ),
            max_concurrent_agents=_env_int(
                "ARGUS_BLITZ_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENT_AGENTS, minimum=1
            ),
            max_agents_per_wave=_env_int(
                "ARGUS_BLITZ_MAX_AGENTS_PER_WAVE", DEFAULT_MAX_AGENTS_PER_WAVE, minimum=1
            ),
            max_agents_per_phase=_env_int(
                "ARGUS_BLITZ_MAX_AGENTS_PER_PHASE", DEFAULT_MAX_AGENTS_PER_PHASE, minimum=1
            ),
            max_waves_per_phase=_env_int(
                "ARGUS_BLITZ_MAX_WAVES_PER_PHASE", DEFAULT_MAX_WAVES_PER_PHASE, minimum=1
            ),
            tool_budget_per_agent=_env_int(
                "ARGUS_BLITZ_TOOL_BUDGET", DEFAULT_TOOL_BUDGET_PER_AGENT, minimum=1
            ),
            agent_timeout_seconds=_env_float(
                "ARGUS_BLITZ_AGENT_TIMEOUT_SECONDS", DEFAULT_AGENT_TIMEOUT_SECONDS
            ),
            agent_wall_clock_seconds=_env_float(
                "ARGUS_BLITZ_AGENT_WALL_CLOCK_SECONDS",
                DEFAULT_AGENT_WALL_CLOCK_SECONDS,
            ),
            phase_timeout_seconds=_env_float(
                "ARGUS_BLITZ_PHASE_TIMEOUT_SECONDS", DEFAULT_PHASE_TIMEOUT_SECONDS
            ),
            execution_deadline_seconds=_env_float(
                "ARGUS_BLITZ_EXECUTION_DEADLINE_SECONDS",
                DEFAULT_EXECUTION_DEADLINE_SECONDS,
            ),
            stagnation_review_seconds=_env_float(
                "ARGUS_BLITZ_STAGNATION_REVIEW_SECONDS",
                DEFAULT_STAGNATION_REVIEW_SECONDS,
                minimum=0.0,
            ),
            stagnation_intervention_seconds=_env_float(
                "ARGUS_BLITZ_STAGNATION_INTERVENTION_SECONDS",
                DEFAULT_STAGNATION_INTERVENTION_SECONDS,
                minimum=0.0,
            ),
            repeated_error_review_count=_env_int(
                "ARGUS_BLITZ_REPEATED_ERROR_REVIEW_COUNT",
                DEFAULT_REPEATED_ERROR_REVIEW_COUNT,
                minimum=1,
            ),
            max_equivalent_requests=_env_int(
                "ARGUS_ACCESS_CONTROL_MAX_EQUIVALENT",
                DEFAULT_MAX_EQUIVALENT_REQUESTS,
                minimum=1,
            ),
            max_attempts_per_hypothesis=_env_int(
                "ARGUS_ACCESS_CONTROL_MAX_HYPOTHESIS_ATTEMPTS",
                DEFAULT_MAX_HYPOTHESIS_ATTEMPTS,
                minimum=1,
            ),
            max_attempts_per_boundary=_env_int(
                "ARGUS_ACCESS_CONTROL_MAX_BOUNDARY_ATTEMPTS",
                DEFAULT_MAX_BOUNDARY_ATTEMPTS,
                minimum=1,
            ),
            max_state_changing_attempts=_env_int(
                "ARGUS_ACCESS_CONTROL_MAX_STATE_CHANGING",
                DEFAULT_MAX_STATE_CHANGING_ATTEMPTS,
                minimum=1,
            ),
            boundary_stagnation_seconds=_env_float(
                "ARGUS_ACCESS_CONTROL_STAGNATION_SECONDS",
                DEFAULT_BOUNDARY_STAGNATION_SECONDS,
                minimum=0.0,
            ),
        )

    @property
    def uncapped(self) -> bool:
        return self.max_total_tokens <= 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "max_total_tokens": self.max_total_tokens,
            "max_concurrent_agents": self.max_concurrent_agents,
            "max_agents_per_wave": self.max_agents_per_wave,
            "max_agents_per_phase": self.max_agents_per_phase,
            "max_waves_per_phase": self.max_waves_per_phase,
            "tool_budget_per_agent": self.tool_budget_per_agent,
            "agent_timeout_seconds": self.agent_timeout_seconds,
            "agent_wall_clock_seconds": self.agent_wall_clock_seconds,
            "phase_timeout_seconds": self.phase_timeout_seconds,
            "execution_deadline_seconds": self.execution_deadline_seconds,
            "stagnation_review_seconds": self.stagnation_review_seconds,
            "stagnation_intervention_seconds": self.stagnation_intervention_seconds,
            "repeated_error_review_count": self.repeated_error_review_count,
            "max_equivalent_requests": self.max_equivalent_requests,
            "max_attempts_per_hypothesis": self.max_attempts_per_hypothesis,
            "max_attempts_per_boundary": self.max_attempts_per_boundary,
            "max_state_changing_attempts": self.max_state_changing_attempts,
            "boundary_stagnation_seconds": self.boundary_stagnation_seconds,
        }


@dataclass
class UsageMeter:
    """Thread-safe, shared token allowance for one Blitz assessment.

    Every planner, review and subagent LLM call draws from this one meter. It
    is intentionally simple: a counter plus a lock, fed the provider-reported
    token counts. No pricing, no per-agent sub-budgets.
    """

    max_total_tokens: int = DEFAULT_MAX_TOTAL_TOKENS
    tokens_used: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def for_limits(cls, limits: BlitzLimits) -> UsageMeter:
        return cls(max_total_tokens=limits.max_total_tokens)

    @property
    def uncapped(self) -> bool:
        return self.max_total_tokens <= 0

    def record(self, input_tokens: int, output_tokens: int) -> None:
        used = max(int(input_tokens or 0), 0) + max(int(output_tokens or 0), 0)
        if used <= 0:
            return
        with self._lock:
            self.tokens_used += used

    def exhausted(self) -> bool:
        if self.uncapped:
            return False
        with self._lock:
            return self.tokens_used >= self.max_total_tokens

    def remaining(self) -> int:
        if self.uncapped:
            return -1
        with self._lock:
            return max(self.max_total_tokens - self.tokens_used, 0)

    def call(
        self,
        service: Any,
        *,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
    ) -> Any:
        """Call ``service.chat_json`` and record its provider-reported usage.

        The real :class:`LLMService` reports usage through an ``on_usage``
        callback. A test double that does not accept it is called normally and
        its ``last_*_tokens`` attributes (when present) are read as a fallback.
        """
        import inspect

        try:
            params = inspect.signature(service.chat_json).parameters
        except (TypeError, ValueError):  # pragma: no cover - exotic callables
            params = {}
        if "on_usage" in params:
            return service.chat_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_tokens=max_tokens,
                on_usage=self.record,
            )
        payload = service.chat_json(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_tokens=max_tokens,
        )
        self.record(
            getattr(service, "last_input_tokens", 0) or 0,
            getattr(service, "last_output_tokens", 0) or 0,
        )
        return payload

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            used = self.tokens_used
        return {
            "max_total_tokens": self.max_total_tokens,
            "tokens_used": used,
            "remaining": -1 if self.uncapped else max(self.max_total_tokens - used, 0),
            "uncapped": self.uncapped,
            "exhausted": (not self.uncapped) and used >= self.max_total_tokens,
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
    #: WP0/WP1 work contract. ``None`` means the dispatcher supplies the
    #: default objective/acceptance; an explicit empty or ``root`` value is
    #: rejected at dispatch.
    objective_id: str | None = None
    acceptance_conditions: tuple[dict[str, Any], ...] | None = None
    required_outcomes: tuple[dict[str, Any], ...] = ()
    contract_version: str = work_contract.CONTRACT_VERSION
    result_schema: str = work_contract.SPECIALIST_RESULT_SCHEMA
    work_kind: str = "specialist"
    owner_agent_id: str = ""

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
            "objective_id": self.objective_id,
            "acceptance_conditions": (
                [dict(item) for item in self.acceptance_conditions]
                if self.acceptance_conditions is not None
                else None
            ),
            "required_outcomes": [dict(item) for item in self.required_outcomes],
            "contract_version": self.contract_version,
            "result_schema": self.result_schema,
            "work_kind": self.work_kind,
            "owner_agent_id": self.owner_agent_id,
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
    allowed_tools: frozenset[str] | None,
    seen_ids: set[str],
    default_objective_id: str | None = None,
    default_acceptance_conditions: tuple[dict[str, Any], ...] | None = None,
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
    # ``None`` means "no allowlist supplied"; an explicit (even empty) set is a
    # hard restriction. An empty allowlist therefore permits no tools at all.
    if allowed_tools is not None:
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
    deliverables = _clean_list(raw.get("deliverables"), limit=20)
    if "objective_id" in raw and raw.get("objective_id") is not None:
        objective_id = str(raw.get("objective_id") or "").strip()
        if not objective_id or objective_id.lower() == "root":
            raise BlitzPlanError(
                f"agents[{index}] ({agent_id}) objective_id must name a real objective"
            )
    else:
        objective_id = (
            str(default_objective_id).strip() if default_objective_id is not None else None
        )
    if "acceptance_conditions" in raw and raw.get("acceptance_conditions") is not None:
        raw_conditions = raw.get("acceptance_conditions")
        if not isinstance(raw_conditions, (list, tuple)) or not raw_conditions:
            raise BlitzPlanError(
                f"agents[{index}] ({agent_id}) acceptance_conditions must be a non-empty list"
            )
        conditions: tuple[dict[str, Any], ...] | None = tuple(
            dict(item) if isinstance(item, dict) else {"type": str(item)}
            for item in raw_conditions
        )
    elif default_acceptance_conditions is not None:
        conditions = tuple(dict(item) for item in default_acceptance_conditions)
    elif deliverables:
        conditions = tuple(
            {"type": "deliverable", "description": item} for item in deliverables
        )
    else:
        conditions = ({"type": "contract_result_valid"},)
    if conditions is not None and not conditions:
        raise BlitzPlanError(
            f"agents[{index}] ({agent_id}) needs at least one acceptance condition"
        )
    raw_outcomes = raw.get("required_outcomes") or []
    if raw_outcomes and not isinstance(raw_outcomes, (list, tuple)):
        raise BlitzPlanError(
            f"agents[{index}] ({agent_id}) required_outcomes must be a list"
        )
    if raw_outcomes:
        try:
            outcomes = tuple(
                work_contract.validate_required_outcomes(
                    list(raw_outcomes), objective_id=objective_id or ""
                )
            )
        except work_contract.ContractViolation as exc:
            raise BlitzPlanError(
                f"agents[{index}] ({agent_id}) required_outcomes violate the work "
                "contract: " + "; ".join(exc.errors)
            ) from exc
    else:
        outcomes = ()
    contract_version = str(
        raw.get("contract_version") or work_contract.CONTRACT_VERSION
    ).strip()
    result_schema = str(
        raw.get("result_schema") or work_contract.SPECIALIST_RESULT_SCHEMA
    ).strip()
    if contract_version != work_contract.CONTRACT_VERSION:
        raise BlitzPlanError(
            f"agents[{index}] ({agent_id}) contract_version must be "
            f"{work_contract.CONTRACT_VERSION!r}"
        )
    if result_schema not in work_contract.RESULT_SCHEMAS:
        raise BlitzPlanError(
            f"agents[{index}] ({agent_id}) result_schema {result_schema!r} is unknown"
        )
    return BlitzAgentSpec(
        id=agent_id,
        role=role,
        objective=objective,
        instructions=instructions,
        context=_clean_list(raw.get("context"), limit=20),
        deliverables=deliverables,
        tools=tools,
        depends_on=dependencies,
        priority=max(1, min(5, priority_value)),
        objective_id=objective_id,
        acceptance_conditions=conditions,
        required_outcomes=outcomes,
        contract_version=contract_version,
        result_schema=result_schema,
        work_kind=str(raw.get("work_kind") or "specialist").strip() or "specialist",
        owner_agent_id=str(raw.get("owner_agent_id") or "").strip(),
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
    allowed_tools: frozenset[str] | None = None,
    existing_ids: set[str] | None = None,
    limits: BlitzLimits | None = None,
    wave: int = 0,
    objective_id: str | None = None,
    acceptance_conditions: tuple[dict[str, Any], ...] | None = None,
) -> BlitzPlan:
    """Validate an LLM delegation plan.

    Raises :class:`BlitzPlanError` when the plan is malformed, contradicts
    itself, names tools the phase does not permit, or would exceed the
    configured safeguards. An invalid plan never reaches dispatch.
    """
    limits = limits or BlitzLimits.from_env()
    if objective_id is not None:
        cleaned_objective = str(objective_id).strip()
        if not cleaned_objective or cleaned_objective.lower() == "root":
            raise BlitzPlanError(
                "delegation plan objective_id must name a real objective"
            )
    if acceptance_conditions is not None and not tuple(acceptance_conditions):
        raise BlitzPlanError(
            "delegation plan acceptance_conditions must be a non-empty list"
        )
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
    seen: set[str] = set(existing_ids or ())
    agents = tuple(
        _agent_from_payload(
            raw,
            index=index,
            phase=phase,
            allowed_tools=allowed_tools,
            seen_ids=seen,
            default_objective_id=objective_id,
            default_acceptance_conditions=acceptance_conditions,
        )
        for index, raw in enumerate(raw_agents)
    )
    if agents:
        max_wave = max(int(limits.max_agents_per_wave), 1)
        if len(agents) > max_wave:
            raise BlitzPlanError(
                f"delegation plan requests {len(agents)} agents in one wave, "
                f"above the configured maximum of {max_wave} "
                "(ARGUS_BLITZ_MAX_AGENTS_PER_WAVE)"
            )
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
    fingerprint: str = ""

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
            "fingerprint": self.fingerprint,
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
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    progress_state: str = ""
    stalled: bool = False
    interrupted: bool = False
    eligible_tools: list[str] = field(default_factory=list)
    tool_fingerprints: list[str] = field(default_factory=list)
    #: WP0/WP1 result contract: identity, schema version, validation outcome
    #: and the normalized contract result (validated or with explicit errors).
    engagement_id: str = ""
    objective_id: str = ""
    work_item_id: str = ""
    owner_agent_id: str = ""
    contract_version: str = work_contract.CONTRACT_VERSION
    result_schema: str = work_contract.SPECIALIST_RESULT_SCHEMA
    contract_valid: bool = False
    contract_errors: list[str] = field(default_factory=list)
    contract_result: dict[str, Any] | None = None

    @property
    def succeeded(self) -> bool:
        return self.status in ("completed", "partial") and self.contract_valid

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
            "hypotheses": [dict(item) for item in self.hypotheses],
            "progress_state": self.progress_state,
            "stalled": self.stalled,
            "interrupted": self.interrupted,
            "eligible_tools": list(self.eligible_tools),
            "tool_fingerprints": list(self.tool_fingerprints),
            "engagement_id": self.engagement_id,
            "objective_id": self.objective_id,
            "work_item_id": self.work_item_id,
            "owner_agent_id": self.owner_agent_id,
            "contract_version": self.contract_version,
            "result_schema": self.result_schema,
            "contract_valid": self.contract_valid,
            "contract_errors": list(self.contract_errors),
            "contract_result": (
                dict(self.contract_result) if self.contract_result is not None else None
            ),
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
    #: Shared token-allowance state at the end of the phase, and the reason the
    #: run stopped early (empty when it ran to the LLM's chosen end).
    usage: dict[str, Any] = field(default_factory=dict)
    early_stop: str = ""
    duration_ms: int = 0
    interrupted: bool = False
    interruption_reason: str = ""
    limits_reached: list[str] = field(default_factory=list)
    objectives: list[dict[str, Any]] = field(default_factory=list)
    replans: list[dict[str, Any]] = field(default_factory=list)
    governor: dict[str, Any] = field(default_factory=dict)
    telemetry: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    #: Structured access-control boundary investigation snapshot (empty when
    #: no boundary was observed). Includes boundaries, security models,
    #: hypotheses, tests, adaptive decisions and blocked attempts.
    access_control: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "engagement_id": self.engagement_id,
            "activated": self.activated,
            "degraded": self.degraded,
            "degraded_reason": self.degraded_reason,
            "cancelled": self.cancelled,
            "interrupted": self.interrupted,
            "interruption_reason": self.interruption_reason,
            "limits_reached": list(self.limits_reached),
            "decision": self.decision.as_dict() if self.decision else None,
            "waves": [plan.as_dict() for plan in self.waves],
            "reports": [report.as_dict() for report in self.reports],
            "findings": [dict(finding) for finding in self.findings],
            "synthesis": dict(self.synthesis),
            "tools_executed": list(self.tools_executed),
            "errors": list(self.errors),
            "usage": dict(self.usage),
            "early_stop": self.early_stop,
            "duration_ms": self.duration_ms,
            "objectives": [dict(item) for item in self.objectives],
            "replans": [dict(item) for item in self.replans],
            "governor": dict(self.governor),
            "telemetry": dict(self.telemetry),
            "artifacts": dict(self.artifacts),
            "access_control": dict(self.access_control),
        }
