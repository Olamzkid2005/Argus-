"""LLM-directed planning for Blitz phases.

The planner is the only place where "how many subagents and what should they
do" is decided. It asks the model for a structured plan, validates it through
:mod:`agent.blitz.models`, and refuses to dispatch anything that does not pass
validation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from supervision import contract as work_contract

from .models import (
    BlitzAgentReport,
    BlitzLimits,
    BlitzPlan,
    BlitzPlanError,
    UsageMeter,
    parse_plan,
)

#: Context handed to the planner is bounded: the plan prompt is not a dump of
#: the entire engagement, it is the slice that changes the decision.
MAX_CONTEXT_ITEMS = 40
MAX_CONTEXT_CHARS = 4000
MAX_TOOLS_IN_PROMPT = 60

PLAN_SYSTEM_PROMPT = """You are the phase supervisor of Argus Blitz, an adaptive \
multi-agent security assessment platform operating inside an authorized \
engagement with an explicit scope.

You decide how the current assessment phase is executed. You may:
  - delegate the work to any number of independent subagents you consider \
necessary, or
  - decide that no delegation is useful and let the phase run itself.

There is no fixed agent count and no fixed roster. Two agents, ten agents or \
none may all be correct: decide from the phase's complexity, the discovered \
attack surface, the open questions and the remaining budget. Invent specialist \
roles that fit this target instead of reusing a canned list.

Return ONE JSON object and nothing else:
{
  "phase": "<phase id>",
  "delegate": true|false,
  "reasoning": "<why this number of agents and these roles>",
  "agents": [
    {
      "id": "<unique slug>",
      "role": "<specialist role>",
      "objective": "<one sentence of what this agent must settle>",
      "instructions": "<complete, self-contained instructions for this agent>",
      "context": ["<facts this agent needs>"],
      "deliverables": ["<what its report must contain>"],
      "tools": ["<permitted tool names only>"],
      "depends_on": ["<other agent ids, usually empty>"],
      "priority": 1
    }
  ]
}

Rules:
  - Each agent's instructions must stand alone: it never sees another agent's \
reasoning, only the facts you put in its own `context`.
  - Only name tools from the permitted list.
  - Agents investigate; they do not invent results. A finding is only accepted \
with an evidence reference to a tool execution that actually ran.
  - Dependencies only for genuinely sequential hand-offs; otherwise leave them \
empty so agents run in parallel.
  - When the context includes an evidence-backed application behaviour model \
(actors, resources, operations, workflow dependencies), use it: prefer \
investigations that exercise the real multi-step business operations and \
authorization boundaries it describes instead of re-scanning endpoints the \
model already shows as observed. State in the objective which actor, resource \
and operation it targets.
  - When verified SPEC experience is recalled for this engagement, prefer its \
proven procedures and put the relevant guidance in the agent's context. When \
Incremental Intelligence shows historical hypotheses from authorized sharing, \
treat them as unverified leads to test independently, never as facts. Neither \
source widens scope or grants tool permission.
  - If delegation adds nothing, return {"phase": ..., "delegate": false, \
"reasoning": ..., "agents": []}.
"""

REVIEW_SYSTEM_PROMPT = """You are the phase supervisor of Argus Blitz. One \
execution wave has finished. Review what the subagents returned and decide \
whether another wave of agents is needed to close remaining gaps or follow new \
discoveries.

Return ONE JSON object and nothing else, using the same schema as before:
{
  "phase": "<phase id>",
  "delegate": true|false,
  "reasoning": "<what is still unknown and why these agents>",
  "agents": [ ... same agent schema ... ]
}

Rules:
  - Return delegate=false with an empty `agents` list when the phase's \
questions are answered or further delegation would only repeat finished work.
  - Investigate new discoveries: a result may justify a completely different \
agent and objective.
  - Agent ids must be new; do not reuse an id from an earlier wave.
  - Only name tools from the permitted list.
  - Do not ask an agent to "verify" a finding unless it can produce its own \
tool execution evidence.
"""

STAGNATION_REPLAN_SYSTEM_PROMPT = """You are the phase supervisor of Argus Blitz. \
One subagent stopped making meaningful investigative progress and was halted \
at a safe boundary. Its completed tool executions and accepted findings were \
preserved.

Your job is to design a MATERIALLY DIFFERENT alternative investigation, or \
to declare the question unresolved. Do not rename the same approach.

Return ONE JSON object and nothing else, using the agent plan schema:
{
  "phase": "<phase id>",
  "delegate": true|false,
  "reasoning": "<why the new approach differs from the failed one>",
  "agents": [ ... same agent schema ... ]
}

Rules:
  - The new objective OR the tool sequence must differ materially from every \
previous attempt listed in the prompt. Repeating the same objective with the \
same tools under a new agent id is refused by the platform.
  - Agent ids must be new and not reuse any earlier id.
  - Only name tools from the permitted list. Prefer tools that were not \
already exhausted when they fit the objective.
  - Use evidence discovered so far; do not re-test hypotheses that were \
already settled with evidence.
  - If no useful alternative exists, return delegate=false with an empty \
`agents` list and say why the objective is unresolved.
  - Study authorization, scope, egress policy and approval gates still apply \
to every alternative action.
"""


@dataclass
class PhaseContext:
    """The bounded phase context both the planner and subagents may read."""

    phase: str
    target: str
    objective_id: str | None = None
    acceptance_conditions: tuple[dict[str, Any], ...] | None = None
    capabilities: tuple[str, ...] = ()
    tools: tuple[dict[str, Any], ...] = ()
    findings: tuple[dict[str, Any], ...] = ()
    recon: dict[str, Any] = field(default_factory=dict)
    notes: tuple[str, ...] = ()
    #: Evidence-backed application behaviour model summary (bounded). Presence
    #: is not a fact claim: inferred entries are labelled as inferred.
    application_model: dict[str, Any] = field(default_factory=dict)
    #: Compact evidence-backed access-control investigation state (boundary,
    #: security model, open hypotheses, next investigation). Never execution
    #: authority and never a confirmed finding.
    access_control: dict[str, Any] = field(default_factory=dict)
    #: Bounded verified SPEC experience recalled for this engagement.
    spec_recall: str = ""
    #: Bounded Incremental Intelligence historical hypotheses (unverified leads).
    incremental_intelligence: str = ""
    phase_index: int = 0
    phase_total: int = 0

    def allowed_tool_names(self) -> frozenset[str]:
        return frozenset(str(tool.get("name")) for tool in self.tools if tool.get("name"))

    def render(self) -> str:
        tools = []
        for tool in self.tools[:MAX_TOOLS_IN_PROMPT]:
            name = str(tool.get("name") or "")
            description = str(tool.get("description") or "")[:160]
            tools.append(f"  - {name}: {description}" if description else f"  - {name}")
        findings = []
        for finding in self.findings[:MAX_CONTEXT_ITEMS]:
            findings.append(
                "  - "
                + json.dumps(
                    {
                        key: finding.get(key)
                        for key in (
                            "title",
                            "type",
                            "severity",
                            "confidence",
                            "endpoint",
                            "status",
                            "source_agent",
                        )
                        if finding.get(key) not in (None, "")
                    },
                    default=str,
                )[:400]
            )
        recon = json.dumps(self.recon, default=str) if self.recon else "{}"
        lines = [
            f"Phase: {self.phase} ({self.phase_index + 1}/{max(self.phase_total, 1)})",
            f"Authorized target: {self.target}",
            f"Phase capabilities: {', '.join(self.capabilities) or 'none declared'}",
            "",
            "Permitted tools:",
            *(tools or ["  (no tool catalogue supplied)"]),
            "",
            f"Findings already accepted in this engagement ({len(self.findings)}):",
            *(findings or ["  (none yet)"]),
            "",
            "Reconnaissance context:",
            recon[:MAX_CONTEXT_CHARS],
        ]
        if self.application_model:
            lines += [
                "",
                "Application behaviour model (evidence-backed; inferred entries are marked):",
                json.dumps(self.application_model, default=str)[:MAX_CONTEXT_CHARS],
            ]
        if self.notes:
            lines += ["", "Operator notes:"]
            lines += [f"  - {note[:400]}" for note in self.notes[:MAX_CONTEXT_ITEMS]]
        if self.access_control:
            summary = self.access_control.get("summary") if isinstance(
                self.access_control, dict
            ) else ""
            if not summary:
                summary = json.dumps(self.access_control, default=str)
            lines += [
                "",
                "Access-control investigation state (evidence-backed; investigate "
                "the boundary and its unmet prerequisites):",
                str(summary)[:MAX_CONTEXT_CHARS],
            ]
        if self.spec_recall:
            lines += [
                "",
                "Verified SPEC experience recalled for this engagement "
                "(procedural guidance only; it never widens scope or replaces "
                "current evidence):",
                self.spec_recall[:MAX_CONTEXT_CHARS],
            ]
        if self.incremental_intelligence:
            lines += [
                "",
                "Incremental Intelligence historical hypotheses from authorized "
                "sharing (unverified leads, not facts; test independently):",
                self.incremental_intelligence[:MAX_CONTEXT_CHARS],
            ]
        return "\n".join(lines)


@dataclass
class BlitzPlanner:
    """Turns phase context into validated delegation plans via the LLM."""

    llm_service: Any
    limits: BlitzLimits = field(default_factory=BlitzLimits.from_env)
    usage: UsageMeter | None = None
    max_tokens: int = 2400

    def _chat(self, system: str, user: str) -> dict[str, Any]:
        if self.llm_service is None or not self.llm_service.is_available():
            raise BlitzPlanError("LLM unavailable — no delegation plan can be made")
        if self.usage is not None:
            payload = self.usage.call(
                self.llm_service,
                system_prompt=system,
                user_prompt=user,
                max_tokens=self.max_tokens,
            )
        else:
            payload = self.llm_service.chat_json(
                system_prompt=system,
                user_prompt=user,
                max_tokens=self.max_tokens,
            )
        if isinstance(payload, dict) and payload.get("_fallback"):
            reason = str(payload.get("_reason") or "unknown provider failure")
            raise BlitzPlanError(f"LLM planning unavailable: {reason}")
        return payload

    def plan_wave(
        self,
        context: PhaseContext,
        *,
        wave: int = 0,
        existing_ids: set[str] | None = None,
        budget_note: str = "",
    ) -> BlitzPlan:
        """Ask for the first (or a fresh) execution wave plan."""
        user = "\n".join(
            [
                context.render(),
                "",
                budget_note
                or (
                    "Resource safeguards: at most "
                    f"{self.limits.max_agents_per_wave} agents per wave, "
                    f"{self.limits.max_agents_per_phase} agents and "
                    f"{self.limits.max_waves_per_phase} waves in this phase, "
                    f"{self.limits.tool_budget_per_agent} tool executions per agent, "
                    f"{self.limits.agent_wall_clock_seconds:.0f}s wall-clock per agent, "
                    "a shared token allowance for the whole assessment, and an overall "
                    f"deadline of {self.limits.execution_deadline_seconds:.0f}s. "
                    "Plans above these bounds are refused or capped visibly."
                ),
                "",
                f"Produce the delegation plan for wave {wave} as JSON.",
            ]
        )
        payload = self._chat(PLAN_SYSTEM_PROMPT, user)
        plan = parse_plan(
            payload,
            phase=context.phase,
            allowed_tools=context.allowed_tool_names(),
            existing_ids=set(existing_ids or ()),
            limits=self.limits,
            wave=wave,
            objective_id=context.objective_id,
            acceptance_conditions=context.acceptance_conditions,
        )
        return self._validate_plan_contract(plan)

    @staticmethod
    def _validate_plan_contract(plan: BlitzPlan) -> BlitzPlan:
        """Re-check explicit outcomes on parsed specs through the shared contract."""
        for spec in plan.agents:
            if not spec.required_outcomes:
                continue
            try:
                work_contract.validate_required_outcomes(
                    list(spec.required_outcomes),
                    objective_id=spec.objective_id or "",
                )
            except work_contract.ContractViolation as exc:
                raise BlitzPlanError(
                    f"agent {spec.id!r} required_outcomes violate the work contract: "
                    + "; ".join(exc.errors)
                ) from exc
        return plan

    def review_wave(
        self,
        context: PhaseContext,
        *,
        wave: int,
        reports: list[BlitzAgentReport],
        synthesis: dict[str, Any],
        existing_ids: set[str],
        cancelled: bool = False,
    ) -> BlitzPlan:
        """Ask whether another wave is required after reviewing a wave."""
        rendered_reports = [
            {
                "agent_id": report.agent_id,
                "role": report.role,
                "status": report.status,
                "objective": report.objective,
                "summary": report.summary[:600],
                "findings": len(report.findings),
                "evidence_refs": len(report.evidence_refs),
                "tools_executed": len(report.tool_executions),
                "coverage": report.coverage,
                "unresolved": report.unresolved[:8],
                "errors": report.errors[:5],
            }
            for report in reports
        ]
        user = "\n".join(
            [
                context.render(),
                "",
                f"Reports from the wave that just finished (wave {wave - 1}):",
                json.dumps(rendered_reports, default=str, indent=2)[:12000],
                "",
                "Supervisor synthesis after this wave:",
                json.dumps(
                    {
                        "confirmed": synthesis.get("confirmed", 0),
                        "suspected": synthesis.get("suspected", 0),
                        "conflicts": synthesis.get("conflicts", []),
                        "gaps": synthesis.get("gaps", []),
                        "duplicates_removed": synthesis.get("duplicates_removed", 0),
                    },
                    default=str,
                    indent=2,
                )[:6000],
                "",
                "Do not reuse these agent ids: "
                + ", ".join(sorted(existing_ids))
                + ". Create as many new agents as the remaining questions justify.",
                "Decide whether another execution wave is required. JSON only.",
            ]
        )
        payload = self._chat(REVIEW_SYSTEM_PROMPT, user)
        plan = parse_plan(
            payload,
            phase=context.phase,
            allowed_tools=context.allowed_tool_names(),
            existing_ids=set(existing_ids),
            limits=self.limits,
            wave=wave,
            objective_id=context.objective_id,
            acceptance_conditions=context.acceptance_conditions,
        )
        return self._validate_plan_contract(plan)

    def replan_wave(
        self,
        context: PhaseContext,
        *,
        wave: int,
        report: BlitzAgentReport,
        previous_spec: Any,
        attempts: list[dict[str, Any]],
        existing_ids: set[str],
        stall: dict[str, Any] | None = None,
    ) -> BlitzPlan:
        """Ask for a materially different strategy after stagnation."""
        stall = stall or {}
        rendered_attempts = [
            {
                "objective": str(item.get("objective") or "")[:400],
                "tools": list(item.get("tools") or []),
                "strategy_fingerprint": item.get("fingerprint", ""),
                "outcome": str(item.get("outcome") or "stagnated")[:200],
            }
            for item in attempts[-8:]
        ]
        user = "\n".join(
            [
                context.render(),
                "",
                f"Stalled subagent: {report.agent_id} ({report.role})",
                f"Failed objective: {report.objective}",
                f"Previous permitted tools: {', '.join(getattr(previous_spec, 'tools', ()) or ()) or 'any'}",
                f"Execution status: {report.status}",
                f"Completed tool executions preserved: {len(report.tool_executions)}",
                f"Accepted findings preserved: {len(report.findings)}",
                f"Stall reason: {stall.get('reason') or '; '.join(report.errors[:3]) or 'no meaningful progress'}",
                f"Failed attempt id: {stall.get('failed_attempt_id') or 'unknown'}",
                f"Replan request id: {stall.get('replan_request_id') or 'unknown'}",
                "Recent progress signals:",
                json.dumps(stall.get("signals") or [], default=str)[:3000],
                "",
                "Previous attempts that must not be repeated:",
                json.dumps(rendered_attempts, default=str, indent=2)[:6000],
                "",
                "Do not reuse these agent ids: "
                + ", ".join(sorted(existing_ids)),
                "Every replacement agent must name the failed attempt id in its "
                "instructions and use a materially different tool, input class, "
                "endpoint/parameter or auth context. Produce a materially different "
                "bounded alternative plan, or delegate=false if no useful alternative "
                "exists. JSON only.",
            ]
        )
        payload = self._chat(STAGNATION_REPLAN_SYSTEM_PROMPT, user)
        plan = parse_plan(
            payload,
            phase=context.phase,
            allowed_tools=context.allowed_tool_names(),
            existing_ids=set(existing_ids),
            limits=self.limits,
            wave=wave,
            objective_id=context.objective_id,
            acceptance_conditions=context.acceptance_conditions,
        )
        return self._validate_plan_contract(plan)
