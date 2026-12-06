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

from .models import BlitzAgentReport, BlitzLimits, BlitzPlan, BlitzPlanError, parse_plan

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


@dataclass
class PhaseContext:
    """The bounded phase context both the planner and subagents may read."""

    phase: str
    target: str
    capabilities: tuple[str, ...] = ()
    tools: tuple[dict[str, Any], ...] = ()
    findings: tuple[dict[str, Any], ...] = ()
    recon: dict[str, Any] = field(default_factory=dict)
    notes: tuple[str, ...] = ()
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
        if self.notes:
            lines += ["", "Operator notes:"]
            lines += [f"  - {note[:400]}" for note in self.notes[:MAX_CONTEXT_ITEMS]]
        return "\n".join(lines)


@dataclass
class BlitzPlanner:
    """Turns phase context into validated delegation plans via the LLM."""

    llm_service: Any
    limits: BlitzLimits = field(default_factory=BlitzLimits.from_env)
    max_tokens: int = 2400

    def _chat(self, system: str, user: str) -> dict[str, Any]:
        if self.llm_service is None or not self.llm_service.is_available():
            raise BlitzPlanError("LLM unavailable — no delegation plan can be made")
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
                    f"{self.limits.max_agents_per_phase or 'unbounded'} agents in "
                    f"this phase, {self.limits.tool_budget_per_agent} tool executions "
                    "per agent, and up to "
                    f"{self.limits.max_waves} execution waves."
                ),
                "",
                f"Produce the delegation plan for wave {wave} as JSON.",
            ]
        )
        payload = self._chat(PLAN_SYSTEM_PROMPT, user)
        return parse_plan(
            payload,
            phase=context.phase,
            allowed_tools=context.allowed_tool_names(),
            existing_ids=set(existing_ids or ()),
            limits=self.limits,
            wave=wave,
        )

    def review_wave(
        self,
        context: PhaseContext,
        *,
        wave: int,
        reports: list[BlitzAgentReport],
        synthesis: dict[str, Any],
        existing_ids: set[str],
        agents_remaining: int,
        cancelled: bool = False,
    ) -> BlitzPlan:
        """Ask whether another wave is required after reviewing a wave."""
        if agents_remaining == 0:
            raise BlitzPlanError(
                "no agent allowance remains for another wave "
                "(ARGUS_BLITZ_MAX_AGENTS_PER_PHASE)"
            )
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
                + f". You may spawn at most {agents_remaining} more agent(s).",
                "Decide whether another execution wave is required. JSON only.",
            ]
        )
        payload = self._chat(REVIEW_SYSTEM_PROMPT, user)
        return parse_plan(
            payload,
            phase=context.phase,
            allowed_tools=context.allowed_tool_names(),
            existing_ids=set(existing_ids),
            limits=BlitzLimits(
                max_agents_per_phase=agents_remaining,
                max_waves=self.limits.max_waves,
                max_concurrent_agents=self.limits.max_concurrent_agents,
                tool_budget_per_agent=self.limits.tool_budget_per_agent,
                agent_timeout_seconds=self.limits.agent_timeout_seconds,
                phase_timeout_seconds=self.limits.phase_timeout_seconds,
                max_tool_executions=self.limits.max_tool_executions,
            ),
            wave=wave,
        )
