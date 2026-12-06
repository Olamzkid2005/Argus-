"""Independent Blitz subagents.

Each subagent receives its own assignment, its own isolated prompt context, its
own bounded tool budget and its own evidence ledger. It never sees another
agent's reasoning; shared intelligence is limited to facts the supervisor
explicitly publishes (styled after the existing swarm memory).

Evidence rule: a finding is only accepted when it references a tool execution
this agent actually performed. The model annotates and prioritises; it cannot
manufacture an execution or a vulnerability.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .events import emit_agent_action, emit_agent_finished, emit_agent_started
from .models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzToolExecution,
    UsageMeter,
)

INVESTIGATE_SYSTEM_PROMPT = """You are {role}, an independent subagent inside \
an authorized Argus security assessment.

Your assignment, and nothing else, is:
Objective: {objective}

Instructions from the phase supervisor:
{instructions}

You are one of several agents working in parallel. You cannot see their \
reasoning and they cannot see yours. Investigate only your own objective.

Work in a loop. On every turn return ONE JSON object:
{{
  "reasoning": "<why this action, one or two sentences>",
  "action": {{"tool": "<permitted tool>", "arguments": {{ "target": "<url>", ... }}}},
  "findings": [
    {{
      "title": "<short title>",
      "type": "<vulnerability or observation type>",
      "severity": "INFO|LOW|MEDIUM|HIGH|CRITICAL",
      "endpoint": "<affected URL>",
      "description": "<what the evidence shows>",
      "confidence": 0.0,
      "evidence_refs": ["<execution_id of a tool run you performed>"],
      "verification_status": "suspected|confirmed"
    }}
  ],
  "unresolved": ["<question you could not settle>"],
  "complete": false
}}

Return "action": null and "complete": true when your objective is settled, \
when further tools cannot add evidence, or when the budget is exhausted.

Hard rules:
  - Only tools from the permitted list. Anything else is refused.
  - Every finding MUST carry evidence_refs naming an execution_id you were \
given after a tool actually ran. A finding without real execution evidence is \
discarded by the supervisor.
  - Never claim a tool ran or succeeded. The platform records executions, not \
your narration.
  - Report an empty findings list when the evidence does not support a finding.
"""


def _bounded(text: Any, limit: int = 1200) -> str:
    value = "" if text is None else str(text)
    return value if len(value) <= limit else value[:limit] + "…"


@dataclass
class BlitzSubAgent:
    """Runs one validated agent assignment to completion."""

    spec: BlitzAgentSpec
    phase: str
    engagement_id: str
    target: str
    llm_service: Any
    engine: Any
    tool_catalogue: dict[str, dict[str, Any]] = field(default_factory=dict)
    limits: BlitzLimits = field(default_factory=BlitzLimits.from_env)
    prior_findings: tuple[dict[str, Any], ...] = ()
    memory: Any = None
    should_cancel: Callable[[], bool] | None = None
    #: Shared token allowance. Every decision call records into it, and the
    #: agent stops when the allowance is spent so no new investigation starts.
    usage: UsageMeter | None = None
    tokens_exhausted: Callable[[], bool] | None = None
    max_tokens: int = 1600

    _executions: list[BlitzToolExecution] = field(default_factory=list)
    _findings: list[dict[str, Any]] = field(default_factory=list)
    _rejected: list[dict[str, Any]] = field(default_factory=list)
    _unresolved: list[str] = field(default_factory=list)
    _errors: list[str] = field(default_factory=list)
    _iteration: int = 0
    _usage_exhausted: bool = False

    # ── prompt ────────────────────────────────────────────────────────────

    def _permitted_tools(self) -> tuple[str, ...]:
        if self.spec.tools:
            return self.spec.tools
        return tuple(self.tool_catalogue)[:40]

    def _render_tools(self) -> str:
        lines: list[str] = []
        for name in self._permitted_tools():
            info = self.tool_catalogue.get(name) or {}
            description = _bounded(info.get("description"), 200)
            parameters = info.get("parameters") or ()
            names = [
                str(p.get("name")) for p in parameters if isinstance(p, dict) and p.get("name")
            ]
            argument_hint = f" arguments: {', '.join(names)}" if names else ""
            lines.append(f"  - {name}: {description}{argument_hint}")
        return "\n".join(lines) or "  (no tools were assigned)"

    def _render_observations(self) -> str:
        if not self._executions:
            return "No tool has run yet."
        lines = []
        for item in self._executions:
            lines.append(
                json.dumps(
                    {
                        "execution_id": item.execution_id,
                        "tool": item.tool,
                        "success": item.success,
                        "status": item.status,
                        "findings": item.findings_count,
                        "output": item.output_snippet,
                        "error": item.error,
                    },
                    default=str,
                )[:1400]
            )
        return "\n".join(lines)

    def _user_prompt(self) -> str:
        context = "\n".join(f"  - {item}" for item in self.spec.context) or "  (none supplied)"
        deliverables = "\n".join(f"  - {item}" for item in self.spec.deliverables) or "  - evidence-backed findings"
        return "\n".join(
            [
                f"Authorized target: {self.target}",
                f"Phase: {self.phase}",
                f"Tool executions used: {len(self._executions)}/"
                f"{self.limits.tool_budget_per_agent}",
                "",
                "Context you were given:",
                context,
                "",
                "Required deliverables:",
                deliverable_lines(deliverables),
                "",
                "Permitted tools:",
                self._render_tools(),
                "",
                "Your tool executions so far:",
                self._render_observations(),
                "",
                "Findings you have proposed so far: "
                + str(len(self._findings)),
                "Return the next JSON decision.",
            ]
        )

    # ── execution ─────────────────────────────────────────────────────────

    def _execute(self, tool: str, arguments: dict[str, Any]) -> BlitzToolExecution | None:
        permitted = self._permitted_tools()
        if tool not in permitted:
            self._errors.append(
                f"refused tool {tool!r}: not in this agent's permitted tool set"
            )
            return None
        if not isinstance(arguments, dict):
            self._errors.append(f"refused {tool!r}: arguments must be an object")
            return None
        arguments = dict(arguments)
        if "target" not in arguments:
            arguments["target"] = self.target
        started = time.time()
        result = self.engine.execute(
            tool,
            args=[],
            timeout=self.limits.agent_timeout_seconds,
            **arguments,
        )
        duration_ms = int((time.time() - started) * 1000)
        success = bool(getattr(result, "success", False))
        findings = getattr(result, "findings", None) or []
        status = str(getattr(result, "status", "") or ("success" if success else "failed"))
        output = getattr(result, "stdout", "") or getattr(result, "output", "") or ""
        error = getattr(result, "error_message", "") or getattr(result, "stderr", "") or ""
        # The evidence reference must be the id the AEE attached to this exact
        # execution record, never a local label: that is what lets the report
        # resolve to a persisted execution. A result without one (a test double
        # that bypassed the boundary) is recorded as unattributed instead of
        # forging an id that would not resolve.
        aee_execution_id = str(getattr(result, "execution_id", "") or "").strip()
        if not aee_execution_id:
            aee_execution_id = f"unattributed-{self.spec.id}-{self._iteration}-{uuid.uuid4().hex[:8]}"
            self._errors.append(
                f"tool {tool!r} returned no AEE execution id; its evidence will "
                "not resolve to a persisted execution record"
            )
        record = BlitzToolExecution(
            execution_id=aee_execution_id,
            tool=tool,
            args=(),
            target=str(arguments.get("target") or self.target),
            success=success,
            status=status,
            duration_ms=duration_ms,
            findings_count=len(findings) if isinstance(findings, list) else 0,
            output_snippet=_bounded(
                output if isinstance(output, str) else json.dumps(output, default=str)
            ),
            error=_bounded(error, 400),
        )
        self._executions.append(record)
        self._publish_discoveries(findings)
        return record

    def _publish_discoveries(self, findings: Any) -> None:
        """Share verified endpoint discoveries through the existing memory bus."""
        if self.memory is None or not isinstance(findings, list):
            return
        endpoints: list[str] = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            for key in ("endpoint", "url", "target"):
                value = finding.get(key)
                if isinstance(value, str) and value.startswith("http"):
                    endpoints.append(value)
                    break
        if not endpoints:
            return
        try:
            self.memory.publish_endpoints(f"blitz:{self.spec.id}", endpoints[:20])
        except Exception:  # noqa: BLE001 — shared memory is best-effort
            pass

    # ── finding validation ────────────────────────────────────────────────

    def _accept_findings(self, raw: Any) -> None:
        if raw is None:
            return
        if not isinstance(raw, list):
            self._rejected.append({"reason": "findings must be a list", "raw": _bounded(raw, 200)})
            return
        succeeded = {item.execution_id for item in self._executions if item.success}
        known = {item.execution_id for item in self._executions}
        for entry in raw:
            if not isinstance(entry, dict):
                self._rejected.append({"reason": "finding is not an object"})
                continue
            refs = entry.get("evidence_refs")
            if isinstance(refs, str):
                refs = [refs]
            refs = [str(ref) for ref in refs or () if str(ref).strip()]
            unknown = [ref for ref in refs if ref not in known]
            grounded = [ref for ref in refs if ref in succeeded]
            if unknown:
                self._rejected.append(
                    {
                        "title": _bounded(entry.get("title"), 200),
                        "reason": "references execution(s) this agent never performed: "
                        + ", ".join(unknown[:5]),
                    }
                )
                continue
            if not grounded:
                self._rejected.append(
                    {
                        "title": _bounded(entry.get("title"), 200),
                        "reason": "no successful tool execution backs this finding; "
                        "kept as an unverified hypothesis, not a finding",
                    }
                )
                continue
            finding = dict(entry)
            finding["evidence_refs"] = grounded
            finding["source_agent"] = self.spec.id
            finding["source_role"] = self.spec.role
            finding["phase"] = self.phase
            # A successful tool run is *supporting evidence*, not verification.
            # The LLM may describe what it saw, but it may not promote its own
            # assertion to "confirmed": only Argus's independent verification
            # contracts (browser/MCP probes) can do that downstream. Keep the
            # claim for provenance and force the status to suspected.
            claimed = str(
                entry.get("verification_status") or "suspected"
            ).strip().lower()
            finding["claimed_verification_status"] = claimed
            finding["verification_status"] = "suspected"
            finding["evidence"] = {
                **(
                    dict(finding.get("evidence"))
                    if isinstance(finding.get("evidence"), dict)
                    else {}
                ),
                "execution_ids": grounded,
                "tools": sorted(
                    {
                        item.tool
                        for item in self._executions
                        if item.execution_id in grounded
                    }
                ),
            }
            self._findings.append(finding)

    # ── lifecycle ─────────────────────────────────────────────────────────

    def run(self) -> BlitzAgentReport:
        started = time.time()
        emit_agent_started(
            self.engagement_id, self.phase, self.spec.id, self.spec.role, self.spec.objective
        )
        status = "completed"
        summary = ""
        cancelled = False

        if self.llm_service is None or not self.llm_service.is_available():
            status = "failed"
            self._errors.append("LLM unavailable — agent could not plan any action")
        else:
            system = INVESTIGATE_SYSTEM_PROMPT.format(
                role=self.spec.role,
                objective=self.spec.objective,
                instructions=self.spec.instructions,
            )
            for iteration in range(self.limits.tool_budget_per_agent):
                self._iteration = iteration
                if self.should_cancel is not None and self.should_cancel():
                    status = "cancelled"
                    cancelled = True
                    self._errors.append("cancelled before the next action")
                    break
                if self.tokens_exhausted is not None and self.tokens_exhausted():
                    self._usage_exhausted = True
                    status = "partial" if self._executions else "failed"
                    self._errors.append(
                        "shared token allowance reached; the agent stopped "
                        "starting new investigation"
                    )
                    break
                if self.usage is not None:
                    payload = self.usage.call(
                        self.llm_service,
                        system_prompt=system,
                        user_prompt=self._user_prompt(),
                        max_tokens=self.max_tokens,
                    )
                else:
                    payload = self.llm_service.chat_json(
                        system_prompt=system,
                        user_prompt=self._user_prompt(),
                        max_tokens=self.max_tokens,
                    )
                if isinstance(payload, dict) and payload.get("_fallback"):
                    status = "partial" if self._executions else "failed"
                    self._errors.append(
                        "LLM decision unavailable: "
                        + str(payload.get("_reason") or "provider failure")
                    )
                    break
                if not isinstance(payload, dict):
                    self._errors.append("agent decision was not a JSON object")
                    break
                if isinstance(payload.get("summary"), str):
                    summary = payload["summary"].strip()[:1200]
                for question in payload.get("unresolved") or ():
                    if isinstance(question, str) and question.strip():
                        text = question.strip()[:300]
                        if text not in self._unresolved:
                            self._unresolved.append(text)
                self._accept_findings(payload.get("findings"))
                action = payload.get("action")
                if payload.get("complete") is True or action in (None, {}, []):
                    if not summary:
                        summary = "Objective settled with the available evidence."
                    break
                if not isinstance(action, dict):
                    self._errors.append("agent action was not an object")
                    break
                tool = str(action.get("tool") or "").strip()
                arguments = action.get("arguments")
                if arguments is None:
                    arguments = action.get("args")
                if isinstance(arguments, list):
                    first = str(arguments[0]) if arguments else self.target
                    arguments = {"target": first}
                emit_agent_action(
                    self.engagement_id,
                    self.phase,
                    self.spec.id,
                    self.spec.role,
                    tool or "unknown",
                    str(payload.get("reasoning") or ""),
                    iteration,
                )
                if not tool:
                    self._errors.append("agent requested an action with no tool name")
                    break
                # Cancellation may have arrived while the LLM request was in
                # flight. Re-check immediately before dispatch so a response
                # that returned after the stop cannot start a new tool.
                if self.should_cancel is not None and self.should_cancel():
                    status = "cancelled"
                    cancelled = True
                    self._errors.append(
                        "cancelled after the LLM response and before the tool "
                        "started; no new tool was dispatched"
                    )
                    break
                record = self._execute(tool, arguments if isinstance(arguments, dict) else {})
                if record is None:
                    continue
            else:
                if self._executions:
                    status = "partial"
                    self._errors.append(
                        f"tool budget ({self.limits.tool_budget_per_agent}) exhausted "
                        "before the objective was settled"
                    )

        if cancelled:
            status = "cancelled"
        elif self._executions and not any(item.success for item in self._executions):
            # Tool failures are not evidence: the agent reports what happened and
            # cannot invent a completed investigation.
            status = "failed"
            self._errors.append("no tool execution succeeded; the agent has no evidence")
        elif status == "completed" and self._errors and not self._findings:
            status = "partial" if self._executions else "failed"

        evidence_refs = sorted(
            {ref for finding in self._findings for ref in finding.get("evidence_refs", ())}
        )
        confirmed = [
            finding
            for finding in self._findings
            if str(finding.get("verification_status")) == "confirmed"
        ]
        report = BlitzAgentReport(
            agent_id=self.spec.id,
            role=self.spec.role,
            phase=self.phase,
            objective=self.spec.objective,
            status=status,
            summary=summary or (self.spec.objective if status != "failed" else ""),
            findings=self._findings,
            evidence_refs=evidence_refs,
            tool_executions=list(self._executions),
            target=self.target,
            verification_status="confirmed" if confirmed else ("suspected" if self._findings else "none"),
            confidence=max(
                (float(finding.get("confidence") or 0.0) for finding in self._findings),
                default=0.0,
            ),
            coverage={
                "tool_budget": self.limits.tool_budget_per_agent,
                "tool_executions": len(self._executions),
                "successful_executions": sum(1 for item in self._executions if item.success),
                "findings": len(self._findings),
                "rejected_findings": len(self._rejected),
                "tools_used": sorted({item.tool for item in self._executions}),
            },
            unresolved=list(self._unresolved),
            errors=list(self._errors),
            rejected_findings=list(self._rejected),
            duration_ms=int((time.time() - started) * 1000),
        )
        emit_agent_finished(
            self.engagement_id,
            self.phase,
            self.spec.id,
            self.spec.role,
            status=report.status,
            findings_count=len(report.findings),
            evidence_refs=len(report.evidence_refs),
            tools_executed=len(report.tool_executions),
            error="; ".join(report.errors[:2]),
        )
        return report


def deliverable_lines(rendered: str) -> str:
    """Render the deliverable block without re-indenting caller-supplied text."""
    return rendered if rendered else "  - evidence-backed findings"
