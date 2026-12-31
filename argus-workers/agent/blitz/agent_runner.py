"""Independent Blitz subagents.

Each subagent receives its own assignment, its own isolated prompt context, its
own bounded tool budget and its own evidence ledger. It never sees another
agent's reasoning; shared intelligence is limited to facts the supervisor
explicitly publishes (styled after the existing swarm memory).

Evidence rule: a finding is only accepted when it references a tool execution
this agent actually performed. The model annotates and prioritises; it cannot
manufacture an execution or a vulnerability.

Execution rules added by the progress-aware governor:

* only tools eligible for the objective's capabilities are exposed or allowed;
* each tool executes inside a task-scoped process-owner context so an
  intervention can terminate exactly this agent's process tree;
* the stop flag is checked before every LLM call and again, immediately,
  before a tool is dispatched; a stop never interrupts an in-flight tool, it
  waits for that tool to return so the execution record is preserved;
* wall-clock, tool-budget, cancellation and stagnation stops are reported as
  explicit statuses, never as a silent success.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from supervision import contract as work_contract

from .events import (
    emit_agent_action,
    emit_agent_finished,
    emit_agent_started,
)
from .governor import (
    ProgressEvaluator,
    ProgressState,
    approach_fingerprint,
)
from .models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzToolExecution,
    UsageMeter,
)

#: Failures with these markers mean authorization/scope/policy or tool
#: eligibility stopped the work: the result is blocked, not a clean negative.
_BLOCKED_MARKERS = (
    "scope",
    "policy",
    "authoriz",
    "refused",
    "not eligible",
    "blocked",
    "permission",
    "forbidden",
    "denied",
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
  "hypotheses": [
    {{
      "claim": "<one testable statement>",
      "status": "suspected|tested|ruled_out",
      "evidence_refs": ["<execution_id of a tool run you performed>"]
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
  - A tested hypothesis that the evidence rules out is useful progress; report \
it as ruled_out with the execution evidence instead of retrying the same test.
  - When access is denied, treat the access-control boundary as an \
investigation object: distinguish what the evidence says about identity \
recognition, authentication, enrolment and authorization. Never treat an HTTP \
status code alone as proof of a server-side state.
  - Do not repeat equivalent requests (same method, URL, headers and body after \
case, encoding or serialization changes). Use the evidence in the \
"Access-control investigation state" block to choose the next investigation, or \
state what new evidence the request would produce.
  - State-changing enrolment, registration or configuration requests require \
recorded operator approval. If an action is blocked, report the blocker and \
choose an in-scope read-only alternative.
"""


def _bounded(text: Any, limit: int = 1200) -> str:
    value = "" if text is None else str(text)
    return value if len(value) <= limit else value[:limit] + "…"


def _is_blocked_error(message: str) -> bool:
    lowered = str(message or "").lower()
    return any(marker in lowered for marker in _BLOCKED_MARKERS)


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
    #: Shared telemetry and progress evaluator owned by the supervisor.
    telemetry: Any = None
    governor: ProgressEvaluator | None = None
    #: Tools eligible for this objective (capability-filtered). None preserves
    #: the legacy "everything assigned is allowed" behaviour for stand-alone use.
    eligible_tools: frozenset[str] | None = None
    #: Injectable monotonic clock, shared with the governor for deterministic tests.
    clock: Callable[[], float] | None = None
    wave: int | None = None
    #: Shared target governor. When omitted the process-wide PER_HOST_LIMITER
    #: is used, so standalone agents still honour the same target state.
    rate_limiter: Any = None
    #: Shared hypothesis state across specialists (dedup + reconsideration).
    hypotheses: Any = None
    #: Shared access-control boundary investigator (created locally when none
    #: is supplied by the supervisor).
    access_control: Any = None
    #: Collaboration handle bound to this agent's durable hierarchy record.
    collaboration: Any = None
    #: Bounded verified SPEC experience recalled for the phase.
    spec_recall: str = ""
    #: Bounded Incremental Intelligence historical hypotheses (unverified leads).
    incremental_intelligence: str = ""

    _executions: list[BlitzToolExecution] = field(default_factory=list)
    _findings: list[dict[str, Any]] = field(default_factory=list)
    _rejected: list[dict[str, Any]] = field(default_factory=list)
    _unresolved: list[str] = field(default_factory=list)
    _errors: list[str] = field(default_factory=list)
    _hypotheses: list[dict[str, Any]] = field(default_factory=list)
    _seen_hypotheses: set[str] = field(default_factory=set)
    _seen_endpoints: set[str] = field(default_factory=set)
    _seen_assets: set[str] = field(default_factory=set)
    _tool_fingerprints: list[str] = field(default_factory=list)
    _iteration: int = 0
    _usage_exhausted: bool = False
    _stalled: bool = False
    _interrupted: bool = False
    _started_mono: float = 0.0

    # ── helpers ───────────────────────────────────────────────────────────

    def _mono(self) -> float:
        return float(self.clock()) if self.clock is not None else time.monotonic()

    def _governor(self) -> ProgressEvaluator:
        if self.governor is None:
            self.governor = ProgressEvaluator(
                review_after_seconds=self.limits.stagnation_review_seconds,
                intervene_after_seconds=self.limits.stagnation_intervention_seconds,
                repeated_error_review_count=self.limits.repeated_error_review_count,
                clock=self.clock,
            )
        return self.governor

    def _boundary_investigator(self):
        if self.access_control is None:
            from agent.access_control import AccessControlLimits, BoundaryInvestigator

            self.access_control = BoundaryInvestigator(
                self.engagement_id,
                target=self.target,
                limits=AccessControlLimits.from_blitz_limits(self.limits),
                hypothesis_store=self.hypotheses,
                clock=self.clock,
            )
        return self.access_control

    def _emit(self, event: str, **fields: Any) -> None:
        if self.telemetry is None:
            return
        execution_id = str(fields.pop("execution_id", "") or "")
        evidence_refs = fields.pop("evidence_refs", ()) or ()
        self.telemetry.record(
            event,
            agent_id=self.spec.id,
            wave=self.wave,
            execution_id=execution_id,
            evidence_refs=list(evidence_refs),
            **fields,
        )

    # ── prompt ────────────────────────────────────────────────────────────

    def _assigned_tools(self) -> tuple[str, ...]:
        if self.spec.tools:
            return self.spec.tools
        return tuple(self.tool_catalogue)[:40]

    def _permitted_tools(self) -> tuple[str, ...]:
        """Tools actually exposed and executable for this objective."""
        assigned = self._assigned_tools()
        if self.eligible_tools is not None:
            assigned = tuple(name for name in assigned if name in self.eligible_tools)
        if self.collaboration is not None:
            assigned = tuple(
                name for name in assigned if self.collaboration.is_tool_authorized(name)
            )
        return assigned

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

    def _rejected_hypotheses_block(self) -> list[str]:
        if self.hypotheses is None:
            return []
        try:
            rejected = self.hypotheses.rejected_summary(limit=8)
        except Exception:  # noqa: BLE001 - shared state is advisory
            return []
        if not rejected:
            return []
        lines = [
            "",
            "Hypotheses already rejected in this engagement (do not repeat them "
            "without materially new evidence or context):",
        ]
        for item in rejected:
            lines.append(
                f"  - {str(item.get('claim') or '')[:180]} "
                f"(rejected: {str(item.get('reason') or 'no reproduction')[:120]})"
            )
        return lines

    def _access_control_block(self) -> list[str]:
        investigator = self._boundary_investigator()
        try:
            summary = investigator.prompt_summary(limit=1800)
        except Exception:  # noqa: BLE001 - prompt support is advisory
            summary = ""
        if not summary:
            return []
        return [
            "",
            "Access-control investigation state (evidence-backed; investigate the "
            "boundary instead of guessing identifiers):",
            summary,
        ]

    def _experience_blocks(self) -> list[str]:
        """Recalled experience, bounded and explicitly non-authoritative."""
        lines: list[str] = []
        if self.spec_recall:
            lines += [
                "",
                "Verified SPEC experience recalled for this engagement "
                "(procedural guidance only; never widens scope, grants tool "
                "permission or replaces current evidence):",
                self.spec_recall[:2400],
            ]
        if self.incremental_intelligence:
            lines += [
                "",
                "Incremental Intelligence historical hypotheses from authorized "
                "sharing (unverified leads; test independently):",
                self.incremental_intelligence[:2400],
            ]
        return lines

    def _user_prompt(self) -> str:
        context = "\n".join(f"  - {item}" for item in self.spec.context) or "  (none supplied)"
        deliverables = "\n".join(f"  - {item}" for item in self.spec.deliverables) or "  - evidence-backed findings"
        return "\n".join(
            [
                f"Authorized target: {self.target}",
                f"Phase: {self.phase}",
                f"Tool executions used: {len(self._executions)}/"
                f"{self.limits.tool_budget_per_agent}",
                f"Eligible tools: {', '.join(self._permitted_tools()) or 'none'}",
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
                *self._rejected_hypotheses_block(),
                *self._experience_blocks(),
                *self._access_control_block(),
                "",
                "Findings you have proposed so far: "
                + str(len(self._findings)),
                *self._collaboration_block(),
                "Return the next JSON decision.",
            ]
        )

    def _collaboration_block(self) -> list[str]:
        if self.collaboration is None:
            return []
        try:
            row = self.collaboration.refresh()
            depth = row.get("depth", 0)
            parent = row.get("parent_agent_id") or "none"
        except Exception:  # noqa: BLE001 - prompt support is advisory
            depth = 0
            parent = "unknown"
        return [
            "",
            "Collaboration capabilities (structured actions, not in permitted tools):",
            f"  agent_id={self.collaboration.agent_id} depth={depth} parent={parent}",
            "  - delegate_agent {objective, role, reason, deliverables, tool_authorization, wait}: "
            "launch a child specialist with its own context (bounded by configured depth/children). "
            "Runs asynchronously unless wait=true; collect later with wait_for_agent.",
            "  - delegate_agents_parallel {tasks, reason, wait}: launch several specialists concurrently.",
            "  - wait_for_agent {agent_id, timeout}: collect a delegated child's result.",
            "  - send_agent_message {recipient_id, message_type, payload, correlation_id, evidence_refs}: "
            "communicate with a related agent.",
            "  - read_agent_messages {message_types, limit}: read messages addressed to you.",
            "  - publish_discovery {discovery_type, summary, payload, confidence, status, evidence_refs}: "
            "share a discovery with the engagement.",
            "  - query_discoveries {query, discovery_type, status, limit}: retrieve peer discoveries.",
            "  - challenge_discovery {discovery_id, reason, wait}: challenge a peer discovery and "
            "launch an independent verification task.",
            "  - submit_verification_result {discovery_id, outcome, evidence_refs, notes}: "
            "record the verdict of your verification task.",
            "  - collaboration_hierarchy {}: inspect the hierarchy and statuses.",
            "  - list_agent_children {}: list direct children and their status.",
            "  - acknowledge_agent_messages {message_ids}: acknowledge processed messages.",
            "  - request_verification {discovery_id, verifier_agent_id, reason}: ask an "
            "independent peer to verify a discovery.",
            "  - update_agent_progress {progress, objective}: record your current progress.",
            "  - cancel_agent_subtree {reason, agent_id}: cancel your subtree or a descendant.",
        ]

    # ── execution ─────────────────────────────────────────────────────────

    def _stop_reason(self) -> str:
        if self.should_cancel is not None and self.should_cancel():
            return "cancelled"
        return self._governor().stop_reason(self.spec.id)

    def _check_stagnation_boundary(self) -> ProgressState:
        """Evaluate thresholds at a safe boundary; emit review/intervention."""
        governor = self._governor()
        state = governor.evaluate(self.spec.id, now=self._mono())
        if state in (ProgressState.STAGNATING, ProgressState.STALLED):
            if governor.consume_review(self.spec.id):
                self._emit(
                    "stagnation_review",
                    state=str(state),
                    reason="no meaningful progress within the review threshold",
                    signals=governor.signals(self.spec.id)[-3:],
                    last_signal=governor.last_signal(self.spec.id),
                )
            if state == ProgressState.STALLED and governor.consume_intervention(
                self.spec.id
            ):
                self._emit(
                    "stagnation_intervention",
                    state=str(state),
                    reason="stagnation intervention threshold crossed",
                    signals=governor.signals(self.spec.id)[-3:],
                    last_signal=governor.last_signal(self.spec.id),
                )
                governor.request_stop(self.spec.id, "stagnation")
        return state

    def _wall_clock_exhausted(self) -> bool:
        budget = float(self.limits.agent_wall_clock_seconds)
        if budget <= 0:
            return False
        return (self._mono() - self._started_mono) >= budget

    def _execute(self, tool: str, arguments: dict[str, Any]) -> BlitzToolExecution | None:
        assigned = self._assigned_tools()
        if self.eligible_tools is not None and tool in assigned and tool not in self.eligible_tools:
            message = (
                f"refused tool {tool!r}: not eligible for this objective's "
                "capabilities"
            )
            self._errors.append(message)
            self._emit("tool_ineligible_refused", tool=tool, error=message)
            return None
        if self.collaboration is not None and not self.collaboration.is_tool_authorized(tool):
            message = (
                f"refused tool {tool!r}: not authorized by this agent's "
                "persisted tool grant"
            )
            self._errors.append(message)
            self._emit("tool_authorization_refused", tool=tool, error=message)
            return None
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
        fingerprint = approach_fingerprint(tool, arguments)
        self._tool_fingerprints.append(fingerprint)
        governor = self._governor()
        governor.begin_tool(
            self.spec.id,
            tool,
            arguments,
            execution_id=fingerprint,
            now=self._mono(),
        )
        self._emit(
            "tool_execution_started",
            tool=tool,
            fingerprint=fingerprint,
            target=str(arguments.get("target") or self.target),
        )
        started = time.time()
        remaining = float(self.limits.agent_wall_clock_seconds) - (self._mono() - self._started_mono)
        timeout = self.limits.agent_timeout_seconds
        if self.limits.agent_wall_clock_seconds > 0 and remaining > 0:
            timeout = min(float(timeout), remaining)
        # Task-scoped ownership: the process registry registers this tool under
        # (engagement, task, session) so an intervention can terminate only
        # this agent's process tree.
        owner_ctx = None
        if self.engagement_id:
            from tools.process_ownership import process_owner_context

            owner_ctx = process_owner_context(
                self.engagement_id, f"blitz:{self.phase}", self.spec.id
            )
            owner_ctx.__enter__()
        try:
            result = self.engine.execute(
                tool,
                args=[],
                timeout=timeout,
                **arguments,
            )
        finally:
            if owner_ctx is not None:
                owner_ctx.__exit__(None, None, None)
        duration_ms = int((time.time() - started) * 1000)
        success = bool(getattr(result, "success", False))
        findings = getattr(result, "findings", None) or []
        status = str(getattr(result, "status", "") or ("success" if success else "failed"))
        output = getattr(result, "stdout", "") or getattr(result, "output", "") or ""
        error = getattr(result, "error_message", "") or getattr(result, "stderr", "") or ""
        # Classify the HTTP outcome through the shared target governor. A 429
        # changes the shared strategy (pause + reduced concurrency) instead of
        # letting the next agent repeat the same request; a timeout or 5xx is
        # recorded as transient and never as proof the endpoint is invalid.
        classification = "unknown"
        status_code = None
        defer_seconds = 0.0
        try:
            from runtime.rate_limiter import (
                PER_HOST_LIMITER,
                classify_tool_output,
            )
            from runtime.rate_limiter import (
                extract_host as _extract_rate_host,
            )

            outcome = classify_tool_output(
                f"{output}\n{error}",
                returncode=0 if success else None,
                timed_out=status == "timeout",
            )
            classification = str(outcome.get("classification") or "unknown")
            status_code = outcome.get("status_code")
            host = _extract_rate_host(str(arguments.get("target") or self.target))
            limiter = self.rate_limiter if self.rate_limiter is not None else PER_HOST_LIMITER
            if host and classification != "unknown":
                applied = limiter.classify_response(
                    host,
                    status_code=status_code,
                    retry_after=outcome.get("retry_after"),
                    error=error,
                    timed_out=classification == "timeout",
                )
                defer_seconds = float(applied.get("defer_seconds") or 0.0)
        except Exception:  # noqa: BLE001 - classification never breaks execution
            classification = "unknown"
        self._emit(
            "http_response_classified",
            tool=tool,
            target=str(arguments.get("target") or self.target),
            classification=classification,
            status_code=status_code,
            defer_seconds=defer_seconds,
            fingerprint=fingerprint,
        )
        if classification == "rate_limited":
            self._emit(
                "rate_limit_observed",
                tool=tool,
                target=str(arguments.get("target") or self.target),
                status_code=status_code or 429,
                defer_seconds=defer_seconds,
                retry_after=defer_seconds,
                strategy="shared_target_backpressure",
                fingerprint=fingerprint,
            )
            self._emit(
                "backoff_scheduled",
                tool=tool,
                target=str(arguments.get("target") or self.target),
                defer_seconds=defer_seconds,
            )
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
        findings_count = len(findings) if isinstance(findings, list) else 0
        record = BlitzToolExecution(
            execution_id=aee_execution_id,
            tool=tool,
            args=(),
            target=str(arguments.get("target") or self.target),
            success=success,
            status=status,
            duration_ms=duration_ms,
            findings_count=findings_count,
            output_snippet=_bounded(
                output if isinstance(output, str) else json.dumps(output, default=str)
            ),
            error=_bounded(error, 400),
            fingerprint=fingerprint,
        )
        self._executions.append(record)

        # Access-control boundary observation: parse any HTTP response the tool
        # produced, keep the structured evidence and update the shared model.
        # This never alters execution authority; it only records what happened.
        try:
            ref_ok = bool(aee_execution_id) and not aee_execution_id.startswith(
                "unattributed-"
            )
            investigator = self._boundary_investigator()
            observation = investigator.observe_tool_result(
                tool=tool,
                arguments=arguments,
                output=output,
                findings=findings,
                target=record.target,
                execution_ref=aee_execution_id if ref_ok else "",
                policy_decision=(
                    str(getattr(result, "policy_decision", "") or "")
                    or "allowed by governed execution engine"
                ),
            )
            if observation is not None:
                boundary = investigator.boundary_for(observation.resource)
                boundary_id = boundary.boundary_id if boundary is not None else ""
                self._emit(
                    "access_control_observation",
                    tool=tool,
                    resource=observation.resource[:300],
                    status=observation.status,
                    classification=observation.classification,
                    classification_confidence=observation.classification_confidence,
                    basis=observation.classification_basis[:200],
                    boundary_id=boundary_id,
                    evidence_ref=observation.observation_id,
                    execution_id=aee_execution_id if ref_ok else "",
                    evidence_refs=[aee_execution_id] if ref_ok else [],
                )
                if observation.denied and boundary is not None:
                    if not boundary.hypothesis_ids:
                        generated = investigator.generate_hypotheses(
                            boundary.boundary_id,
                            tools=list(self._permitted_tools()),
                        )
                        for hypothesis in generated:
                            self._emit(
                                "access_control_hypothesis_generated",
                                boundary_id=boundary.boundary_id,
                                hypothesis_id=hypothesis.hypothesis_id,
                                category=hypothesis.category,
                                description=hypothesis.description[:300],
                                risk=hypothesis.risk_classification,
                                required_tools=hypothesis.required_tools[:8],
                                evidence_refs=hypothesis.evidence_refs[:8],
                                execution_id=aee_execution_id if ref_ok else "",
                            )
                    decision = investigator.replan_decision(
                        boundary.boundary_id,
                        reason=f"observed {observation.classification} on {observation.resource}",
                    )
                    self._emit(
                        "access_control_replan_decision",
                        boundary_id=boundary.boundary_id,
                        action=decision.get("action", ""),
                        objective=str(decision.get("objective") or "")[:300],
                        reason=str(decision.get("reason") or "")[:300],
                        hypothesis_id=decision.get("hypothesis_id", ""),
                    )
                if boundary is not None:
                    open_hypothesis = next(
                        (
                            item
                            for item in investigator.hypotheses_for(boundary.boundary_id)
                            if item.status in ("introduced", "testing")
                        ),
                        None,
                    )
                    recorded_test = investigator.record_test(
                        resource=observation.resource,
                        tool=tool,
                        method=observation.method,
                        url=observation.resource,
                        request_headers=observation.request_headers,
                        request_body=observation.request_body,
                        response_headers=observation.response_headers,
                        response_body=observation.response_body,
                        status=observation.status,
                        policy_decision=observation.policy_decision,
                        hypothesis_id=(
                            open_hypothesis.hypothesis_id
                            if open_hypothesis is not None
                            else ""
                        ),
                        execution_ref=observation.execution_ref,
                        evidence_refs=observation.supporting_evidence_refs,
                        state_changing=observation.method
                        not in ("GET", "HEAD", "OPTIONS", "TRACE"),
                        existing_observation=observation,
                    )
                    self._emit(
                        "access_control_test_recorded",
                        test_id=recorded_test.get("test_id", ""),
                        boundary_id=boundary.boundary_id,
                        hypothesis_id=recorded_test.get("hypothesis_id", ""),
                        outcome=recorded_test.get("verification_outcome", ""),
                        execution_id=aee_execution_id if ref_ok else "",
                        evidence_refs=[aee_execution_id] if ref_ok else [],
                    )
            elif not success:
                policy_note = (
                    "blocked_by_scope_or_policy"
                    if _is_blocked_error(error or status)
                    else "executed by governed runner"
                )
                failure = investigator.record_tool_failure(
                    resource=str(
                        arguments.get("url")
                        or arguments.get("target")
                        or self.target
                    ),
                    tool=tool,
                    error=error or f"tool status {status}",
                    execution_ref=aee_execution_id if ref_ok else "",
                    policy_decision=policy_note,
                )
                self._emit(
                    "tool_failure_recorded",
                    tool=tool,
                    error=str(failure.get("error") or "")[:300],
                    boundary_id=failure.get("boundary_id", ""),
                    policy_decision=policy_note,
                    evidence_refs=[aee_execution_id] if ref_ok else [],
                )
                if policy_note == "blocked_by_scope_or_policy":
                    failure_resource = str(
                        arguments.get("url")
                        or arguments.get("target")
                        or self.target
                    )
                    method = str(arguments.get("method") or "GET").upper()
                    investigator.record_blocked_action(
                        resource=failure_resource,
                        tool=tool,
                        method=method,
                        reason=error or str(status or "blocked by scope or policy"),
                    )
                    self._unresolved.append(
                        "Blocked by engagement policy or scope: "
                        + str(error or f"tool status {status}")[:200]
                    )
                    self._emit(
                        "policy_decision_recorded",
                        tool=tool,
                        decision="blocked",
                        reason=str(error or status)[:300],
                    )
                decision = failure.get("adaptive_decision")
                if isinstance(decision, dict) and decision.get("action"):
                    self._unresolved.append(
                        "Tool failure: "
                        + str(failure.get("error") or tool)[:160]
                        + ". Next: "
                        + str(
                            decision.get("objective") or decision.get("action") or ""
                        )
                    )
        except Exception as exc:  # noqa: BLE001 - investigation support is non-fatal
            self._emit(
                "access_control_observation_error", tool=tool, error=str(exc)[:200]
            )

        # Extract factual discoveries from the tool result for progress and
        # endpoint telemetry. Never treat the mere existence of a new execution
        # id as new investigative context.
        endpoints, fact_keys = _facts_from_tool_findings(findings, tool)
        for endpoint in endpoints:
            host = _endpoint_host(endpoint)
            if host and host not in self._seen_assets:
                self._seen_assets.add(host)
                self._emit("asset_discovered", asset=host, endpoint=endpoint[:300])
                signal_asset = governor.record_fact(
                    self.spec.id, "new_asset", host, now=self._mono()
                )
                if signal_asset.meaningful:
                    self._emit(
                        "agent_progress",
                        meaningful=True,
                        kind="new_asset",
                        state=str(signal_asset.state),
                        reason=signal_asset.reason,
                    )
        evidence_ok = bool(aee_execution_id) and not aee_execution_id.startswith("unattributed-")
        self._emit(
            "tool_execution_completed",
            tool=tool,
            execution_id=aee_execution_id,
            fingerprint=fingerprint,
            success=success,
            status=status,
            classification=classification,
            status_code=status_code,
            duration_ms=duration_ms,
            findings=findings_count,
            evidence_refs=[aee_execution_id] if evidence_ok else [],
            error=_bounded(error, 400) if not success else "",
            target=record.target,
        )
        if not success:
            self._emit(
                "tool_execution_failed",
                tool=tool,
                execution_id=aee_execution_id,
                fingerprint=fingerprint,
                error=_bounded(error, 400) or f"tool failed with status {status}",
            )

        signal = governor.end_tool(
            self.spec.id,
            fingerprint,
            success=success
            and classification
            not in ("rate_limited", "timeout", "server_error", "auth_failure"),
            error=_bounded(
                error
                or (
                    f"transient {classification} response"
                    if classification in ("rate_limited", "timeout", "server_error")
                    else ""
                ),
                300,
            ),
            execution_id=aee_execution_id,
            findings_count=findings_count,
            endpoints=endpoints,
            finding_keys=fact_keys,
            now=self._mono(),
        )
        self._emit(
            "agent_progress",
            meaningful=signal.meaningful,
            kind=signal.kind,
            state=str(signal.state),
            reason=signal.reason,
            fingerprint=signal.fingerprint,
            repeated=signal.repeated,
            repeated_error=signal.repeated_error,
            elapsed_since_progress=signal.elapsed_since_progress,
        )
        if signal.state == ProgressState.STAGNATING:
            self._emit("agent_stalled", state="STAGNATING", reason=signal.reason)
        elif signal.state == ProgressState.STALLED:
            self._emit("agent_stalled", state="STALLED", reason=signal.reason)

        self._publish_discoveries(
            [
                {"endpoint": endpoint}
                for endpoint in endpoints
            ]
        )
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
            # assertion to "confirmed" or inject proof-shaped fields that a
            # later reader could mistake for a verifier's work. Only Argus's
            # independent verification contracts can produce a proof.
            claimed = str(
                entry.get("verification_status") or "suspected"
            ).strip().lower()
            finding["claimed_verification_status"] = claimed
            finding["verification_status"] = "suspected"
            for key in (
                "verification_result",
                "proof_status",
                "proof_evidence_refs",
                "proof_control_refs",
                "verification_result_id",
                "verification_contract_id",
                "verification_contract_version",
                "verifier_id",
                "verifier_version",
                "verification_timestamp",
                "real_http",
            ):
                finding.pop(key, None)
            raw_evidence = (
                dict(finding.get("evidence"))
                if isinstance(finding.get("evidence"), dict)
                else {}
            )
            safe_evidence = {
                key: value
                for key, value in raw_evidence.items()
                if key
                not in (
                    "proof_status",
                    "proof_evidence_refs",
                    "proof_control_refs",
                    "verification_result_id",
                    "verification_contract_id",
                    "verification_contract_version",
                    "verifier_id",
                    "verifier_version",
                    "verification_timestamp",
                    "real_http",
                    "verification",
                    "verification_status",
                )
            }
            finding["evidence"] = {
                **safe_evidence,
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
            self._emit(
                "finding_accepted",
                execution_id=grounded[0],
                evidence_refs=grounded,
                title=_bounded(finding.get("title"), 200),
                type=str(finding.get("type") or "")[:120],
                severity=str(finding.get("severity") or "")[:40],
                endpoint=str(finding.get("endpoint") or finding.get("url") or "")[:300],
            )
            endpoint = finding.get("endpoint") or finding.get("url") or finding.get("target")
            if isinstance(endpoint, str) and endpoint.startswith("http"):
                if endpoint not in self._seen_endpoints:
                    self._seen_endpoints.add(endpoint)
                    self._emit("endpoint_discovered", endpoint=endpoint[:300])
                if endpoint not in self._governor().seen_endpoints_for(self.spec.id):
                    self._governor().record_fact(
                        self.spec.id, "new_endpoint", endpoint, now=self._mono()
                    )
            key = "|".join(
                str(finding.get(part) or "")
                for part in ("title", "type", "endpoint", "url")
            ).strip("|")
            if key:
                signal = self._governor().record_fact(
                    self.spec.id, "new_findings", key, now=self._mono()
                )
                if signal.meaningful:
                    self._emit(
                        "agent_progress",
                        meaningful=True,
                        kind="new_findings",
                        state=str(signal.state),
                        reason=signal.reason,
                        fingerprint=signal.fingerprint,
                    )
            claim = str(finding.get("title") or finding.get("type") or "").strip()
            deduplicated = False
            if claim and self.hypotheses is not None:
                try:
                    registered = self.hypotheses.register(
                        claim,
                        status="introduced",
                        evidence_refs=grounded,
                        actor=str(finding.get("identity") or ""),
                        resource=str(finding.get("resource") or ""),
                        endpoint=str(finding.get("endpoint") or finding.get("url") or ""),
                        agent_id=self.spec.id,
                    )
                    deduplicated = bool(registered.get("duplicate"))
                    if deduplicated:
                        self._emit(
                            "hypothesis_deduplicated",
                            claim=claim[:200],
                            hypothesis_key=str(registered.get("key") or ""),
                            reason="equivalent hypothesis already rejected in this engagement",
                            evidence_refs=grounded,
                        )
                    elif registered.get("reconsidered"):
                        self._emit(
                            "hypothesis_reconsidered",
                            claim=claim[:200],
                            hypothesis_key=str(registered.get("key") or ""),
                            reason="materially new evidence or context recorded",
                            evidence_refs=grounded,
                        )
                except Exception:  # noqa: BLE001 - hypothesis state is advisory
                    deduplicated = False
            if claim and claim not in self._seen_hypotheses and not deduplicated:
                self._seen_hypotheses.add(claim)
                self._emit(
                    "hypothesis_introduced",
                    claim=claim[:200],
                    evidence_refs=grounded,
                )

    def _handle_hypotheses(self, raw: Any) -> None:
        if not isinstance(raw, list):
            return
        known = {item.execution_id for item in self._executions}
        succeeded = {item.execution_id for item in self._executions if item.success}
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            claim = str(entry.get("claim") or entry.get("hypothesis") or "").strip()
            if not claim:
                continue
            refs = entry.get("evidence_refs")
            if isinstance(refs, str):
                refs = [refs]
            refs = [str(ref) for ref in refs or () if str(ref).strip()]
            if any(ref not in known for ref in refs):
                self._rejected.append(
                    {
                        "title": _bounded(claim, 200),
                        "reason": "hypothesis references an execution this agent never performed",
                    }
                )
                continue
            grounded = [ref for ref in refs if ref in succeeded]
            status = str(entry.get("status") or "suspected").strip().lower()
            if status in ("tested", "confirmed", "supported", "ruled_out", "not_reproduced", "rejected") and not grounded:
                self._rejected.append(
                    {
                        "title": _bounded(claim, 200),
                        "reason": "hypothesis claims a test result without successful execution evidence",
                    }
                )
                continue
            record = {
                "claim": claim[:300],
                "status": status,
                "evidence_refs": grounded,
            }
            deduplicated = False
            if self.hypotheses is not None:
                try:
                    if status in ("ruled_out", "not_reproduced", "rejected"):
                        registered = self.hypotheses.record_rejection(
                            claim,
                            reason=f"agent reported the hypothesis {status}",
                            evidence_refs=grounded,
                            actor=str(entry.get("actor") or ""),
                            resource=str(entry.get("resource") or ""),
                            endpoint=str(entry.get("endpoint") or ""),
                            agent_id=self.spec.id,
                        )
                    else:
                        registered = self.hypotheses.register(
                            claim,
                            status="testing"
                            if status in ("tested", "confirmed", "supported")
                            else "introduced",
                            evidence_refs=grounded,
                            actor=str(entry.get("actor") or ""),
                            resource=str(entry.get("resource") or ""),
                            endpoint=str(entry.get("endpoint") or ""),
                            agent_id=self.spec.id,
                        )
                    deduplicated = bool(registered.get("duplicate"))
                    if deduplicated:
                        self._emit(
                            "hypothesis_deduplicated",
                            claim=claim[:200],
                            hypothesis_key=str(registered.get("key") or ""),
                            reason="equivalent hypothesis already rejected in this engagement",
                            evidence_refs=grounded,
                        )
                    elif registered.get("reconsidered"):
                        self._emit(
                            "hypothesis_reconsidered",
                            claim=claim[:200],
                            hypothesis_key=str(registered.get("key") or ""),
                            reason="materially new evidence or context recorded",
                            evidence_refs=grounded,
                        )
                except Exception:  # noqa: BLE001 - hypothesis state is advisory
                    deduplicated = False
            if deduplicated:
                continue
            self._hypotheses.append(record)
            if claim not in self._seen_hypotheses:
                self._seen_hypotheses.add(claim)
                self._emit(
                    "hypothesis_introduced",
                    claim=claim[:200],
                    evidence_refs=grounded,
                )
                signal = self._governor().record_fact(
                    self.spec.id, "new_hypothesis", claim, now=self._mono()
                )
                if signal.meaningful:
                    self._emit(
                        "agent_progress",
                        meaningful=True,
                        kind="new_hypothesis",
                        state=str(signal.state),
                        reason=signal.reason,
                    )
            attributable = [
                ref for ref in grounded if not ref.startswith("unattributed-")
            ]
            if status in ("tested", "confirmed", "supported"):
                self._emit(
                    "hypothesis_tested",
                    claim=claim[:200],
                    evidence_refs=grounded,
                    execution_id=grounded[0] if grounded else "",
                )
                if attributable:
                    signal = self._governor().record_fact(
                        self.spec.id,
                        "new_test_result",
                        f"{status}:{claim}",
                        now=self._mono(),
                    )
                    if signal.meaningful:
                        self._emit(
                            "agent_progress",
                            meaningful=True,
                            kind="new_test_result",
                            state=str(signal.state),
                            reason=signal.reason,
                            evidence_refs=attributable,
                            execution_id=attributable[0],
                        )
            elif status in ("ruled_out", "not_reproduced", "rejected"):
                self._emit(
                    "hypothesis_ruled_out",
                    claim=claim[:200],
                    evidence_refs=grounded,
                    execution_id=grounded[0] if grounded else "",
                )
                try:
                    investigator = self._boundary_investigator()
                    matched = investigator.match_hypothesis(claim)
                    if matched is not None:
                        decision = investigator.record_hypothesis_rejection(
                            matched.hypothesis_id,
                            reason=f"agent reported the hypothesis {status} with execution evidence",
                            evidence_refs=grounded,
                            resource=str(entry.get("resource") or ""),
                        )
                        self._emit(
                            "access_control_hypothesis_rejected",
                            hypothesis_id=matched.hypothesis_id,
                            claim=claim[:200],
                            action=decision.get("action", ""),
                            objective=str(decision.get("objective") or "")[:300],
                            evidence_refs=grounded,
                            execution_id=grounded[0] if grounded else "",
                        )
                        self._unresolved.append(
                            "Rejected hypothesis "
                            + matched.hypothesis_id
                            + ". Next: "
                            + str(
                                decision.get("objective")
                                or decision.get("action")
                                or ""
                            )
                        )
                except Exception:  # noqa: BLE001 - investigation state is advisory
                    pass
                if attributable:
                    signal = self._governor().record_fact(
                        self.spec.id,
                        "new_negative_result",
                        f"{status}:{claim}",
                        now=self._mono(),
                    )
                    if signal.meaningful:
                        self._emit(
                            "agent_progress",
                            meaningful=True,
                            kind="new_negative_result",
                            state=str(signal.state),
                            reason=signal.reason,
                            evidence_refs=attributable,
                            execution_id=attributable[0],
                        )

    def _contract_result(
        self,
        *,
        report_status: str,
        summary: str,
        findings: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], list[str]]:
        objective_id = str(
            self.spec.objective_id
            or f"{self.engagement_id}:blitz:{self.phase}:{self.spec.id}"
        ).strip()
        owner = str(
            self.spec.owner_agent_id or f"blitz:{self.phase}:{self.spec.id}"
        ).strip()
        actions: list[dict[str, Any]] = []
        for execution in self._executions:
            actions.append(
                {
                    "action_id": execution.execution_id,
                    "tool": execution.tool or "unknown",
                    "outcome": "completed" if execution.success else "failed",
                    "evidence_refs": [execution.execution_id],
                    "result": {
                        "status": execution.status,
                        "success": execution.success,
                        "error": execution.error[:400],
                    },
                }
            )
        blockers: list[dict[str, Any]] = []
        all_blocked = bool(self._errors) and all(
            _is_blocked_error(message) for message in self._errors
        )
        if report_status == "blocked" or (not actions and all_blocked):
            observed = "; ".join(self._errors[:4]) or summary or self.spec.objective
            blockers.append(
                {
                    "code": "scope_denied",
                    "summary": observed[:500],
                    "observed_evidence": observed[:2000],
                    "evidence_refs": [],
                    "unblock_condition": (
                        "Resolve the scope, authorization or policy condition, "
                        "then rerun this work item."
                    ),
                }
            )
        if report_status == "completed" and any(
            execution.success for execution in self._executions
        ):
            contract_status = "completed"
        elif blockers and not actions:
            contract_status = "blocked"
        else:
            contract_status = "failed"
        conclusion = (
            "finding"
            if findings
            else ("no_finding" if contract_status == "completed" else "none")
        )
        payload: dict[str, Any] = {
            "contract_version": work_contract.CONTRACT_VERSION,
            "result_schema": work_contract.SPECIALIST_RESULT_SCHEMA,
            "engagement_id": self.engagement_id,
            "objective_id": objective_id,
            "work_item_id": str(self.spec.id),
            "owner_agent_id": owner,
            "status": contract_status,
            "conclusion": conclusion,
            "summary": summary or f"{self.spec.id}: {report_status}",
            "actions": actions,
            "blockers": blockers,
            "findings": [dict(finding) for finding in findings],
            "evidence_refs": [
                execution.execution_id
                for execution in self._executions
                if execution.execution_id
            ],
            "discoveries": [],
            "attempts": [],
            "proposed_next_actions": [],
        }
        context = {
            "engagement_id": self.engagement_id,
            "objective_id": objective_id,
            "work_item_id": str(self.spec.id),
            "owner_agent_id": owner,
        }
        try:
            return work_contract.validate_result(payload, context=context), []
        except work_contract.ContractViolation as exc:
            return payload, list(exc.errors)

    # ── collaboration actions ─────────────────────────────────────────────

    def _execute_collaboration(
        self, tool: str, arguments: dict[str, Any]
    ) -> BlitzToolExecution | None:
        from agent.collaboration.tools import (
            COLLABORATION_TOOL_NAMES,
            dispatch_collaboration_tool,
        )

        if tool not in COLLABORATION_TOOL_NAMES or self.collaboration is None:
            return None
        execution_id = f"collab-{uuid.uuid4().hex[:12]}"
        started = time.time()
        try:
            outcome = dispatch_collaboration_tool(
                self.collaboration, tool, dict(arguments or {})
            )
        except Exception as exc:  # noqa: BLE001 - child failure must not crash parent
            outcome = {"success": False, "error": str(exc), "output": ""}
        output = str(outcome.get("output") or "")
        success = bool(outcome.get("success", False))
        error = str(outcome.get("error") or "")
        record = BlitzToolExecution(
            execution_id=execution_id,
            tool=tool,
            args=(),
            target=str(arguments.get("target") or self.target),
            success=success,
            status="success" if success else "failed",
            duration_ms=int((time.time() - started) * 1000),
            findings_count=0,
            output_snippet=_bounded(output),
            error=_bounded(error, 400),
            fingerprint=approach_fingerprint(tool, arguments),
        )
        self._executions.append(record)
        # A child's evidence-backed findings return through the hierarchy.
        if tool == "delegate_agent" and success:
            try:
                payload = json.loads(output) if output else {}
            except (TypeError, ValueError):
                payload = {}
            for finding in payload.get("findings") or []:
                if (
                    isinstance(finding, dict)
                    and finding.get("evidence_refs")
                    and not any(
                        str(f.get("title")) == str(finding.get("title"))
                        for f in self._findings
                    )
                ):
                    self._findings.append(dict(finding))
        self._emit(
            "collaboration_action",
            tool=tool,
            success=success,
            execution_id=execution_id,
            output=_bounded(output, 600),
            error=_bounded(error, 300),
        )
        return record

    # ── lifecycle ─────────────────────────────────────────────────────────

    def run(self) -> BlitzAgentReport:
        started = time.time()
        self._started_mono = self._mono()
        governor = self._governor()
        governor.register_agent(
            self.spec.id, objective=self.spec.objective, now=self._started_mono
        )
        if self.telemetry is None:
            emit_agent_started(
                self.engagement_id, self.phase, self.spec.id, self.spec.role, self.spec.objective
            )
        else:
            self._emit(
                "agent_started",
                role=self.spec.role,
                objective=self.spec.objective[:300],
                eligible_tools=sorted(self._permitted_tools()),
            )
        status = "completed"
        summary = ""
        cancelled = False
        stop_reason = ""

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
                    self._interrupted = True
                    self._errors.append("cancelled before the next action")
                    break
                self._check_stagnation_boundary()
                governed = governor.stop_reason(self.spec.id)
                if governed:
                    status = "stalled"
                    self._stalled = True
                    self._interrupted = True
                    stop_reason = governed
                    self._errors.append(
                        f"stopped at a safe boundary before the next action: {governed}"
                    )
                    break
                if self._wall_clock_exhausted():
                    status = "partial" if self._executions else "failed"
                    self._interrupted = True
                    self._errors.append(
                        "agent wall-clock budget "
                        f"({self.limits.agent_wall_clock_seconds:.0f}s) exhausted"
                    )
                    self._emit(
                        "limit_reached",
                        limit="agent_wall_clock_seconds",
                        value=self.limits.agent_wall_clock_seconds,
                    )
                    break
                if self.tokens_exhausted is not None and self.tokens_exhausted():
                    self._usage_exhausted = True
                    status = "partial" if self._executions else "failed"
                    self._errors.append(
                        "shared token allowance reached; the agent stopped "
                        "starting new investigation"
                    )
                    break
                call_started = time.time()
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
                self._emit(
                    "model_call_completed",
                    iteration=iteration,
                    duration_ms=int((time.time() - call_started) * 1000),
                    time_category="model_planning",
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
                self._handle_hypotheses(payload.get("hypotheses"))
                action = payload.get("action")
                if payload.get("complete") is True:
                    if not summary:
                        summary = "Objective settled with the available evidence."
                    break
                if action in (None, {}, []):
                    signal = governor.record_reasoning_only(
                        self.spec.id, now=self._mono()
                    )
                    self._emit(
                        "agent_progress",
                        meaningful=False,
                        kind="reasoning_only",
                        state=str(signal.state),
                        reason=signal.reason,
                    )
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
                arguments = arguments if isinstance(arguments, dict) else {}
                # Cancellation or an intervention may have arrived while the
                # LLM request was in flight. Re-check immediately before
                # dispatch so a response that returned after the stop cannot
                # start a new tool.
                if self.should_cancel is not None and self.should_cancel():
                    status = "cancelled"
                    cancelled = True
                    self._interrupted = True
                    self._errors.append(
                        "cancelled after the LLM response and before the tool "
                        "started; no new tool was dispatched"
                    )
                    break
                self._check_stagnation_boundary()
                governed = governor.stop_reason(self.spec.id)
                if governed:
                    status = "stalled"
                    self._stalled = True
                    self._interrupted = True
                    stop_reason = governed
                    self._errors.append(
                        "stopped at a safe boundary before the tool started: "
                        f"{governed}"
                    )
                    break
                if self._wall_clock_exhausted():
                    status = "partial" if self._executions else "failed"
                    self._interrupted = True
                    self._errors.append(
                        "agent wall-clock budget exhausted before the tool started"
                    )
                    break
                fingerprint = approach_fingerprint(tool, arguments)
                if self.telemetry is None:
                    emit_agent_action(
                        self.engagement_id,
                        self.phase,
                        self.spec.id,
                        self.spec.role,
                        tool or "unknown",
                        str(payload.get("reasoning") or ""),
                        iteration,
                    )
                else:
                    self._emit(
                        "agent_action_selected",
                        role=self.spec.role,
                        tool=tool or "unknown",
                        fingerprint=fingerprint,
                        reasoning=_bounded(payload.get("reasoning"), 400),
                        iteration=iteration,
                    )
                    self._emit(
                        "tool_selected",
                        tool=tool or "unknown",
                        fingerprint=fingerprint,
                        iteration=iteration,
                    )
                if not tool:
                    self._errors.append("agent requested an action with no tool name")
                    break
                from agent.collaboration.tools import COLLABORATION_TOOL_NAMES

                if (
                    self.collaboration is not None
                    and tool in COLLABORATION_TOOL_NAMES
                ):
                    self._execute_collaboration(tool, arguments)
                    continue
                # Access-control stagnation guard: once a boundary has been
                # observed, equivalent requests are refused and the agent stops
                # at a safe boundary so the supervisor can replan from evidence.
                from agent.access_control import normalize_request_arguments

                request_arguments = normalize_request_arguments(arguments)
                target_url = str(
                    request_arguments.get("url")
                    or request_arguments.get("target")
                    or self.target
                )
                proposed_method = str(
                    request_arguments.get("method") or "GET"
                ).strip().upper()
                investigator = self._boundary_investigator()
                existing_boundary = investigator.boundary_for(target_url)
                observation_boundary = existing_boundary is not None and any(
                    item.denied for item in existing_boundary.observations[-20:]
                )
                if tool == "http_request" and proposed_method not in (
                    "GET",
                    "HEAD",
                    "OPTIONS",
                    "TRACE",
                ):
                    gate = investigator.state_change_decision(
                        boundary_id=(
                            existing_boundary.boundary_id
                            if existing_boundary is not None
                            else "unobserved"
                        ),
                        tool=tool,
                        method=proposed_method,
                        url=target_url,
                    )
                    if not gate.get("allowed"):
                        investigator.record_blocked_action(
                            resource=target_url,
                            tool=tool,
                            method=proposed_method,
                            reason=str(gate.get("reason") or "approval required"),
                        )
                        message = (
                            "blocked state-changing request: "
                            + str(gate.get("reason") or "approval required")
                        )
                        self._errors.append(message)
                        self._unresolved.append(message)
                        self._emit(
                            "state_change_blocked",
                            tool=tool,
                            target=target_url[:300],
                            method=proposed_method,
                            reason=str(gate.get("reason") or "")[:300],
                            decision="blocked",
                        )
                        continue
                if observation_boundary:
                    stalled_decision = investigator.request_decision(
                        method=proposed_method,
                        url=target_url,
                        headers=(
                            request_arguments.get("headers")
                            if isinstance(request_arguments.get("headers"), dict)
                            else None
                        ),
                        body=request_arguments.get("body"),
                        tool=tool,
                    )
                    if not stalled_decision.get("allowed"):
                        next_step = investigator.next_investigation(target_url)
                        reason = str(
                            stalled_decision.get("reason") or "redundant attempt"
                        )
                        self._stalled = True
                        self._interrupted = True
                        status = "stalled"
                        stop_reason = "access_control_stagnation"
                        self._errors.append("stopped redundant attempt: " + reason)
                        self._unresolved.append(
                            "Access-control stagnation: "
                            + reason
                            + ". Next investigation: "
                            + str(
                                next_step.get("objective")
                                or next_step.get("action")
                                or ""
                            )
                        )
                        self._emit(
                            "redundant_attempt_blocked",
                            tool=tool,
                            target=target_url[:300],
                            reason=reason[:300],
                            action=stalled_decision.get("action", ""),
                            fingerprint=stalled_decision.get("fingerprint", ""),
                            boundary_id=stalled_decision.get("boundary_id", ""),
                            next_action=next_step.get("action", ""),
                            next_objective=str(next_step.get("objective") or "")[:300],
                        )
                        self._emit(
                            "adaptive_replan",
                            reason=reason[:300],
                            action=next_step.get("action", ""),
                            objective=str(next_step.get("objective") or "")[:300],
                            tools=list(next_step.get("tools") or [])[:10],
                        )
                        break
                record = self._execute(tool, arguments)
                if record is None:
                    continue
            else:
                if self._executions:
                    status = "partial"
                    self._errors.append(
                        f"tool budget ({self.limits.tool_budget_per_agent}) exhausted "
                        "before the objective was settled"
                    )
                    self._emit(
                        "limit_reached",
                        limit="tool_budget_per_agent",
                        value=self.limits.tool_budget_per_agent,
                    )

        if cancelled:
            status = "cancelled"
        elif self._stalled:
            status = "stalled"
        elif status != "blocked" and self._executions and not any(
            item.success for item in self._executions
        ):
            # Tool failures are not evidence: the agent reports what happened and
            # cannot invent a completed investigation. If every failure was a
            # scope/policy/eligibility refusal the objective is blocked, not a
            # clean negative test.
            failure_messages = [
                item.error for item in self._executions if item.error
            ] + list(self._errors)
            if failure_messages and all(_is_blocked_error(msg) for msg in failure_messages):
                status = "blocked"
            else:
                status = "failed"
            self._errors.append(
                "no tool execution succeeded; the agent has no evidence"
            )
        elif status == "completed" and self._errors and not self._findings:
            if all(_is_blocked_error(message) for message in self._errors):
                status = "blocked"
            else:
                status = "partial" if self._executions else "failed"

        # Progress state closure. A completed objective closes as COMPLETED; a
        # blocked objective as BLOCKED; an interrupted one keeps its evaluated
        # (STAGNATED/STALLED) state.
        if status == "completed":
            governor.mark_completed(self.spec.id, now=self._mono())
        elif status == "blocked":
            governor.mark_blocked(
                self.spec.id,
                reason="; ".join(self._errors[:2]) or "blocked",
                now=self._mono(),
            )
        progress_state = str(governor.evaluate(self.spec.id, now=self._mono()))

        evidence_refs = sorted(
            {ref for finding in self._findings for ref in finding.get("evidence_refs", ())}
        )
        confirmed = [
            finding
            for finding in self._findings
            if str(finding.get("verification_status")) == "confirmed"
        ]
        report_summary = summary or (self.spec.objective if status != "failed" else "")
        contract_result, contract_errors = self._contract_result(
            report_status=status,
            summary=report_summary,
            findings=self._findings,
        )
        report = BlitzAgentReport(
            agent_id=self.spec.id,
            role=self.spec.role,
            phase=self.phase,
            objective=self.spec.objective,
            status=status,
            summary=report_summary,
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
                "eligible_tools": sorted(self._permitted_tools()),
                "tool_fingerprints": list(self._tool_fingerprints),
                "progress_state": progress_state,
                "access_control": self._boundary_investigator().agent_coverage(),
            },
            unresolved=list(self._unresolved),
            errors=list(self._errors),
            rejected_findings=list(self._rejected),
            duration_ms=int((time.time() - started) * 1000),
            hypotheses=list(self._hypotheses),
            progress_state=progress_state,
            stalled=self._stalled,
            interrupted=self._interrupted,
            eligible_tools=sorted(self._permitted_tools()),
            tool_fingerprints=list(self._tool_fingerprints),
            engagement_id=self.engagement_id,
            objective_id=str(self.spec.objective_id or contract_result.get("objective_id") or ""),
            work_item_id=str(self.spec.id),
            owner_agent_id=str(
                self.spec.owner_agent_id or contract_result.get("owner_agent_id") or ""
            ),
            contract_version=work_contract.CONTRACT_VERSION,
            result_schema=work_contract.SPECIALIST_RESULT_SCHEMA,
            contract_valid=not contract_errors,
            contract_errors=list(contract_errors),
            contract_result=contract_result,
        )
        if self._stalled:
            self._emit(
                "agent_stalled",
                state="STALLED",
                reason=stop_reason or "stagnation intervention",
                durable_state=progress_state,
                tools_executed=len(report.tool_executions),
            )
        if self.telemetry is None:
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
        elif status in ("failed", "blocked"):
            self._emit(
                "agent_failed",
                role=self.spec.role,
                status=status,
                state=progress_state,
                findings=len(report.findings),
                tools_executed=len(report.tool_executions),
                error="; ".join(report.errors[:2]),
            )
        elif self._interrupted:
            self._emit(
                "agent_interrupted",
                role=self.spec.role,
                status=status,
                state=progress_state if self._stalled else "cancelled",
                reason=stop_reason or "; ".join(report.errors[:2]),
                findings=len(report.findings),
                tools_executed=len(report.tool_executions),
            )
        else:
            self._emit(
                "agent_completed",
                role=self.spec.role,
                status=status,
                state=progress_state,
                findings=len(report.findings),
                tools_executed=len(report.tool_executions),
                evidence_refs=report.evidence_refs,
            )
        return report


def _facts_from_tool_findings(
    findings: Any, tool: str
) -> tuple[list[str], list[str]]:
    """Bounded facts observed in a tool's structured findings."""
    endpoints: list[str] = []
    fact_keys: list[str] = []
    if not isinstance(findings, list):
        return endpoints, fact_keys
    for entry in findings[:40]:
        if not isinstance(entry, dict):
            continue
        for key in ("endpoint", "url", "target"):
            value = entry.get(key)
            if isinstance(value, str) and value.startswith("http"):
                if value not in endpoints:
                    endpoints.append(value)
                break
        title = str(entry.get("title") or entry.get("type") or "").strip()
        if title:
            endpoint = str(
                entry.get("endpoint") or entry.get("url") or ""
            ).strip()
            key = f"{tool}|{title[:120]}|{endpoint[:200]}"
            if key not in fact_keys:
                fact_keys.append(key)
    return endpoints, fact_keys


def _endpoint_host(endpoint: str) -> str:
    try:
        from urllib.parse import urlsplit

        parsed = urlsplit(str(endpoint or ""))
        return parsed.netloc.strip().lower()
    except Exception:  # noqa: BLE001 - never fail on a malformed endpoint
        return ""


def deliverable_lines(rendered: str) -> str:
    """Render the deliverable block without re-indenting caller-supplied text."""
    return rendered if rendered else "  - evidence-backed findings"
