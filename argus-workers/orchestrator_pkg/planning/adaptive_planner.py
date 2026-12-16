"""
AdaptiveWorkflowPlanner — dynamically generates an ordered testing plan from recon signals.

Design
------

Instead of running a fixed sequence of phases (recon → scan → analyze → report),
the planner examines ReconContext signals and produces a **WorkflowPlan** with
ordered TestingPhases. Each phase activates only when its preconditions are met:

    has_login_page=True  ──►  auth_testing phase
    +                            │
    auth_endpoints found ────────┤
                                 ▼
                          session_analysis phase
                                 │
                                 ▼
                          access_control phase

The planner is **signal-driven, not tool-driven**: phases define *what to test*
(authentication, authorization, API security, etc.), not *which binary to run*.
Tool selection within each phase is a separate concern.

Integration
-----------

The orchestrator calls the planner after recon completes (ReconContext is available).
The resulting WorkflowPlan:
  1. Guides the LLM agent's tool selection (agent receives phase descriptions)
  2. Configures the deterministic safety-net (skips irrelevant phases, focuses on active ones)
  3. Provides observability (logs which phases were activated and why)

Extending
---------

Add new phases by appending to PHASE_DEFINITIONS. Each definition requires:
  - A descriptive name
  - An activation function (receives ReconContext → bool)
  - An ordered list of tool tasks with priority, timeout, and args template
  - An optional list of follow-up phases to trigger if results are found
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from orchestrator_pkg.planning.phases import _PhaseDefinition
from orchestrator_pkg.planning.phases._types import (
    ToolTask,
    _get_attr,
    _has_min_recon,
)

logger = logging.getLogger(__name__)

# Why ``execution_coverage_pct`` can be absent: this plan is advisory. The
# decisive execution queues live in the TypeScript workflow controller (and the
# deterministic Python pipeline), and neither reports per-phase outcomes back
# to this object. Until something records real outcomes via
# ``WorkflowPlan.record_execution``, execution coverage is unknown — not zero.
_EXECUTION_COVERAGE_NOTE = (
    "Execution coverage unavailable: the adaptive plan is advisory and no "
    "caller recorded phase outcomes (see WorkflowPlan.record_execution). "
    "Absence of data is not evidence that no phase ran."
)

#: Pre-gate outcomes that are a failure or an uncertainty rather than a result.
#: Mirrors the vocabulary in :mod:`runtime.pre_gate`; kept as literals so the
#: planner does not import the gate (the plan outlives the gate's execution),
#: and a status outside the set is treated as not degraded rather than silently
#: promoting an unknown state to success — the coverage report always shows the
#: raw ``pre_gate`` record as well.
_DEGRADED_PRE_GATE_STATUSES = frozenset({"failed", "incomplete"})


# ── Data Structures ────────────────────────────────────────────────────


@dataclass
class TestingPhase:
    # Tell pytest this is NOT a test class (prevents PytestCollectionWarning
    # from dataclass-generated __init__ interfering with test discovery)
    __test__ = False

    """A logical testing objective, e.g. "authentication testing".

    Attributes:
        name: Short unique identifier (e.g. ``auth_testing``).
        description: Human-readable phase description.
        activation_reason: Why this phase was activated (populated at plan time).
        order: Execution sequence across all phases (lower = earlier).
        tools: Ordered list of ToolTask instances to execute.
        triggers: Phase names to consider activating if this phase produces findings.
        depends_on: Phase names that should execute before this one.
    """

    name: str
    description: str = ""
    activation_reason: str = ""
    order: int = 100
    tools: list[ToolTask] = field(default_factory=list)
    triggers: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    objective_id: str = ""


@dataclass
class WorkflowPlan:
    """An ordered testing plan generated from ReconContext signals.

    Attributes:
        phases: Ordered list of TestingPhase instances to execute.
        summary: One-line description of the plan.
        target_url: The target being tested.
        total_phases: Number of phases in the plan.
        activated_phases: Number of phases that were activated (vs. skipped).
        skipped_phases: Phase names that were evaluated but not activated, with reasons.
        pre_gate: The Phase 7 duplicate-work evaluation that produced this plan's
            duplicate annotations (see :meth:`record_pre_gate`).
    """

    phases: list[TestingPhase] = field(default_factory=list)
    summary: str = ""
    target_url: str = ""
    total_phases: int = 0
    activated_phases: int = 0
    skipped_phases: list[dict[str, str]] = field(default_factory=list)
    # Phase execution outcomes, recorded via record_execution():
    # phase name -> "completed" | "failed" | "skipped". Activation is not
    # execution — a phase can be activated (planned) without ever running.
    executed: dict[str, str] = field(default_factory=dict)
    #: Outcome of the pre-gate evaluation (Phase 11 / P-I). ``None`` means the
    #: gate did not run. A failed or uncertain evaluation is recorded here
    #: rather than dropped: a plan with no duplicate annotations would otherwise
    #: be indistinguishable from a plan whose recorded history was searched and
    #: found clean.
    pre_gate: dict[str, Any] | None = None
    #: Historical hypotheses retrieved from prior engagements (planning data
    #: only; they never authorize a task).
    intelligence_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    intelligence_brief: dict[str, Any] = field(default_factory=dict)

    def record_pre_gate(self, outcome: Mapping[str, Any]) -> dict[str, Any]:
        """Record the pre-gate evaluation outcome, replacing the previous one.

        One slot, not an append log: the plan is a snapshot of this run's
        planning state, and a stale failure left next to a fresh success (or the
        reverse) would let a reader take the wrong verdict. ``attempts`` records
        that the gate was evaluated more than once, so a repeated pass is visible
        without stacking duplicate records.

        The record is observability, never permission: nothing here can mark a
        tool task admitted, and a caller must not read ``authorized`` from this
        dict as an execution decision — the scope and engagement-policy gates
        remain the only authorities.
        """
        if not isinstance(outcome, Mapping):
            raise TypeError("a pre-gate outcome must be a mapping")
        if not outcome.get("status"):
            raise ValueError("a pre-gate outcome must name its status")
        previous = self.pre_gate or {}
        record = dict(outcome)
        record["attempts"] = int(previous.get("attempts", 0)) + 1
        self.pre_gate = record
        return record

    def _pre_gate_report(self) -> dict[str, Any]:
        """The pre-gate outcome in the shape the coverage report exposes."""
        record = dict(self.pre_gate) if self.pre_gate else None
        degraded = bool(record) and record.get("status") in _DEGRADED_PRE_GATE_STATUSES
        return {
            "pre_gate": record,
            "degradations": [record] if degraded else [],
        }

    def record_execution(self, phase_name: str, status: str = "completed") -> None:
        """Record the outcome of running a plan phase.

        Status is one of ``completed``, ``failed`` or ``skipped``. Only
        ``completed`` counts toward execution coverage.
        """
        if status not in ("completed", "failed", "skipped"):
            raise ValueError(f"unknown execution status: {status!r}")
        self.executed[phase_name] = status

    def get_coverage_report(self) -> dict:
        """Return a structured coverage report for planned vs run phases.

        ``coverage_pct`` is *activation* coverage (phases planned vs phases
        evaluated) — it says nothing about which phases actually ran.

        ``execution_coverage_pct`` is only reported when execution outcomes
        were actually recorded through :meth:`record_execution`. This plan is
        advisory: the authoritative executors (the TypeScript workflow
        controller and the deterministic Python pipeline) do not report phase
        outcomes back here, so with no recorded outcomes the field is ``None``
        and ``execution_coverage_status`` is ``"unavailable"``. Reporting
        ``0.0`` in that case would claim that nothing ran, which is false and
        reads as an engagement-wide coverage gap.

        Returns:
            Dict with coverage_gaps (list of skipped phases), activated (list of
            active phases), activated_count, skipped_count, total_phases,
            coverage_pct (float 0.0-1.0), executed/completed/failed counts,
            executed phase names, execution_coverage_pct (float 0.0-1.0, or
            None when unobserved), execution_coverage_status
            (``observed`` | ``unavailable``) and execution_coverage_note.
        """
        if not self.phases and not self.skipped_phases:
            return {
                "coverage_gaps": [],
                "activated": [],
                "activated_count": 0,
                "skipped_count": 0,
                "total_phases": self.total_phases,
                "coverage_pct": 0.0,
                "executed": [],
                "executed_count": 0,
                "completed_count": 0,
                "failed_count": 0,
                "execution_coverage_pct": None,
                "execution_coverage_status": "unavailable",
                "execution_coverage_note": _EXECUTION_COVERAGE_NOTE,
                **self._pre_gate_report(),
                "summary": self.summary,
            }
        activated_names = [p.name for p in self.phases]
        skipped_info = [
            {"name": s.get("name", "unknown"), "reason": s.get("reason", "")}
            for s in self.skipped_phases
        ]
        evaluable = max(
            self.total_phases, len(self.phases) + len(self.skipped_phases), 1
        )
        coverage_pct = self.activated_phases / evaluable
        executed_names = sorted(self.executed)
        completed = sum(1 for s in self.executed.values() if s == "completed")
        failed = sum(1 for s in self.executed.values() if s == "failed")
        observed = bool(self.executed)
        return {
            "coverage_gaps": skipped_info,
            "activated": activated_names,
            "activated_count": self.activated_phases,
            "skipped_count": len(self.skipped_phases),
            "total_phases": evaluable,
            "coverage_pct": round(coverage_pct, 3),
            "executed": executed_names,
            "executed_count": len(self.executed),
            "completed_count": completed,
            "failed_count": failed,
            "execution_coverage_pct": round(completed / evaluable, 3)
            if observed
            else None,
            "execution_coverage_status": "observed" if observed else "unavailable",
            "execution_coverage_note": (
                None if observed else _EXECUTION_COVERAGE_NOTE
            ),
            **self._pre_gate_report(),
            "summary": self.summary,
        }


# ── Phase Registry (imported from planning/phases/) ──
from orchestrator_pkg.planning.phases import PHASE_DEFINITIONS  # noqa: E402, F401

# ── Planner ────────────────────────────────────────────────────────────


class AdaptiveWorkflowPlanner:
    """Generates an ordered, signal-driven testing plan from ReconContext.

    The planner evaluates each phase definition against the recon signals,
    resolves inter-phase dependencies, and produces a WorkflowPlan with
    phases ordered for logical execution.

    Usage::

        planner = AdaptiveWorkflowPlanner()
        plan = planner.build_plan(recon_context, engagement_id="eng-123")
        for phase in plan.phases:
            print(f"{phase.activation_reason}")
            for task in phase.tools:
                print(f"  -> {task.tool_name}")
    """

    def __init__(self, phase_definitions: list[_PhaseDefinition] | None = None):
        """Initialize the planner with an optional custom phase registry.

        Args:
            phase_definitions: Custom phase definitions. Defaults to PHASE_DEFINITIONS.
        """
        self.phase_defs = phase_definitions or PHASE_DEFINITIONS
        self._last_recon_context: Any = {}  # Updated to actual context on build_plan()

    def build_plan(
        self,
        recon_context: Any,
        engagement_id: str = "",
    ) -> WorkflowPlan:
        """Build a WorkflowPlan from ReconContext signals.

        Evaluates each phase definition, activates those whose preconditions
        are met, resolves inter-phase dependencies, and returns an ordered plan.

        Args:
            recon_context: ReconContext instance from the recon phase.
            engagement_id: Optional engagement ID for logging.

        Returns:
            WorkflowPlan with ordered, activated phases.
        """
        target_url = _get_attr(recon_context, "target_url", "")

        if not _has_min_recon(recon_context):
            logger.info(
                "[AdaptivePlanner] No recon context — returning empty plan "
                "(engagement=%s)",
                engagement_id,
            )
            return WorkflowPlan(
                summary="No recon context available — skipping adaptive planning",
                target_url=target_url,
            )

        self._last_recon_context = recon_context

        # ── Step 1: Evaluate all phase definitions ──
        activated: list[TestingPhase] = []
        skipped: list[dict[str, str]] = []
        all_names: set[str] = {p.name for p in self.phase_defs}

        for phase_def in self.phase_defs:
            should_activate, reason = phase_def.activate_fn(recon_context)
            if should_activate:
                tools = phase_def.tools_fn(recon_context)
                # Resolve triggers — only keep triggers that are valid phase names
                valid_triggers = [t for t in phase_def.triggers if t in all_names]
                # Resolve depends_on — only keep valid phase names
                valid_deps = [d for d in phase_def.depends_on if d in all_names]
                phase = TestingPhase(
                    name=phase_def.name,
                    description=phase_def.description,
                    activation_reason=reason,
                    order=phase_def.order,
                    tools=tools,
                    triggers=valid_triggers,
                    depends_on=valid_deps,
                )
                activated.append(phase)
                logger.info(
                    "[AdaptivePlanner] Activated phase '%s' (%s) — %s "
                    "(engagement=%s)",
                    phase_def.name,
                    phase_def.description,
                    reason,
                    engagement_id,
                )
            else:
                skipped.append({"name": phase_def.name, "reason": reason})
                logger.debug(
                    "[AdaptivePlanner] Skipped phase '%s': %s (engagement=%s)",
                    phase_def.name,
                    reason,
                    engagement_id,
                )

        # ── Step 2: Resolve depends_on — reorder so dependencies come first ──
        ordered = self._order_phases(activated)

        # ── Step 3: Build summary ──
        # total_phases is the size of this plan's execution queue (activated
        # phases), not the registry size: queue length is what completion is
        # measured against.
        total_phases = len(ordered)
        activated_names = [p.name for p in ordered]
        summary_parts = [f"phases: {', '.join(activated_names)}"] if ordered else ["no phases activated"]

        plan = WorkflowPlan(
            phases=ordered,
            summary="; ".join(summary_parts),
            target_url=target_url,
            total_phases=total_phases,
            activated_phases=len(ordered),
            skipped_phases=skipped,
        )

        logger.info(
            "[AdaptivePlanner] Plan complete: %d/%d phases activated "
            "(engagement=%s, target=%s)",
            len(ordered),
            total_phases,
            engagement_id,
            target_url,
        )
        return plan

    @staticmethod
    def _order_phases(phases: list[TestingPhase]) -> list[TestingPhase]:
        """Order phases respecting dependencies, using a simple topological sort.

        Args:
            phases: List of activated phases (potentially unsorted).

        Returns:
            Phases ordered so that dependencies come before dependents,
            and phases with lower order numbers come first within the same
            dependency level.
        """
        if not phases:
            return []

        # Build dependency graph
        phase_map = {p.name: p for p in phases}
        name_set = set(phase_map.keys())

        # Topological sort (Kahn's algorithm)
        in_degree: dict[str, int] = {p.name: 0 for p in phases}
        dependents: dict[str, list[str]] = {p.name: [] for p in phases}

        for p in phases:
            for dep in p.depends_on:
                if dep in name_set:
                    in_degree[p.name] = in_degree.get(p.name, 0) + 1
                    if dep not in dependents:
                        dependents[dep] = []
                    dependents[dep].append(p.name)

        # Start with phases that have no unmet dependencies, sorted by order
        ready = sorted(
            [p for p in phases if in_degree.get(p.name, 0) == 0],
            key=lambda p: p.order,
        )

        ordered: list[TestingPhase] = []
        while ready:
            current = ready.pop(0)
            ordered.append(current)
            for dep_name in dependents.get(current.name, []):
                in_degree[dep_name] -= 1
                if in_degree[dep_name] == 0:
                    dep_phase = phase_map.get(dep_name)
                    if dep_phase:
                        # Insert in sorted position by order
                        ready.append(dep_phase)
                        ready.sort(key=lambda p: p.order)

        # Add any remaining phases that weren't ordered (cycles or missing deps)
        remaining = [p for p in phases if p not in ordered]
        ordered.extend(sorted(remaining, key=lambda p: p.order))

        return ordered

    def format_plan_for_agent(self, plan: WorkflowPlan) -> str:
        """Format the plan as a compact text block for LLM agent consumption.

        The formatted plan is injected into the agent's system prompt so the
        LLM knows which testing phases are recommended and why.

        Args:
            plan: The WorkflowPlan to format.

        Returns:
            Compact multi-line string suitable for inclusion in an LLM prompt.
        """
        if not plan or not plan.phases:
            return ""

        lines = [
            "=== ADAPTIVE TESTING PLAN ===",
            f"Target: {plan.target_url}",
            f"Phases: {plan.activated_phases}/{plan.total_phases} activated",
            "",
        ]
        for i, phase in enumerate(plan.phases, 1):
            lines.append(f"  Phase {i}: {phase.name}")
            lines.append(f"    {phase.description}")
            lines.append(f"    Reason: {phase.activation_reason}")
            for task in phase.tools:
                line = f"    Tool: {task.tool_name} — {task.description}"
                if not task.admitted:
                    line += (
                        " [DUPLICATE WORK — planning guidance only: "
                        f"{task.duplicate_reason or 'already completed'}]"
                    )
                lines.append(line)
            if phase.triggers:
                lines.append(f"    Follow-up: {', '.join(phase.triggers)}")
            lines.append("")
        lines.append("=== END TESTING PLAN ===")
        return "\n".join(lines)

    @staticmethod
    def resolve_tool_args(
        task: ToolTask,
        target: str,
        engagement_id: str = "",
    ) -> list[str]:
        """Resolve placeholder strings in a ToolTask's args_template.

        Supported placeholders:
          - ``{target}`` — the target URL
          - ``{targets}`` — comma-separated targets (same as target for single-target)
          - ``{engagement_id}`` — the engagement UUID

        Args:
            task: The ToolTask whose args_template to resolve.
            target: The target URL to substitute.
            engagement_id: The engagement ID to substitute.

        Returns:
            Resolved argument list ready for tool execution.
        """
        return [
            arg.replace("{target}", target)
               .replace("{targets}", target)
               .replace("{engagement_id}", engagement_id)
            for arg in task.args_template
        ]

    def should_continue(
        self,
        plan: WorkflowPlan,
        phase_results: list[dict],
        hypotheses: list[dict] | None = None,
        budget_remaining: dict | None = None,
        total_expected: int | None = None,
    ) -> bool:
        """Determine whether the assessment should continue to the next phase.

        Called after each phase completes. Returns False if:
        - The current phase produced zero findings (fruitless path)
        - Budget is exhausted (time or phase limit reached)
        - All planned phases have been executed

        Returns True if:
        - There are pending hypothesis-driven phases (hypotheses exist)
        - Budget allows continued execution
        - There are unexecuted phases in the plan

        Args:
            plan: The current WorkflowPlan.
            phase_results: List of phase result dicts from completed phases.
                Each should have: phase, status, findings_count.
            hypotheses: Optional list of active hypotheses with suggested_tools.
            budget_remaining: Optional dict with remaining_budget_seconds and
                remaining_phases.
            total_expected: Optional number of phases the caller intends to
                run. Defaults to the plan's queue length. Pass it when
                ``phase_results`` counts caller-side phases (e.g. CLI phases)
                rather than plan phases, so completion is measured against the
                right denominator.

        Returns:
            True if the assessment should continue, False if it should stop.
        """
        # Check 1: No plan -> cannot continue
        if not plan or not plan.phases:
            return False

        # Check 2: All planned phases already executed. The denominator is
        # the queue that was actually scheduled (or the caller's expected
        # count), never the registry size.
        executed_count = len(phase_results)
        expected = total_expected if total_expected is not None else len(plan.phases)
        if executed_count >= max(expected, 1):
            return False

        # Check 3: Budget exhaustion
        if budget_remaining:
            remaining_sec = budget_remaining.get("remaining_budget_seconds", None)
            if remaining_sec is not None and remaining_sec <= 0:
                return False
            remaining_phases = budget_remaining.get("remaining_phases", None)
            if remaining_phases is not None and remaining_phases <= 0:
                return False

        # Check 4: Zero-finding detection
        if phase_results:
            last_result = phase_results[-1]
            last_findings = last_result.get("findings_count", 0)

            if last_findings == 0:
                has_pending_hypotheses = bool(hypotheses and len(hypotheses) > 0)
                if not has_pending_hypotheses:
                    return False

            # Last 2 consecutive phases with zero findings = hard stop
            if len(phase_results) >= 2:
                second_last = phase_results[-2]
                if (
                    last_findings == 0
                    and second_last.get("findings_count", 0) == 0
                ):
                    return False

        # Default: continue
        return True

    def update_plan_from_results(
        self,
        plan: WorkflowPlan,
        completed_phase_name: str,
        findings: list[dict],
    ) -> WorkflowPlan:
        """Update a plan based on findings from a completed phase.

        If a completed phase produced findings, its ``triggers`` phases are
        activated (added to the plan if not already there) with their tools
        populated from the original phase definitions. This enables dynamic
        phase chaining based on actual results rather than just initial
        recon signals.

        Args:
            plan: The current WorkflowPlan to update.
            completed_phase_name: Name of the phase that just completed.
            findings: Findings produced by the completed phase.

        Returns:
            Updated WorkflowPlan with any newly triggered phases added.
        """
        if not findings:
            return plan  # No results -> no trigger activation

        # Build lookup from original phase definitions for tool generation
        def_map = {p.name: p for p in self.phase_defs}
        existing_names = {p.name for p in plan.phases}

        completed = next(
            (p for p in plan.phases if p.name == completed_phase_name),
            None,
        )
        if completed is not None:
            trigger_names = list(completed.triggers)
        else:
            # The completed phase was never in the adaptive queue (e.g. the
            # baseline "scan" job, which runs in the scan pipeline rather
            # than as a plan phase). Fall back to the registry definition so
            # its triggers can still fire.
            reg_def = def_map.get(completed_phase_name)
            trigger_names = list(reg_def.triggers) if reg_def else []
        if not trigger_names:
            return plan

        new_phases: list[TestingPhase] = []

        # Create properly populated triggered phases
        for trigger_name in trigger_names:
            if trigger_name not in existing_names:
                phase_def = def_map.get(trigger_name)
                if phase_def is None:
                    logger.warning(
                        "[AdaptivePlanner] Trigger '%s' not found in phase definitions",
                        trigger_name,
                    )
                    continue

                # Call tools_fn with the original recon_context stored on plan
                tools = phase_def.tools_fn(self._last_recon_context) if self._last_recon_context else []

                valid_triggers = [t for t in phase_def.triggers if t in def_map]
                # Only depend on phases that are actually part of this plan.
                # The completed phase may be a baseline job outside the
                # adaptive queue (e.g. "scan"); depending on a name the
                # executor has no status for would make it skip the new phase
                # forever as blocked. Definition dependencies are kept when
                # they exist in the plan, and the triggering phase is added
                # when it is itself a plan phase.
                planned_names = existing_names | {p.name for p in new_phases}
                depends_on: list[str] = []
                if completed is not None:
                    depends_on.append(completed_phase_name)
                for dep in phase_def.depends_on:
                    if dep != trigger_name and dep in planned_names and dep not in depends_on:
                        depends_on.append(dep)
                next_order = (
                    completed.order + 5
                    if completed is not None
                    else max((p.order for p in plan.phases), default=0) + 5
                )
                triggered = TestingPhase(
                    name=trigger_name,
                    description=f"Follow-up from {completed_phase_name} (triggered by findings)",
                    activation_reason=f"triggered by findings in '{completed_phase_name}'",
                    order=next_order,
                    tools=tools,
                    triggers=valid_triggers,
                    depends_on=depends_on,
                )
                new_phases.append(triggered)
                logger.info(
                    "[AdaptivePlanner] Dynamic trigger: phase '%s' activated "
                    "by findings from '%s' (%d tools)",
                    trigger_name,
                    completed_phase_name,
                    len(tools),
                )

        if new_phases:
            plan.phases.extend(new_phases)
            plan.activated_phases = len(plan.phases)
            plan.total_phases = len(plan.phases)
            plan.phases = self._order_phases(plan.phases)
            plan.summary += f"; triggered: {', '.join(p.name for p in new_phases)}"

        return plan

    @staticmethod
    def apply_duplicate_decisions(plan: WorkflowPlan, decisions) -> WorkflowPlan:
        """Annotate planned tasks with the Phase 7 duplicate-work verdict.

        The gate is advisory: it never removes a task, never authorizes one and
        never overrides scope or policy. A duplicate is marked so the planner
        and the operator can see it; an unverified prior attempt stays admitted
        and can be retested.
        """
        by_index = {decision.step.index: decision for decision in decisions}
        index = 0
        for phase in plan.phases:
            for task in phase.tools:
                decision = by_index.get(index)
                index += 1
                if decision is None:
                    continue
                task.admitted = not decision.duplicate
                task.duplicate_reason = decision.reason if decision.duplicate else ""
                task.duplicate_of = (
                    decision.existing.source
                    if decision.duplicate and decision.existing is not None
                    else ""
                )
        return plan

    @staticmethod
    def deduplicate_tools(plan: WorkflowPlan) -> WorkflowPlan:
        """Deduplicate tool+tag combinations across phases within a plan.

        Two tasks are duplicates only when they invoke the same tool with the
        same canonical argument list — the same tool name with different flags,
        severities or targets is different work and is preserved. Of the
        duplicates, the highest-priority occurrence (lowest ``priority``
        number, first-seen wins ties) is kept.

        Args:
            plan: The WorkflowPlan to deduplicate.

        Returns:
            Plan with duplicate tool invocations removed.
            The highest-priority occurrence is kept.
        """
        if not plan.phases:
            return plan

        seen_tasks: dict[str, ToolTask] = {}  # key = "tool_name:tags_string"
        deduped_phases: list[TestingPhase] = []

        for phase in plan.phases:
            deduped_tools: list[ToolTask] = []
            for task in phase.tools:
                # Build a dedup key: tool_name + full canonical args.
                # Truncating to one flag (e.g. -tags) discarded different
                # work such as different severities or exclusions.
                dedup_key = f"{task.tool_name}:{chr(0).join(task.args_template)}"

                if dedup_key not in seen_tasks:
                    seen_tasks[dedup_key] = task
                    deduped_tools.append(task)
                elif task.priority < seen_tasks[dedup_key].priority:
                    # Same invocation, higher priority: replace the kept
                    # occurrence in whichever phase held it. The phase
                    # currently being built is not yet in ``deduped_phases``,
                    # so an in-phase duplicate must be replaced in
                    # ``deduped_tools`` too.
                    old = seen_tasks[dedup_key]
                    seen_tasks[dedup_key] = task
                    replaced = False
                    for prev_phase in deduped_phases:
                        for i, prev_task in enumerate(prev_phase.tools):
                            if prev_task is old:
                                prev_phase.tools[i] = task
                                replaced = True
                                break
                        if replaced:
                            break
                    if not replaced:
                        for i, prev_task in enumerate(deduped_tools):
                            if prev_task is old:
                                deduped_tools[i] = task
                                break
            phase.tools = deduped_tools
            deduped_phases.append(phase)

        plan.phases = deduped_phases
        return plan

    def apply_hypotheses_to_plan(
        self,
        plan: WorkflowPlan,
        hypotheses: list[dict],
    ) -> WorkflowPlan:
        """Apply hypotheses to the plan — annotate existing phases AND activate new ones.

        Two-phase approach:

        **Phase 1 — Annotate existing phases:**
        Examines each hypothesis's ``suggested_tools`` to find phases whose
        tool names overlap with hypothesis tools, then appends a note to those
        phases' ``activation_reason``. This makes the plan reflect predicted
        attack vectors in the LLM agent context.

        **Phase 2 — Activate new phases:**
        Uses the hypothesis-planning bridge's ``update_plan_from_hypotheses()``
        to activate new TestingPhase instances based on tool, CWE, and
        description keyword mappings. This extends the plan with phases that
        the initial recon signal analysis didn't trigger.

        Args:
            plan: The current WorkflowPlan to update.
            hypotheses: List of hypothesis dicts from HypothesisEngine.
                Each dict should have ``suggested_tools`` (list[str]),
                ``confidence`` (float 0-1), ``root_cause_key`` (str),
                and ``description`` (str).

        Returns:
            Updated WorkflowPlan with hypothesis-driven markers on phases
            and any newly activated phases.
        """
        if not plan or not hypotheses:
            return plan

        # ── Phase 1: Annotate existing phases ──
        hypothesis_tools: set[str] = set()
        for h in hypotheses:
            suggested = h.get("suggested_tools", [])
            if isinstance(suggested, list):
                hypothesis_tools.update(suggested)

        if hypothesis_tools:
            for phase in plan.phases:
                phase_tool_names = {t.tool_name for t in phase.tools}
                if phase_tool_names & hypothesis_tools and not phase.activation_reason.endswith(" (hypothesis-driven)"):
                    phase.activation_reason += " (hypothesis-driven)"

            logger.info(
                "[AdaptivePlanner] apply_hypotheses_to_plan: %d hypothesis tool(s) "
                "matched against %d active phase(s)",
                len(hypothesis_tools),
                len(plan.phases),
            )

        # ── Phase 2: Activate new phases ──
        try:
            from orchestrator_pkg.planning.hypothesis_planning_bridge import (
                update_plan_from_hypotheses as _bridge_update,
            )

            old_count = len(plan.phases)
            _bridge_update(plan, hypotheses)
            new_count = len(plan.phases)
            activated = new_count - old_count
            if activated > 0:
                new_names = [p.name for p in plan.phases[old_count:]]
                logger.info(
                    "[AdaptivePlanner] apply_hypotheses_to_plan: activated %d new "
                    "hypothesis-driven phase(s): %s",
                    activated,
                    ", ".join(new_names),
                )
        except ImportError:
            logger.debug(
                "[AdaptivePlanner] hypothesis-planning bridge not available — "
                "skipping new phase activation"
            )
        except Exception as exc:
            logger.debug(
                "[AdaptivePlanner] hypothesis-planning bridge failed (non-fatal): %s",
                exc,
            )

        return plan

    def get_plan_summary(self, plan: WorkflowPlan) -> dict:
        """Return a JSON-serializable summary of the plan for metrics/observability.

        Args:
            plan: The WorkflowPlan to summarize.

        Returns:
            Dict with plan metadata.
        """
        return {
            "target_url": plan.target_url,
            "total_phases": plan.total_phases,
            "activated_phases": plan.activated_phases,
            "phases": [
                {
                    "name": p.name,
                    "order": p.order,
                    "reason": p.activation_reason,
                    "tools": [t.tool_name for t in p.tools],
                    "triggers": p.triggers,
                }
                for p in plan.phases
            ],
            "skipped": plan.skipped_phases,
            "summary": plan.summary,
        }
