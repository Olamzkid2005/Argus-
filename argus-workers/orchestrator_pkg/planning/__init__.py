"""
Adaptive Workflow Planner — dynamically chains testing phases based on recon signals.

The planner analyzes ReconContext signals to produce an ordered, dependency-aware
testing plan. Each phase activates only when relevant signals are present, and
results from early phases can trigger follow-up phases.

Usage:
    from orchestrator_pkg.planning import AdaptiveWorkflowPlanner, WorkflowPlan

    planner = AdaptiveWorkflowPlanner()
    plan = planner.build_plan(recon_context, engagement_id="eng-123")
    for phase in plan.phases:
        print(f"{phase.name}: {len(phase.tools)} tool(s)")
"""

from .adaptive_executor import (
    AdaptiveExecutionResult,
    AdaptivePlanExecutor,
    AdaptiveTaskOutcome,
    ToolUnavailableError,
)
from .adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from .engagement_intelligence import EngagementIntelligenceRuntime
from .llm_exploration_planner import (
    LLMExplorationPlanner,
    compare_proposals,
    llm_planner_shadow,
    resolve_exploration_planner,
)
from .spec_graph_activation import (
    DualGraphActivator,
    SpecActivation,
    SpecEvidenceTracker,
)
from .verification_replanning import (
    ReplanDecision,
    VerificationEvent,
    VerificationReplanController,
    classify_verification,
)

__all__ = [
    "DualGraphActivator",
    "EngagementIntelligenceRuntime",
    "LLMExplorationPlanner",
    "compare_proposals",
    "llm_planner_shadow",
    "resolve_exploration_planner",
    "ReplanDecision",
    "SpecActivation",
    "SpecEvidenceTracker",
    "VerificationEvent",
    "VerificationReplanController",
    "classify_verification",
    "AdaptiveExecutionResult",
    "AdaptivePlanExecutor",
    "AdaptiveTaskOutcome",
    "AdaptiveWorkflowPlanner",
    "ToolTask",
    "ToolUnavailableError",
    "TestingPhase",
    "WorkflowPlan",
]
