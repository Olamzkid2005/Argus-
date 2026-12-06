"""Argus Blitz — adaptive, LLM-directed multi-agent assessment.

``/blitz`` activates this package through the normal assessment lifecycle. The
phase supervisor asks the model how a phase should be executed, validates the
plan, runs the requested subagents independently (possibly across several
waves), validates their evidence, and hands a synthesised result back to the
main orchestrator.
"""

from .models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzPhaseResult,
    BlitzPlan,
    BlitzPlanError,
    BlitzToolExecution,
    UsageMeter,
    parse_plan,
)
from .planner import BlitzPlanner, PhaseContext
from .service import (
    blitz_cancelled,
    clear_blitz_cancel,
    request_blitz_cancel,
    run_blitz_phase,
)
from .supervisor import PhaseSupervisor
from .synthesis import synthesize

__all__ = [
    "BlitzAgentReport",
    "BlitzAgentSpec",
    "BlitzLimits",
    "BlitzPhaseResult",
    "BlitzPlan",
    "BlitzPlanError",
    "BlitzPlanner",
    "BlitzToolExecution",
    "UsageMeter",
    "PhaseContext",
    "PhaseSupervisor",
    "blitz_cancelled",
    "clear_blitz_cancel",
    "parse_plan",
    "request_blitz_cancel",
    "run_blitz_phase",
    "synthesize",
]
