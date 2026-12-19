"""Shared types for phase modules — avoids circular imports with adaptive_planner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Convenience type aliases for ReconContext-like objects
_ReconCtx = Any
_ActivationResult = tuple[bool, str]


@dataclass
class ToolTask:
    """A single tool execution within a testing phase.

    Attributes:
        tool_name: Name of the tool to run (must be registered in tool_definitions).
        description: Human-readable purpose of this tool execution.
        priority: Execution order within the phase (lower = earlier). Default 100.
        timeout: Max execution time in seconds. Default 180.
        args_template: Tool argument list with placeholder strings like ``{target}``,
                       ``{targets}``, ``{engagement_id}`` that get resolved at runtime.
        required: If True, phase failure marks this task as critical. Default False.
    """
    tool_name: str
    description: str = ""
    priority: int = 100
    timeout: int = 180
    args_template: list[str] = field(default_factory=list)
    required: bool = False
    #: Planning guidance from the Phase 7 duplicate-work gate. ``admitted``
    #: is not authorization: it says only that the step does not repeat
    #: completed work in the recorded history.
    admitted: bool = True
    duplicate_of: str = ""
    duplicate_reason: str = ""
    #: Optional task dependencies: qualified ``phase:tool``, bare tool names,
    #: or phase names that must complete before this task is eligible. Same
    #: phase ``phase:tool`` and bare tool names are ordered within the phase;
    #: cross-phase references and phase names are satisfied by phase ordering.
    depends_on: list[str] = field(default_factory=list)
    #: SPEC objective this task contributes evidence to (empty when generic).
    objective_id: str = ""
    #: Committed stage-plan item key this task executes (set for replan/ready-set plans).
    item_key: str = ""


def _has_min_recon(recon_context) -> bool:
    """Check if ReconContext is non-None and has basic data."""
    return recon_context is not None


def _get_tech_stack(recon_context) -> list[str]:
    """Safely extract tech_stack from ReconContext."""
    if recon_context and hasattr(recon_context, "tech_stack"):
        return recon_context.tech_stack or []
    return []


def _get_attr(recon_context, name: str, default=None):
    """Safely get an attribute from ReconContext."""
    if recon_context and hasattr(recon_context, name):
        return getattr(recon_context, name, default)
    return default


__all__ = [
    "ToolTask",
    "_ReconCtx",
    "_ActivationResult",
    "_has_min_recon",
    "_get_tech_stack",
    "_get_attr",
]
