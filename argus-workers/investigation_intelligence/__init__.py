"""Autonomous investigation planning and attack-path intelligence.

This package contains the domain layer for:

* first-class investigation objectives (contracts, lifecycle, completion),
* dependency-aware plan validation and objective scheduling,
* evidence-backed typed infrastructure relationships,
* candidate attack-path discovery, feasibility and prioritization,
* path-to-objective generation and commander replanning.

Persistence lives in :mod:`database.investigation_repository`. The package is
pure Python and has no database imports so its rules can be tested directly.
"""

from __future__ import annotations

from investigation_intelligence.contracts import (
    CompletionVerdict,
    InvalidStateTransition,
    ObjectiveContract,
    ObjectiveContractError,
    ObjectiveStatus,
    ObjectiveType,
    PrerequisiteResult,
    evaluate_completion_contract,
    evaluate_prerequisites,
    validate_objective_dag,
    validate_transition,
)

__all__ = [
    "CompletionVerdict",
    "InvalidStateTransition",
    "ObjectiveContract",
    "ObjectiveContractError",
    "ObjectiveStatus",
    "ObjectiveType",
    "PrerequisiteResult",
    "evaluate_completion_contract",
    "evaluate_prerequisites",
    "validate_objective_dag",
    "validate_transition",
]
