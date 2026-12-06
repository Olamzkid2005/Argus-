"""Normalised coverage evidence.

The coverage engine never queries the database itself. It receives an immutable
:class:`CoverageEvidence` built by ``security_coverage.repository`` from rows
Argus already persists:

* ``tool_metrics`` — one row per recorded tool execution;
* ``findings`` — the finding and the evidence object stored with it;
* ``verification_results`` — one row per verification attempt, with the
  evidence references and artifact paths it captured;
* ``coverage_objective_states`` — explicit operator declarations
  (planned / blocked / not-applicable / inconclusive) added by migration 049.

Keeping the engine independent of SQL makes every coverage rule testable from
fixture rows, and prevents a reporting path from reaching into a store that the
Phase 5 metrics contract already defines.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from models.finding_types import TYPE_TO_FAMILY

#: Annotation states an operator may persist. ``verified`` and ``executed`` are
#: deliberately absent: a declaration can never upgrade coverage, only explain
#: why an objective was not assessed.
ANNOTATION_STATES = frozenset({"planned", "blocked", "not_applicable", "inconclusive"})


@dataclass(frozen=True, slots=True)
class ToolExecution:
    """One recorded tool execution (a ``tool_metrics`` row)."""

    tool_name: str
    success: bool
    created_at: datetime | None = None
    duration_ms: int = 0


@dataclass(frozen=True, slots=True)
class FindingRecord:
    """One persisted finding, reduced to what coverage attribution needs."""

    id: str
    finding_type: str
    source_tool: str
    endpoint: str
    evidence_present: bool
    created_at: datetime | None = None

    @property
    def family(self) -> str:
        return TYPE_TO_FAMILY.get(self.finding_type.upper(), self.finding_type.upper())


@dataclass(frozen=True, slots=True)
class VerificationRecord:
    """One persisted verification attempt (a ``verification_results`` row)."""

    finding_id: str
    contract_id: str
    contract_version: str
    proof_status: str
    evidence_refs: tuple[str, ...] = ()
    artifact_paths: tuple[str, ...] = ()
    created_at: datetime | None = None

    @property
    def has_auditable_artifact(self) -> bool:
        """Whether the attempt captured something a reviewer can inspect.

        Proof status alone is not evidence: a ``reproduced`` row with no
        request/response/artifact reference cannot establish verification, so
        the engine refuses to count it.
        """
        return bool(self.evidence_refs or self.artifact_paths)


@dataclass(frozen=True, slots=True)
class CoverageAnnotation:
    """An explicit operator declaration about one objective."""

    objective_id: str
    state: str
    reason: str
    taxonomy_version: str
    evidence_refs: tuple[str, ...] = ()
    recorded_by: str = ""
    recorded_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.state not in ANNOTATION_STATES:
            raise ValueError(
                f"annotation state {self.state!r} is not one of "
                f"{sorted(ANNOTATION_STATES)}"
            )
        if not self.reason.strip():
            raise ValueError("an annotation requires a non-empty reason")


@dataclass(frozen=True, slots=True)
class CoverageEvidence:
    """Everything one coverage evaluation is allowed to know."""

    engagement_id: str
    target: str = ""
    target_kinds: tuple[str, ...] = ("web",)
    run_id: str = ""
    tool_executions: tuple[ToolExecution, ...] = ()
    findings: tuple[FindingRecord, ...] = ()
    verifications: tuple[VerificationRecord, ...] = ()
    annotations: tuple[CoverageAnnotation, ...] = ()
    limitations: tuple[str, ...] = field(default_factory=tuple)

    def annotation_for(self, objective_id: str) -> CoverageAnnotation | None:
        matches = [a for a in self.annotations if a.objective_id == objective_id]
        return matches[-1] if matches else None
