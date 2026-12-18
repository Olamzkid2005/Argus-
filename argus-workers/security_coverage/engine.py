"""Deterministic, evidence-based coverage evaluation.

The engine folds persisted evidence into one record per objective. It has no
access to an LLM, no clock and no database: the same :class:`CoverageEvidence`
always produces the same :class:`CoverageResult`.

Four concepts are kept separate, because collapsing them is how security
reporting lies:

capability availability
    Derived from the reviewed mappings and the tool registry. Says what Argus
    *could* test. A registered tool is not evidence that anything ran.

execution
    Derived from ``tool_metrics`` rows. A successful execution proves a tool
    completed, not that the objective was satisfied.

evidence-backed
    Requires every declared evidence kind for the objective — at minimum the
    execution itself, and where the taxonomy asks for it a persisted finding
    with evidence or a verification attempt with an auditable artifact.

verified
    Requires a persisted ``verification_results`` row with ``reproduced`` and a
    request/response/artifact reference that matches the objective's declared
    contract category. A claim in a finding status is never folded in.

Annotations (``planned``/``blocked``/``not_applicable``/``inconclusive``) can
only explain why something was not assessed. They cannot raise a state, and
they cannot create evidence.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from security_coverage.capabilities import (
    RELATIONSHIP_RANK,
    Availability,
    CapabilityMap,
    ToolRegistry,
    evaluate_availability,
)
from security_coverage.evidence import (
    CoverageAnnotation,
    CoverageEvidence,
    FindingRecord,
    VerificationRecord,
)
from security_coverage.taxonomy import Objective, Taxonomy

# Execution states. These describe what happened, not what was installed.
NOT_STARTED = "not_started"
PLANNED = "planned"
ATTEMPTED = "attempted"
EXECUTED = "executed"
PARTIALLY_COMPLETED = "partially_completed"
VERIFIED = "verified"
BLOCKED = "blocked"
FAILED = "failed"
INCONCLUSIVE = "inconclusive"
NOT_APPLICABLE = "not_applicable"

EXECUTION_STATES = frozenset(
    {
        NOT_STARTED,
        PLANNED,
        ATTEMPTED,
        EXECUTED,
        PARTIALLY_COMPLETED,
        VERIFIED,
        BLOCKED,
        FAILED,
        INCONCLUSIVE,
        NOT_APPLICABLE,
    }
)

# Permitted transitions in a single assessment timeline. The engine derives a
# final state from evidence rather than mutating a stored one, but the
# transitions document what an operator may record as an annotation and what a
# later evaluation is allowed to override.
#   not_started -> planned | attempted | failed | blocked | not_applicable
#   planned     -> attempted | failed | not_applicable
#   attempted   -> failed | executed | partially_completed | inconclusive
#   failed      -> attempted | blocked | inconclusive
#   executed    -> partially_completed | verified | inconclusive
#   partially_completed -> verified | inconclusive
#   verified    -> (terminal; a later failed attempt does not revoke a proof)
#   blocked     -> attempted (new evidence) | not_applicable
#   inconclusive-> verified (new proof) | not_applicable
#   not_applicable -> (terminal unless an operator records a new annotation)
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    NOT_STARTED: frozenset({PLANNED, ATTEMPTED, FAILED, BLOCKED, NOT_APPLICABLE}),
    PLANNED: frozenset({ATTEMPTED, FAILED, NOT_APPLICABLE}),
    ATTEMPTED: frozenset({FAILED, EXECUTED, PARTIALLY_COMPLETED, INCONCLUSIVE}),
    FAILED: frozenset({ATTEMPTED, BLOCKED, INCONCLUSIVE}),
    EXECUTED: frozenset({PARTIALLY_COMPLETED, VERIFIED, INCONCLUSIVE}),
    PARTIALLY_COMPLETED: frozenset({VERIFIED, INCONCLUSIVE}),
    VERIFIED: frozenset(),
    BLOCKED: frozenset({ATTEMPTED, NOT_APPLICABLE}),
    INCONCLUSIVE: frozenset({VERIFIED, NOT_APPLICABLE}),
    NOT_APPLICABLE: frozenset(),
}

REASON_NOT_APPLICABLE = "objective_not_applicable_to_target"
REASON_NO_EXECUTION = "no_execution_recorded"
REASON_ALL_FAILED = "all_executions_failed"
REASON_PREREQ_ONLY = "prerequisite_only_execution"
REASON_MISSING_EVIDENCE = "missing_required_evidence"
REASON_PARTIAL_EVIDENCE = "partial_required_evidence"
REASON_NO_VERIFICATION_CONTRACT = "no_verification_contract_declared"
REASON_CONTRACT_NOT_PERSISTED = "verification_contract_not_persisted_by_python_ledger"
REASON_VERIFICATION_PENDING = "no_reproduced_verification_attempt"
REASON_UNKNOWN_CONTRACT = "verification_contract_unknown"
REASON_FINDING_UNKNOWN = "verification_finding_not_persisted"

ContractCategoryResolver = Callable[[str], str | None]


def default_contract_category(contract_id: str) -> str | None:
    """Resolve a contract id to its catalogue category, if it exists."""
    try:
        from tools.verification.contracts import contract_by_id
    except Exception:  # noqa: BLE001 - a missing catalogue is reported as unknown
        return None
    try:
        contract = contract_by_id(contract_id)
    except Exception:  # noqa: BLE001
        return None
    return contract.category if contract else None


def default_python_contract_categories() -> frozenset[str]:
    """Contract categories the Python verification ledger can actually persist.

    Python contracts are written by ``VerificationAgent._persist_result`` and
    TypeScript browser contracts by the browser proof submission path into the
    same ``verification_results`` store, so both implementations count.
    """
    try:
        from tools.verification.contracts import contracts
    except Exception:  # noqa: BLE001
        return frozenset()
    try:
        return frozenset(contract.category for contract in contracts())
    except Exception:  # noqa: BLE001
        return frozenset()


@dataclass(frozen=True, slots=True)
class CoverageRecord:
    """One objective's coverage for one assessment scope."""

    objective_id: str
    name: str
    domain_id: str
    category_id: str
    status: str
    applies_to: tuple[str, ...]
    applicable: bool
    in_scope: bool
    availability_state: str
    availability_reasons: tuple[str, ...]
    execution_state: str
    attempted: bool
    completed: bool
    evidence_backed: bool
    verified: bool
    reasons: tuple[str, ...]
    executions_attempted: int
    executions_succeeded: int
    findings_matched: int
    verifications_matched: int
    verifications_reproduced: int
    verifications_negative: int
    evidence_refs: tuple[str, ...]
    artifact_refs: tuple[str, ...]
    finding_ids: tuple[str, ...]
    mapped_tools: tuple[str, ...]
    annotation_state: str | None
    annotation_reason: str | None
    verification_persistence: str


@dataclass(frozen=True, slots=True)
class UnattributedVerification:
    finding_id: str
    contract_id: str
    proof_status: str
    reason: str


@dataclass(frozen=True, slots=True)
class CoverageResult:
    taxonomy_version: str
    engagement_id: str
    run_id: str
    target: str
    target_kinds: tuple[str, ...]
    records: tuple[CoverageRecord, ...]
    unattributed_verifications: tuple[UnattributedVerification, ...]
    limitations: tuple[str, ...]

    def by_id(self, objective_id: str) -> CoverageRecord | None:
        for record in self.records:
            if record.objective_id == objective_id:
                return record
        return None


@dataclass(frozen=True, slots=True)
class _Stats:
    attempts: int = 0
    successes: int = 0
    objective_successes: int = 0
    supporting_successes: int = 0
    findings: tuple[FindingRecord, ...] = ()
    verifications: tuple[VerificationRecord, ...] = ()
    reproduced: tuple[VerificationRecord, ...] = ()
    negative: tuple[VerificationRecord, ...] = ()
    mapped_tools: tuple[str, ...] = ()


def _mapped_tools(
    objective: Objective,
    *,
    mappings: CapabilityMap,
    registry: ToolRegistry,
    target_kinds: tuple[str, ...],
) -> dict[str, str]:
    """Map tool name -> highest relationship rank for one objective."""
    result: dict[str, str] = {}
    for contribution in mappings.for_objective(objective.id):
        if target_kinds and not set(contribution.target_kinds) & set(target_kinds):
            continue
        candidates = (
            contribution.tools
            if contribution.tools
            else registry.tools_for_capability(contribution.capability)
        )
        for tool_name in candidates:
            current = result.get(tool_name)
            if current is None or RELATIONSHIP_RANK[contribution.relationship] > (
                RELATIONSHIP_RANK[current]
            ):
                result[tool_name] = contribution.relationship
    return result


def _attach_verifications(
    *,
    taxonomy: Taxonomy,
    findings_by_id: dict[str, FindingRecord],
    verifications: Iterable[VerificationRecord],
    resolver: ContractCategoryResolver,
    limitations: list[str],
) -> tuple[dict[str, list[VerificationRecord]], list[UnattributedVerification]]:
    attached: dict[str, list[VerificationRecord]] = {}
    unattributed: list[UnattributedVerification] = []
    seen: set[tuple[str, str, str, str, object, object]] = set()

    for verification in verifications:
        key = (
            verification.finding_id,
            verification.contract_id,
            verification.contract_version,
            verification.proof_status,
            verification.evidence_refs,
            verification.artifact_paths,
        )
        if key in seen:
            # Duplicate rows are one attempt, not two. Coverage is a set of
            # facts, so a repeated event must not inflate any count.
            continue
        seen.add(key)

        category = resolver(verification.contract_id)
        if category is None:
            unattributed.append(
                UnattributedVerification(
                    verification.finding_id,
                    verification.contract_id,
                    verification.proof_status,
                    REASON_UNKNOWN_CONTRACT,
                )
            )
            continue

        finding = findings_by_id.get(verification.finding_id)
        if finding is None:
            unattributed.append(
                UnattributedVerification(
                    verification.finding_id,
                    verification.contract_id,
                    verification.proof_status,
                    REASON_FINDING_UNKNOWN,
                )
            )
            continue

        matched = False
        for objective in taxonomy.active_objectives():
            if category not in objective.verification_categories:
                continue
            if not objective.matches_finding(
                finding_type=finding.finding_type,
                family=finding.family,
                source_tool=finding.source_tool,
            ):
                continue
            attached.setdefault(objective.id, []).append(verification)
            matched = True
        if not matched:
            unattributed.append(
                UnattributedVerification(
                    verification.finding_id,
                    verification.contract_id,
                    verification.proof_status,
                    "verification_not_attributable_to_objective",
                )
            )

    if unattributed:
        limitations.append(
            f"{len(unattributed)} verification row(s) could not be attributed to "
            "a taxonomy objective; they are excluded rather than guessed"
        )
    return attached, unattributed


def _evidence_status(
    objective: Objective, stats: _Stats
) -> tuple[bool, bool, tuple[str, ...]]:
    """Return (all_required_satisfied, any_required_satisfied, reasons)."""
    required = objective.required_evidence
    if not required:
        return True, True, ()

    satisfied: set[str] = set()
    reasons: list[str] = []

    if "execution" in required and stats.objective_successes > 0:
        satisfied.add("execution")
    if "finding" in required and any(
        finding.evidence_present for finding in stats.findings
    ):
        satisfied.add("finding")
    if "verification" in required and any(
        v.has_auditable_artifact for v in stats.reproduced
    ):
        satisfied.add("verification")

    missing = [kind for kind in required if kind not in satisfied]
    for kind in missing:
        reasons.append(f"{REASON_MISSING_EVIDENCE}:{kind}")
    return not missing, bool(satisfied), tuple(reasons)


def _verification_persistence(
    objective: Objective, python_categories: frozenset[str]
) -> tuple[str, tuple[str, ...]]:
    requires_verification = "verification" in objective.required_evidence
    if not objective.verification_categories:
        return "not_declared", ((REASON_NO_VERIFICATION_CONTRACT,) if requires_verification else ())
    supported = set(objective.verification_categories) & python_categories
    if not supported:
        return "not_persisted", ((REASON_CONTRACT_NOT_PERSISTED,) if requires_verification else ())
    if len(supported) < len(objective.verification_categories):
        return "mixed", ()
    return "persisted", ()


def evaluate_coverage(
    *,
    taxonomy: Taxonomy,
    mappings: CapabilityMap,
    registry: ToolRegistry,
    evidence: CoverageEvidence,
    contract_category: ContractCategoryResolver | None = None,
    python_contract_categories: frozenset[str] | None = None,
) -> CoverageResult:
    """Evaluate every active objective for one evidence snapshot."""
    resolver = contract_category or default_contract_category
    python_categories = (
        python_contract_categories
        if python_contract_categories is not None
        else default_python_contract_categories()
    )
    limitations: list[str] = list(evidence.limitations)

    target_kinds = tuple(dict.fromkeys(evidence.target_kinds))
    findings_by_id = {finding.id: finding for finding in evidence.findings}
    attached, unattributed = _attach_verifications(
        taxonomy=taxonomy,
        findings_by_id=findings_by_id,
        verifications=evidence.verifications,
        resolver=resolver,
        limitations=limitations,
    )

    executions = tuple(evidence.tool_executions)
    records: list[CoverageRecord] = []

    # An annotation written against another taxonomy release is not applied:
    # objective ids are stable, but the meaning of "planned"/"blocked" for that
    # release may differ. The record says so instead of silently honouring it.
    annotations: dict[str, CoverageAnnotation] = {}
    stale_annotation_ids: set[str] = set()
    for annotation in evidence.annotations:
        if annotation.taxonomy_version == taxonomy.version:
            annotations[annotation.objective_id] = annotation
        else:
            stale_annotation_ids.add(annotation.objective_id)

    for objective in taxonomy.active_objectives():
        applicable = bool(set(objective.applies_to) & set(target_kinds))
        availability: Availability = evaluate_availability(
            objective, registry=registry, mappings=mappings
        )
        annotation = annotations.get(objective.id)

        if not applicable:
            records.append(
                _inapplicable_record(
                    objective=objective,
                    availability=availability,
                    annotation=annotation,
                )
            )
            continue

        tool_relationships = _mapped_tools(
            objective,
            mappings=mappings,
            registry=registry,
            target_kinds=target_kinds,
        )
        normalized_tools = {name.lower(): rel for name, rel in tool_relationships.items()}
        matched_executions = [
            execution
            for execution in executions
            if execution.tool_name.lower() in normalized_tools
        ]
        successes = [execution for execution in matched_executions if execution.success]
        objective_successes = [
            execution
            for execution in successes
            if normalized_tools[execution.tool_name.lower()] in {"primary", "contributing"}
        ]
        supporting_successes = [
            execution
            for execution in successes
            if normalized_tools[execution.tool_name.lower()] == "supporting"
        ]

        matched_findings = tuple(
            finding
            for finding in evidence.findings
            if objective.matches_finding(
                finding_type=finding.finding_type,
                family=finding.family,
                source_tool=finding.source_tool,
            )
        )
        matched_verifications = tuple(attached.get(objective.id, ()))
        reproduced = tuple(
            v for v in matched_verifications if v.proof_status == "reproduced"
        )
        negative = tuple(
            v for v in matched_verifications if v.proof_status == "not_reproduced"
        )

        stats = _Stats(
            attempts=len(matched_executions),
            successes=len(successes),
            objective_successes=len(objective_successes),
            supporting_successes=len(supporting_successes),
            findings=matched_findings,
            verifications=matched_verifications,
            reproduced=reproduced,
            negative=negative,
            mapped_tools=tuple(sorted(tool_relationships)),
        )

        persistence, persistence_reasons = _verification_persistence(
            objective, python_categories
        )
        verified = any(v.has_auditable_artifact for v in reproduced)
        evidence_satisfied, any_evidence, evidence_reasons = _evidence_status(
            objective, stats
        )

        state, reasons = _resolve_state(
            objective=objective,
            annotation=annotation,
            stats=stats,
            availability=availability,
            verified=verified,
            evidence_satisfied=evidence_satisfied,
        )
        if objective.id in stale_annotation_ids:
            reasons = (*reasons, "stale_taxonomy_annotation_ignored")
        combined_reasons: list[str] = []
        if not verified:
            combined_reasons.extend(persistence_reasons)
        combined_reasons.extend(evidence_reasons)
        combined_reasons.extend(reasons)

        records.append(
            CoverageRecord(
                objective_id=objective.id,
                name=objective.name,
                domain_id=objective.domain_id,
                category_id=objective.category_id,
                status=objective.status,
                applies_to=objective.applies_to,
                applicable=True,
                in_scope=not (annotation and annotation.state == "not_applicable"),
                availability_state=availability.state,
                availability_reasons=availability.reasons,
                execution_state=state,
                attempted=bool(stats.attempts or matched_verifications),
                completed=stats.objective_successes > 0,
                evidence_backed=evidence_satisfied and any_evidence,
                verified=verified,
                reasons=tuple(dict.fromkeys(combined_reasons)),
                executions_attempted=stats.attempts,
                executions_succeeded=stats.successes,
                findings_matched=len(matched_findings),
                verifications_matched=len(matched_verifications),
                verifications_reproduced=len(reproduced),
                verifications_negative=len(negative),
                evidence_refs=tuple(
                    dict.fromkeys(
                        ref for v in matched_verifications for ref in v.evidence_refs
                    )
                ),
                artifact_refs=tuple(
                    dict.fromkeys(
                        path for v in matched_verifications for path in v.artifact_paths
                    )
                ),
                finding_ids=tuple(finding.id for finding in matched_findings),
                mapped_tools=stats.mapped_tools,
                annotation_state=annotation.state if annotation else None,
                annotation_reason=annotation.reason if annotation else None,
                verification_persistence=persistence,
            )
        )

    return CoverageResult(
        taxonomy_version=taxonomy.version,
        engagement_id=evidence.engagement_id,
        run_id=evidence.run_id,
        target=evidence.target,
        target_kinds=target_kinds,
        records=tuple(records),
        unattributed_verifications=tuple(unattributed),
        limitations=tuple(dict.fromkeys(limitations)),
    )


def _inapplicable_record(
    *,
    objective: Objective,
    availability: Availability,
    annotation: CoverageAnnotation | None,
) -> CoverageRecord:
    return CoverageRecord(
        objective_id=objective.id,
        name=objective.name,
        domain_id=objective.domain_id,
        category_id=objective.category_id,
        status=objective.status,
        applies_to=objective.applies_to,
        applicable=False,
        in_scope=False,
        availability_state=availability.state,
        availability_reasons=availability.reasons,
        execution_state=NOT_APPLICABLE,
        attempted=False,
        completed=False,
        evidence_backed=False,
        verified=False,
        reasons=(
            REASON_NOT_APPLICABLE,
            *(("annotation:not_applicable",) if annotation else ()),
        ),
        executions_attempted=0,
        executions_succeeded=0,
        findings_matched=0,
        verifications_matched=0,
        verifications_reproduced=0,
        verifications_negative=0,
        evidence_refs=(),
        artifact_refs=(),
        finding_ids=(),
        mapped_tools=(),
        annotation_state=annotation.state if annotation else None,
        annotation_reason=annotation.reason if annotation else None,
        verification_persistence="not_declared",
    )


def _resolve_state(
    *,
    objective: Objective,
    annotation: CoverageAnnotation | None,
    stats: _Stats,
    availability: Availability,
    verified: bool,
    evidence_satisfied: bool,
) -> tuple[str, tuple[str, ...]]:
    """Fold one objective's evidence into a state. Pure and deterministic."""
    reasons: list[str] = []

    if annotation is not None and annotation.state == "not_applicable":
        return NOT_APPLICABLE, (
            f"annotation:not_applicable:{annotation.reason}",
        )

    if verified:
        # A persisted reproduction is the strongest fact available. It also
        # makes an earlier "blocked" annotation stale rather than permanent.
        if annotation is not None and annotation.state in {"blocked", "inconclusive"}:
            reasons.append(f"stale_annotation:{annotation.state}")
        return VERIFIED, tuple(reasons)

    if annotation is not None and annotation.state == "blocked":
        if stats.objective_successes > 0:
            reasons.append("stale_annotation:blocked")
        else:
            return BLOCKED, (f"annotation:blocked:{annotation.reason}",)

    if annotation is not None and annotation.state == "inconclusive":
        return INCONCLUSIVE, (f"annotation:inconclusive:{annotation.reason}",)

    if annotation is not None and annotation.state == "planned":
        if stats.attempts == 0 and not stats.findings and not stats.verifications:
            return PLANNED, (f"annotation:planned:{annotation.reason}",)
        reasons.append("stale_annotation:planned")

    if availability.state in {"planned", "unsupported"} and stats.attempts == 0:
        return NOT_STARTED, (f"capability_{availability.state}",)

    if stats.attempts == 0 and not stats.verifications:
        return NOT_STARTED, (REASON_NO_EXECUTION,)

    if stats.objective_successes == 0:
        if stats.attempts > 0:
            if stats.successes > 0 and stats.supporting_successes > 0:
                return ATTEMPTED, (REASON_PREREQ_ONLY,)
            return FAILED, (REASON_ALL_FAILED,)
        return ATTEMPTED, (REASON_NO_EXECUTION,)

    required = objective.required_evidence
    if evidence_satisfied:
        return EXECUTED, ()
    present = [
        kind
        for kind in required
        if (
            kind == "execution"
            and stats.objective_successes > 0
            or kind == "finding"
            and any(f.evidence_present for f in stats.findings)
            or kind == "verification"
            and any(v.has_auditable_artifact for v in stats.reproduced)
        )
    ]
    if present:
        missing = [kind for kind in required if kind not in present]
        return PARTIALLY_COMPLETED, tuple(
            f"{REASON_MISSING_EVIDENCE}:{kind}" for kind in missing
        )
    return EXECUTED, tuple(f"{REASON_MISSING_EVIDENCE}:{kind}" for kind in required)

