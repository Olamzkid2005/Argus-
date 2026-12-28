"""Turning an execution outcome into experience, without ever inventing proof.

The learner is the only writer of experience rows, and it decides what an
outcome *is* from the verifier's own record rather than from the caller's
description of it:

* an outcome that carries a reproduced proof, a catalogued contract, the
  verifier identity that ran it and at least one evidence reference becomes a
  verified experience;
* the same procedure verified again in a **new** environment becomes a new
  verified *instance* linked to the original, raising the independent
  environment count;
* a **changed** procedure becomes a new *variant* linked to its parent, with the
  differences recorded; the parent is kept and only gains a forward pointer;
* anything else (no proof, blocked, inconclusive, unsupported, a plain failure)
  is kept as diagnostic history that can make a matching success stale but can
  never delete or invalidate a success verified in another environment.

Idempotency: one logical submission is identified by
``(engagement, action, procedure digest)``. Verified experience uses the
persisted verification as its identity instead, so every path that observed the
same reproduction records it once. A replay returns the stored record.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from spec.models import (
    RECORD_KIND_DIAGNOSTIC,
    RECORD_KIND_EXPERIENCE,
    EnvironmentProfile,
    ExperienceRecord,
    ProcedureStep,
    ReusabilityProfile,
)
from spec.redaction import sanitize_record_fields

logger = logging.getLogger(__name__)

#: The proof status that means "a verifier independently reproduced this".
REPRODUCED = "reproduced"

#: Proof statuses of a verification that ran but established nothing. They are
#: not worth learning from: unlike a plain failure, there is no diagnosis in
#: them either. An absent status ("") is *not* here: that is a normal
#: attempted/failed execution, which is recorded as diagnostic history.
_TRIVIAL_OUTCOMES = frozenset({"inconclusive", "unsupported"})


@dataclass
class OutcomeSubmission:
    """What one executed action produced, as the agent loop reports it."""

    engagement_id: str
    action_id: str = ""
    category: str = ""
    objective: str = ""
    tool: str = ""
    tool_sequence: list[str] = field(default_factory=list)
    steps: list[ProcedureStep] = field(default_factory=list)
    rationale: str = ""
    expected_result: str = ""
    environment: EnvironmentProfile = field(default_factory=EnvironmentProfile)

    # The verifier's record, copied from the canonical verification path
    # unchanged (never from a tool's own nested metadata).
    proof_status: str = ""
    verification_contract_id: str = ""
    verification_contract_version: str = ""
    verifier_id: str = ""
    verifier_version: str = ""
    verification_timestamp: str = ""
    #: The authoritative ``verification_results.id`` of the persisted record
    #: this proof came from. Metadata without it is a claim, not experience.
    verification_result_id: str = ""
    #: The tool that produced the finding. The canonical gate refuses a
    #: non-verifier source unless the evidence carries the complete contract
    #: block, which is what stops a scanner's self-reported proof.
    source_tool: str = ""
    #: The engine's attestation that it contacted the real target. A None or
    #: False value is refused by the canonical provenance rule.
    real_http: bool | None = None
    evidence_refs: list[str] = field(default_factory=list)
    tool_execution_refs: list[str] = field(default_factory=list)
    verification_result: str = ""
    #: The engagement the persisted verification belongs to. It must equal
    #: ``engagement_id``: evidence from another engagement (even in the same
    #: tenant) is refused, never learned into this engagement.
    evidence_engagement_id: str = ""
    independently_verified: bool = False

    # What happened, in the caller's words (sanitized before storage).
    actual_result: str = ""
    state_change: str = ""
    error: str = ""
    environmental_differences: list[str] = field(default_factory=list)
    #: Set when the caller already knows this is a failure with a reason.
    failed: bool = False
    #: The stage of the recalled procedure this execution was following, when
    #: the caller can attribute it. Empty means "not attributed" and is not
    #: proof that the recalled procedure failed.
    failed_step_stage: str = ""
    #: Why it failed, at the level that decides whether it contradicts the
    #: procedure ("procedure_step", "blocked", "infrastructure", "unknown").
    #: Only a genuine procedure-step failure may stale an experience.
    failure_kind: str = ""


@dataclass
class LearningDecision:
    """What the learner did, for the caller and the operator."""

    recorded: bool
    reason: str
    record: ExperienceRecord | None = None
    relation: str = ""  # "new" | "instance" | "variant" | "diagnostic" | "duplicate"
    parent_id: str = ""

    def to_dict(self) -> dict:
        return {
            "recorded": self.recorded,
            "reason": self.reason,
            "relation": self.relation,
            "parent_id": self.parent_id,
            "experience_id": self.record.experience_id if self.record else "",
            "state": self.record.state if self.record else "",
        }


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def submission_key(submission: OutcomeSubmission, procedure_digest: str) -> str:
    """Stable identity of one logical learning submission."""
    material = "|".join(
        (
            str(submission.engagement_id or ""),
            str(submission.action_id or ""),
            procedure_digest,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def verification_submission_key(
    submission: OutcomeSubmission, tenant_id: str
) -> str:
    """Identity of one verified event, shared by every learning path.

    A persisted verification is the execution identity for verified
    experience. ReAct, deterministic MCP execution and the orchestrator can all
    observe the same result; this key makes their second submission a replay,
    not a second experience. The submitting engagement is part of the key: a
    verification belongs to the engagement that learned from it, and SPEC does
    not learn the same proof into another engagement.
    """
    material = "|".join(
        (
            str(tenant_id or ""),
            str(submission.engagement_id or ""),
            "verified",
            str(submission.verification_result_id or ""),
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _proof_is_verified(
    submission: OutcomeSubmission, *, tenant_id: str = ""
) -> tuple[bool, str]:
    """Whether the verifier record is a real, attributable reproduction.

    This is the one canonical rule for SPEC. It does not invent a second
    verification format: it judges the *same* evidence shape Argus's
    persistence gate judges (``database.verification_provenance``) and adds
    only the checks that an engagement-scoped experience needs on top:

    1. the proof status is ``reproduced`` and the evidence references are
       non-empty;
    2. the submission cites an authoritative ``verification_results.id`` --
       there is no metadata-only path to reusable experience;
    3. that persisted row is loaded and validated by
       :func:`spec.verification_authority.validate_record`: it belongs to the
       evidence engagement, records reproduced/supported/completed, attests a
       real target interaction, was authorized, and owns every cited artifact
       reference;
    4. the evidence carries the complete verifier-identity block and passes
       :func:`verifier_provenance_error` (contract exists, version matches,
       verifier identity and version match the contract, a reproduction
       oracle and captured evidence are recorded, and real HTTP is attested);
    5. the named contract is the one the verifier says it ran
       (:func:`check_contract_passed`);
    6. the verification belongs to the submitting engagement and this
       tenant's engagement.

    A nested ``verification`` dictionary from a tool result is *not* proof: it
    never contributes the contract block or the persisted id, so it fails
    before any of the checks above can accept it.
    """
    if str(submission.proof_status or "").strip().lower() != REPRODUCED:
        return False, (
            "no reproduced proof status: "
            f"{submission.proof_status or 'none'!r} is not verification"
        )
    if not submission.evidence_refs:
        return False, "the verification captured no evidence reference"

    # No persisted verification id, no reusable experience. A complete-looking
    # metadata bundle is a claim; only the row it names can make it experience.
    # The production verification path carries that id onto the promoted
    # finding, so a missing id means persistence did not happen (or the caller
    # assembled the bundle itself) and the submission fails closed.
    if not str(submission.verification_result_id or "").strip():
        return False, (
            "the submission cites no persisted verification result; "
            "metadata alone is not experience"
        )

    submitting_engagement = str(submission.engagement_id or "").strip()
    evidence_engagement = str(
        submission.evidence_engagement_id or submitting_engagement or ""
    ).strip()
    if evidence_engagement != submitting_engagement:
        return False, (
            "the verification evidence engagement differs from the submitting "
            "engagement; SPEC does not learn across engagements"
        )
    try:
        from spec.verification_authority import (
            load_verification_record,
            validate_record,
        )

        verification_record = load_verification_record(
            submission.verification_result_id
        )
    except Exception as exc:  # noqa: BLE001 - unresolved authority fails closed
        return False, f"no authoritative verification record: {exc}"

    # The persisted row is the authority: it must itself say the run was
    # reproduced, completed, supported, really contacted the target and was
    # authorized to do so. The submitted bundle cannot override any of that.
    record_error = validate_record(
        verification_record,
        engagement_id=evidence_engagement,
        tenant_id=tenant_id,
        proof_status=submission.proof_status,
        contract_id=submission.verification_contract_id,
        contract_version=submission.verification_contract_version,
        verifier_id=submission.verifier_id,
        verifier_version=submission.verifier_version,
        evidence_refs=list(submission.evidence_refs),
        verification_timestamp=submission.verification_timestamp,
    )
    if record_error is not None:
        return False, record_error

    evidence = {
        "proof_status": submission.proof_status,
        "proof_evidence_refs": list(submission.evidence_refs),
        "real_http": submission.real_http,
        "verification_contract_id": submission.verification_contract_id,
        "verification_contract_version": submission.verification_contract_version,
        "verifier_id": submission.verifier_id,
        "verifier_version": submission.verifier_version,
        "verification_timestamp": submission.verification_timestamp,
    }

    from database.verification_provenance import verifier_provenance_error

    # The finding's own source tool travels with the proof, so a scanner's
    # self-report is refused exactly as persistence refuses it. When the source
    # is unknown (""), the contract block below still has to be complete and
    # catalogue-consistent.
    provenance_error = verifier_provenance_error(
        evidence, source_tool=submission.source_tool or None
    )
    if provenance_error is not None:
        return False, f"verifier provenance is not canonical: {provenance_error}"

    try:
        from tools.verification.contracts import (
            check_contract_passed,
            contract_by_id,
        )

        contract = contract_by_id(submission.verification_contract_id)
    except Exception as exc:  # noqa: BLE001 - an unreadable catalogue is not a pass
        return False, f"the verification catalogue could not be read: {exc}"
    if contract is None:
        return False, (
            f"contract {submission.verification_contract_id!r} is not in the "
            "verification catalogue"
        )
    contract_error = check_contract_passed(
        contract,
        verifier_id=submission.verifier_id,
        verifier_version=submission.verifier_version,
        contract_version=submission.verification_contract_version,
    )
    if contract_error is not None:
        return False, contract_error

    if tenant_id:
        tenant_error = _tenant_owns_evidence(submission, tenant_id=tenant_id)
        if tenant_error is not None:
            return False, tenant_error
    return True, "independent reproduction with canonical contract provenance"


def _tenant_owns_evidence(submission: OutcomeSubmission, *, tenant_id: str) -> str | None:
    """Refuse a verification whose persisted result belongs to another tenant.

    Ownership is established authoritatively. An unresolved evidence
    engagement is a refusal, not an acceptable unknown: treating it as "no
    owner" would let a submission whose engagement cannot be found pass the
    comparison and become reusable evidence.
    """
    evidence_engagement = (
        submission.evidence_engagement_id or submission.engagement_id
    )
    if not str(evidence_engagement or "").strip():
        return "the verification does not name an evidence engagement"
    try:
        from spec.tenancy import resolve_engagement_tenant

        owner = resolve_engagement_tenant(evidence_engagement, require=True)
    except Exception as exc:  # noqa: BLE001 - unresolved ownership is a refusal
        # An unknown owner is not permission. Substituting the supplied tenant
        # (or the submitting engagement's tenant) would turn an unreadable
        # store into an authorization bypass at the learning boundary.
        return f"the verification's tenant could not be resolved: {exc}"
    if not owner:
        return "the verification evidence has no authoritative owning tenant"
    if owner != tenant_id:
        return (
            "the verification evidence belongs to a different tenant than "
            "the submitting engagement"
        )
    return None


def _record_from_submission(
    submission: OutcomeSubmission, *, verified: bool, reason: str
) -> ExperienceRecord:
    record = ExperienceRecord(
        record_kind=RECORD_KIND_EXPERIENCE if verified else RECORD_KIND_DIAGNOSTIC,
        category=submission.category,
        objective=submission.objective,
        tool_sequence=list(submission.tool_sequence)
        or ([submission.tool] if submission.tool else []),
        source_engagement_id=submission.engagement_id,
        evidence_engagement_id=(
            submission.evidence_engagement_id or submission.engagement_id
        ),
        environment=submission.environment,
        rationale=submission.rationale,
        steps=list(submission.steps),
        expected_result=submission.expected_result,
        actual_result=submission.actual_result,
        state_change=submission.state_change,
        verification_result=submission.verification_result,
        environmental_differences=list(submission.environmental_differences),
        error=submission.error,
        evidence_refs=list(submission.evidence_refs),
        verification_contract_id=submission.verification_contract_id,
        verification_contract_version=submission.verification_contract_version,
        verifier_id=submission.verifier_id,
        verifier_version=submission.verifier_version,
        proof_status=submission.proof_status,
        verification_result_id=submission.verification_result_id,
        tool_execution_refs=list(submission.tool_execution_refs),
    )
    if verified:
        now = _now_iso()
        record.state = "verified"
        record.outcome = "verified"
        record.independently_verified = True
        record.verified_at = now
        record.success_count = 1
        record.verified_environment_count = 1
        record.verified_environments = [record.environment_identity()]
        record.reusability = ReusabilityProfile(
            applicable_environments=[submission.environment.platform]
            if submission.environment.platform
            else [],
            required_prerequisites=list(submission.environment.prerequisites),
            applicability_confidence=0.5,
            last_verified_at=now,
        )
    else:
        record.state = "attempted"
        record.outcome = "unsuccessful" if submission.failed else "attempted"
        record.failure_count = 1
        record.independently_verified = False
        record.error = record.error or reason
    return sanitize_record_fields(record)


class SpecLearner:
    """Decides and persists what an outcome becomes."""

    def __init__(self, store: Any) -> None:
        self.store = store

    def submit(
        self,
        submission: OutcomeSubmission,
        *,
        tenant_id: str = "",
        recalled_experience_id: str = "",
    ) -> LearningDecision:
        """Learn from one outcome, always inside one authoritative tenant.

        ``tenant_id`` is resolved by the caller from the engagement record
        (:func:`spec.tenancy.resolve_engagement_tenant`); an empty tenant is
        refused rather than treated as "all tenants". ``recalled_experience_id``
        names the experience the agent had recalled for this execution, so a
        failure can be attributed to *that* procedure instead of an unrelated
        one.
        """
        if not tenant_id:
            return LearningDecision(
                False, "no authoritative tenant context; refusing to learn"
            )
        submitting_engagement = str(submission.engagement_id or "").strip()
        if not submitting_engagement:
            return LearningDecision(
                False, "the submission names no engagement; refusing to learn"
            )
        # A verified outcome must be proof from the same engagement that learns
        # it. Cross-engagement reuse belongs to Incremental Intelligence, not
        # SPEC. Refuse before any record is written so a mismatched proof can
        # never become a diagnostic or experience owned by the submitting
        # engagement.
        explicit_evidence = str(submission.evidence_engagement_id or "").strip()
        if (
            explicit_evidence
            and explicit_evidence != submitting_engagement
            and (
                str(submission.proof_status or "").strip().lower() == REPRODUCED
                or str(submission.verification_result_id or "").strip()
            )
        ):
            return LearningDecision(
                False,
                "the verification evidence engagement differs from the "
                "submitting engagement; refusing to learn across engagements",
            )
        # The tenant is established from the engagement record, never trusted
        # from the queue job, agent, tool result or caller. A caller-supplied
        # value is only a cross-check.
        try:
            from spec.tenancy import resolve_engagement_tenant

            authoritative_tenant = resolve_engagement_tenant(submission.engagement_id)
        except Exception as exc:  # noqa: BLE001 - unresolved authority fails closed
            # The caller's tenant is not a substitute for the engagement's
            # owner. If the authority cannot be read, this submission has no
            # established tenant boundary and must not be written.
            logger.warning(
                "SPEC tenant authority unavailable for %s; refusing to learn: %s",
                submission.engagement_id,
                exc,
            )
            return LearningDecision(
                False,
                "the tenant of the submission engagement could not be resolved; "
                "refusing to learn",
            )
        if not authoritative_tenant:
            return LearningDecision(
                False,
                "the submission engagement has no authoritative tenant; "
                "refusing to learn",
            )
        if tenant_id and tenant_id != authoritative_tenant:
            return LearningDecision(
                False,
                "the submission's engagement belongs to a different tenant "
                "than the storage tenant; refusing to write it",
            )
        tenant_id = authoritative_tenant
        if not (submission.objective or submission.category or submission.tool):
            return LearningDecision(False, "nothing technical to learn from")
        if str(submission.proof_status or "").strip().lower() in _TRIVIAL_OUTCOMES:
            # An inconclusive verification established nothing either way; it is
            # neither reusable experience nor a diagnosis worth recalling.
            return LearningDecision(
                False,
                f"the verification was {submission.proof_status!r}: nothing was established",
            )

        verified, reason = _proof_is_verified(submission, tenant_id=tenant_id)
        candidate = _record_from_submission(
            submission, verified=verified, reason=reason
        )
        candidate.tenant_id = tenant_id
        digest = candidate.procedure_digest()
        # A verified result has a stronger identity than an action id: the
        # persisted verification itself. Use it so another component that saw
        # the same reproduction cannot record a duplicate experience.
        if verified and str(submission.verification_result_id or "").strip():
            key = verification_submission_key(submission, tenant_id)
        else:
            key = submission_key(submission, digest)
        candidate.submission_key = key

        if not verified:
            # The diagnostic row is itself a submission, so its insert is the
            # same atomic claim: a concurrent replay gets the winner's row.
            saved, created = self.store.claim_submission(candidate)
            if not created:
                # A replay of the same diagnostic: the idempotency contract is
                # the same as for a verified submission.
                return LearningDecision(
                    True,
                    "this submission was already learned",
                    record=saved,
                    relation="duplicate",
                )
            self._note_failure_for_matching_success(
                submission,
                digest,
                tenant_id=tenant_id,
                recalled_experience_id=recalled_experience_id,
            )
            return LearningDecision(
                True,
                f"recorded as diagnostic history: {reason}",
                record=saved,
                relation="diagnostic",
            )

        # A sequential replay is a duplicate before any lineage is considered.
        existing = self.store.find_by_submission(tenant_id, key)
        if existing is None and hasattr(self.store, "find_by_verification_result"):
            # Compatibility with rows written before verified submissions were
            # keyed by (tenant, engagement, verification_result_id). Recognise
            # them by the persisted result they cite inside the submitting
            # engagement and backfill the new key so later lookups take the
            # fast path.
            existing = self.store.find_by_verification_result(
                tenant_id,
                str(submission.verification_result_id or ""),
                engagement_id=submitting_engagement,
            )
            if existing is not None and existing.submission_key != key:
                try:
                    existing.submission_key = key
                    self.store.update(existing)
                except Exception as exc:  # noqa: BLE001 - lookup already caught replay
                    logger.debug("SPEC submission key backfill failed: %s", exc)
        if existing is not None:
            return LearningDecision(
                True,
                "this submission was already learned",
                record=existing,
                relation="duplicate",
            )

        # Lineage is decided against the catalogue as it was before this
        # submission; the row itself is then claimed atomically by key, so a
        # concurrent replay loses the claim and is reported as duplicate.
        parent = self._closest_verified(candidate)
        if parent is None:
            saved, created = self.store.claim_submission(candidate)
            if not created:
                return LearningDecision(
                    True,
                    "this submission was already learned",
                    record=saved,
                    relation="duplicate",
                )
            return LearningDecision(
                True, "recorded as a new verified experience", record=saved, relation="new"
            )

        same_procedure = parent.procedure_digest() == digest
        if same_procedure:
            return self._record_instance(parent, candidate)
        return self._record_variant(parent, candidate)

    # ── lineage ────────────────────────────────────────────────────────

    def _closest_verified(self, candidate: ExperienceRecord) -> ExperienceRecord | None:
        """The verified experience this candidate is an instance or variant of.

        Same category and objective is the identity of the *problem*; the
        procedure digest then says whether it is the same *solution*. Lineage
        stays inside the candidate's engagement: cross-engagement reuse belongs
        to Incremental Intelligence, not SPEC.
        """
        rows = self.store.query(
            candidate.tenant_id,
            category=candidate.category,
            objective=candidate.objective,
            record_kind=RECORD_KIND_EXPERIENCE,
            states=("verified", "revalidated"),
            source_engagement_id=candidate.source_engagement_id,
            limit=20,
        )
        rows = [row for row in rows if row.has_consistent_provenance()]
        if not rows:
            return None
        digest = candidate.procedure_digest()
        # The same solution wins over a mere same-objective sibling, so a
        # re-verification is an instance of the procedure it repeats.
        for row in rows:
            if row.procedure_digest() == digest:
                return row
        return rows[0]

    def _record_instance(
        self, parent: ExperienceRecord, candidate: ExperienceRecord
    ) -> LearningDecision:
        """Same procedure, verified again: a new instance, never an overwrite."""
        environment = candidate.environment_identity()
        known = list(parent.verified_environments)
        first_time_here = environment not in known
        if first_time_here:
            known.append(environment)

        instance = candidate
        instance.variant_of = parent.experience_id
        if not first_time_here:
            # The same environment verified again: this is a revalidation, not
            # a second independent environment.
            instance.state = "revalidated"

        # Claim first: a concurrent replay of this submission loses the claim
        # and must not bump the parent. Only the winner records the instance.
        saved, created = self.store.claim_submission(instance)
        if not created:
            return LearningDecision(
                True,
                "this submission was already learned",
                record=saved,
                relation="duplicate",
            )

        # The parent's aggregate grows from evidence in one atomic UPDATE, so
        # two workers recording instances of the same parent cannot lose each
        # other's increments. Its history is kept.
        self.store.bump_counters(
            parent.tenant_id,
            parent.experience_id,
            success=1,
            # Appended to the *locked* row, so a concurrent instance in another
            # environment is counted too instead of being overwritten.
            add_environment=environment,
            last_verified_at=_now_iso(),
            # Applicability can only rise with independent environments, and
            # each one adds a bounded amount rather than jumping to certain.
            applicability_delta=0.15 if first_time_here else 0.0,
            state="revalidated" if (parent.state == "stale" and first_time_here) else "",
        )
        return LearningDecision(
            True,
            (
                "verified again in a new environment; a new instance was recorded "
                "and the original kept"
            )
            if first_time_here
            else "verified again in a known environment; recorded as a revalidation",
            record=saved,
            relation="instance",
            parent_id=parent.experience_id,
        )

    def _record_variant(
        self, parent: ExperienceRecord, candidate: ExperienceRecord
    ) -> LearningDecision:
        """A changed procedure that still solved the same objective."""
        differences = _procedure_differences(parent, candidate)
        variant = candidate
        variant.variant_of = parent.experience_id
        variant.differences_from_parent = differences
        # A variant starts as its own verification: it inherits the parent's
        # applicability as a prior, never its proof.
        variant.reusability.applicability_confidence = min(
            0.8, max(0.4, float(parent.reusability.applicability_confidence))
        )

        # Claim first: a concurrent replay must not re-point the parent.
        saved, created = self.store.claim_submission(variant)
        if not created:
            return LearningDecision(
                True,
                "this submission was already learned",
                record=saved,
                relation="duplicate",
            )
        # The forward pointer is written only if absent, in one conditional
        # store operation: two concurrent variants cannot clobber one another's
        # lineage, and a stale in-memory parent cannot overwrite a newer update.
        try:
            self.store.set_superseded_by_if_empty(
                parent.tenant_id, parent.experience_id, variant.experience_id
            )
        except Exception as exc:  # noqa: BLE001 - lineage failure is not data loss
            logger.debug("SPEC could not record variant lineage: %s", exc)
        return LearningDecision(
            True,
            "a new verified variant was recorded; the original procedure is preserved",
            record=saved,
            relation="variant",
            parent_id=parent.experience_id,
        )

    def _note_failure_for_matching_success(
        self,
        submission: OutcomeSubmission,
        digest: str,
        *,
        tenant_id: str,
        recalled_experience_id: str = "",
    ) -> None:
        """Attribute a failure to the procedure it actually contradicts.

        The evidence that counts is either:

        * an explicit recalled experience (:attr:`FailureSignal.recalled_experience_id`)
          that this execution was following, or
        * the exact same procedure digest ("same solution") *and* the same
          verified environment.

        An unrelated tool call failing shares neither, so it increments no
        counter and never marks anything stale. A matching failure marks the
        row stale rather than invalidated: the procedure may still work
          elsewhere, and a fresh verification can restore it.
        """
        try:
            if recalled_experience_id:
                row = self.store.get(tenant_id, recalled_experience_id)
                rows = (
                    [row]
                    if row is not None
                    and row.source_engagement_id
                    == str(submission.engagement_id or "").strip()
                    else []
                )
            else:
                rows = self.store.query(
                    tenant_id,
                    procedure_digest=digest,
                    record_kind=RECORD_KIND_EXPERIENCE,
                    states=("verified", "revalidated"),
                    source_engagement_id=str(submission.engagement_id or "").strip(),
                    limit=5,
                )
        except Exception as exc:  # noqa: BLE001 - learning must not break the run
            logger.debug("SPEC could not look up matching successes: %s", exc)
            return
        rows = [row for row in rows if row.has_consistent_provenance()]

        failing_environment = submission.environment.identity()
        for row in rows:
            if recalled_experience_id:
                contradicts = _failure_matches_procedure(submission, row)
            else:
                contradicts = (
                    row.procedure_digest() == digest
                    and failing_environment in (row.verified_environments or [])
                    and _failure_is_meaningful(submission)
                )
            if not contradicts:
                # A failure that the procedure does not explain: no evidence.
                continue
            row.failure_count = int(row.failure_count) + 1
            row.state = "stale"
            row.reusability.known_failure_conditions = list(
                dict.fromkeys(
                    [
                        *row.reusability.known_failure_conditions,
                        submission.error or "a recalled procedure failed",
                    ]
                )
            )[:10]
            row.reusability.applicability_confidence = max(
                0.1, float(row.reusability.applicability_confidence) - 0.2
            )
            self.store.update(row)


def _failure_is_meaningful(submission: OutcomeSubmission) -> bool:
    """Whether a failure may count as evidence against a procedure.

    A blocked dispatch, a scope refusal, a timeout or a missing dependency
    says the experiment did not run; it is not a failed procedure. The agent
    classifies these before submitting, and this is the learner's own guard so
    a direct caller cannot bypass the attribution rule.
    """
    kind = str(submission.failure_kind or "").strip().lower()
    if kind and kind != "procedure_step":
        return False
    error = str(submission.error or "").strip().lower()
    if not error:
        return False
    non_evidential = (
        "timeout",
        "timed out",
        "network unreachable",
        "network is unreachable",
        "connection refused",
        "connection reset",
        "temporarily unavailable",
        "dns",
        "not installed",
        "not found in path",
        "no such file",
        "invalid argument",
        "invalid arguments",
        "usage:",
        "blocked by scope",
        "out of scope",
        "scope violation",
        "not authorized",
        "authorization",
        "policy",
        "approval required",
        "missing dependency",
        "unavailable dependency",
    )
    return not any(marker in error for marker in non_evidential)


def _failure_matches_procedure(
    submission: OutcomeSubmission, row: ExperienceRecord
) -> bool:
    """Whether this failure is about *this* recalled procedure.

    The failed action must belong to a step of the recalled procedure and to
    the same objective/replay context. A failure that merely happened after a
    recall shares none of that and must not stale the experience.
    """
    if not _failure_is_meaningful(submission):
        return False
    objective = str(submission.objective or "").strip().lower()
    if objective and objective != str(row.objective or "").strip().lower():
        return False
    category = str(submission.category or "").strip().lower()
    if category and row.category and category != str(row.category).strip().lower():
        return False
    tool = str(submission.tool or "").strip().lower()
    if not tool:
        return False
    procedure_tools = {str(t).strip().lower() for t in row.tool_sequence if t}
    step_tools = {str(s.tool).strip().lower() for s in row.steps if s.tool}
    if tool not in (procedure_tools | step_tools):
        return False
    stage = str(submission.failed_step_stage or "").strip().lower()
    if stage:
        stages = {str(s.stage).strip().lower() for s in row.steps if s.stage}
        if stages and stage not in stages:
            return False
    return True


def _procedure_differences(
    parent: ExperienceRecord, candidate: ExperienceRecord
) -> list[str]:
    """Human-readable differences between two procedures."""
    differences: list[str] = []
    parent_tools = [t.lower() for t in parent.tool_sequence]
    candidate_tools = [t.lower() for t in candidate.tool_sequence]
    removed = [t for t in parent_tools if t not in candidate_tools]
    added = [t for t in candidate_tools if t not in parent_tools]
    if removed:
        differences.append("dropped tool(s): " + ", ".join(removed))
    if added:
        differences.append("added tool(s): " + ", ".join(added))
    if len(candidate.steps) != len(parent.steps):
        differences.append(
            f"step count changed from {len(parent.steps)} to {len(candidate.steps)}"
        )
    parent_stages = [s.stage.lower() for s in parent.steps]
    candidate_stages = [s.stage.lower() for s in candidate.steps]
    if parent_stages != candidate_stages:
        differences.append("the ordered stages changed")
    if (
        candidate.environment.operating_system
        and candidate.environment.operating_system.lower()
        != parent.environment.operating_system.lower()
    ):
        differences.append(
            "verified on a different operating system "
            f"({candidate.environment.operating_system})"
        )
    if (
        candidate.verification_contract_id
        and candidate.verification_contract_id != parent.verification_contract_id
    ):
        differences.append(
            f"verified by a different contract ({candidate.verification_contract_id})"
        )
    if not differences:
        differences.append("the procedure was re-executed with no recorded change")
    return differences
