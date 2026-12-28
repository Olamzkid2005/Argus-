"""The SPEC experience record and its vocabulary.

An experience is a structured description of something Argus attempted and
independently verified, not a conversation summary. The record keeps the six
sections the SPEC contract names (identification, environment, procedure,
outcome, evidence, reusability) so a later engagement can understand *why* a
procedure worked, not merely replay a command sequence.

Two record kinds share the storage:

* ``experience``  — a procedure. Only records whose state is ``verified`` or
  ``revalidated`` are reusable baselines; the others are in-progress history.
* ``diagnostic``  — a failed attempt, an incorrect assumption, a missing
  prerequisite or a ruled-out approach. Diagnostics are never recommended as a
  baseline; they are recalled only as conditions to avoid.

The vocabulary is deliberately distinct from the finding proof vocabulary
(``tools/verification/proof_status.py``): a proof status says what one
verification established, an experience state says how reusable the procedure
is. A verified experience always carries a reproduced proof, but the reverse is
not true (a reproduced proof in one engagement does not by itself make the
procedure reusable elsewhere).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

#: Record kinds. Diagnostics stay in the same table so a recall can consult
#: both in one query, but they are filtered out of the reusable catalogue.
RECORD_KIND_EXPERIENCE = "experience"
RECORD_KIND_DIAGNOSTIC = "diagnostic"
#: An operator-stated meaning for a phrase ("upload my picture" means "take the
#: site over"). It is knowledge the operator owns, not a procedure Argus ran and
#: not a verification. It is never reusable as a baseline and never authorizes
#: an action; scope and the engagement policy still decide every execution.
RECORD_KIND_INTENT = "intent"
RECORD_KINDS = (RECORD_KIND_EXPERIENCE, RECORD_KIND_DIAGNOSTIC, RECORD_KIND_INTENT)

#: Lifecycle states of a success record.
#:
#: observed     — Argus saw the behaviour but did not attempt a controlled procedure
#: attempted    — the procedure ran but has no independent verification
#: verified     — the procedure ran and an independent verifier reproduced it
#: revalidated  — verified again later, in the same or another environment
#: stale        — a matching environment produced a failure, or the revalidation
#:                window passed; still readable, no longer recommended without a check
#: invalidated  — the procedure is known not to work in its original environment
EXPERIENCE_STATES = (
    "observed",
    "attempted",
    "verified",
    "revalidated",
    "stale",
    "invalidated",
)

#: The only states a recall may present as a reusable baseline.
REUSABLE_STATES = frozenset({"verified", "revalidated"})

#: Outcomes recorded for a procedure attempt.
OUTCOMES = ("attempted", "partially_successful", "unsuccessful", "verified")

#: Default revalidation window, in days, before a verified experience is
#: considered stale for recall ranking purposes. It is not deleted.
DEFAULT_REVALIDATION_DAYS = 180


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))


@dataclass
class ProcedureStep:
    """One ordered stage of a procedure.

    ``parameters`` is a typed template of non-secret parameter names and
    example shapes, never the target-specific values that were used: those
    belong to the engagement, not to reusable experience.
    """

    stage: str
    tool: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    expected_observation: str = ""
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> ProcedureStep:
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


@dataclass
class EnvironmentProfile:
    """The environment a procedure was verified in, or is being applied to.

    Every field is optional: an unknown property is unknown, not a match. The
    matcher treats an empty value as "no constraint" when it is the *stored*
    profile, and as "cannot confirm" when it is the *current* environment.
    """

    platform: str = ""
    operating_system: str = ""
    service: str = ""
    service_version: str = ""
    initial_access: str = ""
    privileges: list[str] = field(default_factory=list)
    configuration_assumptions: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    available_tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> EnvironmentProfile:
        known = set(cls.__dataclass_fields__)
        values = {k: v for k, v in (data or {}).items() if k in known}
        for key in (
            "privileges",
            "configuration_assumptions",
            "prerequisites",
            "limitations",
            "available_tools",
        ):
            if key in values and not isinstance(values[key], list):
                values[key] = [str(values[key])]
        return cls(**values)

    def identity(self) -> str:
        """Stable digest of the properties that decide compatibility.

        Used to count independent verified environments: the same procedure
        verified twice on the same platform/version/access context is one
        environment, not two.

        Included beyond platform and version: the initial-access and privilege
        context and the safe configuration assumptions. A procedure that needs
        root in one engagement and runs as an unprivileged user in another is
        not the same environment, and counting them as one would inflate the
        independent-environment evidence.

        Lists are sorted and lower-cased, so equivalent inputs produce the same
        digest regardless of order or case. Every field is already sanitized
        before it is stored (``spec.redaction``), so no credential participates.
        """
        return hashlib.sha256(
            _canonical(
                {
                    "platform": self.platform.strip().lower(),
                    "operating_system": self.operating_system.strip().lower(),
                    "service": self.service.strip().lower(),
                    "service_version": self.service_version.strip().lower(),
                    "initial_access": self.initial_access.strip().lower(),
                    "privileges": sorted(
                        p.strip().lower() for p in self.privileges if p
                    ),
                    "configuration_assumptions": sorted(
                        c.strip().lower()
                        for c in self.configuration_assumptions
                        if c
                    ),
                }
            ).encode("utf-8")
        ).hexdigest()[:16]


@dataclass
class ReusabilityProfile:
    """How far an experience may be trusted beyond its original environment."""

    applicable_environments: list[str] = field(default_factory=list)
    required_prerequisites: list[str] = field(default_factory=list)
    compatible_configurations: list[str] = field(default_factory=list)
    #: Confidence that the procedure transfers to a *new* environment. It is
    #: separate from verification, which is about the original one.
    applicability_confidence: float = 0.5
    last_verified_at: str = ""
    known_failure_conditions: list[str] = field(default_factory=list)
    revalidation_days: int = DEFAULT_REVALIDATION_DAYS

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> ReusabilityProfile:
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


@dataclass
class ExperienceRecord:
    """One experience (successful procedure or diagnostic) with its provenance."""

    # ── A. identification ────────────────────────────────────────────────
    experience_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    record_kind: str = RECORD_KIND_EXPERIENCE
    category: str = ""
    objective: str = ""
    tool_sequence: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=_utc_now_iso)
    source_engagement_id: str = ""
    #: Engagement that produced the verification evidence this record cites.
    evidence_engagement_id: str = ""
    #: Owning tenant. Always derived from ``engagements.org_id`` of the
    #: authoritative engagement, never from a caller, model or tool result.
    #: An empty value is "unresolved" and fails closed for cross-engagement
    #: recall.
    tenant_id: str = ""

    # ── B. environment and prerequisites ────────────────────────────────
    environment: EnvironmentProfile = field(default_factory=EnvironmentProfile)

    # ── C. procedure ────────────────────────────────────────────────────
    #: Why the procedure was selected, in technical terms.
    rationale: str = ""
    steps: list[ProcedureStep] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    expected_result: str = ""

    # ── D. outcome ──────────────────────────────────────────────────────
    state: str = "observed"
    outcome: str = "attempted"
    actual_result: str = ""
    state_change: str = ""
    verification_result: str = ""
    environmental_differences: list[str] = field(default_factory=list)
    error: str = ""
    independently_verified: bool = False

    # ── E. evidence ─────────────────────────────────────────────────────
    evidence_refs: list[str] = field(default_factory=list)
    verification_contract_id: str = ""
    verification_contract_version: str = ""
    verifier_id: str = ""
    verifier_version: str = ""
    proof_status: str = ""
    #: The authoritative ``verification_results.id`` this experience cites.
    #: Without it a submission is metadata only and can never become reusable.
    verification_result_id: str = ""
    tool_execution_refs: list[str] = field(default_factory=list)
    verified_at: str = ""

    # ── F. reusability and lineage ──────────────────────────────────────
    reusability: ReusabilityProfile = field(default_factory=ReusabilityProfile)
    #: Number of distinct environments in which this procedure was verified.
    verified_environment_count: int = 0
    #: Digests of environments already counted, so a repeat verification in the
    #: same environment does not inflate the count.
    verified_environments: list[str] = field(default_factory=list)
    success_count: int = 0
    failure_count: int = 0
    #: Lineage. ``variant_of`` is the experience this one improves on;
    #: ``superseded_by`` points forward without ever deleting the parent.
    variant_of: str = ""
    superseded_by: str = ""
    differences_from_parent: list[str] = field(default_factory=list)
    #: Idempotency: (engagement, action, procedure digest) identifies one
    #: logical submission; a replay returns the stored record.
    submission_key: str = ""

    # ── operator-stated intent (``record_kind == "intent"``) ───────────
    #: The phrase the operator used, verbatim.
    intent_phrase: str = ""
    #: What that phrase means to the operator, in their terms.
    intent_meaning: str = ""

    # ── derived views ─────────────────���────────────────────────────────

    @property
    def is_diagnostic(self) -> bool:
        return self.record_kind == RECORD_KIND_DIAGNOSTIC

    def has_consistent_provenance(self) -> bool:
        """Whether the source and evidence engagements agree.

        A record whose source engagement differs from its evidence engagement
        claims proof from another engagement. New writes refuse that shape; this
        check also hides any legacy or manually altered row at read boundaries.
        An empty evidence engagement is allowed for pre-existing rows that
        predate the field.
        """
        source = str(self.source_engagement_id or "").strip()
        evidence = str(self.evidence_engagement_id or "").strip()
        return not (source and evidence and source != evidence)

    @property
    def is_reusable(self) -> bool:
        """Whether the record is structurally a verified baseline.

        This is the state/verification predicate only; it does not look at the
        clock. Freshness is a separate question (:meth:`is_fresh`) so a caller
        that has no "now" cannot accidentally treat an expired procedure as
        current, and one that does can pass the same instant everywhere.
        """
        return (
            not self.is_diagnostic
            and self.state in REUSABLE_STATES
            and self.independently_verified
        )

    def authoritative_verified_at(self) -> str:
        """The latest verification timestamp, which freshness is measured from.

        The most recent of the record's own verification instant and its
        reusability marker: a revalidation legitimately moves eligibility
        forward, while the historical ``verified_at`` is never rewritten. If
        one is missing the other is the answer; if both are, the record is
        expired (an unknown date is not a recent one).
        """
        candidates = [
            value
            for value in (self.verified_at, self.reusability.last_verified_at)
            if value
        ]
        if not candidates:
            return ""
        parsed = []
        for value in candidates:
            try:
                moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                continue
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=UTC)
            parsed.append((moment, value))
        if not parsed:
            return candidates[0]
        return max(parsed)[1]

    def is_fresh(self, now: datetime | None = None) -> tuple[bool, str]:
        """Whether this verified baseline is still within its freshness window.

        Returns ``(fresh, reason)``. A structurally reusable record whose last
        verification is older than ``reusability.revalidation_days`` is
        reported as expired: it stays stored, readable and auditable, but it
        cannot be presented as *currently* verified and reusable. A fresh
        independent verification (a new verified instance, or a revalidation)
        updates the timestamp and restores eligibility without touching the
        historical record.

        An unknown or unparseable timestamp is not fresh: "we cannot tell when
        this was verified" is not evidence that it was recent.
        """
        if not self.is_reusable:
            return False, "not a verified reusable procedure"
        raw = self.authoritative_verified_at()
        if not raw:
            return False, "no verification timestamp is recorded"
        moment = now or datetime.now(UTC)
        try:
            verified = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        except ValueError:
            return False, f"the verification timestamp {raw!r} cannot be parsed"
        if verified.tzinfo is None:
            verified = verified.replace(tzinfo=UTC)
        age_days = (moment - verified).total_seconds() / 86400.0
        window = max(1, int(self.reusability.revalidation_days or DEFAULT_REVALIDATION_DAYS))
        if age_days > window:
            return (
                False,
                f"verified {age_days:.0f} day(s) ago, beyond the {window}-day "
                "freshness window; revalidation is required",
            )
        return True, f"verified {max(0.0, age_days):.0f} day(s) ago"

    def procedure_digest(self) -> str:
        """Stable identity of the *procedure*, independent of target specifics.

        Two procedures that share an objective and tool names are not the same
        procedure: the same tool with different parameters, or the same stages
        expecting a different observation, is a materially different approach.
        The digest therefore includes:

        * the ordered stage/tool sequence,
        * each step's **redacted** parameter template (the stored values are
          already sanitized; sanitizing again here makes the digest safe even
          for a record built in memory and not yet stored),
        * each step's expected observation.

        It excludes target-specific values by construction: the parameters were
        redacted and target keys dropped before they reached the record, so an
        equivalent procedure in another engagement hashes the same.
        """
        from spec.redaction import sanitize_text, sanitize_value

        return hashlib.sha256(
            _canonical(
                {
                    "category": sanitize_text(self.category).strip().lower(),
                    "objective": sanitize_text(self.objective).strip().lower(),
                    "tools": [
                        sanitize_text(t).strip().lower() for t in self.tool_sequence
                    ],
                    "stages": [
                        {
                            "stage": sanitize_text(step.stage).strip().lower(),
                            "tool": sanitize_text(step.tool).strip().lower(),
                            "parameters": sanitize_value(step.parameters or {}),
                            "expected_observation": sanitize_text(
                                step.expected_observation
                            ).strip().lower(),
                        }
                        for step in self.steps
                    ],
                }
            ).encode("utf-8")
        ).hexdigest()

    def environment_identity(self) -> str:
        return self.environment.identity()

    def to_dict(self) -> dict:
        return {
            "experience_id": self.experience_id,
            "record_kind": self.record_kind,
            "category": self.category,
            "objective": self.objective,
            "tool_sequence": list(self.tool_sequence),
            "created_at": self.created_at,
            "source_engagement_id": self.source_engagement_id,
            "evidence_engagement_id": self.evidence_engagement_id,
            "tenant_id": self.tenant_id,
            "environment": self.environment.to_dict(),
            "rationale": self.rationale,
            "steps": [step.to_dict() for step in self.steps],
            "dependencies": list(self.dependencies),
            "expected_result": self.expected_result,
            "state": self.state,
            "outcome": self.outcome,
            "actual_result": self.actual_result,
            "state_change": self.state_change,
            "verification_result": self.verification_result,
            "environmental_differences": list(self.environmental_differences),
            "error": self.error,
            "independently_verified": self.independently_verified,
            "evidence_refs": list(self.evidence_refs),
            "verification_contract_id": self.verification_contract_id,
            "verification_contract_version": self.verification_contract_version,
            "verifier_id": self.verifier_id,
            "verifier_version": self.verifier_version,
            "proof_status": self.proof_status,
            "verification_result_id": self.verification_result_id,
            "tool_execution_refs": list(self.tool_execution_refs),
            "verified_at": self.verified_at,
            "reusability": self.reusability.to_dict(),
            "verified_environment_count": self.verified_environment_count,
            "verified_environments": list(self.verified_environments),
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "variant_of": self.variant_of,
            "superseded_by": self.superseded_by,
            "differences_from_parent": list(self.differences_from_parent),
            "submission_key": self.submission_key,
            "intent_phrase": self.intent_phrase,
            "intent_meaning": self.intent_meaning,
        }

    @classmethod
    def from_dict(cls, data: dict) -> ExperienceRecord:
        values = dict(data or {})
        values["environment"] = EnvironmentProfile.from_dict(
            values.get("environment") or {}
        )
        values["reusability"] = ReusabilityProfile.from_dict(
            values.get("reusability") or {}
        )
        values["steps"] = [
            ProcedureStep.from_dict(step) for step in (values.get("steps") or [])
        ]
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in values.items() if k in known})
