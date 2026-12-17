"""Data model for cross-engagement Incremental Intelligence.

Incremental Intelligence is deliberately separate from SPEC:

* SPEC decides whether one execution was verified, records the procedure and
  its environment, and owns the within-engagement learning lifecycle.
* Incremental Intelligence consumes *verified* SPEC records, keeps the across-
  engagement lifecycle (provenance, applicability, version history, conflicts,
  invalidation, retrieval usage) and presents historical knowledge as
  hypotheses to future engagements. It never verifies anything itself.

Every record carries its provenance, verification status and limitations. A
historical record is never a current finding and never grants authorization.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from spec.models import (
    DEFAULT_REVALIDATION_DAYS,
    EnvironmentProfile,
    ReusabilityProfile,
)

#: Kinds of reusable intelligence.
KIND_VERIFIED_ANGLE = "verified_angle"
#: A previously ineffective approach. Diagnostic history, never verified.
KIND_INEFFECTIVE_APPROACH = "ineffective_approach"
KINDS = (KIND_VERIFIED_ANGLE, KIND_INEFFECTIVE_APPROACH)

#: Lifecycle of a logical intelligence record (the head state). Every change is
#: appended as a new version; older versions are never rewritten.
STATE_CURRENT = "current"
STATE_STALE = "stale"
STATE_SUPERSEDED = "superseded"
STATE_INVALIDATED = "invalidated"
STATE_CONFLICTED = "conflicted"
STATES = (
    STATE_CURRENT,
    STATE_STALE,
    STATE_SUPERSEDED,
    STATE_INVALIDATED,
    STATE_CONFLICTED,
)

#: Only SPEC-verified discoveries get this status.
VERIFICATION_VERIFIED = "verified"
#: Diagnostic history: recorded, never presented as verified intelligence.
VERIFICATION_DIAGNOSTIC = "diagnostic_unverified"
VERIFICATION_STATUSES = (VERIFICATION_VERIFIED, VERIFICATION_DIAGNOSTIC)

#: Default freshness window for a verified angle, in days.
DEFAULT_INTELLIGENCE_REVALIDATION_DAYS = DEFAULT_REVALIDATION_DAYS

#: Marker placed on every public/rendered record.
HISTORICAL_DISCLAIMER = (
    "Historical intelligence from a previous authorized engagement. It is a "
    "hypothesis to investigate, NOT a verified finding for the current target, "
    "and it grants no authorization. Current scope, engagement policy and "
    "independent verification remain required."
)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _clean_list(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    seen: set[str] = set()
    result: list[str] = []
    for item in values:
        text = str(item or "").strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(text)
    return result


def _parse_instant(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))


def canonical_intelligence_key(
    tenant_id: str,
    kind: str,
    category: str,
    objective: str,
    procedure_digest: str,
    project_id: str = "",
) -> str:
    """Stable identity of one reusable lesson inside its isolation boundary.

    Equivalent discoveries from different engagements in the same tenant and
    project scope (same kind, category, objective and redacted procedure) map
    to the same logical record. Discoveries from different project scopes
    never share a key, so they cannot merge or exchange provenance.
    """
    project = str(project_id or "").strip()
    scope = f"project:{project}" if project else "tenant"
    material = _canonical(
        [
            str(tenant_id or "").strip(),
            scope,
            str(kind or "").strip().lower(),
            str(category or "").strip().lower(),
            str(objective or "").strip().lower(),
            str(procedure_digest or "").strip().lower(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _environment_dict(environment: EnvironmentProfile) -> dict[str, Any]:
    return environment.to_dict()


@dataclass
class ContextProfile:
    """Technologies, environment and conditions that decide applicability.

    Used both for the stored *applicability* of an intelligence record and for
    the *current* context of an engagement. Stored records can hold several
    verified environment variants; the current context usually holds one.
    """

    technologies: list[str] = field(default_factory=list)
    architecture: list[str] = field(default_factory=list)
    infrastructure: list[str] = field(default_factory=list)
    asset_relationships: list[str] = field(default_factory=list)
    vulnerability_classes: list[str] = field(default_factory=list)
    security_controls: list[str] = field(default_factory=list)
    conditions: list[str] = field(default_factory=list)
    #: Each entry is an ``EnvironmentProfile.to_dict()`` shape.
    environments: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        for name in (
            "technologies",
            "architecture",
            "infrastructure",
            "asset_relationships",
            "vulnerability_classes",
            "security_controls",
            "conditions",
        ):
            setattr(self, name, _clean_list(getattr(self, name)))
        cleaned: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in self.environments or []:
            if isinstance(raw, EnvironmentProfile):
                item = _environment_dict(raw)
            elif isinstance(raw, dict):
                item = EnvironmentProfile.from_dict(raw).to_dict()
            else:
                continue
            identity = EnvironmentProfile.from_dict(item).identity()
            if identity in seen:
                continue
            seen.add(identity)
            cleaned.append(item)
        self.environments = cleaned

    def environment_profiles(self) -> list[EnvironmentProfile]:
        return [EnvironmentProfile.from_dict(item) for item in self.environments]

    def primary_environment(self) -> EnvironmentProfile:
        profiles = self.environment_profiles()
        return profiles[0] if profiles else EnvironmentProfile()

    def merge(self, other: ContextProfile | None) -> ContextProfile:
        if other is None:
            return ContextProfile.from_dict(self.to_dict())
        merged = {
            "technologies": _clean_list([*self.technologies, *other.technologies]),
            "architecture": _clean_list([*self.architecture, *other.architecture]),
            "infrastructure": _clean_list(
                [*self.infrastructure, *other.infrastructure]
            ),
            "asset_relationships": _clean_list(
                [*self.asset_relationships, *other.asset_relationships]
            ),
            "vulnerability_classes": _clean_list(
                [*self.vulnerability_classes, *other.vulnerability_classes]
            ),
            "security_controls": _clean_list(
                [*self.security_controls, *other.security_controls]
            ),
            "conditions": _clean_list([*self.conditions, *other.conditions]),
            "environments": [*self.environments, *other.environments],
        }
        return ContextProfile(**merged)

    def digest(self) -> str:
        canonical = {
            "technologies": sorted(t.lower() for t in self.technologies),
            "architecture": sorted(t.lower() for t in self.architecture),
            "infrastructure": sorted(t.lower() for t in self.infrastructure),
            "asset_relationships": sorted(
                t.lower() for t in self.asset_relationships
            ),
            "vulnerability_classes": sorted(
                t.lower() for t in self.vulnerability_classes
            ),
            "security_controls": sorted(
                t.lower() for t in self.security_controls
            ),
            "conditions": sorted(t.lower() for t in self.conditions),
            "environments": sorted(
                environment.identity()
                for environment in self.environment_profiles()
            ),
        }
        return hashlib.sha256(_canonical(canonical).encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "technologies": list(self.technologies),
            "architecture": list(self.architecture),
            "infrastructure": list(self.infrastructure),
            "asset_relationships": list(self.asset_relationships),
            "vulnerability_classes": list(self.vulnerability_classes),
            "security_controls": list(self.security_controls),
            "conditions": list(self.conditions),
            "environments": [dict(item) for item in self.environments],
        }

    @classmethod
    def from_dict(cls, data: Any) -> ContextProfile:
        if data is None:
            return cls()
        if isinstance(data, ContextProfile):
            return cls.from_dict(data.to_dict())
        if not isinstance(data, dict):
            raise ValueError("context profile must be a mapping")
        known = set(cls.__dataclass_fields__)
        values = {key: value for key, value in data.items() if key in known}
        return cls(**values)


@dataclass
class Provenance:
    """Where one reusable piece of intelligence came from."""

    source_engagement_id: str = ""
    source_experience_id: str = ""
    verification_result_id: str = ""
    evidence_engagement_id: str = ""
    #: Original finding / investigation reference that produced the discovery.
    original_reference: str = ""
    discovered_at: str = ""
    verified_at: str = ""
    verification_status: str = VERIFICATION_VERIFIED
    evidence_refs: list[str] = field(default_factory=list)
    applicable_technologies: list[str] = field(default_factory=list)
    conditions: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    verification_contract_id: str = ""
    verification_contract_version: str = ""
    verifier_id: str = ""
    verifier_version: str = ""
    proof_status: str = ""
    confidence: float = 0.5

    def __post_init__(self) -> None:
        self.evidence_refs = [str(ref) for ref in (self.evidence_refs or []) if ref]
        self.applicable_technologies = _clean_list(self.applicable_technologies)
        self.conditions = _clean_list(self.conditions)
        self.limitations = _clean_list(self.limitations)
        try:
            self.confidence = float(self.confidence)
        except (TypeError, ValueError):
            self.confidence = 0.0
        self.confidence = max(0.0, min(1.0, self.confidence))

    def identity(self) -> tuple:
        return (
            str(self.source_engagement_id or ""),
            str(self.source_experience_id or ""),
            str(self.verification_result_id or ""),
            tuple(self.evidence_refs),
            str(self.verification_status or ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> Provenance:
        if isinstance(data, Provenance):
            return Provenance.from_dict(data.to_dict())
        if not isinstance(data, dict):
            raise ValueError("provenance must be a mapping")
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class IntelligenceRecord:
    """One version of a logical cross-engagement intelligence record."""

    intelligence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    version: int = 0
    tenant_id: str = ""
    project_id: str = ""
    intelligence_key: str = ""
    kind: str = KIND_VERIFIED_ANGLE
    state: str = STATE_CURRENT
    verification_status: str = VERIFICATION_VERIFIED

    category: str = ""
    objective: str = ""
    rationale: str = ""
    tool_sequence: list[str] = field(default_factory=list)
    steps: list[dict[str, Any]] = field(default_factory=list)
    expected_result: str = ""
    procedure_digest: str = ""

    applicability: ContextProfile = field(default_factory=ContextProfile)
    provenance: list[Provenance] = field(default_factory=list)
    confidence: float = 0.5
    confidence_basis: str = ""
    known_limitations: list[str] = field(default_factory=list)

    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    change_reason: str = ""
    superseded_by: str = ""
    conflict_details: list[dict[str, Any]] = field(default_factory=list)
    #: Append-only state-change audit events (actor, reason, evidence basis).
    #: Kept apart from verification provenance so lifecycle events never count
    #: as independent verified discoveries in confidence calculations.
    lifecycle_events: list[dict[str, Any]] = field(default_factory=list)
    schema_version: int = 1

    def __post_init__(self) -> None:
        self.project_id = str(self.project_id or "").strip()
        self.kind = str(self.kind or KIND_VERIFIED_ANGLE)
        if self.kind not in KINDS:
            self.kind = KIND_VERIFIED_ANGLE
        self.state = str(self.state or STATE_CURRENT)
        if self.state not in STATES:
            self.state = STATE_CONFLICTED
        self.verification_status = str(
            self.verification_status or VERIFICATION_VERIFIED
        )
        if self.verification_status not in VERIFICATION_STATUSES:
            self.verification_status = VERIFICATION_DIAGNOSTIC
        self.tool_sequence = _clean_list(self.tool_sequence)
        self.known_limitations = _clean_list(self.known_limitations)
        self.lifecycle_events = [
            dict(item) for item in (self.lifecycle_events or []) if isinstance(item, dict)
        ]
        provenance: list[Provenance] = []
        for item in self.provenance or []:
            provenance.append(
                item if isinstance(item, Provenance) else Provenance.from_dict(item)
            )
        self.provenance = provenance
        if not isinstance(self.applicability, ContextProfile):
            self.applicability = ContextProfile.from_dict(self.applicability)
        try:
            self.version = int(self.version or 0)
        except (TypeError, ValueError):
            self.version = 0
        try:
            self.confidence = max(0.0, min(1.0, float(self.confidence)))
        except (TypeError, ValueError):
            self.confidence = 0.0

    # ── derived views ─────────────────────────────────────────────────

    @property
    def is_diagnostic(self) -> bool:
        return self.kind == KIND_INEFFECTIVE_APPROACH

    @property
    def source_engagement_id(self) -> str:
        primary = self.primary_provenance
        return primary.source_engagement_id if primary else ""

    @property
    def source_experience_id(self) -> str:
        primary = self.primary_provenance
        return primary.source_experience_id if primary else ""

    @property
    def evidence_engagement_id(self) -> str:
        primary = self.primary_provenance
        return primary.evidence_engagement_id if primary else ""

    @property
    def primary_provenance(self) -> Provenance | None:
        return self.provenance[0] if self.provenance else None

    @property
    def has_verified_provenance(self) -> bool:
        if self.kind != KIND_VERIFIED_ANGLE:
            return False
        if self.verification_status != VERIFICATION_VERIFIED:
            return False
        for item in self.provenance:
            if (
                item.verification_status == VERIFICATION_VERIFIED
                and item.source_engagement_id
                and item.source_experience_id
                and item.evidence_refs
                and item.verified_at
                and item.verification_result_id
            ):
                return True
        return False

    @property
    def is_recommendable(self) -> bool:
        """Whether this head is structurally current verified intelligence."""
        return (
            not self.is_diagnostic
            and self.state == STATE_CURRENT
            and self.has_verified_provenance
        )

    def authoritative_verified_at(self) -> str:
        candidates: list[tuple[datetime, str]] = []
        for item in self.provenance:
            if item.verification_status != VERIFICATION_VERIFIED:
                continue
            parsed = _parse_instant(item.verified_at)
            if parsed is not None:
                candidates.append((parsed, item.verified_at))
        if not candidates:
            return ""
        return max(candidates)[1]

    def is_fresh(
        self,
        now: datetime | None = None,
        *,
        revalidation_days: int = DEFAULT_INTELLIGENCE_REVALIDATION_DAYS,
    ) -> tuple[bool, str]:
        if not self.is_recommendable:
            return False, "not current verified intelligence"
        raw = self.authoritative_verified_at()
        if not raw:
            return False, "no verification timestamp is recorded"
        verified = _parse_instant(raw)
        if verified is None:
            return False, f"the verification timestamp {raw!r} cannot be parsed"
        moment = now or datetime.now(UTC)
        if verified > moment + timedelta(hours=1):
            return False, "the verification timestamp is in the future"
        age_days = (moment - verified).total_seconds() / 86400.0
        window = max(1, int(revalidation_days or DEFAULT_INTELLIGENCE_REVALIDATION_DAYS))
        if age_days > window:
            return (
                False,
                f"verified {age_days:.0f} day(s) ago, beyond the {window}-day "
                "freshness window; revalidation is required",
            )
        return True, f"verified {max(0.0, age_days):.0f} day(s) ago"

    def authorization_note(self) -> dict[str, Any]:
        return {
            "grants_execution": False,
            "note": (
                "Intelligence is planning data and a historical hypothesis only. "
                "Current scope, engagement policy and verification remain the "
                "authorities for every action."
            ),
        }

    def to_public_dict(self) -> dict[str, Any]:
        """Report/prompt-safe view: no tenant, explicitly historical."""
        return {
            "intelligence_id": self.intelligence_id,
            "version": self.version,
            "kind": self.kind,
            "state": self.state,
            "verification_status": self.verification_status,
            "category": self.category,
            "objective": self.objective,
            "rationale": self.rationale,
            "tool_sequence": list(self.tool_sequence),
            "steps": [dict(step) for step in self.steps],
            "expected_result": self.expected_result,
            "applicability": self.applicability.to_dict(),
            "provenance": [
                {
                    "source_engagement_id": item.source_engagement_id,
                    "source_experience_id": item.source_experience_id,
                    "verification_result_id": item.verification_result_id,
                    "evidence_engagement_id": item.evidence_engagement_id,
                    "original_reference": item.original_reference,
                    "discovered_at": item.discovered_at,
                    "verified_at": item.verified_at,
                    "verification_status": item.verification_status,
                    "evidence_refs": list(item.evidence_refs),
                    "applicable_technologies": list(item.applicable_technologies),
                    "conditions": list(item.conditions),
                    "limitations": list(item.limitations),
                    "verification_contract_id": item.verification_contract_id,
                    "verification_contract_version": item.verification_contract_version,
                    "verifier_id": item.verifier_id,
                    "verifier_version": item.verifier_version,
                    "proof_status": item.proof_status,
                    "confidence": item.confidence,
                }
                for item in self.provenance
            ],
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "known_limitations": list(self.known_limitations),
            "discovered_at": self.created_at,
            "updated_at": self.updated_at,
            "change_reason": self.change_reason,
            "superseded_by": self.superseded_by,
            "conflict_details": [dict(item) for item in self.conflict_details],
            "lifecycle_events": [
                {
                    **{
                        key: value
                        for key, value in item.items()
                        if key not in ("evidence_refs", "validated_evidence_refs")
                    },
                    "evidence_refs": [
                        _redact_lifecycle_ref(ref)
                        for ref in (item.get("evidence_refs") or [])
                        if str(ref or "").strip()
                    ],
                    "validated_evidence_refs": [
                        _redact_lifecycle_ref(ref)
                        for ref in (item.get("validated_evidence_refs") or [])
                        if str(ref or "").strip()
                    ],
                }
                for item in self.lifecycle_events
            ],
            "historical": True,
            "requires_independent_verification": True,
            "is_current_verified_finding": False,
            "verification_note": HISTORICAL_DISCLAIMER,
            "authorization": self.authorization_note(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "intelligence_id": self.intelligence_id,
            "version": self.version,
            "tenant_id": self.tenant_id,
            "project_id": self.project_id,
            "intelligence_key": self.intelligence_key,
            "kind": self.kind,
            "state": self.state,
            "verification_status": self.verification_status,
            "category": self.category,
            "objective": self.objective,
            "rationale": self.rationale,
            "tool_sequence": list(self.tool_sequence),
            "steps": [dict(step) for step in self.steps],
            "expected_result": self.expected_result,
            "procedure_digest": self.procedure_digest,
            "applicability": self.applicability.to_dict(),
            "provenance": [item.to_dict() for item in self.provenance],
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "known_limitations": list(self.known_limitations),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "change_reason": self.change_reason,
            "superseded_by": self.superseded_by,
            "conflict_details": [dict(item) for item in self.conflict_details],
            "lifecycle_events": [dict(item) for item in self.lifecycle_events],
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: Any) -> IntelligenceRecord:
        if isinstance(data, IntelligenceRecord):
            return cls.from_dict(data.to_dict())
        if not isinstance(data, dict):
            raise ValueError("intelligence record must be a mapping")
        known = set(cls.__dataclass_fields__)
        values = {key: value for key, value in data.items() if key in known}
        applicability = values.get("applicability")
        values["applicability"] = ContextProfile.from_dict(applicability)
        provenance = values.get("provenance")
        if provenance is not None and not isinstance(provenance, list):
            raise ValueError("intelligence provenance must be a list")
        values["provenance"] = [
            Provenance.from_dict(item) for item in (provenance or [])
        ]
        record = cls(**values)
        if not record.intelligence_id:
            raise ValueError("intelligence record has no id")
        return record


def _redact_lifecycle_ref(value: Any) -> str:
    from spec.redaction import sanitize_text

    return sanitize_text(str(value or "")).strip()[:500]


def _is_verified_provenance(item: Provenance) -> bool:
    return bool(
        item.verification_status == VERIFICATION_VERIFIED
        and item.source_engagement_id
        and item.source_experience_id
        and item.verification_result_id
        and item.evidence_refs
        and item.verified_at
    )


def compute_confidence(provenance: list[Provenance], *, kind: str) -> tuple[float, str]:
    """Deterministic confidence from independent verified evidence only."""
    if kind == KIND_INEFFECTIVE_APPROACH:
        usable = [
            item
            for item in provenance
            if item.verification_status == VERIFICATION_DIAGNOSTIC
            and (item.source_engagement_id or item.source_experience_id)
        ]
    else:
        usable = [item for item in provenance if _is_verified_provenance(item)]
    sources = {
        (item.source_engagement_id, item.source_experience_id)
        for item in usable
        if item.source_engagement_id or item.source_experience_id
    }
    evidence_engagements = {
        item.evidence_engagement_id or item.source_engagement_id
        for item in usable
        if item.evidence_engagement_id or item.source_engagement_id
    }
    if kind == KIND_INEFFECTIVE_APPROACH:
        base = 0.45
        value = min(
            0.7,
            base
            + 0.05 * max(0, len(sources) - 1)
            + 0.03 * max(0, len(evidence_engagements) - 1),
        )
        basis = (
            f"diagnostic history from {len(sources)} source discovery(ies); "
            "unverified and never presented as verified intelligence"
        )
        return round(value, 4), basis
    base = 0.6
    value = min(
        0.95,
        base
        + 0.08 * max(0, len(sources) - 1)
        + 0.04 * max(0, len(evidence_engagements) - 1),
    )
    basis = (
        f"verified provenance from {len(sources)} independent source discovery(ies) "
        f"across {len(evidence_engagements)} evidence engagement(s)"
    )
    return round(value, 4), basis


def environment_from_dict(data: dict[str, Any] | None) -> EnvironmentProfile:
    return EnvironmentProfile.from_dict(data or {})


def reusability_defaults(environment: EnvironmentProfile) -> ReusabilityProfile:
    """A neutral reusability profile; verification always comes from SPEC."""
    return ReusabilityProfile(
        applicable_environments=[environment.platform] if environment.platform else [],
        required_prerequisites=list(environment.prerequisites),
    )


__all__ = [
    "ContextProfile",
    "DEFAULT_INTELLIGENCE_REVALIDATION_DAYS",
    "HISTORICAL_DISCLAIMER",
    "IntelligenceRecord",
    "KIND_INEFFECTIVE_APPROACH",
    "KIND_VERIFIED_ANGLE",
    "KINDS",
    "Provenance",
    "STATE_CONFLICTED",
    "STATE_CURRENT",
    "STATE_INVALIDATED",
    "STATE_STALE",
    "STATE_SUPERSEDED",
    "STATES",
    "VERIFICATION_DIAGNOSTIC",
    "VERIFICATION_STATUSES",
    "VERIFICATION_VERIFIED",
    "canonical_intelligence_key",
    "compute_confidence",
    "utc_now_iso",
]
