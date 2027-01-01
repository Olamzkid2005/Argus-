"""Incremental Intelligence lifecycle service.

Responsibilities:

* **Retrieval** of relevant, authorized, current historical intelligence for an
  engagement's current context. Results are hypotheses, never current findings.
* **Accumulation** of newly verified SPEC discoveries (and diagnostic history)
  into deduplicated, versioned intelligence records with complete provenance.
* **Evolution**: append-only versions for additional evidence, staleness,
  invalidation, conflicts and supersession. A newer discovery never overwrites
  an older verified discovery; history is preserved.
* **Usage history**: who retrieved/used which intelligence for which engagement.
* **Governance**: tenant, project and explicit sharing controls, reusing SPEC's
  tenant resolver and the existing engagement-policy prohibited-method read.

Failure isolation: callers receive an empty/refused result instead of an
exception. An unavailable store or malformed row never creates false knowledge
and never blocks an otherwise authorized engagement.
"""

from __future__ import annotations

import copy
import json
import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from incremental_intelligence.access import (
    AccessAuthorityUnavailable,
    EngagementAccess,
    can_view_intelligence,
    load_engagement_snapshot,
    resolve_engagement_access,
)
from incremental_intelligence.context import (
    build_applicability,
    build_context_profile,
)
from incremental_intelligence.models import (
    KIND_INEFFECTIVE_APPROACH,
    KIND_VERIFIED_ANGLE,
    STATE_CONFLICTED,
    STATE_CURRENT,
    STATE_INVALIDATED,
    STATE_STALE,
    STATE_SUPERSEDED,
    VERIFICATION_DIAGNOSTIC,
    VERIFICATION_VERIFIED,
    ContextProfile,
    IntelligenceRecord,
    Provenance,
    canonical_intelligence_key,
    compute_confidence,
    utc_now_iso,
)
from incremental_intelligence.recall import render_intelligence_packet
from incremental_intelligence.relevance import CandidateEvaluation, evaluate_record
from incremental_intelligence.store import (
    IncrementalIntelligenceStore,
    MalformedIntelligenceRecord,
    get_incremental_store,
)
from spec.models import (
    RECORD_KIND_DIAGNOSTIC,
    RECORD_KIND_EXPERIENCE,
    ExperienceRecord,
)
from spec.redaction import sanitize_text, sanitize_value

logger = logging.getLogger(__name__)

#: Feature flag (on by default, matching SPEC). An explicit 0 disables it.
INCREMENTAL_INTELLIGENCE_FEATURE_FLAG = "INCREMENTAL_INTELLIGENCE"


def incremental_intelligence_enabled() -> bool:
    """Whether Incremental Intelligence is enabled in this process."""
    try:
        from feature_flags import is_enabled

        return bool(is_enabled(INCREMENTAL_INTELLIGENCE_FEATURE_FLAG, default=True))
    except Exception:  # noqa: BLE001 - a broken flag read is "off"
        return False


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


@dataclass
class _Boundary:
    engagement_id: str
    tenant_id: str
    access: EngagementAccess
    snapshot: dict[str, Any]


class _BoundaryError(RuntimeError):
    pass


@dataclass
class _HeadRead:
    heads: list[Any] = field(default_factory=list)
    malformed: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    failed: bool = False


def _method_overridden(instance: Any, method_name: str, base_class: Any) -> bool:
    """Whether *instance* implements *method_name* itself (not the base stub)."""
    method = getattr(instance, method_name, None)
    if not callable(method):
        return False
    base = getattr(base_class, method_name, None) if base_class is not None else None
    if base is None:
        return True
    method_impl = getattr(method, "__func__", method)
    base_impl = getattr(base, "__func__", base)
    return method_impl is not base_impl


class IntelligenceList(list):
    """List of visible intelligence records with read-completeness state."""

    def __init__(
        self,
        values: Any = (),
        *,
        malformed: list[str] | None = None,
        incomplete: list[str] | None = None,
        available: bool = True,
        reason: str = "",
    ) -> None:
        super().__init__(values)
        self.malformed = list(malformed or [])
        self.incomplete = list(incomplete or [])
        self.available = bool(available)
        self.reason = reason

    @property
    def complete(self) -> bool:
        return self.available and not self.incomplete


class UsageHistory(list):
    """List of visible usage events with read-completeness state."""

    def __init__(
        self,
        values: Any = (),
        *,
        incomplete: list[str] | None = None,
        available: bool = True,
        reason: str = "",
    ) -> None:
        super().__init__(values)
        self.incomplete = list(incomplete or [])
        self.available = bool(available)
        self.reason = reason

    @property
    def complete(self) -> bool:
        return self.available and not self.incomplete


@dataclass
class RetrievalResult:
    engagement_id: str
    available: bool = True
    authorized: bool = True
    reason: str = ""
    recommendations: list[CandidateEvaluation] = field(default_factory=list)
    avoid: list[CandidateEvaluation] = field(default_factory=list)
    excluded: list[CandidateEvaluation] = field(default_factory=list)
    malformed: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    packet: str = ""
    usage_recorded: bool = False
    usage_error: str = ""
    context_digest: str = ""

    @property
    def applicable(self) -> list[CandidateEvaluation]:
        return list(self.recommendations)

    @property
    def complete(self) -> bool:
        return self.available and not self.incomplete

    def recommended_ids(self) -> list[str]:
        return [item.record.intelligence_id for item in self.recommendations]

    def recommended_tools(self) -> list[str]:
        tools: list[str] = []
        for item in self.recommendations:
            for tool in item.record.tool_sequence:
                if tool and tool not in tools:
                    tools.append(tool)
        return tools

    def ineffective_tools(self) -> list[str]:
        tools: list[str] = []
        for item in self.avoid:
            for tool in item.record.tool_sequence:
                if tool and tool not in tools:
                    tools.append(tool)
        return tools

    @staticmethod
    def _evaluation_dict(item: CandidateEvaluation) -> dict[str, Any]:
        return {
            "intelligence": item.record.to_public_dict(),
            "score": item.score,
            "role": item.role,
            "matched_context": list(item.matched_context),
            "differences": list(item.differences),
            "freshness": item.freshness,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "available": self.available,
            "authorized": self.authorized,
            "reason": self.reason,
            "recommendations": [
                self._evaluation_dict(item) for item in self.recommendations
            ],
            "avoid": [self._evaluation_dict(item) for item in self.avoid],
            "excluded": [
                {
                    "intelligence_id": item.record.intelligence_id,
                    "version": item.record.version,
                    "state": item.record.state,
                    "reasons": list(item.exclusions),
                }
                for item in self.excluded
            ],
            "malformed": list(self.malformed),
            "incomplete": list(self.incomplete),
            "complete": self.complete,
            "packet": self.packet,
            "usage_recorded": self.usage_recorded,
            "usage_error": self.usage_error,
            "context_digest": self.context_digest,
            "authorization": {
                "grants_execution": False,
                "note": (
                    "Retrieved intelligence is historical hypotheses only; "
                    "current scope, policy and verification decide every action."
                ),
            },
        }


@dataclass
class AccumulationResult:
    engagement_id: str
    available: bool = True
    authorized: bool = True
    reason: str = ""
    created: int = 0
    updated: int = 0
    duplicate: int = 0
    conflicted: int = 0
    stale: int = 0
    invalidated: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "available": self.available,
            "authorized": self.authorized,
            "reason": self.reason,
            "created": self.created,
            "updated": self.updated,
            "duplicate": self.duplicate,
            "conflicted": self.conflicted,
            "stale": self.stale,
            "invalidated": self.invalidated,
            "skipped": self.skipped,
            "errors": list(self.errors[:50]),
            "records": list(self.records[:100]),
        }


@dataclass
class IntelligenceDecision:
    recorded: bool
    reason: str
    relation: str = ""
    record: IntelligenceRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "recorded": self.recorded,
            "reason": self.reason,
            "relation": self.relation,
            "intelligence_id": self.record.intelligence_id if self.record else "",
            "version": self.record.version if self.record else 0,
            "state": self.record.state if self.record else "",
        }


# ── helpers ────────────────────────────────────────────────────────────────


def _prohibited_methods(engagement_id: str) -> tuple[str, ...]:
    """Read-only policy constraint; execution remains the authoritative gate."""
    try:
        from spec.service import _prohibited_methods as read_prohibited

        return read_prohibited(engagement_id)
    except Exception:  # noqa: BLE001 - best-effort constraint
        return ()


def _sanitize_list(values: Any) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in values or []:
        text = sanitize_text(str(item or "")).strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(text)
    return result


def _sanitize_context(context: ContextProfile) -> ContextProfile:
    from spec.models import EnvironmentProfile

    envs: list[dict[str, Any]] = []
    for env in context.environment_profiles():
        cleaned = EnvironmentProfile(
            platform=sanitize_text(env.platform),
            operating_system=sanitize_text(env.operating_system),
            service=sanitize_text(env.service),
            service_version=sanitize_text(env.service_version),
            initial_access=sanitize_text(env.initial_access),
            privileges=_sanitize_list(env.privileges),
            configuration_assumptions=_sanitize_list(env.configuration_assumptions),
            prerequisites=_sanitize_list(env.prerequisites),
            limitations=_sanitize_list(env.limitations),
            available_tools=_sanitize_list(env.available_tools),
        )
        envs.append(cleaned.to_dict())
    return ContextProfile(
        technologies=_sanitize_list(context.technologies),
        architecture=_sanitize_list(context.architecture),
        infrastructure=_sanitize_list(context.infrastructure),
        asset_relationships=_sanitize_list(context.asset_relationships),
        vulnerability_classes=_sanitize_list(context.vulnerability_classes),
        security_controls=_sanitize_list(context.security_controls),
        conditions=_sanitize_list(context.conditions),
        environments=envs,
    )


def _sanitize_provenance(provenance: Provenance) -> Provenance:
    cleaned = Provenance.from_dict(provenance.to_dict())
    # Identifiers (engagement, experience, verification result, contract and
    # verifier) are authoritative opaque references copied from the validated
    # SPEC/verification row; redacting them would break provenance and tenant
    # ownership checks. Free-text fields are sanitized.
    if (
        cleaned.original_reference
        and cleaned.original_reference not in cleaned.evidence_refs
    ):
        cleaned.original_reference = sanitize_text(cleaned.original_reference)[:300]
    cleaned.applicable_technologies = _sanitize_list(cleaned.applicable_technologies)
    cleaned.conditions = _sanitize_list(cleaned.conditions)
    cleaned.limitations = _sanitize_list(cleaned.limitations)
    # Evidence references are opaque identifiers, kept as the authoritative
    # verification row wrote them (same rule as SPEC).
    return cleaned


def _sanitize_evidence_ref(value: Any) -> str:
    """Sanitize caller-supplied evidence references before storage/exposure."""
    return sanitize_text(str(value or "")).strip()[:500]


def _explicit_true(value: Any) -> bool:
    """Return True only for an explicit true boolean (or SQLite integer 1)."""
    if value is True:
        return True
    return isinstance(value, int) and not isinstance(value, bool) and value == 1


def _captured_verification_refs(row: Any) -> set[str]:
    """Authoritative references captured by one verification row."""
    if not isinstance(row, dict):
        return set()
    captured: set[str] = set()
    for field_name in ("evidence_refs", "control_refs"):
        value = row.get(field_name)
        if isinstance(value, str) and value.strip():
            try:
                value = json.loads(value)
            except ValueError:
                value = []
        if isinstance(value, (list, tuple)):
            for item in value:
                text = str(item or "").strip()
                if text:
                    captured.add(text)
    artifacts = row.get("artifacts")
    if isinstance(artifacts, str) and artifacts.strip():
        try:
            artifacts = json.loads(artifacts)
        except ValueError:
            artifacts = []
    if isinstance(artifacts, (list, tuple)):
        for artifact in artifacts:
            if isinstance(artifact, dict):
                path = str(artifact.get("path") or "").strip()
                if path:
                    captured.add(path)
    return captured


def _sanitize_intelligence(record: IntelligenceRecord) -> IntelligenceRecord:
    cleaned = IntelligenceRecord.from_dict(copy.deepcopy(record.to_dict()))
    cleaned.category = sanitize_text(cleaned.category)[:160]
    cleaned.objective = sanitize_text(cleaned.objective)[:400]
    cleaned.rationale = sanitize_text(cleaned.rationale)[:1000]
    cleaned.expected_result = sanitize_text(cleaned.expected_result)[:500]
    cleaned.tool_sequence = _sanitize_list(cleaned.tool_sequence)
    steps: list[dict[str, Any]] = []
    for step in cleaned.steps:
        if not isinstance(step, dict):
            continue
        steps.append(
            {
                "stage": sanitize_text(step.get("stage", ""))[:120],
                "tool": sanitize_text(step.get("tool", ""))[:120],
                "parameters": sanitize_value(step.get("parameters") or {}),
                "expected_observation": sanitize_text(
                    step.get("expected_observation", "")
                )[:300],
                "notes": sanitize_text(step.get("notes", ""))[:300],
            }
        )
    cleaned.steps = steps
    cleaned.applicability = _sanitize_context(cleaned.applicability)
    cleaned.provenance = [_sanitize_provenance(item) for item in cleaned.provenance]
    cleaned.known_limitations = _sanitize_list(cleaned.known_limitations)
    cleaned.change_reason = sanitize_text(cleaned.change_reason)[:500]
    cleaned.conflict_details = [
        sanitize_value(conflict) if isinstance(conflict, dict) else conflict
        for conflict in cleaned.conflict_details
    ]
    lifecycle_events: list[dict[str, Any]] = []
    for event in cleaned.lifecycle_events:
        if not isinstance(event, dict):
            continue
        safe = dict(event)
        safe["reason"] = sanitize_text(str(safe.get("reason") or ""))[:500]
        for ref_key in ("evidence_refs", "validated_evidence_refs"):
            refs = safe.get(ref_key)
            if isinstance(refs, list):
                safe[ref_key] = [
                    cleaned
                    for cleaned in (_sanitize_evidence_ref(ref) for ref in refs)
                    if cleaned
                ]
        for key in ("actor_engagement_id", "superseded_by"):
            if key in safe:
                safe[key] = str(safe.get(key) or "").strip()
        lifecycle_events.append(safe)
    cleaned.lifecycle_events = lifecycle_events
    if not cleaned.confidence_basis:
        cleaned.confidence, cleaned.confidence_basis = compute_confidence(
            cleaned.provenance, kind=cleaned.kind
        )
    return cleaned


def _is_verified_spec_record(record: ExperienceRecord) -> bool:
    return (
        record.record_kind == RECORD_KIND_EXPERIENCE
        and record.state in ("verified", "revalidated")
        and bool(record.independently_verified)
        and str(record.proof_status or "").strip().lower() == "reproduced"
        and bool(record.evidence_refs)
    )


def _provenance_identity(prov: Provenance) -> tuple:
    return (
        str(prov.source_engagement_id or ""),
        str(prov.source_experience_id or ""),
        str(prov.verification_result_id or ""),
        tuple(sorted(prov.evidence_refs)),
        str(prov.verification_status or ""),
    )


def _normalise_text(value: Any) -> str:
    return " ".join(sanitize_text(str(value or "")).split()).lower()


def _validate_spec_provenance(
    record: ExperienceRecord, *, tenant_id: str
) -> str | None:
    """Re-validate the authoritative verification a SPEC record cites.

    SPEC's learner performed these checks when the record was written; the
    accumulator checks them again from the authoritative row so a stale,
    tampered or malformed record cannot become verified intelligence.
    """
    if not _is_verified_spec_record(record):
        return "SPEC record is not a reusable verified experience"
    if not str(record.verification_result_id or "").strip():
        return "the SPEC record cites no persisted verification result"
    for name in (
        "verification_contract_id",
        "verification_contract_version",
        "verifier_id",
        "verifier_version",
    ):
        if not str(getattr(record, name, "") or "").strip():
            return f"the SPEC record is missing {name}"
    verified_at = record.authoritative_verified_at()
    if _parse_instant(verified_at) is None:
        return "the SPEC record has no valid verification timestamp"

    source_engagement = str(record.source_engagement_id or "").strip()
    evidence_engagement = str(
        record.evidence_engagement_id or record.source_engagement_id or ""
    ).strip()
    if not source_engagement:
        return "the SPEC record names no source engagement"
    if not evidence_engagement:
        return "the SPEC record names no evidence engagement"
    if evidence_engagement != source_engagement:
        return (
            "the SPEC record's evidence engagement differs from its source "
            "engagement"
        )
    try:
        from spec.tenancy import resolve_engagement_tenant

        owner = resolve_engagement_tenant(evidence_engagement, require=True)
    except Exception as exc:  # noqa: BLE001 - unresolved ownership is a refusal
        return f"the evidence engagement tenant could not be resolved: {exc}"
    if owner != tenant_id:
        return "the SPEC verification evidence belongs to a different tenant"

    try:
        from spec.verification_authority import (
            load_verification_record,
            validate_record,
        )

        row = load_verification_record(record.verification_result_id)
    except Exception as exc:  # noqa: BLE001 - unresolved authority fails closed
        return f"no authoritative verification record: {exc}"

    error = validate_record(
        row,
        engagement_id=evidence_engagement,
        tenant_id=tenant_id,
        proof_status=record.proof_status,
        contract_id=record.verification_contract_id,
        contract_version=record.verification_contract_version,
        verifier_id=record.verifier_id,
        verifier_version=record.verifier_version,
        evidence_refs=list(record.evidence_refs),
        verification_timestamp=verified_at,
    )
    if error is not None:
        return f"authoritative verification validation failed: {error}"

    package = row.get("evidence")
    if not isinstance(package, dict):
        try:
            import json

            package = (
                json.loads(package)
                if isinstance(package, str) and package.strip()
                else {}
            )
        except (TypeError, ValueError):
            package = {}
    real_http = isinstance(package, dict) and package.get("real_http") is True
    if not real_http:
        return "the authoritative verification did not attest real target interaction"

    evidence = {
        "proof_status": record.proof_status,
        "proof_evidence_refs": list(record.evidence_refs),
        "real_http": True,
        "verification_contract_id": record.verification_contract_id,
        "verification_contract_version": record.verification_contract_version,
        "verifier_id": record.verifier_id,
        "verifier_version": record.verifier_version,
        "verification_timestamp": verified_at,
    }
    try:
        from database.verification_provenance import verifier_provenance_error

        error = verifier_provenance_error(evidence, source_tool=None)
    except Exception as exc:  # noqa: BLE001 - unreadable provenance fails closed
        return f"verifier provenance could not be checked: {exc}"
    if error is not None:
        return f"verifier provenance is not canonical: {error}"

    try:
        from tools.verification.contracts import (
            check_contract_passed,
            contract_by_id,
        )

        contract = contract_by_id(record.verification_contract_id)
    except Exception as exc:  # noqa: BLE001 - unreadable catalogue is not a pass
        return f"the verification catalogue could not be read: {exc}"
    if contract is None:
        return (
            f"contract {record.verification_contract_id!r} is not in the "
            "verification catalogue"
        )
    error = check_contract_passed(
        contract,
        verifier_id=record.verifier_id,
        verifier_version=record.verifier_version,
        contract_version=record.verification_contract_version,
    )
    if error is not None:
        return error
    return None


class IncrementalIntelligenceService:
    """The one facade for retrieval, accumulation and knowledge evolution."""

    def __init__(
        self,
        store: IncrementalIntelligenceStore | None = None,
        *,
        spec_store: Any = None,
        spec_service: Any = None,
        clock: Any = None,
    ) -> None:
        self._store = store
        self._store_lock = threading.Lock()
        self.spec_store = spec_store
        self.spec_service = spec_service
        self._clock = clock

    # ── infrastructure ─────────────────────────────────────────────────

    @property
    def store(self) -> IncrementalIntelligenceStore:
        with self._store_lock:
            if self._store is None:
                self._store = get_incremental_store()
            return self._store

    def _now(self, now: datetime | None = None) -> datetime:
        if now is not None:
            return now
        if self._clock is not None:
            try:
                value = self._clock()
                if isinstance(value, datetime):
                    return value if value.tzinfo else value.replace(tzinfo=UTC)
            except Exception:  # noqa: BLE001 - clock is optional
                pass
        return datetime.now(UTC)

    def _resolve_boundary(self, engagement_id: str) -> _Boundary:
        identifier = str(engagement_id or "").strip()
        if not identifier:
            raise _BoundaryError("an engagement id is required")
        try:
            from spec.tenancy import resolve_engagement_tenant

            tenant_id = resolve_engagement_tenant(identifier, require=True)
        except Exception as exc:  # noqa: BLE001 - unresolved tenant fails closed
            raise _BoundaryError(
                f"the tenant of engagement {identifier} could not be resolved: {exc}"
            ) from exc
        if not tenant_id:
            raise _BoundaryError(
                f"engagement {identifier} has no authoritative tenant; "
                "cross-engagement intelligence is refused"
            )
        try:
            snapshot = load_engagement_snapshot(identifier)
        except AccessAuthorityUnavailable as exc:
            raise _BoundaryError(str(exc)) from exc
        if snapshot is None:
            raise _BoundaryError(f"engagement {identifier} does not exist")
        access = resolve_engagement_access(identifier, snapshot=snapshot)
        if not access.tenant_id or access.tenant_id != tenant_id:
            raise _BoundaryError(
                "the engagement's authoritative tenant does not match its record"
            )
        return _Boundary(
            engagement_id=identifier,
            tenant_id=tenant_id,
            access=access,
            snapshot=snapshot,
        )

    def _access_for_source(
        self,
        source_engagement_id: str,
        cache: dict[str, EngagementAccess | str],
    ) -> EngagementAccess | None:
        if not source_engagement_id:
            return None
        if source_engagement_id in cache:
            cached = cache[source_engagement_id]
            return cached if isinstance(cached, EngagementAccess) else None
        try:
            access = resolve_engagement_access(source_engagement_id)
        except Exception as exc:  # noqa: BLE001 - unresolved source is refused
            cache[source_engagement_id] = str(exc)
            return None
        cache[source_engagement_id] = access
        return access

    def _read_all_heads(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
    ) -> _HeadRead:
        """Read matching heads through stable keyset pages when available."""
        result = _HeadRead()
        if not tenant_id:
            return result
        page_size = 500
        cursor: tuple[Any, str] | None = None
        page_method = getattr(self.store, "query_heads_reporting_page", None)
        supports_keyset = _method_overridden(
            self.store, "query_heads_reporting_page", IncrementalIntelligenceStore
        )
        while True:
            if supports_keyset:
                try:
                    page, page_errors, next_cursor = page_method(
                        tenant_id,
                        states=states,
                        kinds=kinds,
                        limit=page_size,
                        after_created_at=cursor[0] if cursor is not None else None,
                        after_intelligence_id=cursor[1] if cursor is not None else "",
                    )
                except NotImplementedError:
                    supports_keyset = False
                    if cursor is not None:
                        result.failed = True
                        result.incomplete.append(
                            "intelligence keyset pagination became unavailable; "
                            "remaining rows could not be read"
                        )
                        break
                    continue
                except Exception as exc:  # noqa: BLE001 - report incomplete read
                    result.failed = True
                    result.incomplete.append(
                        f"intelligence store unavailable: {exc}"
                    )
                    break
            else:
                if not callable(getattr(self.store, "query_heads_reporting", None)):
                    result.failed = True
                    result.incomplete.append(
                        "intelligence store does not support keyset pagination; "
                        "remaining rows could not be read"
                    )
                    break
                try:
                    page, page_errors = self.store.query_heads_reporting(
                        tenant_id,
                        states=states,
                        kinds=kinds,
                        limit=page_size,
                    )
                except Exception as exc:  # noqa: BLE001 - report incomplete read
                    result.failed = True
                    result.incomplete.append(
                        f"intelligence store unavailable: {exc}"
                    )
                    break
                next_cursor = None
            result.heads.extend(page)
            result.malformed.extend(page_errors)
            raw_count = len(page) + len(page_errors)
            if raw_count == 0:
                break
            if not supports_keyset:
                if raw_count >= page_size:
                    result.incomplete.append(
                        "intelligence store does not support keyset pagination; "
                        "remaining rows could not be read"
                    )
                break
            if next_cursor is None or next_cursor == cursor:
                if raw_count >= page_size:
                    result.incomplete.append(
                        "intelligence pagination did not advance; remaining rows "
                        "could not be read"
                    )
                break
            cursor = next_cursor
            if raw_count < page_size:
                break
        return result

    def _can_view(
        self,
        boundary: _Boundary,
        record: IntelligenceRecord,
        cache: dict[str, EngagementAccess | str],
    ) -> tuple[bool, str]:
        """Authorize the record and every contributing provenance source."""
        record_project = str(getattr(record, "project_id", "") or "").strip()
        boundary_project = str(boundary.access.project_id or "").strip()
        if record_project != boundary_project:
            if not record_project or not boundary_project:
                return False, "project isolation: project id is missing on one side"
            return (
                False,
                "project isolation: record scope does not match the current engagement",
            )
        if not record.provenance:
            return False, "intelligence record has no verifiable source engagement"
        verified_any = False
        for item in record.provenance:
            source_id = str(item.source_engagement_id or "").strip()
            if not source_id:
                return (
                    False,
                    "intelligence record has a provenance entry without a source engagement",
                )
            if source_id == boundary.engagement_id:
                source_access = boundary.access
            else:
                source_access = self._access_for_source(source_id, cache)
                if source_access is None:
                    return (
                        False,
                        "a contributing source engagement could not be verified",
                    )
            if str(source_access.project_id or "").strip() != record_project:
                return (
                    False,
                    "project isolation: a contributing source has a different scope",
                )
            allowed, why = can_view_intelligence(
                boundary.access, source_access, tenant_id=boundary.tenant_id
            )
            if not allowed:
                return False, why
            verified_any = True
        if not verified_any:
            return False, "intelligence record has no verifiable source engagement"
        return True, "all contributing sources are authorized"

    def _can_mutate(
        self,
        boundary: _Boundary,
        record: IntelligenceRecord,
        *,
        require_explicit: bool = False,
    ) -> tuple[bool, str]:
        """Authorize a state change separately from read visibility."""
        access = boundary.access
        if access.mutation_explicit and not access.mutation_enabled:
            return False, "intelligence mutation is explicitly disabled for this engagement"
        if require_explicit:
            if access.mutation_enabled:
                return True, "explicit intelligence mutation permission granted"
            return (
                False,
                "supersession requires explicit intelligence mutation permission "
                "(project-level approval)",
            )
        if access.mutation_enabled:
            return True, "intelligence mutation permission granted"
        sources = {
            str(item.source_engagement_id or "").strip()
            for item in record.provenance
            if str(item.source_engagement_id or "").strip()
        }
        if boundary.engagement_id in sources:
            return True, "source engagement mutating its own intelligence"
        return (
            False,
            "read access does not permit modifying intelligence; an authorized "
            "source engagement or project-level intelligence mutation permission "
            "is required",
        )

    # ── retrieval ──────────────────────────────────────────────────────

    def retrieve(
        self,
        engagement_id: str,
        *,
        objective: str = "",
        category: str = "",
        context: ContextProfile | dict[str, Any] | None = None,
        recon_context: Any = None,
        graph_context: Any = None,
        findings: list[dict[str, Any]] | None = None,
        available_tools: list[str] | None = None,
        limit: int = 3,
        record_usage: bool = True,
        purpose: str = "retrieval",
        now: datetime | None = None,
    ) -> RetrievalResult:
        result = RetrievalResult(engagement_id=str(engagement_id or ""))
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError as exc:
            result.authorized = False
            result.reason = str(exc)
            return result
        if not boundary.access.read_enabled:
            result.authorized = False
            result.reason = (
                "intelligence access is disabled for this engagement"
                + (f" ({boundary.access.reason})" if boundary.access.reason else "")
            )
            return result

        context_profile = build_context_profile(
            engagement_id=boundary.engagement_id,
            engagement_record=boundary.snapshot,
            explicit=context,
            recon_context=recon_context,
            graph_context=graph_context,
            findings=findings,
        )
        result.context_digest = context_profile.digest()
        moment = self._now(now)

        try:
            read = self._read_all_heads(boundary.tenant_id)
        except Exception as exc:  # noqa: BLE001 - retrieval failure is non-fatal
            result.available = False
            result.reason = f"intelligence store unavailable: {exc}"
            result.incomplete.append(result.reason)
            return result
        result.malformed = list(read.malformed)
        result.incomplete = list(read.incomplete)
        if read.failed:
            result.available = False
            result.reason = (
                read.incomplete[0]
                if read.incomplete
                else "intelligence store unavailable"
            )
            return result
        heads = read.heads

        prohibited = _prohibited_methods(boundary.engagement_id)
        tools = list(available_tools or ())
        source_cache: dict[str, EngagementAccess | str] = {}
        for record in heads:
            allowed, access_reason = self._can_view(boundary, record, source_cache)
            if not allowed:
                result.excluded.append(
                    CandidateEvaluation(
                        record=record,
                        applicable=False,
                        exclusions=[access_reason],
                    )
                )
                continue
            evaluation = evaluate_record(
                record,
                context=context_profile,
                objective=objective,
                category=category,
                available_tools=tools,
                prohibited_methods=prohibited,
                now=moment,
            )
            if evaluation.role == "recommendation":
                result.recommendations.append(evaluation)
            elif evaluation.role == "avoid":
                result.avoid.append(evaluation)
            else:
                result.excluded.append(evaluation)

        result.recommendations.sort(
            key=lambda item: (
                -item.score,
                -item.record.confidence,
                item.record.intelligence_id,
            )
        )
        result.avoid.sort(
            key=lambda item: (-item.score, item.record.intelligence_id)
        )
        max_items = max(1, int(limit))
        result.recommendations = result.recommendations[:max_items]
        result.avoid = result.avoid[: max_items + 2]

        if record_usage:
            failures: list[str] = []
            for evaluation in result.recommendations:
                try:
                    self.store.record_usage(
                        boundary.tenant_id,
                        {
                            "intelligence_id": evaluation.record.intelligence_id,
                            "intelligence_version": evaluation.record.version,
                            "engagement_id": boundary.engagement_id,
                            "purpose": purpose,
                            "decision": "retrieved",
                            "objective": sanitize_text(objective)[:500],
                            "context_digest": result.context_digest,
                            "detail": {
                                "score": evaluation.score,
                                "matched_context": evaluation.matched_context[:5],
                            },
                        },
                    )
                except Exception as exc:  # noqa: BLE001 - usage is non-fatal
                    failures.append(str(exc))
            for evaluation in result.avoid:
                try:
                    self.store.record_usage(
                        boundary.tenant_id,
                        {
                            "intelligence_id": evaluation.record.intelligence_id,
                            "intelligence_version": evaluation.record.version,
                            "engagement_id": boundary.engagement_id,
                            "purpose": purpose,
                            "decision": "flagged_ineffective",
                            "objective": sanitize_text(objective)[:500],
                            "context_digest": result.context_digest,
                            "detail": {"score": evaluation.score},
                        },
                    )
                except Exception as exc:  # noqa: BLE001 - usage is non-fatal
                    failures.append(str(exc))
            result.usage_recorded = not failures
            result.usage_error = "; ".join(failures[:3])

        result.packet = render_intelligence_packet(
            recommendations=result.recommendations, avoid=result.avoid
        )
        if result.recommendations:
            result.reason = (
                f"{len(result.recommendations)} relevant historical "
                "hypothesis(es); independent verification required"
            )
        elif result.avoid:
            result.reason = (
                f"{len(result.avoid)} previously ineffective approach(es) found; "
                "no verified angle matched"
            )
        elif result.excluded:
            result.reason = "no intelligence matched the current context"
        else:
            result.reason = "no stored intelligence is available"
        return result

    # ── usage ──────────────────────────────────────────────────────────

    def record_usage(
        self,
        engagement_id: str,
        intelligence_id: str,
        *,
        decision: str,
        purpose: str = "usage",
        detail: dict[str, Any] | None = None,
        objective: str = "",
        context_digest: str = "",
    ) -> bool:
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError:
            return False
        if not boundary.access.read_enabled:
            return False
        if not str(intelligence_id or "").strip():
            return False
        try:
            head = self.store.get_head(boundary.tenant_id, intelligence_id)
        except Exception:  # noqa: BLE001 - usage failure is non-fatal
            return False
        if head is None:
            return False
        cache: dict[str, EngagementAccess | str] = {}
        allowed, _reason = self._can_view(boundary, head, cache)
        if not allowed:
            return False
        try:
            self.store.record_usage(
                boundary.tenant_id,
                {
                    "intelligence_id": head.intelligence_id,
                    "intelligence_version": head.version,
                    "engagement_id": boundary.engagement_id,
                    "purpose": str(purpose or "usage")[:60],
                    "decision": str(decision or "used")[:60],
                    "objective": sanitize_text(objective)[:500],
                    "context_digest": str(context_digest or ""),
                    "detail": sanitize_value(detail or {}),
                },
            )
        except Exception as exc:  # noqa: BLE001 - usage is non-fatal
            logger.debug("Intelligence usage could not be recorded: %s", exc)
            return False
        return True

    # ── accumulation ───────────────────────────────────────────────────

    def _spec_records_for_engagement(
        self, tenant_id: str, engagement_id: str
    ) -> tuple[list[ExperienceRecord], list[str]]:
        spec_store = self.spec_store
        if spec_store is None and self.spec_service is not None:
            spec_store = getattr(self.spec_service, "store", None)
        if spec_store is None:
            from spec.store import get_spec_store

            spec_store = get_spec_store()
        page_size = 500
        records: list[ExperienceRecord] = []
        errors: list[str] = []
        seen: set[tuple[str, str]] = set()
        page_method = getattr(spec_store, "query_page", None)
        try:
            from spec.store import SpecStore as _SpecStoreBase
        except Exception:  # noqa: BLE001 - duck-typed stores still work
            _SpecStoreBase = None
        supports_keyset = _method_overridden(
            spec_store, "query_page", _SpecStoreBase
        )
        for record_kind in (RECORD_KIND_EXPERIENCE, RECORD_KIND_DIAGNOSTIC):
            cursor: tuple[Any, str] | None = None
            while True:
                if supports_keyset:
                    try:
                        batch, next_cursor = page_method(
                            tenant_id,
                            record_kind=record_kind,
                            source_engagement_id=engagement_id,
                            limit=page_size,
                            after_created_at=cursor[0] if cursor is not None else None,
                            after_experience_id=cursor[1] if cursor is not None else "",
                            include_inconsistent=True,
                        )
                    except NotImplementedError:
                        supports_keyset = False
                        if cursor is not None:
                            errors.append(
                                f"SPEC {record_kind} keyset pagination became "
                                "unavailable; remaining records could not be read"
                            )
                            break
                        continue
                else:
                    batch = spec_store.query(
                        tenant_id,
                        record_kind=record_kind,
                        source_engagement_id=engagement_id,
                        limit=page_size,
                        include_inconsistent=True,
                    )
                    next_cursor = None
                if not batch:
                    break
                for record in batch:
                    if not isinstance(record, ExperienceRecord):
                        continue
                    source = str(
                        record.source_engagement_id or record.evidence_engagement_id or ""
                    ).strip()
                    if source != engagement_id:
                        continue
                    identity = (
                        str(record.experience_id or ""),
                        str(record.record_kind or ""),
                    )
                    if identity in seen:
                        continue
                    seen.add(identity)
                    records.append(record)
                if not supports_keyset:
                    if len(batch) >= page_size:
                        errors.append(
                            f"SPEC {record_kind} store does not support keyset "
                            "pagination; remaining records could not be read"
                        )
                    break
                if next_cursor is None or next_cursor == cursor:
                    if len(batch) >= page_size:
                        errors.append(
                            f"SPEC {record_kind} pagination did not advance; "
                            "remaining records could not be read"
                        )
                    break
                cursor = next_cursor
                if len(batch) < page_size:
                    break
        records.sort(
            key=lambda item: (
                str(item.experience_id or ""),
                str(item.record_kind or ""),
            )
        )
        return records, errors

    def _build_verified_candidate(
        self,
        record: ExperienceRecord,
        *,
        tenant_id: str,
        base_context: ContextProfile,
        finding_references: dict[str, str],
        state: str = STATE_CURRENT,
        change_reason: str = "",
        project_id: str = "",
    ) -> IntelligenceRecord:
        applicability = build_applicability(
            environment=record.environment,
            base_context=base_context,
            category=record.category,
        )
        limitations = list(
            dict.fromkeys(
                [
                    *record.environment.limitations,
                    *record.reusability.known_failure_conditions,
                    "historical verification does not substitute for current verification",
                ]
            )
        )
        original_reference = (
            str(finding_references.get(record.experience_id) or "")
            or (record.tool_execution_refs[0] if record.tool_execution_refs else "")
            or (record.evidence_refs[0] if record.evidence_refs else "")
        )
        provenance = Provenance(
            source_engagement_id=record.source_engagement_id or record.evidence_engagement_id,
            source_experience_id=record.experience_id,
            verification_result_id=record.verification_result_id,
            evidence_engagement_id=(
                record.evidence_engagement_id or record.source_engagement_id
            ),
            original_reference=original_reference,
            discovered_at=record.created_at or utc_now_iso(),
            verified_at=record.authoritative_verified_at(),
            verification_status=VERIFICATION_VERIFIED,
            evidence_refs=list(record.evidence_refs),
            applicable_technologies=list(applicability.technologies),
            conditions=list(applicability.conditions),
            limitations=limitations,
            verification_contract_id=record.verification_contract_id,
            verification_contract_version=record.verification_contract_version,
            verifier_id=record.verifier_id,
            verifier_version=record.verifier_version,
            proof_status=record.proof_status,
            confidence=record.reusability.applicability_confidence,
        )
        kind = KIND_VERIFIED_ANGLE
        procedure_digest = record.procedure_digest()
        confidence, basis = compute_confidence([provenance], kind=kind)
        key = canonical_intelligence_key(
            tenant_id,
            kind,
            record.category,
            record.objective,
            procedure_digest,
            project_id=project_id,
        )
        return _sanitize_intelligence(
            IntelligenceRecord(
                intelligence_id=str(uuid.uuid4()),
                version=0,
                tenant_id=tenant_id,
                project_id=project_id,
                intelligence_key=key,
                kind=kind,
                state=state,
                verification_status=VERIFICATION_VERIFIED,
                category=record.category,
                objective=record.objective,
                rationale=record.rationale,
                tool_sequence=list(record.tool_sequence),
                steps=[step.to_dict() for step in record.steps],
                expected_result=record.expected_result,
                procedure_digest=procedure_digest,
                applicability=applicability,
                provenance=[provenance],
                confidence=confidence,
                confidence_basis=basis,
                known_limitations=limitations,
                created_at=record.created_at or utc_now_iso(),
                updated_at=utc_now_iso(),
                change_reason=change_reason,
            )
        )

    def _build_diagnostic_candidate(
        self,
        record: ExperienceRecord,
        *,
        tenant_id: str,
        base_context: ContextProfile,
        finding_references: dict[str, str],
        project_id: str = "",
    ) -> IntelligenceRecord | None:
        if record.record_kind != RECORD_KIND_DIAGNOSTIC:
            return None
        if not (record.category or record.objective or record.tool_sequence):
            return None
        # Only an actually failed attempt becomes ineffective-approach
        # diagnostic history. An unverified proof submission (outcome
        # "attempted") or a raw observation is not reusable intelligence.
        if str(record.outcome or "").strip().lower() != "unsuccessful":
            return None
        applicability = build_applicability(
            environment=record.environment,
            base_context=base_context,
            category=record.category,
        )
        limitations = list(
            dict.fromkeys(
                [
                    *record.environment.limitations,
                    "diagnostic history only; never verified intelligence",
                ]
            )
        )
        original_reference = (
            str(finding_references.get(record.experience_id) or "")
            or (record.tool_execution_refs[0] if record.tool_execution_refs else "")
            or (record.evidence_refs[0] if record.evidence_refs else "")
        )
        provenance = Provenance(
            source_engagement_id=record.source_engagement_id or record.evidence_engagement_id,
            source_experience_id=record.experience_id,
            verification_result_id=record.verification_result_id,
            evidence_engagement_id=(
                record.evidence_engagement_id or record.source_engagement_id
            ),
            original_reference=original_reference,
            discovered_at=record.created_at or utc_now_iso(),
            verified_at="",
            verification_status=VERIFICATION_DIAGNOSTIC,
            evidence_refs=list(record.evidence_refs),
            applicable_technologies=list(applicability.technologies),
            conditions=list(applicability.conditions),
            limitations=limitations,
            proof_status="",
            confidence=0.45,
        )
        kind = KIND_INEFFECTIVE_APPROACH
        procedure_digest = record.procedure_digest()
        confidence, basis = compute_confidence([provenance], kind=kind)
        key = canonical_intelligence_key(
            tenant_id,
            kind,
            record.category,
            record.objective,
            procedure_digest,
            project_id=project_id,
        )
        return _sanitize_intelligence(
            IntelligenceRecord(
                intelligence_id=str(uuid.uuid4()),
                version=0,
                tenant_id=tenant_id,
                project_id=project_id,
                intelligence_key=key,
                kind=kind,
                state=STATE_CURRENT,
                verification_status=VERIFICATION_DIAGNOSTIC,
                category=record.category,
                objective=record.objective,
                rationale=record.rationale,
                tool_sequence=list(record.tool_sequence),
                steps=[step.to_dict() for step in record.steps],
                expected_result=record.expected_result,
                procedure_digest=procedure_digest,
                applicability=applicability,
                provenance=[provenance],
                confidence=confidence,
                confidence_basis=basis,
                known_limitations=limitations,
                created_at=record.created_at or utc_now_iso(),
                updated_at=utc_now_iso(),
                change_reason=record.error or "recorded failed attempt",
            )
        )

    def _merge_provenance(
        self, existing: list[Provenance], incoming: Provenance
    ) -> list[Provenance]:
        merged = list(existing)
        identities = {_provenance_identity(item) for item in merged}
        if _provenance_identity(incoming) not in identities:
            merged.append(incoming)
        return merged

    def _same_discovery(self, head: IntelligenceRecord, incoming: Provenance) -> bool:
        for item in head.provenance:
            if incoming.source_experience_id and (
                item.source_experience_id == incoming.source_experience_id
                and item.source_engagement_id == incoming.source_engagement_id
                and item.verification_status == incoming.verification_status
            ):
                return True
            if (
                not incoming.source_experience_id
                and _provenance_identity(item) == _provenance_identity(incoming)
            ):
                return True
        return False

    def _merge_candidate(
        self, head: IntelligenceRecord, candidate: IntelligenceRecord
    ) -> IntelligenceRecord:
        merged = IntelligenceRecord.from_dict(copy.deepcopy(head.to_dict()))
        if str(merged.project_id or "").strip() != str(candidate.project_id or "").strip():
            raise ValueError("intelligence records from different project scopes cannot merge")
        incoming = candidate.primary_provenance
        if incoming is not None:
            merged.provenance = self._merge_provenance(merged.provenance, incoming)
        merged.applicability = merged.applicability.merge(candidate.applicability)
        merged.tool_sequence = list(
            dict.fromkeys([*merged.tool_sequence, *candidate.tool_sequence])
        )
        if not merged.steps and candidate.steps:
            merged.steps = copy.deepcopy(candidate.steps)
        if not merged.expected_result and candidate.expected_result:
            merged.expected_result = candidate.expected_result
        merged.known_limitations = list(
            dict.fromkeys([*merged.known_limitations, *candidate.known_limitations])
        )
        merged.confidence, merged.confidence_basis = compute_confidence(
            merged.provenance, kind=merged.kind
        )
        return _sanitize_intelligence(merged)

    def _expected_result_conflict(
        self, head: IntelligenceRecord, candidate: IntelligenceRecord
    ) -> bool:
        left = _normalise_text(head.expected_result)
        right = _normalise_text(candidate.expected_result)
        return bool(left and right and left != right)

    def _link_relationships(
        self, tenant_id: str, saved: IntelligenceRecord, spec_record: ExperienceRecord | None
    ) -> None:
        try:
            if spec_record is not None and spec_record.variant_of:
                read = self._read_all_heads(tenant_id)
                for sibling in read.heads:
                    if sibling.intelligence_id == saved.intelligence_id:
                        continue
                    if str(sibling.project_id or "").strip() != str(
                        saved.project_id or ""
                    ).strip():
                        continue
                    if any(
                        item.source_experience_id == spec_record.variant_of
                        for item in sibling.provenance
                    ):
                        self.store.append_link(
                            tenant_id,
                            saved.intelligence_id,
                            sibling.intelligence_id,
                            "variant_of",
                            f"SPEC variant of experience {spec_record.variant_of}",
                        )
                        break
        except Exception as exc:  # noqa: BLE001 - relationship is non-fatal
            logger.debug("Could not link related intelligence: %s", exc)

    def _append_version_loop(
        self,
        *,
        tenant_id: str,
        head: IntelligenceRecord,
        new_record: IntelligenceRecord,
    ) -> tuple[IntelligenceRecord | None, bool]:
        saved, appended = self.store.append_version(
            new_record, expected_version=head.version
        )
        return saved, appended

    def _upsert_candidate(
        self,
        candidate: IntelligenceRecord,
        *,
        spec_record: ExperienceRecord | None = None,
        allow_create: bool = True,
    ) -> tuple[str, IntelligenceRecord | None, str]:
        """Insert/append one candidate atomically with optimistic retries."""
        tenant = candidate.tenant_id
        key = candidate.intelligence_key
        if not tenant or not key:
            return "error", None, "candidate is missing tenant or intelligence key"
        for _attempt in range(8):
            try:
                head = self.store.find_by_key(tenant, key)
            except MalformedIntelligenceRecord as exc:
                return (
                    "error",
                    None,
                    f"existing intelligence record is malformed; refusing to overwrite: {exc}",
                )
            except Exception as exc:  # noqa: BLE001 - surfaced to caller
                return "error", None, str(exc)

            if head is None:
                if not allow_create or candidate.state != STATE_CURRENT:
                    return (
                        "skipped",
                        None,
                        "no existing intelligence record to transition",
                    )
                fresh = IntelligenceRecord.from_dict(copy.deepcopy(candidate.to_dict()))
                fresh.version = 0
                fresh.created_at = fresh.created_at or utc_now_iso()
                fresh.updated_at = utc_now_iso()
                if not fresh.confidence_basis:
                    fresh.confidence, fresh.confidence_basis = compute_confidence(
                        fresh.provenance, kind=fresh.kind
                    )
                try:
                    saved, created = self.store.create_head(fresh)
                except Exception as exc:  # noqa: BLE001 - record error, continue
                    return "error", None, str(exc)
                if created and saved is not None:
                    self._link_relationships(tenant, saved, spec_record)
                    return "created", saved, "new verified intelligence record"
                continue

            if head.kind != candidate.kind:
                return (
                    "skipped",
                    head,
                    "intelligence key collides with a different record kind",
                )
            if str(head.project_id or "").strip() != str(
                candidate.project_id or ""
            ).strip():
                return (
                    "skipped",
                    head,
                    "intelligence key collides with a different project scope",
                )

            incoming = candidate.primary_provenance
            if incoming is not None and self._same_discovery(head, incoming):
                if head.state == candidate.state:
                    return (
                        "duplicate",
                        head,
                        "this source discovery is already part of the intelligence record",
                    )
                # A stale head can be revalidated by a fresh discovery from the
                # same source; otherwise replaying an already-merged discovery
                # must not append another version or re-raise a conflict.
                if candidate.state not in (STATE_STALE, STATE_INVALIDATED) and not (
                    head.state == STATE_STALE and candidate.state == STATE_CURRENT
                ):
                    return (
                        "duplicate",
                        head,
                        "this source discovery is already part of the intelligence record",
                    )

            # State-only transitions (stale / invalidated from the source SPEC row).
            if candidate.state in (STATE_STALE, STATE_INVALIDATED):
                if head.state == candidate.state:
                    return ("duplicate", head, f"already {candidate.state}")
                if head.state == STATE_SUPERSEDED:
                    return (
                        "duplicate",
                        head,
                        "head is superseded; a lifecycle signal from an older "
                        "discovery cannot weaken supersession",
                    )
                if head.state == STATE_INVALIDATED and candidate.state == STATE_STALE:
                    return (
                        "duplicate",
                        head,
                        "head is already invalidated; stale cannot weaken it",
                    )
                new = self._merge_candidate(head, candidate)
                new.state = candidate.state
                new.change_reason = candidate.change_reason or f"marked {candidate.state}"
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return candidate.state, saved, new.change_reason
                continue

            if candidate.verification_status == VERIFICATION_DIAGNOSTIC:
                new = self._merge_candidate(head, candidate)
                if head.state == STATE_CURRENT:
                    new.state = STATE_CURRENT
                    action = "updated"
                else:
                    new.state = STATE_CONFLICTED
                    new.conflict_details = [
                        *new.conflict_details,
                        {
                            "reason": (
                                "diagnostic history recorded while head is "
                                f"{head.state!r}; explicit resolution required"
                            ),
                            "recorded_at": utc_now_iso(),
                        },
                    ]
                    action = "conflicted"
                new.change_reason = "additional diagnostic history from another discovery"
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return action, saved, new.change_reason
                continue

            # Verified-angle candidate against an existing head.
            if head.state == STATE_INVALIDATED or head.state == STATE_CONFLICTED:
                new = self._merge_candidate(head, candidate)
                new.state = STATE_CONFLICTED
                new.conflict_details = [
                    *new.conflict_details,
                    {
                        "reason": (
                            f"new verified discovery recorded while head is "
                            f"{head.state!r}; old provenance is preserved and "
                            "explicit resolution is required"
                        ),
                        "head_state": head.state,
                        "conflicting_source": (
                            incoming.to_dict() if incoming is not None else {}
                        ),
                        "recorded_at": utc_now_iso(),
                    },
                ]
                new.change_reason = "conflicting verified discovery"
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return "conflicted", saved, new.change_reason
                continue

            if self._expected_result_conflict(head, candidate):
                new = self._merge_candidate(head, candidate)
                new.state = STATE_CONFLICTED
                new.conflict_details = [
                    *new.conflict_details,
                    {
                        "reason": "verified discoveries disagree on expected result",
                        "existing_expected_result": sanitize_text(
                            head.expected_result
                        )[:300],
                        "conflicting_expected_result": sanitize_text(
                            candidate.expected_result
                        )[:300],
                        "existing_sources": [
                            item.source_experience_id for item in head.provenance
                        ],
                        "conflicting_source": (
                            incoming.to_dict() if incoming is not None else {}
                        ),
                        "recorded_at": utc_now_iso(),
                    },
                ]
                new.change_reason = (
                    "conflicting verified discovery; both provenances preserved"
                )
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return "conflicted", saved, new.change_reason
                continue

            if head.state == STATE_CURRENT:
                new = self._merge_candidate(head, candidate)
                new.state = STATE_CURRENT
                new.change_reason = (
                    "additional independent verification from engagement "
                    f"{incoming.source_engagement_id if incoming else 'unknown'}"
                )
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return "updated", saved, new.change_reason
                continue

            if head.state == STATE_STALE:
                new = self._merge_candidate(head, candidate)
                new.state = STATE_CURRENT
                new.change_reason = "revalidated by a fresh verified discovery"
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return "updated", saved, new.change_reason
                continue

            if head.state == STATE_SUPERSEDED:
                new = self._merge_candidate(head, candidate)
                new.state = STATE_CONFLICTED
                new.conflict_details = [
                    *new.conflict_details,
                    {
                        "reason": (
                            "new verified discovery for superseded intelligence; "
                            "explicit resolution required"
                        ),
                        "superseded_by": head.superseded_by,
                        "recorded_at": utc_now_iso(),
                    },
                ]
                new.change_reason = "conflicting discovery for superseded intelligence"
                try:
                    saved, appended = self._append_version_loop(
                        tenant_id=tenant, head=head, new_record=new
                    )
                except Exception as exc:  # noqa: BLE001
                    return "error", None, str(exc)
                if appended and saved is not None:
                    return "conflicted", saved, new.change_reason
                continue

            return ("skipped", head, f"head state {head.state!r} cannot absorb discovery")

        return (
            "error",
            None,
            "concurrent intelligence update could not be applied after retries",
        )

    def accumulate_for_engagement(
        self,
        engagement_id: str,
        *,
        context: ContextProfile | dict[str, Any] | None = None,
        recon_context: Any = None,
        graph_context: Any = None,
        findings: list[dict[str, Any]] | None = None,
        finding_references: dict[str, str] | None = None,
        now: datetime | None = None,
    ) -> AccumulationResult:
        result = AccumulationResult(engagement_id=str(engagement_id or ""))
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError as exc:
            result.authorized = False
            result.reason = str(exc)
            return result

        base_context = build_context_profile(
            engagement_id=boundary.engagement_id,
            engagement_record=boundary.snapshot,
            explicit=context,
            recon_context=recon_context,
            graph_context=graph_context,
            findings=findings,
        )
        if not boundary.access.read_enabled:
            result.authorized = False
            result.reason = (
                "intelligence access is disabled for this engagement"
                + (f" ({boundary.access.reason})" if boundary.access.reason else "")
            )
            return result
        if not boundary.access.share_enabled:
            result.authorized = False
            result.reason = (
                "intelligence sharing is disabled for this engagement"
                + (f" ({boundary.access.reason})" if boundary.access.reason else "")
            )
            return result
        try:
            records, spec_errors = self._spec_records_for_engagement(
                boundary.tenant_id, boundary.engagement_id
            )
        except Exception as exc:  # noqa: BLE001 - unavailable SPEC store
            result.available = False
            result.reason = f"SPEC store unavailable: {exc}"
            return result
        result.errors.extend(spec_errors)

        moment = self._now(now)
        references = dict(finding_references or {})
        for record in records:
            if record.tenant_id and record.tenant_id != boundary.tenant_id:
                result.errors.append(
                    f"experience {record.experience_id}: tenant mismatch; refused"
                )
                result.skipped += 1
                continue
            if not record.has_consistent_provenance():
                result.errors.append(
                    f"experience {record.experience_id}: the SPEC record's "
                    "evidence engagement differs from its source engagement"
                )
                result.skipped += 1
                continue
            try:
                state = str(record.state or "")
                if _is_verified_spec_record(record):
                    fresh, freshness_reason = record.is_fresh(moment)
                    candidate = self._build_verified_candidate(
                        record,
                        tenant_id=boundary.tenant_id,
                        base_context=base_context,
                        finding_references=references,
                        state=STATE_CURRENT if fresh else STATE_STALE,
                        change_reason=(
                            "" if fresh else f"source SPEC experience is stale: {freshness_reason}"
                        ),
                        project_id=boundary.access.project_id,
                    )
                    if fresh:
                        error = _validate_spec_provenance(
                            record, tenant_id=boundary.tenant_id
                        )
                        if error is not None:
                            result.errors.append(
                                f"experience {record.experience_id}: {error}"
                            )
                            result.skipped += 1
                            continue
                    action, saved, detail = self._upsert_candidate(
                        candidate,
                        spec_record=record,
                        allow_create=fresh,
                    )
                    self._count_outcome(result, action, saved, detail)
                    continue

                if (
                    record.record_kind == RECORD_KIND_EXPERIENCE
                    and record.independently_verified
                    and str(record.proof_status or "").strip().lower() == "reproduced"
                    and state in (STATE_STALE, STATE_INVALIDATED)
                ):
                    candidate = self._build_verified_candidate(
                        record,
                        tenant_id=boundary.tenant_id,
                        base_context=base_context,
                        finding_references=references,
                        state=state,
                        change_reason=f"source SPEC experience is {state}",
                        project_id=boundary.access.project_id,
                    )
                    action, saved, detail = self._upsert_candidate(
                        candidate, spec_record=record, allow_create=False
                    )
                    self._count_outcome(result, action, saved, detail)
                    continue

                if record.record_kind == RECORD_KIND_DIAGNOSTIC:
                    candidate = self._build_diagnostic_candidate(
                        record,
                        tenant_id=boundary.tenant_id,
                        base_context=base_context,
                        finding_references=references,
                        project_id=boundary.access.project_id,
                    )
                    if candidate is None:
                        result.skipped += 1
                        continue
                    action, saved, detail = self._upsert_candidate(
                        candidate, spec_record=record, allow_create=True
                    )
                    self._count_outcome(result, action, saved, detail)
                    continue

                # Unverified attempts / operator intents are not reusable
                # intelligence: SPEC keeps them, Incremental Intelligence skips.
                result.skipped += 1
            except Exception as exc:  # noqa: BLE001 - one record cannot break the rest
                result.errors.append(
                    f"experience {getattr(record, 'experience_id', '?')}: {exc}"
                )
                result.skipped += 1

        result.reason = (
            "accumulated verified discoveries"
            if (result.created or result.updated or result.conflicted)
            else "no new reusable intelligence"
        )
        if result.errors and not result.created and not result.updated:
            result.reason += f" ({len(result.errors)} record error(s))"
        return result

    @staticmethod
    def _count_outcome(
        result: AccumulationResult,
        action: str,
        saved: IntelligenceRecord | None,
        detail: str,
    ) -> None:
        if action == "created":
            result.created += 1
        elif action == "updated":
            result.updated += 1
        elif action == "duplicate":
            result.duplicate += 1
        elif action == "conflicted":
            result.conflicted += 1
        elif action == "stale":
            result.stale += 1
        elif action == "invalidated":
            result.invalidated += 1
        elif action == "error":
            result.errors.append(detail or "intelligence accumulation error")
            result.skipped += 1
            return
        else:
            result.skipped += 1
            return
        if saved is not None:
            result.records.append(
                {
                    "action": action,
                    "intelligence_id": saved.intelligence_id,
                    "version": saved.version,
                    "state": saved.state,
                    "detail": detail,
                }
            )

    # ── knowledge evolution ────────────────────────────────────────────

    def invalidate_intelligence(
        self,
        engagement_id: str,
        intelligence_id: str,
        *,
        reason: str,
        evidence_refs: list[str] | None = None,
        now: datetime | None = None,
    ) -> IntelligenceDecision:
        return self._state_change(
            engagement_id,
            intelligence_id,
            new_state=STATE_INVALIDATED,
            reason=reason,
            evidence_refs=evidence_refs,
            now=now,
            relation="invalidated",
        )

    def mark_stale_intelligence(
        self,
        engagement_id: str,
        intelligence_id: str,
        *,
        reason: str,
        now: datetime | None = None,
    ) -> IntelligenceDecision:
        return self._state_change(
            engagement_id,
            intelligence_id,
            new_state=STATE_STALE,
            reason=reason,
            now=now,
            relation="stale",
        )

    def mark_superseded(
        self,
        engagement_id: str,
        intelligence_id: str,
        *,
        superseded_by: str,
        reason: str = "",
        now: datetime | None = None,
    ) -> IntelligenceDecision:
        """Mark an intelligence record superseded by another visible record."""
        if not str(superseded_by or "").strip():
            return IntelligenceDecision(
                False, "a superseding intelligence id is required"
            )
        return self._state_change(
            engagement_id,
            intelligence_id,
            new_state=STATE_SUPERSEDED,
            reason=reason
            or f"superseded by intelligence {str(superseded_by).strip()}",
            now=now,
            relation="superseded",
            superseded_by=str(superseded_by).strip(),
        )

    def _state_change(
        self,
        engagement_id: str,
        intelligence_id: str,
        *,
        new_state: str,
        reason: str,
        evidence_refs: list[str] | None = None,
        now: datetime | None = None,
        relation: str,
        superseded_by: str = "",
    ) -> IntelligenceDecision:
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError as exc:
            return IntelligenceDecision(False, str(exc))
        if not boundary.access.read_enabled:
            return IntelligenceDecision(
                False, "intelligence access is disabled for this engagement"
            )
        cleaned_reason = sanitize_text(str(reason or "")).strip()
        if not cleaned_reason:
            return IntelligenceDecision(
                False, "a reason is required to change intelligence state"
            )
        raw_evidence_refs: list[str] = []
        for ref in evidence_refs or []:
            text = str(ref or "").strip()[:500]
            if text and text not in raw_evidence_refs:
                raw_evidence_refs.append(text)
        cleaned_evidence_refs: list[str] = []
        for ref in raw_evidence_refs:
            cleaned = _sanitize_evidence_ref(ref)
            if cleaned and cleaned not in cleaned_evidence_refs:
                cleaned_evidence_refs.append(cleaned)
        identifier = str(intelligence_id or "").strip()
        if not identifier:
            return IntelligenceDecision(False, "an intelligence id is required")
        moment = self._now(now).isoformat()
        for _attempt in range(8):
            try:
                head = self.store.get_head(boundary.tenant_id, identifier)
            except MalformedIntelligenceRecord as exc:
                return IntelligenceDecision(
                    False, f"intelligence record is malformed: {exc}"
                )
            except Exception as exc:  # noqa: BLE001
                return IntelligenceDecision(
                    False, f"intelligence store unavailable: {exc}"
                )
            if head is None:
                return IntelligenceDecision(False, "intelligence record not found")
            cache: dict[str, EngagementAccess | str] = {}
            allowed, why = self._can_view(boundary, head, cache)
            if not allowed:
                return IntelligenceDecision(False, why)
            mutate_allowed, mutate_reason = self._can_mutate(
                boundary,
                head,
                require_explicit=new_state == STATE_SUPERSEDED,
            )
            if not mutate_allowed:
                return IntelligenceDecision(False, mutate_reason)
            if head.state == new_state:
                return IntelligenceDecision(
                    True,
                    f"intelligence is already {new_state}",
                    relation="duplicate",
                    record=head,
                )
            target_id = ""
            if new_state == STATE_SUPERSEDED:
                target_id = str(superseded_by or "").strip()
                if not target_id or target_id == identifier:
                    return IntelligenceDecision(
                        False,
                        "a superseding intelligence record distinct from the head is required",
                    )
                try:
                    target = self.store.get_head(boundary.tenant_id, target_id)
                except Exception as exc:  # noqa: BLE001
                    return IntelligenceDecision(
                        False, f"intelligence store unavailable: {exc}"
                    )
                if target is None:
                    return IntelligenceDecision(
                        False, "superseding intelligence record not found"
                    )
                target_allowed, target_reason = self._can_view(
                    boundary, target, cache
                )
                if not target_allowed:
                    return IntelligenceDecision(False, target_reason)
                if target.state != STATE_CURRENT:
                    return IntelligenceDecision(
                        False,
                        f"superseding intelligence is {target.state!r}, not current",
                    )
            validated_evidence_refs: list[str] = []
            evidence_backed = False
            if new_state == STATE_INVALIDATED:
                if raw_evidence_refs:
                    validated_raw = self._validated_invalidation_refs(
                        boundary, raw_evidence_refs
                    )
                    evidence_backed = len(validated_raw) == len(raw_evidence_refs)
                    validated_sanitized = {
                        _sanitize_evidence_ref(ref) for ref in validated_raw
                    }
                    validated_evidence_refs = [
                        ref
                        for ref in cleaned_evidence_refs
                        if ref in validated_sanitized
                    ]
                basis = (
                    "evidence_backed_invalidation"
                    if evidence_backed
                    else "operator_requested_invalidation"
                )
            elif new_state == STATE_STALE:
                basis = "operator_requested_staleness"
            else:
                basis = "approved_supersession"
            event = {
                "event_type": "state_change",
                "previous_state": head.state,
                "new_state": new_state,
                "actor_engagement_id": boundary.engagement_id,
                "reason": cleaned_reason,
                "basis": basis,
                "evidence_backed": evidence_backed,
                "evidence_refs": list(cleaned_evidence_refs),
                "validated_evidence_refs": list(validated_evidence_refs),
                "superseded_by": target_id,
                "recorded_at": moment,
            }
            new = IntelligenceRecord.from_dict(copy.deepcopy(head.to_dict()))
            new.state = new_state
            new.change_reason = cleaned_reason
            if target_id:
                new.superseded_by = target_id
            new.lifecycle_events = [*new.lifecycle_events, event]
            new = _sanitize_intelligence(new)
            try:
                saved, appended = self._append_version_loop(
                    tenant_id=boundary.tenant_id, head=head, new_record=new
                )
            except Exception as exc:  # noqa: BLE001
                return IntelligenceDecision(
                    False, f"intelligence store unavailable: {exc}"
                )
            if appended and saved is not None:
                return IntelligenceDecision(
                    True,
                    f"intelligence marked {new_state}",
                    relation=relation,
                    record=saved,
                )
        return IntelligenceDecision(
            False, "concurrent update could not be applied after retries"
        )

    def identify_stale(
        self, engagement_id: str, *, now: datetime | None = None
    ) -> list[dict[str, Any]]:
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError:
            return []
        if not boundary.access.read_enabled:
            return []
        try:
            read = self._read_all_heads(
                boundary.tenant_id, states=(STATE_CURRENT,)
            )
        except Exception:  # noqa: BLE001
            return []
        if read.failed:
            return []
        heads = read.heads
        moment = self._now(now)
        cache: dict[str, EngagementAccess | str] = {}
        stale: list[dict[str, Any]] = []
        for head in heads:
            if head.kind != KIND_VERIFIED_ANGLE or not head.is_recommendable:
                continue
            allowed, _ = self._can_view(boundary, head, cache)
            if not allowed:
                continue
            fresh, reason = head.is_fresh(moment)
            if not fresh:
                stale.append(
                    {
                        "intelligence_id": head.intelligence_id,
                        "version": head.version,
                        "reason": reason,
                    }
                )
        return stale

    def apply_staleness(
        self, engagement_id: str, *, now: datetime | None = None
    ) -> list[dict[str, Any]]:
        marked: list[dict[str, Any]] = []
        for item in self.identify_stale(engagement_id, now=now):
            decision = self.mark_stale_intelligence(
                engagement_id,
                item["intelligence_id"],
                reason=f"stale knowledge: {item['reason']}",
                now=now,
            )
            if decision.recorded and decision.record is not None:
                marked.append(
                    {
                        "intelligence_id": decision.record.intelligence_id,
                        "version": decision.record.version,
                        "state": decision.record.state,
                    }
                )
        return marked

    # ── visibility / summaries ────────────────────────────────────────

    def get_intelligence(
        self, engagement_id: str, intelligence_id: str
    ) -> IntelligenceRecord | None:
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError:
            return None
        if not boundary.access.read_enabled:
            return None
        try:
            head = self.store.get_head(boundary.tenant_id, intelligence_id)
        except Exception:  # noqa: BLE001
            return None
        if head is None:
            return None
        cache: dict[str, EngagementAccess | str] = {}
        allowed, _ = self._can_view(boundary, head, cache)
        return head if allowed else None

    def history(
        self, engagement_id: str, intelligence_id: str
    ) -> list[IntelligenceRecord]:
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError:
            return []
        if not boundary.access.read_enabled:
            return []
        try:
            head = self.store.get_head(boundary.tenant_id, intelligence_id)
        except Exception:  # noqa: BLE001
            return []
        if head is None:
            return []
        cache: dict[str, EngagementAccess | str] = {}
        allowed, _ = self._can_view(boundary, head, cache)
        if not allowed:
            return []
        try:
            return self.store.get_history(boundary.tenant_id, intelligence_id)
        except Exception:  # noqa: BLE001
            return []

    def _validated_invalidation_refs(
        self, boundary: _Boundary, raw_refs: list[str]
    ) -> set[str]:
        """Return references backed by an authoritative row of this actor."""
        wanted = {str(ref).strip() for ref in raw_refs if str(ref or "").strip()}
        if not wanted:
            return set()
        rows: dict[str, dict[str, Any]] = {}

        def consider(row: Any, expected_id: str = "") -> None:
            if not isinstance(row, dict):
                return
            if str(row.get("engagement_id") or "").strip() != boundary.engagement_id:
                return
            authorization = row.get("authorization_context")
            if isinstance(authorization, str):
                if not authorization.strip():
                    return
                try:
                    authorization = json.loads(authorization)
                except (TypeError, ValueError):
                    return
            if not isinstance(authorization, dict):
                return
            if authorization.get("authorized") is not True:
                return
            if not _explicit_true(row.get("completed")):
                return
            if not _captured_verification_refs(row):
                return
            row_id = str(row.get("id") or expected_id or "").strip()
            key = row_id or f"row-{len(rows)}"
            rows[key] = row

        load = None
        try:
            from spec.verification_authority import load_verification_record

            load = load_verification_record
        except Exception:  # noqa: BLE001 - unavailable authority fails closed
            load = None
        if load is not None:
            for ref in wanted:
                try:
                    consider(load(ref), ref)
                except Exception:  # noqa: BLE001
                    continue
            try:
                records, _errors = self._spec_records_for_engagement(
                    boundary.tenant_id, boundary.engagement_id
                )
            except Exception:  # noqa: BLE001
                records = []
            for record in records:
                row_id = str(
                    getattr(record, "verification_result_id", "") or ""
                ).strip()
                if not row_id:
                    continue
                try:
                    consider(load(row_id), row_id)
                except Exception:  # noqa: BLE001
                    continue
        try:
            from database.connection import local_mode_active

            local_mode = bool(local_mode_active())
        except Exception:  # noqa: BLE001
            local_mode = True
        if not local_mode:
            try:
                from database.repositories.verification_repository import (
                    VerificationRepository,
                )

                repo = VerificationRepository()
                try:
                    rows = repo.load_for_engagement(
                        boundary.engagement_id, limit=1000
                    )
                    for row in rows:
                        consider(row)
                finally:
                    close = getattr(repo, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:  # noqa: BLE001 - close failure is non-fatal
                            logger.debug(
                                "Verification repository close failed", exc_info=True
                            )
            except Exception:  # noqa: BLE001 - optional repository
                pass
        validated: set[str] = set()
        for row in rows.values():
            validated |= wanted & _captured_verification_refs(row)
        return validated

    def _visible_usage_events(
        self,
        boundary: _Boundary,
        *,
        intelligence_id: str = "",
        limit: int | None = 100,
        visible_ids: set[str] | None = None,
        errors: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Return usage events only for currently visible intelligence."""
        batch_size = 500
        cursor: tuple[Any, Any] | None = None
        collected: list[dict[str, Any]] = []
        head_cache: dict[str, IntelligenceRecord | None] = {}
        access_cache: dict[str, EngagementAccess | str] = {}
        supports_keyset = _method_overridden(
            self.store, "usage_for", IncrementalIntelligenceStore
        )

        def event_visible(event: dict[str, Any]) -> bool:
            record_id = str(event.get("intelligence_id") or "").strip()
            if not record_id:
                return False
            if visible_ids is not None:
                return record_id in visible_ids
            if record_id not in head_cache:
                try:
                    head_cache[record_id] = self.store.get_head(
                        boundary.tenant_id, record_id
                    )
                except Exception:  # noqa: BLE001 - hidden on lookup failure
                    head_cache[record_id] = None
            head = head_cache[record_id]
            if head is None:
                return False
            allowed, _reason = self._can_view(boundary, head, access_cache)
            return allowed

        def record_error(message: str) -> None:
            if errors is not None:
                errors.append(message)

        while True:
            legacy_page = False
            if supports_keyset:
                try:
                    batch = self.store.usage_for(
                        boundary.tenant_id,
                        engagement_id=boundary.engagement_id,
                        intelligence_id=intelligence_id,
                        limit=batch_size,
                        after_created_at=(
                            cursor[0] if cursor is not None else None
                        ),
                        after_usage_id=(
                            cursor[1] if cursor is not None else ""
                        ),
                    )
                except NotImplementedError:
                    supports_keyset = False
                    if cursor is not None:
                        record_error(
                            "usage keyset pagination became unavailable; "
                            "remaining events could not be read"
                        )
                        break
                    legacy_page = True
                    batch = self.store.usage_for(
                        boundary.tenant_id,
                        engagement_id=boundary.engagement_id,
                        intelligence_id=intelligence_id,
                        limit=batch_size,
                    )
                except TypeError as exc:
                    if "after_" not in str(exc):
                        raise
                    supports_keyset = False
                    if cursor is not None:
                        record_error(
                            "usage store does not support keyset pagination; "
                            "remaining events could not be read"
                        )
                        break
                    legacy_page = True
                    batch = self.store.usage_for(
                        boundary.tenant_id,
                        engagement_id=boundary.engagement_id,
                        intelligence_id=intelligence_id,
                        limit=batch_size,
                    )
            else:
                legacy_page = True
                try:
                    batch = self.store.usage_for(
                        boundary.tenant_id,
                        engagement_id=boundary.engagement_id,
                        intelligence_id=intelligence_id,
                        limit=batch_size,
                    )
                except NotImplementedError:
                    record_error(
                        "usage store does not support pagination; remaining "
                        "events could not be read"
                    )
                    break
            if not batch:
                break
            for event in batch:
                if event_visible(event):
                    collected.append(event)
                    if limit is not None and len(collected) >= limit:
                        return collected[:limit]
            if legacy_page:
                if len(batch) >= batch_size:
                    record_error(
                        "usage store does not support keyset pagination; "
                        "remaining events could not be read"
                    )
                break
            if len(batch) < batch_size:
                break
            last = batch[-1]
            next_cursor = (last.get("created_at"), last.get("usage_id"))
            if (
                next_cursor == cursor
                or not next_cursor[0]
                or next_cursor[1] in (None, "")
            ):
                record_error(
                    "usage pagination did not advance; remaining events "
                    "could not be read"
                )
                break
            cursor = next_cursor
        return collected if limit is None else collected[:limit]

    def usage_history(
        self,
        engagement_id: str,
        *,
        intelligence_id: str = "",
        limit: int = 100,
    ) -> UsageHistory:
        """Visible retrieval/usage history for this engagement."""
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError as exc:
            reason = str(exc)
            return UsageHistory([], incomplete=[reason], available=False, reason=reason)
        if not boundary.access.read_enabled:
            reason = "intelligence access is disabled for this engagement"
            if getattr(boundary.access, "reason", ""):
                reason += f" ({boundary.access.reason})"
            return UsageHistory([], incomplete=[reason], available=False, reason=reason)
        record_id = str(intelligence_id or "").strip()
        if record_id:
            head = self.get_intelligence(engagement_id, record_id)
            if head is None:
                return UsageHistory()
        incomplete: list[str] = []
        try:
            events = self._visible_usage_events(
                boundary,
                intelligence_id=record_id,
                limit=max(1, int(limit)),
                errors=incomplete,
            )
        except Exception as exc:  # noqa: BLE001 - usage history is optional
            reason = f"usage history could not be read: {exc}"
            return UsageHistory(
                [],
                incomplete=[reason],
                available=False,
                reason=reason,
            )
        return UsageHistory(events, incomplete=incomplete)

    def list_intelligence(self, engagement_id: str) -> IntelligenceList:
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError as exc:
            reason = str(exc)
            return IntelligenceList(
                [], incomplete=[reason], available=False, reason=reason
            )
        if not boundary.access.read_enabled:
            reason = "intelligence access is disabled for this engagement"
            if getattr(boundary.access, "reason", ""):
                reason += f" ({boundary.access.reason})"
            return IntelligenceList(
                [], incomplete=[reason], available=False, reason=reason
            )
        try:
            read = self._read_all_heads(boundary.tenant_id)
        except Exception as exc:  # noqa: BLE001
            reason = f"intelligence store unavailable: {exc}"
            return IntelligenceList(
                [],
                incomplete=[reason],
                available=False,
                reason=reason,
            )
        cache: dict[str, EngagementAccess | str] = {}
        visible: list[dict[str, Any]] = []
        for head in read.heads:
            allowed, _ = self._can_view(boundary, head, cache)
            if allowed:
                visible.append(head.to_public_dict())
        reason = ""
        if read.failed:
            reason = (
                read.incomplete[0]
                if read.incomplete
                else "intelligence store unavailable"
            )
        return IntelligenceList(
            visible,
            malformed=read.malformed,
            incomplete=read.incomplete,
            available=not read.failed,
            reason=reason,
        )

    def summary(self, engagement_id: str) -> dict[str, Any]:
        base: dict[str, Any] = {
            "available": False,
            "reason": "",
            "authorization": {
                "grants_execution": False,
                "note": "Intelligence summaries are historical and planning-only.",
            },
        }
        try:
            boundary = self._resolve_boundary(engagement_id)
        except _BoundaryError as exc:
            base["reason"] = str(exc)
            return base
        if not boundary.access.read_enabled:
            base["reason"] = "intelligence access is disabled for this engagement"
            return base
        try:
            read = self._read_all_heads(boundary.tenant_id)
        except Exception as exc:  # noqa: BLE001 - reporting survives
            reason = f"intelligence store unavailable: {exc}"
            base["reason"] = reason
            base["incomplete"] = True
            base["incomplete_errors"] = [reason]
            return base
        if read.failed:
            reason = (
                read.incomplete[0]
                if read.incomplete
                else "intelligence store unavailable"
            )
            base["reason"] = reason
            base["malformed_rows"] = len(read.malformed)
            base["incomplete"] = True
            base["incomplete_errors"] = list(read.incomplete)
            return base
        heads = read.heads
        malformed = read.malformed
        incomplete_errors = list(read.incomplete)
        cache: dict[str, EngagementAccess | str] = {}
        totals = {
            "records": 0,
            "current_verified": 0,
            "current_ineffective": 0,
            "stale": 0,
            "invalidated": 0,
            "conflicted": 0,
            "superseded": 0,
        }
        by_kind: dict[str, int] = {}
        visible_ids: set[str] = set()
        for head in heads:
            allowed, _ = self._can_view(boundary, head, cache)
            if not allowed:
                continue
            visible_ids.add(head.intelligence_id)
            totals["records"] += 1
            by_kind[head.kind] = by_kind.get(head.kind, 0) + 1
            if head.state == STATE_CURRENT:
                if head.kind == KIND_VERIFIED_ANGLE and head.is_recommendable:
                    totals["current_verified"] += 1
                elif head.kind == KIND_INEFFECTIVE_APPROACH:
                    totals["current_ineffective"] += 1
            elif head.state in totals:
                totals[head.state] += 1
        usage_counts: dict[str, int] = {}
        purpose_counts: dict[str, int] = {}
        usage_events = 0
        try:
            usage = self._visible_usage_events(
                boundary,
                limit=None,
                visible_ids=visible_ids,
                errors=incomplete_errors,
            )
            usage_events = len(usage)
            for event in usage:
                decision = str(event.get("decision") or "")
                purpose = str(event.get("purpose") or "")
                usage_counts[decision] = usage_counts.get(decision, 0) + 1
                purpose_counts[purpose] = purpose_counts.get(purpose, 0) + 1
        except Exception as exc:  # noqa: BLE001 - usage history is optional in summary
            usage = []
            incomplete_errors.append(f"usage history could not be read: {exc}")
        base.update(
            {
                "available": True,
                "engagement_id": boundary.engagement_id,
                "totals": totals,
                "by_kind": by_kind,
                "malformed_rows": len(malformed),
                "incomplete": bool(incomplete_errors),
                "incomplete_errors": list(incomplete_errors),
                "usage": {
                    "events_for_engagement": usage_events,
                    "by_decision": usage_counts,
                    "by_purpose": purpose_counts,
                },
                "note": (
                    "Historical intelligence is not a current finding; it never "
                    "grants execution authorization."
                ),
            }
        )
        return base


# ── process-wide service and attachment ────────────────────────────────────

_service: IncrementalIntelligenceService | None = None
_service_lock = threading.Lock()


def get_incremental_service() -> IncrementalIntelligenceService:
    global _service
    with _service_lock:
        if _service is None:
            _service = IncrementalIntelligenceService()
        return _service


def reset_incremental_service() -> None:
    global _service
    with _service_lock:
        if _service is not None:
            store = _service._store
            if store is not None:
                try:
                    store.close()
                except Exception:  # pragma: no cover - best effort
                    pass
        _service = None
    from incremental_intelligence.store import reset_incremental_store

    reset_incremental_store()


def attach_incremental_intelligence(agent: Any) -> Any:
    """Attach the configured service to an agent, once (flag-gated)."""
    if agent is None or getattr(agent, "incremental_intelligence", None) is not None:
        return agent
    if not incremental_intelligence_enabled():
        return agent
    try:
        agent.incremental_intelligence = get_incremental_service()
    except Exception as exc:  # noqa: BLE001 - intelligence is an optimisation
        logger.debug("Incremental Intelligence could not be attached: %s", exc)
    return agent


__all__ = [
    "AccumulationResult",
    "INCREMENTAL_INTELLIGENCE_FEATURE_FLAG",
    "IncrementalIntelligenceService",
    "IntelligenceDecision",
    "IntelligenceList",
    "RetrievalResult",
    "UsageHistory",
    "attach_incremental_intelligence",
    "get_incremental_service",
    "incremental_intelligence_enabled",
    "reset_incremental_service",
]
