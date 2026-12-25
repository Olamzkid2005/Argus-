"""Objective contracts, lifecycle and DAG validation.

Every investigation objective has an explicit, persisted contract. The rules in
this module are deterministic: LLM output may propose an objective, but only
these validators decide whether a contract is well formed, whether a lifecycle
transition is allowed, and whether a completion contract is satisfied by
authoritative evidence.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

CONTRACT_VERSION = 1
DEFAULT_RETRY_POLICY: dict[str, Any] = {
    "max_retries": 2,
    "backoff_seconds": 5,
    "stall_seconds": 300,
    "retry_on": ["failed", "stalled", "worker_lost"],
}

_VERIFIED_STATES = frozenset({"verified", "confirmed", "reproduced"})
_AUTHORITATIVE_PROOF_STATUSES = frozenset({"reproduced", "verified", "confirmed"})


class ObjectiveStatus(StrEnum):
    """Lifecycle states for an investigation objective."""

    PROPOSED = "PROPOSED"
    BLOCKED = "BLOCKED"
    READY = "READY"
    INVESTIGATING = "INVESTIGATING"
    ASSIGNED = "ASSIGNED"
    RUNNING = "RUNNING"
    AWAITING_VERIFICATION = "AWAITING_VERIFICATION"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    STALLED = "STALLED"
    CANCELLED = "CANCELLED"
    SUPERSEDED = "SUPERSEDED"


class ObjectiveType(StrEnum):
    """Typed investigation categories."""

    ASSET_DISCOVERY = "asset_discovery"
    ENDPOINT_IDENTIFICATION = "endpoint_identification"
    IDENTITY_ESTABLISHMENT = "identity_establishment"
    RELATIONSHIP_OBSERVATION = "relationship_observation"
    HYPOTHESIS_TEST = "hypothesis_test"
    NEGATIVE_ESTABLISHMENT = "negative_establishment"
    FINDING_VERIFICATION = "finding_verification"
    ATTACK_PATH_PREREQUISITE = "attack_path_prerequisite"
    COVERAGE_SATISFACTION = "coverage_satisfaction"
    SERVICE_FINGERPRINTING = "service_fingerprinting"
    AUTHENTICATION_MAPPING = "authentication_mapping"


_TERMINAL_STATUSES = frozenset(
    {ObjectiveStatus.COMPLETED, ObjectiveStatus.CANCELLED, ObjectiveStatus.SUPERSEDED}
)

# Allowed lifecycle transitions. Rules that need extra evidence (prerequisites,
# recovery decisions, completion verification) are checked separately below.
_ALLOWED_TRANSITIONS: dict[ObjectiveStatus, frozenset[ObjectiveStatus]] = {
    ObjectiveStatus.PROPOSED: frozenset(
        {
            ObjectiveStatus.BLOCKED,
            ObjectiveStatus.READY,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.BLOCKED: frozenset(
        {
            ObjectiveStatus.READY,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.READY: frozenset(
        {
            ObjectiveStatus.INVESTIGATING,
            ObjectiveStatus.ASSIGNED,
            ObjectiveStatus.BLOCKED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.INVESTIGATING: frozenset(
        {
            ObjectiveStatus.READY,
            ObjectiveStatus.BLOCKED,
            ObjectiveStatus.AWAITING_VERIFICATION,
            ObjectiveStatus.SUPPORTED,
            ObjectiveStatus.REFUTED,
            ObjectiveStatus.INCONCLUSIVE,
            ObjectiveStatus.FAILED,
            ObjectiveStatus.STALLED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.ASSIGNED: frozenset(
        {
            ObjectiveStatus.INVESTIGATING,
            ObjectiveStatus.RUNNING,
            ObjectiveStatus.READY,
            ObjectiveStatus.FAILED,
            ObjectiveStatus.STALLED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.RUNNING: frozenset(
        {
            ObjectiveStatus.INVESTIGATING,
            ObjectiveStatus.AWAITING_VERIFICATION,
            ObjectiveStatus.FAILED,
            ObjectiveStatus.STALLED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.AWAITING_VERIFICATION: frozenset(
        {
            ObjectiveStatus.COMPLETED,
            ObjectiveStatus.SUPPORTED,
            ObjectiveStatus.REFUTED,
            ObjectiveStatus.INCONCLUSIVE,
            ObjectiveStatus.READY,
            ObjectiveStatus.FAILED,
            ObjectiveStatus.STALLED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.SUPPORTED: frozenset(
        {
            ObjectiveStatus.COMPLETED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.REFUTED: frozenset(
        {
            ObjectiveStatus.COMPLETED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.INCONCLUSIVE: frozenset(
        {
            ObjectiveStatus.COMPLETED,
            ObjectiveStatus.READY,
            ObjectiveStatus.BLOCKED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.FAILED: frozenset(
        {
            ObjectiveStatus.READY,
            ObjectiveStatus.BLOCKED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.STALLED: frozenset(
        {
            ObjectiveStatus.READY,
            ObjectiveStatus.FAILED,
            ObjectiveStatus.BLOCKED,
            ObjectiveStatus.CANCELLED,
            ObjectiveStatus.SUPERSEDED,
        }
    ),
    ObjectiveStatus.COMPLETED: frozenset(),
    ObjectiveStatus.CANCELLED: frozenset(),
    ObjectiveStatus.SUPERSEDED: frozenset(),
}


class ObjectiveContractError(ValueError):
    """A persisted objective contract is invalid."""

    def __init__(self, errors: Iterable[str]) -> None:
        self.errors = tuple(str(error) for error in errors)
        super().__init__("; ".join(self.errors))


class InvalidStateTransition(ValueError):
    """An objective lifecycle transition is not allowed."""

    def __init__(self, current: str, target: str, reason: str = "") -> None:
        self.current = current
        self.target = target
        self.reason = reason
        message = f"invalid objective transition {current} -> {target}"
        if reason:
            message += f": {reason}"
        super().__init__(message)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    return [str(item) for item in value if item is not None and str(item) != ""]


def _unique(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def stable_digest(payload: Any) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def canonical_objective_key(
    *,
    engagement_id: str,
    objective_type: str,
    target_refs: Iterable[str],
    title: str = "",
    condition_key: str = "",
    capability: str = "",
) -> str:
    """Stable duplicate-suppression key for an objective proposal."""
    payload = {
        "engagement_id": engagement_id,
        "objective_type": str(objective_type),
        "target_refs": sorted(str(ref) for ref in target_refs),
        "title": " ".join(str(title or "").lower().split()),
        "condition_key": str(condition_key or ""),
        "capability": str(capability or ""),
    }
    return "obj:" + stable_digest(payload)[:32]


# ── Prerequisite expressions ────────────────────────────────────────────────


@dataclass(frozen=True)
class PrerequisiteResult:
    satisfied: bool
    reasons: tuple[str, ...] = ()
    unresolved: tuple[str, ...] = ()


def validate_prerequisite_expression(expr: Any, *, path: str = "prerequisites") -> list[str]:
    """Validate a typed prerequisite expression. Unknown forms fail closed."""
    errors: list[str] = []
    if expr in (None, {}, ()):
        return errors
    if not isinstance(expr, Mapping):
        return [f"{path} must be an object"]

    if "all" in expr:
        items = expr.get("all")
        if not isinstance(items, (list, tuple)) or not items:
            errors.append(f"{path}.all must be a non-empty array")
        else:
            for index, item in enumerate(items):
                errors.extend(
                    validate_prerequisite_expression(item, path=f"{path}.all[{index}]")
                )
        return errors

    if "any" in expr:
        items = expr.get("any")
        if not isinstance(items, (list, tuple)) or not items:
            errors.append(f"{path}.any must be a non-empty array")
        else:
            for index, item in enumerate(items):
                errors.extend(
                    validate_prerequisite_expression(item, path=f"{path}.any[{index}]")
                )
        return errors

    if "if" in expr or "conditional" in expr:
        branch = expr.get("if", expr.get("conditional"))
        errors.extend(validate_prerequisite_expression(branch, path=f"{path}.if"))
        if "then" in expr:
            errors.extend(validate_prerequisite_expression(expr.get("then"), path=f"{path}.then"))
        if "else" in expr:
            errors.extend(validate_prerequisite_expression(expr.get("else"), path=f"{path}.else"))
        if "then" not in expr:
            errors.append(f"{path} conditional requires a 'then' branch")
        return errors

    kind = str(expr.get("type") or "").strip().lower()
    if not kind:
        if "objective_id" in expr:
            kind = "objective"
        elif "fact_key" in expr or "key" in expr and "condition" not in expr:
            # Bare key is ambiguous; require an explicit type except objective_id.
            errors.append(f"{path} must declare a typed prerequisite (type)")
            return errors
        else:
            errors.append(f"{path} must declare a typed prerequisite (type)")
            return errors

    if kind == "objective":
        if not str(expr.get("objective_id") or "").strip():
            errors.append(f"{path} objective prerequisite requires objective_id")
    elif kind == "fact":
        if not str(expr.get("key") or expr.get("fact_key") or "").strip():
            errors.append(f"{path} fact prerequisite requires key")
    elif kind == "evidence":
        if not str(expr.get("evidence_type") or "").strip():
            errors.append(f"{path} evidence prerequisite requires evidence_type")
    elif kind == "capability":
        if not str(expr.get("capability") or "").strip():
            errors.append(f"{path} capability prerequisite requires capability")
    elif kind == "policy":
        if not str(expr.get("requirement") or "").strip():
            errors.append(f"{path} policy prerequisite requires requirement")
    elif kind == "condition":
        if not str(expr.get("key") or expr.get("condition_key") or "").strip():
            errors.append(f"{path} condition prerequisite requires key")
    else:
        errors.append(f"{path} has unsupported prerequisite type {kind!r}")
    return errors


def evaluate_prerequisites(
    expr: Any,
    context: Mapping[str, Any] | None,
) -> PrerequisiteResult:
    """Evaluate a typed prerequisite expression against established context.

    The context keys are:
      * ``completed_objectives`` — iterable of completed objective IDs;
      * ``facts`` — iterable of fact keys or a mapping of fact key -> bool;
      * ``evidence_types`` — iterable of evidence types present;
      * ``capabilities`` — iterable of available capabilities;
      * ``policy_satisfied`` — iterable of satisfied policy requirements or a
        mapping of requirement -> bool;
      * ``conditions`` — iterable of established condition keys or a mapping
        of condition key -> bool.

    An unestablished or unsupported prerequisite is never satisfied.
    """
    ctx = context or {}
    if expr in (None, {}, ()):
        return PrerequisiteResult(True)
    if not isinstance(expr, Mapping):
        return PrerequisiteResult(False, ("invalid prerequisite expression",), ("invalid",))

    if "all" in expr:
        reasons: list[str] = []
        unresolved: list[str] = []
        items = expr.get("all")
        if not isinstance(items, (list, tuple)) or not items:
            return PrerequisiteResult(False, ("empty ALL prerequisite group",), ("all",))
        for item in items:
            result = evaluate_prerequisites(item, ctx)
            if not result.satisfied:
                reasons.extend(result.reasons)
                unresolved.extend(result.unresolved)
        return PrerequisiteResult(not reasons, tuple(reasons), tuple(unresolved))

    if "any" in expr:
        items = expr.get("any")
        if not isinstance(items, (list, tuple)) or not items:
            return PrerequisiteResult(False, ("empty ANY prerequisite group",), ("any",))
        reasons: list[str] = []
        for item in items:
            result = evaluate_prerequisites(item, ctx)
            if result.satisfied:
                return PrerequisiteResult(True)
            reasons.extend(result.reasons or ("alternative not satisfied",))
        return PrerequisiteResult(False, tuple(reasons), ("any",))

    if "if" in expr or "conditional" in expr:
        branch = expr.get("if", expr.get("conditional"))
        condition_result = evaluate_prerequisites(branch, ctx)
        if condition_result.satisfied:
            return evaluate_prerequisites(expr.get("then"), ctx)
        if "else" in expr:
            return evaluate_prerequisites(expr.get("else"), ctx)
        return PrerequisiteResult(True, ("condition false; no else branch",))

    kind = str(expr.get("type") or "").strip().lower()
    if kind == "objective":
        objective_id = str(expr.get("objective_id") or "")
        completed = set(_string_list(ctx.get("completed_objectives")))
        if objective_id and objective_id in completed:
            return PrerequisiteResult(True)
        return PrerequisiteResult(
            False,
            (f"objective {objective_id or '<missing>'} is not completed",),
            (f"objective:{objective_id}",),
        )
    if kind in ("fact", "condition"):
        key_field = "fact_key" if kind == "fact" else "condition_key"
        key = str(expr.get(key_field) or expr.get("key") or "")
        source = ctx.get("facts" if kind == "fact" else "conditions")
        satisfied = False
        if isinstance(source, Mapping):
            satisfied = bool(source.get(key))
        elif source is not None:
            satisfied = key in set(_string_list(source))
        if key and satisfied:
            return PrerequisiteResult(True)
        return PrerequisiteResult(
            False,
            (f"{kind} {key or '<missing>'} is not established",),
            (f"{kind}:{key}",),
        )
    if kind == "evidence":
        evidence_type = str(expr.get("evidence_type") or "")
        types = set(_string_list(ctx.get("evidence_types")))
        if evidence_type and evidence_type in types:
            return PrerequisiteResult(True)
        return PrerequisiteResult(
            False,
            (f"evidence type {evidence_type or '<missing>'} is not present",),
            (f"evidence:{evidence_type}",),
        )
    if kind == "capability":
        capability = str(expr.get("capability") or "")
        capabilities = set(_string_list(ctx.get("capabilities")))
        if capability and capability in capabilities:
            return PrerequisiteResult(True)
        return PrerequisiteResult(
            False,
            (f"capability {capability or '<missing>'} is unavailable",),
            (f"capability:{capability}",),
        )
    if kind == "policy":
        requirement = str(expr.get("requirement") or "")
        source = ctx.get("policy_satisfied")
        satisfied = False
        if isinstance(source, Mapping):
            satisfied = bool(source.get(requirement))
        elif source is not None:
            satisfied = requirement in set(_string_list(source))
        if requirement and satisfied:
            return PrerequisiteResult(True)
        return PrerequisiteResult(
            False,
            (f"policy requirement {requirement or '<missing>'} is not satisfied",),
            (f"policy:{requirement}",),
        )
    return PrerequisiteResult(
        False,
        (f"unsupported prerequisite type {kind!r}",),
        (f"unsupported:{kind}",),
    )


# ── Completion contracts ────────────────────────────────────────────────────


@dataclass(frozen=True)
class ConditionVerdict:
    condition_type: str
    status: str  # PASS | FAIL | UNSUPPORTED
    reason: str = ""
    required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "condition_type": self.condition_type,
            "status": self.status,
            "reason": self.reason,
            "required": self.required,
        }


@dataclass(frozen=True)
class CompletionVerdict:
    status: str  # PASS | FAIL | UNSUPPORTED
    conditions: tuple[ConditionVerdict, ...] = ()
    reason: str = ""

    @property
    def satisfied(self) -> bool:
        return self.status == "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "conditions": [condition.to_dict() for condition in self.conditions],
        }


def _evidence_items(context: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = context.get("evidence") or []
    items: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, Mapping):
            items.append(dict(item))
    # ``evidence_types`` is a convenience for simple callers; entries have no
    # verification status, so they can satisfy unverified evidence only.
    for evidence_type in _string_list(context.get("evidence_types")):
        items.append({"evidence_id": "", "evidence_type": evidence_type, "verification_status": "unverified"})
    return items


def _verified_states(item: Mapping[str, Any]) -> bool:
    status = str(item.get("verification_status") or item.get("status") or "").lower()
    return status in _VERIFIED_STATES


def _has_verifier_provenance(record: Mapping[str, Any]) -> bool:
    proof = str(record.get("proof_status") or record.get("status") or "").lower()
    if proof not in _AUTHORITATIVE_PROOF_STATUSES:
        return False
    verifier = record.get("verifier_id") or record.get("verified_by")
    contract = record.get("contract_id") or record.get("verification_contract")
    return bool(str(verifier or "").strip() and str(contract or "").strip())


def _ev_asset_discovered(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    assets = context.get("assets") or []
    wanted = condition.get("target") or condition.get("asset") or condition.get("asset_id")
    wanted_type = condition.get("asset_type") or ""
    found = False
    for asset in assets:
        if isinstance(asset, str):
            asset = {"canonical_key": asset, "asset_type": ""}
        if not isinstance(asset, Mapping):
            continue
        keys = {
            str(asset.get(k) or "")
            for k in ("asset_id", "id", "canonical_key", "value", "display_value")
        } - {""}
        if wanted and str(wanted) not in keys:
            continue
        if wanted_type and str(asset.get("asset_type") or "") != str(wanted_type):
            continue
        found = True
        break
    return ConditionVerdict(
        "asset_discovered",
        "PASS" if found else "FAIL",
        "asset discovered" if found else "asset not established",
    )


def _ev_target_identity(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    identities = context.get("target_identities") or context.get("identity_evidence") or []
    wanted = condition.get("target")
    normalized = set()
    for item in identities:
        if isinstance(item, str):
            normalized.add(item)
        elif isinstance(item, Mapping):
            normalized.update(str(v) for v in item.values() if isinstance(v, str))
    if wanted and str(wanted) in normalized:
        return ConditionVerdict("target_identity_established", "PASS", "target identity established")
    if not wanted and identities:
        return ConditionVerdict("target_identity_established", "PASS", "target identity established")
    return ConditionVerdict("target_identity_established", "FAIL", "target identity not established")


def _ev_endpoint_identified(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    endpoints = _string_list(context.get("endpoints"))
    wanted = str(condition.get("endpoint") or condition.get("target") or "")
    found = (wanted in endpoints) if wanted else bool(endpoints)
    return ConditionVerdict(
        "endpoint_identified",
        "PASS" if found else "FAIL",
        "endpoint identified" if found else "endpoint not identified",
    )


def _ev_identity_established(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    identities = _string_list(context.get("identities"))
    wanted = str(condition.get("identity") or condition.get("target") or "")
    found = (wanted in identities) if wanted else bool(identities)
    return ConditionVerdict(
        "identity_established",
        "PASS" if found else "FAIL",
        "identity established" if found else "identity not established",
    )


def _ev_relationship_observed(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    relationships = context.get("relationships") or []
    relationship_id = str(condition.get("relationship_id") or "")
    triple = (
        str(condition.get("source") or condition.get("source_node") or ""),
        str(condition.get("relationship_type") or condition.get("type_name") or "").upper(),
        str(condition.get("target") or condition.get("target_node") or ""),
    )
    for rel in relationships:
        if isinstance(rel, Mapping):
            if relationship_id and str(rel.get("relationship_id") or "") == relationship_id:
                state = str(rel.get("state") or "").upper()
                if state in {"OBSERVED", "CONFIRMED", "VERIFIED"} and rel.get("evidence_refs"):
                    return ConditionVerdict("relationship_observed", "PASS", "relationship observed")
            elif all(triple) and (
                str(rel.get("source_node") or "") == triple[0]
                and str(rel.get("relationship_type") or "").upper() == triple[1]
                and str(rel.get("target_node") or "") == triple[2]
            ):
                state = str(rel.get("state") or "").upper()
                if state in {"OBSERVED", "CONFIRMED", "VERIFIED"} and rel.get("evidence_refs"):
                    return ConditionVerdict("relationship_observed", "PASS", "relationship observed")
    return ConditionVerdict(
        "relationship_observed",
        "FAIL",
        "relationship not observed with supporting evidence",
    )


def _ev_hypothesis_tested(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    raw = context.get("hypotheses_tested") or context.get("hypotheses") or []
    wanted = str(condition.get("hypothesis_id") or condition.get("target") or "")
    tested: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            tested.add(item)
        elif isinstance(item, Mapping):
            status = str(item.get("status") or item.get("outcome") or "").lower()
            if status in {"tested", "confirmed", "refuted", "negative", "verified"} or item.get("tested"):
                tested.update(
                    str(item.get(k))
                    for k in ("hypothesis_id", "id", "key")
                    if item.get(k)
                )
    found = (wanted in tested) if wanted else bool(tested)
    return ConditionVerdict(
        "hypothesis_tested",
        "PASS" if found else "FAIL",
        "hypothesis tested" if found else "hypothesis not tested",
    )


def _ev_negative_result(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    raw = context.get("negative_results") or []
    wanted = str(condition.get("key") or condition.get("target") or condition.get("condition_key") or "")
    for item in raw:
        if isinstance(item, Mapping):
            status = str(item.get("status") or "established").lower()
            if status in {"refuted", "contradicted", "invalid"}:
                continue
            keys = {str(item.get(k) or "") for k in ("key", "condition_key", "target", "relationship_id", "id")}
            has_evidence = bool(item.get("evidence_refs") or item.get("evidence_id"))
            if (not wanted or wanted in keys) and has_evidence:
                return ConditionVerdict(
                    "negative_result_established", "PASS", "negative result established with evidence"
                )
        elif isinstance(item, str) and (not wanted or item == wanted):
            return ConditionVerdict(
                "negative_result_established",
                "FAIL",
                "negative result lacks an evidence reference",
            )
    return ConditionVerdict(
        "negative_result_established", "FAIL", "no evidence-backed negative result"
    )


def _ev_verification_record(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    records = context.get("verification_records") or []
    wanted_finding = str(condition.get("finding_id") or "")
    wanted_objective = str(condition.get("objective_id") or "")
    for record in records:
        if not isinstance(record, Mapping) or not _has_verifier_provenance(record):
            continue
        if wanted_finding and str(record.get("finding_id") or "") != wanted_finding:
            continue
        if wanted_objective and str(record.get("objective_id") or "") not in ("", wanted_objective):
            continue
        return ConditionVerdict(
            "verification_record_exists",
            "PASS",
            "authoritative verification record present",
        )
    return ConditionVerdict(
        "verification_record_exists",
        "FAIL",
        "no authoritative verification record with verifier provenance",
    )


def _ev_finding_verified(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    findings = context.get("findings") or []
    wanted = str(condition.get("finding_id") or condition.get("target") or "")
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        if wanted and str(finding.get("finding_id") or finding.get("id") or "") != wanted:
            continue
        status = str(finding.get("status") or finding.get("proof_status") or "").upper()
        if status not in {"CONFIRMED", "VERIFIED", "REPRODUCED"}:
            continue
        # Independence: the verification must be attributed to a verifier and
        # contract, not asserted by the finding author.
        verifier_raw = finding.get("verifier_id") or finding.get("verified_by")
        contract_raw = finding.get("verification_contract") or finding.get("contract_id")
        verifier = verifier_raw.strip() if isinstance(verifier_raw, str) else ""
        contract = contract_raw.strip() if isinstance(contract_raw, str) else ""
        if verifier and contract:
            return ConditionVerdict(
                "finding_independently_verified",
                "PASS",
                "finding independently verified with verifier provenance",
            )
    return ConditionVerdict(
        "finding_independently_verified",
        "FAIL",
        "finding is not independently verified with verifier provenance",
    )


def _ev_attack_path_prereq(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    established = context.get("attack_path_prerequisites") or []
    wanted = str(condition.get("key") or condition.get("prerequisite") or condition.get("target") or "")
    values: set[str] = set()
    for item in established:
        if isinstance(item, str):
            values.add(item)
        elif isinstance(item, Mapping):
            values.update(str(v) for v in item.values() if isinstance(v, str))
    found = (wanted in values) if wanted else bool(values)
    return ConditionVerdict(
        "attack_path_prerequisite_established",
        "PASS" if found else "FAIL",
        "attack-path prerequisite established" if found else "attack-path prerequisite not established",
    )


def _ev_coverage(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    raw = context.get("coverage_objectives") or context.get("coverage_satisfied") or []
    wanted = str(condition.get("objective_id") or condition.get("target") or "")
    for item in raw:
        if isinstance(item, Mapping) and item.get("evidence_backed") is True:
            item_id = str(item.get("objective_id") or item.get("id") or "")
            if not wanted or item_id == wanted:
                return ConditionVerdict(
                    "coverage_objective_satisfied", "PASS", "coverage objective satisfied with evidence"
                )
    return ConditionVerdict(
        "coverage_objective_satisfied", "FAIL", "coverage objective not satisfied with evidence"
    )


def _ev_evidence_exists(condition: Mapping[str, Any], context: Mapping[str, Any]) -> ConditionVerdict:
    wanted_type = str(condition.get("evidence_type") or "")
    require_verified = bool(condition.get("require_verified", False))
    for item in _evidence_items(context):
        item_type = str(item.get("evidence_type") or item.get("type") or "")
        if wanted_type and item_type != wanted_type:
            continue
        if require_verified and not _verified_states(item):
            continue
        status = str(item.get("verification_status") or "").lower()
        if status in {"rejected", "contradicted", "invalid"}:
            continue
        if not item.get("evidence_id") and not item_type:
            continue
        return ConditionVerdict(
            "evidence_exists",
            "PASS",
            f"evidence type {item_type or wanted_type} present",
        )
    return ConditionVerdict(
        "evidence_exists",
        "FAIL",
        f"no evidence of type {wanted_type or '<any>'}",
    )


_EVALUATORS = {
    "asset_discovered": _ev_asset_discovered,
    "target_identity_established": _ev_target_identity,
    "endpoint_identified": _ev_endpoint_identified,
    "identity_established": _ev_identity_established,
    "relationship_observed": _ev_relationship_observed,
    "hypothesis_tested": _ev_hypothesis_tested,
    "negative_result_established": _ev_negative_result,
    "verification_record_exists": _ev_verification_record,
    "finding_independently_verified": _ev_finding_verified,
    "attack_path_prerequisite_established": _ev_attack_path_prereq,
    "coverage_objective_satisfied": _ev_coverage,
    "evidence_exists": _ev_evidence_exists,
}

# Keep a stable alias used by tests/introspection.
SUPPORTED_CONDITION_TYPES = frozenset(_EVALUATORS)


def validate_completion_contract(contract: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(contract, Mapping):
        return ["completion_contract must be an object"]
    version = contract.get("contract_version", CONTRACT_VERSION)
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append("completion_contract.contract_version must be a positive integer")
    if not isinstance(contract.get("all_conditions_required", True), bool):
        errors.append("completion_contract.all_conditions_required must be a boolean")
    conditions = contract.get("conditions")
    if not isinstance(conditions, (list, tuple)) or not conditions:
        errors.append("completion_contract.conditions must be a non-empty array")
        return errors
    for index, condition in enumerate(conditions):
        if not isinstance(condition, Mapping):
            errors.append(f"completion_contract.conditions[{index}] must be an object")
            continue
        condition_type = str(condition.get("type") or "").strip()
        if not condition_type:
            errors.append(f"completion_contract.conditions[{index}].type is required")
        if "required" in condition and not isinstance(condition.get("required"), bool):
            errors.append(f"completion_contract.conditions[{index}].required must be a boolean")
    return errors


def evaluate_condition(condition: Mapping[str, Any], context: Mapping[str, Any] | None) -> ConditionVerdict:
    condition_type = str(condition.get("type") or "").strip()
    required = bool(condition.get("required", True))
    evaluator = _EVALUATORS.get(condition_type)
    if evaluator is None:
        return ConditionVerdict(
            condition_type or "<missing>",
            "UNSUPPORTED",
            f"unsupported completion condition type {condition_type!r}",
            required,
        )
    verdict = evaluator(condition, context or {})
    return ConditionVerdict(verdict.condition_type, verdict.status, verdict.reason, required)


def evaluate_completion_contract(
    contract: Mapping[str, Any] | None,
    context: Mapping[str, Any] | None,
) -> CompletionVerdict:
    """Evaluate a completion contract. Unsupported conditions never pass."""
    errors = validate_completion_contract(contract)
    if errors:
        return CompletionVerdict("UNSUPPORTED", (), "; ".join(errors))
    assert contract is not None
    conditions = list(contract.get("conditions") or [])
    verdicts = tuple(evaluate_condition(condition, context or {}) for condition in conditions)

    if any(verdict.status == "UNSUPPORTED" for verdict in verdicts):
        unsupported = [verdict.condition_type for verdict in verdicts if verdict.status == "UNSUPPORTED"]
        return CompletionVerdict(
            "UNSUPPORTED",
            verdicts,
            "unsupported completion condition(s): " + ", ".join(sorted(set(unsupported))),
        )

    all_required = bool(contract.get("all_conditions_required", True))
    if all_required:
        required = [verdict for verdict in verdicts if verdict.required]
        passed = bool(required) and all(verdict.status == "PASS" for verdict in required)
        if passed:
            return CompletionVerdict("PASS", verdicts, "all required conditions satisfied")
        failed = [verdict.condition_type for verdict in required if verdict.status != "PASS"]
        return CompletionVerdict(
            "FAIL", verdicts, "unsatisfied conditions: " + ", ".join(sorted(set(failed)))
        )

    passed = any(verdict.status == "PASS" for verdict in verdicts)
    if passed:
        return CompletionVerdict("PASS", verdicts, "at least one condition satisfied")
    return CompletionVerdict("FAIL", verdicts, "no condition satisfied")


# ── Objective contract ──────────────────────────────────────────────────────


@dataclass
class ObjectiveContract:
    """Persisted contract for one investigation objective."""

    objective_id: str
    engagement_id: str
    plan_id: str
    title: str
    description: str
    objective_type: str
    target_refs: tuple[str, ...] = ()
    hypothesis_refs: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    prerequisites: dict[str, Any] = field(default_factory=dict)
    owner_agent_id: str = ""
    required_capabilities: tuple[str, ...] = ()
    policy_requirements: dict[str, Any] = field(default_factory=dict)
    completion_contract: dict[str, Any] = field(default_factory=dict)
    evidence_requirements: tuple[Any, ...] = ()
    priority: float = 0.5
    confidence: float = 0.5
    status: str = ObjectiveStatus.PROPOSED.value
    retry_policy: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_RETRY_POLICY))
    version: int = 1
    parent_objective_id: str | None = None
    blocking_reasons: tuple[str, ...] = ()
    superseded_by: str | None = None
    supersedes: str | None = None
    provenance: dict[str, Any] = field(default_factory=dict)
    candidate_path_refs: tuple[str, ...] = ()
    canonical_key: str = ""
    # ── First-class security investigation question (offensive layer) ──
    statement: str = ""
    security_question: str = ""
    rationale: str = ""
    source_observation_ids: tuple[str, ...] = ()
    source_hypothesis_ids: tuple[str, ...] = ()
    supporting_evidence_refs: tuple[str, ...] = ()
    related_objective_ids: tuple[str, ...] = ()
    success_criteria: tuple[str, ...] = ()
    disconfirming_criteria: tuple[str, ...] = ()
    created_by: str = ""
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        self.objective_id = str(self.objective_id or "")
        self.engagement_id = str(self.engagement_id or "")
        self.plan_id = str(self.plan_id or "")
        self.parent_objective_id = (
            str(self.parent_objective_id) if self.parent_objective_id else None
        )
        self.superseded_by = str(self.superseded_by) if self.superseded_by else None
        self.supersedes = str(self.supersedes) if self.supersedes else None
        self.title = " ".join(str(self.title or "").split())
        self.description = " ".join(str(self.description or "").split())
        self.objective_type = str(self.objective_type or "")
        self.status = str(getattr(self.status, "value", self.status) or "")
        self.statement = " ".join(str(self.statement or "").split()) or self.description
        self.security_question = (
            " ".join(str(self.security_question or "").split()) or self.title
        )
        self.rationale = " ".join(str(self.rationale or "").split())
        demo = _unique(_string_list(self.source_hypothesis_ids) + _string_list(self.hypothesis_refs))
        self.hypothesis_refs = demo
        self.source_hypothesis_ids = demo
        self.target_refs = _unique(_string_list(self.target_refs))
        self.dependencies = _unique(_string_list(self.dependencies))
        self.required_capabilities = _unique(_string_list(self.required_capabilities))
        self.blocking_reasons = _unique(_string_list(self.blocking_reasons))
        self.candidate_path_refs = _unique(_string_list(self.candidate_path_refs))
        self.source_observation_ids = _unique(_string_list(self.source_observation_ids))
        self.supporting_evidence_refs = _unique(
            _string_list(self.supporting_evidence_refs)
        )
        self.related_objective_ids = _unique(_string_list(self.related_objective_ids))
        self.success_criteria = _unique(_string_list(self.success_criteria))
        self.disconfirming_criteria = _unique(_string_list(self.disconfirming_criteria))
        self.created_by = str(self.created_by or "")
        self.evidence_requirements = tuple(self.evidence_requirements or ())
        if not self.completion_contract:
            self.completion_contract = {
                "contract_version": CONTRACT_VERSION,
                "all_conditions_required": False,
                "conditions": [],
            }
        if not self.created_at:
            self.created_at = utc_now_iso()
        if not self.updated_at:
            self.updated_at = self.created_at
        if not self.canonical_key:
            self.canonical_key = canonical_objective_key(
                engagement_id=self.engagement_id,
                objective_type=self.objective_type,
                target_refs=self.target_refs,
                title=self.title,
                condition_key=str(
                    (self.provenance or {}).get("unresolved_condition_id", "")
                ),
                capability=",".join(sorted(self.required_capabilities)),
            )

    @property
    def is_terminal(self) -> bool:
        return self.status in {status.value for status in _TERMINAL_STATUSES}

    @property
    def is_dispatchable(self) -> bool:
        return self.status == ObjectiveStatus.READY.value

    def validate(self) -> list[str]:
        errors: list[str] = []
        for field_name in ("objective_id", "engagement_id", "plan_id", "title", "description"):
            if not str(getattr(self, field_name) or "").strip():
                errors.append(f"{field_name} is required")
        try:
            ObjectiveType(self.objective_type)
        except ValueError:
            errors.append(
                f"objective_type {self.objective_type!r} is not one of "
                f"{sorted(item.value for item in ObjectiveType)}"
            )
        try:
            ObjectiveStatus(self.status)
        except ValueError:
            errors.append(f"status {self.status!r} is not a valid objective status")
        if not self.target_refs:
            errors.append("target_refs must contain at least one canonical reference")
        if not all(str(ref).strip() for ref in self.target_refs):
            errors.append("target_refs entries must be non-empty strings")
        if self.objective_id in self.dependencies:
            errors.append("dependencies must not include the objective itself")
        errors.extend(validate_prerequisite_expression(self.prerequisites))
        errors.extend(validate_completion_contract(self.completion_contract))
        if not isinstance(self.policy_requirements, Mapping):
            errors.append("policy_requirements must be an object")
        if not isinstance(self.retry_policy, Mapping):
            errors.append("retry_policy must be an object")
        else:
            max_retries = self.retry_policy.get("max_retries", 2)
            if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
                errors.append("retry_policy.max_retries must be a non-negative integer")
        if not _is_number(self.priority) or not 0.0 <= float(self.priority) <= 1.0:
            errors.append("priority must be a number between 0 and 1")
        if not _is_number(self.confidence) or not 0.0 <= float(self.confidence) <= 1.0:
            errors.append("confidence must be a number between 0 and 1")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            errors.append("version must be a positive integer")
        if not self.evidence_requirements:
            errors.append("evidence_requirements must define the expected evidence")
        else:
            for index, requirement in enumerate(self.evidence_requirements):
                if isinstance(requirement, str):
                    if not requirement.strip():
                        errors.append(f"evidence_requirements[{index}] is empty")
                elif isinstance(requirement, Mapping):
                    if not str(
                        requirement.get("evidence_type") or requirement.get("type") or ""
                    ).strip():
                        errors.append(
                            f"evidence_requirements[{index}] requires evidence_type"
                        )
                else:
                    errors.append(
                        f"evidence_requirements[{index}] must be a string or object"
                    )
        if not isinstance(self.provenance, Mapping):
            errors.append("provenance must be an object")
        return errors

    def validate_or_raise(self) -> ObjectiveContract:
        errors = self.validate()
        if errors:
            raise ObjectiveContractError(errors)
        return self

    def evidence_types(self) -> tuple[str, ...]:
        types: list[str] = []
        for requirement in self.evidence_requirements:
            if isinstance(requirement, str):
                types.append(requirement)
            elif isinstance(requirement, Mapping):
                value = requirement.get("evidence_type") or requirement.get("type")
                if value:
                    types.append(str(value))
        return _unique(types)

    def to_dict(self) -> dict[str, Any]:
        return {
            "objective_id": self.objective_id,
            "engagement_id": self.engagement_id,
            "plan_id": self.plan_id,
            "parent_objective_id": self.parent_objective_id,
            "title": self.title,
            "description": self.description,
            "objective_type": self.objective_type,
            "target_refs": list(self.target_refs),
            "hypothesis_refs": list(self.hypothesis_refs),
            "dependencies": list(self.dependencies),
            "prerequisites": dict(self.prerequisites),
            "owner_agent_id": self.owner_agent_id,
            "required_capabilities": list(self.required_capabilities),
            "policy_requirements": dict(self.policy_requirements),
            "completion_contract": json.loads(json.dumps(self.completion_contract)),
            "evidence_requirements": [
                dict(item) if isinstance(item, Mapping) else item
                for item in self.evidence_requirements
            ],
            "priority": float(self.priority),
            "confidence": float(self.confidence),
            "status": self.status,
            "retry_policy": dict(self.retry_policy),
            "version": int(self.version),
            "blocking_reasons": list(self.blocking_reasons),
            "superseded_by": self.superseded_by,
            "supersedes": self.supersedes,
            "provenance": dict(self.provenance),
            "candidate_path_refs": list(self.candidate_path_refs),
            "canonical_key": self.canonical_key,
            "statement": self.statement,
            "security_question": self.security_question,
            "rationale": self.rationale,
            "source_observation_ids": list(self.source_observation_ids),
            "source_hypothesis_ids": list(self.source_hypothesis_ids),
            "supporting_evidence_refs": list(self.supporting_evidence_refs),
            "related_objective_ids": list(self.related_objective_ids),
            "success_criteria": list(self.success_criteria),
            "disconfirming_criteria": list(self.disconfirming_criteria),
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ObjectiveContract:
        def _json_field(name: str, default: Any) -> Any:
            value = raw.get(name, default)
            if isinstance(value, str):
                try:
                    return json.loads(value)
                except (TypeError, ValueError):
                    return default
            return value if value is not None else default

        return cls(
            objective_id=str(raw.get("objective_id") or ""),
            engagement_id=str(raw.get("engagement_id") or ""),
            plan_id=str(raw.get("plan_id") or ""),
            parent_objective_id=raw.get("parent_objective_id"),
            title=str(raw.get("title") or ""),
            description=str(raw.get("description") or ""),
            objective_type=str(raw.get("objective_type") or ""),
            target_refs=tuple(_string_list(_json_field("target_refs", []))),
            hypothesis_refs=tuple(_string_list(_json_field("hypothesis_refs", []))),
            dependencies=tuple(_string_list(_json_field("dependencies", []))),
            prerequisites=_json_field("prerequisites", {}),
            owner_agent_id=str(raw.get("owner_agent_id") or ""),
            required_capabilities=tuple(
                _string_list(_json_field("required_capabilities", []))
            ),
            policy_requirements=_json_field("policy_requirements", {}),
            completion_contract=_json_field("completion_contract", {}),
            evidence_requirements=tuple(_json_field("evidence_requirements", [])),
            priority=float(raw.get("priority", 0.5)),
            confidence=float(raw.get("confidence", 0.5)),
            status=str(raw.get("status") or ObjectiveStatus.PROPOSED.value),
            retry_policy=_json_field("retry_policy", dict(DEFAULT_RETRY_POLICY)),
            version=int(raw.get("version", 1)),
            blocking_reasons=tuple(_string_list(_json_field("blocking_reasons", []))),
            superseded_by=raw.get("superseded_by"),
            supersedes=raw.get("supersedes"),
            provenance=_json_field("provenance", {}),
            candidate_path_refs=tuple(
                _string_list(_json_field("candidate_path_refs", []))
            ),
            canonical_key=str(raw.get("canonical_key") or ""),
            statement=str(raw.get("statement") or ""),
            security_question=str(raw.get("security_question") or ""),
            rationale=str(raw.get("rationale") or ""),
            source_observation_ids=tuple(
                _string_list(_json_field("source_observation_ids", []))
            ),
            source_hypothesis_ids=tuple(
                _string_list(_json_field("source_hypothesis_ids", []))
            ),
            supporting_evidence_refs=tuple(
                _string_list(_json_field("supporting_evidence_refs", []))
            ),
            related_objective_ids=tuple(
                _string_list(_json_field("related_objective_ids", []))
            ),
            success_criteria=tuple(
                _string_list(_json_field("success_criteria", []))
            ),
            disconfirming_criteria=tuple(
                _string_list(_json_field("disconfirming_criteria", []))
            ),
            created_by=str(raw.get("created_by") or ""),
            created_at=str(raw.get("created_at") or ""),
            updated_at=str(raw.get("updated_at") or ""),
        )


# ── Lifecycle state machine ─────────────────────────────────────────────────


def validate_transition(
    current: str | ObjectiveStatus,
    target: str | ObjectiveStatus,
    *,
    prerequisites_satisfied: bool = False,
    completion_verified: bool = False,
    recovery_decision: bool = False,
    retry_allowed: bool = False,
) -> None:
    """Validate one lifecycle transition centrally; raise if prohibited."""
    current_value = str(getattr(current, "value", current)).strip().upper()
    target_value = str(getattr(target, "value", target)).strip().upper()
    try:
        current_status = ObjectiveStatus(current_value)
    except ValueError as exc:
        raise InvalidStateTransition(current_value, target_value, "unknown current state") from exc
    try:
        target_status = ObjectiveStatus(target_value)
    except ValueError as exc:
        raise InvalidStateTransition(current_value, target_value, "unknown target state") from exc

    if current_status == target_status:
        raise InvalidStateTransition(
            current_value, target_value, "state is already current"
        )
    if target_status not in _ALLOWED_TRANSITIONS[current_status]:
        if current_status == ObjectiveStatus.COMPLETED and target_status == ObjectiveStatus.RUNNING:
            raise InvalidStateTransition(
                current_value,
                target_value,
                "completed work cannot run again; create a new execution attempt or objective revision",
            )
        if target_status == ObjectiveStatus.COMPLETED and current_status == ObjectiveStatus.RUNNING:
            raise InvalidStateTransition(
                current_value,
                target_value,
                "running objectives must pass through AWAITING_VERIFICATION",
            )
        if current_status == ObjectiveStatus.SUPERSEDED:
            raise InvalidStateTransition(
                current_value, target_value, "superseded objectives cannot be dispatched"
            )
        raise InvalidStateTransition(current_value, target_value)

    if (
        current_status == ObjectiveStatus.BLOCKED
        and target_status == ObjectiveStatus.READY
        and not prerequisites_satisfied
    ):
        raise InvalidStateTransition(
            current_value, target_value, "mandatory prerequisites are outstanding"
        )
    if (
        current_status == ObjectiveStatus.AWAITING_VERIFICATION
        and target_status == ObjectiveStatus.COMPLETED
        and not completion_verified
    ):
        raise InvalidStateTransition(
            current_value, target_value, "completion contract is not verified"
        )
    if (
        current_status
        in {
            ObjectiveStatus.SUPPORTED,
            ObjectiveStatus.REFUTED,
            ObjectiveStatus.INCONCLUSIVE,
        }
        and target_status == ObjectiveStatus.COMPLETED
        and not completion_verified
    ):
        raise InvalidStateTransition(
            current_value, target_value, "objective result is not backed by verified evidence"
        )
    if (
        current_status == ObjectiveStatus.STALLED
        and target_status == ObjectiveStatus.READY
        and not recovery_decision
    ):
        raise InvalidStateTransition(
            current_value, target_value, "explicit recovery or replanning decision required"
        )
    if (
        current_status == ObjectiveStatus.FAILED
        and target_status == ObjectiveStatus.READY
        and not (recovery_decision and retry_allowed)
    ):
        raise InvalidStateTransition(
            current_value,
            target_value,
            "retry requires a recovery decision and remaining retry budget",
        )


def transition_target_for_claim(current: str | ObjectiveStatus) -> ObjectiveStatus:
    current_value = str(getattr(current, "value", current))
    if current_value == ObjectiveStatus.READY.value:
        return ObjectiveStatus.ASSIGNED
    if current_value in {ObjectiveStatus.ASSIGNED.value, ObjectiveStatus.RUNNING.value}:
        return ObjectiveStatus.RUNNING
    raise InvalidStateTransition(current_value, "ASSIGNED", "objective is not claimable")


# ── DAG validation ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class DagValidationResult:
    valid: bool
    errors: tuple[str, ...]
    ready_frontier: tuple[str, ...] = ()
    cycles: tuple[tuple[str, ...], ...] = ()

    def raise_if_invalid(self) -> DagValidationResult:
        if not self.valid:
            raise ObjectiveContractError(self.errors)
        return self


def _coerce_objective(item: ObjectiveContract | Mapping[str, Any]) -> ObjectiveContract:
    if isinstance(item, ObjectiveContract):
        return item
    return ObjectiveContract.from_dict(item)


def validate_objective_dag(
    objectives: Iterable[ObjectiveContract | Mapping[str, Any]],
    *,
    engagement_id: str | None = None,
    policy_validator: Any | None = None,
    prerequisite_context: Mapping[str, Any] | None = None,
) -> DagValidationResult:
    """Validate objective identities, ownership, refs, prerequisites and cycles."""
    items = [_coerce_objective(item) for item in objectives]
    errors: list[str] = []
    by_id: dict[str, ObjectiveContract] = {}
    for index, objective in enumerate(items):
        errors.extend(f"objective[{index}] ({objective.objective_id or '?'}): {err}" for err in objective.validate())
        if objective.objective_id:
            if objective.objective_id in by_id:
                errors.append(f"duplicate objective_id {objective.objective_id!r}")
            by_id[objective.objective_id] = objective
        if engagement_id is not None and objective.engagement_id != engagement_id:
            errors.append(
                f"objective {objective.objective_id!r} belongs to engagement "
                f"{objective.engagement_id!r}, expected {engagement_id!r}"
            )
        if objective.parent_objective_id and objective.parent_objective_id == objective.objective_id:
            errors.append(f"objective {objective.objective_id!r} cannot be its own parent")

    # Dependency reference checks run after every identity is indexed so an
    # objective may reference one that appears later in the input list.
    for objective in items:
        if objective.dependencies:
            for dependency in objective.dependencies:
                if dependency == objective.objective_id:
                    errors.append(
                        f"objective {objective.objective_id!r} cannot depend on itself"
                    )
                elif dependency not in by_id:
                    errors.append(
                        f"objective {objective.objective_id!r} depends on unknown objective {dependency!r}"
                    )
        prereq_result = evaluate_prerequisites(objective.prerequisites, prerequisite_context or {})
        for unresolved in prereq_result.unresolved:
            if unresolved.startswith("unsupported:"):
                errors.append(
                    f"objective {objective.objective_id!r} has unsupported prerequisite {unresolved}"
                )
        # Dependency prerequisites expressed directly in the expression:
        dep_refs = _objective_refs_in_expr(objective.prerequisites)
        for dep_ref in dep_refs:
            if dep_ref not in by_id:
                errors.append(
                    f"objective {objective.objective_id!r} prerequisite references unknown objective {dep_ref!r}"
                )
        if policy_validator is not None:
            try:
                policy_errors = policy_validator(objective) or []
                errors.extend(
                    f"objective {objective.objective_id!r} policy: {err}"
                    for err in policy_errors
                )
            except Exception as exc:  # fail closed
                errors.append(
                    f"objective {objective.objective_id!r} policy validation failed: {exc}"
                )

    # Dependency graph cycle detection (DFS, deterministic order).
    cycles: list[tuple[str, ...]] = []
    state: dict[str, int] = dict.fromkeys(by_id, 0)
    stack: list[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        objective = by_id.get(node)
        deps = list(objective.dependencies) if objective is not None else []
        for dep in deps:
            if dep not in by_id:
                continue
            if state[dep] == 1:
                start = stack.index(dep)
                cycles.append(tuple(stack[start:] + [dep]))
            elif state[dep] == 0:
                visit(dep)
        stack.pop()
        state[node] = 2

    for objective_id in sorted(by_id):
        if state[objective_id] == 0:
            visit(objective_id)
    for cycle in cycles:
        errors.append("dependency cycle: " + " -> ".join(cycle))

    # Impossible dependencies: terminal objectives with no replacement.
    for objective in items:
        for dep in objective.dependencies:
            dep_obj = by_id.get(dep)
            if dep_obj is not None and dep_obj.status in {
                ObjectiveStatus.CANCELLED.value,
                ObjectiveStatus.SUPERSEDED.value,
            }:
                errors.append(
                    f"objective {objective.objective_id!r} depends on {dep_obj.status.lower()} "
                    f"objective {dep!r}"
                )

    # Ready frontier: not terminal, no unfinished dependency, prerequisites met.
    completed = {
        objective.objective_id
        for objective in items
        if objective.status == ObjectiveStatus.COMPLETED.value
    }
    context = dict(prerequisite_context or {})
    merged_completed = set(_string_list(context.get("completed_objectives"))) | completed
    context["completed_objectives"] = sorted(merged_completed)
    ready: list[str] = []
    for objective_id in sorted(by_id):
        objective = by_id[objective_id]
        if objective.status in {
            ObjectiveStatus.COMPLETED.value,
            ObjectiveStatus.CANCELLED.value,
            ObjectiveStatus.SUPERSEDED.value,
        }:
            continue
        unfinished = [
            dep
            for dep in objective.dependencies
            if dep in by_id and dep not in merged_completed
        ]
        if unfinished:
            continue
        if not evaluate_prerequisites(objective.prerequisites, context).satisfied:
            continue
        ready.append(objective_id)

    return DagValidationResult(
        valid=not errors,
        errors=tuple(errors),
        ready_frontier=tuple(ready),
        cycles=tuple(cycles),
    )


def _objective_refs_in_expr(expr: Any) -> list[str]:
    refs: list[str] = []
    if not isinstance(expr, Mapping):
        return refs
    if "all" in expr or "any" in expr:
        items = expr.get("all", expr.get("any"))
        if isinstance(items, (list, tuple)):
            for item in items:
                refs.extend(_objective_refs_in_expr(item))
        return refs
    if "if" in expr or "conditional" in expr:
        for key in ("if", "conditional", "then", "else"):
            if key in expr:
                refs.extend(_objective_refs_in_expr(expr.get(key)))
        return refs
    if str(expr.get("type") or "").lower() == "objective" and expr.get("objective_id"):
        refs.append(str(expr["objective_id"]))
    return refs


@dataclass(frozen=True)
class ExecutionAttempt:
    """Immutable record of one objective execution attempt."""

    attempt_id: str
    engagement_id: str
    objective_id: str
    attempt_number: int
    agent_id: str = ""
    status: str = ""
    result_classification: str = ""
    input_state_digest: str = ""
    started_at: str = ""
    completed_at: str = ""
    tool_executions: tuple[Any, ...] = ()
    evidence_generated: tuple[Any, ...] = ()
    errors: tuple[str, ...] = ()
    policy_decisions: tuple[Any, ...] = ()
    recovery_action: str = ""
    verification_result: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            object.__setattr__(self, "created_at", utc_now_iso())
        if not self.started_at:
            object.__setattr__(self, "started_at", self.created_at)

    def validate(self) -> list[str]:
        errors: list[str] = []
        for name in ("attempt_id", "engagement_id", "objective_id"):
            if not str(getattr(self, name) or "").strip():
                errors.append(f"{name} is required")
        if isinstance(self.attempt_number, bool) or not isinstance(self.attempt_number, int) or self.attempt_number < 1:
            errors.append("attempt_number must be a positive integer")
        if self.result_classification not in {
            "",
            "completed",
            "failed",
            "timed_out",
            "stalled",
            "cancelled",
            "denied",
            "worker_lost",
            "verified",
            "unverified",
            "inconclusive",
        }:
            errors.append(f"unknown result_classification {self.result_classification!r}")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt_id": self.attempt_id,
            "engagement_id": self.engagement_id,
            "objective_id": self.objective_id,
            "attempt_number": self.attempt_number,
            "agent_id": self.agent_id,
            "status": self.status,
            "result_classification": self.result_classification,
            "input_state_digest": self.input_state_digest,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "tool_executions": list(self.tool_executions),
            "evidence_generated": list(self.evidence_generated),
            "errors": list(self.errors),
            "policy_decisions": list(self.policy_decisions),
            "recovery_action": self.recovery_action,
            "verification_result": dict(self.verification_result),
            "created_at": self.created_at,
        }
