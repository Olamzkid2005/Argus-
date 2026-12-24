"""Shared versioned work contract and validators.

This module is the single definition of the goal, work-item, result, attempt,
blocker and proof-reference records used by the coordination runtime, the
delegation workers, Blitz and the free-form specialist swarm. It does not own a
second ledger or store: persistence remains in the existing coordination,
delegation, supervision and verification stores.

Legacy adapters are read-only: they mark old rows as legacy and unverified and
never infer proof from a status field.
"""

from __future__ import annotations

import re
from typing import Any

CONTRACT_VERSION = "1.0"
GOAL_SCHEMA = "argus.goal.v1"
OUTCOME_SCHEMA = "argus.required_outcome.v1"
WORK_ITEM_SCHEMA = "argus.work_item.v1"
WORK_RESULT_SCHEMA = "argus.work_result.v1"
SPECIALIST_RESULT_SCHEMA = "argus.specialist_result.v1"
ATTEMPT_SCHEMA = "argus.attempt.v1"
BLOCKER_SCHEMA = "argus.blocker.v1"
PROOF_REFERENCE_SCHEMA = "argus.proof_reference.v1"
LEGACY_CONTRACT_VERSION = "legacy.v0"
LEGACY_RESULT_SCHEMA = "legacy.v0"
LEGACY_SCHEMA = "legacy.v0"

ACCEPTANCE_MODES = ("coverage", "proof")
RESULT_SCHEMAS = (WORK_RESULT_SCHEMA, SPECIALIST_RESULT_SCHEMA)
RESULT_STATUSES = ("completed", "failed", "blocked")
CONCLUSIONS = ("finding", "no_finding", "inconclusive", "none")
ACTION_OUTCOMES = (
    "completed",
    "success",
    "empty",
    "no_signal",
    "partial",
    "failed",
    "refused",
    "timeout",
    "skipped",
)
#: Failure classes for durable attempt records. A blocker is not a failure
#: class: budget, timeout, tool errors and model failures keep work open.
FAILURE_CLASSES = (
    "none",
    "no_signal",
    "target_unavailable",
    "auth_required",
    "scope_denied",
    "capability_absent",
    "tool_error",
    "timeout",
    "model_failure",
    "budget_exhausted",
    "inconclusive",
    "rejected",
    "other",
)
#: A blocker is allowed only when progress needs a change outside this run.
BLOCKER_CODES = (
    "scope_denied",
    "authorization_required",
    "missing_credentials",
    "operator_input_required",
    "target_unavailable",
    "capability_absent",
    "approaches_exhausted",
    "dependency_unavailable",
)
PROOF_STATUSES = (
    "suspected",
    "reproduced",
    "not_reproduced",
    "inconclusive",
    "unsupported",
    "blocked",
    "unverified",
)
UNCLAIMED_WORK_STATES = frozenset(
    {"READY", "PENDING", "RETRYING", "BLOCKED", "CANCELLED", "FAILED", "created"}
)

_PLACEHOLDER_OUTCOME_RE = re.compile(
    r"^(?:"
    r"(?:verified\s+)?evidence\s+for\s+(?:the\s+)?(?:stated\s+)?(?:engagement\s+)?objective"
    r"|tbd|to\s+be\s+determined|todo|fixme|n/?a|not\s+applicable"
    r"|none|null|unknown|placeholder|pending"
    r")[.!\s]*$",
    re.IGNORECASE,
)
_PROOF_HINT_RE = re.compile(
    r"\b(flag|capture|bypass|exploit|proof|prove|verify|confirm|reproduce|"
    r"vulnerab|injection|idor|ssrf|xss|rce|takeover|credential|sensitive)\b",
    re.IGNORECASE,
)
_COVERAGE_HINT_RE = re.compile(
    r"\b(assess|assessment|map|enumerate|document|inventory|review|coverage)\b",
    re.IGNORECASE,
)
_PROOF_FIELDS = (
    "verification_result",
    "proof_status",
    "proof_evidence_refs",
    "proof_control_refs",
    "verification_result_id",
    "verification_contract_id",
    "verifier_id",
    "verifier_version",
    "engagement_outcome",
)


class ContractViolation(ValueError):
    """One or more records violate the shared work contract."""

    def __init__(self, errors: list[str] | str, message: str | None = None) -> None:
        self.errors = [errors] if isinstance(errors, str) else list(errors)
        self.errors = [str(item) for item in self.errors if str(item).strip()]
        self.message = message or "; ".join(self.errors) or "contract violation"
        super().__init__(self.message)


def _text(value: Any, limit: int = 4000) -> str:
    return " ".join(str(value or "").split())[:limit]


def _is_placeholder_outcome(value: Any) -> bool:
    text = _text(value)
    return not text or bool(_PLACEHOLDER_OUTCOME_RE.match(text))


def infer_acceptance_mode(description: Any, *, kind: str = "") -> str:
    """Choose coverage/proof from the objective itself; never from old status."""
    text = _text(description)
    kind_value = str(kind or "").strip().lower()
    if kind_value in {"ctf_flag", "ctf", "vulnerability", "finding"}:
        return "proof"
    if _COVERAGE_HINT_RE.search(text) and not _PROOF_HINT_RE.search(text):
        return "coverage"
    if _PROOF_HINT_RE.search(text):
        return "proof"
    return "coverage"


def build_default_goal_outcomes(
    objective: str,
    engagement_id: str,
    *,
    objective_id: str = "",
    kind: str = "",
) -> list[dict[str, Any]]:
    """Derive one real required outcome from the operator's stated goal.

    The old placeholder text is never used. The objective itself names the
    observable result and its mode is explicit.
    """
    text = _text(objective)
    if _is_placeholder_outcome(text):
        raise ContractViolation("required outcome must name a real result, not a placeholder")
    engagement_id = _text(engagement_id, 200)
    resolved_objective_id = _text(objective_id, 500) or (
        f"{engagement_id}:original" if engagement_id else "objective:original"
    )
    return [
        {
            "id": "outcome:original",
            "schema_version": OUTCOME_SCHEMA,
            "description": text,
            "acceptance_mode": infer_acceptance_mode(text, kind=kind),
            "required": True,
            "objective_ids": [resolved_objective_id],
        }
    ]


def validate_required_outcome(
    raw: Any,
    *,
    index: int = 0,
    engagement_id: str = "",
    objective_id: str = "",
    allow_legacy: bool = False,
) -> dict[str, Any]:
    if isinstance(raw, str):
        if not allow_legacy:
            raise ContractViolation(
                f"required_outcomes[{index}] must be an object with a specific "
                "description and acceptance_mode coverage|proof"
            )
        text = _text(raw)
        if _is_placeholder_outcome(text):
            raise ContractViolation(
                f"required_outcomes[{index}] is a legacy placeholder; it cannot be promoted"
            )
        return {
            "id": f"legacy-outcome-{index + 1}",
            "schema_version": OUTCOME_SCHEMA,
            "description": text,
            "acceptance_mode": "coverage",
            "required": True,
            "objective_ids": [f"{engagement_id}:original"] if engagement_id else [],
            "legacy": True,
            "verification_state": "unverified",
        }
    if not isinstance(raw, dict):
        raise ContractViolation(f"required_outcomes[{index}] must be an object")
    errors: list[str] = []
    outcome_id = _text(raw.get("id"), 200)
    description = _text(raw.get("description"), 2000)
    mode = _text(raw.get("acceptance_mode"), 40).lower()
    required = raw.get("required", True)
    objective_ids = raw.get("objective_ids", [])
    if not outcome_id:
        errors.append(f"required_outcomes[{index}].id is required")
    if _is_placeholder_outcome(description):
        errors.append(
            f"required_outcomes[{index}].description must name the result that counts as done"
        )
    if mode not in ACCEPTANCE_MODES:
        errors.append(
            f"required_outcomes[{index}].acceptance_mode must be one of "
            f"{', '.join(ACCEPTANCE_MODES)}"
        )
    if not isinstance(required, bool):
        errors.append(f"required_outcomes[{index}].required must be a boolean")
    if isinstance(objective_ids, str):
        objective_ids = [objective_ids]
    if not isinstance(objective_ids, (list, tuple)):
        errors.append(f"required_outcomes[{index}].objective_ids must be a list")
        objective_ids = []
    clean_ids = [_text(item, 500) for item in objective_ids if _text(item, 500)]
    if not clean_ids:
        fallback = _text(objective_id, 500) or (
            f"{engagement_id}:original" if engagement_id else ""
        )
        if fallback:
            clean_ids = [fallback]
    if errors:
        raise ContractViolation(errors)
    return {
        **dict(raw),
        "id": outcome_id,
        "schema_version": OUTCOME_SCHEMA,
        "description": description,
        "acceptance_mode": mode,
        "required": required,
        "objective_ids": clean_ids,
    }


def validate_required_outcomes(
    raw: Any,
    *,
    engagement_id: str = "",
    objective_id: str = "",
    allow_legacy: bool = False,
) -> list[dict[str, Any]]:
    if raw is None:
        values: list[Any] = []
    elif isinstance(raw, (list, tuple)):
        values = list(raw)
    else:
        raise ContractViolation("required_outcomes must be a list")
    outcomes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(values):
        outcome = validate_required_outcome(
            item,
            index=index,
            engagement_id=engagement_id,
            objective_id=objective_id,
            allow_legacy=allow_legacy,
        )
        if outcome["id"] in seen:
            raise ContractViolation(f"duplicate required outcome id: {outcome['id']!r}")
        seen.add(outcome["id"])
        outcomes.append(outcome)
    if not any(item["required"] for item in outcomes):
        raise ContractViolation("a goal must declare at least one required outcome")
    return outcomes


def validate_goal(goal: Any, *, allow_legacy: bool = False) -> dict[str, Any]:
    if not isinstance(goal, dict):
        raise ContractViolation("goal must be an object")
    objective = _text(goal.get("original_objective"), 2000)
    if not objective:
        raise ContractViolation("goal.original_objective is required")
    legacy = not goal.get("schema_version") or goal.get("contract_version") in (
        "",
        None,
        LEGACY_CONTRACT_VERSION,
    )
    if legacy and not allow_legacy:
        raise ContractViolation("goal is missing the current contract schema version")
    outcomes = validate_required_outcomes(
        goal.get("required_outcomes"),
        engagement_id=_text(goal.get("engagement_id"), 200),
        objective_id=f"{_text(goal.get('engagement_id'), 200)}:original",
        allow_legacy=allow_legacy,
    )
    return {
        **dict(goal),
        "schema_version": GOAL_SCHEMA,
        "contract_version": CONTRACT_VERSION if not legacy else LEGACY_CONTRACT_VERSION,
        "required_outcomes": outcomes,
        "legacy": legacy,
    }


def outcome_descriptions(goal: dict[str, Any] | None) -> list[str]:
    raw = (goal or {}).get("required_outcomes") or []
    descriptions: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            text = _text(item.get("description"))
        else:
            text = _text(item)
        if text:
            descriptions.append(text)
    return descriptions


def _objective_is_required(objective: dict[str, Any]) -> bool:
    metadata = objective.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    return bool(metadata.get("required", True))


def resolve_work_objective_id(
    objectives: list[dict[str, Any]],
    engagement_id: str,
    *,
    explicit: Any = None,
    parent_objective_id: Any = None,
) -> str:
    """Resolve one real objective id, or reject an ambiguous/missing choice."""
    engagement_id = _text(engagement_id, 200)
    usable = [
        item
        for item in (objectives or [])
        if isinstance(item, dict)
        and _text(item.get("id"), 500)
        and _text(item.get("engagement_id"), 200) in ("", engagement_id)
    ]
    by_id = {_text(item.get("id"), 500): item for item in usable}
    explicit_id = _text(explicit, 500)
    parent_id = _text(parent_objective_id, 500)
    if explicit_id.lower() in {"root", "none", "null"}:
        raise ContractViolation(
            "synthetic objective ids are not allowed; name a real objective_id"
        )
    if parent_id and parent_id not in by_id:
        raise ContractViolation(
            f"parent objective {parent_id!r} is missing or not in this engagement"
        )
    if explicit_id and explicit_id not in by_id:
        raise ContractViolation(
            f"objective {explicit_id!r} does not exist in this engagement"
        )
    if explicit_id:
        return explicit_id
    if parent_id:
        return parent_id
    candidates = [item for item in usable if _objective_is_required(item)]
    if not candidates:
        raise ContractViolation(
            "a work item needs a real objective_id; no required objective exists "
            "for this engagement"
        )
    if len(candidates) > 1:
        originals = [item for item in candidates if bool(item.get("original"))]
        if len(originals) == 1:
            return _text(originals[0].get("id"), 500)
        ids = sorted(_text(item.get("id"), 500) for item in candidates)
        raise ContractViolation(
            "work item objective is ambiguous; name objective_id explicitly from: "
            + ", ".join(ids[:8])
        )
    return _text(candidates[0].get("id"), 500)


def _validate_work_fields(record: dict[str, Any], *, require_id: bool) -> dict[str, Any]:
    errors: list[str] = []
    work_item_id = _text(
        record.get("work_item_id") or record.get("task_id") or record.get("id"), 500
    )
    if require_id and not work_item_id:
        errors.append("work_item_id is required")
    if not _text(record.get("engagement_id"), 200):
        errors.append("engagement_id is required")
    objective_id = _text(record.get("objective_id"), 500)
    if not objective_id or objective_id.lower() == "root":
        errors.append("objective_id must name a real objective, not 'root'")
    owner = _text(
        record.get("owner_agent_id")
        or record.get("owner")
        or record.get("agent_id")
        or record.get("created_by_agent_id"),
        300,
    )
    status = str(record.get("status") or "").strip()
    allow_unclaimed = bool(record.get("allow_unclaimed", True))
    if not owner and not (allow_unclaimed and status in UNCLAIMED_WORK_STATES):
        errors.append("owner_agent_id is required after claim")
    role = _text(record.get("role") or record.get("task_type"), 200)
    if not role:
        errors.append("role or task_type is required")
    caps = record.get("required_capabilities")
    if isinstance(caps, str):
        caps = [caps]
    if caps is not None and not isinstance(caps, (list, tuple)):
        errors.append("required_capabilities must be a list")
    targets = record.get("targets")
    if targets is not None and not isinstance(targets, (list, tuple)):
        errors.append("targets must be a list")
    contract_version = _text(record.get("contract_version"), 80)
    if contract_version != CONTRACT_VERSION:
        errors.append(
            f"contract_version must be {CONTRACT_VERSION!r}, got {contract_version!r}"
        )
    result_schema = _text(record.get("result_schema"), 120)
    if result_schema not in RESULT_SCHEMAS:
        errors.append(
            f"result_schema must be one of {', '.join(RESULT_SCHEMAS)}, got {result_schema!r}"
        )
    conditions = record.get("acceptance_conditions")
    if conditions is None:
        conditions = record.get("completion_conditions")
    if isinstance(conditions, str):
        conditions = [conditions] if conditions.strip() else []
    if not isinstance(conditions, (list, tuple)) or not any(
        _text(item) if isinstance(item, str) else bool(item) for item in conditions
    ):
        errors.append("at least one acceptance condition is required")
    question = _text(record.get("question") or record.get("hypothesis"), 2000)
    if not question:
        errors.append("question or hypothesis is required")
    if errors:
        raise ContractViolation(errors)
    return {
        **dict(record),
        "work_item_id": work_item_id or _text(record.get("work_item_id"), 500),
        "objective_id": objective_id,
        "owner_agent_id": owner,
        "role": role,
        "contract_version": contract_version,
        "result_schema": result_schema,
    }


def validate_work_item(record: Any, *, require_id: bool = True) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ContractViolation("work item must be an object")
    return _validate_work_fields(record, require_id=require_id)


def validate_new_work_item(record: Any) -> dict[str, Any]:
    """Validate a work item before its generated id exists."""
    if not isinstance(record, dict):
        raise ContractViolation("work item must be an object")
    return _validate_work_fields(record, require_id=False)


def validate_blocker(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ContractViolation("blocker must be an object")
    errors: list[str] = []
    code = _text(raw.get("code"), 80).lower()
    summary = _text(raw.get("summary"), 1000)
    evidence_refs = raw.get("evidence_refs") or []
    if isinstance(evidence_refs, str):
        evidence_refs = [evidence_refs]
    if not isinstance(evidence_refs, (list, tuple)):
        errors.append("blocker.evidence_refs must be a list")
        evidence_refs = []
    clean_refs = [_text(item, 500) for item in evidence_refs if _text(item, 500)]
    observed = _text(
        raw.get("observed_evidence") or raw.get("observed") or raw.get("detail"), 2000
    )
    unblock = _text(
        raw.get("unblock_condition")
        or raw.get("unblock_action")
        or raw.get("unblock"),
        2000,
    )
    if code not in BLOCKER_CODES:
        errors.append(
            f"blocker.code must be one of {', '.join(BLOCKER_CODES)}, got {code!r}"
        )
    if not summary:
        errors.append("blocker.summary is required")
    if not clean_refs and not observed:
        errors.append("blocker needs an evidence reference or observed evidence")
    if not unblock:
        errors.append("blocker.unblock_condition is required")
    if code in {"tool_error", "timeout", "model_failure", "budget_exhausted"}:
        errors.append("a tool error, timeout, model failure or budget is not a blocker")
    if errors:
        raise ContractViolation(errors)
    return {
        **dict(raw),
        "schema_version": BLOCKER_SCHEMA,
        "code": code,
        "summary": summary,
        "evidence_refs": clean_refs,
        "observed_evidence": observed,
        "unblock_condition": unblock,
        "status": _text(raw.get("status"), 40) or "open",
    }


def validate_attempt(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ContractViolation("attempt must be an object")
    errors: list[str] = []
    engagement_id = _text(raw.get("engagement_id"), 200)
    objective_id = _text(raw.get("objective_id"), 500)
    work_item_id = _text(raw.get("work_item_id"), 500)
    if not engagement_id:
        errors.append("attempt.engagement_id is required")
    if not objective_id or objective_id.lower() == "root":
        errors.append("attempt.objective_id must be a real objective id")
    if not work_item_id:
        errors.append("attempt.work_item_id is required")
    fingerprint = raw.get("technique_fingerprint")
    if isinstance(fingerprint, dict):
        if not any(_text(value) for value in fingerprint.values()):
            errors.append("attempt.technique_fingerprint must contain a tool/target/input")
    elif not _text(fingerprint, 1000):
        errors.append("attempt.technique_fingerprint is required")
    hypothesis = _text(raw.get("hypothesis"), 2000)
    expected = _text(raw.get("expected_signal") or raw.get("expected"), 2000)
    observed = _text(raw.get("observed_result") or raw.get("observed"), 4000)
    if not hypothesis:
        errors.append("attempt.hypothesis is required")
    if not expected:
        errors.append("attempt.expected_signal is required")
    if not observed:
        errors.append("attempt.observed_result is required")
    failure_class = _text(raw.get("failure_class"), 80).lower()
    if failure_class and failure_class not in FAILURE_CLASSES:
        errors.append(
            f"attempt.failure_class must be one of {', '.join(FAILURE_CLASSES)}"
        )
    outcome = _text(raw.get("outcome") or raw.get("result"), 80).lower()
    if not outcome:
        errors.append("attempt.outcome is required")
    refs = raw.get("evidence_refs") or []
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, (list, tuple)):
        errors.append("attempt.evidence_refs must be a list")
        refs = []
    clean_refs = [_text(item, 500) for item in refs if _text(item, 500)]
    if not clean_refs:
        errors.append("attempt.evidence_refs needs at least one reference")
    next_work = _text(raw.get("next_work_item_id"), 500)
    blocker_id = _text(raw.get("blocker_id"), 500)
    replan_request_id = _text(
        raw.get("replan_request_id") or raw.get("replan_id"), 500
    )
    if outcome in {"failed", "timeout", "rejected", "inconclusive", "error", "stalled"} and not (
        next_work or blocker_id or replan_request_id
    ):
        errors.append(
            "a non-successful attempt must name a next_work_item_id, blocker_id "
            "or replan_request_id"
        )
    if outcome == "blocked" and not blocker_id:
        errors.append("a blocked attempt must name a blocker_id")
    if errors:
        raise ContractViolation(errors)
    return {
        **dict(raw),
        "schema_version": ATTEMPT_SCHEMA,
        "engagement_id": engagement_id,
        "objective_id": objective_id,
        "work_item_id": work_item_id,
        "technique_fingerprint": fingerprint,
        "hypothesis": hypothesis,
        "expected_signal": expected,
        "observed_result": observed,
        "failure_class": failure_class or ("none" if outcome == "success" else "other"),
        "outcome": outcome,
        "evidence_refs": clean_refs,
        "next_work_item_id": next_work,
        "blocker_id": blocker_id,
        "replan_request_id": replan_request_id,
    }


def validate_proof_reference(raw: Any) -> dict[str, Any]:
    """Validate a proof claim against the authoritative verification fields."""
    if not isinstance(raw, dict):
        raise ContractViolation("proof reference must be an object")
    errors: list[str] = []
    engagement_id = _text(raw.get("engagement_id"), 200)
    finding_id = _text(raw.get("finding_id"), 500)
    record_id = _text(
        raw.get("verification_record_id")
        or raw.get("verification_id")
        or raw.get("id"),
        500,
    )
    if not engagement_id:
        errors.append("proof.engagement_id is required")
    if not finding_id:
        errors.append("proof.finding_id is required")
    if not record_id:
        errors.append("proof.verification_record_id is required")
    contract_id = _text(raw.get("contract_id"), 200)
    contract_version = _text(raw.get("contract_version"), 80)
    verifier_id = _text(raw.get("verifier_id"), 200)
    verifier_version = _text(raw.get("verifier_version"), 80)
    proof_status = _text(raw.get("proof_status"), 60).lower()
    if proof_status not in PROOF_STATUSES:
        errors.append(f"proof.proof_status must be one of {', '.join(PROOF_STATUSES)}")
    producer_work = _text(raw.get("producer_work_item_id"), 500)
    verifier_work = _text(raw.get("verifier_work_item_id"), 500)
    producer_agent = _text(raw.get("producer_agent_id"), 300)
    verifier_agent = _text(raw.get("verifier_agent_id"), 300)
    if not producer_work or not verifier_work:
        errors.append(
            "proof needs producer_work_item_id and verifier_work_item_id provenance"
        )
    if producer_work and verifier_work and producer_work == verifier_work:
        errors.append("proof verifier work item must be independent of the producer")
    if not producer_agent or not verifier_agent:
        errors.append("proof needs producer_agent_id and verifier_agent_id")
    if producer_agent and verifier_agent and producer_agent == verifier_agent:
        errors.append("proof verifier agent must be independent of the producer")
    refs = raw.get("evidence_refs") or []
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, (list, tuple)):
        errors.append("proof.evidence_refs must be a list")
        refs = []
    clean_refs = [_text(item, 500) for item in refs if _text(item, 500)]
    if proof_status == "reproduced":
        if not contract_id or not contract_version or not verifier_id or not verifier_version:
            errors.append(
                "a reproduced proof requires contract and verifier identity"
            )
        if not clean_refs:
            errors.append("a reproduced proof requires captured evidence references")
    if errors:
        raise ContractViolation(errors)
    return {
        **dict(raw),
        "schema_version": PROOF_REFERENCE_SCHEMA,
        "engagement_id": engagement_id,
        "finding_id": finding_id,
        "verification_record_id": record_id,
        "contract_id": contract_id,
        "contract_version": contract_version,
        "verifier_id": verifier_id,
        "verifier_version": verifier_version,
        "proof_status": proof_status,
        "producer_work_item_id": producer_work,
        "verifier_work_item_id": verifier_work,
        "producer_agent_id": producer_agent,
        "verifier_agent_id": verifier_agent,
        "evidence_refs": clean_refs,
        "authoritative": proof_status == "reproduced",
    }


def _string_list(value: Any, *, field: str, errors: list[str]) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        errors.append(f"{field} must be a list")
        return []
    return [_text(item, 500) for item in value if _text(item, 500)]


def validate_result(raw: Any, *, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate the shared structured result shape.

    Identity fields may be supplied by ``context`` (the dispatcher's task/claim
    record). Execution status, conclusion, summary, schema, actions and
    blockers must come from the result itself.
    """
    if not isinstance(raw, dict):
        raise ContractViolation("structured result must be an object")
    ctx = dict(context or {})
    errors: list[str] = []
    identity: dict[str, str] = {}
    for key in ("engagement_id", "objective_id", "work_item_id", "owner_agent_id"):
        value = _text(raw.get(key), 500)
        expected = _text(ctx.get(key), 500)
        if not value and expected:
            value = expected
        elif value and expected and value != expected:
            errors.append(
                f"result.{key} {value!r} does not match the owning work item {expected!r}"
            )
        if not value:
            errors.append(f"result.{key} is required")
        identity[key] = value
    objective_id = identity["objective_id"]
    if objective_id.lower() == "root":
        errors.append("result.objective_id must be a real objective, not 'root'")

    contract_version = _text(raw.get("contract_version"), 80)
    if contract_version != CONTRACT_VERSION:
        errors.append(
            f"result.contract_version must be {CONTRACT_VERSION!r}, got {contract_version!r}"
        )
    result_schema = _text(raw.get("result_schema"), 120)
    if result_schema not in RESULT_SCHEMAS:
        errors.append(
            f"result.result_schema must be one of {', '.join(RESULT_SCHEMAS)}, "
            f"got {result_schema!r}"
        )

    status = _text(raw.get("status"), 40).lower()
    if status not in RESULT_STATUSES:
        errors.append(
            f"result.status must be one of {', '.join(RESULT_STATUSES)}, got {status!r}"
        )
    conclusion = _text(raw.get("conclusion"), 40).lower()
    if conclusion not in CONCLUSIONS:
        errors.append(
            f"result.conclusion must be one of {', '.join(CONCLUSIONS)}, got {conclusion!r}"
        )
    summary = _text(raw.get("summary"), 4000)
    if not summary:
        errors.append("result.summary is required")

    actions_raw = raw.get("actions") or []
    if not isinstance(actions_raw, (list, tuple)):
        errors.append("result.actions must be a list")
        actions_raw = []
    actions: list[dict[str, Any]] = []
    for index, action in enumerate(actions_raw):
        if not isinstance(action, dict):
            errors.append(f"result.actions[{index}] must be an object")
            continue
        action_id = _text(action.get("action_id") or action.get("id"), 500)
        tool = _text(
            action.get("tool") or action.get("kind") or action.get("technique"), 200
        )
        outcome = _text(action.get("outcome") or action.get("status"), 80).lower()
        if not tool:
            errors.append(f"result.actions[{index}].tool is required")
        if not outcome:
            errors.append(f"result.actions[{index}].outcome is required")
        elif outcome not in ACTION_OUTCOMES:
            errors.append(
                f"result.actions[{index}].outcome must be one of "
                f"{', '.join(ACTION_OUTCOMES)}"
            )
        action_id = action_id or f"{tool or 'action'}:{index + 1}"
        refs = _string_list(
            action.get("evidence_refs"), field=f"result.actions[{index}].evidence_refs", errors=errors
        )
        if not refs:
            errors.append(
                f"result.actions[{index}].evidence_refs needs at least one reference"
            )
        actions.append(
            {
                **dict(action),
                "action_id": action_id,
                "tool": tool,
                "outcome": outcome,
                "evidence_refs": refs,
            }
        )

    blockers_raw = raw.get("blockers") or []
    if isinstance(blockers_raw, dict):
        blockers_raw = [blockers_raw]
    if not isinstance(blockers_raw, (list, tuple)):
        errors.append("result.blockers must be a list")
        blockers_raw = []
    blockers: list[dict[str, Any]] = []
    for index, blocker in enumerate(blockers_raw):
        try:
            blockers.append(validate_blocker(blocker))
        except ContractViolation as exc:
            errors.extend(f"result.blockers[{index}]: {item}" for item in exc.errors)

    findings_raw = raw.get("findings") or []
    if not isinstance(findings_raw, (list, tuple)):
        errors.append("result.findings must be a list")
        findings_raw = []
    findings: list[dict[str, Any]] = []
    for index, finding in enumerate(findings_raw):
        if not isinstance(finding, dict):
            errors.append(f"result.findings[{index}] must be an object")
            continue
        if bool(finding.get("verified")):
            errors.append(
                f"result.findings[{index}] cannot set verified; only verification can prove it"
            )
        claimed_status = _text(finding.get("verification_status"), 40).lower()
        if claimed_status in {"confirmed", "verified", "proven"}:
            errors.append(
                f"result.findings[{index}] cannot claim {claimed_status}; a specialist returns candidates only"
            )
        for key in _PROOF_FIELDS:
            if finding.get(key) not in (None, "", [], {}):
                errors.append(
                    f"result.findings[{index}] cannot set proof field {key!r}"
                )
        finding_refs = _string_list(
            finding.get("evidence_refs"),
            field=f"result.findings[{index}].evidence_refs",
            errors=errors,
        )
        if finding_refs:
            finding = {**dict(finding), "evidence_refs": finding_refs}
        findings.append(dict(finding))

    top_refs = _string_list(raw.get("evidence_refs"), field="result.evidence_refs", errors=errors)
    for action in actions:
        for ref in action["evidence_refs"]:
            if ref not in top_refs:
                top_refs.append(ref)
    for finding in findings:
        for ref in finding.get("evidence_refs") or []:
            if ref not in top_refs:
                top_refs.append(ref)

    discoveries_raw = raw.get("discoveries") or []
    if not isinstance(discoveries_raw, (list, tuple)):
        errors.append("result.discoveries must be a list")
        discoveries_raw = []
    discoveries: list[dict[str, Any]] = []
    for index, discovery in enumerate(discoveries_raw):
        if not isinstance(discovery, dict) or not _text(
            discovery.get("type") or discovery.get("discovery_type"), 120
        ):
            errors.append(f"result.discoveries[{index}] needs a discovery type")
            continue
        discoveries.append(dict(discovery))

    attempts_raw = raw.get("attempts") or []
    if not isinstance(attempts_raw, (list, tuple)):
        errors.append("result.attempts must be a list")
        attempts_raw = []
    attempts: list[dict[str, Any]] = []
    for index, attempt in enumerate(attempts_raw):
        try:
            attempts.append(validate_attempt(attempt))
        except ContractViolation as exc:
            errors.extend(f"result.attempts[{index}]: {item}" for item in exc.errors)

    next_actions_raw = raw.get("proposed_next_actions") or raw.get("next_actions") or []
    if isinstance(next_actions_raw, str):
        next_actions_raw = [next_actions_raw]
    if not isinstance(next_actions_raw, (list, tuple)):
        errors.append("result.proposed_next_actions must be a list")
        next_actions_raw = []
    next_actions = [
        item if isinstance(item, dict) else {"description": _text(item, 1000)}
        for item in next_actions_raw
        if (isinstance(item, dict) and item) or _text(item)
    ]

    action_evidence = any(bool(action["evidence_refs"]) for action in actions)
    executed_action_evidence = any(
        action["evidence_refs"]
        and action["outcome"] in {"completed", "success", "empty", "no_signal", "partial"}
        for action in actions
    )
    if status == "completed" and not executed_action_evidence:
        errors.append(
            "a completed result needs at least one executed action with an evidence reference"
        )
    if status == "blocked" and not blockers:
        errors.append("a blocked result needs a valid blocker record")
    if status in {"completed", "failed", "blocked"} and not (
        action_evidence or blockers
    ):
        errors.append(
            "a result without action evidence is rejected unless it has a valid blocker"
        )
    if conclusion == "finding" and not findings:
        errors.append("conclusion 'finding' requires at least one candidate finding")

    if errors:
        raise ContractViolation(errors)
    return {
        **dict(raw),
        **identity,
        "contract_version": contract_version,
        "result_schema": result_schema,
        "status": status,
        "conclusion": conclusion,
        "summary": summary,
        "actions": actions,
        "blockers": blockers,
        "findings": findings,
        "evidence_refs": top_refs,
        "discoveries": discoveries,
        "attempts": attempts,
        "proposed_next_actions": next_actions,
    }


def _approach_text(value: Any, limit: int = 4000) -> str:
    if isinstance(value, (list, tuple, set)):
        return ",".join(sorted(_approach_text(item, 500).lower() for item in value if _approach_text(item, 500)))
    if isinstance(value, dict):
        return _text(
            ",".join(f"{key}={_approach_text(item, 500)}" for key, item in sorted(value.items())),
            limit,
        ).lower()
    return " ".join(str(value or "").lower().split())[:limit]


#: Fields that make an approach materially different when any one of them
#: changes. Different wording or a new agent id alone is not a new approach.
APPROACH_FIELDS = (
    "hypothesis",
    "objective",
    "tool",
    "tools",
    "tool_sequence",
    "input_class",
    "payload_class",
    "endpoint",
    "parameter",
    "auth_context",
    "target",
    "actor",
    "resource",
    "state",
    "assumptions",
)


def _approach_value(record: dict[str, Any], field_name: str) -> str:
    raw = record.get(field_name)
    if raw in (None, "", [], ()):
        if field_name == "hypothesis":
            raw = record.get("objective") or record.get("claim") or record.get("title")
        elif field_name == "tools":
            raw = record.get("tool_sequence") or record.get("tool")
    return _approach_text(raw, 2000)


def approach_fingerprint(approach: dict[str, Any]) -> str:
    """Stable fingerprint of a technique: hypothesis, tool, input, endpoint, auth."""
    import hashlib
    import json

    raw = dict(approach or {})
    material = {
        field_name: _approach_value(raw, field_name)
        for field_name in APPROACH_FIELDS
    }
    # Keep a stable fallback for callers that only pass an objective/tool pair.
    material["parts"] = {
        "hypothesis": material.get("hypothesis", ""),
        "tool": material.get("tools") or material.get("tool", ""),
        "input": material.get("input_class") or material.get("payload_class", ""),
        "endpoint": material.get("endpoint") or material.get("parameter", ""),
        "auth": material.get("auth_context", ""),
        "target": material.get("target", ""),
    }
    blob = json.dumps(material, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:24]


def _as_ref_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items: list[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        return []
    return [text for item in items if (text := str(item).strip())]


def material_approach_change(
    previous: dict[str, Any], proposed: dict[str, Any]
) -> tuple[bool, list[str]]:
    """Compare two approaches and return (changed, changed field names).

    A different hypothesis, tool, input/payload class, endpoint or parameter,
    auth context, target, or newly supplied evidence is a material change.
    Rewording an objective or changing an agent id is not enough.
    """
    before = dict(previous or {})
    after = dict(proposed or {})
    seen = [
        dict(item)
        for item in (before.get("seen_contexts") or ())
        if isinstance(item, dict)
    ]
    if not seen:
        seen = [before]
    known_refs = {
        ref for item in seen for ref in _as_ref_list(item.get("evidence_refs"))
    }
    incoming_refs = _as_ref_list(after.get("evidence_refs"))
    if any(ref not in known_refs for ref in incoming_refs):
        return True, ["evidence_refs"]
    changes: list[str] = []
    for field_name in APPROACH_FIELDS:
        # The objective identifies the goal, not the technique. Rewording or
        # swapping the objective must not turn a repeated technique into a
        # "distinct" alternative.
        if field_name == "objective":
            continue
        incoming = _approach_value(after, field_name)
        if not incoming:
            continue
        known = {_approach_value(item, field_name) for item in seen}
        known.discard("")
        if incoming not in known:
            changes.append(field_name)
    # The objective-fingerprint style is accepted as a concise hypothesis/tool pair.
    if not changes:
        incoming_fp = str(after.get("fingerprint") or "").strip()
        previous_fps = {
            str(item.get("fingerprint") or "").strip()
            for item in seen
            if str(item.get("fingerprint") or "").strip()
        }
        if incoming_fp and incoming_fp not in previous_fps:
            changes.append("fingerprint")
    return bool(changes), changes


def validate_alternative_approach(
    proposed: dict[str, Any],
    previous_attempts: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    *,
    failed_attempt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a distinct alternative approach or reject a repeated technique.

    A retry with the same fingerprint is always rejected. The alternative must
    differ materially from every listed previous attempt and from the failed
    attempt when one is supplied.
    """
    if not isinstance(proposed, dict):
        raise ContractViolation("alternative approach must be an object")
    candidate = dict(proposed)
    fingerprint = str(candidate.get("fingerprint") or "").strip() or approach_fingerprint(candidate)
    candidate["fingerprint"] = fingerprint
    prior: list[dict[str, Any]] = [
        dict(item) for item in (previous_attempts or ()) if isinstance(item, dict)
    ]
    if isinstance(failed_attempt, dict) and failed_attempt:
        prior.append(dict(failed_attempt))
    errors: list[str] = []
    seen_fps: set[str] = set()
    for item in prior:
        item_fp = str(item.get("fingerprint") or "").strip()
        if not item_fp and any(_approach_value(item, field) for field in APPROACH_FIELDS):
            item_fp = approach_fingerprint(item)
        if item_fp and item_fp == fingerprint:
            errors.append(
                "alternative repeats a previous technique fingerprint "
                f"({fingerprint}); a retry with the same approach is rejected"
            )
            break
        seen_fps.add(item_fp)
    if errors:
        raise ContractViolation(errors)
    candidate["material_changes"] = []
    if prior:
        changed_fields: list[str] = []
        offending: list[str] = []
        for index, item in enumerate(prior):
            changed, fields = material_approach_change(item, candidate)
            for field in fields:
                if field not in changed_fields:
                    changed_fields.append(field)
            if not changed:
                label = str(item.get("fingerprint") or "").strip() or f"index {index}"
                if label not in offending:
                    offending.append(label)
        candidate["material_changes"] = changed_fields
        if offending:
            errors.append(
                "alternative is not materially different from every previous "
                f"approach; repeats {', '.join(offending[:3])}; change the "
                "hypothesis, tool, input class, endpoint/parameter or auth context"
            )
    if errors:
        raise ContractViolation(errors)
    return candidate


def classify_failure(
    outcome: Any = None,
    *,
    result: dict[str, Any] | None = None,
    reason: str = "",
) -> str:
    """Map an execution outcome, result or error text onto a failure class."""
    text = " ".join(str(reason or "").lower().split())
    for token, failure_class in (
        ("budget", "budget_exhausted"),
        ("timeout", "timeout"),
        ("timed out", "timeout"),
        ("time limit", "timeout"),
        ("model_failure", "model_failure"),
        ("model failed", "model_failure"),
        ("llm", "model_failure"),
        ("scope", "scope_denied"),
        ("auth", "auth_required"),
        ("credential", "auth_required"),
        ("capability", "capability_absent"),
        ("unavailable", "target_unavailable"),
        ("refused", "target_unavailable"),
        ("rejected", "rejected"),
        ("inconclusive", "inconclusive"),
        ("tool_error", "tool_error"),
        ("crashed", "tool_error"),
        ("exception", "tool_error"),
    ):
        if token in text:
            return failure_class
    if isinstance(result, dict):
        status = str(result.get("status") or "").lower()
        conclusion = str(result.get("conclusion") or "").lower()
        actions = result.get("actions") or []
        action_outcomes = {
            str(action.get("outcome") or "").lower()
            for action in actions
            if isinstance(action, dict)
        }
        if status == "blocked":
            return "other"
        if "timeout" in action_outcomes:
            return "timeout"
        if "refused" in action_outcomes:
            return "scope_denied"
        if status == "failed" or conclusion == "inconclusive":
            return "inconclusive" if conclusion == "inconclusive" else "other"
    raw_outcome = str(outcome or "").strip().lower()
    if raw_outcome in FAILURE_CLASSES:
        return raw_outcome
    if raw_outcome in {"failed", "error"}:
        return "other"
    if raw_outcome in {"timeout", "stalled", "cancelled"}:
        return "timeout" if raw_outcome != "stalled" else "inconclusive"
    if raw_outcome == "blocked":
        return "other"
    if raw_outcome == "rejected":
        return "rejected"
    if raw_outcome == "inconclusive":
        return "inconclusive"
    if raw_outcome in {"completed", "success"}:
        return "none"
    return "other"


def normalize_result_for_task(
    task: dict[str, Any],
    submission: dict[str, Any],
    *,
    result_schema: str | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Build the contract result payload for a coordination submission."""
    structured = submission.get("structured_output")
    if not isinstance(structured, dict):
        structured = {}
    payload: dict[str, Any] = dict(structured)
    for key, fallback in (
        ("engagement_id", task.get("engagement_id") or submission.get("engagement_id")),
        ("objective_id", task.get("objective_id")),
        ("work_item_id", task.get("task_id") or submission.get("task_id")),
        ("owner_agent_id", submission.get("agent_id") or task.get("owner_agent_id")),
        ("summary", submission.get("deliverable_summary")),
    ):
        if not _text(payload.get(key)):
            payload[key] = structured.get(key) or fallback or ""
    if "evidence_refs" not in payload and submission.get("evidence_refs"):
        payload["evidence_refs"] = list(submission.get("evidence_refs") or [])
    if "findings" not in payload and structured.get("candidate_findings"):
        payload["findings"] = list(structured.get("candidate_findings") or [])
    if result_schema and "result_schema" not in payload:
        payload["result_schema"] = result_schema
    if "contract_version" not in payload and task.get("contract_version"):
        payload["contract_version"] = task.get("contract_version")
    try:
        return validate_result(payload), []
    except ContractViolation as exc:
        return None, list(exc.errors)


# ── Legacy read adapters ───────────────────────────────────────────────────


def _legacy_mark(record: dict[str, Any]) -> dict[str, Any]:
    return {
        **dict(record),
        "legacy": True,
        "verification_state": "unverified",
        "authoritative": False,
    }


def adapt_legacy_goal(goal: dict[str, Any] | None) -> dict[str, Any] | None:
    if goal is None:
        return None
    out = _legacy_mark(goal)
    out["schema_version"] = out.get("schema_version") or LEGACY_SCHEMA
    out["contract_version"] = LEGACY_CONTRACT_VERSION
    raw = out.get("required_outcomes") or []
    outcomes: list[dict[str, Any]] = []
    if isinstance(raw, (list, tuple)):
        for index, item in enumerate(raw):
            try:
                outcomes.append(
                    validate_required_outcome(
                        item,
                        index=index,
                        engagement_id=_text(out.get("engagement_id"), 200),
                        allow_legacy=True,
                    )
                )
            except ContractViolation:
                # A legacy placeholder is not a real outcome: keep it visible
                # as unverified legacy data, never as a proof requirement.
                description = (
                    _text(item.get("description"), 2000)
                    if isinstance(item, dict)
                    else _text(item, 2000)
                )
                outcomes.append(
                    {
                        "id": f"legacy-outcome-{index + 1}",
                        "schema_version": OUTCOME_SCHEMA,
                        "description": description,
                        "acceptance_mode": "coverage",
                        "required": True,
                        "objective_ids": [],
                        "legacy": True,
                        "verification_state": "unverified",
                    }
                )
    out["required_outcomes"] = outcomes
    return out


def adapt_legacy_work_item(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        return None
    out = _legacy_mark(record)
    out.setdefault("contract_version", LEGACY_CONTRACT_VERSION)
    out.setdefault("result_schema", LEGACY_RESULT_SCHEMA)
    return out


def adapt_legacy_result(record: dict[str, Any] | None) -> dict[str, Any] | None:
    """Read an old result/status without promoting it to a proof or success."""
    if record is None:
        return None
    out = _legacy_mark(record)
    out["contract_version"] = LEGACY_CONTRACT_VERSION
    out["result_schema"] = LEGACY_RESULT_SCHEMA
    out["conclusion"] = "inconclusive"
    out["proof"] = None
    out["proof_status"] = "unverified"
    out.pop("verified", None)
    return out


def adapt_legacy_attempt(record: dict[str, Any] | None) -> dict[str, Any] | None:
    return adapt_legacy_result(record)


def adapt_legacy_blocker(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        return None
    out = _legacy_mark(record)
    out.setdefault("schema_version", LEGACY_SCHEMA)
    out["valid"] = False
    return out


def adapt_legacy_proof(record: dict[str, Any] | None) -> dict[str, Any] | None:
    """Never infer proof from old verified/status fields."""
    if record is None:
        return None
    out = _legacy_mark(record)
    out["schema_version"] = LEGACY_SCHEMA
    out["proof_status"] = "unverified"
    out["authoritative"] = False
    out["proof"] = None
    out.pop("verified", None)
    return out


__all__ = [
    "ACCEPTANCE_MODES",
    "ACTION_OUTCOMES",
    "APPROACH_FIELDS",
    "ATTEMPT_SCHEMA",
    "BLOCKER_CODES",
    "BLOCKER_SCHEMA",
    "CONCLUSIONS",
    "CONTRACT_VERSION",
    "ContractViolation",
    "FAILURE_CLASSES",
    "GOAL_SCHEMA",
    "LEGACY_CONTRACT_VERSION",
    "LEGACY_RESULT_SCHEMA",
    "LEGACY_SCHEMA",
    "OUTCOME_SCHEMA",
    "PROOF_REFERENCE_SCHEMA",
    "PROOF_STATUSES",
    "RESULT_SCHEMAS",
    "RESULT_STATUSES",
    "SPECIALIST_RESULT_SCHEMA",
    "UNCLAIMED_WORK_STATES",
    "WORK_ITEM_SCHEMA",
    "WORK_RESULT_SCHEMA",
    "adapt_legacy_attempt",
    "adapt_legacy_blocker",
    "adapt_legacy_goal",
    "adapt_legacy_proof",
    "adapt_legacy_result",
    "adapt_legacy_work_item",
    "approach_fingerprint",
    "build_default_goal_outcomes",
    "classify_failure",
    "infer_acceptance_mode",
    "material_approach_change",
    "normalize_result_for_task",
    "outcome_descriptions",
    "resolve_work_objective_id",
    "validate_alternative_approach",
    "validate_attempt",
    "validate_blocker",
    "validate_goal",
    "validate_new_work_item",
    "validate_proof_reference",
    "validate_required_outcome",
    "validate_required_outcomes",
    "validate_result",
    "validate_work_item",
]
