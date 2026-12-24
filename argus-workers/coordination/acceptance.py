"""Landed-work acceptance checks.

The coordination runtime keeps four steps distinct:

1. *execution* — an agent holds a live, fenced claim on a task;
2. *submission* — the agent records a landed submission under that claim;
3. *acceptance* — this module validates the submission against the task's
   declared completion conditions, deliverables, evidence and scope;
4. *security verification* — ONLY Argus's existing verification authority
   (``spec/verification_authority.py`` + ``verification_results`` written by the
   verification pipeline) establishes that a finding is verified.

Acceptance therefore never writes a findings row, never sets ``VERIFIED`` and
never treats a landed record as proof. It can unlock dependent tasks once its
declared conditions are met; it cannot promote a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from coordination.governance import (  # type: ignore[attr-defined]
    GovernanceGate,
    validate_evidence_refs,
)
from coordination.models import json_list, json_object
from supervision import contract as work_contract


@dataclass
class AcceptanceResult:
    passed: bool
    reasons: list[str] = field(default_factory=list)
    valid_evidence_refs: list[str] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "reasons": list(self.reasons),
            "valid_evidence_refs": list(self.valid_evidence_refs),
            "checks": self.checks,
        }


def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) > 0
    return True


def evaluate_submission(
    *,
    store: Any,
    gate: GovernanceGate | None,
    task: dict[str, Any],
    submission: dict[str, Any],
    manual_custom_attested: bool = False,
) -> AcceptanceResult:
    """Check a landed submission against the task's declared requirements."""
    engagement_id = str(task.get("engagement_id") or submission.get("engagement_id") or "")
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []

    def record(name: str, passed: bool, reason: str = "", detail: Any = None) -> bool:
        entry: dict[str, Any] = {"name": name, "passed": bool(passed)}
        if reason:
            entry["reason"] = reason
        if detail is not None:
            entry["detail"] = detail
        checks.append(entry)
        if not passed and reason:
            reasons.append(f"{name}: {reason}")
        return bool(passed)

    structured = json_object(submission.get("structured_output"))
    summary = str(submission.get("deliverable_summary") or "")
    evidence_refs = [str(r) for r in json_list(submission.get("evidence_refs")) if str(r)]
    finding_ids = [str(r) for r in json_list(submission.get("finding_ids")) if str(r)]
    verification_refs = [str(r) for r in json_list(submission.get("verification_refs")) if str(r)]

    # 1) Submission is not empty.
    record(
        "submission_not_empty",
        _present(summary) or bool(structured),
        "the submission has no deliverable summary and no structured output",
    )

    # 1a) Shared objective/ownership/result contract (WP0/WP1).
    objective_errors: list[str] = []
    objective_id = str(task.get("objective_id") or "").strip()
    if not objective_id or objective_id.lower() == "root":
        objective_errors.append("work item has no canonical objective_id")
    else:
        try:
            objective = store.get_objective(
                objective_id, engagement_id=engagement_id or None
            )
        except Exception:  # noqa: BLE001 - lookup failure fails closed
            objective = None
        if not objective:
            objective_errors.append(
                f"objective {objective_id!r} is not a real objective in this engagement"
            )
        elif str(objective.get("engagement_id") or "") != engagement_id:
            objective_errors.append("objective belongs to another engagement")
    record(
        "objective_contract",
        not objective_errors,
        "; ".join(objective_errors),
        {"objective_id": objective_id},
    )

    owner_errors: list[str] = []
    submission_agent = str(submission.get("agent_id") or "").strip()
    task_owner = str(task.get("owner_agent_id") or "").strip()
    if not task_owner:
        owner_errors.append("claimed work item has no owner_agent_id")
    if not submission_agent:
        owner_errors.append("result has no owner/submitting agent identity")
    if task_owner and submission_agent and task_owner != submission_agent:
        allowed_collaborator = False
        if bool(task.get("collaborative")):
            try:
                participants = store.list_participants(str(task.get("task_id") or ""))
                allowed_collaborator = any(
                    str(item.get("agent_id") or "") == submission_agent
                    and str(item.get("status") or "").upper()
                    in {"ACTIVE", "RUNNING", "CLAIMED"}
                    for item in participants
                )
            except Exception:  # noqa: BLE001 - lookup failure fails closed
                allowed_collaborator = False
        if not allowed_collaborator:
            owner_errors.append("result owner does not match the work item owner")
    record(
        "owner_contract",
        not owner_errors,
        "; ".join(owner_errors),
        {"owner_agent_id": task_owner, "submitting_agent_id": submission_agent},
    )

    normalized_result, contract_errors = work_contract.normalize_result_for_task(
        task,
        submission,
        result_schema=str(task.get("result_schema") or work_contract.WORK_RESULT_SCHEMA),
    )
    result_status = ""
    if normalized_result is not None:
        result_status = str(normalized_result.get("status") or "")
    elif isinstance(structured, dict):
        result_status = str(structured.get("status") or "")
    contract_valid = not contract_errors
    contract_summary = {
        "valid": contract_valid,
        "errors": list(contract_errors),
        "result_status": result_status,
        "contract_version": str(task.get("contract_version") or work_contract.LEGACY_CONTRACT_VERSION),
        "result_schema": str(task.get("result_schema") or work_contract.LEGACY_RESULT_SCHEMA),
    }
    record(
        "result_contract",
        contract_valid,
        "contract violation: " + "; ".join(contract_errors[:6]) if contract_errors else "",
        contract_summary,
    )

    # 2) Declared evidence references resolve to authorized engagement records.
    evidence_ok, valid_refs, evidence_problems = validate_evidence_refs(
        gate, engagement_id=engagement_id, refs=evidence_refs
    )
    if evidence_refs:
        record(
            "evidence_references_valid",
            evidence_ok,
            "; ".join(evidence_problems)[:500],
        )

    # 3) Required evidence count.
    required_evidence = int(task.get("required_evidence") or 0)
    if required_evidence > 0:
        record(
            "required_evidence",
            len(valid_refs) >= required_evidence,
            f"task requires {required_evidence} valid evidence reference(s), "
            f"submission supplied {len(valid_refs)}",
            {"required": required_evidence, "provided": len(valid_refs)},
        )

    # 4) Required deliverables present in structured output.
    required_deliverables = [
        str(k) for k in json_list(task.get("required_deliverables")) if str(k)
    ]
    if required_deliverables:
        missing = [
            key
            for key in required_deliverables
            if key not in {"deliverable_summary", "summary"}
            and not _present(structured.get(key))
        ]
        if (
            "deliverable_summary" in required_deliverables
            or "summary" in required_deliverables
        ) and not _present(summary):
            missing.append("deliverable_summary")
        record(
            "required_deliverables",
            not missing,
            "missing required deliverable(s): " + ", ".join(sorted(set(missing))),
            {"missing": sorted(set(missing))},
        )

    # 5) Declared finding ids must exist in this engagement (no cross-engagement).
    if finding_ids:
        valid_findings, problems = _validate_finding_ids(store, engagement_id, finding_ids)
        record(
            "finding_ids_valid",
            not problems,
            "; ".join(problems)[:500],
            {"valid": valid_findings},
        )

    # 6) Verification references are references to authoritative verification
    # records; they are never created or upgraded by acceptance.
    if verification_refs:
        ok, _valid, problems = validate_evidence_refs(
            gate, engagement_id=engagement_id, refs=verification_refs
        )
        record(
            "verification_refs_valid",
            ok,
            "; ".join(problems)[:500],
        )

    # 7) Task scope compliance: declared targets remain inside engagement scope.
    task_targets = [str(t) for t in json_list(task.get("targets")) if str(t)]
    if task_targets and gate is not None:
        decision = gate.check_targets(engagement_id, task_targets)
        record(
            "scope_compliance",
            decision.allowed,
            decision.reason,
            {"code": decision.code},
        )

    # 8) Task-specific machine-checkable completion conditions.
    conditions = json_list(task.get("completion_conditions"))
    if not conditions:
        conditions = [{"type": "field_required", "field": "deliverable_summary"}]
    for index, condition in enumerate(conditions):
        if not isinstance(condition, dict):
            record(f"condition[{index}]", False, "malformed completion condition")
            continue
        kind = str(condition.get("type") or "")
        if kind == "always":
            record("condition:always", True)
        elif kind == "contract_result_valid":
            record("condition:contract_result_valid", contract_valid)
        elif kind == "min_evidence":
            needed = int(condition.get("count", 1) or 0)
            record(
                "condition:min_evidence",
                len(valid_refs) >= needed,
                f"requires {needed} valid evidence reference(s), got {len(valid_refs)}",
            )
        elif kind == "deliverable":
            key = str(condition.get("key") or "")
            present = (
                _present(summary)
                if key in ("deliverable_summary", "summary")
                else _present(structured.get(key))
            )
            record("condition:deliverable", present, f"missing deliverable {key!r}")
        elif kind == "min_structured_keys":
            keys = [str(k) for k in (condition.get("keys") or []) if str(k)]
            missing = [k for k in keys if not _present(structured.get(k))]
            record(
                "condition:min_structured_keys",
                not missing,
                "missing structured key(s): " + ", ".join(missing),
            )
        elif kind == "field_required":
            field_name = str(condition.get("field") or "deliverable_summary")
            present = (
                _present(summary)
                if field_name in ("deliverable_summary", "summary")
                else _present(structured.get(field_name))
            )
            record(
                "condition:field_required",
                present,
                f"required field {field_name!r} is missing",
            )
        elif kind == "finding_linked":
            needed = int(condition.get("count", 1) or 1)
            record(
                "condition:finding_linked",
                len(finding_ids) >= needed,
                f"requires at least {needed} linked finding id(s)",
            )
        elif kind == "verification_ref_present":
            record(
                "condition:verification_ref_present",
                bool(verification_refs),
                "requires a verification reference",
            )
        elif kind == "note_published":
            note_type = str(condition.get("note_type") or "")
            ok = _note_published(store, engagement_id, str(task.get("task_id") or ""), note_type)
            record(
                "condition:note_published",
                ok,
                f"requires a published {note_type or 'investigation'} note for this task",
            )
        elif kind == "custom":
            description = str(condition.get("description") or "custom acceptance condition")
            record(
                "condition:custom",
                bool(manual_custom_attested),
                f"manual acceptance required: {description}",
            )
        else:
            record(f"condition:{kind}", False, f"unsupported completion condition {kind!r}")

    passed = all(entry["passed"] for entry in checks)
    return AcceptanceResult(
        passed=passed,
        reasons=reasons,
        valid_evidence_refs=valid_refs,
        checks={
            "evaluated_at_source": "coordination.acceptance",
            "checks": checks,
            "result_contract": contract_summary,
            "valid_evidence_refs": valid_refs,
            "normalized_result": normalized_result,
        },
    )


def _validate_finding_ids(
    store: Any, engagement_id: str, finding_ids: list[str]
) -> tuple[list[str], list[str]]:
    from coordination.governance import EvidenceValidator

    validator = EvidenceValidator(store)
    valid: list[str] = []
    problems: list[str] = []
    for finding_id in finding_ids:
        ok, reason = validator.resolve(engagement_id=engagement_id, ref=finding_id)
        if ok and reason == "finding":
            valid.append(finding_id)
        else:
            problems.append(f"{finding_id}: {reason if reason != 'finding' else 'not a finding'}")
    return valid, problems


def _note_published(store: Any, engagement_id: str, task_id: str, note_type: str) -> bool:
    try:
        notes = store.list_notes(
            engagement_id,
            note_types=[note_type] if note_type else None,
            source_task_id=task_id or None,
            include_superseded=True,
            limit=5,
        )
        if notes:
            return True
        if not note_type:
            notes = store.list_notes(
                engagement_id, source_task_id=task_id or None, limit=5
            )
            return bool(notes)
    except Exception:  # noqa: BLE001 - a check failure is a failed check
        return False
    return False


__all__ = ["AcceptanceResult", "evaluate_submission"]
