"""Autonomous business-flow generation over the existing flow DSL.

The generator reads the engagement's :class:`ApplicationModel
<security_verification.application_model.ApplicationModel>` and constructs
candidate multi-step investigations using the *existing* flow DSL
(``security_verification.flows``): same schema, same validator, same approval
gate, same execution and evidence path. It never invents a second workflow
language and it does not create findings: a generated flow still has to be
validated, approved, executed and verified before anything becomes a finding.

Generation is evidence-driven: a candidate is derived only from recorded
operations, request/response fields and ownership facts. Every heuristic that
relies on an inferred relationship (for example a create → transition ordering)
is recorded in the flow's tags and rationale so a reviewer can see why the
flow exists.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from security_verification import flows
from security_verification.application_model import ApplicationModel

GENERATED_DOMAIN = "generated"
MAX_CANDIDATES = 6

_AMOUNT_FIELDS = (
    "amount",
    "value",
    "total",
    "price",
    "quantity",
    "qty",
    "sum",
    "limit",
)
_READBACK_FIELDS = (
    "balance",
    "amount",
    "total",
    "limit",
    "funding",
    "status",
    "state",
    "is_admin",
    "role",
)
_PRIVILEGED_VALUES: dict[str, Any] = {
    "is_admin": True,
    "admin": True,
    "is_superuser": True,
    "role": "admin",
    "roles": ["admin"],
    "account_type": "admin",
    "limit": 999999,
    "balance": 999999,
    "funding": 999999,
    "credit_limit": 999999,
}
_TRANSITION_ACTIONS = frozenset({"approve", "reject", "complete", "cancel", "confirm", "settle"})
_SENSITIVE_REQUEST_FIELDS = frozenset(
    {
        "is_admin",
        "admin",
        "role",
        "roles",
        "is_superuser",
        "account_type",
        "limit",
        "balance",
        "funding",
        "credit_limit",
        "tier",
        "permissions",
    }
)


def _flow_hash(payload: Any) -> str:
    blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:10]


def _slug(value: str) -> str:
    text = "".join(ch if ch.isalnum() or ch in "-." else "-" for ch in str(value).lower())
    text = "-".join(part for part in text.split("-") if part)
    return text[:40] or "flow"


def _default_value(name: str, limits: dict[str, int]) -> Any:
    lowered = name.lower()
    if any(token in lowered for token in ("amount", "value", "total", "price", "quantity", "qty", "limit", "balance", "funding")):
        return 1
    if "email" in lowered:
        return "flow-generated@example.test"
    if "currency" in lowered:
        return "USD"
    if lowered.endswith("_id") or lowered == "id":
        return "{{variables.object_id}}"
    if "pin" in lowered:
        return "000000"
    return "flow-generated"


def _is_numeric_field(name: str) -> bool:
    lowered = name.lower()
    return any(token in lowered for token in _AMOUNT_FIELDS) or lowered in (
        "limit",
        "balance",
        "funding",
    )


def _limits(requests: int = 8, attempts: int = 4, parallel: int = 1) -> dict[str, int]:
    return {
        "max_requests": max(4, min(int(requests), flows.HARD_LIMITS["max_requests"])),
        "max_attempts": max(1, min(int(attempts), flows.HARD_LIMITS["max_attempts"])),
        "max_parallel": max(1, min(int(parallel), flows.HARD_LIMITS["max_parallel"])),
        "max_amount_cents": 100000,
        "max_number": 999999,
    }


@dataclass
class CandidateFlow:
    """A validated candidate business-flow investigation."""

    flow: dict[str, Any]
    objective_id: str
    rationale: str
    source_operations: list[str] = field(default_factory=list)
    requires_approval: bool = True
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow.get("id", ""),
            "objective_id": self.objective_id,
            "rationale": self.rationale,
            "source_operations": list(self.source_operations),
            "requires_approval": self.requires_approval,
            "tags": list(self.tags),
        }


@dataclass
class GenerationResult:
    candidates: list[CandidateFlow] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    model_operation_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "rejected": list(self.rejected),
            "model_operation_count": self.model_operation_count,
        }


def _read_operation_for(
    model: ApplicationModel, resource_kind: str, *, read_field: str = ""
) -> Any | None:
    candidates = [
        operation
        for operation in model.operations.values()
        if operation.resource_kind == resource_kind and operation.method == "GET"
    ]
    if read_field:
        with_field = [
            operation
            for operation in candidates
            if read_field in operation.response_fields
            or any(read_field in name for name in operation.response_fields)
        ]
        if with_field:
            return with_field[0]
    return candidates[0] if candidates else None


def _relative(path: str) -> str:
    return path if path.startswith("/") else "/" + path


def _identity_roles(identities: dict[str, str] | None) -> dict[str, str]:
    supplied = {
        str(role): str(value)
        for role, value in (identities or {}).items()
        if str(role).strip() and str(value).strip()
    }
    return supplied


def _actor_role(identities: dict[str, str], operation: Any) -> str:
    for role, identity in identities.items():
        if identity in operation.actors or role in operation.actors:
            return role
    return next(iter(identities))


def _validate_candidate(
    flow: dict[str, Any], result: GenerationResult, *, objective_id: str
) -> dict[str, Any] | None:
    try:
        flows.validate_flow(flow)
    except flows.FlowValidationError as exc:
        result.rejected.append(
            {
                "objective_id": objective_id,
                "flow_id": flow.get("id", ""),
                "reason": str(exc)[:300],
            }
        )
        return None
    return flow


def _amount_candidates(
    model: ApplicationModel,
    identities: dict[str, str],
    result: GenerationResult,
) -> list[CandidateFlow]:
    candidates: list[CandidateFlow] = []
    for operation in list(model.operations.values()):
        if operation.method not in ("POST", "PUT", "PATCH"):
            continue
        numeric = [name for name in operation.request_fields if _is_numeric_field(name)]
        if not numeric:
            continue
        varied = numeric[0]
        readback_field = next(
            (
                name
                for name in operation.response_fields + [
                    field_name
                    for resource in model.resources.values()
                    if resource.kind == operation.resource_kind
                    for field_name in resource.fields
                ]
                if name.lower() in _READBACK_FIELDS or _is_numeric_field(name)
            ),
            "",
        )
        read_op = _read_operation_for(model, operation.resource_kind, read_field=readback_field)
        if read_op is None or not readback_field:
            continue
        role = _actor_role(identities, operation)
        request_json: dict[str, Any] = {}
        for name in operation.request_fields:
            if name == varied:
                request_json[name] = "{{variables.negative_amount}}"
            elif name in operation.request_sample:
                # Reuse the value observed for this application rather than
                # inventing a field value the application never saw.
                request_json[name] = operation.request_sample[name]
            elif _is_numeric_field(name):
                request_json[name] = 1
            else:
                request_json[name] = _default_value(name, flows.HARD_LIMITS)
        if varied not in request_json:
            request_json[varied] = "{{variables.negative_amount}}"
        descriptor = {
            "kind": "amount_validation",
            "operation": operation.id,
            "resource": operation.resource_kind,
            "field": varied,
        }
        flow = {
            "id": f"gen-{_slug(operation.resource_kind)}-amount-{_flow_hash(descriptor)}",
            "name": f"Generated amount validation on {operation.resource_kind}",
            "description": (
                f"Observed operation {operation.id} accepts a numeric '{varied}' field; "
                f"this flow submits a negative value and reads back '{readback_field}' "
                "to check whether an invalid amount is accepted or changes state."
            ),
            "domain": GENERATED_DOMAIN,
            "tags": [
                "generated",
                "application_model",
                "amount_validation",
                f"operation:{operation.id}",
                f"confidence:{operation.provenance[-1].confidence if operation.provenance else 'inferred'}",
            ],
            "lab_only": True,
            "identities": {role: identities[role]},
            "variables": {
                "negative_amount": -100,
                "object_id": "1",
            },
            "limits": _limits(requests=6, attempts=3),
            "steps": [
                {
                    "name": "invalid-amount",
                    "identity": role,
                    "request": {
                        "method": operation.method,
                        "path": _relative(operation.path),
                        "json": request_json,
                    },
                    "readback": {
                        "identity": role,
                        "method": "GET",
                        "path": _relative(read_op.path),
                        "json_path": readback_field,
                    },
                    "rule": {
                        "kind": "forbidden_transition",
                        "accepted_statuses": [200, 201, 202, 204],
                        "state_change_required": True,
                    },
                }
            ],
            "control": {
                "kind": "read-only baseline",
                "readback": readback_field,
            },
            "expected_rule": (
                f"An invalid negative '{varied}' must be rejected and must not change "
                f"'{readback_field}'."
            ),
        }
        validated = _validate_candidate(flow, result, objective_id="amount_validation")
        if validated:
            candidates.append(
                CandidateFlow(
                    flow=validated,
                    objective_id="amount_validation",
                    rationale=(
                        f"{operation.id} exposes numeric field '{varied}' and "
                        f"{read_op.id} reads '{readback_field}' back"
                    ),
                    source_operations=[operation.id, read_op.id],
                    requires_approval=True,
                    tags=list(flow["tags"]),
                )
            )
        if len(candidates) >= 2:
            break
    return candidates


def _mass_assignment_candidates(
    model: ApplicationModel,
    identities: dict[str, str],
    result: GenerationResult,
) -> list[CandidateFlow]:
    candidates: list[CandidateFlow] = []
    for operation in list(model.operations.values()):
        if operation.method not in ("POST", "PUT", "PATCH"):
            continue
        privileged = [
            name
            for name in operation.request_fields
            if name.lower() in _SENSITIVE_REQUEST_FIELDS
        ]
        if not privileged:
            continue
        field_name = privileged[0]
        privileged_value = _PRIVILEGED_VALUES.get(field_name.lower(), "admin")
        read_op = _read_operation_for(model, operation.resource_kind, read_field=field_name)
        if read_op is None:
            continue
        role = _actor_role(identities, operation)
        request_json: dict[str, Any] = {}
        for name in operation.request_fields:
            if name == field_name:
                request_json[name] = "{{variables.privileged_value}}"
            elif name in operation.request_sample:
                request_json[name] = operation.request_sample[name]
            elif _is_numeric_field(name):
                request_json[name] = 1
            else:
                request_json[name] = _default_value(name, flows.HARD_LIMITS)
        descriptor = {
            "kind": "mass_assignment",
            "operation": operation.id,
            "field": field_name,
            "value": privileged_value,
        }
        flow = {
            "id": f"gen-{_slug(operation.resource_kind)}-mass-{_flow_hash(descriptor)}",
            "name": f"Generated privilege-field acceptance on {operation.resource_kind}",
            "description": (
                f"Observed operation {operation.id} accepts request field '{field_name}'; "
                f"this flow submits a privileged value and reads '{field_name}' back."
            ),
            "domain": GENERATED_DOMAIN,
            "tags": [
                "generated",
                "application_model",
                "mass_assignment",
                f"operation:{operation.id}",
            ],
            "lab_only": True,
            "identities": {role: identities[role]},
            "variables": {
                "privileged_value": privileged_value,
                "object_id": "1",
            },
            "limits": _limits(requests=6, attempts=3),
            "steps": [
                {
                    "name": "privileged-field",
                    "identity": role,
                    "request": {
                        "method": operation.method,
                        "path": _relative(operation.path),
                        "json": request_json,
                    },
                    "readback": {
                        "identity": role,
                        "method": "GET",
                        "path": _relative(read_op.path),
                        "json_path": field_name,
                    },
                    "rule": {
                        "kind": "forbidden_value",
                        "forbidden_values": [privileged_value],
                        "accepted_statuses": [200, 201, 202, 204],
                    },
                }
            ],
            "control": {
                "kind": "read-only baseline",
                "readback": field_name,
            },
            "expected_rule": (
                f"A client-supplied '{field_name}' must not be accepted and echoed back."
            ),
        }
        validated = _validate_candidate(flow, result, objective_id="mass_assignment")
        if validated:
            candidates.append(
                CandidateFlow(
                    flow=validated,
                    objective_id="mass_assignment",
                    rationale=(
                        f"{operation.id} accepts field '{field_name}' and "
                        f"{read_op.id} can read it back"
                    ),
                    source_operations=[operation.id, read_op.id],
                    requires_approval=True,
                    tags=list(flow["tags"]),
                )
            )
        if len(candidates) >= 2:
            break
    return candidates


def _state_transition_candidates(
    model: ApplicationModel,
    identities: dict[str, str],
    result: GenerationResult,
) -> list[CandidateFlow]:
    candidates: list[CandidateFlow] = []
    for operation in list(model.operations.values()):
        if operation.action not in _TRANSITION_ACTIONS:
            continue
        if not operation.preconditions and not operation.provenance:
            continue
        state_field = operation.state_field or next(
            (
                name
                for name in operation.response_fields
                if name.lower() in ("status", "state")
            ),
            "",
        )
        read_op = _read_operation_for(model, operation.resource_kind, read_field=state_field)
        if read_op is None:
            # A transition without a readable resulting state cannot prove
            # anything; skip rather than generate a blind request.
            continue
        dependency = next(
            (
                item
                for item in model.dependencies
                if item.target_operation == operation.id
            ),
            None,
        )
        role = _actor_role(identities, operation)
        descriptor = {
            "kind": "state_transition",
            "operation": operation.id,
            "preconditions": sorted(operation.preconditions),
        }
        flow = {
            "id": f"gen-{_slug(operation.resource_kind)}-transition-{_flow_hash(descriptor)}",
            "name": f"Generated invalid state transition on {operation.resource_kind}",
            "description": (
                f"Operation {operation.id} performs '{operation.action}' on "
                f"{operation.resource_kind}. Its recorded precondition(s) "
                f"{sorted(operation.preconditions) or ['inferred ordering']} are not "
                "established by this flow, so an accepted state change is a workflow "
                "sequencing violation."
            ),
            "domain": GENERATED_DOMAIN,
            "tags": [
                "generated",
                "application_model",
                "workflow_sequencing",
                f"operation:{operation.id}",
                f"dependency:{dependency.kind if dependency else 'inferred'}",
            ],
            "lab_only": True,
            "identities": {role: identities[role]},
            "variables": {
                "object_id": "1",
            },
            "limits": _limits(requests=6, attempts=3),
            "steps": [
                {
                    "name": "transition-without-precondition",
                    "identity": role,
                    "request": {
                        "method": operation.method,
                        "path": _relative(operation.path).replace(
                            "{id}", "{{variables.object_id}}"
                        ),
                        "json": {},
                    },
                    "readback": {
                        "identity": role,
                        "method": "GET",
                        "path": _relative(read_op.path).replace(
                            "{id}", "{{variables.object_id}}"
                        ),
                        "json_path": state_field or "status",
                    },
                    "rule": {
                        "kind": "forbidden_transition",
                        "accepted_statuses": [200, 201, 202, 204],
                        "state_change_required": True,
                    },
                }
            ],
            "control": {
                "kind": "read-only baseline",
                "readback": state_field or "status",
            },
            "expected_rule": (
                f"'{operation.action}' must not succeed before its precondition is met."
            ),
        }
        validated = _validate_candidate(flow, result, objective_id="state_transition")
        if validated:
            candidates.append(
                CandidateFlow(
                    flow=validated,
                    objective_id="state_transition",
                    rationale=(
                        f"{operation.id} has precondition(s) "
                        f"{sorted(operation.preconditions) or ['inferred ordering']} "
                        "that this single-step flow does not establish"
                    ),
                    source_operations=[operation.id]
                    + ([dependency.source_operation] if dependency else []),
                    requires_approval=True,
                    tags=list(flow["tags"]),
                )
            )
        if len(candidates) >= 2:
            break
    return candidates


def _ownership_candidates(
    model: ApplicationModel,
    identities: dict[str, str],
    result: GenerationResult,
) -> list[CandidateFlow]:
    candidates: list[CandidateFlow] = []
    if len(identities) < 2:
        return candidates
    roles = list(identities)[:2]
    for resource in list(model.resources.values()):
        if not resource.owner_field:
            continue
        read_op = _read_operation_for(model, resource.kind)
        create_op = next(
            (
                operation
                for operation in model.operations.values()
                if operation.resource_kind == resource.kind
                and operation.action == "create"
            ),
            None,
        )
        if read_op is None or create_op is None or "{id}" not in read_op.path:
            continue
        # The flow captures the created object's id from the create response;
        # without an observable id field the capture would be empty.
        if not (
            resource.identifier_field
            or "id" in create_op.response_fields
            or any(
                name.lower().endswith("id") for name in create_op.response_fields
            )
        ):
            continue
        owner_role, other_role = roles[0], roles[1]
        descriptor = {
            "kind": "ownership_read",
            "resource": resource.kind,
            "read": read_op.id,
            "create": create_op.id,
        }
        create_json: dict[str, Any] = {}
        for name in create_op.request_fields:
            if name in create_op.request_sample:
                create_json[name] = create_op.request_sample[name]
            else:
                create_json[name] = _default_value(name, flows.HARD_LIMITS)
        flow = {
            "id": f"gen-{_slug(resource.kind)}-ownership-{_flow_hash(descriptor)}",
            "name": f"Generated cross-actor read on {resource.kind}",
            "description": (
                f"{create_op.id} creates a {resource.kind} owned by the first identity "
                f"and {read_op.id} is then requested by a second identity. The resource "
                f"records '{resource.owner_field}' as its owner field."
            ),
            "domain": GENERATED_DOMAIN,
            "tags": [
                "generated",
                "application_model",
                "resource_ownership",
                f"resource:{resource.kind}",
            ],
            "lab_only": True,
            "identities": {owner_role: identities[owner_role], other_role: identities[other_role]},
            "variables": {"object_id": "1"},
            "limits": _limits(requests=8, attempts=4),
            "steps": [
                {
                    "name": "owner-creates-resource",
                    "identity": owner_role,
                    "request": {
                        "method": create_op.method,
                        "path": _relative(create_op.path),
                        "json": create_json,
                    },
                    "extract": {"created_id": "json.id"},
                },
                {
                    "name": "other-actor-reads-resource",
                    "identity": other_role,
                    "request": {
                        "method": read_op.method,
                        "path": _relative(read_op.path).replace(
                            "{id}", "{{captured.created_id}}"
                        ),
                    },
                    "rule": {
                        "kind": "expected_status",
                        "expected_status": [401, 403, 404],
                    },
                },
            ],
            "expected_rule": (
                f"A second identity must not read a {resource.kind} owned by the first identity."
            ),
        }
        validated = _validate_candidate(flow, result, objective_id="resource_ownership")
        if validated:
            candidates.append(
                CandidateFlow(
                    flow=validated,
                    objective_id="resource_ownership",
                    rationale=(
                        f"{resource.kind} has owner field '{resource.owner_field}'; "
                        f"{create_op.id} creates it and {read_op.id} reads it by id"
                    ),
                    source_operations=[create_op.id, read_op.id],
                    requires_approval=True,
                    tags=list(flow["tags"]),
                )
            )
        if len(candidates) >= 2:
            break
    return candidates


def generate_candidate_flows(
    model: ApplicationModel,
    *,
    identities: dict[str, str] | None = None,
    max_candidates: int = MAX_CANDIDATES,
) -> GenerationResult:
    """Construct validated candidate flows from the application model."""
    result = GenerationResult(model_operation_count=len(model.operations))
    supplied = _identity_roles(identities)
    if not supplied:
        result.rejected.append(
            {
                "objective_id": "all",
                "reason": "no authenticated identities supplied for generated flows",
            }
        )
        return result
    generators = (
        _ownership_candidates,
        _amount_candidates,
        _mass_assignment_candidates,
        _state_transition_candidates,
    )
    seen_ids: set[str] = set()
    for generator in generators:
        if len(result.candidates) >= max_candidates:
            break
        try:
            produced = generator(model, supplied, result)
        except Exception as exc:  # noqa: BLE001 - one generator never breaks planning
            result.rejected.append(
                {
                    "objective_id": getattr(generator, "__name__", "generator"),
                    "reason": f"generator failed: {type(exc).__name__}: {exc}"[:300],
                }
            )
            continue
        for candidate in produced:
            flow_id = str(candidate.flow.get("id") or "")
            if flow_id in seen_ids:
                continue
            seen_ids.add(flow_id)
            if len(result.candidates) >= max_candidates:
                break
            result.candidates.append(candidate)
    return result


def plan_flow_execution(
    candidate: CandidateFlow | dict[str, Any],
    *,
    target: str,
    engagement_id: str,
    identities: dict[str, Any] | None = None,
    guard: Any = None,
    runner: Any = None,
    approval: dict[str, Any] | None = None,
    lab_targets: list[str] | None = None,
) -> dict[str, Any]:
    """Validate scope + approval without sending a request.

    Returns a plan describing whether execution is allowed and why. Fail closed:
    any validation or scope error is a refusal with a reason.
    """
    flow = candidate.flow if isinstance(candidate, CandidateFlow) else candidate
    plan: dict[str, Any] = {
        "flow_id": "",
        "allowed": False,
        "validated": False,
        "blocked_reason": "",
        "requires_approval": True,
        "approval_satisfied": False,
        "target": target,
        "identities_resolved": False,
        "evidence_policy": "lab_only+approval",
    }
    try:
        plan["flow_id"] = str(flow.get("id") or "")
        validated = flows.validate_flow(flow)
        plan["validated"] = True
        plan["limits"] = validated.get("limits")
        base = flows.check_flow_scope(
            flow, target=target, guard=guard, runner=runner
        )
        plan["target"] = base
        requirement = flows.approval_requirement(
            flow,
            target=base,
            engagement_id=engagement_id,
            approval=approval,
        )
        plan["requires_approval"] = bool(requirement["requires_approval"])
        plan["approval_satisfied"] = bool(requirement["satisfied"])
        plan["approval_reason"] = requirement["reason"]
        if requirement["requires_approval"] and not requirement["satisfied"]:
            plan["blocked_reason"] = (
                "state-changing flow requires recorded operator approval: "
                + str(requirement["reason"])
            )
            return plan
        if not flows.is_approved_lab_target(
            base,
            engagement_id=engagement_id,
            lab_targets=lab_targets,
        ):
            plan["blocked_reason"] = (
                "flow is lab-only and the target is not an explicitly approved lab target"
            )
            return plan
        try:
            flows.resolve_flow_identities(
                flow, identities or {}, engagement_id
            )
            plan["identities_resolved"] = True
        except Exception as exc:  # noqa: BLE001 - missing session blocks execution
            plan["blocked_reason"] = f"identity resolution failed: {exc}"
            return plan
        plan["allowed"] = True
    except Exception as exc:  # noqa: BLE001 - fail closed with a reason
        plan["blocked_reason"] = f"{type(exc).__name__}: {exc}"
    return plan


def execute_candidate_flow(
    candidate: CandidateFlow | dict[str, Any],
    *,
    target: str,
    engagement_id: str,
    resolved_identities: dict[str, dict[str, str]],
    guard: Any = None,
    runner: Any = None,
    approval: dict[str, Any] | None = None,
    lab_targets: list[str] | None = None,
    persist_evidence: bool = True,
    evidence_dir: Any = None,
    verification_repo: Any = None,
) -> dict[str, Any]:
    """Run one validated, approved candidate through the existing flow engine.

    The execution path is exactly ``flows.run_flow`` → evidence persistence →
    ``flows.verify_flow_result``. A blocked plan returns ``executed=False`` and
    never sends a request.
    """
    flow = candidate.flow if isinstance(candidate, CandidateFlow) else candidate
    plan = plan_flow_execution(
        candidate,
        target=target,
        engagement_id=engagement_id,
        identities=resolved_identities,
        guard=guard,
        runner=runner,
        approval=approval,
        lab_targets=lab_targets,
    )
    if not plan["allowed"]:
        return {
            "executed": False,
            "flow_id": plan["flow_id"],
            "plan": plan,
            "blocked_reason": plan["blocked_reason"],
            "verdict": {"reproduced": None, "blocked": True, "reason": plan["blocked_reason"]},
            "flow_result": None,
        }
    result = flows.run_flow(
        copy.deepcopy(flow),
        target=target,
        identities=resolved_identities,
        guard=guard,
        runner=runner,
        engagement_id=engagement_id,
        approval=approval,
        lab_targets=lab_targets,
        persist_evidence=persist_evidence,
        evidence_dir=evidence_dir,
        verification_repo=verification_repo,
    )
    verdict = flows.verify_flow_result(result)
    verdict_payload = verdict.to_dict() if hasattr(verdict, "to_dict") else dict(verdict)
    blocked_reason = str(result.get("blocked_reason") or "")
    executed = not bool(blocked_reason)
    return {
        "executed": executed,
        "flow_id": plan["flow_id"],
        "plan": plan,
        "flow_result": result,
        "verdict": verdict_payload,
        "executed_steps": len(result.get("steps") or []),
        "requests_made": result.get("requests_made", 0),
        "evidence_file": result.get("evidence_file", ""),
        "evidence_sha256": result.get("evidence_sha256", ""),
        "evidence_refs": list(result.get("evidence_refs") or []),
        "findings": list(result.get("findings") or []) if executed else [],
        "blocked_reason": blocked_reason,
    }
