"""Canonical engagement state, durable objectives and evidence-gated completion.

The objective ledger is additive over the existing engagement store. It owns
generic investigation objectives and one tracked item per declared CTF flag.
A verified vulnerability can never satisfy a flag objective: CTF flag
completion requires the exact value, an evidence reference and a matching
captured row in the existing ``ctf_flags`` ledger.
"""

from __future__ import annotations

import re
from typing import Any

from supervision import contract as work_contract
from supervision.store import (
    _Session,
    dump_json,
    emit_event,
    list_of_strings,
    load_json,
    new_id,
    now_iso,
    store_for,
)

OBJECTIVE_STATUSES = (
    "pending",
    "in_progress",
    "needs_replan",
    "blocked",
    "partially_completed",
    "satisfied",
    "verified",
)
_TERMINAL_OBJECTIVE_STATUSES = frozenset({"verified"})
_FLAG_VALUE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}\{[^{}\n]{1,512}\}$")
_VERIFIED_FINDING_STATUSES = frozenset(
    {"CONFIRMED", "VERIFIED", "FINALIZED", "REPRODUCED"}
)


class ObjectiveError(ValueError):
    """An objective transition violates the evidence or lifecycle contract."""


def _objective_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    result = dict(row)
    for key, default in (
        ("evidence_requirements", []),
        ("dependencies", []),
        ("verification_refs", []),
        ("evidence_refs", []),
        ("metadata", {}),
        ("required_outcomes", []),
    ):
        result[key] = load_json(result.get(key), default)
    result["original"] = bool(result.get("original"))
    metadata = result.get("metadata")
    if isinstance(metadata, dict):
        if not result.get("acceptance_mode"):
            result["acceptance_mode"] = str(metadata.get("acceptance_mode") or "").strip()
        if result.get("contract_version") in (None, ""):
            result["contract_version"] = str(
                metadata.get("contract_version") or work_contract.LEGACY_CONTRACT_VERSION
            )
    result["acceptance_mode"] = str(
        result.get("acceptance_mode")
        or work_contract.infer_acceptance_mode(
            result.get("description"), kind=str(result.get("kind") or "")
        )
    )
    if str(result.get("contract_version") or "") != work_contract.CONTRACT_VERSION:
        result["legacy"] = True
        result["verification_state"] = "unverified"
        result["authoritative"] = False
        outcomes = result.get("required_outcomes")
        if isinstance(outcomes, list):
            result["required_outcomes"] = [
                {
                    **(dict(item) if isinstance(item, dict) else {"description": str(item)}),
                    "legacy": True,
                    "verification_state": "unverified",
                }
                for item in outcomes
            ]
    return result


def _goal_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    result = dict(row)
    for key, default in (
        ("scope", []),
        ("policy", {}),
        ("required_outcomes", []),
    ):
        result[key] = load_json(result.get(key), default)
    if not result.get("schema_version") or result.get("contract_version") in (
        None,
        "",
        work_contract.LEGACY_CONTRACT_VERSION,
    ):
        # Old rows are readable but never treated as current proof contracts.
        legacy = work_contract.adapt_legacy_goal(result) or result
        legacy["legacy"] = True
        if "engagement_id" not in legacy:
            legacy["engagement_id"] = ""
        return legacy
    result["legacy"] = False
    return result


def _load_goal(db: _Session, engagement_id: str) -> dict[str, Any] | None:
    return _goal_row(
        db.one("SELECT * FROM engagement_goals WHERE engagement_id = ?", (engagement_id,))
    )


def get_goal(engagement_id: str, *, db_path: Any = None) -> dict[str, Any] | None:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return None
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return None
    with store.tx() as db:
        return _load_goal(db, engagement_id)


def _engagement_target(db: _Session, engagement_id: str) -> str:
    row = db.one(
        "SELECT target, target_url FROM engagements WHERE id = ?", (engagement_id,)
    )
    if not row:
        return ""
    return str(row.get("target_url") or row.get("target") or "").strip()


def _looks_like_ctf(objective: str) -> bool:
    try:
        from tools.ctf_ledger import looks_like_ctf_objective

        return bool(looks_like_ctf_objective(objective))
    except Exception:
        return False


def set_original_goal(
    engagement_id: str,
    objective: str,
    *,
    target: str = "",
    scope: list[str] | None = None,
    policy: dict[str, Any] | None = None,
    required_outcomes: list[Any] | None = None,
    authorized_change: bool = False,
    reason: str = "",
    actor: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Create the immutable original goal, or change it explicitly.

    A different objective without ``authorized_change=True`` and a non-empty
    ``reason`` is refused and the stored goal is returned unchanged. This is
    what prevents a four-flag objective from silently becoming a generic
    vulnerability assessment across replans or agent replacement.
    """
    engagement_id = str(engagement_id or "").strip()
    objective = " ".join(str(objective or "").split())[:2000]
    if not engagement_id or not objective:
        return {"stored": False, "changed": False, "reason": "engagement_id and objective are required"}
    strict_outcomes: list[dict[str, Any]] | None = None
    if required_outcomes is not None:
        try:
            strict_outcomes = work_contract.validate_required_outcomes(
                required_outcomes,
                engagement_id=engagement_id,
                objective_id=_original_id(engagement_id),
            )
        except work_contract.ContractViolation as exc:
            raise ObjectiveError(
                "goal required_outcomes violate the work contract: " + "; ".join(exc.errors)
            ) from exc
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _load_goal(db, engagement_id)
        now = now_iso()
        if existing is None:
            resolved_target = str(target or "").strip() or _engagement_target(db, engagement_id)
            resolved_scope = list_of_strings(scope if scope is not None else ([resolved_target] if resolved_target else []))
            try:
                goal_outcomes = strict_outcomes or work_contract.build_default_goal_outcomes(
                    objective,
                    engagement_id,
                    objective_id=_original_id(engagement_id),
                    kind="ctf" if _looks_like_ctf(objective) else "engagement",
                )
            except work_contract.ContractViolation as exc:
                raise ObjectiveError(
                    "original objective violates the work contract: " + "; ".join(exc.errors)
                ) from exc
            db.insert(
                "engagement_goals",
                {
                    "engagement_id": engagement_id,
                    "original_objective": objective,
                    "target": resolved_target,
                    "scope": dump_json(resolved_scope),
                    "policy": dump_json(policy or {}),
                    "required_outcomes": dump_json(goal_outcomes),
                    "schema_version": work_contract.GOAL_SCHEMA,
                    "contract_version": work_contract.CONTRACT_VERSION,
                    "created_at": now,
                    "updated_at": now,
                    "updated_by": str(actor or "system"),
                    "change_reason": "",
                },
            )
            goal = _load_goal(db, engagement_id)
            if not _looks_like_ctf(objective):
                _ensure_original_engagement_objective(
                    db,
                    engagement_id,
                    objective,
                    required_outcomes=goal_outcomes,
                )
            emit_event(
                db,
                engagement_id,
                "objective.updated",
                payload={
                    "action": "goal_created",
                    "original_objective": objective,
                    "scope": resolved_scope,
                },
            )
            return {"stored": True, "changed": True, "goal": goal, "refused": False}

        if existing["original_objective"] == objective:
            return {"stored": True, "changed": False, "goal": existing, "refused": False}

        if not authorized_change or not str(reason or "").strip():
            emit_event(
                db,
                engagement_id,
                "objective.updated",
                payload={
                    "action": "goal_change_refused",
                    "stored_objective": existing["original_objective"],
                    "attempted_objective": objective,
                    "reason": "an explicit authorized objective modification is required",
                },
            )
            return {
                "stored": True,
                "changed": False,
                "goal": existing,
                "refused": True,
                "reason": "goal change refused: explicit authorization and reason are required",
            }

        try:
            goal_outcomes = strict_outcomes or work_contract.build_default_goal_outcomes(
                objective,
                engagement_id,
                objective_id=_original_id(engagement_id),
                kind="ctf" if _looks_like_ctf(objective) else "engagement",
            )
        except work_contract.ContractViolation as exc:
            raise ObjectiveError(
                "original objective violates the work contract: " + "; ".join(exc.errors)
            ) from exc
        db.update(
            "engagement_goals",
            {
                "original_objective": objective,
                "required_outcomes": dump_json(goal_outcomes),
                "schema_version": work_contract.GOAL_SCHEMA,
                "contract_version": work_contract.CONTRACT_VERSION,
                "updated_at": now,
                "updated_by": str(actor or "operator"),
                "change_reason": str(reason).strip()[:1000],
            },
            "engagement_id = ?",
            (engagement_id,),
        )
        original = _find_original_objective(db, engagement_id)
        if original and original["kind"] != "ctf_flag":
            mode = next(
                (
                    item.get("acceptance_mode", "coverage")
                    for item in goal_outcomes
                    if item.get("required")
                ),
                "coverage",
            )
            db.update(
                "investigation_objectives",
                {
                    "description": objective,
                    "required_outcome": objective,
                    "acceptance_mode": mode,
                    "contract_version": work_contract.CONTRACT_VERSION,
                    "required_outcomes": dump_json(goal_outcomes),
                    "change_reason": str(reason).strip()[:1000],
                    "updated_at": now,
                },
                "id = ?",
                (original["id"],),
            )
        emit_event(
            db,
            engagement_id,
            "objective.updated",
            payload={
                "action": "goal_changed_authorized",
                "previous_objective": existing["original_objective"],
                "new_objective": objective,
                "reason": str(reason).strip()[:1000],
                "actor": str(actor or "operator"),
            },
        )
        return {
            "stored": True,
            "changed": True,
            "goal": _load_goal(db, engagement_id),
            "refused": False,
        }


def _original_id(engagement_id: str) -> str:
    return f"{engagement_id}:original"


def _find_original_objective(db: _Session, engagement_id: str) -> dict[str, Any] | None:
    return _objective_row(
        db.one(
            "SELECT * FROM investigation_objectives WHERE engagement_id = ? AND original = 1 "
            "ORDER BY CASE WHEN kind = 'ctf' THEN 0 ELSE 1 END, created_at LIMIT 1",
            (engagement_id,),
        )
    ) or _objective_row(
        db.one(
            "SELECT * FROM investigation_objectives WHERE id = ?",
            (_original_id(engagement_id),),
        )
    )


def _ensure_original_engagement_objective(
    db: _Session,
    engagement_id: str,
    objective: str,
    *,
    required_outcomes: list[Any] | None = None,
) -> dict[str, Any]:
    objective_id = _original_id(engagement_id)
    existing = _objective_row(
        db.one("SELECT * FROM investigation_objectives WHERE id = ?", (objective_id,))
    )
    if existing:
        return existing
    now = now_iso()
    outcomes = list(required_outcomes or [])
    if not outcomes:
        outcomes = work_contract.build_default_goal_outcomes(
            objective,
            engagement_id,
            objective_id=objective_id,
            kind="engagement",
        )
    descriptions = [
        str(item.get("description") or "").strip()
        for item in outcomes
        if isinstance(item, dict) and str(item.get("description") or "").strip()
    ]
    mode = next(
        (
            str(item.get("acceptance_mode") or "coverage")
            for item in outcomes
            if isinstance(item, dict) and item.get("required")
        ),
        "coverage",
    )
    metadata = {
        "required": True,
        "acceptance_mode": mode,
        "contract_version": work_contract.CONTRACT_VERSION,
        "required_outcomes": outcomes,
    }
    row = {
        "id": objective_id,
        "engagement_id": engagement_id,
        "kind": "engagement",
        "description": objective,
        "required_outcome": objective,
        "acceptance_mode": mode,
        "contract_version": work_contract.CONTRACT_VERSION,
        "required_outcomes": dump_json(outcomes),
        "evidence_requirements": dump_json(descriptions or [objective]),
        "expected_result_schema": work_contract.WORK_RESULT_SCHEMA,
        "owner_agent_id": "",
        "status": "pending",
        "assigned_agent": "",
        "dependencies": dump_json([]),
        "verification_refs": dump_json([]),
        "evidence_refs": dump_json([]),
        "flag_id": "",
        "flag_value": "",
        "original": 1,
        "change_reason": "",
        "metadata": dump_json(metadata),
        "created_at": now,
        "updated_at": now,
        "completed_at": "",
    }
    db.insert("investigation_objectives", row)
    emit_event(
        db,
        engagement_id,
        "objective.updated",
        payload={"objective_id": objective_id, "status": "pending", "action": "created"},
    )
    return _objective_row(row) or row


def create_objective(
    engagement_id: str,
    description: str,
    *,
    objective_id: str = "",
    kind: str = "generic",
    required_outcome: str = "",
    evidence_requirements: list[str] | None = None,
    assigned_agent: str = "",
    dependencies: list[str] | None = None,
    original: bool = False,
    flag_id: str = "",
    required: bool = True,
    metadata: dict[str, Any] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    description = " ".join(str(description or "").split())[:2000]
    if not engagement_id or not description:
        raise ObjectiveError("engagement_id and description are required")
    outcome_text = " ".join(str(required_outcome or description).split())[:2000]
    if work_contract._is_placeholder_outcome(outcome_text):
        raise ObjectiveError(
            "an objective required_outcome must name a real result, not a placeholder"
        )
    oid = str(objective_id or "").strip() or f"{engagement_id}:{new_id('obj')}"
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _objective_row(
            db.one("SELECT * FROM investigation_objectives WHERE id = ?", (oid,))
        )
        if existing:
            return existing
        now = now_iso()
        meta = dict(metadata or {})
        meta["required"] = bool(required)
        kind_value = str(kind or "generic")
        mode = str(meta.get("acceptance_mode") or "").strip().lower()
        if mode not in work_contract.ACCEPTANCE_MODES:
            mode = work_contract.infer_acceptance_mode(description, kind=kind_value)
        meta["acceptance_mode"] = mode
        meta["contract_version"] = work_contract.CONTRACT_VERSION
        outcomes = [
            {
                "id": f"outcome:{oid}",
                "schema_version": work_contract.OUTCOME_SCHEMA,
                "description": outcome_text,
                "acceptance_mode": mode,
                "required": bool(required),
                "objective_ids": [oid],
            }
        ]
        if required:
            meta["required_outcomes"] = outcomes
        row = {
            "id": oid,
            "engagement_id": engagement_id,
            "kind": kind_value,
            "description": description,
            "required_outcome": outcome_text,
            "acceptance_mode": mode,
            "contract_version": work_contract.CONTRACT_VERSION,
            "required_outcomes": dump_json(outcomes),
            "expected_result_schema": work_contract.WORK_RESULT_SCHEMA,
            "owner_agent_id": str(assigned_agent or ""),
            "evidence_requirements": dump_json(list_of_strings(evidence_requirements or [])),
            "status": "pending",
            "assigned_agent": str(assigned_agent or ""),
            "dependencies": dump_json(list_of_strings(dependencies or [])),
            "verification_refs": dump_json([]),
            "evidence_refs": dump_json([]),
            "flag_id": str(flag_id or ""),
            "flag_value": "",
            "original": 1 if original else 0,
            "change_reason": "",
            "metadata": dump_json(meta),
            "created_at": now,
            "updated_at": now,
            "completed_at": "",
        }
        db.insert("investigation_objectives", row)
        emit_event(
            db,
            engagement_id,
            "objective.updated",
            payload={"objective_id": oid, "status": "pending", "action": "created"},
        )
        return _objective_row(row) or row


def list_objectives(
    engagement_id: str, *, kind: str = "", db_path: Any = None
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return []
    with store.tx() as db:
        if kind:
            rows = db.execute(
                "SELECT * FROM investigation_objectives WHERE engagement_id = ? AND kind = ? "
                "ORDER BY created_at, id",
                (engagement_id, kind),
            )
        else:
            rows = db.execute(
                "SELECT * FROM investigation_objectives WHERE engagement_id = ? "
                "ORDER BY created_at, id",
                (engagement_id,),
            )
        return [item for item in (_objective_row(row) for row in rows) if item]


def primary_objective(
    engagement_id: str, *, db_path: Any = None
) -> dict[str, Any] | None:
    """Return the canonical objective work can inherit, or None if ambiguous."""
    objectives = list_objectives(engagement_id, db_path=db_path)
    required = [
        item
        for item in objectives
        if metadata_required(item)
        and item.get("id")
        and str(item.get("id")).lower() != "root"
    ]
    originals = [item for item in required if bool(item.get("original"))]
    if len(originals) == 1:
        return originals[0]
    if len(required) == 1:
        return required[0]
    return None


def ensure_primary_objective(
    engagement_id: str,
    *,
    description: str = "",
    target: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Resolve a real canonical objective for runtime wiring, creating a goal if absent."""
    current = primary_objective(engagement_id, db_path=db_path)
    if current is not None:
        return current
    goal = get_goal(engagement_id, db_path=db_path)
    if goal is None or not str(goal.get("original_objective") or "").strip():
        text = " ".join(str(description or "").split()) or (
            f"Assess {target}" if str(target or "").strip() else "Assess the authorized engagement"
        )
        set_original_goal(engagement_id, text, target=target, db_path=db_path)
    current = primary_objective(engagement_id, db_path=db_path)
    if current is None:
        raise ObjectiveError(
            "engagement has no unambiguous canonical objective; name objective_id explicitly"
        )
    return current


def _flag_format_ok(value: str, flag_format: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    fmt = str(flag_format or "").strip()
    if fmt:
        prefix = fmt.split("{", 1)[0]
        if "{" in fmt and (not text.startswith(prefix + "{") or not text.endswith("}")):
            return False
    return bool(_FLAG_VALUE_RE.match(text))


def _ctf_flag_row(db: _Session, engagement_id: str, flag_id: str) -> dict[str, Any] | None:
    return db.one(
        "SELECT * FROM ctf_flags WHERE engagement_id = ? AND flag_id = ?",
        (engagement_id, flag_id),
    )


def _ctf_objective_row(db: _Session, engagement_id: str) -> dict[str, Any] | None:
    return db.one(
        "SELECT objective, flag_format FROM ctf_objectives WHERE engagement_id = ?",
        (engagement_id,),
    )


def _finding(db: _Session, engagement_id: str, finding_id: str) -> dict[str, Any] | None:
    return db.one(
        "SELECT id, type, title, status, verified, evidence, source_tool FROM findings "
        "WHERE engagement_id = ? AND id = ?",
        (engagement_id, finding_id),
    )


def _finding_has_proof(row: dict[str, Any]) -> bool:
    status = str(row.get("status") or "").strip().upper()
    if status not in _VERIFIED_FINDING_STATUSES:
        return False
    source_tool = str(row.get("source_tool") or "").strip().lower()
    if source_tool:
        # WP4: a scanner self-claim is never verifier proof.
        from database.verification_provenance import VERIFIER_TOOLS

        if source_tool not in VERIFIER_TOOLS:
            return False
    if int(row.get("verified") or 0) == 1 and not source_tool:
        return True
    evidence = load_json(row.get("evidence"), {})
    if not isinstance(evidence, dict):
        return False
    return bool(
        evidence.get("verification_result_id")
        or evidence.get("verification_status")
        or str(evidence.get("proof_status") or "").lower() in {"reproduced", "verified", "confirmed"}
        or evidence.get("evidence_file")
    )


def _missing_for_verified(db: _Session, objective: dict[str, Any]) -> list[str]:
    missing: list[str] = []
    engagement_id = objective["engagement_id"]
    kind = objective["kind"]
    evidence = list_of_strings(objective.get("evidence_refs"))
    verification = list_of_strings(objective.get("verification_refs"))
    if not evidence:
        missing.append("evidence reference")
    if not verification:
        missing.append("verification reference")

    if kind == "ctf_flag":
        flag_id = str(objective.get("flag_id") or "").strip()
        value = str(objective.get("flag_value") or "").strip()
        ctf_obj = _ctf_objective_row(db, engagement_id) or {}
        flag_format = str(ctf_obj.get("flag_format") or "")
        flag_row = _ctf_flag_row(db, engagement_id, flag_id) if flag_id else None
        if not flag_id:
            missing.append("flag id")
        if not value:
            missing.append("exact flag value")
        elif not _flag_format_ok(value, flag_format):
            missing.append("flag value matching the recorded format")
        if flag_row is None:
            missing.append("captured CTF flag ledger row")
        else:
            if str(flag_row.get("status") or "") != "captured":
                missing.append("captured flag status")
            if str(flag_row.get("value") or "") != value:
                missing.append("flag value matching the captured ledger value")
            ledger_ref = str(flag_row.get("evidence_ref") or "").strip()
            if not ledger_ref:
                missing.append("flag evidence reference in the CTF ledger")
            elif evidence and ledger_ref not in evidence:
                missing.append("flag evidence reference recorded on the objective")
    elif kind == "ctf":
        flag_objectives = [
            item
            for item in (
                _objective_row(row)
                for row in db.execute(
                    "SELECT * FROM investigation_objectives WHERE engagement_id = ? "
                    "AND kind = 'ctf_flag'",
                    (engagement_id,),
                )
            )
            if item is not None and metadata_required(item)
        ]
        for item in flag_objectives:
            if item["status"] != "verified":
                missing.append(f"{item.get('flag_id') or item['id']} not verified")
        if not flag_objectives and not evidence:
            missing.append("per-flag objective evidence")
    elif kind in {"vulnerability", "finding"}:
        matched = False
        proof_required = (
            str(objective.get("acceptance_mode") or "coverage").lower() == "proof"
        )
        try:
            from supervision import proof as proof_service

            receipt = proof_service.latest_verification_receipt(
                engagement_id,
                verification_result_id=verification[0] if verification else "",
                db_path=None,
            )
            if receipt and receipt.get("proof_status") == "reproduced":
                matched = True
        except Exception:
            receipt = None
        if not matched:
            for ref in verification:
                try:
                    from supervision import proof as proof_service

                    row = proof_service.resolve_authoritative_row(ref)
                    if row is not None:
                        row_missing = proof_service.objective_proof_missing(
                            engagement_id,
                            [ref],
                            proof_required=proof_required,
                        )
                        if not row_missing:
                            matched = True
                            break
                except Exception:
                    pass
                row = _finding(db, engagement_id, ref)
                if row is not None and _finding_has_proof(row):
                    matched = True
                    break
        if not matched:
            missing.append("accepted verification proof on a persisted finding")
    elif kind in {"coverage", "auth_flow", "component", "engagement", "generic"}:
        deps = list_of_strings(objective.get("dependencies"))
        for dep in deps:
            dep_row = _objective_row(
                db.one("SELECT * FROM investigation_objectives WHERE id = ?", (dep,))
            )
            if dep_row is None or dep_row["status"] != "verified":
                missing.append(f"dependency {dep} not verified")
    return missing


def metadata_required(objective: dict[str, Any]) -> bool:
    meta = objective.get("metadata")
    if not isinstance(meta, dict):
        return True
    return bool(meta.get("required", True))


def _allowed_transition(current: str, target: str) -> bool:
    if current == target:
        return True
    if current == "verified":
        return False
    transitions = {
        # A captured flag with exact value and evidence can move straight from
        # pending (or a previously blocked state) to verified; the evidence gate
        # below is still enforced for every target.
        "pending": {
            "pending",
            "in_progress",
            "needs_replan",
            "blocked",
            "partially_completed",
            "verified",
        },
        "in_progress": {
            "in_progress",
            "needs_replan",
            "blocked",
            "partially_completed",
            "satisfied",
            "verified",
            "pending",
        },
        "needs_replan": {
            "needs_replan",
            "in_progress",
            "blocked",
            "partially_completed",
            "satisfied",
            "verified",
            "pending",
        },
        "blocked": {
            "blocked",
            "needs_replan",
            "in_progress",
            "partially_completed",
            "satisfied",
            "verified",
        },
        "partially_completed": {
            "partially_completed",
            "needs_replan",
            "blocked",
            "in_progress",
            "pending",
            "satisfied",
            "verified",
        },
        "satisfied": {
            "satisfied",
            "verified",
            "in_progress",
            "needs_replan",
            "blocked",
        },
    }
    return target in transitions.get(current, {target})


def update_objective_status(
    engagement_id: str,
    objective_id: str,
    status: str,
    *,
    evidence_refs: list[str] | None = None,
    verification_refs: list[str] | None = None,
    flag_value: str | None = None,
    assigned_agent: str | None = None,
    reason: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Enforce the objective lifecycle and its evidence gate."""
    engagement_id = str(engagement_id or "").strip()
    objective_id = str(objective_id or "").strip()
    target = str(status or "").strip().lower()
    if target not in OBJECTIVE_STATUSES:
        raise ObjectiveError(f"unknown objective status: {status!r}")
    if not engagement_id or not objective_id:
        raise ObjectiveError("engagement_id and objective_id are required")
    store = store_for(db_path, create=True)
    with store.tx() as db:
        objective = _objective_row(
            db.one(
                "SELECT * FROM investigation_objectives WHERE id = ? AND engagement_id = ?",
                (objective_id, engagement_id),
            )
        )
        if objective is None:
            raise ObjectiveError(f"objective not found: {objective_id}")
        current = objective["status"]
        if not _allowed_transition(current, target):
            raise ObjectiveError(
                f"objective {objective_id} cannot move from {current} to {target}"
            )
        merged_evidence = list_of_strings(
            [*list_of_strings(objective.get("evidence_refs")), *(evidence_refs or [])]
        )
        merged_verification = list_of_strings(
            [
                *list_of_strings(objective.get("verification_refs")),
                *(verification_refs or []),
            ]
        )
        candidate = {
            **objective,
            "evidence_refs": merged_evidence,
            "verification_refs": merged_verification,
            "flag_value": str(flag_value).strip()
            if flag_value is not None
            else objective.get("flag_value", ""),
        }
        if target == "satisfied":
            missing = _missing_for_satisfied(candidate)
            if missing:
                raise ObjectiveError(
                    f"objective {objective_id} cannot be satisfied: missing {', '.join(missing)}"
                )
        elif target == "verified":
            missing = _missing_for_verified(db, candidate)
            if missing:
                raise ObjectiveError(
                    f"objective {objective_id} cannot be verified: missing {', '.join(missing)}"
                )

        now = now_iso()
        values: dict[str, Any] = {
            "status": target,
            "evidence_refs": dump_json(merged_evidence),
            "verification_refs": dump_json(merged_verification),
            "flag_value": candidate["flag_value"],
            "updated_at": now,
        }
        if assigned_agent is not None:
            values["assigned_agent"] = str(assigned_agent)
        if reason:
            values["change_reason"] = str(reason)[:1000]
        if target == "verified":
            values["completed_at"] = now
        db.update("investigation_objectives", values, "id = ?", (objective_id,))
        emit_event(
            db,
            engagement_id,
            "objective.verified" if target == "verified" else "objective.updated",
            payload={
                "objective_id": objective_id,
                "kind": objective["kind"],
                "previous_status": current,
                "status": target,
                "reason": str(reason)[:500],
                "evidence_refs": merged_evidence[:20],
                "verification_refs": merged_verification[:20],
            },
            evidence_ref=(merged_evidence[0] if merged_evidence else ""),
        )
        updated = _objective_row(
            db.one("SELECT * FROM investigation_objectives WHERE id = ?", (objective_id,))
        )
        assert updated is not None
        return updated


def _missing_for_satisfied(objective: dict[str, Any]) -> list[str]:
    missing: list[str] = []
    evidence = list_of_strings(objective.get("evidence_refs"))
    if not evidence:
        missing.append("evidence reference")
    if objective.get("kind") == "ctf_flag" and not str(
        objective.get("flag_value") or ""
    ).strip():
        missing.append("exact flag value")
    return missing


def add_objective_evidence(
    engagement_id: str,
    objective_id: str,
    *,
    evidence_refs: list[str] | None = None,
    verification_refs: list[str] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    objective = next(
        (
            item
            for item in list_objectives(engagement_id, db_path=db_path)
            if item["id"] == objective_id
        ),
        None,
    )
    if objective is None:
        raise ObjectiveError(f"objective not found: {objective_id}")
    target = "in_progress" if objective["status"] in {"pending", "blocked"} else objective["status"]
    if target == objective["status"]:
        store = store_for(db_path, create=True)
        with store.tx() as db:
            now = now_iso()
            merged_evidence = list_of_strings(
                [*objective.get("evidence_refs", []), *(evidence_refs or [])]
            )
            merged_verification = list_of_strings(
                [*objective.get("verification_refs", []), *(verification_refs or [])]
            )
            db.update(
                "investigation_objectives",
                {
                    "evidence_refs": dump_json(merged_evidence),
                    "verification_refs": dump_json(merged_verification),
                    "updated_at": now,
                },
                "id = ?",
                (objective_id,),
            )
            emit_event(
                db,
                engagement_id,
                "objective.updated",
                payload={
                    "objective_id": objective_id,
                    "status": objective["status"],
                    "action": "evidence_added",
                    "evidence_refs": merged_evidence[:20],
                },
            )
        return next(
            item
            for item in list_objectives(engagement_id, db_path=db_path)
            if item["id"] == objective_id
        )
    return update_objective_status(
        engagement_id,
        objective_id,
        target,
        evidence_refs=evidence_refs,
        verification_refs=verification_refs,
        db_path=db_path,
    )


def seed_ctf_objectives(engagement_id: str, *, db_path: Any = None) -> list[dict[str, Any]]:
    """Ensure one objective row per declared flag and keep it synced.

    Only a captured flag with the exact value and an evidence reference can
    verify a flag objective. A finding is never consulted for flag completion.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        from tools.ctf_ledger import load_ledger

        ledger = load_ledger(engagement_id, db_path=db_path)
    except Exception:
        return []
    if not ledger.get("objective") and not ledger.get("flags") and not ledger.get("declared_flags"):
        return []

    if ledger.get("objective"):
        current_goal = get_goal(engagement_id, db_path=db_path)
        if current_goal is None or not current_goal.get("original_objective"):
            target = ""
            try:
                store = store_for(db_path, create=False)
                with store.tx() as db:
                    target = _engagement_target(db, engagement_id)
            except Exception:
                target = ""
            set_original_goal(
                engagement_id,
                str(ledger["objective"]),
                target=target,
                db_path=db_path,
            )

    flags = [item for item in ledger.get("flags") or [] if isinstance(item, dict)]
    declared = int(ledger.get("declared_flags") or 0)
    if declared > len(flags):
        present = {str(item.get("flag_id") or "") for item in flags}
        for index in range(1, declared + 1):
            flag_id = f"flag-{index}"
            if flag_id not in present:
                flags.append(
                    {
                        "flag_id": flag_id,
                        "label": f"Flag {index}",
                        "status": "not_started",
                        "value": "",
                        "evidence_ref": "",
                    }
                )

    flag_objective_ids: list[str] = []
    verified_refs: list[str] = []
    statuses: list[str] = []
    for flag in sorted(flags, key=lambda item: str(item.get("flag_id") or "")):
        flag_id = str(flag.get("flag_id") or "").strip()
        if not flag_id:
            continue
        oid = f"{engagement_id}:ctf:{flag_id}"
        flag_objective_ids.append(oid)
        label = str(flag.get("label") or flag_id)
        existing = next(
            (
                item
                for item in list_objectives(engagement_id, kind="ctf_flag", db_path=db_path)
                if item["id"] == oid
            ),
            None,
        )
        if existing is None:
            existing = create_objective(
                engagement_id,
                f"Capture CTF flag {flag_id} ({label})",
                objective_id=oid,
                kind="ctf_flag",
                required_outcome=(
                    f"Exact value of {flag_id} matching the declared flag format, "
                    "with an evidence reference"
                ),
                evidence_requirements=["exact flag value", "evidence reference"],
                dependencies=[],
                flag_id=flag_id,
                metadata={"flag_id": flag_id, "required": True},
                db_path=db_path,
            )
        captured = (
            str(flag.get("status") or "") == "captured"
            and bool(str(flag.get("value") or "").strip())
            and bool(str(flag.get("evidence_ref") or "").strip())
        )
        stored_value = str(existing.get("flag_value") or "").strip()
        stored_refs = list_of_strings(existing.get("evidence_refs"))
        stored_ref = stored_refs[0] if stored_refs else ""
        stale_verified = (
            existing["status"] == "verified"
            and captured
            and (
                stored_value != str(flag.get("value") or "").strip()
                or stored_ref != str(flag.get("evidence_ref") or "").strip()
            )
        )
        if existing["status"] != "verified" or stale_verified:
            if captured:
                value = str(flag.get("value") or "").strip()
                ref = str(flag.get("evidence_ref") or "").strip()
                try:
                    existing = update_objective_status(
                        engagement_id,
                        oid,
                        "verified",
                        evidence_refs=[ref],
                        verification_refs=[ref],
                        flag_value=value,
                        assigned_agent="ctf",
                        reason="CTF flag captured with exact value and evidence",
                        db_path=db_path,
                    )
                except ObjectiveError as exc:
                    if existing["status"] == "verified":
                        # Verified is terminal; a stale capture with invalid proof
                        # is reported by objective_audit and blocks completion.
                        pass
                    else:
                        existing = update_objective_status(
                            engagement_id,
                            oid,
                            "blocked",
                            reason=f"captured proof rejected: {exc}",
                            db_path=db_path,
                        )
            else:
                ledger_status = str(flag.get("status") or "not_started")
                target = {
                    "not_started": "pending",
                    "in_progress": "in_progress",
                    "blocked": "blocked",
                }.get(ledger_status, "blocked")
                if existing["status"] != target and existing["status"] in {
                    "pending",
                    "in_progress",
                    "blocked",
                }:
                    existing = update_objective_status(
                        engagement_id, oid, target, db_path=db_path
                    )
        statuses.append(existing["status"])
        if existing["status"] == "verified":
            verified_refs.extend(list_of_strings(existing.get("evidence_refs")))

    total = max(declared, len(flag_objective_ids))
    objective_text = str(ledger.get("objective") or "").strip()
    if not objective_text:
        goal = get_goal(engagement_id, db_path=db_path)
        objective_text = str((goal or {}).get("original_objective") or f"Capture {total} CTF flags")
    whole_id = _original_id(engagement_id)
    whole = next(
        (
            item
            for item in list_objectives(engagement_id, db_path=db_path)
            if item["id"] == whole_id
        ),
        None,
    )
    if whole is None or whole["kind"] != "ctf":
        if whole is not None and whole["kind"] == "engagement":
            # The original goal was already a generic objective. Do not replace
            # it silently; the CTF objective becomes a dependent objective.
            whole_id = f"{engagement_id}:ctf"
            whole = next(
                (
                    item
                    for item in list_objectives(engagement_id, db_path=db_path)
                    if item["id"] == whole_id
                ),
                None,
            )
        if whole is None:
            whole = create_objective(
                engagement_id,
                objective_text,
                objective_id=whole_id,
                kind="ctf",
                required_outcome=f"Capture all {total} declared CTF flag(s) with exact values and evidence",
                evidence_requirements=["one verified objective per declared flag"],
                dependencies=flag_objective_ids,
                original=1,
                metadata={"declared_flags": total, "required": True},
                db_path=db_path,
            )
    if whole["status"] != "verified":
        all_verified = bool(flag_objective_ids) and all(
            status == "verified" for status in statuses
        ) and len(statuses) >= total
        if all_verified:
            try:
                whole = update_objective_status(
                    engagement_id,
                    whole["id"],
                    "verified",
                    evidence_refs=verified_refs,
                    verification_refs=verified_refs,
                    reason="all declared flags captured with proof",
                    db_path=db_path,
                )
            except ObjectiveError:
                pass
        else:
            target = "pending"
            if any(status == "in_progress" for status in statuses) or any(
                status == "verified" for status in statuses
            ):
                target = "in_progress"
            elif any(status == "blocked" for status in statuses):
                target = "blocked"
            if whole["status"] in {"pending", "in_progress", "blocked"} and whole["status"] != target:
                try:
                    update_objective_status(engagement_id, whole["id"], target, db_path=db_path)
                except ObjectiveError:
                    pass
    return list_objectives(engagement_id, db_path=db_path)


def objective_audit(engagement_id: str, *, db_path: Any = None) -> dict[str, Any]:
    """Independently check every required outcome before reporting completion."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {
            "tracked": False,
            "complete": False,
            "final_decision": "incomplete",
            "reason": "engagement_id is required",
            "unresolved": [],
        }
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return {
            "tracked": False,
            "complete": False,
            "final_decision": "incomplete",
            "reason": "engagement store not found",
            "unresolved": [],
        }
    with store.tx() as db:
        objectives = [
            item
            for item in (
                _objective_row(row)
                for row in db.execute(
                    "SELECT * FROM investigation_objectives WHERE engagement_id = ? "
                    "ORDER BY created_at, id",
                    (engagement_id,),
                )
            )
            if item is not None
        ]
        required = [item for item in objectives if metadata_required(item)]
        unresolved: list[dict[str, Any]] = []
        for item in required:
            if item["status"] == "verified":
                continue
            missing = _missing_for_verified(db, item)
            unresolved.append(
                {
                    "id": item["id"],
                    "kind": item["kind"],
                    "description": item.get("description", ""),
                    "required_outcome": item.get("required_outcome", ""),
                    "status": item["status"],
                    "missing": missing,
                    "evidence_refs": item.get("evidence_refs", []),
                    "verification_refs": item.get("verification_refs", []),
                }
            )
        findings_rows = db.execute(
            "SELECT id, type, title, status, verified, evidence FROM findings "
            "WHERE engagement_id = ?",
            (engagement_id,),
        )
        verified_findings = [row for row in findings_rows if _finding_has_proof(row)]
        ctf_obj = _ctf_objective_row(db, engagement_id)
        ctf_flags: list[dict[str, Any]] = []
        if ctf_obj is not None:
            ctf_flags = db.execute(
                "SELECT flag_id, status, value, evidence_ref FROM ctf_flags "
                "WHERE engagement_id = ? ORDER BY flag_id",
                (engagement_id,),
            )
        flag_objectives = [item for item in objectives if item["kind"] == "ctf_flag"]
        captured = [
            flag
            for flag in ctf_flags
            if str(flag.get("status") or "") == "captured"
            and str(flag.get("value") or "").strip()
            and str(flag.get("evidence_ref") or "").strip()
        ]
        verified_flag_objectives = [
            item for item in flag_objectives if item["status"] == "verified"
        ]
        inconsistent_flags: list[str] = []
        flag_obj_ids = [str(item.get("flag_id") or "").strip() for item in flag_objectives]
        if len(set(flag_obj_ids)) != len(flag_obj_ids) or "" in flag_obj_ids:
            inconsistent_flags.append(
                "CTF flag objectives contain duplicate or missing flag ids"
            )
        if ctf_obj is not None or flag_objectives:
            if len(captured) != len(verified_flag_objectives):
                inconsistent_flags.append(
                    f"CTF ledger has {len(captured)} captured flag(s) with proof but "
                    f"{len(verified_flag_objectives)} flag objective(s) are verified"
                )
            if len(flag_objectives) != max(
                int((ctf_obj or {}).get("declared_flags") or 0), len(ctf_flags)
            ):
                inconsistent_flags.append(
                    f"CTF ledger declares {len(ctf_flags)} flag row(s) but "
                    f"{len(flag_objectives)} flag objective(s) exist"
                )
            flag_obj_by_id = {
                flag_id: item
                for item in flag_objectives
                for flag_id in [str(item.get("flag_id") or "").strip()]
                if flag_id
            }
            ledger_by_id = {
                flag_id: row
                for row in ctf_flags
                for flag_id in [str(row.get("flag_id") or "").strip()]
                if flag_id
            }
            for flag_id, flag_row in ledger_by_id.items():
                status = str(flag_row.get("status") or "").strip().lower()
                value = str(flag_row.get("value") or "").strip()
                ref = str(flag_row.get("evidence_ref") or "").strip()
                captured_with_proof = status == "captured" and bool(value) and bool(ref)
                obj = flag_obj_by_id.get(flag_id)
                if not captured_with_proof:
                    if obj is not None and obj.get("status") == "verified":
                        inconsistent_flags.append(
                            f"CTF flag objective {flag_id} is verified but the ledger does not show a captured flag with value and evidence"
                        )
                    continue
                if obj is None:
                    inconsistent_flags.append(
                        f"CTF flag {flag_id} is captured with proof but has no tracked objective"
                    )
                    continue
                if obj.get("status") != "verified":
                    continue
                if str(obj.get("flag_value") or "").strip() != value:
                    inconsistent_flags.append(
                        f"CTF flag {flag_id} ledger value does not match the verified objective value"
                    )
                if ref not in list_of_strings(obj.get("evidence_refs")):
                    inconsistent_flags.append(
                        f"CTF flag {flag_id} ledger evidence reference is not recorded on the verified objective"
                    )
            for flag_id, obj in flag_obj_by_id.items():
                if obj.get("status") == "verified" and flag_id not in ledger_by_id:
                    inconsistent_flags.append(
                        f"CTF flag objective {flag_id} is verified without a CTF ledger row"
                    )
        tracked = bool(objectives)
        complete = tracked and not unresolved and not inconsistent_flags
        if not tracked:
            reason = "no objectives tracked"
        elif unresolved:
            reason = f"{len(unresolved)} required objective(s) unresolved"
        elif inconsistent_flags:
            reason = "; ".join(inconsistent_flags)
        else:
            reason = ""
        merged_refs = [
            ref
            for item in required
            if item["status"] == "verified"
            for ref in list_of_strings(item.get("evidence_refs"))
        ]
        return {
            "tracked": tracked,
            "complete": complete,
            "final_decision": "complete" if complete else "incomplete",
            "reason": reason,
            "total": len(required),
            "verified": len(required) - len(unresolved),
            "unresolved": unresolved,
            "required_outcomes": [
                {
                    "id": item["id"],
                    "kind": item["kind"],
                    "description": item.get("description", ""),
                    "status": item["status"],
                    "evidence_refs": list_of_strings(item.get("evidence_refs")),
                    "verification_refs": list_of_strings(item.get("verification_refs")),
                }
                for item in required
            ],
            "evidence_refs": list_of_strings(merged_refs),
            "findings_verified_count": len(verified_findings),
            "findings_cannot_satisfy_flags": True,
            "ctf": {
                "tracked": ctf_obj is not None or bool(flag_objectives),
                "declared_flags": len(flag_objectives),
                "captured_with_proof": len(captured),
                "verified_flag_objectives": len(verified_flag_objectives),
                "consistent": not inconsistent_flags,
                "inconsistencies": inconsistent_flags,
            },
            "generated_at": now_iso(),
        }


def finalize_engagement(engagement_id: str, *, db_path: Any = None) -> dict[str, Any]:
    """Mark the engagement completed only when every required objective verifies."""
    engagement_id = str(engagement_id or "").strip()
    audit = objective_audit(engagement_id, db_path=db_path)
    store = store_for(db_path, create=True)
    # WP5: derive the engagement outcome from recorded facts so no surface can
    # publish a caller-supplied label or a completion claim without proof.
    engagement_outcome: dict[str, Any] = {}
    try:
        from assessment_outcome import (
            collect_engagement_outcome_facts,
            store_engagement_outcome,
        )

        facts = collect_engagement_outcome_facts(engagement_id, db_path=db_path)
        engagement_outcome = store_engagement_outcome(
            engagement_id, facts, db_path=db_path
        )
    except Exception:
        engagement_outcome = {}
    with store.tx() as db:
        now = now_iso()
        if audit["complete"]:
            current = db.one(
                "SELECT status FROM engagements WHERE id = ?", (engagement_id,)
            )
            if current is None:
                return {
                    "completed": False,
                    "audit": audit,
                    "outcome": engagement_outcome,
                    "event_id": "",
                    "reason": "engagement not found",
                }
            if str(current.get("status") or "").lower() == "completed":
                return {
                    "completed": True,
                    "already_completed": True,
                    "audit": audit,
                    "outcome": engagement_outcome,
                    "event_id": "",
                    "reason": "engagement already completed",
                }
            db.execute(
                "UPDATE engagements SET status = ?, completed_at = ?, updated_at = ? WHERE id = ?",
                ("completed", now, now, engagement_id),
            )
            event = emit_event(
                db,
                engagement_id,
                "engagement.completed",
                payload={
                    "audit": {
                        "total": audit["total"],
                        "verified": audit["verified"],
                        "evidence_refs": audit["evidence_refs"][:20],
                    }
                },
            )
            return {
                "completed": True,
                "already_completed": False,
                "audit": audit,
                "outcome": engagement_outcome,
                "event_id": event["id"],
            }
        row = db.one("SELECT status FROM engagements WHERE id = ?", (engagement_id,))
        if row is not None and str(row.get("status") or "").lower() == "completed":
            db.execute(
                "UPDATE engagements SET status = ?, completed_at = NULL, updated_at = ? WHERE id = ?",
                ("in_progress", now, engagement_id),
            )
        event = emit_event(
            db,
            engagement_id,
            "engagement.completion.blocked",
            payload={
                "reason": audit["reason"],
                "unresolved": [item["id"] for item in audit["unresolved"]][:20],
                "inconsistencies": audit.get("ctf", {}).get("inconsistencies", []),
            },
        )
        return {
            "completed": False,
            "audit": audit,
            "outcome": engagement_outcome,
            "event_id": event["id"],
            "reason": audit["reason"],
        }


def record_negative_result(
    engagement_id: str,
    *,
    hypothesis_id: str = "",
    test_performed: str,
    endpoint: str = "",
    auth_state: str = "",
    tool: str = "",
    methodology: str = "",
    response_summary: str = "",
    evidence_ref: str = "",
    reason: str,
    reconsideration_conditions: str = "",
    evidence_fingerprint: str,
    db_path: Any = None,
) -> dict[str, Any]:
    """Store a rejected test with the provenance needed to judge reopening."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        raise ObjectiveError("engagement_id is required")
    if not str(test_performed or "").strip() or not str(reason or "").strip():
        raise ObjectiveError("test_performed and reason are required for a negative result")
    if not str(evidence_fingerprint or "").strip():
        raise ObjectiveError("evidence_fingerprint is required for a negative result")
    row = {
        "id": new_id("neg"),
        "engagement_id": engagement_id,
        "hypothesis_id": str(hypothesis_id or ""),
        "test_performed": str(test_performed)[:2000],
        "endpoint": str(endpoint)[:1000],
        "auth_state": str(auth_state)[:300],
        "tool": str(tool)[:200],
        "methodology": str(methodology)[:500],
        "response_summary": str(response_summary)[:2000],
        "evidence_ref": str(evidence_ref)[:1000],
        "reason": str(reason)[:2000],
        "reconsideration_conditions": str(reconsideration_conditions)[:1000]
        or "Reopen only when new material evidence changes the test's validity.",
        "evidence_fingerprint": str(evidence_fingerprint)[:256],
        "created_at": now_iso(),
    }
    store = store_for(db_path, create=True)
    with store.tx() as db:
        db.insert("negative_results", row)
    return row


def list_negative_results(
    engagement_id: str, *, hypothesis_id: str = "", db_path: Any = None
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return []
    with store.tx() as db:
        if hypothesis_id:
            return db.execute(
                "SELECT * FROM negative_results WHERE engagement_id = ? AND hypothesis_id = ? "
                "ORDER BY created_at",
                (engagement_id, hypothesis_id),
            )
        return db.execute(
            "SELECT * FROM negative_results WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )


def canonical_engagement_state(engagement_id: str, *, db_path: Any = None) -> dict[str, Any]:
    """One authoritative investigation state assembled from the existing stores."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {"available": False, "reason": "engagement_id is required"}
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return {"available": False, "reason": "engagement store not found"}

    with store.tx() as db:
        goal = _load_goal(db, engagement_id)
        objectives = list_objectives(engagement_id, db_path=db_path)
        hypotheses_raw = db.execute(
            "SELECT * FROM hypotheses WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        findings_raw = db.execute(
            "SELECT id, type, title, severity, status, verified, endpoint, source_tool, "
            "evidence, updated_at FROM findings WHERE engagement_id = ? "
            "ORDER BY updated_at DESC LIMIT 300",
            (engagement_id,),
        )
        lifecycle = db.execute(
            "SELECT * FROM subagent_lifecycle WHERE engagement_id = ? ORDER BY started_at",
            (engagement_id,),
        )
        progress = db.execute(
            "SELECT * FROM subagent_progress WHERE engagement_id = ? ORDER BY updated_at",
            (engagement_id,),
        )
        skills = db.execute(
            "SELECT * FROM skill_invocations WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        tools = db.execute(
            "SELECT * FROM tool_invocations WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        replans = db.execute(
            "SELECT * FROM replan_decisions WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        strategy = db.one(
            "SELECT * FROM strategy_state WHERE engagement_id = ?", (engagement_id,)
        )
        activity = db.execute(
            "SELECT id, kind, tool, endpoint, hypothesis_id, outcome_class, response_class, "
            "evidence_ref, material, created_at FROM investigation_activity "
            "WHERE engagement_id = ? ORDER BY created_at DESC LIMIT 300",
            (engagement_id,),
        )
        negative = db.execute(
            "SELECT * FROM negative_results WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        ctf_obj = _ctf_objective_row(db, engagement_id)
        ctf_flags = db.execute(
            "SELECT * FROM ctf_flags WHERE engagement_id = ? ORDER BY flag_id",
            (engagement_id,),
        )
        engagement_target = _engagement_target(db, engagement_id)
        audit = objective_audit(engagement_id, db_path=db_path)

    hypotheses: list[dict[str, Any]] = []
    for row in hypotheses_raw:
        item = dict(row)
        for key, default in (
            ("prerequisites", []),
            ("suggested_tools", []),
        ):
            item[key] = load_json(item.get(key), default)
        hypotheses.append(item)
    active_hypotheses = [
        item
        for item in hypotheses
        if str(item.get("status") or "").upper() not in {"REJECTED", "CONFIRMED", "VERIFIED"}
        and not str(item.get("rejection_rationale") or "").strip()
    ]
    rejected_hypotheses = [
        item
        for item in hypotheses
        if str(item.get("status") or "").upper() == "REJECTED"
        or str(item.get("rejection_rationale") or "").strip()
    ]
    progress_rows: list[dict[str, Any]] = []
    for row in progress:
        item = dict(row)
        for key in (
            "tools_invoked",
            "endpoints_examined",
            "new_evidence",
            "findings",
            "hypotheses_rejected",
        ):
            item[key] = load_json(item.get(key), [])
        progress_rows.append(item)
    skills_loaded = []
    for row in skills:
        item = dict(row)
        for key in ("prerequisites", "mapped_tools", "missing_dependencies", "evidence_refs"):
            item[key] = load_json(item.get(key), [])
        item["loaded"] = bool(item.get("loaded"))
        item["executed"] = bool(item.get("executed"))
        skills_loaded.append(item)
    tool_receipts = []
    for row in tools:
        item = dict(row)
        for key in ("prerequisites", "missing_dependencies", "evidence_refs"):
            item[key] = load_json(item.get(key), [])
        item["selected"] = bool(item.get("selected"))
        item["permitted"] = bool(item.get("permitted"))
        item["started"] = bool(item.get("started"))
        tool_receipts.append(item)
    replan_rows = []
    for row in replans:
        item = dict(row)
        for key, default in (
            ("failed_strategy", {}),
            ("alternatives", []),
            ("selected_strategy", {}),
            ("evidence_refs", []),
        ):
            item[key] = load_json(item.get(key), default)
        replan_rows.append(item)
    strategy_row = dict(strategy) if strategy else {}
    if strategy_row:
        strategy_row["current_strategy"] = load_json(strategy_row.get("current_strategy"), {})

    evidence_refs = list_of_strings(
        [
            *(row.get("evidence_ref") for row in activity if row.get("evidence_ref")),
            *(item.get("evidence_ref") for item in negative if item.get("evidence_ref")),
            *(ref for item in objectives for ref in list_of_strings(item.get("evidence_refs"))),
        ]
    )
    active_subagents = [
        {
            "task_id": row["task_id"],
            "agent": row.get("agent", ""),
            "status": row.get("status", ""),
            "objective": row.get("objective", ""),
            "termination_reason": row.get("termination_reason", ""),
        }
        for row in lifecycle
        if str(row.get("status") or "") in {"running", "replacing"}
    ]
    pending_objectives = [
        item for item in objectives if item["status"] in {"pending", "in_progress", "blocked"}
    ]
    completed_objectives = [item for item in objectives if item["status"] == "verified"]
    return {
        "available": True,
        "engagement_id": engagement_id,
        "generated_at": now_iso(),
        "original_objective": str((goal or {}).get("original_objective") or ""),
        "goal": goal or {},
        "target": str((goal or {}).get("target") or engagement_target or ""),
        "authorization": {
            "scope": list_of_strings((goal or {}).get("scope")),
            "policy": (goal or {}).get("policy") or {},
            "grants_execution": False,
        },
        "required_outcomes": work_contract.outcome_descriptions(goal),
        "objectives": objectives,
        "completed_work": {
            "objectives": [
                {
                    "id": item["id"],
                    "description": item.get("description", ""),
                    "evidence_refs": item.get("evidence_refs", []),
                    "verification_refs": item.get("verification_refs", []),
                }
                for item in completed_objectives
            ],
            "subagents": [
                {
                    "task_id": row["task_id"],
                    "agent": row.get("agent", ""),
                    "status": row.get("status", ""),
                    "objective": row.get("objective", ""),
                }
                for row in lifecycle
                if str(row.get("status") or "") in {"completed"}
            ],
        },
        "pending_work": {
            "objectives": [
                {
                    "id": item["id"],
                    "kind": item["kind"],
                    "description": item.get("description", ""),
                    "status": item["status"],
                    "missing": [],
                }
                for item in pending_objectives
            ],
            "hypotheses": [
                {
                    "id": item.get("id"),
                    "description": item.get("description", ""),
                    "status": item.get("status", ""),
                }
                for item in active_hypotheses
            ],
        },
        "active_hypotheses": active_hypotheses,
        "rejected_hypotheses": rejected_hypotheses,
        "hypotheses": hypotheses,
        "findings": [
            {
                **{key: value for key, value in row.items() if key != "evidence"},
                "verified": bool(row.get("verified")),
                "has_proof": _finding_has_proof(row),
            }
            for row in findings_raw
        ],
        "verification_results": [
            {
                "objective_id": item["id"],
                "verification_refs": item.get("verification_refs", []),
                "status": item["status"],
            }
            for item in objectives
            if item.get("verification_refs")
        ],
        "evidence_references": evidence_refs[:300],
        "investigation_plan": {
            "strategy": strategy_row.get("current_strategy") or {},
            "strategy_key": strategy_row.get("strategy_key", ""),
            "decision_id": strategy_row.get("decision_id", ""),
        },
        "subagent_execution_state": {
            "lifecycle": [dict(row) for row in lifecycle],
            "progress": progress_rows,
            "active": active_subagents,
        },
        "skill_invocations": skills_loaded,
        "tool_invocations": tool_receipts,
        "replanning_decisions": replan_rows,
        "negative_results": negative,
        "resource_budgets": {
            "consecutive_replans": int((strategy_row or {}).get("consecutive_replans") or 0),
            "total_replans": int((strategy_row or {}).get("total_replans") or 0),
            "cooldown_until": (strategy_row or {}).get("cooldown_until", ""),
        },
        "ctf": {
            "objective": (ctf_obj or {}).get("objective", ""),
            "flag_format": (ctf_obj or {}).get("flag_format", ""),
            "flags": [dict(row) for row in ctf_flags],
        },
        "objective_audit": audit,
        "knowledge_learning_state": {
            "loaded_skills": [
                item["skill_id"] for item in skills_loaded if item.get("loaded")
            ],
            "replan_decisions": len(replan_rows),
        },
    }


def get_active_strategy(engagement_id: str, *, db_path: Any = None) -> dict[str, Any]:
    """Return the latest selected replan strategy and its decision state."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {}
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return {}
    with store.tx() as db:
        state = db.one(
            "SELECT * FROM strategy_state WHERE engagement_id = ?", (engagement_id,)
        )
        if not state or not str(state.get("strategy_key") or ""):
            return {}
        decision = None
        if state.get("decision_id"):
            decision = db.one(
                "SELECT * FROM replan_decisions WHERE id = ? AND engagement_id = ?",
                (state["decision_id"], engagement_id),
            )
        strategy = load_json((decision or {}).get("selected_strategy"), {})
        return {
            "strategy": strategy,
            "strategy_key": state.get("strategy_key", ""),
            "decision_id": state.get("decision_id", ""),
            "consecutive_replans": int(state.get("consecutive_replans") or 0),
            "total_replans": int(state.get("total_replans") or 0),
            "cooldown_until": state.get("cooldown_until", ""),
            "outcome": (decision or {}).get("outcome", ""),
        }
