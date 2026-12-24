"""Durable WP2 attempt memory and replan requests.

This service stores attempts, blockers and one replan request per failure in the
existing supervision database. It does not run a second planning loop: callers
(commander tick, Blitz, delegation and the free-form swarm) ask their existing
planner for a distinct alternative or a valid blocker, then resolve the request
here. Every failed, timed-out, rejected or inconclusive result gets an attempt
record and a request keyed by objective.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from supervision import contract as work_contract
from supervision.objectives import ObjectiveError, update_objective_status
from supervision.store import (
    env_int,
    load_json,
    new_id,
    now_iso,
    store_for,
)

DEFAULT_ATTEMPT_LIMIT = 10
REPLAN_REQUEST_STATUSES = ("open", "resolved", "blocked", "exhausted", "limit_reached")
REPLAN_DECISIONS = ("alternative", "blocker", "partial", "")
_ATTEMPT_LIMIT_ENV = (
    "ARGUS_ENGAGEMENT_ATTEMPT_LIMIT",
    "ARGUS_MAX_ATTEMPTS_PER_OBJECTIVE",
)
_REPLAN_COLUMNS = (
    "org_id",
    "engagement_id",
    "objective_id",
    "work_item_id",
    "attempt_id",
    "attempt_number",
    "failure_class",
    "source",
    "failed_hypothesis",
    "failed_fingerprint",
    "reason",
    "status",
    "decision",
    "next_work_item_id",
    "alternative_fingerprint",
    "blocker_id",
    "resolution_note",
    "contract_version",
    "created_at",
    "updated_at",
    "resolved_at",
)
_ATTEMPT_COLUMNS = (
    "attempt_id",
    "org_id",
    "engagement_id",
    "objective_id",
    "work_item_id",
    "agent_id",
    "attempt_number",
    "outcome",
    "technique_fingerprint",
    "hypothesis",
    "expected_signal",
    "observed_result",
    "failure_class",
    "evidence_refs",
    "next_work_item_id",
    "blocker_id",
    "replan_request_id",
    "contract_version",
    "created_at",
)
_BLOCKER_COLUMNS = (
    "blocker_id",
    "org_id",
    "engagement_id",
    "objective_id",
    "work_item_id",
    "agent_id",
    "code",
    "summary",
    "observed_evidence",
    "evidence_refs",
    "unblock_condition",
    "attempted_actions",
    "status",
    "resolved_by",
    "contract_version",
    "created_at",
    "resolved_at",
)


class ReplanningError(ValueError):
    """A durable attempt/replan operation violated the WP2 contract."""


def engagement_attempt_limit(override: int | None = None) -> int:
    """Resolve the engagement attempt limit (per objective)."""
    if override is not None:
        try:
            return max(1, int(override))
        except (TypeError, ValueError):
            pass
    for name in _ATTEMPT_LIMIT_ENV:
        if (os.getenv(name) or "").strip():
            return max(1, env_int(name, DEFAULT_ATTEMPT_LIMIT))
    return DEFAULT_ATTEMPT_LIMIT


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _decode_attempt(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    out["technique_fingerprint"] = load_json(
        out.get("technique_fingerprint"), {}
    )
    out["evidence_refs"] = load_json(out.get("evidence_refs"), [])
    try:
        out["attempt_number"] = int(out.get("attempt_number") or 0)
    except (TypeError, ValueError):
        out["attempt_number"] = 0
    return out


def _decode_request(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    try:
        out["attempt_number"] = int(out.get("attempt_number") or 0)
    except (TypeError, ValueError):
        out["attempt_number"] = 0
    return out


def _decode_blocker(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    out["evidence_refs"] = load_json(out.get("evidence_refs"), [])
    out["attempted_actions"] = load_json(out.get("attempted_actions"), [])
    return out


def _fingerprint_dict(approach: Any) -> dict[str, Any]:
    if isinstance(approach, dict):
        payload = dict(approach)
        payload.setdefault("fingerprint", work_contract.approach_fingerprint(payload))
        return payload
    text = str(approach or "").strip()
    if text:
        return {"fingerprint": text}
    return {"fingerprint": work_contract.approach_fingerprint({})}


def _occurrence_attempt_id(
    engagement_id: str,
    objective_id: str,
    work_item_id: str,
    occurrence_key: str,
) -> str:
    material = "|".join(
        [engagement_id, objective_id, work_item_id, str(occurrence_key)]
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    return f"attempt-{digest}"


def _table_exists(db: Any, table_name: str) -> bool:
    try:
        if getattr(db, "backend", "") == "postgres":
            row = db.one(
                "SELECT to_regclass(?) AS name",
                (table_name,),
            )
            return bool(row and row.get("name"))
        row = db.one(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table_name,),
        )
        return bool(row)
    except Exception:
        return False


def objective_settled_by_accepted_work(
    engagement_id: str,
    objective_id: str,
    *,
    exclude_work_item_id: str = "",
    db_path: Any = None,
) -> bool:
    """True when another accepted work item already settles this objective."""
    if not engagement_id or not objective_id:
        return False
    store = store_for(db_path, create=False)
    with store.tx() as db:
        objective = db.one(
            "SELECT status FROM investigation_objectives WHERE id = ? AND engagement_id = ?",
            (objective_id, engagement_id),
        )
        if objective and str(objective.get("status") or "") in {
            "satisfied",
            "verified",
        }:
            return True
        if not _table_exists(db, "coord_tasks"):
            return False
        rows = db.execute(
            "SELECT task_id FROM coord_tasks WHERE engagement_id = ? "
            "AND objective_id = ? AND status = 'ACCEPTED' LIMIT 5",
            (engagement_id, objective_id),
        )
        return any(
            str(row.get("task_id") or "") != str(exclude_work_item_id or "")
            for row in rows
        )


def objective_attempt_count(
    engagement_id: str, objective_id: str, *, db_path: Any = None
) -> int:
    if not engagement_id or not objective_id:
        return 0
    store = store_for(db_path, create=True)
    with store.tx() as db:
        row = db.one(
            "SELECT COUNT(*) AS count FROM work_item_attempts "
            "WHERE engagement_id = ? AND objective_id = ?",
            (engagement_id, objective_id),
        )
        try:
            return int((row or {}).get("count") or 0)
        except (TypeError, ValueError):
            return 0


def _valid_blocker_exists(
    db: Any, engagement_id: str, objective_id: str
) -> bool:
    rows = db.execute(
        "SELECT * FROM work_item_blockers WHERE engagement_id = ? "
        "AND objective_id = ? AND status = 'open' ORDER BY created_at DESC LIMIT 5",
        (engagement_id, objective_id),
    )
    for row in rows:
        blocker = _decode_blocker(row)
        if not blocker:
            continue
        try:
            work_contract.validate_blocker(blocker)
            return True
        except work_contract.ContractViolation:
            continue
    return False


def mark_objective_needs_replan(
    engagement_id: str,
    objective_id: str,
    *,
    work_item_id: str = "",
    reason: str = "",
    db_path: Any = None,
) -> dict[str, Any] | None:
    """Move a real objective to needs_replan unless accepted work settles it."""
    if not engagement_id or not objective_id or objective_id.lower() == "root":
        return None
    if objective_settled_by_accepted_work(
        engagement_id,
        objective_id,
        exclude_work_item_id=work_item_id,
        db_path=db_path,
    ):
        store = store_for(db_path, create=False)
        with store.tx() as db:
            row = db.one(
                "SELECT * FROM investigation_objectives WHERE id = ? AND engagement_id = ?",
                (objective_id, engagement_id),
            )
            return dict(row) if row else None
    try:
        return update_objective_status(
            engagement_id,
            objective_id,
            "needs_replan",
            reason=reason or "work item needs a different approach",
            db_path=db_path,
        )
    except ObjectiveError:
        # The objective may not exist in supervision tables (for example a
        # standalone Blitz phase objective). The durable request still records it.
        return None


def mark_objective_blocked(
    engagement_id: str,
    objective_id: str,
    *,
    reason: str = "",
    db_path: Any = None,
) -> dict[str, Any] | None:
    if not engagement_id or not objective_id or objective_id.lower() == "root":
        return None
    try:
        return update_objective_status(
            engagement_id,
            objective_id,
            "blocked",
            reason=reason or "valid external blocker recorded",
            db_path=db_path,
        )
    except ObjectiveError:
        return None


def create_blocker_record(
    *,
    engagement_id: str,
    objective_id: str,
    work_item_id: str = "",
    agent_id: str = "",
    code: str,
    summary: str,
    observed_evidence: str = "",
    evidence_refs: list[str] | None = None,
    unblock_condition: str,
    attempted_actions: list[Any] | None = None,
    org_id: str = "",
    blocker_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Validate and persist one blocker in work_item_blockers."""
    raw = {
        "engagement_id": engagement_id,
        "objective_id": objective_id,
        "work_item_id": work_item_id,
        "agent_id": agent_id,
        "code": code,
        "summary": summary,
        "observed_evidence": observed_evidence,
        "evidence_refs": list(evidence_refs or []),
        "unblock_condition": unblock_condition,
        "status": "open",
    }
    try:
        blocker = work_contract.validate_blocker(raw)
    except work_contract.ContractViolation as exc:
        raise ReplanningError(
            "invalid blocker record: " + "; ".join(exc.errors)
        ) from exc
    bid = str(blocker_id or "").strip() or new_id("blocker")
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = db.one(
            "SELECT * FROM work_item_blockers WHERE blocker_id = ?", (bid,)
        )
        if existing:
            return _decode_blocker(existing) or {}
        row = {
            "blocker_id": bid,
            "org_id": str(org_id or ""),
            "engagement_id": str(engagement_id),
            "objective_id": str(objective_id or ""),
            "work_item_id": str(work_item_id or ""),
            "agent_id": str(agent_id or blocker.get("agent_id") or ""),
            "code": str(blocker["code"]),
            "summary": str(blocker["summary"]),
            "observed_evidence": str(blocker.get("observed_evidence") or ""),
            "evidence_refs": _json(list(blocker.get("evidence_refs") or [])),
            "unblock_condition": str(blocker["unblock_condition"]),
            "attempted_actions": _json(list(attempted_actions or [])),
            "status": str(blocker.get("status") or "open"),
            "resolved_by": "",
            "contract_version": work_contract.CONTRACT_VERSION,
            "created_at": now_iso(),
            "resolved_at": "",
        }
        db.insert("work_item_blockers", row)
        return _decode_blocker(row) or row


def list_attempts(
    engagement_id: str,
    *,
    objective_id: str | None = None,
    work_item_id: str | None = None,
    db_path: Any = None,
) -> list[dict[str, Any]]:
    if not engagement_id:
        return []
    store = store_for(db_path, create=True)
    with store.tx() as db:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if objective_id:
            clauses.append("objective_id = ?")
            params.append(objective_id)
        if work_item_id:
            clauses.append("work_item_id = ?")
            params.append(work_item_id)
        rows = db.execute(
            "SELECT * FROM work_item_attempts WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at, attempt_number, attempt_id",
            params,
        )
        return [item for item in (_decode_attempt(row) for row in rows) if item]


def list_replan_requests(
    engagement_id: str,
    *,
    objective_id: str | None = None,
    work_item_id: str | None = None,
    status: str | None = None,
    db_path: Any = None,
) -> list[dict[str, Any]]:
    if not engagement_id:
        return []
    store = store_for(db_path, create=True)
    with store.tx() as db:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if objective_id:
            clauses.append("objective_id = ?")
            params.append(objective_id)
        if work_item_id:
            clauses.append("work_item_id = ?")
            params.append(work_item_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        rows = db.execute(
            "SELECT * FROM work_replan_requests WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at, request_id",
            params,
        )
        return [item for item in (_decode_request(row) for row in rows) if item]


def list_blockers(
    engagement_id: str,
    *,
    objective_id: str | None = None,
    work_item_id: str | None = None,
    status: str | None = None,
    db_path: Any = None,
) -> list[dict[str, Any]]:
    if not engagement_id:
        return []
    store = store_for(db_path, create=True)
    with store.tx() as db:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if objective_id:
            clauses.append("objective_id = ?")
            params.append(objective_id)
        if work_item_id:
            clauses.append("work_item_id = ?")
            params.append(work_item_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        rows = db.execute(
            "SELECT * FROM work_item_blockers WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at, blocker_id",
            params,
        )
        return [item for item in (_decode_blocker(row) for row in rows) if item]


def get_replan_request(request_id: str, *, db_path: Any = None) -> dict[str, Any] | None:
    if not request_id:
        return None
    store = store_for(db_path, create=True)
    with store.tx() as db:
        row = db.one(
            "SELECT * FROM work_replan_requests WHERE request_id = ?",
            (str(request_id),),
        )
        return _decode_request(row)


def record_work_item_attempt(
    *,
    engagement_id: str,
    objective_id: str,
    work_item_id: str,
    agent_id: str = "",
    outcome: str = "failed",
    technique_fingerprint: Any = None,
    hypothesis: str = "",
    expected_signal: str = "",
    observed_result: str = "",
    failure_class: str | None = None,
    evidence_refs: list[str] | None = None,
    next_work_item_id: str = "",
    blocker_id: str = "",
    replan_request_id: str = "",
    attempt_id: str = "",
    org_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Validate and persist one durable attempt record."""
    if not engagement_id or not objective_id:
        raise ReplanningError("attempt needs an engagement_id and objective_id")
    if not work_item_id:
        raise ReplanningError("attempt needs a work_item_id")
    failure = str(
        failure_class
        or work_contract.classify_failure(
            outcome, reason=observed_result or hypothesis
        )
    ).lower()
    if failure not in work_contract.FAILURE_CLASSES:
        failure = work_contract.classify_failure(outcome, reason=observed_result)
    if str(outcome or "").lower() in {
        "failed",
        "timeout",
        "rejected",
        "inconclusive",
        "error",
        "stalled",
    } and failure == "none":
        failure = "other"
    refs = [str(ref) for ref in (evidence_refs or []) if str(ref).strip()]
    aid = str(attempt_id or "").strip() or new_id("attempt")
    if not refs:
        refs = [f"attempt:{aid}"]
    fingerprint = _fingerprint_dict(technique_fingerprint)
    raw = {
        "engagement_id": engagement_id,
        "objective_id": objective_id,
        "work_item_id": work_item_id,
        "agent_id": agent_id,
        "attempt_number": 0,
        "outcome": outcome,
        "technique_fingerprint": fingerprint,
        "hypothesis": hypothesis or f"Continue work item {work_item_id}",
        "expected_signal": expected_signal or hypothesis or f"Result for {work_item_id}",
        "observed_result": observed_result or str(outcome or "failed"),
        "failure_class": failure,
        "evidence_refs": refs,
        "next_work_item_id": next_work_item_id,
        "blocker_id": blocker_id,
        "replan_request_id": replan_request_id,
    }
    try:
        validated = work_contract.validate_attempt(raw)
    except work_contract.ContractViolation as exc:
        raise ReplanningError(
            "invalid attempt record: " + "; ".join(exc.errors)
        ) from exc
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = db.one(
            "SELECT * FROM work_item_attempts WHERE attempt_id = ?", (aid,)
        )
        if existing:
            return _decode_attempt(existing) or {}
        count_row = db.one(
            "SELECT COUNT(*) AS count FROM work_item_attempts "
            "WHERE engagement_id = ? AND work_item_id = ?",
            (engagement_id, work_item_id),
        )
        try:
            attempt_number = int((count_row or {}).get("count") or 0) + 1
        except (TypeError, ValueError):
            attempt_number = 1
        row = {
            "attempt_id": aid,
            "org_id": str(org_id or ""),
            "engagement_id": str(engagement_id),
            "objective_id": str(objective_id),
            "work_item_id": str(work_item_id),
            "agent_id": str(agent_id or validated.get("agent_id") or ""),
            "attempt_number": attempt_number,
            "outcome": str(validated["outcome"]),
            "technique_fingerprint": _json(fingerprint),
            "hypothesis": str(validated["hypothesis"]),
            "expected_signal": str(validated["expected_signal"]),
            "observed_result": str(validated["observed_result"]),
            "failure_class": str(validated["failure_class"]),
            "evidence_refs": _json(list(validated.get("evidence_refs") or [])),
            "next_work_item_id": str(validated.get("next_work_item_id") or ""),
            "blocker_id": str(validated.get("blocker_id") or ""),
            "replan_request_id": str(validated.get("replan_request_id") or ""),
            "contract_version": work_contract.CONTRACT_VERSION,
            "created_at": now_iso(),
        }
        db.insert("work_item_attempts", row)
        return _decode_attempt(row) or row


def record_failure_and_replan(
    *,
    engagement_id: str,
    objective_id: str,
    work_item_id: str,
    agent_id: str = "",
    outcome: str = "failed",
    failure_class: str | None = None,
    reason: str = "",
    observed_result: str = "",
    hypothesis: str = "",
    expected_signal: str = "",
    technique_fingerprint: Any = None,
    evidence_refs: list[str] | None = None,
    source: str = "",
    occurrence_key: str = "",
    org_id: str = "",
    attempt_limit: int | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Record one failure attempt and create exactly one durable replan request.

    A repeated occurrence key returns the already-created attempt/request so a
    tick that sees both task.rejected and landed.rejected cannot double-count a
    single failure.
    """
    if not engagement_id or not objective_id:
        raise ReplanningError("replan request needs engagement_id and objective_id")
    if not work_item_id:
        raise ReplanningError("replan request needs work_item_id")
    if str(objective_id).strip().lower() == "root":
        raise ReplanningError("replan request needs a real objective_id, not 'root'")
    occurrence = str(occurrence_key or "").strip()
    attempt_id = (
        _occurrence_attempt_id(engagement_id, objective_id, work_item_id, occurrence)
        if occurrence
        else ""
    )
    fingerprint = _fingerprint_dict(technique_fingerprint)
    failure = str(failure_class or "").strip().lower()
    if not failure:
        failure = work_contract.classify_failure(
            outcome, reason=f"{reason} {observed_result}"
        )
    if failure not in work_contract.FAILURE_CLASSES:
        failure = "other"
    if failure == "none" and str(outcome or "").lower() not in {
        "completed",
        "success",
        "none",
    }:
        failure = "other"
    request_id = new_id("replan")
    store = store_for(db_path, create=True)
    with store.tx() as db:
        if attempt_id:
            existing_attempt = db.one(
                "SELECT * FROM work_item_attempts WHERE attempt_id = ?",
                (attempt_id,),
            )
            if existing_attempt:
                existing_request = db.one(
                    "SELECT * FROM work_replan_requests WHERE engagement_id = ? "
                    "AND objective_id = ? AND attempt_id = ?",
                    (engagement_id, objective_id, attempt_id),
                )
                if existing_request:
                    existing_request_dict = dict(existing_request)
                    existing_attempt_row = _decode_attempt(existing_attempt) or {}
                    objective_row = db.one(
                        "SELECT * FROM investigation_objectives WHERE id = ? AND engagement_id = ?",
                        (objective_id, engagement_id),
                    )
                    return {
                        "attempt": existing_attempt_row,
                        "request": _decode_request(existing_request),
                        "objective": dict(objective_row) if objective_row else None,
                        "limit_reached": str(
                            existing_request_dict.get("status") or ""
                        )
                        == "limit_reached",
                        "created": False,
                    }
        count_row = db.one(
            "SELECT COUNT(*) AS count FROM work_item_attempts "
            "WHERE engagement_id = ? AND work_item_id = ?",
            (engagement_id, work_item_id),
        )
        try:
            attempt_number = int((count_row or {}).get("count") or 0) + 1
        except (TypeError, ValueError):
            attempt_number = 1

    stored_attempt = record_work_item_attempt(
        engagement_id=engagement_id,
        objective_id=objective_id,
        work_item_id=work_item_id,
        agent_id=agent_id,
        outcome=outcome,
        technique_fingerprint=fingerprint,
        hypothesis=hypothesis,
        expected_signal=expected_signal,
        observed_result=observed_result or reason or str(outcome or "failed"),
        failure_class=failure,
        evidence_refs=evidence_refs,
        replan_request_id=request_id,
        attempt_id=attempt_id,
        org_id=org_id,
        db_path=db_path,
    )
    aid = str(stored_attempt.get("attempt_id") or attempt_id)
    request_row = {
        "request_id": request_id,
        "org_id": str(org_id or ""),
        "engagement_id": str(engagement_id),
        "objective_id": str(objective_id),
        "work_item_id": str(work_item_id),
        "attempt_id": aid,
        "attempt_number": int(stored_attempt.get("attempt_number") or attempt_number),
        "failure_class": failure,
        "source": str(source or ""),
        "failed_hypothesis": str(
            stored_attempt.get("hypothesis") or hypothesis or ""
        )[:2000],
        "failed_fingerprint": str(fingerprint.get("fingerprint") or ""),
        "reason": str(reason or observed_result or outcome)[:2000],
        "status": "open",
        "decision": "",
        "next_work_item_id": "",
        "alternative_fingerprint": "",
        "blocker_id": "",
        "resolution_note": "",
        "contract_version": work_contract.CONTRACT_VERSION,
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "resolved_at": "",
    }
    limit_value = engagement_attempt_limit(attempt_limit)
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = db.one(
            "SELECT * FROM work_replan_requests WHERE engagement_id = ? "
            "AND objective_id = ? AND attempt_id = ?",
            (engagement_id, objective_id, aid),
        )
        if existing:
            stored_request = _decode_request(existing) or {}
        else:
            db.insert("work_replan_requests", request_row)
            stored_request = _decode_request(request_row) or request_row
            # Persist the link from attempt to request for new occurrences.
            db.update(
                "work_item_attempts",
                {"replan_request_id": request_id},
                "attempt_id = ?",
                (aid,),
            )
        try:
            total_row = db.one(
                "SELECT COUNT(*) AS count FROM work_item_attempts "
                "WHERE engagement_id = ? AND objective_id = ?",
                (engagement_id, objective_id),
            )
            total_attempts = int((total_row or {}).get("count") or 0)
        except (TypeError, ValueError):
            total_attempts = 1
        limit_reached = total_attempts >= limit_value
        blocker_exists = _valid_blocker_exists(db, engagement_id, objective_id)
    objective_row: dict[str, Any] | None = None
    if limit_reached:
        if blocker_exists:
            objective_row = mark_objective_blocked(
                engagement_id,
                objective_id,
                reason="engagement attempt limit reached with a valid blocker",
                db_path=db_path,
            )
            decision = "blocker"
            new_status = "blocked" if objective_row is not None else "limit_reached"
        else:
            objective_row = _set_objective_limit_partial(
                engagement_id,
                objective_id,
                reason=(
                    f"engagement attempt limit reached ({total_attempts}/{limit_value}) "
                    "without a valid blocker"
                ),
                db_path=db_path,
            )
            decision = "partial"
            new_status = "limit_reached"
        store = store_for(db_path, create=True)
        with store.tx() as db:
            db.update(
                "work_replan_requests",
                {
                    "status": new_status,
                    "decision": decision,
                    "resolution_note": (
                        "attempt limit reached"
                        if not blocker_exists
                        else "attempt limit reached; valid blocker recorded"
                    ),
                    "updated_at": now_iso(),
                    "resolved_at": now_iso(),
                },
                "request_id = ?",
                (stored_request["request_id"],),
            )
            refreshed = db.one(
                "SELECT * FROM work_replan_requests WHERE request_id = ?",
                (stored_request["request_id"],),
            )
        stored_request = _decode_request(refreshed) or stored_request
    else:
        objective_row = mark_objective_needs_replan(
            engagement_id,
            objective_id,
            work_item_id=work_item_id,
            reason=reason or f"{failure} result needs a different approach",
            db_path=db_path,
        )
    return {
        "attempt": stored_attempt,
        "request": stored_request,
        "objective": objective_row,
        "limit_reached": limit_reached,
        "created": True,
    }


def _set_objective_limit_partial(
    engagement_id: str,
    objective_id: str,
    *,
    reason: str,
    db_path: Any = None,
) -> dict[str, Any] | None:
    if not engagement_id or not objective_id or objective_id.lower() == "root":
        return None
    try:
        return update_objective_status(
            engagement_id,
            objective_id,
            "partially_completed",
            reason=reason,
            db_path=db_path,
        )
    except ObjectiveError:
        return None


def resolve_replan_request(
    request_id: str,
    *,
    alternative_work_item_id: str = "",
    alternative_approach: dict[str, Any] | None = None,
    alternative_fingerprint: str = "",
    blocker: dict[str, Any] | None = None,
    resolution_note: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Resolve one durable replan request with an alternative or valid blocker."""
    request = get_replan_request(request_id, db_path=db_path)
    if request is None:
        raise ReplanningError(f"replan request not found: {request_id}")
    status = str(request.get("status") or "").strip().lower()
    if status != "open":
        raise ReplanningError(
            f"replan request {request_id} is not open (status={status or 'unknown'})"
        )
    store = store_for(db_path, create=True)
    with store.tx() as db:
        attempt_row = db.one(
            "SELECT * FROM work_item_attempts WHERE attempt_id = ?",
            (request.get("attempt_id") or "",),
        )
    attempt = _decode_attempt(attempt_row) or {}
    if blocker is not None:
        blocker_payload = dict(blocker)
        blocker_payload.setdefault("engagement_id", request["engagement_id"])
        blocker_payload.setdefault("objective_id", request["objective_id"])
        blocker_payload.setdefault("work_item_id", request["work_item_id"])
        blocker_payload.setdefault("agent_id", attempt.get("agent_id") or "")
        blocker_payload.setdefault("attempted_actions", [attempt.get("technique_fingerprint") or {}])
        created_blocker = create_blocker_record(
            engagement_id=str(blocker_payload["engagement_id"]),
            objective_id=str(blocker_payload["objective_id"]),
            work_item_id=str(blocker_payload.get("work_item_id") or ""),
            agent_id=str(blocker_payload.get("agent_id") or ""),
            code=str(blocker_payload.get("code") or ""),
            summary=str(blocker_payload.get("summary") or ""),
            observed_evidence=str(blocker_payload.get("observed_evidence") or ""),
            evidence_refs=list(blocker_payload.get("evidence_refs") or []),
            unblock_condition=str(blocker_payload.get("unblock_condition") or ""),
            attempted_actions=list(blocker_payload.get("attempted_actions") or []),
            org_id=str(request.get("org_id") or ""),
            blocker_id=str(blocker_payload.get("blocker_id") or ""),
            db_path=db_path,
        )
        blocker_id = str(created_blocker["blocker_id"])
        now = now_iso()
        with store.tx() as db:
            db.update(
                "work_replan_requests",
                {
                    "status": "blocked",
                    "decision": "blocker",
                    "blocker_id": blocker_id,
                    "resolution_note": str(resolution_note or "valid blocker recorded")[:2000],
                    "updated_at": now,
                    "resolved_at": now,
                },
                "request_id = ?",
                (request_id,),
            )
            db.update(
                "work_item_attempts",
                {"blocker_id": blocker_id, "replan_request_id": request_id},
                "attempt_id = ?",
                (str(request.get("attempt_id") or ""),),
            )
            refreshed = db.one(
                "SELECT * FROM work_replan_requests WHERE request_id = ?",
                (request_id,),
            )
        objective = mark_objective_blocked(
            str(request["engagement_id"]),
            str(request["objective_id"]),
            reason=str(resolution_note or "valid blocker recorded"),
            db_path=db_path,
        )
        return {
            "request": _decode_request(refreshed) or {},
            "attempt": {
                **attempt,
                "blocker_id": blocker_id,
                "replan_request_id": request_id,
            },
            "blocker": created_blocker,
            "objective": objective,
        }

    alternative_id = str(alternative_work_item_id or "").strip()
    proposed: dict[str, Any] | None = None
    if isinstance(alternative_approach, dict):
        proposed = dict(alternative_approach)
        if alternative_fingerprint and not proposed.get("fingerprint"):
            proposed["fingerprint"] = alternative_fingerprint
        if not proposed.get("fingerprint"):
            proposed["fingerprint"] = work_contract.approach_fingerprint(proposed)
    elif alternative_fingerprint:
        proposed = {
            "fingerprint": alternative_fingerprint,
            "hypothesis": resolution_note or alternative_work_item_id,
        }
    if not alternative_id and not proposed:
        raise ReplanningError(
            "a replan request needs an alternative work item or a valid blocker"
        )
    if not alternative_id and proposed:
        alternative_id = str(
            proposed.get("work_item_id")
            or proposed.get("next_work_item_id")
            or proposed.get("agent_id")
            or ""
        ).strip()
    if not alternative_id:
        raise ReplanningError("alternative work item needs an id")
    if alternative_id == str(request.get("work_item_id") or ""):
        raise ReplanningError(
            "alternative must be a new work item, not the failed work item"
        )
    if proposed is not None:
        previous = list_attempts(
            request["engagement_id"],
            objective_id=request["objective_id"],
            db_path=db_path,
        )
        failed = next(
            (
                item
                for item in previous
                if str(item.get("attempt_id") or "") == str(request.get("attempt_id") or "")
            ),
            None,
        )
        # Compare techniques, not raw attempt rows. The persisted fingerprint
        # lives inside technique_fingerprint; passing the row itself would hide
        # the failed tool/input/endpoint/auth fields from the shared contract.
        prior_approaches = [
            dict(item.get("technique_fingerprint") or {})
            for item in previous
            if isinstance(item.get("technique_fingerprint"), dict)
        ]
        failed_approach = (
            dict(failed.get("technique_fingerprint") or {})
            if isinstance(failed, dict)
            else None
        )
        try:
            validated = work_contract.validate_alternative_approach(
                proposed,
                prior_approaches,
                failed_attempt=failed_approach,
            )
        except work_contract.ContractViolation as exc:
            raise ReplanningError(
                "alternative rejected: " + "; ".join(exc.errors)
            ) from exc
        alt_fp = str(
            validated.get("fingerprint")
            or alternative_fingerprint
            or work_contract.approach_fingerprint(validated)
        )
        note = str(
            resolution_note
            or (
                "material changes: "
                + ", ".join(validated.get("material_changes") or [])
            )
        )[:2000]
    else:
        failed_fp = str(request.get("failed_fingerprint") or "")
        alt_fp = str(alternative_fingerprint or alternative_id)
        if failed_fp and alt_fp == failed_fp:
            raise ReplanningError(
                "alternative repeats the failed technique fingerprint"
            )
        note = str(resolution_note or "alternative work item created")[:2000]
    now = now_iso()
    with store.tx() as db:
        db.update(
            "work_replan_requests",
            {
                "status": "resolved",
                "decision": "alternative",
                "next_work_item_id": alternative_id,
                "alternative_fingerprint": alt_fp,
                "resolution_note": note,
                "updated_at": now,
                "resolved_at": now,
            },
            "request_id = ?",
            (request_id,),
        )
        db.update(
            "work_item_attempts",
            {
                "next_work_item_id": alternative_id,
                "replan_request_id": request_id,
            },
            "attempt_id = ?",
            (str(request.get("attempt_id") or ""),),
        )
        refreshed = db.one(
            "SELECT * FROM work_replan_requests WHERE request_id = ?",
            (request_id,),
        )
    return {
        "request": _decode_request(refreshed) or {},
        "attempt": {
            **attempt,
            "next_work_item_id": alternative_id,
            "replan_request_id": request_id,
        },
        "objective": None,
    }


def block_request_without_alternative(
    request_id: str,
    *,
    reason: str,
    attempted_actions: list[Any] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Resolve an open request with a valid approaches-exhausted blocker.

    Use this only after the caller has tried its normal alternative candidates.
    A tool crash, timeout or budget stop stays partial and must not use it.
    """
    request = get_replan_request(request_id, db_path=db_path)
    if request is None or str(request.get("status") or "") != "open":
        return {
            "request": request or {},
            "attempt": {},
            "blocker": {},
            "objective": None,
            "resolved": False,
        }
    attempts = list_attempts(
        str(request.get("engagement_id") or ""),
        objective_id=str(request.get("objective_id") or ""),
        db_path=db_path,
    )
    actions = list(attempted_actions or [])
    if not actions:
        actions = [
            dict(item.get("technique_fingerprint") or {})
            for item in attempts
            if isinstance(item.get("technique_fingerprint"), dict)
        ]
    refs = [
        str(ref)
        for item in attempts
        for ref in (item.get("evidence_refs") or [])
        if str(ref).strip()
    ][:5]
    if not refs and request.get("attempt_id"):
        refs = [f"attempt:{request['attempt_id']}"]
    blocker_payload = {
        "engagement_id": str(request.get("engagement_id") or ""),
        "objective_id": str(request.get("objective_id") or ""),
        "work_item_id": str(request.get("work_item_id") or ""),
        "code": "approaches_exhausted",
        "summary": "No viable distinct alternative approach remains",
        "observed_evidence": str(reason or "all alternative candidates were rejected")[
            :2000
        ],
        "evidence_refs": refs,
        "unblock_condition": (
            "A materially different tool, input or payload class, endpoint or "
            "parameter, or auth context becomes available."
        ),
        "attempted_actions": actions,
    }
    resolved = resolve_replan_request(
        request_id,
        blocker=blocker_payload,
        resolution_note=str(reason or "no viable alternative")[:2000],
        db_path=db_path,
    )
    return {**resolved, "resolved": False}


def ensure_replan_request(
    *,
    engagement_id: str,
    objective_id: str,
    work_item_id: str,
    agent_id: str = "",
    outcome: str = "failed",
    failure_class: str | None = None,
    reason: str = "",
    observed_result: str = "",
    hypothesis: str = "",
    expected_signal: str = "",
    technique_fingerprint: Any = None,
    evidence_refs: list[str] | None = None,
    source: str = "",
    occurrence_key: str = "",
    org_id: str = "",
    attempt_limit: int | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Backward-friendly alias with the same durable behaviour."""
    return record_failure_and_replan(
        engagement_id=engagement_id,
        objective_id=objective_id,
        work_item_id=work_item_id,
        agent_id=agent_id,
        outcome=outcome,
        failure_class=failure_class,
        reason=reason,
        observed_result=observed_result,
        hypothesis=hypothesis,
        expected_signal=expected_signal,
        technique_fingerprint=technique_fingerprint,
        evidence_refs=evidence_refs,
        source=source,
        occurrence_key=occurrence_key,
        org_id=org_id,
        attempt_limit=attempt_limit,
        db_path=db_path,
    )


__all__ = [
    "DEFAULT_ATTEMPT_LIMIT",
    "REPLAN_DECISIONS",
    "REPLAN_REQUEST_STATUSES",
    "ReplanningError",
    "block_request_without_alternative",
    "create_blocker_record",
    "engagement_attempt_limit",
    "ensure_replan_request",
    "get_replan_request",
    "list_attempts",
    "list_blockers",
    "list_replan_requests",
    "mark_objective_blocked",
    "mark_objective_needs_replan",
    "objective_attempt_count",
    "objective_settled_by_accepted_work",
    "record_failure_and_replan",
    "record_work_item_attempt",
    "resolve_replan_request",
]
