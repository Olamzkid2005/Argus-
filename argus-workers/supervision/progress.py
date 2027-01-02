"""Progress measurement, stagnation detection, bounded replanning and hypotheses.

The evaluation is deterministic. It reads durable activity/progress state and
classifies stagnation from patterns: no new material evidence for the review
window, repeated identical unsuccessful tests, repeated tool use on one angle,
repeated failed hypothesis attempts, or authentication blockers. Legitimate
waits and recently started long operations are not treated as stagnation.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from supervision.store import (
    StoreUnavailable,
    dump_json,
    emit_event,
    env_float,
    env_int,
    list_of_strings,
    load_json,
    new_id,
    now_iso,
    parse_ts,
    redact_value,
    store_for,
    utc_now,
)

MATERIAL_KINDS = frozenset(
    {
        "evidence",
        "endpoint",
        "asset",
        "relationship",
        "finding",
        "hypothesis_verified",
        "hypothesis_rejected",
        "capability",
        "auth_context",
        "coverage",
        "blocker_resolved",
        "objective_verified",
        "skill_procedure_applied",
        "tool_outcome_new",
    }
)
NON_MATERIAL_KINDS = frozenset(
    {
        "tool_call",
        "tool_started",
        "tool_completed",
        "plan_created",
        "todo_created",
        "hypothesis_created",
        "hypothesis_attempt",
        "hypothesis_reopened",
        "response",
        "blocked",
        "redirect",
        "checkpoint",
        "wait",
        "progress_heartbeat",
        "subagent_status",
    }
)
_UNSUCCESSFUL_OUTCOMES = frozenset(
    {
        "EXECUTION_FAILED",
        "TESTED_AND_NEGATIVE",
        "BLOCKED_BY_DEFENSE",
        "INCONCLUSIVE",
    }
)
_FAILURE_RESPONSE_CLASSES = frozenset(
    {
        "rate_limited_429",
        "auth_401",
        "forbidden_403",
        "not_found_404",
        "server_5xx",
        "timeout",
        "tool_failure",
        "other_error",
    }
)
_HYPOTHESIS_STOP_WORDS = {
    "the", "a", "an", "is", "are", "was", "were", "be", "been", "to", "of",
    "and", "or", "for", "in", "on", "with", "that", "this", "it", "as", "at",
    "by", "from", "may", "might", "could", "should", "would", "can", "will",
    "possible", "possibly", "likely", "check", "test", "verify", "probe",
    "investigate", "look", "into", "whether", "if", "has", "have", "does",
    "do", "not", "no", "allows", "allow", "using", "via",
}
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")


def _resolve_ts(now_ts: Any = None) -> datetime:
    if isinstance(now_ts, datetime):
        return now_ts.astimezone(UTC) if now_ts.tzinfo else now_ts.replace(tzinfo=UTC)
    if isinstance(now_ts, (int, float)):
        return datetime.fromtimestamp(float(now_ts), tz=UTC)
    if isinstance(now_ts, str) and now_ts.strip():
        parsed = parse_ts(now_ts)
        if parsed:
            return parsed
    return utc_now()


def _activity_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["payload"] = load_json(item.get("payload"), {})
    item["material"] = bool(item.get("material"))
    if item.get("status_code") is not None:
        try:
            item["status_code"] = int(item["status_code"])
        except (TypeError, ValueError):
            item["status_code"] = None
    return item


# ── activity ───────────────────────────────────────────────────────────────


def _record_activity_in_session(
    db: Any,
    engagement_id: str,
    kind: str,
    *,
    task_id: str = "",
    agent_id: str = "",
    parent_agent_id: str = "",
    tool: str = "",
    target: str = "",
    endpoint: str = "",
    hypothesis_id: str = "",
    outcome_class: str = "",
    response_class: str = "",
    status_code: int | None = None,
    evidence_ref: str = "",
    signature: str = "",
    material: bool | None = None,
    payload: dict[str, Any] | None = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Insert one activity row using an already open DB session."""
    engagement_id = str(engagement_id or "").strip()
    kind = str(kind or "").strip().lower()
    if not engagement_id or not kind:
        return {"recorded": False, "reason": "engagement_id and kind are required"}
    material_flag = (kind in MATERIAL_KINDS) if material is None else bool(material)
    if kind in NON_MATERIAL_KINDS:
        material_flag = False
    body = dict(payload or {})
    clean_tool = str(tool or "").strip()
    clean_endpoint = str(endpoint or "").strip()
    clean_hypothesis = str(hypothesis_id or "").strip()
    signature_text = str(signature or "").strip()
    if not signature_text and material_flag:
        signature_text = "|".join(
            part
            for part in (
                kind,
                clean_tool,
                clean_endpoint,
                clean_hypothesis,
                str(body.get("signature") or body.get("finding_id") or body.get("objective_id") or ""),
            )
            if part
        )
        signature_text = signature_text[:400]
    if not signature_text and not material_flag:
        signature_text = "|".join(
            part for part in (clean_tool, clean_endpoint, clean_hypothesis) if part
        )[:400]
    at = _resolve_ts(now_ts) if now_ts is not None else utc_now()
    stamp = at.isoformat()
    duplicate = False
    if material_flag:
        existing = db.one(
            "SELECT id FROM investigation_activity WHERE engagement_id = ? AND kind = ? "
            "AND signature = ? AND material = 1 LIMIT 1",
            (engagement_id, kind, signature_text),
        )
        if existing is not None:
            duplicate = True
            material_flag = False
    row = {
        "id": new_id("act"),
        "engagement_id": engagement_id,
        "task_id": str(task_id or ""),
        "agent_id": str(agent_id or ""),
        "parent_agent_id": str(parent_agent_id or ""),
        "kind": kind,
        "tool": clean_tool,
        "target": str(target or ""),
        "endpoint": clean_endpoint,
        "hypothesis_id": clean_hypothesis,
        "outcome_class": str(outcome_class or ""),
        "response_class": str(response_class or ""),
        "status_code": status_code,
        "evidence_ref": str(evidence_ref or ""),
        "signature": signature_text,
        "material": 1 if material_flag else 0,
        "payload": dump_json(
            redact_value({**body, "duplicate": duplicate} if duplicate else body)
        ),
        "created_at": stamp,
        "updated_at": stamp,
    }
    db.insert("investigation_activity", row)
    if material_flag:
        state = db.one(
            "SELECT engagement_id FROM strategy_state WHERE engagement_id = ?",
            (engagement_id,),
        )
        if state is not None:
            db.update(
                "strategy_state",
                {"consecutive_replans": 0, "updated_at": stamp},
                "engagement_id = ?",
                (engagement_id,),
            )
    return _activity_row(row) or {"recorded": True}


def record_activity(
    engagement_id: str,
    kind: str,
    *,
    task_id: str = "",
    agent_id: str = "",
    parent_agent_id: str = "",
    tool: str = "",
    target: str = "",
    endpoint: str = "",
    hypothesis_id: str = "",
    outcome_class: str = "",
    response_class: str = "",
    status_code: int | None = None,
    evidence_ref: str = "",
    signature: str = "",
    material: bool | None = None,
    payload: dict[str, Any] | None = None,
    now_ts: Any = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Record one investigation event; dedupe repeated material signatures.

    A repeated material signature is stored with ``material=False`` so it
    remains inspectable as history but cannot reset stagnation.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id or not str(kind or "").strip():
        return {"recorded": False, "reason": "engagement_id and kind are required"}
    store = store_for(db_path, create=True)
    with store.tx() as db:
        return _record_activity_in_session(
            db,
            engagement_id,
            kind,
            task_id=task_id,
            agent_id=agent_id,
            parent_agent_id=parent_agent_id,
            tool=tool,
            target=target,
            endpoint=endpoint,
            hypothesis_id=hypothesis_id,
            outcome_class=outcome_class,
            response_class=response_class,
            status_code=status_code,
            evidence_ref=evidence_ref,
            signature=signature,
            material=material,
            payload=payload,
            now_ts=now_ts,
        )


def list_activity(
    engagement_id: str,
    *,
    task_id: str = "",
    limit: int = 200,
    db_path: Any = None,
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False, read_only=True)
    except Exception:
        return []
    with store.tx() as db:
        if task_id:
            rows = db.execute(
                "SELECT * FROM investigation_activity WHERE engagement_id = ? AND task_id = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (engagement_id, task_id, int(limit)),
            )
        else:
            rows = db.execute(
                "SELECT * FROM investigation_activity WHERE engagement_id = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (engagement_id, int(limit)),
            )
    return [item for item in (_activity_row(row) for row in rows) if item]


def record_tool_call(
    engagement_id: str,
    tool: str,
    *,
    task_id: str = "",
    agent_id: str = "",
    parent_agent_id: str = "",
    target: str = "",
    endpoint: str = "",
    hypothesis_id: str = "",
    outcome_class: str = "",
    response_class: str = "",
    status_code: int | None = None,
    evidence_ref: str = "",
    error: str = "",
    unsuccessful: bool | None = None,
    signature: str = "",
    payload: dict[str, Any] | None = None,
    now_ts: Any = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Append a non-material tool call that feeds repeated-test detection."""
    sig = str(signature or "").strip() or "|".join(
        part
        for part in (
            str(tool or "").strip(),
            str(endpoint or target or "").strip(),
            str(hypothesis_id or "").strip(),
        )
        if part
    )
    body = dict(payload or {})
    if error:
        body.setdefault("error", str(error)[:1000])
    if unsuccessful is None:
        unsuccessful = (
            str(outcome_class or "").upper() in _UNSUCCESSFUL_OUTCOMES
            or str(response_class or "") in _FAILURE_RESPONSE_CLASSES
        )
    body["unsuccessful"] = bool(unsuccessful)
    if outcome_class:
        body.setdefault("outcome_class", outcome_class)
    return record_activity(
        engagement_id,
        "tool_call",
        task_id=task_id,
        agent_id=agent_id,
        parent_agent_id=parent_agent_id,
        tool=tool,
        target=target,
        endpoint=endpoint,
        hypothesis_id=hypothesis_id,
        outcome_class=outcome_class,
        response_class=response_class,
        status_code=status_code,
        evidence_ref=evidence_ref,
        signature=sig,
        material=False,
        payload=body,
        now_ts=now_ts,
        db_path=db_path,
    )


# ── response classification ────────────────────────────────────────────────


def _provenance_layer(status_code: int | None, headers: Any, body: str) -> str:
    if status_code is None:
        return ""
    try:
        from runtime.response_provenance import classify_response_provenance

        provenance = classify_response_provenance(
            {
                "status_code": status_code,
                "headers": headers if isinstance(headers, dict) else {},
                "body_preview": str(body or "")[:2000],
            }
        )
        if isinstance(provenance, dict):
            return str(provenance.get("layer") or "")
    except Exception:
        pass
    return ""


def classify_response(
    status_code: int | str | None = None,
    *,
    error: str = "",
    timed_out: bool = False,
    tool_failure: bool = False,
    body: str = "",
    headers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a failed or successful test with distinct next consequences."""
    code: int | None = None
    if status_code not in (None, ""):
        try:
            code = int(status_code)
        except (TypeError, ValueError):
            code = None
    error_text = str(error or "").lower()

    def result(
        name: str,
        *,
        consequence: str,
        action: str,
        outcome_class: str,
        retryable: bool = False,
        use_rate_governor: bool = False,
        backoff: bool = False,
        auth_required: bool = False,
        negative_result_allowed: bool = False,
        invalidates_endpoint: bool = False,
        records_blocker: bool = False,
        layer: str = "",
    ) -> dict[str, Any]:
        return {
            "class": name,
            "status_code": code,
            "consequence": consequence,
            "action": action,
            "outcome_class": outcome_class,
            "retryable": retryable,
            "use_rate_governor": use_rate_governor,
            "backoff": backoff,
            "auth_required": auth_required,
            "negative_result_allowed": negative_result_allowed,
            "invalidates_endpoint": invalidates_endpoint,
            "records_blocker": records_blocker,
            "provenance_layer": layer,
        }

    if tool_failure:
        return result(
            "tool_failure",
            consequence=(
                "The tool did not execute. This is not a negative security result. "
                "Fix the missing prerequisite or choose another available tool."
            ),
            action="fix_prerequisite_or_alternate_tool",
            outcome_class="EXECUTION_FAILED",
            records_blocker=True,
        )
    if timed_out or "timeout" in error_text or "timed out" in error_text:
        return result(
            "timeout",
            consequence=(
                "The request timed out. The endpoint is still valid and the test is "
                "inconclusive; retry with a longer timeout or defer it, and keep the "
                "endpoint in scope for other tests."
            ),
            action="retry_with_longer_timeout_or_defer",
            outcome_class="INCONCLUSIVE",
            retryable=True,
            invalidates_endpoint=False,
        )
    if code == 429:
        return result(
            "rate_limited_429",
            consequence=(
                "The target rate-limited this engagement. Activate the shared "
                "engagement rate governor and pause this host; do not send another "
                "burst. Back off, then retry at the governed rate."
            ),
            action="use_shared_rate_governor_and_backoff",
            outcome_class="INCONCLUSIVE",
            retryable=True,
            use_rate_governor=True,
            backoff=True,
            invalidates_endpoint=False,
        )
    if code == 401:
        return result(
            "auth_401",
            consequence=(
                "Authentication failed. This does not show the endpoint lacks the "
                "vulnerability. Refresh or obtain an authorized auth context, or "
                "record an authentication blocker and choose another angle."
            ),
            action="refresh_authorized_auth_context_or_record_blocker",
            outcome_class="INCONCLUSIVE",
            auth_required=True,
            records_blocker=True,
            invalidates_endpoint=False,
        )
    if code == 403:
        layer = _provenance_layer(code, headers, body)
        if layer == "challenge":
            return result(
                "forbidden_403",
                consequence=(
                    "An edge challenge blocked the request before origin evidence. "
                    "Do not treat this as an application authorization verdict; "
                    "change approach or record an edge-defense blocker."
                ),
                action="avoid_edge_challenge_or_change_approach",
                outcome_class="BLOCKED_BY_DEFENSE",
                records_blocker=True,
                invalidates_endpoint=False,
                layer=layer,
            )
        return result(
            "forbidden_403",
            consequence=(
                "Authorization was denied. Do not infer that the endpoint is safe; "
                "test only authorized alternate identities or protected object paths, "
                "or record an authorization blocker."
            ),
            action="test_authorized_identity_or_record_blocker",
            outcome_class="INCONCLUSIVE",
            records_blocker=True,
            invalidates_endpoint=False,
            layer=layer,
        )
    if code == 404:
        return result(
            "not_found_404",
            consequence=(
                "The route was not found or is hidden. This is not a vulnerability "
                "negative. Do not repeat the same request; discover routes from docs "
                "or bundles, or move to another endpoint."
            ),
            action="discover_routes_or_switch_endpoint",
            outcome_class="INCONCLUSIVE",
            retryable=False,
            records_blocker=False,
            invalidates_endpoint=False,
        )
    if code is not None and 500 <= code <= 599:
        layer = _provenance_layer(code, headers, body)
        return result(
            "server_5xx",
            consequence=(
                "The server or an intermediary returned a 5xx error. This is "
                "inconclusive, not a verified vulnerability; check origin provenance, "
                "back off, and retry a bounded number of times."
            ),
            action="backoff_check_provenance_and_retry_bounded",
            outcome_class="INCONCLUSIVE",
            retryable=True,
            backoff=True,
            invalidates_endpoint=False,
            records_blocker=(layer == "challenge"),
            layer=layer,
        )
    if error_text:
        return result(
            "other_error",
            consequence=(
                "The test failed before producing a security verdict. Keep it "
                "inconclusive and inspect the tool output."
            ),
            action="record_inconclusive_and_continue",
            outcome_class="INCONCLUSIVE",
            invalidates_endpoint=False,
        )
    if code is not None and 200 <= code <= 399:
        return result(
            "success",
            consequence="The response succeeded; evaluate it for evidence and findings.",
            action="evaluate_result_for_evidence",
            outcome_class="",
            negative_result_allowed=True,
        )
    return result(
        "success" if code is None else "other",
        consequence="No failure classification applies.",
        action="evaluate_result_for_evidence",
        outcome_class="",
        negative_result_allowed=True,
    )


def apply_response_consequence(
    engagement_id: str,
    classification: dict[str, Any] | None = None,
    *,
    status_code: int | str | None = None,
    error: str = "",
    timed_out: bool = False,
    tool_failure: bool = False,
    target: str = "",
    endpoint: str = "",
    host: str = "",
    tool: str = "",
    task_id: str = "",
    hypothesis_id: str = "",
    base_rps: float | None = None,
    evidence_ref: str = "",
    db_path: Any = None,
    now_ts: Any = None,
) -> dict[str, Any]:
    """Apply the side effects of a response class (for example shared backoff)."""
    info = dict(classification or {})
    if not info.get("class"):
        info = classify_response(
            status_code, error=error, timed_out=timed_out, tool_failure=tool_failure
        )
    resolved_host = str(host or "").strip().lower()
    if not resolved_host:
        parsed = urlparse(str(endpoint or target or ""))
        resolved_host = (parsed.hostname or "").lower()
    backpressure: dict[str, Any] = {}
    if info.get("use_rate_governor") and engagement_id and resolved_host:
        try:
            from runtime.engagement_rate import shared_engagement_budget

            rps = float(base_rps if base_rps is not None else env_float("ARGUS_RATE_BASE_RPS", 10.0))
            budget = shared_engagement_budget()
            effective = budget.record_backpressure(str(engagement_id), resolved_host, rps)
            status = budget.status(str(engagement_id), resolved_host, rps)
            backpressure = {
                "applied": True,
                "engagement_id": str(engagement_id),
                "host": resolved_host,
                "effective_rps": effective,
                "status": status,
            }
        except Exception as exc:  # noqa: BLE001 - keep the failure classified
            backpressure = {"applied": False, "reason": str(exc)[:200]}
    elif info.get("class") == "success" and engagement_id and resolved_host:
        try:
            from runtime.engagement_rate import shared_engagement_budget

            shared_engagement_budget().clear_backpressure(str(engagement_id), resolved_host)
        except Exception:
            pass
    activity_kind = "blocked" if info.get("records_blocker") else "response"
    activity = record_activity(
        engagement_id,
        activity_kind,
        task_id=task_id,
        tool=tool,
        target=target,
        endpoint=endpoint,
        hypothesis_id=hypothesis_id,
        outcome_class=str(info.get("outcome_class") or ""),
        response_class=str(info.get("class") or ""),
        status_code=info.get("status_code"),
        evidence_ref=evidence_ref,
        material=False,
        payload={
            "classification": info,
            "host": resolved_host,
            "backpressure": backpressure,
        },
        now_ts=now_ts,
        db_path=db_path,
    )
    return {
        "classification": info,
        "backpressure": backpressure,
        "activity_id": activity.get("id", ""),
        "recorded": True,
    }


# ── hypotheses ─────────────────────────────────────────────────────────────


def _normalise_hypothesis_text(description: str) -> str:
    text = str(description or "").lower()
    text = text.replace("json web token", "jwt").replace("jwt token", "jwt")
    tokens = [
        token
        for token in _TOKEN_RE.findall(text)
        if token not in _HYPOTHESIS_STOP_WORDS and len(token) > 1
    ]
    return " ".join(tokens)


def _hypothesis_tokens(description: str) -> set[str]:
    return set(_normalise_hypothesis_text(description).split())


def canonical_hypothesis_key(description: str) -> str:
    """Stable key for a hypothesis statement after normalisation."""
    normalized = " ".join(sorted(_hypothesis_tokens(description)))
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"hyp-{digest}"


def _similarity(left: str, right: str) -> float:
    a = _hypothesis_tokens(left)
    b = _hypothesis_tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _hypothesis_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    item["prerequisites"] = load_json(item.get("prerequisites"), [])
    item["suggested_tools"] = load_json(item.get("suggested_tools"), [])
    for json_field in (
        "supporting_evidence_refs",
        "refuting_evidence_refs",
        "supporting_observation_ids",
        "refuting_observation_ids",
        "source_observation_ids",
        "target_entities",
        "supporting_criteria",
        "disconfirming_criteria",
        "objective_ids",
        "finding_ids",
        "supporting_finding_ids",
        "refuting_finding_ids",
    ):
        if json_field in item and isinstance(item.get(json_field), str):
            item[json_field] = load_json(item.get(json_field), [])
    item["attempts"] = int(item.get("attempts") or 0)
    item["hypothesis_id"] = str(item.get("id") or "")
    item.setdefault("hypothesis_ref", str(item.get("canonical_key") or item.get("id") or ""))
    return item


def _valid_uuid(value: Any) -> str | None:
    try:
        return str(uuid.UUID(str(value).strip()))
    except (ValueError, AttributeError, TypeError):
        return None


def _resolve_hypothesis_id(
    engagement_id: str,
    canonical_key: str,
    provided: str,
    *,
    backend: str,
) -> tuple[str, str]:
    """Return (database id, human-readable reference) for a new hypothesis.

    PostgreSQL declares ``hypotheses.id`` as UUID. Never send a prefixed
    string there: keep the readable reference in ``hypothesis_ref``.
    """
    provided = str(provided or "").strip()
    if provided:
        valid = _valid_uuid(provided)
        if valid:
            return valid, canonical_key or valid
        if backend == "postgres":
            stable = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"argus:hypothesis:{engagement_id}:{canonical_key or provided}",
                )
            )
            return stable, provided
        # SQLite keeps the caller-provided text id for backward compatibility
        # with existing local records (for example "hyp-jwt").
        return provided, provided
    return str(uuid.uuid4()), canonical_key


def _find_hypothesis(db: Any, engagement_id: str, identifier: str) -> dict[str, Any] | None:
    """Look up a hypothesis by database id or human-readable reference."""
    return _hypothesis_row(
        db.one(
            "SELECT * FROM hypotheses WHERE engagement_id = ? "
            "AND (id = ? OR hypothesis_ref = ?)",
            (engagement_id, identifier, identifier),
        )
    )


def list_hypotheses(
    engagement_id: str,
    *,
    status: str = "",
    db_path: Any = None,
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return []
    with store.tx() as db:
        rows = db.execute(
            "SELECT * FROM hypotheses WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        result = [item for item in (_hypothesis_row(row) for row in rows) if item]
    if status:
        wanted = status.strip().upper()
        result = [item for item in result if str(item.get("status") or "").upper() == wanted]
    return result


def _find_duplicate(
    db: Any, engagement_id: str, description: str, canonical_key: str
) -> dict[str, Any] | None:
    rows = db.execute(
        "SELECT * FROM hypotheses WHERE engagement_id = ? ORDER BY created_at",
        (engagement_id,),
    )
    best: dict[str, Any] | None = None
    best_score = 0.0
    for raw in rows:
        row = _hypothesis_row(raw)
        if row is None:
            continue
        key = str(row.get("canonical_key") or "").strip() or canonical_hypothesis_key(
            str(row.get("description") or "")
        )
        if key and key == canonical_key:
            return row
        score = _similarity(description, str(row.get("description") or ""))
        if score >= 0.8 and score > best_score:
            best = row
            best_score = score
    return best


def find_hypothesis_duplicate(
    engagement_id: str, description: str, *, db_path: Any = None
) -> dict[str, Any] | None:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id or not str(description or "").strip():
        return None
    key = canonical_hypothesis_key(description)
    store = store_for(db_path, create=True)
    with store.tx() as db:
        return _find_duplicate(db, engagement_id, description, key)


def upsert_hypothesis(
    engagement_id: str,
    description: str,
    *,
    hypothesis_id: str = "",
    status: str = "UNVERIFIED",
    methodology: str = "",
    prerequisites: list[str] | None = None,
    reconsideration_conditions: str = "",
    confidence: float = 0.5,
    suggested_tools: list[str] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    """Insert a hypothesis or return its canonical duplicate.

    A reworded duplicate never creates a second row. If the existing row is
    rejected, the duplicate is returned without reopening it.
    """
    engagement_id = str(engagement_id or "").strip()
    description = " ".join(str(description or "").split())[:2000]
    if not engagement_id or not description:
        return {"created": False, "duplicate": False, "reason": "description required"}
    canonical_key = canonical_hypothesis_key(description)
    store = store_for(db_path, create=True)
    with store.tx() as db:
        duplicate = _find_duplicate(db, engagement_id, description, canonical_key)
        if duplicate is not None:
            return {
                "created": False,
                "duplicate": True,
                "hypothesis_id": duplicate["id"],
                "hypothesis": duplicate,
                "status": duplicate.get("status", ""),
                "rejected": str(duplicate.get("status") or "").upper() == "REJECTED",
                "reason": "canonical duplicate of existing hypothesis",
            }
        hid, hypothesis_ref = _resolve_hypothesis_id(
            engagement_id,
            canonical_key,
            hypothesis_id,
            backend=store.backend,
        )
        now = now_iso()
        row = {
            "id": hid,
            "hypothesis_ref": hypothesis_ref,
            "engagement_id": engagement_id,
            "description": description,
            "root_cause_key": None,
            "source_finding_id": None,
            "confidence": float(confidence),
            "status": str(status or "UNVERIFIED").strip().upper(),
            "verification_steps": "[]",
            "finding_ids": "[]",
            "supporting_finding_ids": "[]",
            "refuting_finding_ids": "[]",
            "suggested_tools": dump_json(list_of_strings(suggested_tools or [])),
            "created_at": now,
            "updated_at": now,
            "canonical_key": canonical_key,
            "methodology": str(methodology or "")[:1000],
            "prerequisites": dump_json(list_of_strings(prerequisites or [])),
            "attempts": 0,
            "rejection_rationale": "",
            "reconsideration_conditions": str(reconsideration_conditions or "")[:1000],
            "rejected_evidence_fingerprint": "",
            "last_tested_at": "",
        }
        db.insert("hypotheses", row)
        _record_activity_in_session(
            db,
            engagement_id,
            "hypothesis_created",
            hypothesis_id=hid,
            material=False,
            signature=f"hyp:{hid}:created",
            payload={"description": description, "methodology": methodology},
        )
        return {
            "created": True,
            "duplicate": False,
            "hypothesis_id": hid,
            "hypothesis": _hypothesis_row(row),
            "status": row["status"],
            "rejected": False,
        }


def record_hypothesis_attempt(
    engagement_id: str,
    hypothesis_id: str,
    *,
    tool: str = "",
    endpoint: str = "",
    result: str = "attempted",
    response_class: str = "",
    evidence_ref: str = "",
    evidence_fingerprint: str = "",
    notes: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    hypothesis_id = str(hypothesis_id or "").strip()
    if not engagement_id or not hypothesis_id:
        return {"recorded": False, "reason": "engagement_id and hypothesis_id are required"}
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _find_hypothesis(db, engagement_id, hypothesis_id)
        if existing is None:
            return {"recorded": False, "reason": "hypothesis not found"}
        resolved_id = str(existing.get("id") or hypothesis_id)
        now = now_iso()
        attempts = int(existing.get("attempts") or 0) + 1
        db.update(
            "hypotheses",
            {"attempts": attempts, "last_tested_at": now, "updated_at": now},
            "id = ?",
            (resolved_id,),
        )
        attempt_row = {
            "id": new_id("hatt"),
            "engagement_id": engagement_id,
            "hypothesis_id": hypothesis_id,
            "tool": str(tool or ""),
            "endpoint": str(endpoint or ""),
            "result": str(result or "attempted")[:200],
            "response_class": str(response_class or ""),
            "evidence_ref": str(evidence_ref or ""),
            "evidence_fingerprint": str(evidence_fingerprint or ""),
            "notes": str(notes or "")[:1000],
            "created_at": now,
        }
        db.insert("hypothesis_attempts", attempt_row)
        _record_activity_in_session(
            db,
            engagement_id,
            "hypothesis_attempt",
            tool=tool,
            endpoint=endpoint,
            hypothesis_id=hypothesis_id,
            response_class=response_class,
            outcome_class="INCONCLUSIVE" if str(result) != "verified" else "",
            evidence_ref=evidence_ref,
            material=False,
            signature=f"{tool}|{endpoint}|{hypothesis_id}",
            payload={
                "result": result,
                "notes": notes,
                "attempts": attempts,
                "unsuccessful": str(result) not in {"verified", "confirmed"},
            },
        )
    return {"recorded": True, "attempt": attempt_row, "attempts": attempts}


def reject_hypothesis(
    engagement_id: str,
    hypothesis_id: str,
    *,
    rationale: str,
    evidence_fingerprint: str,
    evidence_ref: str = "",
    test_performed: str = "",
    endpoint: str = "",
    auth_state: str = "",
    tool: str = "",
    methodology: str = "",
    response_summary: str = "",
    reconsideration_conditions: str = "",
    task_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Reject a hypothesis with the provenance needed to judge reopening."""
    engagement_id = str(engagement_id or "").strip()
    hypothesis_id = str(hypothesis_id or "").strip()
    rationale = " ".join(str(rationale or "").split())[:2000]
    evidence_fingerprint = str(evidence_fingerprint or "").strip()
    if not engagement_id or not hypothesis_id:
        return {"recorded": False, "reason": "engagement_id and hypothesis_id are required"}
    if not rationale or not evidence_fingerprint:
        return {
            "recorded": False,
            "reason": "rationale and evidence_fingerprint are required; unsupported rejection is refused",
        }
    conditions = str(reconsideration_conditions or "").strip() or (
        "Reopen only when new material evidence changes the test's validity."
    )
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _find_hypothesis(db, engagement_id, hypothesis_id)
        if existing is None:
            return {"recorded": False, "reason": "hypothesis not found"}
        resolved_id = str(existing.get("id") or hypothesis_id)
        now = now_iso()
        db.update(
            "hypotheses",
            {
                "status": "REJECTED",
                "rejection_rationale": rationale,
                "reconsideration_conditions": conditions,
                "rejected_evidence_fingerprint": evidence_fingerprint[:256],
                "updated_at": now,
            },
            "id = ?",
            (resolved_id,),
        )
        negative = {
            "id": new_id("neg"),
            "engagement_id": engagement_id,
            "hypothesis_id": hypothesis_id,
            "test_performed": str(test_performed or existing.get("description") or "")[:2000],
            "endpoint": str(endpoint or "")[:1000],
            "auth_state": str(auth_state or "")[:300],
            "tool": str(tool or "")[:200],
            "methodology": str(methodology or existing.get("methodology") or "")[:500],
            "response_summary": str(response_summary or "")[:2000],
            "evidence_ref": str(evidence_ref or "")[:1000],
            "reason": rationale,
            "reconsideration_conditions": conditions[:1000],
            "evidence_fingerprint": evidence_fingerprint[:256],
            "created_at": now,
        }
        db.insert("negative_results", negative)
        db.insert(
            "hypothesis_attempts",
            {
                "id": new_id("hatt"),
                "engagement_id": engagement_id,
                "hypothesis_id": hypothesis_id,
                "tool": str(tool or ""),
                "endpoint": str(endpoint or ""),
                "result": "rejected",
                "response_class": "",
                "evidence_ref": str(evidence_ref or ""),
                "evidence_fingerprint": evidence_fingerprint[:256],
                "notes": rationale,
                "created_at": now,
            },
        )
        db.update(
            "hypotheses",
            {"attempts": int(existing.get("attempts") or 0) + 1, "last_tested_at": now},
            "id = ?",
            (resolved_id,),
        )
        activity = _record_activity_in_session(
            db,
            engagement_id,
            "hypothesis_rejected",
            task_id=task_id,
            tool=tool,
            endpoint=endpoint,
            hypothesis_id=hypothesis_id,
            evidence_ref=evidence_ref,
            signature=f"hyp:{hypothesis_id}:rejected:{evidence_fingerprint[:64]}",
            material=True,
            payload={
                "rationale": rationale,
                "test_performed": test_performed,
                "reconsideration_conditions": conditions,
            },
        )
        event = emit_event(
            db,
            engagement_id,
            "subagent.hypothesis.rejected",
            task_id=task_id,
            payload={
                "hypothesis_id": hypothesis_id,
                "rationale": rationale,
                "negative_result_id": negative["id"],
                "reconsideration_conditions": conditions,
                "evidence_fingerprint": evidence_fingerprint[:64],
            },
            evidence_ref=evidence_ref,
        )
    return {
        "recorded": True,
        "hypothesis_id": hypothesis_id,
        "status": "REJECTED",
        "negative_result": negative,
        "activity_material": bool(activity.get("material")) if isinstance(activity, dict) else True,
        "event_id": event["id"],
    }


def reopen_hypothesis(
    engagement_id: str,
    hypothesis_id: str,
    *,
    new_evidence_fingerprint: str,
    new_evidence_ref: str = "",
    reason: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Reopen a rejected hypothesis only on new material evidence."""
    engagement_id = str(engagement_id or "").strip()
    hypothesis_id = str(hypothesis_id or "").strip()
    fingerprint = str(new_evidence_fingerprint or "").strip()
    if not engagement_id or not hypothesis_id:
        return {"reopened": False, "reason": "engagement_id and hypothesis_id are required"}
    if not fingerprint:
        return {"reopened": False, "reason": "new material evidence fingerprint is required"}
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _find_hypothesis(db, engagement_id, hypothesis_id)
        if existing is None:
            return {"reopened": False, "reason": "hypothesis not found"}
        resolved_id = str(existing.get("id") or hypothesis_id)
        if str(existing.get("status") or "").upper() != "REJECTED":
            return {"reopened": False, "reason": "hypothesis is not rejected"}
        previous = str(existing.get("rejected_evidence_fingerprint") or "")
        if previous and fingerprint == previous:
            return {
                "reopened": False,
                "reason": "the evidence fingerprint matches the rejected evidence; no new material evidence",
            }
        now = now_iso()
        db.update(
            "hypotheses",
            {
                "status": "UNVERIFIED",
                "rejection_rationale": "",
                "rejected_evidence_fingerprint": "",
                "updated_at": now,
            },
            "id = ?",
            (resolved_id,),
        )
        activity = _record_activity_in_session(
            db,
            engagement_id,
            "hypothesis_reopened",
            hypothesis_id=hypothesis_id,
            evidence_ref=new_evidence_ref,
            material=False,
            signature=f"hyp:{hypothesis_id}:reopened:{fingerprint[:64]}",
            payload={
                "reason": reason,
                "new_evidence_fingerprint": fingerprint[:64],
                "previous_rejected_fingerprint": previous[:64],
            },
        )
        event = emit_event(
            db,
            engagement_id,
            "investigation.hypothesis.reopened",
            payload={
                "hypothesis_id": hypothesis_id,
                "reason": reason,
                "new_evidence_ref": new_evidence_ref,
                "new_evidence_fingerprint": fingerprint[:64],
            },
            evidence_ref=new_evidence_ref,
        )
    return {
        "reopened": True,
        "hypothesis_id": hypothesis_id,
        "status": "UNVERIFIED",
        "activity_id": activity.get("id", ""),
        "event_id": event["id"],
    }


# ── hypothesis lifecycle and canonical evidence links ─────────────────────

HYPOTHESIS_LIFECYCLE_STATUSES = (
    "PROPOSED",
    "UNVERIFIED",
    "ACTIVE",
    "TESTING",
    "SUPPORTED",
    "CONFIRMED",
    "REFUTED",
    "REJECTED",
    "INCONCLUSIVE",
    "SUPERSEDED",
)

_HYPOTHESIS_TRANSITIONS: dict[str, frozenset[str]] = {
    "PROPOSED": frozenset({"ACTIVE", "TESTING", "INCONCLUSIVE", "SUPERSEDED"}),
    "UNVERIFIED": frozenset({"PROPOSED", "ACTIVE", "TESTING", "INCONCLUSIVE", "SUPERSEDED", "REJECTED"}),
    "ACTIVE": frozenset({"TESTING", "INCONCLUSIVE", "SUPERSEDED", "PROPOSED"}),
    "TESTING": frozenset({"SUPPORTED", "REFUTED", "INCONCLUSIVE", "ACTIVE", "SUPERSEDED"}),
    "INCONCLUSIVE": frozenset({"ACTIVE", "TESTING", "SUPERSEDED", "REFUTED"}),
    "SUPPORTED": frozenset({"SUPERSEDED", "ACTIVE", "TESTING"}),
    "CONFIRMED": frozenset({"SUPERSEDED"}),
    "REFUTED": frozenset({"SUPERSEDED", "ACTIVE"}),
    "REJECTED": frozenset({"SUPERSEDED", "UNVERIFIED"}),
    "SUPERSEDED": frozenset(),
}

#: Test outcomes that must never be treated as refuting evidence.
NON_REFUTING_OUTCOMES = frozenset(
    {"blocked", "unauthorized", "rate_limited", "tool_failure", "timeout", "error"}
)


def allowed_hypothesis_transition(current: str, new: str) -> bool:
    current_value = str(current or "").strip().upper() or "PROPOSED"
    new_value = str(new or "").strip().upper()
    if new_value not in HYPOTHESIS_LIFECYCLE_STATUSES:
        return False
    if current_value == new_value:
        return True
    return new_value in _HYPOTHESIS_TRANSITIONS.get(current_value, frozenset())


def update_hypothesis_status(
    engagement_id: str,
    hypothesis_id: str,
    status: str,
    *,
    rationale: str = "",
    evidence_ref: str = "",
    task_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Apply one validated lifecycle transition and keep its history."""
    engagement_id = str(engagement_id or "").strip()
    hypothesis_id = str(hypothesis_id or "").strip()
    new_status = str(status or "").strip().upper()
    if not engagement_id or not hypothesis_id:
        return {"updated": False, "reason": "engagement_id and hypothesis_id are required"}
    if new_status not in HYPOTHESIS_LIFECYCLE_STATUSES:
        return {"updated": False, "reason": f"invalid hypothesis status: {status}"}
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _find_hypothesis(db, engagement_id, hypothesis_id)
        if existing is None:
            return {"updated": False, "reason": "hypothesis not found"}
        current = str(existing.get("status") or "PROPOSED").upper()
        if not allowed_hypothesis_transition(current, new_status):
            return {
                "updated": False,
                "reason": f"invalid hypothesis transition {current} -> {new_status}",
                "status": current,
            }
        resolved_id = str(existing.get("id") or hypothesis_id)
        now = now_iso()
        db.update(
            "hypotheses",
            {"status": new_status, "updated_at": now},
            "id = ?",
            (resolved_id,),
        )
        history = {
            "id": new_id("hhist"),
            "engagement_id": engagement_id,
            "hypothesis_id": resolved_id,
            "from_status": current,
            "to_status": new_status,
            "rationale": str(rationale or "")[:2000],
            "evidence_ref": str(evidence_ref or "")[:1000],
            "task_id": str(task_id or ""),
            "created_at": now,
        }
        db.insert("hypothesis_history", history)
        event = emit_event(
            db,
            engagement_id,
            "investigation.hypothesis.status_changed",
            task_id=task_id,
            payload={
                "hypothesis_id": resolved_id,
                "from_status": current,
                "to_status": new_status,
                "rationale": rationale,
            },
            evidence_ref=evidence_ref,
        )
    return {
        "updated": True,
        "hypothesis_id": resolved_id,
        "status": new_status,
        "history_id": history["id"],
        "event_id": event["id"],
    }


def link_hypothesis_evidence(
    engagement_id: str,
    hypothesis_id: str,
    *,
    direction: str,
    evidence_ref: str,
    observation_id: str = "",
    source_tool: str = "",
    endpoint: str = "",
    fingerprint: str = "",
    notes: str = "",
    evidence_engagement_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Persist a canonical supporting or contradicting evidence link.

    Evidence must reference the same engagement. References already stored in
    another engagement are rejected rather than silently linked.
    """
    engagement_id = str(engagement_id or "").strip()
    hypothesis_id = str(hypothesis_id or "").strip()
    clean_direction = str(direction or "").strip().lower()
    evidence_ref = str(evidence_ref or "").strip()
    if not engagement_id or not hypothesis_id or not evidence_ref:
        return {"linked": False, "reason": "engagement_id, hypothesis_id and evidence_ref are required"}
    if clean_direction not in {"supporting", "contradicting"}:
        return {"linked": False, "reason": "direction must be supporting or contradicting"}
    if evidence_engagement_id and str(evidence_engagement_id) != engagement_id:
        return {"linked": False, "reason": "cross-engagement evidence is not allowed"}
    observation_id = str(observation_id or "").strip()
    if evidence_ref.startswith("observation:") and not observation_id:
        observation_id = evidence_ref.split("observation:", 1)[1]
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = _find_hypothesis(db, engagement_id, hypothesis_id)
        if existing is None:
            return {"linked": False, "reason": "hypothesis not found"}
        if observation_id:
            cross = db.one(
                "SELECT engagement_id FROM investigation_observations "
                "WHERE observation_id = ? AND engagement_id <> ? LIMIT 1",
                (observation_id, engagement_id),
            )
            if cross is not None:
                return {
                    "linked": False,
                    "reason": "evidence belongs to a different engagement",
                }
        resolved_id = str(existing.get("id") or hypothesis_id)
        now = now_iso()
        duplicate = db.one(
            "SELECT * FROM hypothesis_evidence WHERE engagement_id = ? "
            "AND hypothesis_id = ? AND direction = ? AND evidence_ref = ?",
            (engagement_id, resolved_id, clean_direction, evidence_ref),
        )
        if duplicate is not None:
            return {"linked": True, "duplicate": True, "evidence": duplicate}
        row = {
            "id": new_id("hev"),
            "engagement_id": engagement_id,
            "hypothesis_id": resolved_id,
            "direction": clean_direction,
            "evidence_ref": evidence_ref[:1000],
            "observation_id": observation_id,
            "source_tool": str(source_tool or "")[:200],
            "endpoint": str(endpoint or "")[:1000],
            "fingerprint": str(fingerprint or "")[:256],
            "notes": str(notes or "")[:2000],
            "created_at": now,
        }
        db.insert("hypothesis_evidence", row)
        field = (
            "supporting_evidence_refs"
            if clean_direction == "supporting"
            else "refuting_evidence_refs"
        )
        refs = list_of_strings(existing.get(field)) if isinstance(existing.get(field), (str, list)) else list(existing.get(field) or [])
        if evidence_ref not in refs:
            refs.append(evidence_ref)
            db.update(
                "hypotheses",
                {field: dump_json(refs), "updated_at": now},
                "id = ?",
                (resolved_id,),
            )
        db.insert(
            "hypothesis_history",
            {
                "id": new_id("hhist"),
                "engagement_id": engagement_id,
                "hypothesis_id": resolved_id,
                "from_status": str(existing.get("status") or ""),
                "to_status": str(existing.get("status") or ""),
                "rationale": f"{clean_direction} evidence linked",
                "evidence_ref": evidence_ref[:1000],
                "task_id": str(existing.get("task_id") or ""),
                "created_at": now,
            },
        )
    return {"linked": True, "duplicate": False, "evidence": row, "hypothesis_id": resolved_id}


def list_hypothesis_evidence(
    engagement_id: str,
    hypothesis_id: str,
    *,
    db_path: Any = None,
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    hypothesis_id = str(hypothesis_id or "").strip()
    if not engagement_id or not hypothesis_id:
        return []
    store = store_for(db_path, create=False)
    with store.tx() as db:
        existing = _find_hypothesis(db, engagement_id, hypothesis_id)
        resolved_id = str((existing or {}).get("id") or hypothesis_id)
        rows = db.execute(
            "SELECT * FROM hypothesis_evidence WHERE engagement_id = ? "
            "AND hypothesis_id = ? ORDER BY created_at",
            (engagement_id, resolved_id),
        )
    return [dict(row) for row in rows]


def apply_hypothesis_test_outcome(
    engagement_id: str,
    hypothesis_id: str,
    *,
    outcome: str,
    evidence_ref: str = "",
    task_id: str = "",
    rationale: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Map one executed test outcome to the lifecycle without over-claiming.

    A blocked, unauthorized, rate-limited or failed tool call is recorded as
    inconclusive and never refutes the hypothesis. A supported outcome is not
    a confirmed finding; verification remains a separate evidence gate.
    """
    clean = str(outcome or "").strip().lower()
    if clean in NON_REFUTING_OUTCOMES:
        return update_hypothesis_status(
            engagement_id,
            hypothesis_id,
            "INCONCLUSIVE",
            rationale=rationale or f"test outcome {clean}: not refuting evidence",
            evidence_ref=evidence_ref,
            task_id=task_id,
            db_path=db_path,
        )
    if clean in {"verified", "supported", "confirmed"}:
        return update_hypothesis_status(
            engagement_id,
            hypothesis_id,
            "SUPPORTED",
            rationale=rationale or "test produced supporting evidence",
            evidence_ref=evidence_ref,
            task_id=task_id,
            db_path=db_path,
        )
    if clean in {"refuted", "rejected", "negative"}:
        if not str(evidence_ref or "").strip():
            return {
                "updated": False,
                "reason": "refutation requires a canonical evidence reference",
            }
        return update_hypothesis_status(
            engagement_id,
            hypothesis_id,
            "REFUTED",
            rationale=rationale or "test produced contradicting evidence",
            evidence_ref=evidence_ref,
            task_id=task_id,
            db_path=db_path,
        )
    return {"updated": False, "reason": f"unknown test outcome: {outcome}"}


# ── stagnation evaluation ──────────────────────────────────────────────────


def stagnation_threshold_seconds(override: float | None = None) -> float:
    if override is not None:
        return max(0.0, float(override))
    return max(
        0.0,
        env_float(
            "ARGUS_SUBAGENT_STAGNATION_SECONDS",
            env_float("ARGUS_STAGNATION_REVIEW_SECONDS", 300.0),
        ),
    )


def evaluate_investigation(
    engagement_id: str,
    *,
    now_ts: Any = None,
    window_seconds: float | None = None,
    stagnation_seconds: float | None = None,
    task_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Measure material progress and return deterministic stagnation evidence."""
    engagement_id = str(engagement_id or "").strip()
    threshold = stagnation_threshold_seconds(stagnation_seconds)
    window = max(
        float(window_seconds) if window_seconds is not None else max(threshold, 300.0),
        1.0,
    )
    now = _resolve_ts(now_ts)
    empty = {
        "detected": False,
        "waiting": False,
        "reasons": [],
        "reason": "",
        "recommended_action": "none",
        "stable_seconds": 0.0,
        "threshold_seconds": threshold,
        "window_seconds": window,
        "activity_count": 0,
        "material_progress_count": 0,
        "last_material_at": "",
        "repeated_signature": "",
        "failed_tools": [],
        "failed_signatures": [],
        "evidence_fingerprint": "",
        "evaluated_at": now.isoformat(),
    }
    if not engagement_id:
        return {**empty, "reason": "engagement_id is required"}
    try:
        store = store_for(db_path, create=False)
    except StoreUnavailable:
        return {**empty, "reason": "engagement store not found"}
    with store.tx() as db:
        if task_id:
            rows = db.execute(
                "SELECT * FROM investigation_activity WHERE engagement_id = ? AND task_id = ? "
                "ORDER BY created_at",
                (engagement_id, task_id),
            )
        else:
            rows = db.execute(
                "SELECT * FROM investigation_activity WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            )
    activities = [item for item in (_activity_row(row) for row in rows) if item]
    if not activities:
        return {**empty, "reason": "no investigation activity recorded yet"}
    cutoff = now - timedelta(seconds=window)
    in_window = [
        item for item in activities if (parse_ts(item.get("created_at")) or now) >= cutoff
    ]
    material_rows = [item for item in activities if item.get("material")]
    last_material = material_rows[-1] if material_rows else None
    last_material_ts = parse_ts(last_material.get("created_at")) if last_material else None
    earliest_ts = parse_ts(activities[0].get("created_at")) or now
    stable_seconds = max(
        0.0, now.timestamp() - (last_material_ts or earliest_ts).timestamp()
    )
    latest = activities[-1]
    waiting = False
    wait_reason = ""
    if latest.get("kind") == "wait":
        expected = parse_ts((latest.get("payload") or {}).get("expected_until"))
        if expected and expected > now:
            waiting = True
            wait_reason = "legitimate wait is in progress"
    if latest.get("kind") == "tool_started":
        started_ts = parse_ts(latest.get("created_at")) or now
        completed = any(
            item.get("kind") == "tool_completed"
            and item.get("signature") == latest.get("signature")
            and (parse_ts(item.get("created_at")) or now) >= started_ts
            for item in activities[activities.index(latest):]
        )
        if not completed and (now - started_ts).total_seconds() < window:
            waiting = True
            wait_reason = "a long-running tool operation is still active"

    after_material = activities[activities.index(last_material) + 1:] if last_material else activities
    reasons: list[str] = []
    repeated_signature = ""
    tool_counts: dict[str, int] = {}
    tool_angle_counts: dict[tuple[str, str], int] = {}
    failed_signatures: list[str] = []
    failed_tools: list[str] = []
    for item in after_material:
        if item.get("kind") != "tool_call":
            continue
        payload = item.get("payload") or {}
        unsuccessful = bool(payload.get("unsuccessful")) or (
            str(item.get("outcome_class") or "").upper() in _UNSUCCESSFUL_OUTCOMES
            or str(item.get("response_class") or "") in _FAILURE_RESPONSE_CLASSES
        )
        if not unsuccessful:
            continue
        sig = str(item.get("signature") or item.get("tool") or "")
        if sig:
            tool_counts[sig] = tool_counts.get(sig, 0) + 1
            if tool_counts[sig] >= 3:
                repeated_signature = sig
            if sig not in failed_signatures:
                failed_signatures.append(sig)
        angle = (str(item.get("tool") or ""), str(item.get("hypothesis_id") or ""))
        if angle[0]:
            tool_angle_counts[angle] = tool_angle_counts.get(angle, 0) + 1
        tool_name = str(item.get("tool") or "").strip()
        if tool_name and tool_name not in failed_tools:
            failed_tools.append(tool_name)
    if repeated_signature:
        count = tool_counts[repeated_signature]
        reasons.append(
            f"repeated identical unsuccessful test {count} times without new evidence "
            f"({repeated_signature})"
        )
    for (tool_name, hypothesis), count in sorted(tool_angle_counts.items()):
        if count >= 4:
            reasons.append(
                f"same tool {tool_name} used {count} times on the same investigation angle"
                + (f" for hypothesis {hypothesis}" if hypothesis else "")
            )
            break
    error_streak = 0
    for item in reversed(after_material):
        if item.get("kind") != "tool_call":
            continue
        is_error = (
            str(item.get("outcome_class") or "").upper() == "EXECUTION_FAILED"
            or str(item.get("response_class") or "") == "tool_failure"
        )
        if is_error:
            error_streak += 1
            if error_streak >= 3:
                reasons.append("three consecutive tool execution failures prevented progress")
                break
        else:
            break
    rejected_counts: dict[str, int] = {}
    attempt_failure_counts: dict[str, int] = {}
    for item in in_window:
        kind = item.get("kind")
        hid = str(item.get("hypothesis_id") or "")
        if kind == "hypothesis_rejected" and hid:
            rejected_counts[hid] = rejected_counts.get(hid, 0) + 1
        if kind == "hypothesis_attempt" and hid:
            payload = item.get("payload") or {}
            if bool(payload.get("unsuccessful")):
                attempt_failure_counts[hid] = attempt_failure_counts.get(hid, 0) + 1
    for hid, count in rejected_counts.items():
        if count >= 2:
            reasons.append(f"hypothesis {hid} was rejected repeatedly without new evidence")
            break
    for hid, count in attempt_failure_counts.items():
        if count >= 3:
            reasons.append(f"hypothesis {hid} failed {count} attempts without new evidence")
            break
    auth_blocked = sum(
        1
        for item in after_material
        if item.get("kind") == "blocked"
        and str(item.get("response_class") or "") in {"auth_401", "forbidden_403"}
    )
    if auth_blocked >= 2:
        reasons.append(
            "authentication or authorization blocked repeated tests; change the auth context or approach"
        )
    if stable_seconds >= threshold and window > 0:
        reasons.append(
            f"no new material progress for {int(stable_seconds)}s across "
            f"{len(in_window)} activity event(s)"
        )

    if waiting:
        reasons = []
    detected = bool(reasons) and not waiting
    latest_material_sig = (
        f"{last_material.get('signature', '')}:{last_material.get('id', '')}"
        if last_material
        else ""
    )
    fingerprint = hashlib.sha256(
        f"{latest_material_sig}:{len(material_rows)}".encode()
    ).hexdigest()[:24]
    return {
        "detected": detected,
        "waiting": waiting,
        "wait_reason": wait_reason,
        "reasons": reasons,
        "reason": "; ".join(reasons),
        "recommended_action": "replan" if detected else ("wait" if waiting else "none"),
        "stable_seconds": round(stable_seconds, 3),
        "threshold_seconds": threshold,
        "window_seconds": window,
        "activity_count": len(in_window),
        "material_progress_count": len(material_rows),
        "last_material_at": last_material.get("created_at", "") if last_material else "",
        "repeated_signature": repeated_signature,
        "failed_tools": failed_tools[:10],
        "failed_signatures": failed_signatures[:10],
        "evidence_fingerprint": fingerprint,
        "evaluated_at": now.isoformat(),
    }


# ── bounded replanning ─────────────────────────────────────────────────────


STRATEGY_LIBRARY: dict[str, list[dict[str, Any]]] = {
    "authentication": [
        {
            "key": "auth_cross_endpoint_matrix",
            "name": "Cross-endpoint authentication matrix",
            "methodology": (
                "Apply the same authentication test across each discovered API "
                "version and endpoint with fresh authorized identities, comparing "
                "status, length and body semantics"
            ),
            "capabilities": ["jwt_analysis", "api_probing", "finding_verification"],
            "expected_evidence": "reproducible authentication bypass proof on a concrete request",
        },
        {
            "key": "auth_session_state_machine",
            "name": "Session flow state-machine review",
            "methodology": (
                "Map login, refresh, exchange and reset transitions as a state "
                "machine and test each transition with a fresh identity and role"
            ),
            "capabilities": ["auth_detection", "api_probing", "security_analysis"],
            "expected_evidence": "a broken session transition with request/response proof",
        },
        {
            "key": "auth_rate_aware_token_edges",
            "name": "Rate-aware token edge testing",
            "methodology": (
                "Respect shared backpressure, then test token parsing edge cases "
                "on a small set of endpoints with a different tool and identity"
            ),
            "capabilities": ["http_probe", "jwt_analysis", "finding_verification"],
            "expected_evidence": "a verified token-handling flaw or a recorded negative result",
        },
    ],
    "access_control": [
        {
            "key": "acl_cross_identity_object_graph",
            "name": "Cross-identity object graph comparison",
            "methodology": (
                "Enumerate accessible object identifiers and compare responses "
                "across two authorized identities to isolate ownership failures"
            ),
            "capabilities": ["api_probing", "finding_verification", "security_analysis"],
            "expected_evidence": "cross-identity object response proof with evidence reference",
        },
        {
            "key": "acl_state_transition_negative_tests",
            "name": "Access-control state transition tests",
            "methodology": (
                "Test forbidden object state transitions and role changes through "
                "the browser or API path that the application uses"
            ),
            "capabilities": ["api_probing", "browser_verification"],
            "expected_evidence": "a forbidden transition that succeeds with proof",
        },
    ],
    "webhook": [
        {
            "key": "webhook_signature_oracle",
            "name": "Webhook signature verification oracle",
            "methodology": (
                "Capture webhook requests with a controlled receiver and test "
                "signature/HMAC verification boundaries with known payloads"
            ),
            "capabilities": ["api_probing", "http_probe"],
            "expected_evidence": "a forged or replayed webhook accepted with request proof",
        },
        {
            "key": "webhook_replay_and_timing",
            "name": "Webhook replay and timing review",
            "methodology": (
                "Test webhook replay windows, idempotency keys and timing "
                "differences on a fresh endpoint"
            ),
            "capabilities": ["http_probe", "finding_verification"],
            "expected_evidence": "replay acceptance proof or a recorded negative result",
        },
    ],
    "api_discovery": [
        {
            "key": "api_route_schema_inventory",
            "name": "Route and schema inventory from documentation",
            "methodology": (
                "Build an endpoint inventory from OpenAPI, docs and exposed "
                "schemas, then test only discovered routes"
            ),
            "capabilities": ["api_docs_analysis", "content_discovery", "api_probing"],
            "expected_evidence": "a complete route inventory and one tested hidden route",
        },
        {
            "key": "api_js_bundle_endpoint_review",
            "name": "Client bundle endpoint review",
            "methodology": (
                "Extract API routes and parameters from client bundles and test "
                "the previously untested routes"
            ),
            "capabilities": ["content_discovery", "http_probe", "source_map_extraction"],
            "expected_evidence": "a discovered route with a tested response",
        },
    ],
    "business_logic": [
        {
            "key": "biz_state_machine_negative_transitions",
            "name": "Business state-machine negative transitions",
            "methodology": (
                "Model business object states and test out-of-order, repeated "
                "and cross-tenant transitions on a concrete object"
            ),
            "capabilities": ["api_probing", "browser_verification"],
            "expected_evidence": "proof that a forbidden state transition succeeds",
        },
        {
            "key": "biz_object_ownership_workflow",
            "name": "Business workflow ownership review",
            "methodology": (
                "Follow the workflow of a business object with two authorized "
                "identities and compare ownership checks at each step"
            ),
            "capabilities": ["api_probing", "finding_verification"],
            "expected_evidence": "cross-identity workflow proof or a negative result",
        },
    ],
    "web": [
        {
            "key": "web_parameter_angle_switch",
            "name": "Parameter and input-angle switch",
            "methodology": (
                "Test a different input location and parameter class on a "
                "previously untested endpoint, using a new verification check"
            ),
            "capabilities": ["http_probe", "sqli_detection", "xss_detection"],
            "expected_evidence": "a verified input-handling finding with proof",
        },
        {
            "key": "web_asset_route_discovery",
            "name": "Asset and route discovery switch",
            "methodology": (
                "Discover previously unseen routes and content with a different "
                "tool, then run a focused test on a new endpoint"
            ),
            "capabilities": ["content_discovery", "web_recon", "template_scanning"],
            "expected_evidence": "new endpoints and at least one tested response",
        },
        {
            "key": "web_verification_proof_focus",
            "name": "Verification proof focus",
            "methodology": (
                "Stop broadening and reproduce one existing lead with a "
                "different verification workflow and evidence capture"
            ),
            "capabilities": ["finding_verification", "browser_verification", "security_analysis"],
            "expected_evidence": "verified proof or a documented negative result for the lead",
        },
    ],
}


def _infer_domain(text: str) -> str:
    lowered = str(text or "").lower()
    rules = [
        ("webhook", ("webhook", "hmac", "callback", "x-hub-signature", "stripe-signature")),
        ("authentication", ("jwt", "token", "login", "oauth", "auth", "401", "session", "key confusion")),
        ("access_control", ("bola", "idor", "ownership", "cross-tenant", "partner id", "access control")),
        ("api_discovery", ("openapi", "swagger", "404", "route", "graphql", "api docs", "endpoint discovery")),
        ("business_logic", ("business logic", "workflow", "export", "payment", "order", "state transition", "redemption")),
        ("web", ("xss", "sqli", "ssrf", "injection", "web", "http")),
    ]
    for domain, needles in rules:
        if any(needle in lowered for needle in needles):
            return domain
    return "web"


def _strategy_from_state(state: dict[str, Any] | None) -> dict[str, Any]:
    if not state:
        return {}
    strategy = state.get("current_strategy")
    return strategy if isinstance(strategy, dict) else {}


def _replan_state(
    db_path: Any,
    engagement_id: str,
    *,
    now: datetime,
    max_consecutive: int,
    cooldown_seconds: float,
    max_total: int,
    trigger_reason: str,
    failed_strategy: dict[str, Any],
    alternatives: list[dict[str, Any]],
    selected_strategy: dict[str, Any],
    decision_id: str,
    hypothesis_id: str = "",
) -> dict[str, Any]:
    store = store_for(db_path, create=True)
    stamp = now.isoformat()
    cooldown_until = (now + timedelta(seconds=max(0.0, cooldown_seconds))).isoformat()
    with store.tx() as db:
        existing = db.one(
            "SELECT * FROM strategy_state WHERE engagement_id = ?", (engagement_id,)
        )
        previous_total = int((existing or {}).get("total_replans") or 0)
        previous_consecutive = int((existing or {}).get("consecutive_replans") or 0)
        db.insert(
            "replan_decisions",
            {
                "id": decision_id,
                "engagement_id": engagement_id,
                "task_id": "",
                "trigger_reason": trigger_reason[:1000],
                "failed_strategy": dump_json(redact_value(failed_strategy)),
                "alternatives": dump_json(redact_value(alternatives)),
                "selected_strategy": dump_json(redact_value(selected_strategy)),
                "outcome": "selected",
                "evidence_refs": dump_json([]),
                "created_at": stamp,
                "updated_at": stamp,
            },
        )
        row = {
            "engagement_id": engagement_id,
            "current_strategy": dump_json(redact_value(selected_strategy)),
            "strategy_key": str(selected_strategy.get("strategy_key") or ""),
            "consecutive_replans": min(previous_consecutive + 1, max(1, max_consecutive)),
            "total_replans": min(previous_total + 1, max(1, max_total)),
            "last_replan_at": stamp,
            "cooldown_until": cooldown_until,
            "last_hypothesis": str(hypothesis_id or ""),
            "decision_id": decision_id,
            "updated_at": stamp,
        }
        db.execute(
            "INSERT INTO strategy_state (engagement_id, current_strategy, strategy_key, "
            "consecutive_replans, total_replans, last_replan_at, cooldown_until, "
            "last_hypothesis, decision_id, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(engagement_id) DO UPDATE SET "
            "current_strategy=excluded.current_strategy, strategy_key=excluded.strategy_key, "
            "consecutive_replans=excluded.consecutive_replans, total_replans=excluded.total_replans, "
            "last_replan_at=excluded.last_replan_at, cooldown_until=excluded.cooldown_until, "
            "last_hypothesis=excluded.last_hypothesis, decision_id=excluded.decision_id, "
            "updated_at=excluded.updated_at",
            (
                row["engagement_id"],
                row["current_strategy"],
                row["strategy_key"],
                row["consecutive_replans"],
                row["total_replans"],
                row["last_replan_at"],
                row["cooldown_until"],
                row["last_hypothesis"],
                row["decision_id"],
                row["updated_at"],
            ),
        )
        emit_event(
            db,
            engagement_id,
            "investigation.strategy.changed",
            payload={
                "decision_id": decision_id,
                "strategy_key": selected_strategy.get("strategy_key", ""),
                "strategy_name": selected_strategy.get("name", ""),
                "hypothesis_id": hypothesis_id,
                "tools": selected_strategy.get("tools", []),
                "skill_id": selected_strategy.get("skill_id", ""),
                "spec_experience_ids": selected_strategy.get("spec_experience_ids", []),
                "trigger_reason": trigger_reason[:500],
                "consecutive_replans": row["consecutive_replans"],
                "total_replans": row["total_replans"],
            },
        )
    return row


def _record_explicit_blocker(
    engagement_id: str,
    *,
    reason: str,
    detail: str,
    alternatives: list[dict[str, Any]],
    trigger_reason: str,
    failed_strategy: dict[str, Any],
    db_path: Any,
    now_ts: Any = None,
) -> dict[str, Any]:
    now = _resolve_ts(now_ts)
    stamp = now.isoformat()
    decision_id = new_id("replan")
    store = store_for(db_path, create=True)
    with store.tx() as db:
        db.insert(
            "replan_decisions",
            {
                "id": decision_id,
                "engagement_id": engagement_id,
                "task_id": "",
                "trigger_reason": f"blocked: {reason}: {trigger_reason}"[:1000],
                "failed_strategy": dump_json(redact_value(failed_strategy)),
                "alternatives": dump_json(redact_value(alternatives)),
                "selected_strategy": dump_json({}),
                "outcome": "blocked",
                "evidence_refs": dump_json([]),
                "created_at": stamp,
                "updated_at": stamp,
            },
        )
        event = emit_event(
            db,
            engagement_id,
            "investigation.blocker.recorded",
            payload={
                "decision_id": decision_id,
                "reason": reason[:1000],
                "detail": detail[:2000],
                "explicit": True,
                "alternatives_considered": len(alternatives),
            },
        )
        emit_event(
            db,
            engagement_id,
            "investigation.replan.blocked",
            payload={
                "decision_id": decision_id,
                "reason": reason[:1000],
                "detail": detail[:2000],
            },
        )
    try:
        from supervision import objectives

        blocker_id = f"{engagement_id}:blocker"
        existing = next(
            (
                item
                for item in objectives.list_objectives(engagement_id, db_path=db_path)
                if item["id"] == blocker_id
            ),
            None,
        )
        description = f"Investigation blocked: {reason}. {detail}"[:2000]
        if existing is None:
            objectives.create_objective(
                engagement_id,
                description,
                objective_id=blocker_id,
                kind="blocker",
                required_outcome="Resolve the blocker or authorize an alternative strategy",
                evidence_requirements=["blocker resolution evidence"],
                metadata={"blocker": True, "required": True},
                db_path=db_path,
            )
            objectives.update_objective_status(
                engagement_id,
                blocker_id,
                "blocked",
                reason=detail[:1000],
                db_path=db_path,
            )
        elif existing["status"] in {"pending", "in_progress"}:
            objectives.update_objective_status(
                engagement_id,
                blocker_id,
                "blocked",
                reason=detail[:1000],
                db_path=db_path,
            )
    except Exception:
        pass
    return {
        "explicit": True,
        "reason": reason,
        "detail": detail,
        "decision_id": decision_id,
        "event_id": event["id"],
        "alternatives_considered": alternatives,
    }


def _emit_replan_started(
    engagement_id: str,
    *,
    trigger_reason: str,
    evaluation: dict[str, Any],
    failed_strategy: dict[str, Any],
    db_path: Any,
    now_ts: Any = None,
) -> str:
    store = store_for(db_path, create=True)
    with store.tx() as db:
        if evaluation.get("detected"):
            emit_event(
                db,
                engagement_id,
                "investigation.stagnation.detected",
                payload={
                    "reasons": evaluation.get("reasons", []),
                    "stable_seconds": evaluation.get("stable_seconds", 0),
                    "threshold_seconds": evaluation.get("threshold_seconds", 0),
                    "repeated_signature": evaluation.get("repeated_signature", ""),
                    "evidence_fingerprint": evaluation.get("evidence_fingerprint", ""),
                },
                created_at=now_iso(_resolve_ts(now_ts)) if now_ts is not None else None,
            )
        event = emit_event(
            db,
            engagement_id,
            "investigation.replan.started",
            payload={
                "trigger_reason": trigger_reason[:1000],
                "evaluation_reasons": evaluation.get("reasons", []),
                "failed_strategy_key": failed_strategy.get("strategy_key", ""),
                "failed_strategy_name": failed_strategy.get("name", ""),
                "evidence_fingerprint": evaluation.get("evidence_fingerprint", ""),
            },
            created_at=now_iso(_resolve_ts(now_ts)) if now_ts is not None else None,
        )
    return event["id"]


def replan_investigation(
    engagement_id: str,
    *,
    objective: str = "",
    target: str = "",
    task_id: str = "",
    now_ts: Any = None,
    force: bool = False,
    max_consecutive: int | None = None,
    cooldown_seconds: float | None = None,
    max_total: int | None = None,
    stagnation_seconds: float | None = None,
    permitted_tools: list[str] | None = None,
    role: str = "",
    availability_fn: Callable[[str], bool] | None = None,
    spec_recall_fn: Callable[..., dict[str, Any]] | None = None,
    db_path: Any = None,
    max_hypothesis_attempts: int | None = None,
    external_stagnation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Detect stagnation and switch to a materially different strategy.

    Replanning is bounded by consecutive/total limits, a cooldown, a
    per-hypothesis attempt budget and tool availability. If no alternative
    remains, an explicit blocker is recorded.
    """
    engagement_id = str(engagement_id or "").strip()
    now = _resolve_ts(now_ts)
    if not engagement_id:
        return {"replanned": False, "reason": "engagement_id is required", "blocker": None}
    max_consecutive = max(
        1,
        int(max_consecutive if max_consecutive is not None else env_int("ARGUS_MAX_CONSECUTIVE_REPLANS", 3)),
    )
    max_total = max(1, int(max_total if max_total is not None else env_int("ARGUS_MAX_REPLANS", 10)))
    cooldown = float(
        cooldown_seconds
        if cooldown_seconds is not None
        else env_float("ARGUS_REPLAN_COOLDOWN_SECONDS", 120.0)
    )
    attempt_budget = max(
        1,
        int(
            max_hypothesis_attempts
            if max_hypothesis_attempts is not None
            else env_int("ARGUS_HYPOTHESIS_ATTEMPT_BUDGET", 5)
        ),
    )

    evaluation = evaluate_investigation(
        engagement_id,
        now_ts=now,
        stagnation_seconds=stagnation_seconds,
        task_id=task_id,
        db_path=db_path,
    )
    if isinstance(external_stagnation, dict) and (
        external_stagnation.get("detected")
        or str(external_stagnation.get("status") or "") == "stagnant"
    ):
        # The brief fingerprint tracker detected stagnation even when the
        # activity ledger has no matching reason yet. Preserve those reasons
        # with the activity evidence so the persisted decision is explainable.
        external_reason = str(external_stagnation.get("reason") or "").strip()
        if external_reason and external_reason not in (evaluation.get("reasons") or []):
            evaluation["reasons"] = [*evaluation.get("reasons", []), external_reason]
            evaluation["reason"] = "; ".join(evaluation["reasons"])
        evaluation["detected"] = True
        evaluation["brief_stagnation"] = {
            "checks": external_stagnation.get("checks"),
            "stable_seconds": external_stagnation.get("stable_seconds"),
            "threshold_seconds": external_stagnation.get("threshold_seconds"),
        }
    if not evaluation.get("detected") and not force:
        try:
            store = store_for(db_path, create=False)
            with store.tx() as db:
                state = db.one(
                    "SELECT * FROM strategy_state WHERE engagement_id = ?", (engagement_id,)
                )
        except Exception:
            state = None
        return {
            "replanned": False,
            "reason": "not_stagnant",
            "evaluation": evaluation,
            "strategy": _strategy_from_state(
                {
                    "current_strategy": load_json((state or {}).get("current_strategy"), {}),
                    "strategy_key": (state or {}).get("strategy_key", ""),
                }
            )
            if state
            else {},
            "blocker": None,
        }

    try:
        from supervision import objectives

        goal = objectives.get_goal(engagement_id, db_path=db_path) or {}
        active_strategy = objectives.get_active_strategy(engagement_id, db_path=db_path)
    except Exception:
        goal = {}
        active_strategy = {}
    objective_text = " ".join(
        str(
            objective
            or goal.get("original_objective")
            or (active_strategy.get("strategy") or {}).get("objective")
            or ""
        ).split()
    )
    target_value = str(target or goal.get("target") or "").strip()

    try:
        store = store_for(db_path, create=True)
        with store.tx() as db:
            state_row = db.one(
                "SELECT * FROM strategy_state WHERE engagement_id = ?", (engagement_id,)
            )
            decision_rows = db.execute(
                "SELECT selected_strategy FROM replan_decisions WHERE engagement_id = ? "
                "AND outcome = 'selected' ORDER BY created_at",
                (engagement_id,),
            )
        state = dict(state_row) if state_row else {}
        used_keys = {
            str(load_json(row.get("selected_strategy"), {}).get("strategy_key") or "")
            for row in decision_rows
        } - {""}
    except Exception:
        state = {}
        used_keys = set()

    failed_strategy = dict(
        _strategy_from_state(
            {"current_strategy": load_json(state.get("current_strategy"), {})}
        )
        or {}
    )
    observed_failed = list_of_strings(evaluation.get("failed_tools") or [])
    if observed_failed and not failed_strategy.get("failed_tools"):
        # Keep the observed unsuccessful tools with the replaced approach so a
        # persisted decision can be learned without re-reading activity.
        failed_strategy["failed_tools"] = observed_failed
    consecutive = int(state.get("consecutive_replans") or 0)
    total = int(state.get("total_replans") or 0)
    cooldown_until = parse_ts(state.get("cooldown_until"))
    if not force and cooldown_until and cooldown_until > now:
        return {
            "replanned": False,
            "reason": "cooldown",
            "retry_after_seconds": round((cooldown_until - now).total_seconds(), 3),
            "evaluation": evaluation,
            "strategy": failed_strategy,
            "blocker": None,
        }

    failed_tool_names = [str(item) for item in evaluation.get("failed_tools") or []][:4]
    trigger_reason = evaluation.get("reason") or (
        "tool failure: " + ", ".join(failed_tool_names)
        if failed_tool_names
        else "forced replan"
    )
    if consecutive >= max_consecutive or total >= max_total:
        reason = "replan budget exhausted"
        detail = (
            f"consecutive replans {consecutive}/{max_consecutive}, "
            f"total replans {total}/{max_total}; an operator decision is required"
        )
        blocker = _record_explicit_blocker(
            engagement_id,
            reason=reason,
            detail=detail,
            alternatives=[],
            trigger_reason=trigger_reason,
            failed_strategy=failed_strategy,
            db_path=db_path,
            now_ts=now,
        )
        return {
            "replanned": False,
            "reason": reason,
            "evaluation": evaluation,
            "strategy": failed_strategy,
            "blocker": blocker,
        }

    _emit_replan_started(
        engagement_id,
        trigger_reason=trigger_reason,
        evaluation=evaluation,
        failed_strategy=failed_strategy,
        db_path=db_path,
        now_ts=now,
    )

    try:
        from supervision.objectives import canonical_engagement_state, list_objectives
        from supervision.progress import list_hypotheses, list_negative_results

        canonical = canonical_engagement_state(engagement_id, db_path=db_path)
        cs_goal = canonical.get("goal") or goal
        if not objective_text:
            objective_text = str(cs_goal.get("original_objective") or "")
        if not target_value:
            target_value = str(cs_goal.get("target") or "")
        all_objectives = list_objectives(engagement_id, db_path=db_path)
        hypotheses = list_hypotheses(engagement_id, db_path=db_path)
        negative_results = list_negative_results(engagement_id, db_path=db_path)
    except Exception:
        all_objectives = []
        hypotheses = []
        negative_results = []
        canonical = {}

    active_hypotheses = [
        item
        for item in hypotheses
        if str(item.get("status") or "").upper() not in {"REJECTED", "CONFIRMED", "VERIFIED"}
        and not str(item.get("rejection_rationale") or "").strip()
        and int(item.get("attempts") or 0) < attempt_budget
    ]
    rejected_hypotheses = [
        item
        for item in hypotheses
        if str(item.get("status") or "").upper() == "REJECTED"
        or str(item.get("rejection_rationale") or "").strip()
    ]
    findings = canonical.get("findings") or []
    evidence_text = " ".join(
        [
            objective_text,
            target_value,
            *(str(item.get("description") or "") for item in active_hypotheses[:8]),
            *(str(item.get("title") or item.get("type") or "") for item in findings[:8]),
            *(str(item.get("methodology") or "") for item in negative_results[-5:]),
        ]
    )
    domain = _infer_domain(evidence_text)
    strategies = list(STRATEGY_LIBRARY.get(domain) or [])
    if domain != "web":
        strategies.extend(STRATEGY_LIBRARY["web"])
    failed_key = str(
        failed_strategy.get("strategy_key") or failed_strategy.get("key") or ""
    )
    failed_tools = list_of_strings(evaluation.get("failed_tools") or [])
    failed_methodologies = list_of_strings(
        [
            str(failed_strategy.get("methodology") or ""),
            *(str(item.get("methodology") or "") for item in negative_results[-8:]),
        ]
    )

    if permitted_tools is None:
        try:
            from supervision.capabilities import permitted_tools_for_engagement

            permitted_tools, _policy = permitted_tools_for_engagement(engagement_id)
        except Exception:
            permitted_tools = []
    spec = None
    try:
        if spec_recall_fn is not None:
            spec = spec_recall_fn(
                engagement_id,
                objective=objective_text or domain,
                target=target_value,
                ctf=bool(canonical.get("ctf", {}).get("flags")),
                db_path=db_path,
            )
        if spec is None:
            from supervision.capabilities import spec_recall_for_engagement

            spec = spec_recall_for_engagement(
                engagement_id,
                objective=objective_text or domain,
                target=target_value,
                ctf=bool(canonical.get("ctf", {}).get("flags")),
                db_path=db_path,
            )
    except Exception as exc:  # noqa: BLE001
        detail = f"spec recall unavailable during replan: {exc}"
        blocker = _record_explicit_blocker(
            engagement_id,
            reason="capability selection unavailable",
            detail=detail,
            alternatives=[],
            trigger_reason=trigger_reason,
            failed_strategy=failed_strategy,
            db_path=db_path,
            now_ts=now,
        )
        return {
            "replanned": False,
            "reason": f"capability selection unavailable: {exc}",
            "evaluation": evaluation,
            "strategy": failed_strategy,
            "blocker": blocker,
        }
    from supervision.capabilities import (
        select_skill_for_investigation,
        select_tools_for_task,
    )

    try:
        spec_ids = [
            str(item.get("experience_id") or "")
            for item in (spec or {}).get("candidates") or []
            if isinstance(item, dict)
            and item.get("applicable")
            and str(item.get("experience_id") or "")
        ]
    except Exception:
        spec_ids = []

    focus = ""
    if objective_text:
        focus = objective_text
    elif active_hypotheses:
        focus = str(active_hypotheses[0].get("description") or "")
    elif target_value:
        focus = target_value

    candidates: list[dict[str, Any]] = []
    viable: list[dict[str, Any]] = []
    for raw in strategies:
        key = str(raw.get("key") or "")
        if not key or key == failed_key:
            continue
        tools_result = select_tools_for_task(
            str(raw.get("methodology") or ""),
            capabilities=list(raw.get("capabilities") or []),
            permitted_tools=permitted_tools,
            failed_tools=failed_tools,
            availability_fn=availability_fn,
            limit=3,
        )
        tool_names = [item["tool"] for item in tools_result.get("selected") or []]
        candidate: dict[str, Any] = {
            "strategy_key": key,
            "name": raw.get("name", ""),
            "methodology": raw.get("methodology", ""),
            "domain": domain,
            "capabilities": list(raw.get("capabilities") or []),
            "expected_evidence": raw.get("expected_evidence", ""),
            "used_before": key in used_keys,
            "viable": False,
            "reason": "",
        }
        if not tool_names:
            candidate["reason"] = "; ".join(tools_result.get("missing_dependencies") or []) or (
                "no permitted available tool"
            )
            candidates.append(candidate)
            continue
        hypothesis_id = ""
        hypothesis_text = ""
        hypothesis_to_create = ""
        if active_hypotheses:
            chosen_h = active_hypotheses[0]
            hypothesis_id = str(chosen_h.get("id") or "")
            hypothesis_text = str(chosen_h.get("description") or "")
        else:
            focus_phrase = focus[:180] if focus else "the current target"
            hypothesis_to_create = (
                f"{raw.get('name', key)}: {raw.get('methodology', '')} "
                f"(focus: {focus_phrase})"
            )
            try:
                duplicate = find_hypothesis_duplicate(
                    engagement_id, hypothesis_to_create, db_path=db_path
                )
            except Exception:
                duplicate = None
            if duplicate is not None:
                if str(duplicate.get("status") or "").upper() == "REJECTED" or str(
                    duplicate.get("rejection_rationale") or ""
                ).strip():
                    candidate["reason"] = (
                        "alternative maps to a rejected hypothesis without new material evidence"
                    )
                    candidates.append(candidate)
                    continue
                hypothesis_id = str(duplicate.get("id") or "")
                hypothesis_text = str(duplicate.get("description") or "")
                hypothesis_to_create = ""
            else:
                hypothesis_text = hypothesis_to_create
        candidate["tools"] = tool_names
        candidate["tool_reasons"] = [
            {"tool": item["tool"], "reason": item.get("reason", "")}
            for item in tools_result.get("selected") or []
        ]
        candidate["hypothesis_id"] = hypothesis_id or "(new)"
        candidate["hypothesis"] = hypothesis_text
        candidate["hypothesis_to_create"] = hypothesis_to_create
        candidate["viable"] = True
        candidates.append(candidate)
        viable.append(candidate)

    viable.sort(key=lambda item: (1 if item.get("used_before") else 0, item["strategy_key"]))
    if not viable:
        reason = "no viable alternative strategy remains"
        details = "; ".join(
            f"{item['strategy_key']}: {item.get('reason') or 'unavailable'}"
            for item in candidates[:6]
        ) or "all alternatives duplicate rejected hypotheses or have no available permitted tool"
        blocker = _record_explicit_blocker(
            engagement_id,
            reason=reason,
            detail=details,
            alternatives=candidates,
            trigger_reason=trigger_reason,
            failed_strategy=failed_strategy,
            db_path=db_path,
            now_ts=now,
        )
        return {
            "replanned": False,
            "reason": reason,
            "detail": details,
            "evaluation": evaluation,
            "strategy": failed_strategy,
            "alternatives": candidates,
            "blocker": blocker,
        }

    chosen = viable[0]
    hypothesis_id = str(chosen.get("hypothesis_id") or "")
    if hypothesis_id == "(new)":
        hypothesis_id = ""
    hypothesis_text = str(chosen.get("hypothesis") or "")
    if chosen.get("hypothesis_to_create"):
        created = upsert_hypothesis(
            engagement_id,
            chosen["hypothesis_to_create"],
            methodology=chosen["methodology"],
            prerequisites=[],
            suggested_tools=chosen["tools"],
            db_path=db_path,
        )
        hypothesis_id = str(created.get("hypothesis_id") or "")
        hypothesis_text = str(
            (created.get("hypothesis") or {}).get("description")
            or chosen["hypothesis_to_create"]
        )
    else:
        existing_h = next(
            (item for item in hypotheses if str(item.get("id") or "") == hypothesis_id), None
        )
        if existing_h and str(existing_h.get("status") or "").upper() == "REJECTED":
            # Defensive: never execute a rejected hypothesis.
            blocker = _record_explicit_blocker(
                engagement_id,
                reason="selected alternative is a rejected hypothesis",
                detail="replan refused to retest a rejected hypothesis without new material evidence",
                alternatives=candidates,
                trigger_reason=trigger_reason,
                failed_strategy=failed_strategy,
                db_path=db_path,
                now_ts=now,
            )
            return {
                "replanned": False,
                "reason": "selected alternative is a rejected hypothesis",
                "evaluation": evaluation,
                "strategy": failed_strategy,
                "blocker": blocker,
            }

    objective_id = ""
    original = next(
        (
            item
            for item in all_objectives
            if item.get("original") and item.get("kind") != "ctf_flag"
        ),
        None,
    )
    if original:
        objective_id = str(original.get("id") or "")

    try:
        skill = select_skill_for_investigation(
            engagement_id,
            objective_text or domain,
            target_value,
            phase="replan",
            domain=domain,
            evidence=[
                *(str(item.get("title") or item.get("type") or "") for item in findings[:8]),
                *[str(item.get("reason") or "") for item in negative_results[-5:]],
            ],
            hypotheses=[
                {"description": hypothesis_text, "id": hypothesis_id},
                *active_hypotheses[:8],
            ],
            failed_methodologies=failed_methodologies,
            exclude_used=True,
            task_id=task_id,
            objective_id=objective_id,
            hypothesis_id=hypothesis_id,
            permitted_tools=permitted_tools,
            role=role,
            availability_fn=availability_fn,
            db_path=db_path,
        )
    except Exception as exc:  # noqa: BLE001
        skill = {
            "loaded": False,
            "skill_id": "",
            "reason": f"skill selection unavailable: {exc}"[:200],
            "mapped_tools": [],
            "missing_dependencies": [],
        }

    selected_strategy: dict[str, Any] = {
        "strategy_key": chosen["strategy_key"],
        "name": chosen["name"],
        "domain": domain,
        "methodology": chosen["methodology"],
        "capabilities": chosen["capabilities"],
        "expected_evidence": chosen["expected_evidence"],
        "hypothesis": hypothesis_text,
        "hypothesis_id": hypothesis_id,
        "tools": chosen["tools"],
        "tool_reasons": chosen.get("tool_reasons", []),
        "skill_id": str(skill.get("skill_id") or ""),
        "skill_name": str(skill.get("skill_name") or ""),
        "skill_loaded": bool(skill.get("loaded")),
        "skill_missing_dependencies": list(skill.get("missing_dependencies") or []),
        "spec_experience_ids": spec_ids,
        "objective": objective_text,
        "target": target_value,
        "selected_at": now.isoformat(),
        "strategy_fingerprint": hashlib.sha256(
            f"{chosen['strategy_key']}:{hypothesis_id}:{','.join(chosen['tools'])}".encode()
        ).hexdigest()[:24],
    }
    decision_id = new_id("replan")
    _replan_state(
        db_path,
        engagement_id,
        now=now,
        max_consecutive=max_consecutive,
        cooldown_seconds=cooldown,
        max_total=max_total,
        trigger_reason=trigger_reason,
        failed_strategy=failed_strategy,
        alternatives=candidates,
        selected_strategy=selected_strategy,
        decision_id=decision_id,
        hypothesis_id=hypothesis_id,
    )

    try:
        from supervision.capabilities import record_tool_selection

        for item in chosen.get("tool_reasons") or []:
            record_tool_selection(
                engagement_id,
                item["tool"],
                reason=f"{chosen['strategy_key']}: {item.get('reason', '')}",
                task_id=task_id,
                objective_id=objective_id,
                hypothesis_id=hypothesis_id,
                db_path=db_path,
            )
    except Exception:
        pass

    todos = [
        f"Strategy change: {chosen['name']} — {chosen['methodology']}",
        f"Test hypothesis {hypothesis_id}: {hypothesis_text}"[:180],
        (
            f"Use tool(s) {', '.join(chosen['tools'])} for {chosen['strategy_key']}; "
            f"expected evidence: {chosen['expected_evidence']}"
        )[:180],
    ]
    if skill.get("loaded"):
        todos.append(
            f"Apply loaded skill {skill.get('skill_id')}: {skill.get('selection_reason') or skill.get('reason')}"[:180]
        )
    elif skill.get("skill_id"):
        todos.append(
            f"Skill {skill.get('skill_id')} unavailable or missing a prerequisite: "
            f"{'; '.join(skill.get('missing_dependencies') or []) or skill.get('reason', '')}"[:180]
        )

    return {
        "replanned": True,
        "reason": "strategy switched",
        "decision_id": decision_id,
        "trigger_reason": trigger_reason,
        "evaluation": evaluation,
        "domain": domain,
        "failed_strategy": failed_strategy,
        "alternatives": candidates,
        "selected_strategy": selected_strategy,
        "strategy": selected_strategy,
        "hypothesis_id": hypothesis_id,
        "hypothesis": hypothesis_text,
        "skill": skill,
        "tools": chosen["tools"],
        "spec": spec,
        "spec_experience_ids": spec_ids,
        "negative_results_considered": [
            {
                "id": item.get("id"),
                "hypothesis_id": item.get("hypothesis_id"),
                "reason": item.get("reason"),
                "reconsideration_conditions": item.get("reconsideration_conditions"),
            }
            for item in negative_results[-10:]
        ],
        "rejected_hypotheses_considered": [item.get("id") for item in rejected_hypotheses],
        "todos": todos,
        "blocker": None,
    }


def record_replan_outcome(
    engagement_id: str,
    decision_id: str,
    outcome: str,
    *,
    evidence_refs: list[str] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    decision_id = str(decision_id or "").strip()
    if not engagement_id or not decision_id:
        return {"recorded": False, "reason": "engagement_id and decision_id are required"}
    store = store_for(db_path, create=True)
    with store.tx() as db:
        row = db.one(
            "SELECT * FROM replan_decisions WHERE id = ? AND engagement_id = ?",
            (decision_id, engagement_id),
        )
        if row is None:
            return {"recorded": False, "reason": "replan decision not found"}
        now = now_iso()
        refs = list_of_strings([*load_json(row.get("evidence_refs"), []), *(evidence_refs or [])])
        db.update(
            "replan_decisions",
            {"outcome": str(outcome or "")[:500], "evidence_refs": dump_json(refs), "updated_at": now},
            "id = ?",
            (decision_id,),
        )
        if str(outcome or "") in {"material_progress", "success", "succeeded"}:
            state = db.one(
                "SELECT engagement_id FROM strategy_state WHERE engagement_id = ?",
                (engagement_id,),
            )
            if state is not None:
                db.update(
                    "strategy_state",
                    {"consecutive_replans": 0, "updated_at": now},
                    "engagement_id = ?",
                    (engagement_id,),
                )
        return {
            "recorded": True,
            "decision_id": decision_id,
            "outcome": outcome,
            "evidence_refs": refs,
        }


def list_replan_decisions(
    engagement_id: str, *, limit: int = 20, db_path: Any = None
) -> list[dict[str, Any]]:
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False, read_only=True)
    except Exception:
        return []
    with store.tx() as db:
        rows = db.execute(
            "SELECT * FROM replan_decisions WHERE engagement_id = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (engagement_id, int(limit)),
        )
    result = []
    for row in rows:
        item = dict(row)
        for key, default in (
            ("failed_strategy", {}),
            ("alternatives", []),
            ("selected_strategy", {}),
            ("evidence_refs", []),
        ):
            item[key] = load_json(item.get(key), default)
        result.append(item)
    return result


LEARNED_REPLAN_EVENT = "investigation.replan.learned"


def learned_replan_decision_ids(
    engagement_id: str, *, limit: int = 500, db_path: Any = None
) -> set[str]:
    """Decision ids already handed to the SPEC learner from this engagement."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return set()
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return set()
    try:
        with store.tx() as db:
            rows = db.execute(
                "SELECT payload FROM supervision_events "
                "WHERE engagement_id = ? AND event_type = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (engagement_id, LEARNED_REPLAN_EVENT, int(limit)),
            )
    except Exception:
        return set()
    ids: set[str] = set()
    for row in rows:
        payload = load_json(row.get("payload"), {})
        decision_id = str(payload.get("decision_id") or "").strip()
        if decision_id:
            ids.add(decision_id)
    return ids


def mark_replan_decision_learned(
    engagement_id: str,
    decision_id: str,
    *,
    relation: str = "",
    reason: str = "",
    db_path: Any = None,
) -> bool:
    """Record that one replan decision was accepted by the SPEC learner."""
    engagement_id = str(engagement_id or "").strip()
    decision_id = str(decision_id or "").strip()
    if not engagement_id or not decision_id:
        return False
    try:
        store = store_for(db_path, create=True)
        with store.tx() as db:
            emit_event(
                db,
                engagement_id,
                LEARNED_REPLAN_EVENT,
                payload={
                    "decision_id": decision_id,
                    "relation": str(relation or "")[:80],
                    "reason": str(reason or "")[:300],
                },
            )
        return True
    except Exception:
        return False


def get_strategy_status(engagement_id: str, *, db_path: Any = None) -> dict[str, Any]:
    """Current strategy plus the latest decision, including a blocked decision."""
    try:
        from supervision.objectives import get_active_strategy

        active = get_active_strategy(engagement_id, db_path=db_path)
    except Exception:
        active = {}
    decisions = list_replan_decisions(engagement_id, limit=1, db_path=db_path)
    latest = decisions[0] if decisions else None
    blocked = latest if latest and latest.get("outcome") == "blocked" else None
    return {
        "active": active,
        "latest_decision": latest,
        "blocker": (
            {
                "decision_id": latest.get("id"),
                "reason": latest.get("trigger_reason"),
                "explicit": True,
            }
            if blocked
            else None
        ),
    }
