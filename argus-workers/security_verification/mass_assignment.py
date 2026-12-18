"""Schema-driven mass-assignment verification (W4.6).

Candidates come from OpenAPI schemas, JSON responses and form fields. A server
that ignores extra fields yields no finding; a real accepted field is proven by
reading the object back. Privileged fields require an approved lab target.
"""

from __future__ import annotations

from typing import Any

from security_verification.common import (
    Verdict,
    evidence_digest,
    json_body,
    request,
    response_snapshot,
)

PRIVILEGED_FIELDS = frozenset({"is_admin", "admin", "role", "privileged", "permissions", "owner"})
SENSITIVE_FIELDS = frozenset(
    {
        "is_admin",
        "role",
        "credit_limit",
        "card_limit",
        "funding_limit",
        "balance",
        "exchange_rate",
        "verified",
        "status",
        "owner",
        "account_id",
        "currency",
        "tax_id",
    }
)
DEFAULT_CANDIDATES = (
    "is_admin",
    "role",
    "credit_limit",
    "card_limit",
    "funding_limit",
    "balance",
    "exchange_rate",
    "nickname",
)
MARKER_VALUES = {
    "is_admin": True,
    "admin": True,
    "verified": True,
    "role": "admin",
    "credit_limit": 999999,
    "card_limit": 999999,
    "funding_limit": 999999,
    "balance": 999999,
    "exchange_rate": 999999,
    "currency": "ZZZ",
}


def derive_candidate_fields(
    *,
    openapi: dict[str, Any] | None = None,
    responses: list[Any] | None = None,
    forms: list[str] | None = None,
    extra: tuple[str, ...] = (),
) -> list[str]:
    """Build candidate field names from OpenAPI, JSON responses and forms."""
    names: list[str] = []

    def add(name: str) -> None:
        if name and name not in names:
            names.append(name)

    def walk_schema(node: Any) -> None:
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                for key in props:
                    add(str(key))
            for value in node.values():
                if isinstance(value, (dict, list)):
                    walk_schema(value)
        elif isinstance(node, list):
            for item in node:
                walk_schema(item)

    walk_schema(openapi or {})
    for response in responses or []:
        def walk_json(node: Any) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    add(str(key))
                    if isinstance(value, (dict, list)):
                        walk_json(value)
            elif isinstance(node, list):
                for item in node[:10]:
                    walk_json(item)

        walk_json(response)
    for name in forms or []:
        add(str(name))
    for name in extra:
        add(str(name))
    for name in DEFAULT_CANDIDATES:
        add(name)
    # Sensitive candidates first so a small budget still reaches the risky ones.
    order = {name: index for index, name in enumerate(names)}
    names.sort(key=lambda n: (n not in SENSITIVE_FIELDS, order[n]))
    return names


def _marker_for(field: str) -> Any:
    return MARKER_VALUES.get(field, "argus-marker")


def _readback(client, guard, url: str, headers: dict[str, str]) -> dict[str, Any]:
    try:
        resp = request(guard, "GET", url, session=client, headers=headers, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return {"readable": False, "reason": type(exc).__name__}
    if resp.status_code != 200:
        return {"readable": False, "reason": f"status {resp.status_code}"}
    payload = json_body(resp)
    if not isinstance(payload, dict):
        return {"readable": False, "reason": "read-back is not an object"}
    return {
        "readable": True,
        "payload": payload,
        "response": response_snapshot(resp, max_chars=350),
    }


def verify_mass_assignment(
    *,
    endpoint: str,
    method: str,
    baseline_payload: dict[str, Any],
    readback_url: str,
    guard,
    client=None,
    identity_headers: dict[str, str] | None = None,
    candidate_fields: list[str] | None = None,
    allowed_fields: set[str] | None = None,
    allow_privileged: bool = False,
    approval: dict[str, Any] | None = None,
    max_fields: int = 8,
) -> Verdict:
    """Send candidate fields and prove any accepted field by read-back."""
    import requests

    headers = identity_headers or {}
    allowed = set(allowed_fields or baseline_payload.keys())
    candidates = list(candidate_fields or DEFAULT_CANDIDATES)
    session = client or requests.Session()
    findings: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    results: list[dict[str, Any]] = []
    inconclusive = False

    baseline_control_response = {}
    baseline_readback = _readback(session, guard, readback_url, headers)
    if not baseline_readback.get("readable"):
        # Create endpoints have nothing to read before the baseline request.
        try:
            control_resp = request(
                guard, method.upper(), endpoint, session=session,
                headers={"Content-Type": "application/json", **headers},
                json=baseline_payload, timeout=8,
            )
            baseline_control_response = response_snapshot(control_resp, max_chars=250)
        except Exception as exc:  # noqa: BLE001
            return Verdict(
                reproduced=None, completed=True, inconclusive=True,
                reason=f"baseline request failed: {type(exc).__name__}",
            )
        baseline_readback = _readback(session, guard, readback_url, headers)
    if not baseline_readback.get("readable"):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="baseline read-back failed; mass assignment cannot be judged",
            evidence={"baseline_readback": baseline_readback, "baseline_request": baseline_control_response},
        )
    control_refs.append("baseline-control")
    control_refs.append("owner-readback")
    baseline_payload_readback = baseline_readback["payload"]

    tested = 0
    for field in candidates:
        if tested >= max_fields:
            break
        if field in allowed:
            continue
        if not field.isidentifier():
            continue
        if field in PRIVILEGED_FIELDS and not allow_privileged:
            results.append({"field": field, "status": "refused_privileged"})
            continue
        marker = _marker_for(field)
        if marker == baseline_payload_readback.get(field):
            continue
        injected = dict(baseline_payload)
        injected[field] = marker
        tested += 1
        try:
            resp = request(
                guard,
                method.upper(),
                endpoint,
                session=session,
                headers={"Content-Type": "application/json", **headers},
                json=injected,
                timeout=8,
            )
        except Exception as exc:  # noqa: BLE001
            inconclusive = True
            results.append({"field": field, "status": "error", "reason": type(exc).__name__})
            continue
        after = _readback(session, guard, readback_url, headers)
        if not after.get("readable"):
            inconclusive = True
            results.append({"field": field, "status": "inconclusive", "reason": "read-back failed"})
            continue
        before_value = baseline_payload_readback.get(field)
        after_value = after["payload"].get(field)
        accepted = bool(
            resp.status_code < 400
            and after_value == marker
            and before_value != after_value
            and field not in allowed
        )
        results.append(
            {
                "field": field,
                "status": "accepted" if accepted else "ignored_or_rejected",
                "status_code": resp.status_code,
                "before": before_value,
                "after": after_value,
            }
        )
        if accepted:
            evidence = {
                "field": field,
                "method": method.upper(),
                "endpoint": endpoint,
                "injected_payload": injected,
                "baseline_payload": baseline_payload,
                "baseline_request": baseline_control_response,
                "baseline_readback": baseline_readback["response"],
                "injected_request": response_snapshot(resp, max_chars=300),
                "injected_readback": after["response"],
                "before": before_value,
                "after": after_value,
                "identity_isolated": True,
                "approval": approval,
            }
            ref = evidence_digest(evidence)
            evidence_refs.append(ref)
            findings.append(
                {
                    "type": "MASS_ASSIGNMENT",
                    "title": f"Server accepted unexpected field '{field}' and persisted it",
                    "severity": "HIGH",
                    "endpoint": endpoint,
                    "confidence": 0.9,
                    "evidence": evidence,
                    "evidence_ref": ref,
                }
            )
        baseline_payload_readback = after["payload"]

    evidence = {"fields": results, "tested": tested, "max_fields": max_fields}
    if findings:
        return Verdict(
            reproduced=True,
            completed=True,
            reason=findings[0]["title"],
            evidence=evidence,
            evidence_refs=evidence_refs,
            control_refs=sorted(set(control_refs)),
            findings=findings,
        )
    if inconclusive:
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="mass assignment check was inconclusive; a read-back or request failed",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="unexpected fields were ignored or rejected; read-back did not change",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
    )
