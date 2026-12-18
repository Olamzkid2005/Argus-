"""Unified BOLA/BOPLA cross-account verification engine (W2.3).

The engine works from the engagement object map and real identity sessions.
A finding is only produced when the owner's own request returns the object, the
other identity's request is accepted, and the response content is confirmed to
be the owner's data (not unrelated public content). Controls required by the
contract — anonymous denial, owner access, wrong-password rejection — are
captured with the finding. GET and PUT are the only methods used by default;
there is no auto-delete.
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
from security_verification.object_map import MappedObject, ObjectMap

DEFAULT_METHODS = ("GET", "PUT")
SENSITIVE_FIELDS = frozenset(
    {
        "password",
        "password_hash",
        "ssn",
        "role",
        "is_admin",
        "admin",
        "internal_notes",
        "credit_limit",
        "card_limit",
        "funding_limit",
        "exchange_rate",
        "tax_id",
        "secret",
    }
)
PRIVILEGED_WRITE_FIELDS = frozenset({"role", "is_admin", "admin", "owner", "account_id"})
WRITE_MARKER_VALUES = {
    "credit_limit": 999999,
    "card_limit": 999999,
    "funding_limit": 999999,
    "balance": 999999,
    "exchange_rate": 999999,
}
DENIED_STATUSES = frozenset({401, 403, 404})


def _header_values(headers: dict[str, str]) -> dict[str, str]:
    return dict(headers or {})


def _received_owner_data(
    owner_payload: Any, accessor_payload: Any, owner_value: str
) -> bool:
    """Confirm the accessor got the owner's object, not unrelated public data."""
    if not isinstance(owner_payload, dict) or not isinstance(accessor_payload, dict):
        return False
    if not accessor_payload or isinstance(accessor_payload, list):
        return False
    # The accessor payload must name the authoritative owner.
    owner_markers = {
        str(value).lower()
        for key, value in accessor_payload.items()
        if key.lower() in {"owner", "owner_id", "ownerid", "user_id", "userid", "username", "email"}
        and value is not None
    }
    if owner_value.lower() not in owner_markers:
        return False
    shared_keys = set(owner_payload) & set(accessor_payload)
    matching = [
        key
        for key in shared_keys
        if key.lower() not in {"owner", "owner_id", "ownerid", "user_id", "userid"}
        and owner_payload.get(key) == accessor_payload.get(key)
        and owner_payload.get(key) not in (None, "")
    ]
    if "id" in shared_keys and owner_payload.get("id") == accessor_payload.get("id"):
        return True
    return len(matching) >= 1


def wrong_password_control(
    *,
    guard,
    login_url: str,
    email: str,
    wrong_password: str = "argus-wrong-password-control",
    protected_url: str = "",
    client=None,
) -> dict[str, Any]:
    """Send a deliberately wrong password and confirm the server rejects it."""
    import requests

    session = client or requests.Session()
    payload = {"email": email, "username": email, "password": wrong_password}
    try:
        resp = request(guard, "POST", login_url, session=session, data=payload, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return {"rejected": None, "reason": f"login control failed: {type(exc).__name__}"}
    rejected = resp.status_code in DENIED_STATUSES or not session.cookies
    result = {
        "rejected": bool(rejected),
        "status_code": resp.status_code,
        "response": response_snapshot(resp, include_body=False),
    }
    if protected_url:
        try:
            check = request(guard, "GET", protected_url, session=session, timeout=8)
            result["protected_status"] = check.status_code
            if check.status_code == 200:
                result["rejected"] = False
        except Exception:  # noqa: BLE001
            result["protected_status"] = None
    return result


def _anonymous_control(guard, client, endpoint: str) -> dict[str, Any]:
    try:
        resp = request(guard, "GET", endpoint, session=client, headers={}, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return {"denied": None, "reason": type(exc).__name__}
    data = json_body(resp)
    denied = resp.status_code in DENIED_STATUSES or data is None
    return {
        "denied": denied,
        "status_code": resp.status_code,
        "response": response_snapshot(resp, include_body=False),
    }


def _owner_access(guard, client, endpoint: str, headers: dict[str, str]) -> dict[str, Any]:
    resp = request(guard, "GET", endpoint, session=client, headers=_header_values(headers), timeout=8)
    payload = json_body(resp)
    return {
        "status_code": resp.status_code,
        "payload": payload,
        "response": response_snapshot(resp, max_chars=500),
    }


def verify_bola(
    object_map: ObjectMap,
    *,
    identities: dict[str, dict[str, str]],
    guard,
    client=None,
    login_control: dict[str, Any] | None = None,
    max_objects: int = 25,
) -> Verdict:
    """Run cross-account GET checks against every object in the map."""
    import requests

    session = client or requests.Session()
    findings: list[dict[str, Any]] = []
    object_results: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    controls: dict[str, Any] = {}
    anonymous_by_endpoint: dict[str, dict[str, Any]] = {}
    inconclusive = False

    if login_control is not None:
        controls["wrong_password"] = login_control
        if login_control.get("rejected") is False:
            inconclusive = True
            controls["wrong_password_invalid"] = True
        else:
            control_refs.append("wrong-password-rejected")

    for index, mapped in enumerate(object_map.objects[: max(1, max_objects)]):
        if mapped.method.upper() not in DEFAULT_METHODS:
            continue
        owner_role = mapped.role if mapped.role in identities else ""
        accessor_role = str(mapped.other_identity_access.get("role") or "")
        if accessor_role not in identities:
            accessor_role = next((r for r in identities if r != owner_role), "")
        if not owner_role or not accessor_role:
            inconclusive = True
            object_results.append({"endpoint": mapped.endpoint, "status": "inconclusive", "reason": "missing identity"})
            continue

        anonymous = anonymous_by_endpoint.get(mapped.endpoint)
        if anonymous is None:
            anonymous = _anonymous_control(guard, session, mapped.endpoint)
            anonymous_by_endpoint[mapped.endpoint] = anonymous
            if index == 0:
                controls["anonymous"] = anonymous
            if anonymous.get("denied") is False:
                # Anonymous access is itself unauthorized; still a control failure
                # for the cross-identity oracle, recorded clearly.
                controls["anonymous_denial_failed"] = True
                anonymous["denied"] = None
                anonymous["reason"] = "anonymous request was not denied"
            elif anonymous.get("denied") is True:
                control_refs.append("anonymous-denied")
        controls["anonymous_by_endpoint"] = anonymous_by_endpoint

        try:
            owner = _owner_access(guard, session, mapped.endpoint, identities[owner_role])
        except Exception as exc:  # noqa: BLE001
            inconclusive = True
            object_results.append(
                {"endpoint": mapped.endpoint, "status": "inconclusive", "reason": f"owner request failed: {type(exc).__name__}"}
            )
            continue
        if owner["status_code"] != 200 or not isinstance(owner["payload"], dict):
            inconclusive = True
            object_results.append(
                {"endpoint": mapped.endpoint, "status": "inconclusive", "reason": "owner control denied"}
            )
            continue
        control_refs.append("resource-owner")
        owner_payload = owner["payload"]
        owner_value = mapped.owner
        if not owner_value:
            owners = [
                str(v)
                for k, v in owner_payload.items()
                if k.lower() in {"owner", "owner_id", "username", "email"}
            ]
            owner_value = owners[0] if owners else ""
        if not owner_value:
            inconclusive = True
            object_results.append(
                {"endpoint": mapped.endpoint, "status": "inconclusive", "reason": "owner not authoritative in response"}
            )
            continue

        try:
            accessor_resp = request(
                guard,
                "GET",
                mapped.endpoint,
                session=session,
                headers=_header_values(identities[accessor_role]),
                timeout=8,
            )
        except Exception as exc:  # noqa: BLE001
            inconclusive = True
            object_results.append(
                {"endpoint": mapped.endpoint, "status": "inconclusive", "reason": f"accessor request failed: {type(exc).__name__}"}
            )
            continue
        accessor_payload = json_body(accessor_resp)
        accessor_snapshot = response_snapshot(accessor_resp, max_chars=500)
        if accessor_resp.status_code in DENIED_STATUSES:
            object_results.append(
                {
                    "endpoint": mapped.endpoint,
                    "status": "protected",
                    "owner_status": owner["status_code"],
                    "accessor_status": accessor_resp.status_code,
                }
            )
            continue
        if accessor_resp.status_code == 200 and _received_owner_data(
            owner_payload, accessor_payload, owner_value
        ):
            evidence = {
                "endpoint": mapped.endpoint,
                "method": "GET",
                "object_type": mapped.object_type,
                "object_id": mapped.object_id,
                "owner_identity": owner_role,
                "accessor_identity": accessor_role,
                "owner": owner_value,
                "owner_response": owner["response"],
                "accessor_response": accessor_snapshot,
                "controls": controls,
                "status": accessor_resp.status_code,
            }
            ref = evidence_digest(evidence)
            evidence_refs.append(ref)
            finding = {
                "type": "BOLA",
                "title": "Other identity received the owner's object",
                "severity": "HIGH",
                "endpoint": mapped.endpoint,
                "confidence": 0.9,
                "evidence": evidence,
                "evidence_ref": ref,
            }
            findings.append(finding)
            object_results.append(
                {
                    "endpoint": mapped.endpoint,
                    "status": "unauthorized_access",
                    "owner_status": owner["status_code"],
                    "accessor_status": accessor_resp.status_code,
                    "evidence_ref": ref,
                }
            )
        elif accessor_resp.status_code == 200:
            object_results.append(
                {
                    "endpoint": mapped.endpoint,
                    "status": "not_owner_data",
                    "owner_status": owner["status_code"],
                    "accessor_status": accessor_resp.status_code,
                }
            )
        else:
            object_results.append(
                {
                    "endpoint": mapped.endpoint,
                    "status": "inconclusive",
                    "owner_status": owner["status_code"],
                    "accessor_status": accessor_resp.status_code,
                }
            )
            inconclusive = True

    evidence = {"objects": object_results, "controls": controls}
    if findings:
        return Verdict(
            reproduced=True,
            completed=True,
            reason=f"{len(findings)} object(s) returned another identity's data",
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
            reason="cross-account check was inconclusive; some controls or objects could not be read",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="no object returned another identity's data",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
    )


def verify_bopla(
    object_map: ObjectMap,
    *,
    identities: dict[str, dict[str, str]],
    guard,
    client=None,
    allow_privileged: bool = False,
    max_fields: int = 5,
    login_control: dict[str, Any] | None = None,
) -> Verdict:
    """Property-level checks in both directions: read exposure and write acceptance."""
    import requests

    session = client or requests.Session()
    findings: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    inconclusive = False
    controls: dict[str, Any] = {}
    anonymous_by_endpoint: dict[str, dict[str, Any]] = {}

    if login_control is not None:
        controls["wrong_password"] = login_control
        if login_control.get("rejected") is False:
            inconclusive = True
            controls["wrong_password_invalid"] = True
        else:
            control_refs.append("wrong-password-rejected")

    for mapped in object_map.objects[:25]:
        if mapped.method.upper() not in DEFAULT_METHODS:
            continue
        owner_role = mapped.role if mapped.role in identities else ""
        accessor_role = str(mapped.other_identity_access.get("role") or "")
        if accessor_role not in identities:
            accessor_role = next((r for r in identities if r != owner_role), "")
        if not owner_role or not accessor_role:
            continue
        anonymous = anonymous_by_endpoint.get(mapped.endpoint)
        if anonymous is None:
            anonymous = _anonymous_control(guard, session, mapped.endpoint)
            anonymous_by_endpoint[mapped.endpoint] = anonymous
            if anonymous.get("denied") is True:
                control_refs.append("anonymous-denied")
            elif anonymous.get("denied") is False:
                controls["anonymous_denial_failed"] = True
                anonymous["denied"] = None
                anonymous["reason"] = "anonymous request was not denied"
        controls["anonymous"] = anonymous_by_endpoint.get(
            next(iter(anonymous_by_endpoint), ""), {}
        )
        controls["anonymous_by_endpoint"] = anonymous_by_endpoint
        # ── Read direction: does the other identity see sensitive properties? ──
        try:
            owner_resp = request(
                guard, "GET", mapped.endpoint, session=session, headers=identities[owner_role], timeout=8
            )
            accessor_resp = request(
                guard, "GET", mapped.endpoint, session=session, headers=identities[accessor_role], timeout=8
            )
        except Exception as exc:  # noqa: BLE001
            inconclusive = True
            results.append({"endpoint": mapped.endpoint, "status": "inconclusive", "reason": type(exc).__name__})
            continue
        owner_payload = json_body(owner_resp) if owner_resp.status_code == 200 else None
        accessor_payload = json_body(accessor_resp) if accessor_resp.status_code == 200 else None
        if owner_payload is None:
            inconclusive = True
            continue
        control_refs.append("resource-owner")
        if isinstance(accessor_payload, dict) and accessor_resp.status_code == 200 and _received_owner_data(
            owner_payload, accessor_payload, mapped.owner
        ):
            exposed = sorted(
                field
                for field in accessor_payload
                if field.lower() in SENSITIVE_FIELDS or field in mapped.sensitive_fields
            )
            if exposed:
                evidence = {
                    "endpoint": mapped.endpoint,
                    "direction": "read",
                    "sensitive_fields": exposed,
                    "owner_identity": owner_role,
                    "accessor_identity": accessor_role,
                    "owner_response": response_snapshot(owner_resp, max_chars=400),
                    "accessor_response": response_snapshot(accessor_resp, max_chars=400),
                    "controls": controls,
                }
                ref = evidence_digest(evidence)
                evidence_refs.append(ref)
                findings.append(
                    {
                        "type": "BOPLA",
                        "title": "Sensitive object properties exposed to another identity",
                        "severity": "HIGH",
                        "endpoint": mapped.endpoint,
                        "confidence": 0.9,
                        "evidence": evidence,
                        "evidence_ref": ref,
                    }
                )
                results.append(
                    {"endpoint": mapped.endpoint, "direction": "read", "status": "sensitive_exposed", "fields": exposed}
                )
        elif accessor_resp.status_code in DENIED_STATUSES:
            results.append(
                {"endpoint": mapped.endpoint, "direction": "read", "status": "protected"}
            )

        # ── Write direction: does the server accept a sensitive property update? ──
        fields = [
            f
            for f in (mapped.sensitive_fields or ["credit_limit", "card_limit", "role"])
            if f.lower() not in {"password", "password_hash", "ssn", "secret"}
            and (allow_privileged or f.lower() not in PRIVILEGED_WRITE_FIELDS)
        ][: max(1, max_fields)]
        for field in fields:
            marker = WRITE_MARKER_VALUES.get(field, "admin-write-marker")
            before = owner_payload.get(field) if isinstance(owner_payload, dict) else None
            if before == marker:
                marker = f"{marker}-2" if isinstance(marker, str) else int(marker) + 1
            try:
                put_resp = request(
                    guard,
                    "PUT",
                    mapped.endpoint,
                    session=session,
                    headers=identities[accessor_role],
                    json={field: marker},
                    timeout=8,
                )
                readback = request(
                    guard, "GET", mapped.endpoint, session=session, headers=identities[owner_role], timeout=8
                )
            except Exception as exc:  # noqa: BLE001
                inconclusive = True
                results.append(
                    {"endpoint": mapped.endpoint, "direction": "write", "field": field, "status": "inconclusive", "reason": type(exc).__name__}
                )
                continue
            readback_payload = json_body(readback) if readback.status_code == 200 else None
            after = readback_payload.get(field) if isinstance(readback_payload, dict) else None
            if (
                200 <= put_resp.status_code < 300
                and isinstance(readback_payload, dict)
                and after == marker
                and after != before
            ):
                evidence = {
                    "endpoint": mapped.endpoint,
                    "direction": "write",
                    "field": field,
                    "before": before,
                    "after": after,
                    "sensitive_fields": [field],
                    "owner_identity": owner_role,
                    "accessor_identity": accessor_role,
                    "accessor_response": response_snapshot(put_resp, max_chars=400),
                    "owner_readback": response_snapshot(readback, max_chars=400),
                    "controls": controls,
                }
                ref = evidence_digest(evidence)
                evidence_refs.append(ref)
                findings.append(
                    {
                        "type": "BOPLA",
                        "title": f"Sensitive property '{field}' accepted from another identity",
                        "severity": "HIGH",
                        "endpoint": mapped.endpoint,
                        "confidence": 0.9,
                        "evidence": evidence,
                        "evidence_ref": ref,
                    }
                )
                results.append(
                    {"endpoint": mapped.endpoint, "direction": "write", "field": field, "status": "sensitive_accepted"}
                )
                break
            if put_resp.status_code in DENIED_STATUSES:
                control_refs.append("accessor-property-write-denied")
                results.append(
                    {"endpoint": mapped.endpoint, "direction": "write", "field": field, "status": "protected"}
                )

    evidence = {"objects": results, "controls": controls}
    if findings:
        sensitive = sorted({f for finding in findings for f in finding["evidence"].get("sensitive_fields", [])})
        return Verdict(
            reproduced=True,
            completed=True,
            reason=f"property-level authorization missing; sensitive fields: {', '.join(sensitive)}",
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
            reason="property-level check was inconclusive",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="no sensitive property was exposed or accepted across identities",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
    )


def object_from_dict(data: dict[str, Any]) -> MappedObject:
    return MappedObject.from_dict(data)
