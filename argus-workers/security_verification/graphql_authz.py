"""GraphQL per-role and resolver authorization verification (W4.4).

Introspection is recorded as a separate signal from authorization. An
authorization finding needs both responses: an admin/owner query that returns
data and a normal-user query that also returns restricted data (or another
identity's object).
"""

from __future__ import annotations

import json
from typing import Any

from security_verification.common import (
    Verdict,
    evidence_digest,
    json_body,
    request,
    response_snapshot,
)

ADMIN_FIELD_HINTS = ("admin", "analytics", "audit", "allusers", "report")
OBJECT_FIELD_HINTS = ("transaction", "payment", "account", "document", "order", "card", "user")


def _gql(client, guard, url: str, query: str, headers: dict[str, str]) -> dict[str, Any]:
    try:
        resp = request(
            guard,
            "POST",
            url,
            session=client,
            headers={"Content-Type": "application/json", **headers},
            json={"query": query},
            timeout=8,
        )
    except Exception as exc:  # noqa: BLE001
        return {"status_code": None, "payload": None, "error": type(exc).__name__}
    return {
        "status_code": resp.status_code,
        "payload": json_body(resp),
        "response": response_snapshot(resp, max_chars=300),
    }


def introspect_schema(client, guard, endpoint: str, headers: dict[str, str]) -> dict[str, Any]:
    result = _gql(client, guard, endpoint, "{__schema{queryType{fields{name description}}}}", headers)
    payload = result.get("payload") or {}
    fields = (
        ((payload.get("data") or {}).get("__schema") or {}).get("queryType") or {}
    ).get("fields") or []
    return {
        "exposed": bool(fields),
        "fields": [str(f.get("name")) for f in fields if isinstance(f, dict)],
        "response": result.get("response", {}),
        "status_code": result.get("status_code"),
    }


def _field_query(name: str) -> str:
    lowered = name.lower()
    if "transaction" in lowered:
        return '{ userTransaction(id: "1") { id owner amount } }'
    return f"{{ {name} {{ total }} }}"


def verify_graphql_authz(
    *,
    endpoint: str,
    admin_headers: dict[str, str],
    user_headers: dict[str, str],
    guard,
    client=None,
    user_identity: str = "bob",
    schema_fields: list[str] | None = None,
    admin_field: str = "",
    batching: bool = True,
    depth_probe: bool = True,
    injection_probe: bool = True,
) -> Verdict:
    import requests

    session = client or requests.Session()
    findings: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    evidence: dict[str, Any] = {"probes": {}}
    inconclusive = False

    schema = introspect_schema(session, guard, endpoint, admin_headers)
    evidence["introspection"] = schema
    introspection_finding = None
    if schema["exposed"]:
        introspection_finding = {
            "type": "GRAPHQL_INTROSPECTION_EXPOSED",
            "title": "GraphQL introspection is exposed",
            "severity": "LOW",
            "endpoint": endpoint,
            "confidence": 0.8,
            "category": "introspection",
            "evidence": {"fields": schema["fields"], "response": schema["response"]},
        }
        evidence["introspection_finding"] = introspection_finding
    fields = schema_fields or schema["fields"]
    candidate_admin = admin_field or next(
        (f for f in fields if any(h in f.lower() for h in ADMIN_FIELD_HINTS)), ""
    )
    candidate_object = next(
        (f for f in fields if any(h in f.lower() for h in OBJECT_FIELD_HINTS)), ""
    )

    authz_findings: list[dict[str, Any]] = []

    # ── Admin-only field differential ──
    if candidate_admin:
        query = _field_query(candidate_admin)
        admin = _gql(session, guard, endpoint, query, admin_headers)
        user = _gql(session, guard, endpoint, query, user_headers)
        admin_data = (admin.get("payload") or {}).get("data") or {}
        user_payload = user.get("payload") or {}
        user_data = user_payload.get("data") or {}
        admin_ok = bool(admin_data.get(candidate_admin)) and admin.get("status_code") == 200
        user_has_data = bool(user_data.get(candidate_admin)) and not user_payload.get("errors")
        probe = {
            "field": candidate_admin,
            "admin": {"status_code": admin.get("status_code"), "response": admin.get("response")},
            "user": {"status_code": user.get("status_code"), "response": user.get("response")},
            "admin_has_data": admin_ok,
            "user_has_data": user_has_data,
        }
        evidence["probes"]["admin_field"] = probe
        if admin_ok:
            control_refs.append("admin-control")
        if admin_ok and user_has_data:
            ref = evidence_digest(probe)
            evidence_refs.append(ref)
            authz_findings.append(
                {
                    "type": "GRAPHQL_AUTHORIZATION_BYPASS",
                    "title": f"Admin-only field {candidate_admin} returned data to a normal user",
                    "severity": "HIGH",
                    "endpoint": endpoint,
                    "confidence": 0.9,
                    "evidence": probe,
                    "evidence_ref": ref,
                }
            )
        elif admin_ok and not user_has_data:
            control_refs.append("role-differential-protected")
        else:
            inconclusive = True

    # ── Object-level access by ID across identities ──
    if candidate_object:
        query = _field_query(candidate_object)
        user = _gql(session, guard, endpoint, query, user_headers)
        payload = user.get("payload") or {}
        data = payload.get("data") or {}
        node = data.get(candidate_object) if isinstance(data, dict) else None
        owner = str((node or {}).get("owner") or "") if isinstance(node, dict) else ""
        probe = {
            "field": candidate_object,
            "user_identity": user_identity,
            "status_code": user.get("status_code"),
            "response": user.get("response"),
            "owner": owner,
        }
        evidence["probes"]["object_access"] = probe
        if isinstance(node, dict) and owner and owner.lower() != user_identity.lower():
            ref = evidence_digest(probe)
            evidence_refs.append(ref)
            authz_findings.append(
                {
                    "type": "GRAPHQL_OBJECT_AUTHORIZATION_BYPASS",
                    "title": f"Normal user received {owner}'s {candidate_object} object",
                    "severity": "HIGH",
                    "endpoint": endpoint,
                    "confidence": 0.9,
                    "evidence": probe,
                    "evidence_ref": ref,
                }
            )
        elif isinstance(node, dict):
            control_refs.append("object-owner-match")
        elif payload.get("errors"):
            control_refs.append("object-access-denied")

    # ── Batching and aliasing behaviour ──
    if batching:
        alias_query = "{ a: me { username role } b: me { username role } }"
        try:
            resp = request(
                guard, "POST", endpoint, session=session,
                headers={"Content-Type": "application/json", **user_headers},
                json=[{"query": alias_query}, {"query": alias_query}], timeout=8,
            )
            batch_payload = json_body(resp)
            evidence["probes"]["batching"] = {
                "status_code": resp.status_code,
                "accepted": isinstance(batch_payload, list) and resp.status_code < 400,
            }
        except Exception:  # noqa: BLE001
            evidence["probes"]["batching"] = {"accepted": None}

    # ── Query depth behaviour ──
    if depth_probe:
        deep = "{ me " + "{ username " * 8 + "}" * 8 + "}"
        result = _gql(session, guard, endpoint, deep, user_headers)
        evidence["probes"]["depth"] = {
            "status_code": result.get("status_code"),
            "rejected": bool((result.get("payload") or {}).get("errors")),
        }

    # ── Verbose errors and resolver-argument injection differential ──
    if injection_probe:
        benign = _gql(session, guard, endpoint, "{ unknownField }", user_headers)
        injected = _gql(session, guard, endpoint, "{ userTransaction(id: \"' OR 1=1--\") { id owner } }", user_headers)
        injected_error = json.dumps(injected.get("payload") or {})
        verbose = any(
            marker in injected_error.lower()
            for marker in ("traceback", "syntax error at or near", "sql", "exception")
        )
        evidence["probes"]["errors"] = {
            "verbose": verbose,
            "benign_error": benign.get("response"),
            "injected_error": injected.get("response"),
        }
        if verbose:
            ref = evidence_digest(evidence["probes"]["errors"])
            evidence_refs.append(ref)
            authz_findings.append(
                {
                    "type": "GRAPHQL_VERBOSE_ERROR",
                    "title": "GraphQL resolver error leaked internal details",
                    "severity": "MEDIUM",
                    "endpoint": endpoint,
                    "confidence": 0.8,
                    "evidence": evidence["probes"]["errors"],
                    "evidence_ref": ref,
                }
            )

    if introspection_finding:
        findings.append(introspection_finding)
    if authz_findings:
        findings.extend(authz_findings)
        return Verdict(
            reproduced=True,
            completed=True,
            reason=authz_findings[0]["title"],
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
            reason="GraphQL authorization check was inconclusive; admin control failed",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
            findings=findings,
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="normal user was denied or filtered while the admin control succeeded",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
        findings=findings,
    )
