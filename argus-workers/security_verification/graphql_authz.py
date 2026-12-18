"""GraphQL per-role and resolver authorization verification (W4.4).

Introspection is recorded as a separate signal from authorization. An
authorization finding needs both responses: an admin/owner query that returns
data and a normal-user query that also returns restricted data (or another
identity's object).
"""

from __future__ import annotations

import json
import os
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
DEFAULT_MAX_FIELDS = 25
HARD_MAX_FIELDS = 200


def resolve_max_fields(
    max_fields: int | None = None,
    *,
    finding_max_fields: int | None = None,
) -> int:
    """Resolve the bounded schema-read cap from argument, evidence or env."""
    env_value = os.environ.get("ARGUS_GRAPHQL_MAX_FIELDS", "").strip()
    for raw in (finding_max_fields, max_fields, env_value):
        if raw is None or raw == "":
            continue
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        return max(1, min(value, HARD_MAX_FIELDS))
    return DEFAULT_MAX_FIELDS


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


FULL_INTROSPECTION_QUERY = (
    "{__schema{"
    "queryType{fields{name description args{name} type{kind name ofType{kind name}}}}"
    "mutationType{fields{name description args{name} type{kind name ofType{kind name}}}}"
    "types{name kind fields{name type{kind name ofType{kind name}}}}"
    "}}"
)


def introspect_schema(client, guard, endpoint: str, headers: dict[str, str]) -> dict[str, Any]:
    result = _gql(client, guard, endpoint, FULL_INTROSPECTION_QUERY, headers)
    payload = result.get("payload") or {}
    schema_data = (payload.get("data") or {}).get("__schema") or {}
    queries = (schema_data.get("queryType") or {}).get("fields") or []
    mutations = (schema_data.get("mutationType") or {}).get("fields") or []
    field_details: list[dict[str, Any]] = []
    for operation, entries in (("query", queries), ("mutation", mutations)):
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            field_details.append(
                {
                    "name": str(entry["name"]),
                    "description": str(entry.get("description") or ""),
                    "args": [str(a.get("name")) for a in entry.get("args") or [] if isinstance(a, dict)],
                    "type": entry.get("type") or {},
                    "operation": operation,
                }
            )
    types: dict[str, list[str]] = {}
    for type_entry in schema_data.get("types") or []:
        if not isinstance(type_entry, dict) or not type_entry.get("name"):
            continue
        scalar_fields = []
        for f in type_entry.get("fields") or []:
            if isinstance(f, dict) and f.get("name"):
                scalar_fields.append(str(f["name"]))
        types[str(type_entry["name"])] = scalar_fields
    return {
        "exposed": bool(field_details),
        "fields": [item["name"] for item in field_details],
        "field_details": field_details,
        "types": types,
        "response": result.get("response", {}),
        "status_code": result.get("status_code"),
    }


def _field_query(name: str) -> str:
    lowered = name.lower()
    if "transaction" in lowered:
        return '{ userTransaction(id: "1") { id owner amount } }'
    return f"{{ {name} {{ total }} }}"


def _unwrap_type(type_info: Any) -> dict[str, Any]:
    current = type_info if isinstance(type_info, dict) else {}
    while current.get("kind") in {"NON_NULL", "LIST"} and isinstance(current.get("ofType"), dict):
        current = current["ofType"]
    return current


def _build_field_query(
    detail: dict[str, Any],
    types: dict[str, list[str]],
    arg_values: dict[str, str] | None = None,
) -> str:
    args = detail.get("args") or []
    args_text = ""
    if args:
        parts = []
        for arg in args:
            lowered = str(arg).lower()
            if arg_values and str(arg) in arg_values:
                value = arg_values[str(arg)]
            else:
                value = '"1"' if "id" in lowered else '"argus-probe"'
            parts.append(f"{arg}: {value}")
        args_text = "(" + ", ".join(parts) + ")"
    resolved = _unwrap_type(detail.get("type"))
    type_name = str(resolved.get("name") or "")
    kind = str(resolved.get("kind") or "")
    field = f"{detail['name']}{args_text}"
    if kind == "SCALAR" or type_name in {"String", "Int", "Boolean", "Float", "ID"}:
        selection = field
    else:
        subfields = [f for f in types.get(type_name, []) if f and f != "__typename"][:8]
        if not subfields:
            subfields = ["__typename"]
        selection = f"{field} {{ {' '.join(subfields)} }}"
    if detail.get("operation") == "mutation":
        return f"mutation {{ {selection} }}"
    return f"{{ {selection} }}"


def _header_identity(headers: dict[str, str], fallback: str) -> str:
    for key, value in (headers or {}).items():
        if any(token in key.lower() for token in ("user", "email", "identity")) and value:
            return str(value)
    return fallback


def _has_data(payload: Any, field_name: str) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("errors"):
        return False
    data = payload.get("data")
    if not isinstance(data, dict):
        return False
    value = data.get(field_name)
    return value not in (None, False, {}, [])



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
    identities: dict[str, dict[str, str]] | None = None,
    max_fields: int | None = None,
    finding_max_fields: int | None = None,
) -> Verdict:
    import requests

    max_fields = resolve_max_fields(
        max_fields, finding_max_fields=finding_max_fields
    )
    session = client or requests.Session()
    findings: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    evidence: dict[str, Any] = {"probes": {}, "schema_read_cap": max_fields}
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

    detail_by_name = {
        str(item.get("name")): item
        for item in schema.get("field_details") or []
        if isinstance(item, dict) and item.get("name")
    }
    schema_types = schema.get("types") or {}

    # ── Admin-only field differential ──
    if candidate_admin:
        admin_detail = detail_by_name.get(candidate_admin)
        query = (
            _build_field_query(admin_detail, schema_types)
            if admin_detail
            else _field_query(candidate_admin)
        )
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
        object_detail = detail_by_name.get(candidate_object)
        query = (
            _build_field_query(object_detail, schema_types)
            if object_detail
            else _field_query(candidate_object)
        )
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

    # ── Full schema scan: every query and mutation under every role ──
    roles = dict(identities or {})
    if "admin" not in roles:
        roles["admin"] = admin_headers
    if "user" not in roles:
        roles["user"] = user_headers
    default_user_role = "user" if "user" in roles else next(
        (role for role in roles if role != "admin"), "user"
    )
    field_details = schema.get("field_details") or [
        {"name": name, "description": "", "args": [], "type": {}, "operation": "query"}
        for name in fields
    ]
    types = schema.get("types") or {}
    reported_keys: set[tuple[str, str]] = set()
    if candidate_admin:
        reported_keys.add((candidate_admin, default_user_role))
    if candidate_object:
        reported_keys.add((candidate_object, default_user_role))
    schema_probe: dict[str, dict[str, Any]] = {}
    for detail in field_details[: max(1, max_fields)]:
        field_name = str(detail.get("name") or "")
        if not field_name:
            continue
        operation = str(detail.get("operation") or "query")
        lowered_desc = f"{field_name} {detail.get('description', '')}".lower()
        privileged = any(
            hint in lowered_desc
            for hint in ADMIN_FIELD_HINTS + ("resetpassword", "deleteuser", "createrole")
        )
        query = _build_field_query(detail, types)
        role_results: dict[str, dict[str, Any]] = {}
        for role, role_headers in roles.items():
            result = _gql(session, guard, endpoint, query, role_headers)
            has_data = _has_data(result.get("payload"), field_name)
            role_results[role] = {
                "query": query,
                "status_code": result.get("status_code"),
                "has_data": has_data,
                "response": result.get("response"),
                "payload": result.get("payload"),
            }
            schema_probe[f"{operation}.{field_name}.{role}"] = role_results[role]
        evidence["probes"]["schema_fields"] = schema_probe

        admin_result = role_results.get("admin") or {}
        # Privileged query/mutation returning data to a non-admin role.
        if privileged and admin_result.get("has_data"):
            for role, result in role_results.items():
                if role == "admin" or not result.get("has_data"):
                    continue
                key = (field_name, role)
                if key in reported_keys:
                    continue
                reported_keys.add(key)
                probe = {
                    "field": field_name,
                    "operation": operation,
                    "identity_role": role,
                    "admin": {
                        "status_code": admin_result.get("status_code"),
                        "response": admin_result.get("response"),
                    },
                    "user": {
                        "status_code": result.get("status_code"),
                        "response": result.get("response"),
                    },
                    "admin_has_data": True,
                    "user_has_data": True,
                }
                ref = evidence_digest(probe)
                evidence_refs.append(ref)
                authz_findings.append(
                    {
                        "type": "GRAPHQL_AUTHORIZATION_BYPASS",
                        "title": f"Privileged {operation} {field_name} returned data to role {role}",
                        "severity": "HIGH",
                        "endpoint": endpoint,
                        "confidence": 0.9,
                        "evidence": probe,
                        "evidence_ref": ref,
                    }
                )

        # Object-level access for every object-shaped field/role mix.
        for role, result in role_results.items():
            if role == "admin":
                continue
            payload = result.get("payload") or {}
            data = payload.get("data") if isinstance(payload, dict) else None
            node = data.get(field_name) if isinstance(data, dict) else None
            if not isinstance(node, dict):
                continue
            owner = str(node.get("owner") or "")
            actor = _header_identity(roles.get(role, {}), user_identity if role == default_user_role else role)
            key = (field_name, role)
            if owner and owner.lower() != actor.lower() and key not in reported_keys:
                reported_keys.add(key)
                probe = {
                    "field": field_name,
                    "operation": operation,
                    "user_identity": actor,
                    "role": role,
                    "status_code": result.get("status_code"),
                    "response": result.get("response"),
                    "owner": owner,
                }
                ref = evidence_digest(probe)
                evidence_refs.append(ref)
                authz_findings.append(
                    {
                        "type": "GRAPHQL_OBJECT_AUTHORIZATION_BYPASS",
                        "title": f"Role {role} received {owner}'s {field_name} object",
                        "severity": "HIGH",
                        "endpoint": endpoint,
                        "confidence": 0.9,
                        "evidence": probe,
                        "evidence_ref": ref,
                    }
                )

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
        injection_detail = next(
            (
                detail
                for detail in field_details
                if str(detail.get("operation") or "query") == "query"
                and detail.get("args")
                and any(
                    hint in str(detail.get("name") or "").lower()
                    for hint in OBJECT_FIELD_HINTS
                )
            ),
            None,
        )
        if injection_detail is None:
            injection_detail = next(
                (
                    detail
                    for detail in field_details
                    if str(detail.get("operation") or "query") == "query"
                    and detail.get("args")
                ),
                None,
            )
        injected_payload: dict[str, Any] = {}
        injection_query = ""
        if injection_detail:
            injection_args = [str(a) for a in injection_detail.get("args") or []]
            target_arg = next(
                (a for a in injection_args if "id" in a.lower()),
                injection_args[0] if injection_args else "",
            )
            if target_arg:
                injection_query = _build_field_query(
                    injection_detail,
                    schema_types,
                    arg_values={target_arg: json.dumps("' OR 1=1--")},
                )
                injected_payload = _gql(
                    session, guard, endpoint, injection_query, user_headers
                )
        injected_error = json.dumps(injected_payload.get("payload") or {})
        verbose = bool(injection_query) and any(
            marker in injected_error.lower()
            for marker in ("traceback", "syntax error at or near", "sql", "exception")
        )
        evidence["probes"]["errors"] = {
            "verbose": verbose,
            "injection_field": (
                str(injection_detail.get("name")) if injection_detail else ""
            ),
            "injection_query": injection_query,
            "benign_error": benign.get("response"),
            "injected_error": injected_payload.get("response"),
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
