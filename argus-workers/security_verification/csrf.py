"""CSRF verifier wiring for discovered state-changing forms (W4.3).

Discovers authenticated state-changing HTML forms, runs a valid-token control
(requiring a real state change in read-back), replays without a token and with
an invalid token, records before/after state evidence, and optionally replays
with a cross-origin Origin header.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from security_verification.common import (
    Verdict,
    evidence_digest,
    json_body,
    request,
    response_snapshot,
)


def _extract_value(payload: Any, path: str) -> Any:
    current = payload
    for part in str(path).split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            raise KeyError(path)
    return current


def _state(client, guard, url: str, json_path: str, headers: dict[str, str]) -> dict[str, Any]:
    try:
        resp = request(guard, "GET", url, session=client, headers=headers, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return {"readable": False, "reason": type(exc).__name__}
    if resp.status_code != 200:
        return {"readable": False, "reason": f"status {resp.status_code}"}
    payload = json_body(resp)
    if payload is None:
        return {"readable": False, "reason": "read-back is not JSON"}
    try:
        value = _extract_value(payload, json_path)
    except KeyError:
        return {"readable": False, "reason": f"path {json_path} missing"}
    return {"readable": True, "value": value, "response": response_snapshot(resp, max_chars=250)}


def discover_state_forms(
    client, guard, base: str, page_url: str, *, headers: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    """Discover POST forms with a CSRF token from an authenticated page."""
    try:
        resp = request(guard, "GET", page_url, session=client, headers=headers or {}, timeout=8)
    except Exception:  # noqa: BLE001
        return []
    if resp.status_code != 200:
        return []
    forms: list[dict[str, Any]] = []
    for match in re.finditer(
        r"<form([^>]*)>(.*?)</form>", resp.text or "", re.IGNORECASE | re.DOTALL
    ):
        attrs, body = match.group(1), match.group(2)
        method_match = re.search(r'method=["\']?([A-Za-z]+)', attrs)
        method = (method_match.group(1) if method_match else "get").upper()
        if method != "POST":
            continue
        action_match = re.search(r'action=["\']([^"\']+)', attrs)
        action = action_match.group(1) if action_match else page_url
        action_url = urljoin(page_url, action)
        fields: dict[str, str] = {}
        csrf_field = ""
        csrf_value = ""
        for inp in re.finditer(r"<input([^>]*)>", body, re.IGNORECASE):
            attrs_in = inp.group(1)
            name_m = re.search(r'name=["\']([^"\']+)["\']', attrs_in)
            if not name_m:
                continue
            name = name_m.group(1)
            value_m = re.search(r'value=["\']([^"\']*)["\']', attrs_in)
            value = value_m.group(1) if value_m else ""
            if any(marker in name.lower() for marker in ("csrf", "token")):
                csrf_field = name
                csrf_value = value
            else:
                fields[name] = value
        if csrf_field:
            forms.append(
                {
                    "action": action_url,
                    "page_url": page_url,
                    "csrf_field": csrf_field,
                    "csrf_value": csrf_value,
                    "fields": fields,
                }
            )
    return forms


def discover_state_api_calls(
    client,
    guard,
    base: str,
    page_url: str = "",
    *,
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Discover state-changing API calls from OpenAPI and page token context."""
    token = ""
    if page_url:
        try:
            page = request(guard, "GET", page_url, session=client, headers=headers or {}, timeout=8)
            if page.status_code == 200:
                match = re.search(
                    r'<input[^>]*name=["\'](?:_token|csrf_token|csrfmiddlewaretoken)["\'][^>]*value=["\']([^"\']*)["\']',
                    page.text or "",
                    re.IGNORECASE,
                )
                token = match.group(1) if match else ""
        except Exception:  # noqa: BLE001
            token = ""
    calls: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for spec_path in ("/openapi.json", "/swagger.json", "/api/openapi.json", "/api-docs"):
        try:
            resp = request(guard, "GET", base + spec_path, session=client, headers=headers or {}, timeout=6)
        except Exception:  # noqa: BLE001
            continue
        if resp.status_code != 200:
            continue
        spec = json_body(resp)
        paths = spec.get("paths") if isinstance(spec, dict) else None
        if not isinstance(paths, dict):
            continue
        for route, methods in paths.items():
            if not isinstance(route, str) or not isinstance(methods, dict):
                continue
            for method in methods:
                upper = str(method).upper()
                if upper not in {"POST", "PUT", "PATCH", "DELETE"}:
                    continue
                action = urljoin(base + "/", route.lstrip("/"))
                key = (upper, action)
                if key in seen:
                    continue
                seen.add(key)
                calls.append(
                    {
                        "kind": "api",
                        "action": action,
                        "method": upper,
                        "csrf_field": "X-CSRF-Token",
                        "csrf_value": token,
                        "token_location": "header",
                        "fields": {},
                    }
                )
    return calls


def verify_csrf_flow(
    *,
    target: str,
    form: dict[str, Any],
    guard,
    readback_url: str,
    readback_json_path: str,
    client=None,
    headers: dict[str, str] | None = None,
    field_name: str = "display_name",
    cross_origin: bool = True,
) -> Verdict:
    """Valid control + missing token + invalid token + cross-origin replay."""
    import requests

    session = client or requests.Session()
    base = target.rstrip("/")
    headers = headers or {}
    action = form["action"]
    csrf_field = form["csrf_field"]
    csrf_value = form["csrf_value"]
    readback = readback_url if readback_url.startswith("http") else f"{base}/{readback_url.lstrip('/')}"
    findings: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    evidence: dict[str, Any] = {}
    inconclusive = False

    is_api = form.get("kind") == "api"
    method = str(form.get("method") or "POST").upper()
    token_location = str(form.get("token_location") or "header")

    def post(value: str, token: str | None, extra_headers: dict[str, str] | None = None):
        if is_api:
            request_headers = {
                **headers,
                **(extra_headers or {}),
                "Content-Type": "application/json",
            }
            payload: dict[str, Any] = {field_name: value}
            if token is not None and token_location == "header":
                request_headers[csrf_field] = token
            elif token is not None:
                payload[csrf_field] = token
            return request(
                guard,
                method,
                action,
                session=session,
                headers=request_headers,
                json=payload,
                timeout=8,
            )
        data = {field_name: value}
        if token is not None:
            data[csrf_field] = token
        return request(
            guard, "POST", action, session=session,
            headers={**headers, **(extra_headers or {})}, data=data, timeout=8,
        )

    # Valid-token control: state must actually change.
    before_control = _state(session, guard, readback, readback_json_path, headers)
    try:
        control_resp = post("control-valid", csrf_value)
    except Exception as exc:  # noqa: BLE001
        return Verdict(
            reproduced=None, completed=False, inconclusive=True,
            reason=f"valid-token control failed: {type(exc).__name__}",
        )
    after_control = _state(session, guard, readback, readback_json_path, headers)
    evidence["control"] = {
        "request_value": "control-valid",
        "status_code": control_resp.status_code,
        "state_before": before_control,
        "state_after": after_control,
        "response": response_snapshot(control_resp, max_chars=200),
    }
    if not (
        before_control.get("readable")
        and after_control.get("readable")
        and control_resp.status_code < 400
        and before_control["value"] != after_control["value"]
        and after_control["value"] == "control-valid"
    ):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="valid-token control did not change state; CSRF oracle cannot judge",
            evidence=evidence,
        )
    control_refs.append("valid-token-control")

    # Missing-token replay (optional cross-origin replay header).
    before_missing = _state(session, guard, readback, readback_json_path, headers)
    try:
        missing_resp = post(
            "missing-token-value",
            None,
            {"Origin": "http://evil.invalid", "Referer": "http://evil.invalid/page"} if cross_origin else None,
        )
    except Exception:  # noqa: BLE001
        inconclusive = True
        missing_resp = None
    after_missing = _state(session, guard, readback, readback_json_path, headers)
    missing_changed = bool(
        before_missing.get("readable")
        and after_missing.get("readable")
        and after_missing["value"] == "missing-token-value"
        and before_missing["value"] != after_missing["value"]
    )
    evidence["missing_token"] = {
        "cross_origin": cross_origin,
        "status_code": missing_resp.status_code if missing_resp is not None else None,
        "state_before": before_missing,
        "state_after": after_missing,
        "state_changed": missing_changed,
        "response": response_snapshot(missing_resp, max_chars=200) if missing_resp is not None else {},
    }

    # Invalid-token replay.
    before_invalid = _state(session, guard, readback, readback_json_path, headers)
    try:
        invalid_resp = post("invalid-token-value", "definitely-invalid-token")
    except Exception:  # noqa: BLE001
        inconclusive = True
        invalid_resp = None
    after_invalid = _state(session, guard, readback, readback_json_path, headers)
    invalid_changed = bool(
        before_invalid.get("readable")
        and after_invalid.get("readable")
        and after_invalid["value"] == "invalid-token-value"
        and before_invalid["value"] != after_invalid["value"]
    )
    invalid_accepted = bool(
        invalid_resp is not None and invalid_resp.status_code < 400 and invalid_changed
    )
    evidence["invalid_token"] = {
        "status_code": invalid_resp.status_code if invalid_resp is not None else None,
        "state_before": before_invalid,
        "state_after": after_invalid,
        "state_changed": invalid_changed,
        "response": response_snapshot(invalid_resp, max_chars=200) if invalid_resp is not None else {},
    }
    if not invalid_accepted:
        control_refs.append("invalid-token-rejected")

    missing_accepted = bool(
        missing_resp is not None and missing_resp.status_code < 400 and missing_changed
    )
    if missing_accepted and invalid_accepted:
        inconsistent = True
    else:
        inconsistent = False

    if missing_accepted and inconsistent:
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="both missing and invalid CSRF tokens were accepted; cannot attribute token enforcement",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    if missing_accepted:
        ref = evidence_digest(evidence)
        evidence_refs.append(ref)
        findings.append(
            {
                "type": "CSRF",
                "title": "Missing-token state-changing request accepted with state change",
                "severity": "HIGH",
                "endpoint": action,
                "confidence": 0.9,
                "evidence": evidence,
                "evidence_ref": ref,
            }
        )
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
            reason="CSRF replay was inconclusive; a request failed",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="tokenless state change was rejected while the valid-token control succeeded",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
    )
