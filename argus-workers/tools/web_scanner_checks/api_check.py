"""
API security checks: mass assignment, OpenAPI discovery, JWT algorithm confusion.
"""

import json
import logging
import re
from urllib.parse import urljoin

import requests

from config.constants import (
    RATE_LIMIT_DELAY_MS,
    SSL_TIMEOUT,
)

from ._helpers import make_finding, safe_request, test_jwt_alg_none

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = SSL_TIMEOUT
_DEFAULT_RATE_LIMIT = RATE_LIMIT_DELAY_MS / 1000.0

MASS_ASSIGN_PAYLOADS = [
    '{"role":"admin"}',
    '{"is_admin":true}',
    '{"admin":1}',
    '{"privilege":"superuser"}',
    '{"verified":true}',
]

#: Minimal baseline fallback candidates when no OpenAPI/response schema exists.
MASS_ASSIGN_BASELINE_FIELDS = (
    "is_admin",
    "role",
    "credit_limit",
    "card_limit",
    "funding_limit",
    "balance",
    "exchange_rate",
)

OPENAPI_PATHS = [
    "/.well-known/openapi",
    "/api-docs",
    "/swagger.json",
    "/openapi.json",
    "/api/swagger.json",
    "/api/openapi.json",
]

JWT_PATTERN = r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"


def run_check(target_url: str, session, findings: list) -> list[dict]:
    return ApiCheck().check(target_url, session, findings)


def _fetch_openapi_spec(target_url: str, session) -> dict:
    for path in OPENAPI_PATHS:
        url = urljoin(target_url, path.lstrip("/"))
        resp = safe_request("GET", url, session, _DEFAULT_TIMEOUT, _DEFAULT_RATE_LIMIT)
        if not resp or resp.status_code != 200:
            continue
        content_type = resp.headers.get("Content-Type", "")
        if "json" not in content_type:
            continue
        try:
            spec = resp.json()
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec or "paths" in spec):
            return spec
    return {}


def _mass_assignment_candidates(spec: dict, forms: list[str] | None = None) -> list[str]:
    try:
        from security_verification.mass_assignment import derive_candidate_fields

        return derive_candidate_fields(
            openapi=spec or None,
            forms=forms or [],
            extra=MASS_ASSIGN_BASELINE_FIELDS,
        )
    except Exception:  # noqa: BLE001 - keep scanner usable in minimal installs
        return list(MASS_ASSIGN_BASELINE_FIELDS)


def _read_back_mass_assignment(
    url: str,
    session,
    field: str,
    marker,
    response_data,
) -> dict | None:
    """Read the created object back and require the injected value to persist."""
    readback_url = ""
    if isinstance(response_data, dict) and response_data.get("id") not in (None, ""):
        readback_url = urljoin(url.rstrip("/") + "/", str(response_data["id"]))
    else:
        readback_url = urljoin(url.rstrip("/") + "/", "1")
    resp = safe_request(
        "GET", readback_url, session, _DEFAULT_TIMEOUT, _DEFAULT_RATE_LIMIT
    )
    if not resp or resp.status_code != 200:
        return None
    try:
        payload = resp.json()
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(payload, dict) and payload.get(field) == marker:
        return {"url": readback_url, "payload": payload}
    return None


def _session_auth_headers(session) -> dict[str, str]:
    """Extract the scanner session's real auth headers for a re-verifying oracle."""
    headers: dict[str, str] = {}
    try:
        for name in ("Authorization", "authorization"):
            value = session.headers.get(name)
            if value:
                headers["Authorization"] = str(value)
                break
    except Exception:  # noqa: BLE001 - a session without headers is valid
        pass
    try:
        cookie = "; ".join(f"{item.name}={item.value}" for item in session.cookies)
        if cookie:
            headers["Cookie"] = cookie
    except Exception:  # noqa: BLE001 - a session without cookies is valid
        pass
    return headers


def _check_mass_assignment(target_url, session, findings, *, spec=None, approved_lab=False):
    """Schema-driven candidates with read-back proof; extras alone are not findings."""
    spec = spec if spec is not None else _fetch_openapi_spec(target_url, session)
    candidates = _mass_assignment_candidates(spec)[:12]
    try:
        from security_verification.mass_assignment import (
            MARKER_VALUES,
            PRIVILEGED_FIELDS,
        )
    except Exception:  # noqa: BLE001
        PRIVILEGED_FIELDS = frozenset({"is_admin", "admin", "role", "privileged", "permissions", "owner"})
        MARKER_VALUES = {
            "is_admin": True,
            "role": "admin",
            "credit_limit": 999999,
            "card_limit": 999999,
            "funding_limit": 999999,
            "balance": 999999,
            "exchange_rate": 999999,
        }
    api_paths: list[str] = []
    if isinstance(spec, dict):
        for route, methods in (spec.get("paths") or {}).items():
            if (
                isinstance(route, str)
                and isinstance(methods, dict)
                and any(str(m).lower() in {"post", "put", "patch"} for m in methods)
                and route not in api_paths
            ):
                api_paths.append(route)
    api_paths.extend(
        path
        for path in ("/api/cards", "/api/v1/users", "/api/users", "/api/v1/accounts", "/api/accounts")
        if path not in api_paths
    )
    tested = 0
    for path in api_paths[:8]:
        url = urljoin(target_url, path.lstrip("/"))
        for field in candidates:
            if tested >= 16:
                break
            if field in PRIVILEGED_FIELDS and not approved_lab:
                continue
            marker = MARKER_VALUES.get(field, "argus-marker")
            payload = {field: marker}
            tested += 1
            try:
                resp = safe_request(
                    "POST",
                    url,
                    session,
                    _DEFAULT_TIMEOUT,
                    _DEFAULT_RATE_LIMIT,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                )
            except requests.RequestException:
                logger.debug("Mass assignment request failed for %s", url)
                continue
            if not resp or resp.status_code not in (200, 201):
                continue
            try:
                data = resp.json()
            except (json.JSONDecodeError, ValueError):
                continue
            readback = _read_back_mass_assignment(url, session, field, marker, data)
            if not readback:
                continue
            findings.append(
                make_finding(
                    "MASS_ASSIGNMENT",
                    "HIGH",
                    url,
                    {
                        "payload": payload,
                        "field": field,
                        "after": readback["payload"].get(field),
                        "readback_url": readback["url"],
                        # Verifier inputs (W4.6): a field-free baseline lets the
                        # oracle inject the candidate and prove persistence.
                        # The scanner sent exactly {field: marker}, so the
                        # baseline must not pre-populate that field (otherwise
                        # the oracle treats it as allowed and skips it).
                        "baseline_payload": {},
                        "candidate_fields": [field],
                        "allowed_fields": [],
                        "identity_headers": _session_auth_headers(session),
                        "allow_privileged": bool(approved_lab),
                        "readback": json.dumps(readback["payload"])[:300],
                        "response_preview": json.dumps(data)[:200],
                    },
                    0.9,
                )
            )
            break


def _check_openapi_discovery(target_url, session, findings):
    for path in OPENAPI_PATHS:
        url = urljoin(target_url, path.lstrip("/"))
        resp = safe_request("GET", url, session, _DEFAULT_TIMEOUT, _DEFAULT_RATE_LIMIT)
        if not resp or resp.status_code != 200:
            continue
        content_type = resp.headers.get("Content-Type", "")
        if "json" not in content_type:
            continue
        try:
            spec = resp.json()
            if "openapi" in spec or "swagger" in spec or "paths" in spec:
                endpoints = list(spec.get("paths", {}).keys())[:10]
                findings.append(
                    make_finding(
                        "OPENAPI_SPEC_EXPOSED",
                        "MEDIUM",
                        url,
                        {
                            "spec_type": "openapi" if "openapi" in spec else "swagger",
                            "endpoints_exposed": endpoints,
                            "spec_preview": json.dumps(spec)[:200],
                        },
                        0.9,
                    )
                )
                break
        except json.JSONDecodeError:
            logger.debug("OpenAPI discovery: failed to parse JSON from %s", url)


def _check_jwt_algorithm_confusion(target_url, session, findings):
    resp = safe_request(
        "GET", target_url, session, _DEFAULT_TIMEOUT, _DEFAULT_RATE_LIMIT
    )
    if not resp:
        return

    jwts = re.findall(JWT_PATTERN, resp.text)
    js_urls = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', resp.text)
    for js_url in js_urls[:5]:
        if not js_url.startswith("http"):
            js_url = urljoin(target_url, js_url)
        js_resp = safe_request(
            "GET", js_url, session, _DEFAULT_TIMEOUT, _DEFAULT_RATE_LIMIT
        )
        if js_resp and js_resp.status_code == 200:
            jwts.extend(re.findall(JWT_PATTERN, js_resp.text))

    jwts = list(set(jwts))[:3]
    for jwt_token in jwts:
        finding = test_jwt_alg_none(
            jwt_token=jwt_token,
            target_url=target_url,
            request_func=lambda url, headers: safe_request(
                "GET",
                url,
                session,
                _DEFAULT_TIMEOUT,
                _DEFAULT_RATE_LIMIT,
                headers=headers,
            ),
        )
        if finding:
            findings.append(
                make_finding(
                    finding["type"],
                    finding["severity"],
                    finding["endpoint"],
                    finding["evidence"],
                    finding["confidence"],
                )
            )
            return


class ApiCheck:
    def __init__(self):
        self.name = "api"

    def check(self, target_url: str, session, findings: list) -> list[dict]:
        spec = _fetch_openapi_spec(target_url, session)
        _check_mass_assignment(target_url, session, findings, spec=spec)
        _ = spec
        _check_openapi_discovery(target_url, session, findings)
        _check_jwt_algorithm_confusion(target_url, session, findings)
        return findings
