"""Classify an HTTP response as origin, edge, or challenge.

When an assessment runs behind a CDN or WAF, a 403/429/503 can mean the target
rejected a request or the edge challenged the client. Recording which happened
keeps a blocked probe from being written down as a negative target result.
The classification is based only on observable response metadata; it never
changes scope, authorization, or a verification verdict.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_STATUS_LINE_RE = re.compile(r"\bHTTP/\d(?:\.\d)?\s+(\d{3})\b", re.I)
_HEADER_LINE_RE = re.compile(
    r"(?im)^\s*(server|cf-ray|cf-mitigated|cf-cache-status|cf-request-id|"
    r"x-amz-cf-id|x-azure-ref|x-served-by|x-cache|akamai-grn|x-powered-by|"
    r"x-aspnet-version|x-nginx|x-apache|content-type)\s*:\s*(.+?)\s*$"
)

_CHALLENGE_BODY_MARKERS = (
    "just a moment",
    "checking your browser",
    "cf-challenge",
    "captcha",
    "attention required! | cloudflare",
    "access denied | cloudflare",
)
_EDGE_HEADERS = (
    "cf-ray",
    "cf-cache-status",
    "cf-request-id",
    "x-amz-cf-id",
    "x-azure-ref",
    "x-served-by",
    "x-cache",
    "akamai-grn",
)
_ORIGIN_ERROR_HEADERS = ("x-powered-by", "x-aspnet-version", "x-nginx", "x-apache")


def _header(headers: Mapping[str, Any] | None, name: str) -> str:
    if not headers:
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value or "")
    return ""


def has_edge_headers(headers: Mapping[str, Any] | None) -> bool:
    if not headers:
        return False
    lowered = {str(key).lower() for key in headers}
    return any(name in lowered for name in _EDGE_HEADERS)


def classify_response_provenance(
    response: Mapping[str, Any] | None = None,
    *,
    status_code: int | None = None,
    headers: Mapping[str, Any] | None = None,
    body: str = "",
) -> dict[str, Any]:
    """Return a bounded provenance record for one observed response."""
    data = response if isinstance(response, Mapping) else {}
    if status_code is None:
        status_code = data.get("status_code", data.get("statusCode"))
    if headers is None:
        headers = data.get("headers") if isinstance(data.get("headers"), Mapping) else None
    if not body:
        body = str(
            data.get("body_preview")
            or data.get("bodyPreview")
            or data.get("body")
            or ""
        )
    try:
        code = int(status_code) if status_code is not None else None
    except (TypeError, ValueError):
        code = None

    server = _header(headers, "server").lower()
    cf_mitigated = _header(headers, "cf-mitigated").lower()
    edge = has_edge_headers(headers) or "cloudflare" in server or "akamai" in server
    body_lower = body.lower()
    body_marker = next(
        (marker for marker in _CHALLENGE_BODY_MARKERS if marker in body_lower),
        "",
    )
    challenge = bool(
        cf_mitigated == "challenge"
        or body_marker
        or (code in (403, 429, 503) and body_marker)
    )
    if challenge:
        layer = "challenge"
        edge_reached = True
        origin_reached = False
    elif edge:
        layer = "edge"
        edge_reached = True
        origin_reached = True
    else:
        layer = "origin"
        edge_reached = False
        origin_reached = True

    return {
        "layer": layer,
        "status_code": code,
        "edge_reached": edge_reached,
        "origin_reached": origin_reached,
        "challenge": challenge,
        "challenge_marker": body_marker,
        "edge": edge,
        "server": server[:80],
        "cf_ray": _header(headers, "cf-ray")[:80],
        "cf_mitigated": cf_mitigated[:40],
        "cache_status": _header(headers, "cf-cache-status")[:40],
        "origin_marked": any(_header(headers, name) for name in _ORIGIN_ERROR_HEADERS),
    }


def classify_text_provenance(text: str | bytes | None) -> dict[str, Any] | None:
    """Classify HTTP-like metadata found in raw tool output.

    Returns None when the text carries no HTTP status line, edge header or
    challenge marker, so plain command output is left alone.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="ignore")
    raw = str(text or "")
    if not raw.strip():
        return None
    status_matches = _STATUS_LINE_RE.findall(raw)
    status = int(status_matches[-1]) if status_matches else None
    headers: dict[str, str] = {}
    for name, value in _HEADER_LINE_RE.findall(raw):
        key = name.lower()
        if key not in headers:
            headers[key] = value.strip()[:200]
    lower = raw.lower()
    has_marker = any(marker in lower for marker in _CHALLENGE_BODY_MARKERS)
    if status is None and not headers and not has_marker:
        return None
    provenance = classify_response_provenance(
        status_code=status,
        headers=headers or None,
        body=raw[:20000],
    )
    if status is None and not provenance.get("edge") and not provenance.get("challenge"):
        return None
    return provenance
