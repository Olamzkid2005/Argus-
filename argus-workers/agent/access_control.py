"""Evidence-driven access-control boundary investigation for offensive subagents.

This module extends Argus's existing investigation stack rather than adding a
parallel engine. It provides the structured objects and decision logic that
the existing Blitz subagent, hypothesis store, dual-graph, SPEC service,
verification authority, policy gate and report generator use when an
investigation meets an authentication, authorization, identity or enrolment
barrier.

The central rule is that an access-control denial is an investigation object,
not an input-guessing problem. A status code alone never proves an internal
authentication state: classifications are evidence-backed, confidence is
explicit, and unresolved uncertainty is kept as uncertainty.

Data flow::

    tool result / HTTP observation
        -> AccessControlObservation (sanitized, evidence-linked)
        -> BoundaryClassification (explicit protocol evidence, or ambiguous)
        -> AccessControlBoundary (structured investigation object)
        -> IdentityModel + SecurityModel (separate states, facts vs hypotheses)
        -> BoundaryHypothesis (12 required fields, evidence-backed)
        -> adaptive test record + verification outcome
        -> existing HypothesisStore / DualGraphActivator / SPEC / verification
        -> structured report section

No class here sends a network request, authorizes an action or promotes a
finding to verified on its own. Execution stays behind the existing
``ExecutionEngine`` / AEE / ``runtime.engagement_policy`` gates, and verified
outcomes require the authoritative persisted verification record
(:mod:`spec.verification_authority`).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from utils.logging_utils import REDACTED, redact_string, redact_value

# ── vocabulary ──────────────────────────────────────────────────────────


BOUNDARY_MISSING_AUTHENTICATION = "missing_authentication_mechanism"
BOUNDARY_INVALID_IDENTITY = "invalid_identity"
BOUNDARY_AUTHENTICATION_FAILURE = "authentication_failure"
BOUNDARY_AUTHORIZATION_FAILURE = "authorization_failure"
BOUNDARY_ENROLMENT_REQUIREMENT = "enrolment_requirement"
BOUNDARY_AMBIGUOUS = "ambiguous_denial"

BOUNDARY_KINDS = (
    BOUNDARY_MISSING_AUTHENTICATION,
    BOUNDARY_INVALID_IDENTITY,
    BOUNDARY_AUTHENTICATION_FAILURE,
    BOUNDARY_AUTHORIZATION_FAILURE,
    BOUNDARY_ENROLMENT_REQUIREMENT,
    BOUNDARY_AMBIGUOUS,
)

IDENTITY_UNKNOWN = "identity_unknown"
IDENTITY_PRESENTED = "identity_presented"
IDENTITY_APPARENTLY_RECOGNISED = "identity_apparently_recognised"
AUTHENTICATION_VERIFIED = "authentication_verified"
ENROLMENT_VERIFIED = "enrolment_verified"
AUTHORIZATION_VERIFIED = "authorization_verified"
IDENTITY_CONFLICTING = "conflicting"

IDENTITY_STAGES = (
    IDENTITY_UNKNOWN,
    IDENTITY_PRESENTED,
    IDENTITY_APPARENTLY_RECOGNISED,
    AUTHENTICATION_VERIFIED,
    ENROLMENT_VERIFIED,
    AUTHORIZATION_VERIFIED,
)

LIFECYCLE_STAGES = (
    "identity_creation",
    "identity_issuance",
    "identity_presentation",
    "identity_validation",
    "enrolment",
    "authorization",
    "resource_access",
)

VERIFICATION_HYPOTHESIS_GENERATED = "hypothesis_generated"
VERIFICATION_TEST_EXECUTED = "test_executed"
VERIFICATION_BEHAVIOUR_OBSERVED = "behaviour_observed"
VERIFICATION_POSSIBLE_WEAKNESS = "possible_weakness_identified"
VERIFICATION_WEAKNESS_REPRODUCED = "weakness_reproduced"
VERIFICATION_VULNERABILITY_VERIFIED = "vulnerability_verified"
VERIFICATION_VULNERABILITY_REJECTED = "vulnerability_rejected"
VERIFICATION_INCONCLUSIVE = "inconclusive_investigation"

VERIFICATION_OUTCOMES = (
    VERIFICATION_HYPOTHESIS_GENERATED,
    VERIFICATION_TEST_EXECUTED,
    VERIFICATION_BEHAVIOUR_OBSERVED,
    VERIFICATION_POSSIBLE_WEAKNESS,
    VERIFICATION_WEAKNESS_REPRODUCED,
    VERIFICATION_VULNERABILITY_VERIFIED,
    VERIFICATION_VULNERABILITY_REJECTED,
    VERIFICATION_INCONCLUSIVE,
)

HYPOTHESIS_STATUSES = (
    "introduced",
    "testing",
    "supported",
    "rejected",
    "inconclusive",
)

REPLAN_REFINE = "refine_hypothesis"
REPLAN_PREREQUISITE = "investigate_prerequisite"
REPLAN_SWITCH_BRANCH = "switch_branch"
REPLAN_GATHER = "gather_information"
REPLAN_STOP = "stop"
REPLAN_CONTINUE = "continue"

REPLAN_ACTIONS = (
    REPLAN_CONTINUE,
    REPLAN_REFINE,
    REPLAN_PREREQUISITE,
    REPLAN_SWITCH_BRANCH,
    REPLAN_GATHER,
    REPLAN_STOP,
)

#: Boundary observations that mean the investigation is looking at a denial.
DENIAL_STATUSES = frozenset({401, 403, 407})

#: Methods that change state unless the engagement explicitly permits them.
READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_SNAKE_CODE_RE = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+){1,4}\b")
_HEADER_HINT_RE = re.compile(
    r"\b((?:X|CF|Proxy|Ssl|SSL|TLS)-[A-Za-z0-9-]{2,}|[A-Za-z0-9-]+-(?:Peer|Identity|Cert|Certificate|Client))\b"
)
_REQUIRED_HEADER_RE = re.compile(
    r"(?:required|missing|expects?|supply|include)\s+(?:request\s+)?header[:\s]+[\"'`]?([A-Za-z0-9-]+)",
    re.IGNORECASE,
)
_CHALLENGE_RE = re.compile(r"\b(Basic|Bearer|Negotiate|Digest|Mutual|Certificate)\b")

_IDENTITY_MARKERS = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _clean_text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, default=str, sort_keys=True)
    try:
        text = redact_string(text)
    except Exception:  # noqa: BLE001 - redaction must not fail a recording
        text = text
    return text if len(text) <= limit else text[:limit] + "…"


def _clean_value(value: Any, limit: int = 4000) -> Any:
    """Redacted, JSON-safe, bounded copy of an arbitrary value."""
    try:
        redacted = redact_value(value)
    except Exception:  # noqa: BLE001 - fail closed with a placeholder
        redacted = REDACTED
    payload = json.dumps(redacted, default=str, sort_keys=True)
    if len(payload) > limit:
        return payload[:limit] + "…"
    return redacted


def _clean_headers(headers: Any) -> dict[str, str]:
    """Keep header names; redact credential-shaped values."""
    cleaned: dict[str, str] = {}
    if not isinstance(headers, dict):
        return cleaned
    for raw_name, raw_value in list(headers.items())[:80]:
        name = str(raw_name or "").strip()
        if not name:
            continue
        value = "" if raw_value is None else str(raw_value)
        lowered = name.lower().replace("_", "-")
        if lowered in {
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
        } or any(token in lowered for token in ("secret", "token", "password", "session")):
            value = REDACTED
        else:
            try:
                value = redact_string(value)
            except Exception:  # noqa: BLE001
                pass
        cleaned[name] = value[:1000]
    return cleaned


def _normalize_space(value: Any) -> str:
    return " ".join(str(value or "").strip().split())


def normalize_header_name(name: Any) -> str:
    return _normalize_space(name).lower().replace("_", "-")


def _decode_representation(text: str) -> str:
    """Collapse common re-encodings of the same identifier value.

    Header casing, whitespace, surrounding quotes, percent-encoding, JSON
    string escaping, hex and base64 representations of the same bytes are one
    representation for redundancy detection. This is deliberately only used
    for equality fingerprints, never for authorization decisions.
    """
    value = text.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    if "%" in value:
        try:
            value = unquote(value)
        except Exception:  # noqa: BLE001
            pass
    if value.startswith("{") or value.startswith("["):
        try:
            value = json.dumps(json.loads(value), sort_keys=True, separators=(",", ":"))
        except (ValueError, TypeError):
            pass
    # Hex-encoded printable ASCII.
    if len(value) >= 4 and len(value) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", value):
        try:
            decoded = bytes.fromhex(value).decode("utf-8")
            if decoded and all(ch.isprintable() for ch in decoded):
                value = decoded
        except (ValueError, UnicodeDecodeError):
            pass
    # Base64-encoded printable ASCII (bounded so long tokens cannot explode).
    if 4 <= len(value) <= 4096 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", value) and (
        "=" in value or len(value) % 4 == 0
    ):
        try:
            padded = value + "=" * (-len(value) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
            if decoded and all(ch.isprintable() for ch in decoded):
                value = decoded
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    return _normalize_space(value).casefold()


def normalize_identity_value(value: Any) -> str:
    return _decode_representation(str(value or ""))


def normalize_url(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "//" + text.lstrip("/")
    parts = urlsplit(text)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.sort()
    normalized_query = "&".join(
        f"{key}={_decode_representation(value)}" for key, value in query
    )
    return urlunsplit((scheme, netloc, path, normalized_query, ""))


def service_of(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    parts = urlsplit(text if "://" in text else "//" + text.lstrip("/"))
    host = (parts.hostname or "").lower()
    if not host:
        return text.split("/")[0].lower()
    if parts.port:
        return f"{host}:{parts.port}"
    return host


def _normalize_body(body: Any) -> str:
    if body in (None, ""):
        return ""
    if isinstance(body, (dict, list)):
        try:
            return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return str(body)
    text = str(body).strip()
    if text.startswith("{") or text.startswith("["):
        try:
            return json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            pass
    return _normalize_space(text)


_TRANSPORT_HEADERS = frozenset(
    {
        "host",
        "connection",
        "content-length",
        "accept",
        "accept-encoding",
        "user-agent",
    }
)


def request_fingerprint(
    method: str,
    url: str,
    headers: dict[str, Any] | None = None,
    body: Any = None,
    *,
    tool: str = "",
) -> str:
    """Stable fingerprint of an HTTP request's investigative substance.

    Case, order and encoding changes to the same parameters produce the same
    fingerprint. Different identity values, paths, methods or header names do
    not.
    """
    normalized_headers: dict[str, str] = {}
    for name, value in (headers or {}).items():
        key = normalize_header_name(name)
        if not key or key in _TRANSPORT_HEADERS:
            continue
        normalized_headers[key] = normalize_identity_value(value)
    material = json.dumps(
        {
            "tool": str(tool or "").strip().lower(),
            "method": str(method or "GET").strip().upper(),
            "url": normalize_url(url),
            "headers": normalized_headers,
            "body": _normalize_body(body).casefold(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def response_pattern(status: int, error_codes: list[str], body: Any = "") -> str:
    """Pattern for repeated-response detection independent of value formatting."""
    shape = _clean_text(body, 1500).casefold()
    shape = re.sub(r"\b(?:[0-9a-f]{8,}|[A-Za-z0-9_-]{16,}|\d+)\b", "<value>", shape)
    shape = _normalize_space(shape)
    material = json.dumps(
        {
            "status": int(status or 0),
            "codes": sorted(str(code).lower() for code in error_codes if code),
            "shape": shape[:600],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


# ── screenshot-free HTTP evidence extraction ────────────────────────────


def normalize_request_arguments(arguments: dict[str, Any] | None) -> dict[str, Any]:
    """Merge method/headers/body/url from an ``extra`` JSON argument, if any."""
    args = dict(arguments or {})
    extra = args.get("extra")
    if isinstance(extra, str) and extra.strip():
        try:
            extra = json.loads(extra)
        except (ValueError, TypeError):
            extra = {}
    if isinstance(extra, dict):
        for key in ("method", "headers", "body", "url"):
            if key not in args and key in extra:
                args[key] = extra[key]
    return args


def extract_http_observation(
    *,
    output: Any = "",
    findings: Any = None,
    arguments: dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any] | None:
    """Extract one HTTP response observation from a tool result, if present.

    Understands the structured JSON output of the ``http_request`` probe, raw
    ``HTTP/1.1 <status>`` output, and findings that carry an ``http_response``
    / ``evidence.http_response`` object. Returns ``None`` when the tool result
    contains no observable HTTP response: absence of evidence is not evidence.
    """
    arguments = normalize_request_arguments(arguments)
    method = str(arguments.get("method") or "GET").upper()
    request_headers = arguments.get("headers")
    if isinstance(request_headers, str):
        try:
            request_headers = json.loads(request_headers)
        except (ValueError, TypeError):
            request_headers = {}
    if not isinstance(request_headers, dict):
        request_headers = {}
    url = str(
        arguments.get("url")
        or arguments.get("target")
        or target
        or ""
    )
    body: Any = ""

    def _absorb(payload: Any) -> dict[str, Any] | None:
        if not isinstance(payload, dict):
            return None
        http = payload.get("http") if isinstance(payload.get("http"), dict) else {}
        source = http or payload
        status = source.get("status")
        if status is None:
            status = source.get("status_code")
        if status is None:
            return None
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            return None
        headers = source.get("headers") or source.get("response_headers") or {}
        if isinstance(headers, list):
            parsed: dict[str, str] = {}
            for item in headers[:80]:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    parsed[str(item[0])] = str(item[1])
                elif isinstance(item, str) and ":" in item:
                    name, _, value = item.partition(":")
                    parsed[name.strip()] = value.strip()
            headers = parsed
        resp_body = source.get("body")
        if resp_body is None:
            resp_body = source.get("response_body")
        if resp_body is None:
            resp_body = source.get("text")
        return {
            "method": str(source.get("method") or method).upper(),
            "url": str(source.get("url") or url),
            "request_headers": request_headers or source.get("request_headers") or {},
            "request_body": arguments.get("body", body)
            if arguments.get("body", body) not in (None, "")
            else source.get("request_body", ""),
            "status": status_int,
            "response_headers": headers if isinstance(headers, dict) else {},
            "response_body": resp_body if resp_body is not None else "",
            "tls": source.get("tls") if isinstance(source.get("tls"), dict) else {},
            "redirects": source.get("redirects") if isinstance(source.get("redirects"), list) else [],
        }

    parsed_output: Any = None
    if isinstance(output, (dict, list)):
        parsed_output = output
    elif isinstance(output, str) and output.strip():
        text = output.strip()
        # The tool may print a JSON object on one or more lines.
        try:
            parsed_output = json.loads(text)
        except (ValueError, TypeError):
            parsed_output = None
        if parsed_output is None:
            for line in reversed(text.splitlines()):
                candidate = line.strip()
                if candidate.startswith("{") and candidate.endswith("}"):
                    try:
                        parsed_output = json.loads(candidate)
                        break
                    except (ValueError, TypeError):
                        continue
        if parsed_output is None:
            match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", text)
            if match:
                status = int(match.group(1))
                headers: dict[str, str] = {}
                head, _, rest = text.partition("\r\n\r\n")
                if head == text:
                    head, _, rest = text.partition("\n\n")
                for line in head.splitlines()[1:]:
                    if ":" in line:
                        name, _, value = line.partition(":")
                        if _HEADER_NAME_RE.match(name.strip()):
                            headers[name.strip()] = value.strip()
                return {
                    "method": method,
                    "url": url,
                    "request_headers": request_headers,
                    "request_body": arguments.get("body", ""),
                    "status": status,
                    "response_headers": headers,
                    "response_body": rest[:16000],
                    "tls": {},
                    "redirects": [],
                }
    def _unwrap_data(payload: Any, depth: int = 0) -> dict[str, Any] | None:
        if depth > 3:
            return None
        if isinstance(payload, dict):
            absorbed = _absorb(payload)
            if absorbed:
                return absorbed
            data = payload.get("data")
            if isinstance(data, dict):
                return _unwrap_data(data, depth + 1)
            if isinstance(data, str) and data.strip():
                nested = _parse_json_from_text(data)
                if nested is not None:
                    return _unwrap_data(nested, depth + 1)
        return None

    def _parse_json_from_text(text: str) -> Any:
        stripped = text.strip()
        if not stripped:
            return None
        try:
            return json.loads(stripped)
        except (ValueError, TypeError):
            pass
        for line in reversed(stripped.splitlines()):
            candidate = line.strip()
            if candidate.startswith("{") and candidate.endswith("}"):
                try:
                    return json.loads(candidate)
                except (ValueError, TypeError):
                    continue
        return None

    if isinstance(parsed_output, dict):
        absorbed = _unwrap_data(parsed_output)
        if absorbed:
            return absorbed
    elif isinstance(output, str) and not parsed_output:
        # Tool launchers may append stderr lines around the JSON output.
        for line in reversed(output.strip().splitlines()):
            candidate = line.strip()
            if candidate.startswith("{") and candidate.endswith("}"):
                try:
                    absorbed = _unwrap_data(json.loads(candidate))
                except (ValueError, TypeError):
                    absorbed = None
                if absorbed:
                    return absorbed
    if isinstance(findings, list):
        for finding in findings[:20]:
            if not isinstance(finding, dict):
                continue
            candidates = [finding]
            evidence = finding.get("evidence")
            if isinstance(evidence, dict):
                candidates.append(evidence)
                if isinstance(evidence.get("http_response"), dict):
                    candidates.append(evidence["http_response"])
            if isinstance(finding.get("http_response"), dict):
                candidates.append(finding["http_response"])
            for candidate in candidates:
                absorbed = _absorb(candidate)
                if absorbed:
                    absorbed["url"] = absorbed.get("url") or str(
                        finding.get("endpoint") or finding.get("url") or url
                    )
                    return absorbed
    return None


# ── structured evidence capture ──────────────────────────────────────────


@dataclass
class AccessControlObservation:
    """One structured observation of a request/response against a resource."""

    observation_id: str
    engagement_id: str
    target: str
    resource: str
    service: str
    method: str
    status: int
    tool: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    auth_error_codes: list[str] = field(default_factory=list)
    required_headers: list[str] = field(default_factory=list)
    tls: dict[str, Any] = field(default_factory=dict)
    redirects: list[dict[str, Any]] = field(default_factory=list)
    prior_request_refs: list[str] = field(default_factory=list)
    scope_context: dict[str, Any] = field(default_factory=dict)
    execution_ref: str = ""
    policy_decision: str = ""
    classification: str = BOUNDARY_AMBIGUOUS
    classification_basis: str = ""
    classification_confidence: str = "unknown"
    alternatives: list[str] = field(default_factory=list)
    uncertainty: list[str] = field(default_factory=list)
    identity_presented: bool = False
    identity_headers: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=_now_iso)
    expected_result: str = ""
    verification_outcome: str = VERIFICATION_BEHAVIOUR_OBSERVED
    supporting_evidence_refs: list[str] = field(default_factory=list)

    @property
    def denied(self) -> bool:
        return self.status in DENIAL_STATUSES or self.status >= 400

    def evidence_record(self) -> dict[str, Any]:
        """Structured evidence block (never contains raw credentials)."""
        return {
            "engagement_id": self.engagement_id,
            "observation_id": self.observation_id,
            "target": self.target,
            "resource": self.resource,
            "hypothesis_id": "",
            "test_id": "",
            "timestamp": self.timestamp,
            "tool": self.tool,
            "request": {
                "method": self.method,
                "url": self.resource,
                "headers": self.request_headers,
                "body": self.request_body,
            },
            "response": {
                "status": self.status,
                "headers": self.response_headers,
                "body": self.response_body,
            },
            "status": self.status,
            "headers": self.response_headers,
            "auth_error_codes": list(self.auth_error_codes),
            "required_headers": list(self.required_headers),
            "tls": self.tls,
            "redirects": list(self.redirects),
            "execution_policy_decision": self.policy_decision,
            "observed_result": self.response_body[:800],
            "expected_result": self.expected_result,
            "verification_outcome": self.verification_outcome,
            "supporting_evidence_refs": list(self.supporting_evidence_refs),
            "execution_ref": self.execution_ref,
            "classification": self.classification,
            "classification_basis": self.classification_basis,
            "classification_confidence": self.classification_confidence,
            "alternatives": list(self.alternatives),
            "uncertainty": list(self.uncertainty),
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "engagement_id": self.engagement_id,
            "target": self.target,
            "resource": self.resource,
            "service": self.service,
            "method": self.method,
            "status": self.status,
            "tool": self.tool,
            "request_headers": self.request_headers,
            "response_headers": self.response_headers,
            "response_body": self.response_body,
            "auth_error_codes": list(self.auth_error_codes),
            "required_headers": list(self.required_headers),
            "tls": self.tls,
            "redirects": list(self.redirects),
            "prior_request_refs": list(self.prior_request_refs),
            "scope_context": self.scope_context,
            "execution_ref": self.execution_ref,
            "policy_decision": self.policy_decision,
            "classification": self.classification,
            "classification_basis": self.classification_basis,
            "classification_confidence": self.classification_confidence,
            "alternatives": list(self.alternatives),
            "uncertainty": list(self.uncertainty),
            "identity_presented": self.identity_presented,
            "identity_headers": list(self.identity_headers),
            "timestamp": self.timestamp,
            "expected_result": self.expected_result,
            "verification_outcome": self.verification_outcome,
            "supporting_evidence_refs": list(self.supporting_evidence_refs),
        }


# ── classification ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class BoundaryClassification:
    primary: str
    alternatives: tuple[str, ...] = ()
    confidence: str = "unknown"
    basis: str = ""
    error_codes: tuple[str, ...] = ()
    required_headers: tuple[str, ...] = ()
    uncertainty: tuple[str, ...] = ()
    denied: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "primary": self.primary,
            "alternatives": list(self.alternatives),
            "confidence": self.confidence,
            "basis": self.basis,
            "error_codes": list(self.error_codes),
            "required_headers": list(self.required_headers),
            "uncertainty": list(self.uncertainty),
            "denied": self.denied,
        }


def _body_mapping(body: Any) -> dict[str, Any]:
    if isinstance(body, dict):
        return body
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            parsed = json.loads(body)
            return parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            return {}
    return {}


def extract_error_codes(body: Any, headers: dict[str, Any] | None = None) -> list[str]:
    """Extract protocol error identifiers without treating prose as proof."""
    codes: list[str] = []
    mapping = _body_mapping(body)

    def add(value: Any) -> None:
        text = _normalize_space(value).lower().replace("-", "_").replace(":", "_")
        if not text or len(text) > 120:
            return
        if text not in codes:
            codes.append(text)

    for key in ("error", "error_code", "code", "reason", "detail"):
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            add(value)
            for token in _SNAKE_CODE_RE.findall(value.lower()):
                add(token)
        elif isinstance(value, dict):
            for sub_key in ("code", "id", "message", "reason"):
                if isinstance(value.get(sub_key), str):
                    add(value[sub_key])
                    for token in _SNAKE_CODE_RE.findall(str(value[sub_key]).lower()):
                        add(token)
    text = _clean_text(body, 4000)
    for token in _SNAKE_CODE_RE.findall(text.lower()):
        add(token)
    return codes[:20]


def extract_required_headers(
    body: Any, headers: dict[str, Any] | None = None
) -> list[str]:
    """Header names the response explicitly names (not guessed identifiers)."""
    found: list[str] = []
    mapping = _body_mapping(body)

    def add(name: Any) -> None:
        text = str(name or "").strip()
        if not text or len(text) > 80 or not _HEADER_NAME_RE.match(text):
            return
        lowered = text.lower()
        if lowered not in {item.lower() for item in found}:
            found.append(text)

    for key in (
        "required_header",
        "required_headers",
        "requires_header",
        "header",
        "headers",
    ):
        value = mapping.get(key)
        if isinstance(value, str):
            add(value)
        elif isinstance(value, (list, tuple)):
            for item in value[:10]:
                add(item)
    for key, value in (headers or {}).items():
        if normalize_header_name(key) == "www-authenticate" and str(value).strip():
            match = _CHALLENGE_RE.search(str(value))
            if match:
                add(f"Authorization ({match.group(1)})")
    text = _clean_text(body, 4000)
    for match in _REQUIRED_HEADER_RE.finditer(text):
        add(match.group(1))
    for match in _HEADER_HINT_RE.finditer(text):
        add(match.group(1))
    return found[:12]


def _identity_headers_presented(headers: dict[str, Any] | None) -> list[str]:
    present: list[str] = []
    for name, value in (headers or {}).items():
        lowered = normalize_header_name(name)
        if not lowered or value in (None, ""):
            continue
        if (
            lowered in _IDENTITY_MARKERS
            or lowered.endswith(("-peer", "-identity", "-token", "-auth"))
            or lowered.startswith("x-client")
        ) and name not in present:
            present.append(name)
    return present


def classify_response(
    *,
    status: int,
    request_headers: dict[str, Any] | None = None,
    response_headers: dict[str, Any] | None = None,
    response_body: Any = "",
    tls: dict[str, Any] | None = None,
) -> BoundaryClassification:
    """Classify a response from observable protocol evidence only.

    HTTP status alone yields ``ambiguous_denial`` with explicit alternatives.
    A specific category requires an explicit protocol signal (an error code,
    JSON error field, or authentication challenge).
    """
    status = int(status or 0)
    response_headers = response_headers if isinstance(response_headers, dict) else {}
    tls = tls if isinstance(tls, dict) else {}
    identity_headers = _identity_headers_presented(request_headers)
    identity_presented = bool(identity_headers) or bool(
        tls.get("client_certificate")
        or tls.get("client_cert_present")
        or str(tls.get("mutual_tls") or "").lower() in ("true", "required", "present")
    )
    codes = extract_error_codes(response_body, response_headers)
    required = extract_required_headers(response_body, response_headers)
    joined = " ".join(codes)
    denied = status in DENIAL_STATUSES or status >= 400

    challenge = ""
    for key, value in response_headers.items():
        if normalize_header_name(key) == "www-authenticate":
            challenge = str(value or "")
            break

    if not denied:
        uncertainty: list[str] = []
        if status and status < 400:
            uncertainty.append(
                "a successful HTTP status alone does not establish authorization "
                "or identity verification"
            )
        return BoundaryClassification(
            primary="",
            confidence="observation",
            basis=f"HTTP {status} is not a denial response",
            error_codes=tuple(codes),
            required_headers=tuple(required),
            uncertainty=tuple(uncertainty),
            denied=False,
        )

    kind = BOUNDARY_AMBIGUOUS
    confidence = "low"
    basis = f"HTTP {status} without a protocol signal that identifies the failure"
    uncertainty_list = [
        "an HTTP status code alone does not prove the supplied identity was recognised",
    ]
    alternatives: list[str] = []

    if any(
        marker in joined
        for marker in (
            "enroll",
            "enrol",
            "not_registered",
            "unregistered_peer",
            "pending_activation",
        )
    ):
        kind = BOUNDARY_ENROLMENT_REQUIREMENT
        confidence = "protocol_code"
        basis = f"explicit enrolment requirement in error code(s): {', '.join(codes[:4])}"
        alternatives = [BOUNDARY_AUTHORIZATION_FAILURE, BOUNDARY_AUTHENTICATION_FAILURE]
    elif any(
        marker in joined
        for marker in (
            "peer_not_identified",
            "not_identified",
            "unknown_peer",
            "peer_unknown",
            "unknown_identity",
            "identity_not_recogn",
            "unrecognized_identity",
            "unrecognised_identity",
            "invalid_peer",
            "unidentified_peer",
        )
    ):
        kind = BOUNDARY_INVALID_IDENTITY if identity_presented else BOUNDARY_AMBIGUOUS
        confidence = "protocol_code" if identity_presented else "low"
        basis = (
            f"explicit identity recognition error in error code(s): {', '.join(codes[:4])}"
            if identity_presented
            else "error code reports an unidentified peer, but the request presented no identity"
        )
        if not identity_presented:
            alternatives = [BOUNDARY_INVALID_IDENTITY, BOUNDARY_MISSING_AUTHENTICATION]
    elif any(
        marker in joined
        for marker in (
            "invalid_credential",
            "bad_credential",
            "authentication_failed",
            "auth_failed",
            "invalid_token",
            "expired_token",
            "bad_signature",
            "invalid_signature",
            "invalid_certificate",
            "certificate_verify",
            "certificate_expired",
            "invalid_auth",
        )
    ):
        kind = BOUNDARY_AUTHENTICATION_FAILURE
        confidence = "protocol_code"
        basis = f"explicit authentication failure in error code(s): {', '.join(codes[:4])}"
        alternatives = [BOUNDARY_INVALID_IDENTITY, BOUNDARY_ENROLMENT_REQUIREMENT]
    elif any(
        marker in joined
        for marker in (
            "permission_denied",
            "access_denied",
            "not_authorized",
            "not_authorised",
            "unauthorized_role",
            "insufficient_privilege",
            "insufficient_permission",
            "role_required",
            "not_permitted",
            "forbidden",
            "unauthorized",
            "unauthorised",
        )
    ):
        kind = BOUNDARY_AUTHORIZATION_FAILURE
        confidence = "protocol_code"
        basis = f"explicit authorization denial in error code(s): {', '.join(codes[:4])}"
        alternatives = [BOUNDARY_ENROLMENT_REQUIREMENT, BOUNDARY_AUTHENTICATION_FAILURE]
    elif any(
        marker in joined
        for marker in (
            "authentication_required",
            "missing_credentials",
            "credentials_required",
            "login_required",
            "no_credentials",
            "missing_token",
            "token_required",
            "identity_required",
            "header_required",
            "peer_required",
            "client_certificate_required",
        )
    ) or (
        bool(challenge)
        and not identity_presented
        and status in (401, 407)
    ):
        kind = (
            BOUNDARY_MISSING_AUTHENTICATION
            if not identity_presented
            else BOUNDARY_AUTHENTICATION_FAILURE
        )
        confidence = "protocol_code" if codes else "challenge"
        basis = (
            f"explicit credential requirement in error code(s): {', '.join(codes[:4])}"
            if codes
            else "authentication challenge with no identity presented"
        )
        alternatives = [
            BOUNDARY_INVALID_IDENTITY,
            BOUNDARY_ENROLMENT_REQUIREMENT,
            BOUNDARY_AUTHORIZATION_FAILURE,
        ]
        uncertainty_list = [
            "the challenge names an authentication scheme but not the identity issuer"
        ]

    if kind == BOUNDARY_AMBIGUOUS:
        alternatives = [
            BOUNDARY_MISSING_AUTHENTICATION,
            BOUNDARY_INVALID_IDENTITY,
            BOUNDARY_AUTHENTICATION_FAILURE,
            BOUNDARY_AUTHORIZATION_FAILURE,
            BOUNDARY_ENROLMENT_REQUIREMENT,
        ]
    return BoundaryClassification(
        primary=kind,
        alternatives=tuple(alt for alt in alternatives if alt != kind),
        confidence=confidence,
        basis=basis,
        error_codes=tuple(codes),
        required_headers=tuple(required),
        uncertainty=tuple(uncertainty_list),
        denied=True,
    )


# ── identity state and security model ────────────────────────────────────


@dataclass
class DimensionState:
    state: str = "unknown"
    basis: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    observations: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "basis": self.basis,
            "evidence_refs": list(self.evidence_refs[:20]),
            "observations": list(self.observations[-12:]),
        }


@dataclass
class IdentityModel:
    """Separate, non-boolean investigation state for identity lifecycle.

    Each dimension keeps its own state and basis. ``stage`` is the furthest
    stage backed by evidence; it is never a shortcut boolean. Conflicting
    observations are represented explicitly.
    """

    identity: DimensionState = field(default_factory=DimensionState)
    authentication: DimensionState = field(default_factory=DimensionState)
    enrolment: DimensionState = field(default_factory=DimensionState)
    authorisation: DimensionState = field(default_factory=DimensionState)
    transitions: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.identity.state or self.identity.state == "unknown":
            self.identity.state = IDENTITY_UNKNOWN

    def _transition(
        self, dimension: DimensionState, new_state: str, *, basis: str, evidence_ref: str
    ) -> None:
        if not new_state or new_state == dimension.state:
            return
        previous = dimension.state
        dimension.state = new_state
        if basis:
            dimension.basis = basis
        if evidence_ref and evidence_ref not in dimension.evidence_refs:
            dimension.evidence_refs.append(evidence_ref)
        self.transitions.append(
            {
                "dimension": "identity"
                if dimension is self.identity
                else "authentication"
                if dimension is self.authentication
                else "enrolment"
                if dimension is self.enrolment
                else "authorisation",
                "from": previous,
                "to": new_state,
                "basis": basis,
                "evidence_ref": evidence_ref,
                "at": _now_iso(),
            }
        )

    def apply(
        self,
        observation: AccessControlObservation,
        classification: BoundaryClassification,
        *,
        signals: dict[str, Any] | None = None,
    ) -> None:
        signals = signals if isinstance(signals, dict) else {}
        ref = observation.observation_id or observation.execution_ref
        primary = classification.primary
        if observation.identity_presented:
            if self.identity.state == IDENTITY_UNKNOWN:
                self._transition(
                    self.identity,
                    IDENTITY_PRESENTED,
                    basis="request presented identity material: "
                    + ", ".join(observation.identity_headers or ["client certificate"]),
                    evidence_ref=ref,
                )
            elif self.identity.state == IDENTITY_PRESENTED:
                self.identity.observations.append(
                    "identity material presented again; recognition still unverified"
                )
        if primary == BOUNDARY_ENROLMENT_REQUIREMENT and observation.identity_presented:
            if self.identity.state in (IDENTITY_PRESENTED, IDENTITY_UNKNOWN):
                self._transition(
                    self.identity,
                    IDENTITY_APPARENTLY_RECOGNISED,
                    basis=classification.basis,
                    evidence_ref=ref,
                )
        elif primary == BOUNDARY_AUTHENTICATION_FAILURE and observation.identity_presented:
            if self.identity.state in (IDENTITY_PRESENTED, IDENTITY_UNKNOWN):
                self._transition(
                    self.identity,
                    IDENTITY_APPARENTLY_RECOGNISED,
                    basis=(
                        "server returned an explicit authentication failure for the "
                        "presented identity (apparent recognition, not independent proof)"
                    ),
                    evidence_ref=ref,
                )
        elif primary == BOUNDARY_INVALID_IDENTITY and observation.identity_presented:
            if self.identity.state == IDENTITY_APPARENTLY_RECOGNISED:
                self._transition(
                    self.identity,
                    IDENTITY_CONFLICTING,
                    basis="another response reported the presented identity as unrecognised",
                    evidence_ref=ref,
                )
            else:
                self.identity.observations.append(
                    "server did not recognise the presented identity (explicit protocol code)"
                )
                if ref and ref not in self.identity.evidence_refs:
                    self.identity.evidence_refs.append(ref)

        if primary == BOUNDARY_AUTHENTICATION_FAILURE:
            self._transition(
                self.authentication,
                "failed",
                basis=classification.basis,
                evidence_ref=ref,
            )
        elif signals.get("authentication_verified") is True:
            self._transition(
                self.authentication,
                "verified",
                basis="explicit authentication confirmation from supporting evidence",
                evidence_ref=ref,
            )
        if primary == BOUNDARY_ENROLMENT_REQUIREMENT:
            self._transition(
                self.enrolment,
                "required",
                basis=classification.basis,
                evidence_ref=ref,
            )
        elif signals.get("enrolment_verified") is True:
            self._transition(
                self.enrolment,
                "verified",
                basis="enrolment confirmed by explicit supporting evidence",
                evidence_ref=ref,
            )
        if classification.denied:
            if signals.get("authorization_verified") is True:
                self._transition(
                    self.authorisation,
                    IDENTITY_CONFLICTING,
                    basis="a denial and a verified authorization observation both exist",
                    evidence_ref=ref,
                )
            elif self.authorisation.state != "verified":
                self._transition(
                    self.authorisation,
                    "denied",
                    basis=classification.basis,
                    evidence_ref=ref,
                )
        elif observation.status and observation.status < 400:
            if signals.get("authorization_verified") is True:
                self._transition(
                    self.authorisation,
                    "verified",
                    basis="authorization demonstrated and independently verified",
                    evidence_ref=ref,
                )
            elif self.authorisation.state in ("unknown", "denied"):
                self._transition(
                    self.authorisation,
                    "apparently_allowed",
                    basis=(
                        "the request returned a success status; authorization is "
                        "observed but not verified by status alone"
                    ),
                    evidence_ref=ref,
                )

    def stage(self) -> str:
        """Furthest evidence-backed identity stage (never a boolean)."""
        states = {
            self.identity.state,
            self.authentication.state,
            self.enrolment.state,
            self.authorisation.state,
        }
        if IDENTITY_CONFLICTING in states:
            return IDENTITY_CONFLICTING
        if self.authorisation.state == "verified":
            return AUTHORIZATION_VERIFIED
        if self.enrolment.state == "verified":
            return ENROLMENT_VERIFIED
        if self.authentication.state == "verified":
            return AUTHENTICATION_VERIFIED
        if self.identity.state == IDENTITY_APPARENTLY_RECOGNISED:
            return IDENTITY_APPARENTLY_RECOGNISED
        if self.identity.state == IDENTITY_PRESENTED:
            return IDENTITY_PRESENTED
        return IDENTITY_UNKNOWN

    def verified_stages(self) -> list[str]:
        stages: list[str] = []
        if self.authentication.state == "verified":
            stages.append(AUTHENTICATION_VERIFIED)
        if self.enrolment.state == "verified":
            stages.append(ENROLMENT_VERIFIED)
        if self.authorisation.state == "verified":
            stages.append(AUTHORIZATION_VERIFIED)
        return stages

    def as_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage(),
            "identity": self.identity.as_dict(),
            "authentication": self.authentication.as_dict(),
            "enrolment": self.enrolment.as_dict(),
            "authorisation": self.authorisation.as_dict(),
            "verified_stages": self.verified_stages(),
            "transitions": list(self.transitions[-30:]),
        }


@dataclass
class SecurityModel:
    """Evidence-backed model of the identity and access lifecycle."""

    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    confirmed_facts: list[dict[str, Any]] = field(default_factory=list)
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    unresolved_questions: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        for stage in LIFECYCLE_STAGES:
            self.stages.setdefault(
                stage,
                {
                    "state": "unknown",
                    "detail": "",
                    "evidence_refs": [],
                },
            )

    def _set_stage(
        self, stage: str, state: str, detail: str, evidence_ref: str = ""
    ) -> None:
        entry = self.stages.setdefault(
            stage, {"state": "unknown", "detail": "", "evidence_refs": []}
        )
        # Confirmed facts are sticky; hypotheses and unknowns can improve.
        if entry.get("state") == "confirmed_fact" and state in ("unknown", "hypothesis"):
            return
        entry["state"] = state
        if detail:
            entry["detail"] = detail[:500]
        refs = list(entry.get("evidence_refs") or [])
        if evidence_ref and evidence_ref not in refs:
            refs.append(evidence_ref)
        entry["evidence_refs"] = refs[-20:]

    def add_fact(self, fact: str, evidence_ref: str = "") -> None:
        text = str(fact or "").strip()
        if not text:
            return
        for item in self.confirmed_facts:
            if item.get("fact") == text:
                refs = list(item.get("evidence_refs") or [])
                if evidence_ref and evidence_ref not in refs:
                    refs.append(evidence_ref)
                item["evidence_refs"] = refs[-20:]
                return
        self.confirmed_facts.append(
            {
                "fact": text[:500],
                "evidence_refs": [evidence_ref] if evidence_ref else [],
            }
        )
        self.confirmed_facts = self.confirmed_facts[-40:]

    def add_hypothesis(
        self, statement: str, *, evidence_ref: str = "", reject: str = ""
    ) -> None:
        text = str(statement or "").strip()
        if not text:
            return
        for item in self.hypotheses:
            if item.get("statement") == text:
                return
        self.hypotheses.append(
            {
                "statement": text[:500],
                "status": "hypothesis",
                "evidence_refs": [evidence_ref] if evidence_ref else [],
                "reject_evidence": reject[:400],
            }
        )
        self.hypotheses = self.hypotheses[-40:]

    def add_question(self, question: str) -> None:
        text = str(question or "").strip()
        if text and text not in self.unresolved_questions:
            self.unresolved_questions.append(text[:400])
        self.unresolved_questions = self.unresolved_questions[-30:]

    def update_from_observation(
        self,
        observation: AccessControlObservation,
        classification: BoundaryClassification,
    ) -> None:
        ref = observation.observation_id or observation.execution_ref
        if observation.identity_headers:
            self._set_stage(
                "identity_presentation",
                "confirmed_fact",
                "request presents identity material in header(s): "
                + ", ".join(observation.identity_headers),
                ref,
            )
            for header in observation.identity_headers:
                self.add_fact(
                    f"request presents identity header {header}",
                    ref,
                )
        elif observation.tls.get("client_certificate"):
            self._set_stage(
                "identity_presentation",
                "confirmed_fact",
                "request presents a TLS client certificate",
                ref,
            )
        if observation.required_headers:
            for header in observation.required_headers:
                self.add_fact(f"response names required header/credential: {header}", ref)
            self._set_stage(
                "identity_presentation",
                "confirmed_fact",
                "response names required request header/credential: "
                + ", ".join(observation.required_headers),
                ref,
            )
            self._set_stage(
                "identity_issuance",
                "hypothesis",
                "a required credential or identity header implies an issuance process",
                ref,
            )
        primary = classification.primary
        if primary == BOUNDARY_ENROLMENT_REQUIREMENT:
            self._set_stage(
                "enrolment",
                "confirmed_fact",
                "response reports an enrolment requirement: " + classification.basis,
                ref,
            )
            self.add_fact(
                "server reports an enrolment requirement for the presented identity",
                ref,
            )
            self.add_question(
                "What documented enrolment workflow issues a recognised, enrolled identity?"
            )
            self.add_question(
                "Which evidence confirms the enrolment state independently of the server's denial text?"
            )
            self._set_stage(
                "identity_validation",
                "hypothesis",
                "the distinct enrolment response implies the identity was recognised by the service",
                ref,
            )
            self.add_hypothesis(
                "the service distinguishes a recognised identity from an enrolled identity",
                evidence_ref=ref,
                reject="an identical response for unknown and recognised identities",
            )
        elif primary == BOUNDARY_INVALID_IDENTITY:
            self._set_stage(
                "identity_validation",
                "confirmed_fact",
                "response reports the presented identity as not recognised: "
                + classification.basis,
                ref,
            )
            self.add_fact("server does not recognise the presented identity", ref)
            self.add_question(
                "How is a peer identity created and issued for this service?"
            )
            self.add_hypothesis(
                "the service validates identity material against an issued identity registry",
                evidence_ref=ref,
                reject="an unknown identity reaching the protected resource",
            )
        elif primary == BOUNDARY_AUTHENTICATION_FAILURE:
            self._set_stage(
                "identity_validation",
                "confirmed_fact",
                "response reports an authentication failure: " + classification.basis,
                ref,
            )
            self.add_fact("authentication failed for the presented identity", ref)
            self.add_question(
                "What proof (credential, signature or certificate) is required to authenticate the identity?"
            )
        elif primary == BOUNDARY_MISSING_AUTHENTICATION:
            self._set_stage(
                "identity_presentation",
                "confirmed_fact",
                "response requires authentication credentials: " + classification.basis,
                ref,
            )
            self.add_fact(
                "the resource requires authentication material that the request did not present",
                ref,
            )
            self.add_question(
                "Which authentication mechanism and identity material does the service accept?"
            )
        elif primary == BOUNDARY_AUTHORIZATION_FAILURE:
            self._set_stage(
                "authorization",
                "confirmed_fact",
                "response reports an authorization denial: " + classification.basis,
                ref,
            )
            self.add_fact("the presented identity is denied authorization", ref)
            self.add_question(
                "Which role or permission does the resource require for this operation?"
            )
        else:
            self.add_question(
                "The response does not identify whether the identity is unrecognised, "
                "unauthenticated, unenrolled or unauthorised; a protocol observation is missing."
            )
            self._set_stage(
                "identity_validation",
                "unknown",
                classification.basis,
                ref,
            )
        if observation.status and observation.status < 400:
            self._set_stage(
                "resource_access",
                "observed",
                "request returned HTTP " + str(observation.status),
                ref,
            )
            if observation.identity_headers and observation.status < 300:
                self.add_question(
                    "Is this successful access authorized, or is an enforcement gap present?"
                )
        elif classification.denied:
            self._set_stage(
                "resource_access",
                "confirmed_fact",
                "access denied with HTTP " + str(observation.status),
                ref,
            )
        if observation.tls:
            self.add_fact(
                "TLS observation recorded: "
                + ", ".join(sorted(str(key) for key in observation.tls)[:8]),
                ref,
            )
        if observation.redirects:
            self.add_fact(
                "response redirect chain observed: "
                + " -> ".join(
                    str(item.get("location") or item.get("status") or "")
                    for item in observation.redirects[:5]
                ),
                ref,
            )
        if not self.stages.get("identity_creation", {}).get("detail"):
            self.add_question("How is an identity created before it is issued?")
        if self.stages.get("identity_issuance", {}).get("state") == "unknown":
            self.add_question("Where and how is a peer identity or certificate issued?")

    def as_dict(self) -> dict[str, Any]:
        return {
            "stages": {
                stage: {
                    "state": dict(self.stages.get(stage, {})).get("state", "unknown"),
                    "detail": dict(self.stages.get(stage, {})).get("detail", ""),
                    "evidence_refs": list(
                        dict(self.stages.get(stage, {})).get("evidence_refs", [])
                    ),
                }
                for stage in LIFECYCLE_STAGES
            },
            "confirmed_facts": [dict(item) for item in self.confirmed_facts],
            "hypotheses": [dict(item) for item in self.hypotheses],
            "unresolved_questions": list(self.unresolved_questions),
        }


# ── hypotheses ───────────────────────────────────────────────────────────


@dataclass
class BoundaryHypothesis:
    """One evidence-backed, falsifiable security hypothesis."""

    hypothesis_id: str
    boundary_id: str
    category: str
    description: str
    supporting_observations: list[str]
    plausibility: str
    confirm_evidence: list[str]
    reject_evidence: list[str]
    required_tools: list[str]
    prerequisites: list[str]
    dependencies: list[str]
    risk_classification: str
    scope_requirements: list[str]
    expected_verification_evidence: list[str]
    status: str = "introduced"
    state_changing: bool = False
    evidence_refs: list[str] = field(default_factory=list)
    spec_advice: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=_now_iso)

    def as_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "boundary_id": self.boundary_id,
            "category": self.category,
            "description": self.description,
            "supporting_observations": list(self.supporting_observations),
            "plausibility": self.plausibility,
            "confirm_evidence": list(self.confirm_evidence),
            "reject_evidence": list(self.reject_evidence),
            "required_tools": list(self.required_tools),
            "prerequisites": list(self.prerequisites),
            "dependencies": list(self.dependencies),
            "risk_classification": self.risk_classification,
            "scope_requirements": list(self.scope_requirements),
            "expected_verification_evidence": list(self.expected_verification_evidence),
            "status": self.status,
            "state_changing": self.state_changing,
            "evidence_refs": list(self.evidence_refs),
            "spec_advice": list(self.spec_advice),
            "created_at": self.created_at,
        }


# ── verification outcome mapping ─────────────────────────────────────────


def authoritative_verification(
    record: dict[str, Any] | None,
    *,
    engagement_id: str,
    finding_id: str | None = None,
    evidence_refs: list[str] | None = None,
) -> tuple[bool, str]:
    """Validate a persisted verification row through the existing authority."""
    if not isinstance(record, dict) or not record:
        return False, "no persisted verification record was supplied"
    verification_id = str(record.get("id") or "").strip()
    if not verification_id:
        return False, "verification record has no persisted id"
    try:
        from spec.verification_authority import (
            load_verification_record,
            validate_record,
        )

        # The persisted row is the authority. A metadata-only dictionary that
        # names no loaded row (or contradicts it) is never proof.
        loaded = load_verification_record(verification_id)
        if not isinstance(loaded, dict) or not loaded:
            return False, "verification record is not persisted in the authority"
        for key in (
            "engagement_id",
            "proof_status",
            "contract_id",
            "contract_version",
            "verifier_id",
            "verifier_version",
        ):
            supplied = str(record.get(key) or "").strip()
            authoritative = str(loaded.get(key) or "").strip()
            if supplied and authoritative and supplied != authoritative:
                return False, f"supplied {key} contradicts the persisted verification record"
        error = validate_record(
            loaded,
            engagement_id=engagement_id,
            finding_id=finding_id,
            proof_status=str(loaded.get("proof_status") or ""),
            contract_id=str(loaded.get("contract_id") or ""),
            contract_version=str(loaded.get("contract_version") or ""),
            verifier_id=str(loaded.get("verifier_id") or ""),
            verifier_version=str(loaded.get("verifier_version") or ""),
            evidence_refs=list(evidence_refs or loaded.get("evidence_refs") or ()),
            verification_timestamp=str(loaded.get("created_at") or ""),
        )
    except Exception as exc:  # noqa: BLE001 - unresolved authority fails closed
        return False, f"verification authority unavailable: {exc}"
    if error:
        return False, error
    return True, "authoritative reproduced verification"


def state_change_flow(
    engagement_id: str, boundary_id: str, method: str, url: str
) -> dict[str, Any]:
    """Build the exact validated flow definition for a state-changing action.

    The flow is deterministic for a given engagement/boundary/method/URL so the
    existing ``approve_flow`` mechanism can bind operator approval to it.
    """
    method_upper = str(method or "POST").strip().upper()
    path = urlsplit(url).path or "/"
    digest = hashlib.sha256(
        f"{engagement_id}|{boundary_id}|{method_upper}|{url}".encode()
    ).hexdigest()[:20]
    return {
        "id": f"ac-{digest}",
        "name": "Access-control boundary state change",
        "description": (
            "One authorized state-changing operation for an access-control "
            "boundary investigation (for example a documented enrolment step)."
        ),
        "identities": {"assessor": {"headers": {}}},
        "limits": {"max_requests": 2, "max_attempts": 2},
        "steps": [
            {
                "name": "state-change",
                "identity": "assessor",
                "request": {"method": method_upper, "path": path},
            }
        ],
        "lab_only": True,
    }


def evaluate_verification_outcome(
    *,
    expected: str = "",
    observed: str = "",
    reproduced: bool | None = None,
    rejected: bool = False,
    inconclusive: bool = False,
    verification_record: dict[str, Any] | None = None,
    engagement_id: str = "",
    evidence_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Map a test result to the verification vocabulary.

    A successful response is not enough to establish an authorization bypass;
    only a validated persisted verification record yields
    ``vulnerability_verified``. A failed request is not proof that a control is
    secure. Unverified weakness signals stay at ``possible_weakness_identified``
    or ``weakness_reproduced``.
    """
    authority_ok = False
    authority_reason = ""
    if verification_record is not None:
        authority_ok, authority_reason = authoritative_verification(
            verification_record,
            engagement_id=engagement_id,
            evidence_refs=evidence_refs,
        )
    if authority_ok and reproduced is not False:
        return {
            "outcome": VERIFICATION_VULNERABILITY_VERIFIED,
            "proof_status": "reproduced",
            "reason": authority_reason,
            "verified": True,
        }
    if rejected:
        return {
            "outcome": VERIFICATION_VULNERABILITY_REJECTED,
            "proof_status": "not_reproduced",
            "reason": "the test observed the hypothesis's reject evidence",
            "verified": False,
        }
    if inconclusive or not (expected or observed or reproduced is not None):
        return {
            "outcome": VERIFICATION_INCONCLUSIVE,
            "proof_status": "inconclusive",
            "reason": "observations do not distinguish the hypothesis outcomes",
            "verified": False,
        }
    if reproduced is True:
        return {
            "outcome": VERIFICATION_WEAKNESS_REPRODUCED,
            "proof_status": "suspected",
            "reason": (
                "the behaviour was reproduced in a controlled test but not "
                "independently verified"
                + (f" ({authority_reason})" if authority_reason else "")
            ),
            "verified": False,
        }
    if str(observed).strip() and str(expected).strip():
        if str(observed).strip().lower() == str(expected).strip().lower():
            return {
                "outcome": VERIFICATION_BEHAVIOUR_OBSERVED,
                "proof_status": "not_reproduced",
                "reason": "observed behaviour matched the expected control outcome",
                "verified": False,
            }
        return {
            "outcome": VERIFICATION_POSSIBLE_WEAKNESS,
            "proof_status": "suspected",
            "reason": "observed behaviour differed from the expected outcome",
            "verified": False,
        }
    return {
        "outcome": VERIFICATION_BEHAVIOUR_OBSERVED,
        "proof_status": "suspected",
        "reason": "behaviour was observed without a conclusive comparison",
        "verified": False,
    }


# ── boundary object ──────────────────────────────────────────────────────


@dataclass
class AccessControlBoundary:
    """Explicit investigation object for one protected service boundary."""

    boundary_id: str
    engagement_id: str
    target: str
    service: str
    resource: str = ""
    resources: list[str] = field(default_factory=list)
    mechanism: str = "authentication_boundary"
    required_headers: list[str] = field(default_factory=list)
    classifications: list[dict[str, Any]] = field(default_factory=list)
    identity: IdentityModel = field(default_factory=IdentityModel)
    security_model: SecurityModel = field(default_factory=SecurityModel)
    observations: list[AccessControlObservation] = field(default_factory=list)
    hypothesis_ids: list[str] = field(default_factory=list)
    tests: list[dict[str, Any]] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    related_assets: list[dict[str, Any]] = field(default_factory=list)
    status: str = "open"
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)

    def latest_classification(self) -> dict[str, Any]:
        return dict(self.classifications[-1]) if self.classifications else {}

    def latest_denial(self) -> AccessControlObservation | None:
        for observation in reversed(self.observations):
            if observation.denied:
                return observation
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "boundary_id": self.boundary_id,
            "engagement_id": self.engagement_id,
            "target": self.target,
            "service": self.service,
            "resource": self.resource,
            "resources": list(self.resources),
            "mechanism": self.mechanism,
            "required_headers": list(self.required_headers),
            "classifications": [dict(item) for item in self.classifications[-20:]],
            "identity": self.identity.as_dict(),
            "security_model": self.security_model.as_dict(),
            "observations": [item.as_dict() for item in self.observations[-30:]],
            "hypothesis_ids": list(self.hypothesis_ids),
            "tests": [dict(item) for item in self.tests[-30:]],
            "decisions": [dict(item) for item in self.decisions[-30:]],
            "related_assets": [dict(item) for item in self.related_assets],
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


# ── limits, attempts and stagnation ─────────────────────────────────────


@dataclass(frozen=True)
class AccessControlLimits:
    """Configurable bounds; defaults can be overridden by Blitz limits/env."""

    max_equivalent_attempts: int = 2
    max_attempts_per_hypothesis: int = 3
    max_attempts_per_boundary: int = 24
    max_state_changing_attempts: int = 1
    boundary_stagnation_seconds: float = 300.0

    @classmethod
    def from_env(cls) -> AccessControlLimits:
        import os

        def _int(name: str, default: int, minimum: int = 1) -> int:
            try:
                value = int(os.getenv(name, "") or default)
            except (TypeError, ValueError):
                return default
            return max(value, minimum)

        def _float(name: str, default: float) -> float:
            try:
                value = float(os.getenv(name, "") or default)
            except (TypeError, ValueError):
                return default
            return max(value, 0.0)

        return cls(
            max_equivalent_attempts=_int("ARGUS_ACCESS_CONTROL_MAX_EQUIVALENT", 2),
            max_attempts_per_hypothesis=_int(
                "ARGUS_ACCESS_CONTROL_MAX_HYPOTHESIS_ATTEMPTS", 3
            ),
            max_attempts_per_boundary=_int(
                "ARGUS_ACCESS_CONTROL_MAX_BOUNDARY_ATTEMPTS", 24
            ),
            max_state_changing_attempts=_int(
                "ARGUS_ACCESS_CONTROL_MAX_STATE_CHANGING", 1
            ),
            boundary_stagnation_seconds=_float(
                "ARGUS_ACCESS_CONTROL_STAGNATION_SECONDS", 300.0
            ),
        )

    @classmethod
    def from_blitz_limits(cls, limits: Any) -> AccessControlLimits:
        base = cls.from_env()
        def _get(name: str, default: Any) -> Any:
            value = getattr(limits, name, None)
            return default if value is None else value

        return cls(
            max_equivalent_attempts=max(
                int(_get("max_equivalent_requests", base.max_equivalent_attempts)), 1
            ),
            max_attempts_per_hypothesis=max(
                int(
                    _get(
                        "max_attempts_per_hypothesis",
                        base.max_attempts_per_hypothesis,
                    )
                ),
                1,
            ),
            max_attempts_per_boundary=max(
                int(_get("max_attempts_per_boundary", base.max_attempts_per_boundary)), 1
            ),
            max_state_changing_attempts=max(
                int(
                    _get(
                        "max_state_changing_attempts",
                        base.max_state_changing_attempts,
                    )
                ),
                1,
            ),
            boundary_stagnation_seconds=max(
                float(
                    _get("boundary_stagnation_seconds", base.boundary_stagnation_seconds)
                ),
                0.0,
            ),
        )


@dataclass
class _AttemptRecord:
    fingerprint: str
    method: str
    url: str
    tool: str
    state_changing: bool
    hypothesis_id: str = ""
    observation_id: str = ""
    response_pattern: str = ""
    at: float = 0.0
    count: int = 1


# ── investigator ─────────────────────────────────────────────────────────


class BoundaryInvestigator:
    """Thread-safe investigation state shared by subagents and supervisors."""

    def __init__(
        self,
        engagement_id: str,
        *,
        target: str = "",
        limits: AccessControlLimits | None = None,
        hypothesis_store: Any = None,
        graph: Any = None,
        spec_service: Any = None,
        clock: Callable[[], float] | None = None,
        state_change_gate: Callable[..., tuple[bool, str]] | None = None,
    ) -> None:
        self.engagement_id = str(engagement_id or "")
        self.target = str(target or "")
        self.limits = limits or AccessControlLimits.from_env()
        self.hypothesis_store = hypothesis_store
        self.graph = graph
        self.spec_service = spec_service
        self._clock = clock or time.monotonic
        #: Optional test seam for state-changing authorization. When None the
        #: real existing gate and flow approval mechanism are used.
        self._state_change_gate = state_change_gate
        self._lock = threading.RLock()
        self._boundaries: dict[str, AccessControlBoundary] = {}
        self._hypotheses: dict[str, BoundaryHypothesis] = {}
        self._tests: dict[str, dict[str, Any]] = {}
        self._attempts: dict[str, _AttemptRecord] = {}
        self._boundary_attempts: dict[str, list[str]] = {}
        self._blocked_attempts: list[dict[str, Any]] = []
        self._spec_recalls: dict[str, dict[str, Any]] = {}
        self._decisions: list[dict[str, Any]] = []
        self._tool_failures: list[dict[str, Any]] = []
        self._sequence = 0

    # ── internal helpers ────────────────────────────────────────────────

    def _next_id(self, prefix: str) -> str:
        with self._lock:
            self._sequence += 1
            material = f"{self.engagement_id}|{prefix}|{self._sequence}|{time.time_ns()}"
            digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:10]
            return f"{prefix}-{digest}"

    def _absorb(self, value: Any) -> Any:
        # Reuse the existing logging redactor with bounded depth.
        try:
            return redact_value(value)
        except Exception:  # noqa: BLE001
            return REDACTED

    def _observe_attempt(
        self,
        *,
        boundary_key: str,
        method: str,
        url: str,
        headers: dict[str, Any] | None,
        body: Any,
        tool: str,
        state_changing: bool,
        hypothesis_id: str = "",
        observation: AccessControlObservation | None = None,
    ) -> tuple[_AttemptRecord, bool]:
        fingerprint = request_fingerprint(method, url, headers, body, tool=tool)
        existing = self._attempts.get(fingerprint)
        repeated = existing is not None
        if existing is None:
            record = _AttemptRecord(
                fingerprint=fingerprint,
                method=str(method or "GET").upper(),
                url=normalize_url(url),
                tool=tool,
                state_changing=state_changing,
                hypothesis_id=hypothesis_id,
                observation_id=observation.observation_id if observation else "",
                response_pattern=(
                    response_pattern(
                        observation.status,
                        observation.auth_error_codes,
                        observation.response_body,
                    )
                    if observation
                    else ""
                ),
                at=self._clock(),
                count=1,
            )
            self._attempts[fingerprint] = record
        else:
            record = existing
            record.count += 1
            record.at = self._clock()
            if observation:
                record.observation_id = observation.observation_id
                record.response_pattern = response_pattern(
                    observation.status,
                    observation.auth_error_codes,
                    observation.response_body,
                )
        self._boundary_attempts.setdefault(boundary_key, []).append(fingerprint)
        return record, repeated

    def _boundary_key(self, service: str) -> str:
        base = f"acb-{self.engagement_id or 'eng'}-{service or 'target'}"
        digest = hashlib.sha256(base.encode("utf-8")).hexdigest()[:12]
        return f"acb-{digest}"

    def _resolve_boundary(self, service: str, resource: str) -> AccessControlBoundary:
        key = self._boundary_key(service)
        boundary = self._boundaries.get(key)
        if boundary is None:
            boundary = AccessControlBoundary(
                boundary_id=key,
                engagement_id=self.engagement_id,
                target=self.target or resource,
                service=service or service_of(resource),
                resource=resource,
                resources=[resource] if resource else [],
            )
            self._boundaries[key] = boundary
            return boundary
        if resource:
            if resource not in boundary.resources:
                boundary.resources.append(resource)
            if not boundary.resource:
                boundary.resource = resource
        return boundary

    def boundary_for(self, resource_or_id: str) -> AccessControlBoundary | None:
        needle = str(resource_or_id or "").strip()
        if not needle:
            return None
        normalized = normalize_url(needle)
        with self._lock:
            if needle in self._boundaries:
                return self._boundaries[needle]
            service = service_of(needle)
            for boundary in self._boundaries.values():
                if boundary.service == service:
                    return boundary
                if normalized and normalized in {
                    normalize_url(item) for item in boundary.resources
                }:
                    return boundary
                if any(
                    normalize_url(obs.resource) == normalized
                    for obs in boundary.observations[-50:]
                ):
                    return boundary
        return None

    # ── observation capture ─────────────────────────────────────────────

    def observe_response(
        self,
        *,
        tool: str = "",
        resource: str,
        method: str = "GET",
        status: int = 0,
        request_headers: dict[str, Any] | None = None,
        request_body: Any = None,
        response_headers: dict[str, Any] | None = None,
        response_body: Any = "",
        tls: dict[str, Any] | None = None,
        redirects: list[dict[str, Any]] | None = None,
        execution_ref: str = "",
        policy_decision: str = "",
        prior_request_refs: list[str] | None = None,
        scope_context: dict[str, Any] | None = None,
        observed_markers: dict[str, Any] | None = None,
        expected_result: str = "",
        identity_presented: bool | None = None,
        evidence_refs: list[str] | None = None,
    ) -> AccessControlObservation:
        try:
            status_int = int(status or 0)
        except (TypeError, ValueError):
            status_int = 0
        method_upper = str(method or "GET").strip().upper()
        resource_text = normalize_url(resource) or str(resource or "")
        service = service_of(resource_text) or service_of(self.target)
        clean_request_headers = _clean_headers(request_headers or {})
        clean_response_headers = _clean_headers(response_headers or {})
        clean_tls = _clean_value(tls or {}, limit=3000)
        if not isinstance(clean_tls, dict):
            clean_tls = {"detail": clean_tls}
        clean_redirects = _clean_value(redirects or [], limit=2000)
        if not isinstance(clean_redirects, list):
            clean_redirects = []
        classification = classify_response(
            status=status_int,
            request_headers=request_headers,
            response_headers=response_headers,
            response_body=response_body,
            tls=tls,
        )
        identity_header_names = _identity_headers_presented(request_headers)
        presented = bool(identity_header_names) or bool(
            clean_tls.get("client_certificate")
            or clean_tls.get("client_cert_present")
            or str(clean_tls.get("mutual_tls") or "").lower() in ("true", "required", "present")
        )
        if identity_presented is True:
            presented = True
        with self._lock:
            boundary = self._resolve_boundary(service, resource_text)
            prior = [
                obs.observation_id
                for obs in reversed(boundary.observations)
                if obs.resource == resource_text
            ][:5]
            for ref in prior_request_refs or []:
                if str(ref) and str(ref) not in prior:
                    prior.append(str(ref))
            observation = AccessControlObservation(
                observation_id=self._next_id("obs"),
                engagement_id=self.engagement_id,
                target=self.target or resource_text,
                resource=resource_text,
                service=service,
                method=method_upper,
                status=status_int,
                tool=str(tool or ""),
                request_headers=clean_request_headers,
                request_body=_clean_text(request_body, 2000),
                response_headers=clean_response_headers,
                response_body=_clean_text(response_body, 4000),
                auth_error_codes=list(classification.error_codes),
                required_headers=list(classification.required_headers),
                tls=clean_tls,
                redirects=[
                    {
                        "status": item.get("status"),
                        "location": _clean_text(item.get("location"), 300),
                    }
                    for item in clean_redirects[:5]
                    if isinstance(item, dict)
                ],
                prior_request_refs=prior,
                scope_context=_clean_value(scope_context or {}, limit=2000)
                if isinstance(scope_context, dict)
                else {},
                execution_ref=str(execution_ref or ""),
                policy_decision=str(policy_decision or ""),
                classification=classification.primary,
                classification_basis=classification.basis,
                classification_confidence=classification.confidence,
                alternatives=list(classification.alternatives),
                uncertainty=list(classification.uncertainty),
                identity_presented=presented,
                identity_headers=identity_header_names,
                expected_result=str(expected_result or ""),
                supporting_evidence_refs=[str(ref) for ref in evidence_refs or () if ref],
            )
            if execution_ref and execution_ref not in observation.supporting_evidence_refs:
                observation.supporting_evidence_refs.append(str(execution_ref))
            # Evidence record carries the classification and policy decision.
            boundary.observations.append(observation)
            boundary.updated_at = _now_iso()
            if classification.required_headers:
                for header in classification.required_headers:
                    if header not in boundary.required_headers:
                        boundary.required_headers.append(header)
            boundary.classifications.append(
                {
                    "observation_id": observation.observation_id,
                    "primary": classification.primary,
                    "confidence": classification.confidence,
                    "basis": classification.basis,
                    "error_codes": list(classification.error_codes),
                    "alternatives": list(classification.alternatives),
                    "uncertainty": list(classification.uncertainty),
                    "status": status_int,
                    "at": observation.timestamp,
                }
            )
            boundary.classifications = boundary.classifications[-40:]
            self._update_mechanism(boundary)
            boundary.identity.apply(
                observation,
                classification,
                signals=observed_markers if isinstance(observed_markers, dict) else None,
            )
            boundary.security_model.update_from_observation(observation, classification)
            self._observe_attempt(
                boundary_key=boundary.boundary_id,
                method=method_upper,
                url=resource_text,
                headers=request_headers,
                body=request_body,
                tool=tool,
                state_changing=method_upper not in READ_ONLY_METHODS,
                observation=observation,
            )
            return observation

    def _update_mechanism(self, boundary: AccessControlBoundary) -> None:
        header_names: list[str] = []
        for header in boundary.required_headers:
            clean = header.split(" (")[0].strip()
            if clean and clean.lower() not in {h.lower() for h in header_names}:
                header_names.append(clean)
        for observation in boundary.observations[-20:]:
            for header in observation.identity_headers:
                if header.lower() not in {h.lower() for h in header_names}:
                    header_names.append(header)
            for header in observation.required_headers:
                clean = header.split(" (")[0].strip()
                if clean and clean.lower() not in {h.lower() for h in header_names}:
                    header_names.append(clean)
        if header_names:
            primary = header_names[0]
            if any(
                token in primary.lower() for token in ("peer", "identity", "client-cert", "ssl-client")
            ):
                boundary.mechanism = f"peer identity header: {primary}"
            else:
                boundary.mechanism = f"identity header: {primary}"
        elif any(obs.tls.get("client_certificate") for obs in boundary.observations):
            boundary.mechanism = "mutual TLS client certificate"
        elif any(
            any(
                normalize_header_name(h).startswith("authorization")
                for h in obs.request_headers
            )
            for obs in boundary.observations
        ):
            boundary.mechanism = "authorization credential"
        elif any(
            any(normalize_header_name(h) == "cookie" for h in obs.request_headers)
            for obs in boundary.observations
        ):
            boundary.mechanism = "session credential"
        else:
            boundary.mechanism = "authentication_boundary"

    def observe_tool_result(
        self,
        *,
        tool: str,
        arguments: dict[str, Any] | None = None,
        output: Any = "",
        findings: Any = None,
        target: str = "",
        execution_ref: str = "",
        policy_decision: str = "",
        success: bool | None = None,
        scope_context: dict[str, Any] | None = None,
    ) -> AccessControlObservation | None:
        """Extract an HTTP observation from a tool result and record it."""
        extracted = extract_http_observation(
            output=output, findings=findings, arguments=arguments, target=target
        )
        if extracted is None:
            return None
        return self.observe_response(
            tool=tool,
            resource=extracted.get("url") or target,
            method=extracted.get("method") or "GET",
            status=extracted.get("status") or 0,
            request_headers=extracted.get("request_headers") or {},
            request_body=extracted.get("request_body"),
            response_headers=extracted.get("response_headers") or {},
            response_body=extracted.get("response_body") or "",
            tls=extracted.get("tls") or {},
            redirects=extracted.get("redirects") or [],
            execution_ref=execution_ref,
            policy_decision=policy_decision,
            scope_context=scope_context,
        )

    # ── adaptive attempt control ────────────────────────────────────────

    def request_decision(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, Any] | None = None,
        body: Any = None,
        tool: str = "",
        hypothesis_id: str = "",
        state_changing: bool | None = None,
    ) -> dict[str, Any]:
        """Decide whether a request is a new investigation or repetition.

        Returns ``allowed`` plus the reason and fingerprint. Equivalent
        reformatting of the same request is redundant; exceeding the configured
        equivalent-attempt bound stops the repetition and asks for replanning.
        """
        method_upper = str(method or "GET").strip().upper()
        if state_changing is None:
            state_changing = method_upper not in READ_ONLY_METHODS
        fingerprint = request_fingerprint(method_upper, url, headers, body, tool=tool)
        with self._lock:
            boundary = self.boundary_for(url)
            boundary_key = boundary.boundary_id if boundary else self._boundary_key(
                service_of(url) or service_of(self.target)
            )
            existing = self._attempts.get(fingerprint)
            attempts_for_boundary = self._boundary_attempts.get(boundary_key, [])
            if existing is not None:
                equivalent = existing.count
                if equivalent >= self.limits.max_equivalent_attempts:
                    decision = {
                        "allowed": False,
                        "redundant": True,
                        "stagnating": True,
                        "reason": (
                            "equivalent request already attempted "
                            f"{equivalent} time(s) with no new investigative parameters"
                        ),
                        "fingerprint": fingerprint,
                        "equivalent_attempts": equivalent,
                        "boundary_id": boundary_key,
                        "action": "deny_redundant",
                        "what_is_missing": "a new evidence-backed investigation direction",
                    }
                    self._record_blocked(decision)
                    return decision
            if len(attempts_for_boundary) >= self.limits.max_attempts_per_boundary:
                decision = {
                    "allowed": False,
                    "redundant": False,
                    "stagnating": True,
                    "reason": (
                        "attempt budget for this access-control boundary is exhausted "
                        f"({self.limits.max_attempts_per_boundary})"
                    ),
                    "fingerprint": fingerprint,
                    "equivalent_attempts": existing.count if existing else 0,
                    "boundary_id": boundary_key,
                    "action": "deny_budget",
                    "what_is_missing": "replan to an unmet prerequisite or another branch",
                }
                self._record_blocked(decision)
                return decision
            if hypothesis_id and sum(
                1 for record in self._attempts.values() if record.hypothesis_id == hypothesis_id
            ) >= self.limits.max_attempts_per_hypothesis:
                decision = {
                    "allowed": False,
                    "redundant": False,
                    "stagnating": True,
                    "reason": (
                        "attempt budget for this hypothesis is exhausted "
                        f"({self.limits.max_attempts_per_hypothesis})"
                    ),
                    "fingerprint": fingerprint,
                    "equivalent_attempts": existing.count if existing else 0,
                    "boundary_id": boundary_key,
                    "hypothesis_id": hypothesis_id,
                    "action": "deny_budget",
                    "what_is_missing": "refine the hypothesis or investigate a different branch",
                }
                self._record_blocked(decision)
                return decision
            if state_changing and sum(
                1
                for record in self._attempts.values()
                if record.state_changing and record.url.split("?")[0] == normalize_url(url).split("?")[0]
            ) >= self.limits.max_state_changing_attempts:
                decision = {
                    "allowed": False,
                    "redundant": True,
                    "stagnating": True,
                    "reason": "state-changing attempt bound reached for this resource",
                    "fingerprint": fingerprint,
                    "equivalent_attempts": existing.count if existing else 0,
                    "boundary_id": boundary_key,
                    "action": "deny_state_change_budget",
                    "what_is_missing": "operator approval for another state-changing operation",
                }
                self._record_blocked(decision)
                return decision
            return {
                "allowed": True,
                "redundant": False,
                "stagnating": False,
                "reason": "new investigative request",
                "fingerprint": fingerprint,
                "equivalent_attempts": existing.count if existing else 0,
                "boundary_id": boundary_key,
                "action": "allow",
            }

    def _record_blocked(self, decision: dict[str, Any]) -> None:
        entry = dict(decision)
        entry["at"] = _now_iso()
        self._blocked_attempts.append(entry)
        self._blocked_attempts = self._blocked_attempts[-50:]

    def blocked_attempts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._blocked_attempts]

    def state_change_flow(
        self,
        boundary_id: str,
        method: str,
        url: str,
    ) -> dict[str, Any]:
        """Exact flow definition shared by the gate and operator approval."""
        return state_change_flow(self.engagement_id, boundary_id, method, url)

    def state_change_decision(
        self,
        *,
        boundary_id: str,
        tool: str,
        method: str,
        url: str,
        resource: str = "",
    ) -> dict[str, Any]:
        """Check the existing execution gate and approval mechanism.

        State-changing operations are refused unless the engagement execution
        policy allows them AND the existing flow approval mechanism records
        operator approval for this exact flow definition and target.
        """
        method_upper = str(method or "POST").strip().upper()
        if method_upper in READ_ONLY_METHODS:
            return {"allowed": True, "reason": "read-only operation"}
        if self._state_change_gate is not None:
            try:
                allowed, reason = self._state_change_gate(
                    engagement_id=self.engagement_id,
                    tool=tool,
                    method=method_upper,
                    url=url,
                )
                return {"allowed": bool(allowed), "reason": str(reason or "")}
            except Exception as exc:  # noqa: BLE001 - fail closed
                return {"allowed": False, "reason": f"state-change gate failed: {exc}"}
        if not self.engagement_id:
            return {"allowed": False, "reason": "missing engagement identity"}
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            _resolved, decision = evaluate_execution_gate(
                self.engagement_id,
                tool=tool,
                scope="access_control.state_changing",
                use_cache=False,
            )
            if not bool(getattr(decision, "allowed", False)):
                reason = str(
                    getattr(decision, "reason", "") or "engagement policy denied execution"
                )
                return {"allowed": False, "reason": f"policy: {reason}"}
        except Exception as exc:  # noqa: BLE001 - fail closed
            return {"allowed": False, "reason": f"policy evaluation failed: {exc}"}
        try:
            from security_verification.flows import approval_requirement

            flow = self.state_change_flow(boundary_id, method_upper, url)
            requirement = approval_requirement(
                flow,
                target=url,
                engagement_id=self.engagement_id,
            )
            if not requirement.get("satisfied"):
                return {
                    "allowed": False,
                    "reason": (
                        "state-changing operation requires recorded operator approval: "
                        + str(requirement.get("reason") or "approval missing")
                    ),
                }
        except Exception as exc:  # noqa: BLE001 - fail closed
            return {"allowed": False, "reason": f"approval check failed: {exc}"}
        return {"allowed": True, "reason": "policy and operator approval satisfied"}

    # ── security model + hypothesis generation ──────────────────────────

    def reconstruct_model(self, resource_or_id: str) -> dict[str, Any] | None:
        boundary = self.boundary_for(resource_or_id)
        if boundary is None:
            return None
        with self._lock:
            return boundary.security_model.as_dict()

    def generate_hypotheses(
        self,
        resource_or_id: str,
        *,
        tools: list[str] | None = None,
        spec_service: Any = None,
        scope: list[str] | None = None,
    ) -> list[BoundaryHypothesis]:
        """Generate only evidence-supported hypotheses for one boundary."""
        boundary = self.boundary_for(resource_or_id)
        if boundary is None:
            return []
        available = sorted(
            {
                str(tool)
                for tool in (tools or [])
                if str(tool).strip()
            }
        )
        spec_advice = self.recall_spec(
            objective=f"investigate access control boundary {boundary.mechanism}",
            category="access-control",
            available_tools=available,
            service=spec_service,
        )
        observations = boundary.observations[-20:]
        codes = sorted(
            {code for obs in observations for code in obs.auth_error_codes}
        )
        classifications = {obs.classification for obs in observations if obs.classification}
        services = sorted({obs.service for obs in observations if obs.service})
        resources = list(dict.fromkeys(obs.resource for obs in observations if obs.resource))
        has_enrolment = any(
            marker in " ".join(codes).lower() for marker in ("enrol", "enroll")
        ) or BOUNDARY_ENROLMENT_REQUIREMENT in classifications
        has_identity_presented = any(obs.identity_presented for obs in observations)
        has_auth_failure = BOUNDARY_AUTHENTICATION_FAILURE in classifications
        has_authz_failure = BOUNDARY_AUTHORIZATION_FAILURE in classifications
        has_invalid_identity = BOUNDARY_INVALID_IDENTITY in classifications
        has_ambiguous = BOUNDARY_AMBIGUOUS in classifications
        has_tls = any(obs.tls for obs in observations)
        mechanism = boundary.mechanism.lower()
        required_headers = list(boundary.required_headers)
        evidence_refs = [
            ref
            for obs in observations[-5:]
            for ref in ([obs.observation_id] + obs.supporting_evidence_refs)
            if ref
        ]
        spec_tools = [
            str(tool)
            for advice in spec_advice
            for tool in (advice.get("tools") or [])
            if str(tool).strip()
        ]
        scope_requirements = [f"engagement:{self.engagement_id}"] + [
            f"target:{item}" for item in services
        ]
        candidates: list[dict[str, Any]] = []

        if has_enrolment:
            candidates.append(
                {
                    "category": "enrolment",
                    "description": (
                        "Enrolment state validation weakness: a recognised but unenrolled "
                        "identity may reach a protected resource if the enrolment check is "
                        "missing or not re-applied on every route."
                    ),
                    "supporting_observations": [
                        f"explicit enrolment requirement observed in error code(s): "
                        f"{', '.join(codes[:6]) or 'enrolment_requirement'}",
                        f"observed resource(s): {', '.join(resources[:6])}",
                    ],
                    "plausibility": (
                        "the service separates recognition from enrolment, so the enrolment "
                        "state is a distinct enforcement decision that can differ by route"
                    ),
                    "confirm_evidence": [
                        "the same unenrolled identity receives the protected resource "
                        "through a route that claims to require enrolment",
                        "a controlled reproduction with the unenrolled identity and a "
                        "verified control request",
                    ],
                    "reject_evidence": [
                        "every related route returns the same enrolment denial for the "
                        "unenrolled identity",
                        "the apparent access is explained by a public or unauthenticated route",
                    ],
                    "required_tools": list(dict.fromkeys(["httpx", "web_scanner", "finding_verifier"] + (["http_request"] if not available or "http_request" in available else []))),
                    "prerequisites": [
                        "a recognised identity controlled by this engagement",
                        "documented list of routes enforcing enrolment",
                    ],
                    "dependencies": ["identity recognition evidence"],
                    "risk_classification": "medium",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "persisted verification record that reproduces resource access "
                        "with the unenrolled identity while the control is denied",
                    ],
                    "state_changing": False,
                }
            )
            candidates.append(
                {
                    "category": "enrolment",
                    "description": (
                        "Inconsistent registration and authentication rules: the documented "
                        "enrolment workflow may accept or complete an identity without one "
                        "of its stated prerequisites."
                    ),
                    "supporting_observations": [
                        "service reports an enrolment requirement before authorization",
                        f"observed identity material: {', '.join(required_headers or ['unspecified'])}",
                    ],
                    "plausibility": (
                        "enrolment is a separate state transition; registration and "
                        "authentication rules can disagree about the required state"
                    ),
                    "confirm_evidence": [
                        "a documented enrolment step succeeds while a stated prerequisite "
                        "is absent, and the resulting state is independently observed",
                    ],
                    "reject_evidence": [
                        "the enrolment workflow rejects every request that lacks the "
                        "documented prerequisite",
                    ],
                    "required_tools": list(dict.fromkeys(["register", "login", "http_request", "finding_verifier"])),
                    "prerequisites": [
                        "documented, authorized enrolment workflow",
                        "explicit operator approval for the state-changing enrolment operation",
                    ],
                    "dependencies": ["enrolment requirement evidence", "scope and approval gate"],
                    "risk_classification": "high",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "authoritative verification record of the unauthorized state transition",
                    ],
                    "state_changing": True,
                    "_spec_tools": spec_tools,
                }
            )
        if has_identity_presented and (has_invalid_identity or has_enrolment or has_ambiguous):
            candidates.append(
                {
                    "category": "identity",
                    "description": (
                        "Weak identity validation: the service may bind the supplied "
                        "identity material to a different peer or accept unissued identity "
                        "material as recognized."
                    ),
                    "supporting_observations": [
                        "the service returned an explicit identity recognition signal: "
                        + (", ".join(codes[:6]) or "no explicit code"),
                        f"identity material presented: {', '.join(sorted({h for obs in observations for h in obs.identity_headers})[:6]) or 'client certificate'}",
                    ],
                    "plausibility": (
                        "the boundary validates identity material, so any difference "
                        "between what is presented and what is issued is an enforcement "
                        "question, not a blind identifier guess"
                    ),
                    "confirm_evidence": [
                        "an identity value that was never issued is treated as recognised "
                        "or enrolled compared with a known-invalid control",
                    ],
                    "reject_evidence": [
                        "an unissued identity value receives the same invalid-identity "
                        "response as the unknown control",
                    ],
                    "required_tools": list(dict.fromkeys(["httpx", "http_request", "web_scanner", "finding_verifier"])),
                    "prerequisites": [
                        "evidence of how identities are issued (registry, certificate authority or enrolment)",
                        "a known-invalid control identity",
                    ],
                    "dependencies": ["identity issuance evidence"],
                    "risk_classification": "medium",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "reproduced differential response between an unissued identity "
                        "and a known-invalid control, independently verified",
                    ],
                    "state_changing": False,
                }
            )
        if has_auth_failure:
            candidates.append(
                {
                    "category": "authentication",
                    "description": (
                        "Improper token or session lifecycle handling: authentication "
                        "failure may still issue or accept a session credential."
                    ),
                    "supporting_observations": [
                        f"explicit authentication failure code(s): {', '.join(codes[:6])}",
                    ],
                    "plausibility": (
                        "the service issues or accepts a credential at this boundary; "
                        "a failed authentication response can still carry a usable credential"
                    ),
                    "confirm_evidence": [
                        "a session or token issued alongside an authentication failure "
                        "is accepted by a protected resource",
                    ],
                    "reject_evidence": [
                        "no usable credential is issued, or it is rejected by every "
                        "protected resource",
                    ],
                    "required_tools": list(dict.fromkeys(["jwt_tool", "session_hijack", "httpx", "finding_verifier"])),
                    "prerequisites": ["successful authentication failure observed"],
                    "dependencies": [],
                    "risk_classification": "medium",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "independent verification that the issued credential reaches a "
                        "resource denied without it",
                    ],
                    "state_changing": False,
                }
            )
        if has_authz_failure or len(resources) >= 2:
            candidates.append(
                {
                    "category": "authorization",
                    "description": (
                        "Inconsistent authorization enforcement across related routes: "
                        "related API routes may enforce different permission or role checks "
                        "for the same resource."
                    ),
                    "supporting_observations": [
                        f"observed routes: {', '.join(resources[:6])}",
                        "authorization signal: "
                        + (", ".join(codes[:6]) if codes else "ambiguous denial"),
                    ],
                    "plausibility": (
                        "multiple related routes are exposed on the same service, and "
                        "the observed denial is not uniform across them"
                    ),
                    "confirm_evidence": [
                        "the same identity is denied on one route and allowed on a "
                        "related route that performs the same operation",
                    ],
                    "reject_evidence": [
                        "all related routes enforce the same denial for the same identity",
                    ],
                    "required_tools": list(dict.fromkeys(["httpx", "http_request", "web_scanner", "browser_security_operator", "finding_verifier"])),
                    "prerequisites": ["at least two related routes observed"],
                    "dependencies": ["route inventory from the infrastructure graph"],
                    "risk_classification": "medium",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "independently verified differential authorization response "
                        "between related routes with a controlled identity",
                    ],
                    "state_changing": False,
                }
            )
        if required_headers or "peer" in mechanism or "trust" in mechanism or has_tls:
            candidates.append(
                {
                    "category": "infrastructure",
                    "description": (
                        "Proxy-to-application trust discrepancy: an upstream gateway may "
                        "inject an identity header that the application trusts without "
                        "verifying it, unlike the gateway path."
                    ),
                    "supporting_observations": [
                        f"required or presented identity header(s): {', '.join(boundary.required_headers or sorted({h for obs in observations for h in obs.identity_headers})[:6]) or 'none identified'}",
                        f"TLS observation present: {bool(has_tls)}",
                    ],
                    "plausibility": (
                        "the boundary relies on an identity header or client certificate; "
                        "if the application accepts that header from a direct path without "
                        "the gateway check, the trust assumption is falsifiable"
                    ),
                    "confirm_evidence": [
                        "a direct in-scope request supplying the header reaches the "
                        "application without the gateway's validation",
                    ],
                    "reject_evidence": [
                        "the direct path enforces the same identity validation or is "
                        "unreachable within scope",
                    ],
                    "required_tools": list(dict.fromkeys(["httpx", "http_request", "testssl", "whatweb", "finding_verifier"])),
                    "prerequisites": [
                        "evidence that an upstream gateway or reverse proxy exists",
                        "direct path reachability within the authorized scope",
                    ],
                    "dependencies": ["infrastructure graph relationship between service and gateway"],
                    "risk_classification": "medium",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "verified differential between gateway path and direct path "
                        "using a controlled identity",
                    ],
                    "state_changing": False,
                }
            )
        if has_tls:
            candidates.append(
                {
                    "category": "infrastructure",
                    "description": (
                        "Inconsistent certificate validation: the TLS boundary may accept "
                        "a client certificate that is not valid for the presented identity."
                    ),
                    "supporting_observations": [
                        "TLS observation recorded for this boundary",
                        f"observed TLS keys: {', '.join(sorted({key for obs in observations for key in obs.tls})[:8])}",
                    ],
                    "plausibility": (
                        "certificate metadata was observable, so certificate and identity "
                        "binding can be compared against the service's trust rules"
                    ),
                    "confirm_evidence": [
                        "a certificate whose identity or validity does not match the "
                        "trust rule is accepted by the service",
                    ],
                    "reject_evidence": [
                        "certificate validation rejects the mismatched certificate at "
                        "the TLS handshake",
                    ],
                    "required_tools": list(dict.fromkeys(["testssl", "http_request", "httpx", "finding_verifier"])),
                    "prerequisites": ["TLS certificate metadata observation"],
                    "dependencies": [],
                    "risk_classification": "medium",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "verified TLS handshake differential showing acceptance of a "
                        "mismatched certificate",
                    ],
                    "state_changing": False,
                }
            )
        if not candidates and has_ambiguous:
            # An ambiguous denial supports only an observation hypothesis, not a
            # fabricated vulnerability. It names the missing evidence instead.
            candidates.append(
                {
                    "category": "identity",
                    "description": (
                        "Identity binding consistency: the service's denial does not "
                        "distinguish identity recognition from authentication, enrolment "
                        "or authorization for the presented identity."
                    ),
                    "supporting_observations": [
                        "ambiguous denial response with no protocol code that names "
                        "the failing control",
                    ],
                    "plausibility": (
                        "an undifferentiated denial means the enforcement path is unknown; "
                        "a protocol observation is required before any weakness can be claimed"
                    ),
                    "confirm_evidence": [
                        "a protocol signal separates recognition, authentication, "
                        "enrolment and authorization for the same identity",
                    ],
                    "reject_evidence": [
                        "the service enforces a uniform documented control and no "
                        "additional protocol signal is observable",
                    ],
                    "required_tools": list(dict.fromkeys(["httpx", "http_request", "api-spec", "web_scanner"])),
                    "prerequisites": [
                        "a read-only protocol observation such as an authentication "
                        "challenge, error code, OPTIONS response or API documentation",
                    ],
                    "dependencies": [],
                    "risk_classification": "low",
                    "scope_requirements": scope_requirements,
                    "expected_verification_evidence": [
                        "documented protocol evidence that resolves the ambiguity",
                    ],
                    "state_changing": False,
                }
            )
        generated: list[BoundaryHypothesis] = []
        store_skip_claims: set[str] = set()
        with self._lock:
            for candidate in candidates:
                key_material = f"{boundary.boundary_id}|{candidate['description']}"
                hypothesis_id = "hyp-" + hashlib.sha256(
                    key_material.encode("utf-8")
                ).hexdigest()[:12]
                if hypothesis_id in self._hypotheses:
                    # Rejected hypotheses stay rejected; re-running the same
                    # claim would repeat an invalidated investigation path.
                    continue
                claim = str(candidate["description"]).split(":")[0]
                if self.hypothesis_store is not None and claim not in store_skip_claims:
                    try:
                        skip, _record = self.hypothesis_store.should_skip(claim)
                        if skip:
                            store_skip_claims.add(claim)
                            continue
                    except Exception:  # noqa: BLE001 - advisory state
                        pass
                required_tools = list(candidate["required_tools"])
                for tool in candidate.pop("_spec_tools", []) or spec_tools:
                    if tool not in required_tools:
                        required_tools.append(tool)
                hypothesis = BoundaryHypothesis(
                    hypothesis_id=hypothesis_id,
                    boundary_id=boundary.boundary_id,
                    category=candidate["category"],
                    description=candidate["description"],
                    supporting_observations=list(candidate["supporting_observations"]),
                    plausibility=candidate["plausibility"],
                    confirm_evidence=list(candidate["confirm_evidence"]),
                    reject_evidence=list(candidate["reject_evidence"]),
                    required_tools=required_tools,
                    prerequisites=list(candidate["prerequisites"]),
                    dependencies=list(candidate["dependencies"]),
                    risk_classification=candidate["risk_classification"],
                    scope_requirements=list(candidate["scope_requirements"]),
                    expected_verification_evidence=list(
                        candidate["expected_verification_evidence"]
                    ),
                    status="introduced",
                    state_changing=bool(candidate.get("state_changing")),
                    evidence_refs=list(dict.fromkeys(evidence_refs))[:20],
                    spec_advice=list(spec_advice),
                )
                self._hypotheses[hypothesis_id] = hypothesis
                if hypothesis_id not in boundary.hypothesis_ids:
                    boundary.hypothesis_ids.append(hypothesis_id)
                if self.hypothesis_store is not None:
                    try:
                        self.hypothesis_store.register(
                            claim,
                            status="introduced",
                            evidence_refs=hypothesis.evidence_refs,
                            resource=boundary.service,
                            endpoint=boundary.resource,
                        )
                    except Exception:  # noqa: BLE001
                        pass
                generated.append(hypothesis)
        if generated and self.graph is not None:
            try:
                self.sync_to_graph()
            except Exception:  # noqa: BLE001 - graph writes are reported elsewhere
                pass
        return generated

    def hypotheses_for(self, boundary_id: str) -> list[BoundaryHypothesis]:
        with self._lock:
            return [
                item
                for item in self._hypotheses.values()
                if item.boundary_id == boundary_id
            ]

    def hypothesis(self, hypothesis_id: str) -> BoundaryHypothesis | None:
        with self._lock:
            item = self._hypotheses.get(hypothesis_id)
            return item

    @staticmethod
    def _claim_text(value: Any) -> str:
        return "".join(
            ch if ch.isalnum() else " " for ch in str(value or "").lower()
        )

    def match_hypothesis(self, claim: str) -> BoundaryHypothesis | None:
        """Find the boundary hypothesis an agent's claim refers to."""
        needle = self._claim_text(claim)
        if not needle:
            return None
        with self._lock:
            for hypothesis in self._hypotheses.values():
                description = self._claim_text(hypothesis.description)
                category = self._claim_text(hypothesis.category)
                if (
                    needle == description
                    or description.startswith(needle)
                    or needle.startswith(description[: max(20, len(description) // 2)])
                    or (category and needle.startswith(category) and len(needle) > len(category) + 15)
                ):
                    return hypothesis
        return None

    def record_hypothesis_rejection(
        self,
        hypothesis_id: str,
        *,
        reason: str = "",
        evidence_refs: list[str] | None = None,
        resource: str = "",
    ) -> dict[str, Any]:
        """Mark a hypothesis rejected by evidence and choose the next branch."""
        with self._lock:
            hypothesis = self._hypotheses.get(hypothesis_id)
            if hypothesis is None:
                return {
                    "action": REPLAN_GATHER,
                    "reason": "unknown hypothesis",
                    "objective": "",
                    "tools": [],
                    "hypothesis_id": "",
                    "prerequisite": "",
                    "evidence_refs": [],
                }
            hypothesis.status = "rejected"
            for ref in evidence_refs or []:
                value = str(ref or "")
                if value and value not in hypothesis.evidence_refs:
                    hypothesis.evidence_refs.append(value)
            boundary = self._boundaries.get(hypothesis.boundary_id)
            if boundary is not None:
                boundary.updated_at = _now_iso()
                if not reason:
                    reason = "contradictory evidence recorded"
                boundary.decisions.append(
                    {
                        "action": "reject_hypothesis",
                        "reason": str(reason)[:400],
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "evidence_refs": list(hypothesis.evidence_refs)[:20],
                        "at": _now_iso(),
                    }
                )
                boundary.status = self._derive_status(boundary)
            if self.hypothesis_store is not None:
                try:
                    claim = hypothesis.description.split(":")[0]
                    self.hypothesis_store.record_rejection(
                        claim,
                        reason=str(reason or "contradictory evidence recorded")[:300],
                        evidence_refs=list(hypothesis.evidence_refs),
                        resource=str(resource or (boundary.service if boundary else "")),
                    )
                except Exception:  # noqa: BLE001 - shared state is advisory
                    pass
        decision = self.replan_decision(
            hypothesis.boundary_id,
            reason=str(reason or "hypothesis rejected by contradictory evidence"),
            hypothesis_id=hypothesis_id,
        )
        if boundary is not None:
            with self._lock:
                boundary.decisions.append(
                    {
                        "action": decision.get("action", REPLAN_GATHER),
                        "reason": str(decision.get("reason") or "")[:400],
                        "objective": str(decision.get("objective") or "")[:400],
                        "hypothesis_id": decision.get("hypothesis_id", ""),
                        "at": _now_iso(),
                    }
                )
        if self.graph is not None:
            try:
                self.sync_to_graph()
            except Exception:  # noqa: BLE001 - graph writes are best effort
                pass
        return decision

    # ── test records and verification outcomes ──────────────────────────

    def record_test(
        self,
        *,
        resource: str,
        tool: str,
        method: str = "GET",
        url: str = "",
        request_headers: dict[str, Any] | None = None,
        request_body: Any = None,
        response_headers: dict[str, Any] | None = None,
        response_body: Any = "",
        status: int = 0,
        tls: dict[str, Any] | None = None,
        redirects: list[dict[str, Any]] | None = None,
        policy_decision: str = "",
        expected_result: str = "",
        observed_result: str = "",
        hypothesis_id: str = "",
        execution_ref: str = "",
        evidence_refs: list[str] | None = None,
        verification_record: dict[str, Any] | None = None,
        reproduced: bool | None = None,
        rejected: bool = False,
        inconclusive: bool = False,
        state_changing: bool | None = None,
        scope_context: dict[str, Any] | None = None,
        observed_markers: dict[str, Any] | None = None,
        existing_observation: AccessControlObservation | None = None,
    ) -> dict[str, Any]:
        url_text = url or resource
        method_upper = str(method or "GET").strip().upper()
        if state_changing is None:
            state_changing = method_upper not in READ_ONLY_METHODS
        test_id = self._next_id("test")
        gate = {"allowed": True, "reason": "read-only operation"}
        if state_changing:
            boundary = self.boundary_for(url_text or resource)
            boundary_id = boundary.boundary_id if boundary else self._boundary_key(
                service_of(url_text) or service_of(self.target)
            )
            gate = self.state_change_decision(
                boundary_id=boundary_id,
                tool=tool,
                method=method_upper,
                url=url_text or resource,
                resource=resource,
            )
        if not gate.get("allowed"):
            boundary = self.boundary_for(url_text or resource)
            blocked_test = {
                "test_id": test_id,
                "boundary_id": boundary.boundary_id if boundary else "",
                "hypothesis_id": hypothesis_id,
                "tool": tool,
                "method": method_upper,
                "resource": resource,
                "request": {
                    "headers": _clean_headers(request_headers or {}),
                    "body": _clean_text(request_body, 2000),
                },
                "response": {"status": status, "headers": _clean_headers(response_headers or {})},
                "timestamp": _now_iso(),
                "tool_used": tool,
                "execution_policy_decision": f"blocked: {gate.get('reason', '')}",
                "expected_result": expected_result,
                "observed_result": "not executed: blocked by policy or approval gate",
                "verification_outcome": VERIFICATION_INCONCLUSIVE,
                "proof_status": "blocked",
                "verified": False,
                "evidence_refs": [str(ref) for ref in evidence_refs or () if ref],
                "supporting_evidence_refs": [],
                "reason": str(gate.get("reason") or "state-changing operation blocked"),
                "state_changing": True,
                "blocked": True,
            }
            self._tests[test_id] = blocked_test
            self._blocked_attempts.append(
                {
                    "allowed": False,
                    "action": "deny_policy",
                    "reason": str(gate.get("reason") or "state-changing operation blocked"),
                    "boundary_id": boundary.boundary_id if boundary else "",
                    "test_id": test_id,
                    "hypothesis_id": hypothesis_id,
                    "fingerprint": request_fingerprint(
                        method_upper,
                        url_text or resource,
                        request_headers,
                        request_body,
                        tool=tool,
                    ),
                    "at": blocked_test["timestamp"],
                }
            )
            self._blocked_attempts = self._blocked_attempts[-50:]
            if boundary is not None:
                boundary.tests.append(blocked_test)
                boundary.decisions.append(
                    {
                        "action": REPLAN_STOP if not self._has_open_alternative(boundary) else REPLAN_PREREQUISITE,
                        "reason": "state-changing operation blocked: " + str(gate.get("reason") or ""),
                        "test_id": test_id,
                        "hypothesis_id": hypothesis_id,
                        "at": _now_iso(),
                    }
                )
            self._decisions.append(blocked_test)
            return blocked_test
        observation = existing_observation
        if observation is None and (
            status or response_body or response_headers or request_headers
        ):
            observation = self.observe_response(
                tool=tool,
                resource=url_text or resource,
                method=method_upper,
                status=status,
                request_headers=request_headers,
                request_body=request_body,
                response_headers=response_headers,
                response_body=response_body,
                tls=tls,
                redirects=redirects,
                execution_ref=execution_ref,
                policy_decision=policy_decision or str(gate.get("reason") or ""),
                scope_context=scope_context,
                observed_markers=observed_markers,
                expected_result=expected_result,
                evidence_refs=evidence_refs,
            )
        boundary = self.boundary_for(url_text or resource)
        combined_evidence = list(
            dict.fromkeys(
                [str(ref) for ref in evidence_refs or () if ref]
                + ([observation.observation_id] if observation else [])
                + ([execution_ref] if execution_ref else [])
            )
        )
        observed_text = observed_result or (
            observation.response_body if observation else ""
        )
        verdict = evaluate_verification_outcome(
            expected=expected_result,
            observed=observed_text,
            reproduced=reproduced,
            rejected=rejected,
            inconclusive=inconclusive,
            verification_record=verification_record,
            engagement_id=self.engagement_id,
            evidence_refs=[str(ref) for ref in evidence_refs or () if ref],
        )
        test = {
            "test_id": test_id,
            "boundary_id": boundary.boundary_id if boundary else "",
            "hypothesis_id": hypothesis_id,
            "tool": tool,
            "tool_used": tool,
            "method": method_upper,
            "resource": resource,
            "request": {
                "method": method_upper,
                "url": url_text or resource,
                "headers": _clean_headers(request_headers or {}),
                "body": _clean_text(request_body, 2000),
            },
            "response": {
                "status": int(status or 0),
                "headers": _clean_headers(response_headers or {}),
                "body": _clean_text(response_body, 2000),
            },
            "timestamp": _now_iso(),
            "execution_policy_decision": policy_decision
            or str(gate.get("reason") or ""),
            "expected_result": str(expected_result or ""),
            "observed_result": _clean_text(observed_text, 2000),
            "verification_outcome": verdict["outcome"],
            "proof_status": verdict["proof_status"],
            "verification_reason": verdict["reason"],
            "verified": bool(verdict["verified"]),
            "evidence_refs": combined_evidence,
            "supporting_evidence_refs": combined_evidence,
            "observation_id": observation.observation_id if observation else "",
            "state_changing": bool(state_changing),
            "blocked": False,
        }
        if verdict["verified"] and verification_record is not None:
            test["verification_result_id"] = str(
                verification_record.get("id") or ""
            )
            for key in (
                "contract_id",
                "contract_version",
                "verifier_id",
                "verifier_version",
                "created_at",
            ):
                test[f"verification_{key}"] = str(
                    verification_record.get(key) or ""
                )
        self._tests[test_id] = test
        with self._lock:
            if boundary is not None:
                boundary.tests.append(test)
            hypothesis = self._hypotheses.get(hypothesis_id) if hypothesis_id else None
            if hypothesis is not None:
                if verdict["outcome"] == VERIFICATION_VULNERABILITY_REJECTED:
                    hypothesis.status = "rejected"
                elif verdict["outcome"] in (
                    VERIFICATION_POSSIBLE_WEAKNESS,
                    VERIFICATION_WEAKNESS_REPRODUCED,
                    VERIFICATION_VULNERABILITY_VERIFIED,
                ):
                    hypothesis.status = (
                        "supported"
                        if verdict["outcome"] != VERIFICATION_WEAKNESS_REPRODUCED
                        else "testing"
                    )
                    if verdict["outcome"] == VERIFICATION_VULNERABILITY_VERIFIED:
                        hypothesis.status = "supported"
                elif (
                    verdict["outcome"] == VERIFICATION_INCONCLUSIVE
                    and hypothesis.status == "introduced"
                ):
                    hypothesis.status = "testing"
                if verdict["outcome"] == VERIFICATION_VULNERABILITY_REJECTED and self.hypothesis_store is not None:
                    try:
                        self.hypothesis_store.record_rejection(
                            hypothesis.description.split(":")[0],
                            reason=verdict["reason"],
                            evidence_refs=combined_evidence,
                            resource=str(boundary.service if boundary else ""),
                            endpoint=str(resource),
                        )
                    except Exception:  # noqa: BLE001 - advisory state
                        pass
                if boundary is not None:
                    boundary.status = self._derive_status(boundary)
            decision = self.replan_decision(
                boundary.boundary_id if boundary else url_text,
                reason=f"test {test_id} outcome: {verdict['outcome']}",
                test_id=test_id,
                hypothesis_id=hypothesis_id,
            )
            test["adaptive_decision"] = decision
            self._decisions.append(
                {
                    "test_id": test_id,
                    "hypothesis_id": hypothesis_id,
                    "outcome": verdict["outcome"],
                    "decision": decision,
                    "at": _now_iso(),
                }
            )
        return test

    def _has_open_alternative(self, boundary: AccessControlBoundary) -> bool:
        for hypothesis_id in boundary.hypothesis_ids:
            hypothesis = self._hypotheses.get(hypothesis_id)
            if hypothesis is not None and hypothesis.status not in ("rejected", "supported"):
                return True
        return False

    def _derive_status(self, boundary: AccessControlBoundary) -> str:
        outcomes = {
            str(test.get("verification_outcome") or "")
            for test in boundary.tests
        }
        if VERIFICATION_VULNERABILITY_VERIFIED in outcomes:
            return "verified"
        open_hypotheses = [
            self._hypotheses[item]
            for item in boundary.hypothesis_ids
            if item in self._hypotheses
        ]
        if open_hypotheses and all(item.status == "rejected" for item in open_hypotheses):
            if any(
                test.get("verification_outcome") == VERIFICATION_INCONCLUSIVE
                for test in boundary.tests
            ):
                return "inconclusive"
            return "rejected"
        if not open_hypotheses and boundary.tests:
            return "inconclusive"
        return "open"

    # ── adaptive replanning ─────────────────────────────────────────────

    def replan_decision(
        self,
        resource_or_id: str,
        *,
        reason: str = "",
        test_id: str = "",
        hypothesis_id: str = "",
    ) -> dict[str, Any]:
        """Choose the next investigation step from evidence and attempt state."""
        boundary = self.boundary_for(resource_or_id)
        if boundary is None:
            return {
                "action": REPLAN_GATHER,
                "reason": reason or "no boundary observed yet",
                "objective": "observe the target for an access-control boundary",
                "tools": [],
                "hypothesis_id": "",
                "prerequisite": "",
                "evidence_refs": [],
            }
        with self._lock:
            hypotheses = self.hypotheses_for(boundary.boundary_id)
            blocked = [
                item
                for item in self._blocked_attempts
                if item.get("boundary_id") == boundary.boundary_id
            ]
            tests_for_hypothesis = [
                test
                for test in boundary.tests
                if not hypothesis_id or test.get("hypothesis_id") == hypothesis_id
            ]
            latest_outcome = (
                tests_for_hypothesis[-1].get("verification_outcome")
                if tests_for_hypothesis
                else ""
            )
            recent_rejections = [
                test
                for test in boundary.tests
                if test.get("verification_outcome")
                == VERIFICATION_VULNERABILITY_REJECTED
                and (
                    not hypothesis_id
                    or test.get("hypothesis_id") == hypothesis_id
                    or test.get("adaptive_decision")
                )
            ]
            if blocked and (
                blocked[-1].get("action") in ("deny_redundant", "deny_budget", "deny_state_change_budget")
            ) and (reason == "" or "redundant" in reason or "attempt" in reason or latest_outcome == ""):
                pass
            # 1. A rejected hypothesis must not be repeated; move to another
            #    branch or name the missing prerequisite.
            if (
                latest_outcome == VERIFICATION_VULNERABILITY_REJECTED
                or recent_rejections
            ) and (
                not hypothesis_id
                or any(
                    item.get("hypothesis_id") == hypothesis_id
                    for item in boundary.tests
                    if item.get("verification_outcome")
                    == VERIFICATION_VULNERABILITY_REJECTED
                )
            ):
                    alternatives = [
                        item
                        for item in hypotheses
                        if item.status not in ("rejected",)
                        and item.hypothesis_id != hypothesis_id
                    ]
                    if alternatives:
                        next_hypothesis = alternatives[0]
                        return {
                            "action": REPLAN_SWITCH_BRANCH,
                            "reason": "hypothesis rejected by contradictory evidence: "
                            + (reason or "reject evidence observed"),
                            "objective": next_hypothesis.description,
                            "tools": list(next_hypothesis.required_tools),
                            "hypothesis_id": next_hypothesis.hypothesis_id,
                            "prerequisite": "",
                            "evidence_refs": list(next_hypothesis.evidence_refs),
                        }
                    unresolved = list(boundary.security_model.unresolved_questions)
                    if unresolved:
                        return {
                            "action": REPLAN_PREREQUISITE,
                            "reason": "all current hypotheses rejected; the missing prerequisite is: "
                            + unresolved[-1],
                            "objective": unresolved[-1],
                            "tools": ["http_request", "api-spec", "httpx", "testssl"],
                            "hypothesis_id": "",
                            "prerequisite": unresolved[-1],
                            "evidence_refs": [],
                        }
                    return {
                        "action": REPLAN_STOP,
                        "reason": "all hypotheses were rejected and no unresolved question remains",
                        "objective": "",
                        "tools": [],
                        "hypothesis_id": "",
                        "prerequisite": "",
                        "evidence_refs": [],
                    }
            # 2. Repeated equivalent requests / exhausted attempt budget.
            if blocked and blocked[-1].get("action") in (
                "deny_redundant",
                "deny_budget",
                "deny_state_change_budget",
            ):
                open_hypotheses = [
                    item
                    for item in hypotheses
                    if item.status not in ("rejected", "supported")
                    and item.hypothesis_id != hypothesis_id
                ]
                if open_hypotheses:
                    nxt = open_hypotheses[0]
                    return {
                        "action": REPLAN_SWITCH_BRANCH,
                        "reason": "redundant or exhausted attempts stopped: "
                        + str(blocked[-1].get("reason") or ""),
                        "objective": nxt.description,
                        "tools": list(nxt.required_tools),
                        "hypothesis_id": nxt.hypothesis_id,
                        "prerequisite": "",
                        "evidence_refs": list(nxt.evidence_refs),
                    }
                unresolved = list(boundary.security_model.unresolved_questions)
                if unresolved:
                    return {
                        "action": REPLAN_GATHER,
                        "reason": "repeated attempts add no evidence; gather information on: "
                        + unresolved[-1],
                        "objective": unresolved[-1],
                        "tools": ["http_request", "api-spec", "httpx", "testssl"],
                        "hypothesis_id": "",
                        "prerequisite": unresolved[-1],
                        "evidence_refs": [],
                    }
                return {
                    "action": REPLAN_STOP,
                    "reason": "repeated equivalent attempts and no further evidence-supported branch",
                    "objective": "",
                    "tools": [],
                    "hypothesis_id": "",
                    "prerequisite": "",
                    "evidence_refs": [],
                }
            # 3. A hypothesis has an unmet prerequisite recorded.
            target_hypothesis = (
                self._hypotheses.get(hypothesis_id) if hypothesis_id else None
            )
            if target_hypothesis is not None and target_hypothesis.status == "introduced":
                prerequisites = target_hypothesis.prerequisites
                if prerequisites:
                    answered = " ".join(
                        str(item.get("fact") or "").lower()
                        for item in boundary.security_model.confirmed_facts
                    )
                    missing = next(
                        (
                            item
                            for item in prerequisites
                            if not all(
                                word in answered
                                for word in str(item).lower().split()
                                if len(word) > 4
                            )
                        ),
                        "",
                    )
                    if missing and target_hypothesis.category in (
                        "enrolment",
                        "infrastructure",
                    ):
                        return {
                            "action": REPLAN_PREREQUISITE,
                            "reason": "hypothesis prerequisite is not yet satisfied: " + missing,
                            "objective": "Investigate prerequisite: " + missing,
                            "tools": list(target_hypothesis.required_tools),
                            "hypothesis_id": target_hypothesis.hypothesis_id,
                            "prerequisite": missing,
                            "evidence_refs": list(target_hypothesis.evidence_refs),
                        }
            # 4. Evidence is ambiguous or missing: gather protocol observation.
            unresolved = list(boundary.security_model.unresolved_questions)
            if unresolved:
                return {
                    "action": REPLAN_GATHER,
                    "reason": reason or "the available evidence is insufficient to select a weakness test",
                    "objective": unresolved[-1],
                    "tools": ["http_request", "api-spec", "httpx", "testssl"],
                    "hypothesis_id": "",
                    "prerequisite": unresolved[-1],
                    "evidence_refs": [],
                }
            # 5. Continue with the next open hypothesis if one exists.
            open_hypotheses = [
                item for item in hypotheses if item.status in ("introduced", "testing")
            ]
            if open_hypotheses:
                nxt = open_hypotheses[0]
                return {
                    "action": REPLAN_CONTINUE,
                    "reason": reason or "continue with the highest-value open hypothesis",
                    "objective": nxt.description,
                    "tools": list(nxt.required_tools),
                    "hypothesis_id": nxt.hypothesis_id,
                    "prerequisite": "",
                    "evidence_refs": list(nxt.evidence_refs),
                }
            return {
                "action": REPLAN_STOP,
                "reason": reason or "no evidence-supported investigation remains",
                "objective": "",
                "tools": [],
                "hypothesis_id": "",
                "prerequisite": "",
                "evidence_refs": [],
            }

    def next_investigation(self, resource_or_id: str) -> dict[str, Any]:
        """Replanning decision plus SPEC-experience-informed tools."""
        decision = self.replan_decision(resource_or_id)
        boundary = self.boundary_for(resource_or_id)
        advice: list[dict[str, Any]] = []
        if boundary is not None:
            advice = self.recall_spec(
                objective=(
                    decision.get("objective")
                    or f"investigate access control boundary {boundary.mechanism}"
                ),
                category="access-control",
            )
            if advice:
                tools = list(decision.get("tools") or [])
                for item in advice:
                    for tool in item.get("tools") or []:
                        if tool not in tools:
                            tools.append(tool)
                decision["tools"] = tools
                decision["spec_advice"] = advice
                decision["spec_influenced"] = True
        decision.setdefault("spec_advice", advice)
        return decision

    # ── SPEC integration ────────────────────────────────────────────────

    def recall_spec(
        self,
        *,
        objective: str,
        category: str = "access-control",
        available_tools: list[str] | None = None,
        service: Any = None,
    ) -> list[dict[str, Any]]:
        """Recall applicable experience through the existing SPEC service."""
        target_service = service or self.spec_service
        if target_service is None or not self.engagement_id:
            return []
        try:
            result = target_service.recall_for_objective(
                str(objective or ""),
                category=str(category or ""),
                available_tools=list(available_tools or []),
                engagement_id=self.engagement_id,
            )
        except Exception:  # noqa: BLE001 - recall must never break investigation
            return []
        advice: list[dict[str, Any]] = []
        for match in getattr(result, "applicable", []) or getattr(result, "matches", []) or []:
            record = getattr(match, "record", None)
            if record is None or not getattr(match, "applicable", False):
                continue
            advice.append(
                {
                    "experience_id": str(getattr(record, "experience_id", "")),
                    "objective": str(getattr(record, "objective", "")),
                    "category": str(getattr(record, "category", "")),
                    "tools": list(getattr(record, "tool_sequence", []) or []),
                    "steps": [
                        {
                            "stage": str(getattr(step, "stage", "")),
                            "tool": str(getattr(step, "tool", "")),
                        }
                        for step in (getattr(record, "steps", []) or [])[:6]
                    ],
                    "prerequisites": list(
                        getattr(getattr(record, "environment", None), "prerequisites", [])
                        or []
                    ),
                    "rationale": str(getattr(record, "rationale", ""))[:300],
                    "state": str(getattr(record, "state", "")),
                }
            )
        self._spec_recalls[str(objective or "")[:200]] = {
            "reason": str(getattr(result, "reason", "")),
            "applicable": len(advice),
            "experience_ids": [item["experience_id"] for item in advice],
        }
        return advice

    def submit_experience(
        self,
        test_id: str,
        *,
        engagement_id: str | None = None,
        tenant_id: str = "",
        service: Any = None,
        verification_record: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one test through the existing SPEC learner lifecycle.

        Only a test carrying a validated authoritative verification record is
        submitted as verified experience. Everything else is diagnostic history
        and is never reusable as a verified baseline.
        """
        test = self._tests.get(test_id)
        if not isinstance(test, dict):
            return {"recorded": False, "reason": "unknown test"}
        boundary = self.boundary_for(test.get("resource") or "")
        target_service = service or self.spec_service
        if target_service is None:
            return {"recorded": False, "reason": "SPEC service unavailable"}
        engagement = str(engagement_id or self.engagement_id or "")
        try:
            from spec.learner import OutcomeSubmission
            from spec.models import EnvironmentProfile, ProcedureStep
        except Exception as exc:  # noqa: BLE001 - import failure is reported
            return {"recorded": False, "reason": f"SPEC models unavailable: {exc}"}
        proof_record = verification_record
        if proof_record is None and str(test.get("verification_result_id") or ""):
            # The test names the persisted row; load it from the existing
            # verification authority rather than trusting the test metadata.
            try:
                from spec.verification_authority import load_verification_record

                proof_record = load_verification_record(
                    str(test.get("verification_result_id"))
                )
            except Exception:  # noqa: BLE001 - unresolved proof stays unverified
                proof_record = None
        verified_ok = False
        if proof_record is not None:
            verified_ok, _reason = authoritative_verification(
                proof_record,
                engagement_id=engagement,
                evidence_refs=test.get("evidence_refs"),
            )
        tool = str(test.get("tool_used") or test.get("tool") or "")
        hypothesis = (
            self._hypotheses.get(str(test.get("hypothesis_id") or ""))
            if test.get("hypothesis_id")
            else None
        )
        objective = (
            hypothesis.description.split(":")[0]
            if hypothesis is not None
            else f"Access-control boundary investigation {test.get('resource', '')}"
        )
        submission = OutcomeSubmission(
            engagement_id=engagement,
            action_id=test_id,
            category="access-control",
            objective=objective[:300],
            tool=tool,
            tool_sequence=[tool] if tool else [],
            steps=[
                ProcedureStep(
                    stage="probe",
                    tool=tool,
                    parameters={
                        "method": test.get("method", "GET"),
                        "resource": test.get("resource", ""),
                    },
                    expected_observation=str(test.get("expected_result") or "")[:200],
                )
            ],
            rationale=(
                "access-control boundary investigation driven by an evidence-backed "
                "security model"
            ),
            expected_result=str(test.get("expected_result") or "")[:300],
            environment=EnvironmentProfile(
                service=str(boundary.service if boundary else ""),
                initial_access="unauthenticated assessment",
                prerequisites=[
                    str(item)
                    for item in (hypothesis.prerequisites if hypothesis else [])
                ][:5],
                limitations=["access-control investigation"],
            ),
            actual_result=str(test.get("observed_result") or "")[:500],
            evidence_refs=[str(ref) for ref in test.get("evidence_refs") or []],
            independently_verified=verified_ok,
            proof_status=(
                str(proof_record.get("proof_status") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            verification_contract_id=(
                str(proof_record.get("contract_id") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            verification_contract_version=(
                str(proof_record.get("contract_version") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            verifier_id=(
                str(proof_record.get("verifier_id") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            verifier_version=(
                str(proof_record.get("verifier_version") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            verification_result_id=(
                str(proof_record.get("id") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            verification_timestamp=(
                str(proof_record.get("created_at") or "")
                if verified_ok and proof_record is not None
                else ""
            ),
            source_tool="",
            real_http=(
                bool((proof_record.get("evidence") or {}).get("real_http"))
                if verified_ok and proof_record is not None
                else None
            ),
            evidence_engagement_id=engagement,
            failed=not verified_ok,
            failure_kind="" if verified_ok else "inconclusive",
            state_change=str(test.get("verification_outcome") or ""),
        )
        try:
            learn = getattr(target_service, "learn_now", None)
            if callable(learn):
                decision = learn(submission, tenant_id=tenant_id)
            else:
                submit = getattr(target_service, "submit_outcome", None)
                if not callable(submit):
                    return {"recorded": False, "reason": "SPEC service has no learning API"}
                accepted = bool(submit(submission, tenant_id=tenant_id))
                return {
                    "recorded": accepted,
                    "reason": "queued for SPEC learning" if accepted else "SPEC refused submission",
                    "verified": verified_ok,
                }
            result = decision.to_dict() if hasattr(decision, "to_dict") else {}
            result["verified"] = verified_ok
            return result
        except Exception as exc:  # noqa: BLE001 - learning never breaks a run
            return {"recorded": False, "reason": f"SPEC learning failed: {exc}", "verified": verified_ok}

    # ── graph integration ───────────────────────────────────────────────

    def sync_to_graph(self, activator: Any | None = None) -> dict[str, Any]:
        """Write boundary, model and hypotheses through the existing dual graph."""
        target = activator or self.graph
        if target is None:
            return {"recorded": False, "reason": "no graph activator"}
        method = getattr(target, "record_access_control_boundary", None)
        if not callable(method):
            return {"recorded": False, "reason": "graph activator has no boundary recorder"}
        results: list[dict[str, Any]] = []
        with self._lock:
            for boundary in self._boundaries.values():
                hypotheses = [
                    item.as_dict()
                    for item in self._hypotheses.values()
                    if item.boundary_id == boundary.boundary_id
                ]
                try:
                    results.append(
                        method(
                            boundary.as_dict(),
                            hypotheses=hypotheses,
                        )
                    )
                except Exception as exc:  # noqa: BLE001 - graph writes are reported
                    results.append({"recorded": False, "reason": str(exc)})
        return {"recorded": bool(results), "boundaries": results}

    # ── supervision / reporting views ───────────────────────────────────

    def boundaries(self) -> list[AccessControlBoundary]:
        with self._lock:
            return list(self._boundaries.values())

    def record_blocked_action(
        self,
        *,
        resource: str,
        tool: str,
        method: str,
        reason: str,
        hypothesis_id: str = "",
    ) -> dict[str, Any]:
        """Record a policy-refused action in the investigation history."""
        boundary = self.boundary_for(resource)
        entry = {
            "test_id": self._next_id("test"),
            "boundary_id": boundary.boundary_id if boundary else "",
            "hypothesis_id": hypothesis_id,
            "tool": tool,
            "tool_used": tool,
            "method": str(method or "").upper(),
            "resource": str(resource or ""),
            "timestamp": _now_iso(),
            "execution_policy_decision": f"blocked: {reason}",
            "expected_result": "request is authorized by engagement policy and approval",
            "observed_result": "not executed: blocked by policy or approval gate",
            "verification_outcome": VERIFICATION_INCONCLUSIVE,
            "proof_status": "blocked",
            "verified": False,
            "blocked": True,
            "evidence_refs": [],
            "reason": str(reason or "blocked"),
        }
        with self._lock:
            self._tests[entry["test_id"]] = entry
            self._blocked_attempts.append(
                {
                    "allowed": False,
                    "action": "deny_policy",
                    "reason": str(reason or "blocked"),
                    "boundary_id": entry["boundary_id"],
                    "at": entry["timestamp"],
                }
            )
            self._blocked_attempts = self._blocked_attempts[-50:]
            if boundary is not None:
                boundary.tests.append(entry)
                boundary.decisions.append(
                    {
                        "action": REPLAN_SWITCH_BRANCH
                        if self._has_open_alternative(boundary)
                        else REPLAN_STOP,
                        "reason": "policy blocked action: " + str(reason or ""),
                        "test_id": entry["test_id"],
                        "at": entry["timestamp"],
                    }
                )
            self._decisions.append(entry)
        return entry

    def record_tool_failure(
        self,
        *,
        resource: str,
        tool: str,
        error: str = "",
        execution_ref: str = "",
        recovered_by: str = "",
        policy_decision: str = "executed by governed runner",
    ) -> dict[str, Any]:
        """Record a failed tool without discarding investigation evidence."""
        boundary = self.boundary_for(resource)
        entry = {
            "tool": str(tool or ""),
            "resource": str(resource or ""),
            "error": _clean_text(error, 400),
            "execution_ref": str(execution_ref or ""),
            "at": _now_iso(),
            "verification_outcome": VERIFICATION_INCONCLUSIVE,
            "recovered_by": str(recovered_by or ""),
            "policy_decision": str(policy_decision or ""),
        }
        with self._lock:
            self._tool_failures.append(entry)
            self._tool_failures = self._tool_failures[-30:]
            if boundary is not None:
                decision = self.replan_decision(
                    boundary.boundary_id,
                    reason=f"tool {tool} failed: {entry['error'] or 'no details'}",
                )
                entry["adaptive_decision"] = decision
                boundary.decisions.append(
                    {
                        "action": decision.get("action", REPLAN_CONTINUE),
                        "reason": "tool failure: " + (entry["error"] or tool),
                        "objective": decision.get("objective", ""),
                        "tools": decision.get("tools", []),
                        "at": entry["at"],
                    }
                )
                boundary.tests.append(
                    {
                        "test_id": self._next_id("test"),
                        "boundary_id": boundary.boundary_id,
                        "tool": tool,
                        "tool_used": tool,
                        "resource": str(resource or ""),
                        "timestamp": entry["at"],
                        "execution_policy_decision": str(policy_decision or ""),
                        "expected_result": "tool returns an observable response",
                        "observed_result": "tool failed: " + (entry["error"] or tool),
                        "verification_outcome": VERIFICATION_INCONCLUSIVE,
                        "proof_status": "tool_failure",
                        "verified": False,
                        "evidence_refs": [entry["execution_ref"]]
                        if entry["execution_ref"]
                        else [],
                        "tool_failure": True,
                    }
                )
                entry["boundary_id"] = boundary.boundary_id
        return entry

    def tool_failures(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._tool_failures]

    def agent_coverage(self) -> dict[str, Any]:
        """Compact agent-report coverage view of this investigation."""
        with self._lock:
            return {
                "boundaries": [
                    {
                        "boundary_id": boundary.boundary_id,
                        "service": boundary.service,
                        "resource": boundary.resource,
                        "mechanism": boundary.mechanism,
                        "latest_classification": boundary.latest_classification().get(
                            "primary"
                        )
                        or "",
                        "identity_stage": boundary.identity.stage(),
                        "hypotheses": len(boundary.hypothesis_ids),
                        "status": boundary.status,
                    }
                    for boundary in self._boundaries.values()
                ],
                "blocked_attempts": len(self._blocked_attempts),
                "tool_failures": len(self._tool_failures),
                "decisions": [
                    {
                        "action": item.get("action"),
                        "hypothesis_id": item.get("hypothesis_id"),
                    }
                    for boundary in self._boundaries.values()
                    for item in boundary.decisions[-5:]
                ],
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "engagement_id": self.engagement_id,
                "target": self.target,
                "limits": {
                    "max_equivalent_attempts": self.limits.max_equivalent_attempts,
                    "max_attempts_per_hypothesis": self.limits.max_attempts_per_hypothesis,
                    "max_attempts_per_boundary": self.limits.max_attempts_per_boundary,
                    "max_state_changing_attempts": self.limits.max_state_changing_attempts,
                    "boundary_stagnation_seconds": self.limits.boundary_stagnation_seconds,
                },
                "boundaries": [item.as_dict() for item in self._boundaries.values()],
                "hypotheses": [item.as_dict() for item in self._hypotheses.values()],
                "tests": [dict(item) for item in self._tests.values()],
                "blocked_attempts": list(self._blocked_attempts[-20:]),
                "decisions": list(self._decisions[-30:]),
                "tool_failures": list(self._tool_failures[-20:]),
                "spec_recalls": dict(self._spec_recalls),
            }

    def prompt_summary(self, *, limit: int = 1200) -> str:
        """Concise operator/model-facing state block for a subagent prompt."""
        with self._lock:
            if not self._boundaries:
                return ""
            lines: list[str] = []
            for boundary in list(self._boundaries.values())[-3:]:
                latest = boundary.latest_classification()
                stages = [
                    f"{stage}={entry.get('state')}"
                    for stage, entry in boundary.security_model.stages.items()
                    if entry.get("state") != "unknown"
                ]
                lines.append(
                    f"Boundary {boundary.service}: mechanism={boundary.mechanism}; "
                    f"latest={latest.get('primary') or 'none'} "
                    f"({latest.get('basis') or 'no classification'}); "
                    f"resources={', '.join(boundary.resources[-4:])}"
                )
                lines.append(
                    "  identity model: "
                    f"identity={boundary.identity.identity.state}, "
                    f"auth={boundary.identity.authentication.state}, "
                    f"enrolment={boundary.identity.enrolment.state}, "
                    f"authorisation={boundary.identity.authorisation.state}; "
                    f"stage={boundary.identity.stage()}"
                )
                if stages:
                    lines.append("  security model: " + "; ".join(stages))
                questions = boundary.security_model.unresolved_questions[-3:]
                if questions:
                    lines.append("  unresolved: " + " | ".join(questions))
                open_hypotheses = [
                    h
                    for h in self._hypotheses.values()
                    if h.boundary_id == boundary.boundary_id
                    and h.status not in ("rejected",)
                ]
                for hypothesis in open_hypotheses[:3]:
                    lines.append(
                        f"  hypothesis [{hypothesis.status}, risk={hypothesis.risk_classification}]: "
                        f"{hypothesis.description}"
                    )
                    lines.append(
                        "    confirm: " + "; ".join(hypothesis.confirm_evidence[:2])
                        + " | reject: " + "; ".join(hypothesis.reject_evidence[:2])
                        + " | tools: " + ", ".join(hypothesis.required_tools[:6])
                    )
                if boundary.decisions:
                    latest_decision = boundary.decisions[-1]
                    lines.append(
                        "  next investigation: "
                        f"{latest_decision.get('action')} — "
                        f"{latest_decision.get('objective') or latest_decision.get('reason') or ''}"
                    )
            blocked = self._blocked_attempts[-3:]
            if blocked:
                lines.append(
                    "Redundant/blocked attempts (do not repeat): "
                    + "; ".join(
                        str(item.get("reason") or "")[:120] for item in blocked
                    )
                )
        text = "\n".join(lines)
        return text if len(text) <= limit else text[: limit - 1] + "…"

    def report_sections(self) -> list[dict[str, Any]]:
        """Structured report sections for every investigated boundary."""
        with self._lock:
            sections: list[dict[str, Any]] = []
            for boundary in self._boundaries.values():
                hypotheses = [
                    item
                    for item in self._hypotheses.values()
                    if item.boundary_id == boundary.boundary_id
                ]
                outcomes = [
                    str(test.get("verification_outcome") or "")
                    for test in boundary.tests
                ]
                if VERIFICATION_VULNERABILITY_VERIFIED in outcomes:
                    result = "vulnerability_verified"
                    result_text = (
                        "A vulnerability was verified with authoritative reproduced "
                        "evidence."
                    )
                elif any(
                    item in outcomes
                    for item in (
                        VERIFICATION_WEAKNESS_REPRODUCED,
                        VERIFICATION_POSSIBLE_WEAKNESS,
                    )
                ):
                    result = "possible_weakness_unverified"
                    result_text = (
                        "A possible weakness was observed but not independently "
                        "verified; it is not reported as a confirmed bypass."
                    )
                elif outcomes and all(
                    item == VERIFICATION_VULNERABILITY_REJECTED for item in outcomes
                ):
                    result = "rejected"
                    result_text = "The tested hypotheses were rejected by evidence."
                elif outcomes:
                    result = "inconclusive"
                    result_text = (
                        "The available evidence does not establish a vulnerability or "
                        "a verified control."
                    )
                else:
                    result = "inconclusive"
                    result_text = "No hypothesis test has been executed yet."
                sections.append(
                    {
                        "boundary_id": boundary.boundary_id,
                        "boundary_discovered": {
                            "resource": boundary.resource,
                            "service": boundary.service,
                            "resources": list(boundary.resources),
                            "mechanism": boundary.mechanism,
                            "required_headers": list(boundary.required_headers),
                            "classifications": [
                                dict(item) for item in boundary.classifications[-5:]
                            ],
                        },
                        "security_model": boundary.security_model.as_dict(),
                        "identity_model": boundary.identity.as_dict(),
                        "hypotheses_investigated": [
                            item.as_dict() for item in hypotheses
                        ],
                        "tests_performed": [
                            dict(test) for test in boundary.tests
                        ],
                        "evidence": [
                            obs.evidence_record()
                            for obs in boundary.observations[-20:]
                        ],
                        "adaptive_decisions": [
                            dict(item) for item in boundary.decisions[-20:]
                        ],
                        "result": {"status": result, "explanation": result_text},
                        "remaining_questions": list(
                            boundary.security_model.unresolved_questions
                        ),
                        "blocked_attempts": [
                            dict(item)
                            for item in self._blocked_attempts
                            if item.get("boundary_id") == boundary.boundary_id
                        ][-10:],
                    }
                )
            return sections


__all__ = [
    "AUTHORIZATION_VERIFIED",
    "AUTHENTICATION_VERIFIED",
    "BOUNDARY_AMBIGUOUS",
    "BOUNDARY_AUTHENTICATION_FAILURE",
    "BOUNDARY_AUTHORIZATION_FAILURE",
    "BOUNDARY_ENROLMENT_REQUIREMENT",
    "BOUNDARY_INVALID_IDENTITY",
    "BOUNDARY_KINDS",
    "BOUNDARY_MISSING_AUTHENTICATION",
    "AccessControlBoundary",
    "AccessControlLimits",
    "AccessControlObservation",
    "BoundaryClassification",
    "BoundaryHypothesis",
    "BoundaryInvestigator",
    "ENROLMENT_VERIFIED",
    "IDENTITY_APPARENTLY_RECOGNISED",
    "IDENTITY_CONFLICTING",
    "IDENTITY_PRESENTED",
    "IDENTITY_STAGES",
    "IDENTITY_UNKNOWN",
    "IdentityModel",
    "LIFECYCLE_STAGES",
    "REPLAN_ACTIONS",
    "REPLAN_CONTINUE",
    "REPLAN_GATHER",
    "REPLAN_PREREQUISITE",
    "REPLAN_REFINE",
    "REPLAN_STOP",
    "REPLAN_SWITCH_BRANCH",
    "SecurityModel",
    "VERIFICATION_BEHAVIOUR_OBSERVED",
    "VERIFICATION_HYPOTHESIS_GENERATED",
    "VERIFICATION_INCONCLUSIVE",
    "VERIFICATION_OUTCOMES",
    "VERIFICATION_POSSIBLE_WEAKNESS",
    "VERIFICATION_TEST_EXECUTED",
    "VERIFICATION_VULNERABILITY_REJECTED",
    "VERIFICATION_VULNERABILITY_VERIFIED",
    "VERIFICATION_WEAKNESS_REPRODUCED",
    "authoritative_verification",
    "classify_response",
    "evaluate_verification_outcome",
    "extract_error_codes",
    "extract_http_observation",
    "extract_required_headers",
    "normalize_header_name",
    "normalize_identity_value",
    "normalize_request_arguments",
    "normalize_url",
    "request_fingerprint",
    "response_pattern",
    "service_of",
    "state_change_flow",
]
