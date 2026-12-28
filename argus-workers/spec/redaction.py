"""Sanitizing an experience before it is stored or recalled.

SPEC is engagement-scoped, and cross-engagement reuse goes through Incremental
Intelligence. In either case, target-specific and confidential values must not
travel with a stored or recalled procedure.

Two rules, applied to every stored field:

1. **Secrets are redacted with the canonical helpers**, never a second
   implementation: ``utils.logging_utils.redact_string`` for free text and
   ``redact_arguments`` for mappings.
2. **Target-specific values are generalised, not merely hidden.** An endpoint,
   IP or hostname is replaced with a placeholder that keeps its *shape*
   (``<target-host>``, ``<target-ip>``) because the procedure's meaning depends
   on "against the target's admin endpoint", not on the customer's domain.

The sanitiser is applied on the way *in* (before persistence), so an
unsanitised record never reaches the database, and again on the way *out* of
recall, so a record written by an older version cannot leak through a newer
reader.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from utils.logging_utils import REDACTED, redact_string

PLACEHOLDER_HOST = "<target-host>"
PLACEHOLDER_IP = "<target-ip>"
PLACEHOLDER_URL = "<target-url>"
PLACEHOLDER_ID = "<id>"
PLACEHOLDER_UUID = "<uuid>"
PLACEHOLDER_EMAIL = "<email>"
PLACEHOLDER_PHONE = "<phone>"
PLACEHOLDER_OPAQUE = "<opaque>"

#: Dynamic path/segment shapes that identify one customer object rather than a
#: reusable route. A static route segment (``users``, ``admin``, ``reset-link``)
#: is kept, because it is the procedure's meaning; the value after it is not.
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_NUMERIC_ID_RE = re.compile(r"\b\d{4,}\b")
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d ()-]{7,}\d(?!\w)")
_OPAQUE_TOKEN_RE = re.compile(
    r"\b(?=[A-Za-z0-9_-]{16,})(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]+\b"
)


def _generalize_path_segment(segment: str) -> str:
    """Generalize one URL path segment while keeping a safe route shape.

    * a UUID becomes ``<uuid>``;
    * a numeric id (4+ digits) becomes ``<id>``;
    * a long opaque token becomes ``<opaque>``;
    * a static word (``users``, ``reset-link``) is preserved.
    """
    if not segment:
        return segment
    if _UUID_RE.fullmatch(segment):
        return PLACEHOLDER_UUID
    if segment.isdigit() and len(segment) >= 4:
        return PLACEHOLDER_ID
    if _EMAIL_RE.fullmatch(segment):
        return PLACEHOLDER_EMAIL
    if _OPAQUE_TOKEN_RE.fullmatch(segment) and len(segment) >= 16:
        return PLACEHOLDER_OPAQUE
    return segment


def _sanitize_url(match: re.Match) -> str:
    """Replace an absolute URL with a host-free, query-free route shape.

    The userinfo is dropped (never expose embedded credentials), the query and
    fragment are removed entirely (they routinely carry reset tokens), and
    dynamic path segments are generalised. Static route words are preserved.
    """
    scheme = match.group(1)
    # Drop userinfo before parsing: a redacted password contains brackets,
    # which urlsplit would treat as a malformed IPv6 literal and reject (losing
    # the path shape).
    authority = (match.group(2) or "x").rsplit("@", 1)[-1]
    remainder = match.group(3) or ""
    try:
        split = urllib.parse.urlsplit(f"{scheme}://{authority}{remainder}")
    except ValueError:
        return f"{scheme}://{PLACEHOLDER_HOST}"
    path = split.path or ""
    # Strip punctuation that belonged to the surrounding prose, not the URL.
    path = path.rstrip(".,;:!?)]}\"'")
    segments = [
        _generalize_path_segment(urllib.parse.unquote(segment))
        for segment in path.split("/")
    ]
    safe_path = "/".join(segments)
    return f"{scheme}://{PLACEHOLDER_HOST}{safe_path}"

#: RFC 1918 / loopback / link-local literals and any dotted-quad address.
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
#: Absolute URLs, keeping the scheme and path shape. The authority may carry
#: userinfo (``user:pass@host``); it is dropped by the rewrite, never echoed.
_URL_RE = re.compile(
    r"\b([a-z][a-z0-9+.-]*)://([^\s/?#]+)([^\s]*)", re.IGNORECASE
)
#: Inline ``token=...`` / ``api_key: ...`` shapes in free text.
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|token|access_token|refresh_token|api[_-]?key|"
    r"secret|credential|authorization|bearer)\s*[:=]\s*[^\s,;]+"
)
#: Bare hostnames with a known public suffix shape (example.com, sub.corp.internal).
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|ai|co|gov|edu|info|biz|local|internal|corp|lan|test|example)\b",
    re.IGNORECASE,
)

#: Keys whose values are always replaced, whatever they look like.
_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "session",
        "session_id",
        "cookie",
        "authorization",
        "auth",
        "private_key",
        "client_secret",
        "jwt",
        "bearer",
        "credential",
        "credentials",
    }
)


def _is_secret_key(key: Any) -> bool:
    normalised = str(key or "").strip().lower().replace("-", "_")
    return normalised in _SECRET_KEYS or any(
        marker in normalised
        for marker in ("password", "secret", "token", "api_key", "apikey", "private_key")
    )


def sanitize_text(value: Any) -> str:
    """Redact secrets and generalise target-specific identifiers in free text.

    Beyond the hostname, a cross-engagement summary must not retain the
    customer-specific part of a URL: ``https://customer.example.com/users/12345/
    reset-link?token=abc`` keeps the reusable route shape
    (``<target-host>/users/<id>/reset-link``) while losing the identifier, the
    query token and the fragment. Embedded userinfo credentials are dropped by
    the URL rewrite instead of being surfaced by it.
    """
    text = str(value or "")
    if not text:
        return ""
    text = redact_string(text)
    text = _INLINE_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    # Emails before hostnames: ``jane@example.com`` is one identifier, not a
    # local part attached to a replaced host.
    text = _EMAIL_RE.sub(PLACEHOLDER_EMAIL, text)
    text = _URL_RE.sub(_sanitize_url, text)
    text = _IP_RE.sub(PLACEHOLDER_IP, text)
    text = _HOST_RE.sub(PLACEHOLDER_HOST, text)
    text = _UUID_RE.sub(PLACEHOLDER_UUID, text)
    # Phone-shaped runs come before numeric IDs so an international number is
    # generalised as a phone, not left as a partially-masked id.
    text = _PHONE_RE.sub(PLACEHOLDER_PHONE, text)
    text = _NUMERIC_ID_RE.sub(PLACEHOLDER_ID, text)
    text = _OPAQUE_TOKEN_RE.sub(PLACEHOLDER_OPAQUE, text)
    return text


def sanitize_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively sanitize a JSON-compatible value.

    A secret-named key keeps its name and loses its value: the shape of a
    parameter template (``{"username": "<value>", "password": ...}``) is the
    reusable part, the value never is.
    """
    if depth > 8:
        return REDACTED
    if isinstance(value, dict):
        return {
            sanitize_text(key): (
                REDACTED
                if _is_secret_key(key)
                else sanitize_value(item, depth=depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_value(item, depth=depth + 1) for item in value]
    if isinstance(value, str):
        return sanitize_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize_text(value)


def sanitize_record_fields(record: Any) -> Any:
    """Apply the sanitizer to the free-text and template fields of a record.

    Mutates the record's own fields and returns it. Identity, provenance,
    evidence references and counters are left alone: they are opaque
    identifiers the store owns, and rewriting them would break lineage.
    """
    from spec.models import ProcedureStep

    record.objective = sanitize_text(record.objective)
    record.rationale = sanitize_text(record.rationale)
    record.expected_result = sanitize_text(record.expected_result)
    record.actual_result = sanitize_text(record.actual_result)
    record.state_change = sanitize_text(record.state_change)
    record.verification_result = sanitize_text(record.verification_result)
    record.error = sanitize_text(record.error)
    record.environmental_differences = [
        sanitize_text(item) for item in record.environmental_differences
    ]
    record.differences_from_parent = [
        sanitize_text(item) for item in record.differences_from_parent
    ]
    record.dependencies = [sanitize_text(item) for item in record.dependencies]

    environment = record.environment
    environment.platform = sanitize_text(environment.platform)
    environment.operating_system = sanitize_text(environment.operating_system)
    environment.service = sanitize_text(environment.service)
    environment.service_version = sanitize_text(environment.service_version)
    environment.initial_access = sanitize_text(environment.initial_access)
    environment.privileges = [sanitize_text(p) for p in environment.privileges]
    environment.configuration_assumptions = [
        sanitize_text(item) for item in environment.configuration_assumptions
    ]
    environment.prerequisites = [
        sanitize_text(item) for item in environment.prerequisites
    ]
    environment.limitations = [sanitize_text(item) for item in environment.limitations]
    environment.available_tools = [
        sanitize_text(tool) for tool in environment.available_tools
    ]

    reusability = record.reusability
    reusability.applicable_environments = [
        sanitize_text(item) for item in reusability.applicable_environments
    ]
    reusability.required_prerequisites = [
        sanitize_text(item) for item in reusability.required_prerequisites
    ]
    reusability.compatible_configurations = [
        sanitize_text(item) for item in reusability.compatible_configurations
    ]
    reusability.known_failure_conditions = [
        sanitize_text(item) for item in reusability.known_failure_conditions
    ]

    record.steps = [
        ProcedureStep(
            stage=sanitize_text(step.stage),
            tool=sanitize_text(step.tool),
            parameters=sanitize_value(step.parameters or {}),
            expected_observation=sanitize_text(step.expected_observation),
            notes=sanitize_text(step.notes),
        )
        for step in record.steps
    ]
    return record
