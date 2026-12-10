"""Sanitizing an experience before it is stored or recalled.

SPEC is cross-engagement: a procedure verified in Engagement A is shown to the
agent working Engagement B. That is only safe if nothing target-specific and
confidential travels with it.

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
from typing import Any

from utils.logging_utils import REDACTED, redact_string

PLACEHOLDER_HOST = "<target-host>"
PLACEHOLDER_IP = "<target-ip>"
PLACEHOLDER_URL = "<target-url>"

#: RFC 1918 / loopback / link-local literals and any dotted-quad address.
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
#: Absolute URLs, keeping the scheme and path shape.
_URL_RE = re.compile(r"\b([a-z][a-z0-9+.-]*)://([^/\s:]+)(?::\d+)?([^\s]*)\b", re.IGNORECASE)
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
    """Redact secrets and generalise target-specific identifiers in free text."""
    text = str(value or "")
    if not text:
        return ""
    text = redact_string(text)
    text = _URL_RE.sub(
        lambda m: f"{m.group(1)}://{PLACEHOLDER_HOST}{m.group(3)}", text
    )
    text = _IP_RE.sub(PLACEHOLDER_IP, text)
    text = _HOST_RE.sub(PLACEHOLDER_HOST, text)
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
