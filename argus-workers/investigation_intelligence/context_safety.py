"""Secret-safe projection for LLM requests in the offensive engine.

Only an explicit allowlist of non-sensitive context fields is sent to an LLM.
Credential material (passwords, headers, cookies, tokens, sessions and
credential maps) is dropped before serialization. The same helper is applied
at every producer and again at the LLM proposer boundary.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from utils.logging_utils import _is_sensitive_key, redact_string

#: Context keys that may influence reasoning and are safe to send to an LLM.
LLM_CONTEXT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "target_url",
        "target",
        "owner_identity",
        "owner",
        "resource",
        "resource_id",
        "identities",
        "host",
        "hostname",
        "domain",
        "path",
        "method",
        "query",
        "objective_statement",
        "hypothesis_statement",
        "environment",
        "context_profile",
        "environment_context",
        "conditions",
        "available_capabilities",
        "target_entities",
    }
)

#: Fields that may exist in objects but are never sent to a model.
_ALWAYS_DROP_KEYS = frozenset(
    {
        "identity_credentials",
        "identity_config",
        "credentials",
        "credential",
        "headers",
        "header",
        "cookies",
        "cookie",
        "cookie_string",
        "authorization",
        "bearer",
        "session",
        "sessions",
        "session_token",
        "auth_context",
        "extra",
        "claim_token",
        "lease_expires_at",
    }
)

#: Top-level request keys the proposer understands.
_REQUEST_ALLOWLIST = frozenset(
    {
        "engagement_id",
        "observations",
        "context",
        "objective",
        "hypotheses",
        "template",
        "identities",
        "available_capabilities",
        "previous_outcomes",
    }
)

_OBJECTIVE_ALLOWLIST = frozenset(
    {
        "objective_id",
        "engagement_id",
        "title",
        "description",
        "statement",
        "security_question",
        "rationale",
        "objective_type",
        "target_refs",
        "hypothesis_refs",
        "source_hypothesis_ids",
        "supporting_evidence_refs",
        "success_criteria",
        "disconfirming_criteria",
        "required_capabilities",
        "priority",
        "confidence",
        "status",
        "provenance",
    }
)

_HYPOTHESIS_ALLOWLIST = frozenset(
    {
        "hypothesis_id",
        "statement",
        "suspected_behavior",
        "explanation",
        "security_question",
        "target_entities",
        "source_observation_ids",
        "supporting_evidence_refs",
        "supporting_criteria",
        "disconfirming_criteria",
        "uncertainty",
        "confidence",
        "family",
        "status",
        "created_by",
        "objective_ids",
    }
)

_OBSERVATION_ALLOWLIST = frozenset(
    {
        "observation_id",
        "kind",
        "subject",
        "target",
        "source_tool",
        "action_id",
        "status_code",
        "facts",
        "evidence_ref",
        "observed_at",
    }
)


def _sensitive_key(key: Any) -> bool:
    text = str(key or "").strip().lower().replace("-", "_")
    if not text:
        return False
    if text in _ALWAYS_DROP_KEYS:
        return True
    return _is_sensitive_key(text)


def _clean_scalar(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_string(value)
    return str(value)


def _sanitize_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively drop credential-shaped keys and redact secret strings."""
    if depth > 10:
        return None
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if _sensitive_key(key):
                continue
            cleaned[str(key)] = _sanitize_value(item, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple, set)):
        return [
            _sanitize_value(item, depth=depth + 1)
            for item in value
            if item is not None
        ]
    return _clean_scalar(value)


def project_llm_context(context: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return only allowlisted, non-sensitive context fields."""
    if not isinstance(context, Mapping):
        return {}
    projected: dict[str, Any] = {}
    for key, value in context.items():
        name = str(key)
        if name not in LLM_CONTEXT_ALLOWLIST or _sensitive_key(name):
            continue
        if value in (None, "", [], {}):
            continue
        cleaned = _sanitize_value(value)
        if cleaned not in (None, "", [], {}):
            projected[name] = cleaned
    # Identities are labels, not credentials.
    identities = projected.get("identities")
    if isinstance(identities, Sequence) and not isinstance(identities, (str, bytes)):
        projected["identities"] = [
            str(item).strip()
            for item in identities
            if isinstance(item, (str, int)) and str(item).strip()
        ]
    return projected


def project_llm_request(request: Mapping[str, Any]) -> dict[str, Any]:
    """Project one complete proposer request onto safe fields."""
    if not isinstance(request, Mapping):
        return {}
    projected: dict[str, Any] = {}
    for key, value in request.items():
        name = str(key)
        if name not in _REQUEST_ALLOWLIST or _sensitive_key(name):
            continue
        if name == "context":
            projected["context"] = project_llm_context(value)
        elif name == "objective" and isinstance(value, Mapping):
            filtered = {
                k: v for k, v in value.items() if str(k) in _OBJECTIVE_ALLOWLIST
            }
            projected["objective"] = _sanitize_value(filtered)
        elif name == "hypotheses" and isinstance(value, Sequence):
            projected["hypotheses"] = [
                _sanitize_value(
                    {
                        k: v
                        for k, v in item.items()
                        if str(k) in _HYPOTHESIS_ALLOWLIST
                    }
                )
                for item in value
                if isinstance(item, Mapping)
            ]
        elif name == "observations" and isinstance(value, Sequence):
            projected["observations"] = [
                _sanitize_value(
                    {
                        k: v
                        for k, v in item.items()
                        if str(k) in _OBSERVATION_ALLOWLIST
                    }
                )
                for item in value
                if isinstance(item, Mapping)
            ]
        elif name == "identities" and isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            projected["identities"] = [
                str(item).strip()
                for item in value
                if isinstance(item, (str, int)) and str(item).strip()
            ]
        else:
            projected[name] = _sanitize_value(value)
    return projected


def safe_llm_payload(request: Mapping[str, Any]) -> str:
    """Serialize a projected request for an LLM prompt."""
    import json

    return json.dumps(project_llm_request(request), sort_keys=True, default=str)


def sanitize_value(value: Any) -> Any:
    """Recursively drop credential keys and redact secret strings."""
    return _sanitize_value(value)


__all__ = [
    "LLM_CONTEXT_ALLOWLIST",
    "is_sensitive_key",
    "project_llm_context",
    "project_llm_request",
    "safe_llm_payload",
    "sanitize_value",
]

is_sensitive_key = _sensitive_key
