"""Storage-safe projection for assessment identity configuration.

Assessment identity files may carry lab credentials for the current run
(``headers`` such as ``Authorization``/``Cookie``/``X-API-Key``, and fields
such as ``password``). Engagement metadata is stored as plaintext JSON in
SQLite and as JSONB in PostgreSQL, so credentials must never be written there.

``persistable_identities`` returns only the non-secret part of an identity
configuration: identity attributes and non-sensitive headers (for example
``X-User`` or ``X-Role``). The orchestrator also applies this projection when
it reads stored metadata, so a credential left in an older row is ignored
rather than handed to a coverage strategy. Runtime credentials stay in memory
for the current process only.
"""

from __future__ import annotations

import logging
from typing import Any

from utils.logging_utils import _is_sensitive_key

logger = logging.getLogger(__name__)

#: Identity attributes that are safe to store in engagement metadata.
PERSISTABLE_IDENTITY_FIELDS = frozenset(
    {
        "account_number",
        "email",
        "id",
        "merchant_id",
        "name",
        "role",
        "tenant",
        "username",
    }
)

#: Header names whose values are credentials, whatever the value looks like.
#: Mirrors ``tools.verification.http_guard.REDACTED_HEADERS`` without importing
#: the tool verification package into the agent layer.
SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

#: Non-sensitive direct header keys accepted by the coverage executor.
_SAFE_DIRECT_HEADER_KEYS = frozenset({"x-role", "x-user"})


def _is_secret_header(name: Any) -> bool:
    lowered = str(name or "").strip().lower()
    return lowered in SENSITIVE_HEADER_NAMES or _is_sensitive_key(lowered)


def _is_safe_scalar(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return False
    text = str(value)
    return "\r" not in text and "\n" not in text and "\x00" not in text


def persistable_identities(identities: Any) -> dict[str, dict[str, Any]]:
    """Return the subset of *identities* that may be stored or read back.

    Only dict entries are kept. String entries are treated as runtime-only
    because a bare string could be a credential with no way to classify it.
    Credential fields and sensitive headers are dropped, as are unknown fields
    and non-scalar values. Nothing here logs or returns a dropped value.
    """
    if not isinstance(identities, dict):
        return {}
    safe: dict[str, dict[str, Any]] = {}
    dropped = 0
    for role, entry in identities.items():
        name = str(role).strip()
        if not name or not isinstance(entry, dict):
            dropped += 1
            continue
        clean: dict[str, Any] = {}
        for key, value in entry.items():
            key_text = str(key).strip()
            lowered = key_text.lower()
            if not key_text:
                dropped += 1
                continue
            if lowered == "headers":
                if not isinstance(value, dict):
                    dropped += 1
                    continue
                headers: dict[str, str] = {}
                for header_name, header_value in value.items():
                    header_text = str(header_name).strip()
                    if not header_text or _is_secret_header(header_text):
                        dropped += 1
                        continue
                    text = str(header_value)
                    if "\r" in text or "\n" in text or "\x00" in text:
                        dropped += 1
                        continue
                    headers[header_text] = text
                if headers:
                    clean["headers"] = headers
                else:
                    dropped += 1
                continue
            if _is_sensitive_key(key_text):
                dropped += 1
                continue
            if key_text in PERSISTABLE_IDENTITY_FIELDS and _is_safe_scalar(value):
                clean[key_text] = value
                continue
            if lowered in _SAFE_DIRECT_HEADER_KEYS and _is_safe_scalar(value):
                clean[key_text] = value
                continue
            dropped += 1
        if clean:
            safe[name] = clean
        else:
            dropped += 1
    if dropped:
        logger.info(
            "Identity metadata projection dropped %d credential or unsupported "
            "field(s); credentials stay in memory only",
            dropped,
        )
    return safe
