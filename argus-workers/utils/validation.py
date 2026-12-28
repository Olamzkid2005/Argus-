"""
Input validation utilities for security and data integrity.

Provides:
- UUID validation to prevent PostgreSQL errors
- Private IP detection for SSRF prevention
- Redis key sanitization
"""

import re
import urllib.parse
import uuid

# Pre-compiled regex for Redis key sanitization
_REDIS_KEY_CLEAN = re.compile(r"[^a-zA-Z0-9\-_.]")


def sanitize_redis_key(component: str) -> str:
    """
    Sanitize a key component for use in Redis keys.

    Strips characters that could be used for Redis key injection,
    such as newlines, carriage returns, null bytes, and colons
    that could alter the intended key hierarchy.

    Uses percent-encoding for special characters to preserve
    uniqueness while preventing key injection.

    Args:
        component: Raw key component string

    Returns:
        Sanitized key component safe for Redis key construction
    """
    return urllib.parse.quote(component, safe="")


def validate_uuid(value: str, field_name: str = "engagement_id") -> str:
    """
    Validate that a string is a properly formatted UUID.

    Args:
        value: The string to validate as a UUID
        field_name: Name of the field (for error messages)

    Returns:
        The validated UUID string (canonical form)

    Raises:
        ValueError: If the value is not a valid UUID
    """
    try:
        # Convert to UUID object and back to get canonical form
        return str(uuid.UUID(value))
    except (ValueError, AttributeError):
        raise ValueError(
            f"Invalid {field_name}: '{value}' is not a valid UUID. "
            f"Expected format: 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'"
        ) from None


def is_uuid(value: object) -> bool:
    """Whether ``value`` is a UUID — i.e. could name a PostgreSQL row.

    The CLI mints local engagement ids (``ENG-mx4emgog-27``); those live in the
    TypeScript SQLite store and have no PostgreSQL row. Every worker-side query
    that passes one to a ``uuid`` column is an invalid-input error, not an
    outage, so call sites check this first instead of asking Postgres and
    logging a failure for a normal local run.
    """
    if value is None:
        return False
    try:
        uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return False
    return True


#: Supported Argus engagement-id formats. The Python server mints UUIDs; the
#: TypeScript TUI mints ``ENG-<base36>-<base36>`` local ids. Both name a real
#: engagement record, so local persistence and structured logging must accept
#: both instead of silently discarding the ENG-* form.
_ENGAGEMENT_ID_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_ENGAGEMENT_ID_LOCAL = re.compile(r"^ENG-[a-z0-9]+-[a-z0-9]+$", re.IGNORECASE)


def is_supported_engagement_id(value: object) -> bool:
    """Whether ``value`` is a supported Argus engagement id (UUID or ``ENG-*``).

    This is the format gate for local persistence, structured logging and
    policy keying. It is deliberately *not* a replacement for
    :func:`validate_uuid` at PostgreSQL boundaries: Postgres ``uuid`` columns
    still require a UUID, so call sites bound for Postgres keep using
    ``validate_uuid`` (or :func:`is_uuid`).
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    return bool(_ENGAGEMENT_ID_UUID.match(text) or _ENGAGEMENT_ID_LOCAL.match(text))


def validate_engagement_id(value: str, field_name: str = "engagement_id") -> str:
    """Validate and canonicalize a supported engagement id.

    UUIDs are returned in canonical lower-case form; ``ENG-*`` ids are returned
    unchanged (their case is significant only to the minter). Raises
    ``ValueError`` for anything else so a bad id fails visibly.
    """
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}: expected a string")
    text = value.strip()
    if _ENGAGEMENT_ID_UUID.match(text):
        return str(uuid.UUID(text))
    if _ENGAGEMENT_ID_LOCAL.match(text):
        return text
    raise ValueError(
        f"Invalid {field_name}: '{value}' is not a UUID or ENG-<id>-<seq> engagement id"
    )


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP address is private, loopback, link-local, or otherwise
    internal (RFC 1918, RFC 4193, RFC 4291, RFC 6598, etc.).

    Gap 13.1: Delegates to ``ScopeValidator.is_internal_address()`` from
    ``tools/scope_validator.py`` — the single source of truth for ALL
    SSRF/private-IP/internal-target validation. Previously had its own
    hand-rolled IP range parsing (IPv4 octet splitting + IPv6 prefix
    checks) that could drift from the canonical implementation.

    The callers of this function (``post_finding_hooks.py``,
    ``llm_review.py``, ``repo_scan.py``) pass bare IP addresses, so
    no hostname resolution is needed — the IP is passed directly.

    Args:
        ip: IP address string (IPv4 or IPv6)

    Returns:
        True if the IP is a private/internal address
    """
    from tools.scope_validator import ScopeValidator

    # ScopeValidator.is_internal_address() handles:
    # - Static cloud metadata hostnames
    # - Bare IP address checks (private, loopback, link-local, multicast)
    # - IPv4-mapped IPv6 addresses
    # - DNS resolution for hostname inputs
    # Since callers pass bare IPs, the fast path (static check + bare IP)
    # is used, avoiding DNS resolution.
    return ScopeValidator.is_internal_address(ip)
