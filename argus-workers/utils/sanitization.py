"""
Input sanitization utilities for security.
Sanitizes HTML/JS in evidence before DB storage.
"""

import html
import re
from typing import Any

# Patterns that indicate potentially dangerous content
DANGEROUS_PATTERNS = [
    (r"<script[^>]*>.*?</script>", "script tag"),
    (r"javascript:", "javascript: protocol"),
    (r"on\w+\s*=", "event handler"),
    (r"<iframe[^>]*>.*?</iframe>", "iframe"),
    (r"<object[^>]*>.*?</object>", "object"),
    (r"<embed[^>]*>", "embed"),
    (r"<applet[^>]*>.*?</applet>", "applet"),
    (r"<svg[^>]*>.*?</svg>", "svg"),
    (r"<meta[^>]*>", "meta refresh"),
    (r"eval\s*\(", "eval()"),
    (r"document\.", "document access"),
    (r"window\.", "window access"),
]


def sanitize_string(value: str) -> str:
    """
    Sanitize a string value by escaping HTML entities.

    Args:
        value: Input string

    Returns:
        Sanitized string with HTML entities escaped
    """
    # Escape HTML entities
    return html.escape(value)


def sanitize_evidence(evidence: Any) -> Any:
    """
    Sanitize evidence for safe storage.

    Recursively sanitizes all string values in the evidence structure
    to prevent XSS when displayed in the UI. Accepts both a dict and a
    list of dicts: tool parsers emit ``NormalizedFinding.evidence`` as a
    list, and the orchestrator forwards it here unchanged.

    Args:
        evidence: Evidence dict/list (or nested value) from a scanner

    Returns:
        Sanitized evidence of the same shape (list stays list, dict stays dict)
    """
    if evidence is None:
        return {}
    if isinstance(evidence, list):
        return [sanitize_evidence(item) for item in evidence]
    if not isinstance(evidence, dict):
        return sanitize_string(evidence) if isinstance(evidence, str) else evidence
    if not evidence:
        return {}

    sanitized: dict[str, Any] = {}

    for key, value in evidence.items():
        if isinstance(value, str):
            sanitized[key] = sanitize_string(value)
        elif isinstance(value, (dict, list)):
            sanitized[key] = sanitize_evidence(value)
        else:
            # Keep non-string values as-is
            sanitized[key] = value

    return sanitized


def check_for_dangerous_content(value: str) -> list:
    """
    Check if a string contains potentially dangerous patterns.

    Args:
        value: String to check

    Returns:
        List of detected dangerous patterns
    """
    detected = []

    for pattern, description in DANGEROUS_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE | re.DOTALL):
            detected.append(description)

    return detected


def strip_dangerous_tags(value: str) -> str:
    """
    Remove dangerous HTML/JS tags from a string.

    Args:
        value: Input string

    Returns:
        String with dangerous tags stripped
    """
    result = value

    for pattern, _ in DANGEROUS_PATTERNS:
        result = re.sub(pattern, "[removed]", result, flags=re.IGNORECASE | re.DOTALL)

    return result
