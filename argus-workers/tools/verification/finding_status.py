"""The canonical finding-status vocabulary (D1).

Verification produces exactly one verdict per finding, and it has to survive
normalisation and persistence with the same spelling. Two places were drifting:
the promoter wrote ``finding["status"]`` while the verification agent's
normalized output carried only ``verification_status``, so the row was persisted
as ``PENDING`` and the proof could never be used again.

Only these statuses may be written from a verification verdict. Anything else
falls back to ``PENDING`` rather than being persisted verbatim, and
``CONFIRMED``/``VERIFIED`` additionally require verifier provenance in the
evidence — see :mod:`database.verification_provenance`.
"""

from __future__ import annotations

PENDING = "PENDING"
CONFIRMED = "CONFIRMED"
VERIFIED = "VERIFIED"
REJECTED = "REJECTED"

#: Every verdict the verification pipeline may persist.
ALLOWED_STATUSES = frozenset({PENDING, CONFIRMED, VERIFIED, REJECTED})


def canonical_finding_status(value: object, *, default: str = PENDING) -> str:
    """Return the canonical spelling of a verifier verdict.

    Case and surrounding whitespace are normalised; an unknown value becomes
    *default* so a typo or a scanner-specific string cannot introduce a status
    no downstream reader understands.
    """
    text = str(value or "").strip().upper()
    if text in ALLOWED_STATUSES:
        return text
    return default
