"""Typed verification-result contract (F-10).

One explicit envelope is shared by ``run_finding_verifier.py``, the MCP server,
the TypeScript bridge and ``workflow-runner.ts``.  A verifier outcome is never
inferred from a truthy value: it is classified into one of five states.

* ``verified``          — the verifier reproduced the finding
* ``negative``          — the verifier ran and did not reproduce it
* ``inconclusive``      — the check did not establish either outcome
* ``execution_failed``  — the verifier crashed, timed out or was unavailable
* ``malformed``         — the response was missing, unparseable or contradictory

Only ``verified`` can support a finding promotion.  ``malformed`` is never
silently downgraded to ``negative``: the caller can distinguish an extraction
failure from a genuine negative result.
"""

from __future__ import annotations

import json
from typing import Any

CONTRACT_VERSION = 1
VALID_STATES = (
    "verified",
    "negative",
    "inconclusive",
    "execution_failed",
    "malformed",
)

_STATE_TO_VERIFIED = {
    "verified": True,
    "negative": False,
    "inconclusive": None,
}


def _clean_str(value: Any, *, max_length: int = 4000) -> str:
    text = "" if value is None else str(value)
    return text[:max_length]


def _normalize_refs(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item) for item in value if isinstance(item, str) and item.strip()]


def build_result(
    *,
    verified: bool | None,
    confidence: Any = "low",
    reason: Any = "",
    duration_ms: Any = 0,
    data: dict | None = None,
    finding_id: str = "",
    engagement_id: str = "",
    verifier: str = "",
    verifier_version: str = "",
    evidence_refs: Any = None,
    error: str = "",
    state: str | None = None,
    persisted: bool = False,
    verification_result_id: str = "",
    authoritative: bool | None = None,
    diagnostic: bool = False,
    proof_status: str = "",
) -> dict[str, Any]:
    """Build the canonical envelope from a raw verifier outcome.

    ``state`` describes what the reproduction attempt found. ``persisted``,
    ``authoritative`` and ``diagnostic`` separately describe whether that
    result is durable proof tied to an engagement and finding. An unbound
    diagnostic reproduction can be ``verified`` and true in ``state`` while
    ``authoritative`` is false and ``success`` is false; consumers must never
    treat it as persisted proof.
    """
    if state is None:
        if verified is True:
            state = "verified"
        elif verified is False:
            state = "negative"
        else:
            state = "inconclusive"
    if state not in VALID_STATES:
        state = "malformed"
    verified = _STATE_TO_VERIFIED.get(state)
    try:
        duration = max(0, int(duration_ms or 0))
    except (TypeError, ValueError):
        duration = 0
    payload = data if isinstance(data, dict) else {}
    refs = _normalize_refs(evidence_refs)
    if not refs:
        refs = _normalize_refs(payload.get("evidence_refs"))
    # Legacy diagnostic results (authoritative missing/false) are never
    # authoritative proof. Success requires every authority field.
    success = (
        state == "verified"
        and verified is True
        and authoritative is True
        and bool(persisted)
        and bool(_clean_str(verification_result_id).strip())
        and bool(_clean_str(finding_id).strip())
        and bool(_clean_str(engagement_id).strip())
    )
    result: dict[str, Any] = {
        "contract_version": CONTRACT_VERSION,
        "finding_id": _clean_str(finding_id),
        "engagement_id": _clean_str(engagement_id),
        "verifier": _clean_str(verifier),
        "verifier_version": _clean_str(verifier_version),
        "state": state,
        "verified": verified,
        "confidence": _clean_str(confidence or "low"),
        "reason": _clean_str(reason),
        "duration_ms": duration,
        "evidence_refs": refs,
        "error": _clean_str(error),
        "data": payload,
        "persisted": bool(persisted),
        "verification_result_id": _clean_str(verification_result_id),
        "authoritative": bool(authoritative) if authoritative is not None else False,
        "diagnostic": bool(diagnostic),
        "proof_status": _clean_str(proof_status),
        # Backwards-compatible summary fields; ``state`` is authoritative, and
        # ``success`` additionally requires an authoritative persisted proof.
        "success": success,
    }
    return result


def malformed_result(
    reason: str,
    *,
    raw: Any = None,
    finding_id: str = "",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Return a complete envelope for an invalid/unparseable response."""
    del raw  # never echo unbounded or untrusted output into the envelope
    return build_result(
        verified=None,
        confidence="unknown",
        reason=reason,
        state="malformed",
        finding_id=finding_id,
        engagement_id=engagement_id,
        error=reason,
    )


def failure_result(
    error: str,
    *,
    finding_id: str = "",
    engagement_id: str = "",
    verifier: str = "",
    verifier_version: str = "",
    duration_ms: int = 0,
) -> dict[str, Any]:
    """Return a complete envelope for a verifier execution failure."""
    return build_result(
        verified=None,
        confidence="unknown",
        reason=error or "verifier execution failed",
        state="execution_failed",
        finding_id=finding_id,
        engagement_id=engagement_id,
        verifier=verifier,
        verifier_version=verifier_version,
        duration_ms=duration_ms,
        error=error or "verifier execution failed",
    )


def _validate_envelope(
    raw: dict[str, Any],
    *,
    finding_id: str | None,
    engagement_id: str | None,
) -> dict[str, Any]:
    contract_version = raw.get("contract_version")
    state = raw.get("state")
    if contract_version != CONTRACT_VERSION:
        return malformed_result(
            f"unsupported verification contract_version: {contract_version!r}",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    if state not in VALID_STATES or state == "malformed":
        return malformed_result(
            f"invalid verification state: {state!r}",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    if "verified" not in raw:
        return malformed_result(
            "verification result has no 'verified' field",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    verified = raw.get("verified")
    if verified is not None and not isinstance(verified, bool):
        return malformed_result(
            "'verified' must be true, false or null",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    if state in _STATE_TO_VERIFIED and verified is not _STATE_TO_VERIFIED[state]:
        return malformed_result(
            f"verification state {state!r} contradicts verified={verified!r}",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    reason = raw.get("reason")
    if reason is not None and not isinstance(reason, str):
        return malformed_result(
            "'reason' must be a string",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    payload = raw.get("data")
    if payload is not None and not isinstance(payload, dict):
        return malformed_result(
            "'data' must be an object",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    response_finding = _clean_str(raw.get("finding_id"))
    response_engagement = _clean_str(raw.get("engagement_id"))
    if finding_id is not None and response_finding and response_finding != str(finding_id):
        return malformed_result(
            "verification response finding_id does not match the request",
            finding_id=str(finding_id),
            engagement_id=_clean_str(engagement_id or response_engagement),
        )
    if (
        engagement_id is not None
        and response_engagement
        and response_engagement != str(engagement_id)
    ):
        return malformed_result(
            "verification response engagement_id does not match the request",
            finding_id=_clean_str(finding_id or response_finding),
            engagement_id=str(engagement_id),
        )

    authoritative_raw = raw.get("authoritative")
    if authoritative_raw is True and (not response_finding or not response_engagement):
        return malformed_result(
            "authoritative verification result must include finding_id and engagement_id",
            finding_id=_clean_str(finding_id or response_finding),
            engagement_id=_clean_str(engagement_id or response_engagement),
        )
    result = build_result(
        verified=verified,
        confidence=raw.get("confidence", "low"),
        reason=reason or "",
        duration_ms=raw.get("duration_ms", 0),
        data=payload or {},
        finding_id=response_finding or _clean_str(finding_id),
        engagement_id=response_engagement or _clean_str(engagement_id),
        verifier=_clean_str(raw.get("verifier")),
        verifier_version=_clean_str(raw.get("verifier_version")),
        evidence_refs=raw.get("evidence_refs"),
        error=_clean_str(raw.get("error")),
        state=state,
        persisted=raw.get("persisted") is True,
        verification_result_id=_clean_str(
            raw.get("verification_result_id") or raw.get("verificationResultId")
        ),
        authoritative=(
            authoritative_raw if isinstance(authoritative_raw, bool) else None
        ),
        diagnostic=raw.get("diagnostic") is True,
        proof_status=_clean_str(raw.get("proof_status")),
    )
    # Preserve any verifier-specific fields from ``data`` at the top level of
    # ``data`` only; the raw payload is already kept there verbatim.
    return result


def _normalize_legacy(
    raw: dict[str, Any],
    *,
    finding_id: str | None,
    engagement_id: str | None,
) -> dict[str, Any]:
    """Accept the legacy ``{success, data: {verified, ...}}`` envelope.

    The legacy shape is only accepted when it is unambiguous: ``data`` must be
    an object with a boolean-or-null ``verified`` field.  A bare top-level
    ``verified`` without a payload is accepted as a text-only fallback, as long
    as its type is valid.
    """
    payload = raw.get("data")
    verified: Any
    source: dict[str, Any]
    if isinstance(payload, dict) and "verified" in payload:
        source = payload
        verified = payload.get("verified")
        if "verified" in raw and raw.get("verified") is not verified:
            # bool(None) and False disagree in the legacy script; only reject
            # when both are explicit and genuinely contradictory booleans.
            top = raw.get("verified")
            if isinstance(top, bool) and isinstance(verified, bool) and top != verified:
                return malformed_result(
                    "legacy verification envelope has contradictory verified values",
                    finding_id=_clean_str(finding_id or raw.get("finding_id")),
                    engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
                )
    elif "verified" in raw and (payload is None or payload == ""):
        source = raw
        verified = raw.get("verified")
    else:
        return malformed_result(
            "verification result has no recognized verified payload",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    if verified is not None and not isinstance(verified, bool):
        return malformed_result(
            "'verified' must be true, false or null",
            finding_id=_clean_str(finding_id or raw.get("finding_id")),
            engagement_id=_clean_str(engagement_id or raw.get("engagement_id")),
        )
    response_finding = _clean_str(raw.get("finding_id") or source.get("finding_id"))
    response_engagement = _clean_str(
        raw.get("engagement_id") or source.get("engagement_id")
    )
    if finding_id is not None and response_finding and response_finding != str(finding_id):
        return malformed_result(
            "verification response finding_id does not match the request",
            finding_id=str(finding_id),
            engagement_id=_clean_str(engagement_id or response_engagement),
        )
    if (
        engagement_id is not None
        and response_engagement
        and response_engagement != str(engagement_id)
    ):
        return malformed_result(
            "verification response engagement_id does not match the request",
            finding_id=_clean_str(finding_id or response_finding),
            engagement_id=str(engagement_id),
        )
    state = (
        "verified"
        if verified is True
        else "negative"
        if verified is False
        else "inconclusive"
    )
    if (raw.get("error") or source.get("error")) and verified is not True:
        state = "execution_failed"
    authoritative_raw = raw.get("authoritative", source.get("authoritative"))
    persisted_raw = raw.get("persisted", source.get("persisted"))
    if authoritative_raw is True and (not response_finding or not response_engagement):
        return malformed_result(
            "authoritative verification result must include finding_id and engagement_id",
            finding_id=_clean_str(finding_id or response_finding),
            engagement_id=_clean_str(engagement_id or response_engagement),
        )
    return build_result(
        verified=verified,
        confidence=source.get("confidence", raw.get("confidence", "low")),
        reason=raw.get("reason") or source.get("reason") or "",
        duration_ms=raw.get("duration_ms", source.get("duration_ms", 0)),
        data=source,
        finding_id=response_finding or _clean_str(finding_id),
        engagement_id=response_engagement or _clean_str(engagement_id),
        verifier=_clean_str(raw.get("verifier") or source.get("verifier")),
        verifier_version=_clean_str(
            raw.get("verifier_version") or source.get("verifier_version")
        ),
        evidence_refs=raw.get("evidence_refs") or source.get("evidence_refs"),
        error=_clean_str(raw.get("error") or source.get("error")),
        state=state,
        persisted=persisted_raw is True,
        verification_result_id=_clean_str(
            raw.get("verification_result_id")
            or raw.get("verificationResultId")
            or source.get("verification_result_id")
            or source.get("verificationResultId")
        ),
        authoritative=(
            authoritative_raw if isinstance(authoritative_raw, bool) else None
        ),
        diagnostic=bool(raw.get("diagnostic", source.get("diagnostic"))) is True,
        proof_status=_clean_str(
            raw.get("proof_status") or source.get("proof_status")
        ),
    )


def parse_verification_result(
    raw: Any,
    *,
    finding_id: str | None = None,
    engagement_id: str | None = None,
) -> dict[str, Any]:
    """Parse any verification payload into the canonical strict envelope.

    Never raises.  ``state == "malformed"`` means the payload could not be
    trusted; callers must not treat it as a negative verification.
    """
    parsed: Any = raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            parsed = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return malformed_result(
                "verification output was not valid UTF-8",
                finding_id=_clean_str(finding_id),
                engagement_id=_clean_str(engagement_id),
            )
    if isinstance(parsed, str):
        text = parsed.strip()
        if not text:
            return malformed_result(
                "verification output was empty",
                finding_id=_clean_str(finding_id),
                engagement_id=_clean_str(engagement_id),
            )
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError) as exc:
            return malformed_result(
                f"verification output was not valid JSON: {exc}",
                finding_id=_clean_str(finding_id),
                engagement_id=_clean_str(engagement_id),
            )
    if not isinstance(parsed, dict):
        return malformed_result(
            "verification output must be a JSON object",
            finding_id=_clean_str(finding_id),
            engagement_id=_clean_str(engagement_id),
        )
    if "contract_version" in parsed or "state" in parsed:
        return _validate_envelope(
            parsed, finding_id=finding_id, engagement_id=engagement_id
        )
    return _normalize_legacy(
        parsed, finding_id=finding_id, engagement_id=engagement_id
    )


def is_verified(result: Any) -> bool:
    """True only for a well-formed, genuinely verified result."""
    return isinstance(result, dict) and result.get("state") == "verified"


def is_authoritative_verification(
    result: Any,
    *,
    finding_id: str | None = None,
    engagement_id: str | None = None,
) -> bool:
    """True only for authoritative, durably persisted proof of the requested ids."""
    if not isinstance(result, dict):
        return False
    if result.get("state") != "verified" or result.get("verified") is not True:
        return False
    if result.get("authoritative") is not True or result.get("persisted") is not True:
        return False
    result_id = _clean_str(result.get("verification_result_id")).strip()
    result_finding = _clean_str(result.get("finding_id")).strip()
    result_engagement = _clean_str(result.get("engagement_id")).strip()
    if not result_id or not result_finding or not result_engagement:
        return False
    if finding_id is not None and result_finding != str(finding_id).strip():
        return False
    if engagement_id is not None and result_engagement != str(engagement_id).strip():
        return False
    return True
