"""Finding verification layer for high-volume false positive sources (P6).

The contract-driven reproduction engine is the only client. These functions are
thin, backward-compatible entry points used by the orchestrator and the older
tool wrappers: they resolve the versioned contract, run the real authorized
reproduction and return the canonical proof vocabulary alongside the legacy
``verified``/``confidence`` fields.

No function here confirms on a reflection, a canned payload list or a bare
status. XSS reflection in particular returns ``suspected`` — execution proof is
the browser verifier's job (TypeScript), not an HTTP reflection check.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from urllib.parse import urlparse

from feature_flags import is_enabled
from tools.verification.contracts import resolve_contract
from tools.verification.http_guard import _literal_host_blocked
from tools.verification.proof_status import ProofStatus, proof_status_for
from tools.verification.reproduction_engine import ReproductionEngine
from utils.logging_utils import ScanLogger

logger = logging.getLogger(__name__)

#: Backwards-compatible re-export for callers that imported the old blocklist.
_BLOCKED_METADATA_HOSTNAMES = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "[::1]",
    "::1",
    "169.254.169.254",
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "instance-data.us-east-1.compute.internal",
    "100.100.100.200",
}


def _validate_verification_url(endpoint: str) -> str:
    """Validate an endpoint before any verification request is built.

    Kept as a public helper because older callers and tests import it. The
    decision now comes from the shared guard, so there is one blocklist and one
    parser instead of two that can drift.

    Raises:
        ValueError: If the endpoint is invalid, non-HTTP(S) or internal.
    """
    parsed = urlparse(endpoint)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid or missing hostname in endpoint: {endpoint}")
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Blocked protocol '{parsed.scheme}' in endpoint: {endpoint}")
    reason = _literal_host_blocked(parsed.hostname or "")
    if reason:
        raise ValueError(reason)
    return endpoint


def _confidence_for(status: str) -> str:
    if status == ProofStatus.REPRODUCED.value:
        return "high"
    if status == ProofStatus.SUSPECTED.value:
        return "medium"
    return "low"


def _verification_payload(outcome: dict, *, endpoint: str) -> dict:
    """Convert an engine outcome into the legacy verification dict."""
    status = outcome.get("proof_status") or str(
        proof_status_for(
            reproduced=outcome.get("reproduced"),
            completed=outcome.get("completed", True),
            supported=outcome.get("supported", True),
            blocked=outcome.get("blocked", False),
            inconclusive=outcome.get("inconclusive", False),
        )
    )
    return {
        "verified": outcome.get("reproduced") is True,
        "confidence": _confidence_for(status),
        "reason": outcome.get("reason"),
        "proof_status": status,
        "completed": outcome.get("completed", True),
        "blocked": outcome.get("blocked", False),
        "inconclusive": outcome.get("inconclusive", False),
        # Whether the reproduction talked to the target or only to a client a
        # test injected. Missing is not True: a caller may not confirm a finding
        # unless the engine attested a real interaction.
        "real_http": (outcome.get("evidence") or {}).get("real_http") is True,
        "contract_id": outcome.get("contract_id", ""),
        "contract_version": outcome.get("contract_version", ""),
        # Two vocabularies read one verifier result: the persisted
        # ``verification_results`` row and the brief use ``contract_id``, while
        # the Blitz supervisor and the assessment-side proof reader require the
        # prefixed ``verification_contract_*`` spelling. Emit both so a real
        # reproduction cannot be silently rejected as "missing contract".
        "verification_contract_id": outcome.get("contract_id", ""),
        "verification_contract_version": outcome.get("contract_version", ""),
        "verifier_id": outcome.get("verifier_id", ""),
        "verifier_version": outcome.get("verifier_version", ""),
        # Captured references travel with the verdict. The persisted verifier
        # record must own them before SPEC can reuse the procedure.
        "evidence_refs": list(outcome.get("evidence_refs") or []),
        "control_refs": list(outcome.get("control_refs") or []),
        "controls": list(outcome.get("control_refs") or []),
        "verification_timestamp": "",
        "verification_result_id": "",
        "blocked_reason": outcome.get("blocked_reason", ""),
        "error": outcome.get("error"),
        "endpoint": endpoint,
    }


async def _run(
    finding: dict,
    endpoint: str,
    *,
    engagement_id: str,
    allowed_targets: list[str] | None = None,
) -> dict:
    engine = ReproductionEngine()
    return await engine.reproduce_async(
        finding,
        endpoint,
        engagement_id=engagement_id,
        implementation="python",
        allowed_targets=allowed_targets,
    )


async def verify_sqli(
    endpoint: str,
    payload: str,
    benign_variant: str | None = None,
    engagement_id: str = "",
    *,
    allowed_targets: list[str] | None = None,
) -> dict:
    """Verify SQL injection with the differential response oracle.

    The benign control is always sent; a marker that appears there too is not
    evidence. A failed attempt is ``inconclusive``, never a negative.
    """
    slog = ScanLogger("finding_verifier", engagement_id=engagement_id)
    slog.tool_start("verify_sqli", [endpoint[:60]])

    if not is_enabled("FINDING_VERIFICATION", True):
        slog.info("SQLi verification disabled (feature flag off)")
        return {
            "verified": False,
            "confidence": "low",
            "reason": "Verification disabled (feature flag off)",
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    try:
        _validate_verification_url(endpoint)
    except ValueError as exc:
        slog.warn("SQLi verification blocked: %s", exc)
        return {
            "verified": False,
            "confidence": "low",
            "reason": f"Blocked: {exc}",
            "proof_status": ProofStatus.BLOCKED.value,
            "blocked_reason": str(exc),
        }

    finding = {
        "type": "sql-injection",
        "endpoint": endpoint,
        "payload": payload,
        "evidence": {"payload": payload},
    }
    if benign_variant:
        finding["benign_variant"] = benign_variant
    outcome = await _run(
        finding, endpoint, engagement_id=engagement_id, allowed_targets=allowed_targets
    )
    payload_out = _finalize_outcome(
        finding, endpoint, outcome, engagement_id=engagement_id
    )
    slog.info(
        "verification result: verified=%s, proof=%s",
        payload_out["verified"],
        payload_out["proof_status"],
    )
    slog.tool_complete("verify_sqli")
    return payload_out


async def verify_xss(
    endpoint: str,
    payload: str,
    param: str | None = None,
    engagement_id: str = "",
    *,
    allowed_targets: list[str] | None = None,
) -> dict:
    """Reflection is a suspicion, never an execution proof.

    The Python path has no browser execution oracle, so a reflected payload is
    ``suspected`` and a non-reflected payload is ``not_reproduced``; neither is
    ``reproduced``. The TypeScript ``StoredXSSVerifier`` is the real verifier.

    Capability is resolved before authorization: with no Python oracle the
    verdict is ``unsupported`` even for a target the scope guard would block,
    because no request can ever be attempted. ``blocked`` would describe an
    authorization decision on a request this implementation cannot make.
    """
    slog = ScanLogger("finding_verifier", engagement_id=engagement_id)
    slog.tool_start("verify_xss", [endpoint[:60]])

    if not is_enabled("FINDING_VERIFICATION", True):
        slog.info("XSS verification disabled (feature flag off)")
        return {
            "verified": False,
            "confidence": "low",
            "reason": "Verification disabled (feature flag off)",
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    contract = resolve_contract("xss", implementation="python")
    if contract is None:
        slog.info("XSS is unsupported by the Python reproduction path")
        slog.tool_complete("verify_xss")
        return {
            "verified": False,
            "confidence": "low",
            "reason": (
                "No Python execution verifier: XSS proof requires the browser "
                "verifier (TypeScript)"
            ),
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    try:
        _validate_verification_url(endpoint)
    except ValueError as exc:
        slog.warn("XSS verification blocked: %s", exc)
        return {
            "verified": False,
            "confidence": "low",
            "reason": f"Blocked: {exc}",
            "proof_status": ProofStatus.BLOCKED.value,
            "blocked_reason": str(exc),
        }

    # A Python contract for XSS would still have to prove execution; until then
    # the honest answer is unsupported.
    slog.tool_complete("verify_xss")
    return {
        "verified": False,
        "confidence": "low",
        "reason": "Python path cannot establish XSS execution",
        "proof_status": ProofStatus.UNSUPPORTED.value,
    }


async def verify_open_redirect(
    endpoint: str,
    engagement_id: str = "",
    *,
    allowed_targets: list[str] | None = None,
) -> dict:
    """Verify open redirect with the authorized redirect-chain oracle."""
    slog = ScanLogger("finding_verifier", engagement_id=engagement_id)
    slog.tool_start("verify_open_redirect", [endpoint[:60]])

    if not is_enabled("FINDING_VERIFICATION", True):
        slog.info("Open redirect verification disabled (feature flag off)")
        return {
            "verified": False,
            "confidence": "low",
            "reason": "Verification disabled (feature flag off)",
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    try:
        _validate_verification_url(endpoint)
    except ValueError as exc:
        slog.warn("Open redirect verification blocked: %s", exc)
        return {
            "verified": False,
            "confidence": "low",
            "reason": f"Blocked: {exc}",
            "proof_status": ProofStatus.BLOCKED.value,
            "blocked_reason": str(exc),
        }

    finding = {"type": "open-redirect", "endpoint": endpoint}
    outcome = await _run(
        finding, endpoint, engagement_id=engagement_id, allowed_targets=allowed_targets
    )
    payload_out = _finalize_outcome(
        finding, endpoint, outcome, engagement_id=engagement_id
    )
    slog.info(
        "verification result: verified=%s, proof=%s",
        payload_out["verified"],
        payload_out["proof_status"],
    )
    slog.tool_complete("verify_open_redirect")
    return payload_out


async def verify_lfi(
    endpoint: str,
    parameter: str = "file",
    payload: str = "",
    engagement_id: str = "",
    *,
    allowed_targets: list[str] | None = None,
) -> dict:
    """Verify local file inclusion with the differential file-read oracle.

    The traversal payload and a benign filename are sent to the same parameter;
    the finding is only reproduced when file markers appear for the payload and
    not for the control. A failed attempt is ``inconclusive``, never a negative.
    """
    slog = ScanLogger("finding_verifier", engagement_id=engagement_id)
    slog.tool_start("verify_lfi", [endpoint[:60]])

    if not is_enabled("FINDING_VERIFICATION", True):
        slog.info("LFI verification disabled (feature flag off)")
        return {
            "verified": False,
            "confidence": "low",
            "reason": "Verification disabled (feature flag off)",
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    try:
        _validate_verification_url(endpoint)
    except ValueError as exc:
        slog.warn("LFI verification blocked: %s", exc)
        return {
            "verified": False,
            "confidence": "low",
            "reason": f"Blocked: {exc}",
            "proof_status": ProofStatus.BLOCKED.value,
            "blocked_reason": str(exc),
        }

    finding = {
        "type": "lfi",
        "endpoint": endpoint,
        "parameter": parameter or "file",
        "evidence": {"payload": payload} if payload else {},
    }
    outcome = await _run(
        finding, endpoint, engagement_id=engagement_id, allowed_targets=allowed_targets
    )
    payload_out = _finalize_outcome(
        finding, endpoint, outcome, engagement_id=engagement_id
    )
    slog.info(
        "verification result: verified=%s, proof=%s",
        payload_out["verified"],
        payload_out["proof_status"],
    )
    slog.tool_complete("verify_lfi")
    return payload_out


async def verify_jwt(
    endpoint: str,
    token: str = "",
    engagement_id: str = "",
    *,
    allowed_targets: list[str] | None = None,
) -> dict:
    """Verify JWT tampering with the alg:none authorization oracle.

    The forged token must be accepted while an invalid-signature control is
    denied. Evidence never stores the token: only a fingerprint travels.
    """
    slog = ScanLogger("finding_verifier", engagement_id=engagement_id)
    slog.tool_start("verify_jwt", [endpoint[:60]])

    if not is_enabled("FINDING_VERIFICATION", True):
        slog.info("JWT verification disabled (feature flag off)")
        return {
            "verified": False,
            "confidence": "low",
            "reason": "Verification disabled (feature flag off)",
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    try:
        _validate_verification_url(endpoint)
    except ValueError as exc:
        slog.warn("JWT verification blocked: %s", exc)
        return {
            "verified": False,
            "confidence": "low",
            "reason": f"Blocked: {exc}",
            "proof_status": ProofStatus.BLOCKED.value,
            "blocked_reason": str(exc),
        }

    finding = {
        "type": "jwt",
        "endpoint": endpoint,
        "evidence": {"token": token} if token else {},
    }
    outcome = await _run(
        finding, endpoint, engagement_id=engagement_id, allowed_targets=allowed_targets
    )
    payload_out = _finalize_outcome(
        finding, endpoint, outcome, engagement_id=engagement_id
    )
    slog.info(
        "verification result: verified=%s, proof=%s",
        payload_out["verified"],
        payload_out["proof_status"],
    )
    slog.tool_complete("verify_jwt")
    return payload_out


async def verify_csrf(
    endpoint: str,
    method: str = "POST",
    form: dict[str, str] | None = None,
    csrf_parameter: str = "csrf",
    success_marker: str = "",
    engagement_id: str = "",
    *,
    allowed_targets: list[str] | None = None,
) -> dict:
    """Verify CSRF token enforcement with the differential replay oracle.

    The tokenless request must succeed while the invalid-token control is
    rejected. GET/HEAD findings are ``unsupported`` (not state changing).
    """
    slog = ScanLogger("finding_verifier", engagement_id=engagement_id)
    slog.tool_start("verify_csrf", [endpoint[:60]])

    if not is_enabled("FINDING_VERIFICATION", True):
        slog.info("CSRF verification disabled (feature flag off)")
        return {
            "verified": False,
            "confidence": "low",
            "reason": "Verification disabled (feature flag off)",
            "proof_status": ProofStatus.UNSUPPORTED.value,
        }

    try:
        _validate_verification_url(endpoint)
    except ValueError as exc:
        slog.warn("CSRF verification blocked: %s", exc)
        return {
            "verified": False,
            "confidence": "low",
            "reason": f"Blocked: {exc}",
            "proof_status": ProofStatus.BLOCKED.value,
            "blocked_reason": str(exc),
        }

    finding = {
        "type": "csrf",
        "endpoint": endpoint,
        "method": (method or "POST").upper(),
        "csrf_parameter": csrf_parameter or "csrf",
        "evidence": {
            "form": dict(form or {}),
            "success_marker": success_marker,
        },
    }
    outcome = await _run(
        finding, endpoint, engagement_id=engagement_id, allowed_targets=allowed_targets
    )
    payload_out = _finalize_outcome(
        finding, endpoint, outcome, engagement_id=engagement_id
    )
    slog.info(
        "verification result: verified=%s, proof=%s",
        payload_out["verified"],
        payload_out["proof_status"],
    )
    slog.tool_complete("verify_csrf")
    return payload_out


# Registry mapping finding types to verifiers. The legacy functions above keep
# their names; the contract engine decides what each can actually prove.
VERIFIERS = {
    "sql-injection": verify_sqli,
    "sqli": verify_sqli,
    "xss": verify_xss,
    "cross-site-scripting": verify_xss,
    "open-redirect": verify_open_redirect,
    "open_redirect": verify_open_redirect,
    "lfi": verify_lfi,
    "path-traversal": verify_lfi,
    "jwt": verify_jwt,
    "jwt-tampering": verify_jwt,
    "csrf": verify_csrf,
    "cross-site-request-forgery": verify_csrf,
}


def _persist_http_verification(
    *,
    finding: dict,
    endpoint: str,
    outcome: dict,
    payload: dict,
    engagement_id: str,
    contract,
) -> dict:
    """Persist one HTTP verification and return its authoritative references.

    The HTTP pass used to keep its verdict in memory only. Without a
    ``verification_results`` row, SPEC has no authoritative proof to cite and a
    reproduced finding can never become reusable experience. This writes the
    same canonical record the verification agent writes: the contract and
    verifier identity, the proof booleans, captured artifact paths, the control
    references and the authorization context.

    Persistence is best-effort. An unavailable database returns empty fields,
    which the learner treats as "not verified", never as proof.
    """
    if not engagement_id:
        return {}

    try:
        from tools.verification.evidence_collector import (
            VerificationEvidenceCollector,
        )

        evidence = VerificationEvidenceCollector().collect(finding, outcome)
    except Exception as exc:  # noqa: BLE001 - persistence is an optimisation
        logger.debug("HTTP verification evidence collection failed: %s", exc)
        evidence = {
            "finding_id": str(
                finding.get("id") or finding.get("_saved_id") or "unknown"
            ),
            "artifacts": [],
        }

    timestamp = datetime.now(UTC).isoformat()
    evidence.update(
        {
            "proof_status": payload.get("proof_status", ""),
            "contract_id": payload.get("contract_id", ""),
            "contract_version": payload.get("contract_version", ""),
            "verifier_id": payload.get("verifier_id", ""),
            "verifier_version": payload.get("verifier_version", ""),
            "verification_timestamp": timestamp,
            "real_http": payload.get("real_http") is True,
            "reproduced": outcome.get("reproduced"),
        }
    )

    # Error and blocked logs record a failed attempt, not captured proof.
    artifacts = evidence.get("artifacts") or []
    proof_artifacts = [
        str(item["path"])
        for item in artifacts
        if isinstance(item, dict)
        and item.get("path")
        and str(item.get("type") or "") not in ("error_log", "blocked_log")
    ]
    evidence_refs = proof_artifacts or [
        str(ref) for ref in (outcome.get("evidence_refs") or []) if ref
    ]
    control_refs = [
        str(ref) for ref in (outcome.get("control_refs") or []) if ref
    ]

    try:
        from database.repositories.verification_repository import (
            VerificationRepository,
        )

        repo = VerificationRepository()
        try:
            result_id = repo.record(
                engagement_id=engagement_id,
                finding_id=str(
                    finding.get("id")
                    or finding.get("_saved_id")
                    or finding.get("finding_id")
                    or ""
                ),
                target=endpoint,
                asset_id=str(finding.get("asset_id") or ""),
                contract=contract,
                proof_status=payload.get("proof_status", ""),
                reproduced=outcome.get("reproduced"),
                supported=outcome.get("supported", True),
                completed=outcome.get("completed", True),
                evidence_refs=evidence_refs,
                control_refs=control_refs,
                evidence=evidence,
                error=outcome.get("error"),
                blocked_reason=outcome.get("blocked_reason", ""),
                scope_context={"engagement_id": engagement_id, "mode": "http"},
                authorization_context={
                    "authorized": not outcome.get("blocked"),
                    "reason": outcome.get("blocked_reason", ""),
                },
            )
        finally:
            close = getattr(repo, "close", None)
            if callable(close):
                close()
    except Exception as exc:  # noqa: BLE001 - never fail verification over history
        logger.warning("HTTP verification result was not persisted: %s", exc)
        return {
            "persistence_error": f"verification result was not persisted: {exc}",
        }

    if not result_id:
        return {
            "persistence_error": (
                "verification result was not persisted: the repository returned no id"
            )
        }

    return {
        "verification_result_id": str(result_id or ""),
        "verification_timestamp": timestamp,
        "evidence_refs": evidence_refs,
        "control_refs": control_refs,
    }


def _finalize_outcome(
    finding: dict,
    endpoint: str,
    outcome: dict,
    *,
    engagement_id: str,
    contract=None,
) -> dict:
    """Build the canonical verdict and persist the attempt when attributed.

    Every verifier entry point (the legacy wrappers and ``verify_finding``)
    ends here, so an engine verdict cannot be returned as durable proof unless
    the authoritative persistence path ran. A persistence failure is reported
    in ``persistence_error`` and leaves ``verification_result_id`` empty, so a
    caller cannot treat it as a persisted proof record.
    """
    payload = _verification_payload(outcome, endpoint=endpoint)
    if contract is None:
        contract = resolve_contract(
            str(finding.get("type") or ""), implementation="python"
        )
    persistence = _persist_http_verification(
        finding=finding,
        endpoint=endpoint,
        outcome=outcome,
        payload=payload,
        engagement_id=engagement_id,
        contract=contract,
    )
    payload.update(persistence)
    payload["persisted"] = bool(payload.get("verification_result_id"))
    return payload


async def verify_finding(finding: dict, engagement_id: str = "") -> dict:
    """Verify one finding through its versioned contract.

    Returns the finding with a ``verification`` dict carrying the canonical
    proof status, contract/verifier provenance, controls and any block/error
    reason. ``verified`` is True only for a real reproduction; a scanner's
    ``verified`` field on the input is never read.

    A verification made on behalf of an engagement is also persisted to
    ``verification_results``. The payload carries that row's id and captured
    references, so SPEC can validate the proof instead of trusting this dict.
    A persistence failure is surfaced in ``persistence_error`` with
    ``persisted: False``; it is never silently presented as durable proof.
    """
    finding_type = finding.get("type") or finding.get("subtype") or ""
    contract = resolve_contract(finding_type, implementation="python")
    endpoint = finding.get("endpoint") or finding.get("url") or ""

    if contract is None:
        # No verifier exists for this issue type. That is not a negative: the
        # honest legacy answer is `verified: None` (nothing was established)
        # alongside the canonical `unsupported` proof status. When an
        # engagement is named, the unsupported attempt is still recorded so
        # the verification history shows that it was considered.
        reason = f"No verifier for issue type {finding_type!r} in the Python path"
        payload = {
            "verified": None,
            "confidence": "low",
            "reason": reason,
            "proof_status": ProofStatus.UNSUPPORTED.value,
            "completed": True,
            "blocked": False,
            "inconclusive": False,
            "real_http": False,
            "contract_id": "",
            "contract_version": "",
            "verification_contract_id": "",
            "verification_contract_version": "",
            "verifier_id": "",
            "verifier_version": "",
            "evidence_refs": [],
            "control_refs": [],
            "controls": [],
            "verification_timestamp": "",
            "verification_result_id": "",
            "blocked_reason": "",
            "error": None,
            "endpoint": endpoint,
            "persisted": False,
        }
        if engagement_id:
            payload.update(
                _persist_http_verification(
                    finding=finding,
                    endpoint=endpoint,
                    outcome={
                        "reproduced": None,
                        "supported": False,
                        "completed": True,
                        "blocked": False,
                        "inconclusive": False,
                        "reason": reason,
                        "evidence": {},
                    },
                    payload=payload,
                    engagement_id=engagement_id,
                    contract=None,
                )
            )
            payload["persisted"] = bool(payload.get("verification_result_id"))
        finding["verification"] = payload
        return finding

    outcome = await _run(finding, endpoint, engagement_id=engagement_id)
    payload = _finalize_outcome(
        finding,
        endpoint,
        outcome,
        engagement_id=engagement_id,
        contract=contract,
    )
    finding["verification"] = payload
    return finding
