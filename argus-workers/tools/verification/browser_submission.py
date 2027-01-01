"""Authoritative ingestion of TypeScript browser verification proofs (W1.3).

The browser verifiers run in the TypeScript TUI process. Their proof used to
live only on the in-memory finding, so it never reached the Python
``verification_results`` ledger. This module is the Python side of the
submission path: it validates the contract-shaped proof against the shared
catalogue, checks provenance and evidence, and writes one row through the
existing :class:`VerificationRepository`.

Nothing here promotes a finding on a bare ``passed: true``. A browser proof is
accepted as ``reproduced`` only when it names a real TypeScript contract, the
verifier and versions that contract requires, its identity, and at least one
evidence or control reference. Failed, incomplete and unsupported runs are
persisted with their own status so they stay distinguishable from a negative.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from tools.verification.contracts import (
    VerificationContract,
    check_contract_passed,
    contract_by_id,
    resolve_contract,
)
from tools.verification.proof_status import ProofStatus

logger = logging.getLogger(__name__)

_PROOF_VALUES = {status.value for status in ProofStatus}
_IMPLEMENTATION = "typescript"


class BrowserProofError(ValueError):
    """A submitted browser proof is not a valid contract-shaped proof."""


def _pick(mapping: Any, *keys: str, default: Any = None) -> Any:
    if not isinstance(mapping, dict):
        return default
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _dict(value: Any) -> dict:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return list(value) if isinstance(value, list) else []


def _normalise_identity(raw: Any) -> list[dict[str, str]]:
    """Keep only non-secret identity labels (never a password or token)."""
    entries = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
    identities: list[dict[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        item: dict[str, str] = {}
        for key in ("role", "username", "label", "context"):
            value = _text(entry.get(key))
            if value:
                item[key] = value
        if item:
            identities.append(item)
    return identities


def _normalise_artifacts(raw: Any) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    for entry in _list(raw):
        if not isinstance(entry, dict):
            continue
        path = _text(_pick(entry, "path"))
        if not path:
            continue
        artifact: dict[str, Any] = {
            "path": path,
            "type": _text(_pick(entry, "type")) or "artifact",
        }
        digest = _text(_pick(entry, "hash"))
        if digest:
            artifact["hash"] = digest
        artifacts.append(artifact)
    return artifacts


def _normalise_controls(raw: Any) -> list[dict[str, Any]]:
    controls: list[dict[str, Any]] = []
    for entry in _list(raw):
        if not isinstance(entry, dict):
            continue
        control: dict[str, Any] = {
            "kind": _text(_pick(entry, "kind")) or "control",
            "description": _text(_pick(entry, "description")),
        }
        for key, aliases in (
            ("reference", ("reference",)),
            ("outcome", ("outcome",)),
            ("evidencePath", ("evidencePath", "evidence_path")),
        ):
            value = _text(_pick(entry, *aliases))
            if value:
                control[key] = value
        controls.append(control)
    return controls


def _control_ref(control: dict[str, Any]) -> str:
    kind = control.get("kind") or "control"
    reference = control.get("reference") or control.get("description") or ""
    return f"{kind}:{reference}" if reference else str(kind)


def _error_text(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        step = _text(_pick(raw, "step"))
        name = _text(_pick(raw, "name"))
        message = _text(_pick(raw, "message"))
        parts = [part for part in (step, name, message) if part]
        if parts:
            return ": ".join(parts)
    try:
        return json.dumps(raw, sort_keys=True, default=str)
    except Exception:  # noqa: BLE001 - error text must never break ingestion
        return str(raw)


def _iso_instant(raw: Any) -> str:
    text = _text(raw)
    if not text:
        return datetime.now(UTC).isoformat()
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise BrowserProofError(f"verified_at {text!r} is not an ISO-8601 instant") from exc
    return text


def validate_browser_proof(
    payload: Any,
) -> tuple[dict[str, Any], VerificationContract | None]:
    """Validate and normalise one browser proof submission.

    Raises:
        BrowserProofError: when the payload cannot be a contract-shaped proof.
    """
    if not isinstance(payload, dict):
        raise BrowserProofError("browser proof must be a JSON object")

    engagement_id = _text(_pick(payload, "engagement_id", "engagementId"))
    if not engagement_id:
        raise BrowserProofError("engagement_id is required")
    finding_id = _text(_pick(payload, "finding_id", "findingId"))
    if not finding_id:
        raise BrowserProofError("finding_id is required")
    target = _text(_pick(payload, "target", "endpoint", "url"))
    if not target:
        raise BrowserProofError("target is required")

    result = _dict(payload.get("result"))
    status_text = _text(
        _pick(payload, "proof_status", "proofStatus")
        or _pick(result, "proof_status", "proofStatus")
    ).lower()
    if status_text not in _PROOF_VALUES:
        raise BrowserProofError(
            f"unknown proof_status {status_text!r}; expected one of "
            + ", ".join(sorted(_PROOF_VALUES))
        )
    status = ProofStatus(status_text)

    passed = _pick(payload, "passed")
    if passed is None:
        passed = _pick(result, "passed")
    if status is ProofStatus.REPRODUCED and passed is not True:
        raise BrowserProofError(
            "a reproduced browser proof must record passed: true"
        )

    finding_type = _text(
        _pick(payload, "finding_type", "findingType", "subtype", "type")
    )
    contract_id = _text(_pick(payload, "contract_id", "contractId"))
    contract_version = _text(
        _pick(payload, "contract_version", "contractVersion")
    )
    verifier_id = _text(_pick(payload, "verifier_id", "verifierId"))
    verifier_version = _text(
        _pick(payload, "verifier_version", "verifierVersion")
    )

    contract: VerificationContract | None = None
    contract_fields = (contract_id, contract_version, verifier_id, verifier_version)
    if any(contract_fields):
        if not all(contract_fields):
            raise BrowserProofError(
                "contract provenance is incomplete: contract_id, "
                "contract_version, verifier_id and verifier_version are all required"
            )
        contract = contract_by_id(contract_id)
        if contract is None:
            raise BrowserProofError(
                f"verification contract {contract_id!r} is not in the catalogue"
            )
        if not contract.supports(_IMPLEMENTATION):
            raise BrowserProofError(
                f"contract {contract_id!r} has no TypeScript implementation"
            )
        provenance_error = check_contract_passed(
            contract,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            contract_version=contract_version,
        )
        if provenance_error:
            raise BrowserProofError(provenance_error)

    if status is ProofStatus.REPRODUCED:
        if contract is None:
            raise BrowserProofError(
                "a reproduced browser proof requires versioned contract provenance"
            )
        if finding_type:
            matched = resolve_contract(finding_type, implementation=_IMPLEMENTATION)
            if matched is None:
                raise BrowserProofError(
                    f"finding type {finding_type!r} has no TypeScript verification contract"
                )
            if matched.contract_id != contract.contract_id:
                raise BrowserProofError(
                    f"finding type {finding_type!r} resolves to contract "
                    f"{matched.contract_id!r}, not {contract.contract_id!r}"
                )

    evidence_block = _dict(_pick(payload, "evidence"))
    artifacts = _normalise_artifacts(
        _pick(evidence_block, "artifacts") or _pick(payload, "artifacts") or []
    )
    evidence_refs = [
        str(ref)
        for ref in _list(
            _pick(evidence_block, "evidence_refs", "evidenceRefs")
            or _pick(payload, "evidence_refs", "evidenceRefs")
        )
        if str(ref).strip()
    ]
    if not evidence_refs:
        evidence_refs = [item["path"] for item in artifacts]
    controls = _normalise_controls(
        _pick(payload, "controls") or _pick(result, "controls") or []
    )
    control_refs = [
        str(ref)
        for ref in _list(
            _pick(evidence_block, "control_refs", "controlRefs")
            or _pick(payload, "control_refs", "controlRefs")
        )
        if str(ref).strip()
    ]
    if not control_refs:
        control_refs = [_control_ref(control) for control in controls]
    identity = _normalise_identity(
        _pick(payload, "identity", "identities")
        or _pick(result, "identity", "identities")
        or []
    )

    real_http = payload.get("real_http") is True
    if status is ProofStatus.REPRODUCED:
        if not (evidence_refs or control_refs or artifacts):
            raise BrowserProofError(
                "a reproduced browser proof must carry evidence or control references"
            )
        if not identity:
            raise BrowserProofError(
                "a reproduced browser proof must record the identity it used"
            )
        if not real_http:
            raise BrowserProofError(
                "a reproduced browser proof must attest real_http: true"
            )

    authorization_context = _dict(
        _pick(payload, "authorization_context", "authorizationContext")
        or _pick(result, "authorization_context", "authorizationContext")
    )
    blocked_reason = _text(
        _pick(payload, "blocked_reason", "blockedReason")
        or _pick(result, "blocked_reason", "blockedReason")
    )
    if status is ProofStatus.REPRODUCED and authorization_context.get("authorized") is False:
        raise BrowserProofError(
            "a reproduced browser proof cannot be recorded as unauthorized"
        )

    verified_at = _iso_instant(
        _pick(payload, "verified_at", "verifiedAt")
        or _pick(result, "verified_at", "verifiedAt")
    )
    summary = _text(_pick(payload, "summary") or _pick(result, "summary"))
    verifier = _text(
        _pick(payload, "verifier") or _pick(result, "verifier") or verifier_id
    )
    confidence_raw = _pick(payload, "confidence")
    if confidence_raw is None:
        confidence_raw = _pick(result, "confidence")
    try:
        confidence = float(confidence_raw or 0)
    except (TypeError, ValueError):
        confidence = 0.0

    error_text = _error_text(
        _pick(payload, "error") if _pick(payload, "error") is not None else _pick(result, "error")
    )
    cleanup = _pick(payload, "cleanup") if _pick(payload, "cleanup") is not None else _pick(result, "cleanup")
    scope_context = _dict(
        _pick(payload, "scope_context", "scopeContext")
        or _pick(result, "scope_context", "scopeContext")
    )
    scope_context.setdefault("engagement_id", engagement_id)
    scope_context.setdefault("target", target)
    scope_context.setdefault("implementation", _IMPLEMENTATION)
    if verifier:
        scope_context.setdefault("verifier", verifier)
    authorization_context.setdefault(
        "authorized", status is not ProofStatus.BLOCKED
    )
    authorization_context.setdefault("reason", blocked_reason)

    contract_id = contract.contract_id if contract else ""
    contract_version = contract.version if contract else ""
    verifier_id = contract.verifier_id if contract else ""
    verifier_version = contract.verifier_version if contract else ""

    evidence: dict[str, Any] = {
        "source": "typescript_browser_verifier",
        "verifier": verifier,
        "proof_status": status.value,
        "passed": bool(passed),
        "confidence": confidence,
        "summary": summary,
        "verified_at": verified_at,
        "verification_timestamp": verified_at,
        "identity": identity,
        "controls": controls,
        "artifacts": artifacts,
        "proof_evidence_refs": evidence_refs,
        "proof_control_refs": control_refs,
        "contract_id": contract_id,
        "contract_version": contract_version,
        "verification_contract_id": contract_id,
        "verification_contract_version": contract_version,
        "verifier_id": verifier_id,
        "verifier_version": verifier_version,
        "real_http": real_http,
    }
    if error_text:
        evidence["error"] = error_text
    if cleanup is not None:
        evidence["cleanup"] = cleanup
    if blocked_reason:
        evidence["blocked_reason"] = blocked_reason

    normalized = {
        "engagement_id": engagement_id,
        "finding_id": finding_id,
        "finding_type": finding_type,
        "target": target,
        "proof_status": status.value,
        "passed": bool(passed),
        "contract": contract,
        "contract_id": contract_id,
        "contract_version": contract_version,
        "verifier_id": verifier_id,
        "verifier_version": verifier_version,
        "verifier": verifier,
        "summary": summary,
        "confidence": confidence,
        "verified_at": verified_at,
        "identity": identity,
        "artifacts": artifacts,
        "evidence_refs": evidence_refs,
        "control_refs": control_refs,
        "controls": controls,
        "evidence": evidence,
        "error": error_text,
        "blocked_reason": blocked_reason,
        "cleanup": cleanup,
        "scope_context": scope_context,
        "authorization_context": authorization_context,
    }
    return normalized, contract


def persist_browser_proof(payload: Any, *, repo: Any | None = None) -> dict:
    """Validate *payload* and write the authoritative verification row.

    Returns a bridge-friendly result:
    ``{"persisted", "verification_result_id", "proof_status",
       "contract_id", "error"}``. Validation refusal and persistence failure both
    return ``persisted: False`` with a reason; neither raises to the caller.
    """
    try:
        normalized, contract = validate_browser_proof(payload)
    except BrowserProofError as exc:
        return {
            "persisted": False,
            "verification_result_id": "",
            "proof_status": "",
            "contract_id": "",
            "error": str(exc),
        }

    status = ProofStatus(normalized["proof_status"])
    reproduced = {
        ProofStatus.REPRODUCED: True,
        ProofStatus.NOT_REPRODUCED: False,
    }.get(status)
    supported = contract is not None and status is not ProofStatus.UNSUPPORTED
    completed = status not in (ProofStatus.INCONCLUSIVE, ProofStatus.BLOCKED)

    owns_repo = False
    if repo is None:
        try:
            from database.repositories.verification_repository import (
                VerificationRepository,
            )

            repo = VerificationRepository()
            owns_repo = True
        except Exception as exc:  # pragma: no cover - import/config failure
            logger.debug("Verification persistence unavailable: %s", exc)
            return {
                "persisted": False,
                "verification_result_id": "",
                "proof_status": status.value,
                "contract_id": normalized["contract_id"],
                "error": f"verification persistence unavailable: {exc}",
            }

    try:
        result_id = repo.record(
            engagement_id=normalized["engagement_id"],
            finding_id=normalized["finding_id"],
            target=normalized["target"],
            asset_id=_text(_pick(payload, "asset_id", "assetId")),
            contract=contract,
            proof_status=status.value,
            reproduced=reproduced,
            supported=supported,
            completed=completed,
            evidence_refs=normalized["evidence_refs"],
            control_refs=normalized["control_refs"],
            evidence=normalized["evidence"],
            error=normalized["error"] or None,
            blocked_reason=normalized["blocked_reason"],
            scope_context=normalized["scope_context"],
            authorization_context=normalized["authorization_context"],
        )
    except Exception as exc:  # noqa: BLE001 - persistence failure is reported
        logger.warning(
            "Browser verification row was not persisted for finding %s: %s",
            normalized["finding_id"],
            exc,
        )
        return {
            "persisted": False,
            "verification_result_id": "",
            "proof_status": status.value,
            "contract_id": normalized["contract_id"],
            "error": f"verification persistence failed: {exc}",
        }
    finally:
        if owns_repo:
            close = getattr(repo, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - close failure is non-fatal
                    logger.debug("Verification repository close failed", exc_info=True)

    result_id = str(result_id or "")
    if not result_id:
        return {
            "persisted": False,
            "verification_result_id": "",
            "proof_status": status.value,
            "contract_id": normalized["contract_id"],
            "error": "verification store refused or did not persist the browser proof",
        }
    return {
        "persisted": True,
        "verification_result_id": result_id,
        "proof_status": status.value,
        "contract_id": normalized["contract_id"],
        "contract_version": normalized["contract_version"],
        "verifier_id": normalized["verifier_id"],
        "verifier_version": normalized["verifier_version"],
        "error": "",
    }
