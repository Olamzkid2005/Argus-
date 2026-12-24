"""WP4: independent, reproducible proof validation and receipts.

One validator answers whether a proof claim is authoritative. It reuses the
existing contracts instead of inventing a new proof vocabulary:

* :mod:`supervision.contract` validates the proof-reference shape and
  producer/verifier independence;
* :mod:`spec.verification_authority` validates the authoritative
  ``verification_results`` row; and
* :mod:`database.verification_provenance` remains the persistence guard.

A claim that cannot resolve a current, complete, independent verification
record stays unverified. Unsupported classes stay unsupported; only a completed
``not_reproduced`` verification can support a clean coverage negative.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from supervision.contract import (
    ContractViolation,
    validate_proof_reference,
)
from supervision.store import (
    dump_json,
    load_json,
    new_id,
    now_iso,
    store_for,
)

POLICY_VERSION = "argus.proof.v1"
RECEIPT_SCHEMA = "argus.verification_receipt.v1"
DEFAULT_MAX_AGE_SECONDS = 30 * 24 * 60 * 60

#: Every verification contract has to publish these fields. The observable and
#: the control are what make a claim reproducible by someone else.
REQUIRED_CONTRACT_FIELDS = (
    "inputs",
    "target",
    "auth",
    "expected_observable",
    "control",
    "evidence_capture",
    "replay_steps",
    "success_criteria",
)

#: Positive proof statuses. Only a completed ``reproduced`` row proves a claim.
POSITIVE_PROOF_STATUSES = ("reproduced",)
NEGATIVE_PROOF_STATUS = "not_reproduced"
NON_PROOF_STATUSES = ("blocked", "inconclusive", "unsupported", "unverified", "suspected")


class ProofError(ValueError):
    """A proof claim, contract or receipt violates the WP4 contract."""

    def __init__(self, errors: list[str] | str, message: str | None = None) -> None:
        if isinstance(errors, str):
            errors = [errors]
        self.errors = list(errors)
        super().__init__(message or "; ".join(self.errors))


def _text(value: Any, limit: int = 2000) -> str:
    return " ".join(str(value or "").split())[:limit]


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _strings(value: Any) -> list[str]:
    result: list[str] = []
    for item in _list(value):
        text = _text(item, 500)
        if text and text not in result:
            result.append(text)
    return result


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) == 0
    return False


def _row_evidence(row: dict[str, Any]) -> dict[str, Any]:
    """Return the row evidence package as a dict, parsing JSON strings."""
    package = row.get("evidence") if isinstance(row, dict) else None
    if isinstance(package, dict):
        return package
    if isinstance(package, str):
        try:
            parsed = json.loads(package)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def validate_verification_contract(contract: Any) -> dict[str, Any]:
    """Validate the reproducibility contract for one verification.

    ``control`` is either a boolean (``False`` means no control is required) or
    an object describing the required control and its expected result.
    """
    if not isinstance(contract, dict):
        raise ProofError("verification contract must be an object")
    errors: list[str] = []
    for field_name in REQUIRED_CONTRACT_FIELDS:
        if _is_missing(contract.get(field_name)):
            errors.append(f"verification contract is missing {field_name}")
    if _is_missing(contract.get("contract_id") or contract.get("id")):
        errors.append("verification contract is missing contract_id")
    if _is_missing(contract.get("contract_version") or contract.get("version")):
        errors.append("verification contract is missing contract_version")
    control = contract.get("control")
    if isinstance(control, dict):
        if _is_missing(control.get("expected_result")) and _is_missing(
            control.get("expected")
        ):
            errors.append("verification contract control lacks an expected result")
    elif control not in (True, False, None):
        errors.append("verification contract control must be an object or boolean")
    if errors:
        raise ProofError(errors)
    return {
        **dict(contract),
        "contract_id": _text(contract.get("contract_id") or contract.get("id"), 200),
        "contract_version": _text(contract.get("contract_version") or contract.get("version"), 80),
        "requires_control": bool(control)
        if isinstance(control, (bool, dict))
        else bool(control),
    }


def _contract_from_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """Extract a contract definition from a verification row or its package."""
    package = _row_evidence(row)
    candidate = (
        package.get("verification_contract")
        or package.get("contract")
        or row.get("verification_contract")
        or row.get("contract")
    )
    if isinstance(candidate, dict):
        merged = dict(candidate)
        merged.setdefault("contract_id", row.get("contract_id") or merged.get("contract_id"))
        merged.setdefault(
            "contract_version",
            row.get("contract_version") or merged.get("contract_version"),
        )
        return merged
    return None


def _parse_instant(value: Any) -> datetime | None:
    text = _text(value, 80)
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _artifact_paths(row: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for item in _list(row.get("artifacts")):
        if isinstance(item, str):
            text = item.strip()
            if text:
                paths.append(text)
        elif isinstance(item, dict) and item.get("path"):
            paths.append(str(item["path"]).strip())
    return [item for item in paths if item]


def _artifact_hashes(row: dict[str, Any]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    evidence = _row_evidence(row)
    for key in ("artifact_hashes", "hashes"):
        value = evidence.get(key)
        if isinstance(value, dict):
            for path, digest in value.items():
                if path and digest:
                    hashes[str(path)] = str(digest)
    for item in _list(row.get("artifacts")):
        if isinstance(item, dict) and item.get("path"):
            digest = item.get("sha256") or item.get("hash")
            if digest:
                hashes[str(item["path"])] = str(digest)
    return hashes


def _default_artifact_checker(paths: list[str], hashes: dict[str, str]) -> list[str]:
    """Return problems for captured artifacts that are missing or altered."""
    problems: list[str] = []
    base = os.getenv("ARGUS_EVIDENCE_DIR", "").strip()
    root = Path(base).expanduser() if base else None
    for path in paths:
        if path.startswith(("http://", "https://", "sha256:", "tool:")):
            continue
        candidate = Path(path)
        if not candidate.is_absolute() and root is not None:
            candidate = root / candidate
        expected = hashes.get(path)
        if not candidate.is_file():
            # In-memory/unit callers may provide evidence references that are
            # not local files; only a declared hash makes the file mandatory.
            if expected:
                problems.append(f"artifact {path!r} is missing")
            continue
        if expected:
            try:
                digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
            except OSError:
                problems.append(f"artifact {path!r} is unreadable")
                continue
            normalized = expected.lower().replace("sha256:", "")
            if digest.lower() != normalized:
                problems.append(f"artifact {path!r} hash does not match")
    return problems


def validate_independent_proof(
    proof_ref: dict[str, Any],
    *,
    verification_row: dict[str, Any] | None = None,
    contract: dict[str, Any] | None = None,
    now: datetime | str | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    artifact_checker: Callable[[list[str], dict[str, str]], list[str]] | None = None,
    require_finding_id: bool = True,
    allow_negative: bool = False,
) -> dict[str, Any]:
    """Validate one proof claim against authority, independence and freshness.

    Returns the normalised proof reference when valid. Raises :class:`ProofError`
    otherwise. ``verification_row`` may be omitted only when the proof is a
    negative (:data:`NEGATIVE_PROOF_STATUS`) or caller-supplied validation is
    not required; positive proof always requires a persisted authoritative row.
    """
    errors: list[str] = []
    try:
        ref = validate_proof_reference(proof_ref)
    except ContractViolation as exc:
        raise ProofError(exc.errors) from exc

    proof_status = ref["proof_status"]
    if proof_status in NON_PROOF_STATUSES:
        raise ProofError(f"proof status {proof_status!r} is never positive proof")

    if proof_status == NEGATIVE_PROOF_STATUS:
        if not allow_negative:
            ref["authoritative"] = False
            ref["authoritative_valid"] = False
            ref["proof_error"] = "negative proof cannot establish a positive finding"
            return ref
        row = verification_row or {}
        if row and row.get("completed") is not True:
            raise ProofError("a negative proof must come from a completed verification")
        ref["authoritative"] = False
        ref["authoritative_valid"] = True
        return ref

    # Positive proof requires a persisted row and the complete contract.
    if verification_row is None:
        raise ProofError(
            "authoritative verification_results row could not be resolved for the proof"
        )
    row = dict(verification_row)
    row_id = _text(row.get("id") or row.get("verification_result_id"), 500)
    if row_id and row_id != ref["verification_record_id"]:
        errors.append(
            f"verification record {row_id!r} does not match cited "
            f"{ref['verification_record_id']!r}"
        )
    if require_finding_id and not _text(row.get("finding_id")):
        errors.append("verification record does not name the finding")

    try:
        from spec.verification_authority import validate_record

        record_error = validate_record(
            row,
            engagement_id=ref["engagement_id"],
            finding_id=ref.get("finding_id") if require_finding_id else None,
            proof_status=proof_status,
            contract_id=ref.get("contract_id", ""),
            contract_version=ref.get("contract_version", ""),
            verifier_id=ref.get("verifier_id", ""),
            verifier_version=ref.get("verifier_version", ""),
            evidence_refs=ref.get("evidence_refs", []),
            verification_timestamp=_text(row.get("created_at"), 80),
        )
        if record_error:
            errors.append(record_error)
    except ProofError:
        raise
    except Exception as exc:  # noqa: BLE001 - authority failure fails closed
        errors.append(f"verification authority check failed: {exc}")

    contract_definition = contract if contract is not None else _contract_from_row(row)
    validated_contract: dict[str, Any] | None = None
    if contract_definition is None:
        errors.append("verification contract is missing")
    else:
        try:
            validated_contract = validate_verification_contract(contract_definition)
        except ProofError as exc:
            errors.extend(exc.errors)
        if validated_contract:
            for field_name, ref_key in (
                ("contract_id", "contract_id"),
                ("contract_version", "contract_version"),
            ):
                expected = _text(validated_contract.get(field_name), 200)
                if expected and expected != ref.get(ref_key):
                    errors.append(
                        f"proof {ref_key} {ref.get(ref_key)!r} does not match "
                        f"contract {field_name} {expected!r}"
                    )

    # Independence: a verifier cannot prove its own producer execution.
    producer_work = ref["producer_work_item_id"]
    verifier_work = ref["verifier_work_item_id"]
    producer_agent = ref["producer_agent_id"]
    verifier_agent = ref["verifier_agent_id"]
    if producer_work == verifier_work:
        errors.append("verifier work item is the producer work item")
    if producer_agent == verifier_agent:
        errors.append("verifier agent is the producer agent")
    role = _text(ref.get("verifier_role") or row.get("verifier_role"), 80).lower()
    if role and role not in {"verifier", "verification", "independent_verifier"}:
        errors.append(f"verification work item role {role!r} is not a verifier role")

    if row.get("supported") is not True:
        errors.append("verification was not supported")
    if row.get("completed") is not True:
        errors.append("verification did not complete")
    if row.get("reproduced") is not True:
        errors.append("verification did not reproduce the claim")

    # Freshness: a stale record cannot prove a current finding.
    created = _parse_instant(row.get("created_at"))
    if created is None:
        errors.append("verification record has no valid timestamp")
    else:
        current = (
            now
            if isinstance(now, datetime)
            else _parse_instant(now)
            if now is not None
            else datetime.now(UTC)
        )
        if current is not None:
            if current.tzinfo is None:
                current = current.replace(tzinfo=UTC)
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            if created - current > timedelta(seconds=1):
                errors.append("verification timestamp is in the future")
            if current - created > timedelta(seconds=max(0, int(max_age_seconds))):
                errors.append("verification record is stale")

    # Control: a contract that requires a control must have one recorded.
    requires_control = False
    if validated_contract:
        requires_control = bool(validated_contract.get("requires_control"))
    evidence_package = _row_evidence(row)
    control_refs = _strings(
        row.get("control_refs") or evidence_package.get("proof_control_refs")
    )
    control_result = row.get("control_result") or evidence_package.get("control_result")
    if requires_control and not control_refs and _is_missing(control_result):
        errors.append("verification contract requires a control result")
    if validated_contract and validated_contract.get("control"):
        expected_control = validated_contract["control"]
        if isinstance(expected_control, dict) and control_result not in (None, ""):
            expected = _text(
                expected_control.get("expected_result") or expected_control.get("expected"),
                200,
            )
            if expected and str(control_result) != expected:
                errors.append(
                    f"control result {control_result!r} does not match expected {expected!r}"
                )

    # Captured evidence and readable artifacts with matching hashes.
    if not ref.get("evidence_refs"):
        errors.append("proof has no captured evidence references")
    paths = _artifact_paths(row)
    hashes = _artifact_hashes(row)
    checker = artifact_checker or _default_artifact_checker
    problems = checker(paths, hashes)
    if problems:
        errors.extend(problems)
    if validated_contract:
        capture = validated_contract.get("evidence_capture")
        if isinstance(capture, dict) and capture.get("require_hash") and not hashes:
            errors.append("verification contract requires artifact hashes")

    if errors:
        raise ProofError(errors)

    ref["authoritative"] = True
    ref["authoritative_valid"] = True
    ref["contract_validated"] = bool(validated_contract)
    return ref


def resolve_authoritative_row(verification_record_id: str) -> dict[str, Any] | None:
    """Resolve a persisted verification row through the authority module."""
    identifier = _text(verification_record_id, 500)
    if not identifier:
        return None
    try:
        from spec.verification_authority import load_verification_record

        return load_verification_record(identifier)
    except Exception:
        return None


def validate_verification_receipt(
    receipt: dict[str, Any], *, now: datetime | str | None = None
) -> dict[str, Any]:
    """Validate a receipt before it is stored or used as objective proof."""
    if not isinstance(receipt, dict):
        raise ProofError("verification receipt must be an object")
    errors: list[str] = []
    required = (
        "receipt_id",
        "engagement_id",
        "verification_result_id",
        "contract_id",
        "contract_version",
        "verifier_id",
        "verifier_version",
        "producer_work_item_id",
        "verifier_work_item_id",
        "producer_agent_id",
        "verifier_agent_id",
    )
    for field_name in required:
        if _is_missing(receipt.get(field_name)):
            errors.append(f"verification receipt is missing {field_name}")
    if _text(receipt.get("proof_status"), 60).lower() not in POSITIVE_PROOF_STATUSES:
        errors.append("verification receipt is not a reproduced positive proof")
    if (
        receipt.get("producer_work_item_id")
        and receipt.get("producer_work_item_id") == receipt.get("verifier_work_item_id")
    ):
        errors.append("receipt verifier work item is the producer work item")
    if (
        receipt.get("producer_agent_id")
        and receipt.get("producer_agent_id") == receipt.get("verifier_agent_id")
    ):
        errors.append("receipt verifier agent is the producer agent")
    if _is_missing(receipt.get("evidence_refs")):
        errors.append("verification receipt has no evidence references")
    created = _parse_instant(receipt.get("created_at"))
    if created is None:
        errors.append("verification receipt has no valid timestamp")
    expires = _parse_instant(receipt.get("expires_at"))
    current = (
        now
        if isinstance(now, datetime)
        else _parse_instant(now)
        if now is not None
        else datetime.now(UTC)
    )
    if current is not None and current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    if expires is not None:
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if current is not None and expires < current:
            errors.append("verification receipt is expired")
    if errors:
        raise ProofError(errors)
    return dict(receipt)


def build_verification_receipt(
    *,
    engagement_id: str,
    finding_id: str = "",
    objective_id: str = "",
    proof_ref: dict[str, Any],
    verification_row: dict[str, Any],
    contract: dict[str, Any],
    now: datetime | str | None = None,
    expires_at: str = "",
    artifact_checker: Callable[[list[str], dict[str, str]], list[str]] | None = None,
) -> dict[str, Any]:
    """Validate a claim and build the durable receipt to store."""
    validated = validate_independent_proof(
        proof_ref,
        verification_row=verification_row,
        contract=contract,
        now=now,
        artifact_checker=artifact_checker,
    )
    created_at = _text(now if isinstance(now, str) and now else now_iso(now if isinstance(now, datetime) else None), 80)
    if not expires_at:
        created_dt = _parse_instant(verification_row.get("created_at")) or datetime.now(UTC)
        expires_at = (created_dt + timedelta(seconds=DEFAULT_MAX_AGE_SECONDS)).isoformat()
    return {
        "receipt_id": new_id("proof"),
        "schema_version": RECEIPT_SCHEMA,
        "engagement_id": _text(engagement_id, 200),
        "finding_id": _text(finding_id or proof_ref.get("finding_id"), 200),
        "objective_id": _text(objective_id, 200),
        "verification_result_id": validated["verification_record_id"],
        "contract_id": validated["contract_id"],
        "contract_version": validated["contract_version"],
        "verifier_id": validated["verifier_id"],
        "verifier_version": validated["verifier_version"],
        "producer_work_item_id": validated["producer_work_item_id"],
        "verifier_work_item_id": validated["verifier_work_item_id"],
        "producer_agent_id": validated["producer_agent_id"],
        "verifier_agent_id": validated["verifier_agent_id"],
        "target": _text(contract.get("target"), 500),
        "auth_context": contract.get("auth"),
        "observed_result": _text(
            verification_row.get("observed_result")
            or _row_evidence(verification_row).get("observed_result"),
            1000,
        ),
        "control_result": verification_row.get("control_result"),
        "evidence_refs": list(validated.get("evidence_refs") or []),
        "artifact_hashes": _artifact_hashes(verification_row),
        "replay_steps": contract.get("replay_steps"),
        "proof_status": validated["proof_status"],
        "created_at": created_at,
        "expires_at": _text(expires_at, 80),
    }


def store_verification_receipt(receipt: dict[str, Any], *, db_path: Any = None) -> dict[str, Any]:
    """Persist one verification receipt. Duplicate receipts are idempotent."""
    validate_verification_receipt(receipt)
    engagement_id = _text(receipt.get("engagement_id"), 200)
    if not engagement_id:
        raise ProofError("receipt.engagement_id is required")
    if not _text(receipt.get("receipt_id")):
        raise ProofError("receipt.receipt_id is required")
    store = store_for(db_path, create=True)
    with store.tx() as db:
        existing = db.one(
            "SELECT * FROM verification_receipts WHERE receipt_id = ?",
            (receipt["receipt_id"],),
        )
        if existing:
            return _receipt_row(existing)
        row = {
            "receipt_id": receipt["receipt_id"],
            "engagement_id": engagement_id,
            "finding_id": _text(receipt.get("finding_id"), 200),
            "objective_id": _text(receipt.get("objective_id"), 200),
            "verification_result_id": _text(receipt.get("verification_result_id"), 500),
            "contract_id": _text(receipt.get("contract_id"), 200),
            "contract_version": _text(receipt.get("contract_version"), 80),
            "verifier_id": _text(receipt.get("verifier_id"), 200),
            "verifier_version": _text(receipt.get("verifier_version"), 80),
            "producer_work_item_id": _text(receipt.get("producer_work_item_id"), 500),
            "verifier_work_item_id": _text(receipt.get("verifier_work_item_id"), 500),
            "producer_agent_id": _text(receipt.get("producer_agent_id"), 300),
            "verifier_agent_id": _text(receipt.get("verifier_agent_id"), 300),
            "proof_status": _text(receipt.get("proof_status"), 60),
            "target": _text(receipt.get("target"), 500),
            "auth_context": dump_json(receipt.get("auth_context")),
            "observed_result": _text(receipt.get("observed_result"), 1000),
            "control_result": _text(receipt.get("control_result"), 500),
            "evidence_refs": dump_json(list(receipt.get("evidence_refs") or [])),
            "artifact_hashes": dump_json(dict(receipt.get("artifact_hashes") or {})),
            "replay_steps": dump_json(receipt.get("replay_steps")),
            "expires_at": _text(receipt.get("expires_at"), 80),
            "contract_version_policy": POLICY_VERSION,
            "created_at": _text(receipt.get("created_at"), 80) or now_iso(),
        }
        db.insert("verification_receipts", row)
        return _receipt_row(row)


def _receipt_row(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["auth_context"] = load_json(data.get("auth_context"), {})
    data["evidence_refs"] = load_json(data.get("evidence_refs"), [])
    data["artifact_hashes"] = load_json(data.get("artifact_hashes"), {})
    data["replay_steps"] = load_json(data.get("replay_steps"), [])
    return data


def latest_verification_receipt(
    engagement_id: str,
    *,
    finding_id: str = "",
    verification_result_id: str = "",
    db_path: Any = None,
) -> dict[str, Any] | None:
    """Read the latest receipt for one engagement/finding or result id."""
    store = store_for(db_path, create=False)
    with store.tx() as db:
        if verification_result_id:
            rows = db.execute(
                "SELECT * FROM verification_receipts WHERE engagement_id = ? "
                "AND verification_result_id = ? ORDER BY created_at DESC LIMIT 1",
                (engagement_id, verification_result_id),
            )
        elif finding_id:
            rows = db.execute(
                "SELECT * FROM verification_receipts WHERE engagement_id = ? "
                "AND finding_id = ? ORDER BY created_at DESC LIMIT 1",
                (engagement_id, finding_id),
            )
        else:
            rows = db.execute(
                "SELECT * FROM verification_receipts WHERE engagement_id = ? "
                "ORDER BY created_at DESC LIMIT 1",
                (engagement_id,),
            )
        return _receipt_row(rows[0]) if rows else None


def proof_gate(
    proof_ref: dict[str, Any],
    *,
    verification_row: dict[str, Any] | None = None,
    contract: dict[str, Any] | None = None,
    now: datetime | str | None = None,
    resolve: bool = True,
    **kwargs: Any,
) -> dict[str, Any]:
    """Validate a proof claim, resolving the row when the caller did not supply it."""
    row = verification_row
    if resolve and row is None:
        row = resolve_authoritative_row(proof_ref.get("verification_record_id", ""))
    return validate_independent_proof(
        proof_ref,
        verification_row=row,
        contract=contract,
        now=now,
        **kwargs,
    )


def objective_proof_missing(
    engagement_id: str,
    verification_refs: list[str],
    *,
    proof_required: bool,
    db_path: Any = None,
) -> list[str]:
    """Explain why objective verification refs do not prove the objective.

    For proof-required outcomes the refs must resolve to valid authoritative
    verification rows/receipts. A clean coverage negative is supported only by a
    completed ``not_reproduced`` verification. Legacy rows remain legacy.
    """
    refs = _strings(verification_refs)
    if not refs:
        return ["verification reference"]
    missing: list[str] = []
    verified_any = False
    for ref in refs:
        try:
            receipt = None
            try:
                receipt = latest_verification_receipt(
                    engagement_id,
                    verification_result_id=ref,
                    db_path=db_path,
                ) or latest_verification_receipt(
                    engagement_id, finding_id=ref, db_path=db_path
                )
            except Exception:
                receipt = None
            if receipt and receipt.get("proof_status") in POSITIVE_PROOF_STATUSES:
                try:
                    validate_verification_receipt(receipt)
                    verified_any = True
                    break
                except ProofError:
                    pass
            row = resolve_authoritative_row(ref)
            if row is not None:
                status = _text(row.get("proof_status"), 60).lower()
                if status in POSITIVE_PROOF_STATUSES:
                    try:
                        validate_independent_proof(
                            {
                                "engagement_id": _text(row.get("engagement_id"), 200),
                                "finding_id": _text(row.get("finding_id"), 500) or ref,
                                "verification_record_id": ref,
                                "contract_id": _text(row.get("contract_id"), 200),
                                "contract_version": _text(row.get("contract_version"), 80),
                                "verifier_id": _text(row.get("verifier_id"), 200),
                                "verifier_version": _text(row.get("verifier_version"), 80),
                                "proof_status": "reproduced",
                                "producer_work_item_id": _text(
                                    row.get("producer_work_item_id"), 500
                                ),
                                "verifier_work_item_id": _text(
                                    row.get("verifier_work_item_id") or row.get("work_item_id"), 500
                                ),
                                "producer_agent_id": _text(
                                    row.get("producer_agent_id"), 300
                                ),
                                "verifier_agent_id": _text(
                                    row.get("verifier_agent_id"), 300
                                ),
                                "evidence_refs": _strings(
                                    row.get("evidence_refs") or row.get("control_refs")
                                )
                                or _strings(_row_evidence(row).get("proof_evidence_refs"))
                                or ["artifact"],
                            },
                            verification_row=row,
                        )
                        verified_any = True
                        break
                    except ProofError:
                        continue
                if (
                    status == NEGATIVE_PROOF_STATUS
                    and not proof_required
                    and row.get("completed") is True
                ):
                    verified_any = True
                    break
        except Exception:
            # A malformed row must fail closed as unverified, never crash.
            continue
    if not verified_any:
        missing.append(
            "authoritative verification proof (valid, independent, current and reproducible)"
            if proof_required
            else "authoritative verification proof or completed negative result"
        )
    return missing
