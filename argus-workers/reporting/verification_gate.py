"""Central report-time verification gate (P0.2).

A finding's stored ``status`` is a claim made when the row was written. A
report is a new publication of that claim and must independently check that the
evidence still supports it before it can be presented as verified.

This module does not invent a second proof vocabulary. It reuses the existing
:mod:`database.verification_provenance` contract (real-HTTP attestation,
complete verifier-identity block, captured evidence references) and adds the
report-time conditions that no single stored row can establish on its own:
finding identity, valid evidence references, a successful and non-conflicting
verification outcome, and freshness against later evidence changes.

The gate never upgrades a finding. Anything that cannot be proven stays
``unverified``, ``inconclusive``, ``partially_verified`` or ``rejected`` and is
reported under that label. Findings are never dropped: operators keep the
information while the reader sees exactly what was and was not verified.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from database.verification_provenance import (
    REPRODUCED_PROOF_STATUS,
    captured_artifact_refs,
    verifier_provenance_error,
)

logger = logging.getLogger(__name__)

CONFIRMED_CLAIMS = frozenset({"CONFIRMED", "VERIFIED"})
REJECTED_OUTCOMES = frozenset({"REJECTED", "NOT_REPRODUCED", "FALSE_POSITIVE"})
INCONCLUSIVE_OUTCOMES = frozenset(
    {"INCONCLUSIVE", "BLOCKED", "UNSUPPORTED", "SUSPECTED"}
)
_REF_KEYS = (
    "proof_evidence_refs",
    "proof_control_refs",
    "evidence_refs",
    "artifact_refs",
)

VerificationLookup = Callable[..., dict[str, Any] | None]
EvidenceChecker = Callable[[list[str]], list[str] | bool]

#: Default freshness bound for a verified claim at report time. A verifier
#: result older than this is downgraded unless a caller sets an explicit age.
DEFAULT_MAX_VERIFICATION_AGE_DAYS = 30


def authoritative_verification_lookup(
    *, engagement_id: str = "", finding_id: str = "", verification_result_id: str = ""
) -> dict[str, Any] | None:
    """Resolve the authoritative ``verification_results`` row for a finding.

    A named result id is resolved directly. Without one, the latest result
    recorded for the engagement/finding pair is used. Local mode reads the
    read-only compatibility table if present; any unreadable or missing record
    returns ``None`` so the gate fails closed.
    """
    identifier = str(verification_result_id or "").strip()
    try:
        from spec.verification_authority import (
            load_verification_for_finding,
            load_verification_record,
        )

        if identifier:
            return load_verification_record(identifier)
        if not engagement_id or not finding_id:
            return None
        return load_verification_for_finding(engagement_id, finding_id)
    except Exception as exc:  # noqa: BLE001 - unreadable authority denies
        logger.warning(
            "report verification lookup failed for engagement %s, finding %s, result %s: %s",
            engagement_id or "unknown", finding_id or "unknown", identifier or "none", exc,
        )
        return None


def default_evidence_checker(refs: list[str]) -> list[str]:
    """Return filesystem references whose artifact is missing or unreadable.

    Only filesystem references are checked here. Logical control references,
    database record references, external URLs and content digests are validated
    by the gate against the authoritative verification record; treating them as
    paths is the D2 defect. An unknown scheme is reported as unavailable rather
    than skipped.
    """
    base = os.getenv("ARGUS_EVIDENCE_DIR", "").strip()
    root = Path(base).expanduser() if base else None
    missing: list[str] = []
    for ref in refs:
        text = str(ref or "").strip()
        if not text:
            continue
        lowered = text.lower()
        if lowered.startswith(("http://", "https://")):
            continue
        if lowered.startswith("sha256:"):
            if re.fullmatch(r"sha256:[0-9a-fA-F]{64}", text):
                continue
            missing.append(ref)
            continue
        if lowered.startswith(("control:", "verification:", "result:")):
            continue
        if lowered.startswith("file:"):
            text = text.split(":", 1)[1].strip()
        elif _ref_scheme(text):
            missing.append(ref)
            continue
        candidate = Path(text)
        if not candidate.is_absolute() and root is not None:
            candidate = root / candidate
        try:
            if not candidate.is_file() or not os.access(candidate, os.R_OK):
                missing.append(ref)
        except OSError:
            missing.append(ref)
    return missing


def _norm(value: Any) -> str:
    return str(value or "").strip().upper()


def _evidence(finding: dict) -> tuple[dict, str | None]:
    raw = finding.get("evidence")
    if isinstance(raw, dict):
        return raw, None
    if raw in (None, ""):
        return {}, None
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return {}, "evidence is not valid JSON"
        if isinstance(parsed, dict):
            return parsed, None
        return {}, "evidence is not a JSON object"
    return {}, "evidence is not a structured object"


def _ref_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for key in ("path", "ref", "url", "artifact", "id"):
            item = value.get(key)
            if isinstance(item, str) and item.strip():
                return item.strip()
    return ""


_KNOWN_REF_SCHEMES = frozenset(
    {"file", "control", "verification", "result", "http", "https", "sha256"}
)
_CONTROL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")


def _ref_scheme(ref: str) -> str:
    """Return the explicit URI scheme of *ref*, or an empty string."""
    match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", str(ref or "").strip())
    return match.group(1).lower() if match else ""


def _valid_ref(ref: str) -> bool:
    if not ref or len(ref) > 4096:
        return False
    if "\x00" in ref:
        return False
    normalized = ref.replace("\\", "/")
    return ".." not in normalized.split("/")


def _catalogue_control_names() -> frozenset[str]:
    """Control names the shared verification catalogue declares."""
    try:
        from tools.verification.contracts import contracts

        names: set[str] = set()
        for contract in contracts():
            names.update(str(name).strip().lower() for name in contract.required_controls)
        return frozenset(name for name in names if name)
    except Exception as exc:  # noqa: BLE001 - a broken catalogue denies control refs
        logger.warning("verification contract catalogue could not be read: %s", exc)
        return frozenset()


def _record_control_names(record: dict) -> frozenset[str]:
    """Control references the authoritative verification record actually owns."""
    names: set[str] = set()
    for key in ("control_refs", "proof_control_refs"):
        for item in _sequence(record.get(key)):
            text = str(item or "").strip().lower()
            if not text:
                continue
            names.add(text)
            if text.startswith("control:"):
                names.add(text.split(":", 1)[1].strip())
    package = record.get("evidence")
    if isinstance(package, dict):
        for item in _sequence(package.get("proof_control_refs")):
            text = str(item or "").strip().lower()
            if text:
                names.add(text)
                if text.startswith("control:"):
                    names.add(text.split(":", 1)[1].strip())
    return frozenset(names)


def _sequence(value: Any) -> list[Any]:
    """Read a JSON array column as a list, whatever the driver returned."""
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str) and value.strip():
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            return []
        return list(decoded) if isinstance(decoded, (list, tuple)) else []
    return []


def _control_error(
    ref: str, *, record_controls: frozenset[str], catalogue_controls: frozenset[str]
) -> tuple[bool, str | None]:
    """Classify and validate a logical control reference.

    Returns ``(is_control, error)``. A control reference must be syntactically
    valid and must be owned by the authoritative verification record. A bare
    name is a control reference only when the catalogue or the record declares
    it; an arbitrary path is still a filesystem artifact.
    """
    text = str(ref or "").strip()
    lowered = text.lower()
    if lowered.startswith("control:"):
        name = text.split(":", 1)[1].strip()
        if not name or not _CONTROL_NAME_RE.fullmatch(name):
            return True, f"malformed logical control reference: {text[:120]}"
        if name.lower() in record_controls or lowered in record_controls:
            return True, None
        return True, (
            "logical control reference is not recorded in the verification "
            f"result: {text[:120]}"
        )
    if lowered in record_controls:
        return True, None
    if lowered in catalogue_controls:
        return True, (
            "logical control reference is not recorded in the verification "
            f"result: {text[:120]}"
        )
    return False, None


def _database_ref_error(ref: str, record: dict | None) -> str | None:
    """Validate a database record reference against the resolved record."""
    text = str(ref or "").strip()
    identifier = text.split(":", 1)[1].strip() if ":" in text else ""
    if not identifier or not _valid_ref(identifier):
        return f"malformed database record reference: {text[:120]}"
    if record is None:
        return None  # the missing record is already a verification failure
    record_id = str(record.get("id") or "").strip()
    if not record_id or identifier != record_id:
        return (
            "database record reference does not match the verification "
            f"result: {text[:120]}"
        )
    return None


def _collect_refs(finding: dict, evidence: dict) -> tuple[list[str], list[str]]:
    """Return valid and invalid evidence references from the finding."""
    raw: list[Any] = []
    for key in ("proof_evidence_refs", "proof_control_refs", "evidence_refs", "artifact_refs"):
        for source in (evidence, finding):
            value = source.get(key)
            if isinstance(value, (list, tuple, set)):
                raw.extend(value)
            elif value not in (None, ""):
                raw.append(value)
    for source in (evidence, finding):
        artifacts = source.get("artifacts")
        if artifacts:
            raw.extend(captured_artifact_refs({"artifacts": artifacts}))

    valid: list[str] = []
    invalid: list[str] = []
    for item in raw:
        ref = _ref_text(item)
        if _valid_ref(ref):
            if ref not in valid:
                valid.append(ref)
        else:
            invalid.append(str(item)[:120])
    return valid, invalid


def _parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif value:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except (TypeError, ValueError):
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _record_timestamp(record: dict) -> datetime | None:
    for key in ("verification_timestamp", "created_at", "completed_at"):
        parsed = _parse_ts(record.get(key))
        if parsed is not None:
            return parsed
    return None


def _record_refs(record: dict) -> list[str]:
    refs: list[str] = []
    for key in ("evidence_refs", "control_refs"):
        value = record.get(key)
        if isinstance(value, (list, tuple, set)):
            for item in value:
                ref = _ref_text(item)
                if ref:
                    refs.append(ref)
        elif value:
            ref = _ref_text(value)
            if ref:
                refs.append(ref)
    for key in ("evidence", "artifacts"):
        value = record.get(key)
        if isinstance(value, dict):
            refs.extend(captured_artifact_refs(value))
        elif isinstance(value, list):
            refs.extend(captured_artifact_refs({"artifacts": value}))
    return list(dict.fromkeys(refs))


def _evaluate_record(
    record: dict,
    *,
    finding_id: str,
    engagement_id: str,
    evidence: dict,
    finding_refs: list[str],
    now: datetime,
    max_verification_age_days: int | None,
) -> tuple[list[str], list[str]]:
    """Validate an authoritative verification result against the finding.

    Reuse the strict proof contract in ``spec.verification_authority`` so the
    report gate and SPEC apply the same record-level checks: identity,
    reproduction, completion, support, contract/verifier provenance, real-HTTP
    attestation, authorization context, evidence ownership and timestamp.
    """
    from spec.verification_authority import validate_record

    reasons: list[str] = []
    if not isinstance(record, dict):
        return ["verification result is not a record"], []
    refs = _record_refs(record)
    invalid_refs = [ref for ref in refs if not _valid_ref(ref)]
    if invalid_refs:
        reasons.append("verification result contains an invalid evidence reference")
        return reasons, invalid_refs

    record_engagement = str(record.get("engagement_id") or "").strip()
    if not record_engagement:
        reasons.append("verification result names no engagement")
    elif not engagement_id or record_engagement != str(engagement_id).strip():
        reasons.append("verification result belongs to another engagement")
    record_finding = str(record.get("finding_id") or "").strip()
    if not record_finding:
        reasons.append("verification result names no finding")
    elif not finding_id or record_finding != str(finding_id).strip():
        reasons.append("verification result belongs to another finding")

    submitted_proof = str(evidence.get("proof_status") or "").strip().lower()
    if not submitted_proof:
        submitted_proof = REPRODUCED_PROOF_STATUS
    record_error = validate_record(
        record,
        engagement_id=engagement_id,
        finding_id=finding_id,
        proof_status=submitted_proof,
        contract_id=str(
            evidence.get("verification_contract_id")
            or evidence.get("contract_id")
            or ""
        ).strip(),
        contract_version=str(
            evidence.get("verification_contract_version")
            or evidence.get("contract_version")
            or ""
        ).strip(),
        verifier_id=str(evidence.get("verifier_id") or "").strip(),
        verifier_version=str(evidence.get("verifier_version") or "").strip(),
        evidence_refs=list(finding_refs),
        verification_timestamp=str(
            evidence.get("verification_timestamp") or ""
        ).strip(),
    )
    if record_error:
        reasons.append(record_error)

    # The record's own timestamp must establish freshness; the finding's
    # timestamp cannot compensate for a missing verification timestamp.
    record_ts = _record_timestamp(record)
    if record_ts is None:
        reasons.append("verification result has no timestamp")
    else:
        modified_at = _parse_ts(evidence.get("evidence_modified_at"))
        if modified_at and modified_at > record_ts:
            reasons.append("evidence changed after verification")
        if (
            max_verification_age_days is not None
            and record_ts < now - timedelta(days=max_verification_age_days)
        ):
            reasons.append("verification result is stale")
    return reasons, refs


def evaluate_finding_verification(
    finding: dict,
    *,
    engagement_id: str = "",
    verification_lookup: VerificationLookup | None = None,
    evidence_checker: EvidenceChecker | None = None,
    now: datetime | None = None,
    max_verification_age_days: int | None = DEFAULT_MAX_VERIFICATION_AGE_DAYS,
) -> dict[str, Any]:
    """Evaluate the current report-time verification state of one finding.

    Args:
        finding: Stored finding dict.
        engagement_id: Engagement context for a verification lookup.
        verification_lookup: Optional callable returning the authoritative
            verification_results row for this finding. Defaults to the
            authoritative verification repository; a missing row or a failed
            lookup is a refusal.
        evidence_checker: Optional callable receiving evidence references and
            returning missing/unavailable references (or ``True``). Defaults
            to checking local artifacts exist and are readable.
        now: Clock override for freshness checks.
        max_verification_age_days: Maximum verification age. Defaults to 30
            days; ``None`` explicitly disables the age check while still
            rejecting evidence changed after verification.
    """
    if not isinstance(finding, dict):
        return {
            "verification_state": "unverified",
            "reported_status": "unverified",
            "status": "UNVERIFIED",
            "verified": False,
            "verification_evidence_refs": [],
            "verification_gate": {
                "passed": False,
                "status": "unverified",
                "reasons": ["finding is not an object"],
                "evidence_refs": [],
            },
        }

    current = now or datetime.now(UTC)
    evidence, evidence_error = _evidence(finding)
    finding_id = str(finding.get("id") or finding.get("finding_id") or "").strip()
    source_tool = str(finding.get("source_tool") or "").strip() or None

    status_claim = _norm(finding.get("status"))
    top_ver_status = _norm(finding.get("verification_status"))
    top_proof = _norm(finding.get("proof_status"))
    ev_ver_status = _norm(evidence.get("verification_status"))
    ev_proof = _norm(evidence.get("proof_status"))
    verification_block = evidence.get("verification")
    ev_verified_flag = (
        isinstance(verification_block, dict)
        and (
            verification_block.get("verified") is True
            or str(verification_block.get("verified")).strip().lower() == "true"
        )
    )
    evidence_confirmation = ev_ver_status in CONFIRMED_CLAIMS or ev_verified_flag
    evidence_reproduced = (
        ev_proof == _norm(REPRODUCED_PROOF_STATUS)
        or top_proof == _norm(REPRODUCED_PROOF_STATUS)
    )
    verified_flag = finding.get("verified") is True
    claim = (
        status_claim in CONFIRMED_CLAIMS
        or top_ver_status in CONFIRMED_CLAIMS
        or verified_flag
        or evidence_confirmation
    )
    claimed_status = (
        status_claim
        or top_ver_status
        or ("CONFIRMED" if evidence_confirmation else "")
    )

    reasons: list[str] = []
    refs, invalid_refs = _collect_refs(finding, evidence)
    result_id = str(
        finding.get("verification_result_id")
        or evidence.get("verification_result_id")
        or ""
    ).strip()
    evidence_ts = _parse_ts(
        evidence.get("verification_timestamp")
        or finding.get("verification_timestamp")
    )

    if claim:
        if not finding_id:
            reasons.append("missing finding identity")
        if evidence_error:
            reasons.append(evidence_error)
        if not evidence:
            reasons.append("no supporting evidence")
        else:
            provenance_error = verifier_provenance_error(
                evidence, source_tool=source_tool
            )
            if provenance_error:
                reasons.append(provenance_error)
        if invalid_refs:
            reasons.append(
                "invalid evidence reference: " + invalid_refs[0]
            )
        elif not refs:
            reasons.append("no valid evidence reference")

        # A stored row that simultaneously claims proof and a negative/blocked
        # outcome is contradictory and cannot be published as confirmed.
        for value in (status_claim, top_ver_status, ev_ver_status):
            if value and value in (REJECTED_OUTCOMES | INCONCLUSIVE_OUTCOMES):
                reasons.append(
                    f"conflicting verification outcome: {value.lower()}"
                )
        for value in (top_proof, ev_proof):
            if value and value not in (_norm(REPRODUCED_PROOF_STATUS), "CONFIRMED", "VERIFIED"):
                reasons.append(
                    f"conflicting proof outcome: {value.lower()}"
                )
        if finding.get("verified") is False:
            reasons.append("finding is explicitly marked verified=false")
        if evidence_error is None and evidence:
            expected = str(
                finding.get("evidence_digest")
                or evidence.get("verification_evidence_digest")
                or ""
            ).strip()
            actual = str(evidence.get("evidence_digest") or "").strip()
            if expected and actual and expected != actual:
                reasons.append("evidence digest changed since verification")
        if evidence.get("evidence_changed_since_verification") is True or (
            finding.get("evidence_changed_since_verification") is True
        ):
            reasons.append("evidence changed since verification")
        modified_at = _parse_ts(
            evidence.get("evidence_modified_at")
            or finding.get("evidence_modified_at")
        )
        if evidence_ts is None:
            reasons.append("verification has no timestamp")
        else:
            if modified_at and modified_at > evidence_ts:
                reasons.append("evidence changed since verification")
            if max_verification_age_days is not None and evidence_ts < (
                current - timedelta(days=max_verification_age_days)
            ):
                reasons.append("verification result is stale")

        lookup = verification_lookup or authoritative_verification_lookup
        record: dict | None = None
        try:
            record = lookup(
                engagement_id=engagement_id,
                finding_id=finding_id,
                verification_result_id=result_id,
            )
        except Exception as exc:  # noqa: BLE001 - lookup failure denies
            reasons.append(f"verification result lookup failed: {exc}")
        else:
            if record is None:
                reasons.append("associated verification result was not found")
            else:
                record_reasons, record_refs = _evaluate_record(
                    record,
                    finding_id=finding_id,
                    engagement_id=engagement_id,
                    evidence=evidence,
                    finding_refs=refs,
                    now=current,
                    max_verification_age_days=max_verification_age_days,
                )
                reasons.extend(record_reasons)
                if record_refs:
                    for ref in record_refs:
                        if _valid_ref(ref) and ref not in refs:
                            refs.append(ref)

        # D2: references have types. Resolve logical controls and database
        # references against the authoritative record; only filesystem
        # artifacts reach the file checker. Unknown schemes fail closed.
        record_controls = (
            _record_control_names(record) if isinstance(record, dict) else frozenset()
        )
        catalogue_controls = _catalogue_control_names()
        file_refs: list[str] = []
        for ref in refs:
            is_control, control_error = _control_error(
                ref,
                record_controls=record_controls,
                catalogue_controls=catalogue_controls,
            )
            if control_error:
                reasons.append(control_error)
                continue
            if is_control:
                continue
            scheme = _ref_scheme(ref)
            if scheme in ("verification", "result"):
                database_error = _database_ref_error(ref, record)
                if database_error:
                    reasons.append(database_error)
                continue
            if scheme in ("http", "https"):
                from urllib.parse import urlsplit

                try:
                    parts = urlsplit(ref)
                except ValueError:
                    parts = None
                if parts is None or not parts.scheme or not parts.netloc:
                    reasons.append(
                        f"malformed external evidence reference: {ref[:120]}"
                    )
                continue
            if scheme == "sha256":
                if not _SHA256_RE.fullmatch(ref):
                    reasons.append(f"malformed content digest: {ref[:120]}")
                continue
            if scheme and scheme not in _KNOWN_REF_SCHEMES:
                reasons.append(f"unknown evidence reference type: {scheme}")
                continue
            if scheme == "file":
                ref = ref.split(":", 1)[1].strip()
            file_refs.append(ref)

        checker = evidence_checker or default_evidence_checker
        try:
            unavailable = checker(list(file_refs))
        except Exception as exc:  # noqa: BLE001 - unverifiable evidence denies
            reasons.append(f"verification evidence could not be validated: {exc}")
        else:
            if unavailable is True:
                reasons.append("verification evidence is unavailable")
            elif isinstance(unavailable, (list, tuple, set)) and unavailable:
                detail = ", ".join(
                    sorted({str(item) for item in unavailable})[:5]
                )
                reasons.append(f"verification evidence is unavailable: {detail}")

    state = "unverified"
    passed = False
    if claim:
        if not reasons:
            state = "verified"
            passed = True
        else:
            signals = {status_claim, top_ver_status, top_proof, ev_ver_status, ev_proof}
            if signals & REJECTED_OUTCOMES:
                state = "rejected"
            elif signals & INCONCLUSIVE_OUTCOMES:
                state = "inconclusive"
            else:
                state = "unverified"
    else:
        signals = {status_claim, top_ver_status, top_proof, ev_ver_status, ev_proof}
        if signals & REJECTED_OUTCOMES:
            state = "rejected"
        elif signals & INCONCLUSIVE_OUTCOMES:
            state = "inconclusive"
        elif evidence_reproduced:
            # Proof-shaped evidence without a confirmation claim is partial,
            # never promoted to verified by the reporting layer.
            state = "partially_verified"
        else:
            state = "unverified"

    gated = dict(finding)
    gated["verification_state"] = state
    gated["reported_status"] = state
    gated["verification_evidence_refs"] = refs
    gated["verification_gate"] = {
        "passed": passed,
        "status": state,
        "claimed_status": claimed_status,
        "reasons": list(dict.fromkeys(reasons)),
        "evidence_refs": refs,
        "verification_result_id": result_id,
    }

    if state == "verified":
        gated["status"] = "VERIFIED" if status_claim == "VERIFIED" else "CONFIRMED"
        gated["verified"] = True
    else:
        gated["verified"] = False
        if claim:
            gated["verification_downgraded_from"] = claimed_status
            if state == "rejected":
                gated["status"] = "REJECTED"
            elif state == "inconclusive":
                gated["status"] = "INCONCLUSIVE"
            else:
                gated["status"] = "UNVERIFIED"
        elif status_claim in CONFIRMED_CLAIMS:
            gated["status"] = "UNVERIFIED"

    return gated


def gate_report_findings(
    findings: Iterable[dict] | None,
    *,
    engagement_id: str = "",
    verification_lookup: VerificationLookup | None = None,
    evidence_checker: EvidenceChecker | None = None,
    now: datetime | None = None,
    max_verification_age_days: int | None = DEFAULT_MAX_VERIFICATION_AGE_DAYS,
) -> list[dict]:
    """Apply the report-time gate to every finding, preserving all rows."""
    return [
        evaluate_finding_verification(
            finding,
            engagement_id=engagement_id,
            verification_lookup=verification_lookup,
            evidence_checker=evidence_checker,
            now=now,
            max_verification_age_days=max_verification_age_days,
        )
        for finding in (findings or [])
    ]


def verification_summary(findings: Iterable[dict] | None) -> dict[str, int]:
    """Count report rows by reported verification state."""
    counts = {
        "verified": 0,
        "unverified": 0,
        "inconclusive": 0,
        "rejected": 0,
        "partially_verified": 0,
    }
    for finding in findings or []:
        state = str(
            finding.get("reported_status")
            or finding.get("verification_state")
            or "unverified"
        )
        counts[state] = counts.get(state, 0) + 1
    counts["total"] = sum(
        value for key, value in counts.items() if key != "total"
    )
    return counts
