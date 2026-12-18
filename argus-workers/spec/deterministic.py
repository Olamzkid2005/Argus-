"""Stricter SPEC learning for deterministic phase executions.

A deterministic phase runs its planned tools directly through the worker
(``call_tool``) instead of through the ReAct loop that normally reports
outcomes to SPEC. Without a reasoning loop to attribute an outcome, the rules
here are deliberately stricter than the hybrid path:

* only a **verified** reproduction is learned — no diagnostic rows are written
  for clean, inconclusive, failed or unattributed deterministic tools;
* the proof must be canonical and complete: ``reproduced`` status, a persisted
  ``verification_result_id``, contract id + version, verifier id + version,
  real-HTTP attestation and non-empty evidence references;
* the proof must name the tool that just executed (strict attribution), so a
  verified finding cannot bless an unrelated step;
* the caller must supply the phase objective (and ideally the capability) it
  was selected for — an unlabelled ``call_tool`` is not deterministic phase
  evidence;
* the engagement's owning tenant must resolve authoritatively.

Each phase keeps a bounded in-process step history so the stored procedure is
the ordered set of tools the phase actually ran, not just the last tool.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

logger = logging.getLogger(__name__)

#: Bound on steps retained per deterministic phase procedure.
MAX_STEPS = 12
#: Bound on distinct (engagement, phase) histories retained in this process.
_MAX_HISTORIES = 256

_lock = threading.Lock()
_history: dict[tuple[str, str], list[dict[str, Any]]] = {}
_submitted: set[tuple[str, str, str]] = set()


def _finding_sources(finding: dict) -> list[dict]:
    """Every mapping that may hold canonical proof fields for *finding*.

    A worker parser emits a ``NormalizedFinding``-shaped dict whose original
    finding lives under ``evidence`` (a list), while a promoted finding is
    flat with an ``evidence`` mapping. Both shapes are inspected; nothing is
    taken from a nested ``verification`` dict, which a tool can fabricate.
    """
    sources: list[dict] = []
    if not isinstance(finding, dict):
        return sources
    sources.append(finding)
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        sources.append(evidence)
    elif isinstance(evidence, list):
        for item in evidence:
            if isinstance(item, dict):
                sources.append(item)
                nested = item.get("evidence")
                if isinstance(nested, dict):
                    sources.append(nested)
    return sources


def canonical_proof_from_finding(finding: dict) -> dict:
    """Read the canonical verifier provenance a finding carries."""
    sources = _finding_sources(finding)

    def pick(*keys: str) -> str:
        for key in keys:
            for source in sources:
                value = source.get(key)
                if value not in (None, ""):
                    return str(value)
        return ""

    refs: Any = None
    for source in sources:
        value = source.get("proof_evidence_refs")
        if value:
            refs = value
            break
    if isinstance(refs, dict):
        refs = [refs]
    if not isinstance(refs, list):
        refs = [refs] if refs else []
    if not refs:
        try:
            from database.verification_provenance import captured_artifact_refs

            for source in sources:
                refs = captured_artifact_refs(source)
                if refs:
                    break
        except Exception:  # noqa: BLE001 - no refs means no proof
            refs = []

    real_http = None
    for source in sources:
        value = source.get("real_http")
        if value is not None:
            real_http = value
            break

    return {
        "proof_status": pick("proof_status"),
        "source_tool": pick("source_tool"),
        "contract_id": pick("verification_contract_id", "contract_id"),
        "contract_version": pick(
            "verification_contract_version", "contract_version"
        ),
        "verifier_id": pick("verifier_id"),
        "verifier_version": pick("verifier_version"),
        "timestamp": pick("verification_timestamp"),
        "verification_result_id": pick("verification_result_id"),
        "real_http": real_http,
        "evidence_refs": [str(ref) for ref in refs if ref],
        "verification_result": pick("verification_status", "status"),
    }


def strict_proof_matches(proof: dict, tool: str) -> bool:
    """Whether *proof* meets the stricter deterministic rule for *tool*."""
    if str(proof.get("proof_status") or "").strip().lower() != "reproduced":
        return False
    if not str(proof.get("verification_result_id") or "").strip():
        return False
    if not proof.get("contract_id") or not proof.get("contract_version"):
        return False
    if not proof.get("verifier_id") or not proof.get("verifier_version"):
        return False
    if proof.get("real_http") is not True:
        return False
    if not proof.get("evidence_refs"):
        return False
    source = str(proof.get("source_tool") or "").strip()
    if not source:
        return False
    return source == str(tool or "").strip()


def _finding_type(finding: dict) -> str:
    for source in _finding_sources(finding):
        value = str(
            source.get("type")
            or source.get("subtype")
            or source.get("family")
            or ""
        ).strip()
        if value:
            return value
    return ""


def record_deterministic_step(
    engagement_id: str,
    phase: str,
    tool: str,
    arguments: dict | None,
    findings: list[dict] | None,
    output: str = "",
) -> None:
    """Append one executed deterministic tool to the phase's bounded history."""
    engagement_id = str(engagement_id or "").strip()
    phase = str(phase or "").strip()
    tool = str(tool or "").strip()
    if not engagement_id or not phase or not tool:
        return

    try:
        from agent.auth_sessions import redact_arguments

        safe_arguments = redact_arguments(arguments or {})
    except Exception:  # noqa: BLE001 - redaction failure means no parameters
        safe_arguments = {}
    try:
        from spec.redaction import sanitize_text

        summary = sanitize_text(str(output or ""))[:300]
    except Exception:  # noqa: BLE001 - no summary rather than a raw one
        summary = ""

    finding_types = sorted(
        {
            _finding_type(finding)
            for finding in (findings or [])
            if isinstance(finding, dict) and _finding_type(finding)
        }
    )
    entry = {
        "tool": tool,
        "source": "deterministic",
        "parameters": {
            key: value
            for key, value in (safe_arguments or {}).items()
            if key not in ("target", "url", "engagement_id")
        },
        "finding_types": finding_types,
        "summary": summary,
    }
    key = (engagement_id, phase)
    with _lock:
        window = _history.setdefault(key, [])
        window.append(entry)
        del window[: -MAX_STEPS]
        while len(_history) > _MAX_HISTORIES:
            _history.pop(next(iter(_history)))


def submit_deterministic_outcome(
    engagement_id: str,
    phase: str,
    tool: str,
    findings: list[dict] | None,
    output: str = "",
    capability: str = "",
) -> dict | None:
    """Submit a verified deterministic outcome under the strict rule.

    Returns a small summary dict when accepted, otherwise ``None``. Failures
    are logged at debug level and never propagate to the caller; learning is
    always off the critical path.
    """
    engagement_id = str(engagement_id or "").strip()
    phase = str(phase or "").strip()
    tool = str(tool or "").strip()
    if not engagement_id or not phase or not tool:
        return None
    if not isinstance(findings, list) or not findings:
        return None

    try:
        from spec.service import get_spec_service, spec_enabled

        if not spec_enabled():
            return None
    except Exception:  # noqa: BLE001 - SPEC off is not an error
        return None

    proof: dict | None = None
    finding_type = ""
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        candidate = canonical_proof_from_finding(finding)
        if strict_proof_matches(candidate, tool):
            proof = candidate
            finding_type = _finding_type(finding)
            break
    if proof is None:
        return None

    dedupe_key = (
        engagement_id,
        phase,
        str(proof.get("verification_result_id") or ""),
    )
    with _lock:
        if dedupe_key in _submitted:
            return None

    try:
        from spec.tenancy import resolve_engagement_tenant

        tenant_id = resolve_engagement_tenant(engagement_id)
    except Exception as exc:  # noqa: BLE001 - fail closed, never raise
        logger.debug(
            "deterministic SPEC tenant unresolved for %s: %s",
            engagement_id,
            exc,
        )
        return None
    if not tenant_id:
        return None

    with _lock:
        window = list(_history.get((engagement_id, phase), ()))

    from spec.learner import OutcomeSubmission
    from spec.models import EnvironmentProfile, ProcedureStep

    steps = [
        ProcedureStep(
            stage=str(entry.get("source") or "deterministic"),
            tool=str(entry.get("tool") or ""),
            parameters=dict(entry.get("parameters") or {}),
            expected_observation=str(entry.get("summary") or "")[:200],
        )
        for entry in window
    ]
    category = (capability or finding_type or "").strip().lower()
    submission = OutcomeSubmission(
        engagement_id=engagement_id,
        action_id="",
        category=category,
        objective=phase[:200],
        tool=tool,
        tool_sequence=[str(entry.get("tool") or "") for entry in window],
        steps=steps,
        rationale=(
            f"deterministic phase {phase}: {len(steps)} step(s); "
            f"{tool} produced the verified finding"
        ),
        environment=EnvironmentProfile(),
        proof_status=proof["proof_status"],
        verification_contract_id=proof["contract_id"],
        verification_contract_version=proof["contract_version"],
        verifier_id=proof["verifier_id"],
        verifier_version=proof["verifier_version"],
        verification_timestamp=proof["timestamp"],
        verification_result_id=proof["verification_result_id"],
        source_tool=proof["source_tool"],
        real_http=proof["real_http"],
        evidence_refs=proof["evidence_refs"],
        tool_execution_refs=[],
        verification_result=proof["verification_result"],
        evidence_engagement_id=engagement_id,
        independently_verified=True,
        actual_result=str(output or "")[:1000],
    )
    accepted = get_spec_service().submit_outcome(submission, tenant_id=tenant_id)
    if not accepted:
        return None
    with _lock:
        _submitted.add(dedupe_key)
    return {"accepted": True, "tenant_id": tenant_id, "proof": proof}


def reset_deterministic_state() -> None:
    """Clear the in-process histories and dedupe cache (tests)."""
    with _lock:
        _history.clear()
        _submitted.clear()
