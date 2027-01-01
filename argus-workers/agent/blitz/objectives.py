"""Investigation objective state and verified-only experience learning.

The tracker records, per delegated objective, the assets and endpoints it
touched, supporting evidence, hypotheses, tested/ruled-out hypotheses,
findings, verification outcomes, blocked paths, unresolved work and a
completion state. It does not create another graph or finding store: it is a
bounded view built from agent plans and reports.

States are deliberately distinct:

* ``completed`` — the objective was settled with evidence (it may be a clean,
  evidence-backed negative test, never an untested claim).
* ``blocked`` — policy/scope/authorization or a wholly failed tool set stopped
  the work; this is not a clean result.
* ``incomplete`` — the agent was interrupted, stalled or ran out of budget.
* ``untested`` — no agent executed any evidence-producing action for it.

A verified finding never marks an unrelated objective complete. SPEC learning
is offered only for findings that already carry independent verification proof
(``proof_status == reproduced`` with a persisted verification record and
complete contract provenance); unverified claims are never learned as facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

COMPLETED = "completed"
BLOCKED = "blocked"
INCOMPLETE = "incomplete"
UNTESTED = "untested"


@dataclass
class ObjectiveRecord:
    objective_id: str
    objective: str
    role: str = ""
    wave: int = 0
    status: str = "untested"
    assets: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    tested_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    ruled_out_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    verification_outcomes: list[dict[str, Any]] = field(default_factory=list)
    blocked_paths: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    completion_reason: str = ""
    replaced_by: str = ""
    replanned_from: str = ""

    @property
    def completed(self) -> bool:
        return self.status == COMPLETED

    def as_dict(self) -> dict[str, Any]:
        return {
            "objective_id": self.objective_id,
            "objective": self.objective,
            "role": self.role,
            "wave": self.wave,
            "status": self.status,
            "assets": list(self.assets),
            "endpoints": list(self.endpoints),
            "evidence_refs": list(self.evidence_refs),
            "hypotheses": [dict(item) for item in self.hypotheses],
            "tested_hypotheses": [dict(item) for item in self.tested_hypotheses],
            "ruled_out_hypotheses": [dict(item) for item in self.ruled_out_hypotheses],
            "findings": [dict(item) for item in self.findings],
            "verification_outcomes": [dict(item) for item in self.verification_outcomes],
            "blocked_paths": list(self.blocked_paths),
            "unresolved": list(self.unresolved),
            "completion_reason": self.completion_reason,
            "replaced_by": self.replaced_by,
            "replanned_from": self.replanned_from,
        }


def _unique(values: list[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in result:
            result.append(text)
    return result


def _is_policy_failure(message: str) -> bool:
    lowered = str(message or "").lower()
    return any(
        marker in lowered
        for marker in (
            "scope",
            "policy",
            "authoriz",
            "refused",
            "blocked",
            "permission",
            "forbidden",
            "denied",
        )
    )


def _has_attributable_evidence(refs: Any) -> bool:
    return any(
        str(ref).strip() and not str(ref).startswith("unattributed-")
        for ref in refs or ()
    )


def apply_verification_result(
    finding: dict[str, Any], verification: dict[str, Any]
) -> bool:
    """Attach an independently trusted verification result to a finding.

    Only a persisted ``reproduced`` proof with a verification result id and
    contract id is accepted. The helper never reads model-supplied proof and
    never promotes a finding without the verifier's provenance fields.
    """
    if not isinstance(finding, dict) or not isinstance(verification, dict):
        return False
    proof_status = str(verification.get("proof_status") or "").strip().lower()
    result_id = str(verification.get("verification_result_id") or "").strip()
    # ``tools.finding_verifier`` publishes the contract as ``contract_id``
    # (matching the persisted verification_results row); older readers used the
    # prefixed spelling. Accept either so a real reproduction is not rejected
    # over a field name.
    contract_id = str(
        verification.get("verification_contract_id")
        or verification.get("contract_id")
        or ""
    ).strip()
    if proof_status != "reproduced" or not result_id or not contract_id:
        return False
    contract_version = str(
        verification.get("verification_contract_version")
        or verification.get("contract_version")
        or ""
    ).strip()
    trusted = {
        "proof_status": "reproduced",
        "verification_result_id": result_id,
        "verification_contract_id": contract_id,
    }
    if contract_version:
        trusted["verification_contract_version"] = contract_version
    for key in (
        "verifier_id",
        "verifier_version",
        "verification_timestamp",
    ):
        value = verification.get(key)
        if value not in (None, ""):
            trusted[key] = str(value)
    if verification.get("real_http") is not None:
        trusted["real_http"] = bool(verification.get("real_http"))
    evidence_refs = [
        str(ref)
        for ref in verification.get("proof_evidence_refs")
        or verification.get("evidence_refs")
        or ()
        if str(ref).strip()
    ]
    if evidence_refs:
        trusted["proof_evidence_refs"] = evidence_refs
    control_refs = [
        str(ref)
        for ref in verification.get("proof_control_refs")
        or verification.get("control_refs")
        or ()
        if str(ref).strip()
    ]
    if control_refs:
        trusted["proof_control_refs"] = control_refs
    finding.update(trusted)
    finding["verification_status"] = "confirmed"
    evidence = dict(finding.get("evidence")) if isinstance(finding.get("evidence"), dict) else {}
    evidence.update(trusted)
    finding["evidence"] = evidence
    return True


class ObjectiveTracker:
    """Tracks explicit objective state from validated plans and reports."""

    def __init__(self) -> None:
        self._records: dict[str, ObjectiveRecord] = {}

    def register_spec(self, spec: Any, *, wave: int = 0) -> ObjectiveRecord:
        record = ObjectiveRecord(
            objective_id=str(getattr(spec, "id", "") or ""),
            objective=str(getattr(spec, "objective", "") or ""),
            role=str(getattr(spec, "role", "") or ""),
            wave=wave,
        )
        self._records[record.objective_id] = record
        return record

    def register_replan(
        self, previous_id: str, spec: Any, *, wave: int = 0
    ) -> ObjectiveRecord:
        record = self.register_spec(spec, wave=wave)
        record.replanned_from = previous_id
        previous = self._records.get(previous_id)
        if previous is not None:
            previous.replaced_by = record.objective_id
            if previous.status in (INCOMPLETE, "stalled"):
                previous.status = INCOMPLETE
        return record

    def record_report(self, report: Any, *, wave: int = 0) -> ObjectiveRecord:
        agent_id = str(getattr(report, "agent_id", "") or "")
        record = self._records.get(agent_id)
        if record is None:
            record = ObjectiveRecord(
                objective_id=agent_id,
                objective=str(getattr(report, "objective", "") or ""),
                role=str(getattr(report, "role", "") or ""),
                wave=wave,
            )
            self._records[agent_id] = record
        record.objective = str(getattr(report, "objective", "") or record.objective)
        record.evidence_refs = _unique(
            record.evidence_refs
            + [
                str(ref)
                for ref in getattr(report, "evidence_refs", ()) or ()
                if str(ref).strip()
                and not str(ref).startswith("unattributed-")
            ]
        )
        executions = list(getattr(report, "tool_executions", ()) or ())
        successes = [item for item in executions if getattr(item, "success", False)]
        failures = [item for item in executions if not getattr(item, "success", False)]
        endpoints: list[str] = []
        assets: list[str] = []
        for finding in getattr(report, "findings", ()) or ():
            if not isinstance(finding, dict):
                continue
            record.findings.append(dict(finding))
            endpoint = finding.get("endpoint") or finding.get("url") or finding.get("target")
            if isinstance(endpoint, str) and endpoint.startswith("http"):
                endpoints.append(endpoint)
                asset = endpoint.split("/")[2] if "://" in endpoint else endpoint
                if asset:
                    assets.append(asset)
            for ref in finding.get("evidence_refs") or ():
                if str(ref) not in record.evidence_refs:
                    record.evidence_refs.append(str(ref))
            record.hypotheses.append(
                {
                    "claim": finding.get("title") or finding.get("type") or "",
                    "type": finding.get("type") or "",
                    "status": "suspected",
                    "evidence_refs": list(finding.get("evidence_refs") or ()),
                }
            )
            verification = (
                finding.get("evidence", {}).get("verification")
                if isinstance(finding.get("evidence"), dict)
                else None
            )
            top_level_proof = {
                key: finding.get(key)
                for key in (
                    "proof_status",
                    "verification_result_id",
                    "verification_contract_id",
                    "verification_contract_version",
                    "verifier_id",
                    "verifier_version",
                    "verification_timestamp",
                )
                if finding.get(key) not in (None, "")
            }
            if isinstance(verification, dict) and verification:
                record.verification_outcomes.append(
                    {**top_level_proof, **verification}
                )
            elif top_level_proof:
                record.verification_outcomes.append(top_level_proof)
        for item in getattr(report, "hypotheses", ()) or ():
            if not isinstance(item, dict):
                continue
            entry = dict(item)
            record.hypotheses.append(entry)
            status = str(entry.get("status") or "").lower()
            if status in ("tested", "confirmed", "supported"):
                record.tested_hypotheses.append(entry)
            elif status in ("ruled_out", "not_reproduced", "rejected"):
                record.ruled_out_hypotheses.append(entry)
        for item in successes:
            execution_id = str(getattr(item, "execution_id", "") or "")
            if (
                execution_id
                and not execution_id.startswith("unattributed-")
                and execution_id not in record.evidence_refs
            ):
                record.evidence_refs.append(execution_id)
        record.endpoints = _unique(record.endpoints + endpoints)
        record.assets = _unique(record.assets + assets)
        record.unresolved = _unique(
            list(getattr(report, "unresolved", ()) or ())
        )
        status = str(getattr(report, "status", "") or "")
        for item in failures:
            error = str(getattr(item, "error", "") or "")
            if _is_policy_failure(error):
                record.blocked_paths = _unique(record.blocked_paths + [error[:300]])
        for question in record.unresolved:
            record.blocked_paths = _unique(record.blocked_paths + [f"unresolved: {question}"[:300]])

        if status in ("stalled", "cancelled", "timeout", "interrupted"):
            record.status = INCOMPLETE
            record.completion_reason = status
        elif status == "blocked":
            record.status = BLOCKED
            record.completion_reason = "; ".join(record.blocked_paths) or "blocked"
        elif status == "failed":
            if record.blocked_paths or (executions and not successes):
                record.status = BLOCKED
                record.completion_reason = "; ".join(record.blocked_paths) or "tool executions failed"
            else:
                record.status = INCOMPLETE
                record.completion_reason = "agent failed"
        elif status == "partial":
            record.status = INCOMPLETE
            record.completion_reason = "partial: tool or token budget ended before the objective settled"
        elif status == "completed":
            attributable_success = any(
                getattr(item, "success", False)
                and str(getattr(item, "execution_id", "") or "").strip()
                and not str(getattr(item, "execution_id", "")).startswith(
                    "unattributed-"
                )
                for item in executions
            )
            grounded_findings = [
                finding
                for finding in record.findings
                if _has_attributable_evidence(
                    finding.get("evidence_refs")
                    or getattr(report, "evidence_refs", ())
                )
            ]
            grounded_test_results = [
                item
                for item in record.tested_hypotheses + record.ruled_out_hypotheses
                if _has_attributable_evidence(item.get("evidence_refs"))
            ]
            objective_result = bool(
                record.endpoints
                or record.assets
                or grounded_findings
                or grounded_test_results
                or record.verification_outcomes
            )
            if attributable_success and objective_result:
                # Completion needs an objective-specific result backed by an
                # attributable execution: a finding, endpoint/asset, tested
                # hypothesis, meaningful negative result or verification.
                record.status = COMPLETED
                record.completion_reason = "settled with objective-specific evidence"
            elif successes and not attributable_success:
                # Agent executed a successful tool, but the platform did not
                # get a resolvable execution id: do not mark it clean.
                record.status = INCOMPLETE
                record.completion_reason = "no attributable execution evidence"
            elif successes:
                # A successful execution proves a tool ran, not that the
                # objective was settled. Keep it incomplete.
                record.status = INCOMPLETE
                record.completion_reason = (
                    "execution recorded without an objective-specific result"
                )
            else:
                record.status = UNTESTED
                record.completion_reason = "no evidence-producing execution recorded"
        return record

    def mark_replanned(self, previous_id: str, replacement_id: str) -> None:
        previous = self._records.get(previous_id)
        if previous is not None:
            previous.status = INCOMPLETE
            previous.replaced_by = replacement_id
            previous.completion_reason = "stagnated; replaced by " + replacement_id
        replacement = self._records.get(replacement_id)
        if replacement is not None:
            replacement.replanned_from = previous_id

    def mark_blocked(self, objective_id: str, reason: str) -> None:
        record = self._records.get(objective_id)
        if record is not None:
            record.status = BLOCKED
            record.blocked_paths = _unique(record.blocked_paths + [reason[:300]])
            if reason not in record.completion_reason:
                record.completion_reason = reason[:300]

    def mark_unresolved(self, objective_id: str, reason: str) -> None:
        record = self._records.get(objective_id)
        if record is not None:
            record.status = INCOMPLETE
            record.unresolved = _unique(record.unresolved + [reason[:300]])
            record.completion_reason = reason[:300]

    def record(self, objective_id: str) -> ObjectiveRecord | None:
        return self._records.get(objective_id)

    def all(self) -> list[ObjectiveRecord]:
        return list(self._records.values())

    def counts(self) -> dict[str, int]:
        counts = {COMPLETED: 0, BLOCKED: 0, INCOMPLETE: 0, UNTESTED: 0}
        for record in self._records.values():
            counts[record.status] = counts.get(record.status, 0) + 1
        return counts

    def as_list(self) -> list[dict[str, Any]]:
        return [record.as_dict() for record in self._records.values()]


def submit_verified_experiences(
    engagement_id: str,
    findings: list[dict[str, Any]],
    *,
    service: Any = None,
) -> dict[str, Any]:
    """Offer only independently verified findings to SPEC, with tenant controls.

    A finding without ``proof_status == reproduced`` plus a persisted
    verification result id is refused before any submission. SPEC resolves the
    engagement's tenant authoritatively and enforces its own sharing and
    evidence rules; this hook never bypasses them and never raises.
    """
    reviewed = 0
    submitted = 0
    skipped: list[dict[str, str]] = []
    verified: list[dict[str, Any]] = []
    for finding in findings or ():
        if not isinstance(finding, dict):
            continue
        reviewed += 1
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        proof_status = str(
            finding.get("proof_status")
            or evidence.get("proof_status")
            or ""
        ).strip().lower()
        verification_id = str(
            finding.get("verification_result_id")
            or evidence.get("verification_result_id")
            or ""
        ).strip()
        contract_id = str(
            finding.get("verification_contract_id")
            or evidence.get("verification_contract_id")
            or ""
        ).strip()
        if proof_status != "reproduced":
            skipped.append(
                {
                    "reason": f"not verified: proof_status={proof_status or 'none'}",
                    "title": str(finding.get("title") or "")[:120],
                }
            )
            continue
        if not verification_id or not contract_id:
            skipped.append(
                {
                    "reason": "missing persisted verification record or contract",
                    "title": str(finding.get("title") or "")[:120],
                }
            )
            continue
        verified.append(finding)

    if not verified:
        return {
            "reviewed": reviewed,
            "submitted": submitted,
            "skipped": skipped,
        }

    try:
        if service is None:
            from spec.service import SpecService

            service = SpecService()
        from spec.learner import OutcomeSubmission

        tenant_id = ""
        try:
            from spec.tenancy import resolve_engagement_tenant

            tenant_id = resolve_engagement_tenant(engagement_id)
        except Exception as exc:  # noqa: BLE001 - unresolved tenant fails closed
            return {
                "reviewed": reviewed,
                "submitted": submitted,
                "skipped": skipped
                + [{"reason": f"tenant could not be resolved: {exc}", "title": ""}],
            }
        if not tenant_id:
            return {
                "reviewed": reviewed,
                "submitted": submitted,
                "skipped": skipped + [{"reason": "no authoritative tenant", "title": ""}],
            }
        for finding in verified:
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            submission = OutcomeSubmission(
                engagement_id=engagement_id,
                action_id=str(
                    finding.get("source_agent")
                    or finding.get("id")
                    or "blitz-finding"
                ),
                category=str(finding.get("type") or ""),
                objective=str(finding.get("title") or finding.get("description") or "")[:500],
                tool=str(finding.get("source_tool") or "blitz"),
                tool_sequence=[str(finding.get("source_tool") or "blitz")],
                proof_status="reproduced",
                verification_contract_id=str(
                    finding.get("verification_contract_id")
                    or evidence.get("verification_contract_id")
                    or ""
                ),
                verification_contract_version=str(
                    finding.get("verification_contract_version")
                    or evidence.get("verification_contract_version")
                    or ""
                ),
                verifier_id=str(
                    finding.get("verifier_id") or evidence.get("verifier_id") or ""
                ),
                verifier_version=str(
                    finding.get("verifier_version")
                    or evidence.get("verifier_version")
                    or ""
                ),
                verification_timestamp=str(
                    finding.get("verification_timestamp")
                    or evidence.get("verification_timestamp")
                    or ""
                ),
                verification_result_id=str(
                    finding.get("verification_result_id")
                    or evidence.get("verification_result_id")
                    or ""
                ),
                source_tool=str(finding.get("source_tool") or ""),
                real_http=finding.get("real_http")
                if finding.get("real_http") is not None
                else evidence.get("real_http"),
                evidence_refs=[
                    str(ref)
                    for ref in (finding.get("proof_evidence_refs") or evidence.get("proof_evidence_refs") or finding.get("evidence_refs") or ())
                ],
                independently_verified=True,
                actual_result=str(finding.get("description") or "")[:500],
                state_change="verified",
            )
            offer = getattr(service, "submit_outcome", None)
            if callable(offer):
                accepted = bool(
                    offer(submission, tenant_id=tenant_id)
                )
            else:  # pragma: no cover - a stub service can implement learn_now
                learn = getattr(service, "learn_now", None)
                accepted = bool(learn(submission, tenant_id=tenant_id)) if callable(learn) else False
            if accepted:
                submitted += 1
            else:
                skipped.append(
                    {
                        "reason": "SPEC refused the submission (queue full or disabled)",
                        "title": str(finding.get("title") or "")[:120],
                    }
                )
    except Exception as exc:  # noqa: BLE001 - learning must never break a run
        skipped.append({"reason": f"SPEC unavailable: {exc}", "title": ""})
    return {"reviewed": reviewed, "submitted": submitted, "skipped": skipped}
