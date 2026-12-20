"""Planner integration for application-model and business-flow investigations.

The normal assessment planner selects a business-flow investigation only when
the application behaviour model and available evidence justify it: the model
must contain at least one flow-capable operation, the actor contexts must be
resolvable, and the objective must not already have been investigated with the
same evidence. Every decision is recorded through the engagement's existing
telemetry journal so the chain

    planner decision → flow generation → DSL validation → approval
        → execution → evidence capture → verification

is traceable with the same flow and evidence identifiers.

Nothing here grants authorization: flow planning still checks scope, identity
resolution and operator approval through the existing flow engine, and a
generated flow that is not approved is recorded as blocked with zero requests.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from security_verification.application_model import (
    ApplicationModel,
    application_model_path,
    build_application_model,
    engagement_dir,
)
from security_verification.flow_generation import (
    CandidateFlow,
    GenerationResult,
    execute_candidate_flow,
    generate_candidate_flows,
    plan_flow_execution,
)

FLOW_HISTORY_FILENAME = "business-flow-history.json"
FOLLOW_ON_FILENAME = "follow-on-paths.json"

ENGINE_NAME = "business_flow"
_JWT_MARKERS = ("jwt", "token", "claims", "kid", "alg", "key confusion", "bearer")
_CONFIRMED_SCOPES = frozenset({"reproduced", "confirmed", "verified"})


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _path_of(endpoint: str) -> str:
    text = str(endpoint or "").strip()
    if not text:
        return ""
    from urllib.parse import urlsplit

    if "://" in text:
        parsed = urlsplit(text)
        return (parsed.path or "/").rstrip("/").lower()
    return text.rstrip("/").lower()


def _candidate_step_path(step: dict[str, Any]) -> str:
    path = str((step.get("request") or {}).get("path") or "")
    # Placeholders cannot match an observed endpoint path; replace them with a
    # single example segment so the comparison is structural.
    import re as _re

    return _re.sub(r"\{\{[^}]+\}\}", "1", path).rstrip("/").lower()


def canonical_objective_key(candidate: CandidateFlow | dict[str, Any]) -> str:
    """Stable identity of one generated objective (wording-independent)."""
    flow = candidate.flow if isinstance(candidate, CandidateFlow) else candidate
    objective = (
        candidate.objective_id
        if isinstance(candidate, CandidateFlow)
        else str(flow.get("tags", ["", "", ""])[2] if flow.get("tags") else "")
    )
    steps = flow.get("steps") or []
    descriptor: list[str] = [str(objective or "")]
    for step in steps:
        request = step.get("request") or {}
        descriptor.append(
            f"{str(request.get('method') or '').upper()} {request.get('path') or ''}"
        )
        rule = step.get("rule") or {}
        if rule.get("kind"):
            descriptor.append(str(rule["kind"]))
    blob = json.dumps(descriptor, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def evidence_signature(candidate: CandidateFlow) -> str:
    """Signature of the model evidence a candidate was derived from.

    A changed signature is a material change: the objective may be
    reconsidered even if it was already investigated.
    """
    payload = {
        "sources": candidate.source_operations,
        "tags": sorted(candidate.tags),
        "rationale": candidate.rationale,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]


# ── persisted history and follow-on paths ────────────────────────────────


def flow_history_path(engagement_id: str) -> Path:
    return engagement_dir(engagement_id) / FLOW_HISTORY_FILENAME


def load_flow_history(engagement_id: str) -> list[dict[str, Any]]:
    path = flow_history_path(engagement_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def record_flow_history(engagement_id: str, entry: dict[str, Any]) -> None:
    entries = load_flow_history(engagement_id)
    entries.append({**entry, "recorded_at": _now_iso()})
    path = flow_history_path(engagement_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(entries[-200:], indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def follow_on_paths_path(engagement_id: str) -> Path:
    return engagement_dir(engagement_id) / FOLLOW_ON_FILENAME


def load_follow_on_paths(engagement_id: str) -> list[dict[str, Any]]:
    path = follow_on_paths_path(engagement_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def record_follow_on_paths(engagement_id: str, paths: list[dict[str, Any]]) -> None:
    if not paths:
        return
    existing = load_follow_on_paths(engagement_id)
    seen = {str(item.get("id") or "") for item in existing}
    merged = existing + [item for item in paths if str(item.get("id") or "") not in seen]
    path = follow_on_paths_path(engagement_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(merged[-100:], indent=2, sort_keys=True) + "\n", encoding="utf-8")


# ── planner decision ─────────────────────────────────────────────────────


@dataclass
class BusinessFlowDecision:
    considered: bool
    selected: bool
    engine: str
    reason: str
    candidates: list[CandidateFlow] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    model_summary: dict[str, Any] = field(default_factory=dict)
    decision_fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "considered": self.considered,
            "selected": self.selected,
            "engine": self.engine,
            "reason": self.reason,
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "skipped": list(self.skipped),
            "model_summary": self.model_summary,
            "decision_fingerprint": self.decision_fingerprint,
        }


class BusinessFlowPlanner:
    """Decides whether a business-flow investigation is justified right now."""

    def __init__(
        self,
        engagement_id: str,
        target: str,
        *,
        max_flows_per_run: int = 2,
        history: list[dict[str, Any]] | None = None,
    ) -> None:
        self.engagement_id = str(engagement_id or "")
        self.target = str(target or "")
        self.max_flows_per_run = max(int(max_flows_per_run), 1)
        self.history = list(history if history is not None else load_flow_history(self.engagement_id))

    def _completed_signatures(self) -> dict[str, set[str]]:
        completed: dict[str, set[str]] = {}
        for entry in self.history:
            status = str(entry.get("status") or "").lower()
            # A verified or conclusively-missed objective is not repeated with
            # the same evidence. Blocked/inconclusive runs may be retried once
            # the operator resolves the blocking condition, so they are not
            # treated as completed.
            if status not in ("verified", "missed", "no_violation"):
                continue
            key = str(entry.get("objective_key") or "")
            if key:
                completed.setdefault(key, set()).add(str(entry.get("evidence_signature") or ""))
        return completed

    def consider(
        self,
        model: ApplicationModel,
        *,
        identities: dict[str, str] | None = None,
        existing_findings: list[dict[str, Any]] | None = None,
        max_candidates: int = 4,
    ) -> BusinessFlowDecision:
        summary = model.planner_summary()
        base = {
            "considered": True,
            "engine": ENGINE_NAME,
            "model_summary": summary,
        }
        if not model.operations:
            return BusinessFlowDecision(
                **base,
                selected=False,
                reason=(
                    "application model has no observed operations; a business-flow "
                    "investigation is not justified yet"
                ),
            )
        if not identities:
            return BusinessFlowDecision(
                **base,
                selected=False,
                reason=(
                    "no authenticated identity could be resolved for the engagement; "
                    "generated flows require real actor contexts"
                ),
            )
        generation: GenerationResult = generate_candidate_flows(
            model, identities=identities, max_candidates=max_candidates
        )
        if not generation.candidates:
            return BusinessFlowDecision(
                **base,
                selected=False,
                reason=(
                    "no flow-capable multi-step operation is supported by the current "
                    "evidence: " + json.dumps(generation.rejected[:3], default=str)[:300]
                ),
                skipped=list(generation.rejected),
            )
        completed = self._completed_signatures()
        invalid_paths = {
            _path_of(state.endpoint)
            for state in model.endpoint_states.values()
            if not state.valid
        }
        invalid_paths.discard("")
        selected: list[CandidateFlow] = []
        skipped: list[dict[str, Any]] = []
        for candidate in generation.candidates:
            key = canonical_objective_key(candidate)
            signature = evidence_signature(candidate)
            prior = completed.get(key) or set()
            if prior and signature in prior:
                skipped.append(
                    {
                        "flow_id": candidate.flow.get("id", ""),
                        "objective_id": candidate.objective_id,
                        "reason": (
                            "objective already investigated with the same evidence; "
                            "not repeated without a material change"
                        ),
                    }
                )
                continue
            if invalid_paths and any(
                _candidate_step_path(step) in invalid_paths
                for step in candidate.flow.get("steps") or ()
            ):
                skipped.append(
                    {
                        "flow_id": candidate.flow.get("id", ""),
                        "objective_id": candidate.objective_id,
                        "reason": (
                            "endpoint is invalidated in the application model; the "
                            "planner revisits the model instead of re-issuing the flow"
                        ),
                    }
                )
                continue
            if len(selected) >= self.max_flows_per_run:
                skipped.append(
                    {
                        "flow_id": candidate.flow.get("id", ""),
                        "objective_id": candidate.objective_id,
                        "reason": (
                            f"per-run flow budget ({self.max_flows_per_run}) reached; "
                            "deferred instead of dispatched"
                        ),
                    }
                )
                continue
            selected.append(candidate)
        if not selected:
            reason = "no candidate flow survived evidence and budget checks"
            if skipped:
                reason += ": " + str(skipped[0].get("reason") or "")[:200]
            return BusinessFlowDecision(
                **base,
                selected=False,
                reason=reason,
                skipped=skipped,
            )
        fingerprint = hashlib.sha256(
            ",".join(sorted(str(c.flow.get("id")) for c in selected)).encode("utf-8")
        ).hexdigest()[:16]
        reason = (
            f"application model has {summary['counts']['operations']} operations and "
            f"{summary['counts']['dependencies']} dependencies; "
            f"{len(selected)} flow candidate(s) justified by observed operations: "
            + ", ".join(
                f"{c.objective_id}({c.flow.get('id')})" for c in selected
            )
        )
        return BusinessFlowDecision(
            **base,
            selected=True,
            reason=reason,
            candidates=selected,
            skipped=skipped,
            decision_fingerprint=fingerprint,
        )


# ── execution entry point used by the normal assessment ──────────────────


def _resolve_identities(engagement_id: str) -> dict[str, str]:
    """Role → identity mapping from the engagement's authenticated sessions."""
    if not engagement_id:
        return {}
    try:
        from agent.auth_sessions import get_engagement_sessions

        store = get_engagement_sessions(engagement_id)
        names = list(store.identities(engagement_id))
    except Exception:  # noqa: BLE001 - no session store means no generated flows
        return {}
    roles: dict[str, str] = {}
    labels = ("primary", "secondary", "tertiary")
    for index, identity in enumerate(names[: len(labels)]):
        roles[labels[index]] = str(identity)
    return roles


def _flow_findings_from_result(
    candidate: CandidateFlow, result: dict[str, Any], verdict: dict[str, Any]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for raw in result.get("findings") or []:
        if not isinstance(raw, dict):
            continue
        finding = dict(raw)
        finding.setdefault("type", "BUSINESS_FLOW_ABUSE")
        finding["source_agent"] = ENGINE_NAME
        finding["source_tool"] = "business_flow_engine"
        finding["flow_id"] = candidate.flow.get("id", "")
        finding["objective_id"] = candidate.objective_id
        finding["endpoint"] = finding.get("endpoint") or result.get("target") or ""
        finding["evidence_refs"] = list(
            result.get("evidence_refs") or finding.get("evidence_refs") or ()
        )
        if verdict.get("reproduced") is True:
            finding["verification_status"] = "confirmed"
            finding["proof_status"] = "reproduced"
            finding["verification_contract_id"] = "business-flow-abuse"
            finding["verifier_id"] = "security_verification.flows.verify_flow_result"
            finding.setdefault("verification_result", "reproduced")
        else:
            finding["verification_status"] = "suspected"
        if result.get("evidence_file"):
            finding.setdefault("evidence", {})
            if isinstance(finding["evidence"], dict):
                finding["evidence"]["evidence_file"] = result.get("evidence_file")
                finding["evidence"]["evidence_sha256"] = result.get("evidence_sha256")
        findings.append(finding)
    return findings


def investigate_business_flows(
    *,
    engagement_id: str,
    target: str,
    recon: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    identities: dict[str, str] | None = None,
    object_map: Any = None,
    guard: Any = None,
    runner: Any = None,
    telemetry: Any = None,
    lab_targets: list[str] | None = None,
    max_flows: int = 2,
    identity_headers: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Run the planner → generation → validation → approval → execution chain.

    Returns ``{"decision", "findings", "flows", "model_summary"}``. Nothing is
    executed without a recorded approval; blocked flows are visible in the
    decision and telemetry with zero requests made.
    """
    events = telemetry

    def emit(event: str, **fields: Any) -> None:
        if events is None:
            return
        try:
            events.record(event, **fields)
        except Exception:  # noqa: BLE001 - telemetry is never fatal
            pass

    model = build_application_model(
        engagement_id,
        target,
        recon=recon,
        object_map=object_map,
        findings=findings,
    )
    model_path = ""
    try:
        model_path = str(model.save())
    except Exception:  # noqa: BLE001 - persistence failure is reported by the caller
        model_path = ""
    summary = model.planner_summary()
    emit(
        "application_model_updated",
        sources=summary.get("sources", []),
        counts=summary.get("counts", {}),
        replan_required=model.replan_required,
        replan_reason=model.replan_reason,
        model_path=model_path,
    )
    if model.replan_required:
        emit(
            "replan_required",
            engine="application_model",
            reason=model.replan_reason,
            targets=list(model.replan_targets[:10]),
        )

    role_identities = (
        dict(identities) if identities is not None else _resolve_identities(engagement_id)
    )
    planner = BusinessFlowPlanner(
        engagement_id,
        target,
        max_flows_per_run=max_flows,
    )
    decision = planner.consider(
        model,
        identities=role_identities,
        existing_findings=findings,
    )
    emit(
        "planner_decision",
        engine=ENGINE_NAME,
        considered=decision.considered,
        selected=decision.selected,
        reason=decision.reason,
        candidates=[
            {
                "flow_id": candidate.flow.get("id", ""),
                "objective_id": candidate.objective_id,
                "source_operations": candidate.source_operations,
            }
            for candidate in decision.candidates
        ],
        skipped=decision.skipped[:5],
        model_counts=summary.get("counts", {}),
        model_replan_required=model.replan_required,
        decision_fingerprint=decision.decision_fingerprint,
    )
    emit(
        "business_flow_engine_selected" if decision.selected else "business_flow_not_selected",
        reason=decision.reason,
        candidates=len(decision.candidates),
    )

    executed_flows: list[dict[str, Any]] = []
    emitted_findings: list[dict[str, Any]] = []
    if not decision.selected:
        return {
            "decision": decision.to_dict(),
            "findings": [],
            "flows": [],
            "model_summary": summary,
        }

    for candidate in decision.candidates:
        flow = candidate.flow
        flow_id = str(flow.get("id") or "")
        objective_key = canonical_objective_key(candidate)
        signature = evidence_signature(candidate)
        emit(
            "flow_generated",
            flow_id=flow_id,
            objective_id=candidate.objective_id,
            source_operations=candidate.source_operations,
            rationale=candidate.rationale,
            tags=candidate.tags,
            engine=ENGINE_NAME,
        )
        plan = plan_flow_execution(
            candidate,
            target=target,
            engagement_id=engagement_id,
            identities=identity_headers or {},
            guard=guard,
            runner=runner,
        )
        emit(
            "flow_validated",
            flow_id=flow_id,
            objective_id=candidate.objective_id,
            validated=bool(plan.get("validated")),
            scope_target=plan.get("target", ""),
            requires_approval=bool(plan.get("requires_approval")),
            approval_satisfied=bool(plan.get("approval_satisfied")),
            identities_resolved=bool(plan.get("identities_resolved")),
            allowed=bool(plan.get("allowed")),
            blocked_reason=plan.get("blocked_reason", ""),
        )
        if not plan.get("allowed"):
            emit(
                "flow_blocked",
                flow_id=flow_id,
                objective_id=candidate.objective_id,
                reason=plan.get("blocked_reason", ""),
                requires_approval=bool(plan.get("requires_approval")),
            )
            record_flow_history(
                engagement_id,
                {
                    "flow_id": flow_id,
                    "objective_id": candidate.objective_id,
                    "objective_key": objective_key,
                    "evidence_signature": signature,
                    "status": "blocked",
                    "reason": plan.get("blocked_reason", ""),
                },
            )
            executed_flows.append(
                {
                    "flow_id": flow_id,
                    "objective_id": candidate.objective_id,
                    "status": "blocked",
                    "blocked_reason": plan.get("blocked_reason", ""),
                    "requests_made": 0,
                }
            )
            continue
        emit(
            "flow_scheduled",
            flow_id=flow_id,
            objective_id=candidate.objective_id,
            steps=len(flow.get("steps") or []),
            requires_approval=bool(plan.get("requires_approval")),
        )
        import time as _time

        _flow_started = _time.monotonic()
        outcome = execute_candidate_flow(
            candidate,
            target=target,
            engagement_id=engagement_id,
            resolved_identities=identity_headers or {},
            guard=guard,
            runner=runner,
            lab_targets=lab_targets,
        )
        _flow_duration_ms = int((_time.monotonic() - _flow_started) * 1000)
        result = outcome.get("flow_result") or {}
        verdict = outcome.get("verdict") or {}
        reproduced = verdict.get("reproduced") is True
        emit(
            "flow_execution_completed",
            flow_id=flow_id,
            objective_id=candidate.objective_id,
            execution_id=f"flow:{flow_id}",
            executed=bool(outcome.get("executed")),
            executed_steps=outcome.get("executed_steps", 0),
            requests_made=outcome.get("requests_made", 0),
            duration_ms=_flow_duration_ms,
            evidence_file=outcome.get("evidence_file", ""),
            evidence_sha256=outcome.get("evidence_sha256", ""),
            evidence_refs=outcome.get("evidence_refs", []),
            blocked_reason=outcome.get("blocked_reason", ""),
        )
        if outcome.get("executed") and (outcome.get("evidence_refs") or outcome.get("evidence_file")):
            emit(
                "evidence_captured",
                flow_id=flow_id,
                execution_id=f"flow:{flow_id}",
                evidence_refs=outcome.get("evidence_refs", []),
                evidence_file=outcome.get("evidence_file", ""),
                evidence_sha256=outcome.get("evidence_sha256", ""),
            )
        if reproduced:
            emit(
                "verification_recorded",
                flow_id=flow_id,
                execution_id=f"flow:{flow_id}",
                objective_id=candidate.objective_id,
                result="reproduced",
                proof_status="reproduced",
                verification_contract_id="business-flow-abuse",
                verifier_id="security_verification.flows.verify_flow_result",
                evidence_refs=outcome.get("evidence_refs", []),
                title=str((outcome.get("findings") or [{}])[0].get("title") or ""),
                duration_ms=0,
            )
        else:
            emit(
                "verification_recorded",
                flow_id=flow_id,
                execution_id=f"flow:{flow_id}",
                objective_id=candidate.objective_id,
                result=(
                    "inconclusive" if verdict.get("inconclusive") else "not_reproduced"
                ),
                proof_status=(
                    "inconclusive" if verdict.get("inconclusive") else "not_reproduced"
                ),
                verification_contract_id="business-flow-abuse",
                verifier_id="security_verification.flows.verify_flow_result",
                evidence_refs=outcome.get("evidence_refs", []),
                reason=str(verdict.get("reason") or "")[:300],
            )
        status = (
            "verified"
            if reproduced
            else ("inconclusive" if verdict.get("inconclusive") else "missed")
        )
        if not outcome.get("executed"):
            status = "blocked"
        record_flow_history(
            engagement_id,
            {
                "flow_id": flow_id,
                "objective_id": candidate.objective_id,
                "objective_key": objective_key,
                "evidence_signature": signature,
                "status": status,
                "verdict": verdict,
                "evidence_file": outcome.get("evidence_file", ""),
                "requests_made": outcome.get("requests_made", 0),
            },
        )
        flow_findings = _flow_findings_from_result(candidate, result, verdict)
        emitted_findings.extend(flow_findings)
        executed_flows.append(
            {
                "flow_id": flow_id,
                "objective_id": candidate.objective_id,
                "status": status,
                "verdict": verdict,
                "requests_made": outcome.get("requests_made", 0),
                "evidence_file": outcome.get("evidence_file", ""),
                "evidence_sha256": outcome.get("evidence_sha256", ""),
                "findings": len(flow_findings),
            }
        )
    return {
        "decision": decision.to_dict(),
        "findings": emitted_findings,
        "flows": executed_flows,
        "model_summary": summary,
        "model_path": model_path,
    }


# ── verified-weakness follow-on investigation paths ──────────────────────


def _finding_is_verified(finding: dict[str, Any]) -> bool:
    if finding.get("_verified") is True:
        return True
    for key in ("proof_status", "verification_status", "verification_result"):
        if str(finding.get(key) or "").lower() in _CONFIRMED_SCOPES:
            return True
    verification = finding.get("verification")
    if isinstance(verification, dict) and (
        verification.get("verified") is True
        or str(verification.get("status") or "").lower() in _CONFIRMED_SCOPES
    ):
        return True
    return bool(str(finding.get("verification_result_id") or "").strip())


def _finding_looks_like_jwt(finding: dict[str, Any]) -> bool:
    haystack = " ".join(
        str(finding.get(key) or "")
        for key in ("title", "type", "category", "description", "endpoint", "verification_contract")
    ).lower()
    if any(marker in haystack for marker in _JWT_MARKERS):
        return True
    contract = str(finding.get("verification_contract_id") or finding.get("contract_id") or "").lower()
    return "jwt" in contract


def derive_follow_on_paths(
    findings: list[dict[str, Any]],
    *,
    engagement_id: str,
) -> list[dict[str, Any]]:
    """Turn a *verified* JWT weakness into concrete follow-on investigation paths.

    Only verified findings qualify. A suspicion that has not passed verification
    produces no follow-on path, and every path records the source finding and
    its evidence so the planner decision is traceable.
    """
    paths: list[dict[str, Any]] = []
    for finding in findings or ():
        if not isinstance(finding, dict) or not _finding_is_verified(finding):
            continue
        if not _finding_looks_like_jwt(finding):
            continue
        finding_ref = str(
            finding.get("finding_id")
            or finding.get("id")
            or finding.get("verification_result_id")
            or finding.get("title")
            or ""
        )
        evidence_refs = [
            str(ref) for ref in (finding.get("evidence_refs") or ()) if str(ref).strip()
        ]
        endpoint = str(finding.get("endpoint") or finding.get("url") or "")
        seed = hashlib.sha256(
            json.dumps([engagement_id, finding_ref, endpoint], sort_keys=True).encode(
                "utf-8"
            )
        ).hexdigest()[:10]
        templates = (
            (
                "identity-context",
                "Investigate the identity context of the verified JWT weakness: "
                "which actor/claims the forged or confused token represents and what "
                "the application authorizes for that context.",
            ),
            (
                "authorization-assumptions",
                "Test the authorization assumptions that trusted the affected JWT "
                "claims: role, subject and scope checks on the same routes and on "
                "related administrative or payment operations.",
            ),
            (
                "session-and-claims",
                "Test session and claim lifecycle behaviour around the verified JWT "
                "weakness: claim tampering, key/version selection and replay after "
                "the token should have been invalidated.",
            ),
            (
                "accessible-resources",
                "Enumerate resources reachable with the affected identity context and "
                "check object ownership boundaries on those resources.",
            ),
        )
        for suffix, objective in templates:
            path_id = f"followon-{seed}-{suffix}"
            paths.append(
                {
                    "id": path_id,
                    "objective": objective,
                    "engine": "follow_on_investigation",
                    "source_finding": finding_ref,
                    "endpoint": endpoint,
                    "evidence_refs": evidence_refs[:10],
                    "reason": (
                        "a JWT weakness was verified; follow-on paths explore its "
                        "identity, authorization, session and resource consequences"
                    ),
                    "status": "proposed",
                    "created_at": _now_iso(),
                }
            )
    return paths


def record_verified_follow_on_paths(
    engagement_id: str,
    findings: list[dict[str, Any]],
    *,
    telemetry: Any = None,
) -> list[dict[str, Any]]:
    """Derive, persist and record follow-on paths from verified JWT findings."""
    paths = derive_follow_on_paths(findings, engagement_id=engagement_id)
    if not paths:
        return []
    record_follow_on_paths(engagement_id, paths)
    if telemetry is not None:
        try:
            telemetry.record(
                "planner_decision",
                engine="follow_on_investigation",
                considered=True,
                selected=True,
                reason=(
                    "a verified JWT weakness justifies follow-on investigation paths"
                ),
                paths=[
                    {
                        "id": path["id"],
                        "objective": path["objective"][:200],
                        "source_finding": path["source_finding"],
                    }
                    for path in paths[:8]
                ],
                source_finding=paths[0]["source_finding"],
            )
            for path in paths[:8]:
                telemetry.record(
                    "follow_on_path_proposed",
                    path_id=path["id"],
                    objective=path["objective"][:300],
                    source_finding=path["source_finding"],
                    evidence_refs=path["evidence_refs"],
                    engine="follow_on_investigation",
                )
        except Exception:  # noqa: BLE001 - telemetry never breaks verification
            pass
    return paths


def application_model_summary(engagement_id: str, target: str = "") -> dict[str, Any]:
    """Bounded model summary for planner contexts (empty when no model exists)."""
    model = ApplicationModel.load(engagement_id)
    if model is None:
        return {}
    return model.planner_summary()


__all__ = [
    "BusinessFlowDecision",
    "BusinessFlowPlanner",
    "ENGINE_NAME",
    "application_model_path",
    "application_model_summary",
    "canonical_objective_key",
    "derive_follow_on_paths",
    "evidence_signature",
    "investigate_business_flows",
    "load_follow_on_paths",
    "load_flow_history",
    "record_follow_on_paths",
    "record_verified_follow_on_paths",
]
