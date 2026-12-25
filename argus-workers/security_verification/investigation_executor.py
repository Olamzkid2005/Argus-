"""Governed execution of investigation strategies from the coverage registry.

Every HTTP request issued by a strategy goes through:

1. the engagement scope guard (``guard.authorize``);
2. the shared per-host target governor (``PER_HOST_LIMITER.acquire`` +
   ``classify_response``, honouring ``Retry-After`` and 429 backpressure);
3. a per-strategy request budget.

Existing business-flow templates are executed through the existing flow DSL
engine (``flows.run_flow``), which already applies its own scope, approval,
governor, caps and evidence persistence. Verifier-backed strategies call the
existing verification modules with a governed client or, for source items,
the existing static proof verifiers.

Findings are attached through ``tools.run_engagement.attach_run`` so that
finding ids come from the persisted SQLite store and the raw evidence file is
inside ``data_dir/evidence/<engagement_id>/``. A per-item strategy evidence
file, a file-backed verification ledger shared with the planner, and a
regression-matrix-compatible record are written for every execution.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from security_verification.common import (
    Verdict,
    build_guard,
    redact_json_payload,
)
from security_verification.coverage_checks import RUNNERS, CheckOutcome
from security_verification.investigation_registry import (
    FLOW_TEMPLATE_ROOT,
    InvestigationStrategy,
    all_strategies,
    get_strategy,
)

DEFAULT_STRATEGY_BUDGET = 64
HISTORY_FILE = "coverage-verification-ledger.json"
SKIP_HISTORY_FILE = "business-flow-history.json"


class RequestBudgetExceeded(RuntimeError):
    """Raised when one strategy reaches its bounded request budget."""


@dataclass
class InvestigationContext:
    target: str
    engagement_id: str
    operator: str | None = None
    guard: Any = None
    identities: dict[str, Any] = field(default_factory=dict)
    source_repo: str | None = None
    source_allowed_roots: list[str] = field(default_factory=list)
    data_dir: Path | None = None
    finding_repo: Any = None
    request_count: int = 0
    _strategy_limit: int | None = None
    _lab_approved: bool = False
    _source_scan_cache: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.guard is None:
            self.guard = build_guard(
                engagement_id=self.engagement_id,
                allowed_targets=[self.target],
            )
        if self.data_dir is None:
            from tools import run_engagement

            self.data_dir = run_engagement.data_dir()
        self.data_dir = Path(self.data_dir)

    @property
    def evidence_root(self) -> Path:
        root = self.data_dir / "evidence" / self.engagement_id
        root.mkdir(parents=True, exist_ok=True)
        return root

    @property
    def ledger_path(self) -> Path:
        path = self.evidence_root / HISTORY_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def flow_dir(self) -> Path:
        path = self.evidence_root / "flows"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def url(self, path: str) -> str:
        text = str(path or "")
        if text.startswith(("http://", "https://")):
            return text
        return self.target.rstrip("/") + (text if text.startswith("/") else "/" + text)

    def headers(self, role: str) -> dict[str, str]:
        entry = self.identities.get(role)
        if isinstance(entry, dict):
            headers = entry.get("headers")
            if isinstance(headers, dict):
                return {str(key): str(value) for key, value in headers.items()}
            # Accept a direct role -> headers mapping as well.
            string_values = {
                str(key): str(value)
                for key, value in entry.items()
                if isinstance(value, str) and key.lower() in {"authorization", "x-user", "x-api-key", "x-role"}
            }
            if string_values:
                return string_values
        return {}

    def flow_identity_headers(self, flow: dict[str, Any]) -> dict[str, dict[str, str]]:
        resolved: dict[str, dict[str, str]] = {}
        for role in flow.get("identities") or {}:
            resolved[str(role)] = self.headers(str(role))
        return resolved

    def add_requests(self, count: int) -> None:
        self.request_count += max(0, int(count or 0))

    def begin_strategy(self, budget: int) -> int:
        effective = int(budget) if int(budget or 0) > 0 else DEFAULT_STRATEGY_BUDGET
        self._strategy_limit = self.request_count + effective
        return effective

    def session(
        self,
        role: str = "anonymous",
        *,
        headers: dict[str, str] | None = None,
    ) -> GovernedSession:
        return GovernedSession(self, role=role, extra_headers=headers)

    def request(
        self,
        role: str,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 8.0,
        **kwargs: Any,
    ) -> requests.Response:
        session = self.session(role)
        return session.request(
            method.upper(),
            self.url(path),
            headers=headers or None,
            timeout=timeout,
            allow_redirects=kwargs.pop("allow_redirects", False),
            **kwargs,
        )

    def login_session(
        self,
        email: str,
        extra: dict[str, Any] | None = None,
    ) -> GovernedSession:
        session = self.session("anonymous")
        payload: dict[str, Any] = {"email": email}
        if extra:
            payload.update(extra)
        resp = session.request(
            "POST",
            self.url("/login"),
            json=payload,
            timeout=8,
            allow_redirects=False,
        )
        session.last_login_response = resp
        if resp.status_code >= 400:
            raise RuntimeError(f"login failed for {email} with {resp.status_code}")
        return session


class GovernedSession(requests.Session):
    """Requests session that enforces scope, governor, and budget per call."""

    def __init__(
        self,
        ctx: InvestigationContext,
        *,
        role: str = "anonymous",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__()
        self._ctx = ctx
        self.role = role
        self.headers.clear()
        self.headers.update({"Accept": "application/json, text/html;q=0.9, */*;q=0.8"})
        self.headers.update(ctx.headers(role))
        if extra_headers:
            self.headers.update({str(k): str(v) for k, v in extra_headers.items()})
        self.last_login_response: requests.Response | None = None

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        *,
        timeout: float = 8.0,
        allow_redirects: bool = False,
        **kwargs: Any,
    ) -> requests.Response:
        ctx = self._ctx
        ctx.guard.authorize(url)
        limit = ctx._strategy_limit
        if limit is not None and ctx.request_count >= limit:
            raise RequestBudgetExceeded(
                f"strategy request budget reached ({limit} requests)"
            )
        parts = urlsplit(url)
        host = parts.hostname
        route = parts.path or None
        from runtime.rate_limiter import PER_HOST_LIMITER, extract_host

        governed_host = extract_host(url) or host
        if governed_host:
            PER_HOST_LIMITER.acquire(governed_host, route=route)
        ctx.request_count += 1
        try:
            response = super().request(
                method.upper(),
                url,
                timeout=timeout,
                allow_redirects=allow_redirects,
                **kwargs,
            )
        except requests.RequestException as exc:
            try:
                PER_HOST_LIMITER.classify_response(
                    governed_host,
                    status_code=None,
                    route=route,
                    error=str(exc),
                    timed_out=isinstance(exc, requests.Timeout),
                    engagement_id=ctx.engagement_id,
                )
            except Exception:  # noqa: BLE001 - governor classification is best effort
                pass
            raise
        try:
            retry_after: float | None = None
            header = response.headers.get("Retry-After") if response.headers else None
            if header:
                try:
                    retry_after = float(str(header).strip())
                except (TypeError, ValueError):
                    retry_after = None
            PER_HOST_LIMITER.classify_response(
                governed_host,
                status_code=getattr(response, "status_code", None),
                route=route,
                retry_after=retry_after,
                engagement_id=ctx.engagement_id,
            )
        except Exception:  # noqa: BLE001 - classification must not break execution
            pass
        return response


# ── Helpers ─────────────────────────────────────────────────────────────


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _safe_json_text(payload: Any) -> str:
    return json.dumps(redact_json_payload(payload), indent=2, sort_keys=True, default=str)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _copy_into_root(source: Path, target_dir: Path) -> Path | None:
    if not source.is_file():
        return None
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / source.name
    if source.resolve() != target.resolve():
        import shutil

        shutil.copy2(source, target)
    return target


def _load_ledger(ctx: InvestigationContext) -> dict[str, Any]:
    path = ctx.ledger_path
    if not path.is_file():
        return {"engagement_id": ctx.engagement_id, "items": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("items"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"engagement_id": ctx.engagement_id, "items": {}}


def _save_ledger(ctx: InvestigationContext, ledger: dict[str, Any]) -> None:
    ctx.ledger_path.write_text(
        json.dumps(ledger, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )


def _strategy_approval_ok(ctx: InvestigationContext, strategy: InvestigationStrategy) -> bool:
    requirement = strategy.approval_requirements
    if requirement == "none":
        return True
    if requirement == "source_authorization":
        return bool(ctx.source_repo)
    return bool((ctx.operator or "").strip())


def _approval_reason(strategy: InvestigationStrategy, ctx: InvestigationContext) -> str:
    if strategy.approval_requirements == "source_authorization":
        return "source authorization (--source-repo / allowed root) is required"
    return (
        f"{strategy.approval_requirements} requires an explicit --operator approval; "
        "no HTTP request was sent"
    )


def _ensure_lab_approval(ctx: InvestigationContext) -> None:
    if ctx._lab_approved:
        return
    from security_verification import flows

    if ctx.operator:
        try:
            flows.approve_lab_target(
                ctx.engagement_id,
                ctx.target,
                approved_by=ctx.operator,
                reason="authorized local VulnBank coverage lab target",
            )
        except Exception:  # noqa: BLE001 - recorded flow approval error blocks flow itself
            pass
    ctx._lab_approved = True


def _flow_request_total(results: list[dict[str, Any]]) -> int:
    return sum(int(item.get("requests_made") or 0) for item in results)


def _negative_from_flow(result: dict[str, Any]) -> dict[str, Any]:
    control = result.get("control_run") if isinstance(result.get("control_run"), dict) else {}
    executed = bool(control.get("executed"))
    readable = bool(control.get("baseline_readable"))
    steps = control.get("steps") if isinstance(control.get("steps"), list) else []
    passed = executed and readable
    return {
        "status": "passed" if passed else "not_executed",
        "kind": "business-flow-contract-baseline",
        "executed": executed,
        "baseline_readable": readable,
        "quick_control": bool(result.get("quick_control") or result.get("baseline") or steps),
        "reason": (
            "legacy business-flow contract control run executed with readable baseline"
            if passed
            else "flow control run did not complete or baseline was not readable"
        ),
        "evidence": {
            "control_kind": control.get("kind"),
            "step_count": len(steps),
            "baseline_readable": readable,
        },
    }


def _run_flow_strategy(
    ctx: InvestigationContext, strategy: InvestigationStrategy
) -> CheckOutcome:
    from security_verification import flows

    _ensure_lab_approval(ctx)
    results: list[dict[str, Any]] = []
    verdicts: list[Verdict] = []
    errors: list[str] = []
    blocked_reasons: list[str] = []
    tool_ids: list[str] = []
    for template in strategy.flow_templates:
        path = FLOW_TEMPLATE_ROOT / "banking" / template
        try:
            flow = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(f"{template}: unreadable template: {exc}")
            continue
        try:
            flows.validate_flow(flow)
        except Exception as exc:  # noqa: BLE001 - validation failure is reported
            errors.append(f"{template}: validation failed: {exc}")
            continue
        try:
            flows.approve_flow(
                ctx.engagement_id,
                flow,
                approved_by=ctx.operator or "",
                target=ctx.target,
                reason="authorized VulnBank coverage strategy flow",
                flow=flow,
            )
        except Exception as exc:  # noqa: BLE001
            blocked_reasons.append(f"{template}: approval failed: {exc}")
            continue
        try:
            result = flows.run_flow(
                flow,
                target=ctx.target,
                identities=ctx.flow_identity_headers(flow),
                guard=ctx.guard,
                engagement_id=ctx.engagement_id,
                persist_evidence=True,
                evidence_dir=ctx.flow_dir,
            )
        except Exception as exc:  # noqa: BLE001 - execution failure is reported
            blocked_reasons.append(f"{template}: execution raised {type(exc).__name__}: {exc}")
            continue
        results.append(result)
        verdicts.append(flows.verify_flow_result(result))
        tool_ids.append(f"flow:{flow.get('id') or template}")
        if result.get("blocked_reason"):
            blocked_reasons.append(str(result["blocked_reason"]))
        ctx.add_requests(int(result.get("requests_made") or 0))
    reproduced_verdicts = [item for item in verdicts if item.reproduced is True]
    if reproduced_verdicts:
        primary = reproduced_verdicts[0]
        findings: list[dict[str, Any]] = []
        refs: list[str] = []
        controls: list[str] = []
        for verdict in reproduced_verdicts:
            findings.extend(verdict.findings)
            refs.extend(verdict.evidence_refs)
            controls.extend(verdict.control_refs)
        merged = Verdict(
            reproduced=True,
            completed=True,
            reason=primary.reason,
            evidence={
                "flows": [
                    {
                        "flow_id": result.get("flow_id"),
                        "regression_item_id": result.get("regression_item_id"),
                        "requests_made": result.get("requests_made"),
                        "evidence_file": result.get("evidence_file"),
                        "evidence_sha256": result.get("evidence_sha256"),
                        "control_run": result.get("control_run"),
                        "findings": result.get("findings"),
                    }
                    for result in results
                ]
            },
            evidence_refs=list(dict.fromkeys(refs)),
            control_refs=list(dict.fromkeys(controls + ["control-run", "state-readback"])),
            findings=findings,
        )
    elif any(verdict.reproduced is None and not verdict.blocked for verdict in verdicts):
        merged = Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason=next(
                (item.reason for item in verdicts if item.inconclusive),
                "flow verification was inconclusive",
            ),
            evidence={"flows": [{"flow_id": r.get("flow_id")} for r in results]},
        )
    elif results and not any(verdict.reproduced for verdict in verdicts):
        merged = Verdict(
            reproduced=False,
            completed=True,
            reason=verdicts[0].reason if verdicts else "no forbidden transition observed",
            evidence={"flows": [{"flow_id": r.get("flow_id")} for r in results]},
            control_refs=["control-run", "state-readback"],
        )
    else:
        merged = Verdict(
            reproduced=None,
            completed=bool(results),
            blocked=True,
            reason="; ".join(blocked_reasons or errors) or "flow blocked before execution",
            evidence={"errors": errors, "blocked_reasons": blocked_reasons},
        )
    if results:
        neg = _negative_from_flow(results[0])
    else:
        neg = {
            "status": "not_executed",
            "kind": "business-flow-contract-baseline",
            "reason": "flow did not execute; negative control not run",
        }
    flow_records: list[dict[str, Any]] = []
    for result in results:
        verdict = flows.verify_flow_result(result)
        record = flows.flow_result_to_regression_record(result)
        verdict_refs = list(result.get("evidence_refs") or [])
        evidence_file = str(result.get("evidence_file") or "")
        evidence_hashes: list[dict[str, str]] = []
        if evidence_file:
            source = Path(evidence_file)
            if source.is_file():
                try:
                    in_root = source.resolve().is_relative_to(ctx.evidence_root.resolve())
                except OSError:
                    in_root = False
                if not in_root:
                    copied = _copy_into_root(source, ctx.flow_dir)
                    if copied is not None:
                        source = copied
                if source.is_file():
                    evidence_hashes.append(
                        {"path": str(source.resolve()), "sha256": _sha256_file(source)}
                    )
        record["evidence_hashes"] = evidence_hashes
        record["controls"] = list(
            dict.fromkeys(
                list(verdict.control_refs or []) + ["control-run", "state-readback"]
            )
        )
        record["finding_refs"] = [
            str(item) for item in (result.get("finding_ids") or []) if str(item).strip()
        ]
        record["request_response_refs"] = {
            "request": json.dumps(
                {"flow": result.get("flow_id"), "requests_made": result.get("requests_made")}
            ),
            "response": json.dumps(
                {
                    "steps": len(result.get("steps") or []),
                    "flow_verdict": verdict.reproduced,
                    "evidence_refs": verdict_refs[:5],
                }
            ),
        }
        flow_records.append(
            {
                "flow_id": result.get("flow_id"),
                "regression_item_id": result.get("regression_item_id"),
                "verdict": verdict.to_dict(),
                "record": record,
                "result_summary": {
                    "flow_id": result.get("flow_id"),
                    "requests_made": result.get("requests_made"),
                    "blocked_reason": result.get("blocked_reason"),
                    "inconclusive": result.get("inconclusive"),
                    "evidence_file": result.get("evidence_file"),
                    "evidence_sha256": result.get("evidence_sha256"),
                    "finding_ids": result.get("finding_ids") or [],
                    "attachment_error": result.get("attachment_error"),
                },
            }
        )
    state_snapshots: list[dict[str, Any]] = []
    for result in results:
        for step in result.get("steps") or []:
            if not isinstance(step, dict):
                continue
            state_snapshots.append(
                {
                    "flow_id": result.get("flow_id"),
                    "step": step.get("step"),
                    "identity": step.get("identity"),
                    "state_before": step.get("state_before"),
                    "state_after": step.get("state_after"),
                    "state_changed": step.get("state_changed"),
                }
            )
    caps: dict[str, Any] = {}
    if results:
        caps.update(dict(results[0].get("limits") or {}))
    return CheckOutcome(
        verdict=merged,
        negative_control=neg,
        tool_ids=tool_ids or ["security_verification.flows"],
        controls=list(merged.control_refs),
        caps=caps,
        state_before_after=state_snapshots or None,
        details={
            "flow_results": flow_records,
            "errors": errors,
            "blocked_reasons": blocked_reasons,
        },
    )


def _finding_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        rows.append(
            {
                "type": str(item.get("type") or "UNKNOWN"),
                "title": str(item.get("title") or ""),
                "severity": str(item.get("severity") or "MEDIUM"),
                "endpoint": str(item.get("endpoint") or ""),
                "confidence": item.get("confidence", 0.8),
                "evidence": evidence,
            }
        )
    return rows


def _strategy_source_tool(strategy: InvestigationStrategy) -> str:
    """Stable source-tool identity for one coverage strategy's finding."""
    return f"coverage:{strategy.strategy_id}"[:80]


def _strategy_control_refs(
    strategy: InvestigationStrategy,
    contract: Any,
    record: dict[str, Any],
) -> list[str]:
    """Turn observed control names into explicit logical control references.

    Only controls the strategy actually observed are cited. Contract-required
    controls are preferred because they are the catalogue's vocabulary; if none
    matched, the observed control names are retained rather than dropped.
    """
    available = [str(item).strip() for item in record.get("controls") or [] if str(item).strip()]
    names: list[str] = []
    if contract is not None:
        for required in contract.required_controls:
            required_text = str(required).strip()
            if required_text not in names and any(
                item.lower() == required_text.lower()
                or item.lower().replace("_", "-") == required_text.lower().replace("_", "-")
                for item in available
            ):
                names.append(required_text)
    if not names:
        names = available
    refs: list[str] = []
    for name in names:
        text = str(name).strip()
        if not text:
            continue
        ref = text if text.lower().startswith("control:") else f"control:{text}"
        if ref not in refs:
            refs.append(ref)
    return refs


def _persist_strategy_verification(
    ctx: InvestigationContext,
    strategy: InvestigationStrategy,
    outcome: CheckOutcome | None,
    record: dict[str, Any],
    *,
    attachment: dict[str, Any],
    source_tool: str,
    evidence_file: Path,
) -> None:
    """Persist the strategy's verification result and update its finding row.

    A coverage result is promoted only when the strategy reproduced the issue,
    the negative control did not fail, the contract exists and is the one the
    strategy actually ran, real HTTP requests were made, and the verification
    row was written first. The finding then references that row, so the report
    gate can resolve the same proof the plan cites.
    """
    if outcome is None:
        return
    finding_ids = [str(item) for item in record.get("finding_refs") or [] if str(item)]
    if not finding_ids:
        return

    from tools.verification.contracts import contract_by_id

    contract = contract_by_id(strategy.verification_contract)
    contract_ran = bool(contract) and (
        contract.verifier_id == strategy.verifier_id
        or contract.verifier_id in (outcome.tool_ids or [])
    )
    requests_made = int(record.get("requests_made") or 0)
    verified = bool(
        record.get("coverage_status") == "verified"
        and outcome.verdict.reproduced is True
        and contract is not None
        and contract_ran
        and requests_made > 0
    )
    proof_status = "reproduced" if verified else "inconclusive"
    if not verified and str(record.get("verifier_result") or "") in {
        "not_reproduced",
        "blocked",
        "unsupported",
        "inconclusive",
    }:
        proof_status = str(record["verifier_result"])

    evidence_refs: list[str] = []
    attachments: list[dict[str, Any]] = []
    for item in record.get("evidence_hashes") or []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "")
        if path and Path(path).is_file() and path not in evidence_refs:
            evidence_refs.append(path)
            attachments.append(
                {
                    "path": path,
                    "type": "strategy_evidence",
                    "hash": str(item.get("sha256") or ""),
                }
            )
    attachment_file = str(attachment.get("evidence_file") or "")
    if attachment_file and Path(attachment_file).is_file() and attachment_file not in evidence_refs:
        evidence_refs.append(attachment_file)
    if not evidence_refs:
        return
    control_refs = _strategy_control_refs(strategy, contract, record)
    timestamp = datetime.now(UTC).isoformat()
    package = {
        "proof_status": proof_status,
        "contract_id": contract.contract_id if contract else "",
        "contract_version": contract.version if contract else "",
        "verifier_id": contract.verifier_id if contract else "",
        "verifier_version": contract.verifier_version if contract else "",
        "verification_timestamp": timestamp,
        "real_http": requests_made > 0,
        "reproduced": outcome.verdict.reproduced,
        "artifacts": attachments,
        "strategy_id": strategy.strategy_id,
        "item_id": strategy.item_id,
        "negative_control_status": record.get("negative_control_status", ""),
    }
    try:
        from database.repositories.verification_repository import (
            VerificationRepository,
        )

        verification_repo = VerificationRepository()
        result_ids: dict[str, str] = {}
        try:
            for finding_id in finding_ids:
                verification_result_id = verification_repo.record(
                    engagement_id=ctx.engagement_id,
                    finding_id=finding_id,
                    target=str(record.get("endpoint") or ctx.target),
                    contract=contract,
                    proof_status=proof_status,
                    reproduced=outcome.verdict.reproduced,
                    supported=outcome.verdict.supported,
                    completed=outcome.verdict.completed,
                    evidence_refs=evidence_refs,
                    control_refs=control_refs,
                    evidence=package,
                    blocked_reason=(
                        str(record.get("reason") or "")
                        if proof_status == "blocked"
                        else ""
                    ),
                    scope_context={
                        "engagement_id": ctx.engagement_id,
                        "allowed_targets": [ctx.target],
                        "mode": "coverage_strategy",
                    },
                    authorization_context={
                        "authorized": record.get("scope_decision") != "denied",
                        "reason": str(record.get("reason") or ""),
                    },
                )
                if not verification_result_id:
                    raise RuntimeError(
                        "verification result was not written for finding "
                        f"{finding_id}"
                    )
                result_ids[finding_id] = str(verification_result_id)
        finally:
            close = getattr(verification_repo, "close", None)
            if callable(close):
                close()
    except Exception as exc:  # noqa: BLE001 - recorded, never concealed
        record["verification_persistence_error"] = f"{type(exc).__name__}: {exc}"
        return
    record["verification_result_id"] = result_ids.get(finding_ids[0]) or next(
        iter(result_ids.values())
    )
    record["verification_result_ids"] = dict(result_ids)
    record["verification_status"] = "verified" if verified else "unverified"
    if not verified:
        return

    updates: list[dict[str, Any]] = []
    updated_findings: list[dict[str, Any]] = []
    for finding in outcome.verdict.findings:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("finding_id") or "")
        if not finding_id:
            continue
        verification_result_id = result_ids.get(finding_id)
        if not verification_result_id:
            continue
        proof = {
            "proof_status": "reproduced",
            "proof_evidence_refs": evidence_refs,
            "proof_control_refs": control_refs,
            "verification_contract_id": contract.contract_id,
            "verification_contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "verification_timestamp": timestamp,
            "real_http": True,
            "verification_result_id": verification_result_id,
            "strategy_evidence_file": str(evidence_file),
            "strategy_evidence_sha256": str(record.get("evidence_hashes", [{}])[0].get("sha256") or "")
            if record.get("evidence_hashes")
            else "",
            "negative_control_status": record.get("negative_control_status", ""),
        }
        evidence = finding.get("evidence")
        evidence = dict(evidence) if isinstance(evidence, dict) else {}
        evidence.update(proof)
        finding.update(
            {
                "record_kind": "finding",
                "id": finding_id,
                "source_tool": source_tool,
                "status": "CONFIRMED",
                "status_authoritative": True,
                "verification_status": "CONFIRMED",
                "verification_result": "reproduced",
                "verification_contract_id": contract.contract_id,
                "verification_contract_version": contract.version,
                "verifier_id": contract.verifier_id,
                "verifier_version": contract.verifier_version,
                "verification_timestamp": timestamp,
                "real_http": True,
                "verification_result_id": verification_result_id,
                "proof_status": "reproduced",
                "proof_evidence_refs": evidence_refs,
                "proof_control_refs": control_refs,
                "evidence": evidence,
            }
        )
        updated_findings.append(finding)
        updates.append(
            {
                "type": str(finding.get("type") or "UNKNOWN"),
                "title": str(finding.get("title") or ""),
                "severity": str(finding.get("severity") or "HIGH"),
                "endpoint": str(finding.get("endpoint") or record.get("endpoint") or ctx.target),
                "confidence": finding.get("confidence", 0.8),
                "source_tool": source_tool,
                "status": "CONFIRMED",
                "status_authoritative": True,
                "evidence": evidence,
            }
        )
    if not updates:
        return
    try:
        repo = getattr(ctx, "finding_repo", None)
        owned_repo = None
        if repo is None:
            from database.sqlite_backend import SQLiteFindingRepo
            from tools import run_engagement

            owned_repo = SQLiteFindingRepo(str(run_engagement.default_db_path()))
            repo = owned_repo
        try:
            repo.batch_create_or_update_findings(ctx.engagement_id, updates)
        finally:
            if owned_repo is not None:
                owned_repo.close()
    except Exception as exc:  # noqa: BLE001 - recorded, never concealed
        record["finding_update_error"] = f"{type(exc).__name__}: {exc}"
        return
    # Keep the plan's finding ids aligned with the rows just updated.
    for finding, update in zip(updated_findings, updates, strict=False):
        saved_id = str(update.get("id") or update.get("_saved_id") or "")
        if saved_id:
            finding["finding_id"] = saved_id
            finding["id"] = saved_id


def _create_evidence_file(ctx: InvestigationContext, filename: str, payload: dict[str, Any]) -> tuple[Path, str]:
    target = ctx.evidence_root / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    text = _safe_json_text(payload)
    target.write_text(text, encoding="utf-8")
    return target, _sha256_file(target)


def _record_for_verifier(
    ctx: InvestigationContext,
    strategy: InvestigationStrategy,
    outcome: CheckOutcome | None,
    *,
    blocked_reason: str = "",
    scope_decision: str = "allowed",
    executed: bool,
) -> dict[str, Any]:
    if outcome is None:
        return {
            "item_id": strategy.item_id,
            "engagement_id": ctx.engagement_id,
            "tool_execution_id": f"strategy:{strategy.strategy_id}",
            "endpoint": ctx.url(strategy.endpoint_hints[0]) if strategy.endpoint_hints else ctx.target,
            "identity": ",".join(strategy.required_identities) or "none",
            "scope_decision": scope_decision,
            "executed": executed,
            "executed_at": _now_iso(),
            "request_response_refs": {
                "request": f"strategy-request:{strategy.strategy_id}",
                "response": f"strategy-response:{strategy.strategy_id}",
            },
            "verification_contract": strategy.verification_contract,
            "verifier_result": "blocked",
            "verifier": strategy.verifier_id,
            "controls": [],
            "finding_refs": [],
            "evidence_hashes": [],
            "finding_detected": False,
            "inconclusive": False,
            "reason": blocked_reason or "strategy blocked before execution",
            "coverage_status": "not_assessable",
            "negative_control_status": "not_executed",
            "negative_control": {
                "status": "not_executed",
                "reason": blocked_reason or "strategy blocked before execution",
            },
            "flow_records": [],
        }
    verdict = outcome.verdict
    findings = list(verdict.findings or [])
    finding_refs = [
        str(item.get("finding_id"))
        for item in findings
        if isinstance(item, dict) and item.get("finding_id")
    ]
    controls = list(
        dict.fromkeys(
            list(outcome.controls or [])
            + list(outcome.negative_control.get("controls") or [])
            + list(verdict.control_refs or [])
        )
    )
    evidence_hashes = list(outcome.details.get("evidence_hashes") or []) if isinstance(outcome.details, dict) else []
    first_endpoint = ""
    if findings and isinstance(findings[0], dict):
        first_endpoint = str(findings[0].get("endpoint") or "")
    if not first_endpoint and strategy.endpoint_hints:
        first_endpoint = ctx.url(strategy.endpoint_hints[0])
    neg_status = str(outcome.negative_control.get("status") or "not_executed")
    if verdict.blocked or verdict.supported is False:
        verifier_result = "blocked"
    elif verdict.reproduced is True:
        verifier_result = "reproduced"
    elif verdict.inconclusive or verdict.reproduced is None:
        verifier_result = "inconclusive"
    else:
        verifier_result = "not_reproduced"
    if neg_status == "failed":
        verifier_result = "inconclusive"
        inconclusive = True
        reason = (
            "negative control failed: "
            + str(outcome.negative_control.get("reason") or "")
        )
    elif verdict.blocked or verdict.supported is False:
        inconclusive = False
        reason = str(verdict.reason or blocked_reason)
    elif verdict.inconclusive or verdict.reproduced is None:
        inconclusive = True
        reason = str(verdict.reason or "inconclusive")
    elif verdict.reproduced is True:
        inconclusive = False
        reason = str(verdict.reason or "finding verified")
    else:
        inconclusive = False
        reason = str(verdict.reason or "flaw was not reproduced")
    detected = bool(findings) and verdict.reproduced is True
    if detected and neg_status != "failed" and finding_refs and evidence_hashes:
        coverage_status = "verified"
    elif detected and neg_status != "failed" and finding_refs and not evidence_hashes:
        coverage_status = "detected_unverified"
    elif inconclusive:
        coverage_status = "inconclusive"
    elif verifier_result == "blocked":
        coverage_status = "not_assessable"
    elif detected:
        coverage_status = "detected_unverified"
    else:
        coverage_status = "missed"
    record = {
        "item_id": strategy.item_id,
        "engagement_id": ctx.engagement_id,
        "tool_execution_id": f"strategy:{strategy.strategy_id}",
        "endpoint": first_endpoint or ctx.target,
        "identity": ",".join(strategy.required_identities) or "none",
        "scope_decision": scope_decision,
        "executed": executed,
        "executed_at": _now_iso(),
        "request_response_refs": {
            "request": f"strategy-request:{strategy.strategy_id}",
            "response": f"evidence:{strategy.item_id}",
            "evidence_refs": list(verdict.evidence_refs or []),
            "negative_control_refs": list(outcome.negative_control.get("controls") or []),
        },
        "verification_contract": strategy.verification_contract
        if verifier_result in {"reproduced", "not_reproduced", "inconclusive"}
        else None,
        "verifier_result": verifier_result,
        "verifier": strategy.verifier_id,
        "controls": controls,
        "finding_refs": finding_refs,
        "evidence_hashes": evidence_hashes,
        "finding_detected": detected,
        "inconclusive": inconclusive,
        "reason": reason,
        "coverage_status": coverage_status,
        "negative_control": outcome.negative_control,
        "negative_control_status": neg_status,
        "source_refs": outcome.source_refs,
        "caps": outcome.caps,
        "state_before_after": outcome.state_before_after,
        "tool_ids": outcome.tool_ids,
        "flow_records": [],
    }
    return record


class InvestigationExecutor:
    """Executes one or all registry strategies under an InvestigationContext."""

    def __init__(self, ctx: InvestigationContext) -> None:
        self.ctx = ctx
        from tools import run_engagement

        run_engagement.ensure_engagement(ctx.engagement_id, ctx.target)

    def execute(self, item_id_or_strategy: str | InvestigationStrategy) -> dict[str, Any]:
        strategy = (
            item_id_or_strategy
            if isinstance(item_id_or_strategy, InvestigationStrategy)
            else get_strategy(str(item_id_or_strategy))
        )
        if strategy is None:
            raise KeyError(f"no investigation strategy registered for {item_id_or_strategy!r}")
        ctx = self.ctx
        started = time.monotonic()
        ctx.begin_strategy(strategy.request_budget)
        start_requests = ctx.request_count
        outcome: CheckOutcome | None = None
        attachment: dict[str, Any] = {}
        blocked_reason = ""
        scope_decision = "allowed"
        executed = False
        if not _strategy_approval_ok(ctx, strategy):
            blocked_reason = _approval_reason(strategy, ctx)
        else:
            try:
                if strategy.kind == "flow":
                    outcome = _run_flow_strategy(ctx, strategy)
                else:
                    runner = RUNNERS.get(strategy.runner)
                    if runner is None:
                        blocked_reason = f"runner {strategy.runner!r} is not registered"
                    else:
                        outcome = runner(ctx, strategy)
                executed = True
            except Exception as exc:  # noqa: BLE001 - every failure becomes a record
                from tools.verification.http_guard import VerificationBlocked

                if isinstance(exc, VerificationBlocked):
                    scope_decision = "denied"
                    blocked_reason = f"scope denied: {exc}"
                elif isinstance(exc, RequestBudgetExceeded):
                    blocked_reason = str(exc)
                else:
                    blocked_reason = f"{type(exc).__name__}: {exc}"
                executed = False
        duration = round(time.monotonic() - started, 3)
        requests_made = max(0, ctx.request_count - start_requests)
        if outcome is not None:
            verdict = outcome.verdict
            if verdict.blocked:
                scope_decision = "denied" if "scope" in str(verdict.reason).lower() else scope_decision
        record = _record_for_verifier(
            ctx,
            strategy,
            outcome,
            blocked_reason=blocked_reason,
            scope_decision=scope_decision,
            executed=executed,
        )
        source_tool = _strategy_source_tool(strategy)
        if outcome is not None and executed:
            # Persist findings through the existing attachment path. The
            # source tool is the strategy identity on every path, so the
            # later planner save updates this row instead of creating a
            # second one.
            # Only a reproduced issue becomes a finding row. A strategy
            # outcome that merely produced observations is not a vulnerability.
            attachable = (
                list(outcome.verdict.findings or [])
                if outcome.verdict.reproduced is True
                else []
            )
            valid_findings = [item for item in attachable if isinstance(item, dict)]
            rows = _finding_rows(valid_findings)
            for row in rows:
                row["source_tool"] = source_tool
            if rows:
                try:
                    from tools import run_engagement

                    attachment = run_engagement.attach_run(
                        ctx.engagement_id,
                        source_tool,
                        ctx.target,
                        rows,
                    )
                    # Use the same repository for the finding rows and their
                    # verification rows. In PostgreSQL mode attach_run writes
                    # only the local SQLite copy; the orchestrator repository
                    # owns the ids that the report gate will later look up.
                    repo = getattr(ctx, "finding_repo", None)
                    owned_repo = None
                    if repo is None:
                        from database.sqlite_backend import SQLiteFindingRepo

                        owned_repo = SQLiteFindingRepo(
                            str(run_engagement.default_db_path())
                        )
                        repo = owned_repo
                    try:
                        repo.batch_create_or_update_findings(ctx.engagement_id, rows)
                    finally:
                        if owned_repo is not None:
                            owned_repo.close()
                    row_ids = [
                        str(row.get("id") or row.get("_saved_id") or "")
                        for row in rows
                    ]
                    finding_ids: list[str] = []
                    for finding, row_id in zip(valid_findings, row_ids, strict=False):
                        if not row_id:
                            continue
                        finding["finding_id"] = row_id
                        if row_id not in finding_ids:
                            finding_ids.append(row_id)
                    if finding_ids:
                        record["finding_refs"] = finding_ids
                    attach_file = str(attachment.get("evidence_file") or "")
                    if attach_file and Path(attach_file).is_file():
                        record.setdefault("evidence_hashes", []).append(
                            {
                                "path": str(Path(attach_file).resolve()),
                                "sha256": _sha256_file(Path(attach_file)),
                            }
                        )
                except Exception as exc:  # noqa: BLE001 - visible in record
                    record["attachment_error"] = f"{type(exc).__name__}: {exc}"
            # Recompute coverage status now that finding ids and hashes are known.
            if outcome.negative_control.get("status") == "failed":
                record["coverage_status"] = "inconclusive"
            elif record["finding_detected"] and record["finding_refs"] and record["evidence_hashes"]:
                record["coverage_status"] = "verified"
            elif record["finding_detected"] and record["finding_refs"]:
                record["coverage_status"] = "detected_unverified"
            elif record["inconclusive"]:
                record["coverage_status"] = "inconclusive"
            elif record["verifier_result"] == "blocked":
                record["coverage_status"] = "not_assessable"
            elif record["finding_detected"]:
                record["coverage_status"] = "detected_unverified"
            else:
                record["coverage_status"] = "missed"
        # Persist per-item evidence file (inside engagement evidence root).
        evidence_payload = {
            "engagement_id": ctx.engagement_id,
            "target": ctx.target,
            "item_id": strategy.item_id,
            "vulnerability_class": strategy.vulnerability_class,
            "strategy_id": strategy.strategy_id,
            "strategy_kind": strategy.kind,
            "verification_contract": strategy.verification_contract,
            "verifier_id": strategy.verifier_id,
            "tool_ids": list(outcome.tool_ids) if outcome else [],
            "operator": ctx.operator or "",
            "scope_decision": scope_decision,
            "executed": executed,
            "requests_made": requests_made,
            "request_budget": strategy.request_budget,
            "duration_seconds": duration,
            "verdict": outcome.verdict.to_dict() if outcome else None,
            "negative_control": outcome.negative_control if outcome else None,
            "negative_control_status": record.get("negative_control_status", "not_executed"),
            "source_refs": outcome.source_refs if outcome else [],
            "caps": outcome.caps if outcome else {},
            "state_before_after": outcome.state_before_after if outcome else None,
            "finding_ids": record.get("finding_refs", []),
            "attachment": {
                "evidence_file": attachment.get("evidence_file") if outcome and executed else "",
                "finding_ids": attachment.get("finding_ids") if outcome and executed else [],
            },
            "blocked_reason": blocked_reason,
            "flow_results": (
                (outcome.details or {}).get("flow_results", [])
                if outcome is not None and strategy.kind == "flow"
                else []
            ),
        }
        evidence_file, evidence_sha = _create_evidence_file(
            ctx,
            f"strategies/{strategy.item_id}.json",
            evidence_payload,
        )
        record["evidence_hashes"] = [
            {"path": str(evidence_file.resolve()), "sha256": evidence_sha}
        ] + [
            item
            for item in (record.get("evidence_hashes") or [])
            if isinstance(item, dict)
            and str(item.get("path")) != str(evidence_file.resolve())
        ]
        for flow_entry in evidence_payload.get("flow_results") or []:
            flow_record = flow_entry.get("record") if isinstance(flow_entry, dict) else None
            if isinstance(flow_record, dict):
                for item in flow_record.get("evidence_hashes") or []:
                    if isinstance(item, dict) and item not in record["evidence_hashes"]:
                        record["evidence_hashes"].append(item)
        record["evidence_hashes"] = [
            item
            for item in record["evidence_hashes"]
            if isinstance(item, dict) and item.get("path") and item.get("sha256")
        ]
        if record.get("coverage_status") == "verified":
            record["verifier_result"] = "reproduced"
            if not record.get("verification_contract"):
                record["verification_contract"] = strategy.verification_contract
        record["requests_made"] = requests_made
        # D5: persist one verification result for the same finding rows the
        # coverage plan points at, and promote only after that record exists.
        _persist_strategy_verification(
            ctx,
            strategy,
            outcome,
            record,
            attachment=attachment,
            source_tool=source_tool,
            evidence_file=evidence_file,
        )
        record["duration_seconds"] = duration
        record["requests_made"] = requests_made
        record["strategy_id"] = strategy.strategy_id
        record["flow_records"] = (
            [entry.get("record") for entry in evidence_payload.get("flow_results") or []]
            if strategy.kind == "flow"
            else []
        )
        ledger = _load_ledger(ctx)
        ledger["items"][strategy.item_id] = {
            "updated_at": _now_iso(),
            "strategy_id": strategy.strategy_id,
            "verifier_result": record.get("verifier_result"),
            "negative_control_status": record.get("negative_control_status"),
            "coverage_status": record.get("coverage_status"),
            "evidence_sha256": [item.get("sha256") for item in record.get("evidence_hashes", [])],
            "finding_ids": record.get("finding_refs", []),
            "reason": record.get("reason", ""),
            "requests_made": requests_made,
            "duration_seconds": duration,
            "evidence_file": str(evidence_file),
        }
        _save_ledger(ctx, ledger)
        return {
            "item_id": strategy.item_id,
            "source_tool": source_tool,
            "strategy": strategy.to_dict(),
            "record": record,
            "evidence_file": str(evidence_file),
            "evidence_sha256": evidence_sha,
            "requests_made": requests_made,
            "duration_seconds": duration,
            "coverage_status": record.get("coverage_status"),
            "verifier_result": record.get("verifier_result"),
            "negative_control_status": record.get("negative_control_status"),
            "finding_ids": record.get("finding_refs", []),
            "findings": [
                dict(item)
                for item in (outcome.verdict.findings if outcome is not None else [])
                if isinstance(item, dict)
            ],
            "evidence_hashes": record.get("evidence_hashes", []),
            "blocked": bool(record.get("verifier_result") == "blocked"),
            "inconclusive": bool(record.get("inconclusive")),
            "reason": record.get("reason", ""),
            "executed": executed,
            "scope_decision": scope_decision,
        }

    def run_all(
        self, item_ids: list[str] | None = None
    ) -> list[dict[str, Any]]:
        strategies = all_strategies()
        if item_ids is not None:
            wanted = set(item_ids)
            strategies = [item for item in strategies if item.item_id in wanted]
        return [self.execute(item) for item in strategies]


def execute_strategy(
    ctx: InvestigationContext, strategy: InvestigationStrategy
) -> dict[str, Any]:
    return InvestigationExecutor(ctx).execute(strategy)


def reset_lab(ctx: InvestigationContext, path: str = "/api/reset") -> dict[str, Any]:
    """POST the deterministic fixture reset through scope + governor."""
    try:
        resp = ctx.request("anonymous", "POST", path or "/api/reset", timeout=10)
        return {
            "status": "reset" if resp.status_code < 400 else "reset_failed",
            "status_code": resp.status_code,
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "reset_error", "error": f"{type(exc).__name__}: {exc}"}


__all__ = [
    "GovernedSession",
    "InvestigationContext",
    "InvestigationExecutor",
    "RequestBudgetExceeded",
    "execute_strategy",
    "reset_lab",
]
