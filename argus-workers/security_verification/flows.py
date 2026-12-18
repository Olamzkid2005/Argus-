"""Business-flow definition schema, dry-run, engine and verifier (W3.1-W3.5).

Flows are declarative data only — no arbitrary code is executed from a flow
file. Every state-changing step requires a recorded approval, every request is
scope/egress checked, variations and concurrency are bounded by explicit caps,
and findings come from state read-back comparison (a 200 that changes no state
is never a finding; unreadable state is inconclusive).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from security_verification.common import (
    Verdict,
    build_guard,
    evidence_digest,
    json_body,
    request,
    response_snapshot,
)

FLOW_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "identities",
        "limits",
        "steps",
        "control",
        "cleanup",
        "lab_only",
        "regression_item_id",
        "target",
        "expected_rule",
    }
)
STEP_KEYS = frozenset(
    {
        "name",
        "identity",
        "request",
        "readback",
        "rule",
        "approval_required",
        "variation",
        "concurrency",
        "cleanup",
    }
)
REQUEST_KEYS = frozenset({"method", "path", "json", "form", "query", "headers"})
READBACK_KEYS = frozenset({"identity", "method", "path", "json_path"})
LIMIT_KEYS = frozenset(
    {"max_requests", "max_attempts", "max_parallel", "max_amount_cents"}
)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_LIMITS = {
    "max_requests": 20,
    "max_attempts": 6,
    "max_parallel": 3,
    "max_amount_cents": 1_000_000,
}


class FlowValidationError(ValueError):
    """The flow definition is malformed."""


class FlowScopeError(RuntimeError):
    """The flow targets a destination outside the authorized scope."""


class FlowApprovalError(RuntimeError):
    """A state-changing flow step has no recorded approval."""

    def __init__(self, reason: str, *, auditable: bool = True):
        super().__init__(reason)
        self.auditable = auditable


def _check_keys(data: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise FlowValidationError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _require_text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FlowValidationError(f"{where}: expected a non-empty string")
    return value.strip()


def validate_flow(flow: Any) -> dict[str, Any]:
    """Validate a flow definition and return normalized limits/identities."""
    if not isinstance(flow, dict):
        raise FlowValidationError("flow must be an object")
    _check_keys(flow, FLOW_KEYS, "flow")
    _require_text(flow.get("id"), "flow.id")
    _require_text(flow.get("name"), "flow.name")
    identities = flow.get("identities")
    if not isinstance(identities, dict) or not identities:
        raise FlowValidationError("flow.identities: expected a role -> identity mapping")
    limits = dict(DEFAULT_LIMITS)
    raw_limits = flow.get("limits") or {}
    if not isinstance(raw_limits, dict):
        raise FlowValidationError("flow.limits must be an object")
    _check_keys(raw_limits, LIMIT_KEYS, "flow.limits")
    for key, value in raw_limits.items():
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise FlowValidationError(f"flow.limits.{key}: expected a positive integer")
        limits[key] = value
    steps = flow.get("steps")
    if not isinstance(steps, list) or not steps:
        raise FlowValidationError("flow.steps: expected a non-empty list")
    if len(steps) > limits["max_attempts"] + 4:
        raise FlowValidationError("flow.steps exceeds the flow attempt budget")
    for index, step in enumerate(steps):
        where = f"flow.steps[{index}]"
        if not isinstance(step, dict):
            raise FlowValidationError(f"{where}: expected an object")
        _check_keys(step, STEP_KEYS, where)
        _require_text(step.get("name"), f"{where}.name")
        identity = _require_text(step.get("identity"), f"{where}.identity")
        if identity not in identities:
            raise FlowValidationError(f"{where}.identity: unknown identity role {identity!r}")
        req = step.get("request")
        if not isinstance(req, dict):
            raise FlowValidationError(f"{where}.request: expected an object")
        _check_keys(req, REQUEST_KEYS, f"{where}.request")
        method = _require_text(req.get("method"), f"{where}.request.method").upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise FlowValidationError(f"{where}.request.method: unsupported {method!r}")
        _require_text(req.get("path"), f"{where}.request.path")
        if "json" in req and not isinstance(req["json"], dict):
            raise FlowValidationError(f"{where}.request.json: expected an object")
        if "headers" in req and not isinstance(req["headers"], dict):
            raise FlowValidationError(f"{where}.request.headers: expected an object")
        readback = step.get("readback")
        if readback is not None:
            if not isinstance(readback, dict):
                raise FlowValidationError(f"{where}.readback: expected an object")
            _check_keys(readback, READBACK_KEYS, f"{where}.readback")
            _require_text(readback.get("method", "GET"), f"{where}.readback.method")
            _require_text(readback.get("path"), f"{where}.readback.path")
            if readback.get("identity", identity) not in identities:
                raise FlowValidationError(f"{where}.readback.identity: unknown role")
            _require_text(readback.get("json_path"), f"{where}.readback.json_path")
        variation = step.get("variation")
        if variation is not None:
            if not isinstance(variation, dict):
                raise FlowValidationError(f"{where}.variation: expected an object")
            _check_keys(
                variation,
                frozenset({"field", "values", "kind", "control_value"}),
                f"{where}.variation",
            )
            _require_text(variation.get("field"), f"{where}.variation.field")
            if "values" in variation and not isinstance(variation["values"], list):
                raise FlowValidationError(f"{where}.variation.values: expected a list")
            if "values" not in variation and "kind" not in variation:
                raise FlowValidationError(
                    f"{where}.variation: needs explicit values or a bounded kind"
                )
            for value in variation.get("values", []):
                if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                    raise FlowValidationError(f"{where}.variation.values: unsafe value")
        concurrency = step.get("concurrency")
        if concurrency is not None:
            if not isinstance(concurrency, int) or isinstance(concurrency, bool):
                raise FlowValidationError(f"{where}.concurrency: expected an integer")
            if concurrency < 1 or concurrency > limits["max_parallel"]:
                raise FlowValidationError(
                    f"{where}.concurrency: {concurrency} exceeds max_parallel "
                    f"{limits['max_parallel']}"
                )
        rule = step.get("rule")
        if rule is not None:
            if not isinstance(rule, dict):
                raise FlowValidationError(f"{where}.rule: expected an object")
            _check_keys(
                rule,
                frozenset({"kind", "accepted_statuses", "state_change_required"}),
                f"{where}.rule",
            )
            if rule.get("kind") != "forbidden_transition":
                raise FlowValidationError(f"{where}.rule.kind: unsupported {rule.get('kind')!r}")
    control = flow.get("control")
    if control is not None and not isinstance(control, dict):
        raise FlowValidationError("flow.control must be an object")
    _ = _require_text(flow.get("target", flow.get("target_base", "target")), "flow.target")
    return {"limits": limits, "identities": identities}


def resolve_flow_target(flow: dict[str, Any], target: str) -> str:
    base = (target or flow.get("target") or "").rstrip("/")
    if not base:
        raise FlowValidationError("a target base URL is required")
    return base


def _flow_url(base: str, path: str) -> str:
    return path if path.startswith(("http://", "https://")) else f"{base}/{path.lstrip('/')}"


def dry_run_flow(
    flow: dict[str, Any],
    *,
    target: str,
    guard=None,
    engagement_id: str = "",
) -> dict[str, Any]:
    """Validate requests and scope without sending any state-changing call."""
    info = validate_flow(flow)
    base = resolve_flow_target(flow, target)
    guard = guard or build_guard(engagement_id=engagement_id, allowed_targets=[base])
    plan: list[dict[str, Any]] = []
    requests_planned = 0
    for step in flow["steps"]:
        req = step["request"]
        url = _flow_url(base, req["path"])
        try:
            guard.authorize(url)
        except Exception as exc:  # noqa: BLE001
            raise FlowScopeError(f"step {step['name']!r} is out of scope: {exc}") from exc
        requests_planned += 1
        readback = step.get("readback")
        if readback:
            rb_url = _flow_url(base, readback["path"])
            try:
                guard.authorize(rb_url)
            except Exception as exc:  # noqa: BLE001
                raise FlowScopeError(
                    f"step {step['name']!r} read-back is out of scope: {exc}"
                ) from exc
            requests_planned += 2
        plan.append(
            {
                "step": step["name"],
                "identity": step["identity"],
                "method": req["method"].upper(),
                "url": url,
                "state_changing": req["method"].upper() not in SAFE_METHODS,
                "send": False,
            }
        )
    if requests_planned > info["limits"]["max_requests"] * 3:
        raise FlowValidationError("dry run exceeds the flow request budget")
    return {
        "flow_id": flow["id"],
        "dry_run": True,
        "target": base,
        "limits": info["limits"],
        "plan": plan,
        "requests_sent": 0,
    }


# ── Approval and lab policy (W3.4) ──────────────────────────────────────


def _flows_dir(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe / "flows"


def approve_flow(
    engagement_id: str,
    flow_id: str,
    *,
    approved_by: str,
    target: str,
    reason: str = "",
) -> dict[str, Any]:
    if not (approved_by or "").strip():
        raise ValueError("an approval must record who approved it")
    directory = _flows_dir(engagement_id)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "approvals.json"
    try:
        approvals = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(approvals, list):
            approvals = []
    except (OSError, json.JSONDecodeError):
        approvals = []
    approval = {
        "flow_id": flow_id,
        "target": target,
        "approved_by": approved_by.strip(),
        "approved_at": datetime.now(UTC).isoformat(),
        "reason": reason,
    }
    approvals.append(approval)
    path.write_text(json.dumps(approvals, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return approval


def load_flow_approvals(engagement_id: str) -> list[dict[str, Any]]:
    path = _flows_dir(engagement_id) / "approvals.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _is_lab_target(target: str, extra_lab_targets: list[str] | None = None) -> bool:
    import ipaddress

    host = (urlsplit(target).hostname or "").lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return host in {str(t).lower() for t in (extra_lab_targets or [])}


def _state_changing(flow: dict[str, Any]) -> bool:
    return any(step["request"]["method"].upper() not in SAFE_METHODS for step in flow["steps"])


def _read_value(payload: Any, json_path: str) -> Any:
    current = payload
    for part in str(json_path).split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise KeyError(json_path)
    return current


def read_state(
    *,
    client,
    guard,
    base: str,
    readback: dict[str, Any],
    identities: dict[str, dict[str, str]],
    identity: str,
) -> dict[str, Any]:
    """Read application state via a declared read-back request."""
    if not readback:
        return {"readable": False, "reason": "no read-back declared"}
    url = _flow_url(base, readback["path"])
    headers = identities.get(readback.get("identity", identity), {})
    try:
        resp = request(
            guard, readback.get("method", "GET").upper(), url, session=client,
            headers=headers, timeout=8,
        )
    except Exception as exc:  # noqa: BLE001
        return {"readable": False, "reason": f"read-back failed: {type(exc).__name__}"}
    if resp.status_code != 200:
        return {
            "readable": False,
            "reason": f"read-back returned {resp.status_code}",
            "response": response_snapshot(resp, include_body=False),
        }
    payload = json_body(resp)
    if payload is None:
        return {"readable": False, "reason": "read-back was not JSON"}
    try:
        value = _read_value(payload, readback["json_path"])
    except KeyError:
        return {"readable": False, "reason": f"json path {readback['json_path']!r} missing"}
    return {
        "readable": True,
        "value": value,
        "status_code": resp.status_code,
        "response": response_snapshot(resp, max_chars=400),
    }


@dataclass
class VariationController:
    max_attempts: int = 6

    def expand(self, variation: dict[str, Any], limits: dict[str, int]) -> list[Any]:
        if "values" in variation:
            values = list(variation["values"])
        else:
            kind = str(variation.get("kind") or "boundary")
            base = abs(int(variation.get("control_value", 100) or 100))
            if kind == "boundary":
                values = [-base, 0, min(999_999, limits["max_amount_cents"])]
            elif kind == "amount":
                values = [-base, 0, min(999_999, limits["max_amount_cents"])]
            elif kind == "recipient":
                values = ["nonexistent-recipient", "other-user"]
            elif kind == "currency":
                values = ["EUR", "USD"]
            elif kind == "extra_fields":
                values = [{"role": "admin"}, {"is_admin": True}, {"credit_limit": 999999}]
            else:
                values = []
        bounded = values[: max(1, min(limits["max_attempts"], self.max_attempts))]
        for value in bounded:
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and abs(int(value)) > limits["max_amount_cents"]
            ):
                raise FlowValidationError(
                    f"variation amount {value} exceeds max_amount_cents {limits['max_amount_cents']}"
                )
        return bounded


def run_concurrent(
    fn: Callable[[int], Any], count: int, *, max_parallel: int
) -> dict[str, Any]:
    """Run *count* duplicates started together, bounded by max_parallel."""
    import threading

    if count < 1 or count > max_parallel:
        raise FlowValidationError(f"concurrency {count} exceeds max_parallel {max_parallel}")
    barrier = threading.Barrier(count)
    results: list[Any] = []
    errors: list[str] = []

    def worker(index: int):
        try:
            barrier.wait(timeout=5)
        except Exception:  # noqa: BLE001 - barrier failure is inconclusive
            pass
        try:
            return fn(index)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
            return None

    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(worker, i) for i in range(count)]
        for future in futures:
            results.append(future.result())
    return {"count": count, "results": results, "errors": errors, "inconclusive": bool(errors)}


def _decide_step(
    step: dict[str, Any],
    *,
    status: int,
    before: dict[str, Any],
    after: dict[str, Any],
) -> tuple[str, bool]:
    """Return (decision, finding_worthy) from state comparison."""
    rule = step.get("rule") or {}
    if not rule:
        return "observed", False
    if not before.get("readable") or not after.get("readable"):
        return "inconclusive", False
    changed = before.get("value") != after.get("value")
    accepted = rule.get("accepted_statuses") or [200, 201, 202, 204]
    is_accepted = status in accepted
    if rule.get("kind") == "forbidden_transition":
        if is_accepted and changed and rule.get("state_change_required", True):
            return "violation", True
        if is_accepted and not changed:
            return "no_state_change", False
        return "rejected_or_safe", False
    return "observed", False


def run_flow(
    flow: dict[str, Any],
    *,
    target: str,
    identities: dict[str, dict[str, str]],
    guard=None,
    client=None,
    engagement_id: str = "",
    approval: dict[str, Any] | None = None,
    dry_run: bool = False,
    lab_targets: list[str] | None = None,
    persist_evidence: bool = True,
    evidence_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute a validated flow under approval, lab policy and hard caps."""
    import requests

    info = validate_flow(flow)
    limits = info["limits"]
    base = resolve_flow_target(flow, target)
    guard = guard or build_guard(engagement_id=engagement_id, allowed_targets=[base])
    if dry_run:
        return dry_run_flow(flow, target=base, guard=guard, engagement_id=engagement_id)

    result: dict[str, Any] = {
        "flow_id": flow["id"],
        "engagement_id": engagement_id,
        "target": base,
        "limits": limits,
        "approved": False,
        "approval": None,
        "lab_target": False,
        "requests_made": 0,
        "steps": [],
        "findings": [],
        "evidence_refs": [],
        "blocked_reason": "",
        "inconclusive": False,
        "regression_item_id": flow.get("regression_item_id"),
    }
    lab_only = bool(flow.get("lab_only", True))
    is_lab = _is_lab_target(base, lab_targets)
    result["lab_target"] = is_lab
    if lab_only and not is_lab:
        result["blocked_reason"] = "flow is lab-only and the target is not an approved lab target"
        return result

    if _state_changing(flow):
        if approval is None:
            result["blocked_reason"] = (
                "state-changing flow requires recorded operator approval before execution"
            )
            return result
        if not str(approval.get("approved_by") or "").strip():
            result["blocked_reason"] = "approval record has no approver"
            return result
        result["approved"] = True
        result["approval"] = approval
    session = client or requests.Session()
    max_requests = limits["max_requests"]
    attempts = 0
    variation_ctl = VariationController(max_attempts=limits["max_attempts"])
    evidence_bundle: dict[str, Any] = {
        "flow_id": flow["id"],
        "engagement_id": engagement_id,
        "target": base,
        "approval": result["approval"],
        "limits": limits,
        "steps": [],
    }

    for step in flow["steps"]:
        variant_values: list[Any] = [None]
        if step.get("variation"):
            variant_values = variation_ctl.expand(step["variation"], limits)
        for value in variant_values:
            if attempts >= limits["max_attempts"]:
                result["capped"] = True
                break
            attempts += 1
            if result["requests_made"] >= max_requests:
                result["capped"] = True
                break
            req = dict(step["request"])
            body = dict(req.get("json") or {})
            if step.get("variation") and value is not None:
                if isinstance(value, dict) and not step["variation"].get("field"):
                    body.update(value)
                else:
                    body[step["variation"]["field"]] = value
            elif "json" in req and value is None:
                body = dict(req.get("json") or {})
            method = req["method"].upper()
            url = _flow_url(base, req["path"])
            if result["requests_made"] >= max_requests:
                result["capped"] = True
                break
            before = read_state(
                client=session, guard=guard, base=base,
                readback=step.get("readback") or {},
                identities=identities, identity=step["identity"],
            ) if step.get("readback") else {"readable": False, "reason": "no read-back declared"}
            if step.get("readback"):
                result["requests_made"] += 1
            headers = identities.get(step["identity"], {})
            try:
                if step.get("concurrency"):
                    def send_one(_index: int):
                        return request(
                            guard, method, url, session=session, headers=headers,
                            json=body if method != "GET" else None,
                            timeout=8,
                        )
                    if result["requests_made"] + step["concurrency"] > max_requests:
                        result["capped"] = True
                        break
                    concurrent_result = run_concurrent(
                        send_one, step["concurrency"], max_parallel=limits["max_parallel"]
                    )
                    result["requests_made"] += step["concurrency"]
                    resps = [r for r in concurrent_result["results"] if r is not None]
                    if concurrent_result["inconclusive"] or not resps:
                        result["inconclusive"] = True
                        result["steps"].append(
                            {
                                "step": step["name"],
                                "variant": value,
                                "status": "inconclusive",
                                "reason": "concurrent execution failed",
                                "errors": concurrent_result["errors"],
                            }
                        )
                        continue
                    resp = resps[-1]
                    concurrency_evidence = {
                        "count": concurrent_result["count"],
                        "statuses": [r.status_code for r in resps],
                        "errors": concurrent_result["errors"],
                    }
                else:
                    resp = request(
                        guard, method, url, session=session, headers=headers,
                        json=body if method != "GET" else None,
                        params=req.get("query"),
                        timeout=8,
                    )
                    result["requests_made"] += 1
                    concurrency_evidence = None
            except Exception as exc:  # noqa: BLE001
                result["inconclusive"] = True
                result["steps"].append(
                    {
                        "step": step["name"],
                        "variant": value,
                        "status": "inconclusive",
                        "reason": f"request failed: {type(exc).__name__}",
                    }
                )
                continue
            after = read_state(
                client=session, guard=guard, base=base,
                readback=step.get("readback") or {},
                identities=identities, identity=step["identity"],
            ) if step.get("readback") else {"readable": False, "reason": "no read-back declared"}
            if step.get("readback"):
                result["requests_made"] += 1
            decision, worthy = _decide_step(
                step, status=resp.status_code, before=before, after=after
            )
            if decision == "inconclusive":
                result["inconclusive"] = True
            step_record = {
                "step": step["name"],
                "identity": step["identity"],
                "method": method,
                "url": url,
                "variant": value,
                "status_code": resp.status_code,
                "state_before": before,
                "state_after": after,
                "state_changed": (
                    before.get("value") != after.get("value")
                    if before.get("readable") and after.get("readable")
                    else None
                ),
                "decision": decision,
                "concurrency": concurrency_evidence,
                "request": {
                    "method": method,
                    "url": url,
                    "body": body,
                    "json_sha256": evidence_digest(body),
                },
                "response": response_snapshot(resp, max_chars=400),
            }
            result["steps"].append(step_record)
            evidence_bundle["steps"].append(step_record)
            if worthy:
                evidence = {
                    "flow_id": flow["id"],
                    "step": step["name"],
                    "variant": value,
                    "status_code": resp.status_code,
                    "state_before": before.get("value"),
                    "state_after": after.get("value"),
                    "request": step_record["request"],
                    "response": step_record["response"],
                    "control": (flow.get("control") or {}),
                    "limits": limits,
                    "approval": result["approval"],
                }
                ref = evidence_digest(evidence)
                result["evidence_refs"].append(ref)
                result["findings"].append(
                    {
                        "type": "BUSINESS_FLOW_ABUSE",
                        "title": f"Business rule violated by {flow['id']} step {step['name']}",
                        "severity": "HIGH",
                        "endpoint": url,
                        "confidence": 0.9,
                        "evidence": evidence,
                        "evidence_ref": ref,
                    }
                )
    if result["requests_made"] > max_requests or attempts >= limits["max_attempts"]:
        result["capped"] = True

    # Evidence artifact with hashes supports the regression record.
    if persist_evidence and engagement_id:
        directory = Path(evidence_dir) if evidence_dir else _flows_dir(engagement_id) / "evidence"
        directory.mkdir(parents=True, exist_ok=True)
        artifact = directory / f"{flow['id']}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.json"
        artifact.write_text(
            json.dumps(evidence_bundle, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        result["evidence_file"] = str(artifact)
        import hashlib

        result["evidence_sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    return result


def verify_flow_result(result: dict[str, Any]) -> Verdict:
    """Turn a flow run into the business-flow contract verdict."""
    if result.get("blocked_reason"):
        return Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason=str(result["blocked_reason"]),
            evidence={"blocked_reason": result["blocked_reason"]},
        )
    if result.get("findings"):
        return Verdict(
            reproduced=True,
            completed=True,
            reason=str(result["findings"][0]["title"]),
            evidence={
                "steps": result.get("steps", []),
                "approval": result.get("approval"),
                "limits": result.get("limits"),
            },
            evidence_refs=list(result.get("evidence_refs", [])),
            control_refs=["state-readback"],
            findings=result["findings"],
        )
    if result.get("inconclusive"):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="flow state could not be read back or a concurrent step failed",
            evidence={"steps": result.get("steps", [])},
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="no forbidden state transition was observed",
        evidence={
            "steps": result.get("steps", []),
            "approval": result.get("approval"),
            "limits": result.get("limits"),
        },
        control_refs=["state-readback"],
    )


def flow_result_to_regression_record(
    result: dict[str, Any],
    *,
    verifier: str = "security_verification.flows.verify_flow_result",
    contract_id: str = "business-flow-abuse",
) -> dict[str, Any]:
    """Convert a flow result into an ARGUS-VULNBANK-REGRESSION record."""
    verdict = verify_flow_result(result)
    evidence_hashes = []
    if result.get("evidence_file"):
        evidence_hashes.append(
            {"path": result["evidence_file"], "sha256": result.get("evidence_sha256", "")}
        )
    first_finding = (result.get("findings") or [{}])[0]
    if verdict.reproduced is True:
        status = "verified"
        verifier_result = "reproduced"
    elif verdict.inconclusive:
        status = "inconclusive"
        verifier_result = "inconclusive"
    elif result.get("blocked_reason"):
        status = "not_assessable"
        verifier_result = "blocked"
    else:
        status = "missed"
        verifier_result = "not_reproduced"
    return {
        "item_id": result.get("regression_item_id") or result.get("flow_id"),
        "engagement_id": result.get("engagement_id"),
        "tool_execution_id": f"flow:{result.get('flow_id')}",
        "endpoint": first_finding.get("endpoint") or result.get("target"),
        "identity": "flow",
        "scope_decision": "allowed" if not result.get("blocked_reason") else "denied",
        "request_response_refs": {
            "request": json.dumps({"flow": result.get("flow_id")}),
            "response": json.dumps({"steps": len(result.get("steps", []))}),
        },
        "evidence_hashes": evidence_hashes,
        "verification_contract": contract_id if verifier_result == "reproduced" else None,
        "verifier_result": verifier_result,
        "verifier": verifier if verifier_result == "reproduced" else None,
        "controls": ["state-readback"] if verifier_result == "reproduced" else None,
        "finding_refs": (
            [f"flow:{result.get('flow_id')}:{result.get('regression_item_id')}"]
            if verdict.reproduced
            else []
        ),
        "claimed_coverage_status": status,
        "coverage_status": status,
    }
