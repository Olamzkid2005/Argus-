"""Controlled rate-limit behavior checks (W4.7).

Bounded bursts only, capped by engagement policy; a low-rate control request is
recorded alongside status codes and Retry-After. A 429 marks the limit active;
a bounded below-cap burst with no limit response supports the finding.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from security_verification.common import (
    Verdict,
    evidence_digest,
    request,
    response_snapshot,
)

ENDPOINT_CLASSES: dict[str, dict[str, Any]] = {
    "login": {"method": "POST", "path": "/login", "cap": 10},
    "reset": {"method": "POST", "path": "/forgot-password", "cap": 8},
    "payment": {"method": "POST", "path": "/api/transfer", "cap": 12},
    "card": {"method": "POST", "path": "/api/cards", "cap": 10},
}
DEFAULT_CAP = 12
HARD_MAX_CAP = 12


class RateLimitPolicyError(ValueError):
    """The requested burst exceeds the engagement policy or hard cap."""


def policy_path(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe / "rate-limit-policy.json"


def approvals_path(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe / "rate-limit-approvals.json"


def approve_rate_limit(
    engagement_id: str,
    endpoint_class: str,
    *,
    approved_by: str,
    target: str = "",
    reason: str = "",
) -> dict[str, Any]:
    """Persist operator approval for controlled rate-limit bursts."""
    if not (approved_by or "").strip():
        raise ValueError("rate-limit approval must record who approved it")
    path = approvals_path(engagement_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(records, list):
            records = []
    except (OSError, json.JSONDecodeError):
        records = []
    record = {
        "endpoint_class": endpoint_class,
        "target": target.rstrip("/"),
        "approved_by": approved_by.strip(),
        "reason": reason,
    }
    records.append(record)
    path.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return record


def load_rate_limit_approvals(engagement_id: str) -> list[dict[str, Any]]:
    try:
        records = json.loads(approvals_path(engagement_id).read_text(encoding="utf-8"))
        return records if isinstance(records, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _resolve_rate_limit_approval(
    engagement_id: str,
    endpoint_class: str,
    endpoint: str,
    approval: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str]:
    if engagement_id:
        matching = [
            item
            for item in load_rate_limit_approvals(engagement_id)
            if isinstance(item, dict)
            and str(item.get("endpoint_class") or "") == endpoint_class
            and str(item.get("approved_by") or "").strip()
            and (
                not item.get("target")
                or str(item.get("target")).rstrip("/") == endpoint.rstrip("/")
                or endpoint.startswith(str(item.get("target")).rstrip("/") + "/")
            )
        ]
        if approval is None:
            if matching:
                return matching[-1], ""
            return None, "rate-limit burst requires recorded operator approval for this endpoint class"
        approver = str(approval.get("approved_by") or "").strip()
        if not approver:
            return None, "approval record has no approver"
        for item in reversed(matching):
            if str(item.get("approved_by") or "").strip() == approver:
                return item, ""
        return None, "approval is not recorded for this engagement and endpoint class"
    if approval is None:
        return None, "rate-limit burst requires operator approval before execution"
    if not str(approval.get("approved_by") or "").strip():
        return None, "approval record has no approver"
    return dict(approval), ""


def resolve_policy_caps(
    engagement_id: str = "", overrides: dict[str, int] | None = None
) -> dict[str, int]:
    caps = {name: int(spec["cap"]) for name, spec in ENDPOINT_CLASSES.items()}
    if engagement_id:
        try:
            data = json.loads(policy_path(engagement_id).read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("caps"), dict):
                for key, value in data["caps"].items():
                    if isinstance(value, int) and value > 0:
                        caps[str(key)] = min(value, HARD_MAX_CAP)
        except (OSError, json.JSONDecodeError):
            pass
    for key, value in (overrides or {}).items():
        if isinstance(value, int) and value > 0:
            caps[str(key)] = min(value, HARD_MAX_CAP)
    return caps


def verify_rate_limit(
    *,
    endpoint: str,
    guard,
    method: str = "POST",
    endpoint_class: str = "login",
    guard_target: str = "",
    client=None,
    payload_factory: Callable[[int], dict[str, Any]] | None = None,
    burst: int | None = None,
    policy_caps: dict[str, int] | None = None,
    headers: dict[str, str] | None = None,
    low_rate_control: bool = True,
    approval: dict[str, Any] | None = None,
    engagement_id: str = "",
) -> Verdict:
    """Send a low-rate control and a bounded burst below the policy cap."""
    import requests

    caps = policy_caps or resolve_policy_caps(engagement_id)
    cap = min(int(caps.get(endpoint_class, DEFAULT_CAP)), HARD_MAX_CAP)
    requested = int(burst if burst is not None else cap)
    if requested < 1:
        raise RateLimitPolicyError("burst must be at least 1")
    if requested > cap:
        raise RateLimitPolicyError(
            f"requested burst {requested} exceeds the engagement policy cap {cap} "
            f"for endpoint class {endpoint_class!r}"
        )
    if requested > HARD_MAX_CAP:
        raise RateLimitPolicyError(f"hard cap is {HARD_MAX_CAP} requests")
    resolved_approval, approval_error = _resolve_rate_limit_approval(
        engagement_id, endpoint_class, endpoint, approval
    )
    if approval_error:
        return Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason=approval_error,
            evidence={"approval_required": True, "endpoint_class": endpoint_class},
        )
    session = client or requests.Session()
    headers = headers or {}
    factory = payload_factory or (lambda i: {"username": f"probe{i}@example.test", "password": "invalid-probe"})
    statuses: list[int] = []
    retry_after: list[str | None] = []
    snapshots: list[dict[str, Any]] = []
    requests_sent = 0
    low_rate: dict[str, Any] = {}

    if low_rate_control:
        try:
            control = request(
                guard, method.upper(), endpoint, session=session,
                headers=headers, json=factory(0), timeout=8,
            )
        except Exception as exc:  # noqa: BLE001
            return Verdict(
                reproduced=None, completed=False, inconclusive=True,
                reason=f"low-rate control request failed: {type(exc).__name__}",
            )
        requests_sent += 1
        low_rate = {
            "status_code": control.status_code,
            "retry_after": (control.headers or {}).get("Retry-After"),
            "response": response_snapshot(control, max_chars=150),
        }
        if requests_sent + requested > cap and requested == cap:
            # Keep total bounded: control + burst never exceeds the hard cap when
            # the full cap is requested.
            requested = max(1, cap - requests_sent)

    for index in range(requested):
        try:
            resp = request(
                guard, method.upper(), endpoint, session=session,
                headers=headers, json=factory(index + 1), timeout=8,
            )
        except Exception as exc:  # noqa: BLE001
            return Verdict(
                reproduced=None,
                completed=True,
                inconclusive=True,
                reason=f"burst request failed: {type(exc).__name__}",
            )
        requests_sent += 1
        statuses.append(resp.status_code)
        retry = (resp.headers or {}).get("Retry-After")
        retry_after.append(str(retry) if retry is not None else None)
        snapshots.append(response_snapshot(resp, max_chars=120))

    evidence = {
        "endpoint": endpoint,
        "endpoint_class": endpoint_class,
        "burst_count": len(statuses),
        "requests_sent": requests_sent,
        "policy_cap": cap,
        "status_codes": statuses,
        "retry_after": retry_after,
        "low_rate_control": low_rate,
        "responses": snapshots[:3],
        "approval": resolved_approval,
    }
    if any(status == 429 for status in statuses) or any(
        status in (429, 503) and after for status, after in zip(statuses, retry_after, strict=False)
    ):
        return Verdict(
            reproduced=False,
            completed=True,
            reason="rate limit is active (429/Retry-After observed)",
            evidence=evidence,
            control_refs=["low-rate-control"] if low_rate_control else [],
        )
    if statuses and all(status in (404, 405) for status in statuses):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="endpoint returned 404/405 for every request; behavior could not be assessed",
            evidence=evidence,
            control_refs=["low-rate-control"] if low_rate_control else [],
        )
    if len(statuses) < cap:
        ref = evidence_digest(evidence)
        finding = {
            "type": "RATE_LIMIT_MISSING",
            "title": f"No rate limit response on {endpoint_class} endpoint within a bounded burst",
            "severity": "MEDIUM",
            "endpoint": endpoint,
            "confidence": 0.8,
            "evidence": evidence,
            "evidence_ref": ref,
        }
        return Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[ref],
            control_refs=["low-rate-control"] if low_rate_control else [],
            findings=[finding],
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="no missing-limit evidence within the policy-bounded burst",
        evidence=evidence,
        control_refs=["low-rate-control"] if low_rate_control else [],
    )
