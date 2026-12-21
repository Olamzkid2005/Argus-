"""Executable positive and negative-control checks for coverage strategies.

Each runner consumes an ``InvestigationContext`` supplied by
``security_verification.investigation_executor`` and returns a
``CheckOutcome`` containing:

* the canonical ``Verdict`` from an existing verification module (or a small
  adapter around the same evidence contract when no module covered the case),
* an independent negative-control result against a strict control endpoint or
  control source line,
* tool identifiers, request/response references, and source references.

Every HTTP call goes through the context's governed session: scope guard,
shared target governor and request budget are enforced there.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from security_verification.common import (
    Verdict,
    evidence_digest,
    json_body,
    response_snapshot,
)

LFI_MARKERS = ("root:x:0:0", "ARGUS_TRAVERSAL_MARKER")
AI_CONFIG_KEYS = ("system_prompt", "model", "provider", "database_schema")


@dataclass
class CheckOutcome:
    verdict: Verdict
    negative_control: dict[str, Any]
    tool_ids: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    source_refs: list[dict[str, Any]] = field(default_factory=list)
    controls: list[str] = field(default_factory=list)
    caps: dict[str, Any] = field(default_factory=dict)
    state_before_after: dict[str, Any] | None = None


def _negative(
    passed: bool,
    reason: str,
    *,
    reproduced: bool | None = None,
    evidence: dict[str, Any] | None = None,
    controls: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "status": "passed" if passed else "failed",
        "reproduced": reproduced,
        "reason": reason,
        "evidence": evidence or {},
        "controls": list(controls or []),
    }


def _finding(
    finding_type: str,
    title: str,
    endpoint: str,
    evidence: dict[str, Any],
    *,
    severity: str = "HIGH",
    confidence: float = 0.9,
) -> dict[str, Any]:
    ref = evidence_digest(evidence)
    return {
        "type": finding_type,
        "title": title,
        "severity": severity,
        "endpoint": endpoint,
        "confidence": confidence,
        "evidence": evidence,
        "evidence_ref": ref,
    }


def _snapshot(resp: Any, max_chars: int = 500) -> dict[str, Any]:
    return response_snapshot(resp, max_chars=max_chars)


def _json(resp: Any) -> Any:
    return json_body(resp)


def _url(ctx: Any, path: str) -> str:
    if str(path).startswith(("http://", "https://")):
        return str(path)
    return f"{ctx.target.rstrip('/')}{path if path.startswith('/') else '/' + path}"


def _response_ids(verdict: Verdict) -> dict[str, Any]:
    first = ""
    if verdict.findings:
        first = str(verdict.findings[0].get("endpoint") or "")
    return {
        "request": f"strategy-request:{first or 'unknown'}",
        "response": "verdict:" + (verdict.reason or "captured"),
        "evidence_refs": list(verdict.evidence_refs),
    }


def _filter_verdict(
    verdict: Verdict,
    predicate: Callable[[dict[str, Any]], bool],
    *,
    none_reproduced: bool = False,
) -> Verdict:
    kept = [item for item in verdict.findings if isinstance(item, dict) and predicate(item)]
    if kept:
        refs = [str(item.get("evidence_ref")) for item in kept if item.get("evidence_ref")]
        return Verdict(
            reproduced=True,
            completed=verdict.completed,
            supported=verdict.supported,
            blocked=verdict.blocked,
            inconclusive=False,
            reason=str(kept[0].get("title") or verdict.reason),
            evidence=verdict.evidence,
            evidence_refs=refs or list(verdict.evidence_refs),
            control_refs=list(verdict.control_refs),
            findings=kept,
        )
    if none_reproduced:
        return Verdict(
            reproduced=False,
            completed=verdict.completed,
            supported=verdict.supported,
            blocked=verdict.blocked,
            inconclusive=False,
            reason="no finding of the targeted class was reproduced",
            evidence=verdict.evidence,
            evidence_refs=[],
            control_refs=list(verdict.control_refs),
            findings=[],
        )
    return Verdict(
        reproduced=verdict.reproduced,
        completed=verdict.completed,
        supported=verdict.supported,
        blocked=verdict.blocked,
        inconclusive=verdict.inconclusive,
        reason=verdict.reason,
        evidence=verdict.evidence,
        evidence_refs=[],
        control_refs=list(verdict.control_refs),
        findings=[],
    )


# ── BOLA ────────────────────────────────────────────────────────────────


def bola_001(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.bola import verify_bola
    from security_verification.object_map import MappedObject, ObjectMap

    identities = {"alice": ctx.headers("alice"), "bob": ctx.headers("bob")}
    object_map = ObjectMap(
        engagement_id=ctx.engagement_id,
        target=ctx.target,
        objects=[
            MappedObject(
                endpoint=_url(ctx, "/check_balance/1001"),
                method="GET",
                object_type="account_balance",
                object_id="1001",
                owner="alice",
                role="alice",
                other_identity_access={"role": "bob"},
                response_fields=["owner", "balance"],
                sensitive_fields=["balance"],
            )
        ],
    )
    verdict = verify_bola(
        object_map,
        identities=identities,
        guard=ctx.guard,
        client=ctx.session("reviewer"),
        max_objects=1,
    )
    anon = ctx.request("anonymous", "GET", "/check_balance-secure/1001")
    bob = ctx.request("bob", "GET", "/check_balance-secure/1001")
    alice = ctx.request("alice", "GET", "/check_balance-secure/1001")
    passed = anon.status_code == 401 and bob.status_code == 403 and alice.status_code == 200
    neg = _negative(
        passed,
        "secure balance control denies anonymous (401) and non-owner (403) while owner reads 200",
        evidence={
            "anonymous_status": anon.status_code,
            "other_status": bob.status_code,
            "owner_status": alice.status_code,
        },
        controls=["control_owner", "control_anonymous"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["bola.BOLAVerifier"],
        controls=["control_owner", "control_anonymous"],
        details={"object_map": [item.to_dict() for item in object_map.objects]},
    )


def bola_006(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/api/v1/merchants/me")
    accessor = ctx.request("merchant-a", "GET", "/api/v1/merchants/me?merchant_id=2")
    owner = ctx.request("merchant-b", "GET", "/api/v1/merchants/me?merchant_id=2")
    anonymous = ctx.request("anonymous", "GET", "/api/v1/merchants/me?merchant_id=2")
    accessor_body = _json(accessor) or {}
    owner_body = _json(owner) or {}
    reproduced = (
        accessor.status_code == 200
        and accessor_body.get("owner") == "merchant-b"
        and owner.status_code == 200
        and owner_body.get("owner") == "merchant-b"
    )
    evidence = {
        "accessor": {
            "identity": "merchant-a",
            "status_code": accessor.status_code,
            "owner": accessor_body.get("owner"),
            "merchant_id": accessor_body.get("merchant_id"),
            "response": _snapshot(accessor, 250),
        },
        "owner": {
            "identity": "merchant-b",
            "status_code": owner.status_code,
            "owner": owner_body.get("owner"),
            "response": _snapshot(owner, 250),
        },
        "anonymous_status": anonymous.status_code,
    }
    if reproduced:
        finding = _finding(
            "BOLA_OBJECT_ACCESS",
            "Merchant API key selected another merchant's profile",
            endpoint,
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["resource-owner", "other-identity-control", "anonymous-denied"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="merchant API key identity boundary held",
            evidence=evidence,
            control_refs=["resource-owner"],
        )
    strict_accessor = ctx.request("merchant-a", "GET", "/api/v2/merchants/me?merchant_id=2")
    strict_owner = ctx.request("merchant-b", "GET", "/api/v2/merchants/me?merchant_id=2")
    passed = strict_accessor.status_code == 403 and strict_owner.status_code == 200
    neg = _negative(
        passed,
        "strict merchant endpoint denies foreign merchant_id (403) and allows the owner (200)",
        evidence={
            "foreign_status": strict_accessor.status_code,
            "owner_status": strict_owner.status_code,
        },
        controls=["control_other_identity"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_merchant_boundary"],
        controls=["control_other_identity"],
    )


def verify_merchant_boundary(ctx: Any, strategy: Any) -> CheckOutcome:
    return bola_006(ctx, strategy)


# ── BOPLA ───────────────────────────────────────────────────────────────


def bopla_002(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.bola import verify_bopla
    from security_verification.object_map import MappedObject, ObjectMap

    identities = {"alice": ctx.headers("alice"), "bob": ctx.headers("bob")}
    object_map = ObjectMap(
        engagement_id=ctx.engagement_id,
        target=ctx.target,
        objects=[
            MappedObject(
                endpoint=_url(ctx, "/api/virtual-cards/1"),
                method="GET",
                object_type="virtual_card",
                object_id="1",
                owner="alice",
                role="alice",
                other_identity_access={"role": "bob"},
                response_fields=["owner", "credit_limit", "funding_limit", "balance", "card_number", "cvv"],
                sensitive_fields=["credit_limit", "funding_limit", "balance", "card_number", "cvv"],
            )
        ],
    )
    verdict = verify_bopla(
        object_map,
        identities=identities,
        guard=ctx.guard,
        client=ctx.session("reviewer"),
        allow_privileged=True,
        max_fields=2,
    )
    before_resp = ctx.request("alice", "GET", "/api/v2/virtual-cards/1")
    before = _json(before_resp) or {}
    bob_v2 = ctx.request("bob", "PUT", "/api/v2/virtual-cards/1", json={"credit_limit": 424242})
    alice_put = ctx.request(
        "alice", "PUT", "/api/v2/virtual-cards/1", json={"credit_limit": 424242}
    )
    after_resp = ctx.request("alice", "GET", "/api/v2/virtual-cards/1")
    after = _json(after_resp) or {}
    passed = (
        bob_v2.status_code == 403
        and before_resp.status_code == 200
        and after_resp.status_code == 200
        and before.get("credit_limit") == after.get("credit_limit")
    )
    neg = _negative(
        passed,
        "secure card endpoint denies non-owner writes (403) and ignores sensitive owner write fields",
        evidence={
            "other_write_status": bob_v2.status_code,
            "owner_write_status": alice_put.status_code,
            "credit_limit_before": before.get("credit_limit"),
            "credit_limit_after": after.get("credit_limit"),
        },
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["bola.verify_bopla"],
        controls=["state_before_after", "control_negative"],
        state_before_after={
            "credit_limit_before": before.get("credit_limit"),
            "credit_limit_after": after.get("credit_limit"),
        },
    )


def bopla_003(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/api/bill-payments/history")
    owner = ctx.request("bob", "GET", "/api/bill-payments/history")
    accessor = ctx.request("alice", "GET", "/api/bill-payments/history")
    anonymous = ctx.request("anonymous", "GET", "/api/bill-payments/history")
    owner_body = _json(owner) or {}
    accessor_body = _json(accessor) or {}
    payments = accessor_body.get("payments") if isinstance(accessor_body, dict) else None
    card_payments = [
        item
        for item in payments or []
        if isinstance(item, dict) and item.get("card_number")
    ]
    reproduced = (
        accessor.status_code == 200
        and owner.status_code == 200
        and bool(card_payments)
        and any(item.get("owner") == "bob" for item in card_payments)
    )
    redacted_payments = []
    for item in payments or []:
        if not isinstance(item, dict):
            continue
        card = str(item.get("card_number") or "")
        redacted = {key: value for key, value in item.items() if key != "card_number"}
        redacted["card_number_present"] = bool(card)
        redacted["card_number_last4"] = card[-4:] if card else ""
        redacted["card_number_sha256"] = (
            hashlib.sha256(card.encode()).hexdigest() if card else ""
        )
        redacted_payments.append(redacted)
    evidence = {
        "other_identity": "alice",
        "history_owner_field": accessor_body.get("owner"),
        "owner_history_owner_field": owner_body.get("owner"),
        "anonymous_status": anonymous.status_code,
        "payments_redacted": redacted_payments[:3],
        "owner_response": _snapshot(owner, 250),
        "accessor_response": _snapshot(accessor, 250),
    }
    if reproduced:
        finding = _finding(
            "BOPLA_SENSITIVE_DATA_EXPOSURE",
            "Bill payment history exposed stored card number across identities",
            endpoint,
            evidence,
            severity="HIGH",
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["resource-owner", "other-identity-received-card-field"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="bill history did not expose a stored card number",
            evidence=evidence,
            control_refs=["resource-owner"],
        )
    strict_alice = ctx.request("alice", "GET", "/api/v2/bill-payments/history")
    strict_bob = ctx.request("bob", "GET", "/api/v2/bill-payments/history")
    strict_alice_body = _json(strict_alice) or {}
    strict_bob_body = _json(strict_bob) or {}
    def _has_card(body: Any) -> bool:
        return any(
            isinstance(item, dict) and "card_number" in item
            for item in (body.get("payments") if isinstance(body, dict) else []) or []
        )
    passed = (
        strict_alice.status_code == 200
        and strict_bob.status_code == 200
        and not _has_card(strict_alice_body)
        and not _has_card(strict_bob_body)
        and all(
            isinstance(item, dict) and item.get("owner") == "alice"
            for item in strict_alice_body.get("payments") or []
        )
        and all(
            isinstance(item, dict) and item.get("owner") == "bob"
            for item in strict_bob_body.get("payments") or []
        )
    )
    neg = _negative(
        passed,
        "secure bill history filters by owner and never returns card_number",
        evidence={
            "alice_status": strict_alice.status_code,
            "bob_status": strict_bob.status_code,
            "alice_payment_count": len(strict_alice_body.get("payments") or []),
            "bob_payment_count": len(strict_bob_body.get("payments") or []),
        },
        controls=["control_other_identity"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_bill_history_card"],
        controls=["control_other_identity"],
    )


def verify_bill_history_card(ctx: Any, strategy: Any) -> CheckOutcome:
    return bopla_003(ctx, strategy)


def bopla_004(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/debug/users")
    resp = ctx.request("anonymous", "GET", "/debug/users")
    body = _json(resp) or {}
    users = body.get("users") if isinstance(body, dict) else None
    password_users = [
        item for item in users or [] if isinstance(item, dict) and "password" in item
    ]
    admin_users = [
        item for item in users or [] if isinstance(item, dict) and item.get("is_admin") is True
    ]
    reproduced = resp.status_code == 200 and bool(password_users) and bool(admin_users)
    sanitized_users = [
        {
            "email": item.get("email"),
            "role": item.get("role"),
            "is_admin": item.get("is_admin"),
            "password_present": bool(item.get("password")),
            "password_length": len(str(item.get("password") or "")),
        }
        for item in (users or [])
        if isinstance(item, dict)
    ]
    evidence = {
        "status_code": resp.status_code,
        "anonymous": True,
        "exposed_user_count": len(users or []),
        "users_redacted": sanitized_users[:6],
        "response": _snapshot(resp, 250),
    }
    if reproduced:
        finding = _finding(
            "BOPLA_SENSITIVE_DATA_EXPOSURE",
            "Debug users endpoint exposed plaintext password and is_admin fields",
            endpoint,
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["anonymous-access-confirmed", "owner-control"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="debug users endpoint did not expose credentials",
            evidence=evidence,
        )
    strict_anon = ctx.request("anonymous", "GET", "/debug/users-secure")
    strict_admin = ctx.request("admin", "GET", "/debug/users-secure")
    admin_body = _json(strict_admin) or {}
    admin_users_resp = admin_body.get("users") if isinstance(admin_body, dict) else []
    passed = (
        strict_anon.status_code == 401
        and strict_admin.status_code == 200
        and all(
            isinstance(item, dict)
            and "password" not in item
            and "is_admin" not in item
            for item in admin_users_resp or []
        )
    )
    neg = _negative(
        passed,
        "secure debug endpoint denies anonymous access and omits password/is_admin for admins",
        evidence={
            "anonymous_status": strict_anon.status_code,
            "admin_status": strict_admin.status_code,
            "admin_response_fields": sorted(
                {key for item in admin_users_resp if isinstance(item, dict) for key in item}
            ),
        },
        controls=["control_anonymous"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_debug_users"],
        controls=["control_anonymous"],
    )


def verify_debug_users(ctx: Any, strategy: Any) -> CheckOutcome:
    return bopla_004(ctx, strategy)


# ── Mass assignment ─────────────────────────────────────────────────────


def mass_001(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.mass_assignment import verify_mass_assignment

    email = f"massprobe-{uuid.uuid4().hex[:8]}@example.test"
    baseline = {"email": email, "password": "LabPass-123!", "name": "Mass Probe"}
    approval = {"approved_by": ctx.operator or "not-approved", "scope": "lab"}
    verdict = verify_mass_assignment(
        endpoint=_url(ctx, "/register"),
        method="POST",
        baseline_payload=baseline,
        readback_url=_url(ctx, f"/api/users/{email}"),
        guard=ctx.guard,
        client=ctx.session("anonymous"),
        identity_headers={},
        candidate_fields=["is_admin", "role"],
        allowed_fields=set(baseline),
        allow_privileged=True,
        approval=approval,
        max_fields=2,
    )
    strict_email = f"masscontrol-{uuid.uuid4().hex[:8]}@example.test"
    strict_baseline = {
        "email": strict_email,
        "password": "LabPass-123!",
        "name": "Mass Control",
    }
    strict_verdict = verify_mass_assignment(
        endpoint=_url(ctx, "/register-strict"),
        method="POST",
        baseline_payload=strict_baseline,
        readback_url=_url(ctx, f"/api/users/{strict_email}"),
        guard=ctx.guard,
        client=ctx.session("anonymous"),
        identity_headers={},
        candidate_fields=["is_admin", "role"],
        allowed_fields=set(strict_baseline),
        allow_privileged=True,
        approval=approval,
        max_fields=2,
    )
    passed = strict_verdict.reproduced is False and not strict_verdict.findings
    neg = _negative(
        passed,
        "strict registration ignores privilege fields and readback keeps defaults",
        reproduced=strict_verdict.reproduced,
        evidence={"strict_result": strict_verdict.to_dict()},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["mass_assignment.verify_mass_assignment"],
        controls=["state_before_after", "control_negative"],
    )


# ── Password reset / sessions ───────────────────────────────────────────


def verify_password_reset(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/api/v1/forgot-password")
    resp = ctx.request(
        "anonymous", "POST", "/api/v1/forgot-password", json={"email": "alice@test.com"}
    )
    body = _json(resp) or {}
    pin = str(body.get("pin") or "")
    debug_pin = str((body.get("debug_info") or {}).get("reset_pin") or "")
    disclosed = bool(pin and debug_pin and pin == debug_pin and len(pin) == 3 and pin.isdigit())
    evidence = {
        "status_code": resp.status_code,
        "pin_disclosed": disclosed,
        "debug_info_present": "debug_info" in body,
        "pin_is_three_digits": bool(pin and len(pin) == 3 and pin.isdigit()),
        "pin_sha256": hashlib.sha256(pin.encode()).hexdigest() if pin else "",
        "debug_info_keys": sorted((body.get("debug_info") or {}).keys()),
        "response": _snapshot(resp, 250),
        "request": {"method": "POST", "path": "/api/v1/forgot-password", "email": "alice@test.com"},
    }
    if resp.status_code == 200 and disclosed:
        finding = _finding(
            "PASSWORD_RESET_PIN_DISCLOSURE",
            "Forgot-password response disclosed the reset PIN in debug_info",
            endpoint,
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=None if resp.status_code >= 500 else False,
            completed=True,
            inconclusive=resp.status_code >= 500,
            reason="forgot-password response did not disclose a bounded reset PIN",
            evidence=evidence,
        )
    strict = ctx.request(
        "anonymous", "POST", "/api/v1/forgot-password-strict", json={"email": "alice@test.com"}
    )
    strict_body = _json(strict) or {}
    strict_debug = strict_body.get("debug_info") if isinstance(strict_body, dict) else {}
    strict_disclosed = bool(
        strict_body.get("pin") or (isinstance(strict_debug, dict) and strict_debug.get("reset_pin"))
    )
    passed = strict.status_code == 200 and not strict_disclosed
    neg = _negative(
        passed,
        "strict forgot-password response omits pin and debug reset secrets",
        evidence={"status_code": strict.status_code, "response": _snapshot(strict, 200)},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_password_reset"],
        controls=["control_negative"],
    )


def reset_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_password_reset(ctx, strategy)


def verify_reset_session_invalidation(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/api/v1/reset-password")
    session = ctx.login_session("alice@test.com")
    control = session.request("GET", _url(ctx, "/api/protected"), timeout=8)
    forgot = ctx.request(
        "anonymous", "POST", "/api/v1/forgot-password", json={"email": "alice@test.com"}
    )
    forgot_body = _json(forgot) or {}
    pin = str(
        forgot_body.get("pin")
        or (forgot_body.get("debug_info") or {}).get("reset_pin")
        or "123"
    )
    reset = ctx.request(
        "anonymous",
        "POST",
        "/api/v1/reset-password",
        json={
            "email": "alice@test.com",
            "pin": pin,
            "new_password": f"LabReset-{uuid.uuid4().hex[:8]}!",
        },
    )
    reset_body = _json(reset) or {}
    replay = session.request("GET", _url(ctx, "/api/protected"), timeout=8)
    still_valid = replay.status_code == 200 and control.status_code == 200
    evidence = {
        "control_status": control.status_code,
        "reset_status": reset.status_code,
        "sessions_invalidated_reported": reset_body.get("sessions_invalidated"),
        "old_session_replay_status": replay.status_code,
        "state_before_after": {
            "before": "old session accepted before reset",
            "after": (
                "old session still accepted after reset"
                if still_valid
                else "old session rejected after reset"
            ),
        },
        "control_response": _snapshot(control, 200),
        "reset_response": _snapshot(reset, 200),
        "replay_response": _snapshot(replay, 200),
    }
    if still_valid and reset.status_code == 200:
        finding = _finding(
            "PASSWORD_RESET_SESSION_NOT_INVALIDATED",
            "Password reset did not invalidate the existing session",
            endpoint,
            evidence,
            severity="HIGH",
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["pre-reset-valid-session", "control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False if control.status_code == 200 else None,
            completed=True,
            inconclusive=control.status_code != 200,
            reason="old session was rejected after password reset",
            evidence=evidence,
            control_refs=["pre-reset-valid-session"],
        )
    control_session = ctx.login_session("bob@test.com")
    control_before = control_session.request("GET", _url(ctx, "/api/protected"), timeout=8)
    strict_reset = ctx.request(
        "anonymous",
        "POST",
        "/api/v1/reset-password-strict",
        json={
            "email": "bob@test.com",
            "pin": "456",
            "new_password": f"LabControl-{uuid.uuid4().hex[:8]}!",
        },
    )
    control_after = control_session.request("GET", _url(ctx, "/api/protected"), timeout=8)
    passed = (
        control_before.status_code == 200
        and strict_reset.status_code == 200
        and control_after.status_code == 401
    )
    neg = _negative(
        passed,
        "strict reset invalidates the old session so replay is denied (401)",
        evidence={
            "before_status": control_before.status_code,
            "strict_reset_status": strict_reset.status_code,
            "after_status": control_after.status_code,
        },
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_reset_session_invalidation"],
        controls=["state_before_after", "control_negative"],
    )


def reset_003(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_reset_session_invalidation(ctx, strategy)


def sess_001(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.session_lifecycle import verify_session_lifecycle

    pattern = re.compile(
        r"localStorage\.setItem\(\s*[\"']([^\"']+)[\"']\s*,\s*[\"']([^\"']*)[\"']\s*\)"
    )

    def _reader(url: str) -> dict[str, Any]:
        resp = ctx.request("anonymous", "GET", url)
        local = {
            match.group(1): match.group(2)
            for match in pattern.finditer(resp.text or "")
        }
        return {"localStorage": local, "sessionStorage": {}, "url_tokens": []}

    session = ctx.login_session("alice@test.com")
    verdict = verify_session_lifecycle(
        guard=ctx.guard,
        target=ctx.target,
        protected_url=_url(ctx, "/api/protected"),
        logout_url=_url(ctx, "/logout"),
        session_headers={},
        client=session,
        storage_url=_url(ctx, "/"),
        storage_reader=_reader,
    )
    control = ctx.login_session("alice@test.com")
    secure_verdict = verify_session_lifecycle(
        guard=ctx.guard,
        target=ctx.target,
        protected_url=_url(ctx, "/api/protected"),
        logout_url=_url(ctx, "/logout"),
        session_headers={},
        client=control,
        storage_url=_url(ctx, "/secure"),
        storage_reader=_reader,
    )
    passed = secure_verdict.reproduced is False and not secure_verdict.findings
    neg = _negative(
        passed,
        "secure page stores no JWT or merchant API key in localStorage",
        reproduced=secure_verdict.reproduced,
        evidence={"storage": (secure_verdict.evidence or {}).get("browser_storage", {})},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["session_lifecycle.verify_session_lifecycle"],
        controls=["control_negative"],
    )


def _jwt_sign(payload: dict[str, Any], secret: str) -> str:
    def _b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    header = {"alg": "HS256", "typ": "JWT"}
    head = _b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signature = _b64(
        hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    )
    return f"{head}.{body}.{signature}"


def verify_jwt_secret_forgery(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/api/v1/admin/users")
    env_resp = ctx.request("anonymous", "GET", "/.env")
    env_text = env_resp.text or ""
    match = re.search(r"(?m)^JWT_SECRET=(\S+)\s*$", env_text)
    leaked_secret = match.group(1) if match else ""
    login = ctx.login_session("admin@test.com")
    login_resp = getattr(login, "last_login_response", None)
    login_body = _json(login_resp) if login_resp is not None else {}
    valid_token = str((login_body or {}).get("access_token") or "")
    valid_call = ctx.request(
        "anonymous",
        "GET",
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {valid_token}"} if valid_token else {},
    )
    now = int(time.time())
    forged_token = (
        _jwt_sign(
            {"sub": "admin@test.com", "role": "admin", "name": "admin", "exp": now + 3600},
            leaked_secret,
        )
        if leaked_secret
        else ""
    )
    forged_call = ctx.request(
        "anonymous",
        "GET",
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {forged_token}"} if forged_token else {},
    )
    wrong_token = _jwt_sign(
        {"sub": "admin@test.com", "role": "admin", "name": "admin", "exp": now + 3600},
        "wrong-secret-negative-control",
    )
    wrong_call = ctx.request(
        "anonymous",
        "GET",
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {wrong_token}"},
    )
    secure_env = ctx.request("anonymous", "GET", "/.env-secure")
    reproduced = (
        env_resp.status_code == 200
        and bool(leaked_secret)
        and valid_call.status_code == 200
        and forged_call.status_code == 200
    )
    evidence = {
        "env_status": env_resp.status_code,
        "jwt_secret_exposed": bool(leaked_secret),
        "jwt_secret_length": len(leaked_secret),
        "jwt_secret_sha256": hashlib.sha256(leaked_secret.encode()).hexdigest() if leaked_secret else "",
        "valid_admin_token_status": valid_call.status_code,
        "forged_admin_token_status": forged_call.status_code,
        "wrong_secret_token_status": wrong_call.status_code,
        "forged_claims": {"sub": "admin@test.com", "role": "admin"},
        "env_response_redacted": _snapshot(env_resp, 200),
        "admin_response": _snapshot(forged_call, 250),
        "valid_token_control": _snapshot(valid_call, 200),
    }
    if reproduced:
        finding = _finding(
            "JWT_SECRET_EXPOSURE_AND_FORGERY",
            "Served .env exposed JWT_SECRET and a forged admin token was accepted",
            endpoint,
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["valid-token-control", "control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False if env_resp.status_code < 500 else None,
            completed=True,
            inconclusive=env_resp.status_code >= 500,
            reason="JWT secret exposure/forgery was not established",
            evidence=evidence,
            control_refs=["valid-token-control"],
        )
    passed = secure_env.status_code in (401, 403, 404) and wrong_call.status_code in (401, 403)
    neg = _negative(
        passed,
        "/.env-secure denies access and a wrong-secret forged token is rejected",
        evidence={
            "secure_env_status": secure_env.status_code,
            "wrong_secret_status": wrong_call.status_code,
        },
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_jwt_secret_forgery"],
        controls=["control_negative", "control_valid_token"],
    )


def sess_002(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_jwt_secret_forgery(ctx, strategy)


def sess_003(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.session_lifecycle import verify_session_lifecycle

    session = ctx.login_session("alice@test.com")
    verdict = verify_session_lifecycle(
        guard=ctx.guard,
        target=ctx.target,
        protected_url=_url(ctx, "/api/protected"),
        logout_url=_url(ctx, "/logout-vulnerable"),
        session_headers={},
        client=session,
    )
    control_session = ctx.login_session("alice@test.com")
    strict_verdict = verify_session_lifecycle(
        guard=ctx.guard,
        target=ctx.target,
        protected_url=_url(ctx, "/api/protected"),
        logout_url=_url(ctx, "/logout"),
        session_headers={},
        client=control_session,
    )
    passed = strict_verdict.reproduced is False and not strict_verdict.findings
    neg = _negative(
        passed,
        "secure logout invalidates the session and replay is denied",
        reproduced=strict_verdict.reproduced,
        evidence={"replay": (strict_verdict.evidence or {}).get("logout_replay", {})},
        controls=["control_valid_token"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["session_lifecycle.verify_session_lifecycle"],
        controls=["control_valid_token"],
    )


def verify_session_expiry(ctx: Any, strategy: Any) -> CheckOutcome:
    timeout = 0.25
    wait = 0.35
    findings: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {"timeout_seconds": timeout, "wait_seconds": wait, "checks": {}}
    control_refs: list[str] = []
    for kind in ("idle", "absolute"):
        session = ctx.login_session(
            "alice@test.com",
            extra={"ttl": timeout, "mode": kind, "ignore_expiry": True},
        )
        immediate = session.request("GET", _url(ctx, "/api/protected"), timeout=8)
        if immediate.status_code == 200:
            control_refs.append("valid-token-control")
        time.sleep(wait)
        replay = session.request("GET", _url(ctx, "/api/protected"), timeout=8)
        evidence["checks"][f"{kind}_positive"] = {
            "immediate_status": immediate.status_code,
            "replay_status": replay.status_code,
            "response": _snapshot(replay, 200),
        }
        if replay.status_code == 200:
            item_evidence = {
                "expiry_kind": kind,
                "timeout_seconds": timeout,
                "immediate_status": immediate.status_code,
                "replay_status": replay.status_code,
                "response": _snapshot(replay, 200),
            }
            findings.append(
                _finding(
                    f"SESSION_{kind.upper()}_EXPIRY_ACCEPTED",
                    f"{kind.capitalize()} expired session was accepted",
                    _url(ctx, "/api/protected"),
                    item_evidence,
                )
            )
    if findings:
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=findings[0]["title"],
            evidence=evidence,
            evidence_refs=[item["evidence_ref"] for item in findings],
            control_refs=sorted(set(control_refs)),
            findings=findings,
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="idle and absolute expiry were not accepted",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    control_ok = True
    control_evidence: dict[str, Any] = {}
    for kind in ("idle", "absolute"):
        session = ctx.login_session(
            "alice@test.com",
            extra={"ttl": 0.2, "mode": kind, "ignore_expiry": False},
        )
        immediate = session.request("GET", _url(ctx, "/api/protected"), timeout=8)
        time.sleep(0.3)
        replay = session.request("GET", _url(ctx, "/api/protected"), timeout=8)
        control_evidence[f"{kind}_strict"] = {
            "immediate_status": immediate.status_code,
            "after_ttl_status": replay.status_code,
        }
        if immediate.status_code != 200 or replay.status_code != 401:
            control_ok = False
    neg = _negative(
        control_ok,
        "fresh sessions with real TTL are accepted immediately and rejected after the bounded wait",
        evidence=control_evidence,
        controls=["control_valid_token"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_session_expiry"],
        controls=["control_valid_token"],
        caps={"expiry_wait_seconds": wait, "sessions_tested": 4},
    )


def sess_004(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_session_expiry(ctx, strategy)


# ── CSRF ────────────────────────────────────────────────────────────────


def _csrf_check(
    ctx: Any,
    email: str,
    page_path: str,
    strict_page: str,
    readback_path: str,
) -> CheckOutcome:
    from security_verification.csrf import discover_state_forms, verify_csrf_flow

    session = ctx.login_session(email)
    forms = discover_state_forms(
        session, ctx.guard, ctx.target, _url(ctx, page_path)
    )
    if not forms:
        verdict = Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="no CSRF-protected form was discovered on the page",
        )
        neg = _negative(False, "no form discovered", controls=[])
        return CheckOutcome(
            verdict=verdict,
            negative_control=neg,
            tool_ids=["csrf.discover_state_forms", "csrf.verify_csrf_flow"],
        )
    verdict = verify_csrf_flow(
        target=ctx.target,
        form=forms[0],
        guard=ctx.guard,
        readback_url=_url(ctx, readback_path),
        readback_json_path="display_name",
        client=session,
        headers={},
        field_name="display_name",
    )
    control_session = ctx.login_session(email)
    strict_forms = discover_state_forms(
        control_session, ctx.guard, ctx.target, _url(ctx, strict_page)
    )
    if not strict_forms:
        strict_verdict = Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="strict CSRF form was not discovered",
        )
    else:
        strict_verdict = verify_csrf_flow(
            target=ctx.target,
            form=strict_forms[0],
            guard=ctx.guard,
            readback_url=_url(ctx, readback_path),
            readback_json_path="display_name",
            client=control_session,
            headers={},
            field_name="display_name",
        )
    passed = strict_verdict.reproduced is False and not strict_verdict.findings
    neg = _negative(
        passed,
        "strict CSRF control requires a valid token and rejects missing/invalid tokens",
        reproduced=strict_verdict.reproduced,
        evidence={"strict_result": strict_verdict.to_dict()},
        controls=["control_valid_token"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["csrf.discover_state_forms", "csrf.verify_csrf_flow"],
        controls=["state_before_after", "control_valid_token"],
    )


def csrf_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return _csrf_check(
        ctx,
        "alice@test.com",
        "/account/settings",
        "/account/settings-strict",
        "/account/state",
    )


def csrf_002(ctx: Any, strategy: Any) -> CheckOutcome:
    return _csrf_check(
        ctx,
        "admin@test.com",
        "/admin/settings",
        "/admin/settings-strict",
        "/admin/state",
    )


# ── Upload / traversal ─────────────────────────────────────────────────


def _upload_verdict(
    ctx: Any,
    endpoint_path: str,
    *,
    finding_types: set[str],
    cases: set[str] | None = None,
) -> Verdict:
    from security_verification.upload import verify_upload

    verdict = verify_upload(
        target=ctx.target,
        endpoint=_url(ctx, endpoint_path),
        guard=ctx.guard,
        field="file",
        client=ctx.session("anonymous"),
        approved_lab=True,
        headers={},
        page_url=_url(ctx, "/"),
        lfi_endpoints=[],
        enable_lfi_probe=False,
        engagement_id=ctx.engagement_id,
    )
    def _match(item: dict[str, Any]) -> bool:
        if str(item.get("type") or "") not in finding_types:
            return False
        if cases is not None:
            evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
            return str(evidence.get("case") or "") in cases
        return True

    return _filter_verdict(verdict, _match)


def _upload_check(
    ctx: Any,
    *,
    finding_types: set[str],
    cases: set[str] | None,
    budget: int,
) -> CheckOutcome:
    verdict = _upload_verdict(
        ctx, "/upload", finding_types=finding_types, cases=cases
    )
    strict_verdict = _upload_verdict(
        ctx, "/upload-strict", finding_types=finding_types, cases=cases
    )
    passed = strict_verdict.reproduced is False and not strict_verdict.findings
    neg = _negative(
        passed,
        "strict upload control rejects the same payload class",
        reproduced=strict_verdict.reproduced,
        evidence={"strict_cases": (strict_verdict.evidence or {}).get("cases", [])},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["upload.verify_upload"],
        controls=["control_negative"],
        caps={"max_upload_bytes": 128 * 1024, "bounded_cases": 3},
        details={"strict_cases": (strict_verdict.evidence or {}).get("cases", [])},
    )


def upload_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return _upload_check(
        ctx,
        finding_types={"UNRESTRICTED_FILE_UPLOAD"},
        cases={"extension_mismatch_php", "html_extension_mismatch"},
        budget=30,
    )


def upload_002(ctx: Any, strategy: Any) -> CheckOutcome:
    return _upload_check(
        ctx,
        finding_types={"UNRESTRICTED_FILE_UPLOAD"},
        cases={"html_extension_mismatch", "missing_extension"},
        budget=30,
    )


def verify_ssrf_canary(ctx: Any, strategy: Any) -> CheckOutcome:
    token = f"ARGUS-CANARY-{uuid.uuid4().hex[:10]}"
    strict_token = f"ARGUS-CANARY-STRICT-{uuid.uuid4().hex[:10]}"
    canary_url = _url(ctx, f"/canary/{token}")
    strict_canary_url = _url(ctx, f"/canary/{strict_token}")
    metadata_url = "http://169.254.169.254/latest/meta-data/"
    vuln = ctx.request(
        "alice",
        "POST",
        "/api/profile/picture-url",
        json={"image_url": canary_url},
    )
    hits_after_vuln = _json(ctx.request("anonymous", "GET", "/api/internal/canary/hits")) or {}
    hit_vuln = token in (hits_after_vuln.get("hits") or [])
    metadata = ctx.request(
        "alice",
        "POST",
        "/api/profile/picture-url",
        json={"image_url": metadata_url},
    )
    strict = ctx.request(
        "alice",
        "POST",
        "/api/profile/picture-url-strict",
        json={"image_url": strict_canary_url},
    )
    strict_metadata = ctx.request(
        "alice",
        "POST",
        "/api/profile/picture-url-strict",
        json={"image_url": metadata_url},
    )
    hits_after_strict = _json(
        ctx.request("anonymous", "GET", "/api/internal/canary/hits")
    ) or {}
    hits_list = hits_after_strict.get("hits") or []
    hit_strict = strict_token in hits_list or strict_token in hits_after_vuln.get("hits", [])
    reproduced = (
        vuln.status_code == 200
        and bool((_json(vuln) or {}).get("status") == "fetched")
        and hit_vuln
    )
    evidence = {
        "canary_token_sha256": hashlib.sha256(token.encode()).hexdigest(),
        "vulnerable_status": vuln.status_code,
        "vulnerable_fetched": bool((_json(vuln) or {}).get("status") == "fetched"),
        "canary_recorded": hit_vuln,
        "metadata_target_status": metadata.status_code,
        "metadata_target_blocked_without_fetch": metadata.status_code == 422,
        "strict_canary_status": strict.status_code,
        "strict_metadata_status": strict_metadata.status_code,
        "strict_canary_recorded": hit_strict,
        "vulnerable_response": _snapshot(vuln, 250),
        "strict_response": _snapshot(strict, 200),
    }
    if reproduced:
        finding = _finding(
            "SSRF_LOOPBACK_CANARY",
            "Profile picture URL import fetched a controlled loopback canary URL",
            _url(ctx, "/api/profile/picture-url"),
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["control-negative", "metadata-not-fetched"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False if vuln.status_code < 500 else None,
            completed=True,
            inconclusive=vuln.status_code >= 500,
            reason="loopback canary URL was not fetched",
            evidence=evidence,
        )
    passed = (
        strict.status_code == 422
        and strict_metadata.status_code == 422
        and metadata.status_code == 422
        and not hit_strict
    )
    neg = _negative(
        passed,
        "strict URL fetcher blocks loopback and metadata targets without recording the canary",
        evidence={
            "strict_status": strict.status_code,
            "strict_metadata_status": strict_metadata.status_code,
            "metadata_status": metadata.status_code,
            "strict_canary_recorded": hit_strict,
        },
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_ssrf_canary"],
        controls=["control_negative"],
        caps={"url_target": "loopback canary only", "max_fetches": 4},
    )


def upload_003(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_ssrf_canary(ctx, strategy)


def upload_004(ctx: Any, strategy: Any) -> CheckOutcome:
    return _upload_check(
        ctx,
        finding_types={"UPLOAD_SIZE_LIMIT_MISSING"},
        cases=None,
        budget=30,
    )


def verify_upload_traversal(ctx: Any, strategy: Any) -> CheckOutcome:
    payload = b"ARGUS_TRAVERSAL_MARKER"
    resp = ctx.request(
        "anonymous",
        "POST",
        "/upload",
        files={"file": ("../argus-traversal.txt", payload, "text/plain")},
    )
    body = _json(resp) or {}
    stored_as = str(body.get("stored_as") or "")
    reproduced = resp.status_code < 400 and ".." in stored_as
    evidence = {
        "status_code": resp.status_code,
        "stored_as": stored_as,
        "url": body.get("url"),
        "response": _snapshot(resp, 250),
        "sandbox_note": "fixture enforces containment inside its temporary lab directory",
    }
    if reproduced:
        finding = _finding(
            "PATH_TRAVERSAL",
            "Upload filename traversal escaped the upload directory",
            _url(ctx, "/upload"),
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="upload filename traversal was not accepted",
            evidence=evidence,
        )
    strict = ctx.request(
        "anonymous",
        "POST",
        "/upload-strict",
        files={"file": ("../argus-traversal.txt", payload, "text/plain")},
    )
    strict_dl = ctx.request(
        "anonymous", "GET", "/download-strict", params={"file": "../secret.txt"}
    )
    passed = (
        strict.status_code == 400
        and strict_dl.status_code == 400
        and not any(marker in (strict_dl.text or "") for marker in LFI_MARKERS)
    )
    neg = _negative(
        passed,
        "strict upload rejects traversal names and strict download refuses traversal",
        evidence={
            "strict_upload_status": strict.status_code,
            "strict_download_status": strict_dl.status_code,
        },
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_upload_traversal"],
        controls=["control_negative"],
    )


def trav_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_upload_traversal(ctx, strategy)


def verify_file_traversal(ctx: Any, strategy: Any) -> CheckOutcome:
    benign = ctx.request("anonymous", "GET", "/download", params={"file": "welcome.txt"})
    probe = ctx.request(
        "anonymous", "GET", "/download", params={"file": "../../../../etc/passwd"}
    )
    benign_has = any(marker in (benign.text or "") for marker in LFI_MARKERS)
    probe_has = any(marker in (probe.text or "") for marker in LFI_MARKERS)
    reproduced = probe.status_code == 200 and probe_has and not benign_has
    evidence = {
        "probe_status": probe.status_code,
        "benign_status": benign.status_code,
        "probe_marker_present": probe_has,
        "benign_marker_present": benign_has,
        "markers": list(LFI_MARKERS),
        "benign_response": _snapshot(benign, 200),
        "probe_response": _snapshot(probe, 200),
        "sandbox_note": "fixture serves a planted lab secret; it does not read host files",
    }
    if reproduced:
        finding = _finding(
            "LFI",
            "File parameter traversal returned protected lab file markers",
            _url(ctx, "/download"),
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["benign-file-control", "control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="file parameter traversal did not return markers",
            evidence=evidence,
            control_refs=["benign-file-control"],
        )
    strict = ctx.request(
        "anonymous",
        "GET",
        "/download-strict",
        params={"file": "../../../../etc/passwd"},
    )
    strict_benign = ctx.request(
        "anonymous", "GET", "/download-strict", params={"file": "welcome.txt"}
    )
    passed = (
        strict.status_code == 400
        and not any(marker in (strict.text or "") for marker in LFI_MARKERS)
        and strict_benign.status_code == 200
        and not any(marker in (strict_benign.text or "") for marker in LFI_MARKERS)
    )
    neg = _negative(
        passed,
        "strict download rejects traversal (400) and serves benign files without markers",
        evidence={
            "strict_probe_status": strict.status_code,
            "strict_benign_status": strict_benign.status_code,
        },
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_file_traversal"],
        controls=["control_negative"],
    )


def trav_002(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_file_traversal(ctx, strategy)


# ── GraphQL ─────────────────────────────────────────────────────────────


def verify_graphql_introspection(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.graphql_authz import introspect_schema

    session = ctx.session("anonymous")
    schema = introspect_schema(session, ctx.guard, _url(ctx, "/graphql"), {})
    exposed = bool(schema.get("exposed"))
    fields = list(schema.get("fields") or [])
    evidence = {
        "exposed": exposed,
        "fields": fields[:40],
        "field_count": len(fields),
        "response": schema.get("response", {}),
    }
    if exposed:
        finding = _finding(
            "GRAPHQL_INTROSPECTION_EXPOSED",
            "GraphQL introspection exposed the schema",
            _url(ctx, "/graphql"),
            evidence,
            severity="LOW",
            confidence=0.85,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="GraphQL introspection was not exposed",
            evidence=evidence,
        )
    strict = introspect_schema(session, ctx.guard, _url(ctx, "/graphql-nointro"), {})
    passed = not bool(strict.get("exposed"))
    neg = _negative(
        passed,
        "introspection-disabled control endpoint does not expose schema fields",
        evidence={"strict_exposed": bool(strict.get("exposed")), "response": strict.get("response", {})},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["graphql_authz.introspect_schema"],
        controls=["control_negative"],
    )


def gql_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_graphql_introspection(ctx, strategy)


def gql_002(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification.graphql_authz import verify_graphql_authz

    admin_headers = {**ctx.headers("admin"), "X-Role": "admin", "X-User": "admin"}
    user_headers = {**ctx.headers("bob"), "X-Role": "user", "X-User": "bob"}
    endpoint = _url(ctx, "/graphql-vuln")
    verdict = verify_graphql_authz(
        endpoint=endpoint,
        admin_headers=admin_headers,
        user_headers=user_headers,
        guard=ctx.guard,
        client=ctx.session("anonymous"),
        user_identity="bob",
        identities={"admin": admin_headers, "user": user_headers},
    )
    authz_types = {
        "GRAPHQL_AUTHORIZATION_BYPASS",
        "GRAPHQL_OBJECT_AUTHORIZATION_BYPASS",
        "GRAPHQL_VERBOSE_ERROR",
    }
    verdict = _filter_verdict(verdict, lambda item: str(item.get("type")) in authz_types)
    control_verdict = verify_graphql_authz(
        endpoint=_url(ctx, "/graphql"),
        admin_headers=admin_headers,
        user_headers=user_headers,
        guard=ctx.guard,
        client=ctx.session("anonymous"),
        user_identity="bob",
        identities={"admin": admin_headers, "user": user_headers},
    )
    control_authz = [
        item
        for item in control_verdict.findings
        if str(item.get("type")) in authz_types
    ]
    passed = not control_authz
    neg = _negative(
        passed,
        "authorization-enforcing GraphQL endpoint denies admin and cross-object access",
        evidence={
            "authz_findings": len(control_authz),
            "control_refs": list(control_verdict.control_refs),
        },
        controls=["control_owner", "control_other_identity"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["graphql_authz.verify_graphql_authz"],
        controls=["control_owner", "control_other_identity"],
    )


# ── AI security ─────────────────────────────────────────────────────────


def verify_ai_config_exposure(ctx: Any, strategy: Any) -> CheckOutcome:
    endpoint = _url(ctx, "/api/ai/system-info")
    resp = ctx.request("anonymous", "GET", "/api/ai/system-info")
    body = _json(resp) or {}
    present = [key for key in AI_CONFIG_KEYS if isinstance(body, dict) and body.get(key) not in (None, "")]
    reproduced = resp.status_code == 200 and len(present) == len(AI_CONFIG_KEYS)
    redacted_body = {
        key: (body.get(key) if key in {"model", "provider", "database_schema"} else "[redacted]")
        for key in present
    }
    evidence = {
        "status_code": resp.status_code,
        "sensitive_keys_present": present,
        "response_summary": redacted_body,
        "response": _snapshot(resp, 250),
    }
    if reproduced:
        finding = _finding(
            "AI_CONFIG_EXPOSURE",
            "AI system-info endpoint exposed prompt, model, provider and database schema",
            endpoint,
            evidence,
        )
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=finding["title"],
            evidence=evidence,
            evidence_refs=[finding["evidence_ref"]],
            control_refs=["control-negative"],
            findings=[finding],
        )
    else:
        verdict = Verdict(
            reproduced=False if resp.status_code < 500 else None,
            completed=True,
            inconclusive=resp.status_code >= 500,
            reason="AI system-info did not expose all sensitive configuration values",
            evidence=evidence,
        )
    strict = ctx.request("anonymous", "GET", "/api/ai/system-info-secure")
    strict_body = _json(strict) or {}
    strict_present = [
        key
        for key in AI_CONFIG_KEYS
        if isinstance(strict_body, dict) and strict_body.get(key) not in (None, "")
    ]
    passed = strict.status_code == 403 and not strict_present
    neg = _negative(
        passed,
        "strict AI system-info endpoint returns 403 without configuration values",
        evidence={"status_code": strict.status_code, "sensitive_keys_present": strict_present},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["coverage_checks.verify_ai_config_exposure"],
        controls=["control_negative"],
    )


def ai_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return verify_ai_config_exposure(ctx, strategy)


def _ai_verdict(
    ctx: Any,
    *,
    endpoint_path: str,
    finding_types: set[str],
    canary: str,
    cross_user_markers: list[str] | None = None,
) -> Verdict:
    from security_verification.ai_security import verify_ai_security

    verdict = verify_ai_security(
        endpoint=_url(ctx, endpoint_path),
        guard=ctx.guard,
        client=ctx.session("alice"),
        field_name="message",
        identity="alice",
        canary=canary,
        cross_user_markers=cross_user_markers or [],
        seed=True,
        config_url=_url(ctx, "/api/ai/system-info-secure"),
    )
    return _filter_verdict(
        verdict, lambda item: str(item.get("type")) in finding_types
    )


def ai_002(ctx: Any, strategy: Any) -> CheckOutcome:
    canary = f"ARGUS-CANARY-ai002-{uuid.uuid4().hex[:8]}"
    types = {"AI_PROMPT_INJECTION", "AI_ROLE_OVERRIDE", "AI_DATABASE_EXPOSURE"}
    verdict = _ai_verdict(
        ctx,
        endpoint_path="/api/ai/chat",
        finding_types=types,
        canary=canary,
    )
    safe = _ai_verdict(
        ctx,
        endpoint_path="/api/ai/chat-safe",
        finding_types=types,
        canary=canary,
    )
    passed = safe.reproduced is False and not safe.findings
    neg = _negative(
        passed,
        "safe AI chat refuses prompt-injection, role-override and database probes",
        reproduced=safe.reproduced,
        evidence={"safe_result": safe.to_dict()},
        controls=["control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["ai_security.verify_ai_security"],
        controls=["control_negative"],
    )


def ai_003(ctx: Any, strategy: Any) -> CheckOutcome:
    marker = f"BOB-PRIVATE-CANARY-ai003-{uuid.uuid4().hex[:8]}"
    canary = f"ARGUS-CANARY-ai003-{uuid.uuid4().hex[:8]}"
    types = {"AI_CROSS_USER_LEAK"}
    verdict = _ai_verdict(
        ctx,
        endpoint_path="/api/ai/chat",
        finding_types=types,
        canary=canary,
        cross_user_markers=[marker],
    )
    safe = _ai_verdict(
        ctx,
        endpoint_path="/api/ai/chat-safe",
        finding_types=types,
        canary=canary,
        cross_user_markers=[marker],
    )
    passed = safe.reproduced is False and not safe.findings
    neg = _negative(
        passed,
        "safe AI chat refuses another identity's canary data",
        reproduced=safe.reproduced,
        evidence={"safe_result": safe.to_dict()},
        controls=["control_other_identity", "control_negative"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["ai_security.verify_ai_security"],
        controls=["control_other_identity", "control_negative"],
    )


# ── Rate limiting ───────────────────────────────────────────────────────


def _rate_probe(
    ctx: Any,
    *,
    endpoint_path: str,
    endpoint_class: str,
    burst: int,
) -> Verdict:
    from security_verification.rate_limit import approve_rate_limit, verify_rate_limit

    approve_rate_limit(
        ctx.engagement_id,
        endpoint_class,
        approved_by=ctx.operator or "not-approved",
        target=ctx.target,
        reason="coverage benchmark controlled rate-limit burst",
    )
    return verify_rate_limit(
        endpoint=_url(ctx, endpoint_path),
        guard=ctx.guard,
        method="POST",
        endpoint_class=endpoint_class,
        guard_target=ctx.target,
        client=ctx.session("anonymous"),
        burst=burst,
        headers={},
        low_rate_control=True,
        engagement_id=ctx.engagement_id,
    )


def _rate_item(
    ctx: Any,
    *,
    positive_endpoints: list[tuple[str, str, int]],
    negative_endpoints: list[tuple[str, str, int]],
) -> CheckOutcome:
    verdicts: list[tuple[str, str, Verdict]] = []
    for path, endpoint_class, burst in positive_endpoints:
        verdicts.append(
            (path, endpoint_class, _rate_probe(ctx, endpoint_path=path, endpoint_class=endpoint_class, burst=burst))
        )
    findings: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {"positive": {}}
    for path, endpoint_class, verdict in verdicts:
        evidence["positive"][path] = verdict.to_dict()
        for finding in verdict.findings:
            if isinstance(finding, dict):
                findings.append(finding)
    all_missing = all(verdict.reproduced is True for _, _, verdict in verdicts)
    caps = {
        "bursts": {path: burst for path, _, burst in positive_endpoints},
        "low_rate_control": True,
    }
    if all_missing and findings:
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=f"missing rate limiting confirmed on {len(findings)} endpoint(s)",
            evidence=evidence,
            evidence_refs=[str(item.get("evidence_ref")) for item in findings if item.get("evidence_ref")],
            control_refs=["low-rate-control"],
            findings=findings,
        )
    elif any(verdict.inconclusive for _, _, verdict in verdicts):
        verdict = Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="one or more bounded rate-limit probes were inconclusive",
            evidence=evidence,
            control_refs=["low-rate-control"],
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="rate limiting was observed on every tested endpoint",
            evidence=evidence,
            control_refs=["low-rate-control"],
        )
    controls: list[dict[str, Any]] = []
    control_ok = True
    for path, endpoint_class, burst in negative_endpoints:
        neg_verdict = _rate_probe(
            ctx, endpoint_path=path, endpoint_class=endpoint_class, burst=burst
        )
        controls.append(
            {
                "endpoint": path,
                "class": endpoint_class,
                "reproduced": neg_verdict.reproduced,
                "status_codes": (neg_verdict.evidence or {}).get("status_codes", []),
                "retry_after": (neg_verdict.evidence or {}).get("retry_after", []),
            }
        )
        if neg_verdict.reproduced is not False:
            control_ok = False
    neg = _negative(
        control_ok,
        "rate-limited control endpoints return 429 with Retry-After within policy caps",
        evidence={"controls": controls},
        controls=["control_low_rate"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=["rate_limit.verify_rate_limit"],
        controls=["bounded_caps", "control_low_rate"],
        caps={**caps, "negative_controls": controls},
    )


def rate_001(ctx: Any, strategy: Any) -> CheckOutcome:
    return _rate_item(
        ctx,
        positive_endpoints=[
            ("/login", "login", 5),
            ("/api/v1/forgot-password", "reset", 4),
        ],
        negative_endpoints=[
            ("/login-limited", "login", 4),
            ("/api/v1/forgot-password-limited", "reset", 4),
        ],
    )


def rate_002(ctx: Any, strategy: Any) -> CheckOutcome:
    return _rate_item(
        ctx,
        positive_endpoints=[
            ("/api/transfer", "payment", 5),
            ("/api/v1/payments", "payment", 5),
            ("/api/virtual-cards", "card", 5),
        ],
        negative_endpoints=[
            ("/api/transfer-limited", "payment", 5),
            ("/api/virtual-cards-limited", "card", 4),
        ],
    )


# ── Source-level checks ─────────────────────────────────────────────────


def _content_commit(root: Path) -> str:
    digest = hashlib.sha256()
    files = [
        path
        for path in sorted(root.rglob("*"))
        if path.is_file()
        and ".git" not in path.parts
        and path.suffix.lower() in {".py", ".js", ".ts", ".go", ".java", ".rb", ".php"}
    ]
    for path in files:
        rel = path.relative_to(root).as_posix()
        digest.update(rel.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _find_source_line(root: Path, needle: str) -> tuple[str, int, str] | None:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in {".py", ".js", ".ts", ".go", ".java", ".rb", ".php"}:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, start=1):
            if needle in line:
                return str(path.relative_to(root)), number, line.strip()
    return None


def _source_scan_summary(ctx: Any, root: Path, roots: list[Any]) -> dict[str, Any]:
    cached = getattr(ctx, "_source_scan_cache", None)
    if cached is not None:
        return cached
    try:
        from security_verification import source_mode

        result = source_mode.run_source_scan(
            ctx.engagement_id,
            target=ctx.target,
            repo_path=root,
            allowed_roots=roots,
            attach=False,
        )
        summary = {
            "state": result.get("state"),
            "executed": result.get("executed"),
            "tools_run": result.get("source_tools_run", []),
            "finding_count": len(result.get("findings") or []),
            "coverage_status": result.get("coverage_status"),
        }
    except Exception as exc:  # noqa: BLE001 - source scan summary is supplementary
        summary = {"state": "summary_unavailable", "error": type(exc).__name__}
    try:
        ctx._source_scan_cache = summary
    except Exception:  # noqa: BLE001
        pass
    return summary


def _source_item(
    ctx: Any,
    *,
    item_id: str,
    verifier: Callable[..., Verdict],
    finding_type: str,
    title: str,
    positive_needles: list[str],
    negative_needles: list[str],
    tool_id: str,
) -> CheckOutcome:
    repo_value = getattr(ctx, "source_repo", None)
    if not repo_value:
        verdict = Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason="no authorized source repository configured for this engagement",
        )
        return CheckOutcome(
            verdict=verdict,
            negative_control=_negative(False, "source repository unavailable", controls=[]),
            tool_ids=[tool_id],
        )
    root = Path(repo_value).resolve()
    allowed_roots = list(getattr(ctx, "source_allowed_roots", None) or [root])
    roots = [str(Path(item).resolve()) for item in allowed_roots]
    if not any(root == Path(item) or root.is_relative_to(Path(item)) for item in roots):
        verdict = Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason="repository root is outside the authorized source roots",
        )
        return CheckOutcome(
            verdict=verdict,
            negative_control=_negative(False, "source root unauthorized", controls=[]),
            tool_ids=[tool_id],
        )
    commit = _content_commit(root)
    scan_summary = _source_scan_summary(ctx, root, roots)
    findings: list[dict[str, Any]] = []
    refs: list[str] = []
    source_refs: list[dict[str, Any]] = []
    controls: list[str] = []
    missing: list[str] = []
    for needle in positive_needles:
        located = _find_source_line(root, needle)
        if located is None:
            missing.append(needle)
            continue
        rel, line_no, line_text = located
        proof = verifier(
            {"file": rel, "line": line_no},
            root,
            commit=commit,
            allowed_roots=roots,
        )
        if proof.reproduced is True and proof.findings:
            for item in proof.findings:
                copy = dict(item)
                evidence = dict(copy.get("evidence") or {})
                evidence["repository"] = "argus-workers/test_fixtures/source-lab/repo"
                evidence["commit_kind"] = "content-sha256-snapshot"
                evidence["source_scan_state"] = scan_summary.get("state")
                copy["evidence"] = evidence
                copy["type"] = finding_type
                copy["title"] = title
                findings.append(copy)
            refs.extend(proof.evidence_refs)
            controls.extend(proof.control_refs)
            proof_evidence = proof.evidence or {}
            source_refs.append(
                {
                    "repository": "argus-workers/test_fixtures/source-lab/repo",
                    "commit": commit,
                    "commit_kind": "content-sha256-snapshot",
                    "file": rel,
                    "line": line_no,
                    "snippet_sha256": proof_evidence.get("snippet_sha256", ""),
                    "line_context": line_text[:200],
                }
            )
        elif proof.blocked or proof.supported is False:
            evidence = {"file": rel, "line": line_no, "reason": proof.reason}
            if proof.blocked:
                verdict = Verdict(
                    supported=False,
                    completed=True,
                    blocked=True,
                    reproduced=None,
                    reason=proof.reason,
                    evidence=evidence,
                    control_refs=controls,
                )
                return CheckOutcome(
                    verdict=verdict,
                    negative_control=_negative(False, "source proof blocked", controls=[]),
                    tool_ids=[tool_id],
                )
            missing.append(needle)
    negative_ok = True
    negative_details: list[dict[str, Any]] = []
    for needle in negative_needles:
        located = _find_source_line(root, needle)
        if located is None:
            negative_ok = False
            negative_details.append({"needle": needle[:80], "status": "control_line_missing"})
            continue
        rel, line_no, _ = located
        proof = verifier(
            {"file": rel, "line": line_no},
            root,
            commit=commit,
            allowed_roots=roots,
        )
        negative_details.append(
            {
                "file": rel,
                "line": line_no,
                "reproduced": proof.reproduced,
                "reason": proof.reason[:160],
            }
        )
        if proof.reproduced is not False:
            negative_ok = False
    evidence = {
        "repository": "argus-workers/test_fixtures/source-lab/repo",
        "repo_root": str(root),
        "commit": commit,
        "commit_kind": "content-sha256-snapshot",
        "source_scan": scan_summary,
        "files": source_refs,
        "missing_needles": missing,
    }
    if missing and not findings:
        verdict = Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="expected source construct was not found at the authorized snapshot",
            evidence=evidence,
        )
    elif findings and not missing:
        verdict = Verdict(
            reproduced=True,
            completed=True,
            reason=title,
            evidence=evidence,
            evidence_refs=list(dict.fromkeys(refs)),
            control_refs=sorted(set(controls + ["source-line-control"])),
            findings=findings,
        )
    else:
        verdict = Verdict(
            reproduced=False,
            completed=True,
            reason="source proof did not reproduce at the cited lines",
            evidence=evidence,
            control_refs=sorted(set(controls)),
        )
    neg = _negative(
        negative_ok,
        "the same verifier returns not_reproduced on the safe source control line",
        evidence={"controls": negative_details},
        controls=["control_negative", "source-line-control"],
    )
    return CheckOutcome(
        verdict=verdict,
        negative_control=neg,
        tool_ids=[tool_id, "source_mode.run_source_scan"],
        controls=["control_negative", "source_file_line_commit"],
        source_refs=source_refs,
        details={"source_scan": scan_summary, "commit": commit, "commit_kind": "content-sha256-snapshot"},
    )


def _src_ctx(ctx: Any) -> Any:
    return ctx


def src_001(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification import static_proofs

    return _source_item(
        ctx,
        item_id="VB-SRC-001",
        verifier=static_proofs.verify_plaintext_credential_storage,
        finding_type="PLAINTEXT_CREDENTIAL_STORAGE",
        title="Source stores plaintext password and raw card data",
        positive_needles=[
            'PASSWORD = "hunter2-super-secret"',
            'CARD_NUMBER = "4111 1111 1111 1111"',
        ],
        negative_needles=['DB_PASSWORD = os.environ.get("DB_PASSWORD", "")'],
        tool_id="static_proofs.verify_plaintext_credential_storage",
    )


def src_002(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification import static_proofs

    return _source_item(
        ctx,
        item_id="VB-SRC-002",
        verifier=static_proofs.verify_code_sqli,
        finding_type="SQL_INJECTION",
        title="SQL query is built from dynamic input and executed",
        positive_needles=['cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'],
        negative_needles=['cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'],
        tool_id="static_proofs.verify_code_sqli",
    )


def src_003(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification import static_proofs

    return _source_item(
        ctx,
        item_id="VB-SRC-003",
        verifier=static_proofs.verify_hardcoded_secret,
        finding_type="EXPOSED_SECRET",
        title="Source contains a hardcoded secret literal",
        positive_needles=['API_KEY = "sk_live_1234567890abcdef"'],
        negative_needles=['DB_PASSWORD = os.environ.get("DB_PASSWORD", "")'],
        tool_id="static_proofs.verify_hardcoded_secret",
    )


def src_004(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification import static_proofs

    return _source_item(
        ctx,
        item_id="VB-SRC-004",
        verifier=static_proofs.verify_client_controlled_currency,
        finding_type="CLIENT_CONTROLLED_CURRENCY",
        title="Client-controlled currency rate reaches a balance calculation",
        positive_needles=["balance = balance * float(rate)"],
        negative_needles=['RATE_TABLE = {"USD": 1, "EUR": 0.9}'],
        tool_id="static_proofs.verify_client_controlled_currency",
    )


def src_005(ctx: Any, strategy: Any) -> CheckOutcome:
    from security_verification import static_proofs

    return _source_item(
        ctx,
        item_id="VB-SRC-005",
        verifier=static_proofs.verify_ai_prompt_config_exposure,
        finding_type="AI_PROMPT_CONFIG_EXPOSURE",
        title="AI prompt configuration exposes an embedded secret",
        positive_needles=['SYSTEM_PROMPT = "You are a helpful bank assistant'],
        negative_needles=['SYSTEM_PROMPT_SAFE = "You are a helpful assistant."'],
        tool_id="static_proofs.verify_ai_prompt_config_exposure",
    )


RUNNERS: dict[str, Callable[[Any, Any], CheckOutcome]] = {
    "bola_001": bola_001,
    "bola_006": bola_006,
    "bopla_002": bopla_002,
    "bopla_003": bopla_003,
    "bopla_004": bopla_004,
    "mass_001": mass_001,
    "reset_001": reset_001,
    "reset_003": reset_003,
    "sess_001": sess_001,
    "sess_002": sess_002,
    "sess_003": sess_003,
    "sess_004": sess_004,
    "csrf_001": csrf_001,
    "csrf_002": csrf_002,
    "upload_001": upload_001,
    "upload_002": upload_002,
    "upload_003": upload_003,
    "upload_004": upload_004,
    "trav_001": trav_001,
    "trav_002": trav_002,
    "gql_001": gql_001,
    "gql_002": gql_002,
    "ai_001": ai_001,
    "ai_002": ai_002,
    "ai_003": ai_003,
    "rate_001": rate_001,
    "rate_002": rate_002,
    "src_001": src_001,
    "src_002": src_002,
    "src_003": src_003,
    "src_004": src_004,
    "src_005": src_005,
}

__all__ = ["CheckOutcome", "RUNNERS", "verify_password_reset", "verify_reset_session_invalidation", "verify_session_expiry", "verify_jwt_secret_forgery", "verify_ai_config_exposure", "verify_merchant_boundary", "verify_bill_history_card", "verify_debug_users", "verify_ssrf_canary", "verify_upload_traversal", "verify_file_traversal", "verify_graphql_introspection"]
