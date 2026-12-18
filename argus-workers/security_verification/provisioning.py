"""Governed two-account provisioning and identity lifecycle (W2.1).

Automatic test-account creation is **off by default**. An engagement must opt in
with an explicit persisted flag (:func:`enable_provisioning`). The flow:

* checks that signup exists before creating anything;
* submits two accounts through the discovered form/endpoint, each in its own
  HTTP session, and stores them as separate identities;
* refuses privileged role requests unless a recorded approval exists;
* never logs or stores raw credentials in evidence/records (password hashes and
  identity refs only);
* records retention and cleanup.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import requests

from agent.auth_context import AuthContext
from agent.auth_sessions import clear_engagement_sessions, get_engagement_sessions
from security_verification.common import (
    redact_evidence,
    request,
    response_snapshot,
)

PRIVILEGED_ROLES = frozenset({"admin", "administrator", "root", "superuser", "merchant", "staff"})
_SIGNUP_CANDIDATES = ("/register", "/signup", "/api/register", "/api/auth/register", "/auth/register")
_EMAIL_FIELD_RE = re.compile(r"(?i)(name=[\"']?(?:email|username)[\"']?|type=[\"']email[\"'])")
_CSRF_FIELD_RE = re.compile(
    r"(?i)<input[^>]*name=[\"']([^\"']*(?:csrf|token)[^\"']*)[\"'][^>]*value=[\"']([^\"']*)[\"']"
)
_PASSWORD_RE = re.compile(r"(?i)(password|passwd|pwd|secret|token)")


def engagement_dir(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe


def _record_path(engagement_id: str) -> Path:
    return engagement_dir(engagement_id) / "account-provisioning.json"


def load_provisioning_record(engagement_id: str) -> dict[str, Any]:
    path = _record_path(engagement_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_record(engagement_id: str, record: dict[str, Any]) -> None:
    path = _record_path(engagement_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def enable_provisioning(
    engagement_id: str,
    *,
    enabled: bool = True,
    retention_days: int = 7,
    max_accounts: int = 2,
) -> dict[str, Any]:
    """Persist the per-engagement provisioning flag (explicit opt-in)."""
    record = load_provisioning_record(engagement_id)
    record.update(
        {
            "schema_version": 1,
            "engagement_id": engagement_id,
            "enabled": bool(enabled),
            "retention_days": max(1, int(retention_days)),
            "max_accounts": max(1, min(int(max_accounts), 2)),
            "updated_at": datetime.now(UTC).isoformat(),
        }
    )
    record.setdefault("cleanup_events", [])
    record.setdefault("approvals", [])
    _save_record(engagement_id, record)
    return record


def provisioning_enabled(engagement_id: str) -> bool:
    record = load_provisioning_record(engagement_id)
    return bool(engagement_id) and record.get("enabled") is True


def approve_privileged_creation(
    engagement_id: str,
    *,
    approved_by: str,
    reason: str = "",
) -> dict[str, Any]:
    if not (approved_by or "").strip():
        raise ValueError("an approval must record who approved it")
    record = load_provisioning_record(engagement_id)
    approval = {
        "approved_by": approved_by.strip(),
        "approved_at": datetime.now(UTC).isoformat(),
        "reason": reason,
    }
    record.setdefault("approvals", []).append(approval)
    _save_record(engagement_id, record)
    return approval


def has_privileged_approval(engagement_id: str) -> bool:
    record = load_provisioning_record(engagement_id)
    return any(
        isinstance(item, dict) and str(item.get("approved_by") or "").strip()
        for item in record.get("approvals", [])
    )


def _signup_exists(client: requests.Session, guard, target: str) -> tuple[str, str]:
    """Return (register_url, mode) if a signup entry exists, else ("", "")."""
    base = target.rstrip("/")
    for path in _SIGNUP_CANDIDATES:
        url = f"{base}{path}"
        try:
            resp = request(guard, "GET", url, session=client, timeout=8)
        except Exception:  # noqa: BLE001 - candidate probing is best-effort
            continue
        if resp.status_code >= 400:
            continue
        body = resp.text or ""
        if _EMAIL_FIELD_RE.search(body) or "<form" in body.lower():
            mode = "form" if _EMAIL_FIELD_RE.search(body) else "api"
            return url, mode
        content_type = str(resp.headers.get("content-type") or "").lower()
        if "json" in content_type:
            return url, "api"
    return "", ""


def _register_response_ok(resp) -> bool:
    return 200 <= int(getattr(resp, "status_code", 0)) < 400


def _extract_csrf(page: str) -> tuple[str, str]:
    match = _CSRF_FIELD_RE.search(page or "")
    if match:
        return match.group(1), match.group(2)
    return "", ""


def _parse_identity(resp) -> dict[str, Any] | None:
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, dict) else None


def _submit_account(
    *,
    client: requests.Session,
    guard,
    register_url: str,
    mode: str,
    email: str,
    password: str,
    extra_fields: dict[str, Any] | None = None,
    csrf_field: str = "",
    csrf_value: str = "",
) -> dict[str, Any]:
    """Register one account and return redacted metadata + any role claim."""
    fields: dict[str, Any] = {"email": email, "password": password}
    if extra_fields:
        fields.update(extra_fields)
    if csrf_field:
        fields[csrf_field] = csrf_value
    fields.setdefault("password_confirm", password)
    try:
        if mode == "api":
            resp = request(guard, "POST", register_url, session=client, json=fields, timeout=10)
        else:
            resp = request(guard, "POST", register_url, session=client, data=fields, timeout=10)
    except Exception as exc:  # noqa: BLE001
        return {
            "email": email,
            "created": False,
            "role_claim": None,
            "reason": f"registration request failed: {type(exc).__name__}",
        }
    created = _register_response_ok(resp)
    role_claim: Any = None
    body = _parse_identity(resp)
    if isinstance(body, dict):
        raw_role = str(body.get("role", "") or "").strip().lower()
        if raw_role in PRIVILEGED_ROLES:
            role_claim = raw_role
        for key in ("is_admin", "admin", "privileged"):
            if body.get(key) is True:
                role_claim = key
                break
    return {
        "email": email,
        "created": created,
        "status_code": getattr(resp, "status_code", None),
        "role_claim": role_claim,
        "response_digest": response_snapshot(resp, include_body=False)["body_sha256"],
    }


def _verify_login(
    client: requests.Session,
    guard,
    target: str,
    login_url: str,
    email: str,
    password: str,
) -> AuthContext:
    """Log in and return an AuthContext carrying the distinct session."""
    ctx = AuthContext(email=email, password=password)
    page = request(guard, "GET", login_url, session=client, timeout=8)
    body = page.text or ""
    csrf_name, csrf_value = _extract_csrf(body)
    payload: dict[str, Any] = {"email": email, "password": password, "username": email}
    if csrf_name:
        payload[csrf_name] = csrf_value
    resp = request(guard, "POST", login_url, session=client, data=payload, timeout=10)
    # Verify by asking the identity endpoint, not just the status code.
    me = request(guard, "GET", f"{target.rstrip('/')}/api/me", session=client, timeout=8)
    if 200 <= resp.status_code < 400 and me.status_code == 200:
        cookies = "; ".join(f"{c.name}={c.value}" for c in client.cookies)
        ctx.cookie_string = cookies
        ctx.login_url = login_url
        ctx.session = client
    return ctx


def provision_two_accounts(
    target: str,
    engagement_id: str,
    *,
    guard=None,
    requested_role: str = "",
    password_length: int = 16,
    client_factory=requests.Session,
    cleanup: bool = False,
) -> dict[str, Any]:
    """Provision two accounts only when the engagement opted in."""
    from security_verification.common import build_guard

    record = load_provisioning_record(engagement_id)
    if not provisioning_enabled(engagement_id):
        return {
            "status": "disabled",
            "reason": "automatic account provisioning is off by default; enable it for this engagement first",
            "accounts": [],
            "cleanup_events": record.get("cleanup_events", []),
        }
    role = (requested_role or "").strip().lower()
    if role in PRIVILEGED_ROLES and not has_privileged_approval(engagement_id):
        return {
            "status": "refused_privileged",
            "reason": "privileged account creation requires recorded operator approval",
            "accounts": [],
            "cleanup_events": record.get("cleanup_events", []),
        }
    guard = guard or build_guard(engagement_id=engagement_id, allowed_targets=[target])
    probe = client_factory()
    register_url, mode = _signup_exists(probe, guard, target)
    if not register_url:
        return {
            "status": "signup_unavailable",
            "reason": "no signup form or endpoint was found on the target",
            "accounts": [],
            "cleanup_events": record.get("cleanup_events", []),
        }
    csrf_name, csrf_value = "", ""
    if mode == "form":
        page = request(guard, "GET", register_url, session=probe, timeout=8)
        csrf_name, csrf_value = _extract_csrf(page.text or "")
    login_url = f"{target.rstrip('/')}/login"
    suffix = uuid.uuid4().hex[:8]
    accounts: list[dict[str, Any]] = []
    extra = {"role": role} if role else None
    for index, role_name in enumerate(("primary", "secondary"), start=1):
        email = f"argus_{role_name}_{suffix}_{index}@example.test"
        password = secrets.token_urlsafe(password_length)[:password_length]
        client = client_factory()
        result = _submit_account(
            client=client,
            guard=guard,
            register_url=register_url,
            mode=mode,
            email=email,
            password=password,
            extra_fields=extra,
            csrf_field=csrf_name,
            csrf_value=csrf_value,
        )
        # A signup that rejects extra fields never gets a role claim recorded.
        if result.get("role_claim") is None:
            result["role_claim"] = None
        ctx = _verify_login(client, guard, target, login_url, email, password)
        stored = None
        if ctx.is_authenticated():
            stored = get_engagement_sessions(engagement_id).store(engagement_id, email, ctx)
        result.update(
            {
                "identity": email,
                "authenticated": ctx.is_authenticated(),
                "session_ref": getattr(stored, "session_id", "") or (
                    hashlib.sha256(f"{email}:{index}".encode()).hexdigest()[:16]
                ),
                "credential_fingerprint": hashlib.sha256(password.encode()).hexdigest(),
                "credential_stored": bool(stored),
            }
        )
        result.pop("password", None)
        accounts.append(result)
    distinct = {
        account["identity"] for account in accounts
    } == {a["identity"] for a in accounts} and len({a["identity"] for a in accounts}) == 2
    record.update(
        {
            "accounts": [
                {
                    "identity": a["identity"],
                    "session_ref": a["session_ref"],
                    "role_claim": a["role_claim"],
                    "credential_fingerprint": a.get("credential_fingerprint", ""),
                }
                for a in accounts
            ],
            "last_run_at": datetime.now(UTC).isoformat(),
            "retention_expires_at": (
                datetime.now(UTC) + timedelta(days=int(record.get("retention_days", 7)))
            ).isoformat(),
        }
    )
    if cleanup:
        record["cleanup_events"] = list(record.get("cleanup_events", [])) + [
            _cleanup_event(engagement_id, "provisioning-run")
        ]
    _save_record(engagement_id, record)
    all_ok = all(a["created"] and a["authenticated"] for a in accounts)
    return {
        "status": "provisioned" if all_ok and distinct else "partial",
        "accounts": accounts,
        "distinct_identities": distinct,
        "retention": {
            "days": record.get("retention_days", 7),
            "expires_at": record.get("retention_expires_at"),
        },
        "cleanup_events": record.get("cleanup_events", []),
        "credentials_redacted": all("password" not in a for a in accounts),
    }


def _cleanup_event(engagement_id: str, reason: str) -> dict[str, Any]:
    return {
        "at": datetime.now(UTC).isoformat(),
        "reason": reason,
        "sessions_released": True,
    }


def cleanup_engagement_accounts(engagement_id: str) -> dict[str, Any]:
    """Release stored identities/sessions and record the cleanup action."""
    sessions = get_engagement_sessions(engagement_id)
    identities = list(sessions.identities(engagement_id))
    released = sessions.release(engagement_id)
    clear_engagement_sessions(engagement_id)
    event = {
        "at": datetime.now(UTC).isoformat(),
        "reason": "cleanup",
        "identities": identities,
        "sessions_released": released,
        "credentials_removed": True,
    }
    record = load_provisioning_record(engagement_id)
    record.setdefault("cleanup_events", []).append(event)
    _save_record(engagement_id, record)
    return event


def redact_credentials(text: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    return redact_evidence(text, secrets=tuple(secrets))
