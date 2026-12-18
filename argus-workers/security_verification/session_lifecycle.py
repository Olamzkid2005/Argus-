"""Session lifecycle verification: logout replay, expiry and browser token storage (W4.1)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from security_verification.common import (
    Verdict,
    evidence_digest,
    request,
    response_snapshot,
)

DENIED_STATUSES = frozenset({401, 403, 404})


def browser_token_storage(
    url: str, *, storage_reader: Callable[[str], dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Report token storage from a browser, never inferred from HTTP headers.

    A caller may inject a browser reader (for tests or a browser worker). When
    no browser engine is available the result is explicitly unavailable —
    absence of browser evidence is never reported as "no tokens in storage".
    """
    if storage_reader is not None:
        data = storage_reader(url)
        return {
            "available": True,
            "url": url,
            "localStorage": dict(data.get("localStorage") or {}),
            "sessionStorage": dict(data.get("sessionStorage") or {}),
            "url_tokens": list(data.get("url_tokens") or []),
        }
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False,
            "url": url,
            "reason": f"browser engine unavailable: {type(exc).__name__}",
        }
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page()
            page.goto(url, wait_until="networkidle", timeout=30000)
            data = page.evaluate(
                """() => ({
                    localStorage: Object.assign({}, window.localStorage),
                    sessionStorage: Object.assign({}, window.sessionStorage),
                    url_tokens: window.location.href.includes('token=') ? [window.location.href] : [],
                })"""
            )
            browser.close()
        return {"available": True, "url": url, **data}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "url": url, "reason": f"browser read failed: {type(exc).__name__}"}


def token_storage_findings(storage: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings for tokens stored in browser-accessible storage."""
    if not storage.get("available"):
        return []
    found: list[dict[str, Any]] = []
    for store_name in ("localStorage", "sessionStorage"):
        for key, value in dict(storage.get(store_name) or {}).items():
            lowered = str(key).lower()
            text = str(value)
            if any(marker in lowered for marker in ("token", "jwt", "auth", "session")) or text.count(".") == 2:
                found.append(
                    {
                        "type": "SESSION_TOKEN_IN_BROWSER_STORAGE",
                        "severity": "MEDIUM",
                        "storage": store_name,
                        "key": str(key),
                        "value_length": len(text),
                    }
                )
    for url in storage.get("url_tokens") or []:
        found.append(
            {
                "type": "SESSION_TOKEN_IN_URL",
                "severity": "MEDIUM",
                "url": str(url),
            }
        )
    return found


def cookie_flag_findings(set_cookie_header: str) -> list[dict[str, Any]]:
    """Cookie attribute findings from an observed Set-Cookie header."""
    lowered = (set_cookie_header or "").lower()
    missing = [
        flag
        for flag in ("httponly", "samesite")
        if flag not in lowered
    ]
    if "secure" not in lowered:
        missing.append("secure")
    if not missing:
        return []
    return [
        {
            "type": "SESSION_COOKIE_FLAGS",
            "severity": "LOW",
            "missing_attributes": missing,
        }
    ]


def verify_session_lifecycle(
    *,
    guard,
    target: str,
    protected_url: str,
    logout_url: str,
    session_headers: dict[str, str],
    client=None,
    expired_headers: dict[str, str] | None = None,
    storage_url: str = "",
    storage_reader: Callable[[str], dict[str, Any]] | None = None,
    set_cookie_header: str = "",
    login_url: str = "",
    expiry_credentials: dict[str, Any] | None = None,
    idle_timeout_seconds: float = 0,
    absolute_timeout_seconds: float = 0,
    expiry_wait_seconds: float | None = None,
) -> Verdict:
    """Control -> logout -> old-session replay, expiry replay and browser storage."""
    import time

    import requests

    session = client or requests.Session()
    findings: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    evidence: dict[str, Any] = {}
    inconclusive = False

    try:
        control = request(guard, "GET", protected_url, session=session, headers=session_headers, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return Verdict(
            reproduced=None, completed=True, inconclusive=True,
            reason=f"pre-logout control failed: {type(exc).__name__}",
        )
    control_snapshot = response_snapshot(control, max_chars=400)
    evidence["control"] = control_snapshot
    if control.status_code != 200:
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="pre-logout control request was not accepted; cannot test logout invalidation",
            evidence=evidence,
        )
    control_refs.append("pre-logout-control")
    control_body = control.text or ""

    try:
        logout_resp = request(guard, "POST", logout_url, session=session, headers=session_headers, timeout=8)
    except Exception as exc:  # noqa: BLE001
        logout_resp = None
        evidence["logout_error"] = type(exc).__name__
    if logout_resp is not None:
        evidence["logout_response"] = response_snapshot(logout_resp, max_chars=200)

    try:
        replay = request(guard, "GET", protected_url, session=session, headers=session_headers, timeout=8)
    except Exception:  # noqa: BLE001
        inconclusive = True
    else:
        replay_snapshot = response_snapshot(replay, max_chars=400)
        evidence["logout_replay"] = replay_snapshot
        if replay.status_code == 200 and (replay.text or "") and control_body[:80] in (replay.text or ""):
            evidence["replay_status"] = 200
            ref = evidence_digest(
                {
                    "control": control_snapshot,
                    "logout": evidence.get("logout_response"),
                    "replay": replay_snapshot,
                }
            )
            evidence_refs.append(ref)
            findings.append(
                {
                    "type": "SESSION_LOGOUT_NOT_INVALIDATED",
                    "title": "Session cookie remained valid after logout",
                    "severity": "HIGH",
                    "endpoint": protected_url,
                    "confidence": 0.9,
                    "evidence": {
                        "control_response": control_snapshot,
                        "logout_response": evidence.get("logout_response"),
                        "replay_response": replay_snapshot,
                    },
                    "evidence_ref": ref,
                }
            )
        elif replay.status_code in DENIED_STATUSES or replay.status_code in (302, 303):
            control_refs.append("post-logout-replay-denied")
        else:
            inconclusive = True

    if expired_headers:
        try:
            expired = request(guard, "GET", protected_url, session=session, headers=expired_headers, timeout=8)
        except Exception:  # noqa: BLE001
            inconclusive = True
        else:
            expired_snapshot = response_snapshot(expired, max_chars=400)
            evidence["expired_replay"] = expired_snapshot
            if expired.status_code == 200 and (expired.text or "").strip():
                ref = evidence_digest(
                    {"control": control_snapshot, "expired": expired_snapshot}
                )
                evidence_refs.append(ref)
                findings.append(
                    {
                        "type": "SESSION_EXPIRED_ACCEPTED",
                        "title": "Expired session was accepted",
                        "severity": "HIGH",
                        "endpoint": protected_url,
                        "confidence": 0.9,
                        "evidence": {
                            "control_response": control_snapshot,
                            "expired_response": expired_snapshot,
                        },
                        "evidence_ref": ref,
                    }
                )
            elif expired.status_code in DENIED_STATUSES:
                control_refs.append("expired-session-denied")

    # Idle and absolute expiry are measured on fresh short-TTL sessions, so a
    # test never needs a long real-world timeout.
    expiry_policy: dict[str, Any] = {}
    if login_url and expiry_credentials:
        for kind, timeout in (
            ("idle", float(idle_timeout_seconds or 0)),
            ("absolute", float(absolute_timeout_seconds or 0)),
        ):
            if timeout <= 0:
                continue
            fresh = requests.Session()
            payload = {
                **dict(expiry_credentials),
                "ttl": timeout,
                "mode": kind,
            }
            try:
                login_resp = request(
                    guard, "POST", login_url, session=fresh, json=payload, timeout=8
                )
            except Exception as exc:  # noqa: BLE001
                inconclusive = True
                expiry_policy[kind] = {
                    "status": "error",
                    "reason": type(exc).__name__,
                }
                continue
            if login_resp.status_code >= 400:
                inconclusive = True
                expiry_policy[kind] = {
                    "status": "inconclusive",
                    "reason": f"expiry login returned {login_resp.status_code}",
                }
                continue
            fresh_headers = {
                "Cookie": "; ".join(f"{c.name}={c.value}" for c in fresh.cookies)
            }
            # For absolute expiry, make a request inside the window so idle
            # expiry cannot explain the later rejection.
            if kind == "absolute":
                try:
                    request(
                        guard, "GET", protected_url, session=fresh,
                        headers=fresh_headers, timeout=8,
                    )
                except Exception:  # noqa: BLE001
                    pass
            wait = (
                float(expiry_wait_seconds)
                if expiry_wait_seconds is not None
                else timeout + 0.25
            )
            time.sleep(max(0.0, wait))
            try:
                replay = request(
                    guard, "GET", protected_url, session=fresh,
                    headers=fresh_headers, timeout=8,
                )
            except Exception as exc:  # noqa: BLE001
                inconclusive = True
                expiry_policy[kind] = {
                    "status": "error",
                    "reason": type(exc).__name__,
                }
                continue
            snapshot = response_snapshot(replay, max_chars=400)
            accepted = replay.status_code == 200 and bool((replay.text or "").strip())
            expiry_policy[kind] = {
                "timeout_seconds": timeout,
                "status_code": replay.status_code,
                "accepted": accepted,
                "response": snapshot,
            }
            if accepted:
                ref = evidence_digest(
                    {
                        "control": control_snapshot,
                        "expiry_kind": kind,
                        "timeout_seconds": timeout,
                        "replay": snapshot,
                    }
                )
                evidence_refs.append(ref)
                kind_label = "Idle" if kind == "idle" else "Absolute"
                findings.append(
                    {
                        "type": f"SESSION_{kind.upper()}_EXPIRY_ACCEPTED",
                        "title": f"{kind_label} expired session was accepted",
                        "severity": "HIGH",
                        "endpoint": protected_url,
                        "confidence": 0.9,
                        "evidence": {
                            "control_response": control_snapshot,
                            "expiry_kind": kind,
                            "timeout_seconds": timeout,
                            "expired_response": snapshot,
                        },
                        "evidence_ref": ref,
                    }
                )
            elif replay.status_code in DENIED_STATUSES:
                control_refs.append(f"{kind}-expiry-denied")
            else:
                inconclusive = True
    if expiry_policy:
        evidence["expiry_policy"] = expiry_policy

    storage: dict[str, Any] = {
        "available": False,
        "reason": "browser storage not collected",
    }
    if storage_url:
        storage = browser_token_storage(storage_url, storage_reader=storage_reader)
        evidence["browser_storage"] = storage
        storage_findings = token_storage_findings(storage)
        for item in storage_findings:
            ref = evidence_digest(item)
            evidence_refs.append(ref)
            findings.append(
                {
                    "type": item["type"],
                    "title": "Session token stored in browser-accessible storage",
                    "severity": item.get("severity", "MEDIUM"),
                    "endpoint": storage_url,
                    "confidence": 0.9,
                    "evidence": item,
                    "evidence_ref": ref,
                }
            )
        if not storage.get("available"):
            inconclusive = True

    if set_cookie_header:
        cookie_findings = cookie_flag_findings(set_cookie_header)
        evidence["cookie_flags"] = cookie_findings
        for item in cookie_findings:
            ref = evidence_digest(item)
            evidence_refs.append(ref)
            findings.append(
                {
                    "type": item["type"],
                    "title": "Session cookie is missing hardening attributes",
                    "severity": item.get("severity", "LOW"),
                    "endpoint": protected_url,
                    "confidence": 0.8,
                    "evidence": {"set_cookie": cookie_flag_header_safe(set_cookie_header), **item},
                    "evidence_ref": ref,
                }
            )

    if findings:
        return Verdict(
            reproduced=True,
            completed=True,
            reason=findings[0]["title"],
            evidence=evidence,
            evidence_refs=evidence_refs,
            control_refs=sorted(set(control_refs)),
            findings=findings,
        )
    if inconclusive:
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="session lifecycle check was inconclusive; a control or browser read failed",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="old and expired sessions were rejected while the control succeeded",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
    )


def cookie_flag_header_safe(header: str) -> str:
    # Only keep attribute names, not the cookie value.
    parts = [part.strip() for part in (header or "").split(";")]
    if not parts:
        return ""
    name = parts[0].split("=", 1)[0].strip()
    return "; ".join([name] + parts[1:])
