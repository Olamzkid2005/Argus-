#!/usr/bin/env python3
"""XSS verification via Playwright. Called as a subprocess by MCP server.

Two distinct proof paths, because they answer different questions:

- ``--mode reflected``: replay the recorded URL/parameter in a real browser
  and require controlled JavaScript execution (window marker or dialog).
  Finding the payload in the HTML is NOT proof — an escaped or inert
  reflection is not XSS.
- ``--mode stored``: log in, submit the payload into a form, revisit the page
  and require the same execution evidence.
"""

import argparse
import json
import os
import secrets
import urllib.parse
from typing import Any

from playwright.sync_api import sync_playwright

XSS_PAYLOAD = "<script>alert('XSS')</script>"
#: Payload whose only observable effect is JavaScript execution. Used for
#: reflected replay, where the goal is proof that the browser ran code.
REFLECTED_PAYLOAD = '\"><img src=x onerror="window.__ARGUS_XSS_EXECUTED=1">'


def _marker_name(nonce: str) -> str:
    """Window property this run's payload sets, derived from its nonce."""
    return f"__ARGUS_XSS_{nonce}"


def _executed(page, dialogs: list[str], nonce: str = "") -> bool:
    """True only when the page ran *our* injected JavaScript.

    Dialog boxes are not proof on their own: a page may already alert for
    its own reasons, and any dialog used to count as a hit. The only accepted
    evidence is the nonce-derived window marker our payload sets, or a dialog
    carrying the per-run nonce. A globally named marker is not accepted: a
    payload stored by an earlier run could set it on the next visit and fake
    proof for a verification whose own payload never ran.
    """
    if not nonce:
        return False
    marker = _marker_name(nonce)
    try:
        if page.evaluate(f"() => window[{json.dumps(marker)}] || false"):
            return True
    except Exception:
        pass
    return any(nonce in message for message in dialogs)


def _proof_payload(nonce: str) -> str:
    """Execution-only payload naming this run's unique marker."""
    return (
        '\"><img src=x onerror="window[\''
        f"{_marker_name(nonce)}']=1;alert('{nonce}')\">"
    )


def _auth_from_env() -> tuple[dict[str, str], dict[str, str]]:
    """Headers and cookies from the identity-scoped subprocess auth env."""
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    for var in ("ARGUS_AUTH_HEADERS", "ARGUS_AUTH_COOKIES"):
        raw = os.environ.get(var, "").strip()
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(parsed, dict):
            continue
        if var == "ARGUS_AUTH_COOKIES":
            cookies.update({str(k): str(v) for k, v in parsed.items()})
        else:
            headers.update({str(k): str(v) for k, v in parsed.items()})
    bearer = os.environ.get("ARGUS_AUTH_BEARER", "").strip()
    if bearer and "Authorization" not in headers:
        headers["Authorization"] = f"Bearer {bearer}"
    return headers, cookies


def _single_login(creds, source: str) -> dict:
    """Reduce a credentials file to the one login this verifier needs.

    The executor writes credentials as a role map (``{"attacker": {...}}``),
    because the BOLA verifier needs two logins. Reading that map as a login
    raised ``KeyError: 'username'`` after the browser had started, which read
    as a crashing scanner rather than a config mismatch.
    """
    if not isinstance(creds, dict):
        raise SystemExit(f"{source}: expected a JSON object")
    if "username" in creds:
        return creds
    for key in ("attacker", "low-priv", "low_priv", "user", "default"):
        entry = creds.get(key)
        if isinstance(entry, dict) and "username" in entry:
            return entry
    for entry in creds.values():
        if isinstance(entry, dict) and "username" in entry:
            return entry
    raise SystemExit(f"{source}: no entry with a 'username' field")


def _check_auth_success(page, target: str) -> bool:
    """Verify authentication succeeded by checking multiple signals.

    Checks:
    1. URL no longer points to a login/signin/auth page
    2. No login form elements (password field) on the current page
    3. No auth error messages in the page body
    """
    current = page.url.lower()

    # Signal 1: URL check — if we're still on a login page, auth likely failed
    still_on_login = any(
        p in current for p in ["/login", "/signin", "/auth/login", "/auth"]
    )
    if not still_on_login:
        return True

    # Signal 2: Check for auth error messages in the page
    try:
        body_text = page.text_content("body") or ""
        body_lower = body_text.lower()
        auth_errors = [
            "invalid credentials",
            "invalid username",
            "invalid password",
            "invalid email",
            "login failed",
            "incorrect",
            "wrong password",
            "authentication failed",
            "access denied",
        ]
        if any(e in body_lower for e in auth_errors):
            return False
    except Exception:
        pass

    # Signal 3: Check if there's still a password field visible (still on login form)
    try:
        password_count = page.locator("input[type=password]").count()
        if password_count > 0:
            return False  # Still on a login form
    except Exception:
        pass

    # If URL suggests login but no error or form found, it might be a redirect
    # or SPA — proceed anyway
    return True


def check_reflected_xss(
    target: str,
    url: str,
    param: str,
    payload: str = REFLECTED_PAYLOAD,
    timeout: int = 30000,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> list[dict]:
    """Replay a recorded reflected-XSS request and require JS execution.

    The recorded parameter is overwritten with an execution-only payload; the
    page must set the window property derived from this run's nonce or raise a
    dialog carrying that nonce. A payload that merely appears in the HTML
    (escaped, inert, or in a non-executable context) is reported as NOT
    EXECUTED, never as a finding.
    """
    findings: list[dict] = []
    split = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
    if not any(name == param for name, _ in query):
        print(
            json.dumps({
                "title": "NOT TESTED: parameter missing from recorded URL",
                "severity": 0,
                "confidence": 0,
                "tool": "playwright-xss",
                "skipped": True,
                "reason": f"parameter '{param}' not present in {url}",
            })
        )
        return findings
    dialogs: list[str] = []
    nonce = f"argus-xss-{secrets.token_hex(8)}"
    # Only the default verification payload is swapped for the nonce-bearing
    # one; a caller-supplied payload is replayed as given.
    if payload == REFLECTED_PAYLOAD:
        payload = _proof_payload(nonce)
    replay = [(name, payload if name == param else value)
              for name, value in query]
    replay_url = urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(replay)))
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        context = browser.new_context()
        if headers:
            context.set_extra_http_headers(headers)
        if cookies:
            origin = urllib.parse.urlsplit(replay_url)
            host = origin.hostname or ""
            context.add_cookies([
                {"name": k, "value": v, "domain": host, "path": "/"}
                for k, v in cookies.items()
            ])
        page = context.new_page()
        page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
        try:
            page.goto(replay_url, timeout=timeout, wait_until="load")
            page.wait_for_timeout(750)
        except Exception as exc:
            print(
                json.dumps({
                    "title": "INCONCLUSIVE: replay did not complete",
                    "severity": 0,
                    "confidence": 0,
                    "tool": "playwright-xss",
                    "skipped": True,
                    "reason": str(exc)[:200],
                })
            )
            browser.close()
            return findings

        if _executed(page, dialogs, nonce):
            findings.append({
                "title": "Reflected XSS: JavaScript executed in browser",
                "severity": 4,
                "confidence": 5,
                "description": (
                    f"Replaying {url} with parameter '{param}' set to the "
                    "verification payload executed controlled JavaScript"
                ),
                "tool": "playwright-xss",
                "url": replay_url,
                "evidence": [{
                    "type": "browser",
                    "content": (
                        f"window marker {_marker_name(nonce)} set" if not dialogs
                        else f"dialog raised: {dialogs[0][:120]}"
                    ),
                }],
            })
        else:
            html = ""
            try:
                html = page.content()
            except Exception:
                pass
            reflected = _marker_name(nonce) in html or payload in html
            print(
                json.dumps({
                    "title": (
                        "Reflected payload present but not executed"
                        if reflected else "No reflected XSS executed"
                    ),
                    "severity": 0,
                    "confidence": 5,
                    "tool": "playwright-xss",
                    "verified": True,
                    "reason": (
                        "payload reflected inert/escaped — no controlled execution"
                        if reflected else "payload absent from rendered page"
                    ),
                })
            )
        browser.close()
    return findings


def check_stored_xss(
    target: str,
    credentials: dict,
    form_path: str,
    payload: str,
    username_selector: str = "input[name=username]",
    password_selector: str = "input[name=password]",
    submit_selector: str = "button[type=submit]",
) -> list[dict]:
    findings: list[dict] = []
    nonce = f"argus-xss-{secrets.token_hex(8)}"
    if payload == XSS_PAYLOAD:
        # Same rule as reflected replay: the default payload is swapped for
        # one that proves *our* code ran, not just that a dialog appeared.
        payload = _proof_payload(nonce)
    dialogs: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        context = browser.new_context()

        page = context.new_page()
        page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
        page.goto(f"{target}/login", timeout=30000, wait_until="networkidle")
        page.fill(username_selector, credentials["username"])
        page.fill(password_selector, credentials["password"])
        page.click(submit_selector)
        page.wait_for_load_state("networkidle")

        if not _check_auth_success(page, target):
            browser.close()
            return findings

        page.goto(f"{target}{form_path}", timeout=30000, wait_until="networkidle")

        # A page with no text input has no place to store the payload. That is a
        # result about the target, not a crash: the verifier used to raise a
        # Playwright timeout here and the phase recorded a failed tool.
        injection_point = page.locator("textarea, input[type=text]").first
        if injection_point.count() == 0:
            browser.close()
            return findings

        injection_point.fill(payload)
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")

        page.goto(f"{target}", timeout=30000, wait_until="networkidle")

        # Execution, not reflection, is the proof. A stored string can be
        # HTML-escaped or land in a context the browser never runs.
        if _executed(page, dialogs, nonce):
            findings.append(
                {
                    "title": "Stored XSS: JavaScript executed after injection",
                    "severity": 4,
                    "confidence": 5,
                    "description": (
                        f"XSS payload '{payload}' executed in the browser after "
                        "being stored by the form"
                    ),
                    "tool": "playwright-xss",
                    "evidence": [{
                        "type": "browser",
                        "content": (
                            f"window marker {_marker_name(nonce)} set" if not dialogs
                            else f"dialog raised: {dialogs[0][:120]}"
                        ),
                    }],
                }
            )
        else:
            try:
                reflected = payload in page.content()
            except Exception:
                reflected = False
            print(json.dumps({
                "title": (
                    "Stored payload present but not executed" if reflected
                    else "No stored XSS executed"
                ),
                "severity": 0,
                "confidence": 5,
                "tool": "playwright-xss",
                "verified": True,
                "reason": "no controlled JavaScript execution observed",
            }))

        browser.close()
    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--mode", choices=["stored", "reflected"], default="stored",
        help="Verification path: replay a recorded URL (reflected) or "
             "submit-and-revisit a form (stored)",
    )
    parser.add_argument(
        "--url", default=None,
        help="Exact recorded URL of the XSS finding (required for --mode reflected)",
    )
    parser.add_argument(
        "--param", default=None,
        help="Injectable parameter name in --url (required for --mode reflected)",
    )
    parser.add_argument(
        "--creds-file",
        default=None,
        help="Path to JSON file with login credentials",
    )
    parser.add_argument("--username", default=None, help="Login username")
    parser.add_argument("--password", default=None, help="Login password")
    parser.add_argument("--form-page", default="/feedback")
    parser.add_argument("--payload", default=XSS_PAYLOAD)
    parser.add_argument(
        "--username-selector",
        default="input[name=username]",
        help="CSS selector for username field",
    )
    parser.add_argument(
        "--password-selector",
        default="input[name=password]",
        help="CSS selector for password field",
    )
    parser.add_argument(
        "--submit-selector",
        default="button[type=submit]",
        help="CSS selector for submit button",
    )
    args = parser.parse_args()

    if args.mode == "reflected":
        if not args.url or not args.param:
            parser.error("--mode reflected requires --url and --param")
        _headers, _cookies = _auth_from_env()
        hits = check_reflected_xss(
            args.target,
            args.url,
            args.param,
            payload=args.payload if args.payload != XSS_PAYLOAD else REFLECTED_PAYLOAD,
            headers=_headers,
            cookies=_cookies,
        )
        for hit in hits:
            print(json.dumps(hit))
        return_code = 0
        raise SystemExit(return_code)

    if args.creds_file:
        with open(args.creds_file) as f:
            creds: Any = _single_login(json.load(f), args.creds_file)
    elif args.username and args.password:
        creds = {"username": args.username, "password": args.password}
    else:
        parser.error("Either --creds-file or --username/--password must be provided")

    findings = check_stored_xss(
        args.target,
        creds,
        args.form_page,
        args.payload,
        args.username_selector,
        args.password_selector,
        args.submit_selector,
    )
    for f in findings:
        print(json.dumps(f))

    if not findings:
        print(
            json.dumps(
                {
                    "title": "No Stored XSS vulnerability detected",
                    "severity": 0,
                    "confidence": 5,
                    "tool": "playwright-xss",
                }
            )
        )
