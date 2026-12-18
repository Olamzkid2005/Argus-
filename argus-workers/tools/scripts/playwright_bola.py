#!/usr/bin/env python3
"""LEGACY BOLA detection via Playwright (W2.3).

Kept for compatibility only. The unified cross-account engine in
``security_verification.bola`` is the authoritative path; this script no longer
reports a finding from a bare HTTP 200. It logs in as both identities, compares
the victim's own response, and only reports when the attacker's response
actually contains the victim's data. Findings are marked legacy and must be
re-verified by the unified engine.
"""

import argparse
import json
import sys

from playwright.sync_api import sync_playwright

LEGACY_PATH = True


def _check_auth_success(page, target: str) -> bool:
    """Verify authentication succeeded by checking multiple signals.

    Checks:
    1. URL no longer points to a login/signin/auth page
    2. No login form elements (password field) on the current page
    3. No auth error messages in the page body
    """
    current = page.url.lower()

    # Signal 1: URL check
    still_on_login = any(
        p in current for p in ["/login", "/signin", "/auth/login", "/auth"]
    )
    if not still_on_login:
        return True

    # Signal 2: Check for auth error messages
    try:
        body_text = page.text_content("body") or ""
        body_lower = body_text.lower()
        auth_errors = [
            "invalid credentials",
            "invalid username",
            "invalid password",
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

    # Signal 3: Check if password field still visible (still on login form)
    try:
        password_count = page.locator("input[type=password]").count()
        if password_count > 0:
            return False
    except Exception:
        pass

    return True


def _contains_victim_data(body, victim_body, victim_username: str) -> bool:
    """Confirm the attacker response carries the victim's own data."""
    def _as_text(value) -> str:
        if isinstance(value, str):
            return value
        try:
            return json.dumps(value, sort_keys=True)
        except Exception:
            return str(value)

    attacker_text = _as_text(body)
    victim_text = _as_text(victim_body)
    username = str(victim_username or "").lower()
    if username and username.lower() in attacker_text.lower() and username.lower() in victim_text.lower():
        return True
    if isinstance(body, dict) and isinstance(victim_body, dict):
        shared = set(body) & set(victim_body)
        matching = [
            key
            for key in shared
            if key.lower() not in {"id", "owner", "status"}
            and body.get(key) not in (None, "")
            and body.get(key) == victim_body.get(key)
        ]
        return bool(matching)
    return bool(attacker_text and attacker_text == victim_text and victim_text)


def _login_and_fetch(browser, target, creds, resource_url, username_selector, password_selector, submit_selector):
    context = browser.new_context()
    page = context.new_page()
    page.goto(f"{target}/login", timeout=30000, wait_until="networkidle")
    page.fill(username_selector, creds["username"])
    page.fill(password_selector, creds["password"])
    page.click(submit_selector)
    page.wait_for_load_state("networkidle")
    if not _check_auth_success(page, target):
        context.close()
        return None
    response = page.goto(resource_url, timeout=30000, wait_until="networkidle")
    body = None
    if response:
        try:
            body = response.json()
        except Exception:
            body = response.text() if response else ""
    status = response.status if response else None
    context.close()
    return status, body


def check_bola(
    target: str,
    attacker: dict,
    victim: dict,
    resource_pattern: str = "/api/users/{username}/details",
    username_selector: str = "input[name=username]",
    password_selector: str = "input[name=password]",
    submit_selector: str = "button[type=submit]",
) -> list[dict]:
    findings: list[dict] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        resource_url = f"{target}{resource_pattern.format(username=victim['username'])}"
        # Control: the owner's own response establishes what the data is.
        owner = _login_and_fetch(
            browser, target, victim, resource_url,
            username_selector, password_selector, submit_selector,
        )
        attacker_result = _login_and_fetch(
            browser, target, attacker, f"{target}/api/me",
            username_selector, password_selector, submit_selector,
        )
        if attacker_result is not None:
            # Reuse the attacker's session to request the victim resource.
            context = browser.new_context()
            page = context.new_page()
            page.goto(f"{target}/login", timeout=30000, wait_until="networkidle")
            page.fill(username_selector, attacker["username"])
            page.fill(password_selector, attacker["password"])
            page.click(submit_selector)
            page.wait_for_load_state("networkidle")
            if _check_auth_success(page, target):
                response = page.goto(resource_url, timeout=30000, wait_until="networkidle")
                if response and response.status == 200 and owner is not None:
                    try:
                        body = response.json()
                    except Exception:
                        body = response.text() if response else ""
                    owner_status, owner_body = owner
                    if owner_status == 200 and _contains_victim_data(
                        body, owner_body, victim.get("username", "")
                    ):
                        findings.append(
                            {
                                "title": "Legacy BOLA candidate: attacker received victim data",
                                "severity": 4,
                                "confidence": 4,
                                "legacy": True,
                                "requires_verification": True,
                                "description": (
                                    f"Attacker response matched {victim['username']}'s own "
                                    "response; re-verify with the unified BOLA engine"
                                ),
                                "tool": "playwright-bola",
                                "evidence": [
                                    {
                                        "type": "http",
                                        "content": json.dumps(body, indent=2)
                                        if isinstance(body, dict)
                                        else body,
                                    }
                                ],
                            }
                        )
            context.close()
        browser.close()
    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--creds-file",
        default=None,
        help="Path to JSON file with attacker/victim credentials",
    )
    parser.add_argument(
        "--attacker-username", default=None, help="Attacker username"
    )
    parser.add_argument(
        "--attacker-password", default=None, help="Attacker password"
    )
    parser.add_argument("--victim-username", default=None, help="Victim username")
    parser.add_argument("--victim-password", default=None, help="Victim password")
    parser.add_argument(
        "--resource-pattern",
        default=None,
        help=(
            "URL pattern for victim resource (use {username} placeholder). "
            "Defaults to the 'resource_pattern' key in the credentials file, "
            "then to /api/users/{username}/details"
        ),
    )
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

    if args.creds_file:
        with open(args.creds_file) as fp:
            creds = json.load(fp)
    elif (
        args.attacker_username
        and args.attacker_password
        and args.victim_username
        and args.victim_password
    ):
        creds = {
            "attacker": {
                "username": args.attacker_username,
                "password": args.attacker_password,
            },
            "victim": {
                "username": args.victim_username,
                "password": args.victim_password,
            },
        }
    else:
        # No logins means there is nothing to compare two identities with. That
        # is a skip, not a broken tool: report it as skipped and exit 0 so the
        # phase records a deliberate omission instead of an error.
        print(
            json.dumps(
                {
                    "skipped": True,
                    "tool": "playwright-bola",
                    "reason": (
                        "no credentials configured — provide --creds-file or the"
                        " attacker/victim username and password"
                    ),
                }
            )
        )
        print(
            "playwright-bola: skipped (no credentials configured)",
            file=sys.stderr,
        )
        raise SystemExit(0)

    # The pattern names the victim's own resource (an id, a slug, a path). Only
    # the operator running the engagement knows it, and a wrong default silently
    # 404s and reports "no BOLA": let the roles file carry it.
    resource_pattern = (
        args.resource_pattern
        or creds.get("resource_pattern")
        or "/api/users/{username}/details"
    )

    findings = check_bola(
        args.target,
        creds["attacker"],
        creds["victim"],
        resource_pattern,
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
                    "title": "No BOLA vulnerability detected",
                    "severity": 0,
                    "confidence": 5,
                    "tool": "playwright-bola",
                }
            )
        )
