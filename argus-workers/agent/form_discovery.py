"""
Form discovery utility — autonomous registration and login form detection.

Hybrid approach:
1. Check recon crawl data for auth-related paths
2. Fall back to scanning common registration/login endpoints
3. Parse HTML to extract form field names (email, password, CSRF, etc.)
"""

from __future__ import annotations

import logging
from typing import Any

import requests
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

# ── Common auth endpoint paths (ordered by likelihood) ──

REGISTER_PATHS = [
    "/register",
    "/signup",
    "/sign-up",
    "/create-account",
    "/auth/register",
    "/api/register",
    "/api/auth/register",
    "/account/create",
    "/users/new",
]

LOGIN_PATHS = [
    "/login",
    "/signin",
    "/sign-in",
    "/auth/login",
    "/api/login",
    "/api/auth/login",
    "/account/login",
    "/auth",
    "/user/login",
]

# ── Error codes returned in ToolResult.stderr ──

ERROR_CODES: dict[str, str] = {
    # Registration errors
    "FORM_NOT_FOUND": "No registration/login form discovered on any common endpoint",
    "VALIDATION_FAILED": "Form submitted but server-side validation errors returned",
    "CAPTCHA_DETECTED": "CAPTCHA or bot detection blocked operation",
    "EMAIL_VERIFICATION_REQUIRED": (
        "Registration succeeded but email verification required "
        "and login after registration failed"
    ),
    "EMAIL_EXISTS": "Email already registered — account may exist from prior scan",
    "RATE_LIMITED": "Rate limited during attempt",
    "PASSWORD_REQUIREMENTS": "Password does not meet site requirements",
    # Login errors
    "INVALID_CREDENTIALS": "Login rejected — wrong email/password",
    "ACCOUNT_LOCKED": "Account locked or disabled",
    "2FA_REQUIRED": "Two-factor authentication required",
    "SESSION_FAILED": "Login succeeded but no session cookie was set",
    "TIMEOUT": "Login endpoint unresponsive — attempt budget exhausted",
    # Generic
    "NETWORK_UNREACHABLE": "Target unreachable during auth discovery — all probes failed with connection errors, not HTTP responses. Retry, do not report as no-auth-surface.",
    "UNKNOWN_FAILURE": "Operation failed for unspecified reason",
    "UNEXPECTED_RESPONSE": "Response format unexpected",
}


def discover_auth_endpoints(
    target: str,
    session: requests.Session,
    recon_crawled_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Discover registration and login endpoints on the target.

    Hybrid approach:
    1. Check recon crawl data for auth-related paths.
    2. Fall back to scanning common auth endpoints.

    Detects both HTML-form-based and API-style (JSON) login endpoints.
    For API endpoints, the ``login_fields`` dict will be empty and
    ``login_mode`` will be ``"api"``.

    Args:
        target: Base URL of the target application.
        session: Requests session for HTTP calls.
        recon_crawled_paths: Optional list of paths discovered during recon phase.

    Returns:
        Dict with keys:
            register_url (str | None): Discovered registration page URL.
            login_url (str | None): Discovered login page URL.
            register_fields (dict): Mapping of logical field names to HTML ``name`` attrs.
            login_fields (dict): Mapping of logical field names to HTML ``name`` attrs.
            login_mode (str): ``"form"`` for HTML forms, ``"api"`` for API-style.
            login_content_type (str | None): Content-Type of the login page response.
    """
    result: dict[str, Any] = {
        "register_url": None,
        "login_url": None,
        "register_fields": {},
        "login_fields": {},
        "login_mode": "form",
        "login_content_type": None,
    }

    # Phase 1: Check recon crawl data
    if recon_crawled_paths:
        _check_recon_paths(recon_crawled_paths, target, result)

    # Phase 2: Scan common paths (fallback). _scan_common_paths reports
    # (probes, failures): when every probe raises (Cloudflare edge refusing
    # connections on one DNS answer, captive network, etc) the caller must
    # report NETWORK_UNREACHABLE, not FORM_NOT_FOUND, so the executor retries
    # instead of declaring "no auth surface to test". No extra requests are
    # made — the counts come from the scan loop itself so mocked sessions
    # with exact response sequences keep working.
    network_probes = 0
    network_failures = 0
    if not result["register_url"]:
        _p, _f = _scan_common_paths(target, session, REGISTER_PATHS, result, "register")
        network_probes += _p
        network_failures += _f

    if not result["login_url"]:
        _p, _f = _scan_common_paths(target, session, LOGIN_PATHS, result, "login")
        network_probes += _p
        network_failures += _f

    result["network_unreachable"] = (
        not result["register_url"]
        and not result["login_url"]
        and network_probes > 0
        and network_failures >= network_probes
    )

    # Extract form fields from discovered pages
    if result["register_url"]:
        try:
            resp = session.get(result["register_url"], timeout=5)
            if resp.ok:
                result["register_fields"] = _extract_form_fields(resp.text, "register")
        except requests.RequestException as exc:
            logger.debug("Failed to fetch register page for field extraction: %s", exc)

    if result["login_url"]:
        try:
            resp = session.get(result["login_url"], timeout=5)
            if resp.ok:
                result["login_fields"] = _extract_form_fields(resp.text, "login")
                if result["login_fields"]:
                    result["login_mode"] = "form"
        except requests.RequestException as exc:
            logger.debug("Failed to fetch login page for field extraction: %s", exc)

    # If no HTML fields were extracted but we have a login URL, mark as API mode
    if result["login_url"] and not result["login_fields"]:
        result["login_mode"] = "api"

    return result


# ── Internal helpers ──


def _check_recon_paths(
    recon_crawled_paths: list[str],
    target: str,
    result: dict[str, Any],
) -> None:
    """Scan recon crawl data for auth-related paths."""
    register_keywords = ["register", "signup", "create-account", "sign-up"]
    login_keywords = ["login", "signin", "sign-in"]

    for path in recon_crawled_paths:
        full_url = (
            path
            if path.startswith("http")
            else f"{target.rstrip('/')}/{path.lstrip('/')}"
        )
        path_lower = path.lower()

        if not result["register_url"] and any(
            kw in path_lower for kw in register_keywords
        ):
            result["register_url"] = full_url
            logger.debug(
                "Form discovery: found register URL from recon data: %s", full_url
            )

        if not result["login_url"] and any(kw in path_lower for kw in login_keywords):
            result["login_url"] = full_url
            logger.debug(
                "Form discovery: found login URL from recon data: %s", full_url
            )


def _scan_common_paths(
    target: str,
    session: requests.Session,
    paths: list[str],
    result: dict[str, Any],
    form_type: str,
) -> tuple[int, int]:
    """Probe common auth endpoints to find registration/login forms.

    Detects both HTML forms and API-style endpoints.
    Returns (probes, failures): probes is the number of HTTP attempts made,
    failures the number that raised (no HTTP response). Callers use this to
    distinguish network outage from a genuine absence of auth surface.
    """
    key = f"{form_type}_url"
    probes = 0
    failures = 0

    # Probe the target URL itself first when it carries a path: callers
    # commonly pass the exact login/register page (e.g. https://app/login),
    # and the joined common paths alone would only ever try
    # .../login/login, .../login/register. A bare-root target is skipped so
    # the ordered common paths keep their usual precedence.
    from urllib.parse import urlparse

    candidates: list[str] = []
    _target_path = urlparse(target).path
    if _target_path and _target_path != "/":
        candidates.append(target)
    for path in paths:
        candidates.append(f"{target.rstrip('/')}/{path.lstrip('/')}")

    seen: set[str] = set()
    for url in candidates:
        if url in seen:
            continue
        seen.add(url)
        try:
            probes += 1
            resp = session.get(url, timeout=5)

            if resp.ok:
                content_type = (resp.headers.get("Content-Type", "") or "").lower()

                # HTML form with input fields (existing behavior)
                if "<input" in resp.text or "<form" in resp.text:
                    result[key] = url
                    result[f"{form_type}_content_type"] = content_type
                    logger.debug(
                        "Form discovery: found %s URL (HTML form) at %s", form_type, url
                    )
                    return (probes, failures)

                # JSON API endpoint (no HTML form)
                if "json" in content_type or resp.text.strip().startswith("{"):
                    result[key] = url
                    result[f"{form_type}_content_type"] = content_type
                    result[f"{form_type}_mode"] = "api"
                    logger.debug(
                        "Form discovery: found %s API endpoint at %s", form_type, url
                    )
                    return (probes, failures)

                # Page has auth-related keywords (require at least 2 to reduce false positives)
                body_lower = resp.text.lower()
                auth_keywords = {
                    "login",
                    "signin",
                    "password",
                    "username",
                    "email",
                    "token",
                    "auth",
                }
                matches = sum(1 for kw in auth_keywords if kw in body_lower)
                if matches >= 2:
                    result[key] = url
                    result[f"{form_type}_content_type"] = content_type
                    logger.debug(
                        "Form discovery: found %s page (%d auth keywords) at %s",
                        form_type,
                        matches,
                        url,
                    )
                    return (probes, failures)

            # 405 Method Not Allowed — strong signal the endpoint exists but needs POST
            if resp.status_code == 405:
                result[key] = url
                result[f"{form_type}_content_type"] = resp.headers.get(
                    "Content-Type", ""
                ).lower()
                result[f"{form_type}_mode"] = "api"
                logger.debug(
                    "Form discovery: found %s endpoint (405 -> POST required) at %s",
                    form_type,
                    url,
                )
                return (probes, failures)

        except requests.RequestException:
            failures += 1
            continue

    return (probes, failures)


def _extract_form_fields(html: str, form_type: str = "register") -> dict[str, str]:
    """Extract form field names from HTML.

    Parses the HTML to find the most likely auth form and maps logical
    field names (email, password, confirm, csrf) to their actual HTML
    ``name`` attribute values.

    Args:
        html: Raw HTML of the page.
        form_type: ``"register"`` or ``"login"`` (used for heuristics).

    Returns:
        Dict mapping logical field names to HTML ``name`` values.
    """
    fields: dict[str, str] = {}

    try:
        try:
            soup = BeautifulSoup(html, "lxml")
        except Exception:
            soup = BeautifulSoup(html, "html.parser")

        # Find the most likely form — prefer one with a password field
        form = None
        for f in soup.find_all("form"):
            if f.find("input", {"type": "password"}):
                form = f
                break
        if not form:
            form = soup.find("form")
        if not form:
            logger.debug("Form discovery: no <form> tag found in HTML")
            return fields

        # Extract form action and method
        raw_action = str(form.get("action", ""))
        if raw_action:
            fields["form_action"] = raw_action
        fields["form_method"] = str(form.get("method", "post")).upper()

        # Extract input fields
        for inp in form.find_all("input"):
            name = str(inp.get("name", "") or inp.get("id", ""))
            if not name:
                continue
            input_type = str(inp.get("type", "text")).lower()

            if input_type == "email" or "email" in name.lower():
                fields["email"] = str(name)
            elif input_type == "password":
                name_lower = str(name).lower()
                if any(kw in name_lower for kw in ("confirm", "repeat", "verify")):
                    fields["confirm"] = name
                else:
                    fields["password"] = name
            elif "username" in name.lower() or "login" in name.lower():
                # May be the email field if no explicit email field found
                if "email" not in fields:
                    fields["email"] = name
            elif "csrf" in name.lower() or "token" in name.lower() or name == "_token":
                fields["csrf"] = name
                csrf_value = str(inp.get("value", ""))
                if csrf_value:
                    fields["csrf_value"] = csrf_value

    except Exception as exc:
        logger.debug("Form discovery: error parsing HTML: %s", exc)

    return fields


def has_verification_requirement(resp: requests.Response) -> bool:
    """Check if the response suggests email verification is required.

    Looks for keywords in the response body or redirect chain that
    indicate the site requires email verification before login.

    Args:
        resp: The HTTP response to check.

    Returns:
        True if verification keywords are detected.
    """
    if not resp.text:
        return False

    body = resp.text.lower()
    verification_keywords = [
        "verify your email",
        "confirm your email",
        "activation link",
        "account activation",
        "please verify",
        "verification email",
        "confirm your account",
    ]
    return any(kw in body for kw in verification_keywords)
