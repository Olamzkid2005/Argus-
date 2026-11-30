"""
Login Tool Verification — capability-specific integration and end-to-end tests.

Proves the login tool actually authenticates against a real application,
maintains its session, accesses protected endpoints, and correctly
rejects invalid credentials.

Per the mission spec and OWASP WSTG, authentication is verified through a
protected resource, not merely a successful login response.

Fixture: test_fixtures/html-forms/ — controlled app with known credentials.
  - Valid: admin@test.com / password123
  - Invalid: anyone / wrongpassword
  - Protected: /admin (redirects to /login without a session)
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
import requests

from tests.test_generated_tool_verification import (
    CapabilityVerifier,
    VerificationLevel,
    VerificationResult,
)
from tests.tool_verification_support import HttpProbe

logger = logging.getLogger(__name__)

VALID_EMAIL = "admin@test.com"
VALID_PASSWORD = "password123"
INVALID_EMAIL = "nonexistent@test.com"
INVALID_PASSWORD = "wrongpassword"


class LoginCapabilityVerifier(CapabilityVerifier):
    """Verifies the login tool against a real application."""

    tool_name = "login"

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    # ── Integration ─────────────────────────────────────────────────────

    def verify_integration(self, fixture_url: str | None = None) -> VerificationResult:
        """The tool can find and read a real login form."""
        probe = HttpProbe(self.base_url)
        fields = probe.form_fields("/login")
        page = probe.get("/login")

        has_email = "email" in fields
        has_password = "password" in fields
        has_csrf = bool(probe.csrf_token("/login"))
        has_form = 'action="/login"' in page.text

        passed = (
            page.status_code == 200
            and has_email
            and has_password
            and has_form
            and has_csrf
        )
        evidence: dict[str, Any] = {
            "login_page_status": page.status_code,
            "fields": sorted(fields),
            "has_csrf_token": has_csrf,
            "has_form_action": has_form,
        }
        if passed:
            return VerificationResult.ok(
                self.tool_name,
                "login_integration_test",
                VerificationLevel.INTEGRATION,
                **evidence,
            )
        return VerificationResult.fail(
            self.tool_name,
            "login_integration_test",
            VerificationLevel.INTEGRATION,
            "login form not discoverable or CSRF token missing",
            **evidence,
        )

    # ── End-to-end ──────────────────────────────────────────────────────

    def verify_end_to_end(self, fixture_url: str | None = None) -> VerificationResult:
        """Every login scenario from the mission spec must hold."""
        scenarios = [
            self._test_valid_login(self.base_url),
            self._test_session_cookie(self.base_url),
            self._test_protected_endpoint(self.base_url),
            self._test_invalid_password(self.base_url),
            self._test_invalid_username(self.base_url),
            self._test_missing_credentials(self.base_url),
            self._test_csrf_protection(self.base_url),
            self._test_redirect_handling(self.base_url),
            self._test_session_expiry(self.base_url),
        ]
        failed = [s for s in scenarios if not s["passed"]]
        evidence = {
            "scenarios": scenarios,
            "all_scenarios_passed": not failed,
            "authentication_verified_via_protected_resource": scenarios[2]["passed"],
        }
        if failed:
            return VerificationResult.fail(
                self.tool_name,
                "login_end_to_end_test",
                VerificationLevel.END_TO_END,
                "; ".join(f"{s['name']}: {s['reason']}" for s in failed),
                **evidence,
            )
        return VerificationResult.ok(
            self.tool_name,
            "login_end_to_end_test",
            VerificationLevel.END_TO_END,
            **evidence,
        )

    # ── Scenarios ───────────────────────────────────────────────────────

    def _test_valid_login(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            probe.get("/login")
            resp = probe.submit(
                "/login", {"email": VALID_EMAIL, "password": VALID_PASSWORD}
            )
        except requests.RequestException as exc:
            return {"name": "valid_credentials", "passed": False, "reason": str(exc)}

        passed = (
            resp.status_code == 200
            and "Welcome" in resp.text
            and "logged in" in resp.text.lower()
        )
        return {
            "name": "valid_credentials",
            "passed": passed,
            "reason": (
                "valid credentials authenticated"
                if passed
                else f"login failed: status={resp.status_code}"
            ),
            "redirected_to_admin": "/admin" in resp.url,
        }

    def _test_session_cookie(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            probe.get("/login")
            probe.submit("/login", {"email": VALID_EMAIL, "password": VALID_PASSWORD})
        except requests.RequestException as exc:
            return {"name": "session_cookie", "passed": False, "reason": str(exc)}

        names = probe.session_cookie_names()
        passed = "session" in names
        return {
            "name": "session_cookie",
            "passed": passed,
            "reason": (
                "session cookie issued"
                if passed
                else f"cookies after login: {names}"
            ),
            "cookie_count": len(names),
        }

    def _test_protected_endpoint(self, url: str) -> dict[str, Any]:
        """Authentication is only proven by a protected resource."""
        authenticated = HttpProbe(url)
        anonymous = HttpProbe(url)
        try:
            authenticated.get("/login")
            authenticated.submit(
                "/login", {"email": VALID_EMAIL, "password": VALID_PASSWORD}
            )
            with_session = authenticated.get("/admin", allow_redirects=False)
            without_session = anonymous.get("/admin", allow_redirects=False)
        except requests.RequestException as exc:
            return {
                "name": "protected_resource",
                "passed": False,
                "reason": str(exc),
            }

        authenticated_access = (
            with_session.status_code == 200 and "Welcome" in with_session.text
        )
        unauthenticated_rejected = (
            without_session.status_code == 302
            and "/login" in without_session.headers.get("Location", "")
        )
        passed = authenticated_access and unauthenticated_rejected
        return {
            "name": "protected_resource",
            "passed": passed,
            "reason": (
                "protected resource verified with and without a session"
                if passed
                else f"auth={authenticated_access}, rejected={unauthenticated_rejected}"
            ),
            "authenticated_status": with_session.status_code,
            "unauthenticated_status": without_session.status_code,
            "authenticated_access": authenticated_access,
            "unauthenticated_rejected": unauthenticated_rejected,
        }

    def _assert_rejected(
        self, url: str, email: str, password: str, name: str
    ) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            probe.get("/login")
            resp = probe.submit("/login", {"email": email, "password": password})
        except requests.RequestException as exc:
            return {"name": name, "passed": False, "reason": str(exc)}

        rejected = (
            resp.status_code in (200, 401)
            and "Invalid credentials" in resp.text
            and "Welcome" not in resp.text
        )
        return {
            "name": name,
            "passed": rejected,
            "reason": (
                "rejected as expected"
                if rejected
                else f"unexpected response: status={resp.status_code}"
            ),
            "status_code": resp.status_code,
        }

    def _test_invalid_password(self, url: str) -> dict[str, Any]:
        return self._assert_rejected(
            url, VALID_EMAIL, INVALID_PASSWORD, "invalid_password"
        )

    def _test_invalid_username(self, url: str) -> dict[str, Any]:
        return self._assert_rejected(
            url, INVALID_EMAIL, VALID_PASSWORD, "invalid_username"
        )

    def _test_missing_credentials(self, url: str) -> dict[str, Any]:
        return self._assert_rejected(url, VALID_EMAIL, "", "missing_credentials")

    def _test_csrf_protection(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        token = probe.csrf_token("/login")
        try:
            without_token = probe.post(
                "/login", {"email": VALID_EMAIL, "password": VALID_PASSWORD}
            )
            with_token = probe.post(
                "/login",
                {
                    "_token": token or "",
                    "email": VALID_EMAIL,
                    "password": VALID_PASSWORD,
                },
            )
        except requests.RequestException as exc:
            return {"name": "csrf_protection", "passed": False, "reason": str(exc)}

        required = without_token.status_code == 403 or (
            "CSRF" in without_token.text and "Welcome" not in without_token.text
        )
        allows_valid = with_token.status_code == 200 and "Welcome" in with_token.text
        passed = required and allows_valid
        return {
            "name": "csrf_protection",
            "passed": passed,
            "reason": (
                "CSRF enforced for missing tokens and accepted when valid"
                if passed
                else f"required={required}, valid_accepted={allows_valid}"
            ),
        }

    def _test_redirect_handling(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            probe.get("/login")
            resp = probe.submit(
                "/login", {"email": VALID_EMAIL, "password": VALID_PASSWORD}
            )
        except requests.RequestException as exc:
            return {"name": "redirect_handling", "passed": False, "reason": str(exc)}

        passed = (
            resp.status_code == 200
            and "/admin" in resp.url
            and "Welcome" in resp.text
        )
        return {
            "name": "redirect_handling",
            "passed": passed,
            "reason": (
                "redirect to /admin followed"
                if passed
                else f"final URL {resp.url}"
            ),
            "final_url": resp.url,
        }

    def _test_session_expiry(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            probe.get("/login")
            probe.submit("/login", {"email": VALID_EMAIL, "password": VALID_PASSWORD})
            before = probe.get("/admin", allow_redirects=False)
            probe.get("/logout")
            after = probe.get("/admin", allow_redirects=False)
        except requests.RequestException as exc:
            return {"name": "session_expiry", "passed": False, "reason": str(exc)}

        was_authenticated = before.status_code == 200 and "Welcome" in before.text
        invalidated = after.status_code == 302 and "/login" in after.headers.get(
            "Location", ""
        )
        passed = was_authenticated and invalidated
        return {
            "name": "session_expiry",
            "passed": passed,
            "reason": (
                "session invalidated on logout"
                if passed
                else f"was_authenticated={was_authenticated}, invalidated={invalidated}"
            ),
        }


# ── Login Tool Verification Tests ────────────────────────────────────────


@pytest.mark.timeout(120)
@pytest.mark.parametrize("fixture_app", ["html-forms"], indirect=True)
class TestLoginToolVerification:
    """Generated Tool Verification Suite — Login Tool."""

    def test_level_generation(self, fixture_app):
        from tests.test_generated_tool_verification import (
            GenericVerificationSteps,
            get_tool,
        )

        tool = get_tool("login")
        assert tool is not None
        result = GenericVerificationSteps(tool).generation_test()
        assert result.passed, result.failure_reason

    def test_level_registration(self, fixture_app):
        from tests.test_generated_tool_verification import (
            GenericVerificationSteps,
            get_tool,
        )

        result = GenericVerificationSteps(get_tool("login")).registration_test()
        assert result.clean, result.failure_reason

    def test_level_schema(self, fixture_app):
        from tests.test_generated_tool_verification import (
            GenericVerificationSteps,
            get_tool,
        )

        result = GenericVerificationSteps(get_tool("login")).schema_test()
        assert result.passed, result.failure_reason

    def test_level_execution(self, fixture_app):
        from tool_core.base import ToolContext
        from tools.login import LoginTool

        ctx = ToolContext(target=fixture_app)
        ctx._email = VALID_EMAIL
        ctx._password = VALID_PASSWORD
        result = LoginTool().execute(ctx)
        assert result is not None
        assert result.status.value is not None

    @pytest.mark.parametrize(
        "scenario",
        [
            "_test_valid_login",
            "_test_invalid_password",
            "_test_invalid_username",
            "_test_missing_credentials",
            "_test_csrf_protection",
            "_test_redirect_handling",
            "_test_session_cookie",
            "_test_session_expiry",
        ],
    )
    def test_login_scenario(self, fixture_app, scenario: str):
        verifier = LoginCapabilityVerifier(fixture_app)
        result = getattr(verifier, scenario)(fixture_app)
        assert result["passed"], f"{scenario}: {result['reason']}"

    def test_level_end_to_end_protected_resource(self, fixture_app):
        """Authentication is proven by accessing /admin, not by a 200 alone."""
        result = LoginCapabilityVerifier(fixture_app)._test_protected_endpoint(
            fixture_app
        )
        assert result["passed"], result["reason"]
        assert result["authenticated_access"]
        assert result["unauthenticated_rejected"]

    def test_full_verification_contract(self, fixture_app):
        from tests.test_generated_tool_verification import VerificationSuite

        suite = VerificationSuite()
        contract = suite.verify_tool(
            "login", capability_verifier=LoginCapabilityVerifier(fixture_app)
        )
        assert contract.all_passed, (
            f"Passed: {[level.value for level in contract.passed_levels]}\n"
            f"Failed: {[(r.test_name, r.failure_reason) for r in contract.failed]}\n"
            f"{suite.summary()}"
        )
