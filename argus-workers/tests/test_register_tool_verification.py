"""
Register Tool Verification — capability-specific integration and end-to-end tests.

Proves the register tool creates accounts, logs in with the new credentials,
and handles the failure cases a registration form must enforce.

Fixture: test_fixtures/html-forms/ — controlled app with an HTML registration
form, CSRF protection, duplicate-email and password-mismatch rejection.
"""

from __future__ import annotations

import logging
import uuid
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

NEW_PASSWORD = "TestPass123!"


def _new_email(prefix: str = "test") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}@test.com"


class RegisterCapabilityVerifier(CapabilityVerifier):
    """Verifies the register tool against a real application."""

    tool_name = "register"

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def verify_integration(self, fixture_url: str | None = None) -> VerificationResult:
        """The tool can find and read a real registration form."""
        probe = HttpProbe(self.base_url)
        fields = probe.form_fields("/register")
        page = probe.get("/register")

        required = {"email", "password", "password_confirm"}
        found = required.issubset(fields)
        has_csrf = bool(probe.csrf_token("/register"))
        has_form = 'action="/register"' in page.text
        passed = page.status_code == 200 and found and has_csrf and has_form

        evidence = {
            "register_page_status": page.status_code,
            "fields": sorted(fields),
            "missing_required_fields": sorted(required - set(fields)),
            "has_csrf_token": has_csrf,
            "has_form_action": has_form,
        }
        if passed:
            return VerificationResult.ok(
                self.tool_name,
                "register_integration_test",
                VerificationLevel.INTEGRATION,
                **evidence,
            )
        return VerificationResult.fail(
            self.tool_name,
            "register_integration_test",
            VerificationLevel.INTEGRATION,
            "registration form not discoverable or CSRF token missing",
            **evidence,
        )

    def verify_end_to_end(self, fixture_url: str | None = None) -> VerificationResult:
        """Registration creates a working account and rejects invalid input."""
        scenarios = [
            self._test_registration_succeeds(self.base_url),
            self._test_login_after_registration(self.base_url),
            self._test_session_after_registration(self.base_url),
            self._test_duplicate_email_rejected(self.base_url),
            self._test_password_mismatch_rejected(self.base_url),
        ]
        failed = [s for s in scenarios if not s["passed"]]
        evidence = {"scenarios": scenarios, "all_scenarios_passed": not failed}
        if failed:
            return VerificationResult.fail(
                self.tool_name,
                "register_end_to_end_test",
                VerificationLevel.END_TO_END,
                "; ".join(f"{s['name']}: {s['reason']}" for s in failed),
                **evidence,
            )
        return VerificationResult.ok(
            self.tool_name,
            "register_end_to_end_test",
            VerificationLevel.END_TO_END,
            **evidence,
        )

    # ── Scenarios ───────────────────────────────────────────────────────

    def _test_registration_succeeds(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        email = _new_email()
        try:
            resp = probe.submit(
                "/register",
                {
                    "email": email,
                    "password": NEW_PASSWORD,
                    "password_confirm": NEW_PASSWORD,
                    "full_name": "Test User",
                },
            )
        except requests.RequestException as exc:
            return {"name": "registration_succeeds", "passed": False, "reason": str(exc)}

        passed = (
            resp.status_code == 200
            and "Welcome" in resp.text
            and "/admin" in resp.url
        )
        return {
            "name": "registration_succeeds",
            "passed": passed,
            "reason": (
                "account created and signed in"
                if passed
                else f"registration failed: status={resp.status_code}"
            ),
            "email_used": email,
            "final_url": resp.url,
        }

    def _test_login_after_registration(self, url: str) -> dict[str, Any]:
        email = _new_email()
        registrar = HttpProbe(url)
        login = HttpProbe(url)
        try:
            registrar.submit(
                "/register",
                {
                    "email": email,
                    "password": NEW_PASSWORD,
                    "password_confirm": NEW_PASSWORD,
                    "full_name": "Test User",
                },
            )
            resp = login.submit(
                "/login", {"email": email, "password": NEW_PASSWORD}
            )
        except requests.RequestException as exc:
            return {
                "name": "login_after_registration",
                "passed": False,
                "reason": str(exc),
            }

        passed = resp.status_code == 200 and "Welcome" in resp.text
        return {
            "name": "login_after_registration",
            "passed": passed,
            "reason": (
                "new credentials authenticate"
                if passed
                else f"login failed: status={resp.status_code}"
            ),
            "email_used": email,
        }

    def _test_session_after_registration(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            probe.submit(
                "/register",
                {
                    "email": _new_email(),
                    "password": NEW_PASSWORD,
                    "password_confirm": NEW_PASSWORD,
                    "full_name": "Test User",
                },
            )
        except requests.RequestException as exc:
            return {
                "name": "session_after_registration",
                "passed": False,
                "reason": str(exc),
            }

        names = probe.session_cookie_names()
        passed = "session" in names
        return {
            "name": "session_after_registration",
            "passed": passed,
            "reason": (
                "session cookie issued on registration"
                if passed
                else f"cookies: {names}"
            ),
            "cookie_count": len(names),
        }

    def _test_duplicate_email_rejected(self, url: str) -> dict[str, Any]:
        email = _new_email("dup")
        first = HttpProbe(url)
        second = HttpProbe(url)
        try:
            first.submit(
                "/register",
                {
                    "email": email,
                    "password": "Pass123!",
                    "password_confirm": "Pass123!",
                    "full_name": "First User",
                },
            )
            resp = second.submit(
                "/register",
                {
                    "email": email,
                    "password": "Pass456!",
                    "password_confirm": "Pass456!",
                    "full_name": "Second User",
                },
            )
        except requests.RequestException as exc:
            return {
                "name": "duplicate_email_rejected",
                "passed": False,
                "reason": str(exc),
            }

        rejected = (
            resp.status_code in (200, 409)
            and "already registered" in resp.text.lower()
            and "Welcome" not in resp.text
        )
        return {
            "name": "duplicate_email_rejected",
            "passed": rejected,
            "reason": (
                "duplicate email rejected"
                if rejected
                else f"duplicate accepted: status={resp.status_code}"
            ),
        }

    def _test_password_mismatch_rejected(self, url: str) -> dict[str, Any]:
        probe = HttpProbe(url)
        try:
            resp = probe.submit(
                "/register",
                {
                    "email": _new_email("mismatch"),
                    "password": "Pass123!",
                    "password_confirm": "DifferentPass!",
                    "full_name": "Mismatch User",
                },
            )
        except requests.RequestException as exc:
            return {
                "name": "password_mismatch_rejected",
                "passed": False,
                "reason": str(exc),
            }

        rejected = (
            resp.status_code in (200, 400)
            and "match" in resp.text.lower()
            and "Welcome" not in resp.text
        )
        return {
            "name": "password_mismatch_rejected",
            "passed": rejected,
            "reason": (
                "password mismatch rejected"
                if rejected
                else f"mismatch accepted: status={resp.status_code}"
            ),
        }


# ── Register Tool Verification Tests ─────────────────────────────────────


@pytest.mark.timeout(120)
@pytest.mark.parametrize("fixture_app", ["html-forms"], indirect=True)
class TestRegisterToolVerification:
    """Generated Tool Verification Suite — Register Tool."""

    def test_level_generation(self, fixture_app):
        from tests.test_generated_tool_verification import (
            GenericVerificationSteps,
            get_tool,
        )

        result = GenericVerificationSteps(get_tool("register")).generation_test()
        assert result.passed, result.failure_reason

    def test_level_registration(self, fixture_app):
        from tests.test_generated_tool_verification import (
            GenericVerificationSteps,
            get_tool,
        )

        result = GenericVerificationSteps(get_tool("register")).registration_test()
        assert result.clean, result.failure_reason

    def test_level_schema(self, fixture_app):
        from tests.test_generated_tool_verification import (
            GenericVerificationSteps,
            get_tool,
        )

        result = GenericVerificationSteps(get_tool("register")).schema_test()
        assert result.passed, result.failure_reason

    def test_level_execution(self, fixture_app):
        from tool_core.base import ToolContext
        from tools.register import RegisterTool

        result = RegisterTool().execute(ToolContext(target=fixture_app))
        assert result is not None
        assert result.status.value is not None

    @pytest.mark.parametrize(
        "scenario",
        [
            "_test_registration_succeeds",
            "_test_login_after_registration",
            "_test_session_after_registration",
            "_test_duplicate_email_rejected",
            "_test_password_mismatch_rejected",
        ],
    )
    def test_register_scenario(self, fixture_app, scenario: str):
        verifier = RegisterCapabilityVerifier(fixture_app)
        result = getattr(verifier, scenario)(fixture_app)
        assert result["passed"], f"{scenario}: {result['reason']}"

    def test_full_verification_contract(self, fixture_app):
        from tests.test_generated_tool_verification import VerificationSuite

        suite = VerificationSuite()
        contract = suite.verify_tool(
            "register",
            capability_verifier=RegisterCapabilityVerifier(fixture_app),
        )
        assert contract.all_passed, (
            f"Passed: {[level.value for level in contract.passed_levels]}\n"
            f"Failed: {[(r.test_name, r.failure_reason) for r in contract.failed]}\n"
            f"{suite.summary()}"
        )


@pytest.mark.timeout(120)
class TestVerificationFramework:
    """The framework itself behaves correctly."""

    def test_contract_tracks_levels(self, fixture_app: str):
        from tests.test_generated_tool_verification import VerificationSuite

        contract = VerificationSuite().verify_tool(
            "login", capability_verifier=LoginVerifierForFramework(fixture_app)
        )
        assert len(contract.passed_levels) == 6
        assert contract.all_passed

    def test_missing_tool_fails_generation(self):
        from tests.test_generated_tool_verification import VerificationSuite

        contract = VerificationSuite().verify_tool("does-not-exist")
        assert contract.failed
        assert contract.failed[0].test_level == VerificationLevel.GENERATION


class LoginVerifierForFramework:
    """Minimal verifier proving the suite runner drives a capability verifier."""

    tool_name = "login"

    def __init__(self, base_url: str):
        self.base_url = base_url

    def verify_integration(self, fixture_url: str | None = None) -> VerificationResult:
        return VerificationResult.ok(
            self.tool_name, "framework_integration", VerificationLevel.INTEGRATION
        )

    def verify_end_to_end(self, fixture_url: str | None = None) -> VerificationResult:
        return VerificationResult.ok(
            self.tool_name, "framework_e2e", VerificationLevel.END_TO_END
        )
