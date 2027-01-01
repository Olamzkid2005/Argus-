"""Contract coverage is explicit: supported categories have a real verifier.

P6 narrows the reproduction engine to the categories with a real oracle (SQL
injection differential response and open redirect chain). Every other category
must report ``supported: False`` and live only on the canonical ``unsupported``
proof status — a canned payload list is never a reproduction. A supported
category asked to run without authorization is ``blocked``, never a negative.
"""

import pytest

from tools.verification.proof_status import ProofStatus
from tools.verification.reproduction_engine import ReproductionEngine


class TestReproductionEngine:
    """Tests for the ReproductionEngine class."""

    def test_instantiation(self):
        """Class requires constructor args."""
        instance = ReproductionEngine()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = ReproductionEngine()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)


class TestPlaceholderStrategiesAreUnsupported:
    @pytest.mark.parametrize(
        "finding_type",
        [
            "XSS",
            "COMMAND_INJECTION",
            "SSRF",
            "SECRETS",
            "RCE",
            "SOMETHING_ELSE",
        ],
    )
    def test_every_strategy_reports_unsupported(self, finding_type):
        engine = ReproductionEngine()

        result = engine.reproduce(
            {"type": finding_type, "endpoint": "https://example.com"},
            "https://example.com",
        )

        assert result["supported"] is False
        assert result["reproduced"] is None
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value
        assert result["reason"], "an unsupported strategy must say why it did not run"

    def test_no_unsupported_strategy_ever_claims_a_reproduction(self):
        """A canned payload list is not an observation of the exploit."""
        engine = ReproductionEngine()
        findings = [
            {"type": t, "endpoint": "https://example.com"}
            for t in ("XSS", "RCE", "SSRF", "SOMETHING_ELSE")
        ]

        results = [engine.reproduce(f, "https://example.com") for f in findings]

        assert all(
            r["reproduced"] is None and r["supported"] is False for r in results
        )

    def test_an_unknown_type_is_unsupported_too(self):
        engine = ReproductionEngine()

        result = engine.reproduce(
            {"type": "BRAND_NEW"}, "https://example.com"
        )

        assert result["supported"] is False
        assert result["reproduced"] is None


class TestSupportedCategoriesRequireAuthorization:
    @pytest.mark.parametrize(
        "finding_type",
        ["SQL_INJECTION", "OPEN_REDIRECT", "LFI", "JWT", "CSRF", "BOLA", "IDOR"],
    )
    def test_a_supported_check_without_scope_is_blocked_not_negative(
        self, finding_type
    ):
        engine = ReproductionEngine()

        result = engine.reproduce(
            {"type": finding_type, "endpoint": "https://example.com"},
            "https://example.com",
        )

        assert result["supported"] is True
        assert result["blocked"] is True
        assert result["reproduced"] is None
        assert result["proof_status"] == ProofStatus.BLOCKED.value
        assert result["blocked_reason"]


class TestContractVerifierDispatch:
    def test_jwt_secret_forgery_does_not_run_the_alg_none_oracle(self):
        engine = ReproductionEngine()

        result = engine.reproduce(
            {"type": "jwt-secret-forgery", "endpoint": "https://example.com"},
            "https://example.com",
        )

        assert result["supported"] is False
        assert result["reproduced"] is None
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value
        assert "verify_jwt_secret_forgery" in result["reason"]

    @pytest.mark.parametrize("finding_type", ["password_reset", "ai_config_exposure"])
    def test_stage_only_contract_is_unsupported_before_authorization(self, finding_type):
        engine = ReproductionEngine()

        result = engine.reproduce(
            {"type": finding_type, "endpoint": "https://example.com"},
            "https://example.com",
        )

        assert result["supported"] is False
        assert result["reproduced"] is None
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value
