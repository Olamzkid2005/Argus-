"""Finding verifier wrappers: guard rails and contract delegation (P6).

The wrapper functions are thin: they authorize the endpoint, resolve the
versioned contract and delegate the actual reproduction to
``tools.verification.reproduction_engine``. The real request path is exercised
end-to-end against controlled local fixtures in
``tests/test_verification_contracts_p6.py``; these tests pin the wrapper
contract — flag gating, SSRF refusal, payload forwarding and the legacy
``verified``/``confidence`` translation of the canonical proof status.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from spec.verification_authority import validate_record
from tools.finding_verifier import (
    _validate_verification_url,
    verify_finding,
    verify_open_redirect,
    verify_sqli,
    verify_xss,
)
from tools.verification.proof_status import ProofStatus


@pytest.fixture(autouse=True)
def mock_feature_flags():
    with patch("tools.finding_verifier.is_enabled", return_value=True):
        yield


def _outcome(
    *,
    reproduced,
    completed=True,
    supported=True,
    blocked=False,
    inconclusive=False,
    contract_id="sql-injection-differential-response",
    reason="ok",
    error=None,
    blocked_reason="",
):
    """A ReproductionOutcome-shaped dict, as the engine returns it."""
    return {
        "reproduced": reproduced,
        "supported": supported,
        "completed": completed,
        "blocked": blocked,
        "inconclusive": inconclusive,
        "reason": reason,
        "evidence": {"contract_id": contract_id},
        "evidence_refs": [],
        "control_refs": ["control:same-request-benign-value"] if reproduced else [],
        "error": error,
        "blocked_reason": blocked_reason,
        "contract_id": contract_id,
        "contract_version": "1.0.0",
        "verifier_id": "finding_verifier.sqli_differential",
        "verifier_version": "1.0.0",
    }


# ---------------------------------------------------------------------------
# _validate_verification_url
# ---------------------------------------------------------------------------


pytestmark = pytest.mark.asyncio


class TestValidateVerificationUrl:
    """The SSRF guard is shared with the reproduction engine."""

    def test_blocks_internal_ips(self):
        for ip in (
            "http://10.0.0.1",
            "http://192.168.1.1",
            "http://127.0.0.1",
            "http://169.254.1.1",
        ):
            with pytest.raises(ValueError, match="Blocked internal IP"):
                _validate_verification_url(ip)

    def test_blocks_cloud_metadata_endpoints(self):
        with pytest.raises(ValueError, match="Blocked internal IP"):
            _validate_verification_url("http://169.254.169.254")

    def test_blocks_non_http_protocols(self):
        with pytest.raises(ValueError, match="Blocked protocol"):
            _validate_verification_url("gopher://internal:8080")
        with pytest.raises(ValueError, match="Blocked protocol"):
            _validate_verification_url("ftp://localhost")

    def test_rejects_missing_hostname(self):
        with pytest.raises(ValueError, match="Invalid or missing hostname"):
            _validate_verification_url("file:///etc/passwd")

    def test_allows_valid_external_urls(self):
        url = "https://example.com/api"
        assert _validate_verification_url(url) == url

    def test_blocks_known_metadata_hostnames(self):
        for host in ("metadata", "instance-data", "metadata.google.internal"):
            with pytest.raises(ValueError, match="Blocked metadata"):
                _validate_verification_url(f"http://{host}")


# ---------------------------------------------------------------------------
# verify_sqli
# ---------------------------------------------------------------------------


class TestVerifySqli:
    """SQL injection is verified by the differential contract, not a payload list."""

    async def test_returns_early_when_feature_flag_disabled(self):
        with patch("tools.finding_verifier.is_enabled", return_value=False):
            result = await verify_sqli("https://example.com", "' OR 1=1--")

        assert result["verified"] is False
        assert "disabled" in result["reason"]
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value

    async def test_returns_blocked_for_internal_endpoints(self):
        result = await verify_sqli("http://127.0.0.1:8080", "' OR 1=1--")

        assert result["verified"] is False
        assert "Blocked" in result["reason"]
        assert result["proof_status"] == ProofStatus.BLOCKED.value

    async def test_forwards_the_payload_and_endpoint_to_the_engine(self, monkeypatch):
        seen: list[dict] = []

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            seen.append({"finding": finding, "endpoint": endpoint, "engagement_id": engagement_id})
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_sqli(
            "https://example.com/search?q=1", "' OR 1=1--", engagement_id="eng-1"
        )

        assert seen and seen[0]["endpoint"] == "https://example.com/search?q=1"
        assert seen[0]["finding"]["payload"] == "' OR 1=1--"
        assert seen[0]["finding"]["type"] == "sql-injection"
        assert seen[0]["engagement_id"] == "eng-1"
        assert result["verified"] is True
        assert result["confidence"] == "high"
        assert result["proof_status"] == ProofStatus.REPRODUCED.value
        assert result["controls"] == ["control:same-request-benign-value"]

    async def test_a_completed_negative_is_not_a_reproduction(self, monkeypatch):
        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            return _outcome(reproduced=False, reason="no markers")

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_sqli("https://example.com/search", "' OR 1=1--")

        assert result["verified"] is False
        assert result["confidence"] == "low"
        assert result["proof_status"] == ProofStatus.NOT_REPRODUCED.value

    async def test_an_inconclusive_engine_result_never_reads_as_absence(self, monkeypatch):
        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            return _outcome(reproduced=None, inconclusive=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_sqli("https://example.com/search", "' OR 1=1--")

        assert result["verified"] is False
        assert result["confidence"] == "low"
        assert result["proof_status"] == ProofStatus.INCONCLUSIVE.value


# ---------------------------------------------------------------------------
# verify_xss
# ---------------------------------------------------------------------------


class TestVerifyXss:
    """Reflection is not execution proof: the Python path has no browser oracle."""

    async def test_returns_early_when_feature_flag_disabled(self):
        with patch("tools.finding_verifier.is_enabled", return_value=False):
            result = await verify_xss(
                "https://example.com", "<script>alert(1)</script>"
            )

        assert result["verified"] is False
        assert "disabled" in result["reason"]
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value

    async def test_an_internal_endpoint_is_unsupported_before_it_is_blocked(
        self, monkeypatch
    ):
        """P6-15 pins capability precedence: no Python oracle -> unsupported.

        ``blocked`` would describe an authorization decision on a request this
        implementation can never make. The guard still runs for every category
        with a real oracle (SQLi and open redirect are covered above), so this
        only moves the verdict, never the control.
        """

        async def _never(*args, **kwargs):
            raise AssertionError("verify_xss must not attempt a request")

        monkeypatch.setattr("tools.finding_verifier._run", _never)
        result = await verify_xss("http://127.0.0.1", "<script>alert(1)</script>")

        assert result["verified"] is False
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value

    async def test_reflection_cannot_be_reproduced_on_the_python_path(self):
        result = await verify_xss(
            "https://example.com", "<script>alert(1)</script>", engagement_id="eng-1"
        )

        assert result["verified"] is False
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value
        assert "XSS" in result["reason"] or "execution" in result["reason"]


# ---------------------------------------------------------------------------
# verify_open_redirect
# ---------------------------------------------------------------------------


class TestVerifyOpenRedirect:
    """Open redirect is verified by the authorized redirect-chain contract."""

    async def test_returns_early_when_disabled(self):
        with patch("tools.finding_verifier.is_enabled", return_value=False):
            result = await verify_open_redirect("https://example.com/redirect")

        assert result["verified"] is False
        assert "disabled" in result["reason"]
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value

    async def test_blocks_internal_endpoints(self):
        result = await verify_open_redirect("http://127.0.0.1:8080/redirect")

        assert result["verified"] is False
        assert "Blocked" in result["reason"]
        assert result["proof_status"] == ProofStatus.BLOCKED.value

    async def test_forwards_the_endpoint_and_translates_the_proof(self, monkeypatch):
        seen: list[tuple[str, str]] = []

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            seen.append((finding["type"], endpoint))
            return _outcome(
                reproduced=True,
                contract_id="open-redirect-external-chain",
            )

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_open_redirect(
            "https://example.com/go?next=x", engagement_id="eng-1"
        )

        assert seen == [("open-redirect", "https://example.com/go?next=x")]
        assert result["verified"] is True
        assert result["proof_status"] == ProofStatus.REPRODUCED.value
        assert result["contract_id"] == "open-redirect-external-chain"


# ---------------------------------------------------------------------------
# verify_finding
# ---------------------------------------------------------------------------


class TestVerifyFinding:
    """Dispatch resolves the versioned contract and never trusts scanner claims."""

    async def test_unknown_types_have_no_verifier_and_are_not_negatives(self):
        finding = {"type": "unknown-type", "endpoint": "https://example.com"}

        result = await verify_finding(finding)

        assert result["verification"]["verified"] is None
        assert "No verifier" in result["verification"]["reason"]
        assert result["verification"]["proof_status"] == ProofStatus.UNSUPPORTED.value

    async def test_dispatches_sqli_to_the_contract_engine(self, monkeypatch):
        seen: list[dict] = []

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            seen.append(finding)
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        finding = {
            "id": "f-1",
            "type": "sql-injection",
            "endpoint": "https://example.com",
            "evidence": {"payload": "' OR 1=1--"},
        }
        result = await verify_finding(finding)

        assert seen and seen[0]["type"] == "sql-injection"
        assert result["verification"]["verified"] is True
        assert result["verification"]["proof_status"] == ProofStatus.REPRODUCED.value

    async def test_dispatches_xss_as_unsupported_without_a_python_oracle(self):
        finding = {
            "type": "xss",
            "endpoint": "https://example.com",
            "evidence": {"payload": "<script>alert(1)</script>"},
        }

        result = await verify_finding(finding)

        assert result["verification"]["verified"] is None
        assert result["verification"]["proof_status"] == ProofStatus.UNSUPPORTED.value

    async def test_a_scanner_self_report_never_becomes_verified(self, monkeypatch):
        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            return _outcome(reproduced=False, reason="no markers")

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        finding = {
            "type": "sql-injection",
            "endpoint": "https://example.com",
            "verified": True,
            "confidence": 0.99,
            "evidence": {"payload": "' OR 1=1--", "proof_status": "reproduced"},
        }
        result = await verify_finding(finding)

        assert result["verification"]["verified"] is False
        assert result["verification"]["proof_status"] == ProofStatus.NOT_REPRODUCED.value

    async def test_uses_url_when_endpoint_missing(self, monkeypatch):
        seen: list[str] = []

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            seen.append(endpoint)
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        finding = {
            "type": "sql-injection",
            "url": "https://example.com/search",
            "evidence": {"payload": "' OR 1=1--"},
        }
        await verify_finding(finding)

        assert seen == ["https://example.com/search"]

    async def test_verified_http_result_is_persisted_and_validates(
        self, monkeypatch
    ):
        """A reproduced HTTP result names a real verifier row for SPEC."""
        recorded: dict = {}

        class FakeRepo:
            def record(self, **kwargs):
                recorded.update(kwargs)
                return "vr-http-1"

        monkeypatch.setattr(
            "database.repositories.verification_repository.VerificationRepository",
            FakeRepo,
        )
        monkeypatch.setattr(
            "tools.verification.evidence_collector.VerificationEvidenceCollector.collect",
            lambda self, finding, outcome: {
                "artifacts": [
                    {
                        "path": "/tmp/proof-response.json",
                        "type": "response",
                    }
                ],
                "real_http": True,
            },
        )

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            outcome = _outcome(reproduced=True)
            outcome["evidence"]["real_http"] = True
            return outcome

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        finding = {
            "id": "f-http-1",
            "type": "sql-injection",
            "endpoint": "https://example.com/search",
            "evidence": {"payload": "' OR 1=1--"},
        }
        result = await verify_finding(finding, engagement_id="eng-1")
        payload = result["verification"]
        assert payload["verification_result_id"] == "vr-http-1"
        assert payload["real_http"] is True
        assert payload["verification_timestamp"]
        assert payload["evidence_refs"] == ["/tmp/proof-response.json"]

        assert recorded["engagement_id"] == "eng-1"
        assert recorded["finding_id"] == "f-http-1"
        assert recorded["proof_status"] == ProofStatus.REPRODUCED.value
        assert recorded["authorization_context"]["authorized"] is True
        assert recorded["evidence"]["real_http"] is True
        contract = recorded["contract"]

        # Build the persisted row the verifier repository would return and
        # prove the canonical authority accepts the loop's own record.
        row = {
            "engagement_id": recorded["engagement_id"],
            "finding_id": recorded["finding_id"],
            "proof_status": recorded["proof_status"],
            "reproduced": True,
            "supported": True,
            "completed": True,
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "evidence_refs": recorded["evidence_refs"],
            "control_refs": recorded["control_refs"],
            "artifacts": recorded["evidence"]["artifacts"],
            "evidence": recorded["evidence"],
            "authorization_context": recorded["authorization_context"],
            "blocked_reason": "",
            "created_at": "2026-12-19T10:00:00+00:00",
        }
        error = validate_record(
            row,
            engagement_id="eng-1",
            proof_status=payload["proof_status"],
            contract_id=payload["contract_id"],
            contract_version=payload["contract_version"],
            verifier_id=payload["verifier_id"],
            verifier_version=payload["verifier_version"],
            evidence_refs=payload["evidence_refs"],
            verification_timestamp=payload["verification_timestamp"],
        )
        assert error is None

    async def test_no_engagement_means_no_persistence(self, monkeypatch):
        calls: list[dict] = []

        class FakeRepo:
            def record(self, **kwargs):
                calls.append(kwargs)
                return "vr-unexpected"

        monkeypatch.setattr(
            "database.repositories.verification_repository.VerificationRepository",
            FakeRepo,
        )

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            outcome = _outcome(reproduced=True)
            outcome["evidence"]["real_http"] = True
            return outcome

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        finding = {
            "id": "f-http-2",
            "type": "sql-injection",
            "endpoint": "https://example.com/search",
            "evidence": {"payload": "' OR 1=1--"},
        }
        result = await verify_finding(finding)
        assert calls == []
        assert result["verification"]["verification_result_id"] == ""

    async def test_uses_top_level_payload_when_evidence_missing(self, monkeypatch):
        seen: list[dict] = []

        async def fake_run(finding, endpoint, *, engagement_id, allowed_targets=None):
            seen.append(finding)
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        finding = {
            "type": "sqli",
            "endpoint": "https://example.com",
            "payload": "' OR 1=1--",
        }
        result = await verify_finding(finding)

        assert seen and seen[0]["payload"] == "' OR 1=1--"
        assert result["verification"]["proof_status"] == ProofStatus.REPRODUCED.value
