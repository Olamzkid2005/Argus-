"""P6 — evidence-driven verification contracts.

These tests exercise the real reproduction path against controlled local HTTP
fixtures, the real promotion/provenance rules, and the submission gate. They do
not mock the verifier: the engine builds requests, the guard authorizes each
destination, the fixtures answer, and the assertions read the outcome the
production code would persist.

Loopback is reached through the explicit ``allow_internal=True`` opt-in used
only by tests; production never sets it. Scope is still enforced for every
request and redirect, which is why the out-of-scope and redirect tests fail
closed even with the opt-in.
"""

from __future__ import annotations

import json

import pytest

from database.verification_provenance import verifier_provenance_error
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from tests.verification_support import (
    ambiguous_lfi_handler,
    ambiguous_sqli_handler,
    csrf_finding,
    csrf_handler,
    jwt_finding,
    jwt_handler,
    lfi_finding,
    redirect_handler,
    safe_handler,
    safe_lfi_handler,
    serve,
    sink_handler,
    sqli_finding,
    vulnerable_lfi_handler,
    vulnerable_sqli_handler,
)
from tools.verification.contracts import (
    contract_by_id,
    resolve_contract,
    supported_categories,
)
from tools.verification.finding_promoter import promote_finding


@pytest.fixture(autouse=True)
def _persisted_promotions(request, monkeypatch):
    from tests import spec_authority_support as support

    support.install(monkeypatch)
    support.wrap_promote_finding(monkeypatch, request.module)
    yield
    support.clear()
from tools.verification.proof_status import ProofStatus, proof_status_for
from tools.verification.reproduction_engine import ReproductionEngine
from tools.verification.submission_gate import (
    Q_REPRODUCIBLE,
    GateDecision,
    annotate_finding,
    evaluate_submission,
)

SQLI_CONTRACT = contract_by_id("sql-injection-differential-response")
REDIRECT_CONTRACT = contract_by_id("open-redirect-external-chain")
LFI_CONTRACT = contract_by_id("lfi-path-traversal-differential")
JWT_CONTRACT = contract_by_id("jwt-none-algorithm-http")
CSRF_CONTRACT = contract_by_id("csrf-token-boundary")


def _engine(**kwargs) -> ReproductionEngine:
    return ReproductionEngine(allow_internal=True, **kwargs)


def _reproduce(engine: ReproductionEngine, finding: dict, target: str, **kwargs):
    return engine.reproduce(
        finding,
        target,
        engagement_id="eng-p6",
        allowed_targets=["127.0.0.1"],
        mode="allowlist",
        **kwargs,
    )


def _promote(outcome: dict, *, confidence: float = 0.9, contract=None) -> dict:
    return promote_finding(
        {"id": "f-1", "type": "SQL_INJECTION", "confidence": 0.2},
        confidence,
        outcome.get("reproduced"),
        completed=outcome.get("completed", True),
        supported=outcome.get("supported", True),
        blocked=outcome.get("blocked", False),
        inconclusive=outcome.get("inconclusive", False),
        evidence_refs=["evidence/request.txt", "evidence/response.json"],
        control_refs=outcome.get("control_refs") or (),
        error=outcome.get("error"),
        blocked_reason=outcome.get("blocked_reason", ""),
        contract=contract,
        verifier_version=outcome.get("verifier_version", ""),
        # The engine stamps whether the run contacted the target; the promoter
        # requires it to confirm.
        real_http=(outcome.get("evidence") or {}).get("real_http"),
    )


# ── P6-01: a scanner self-report cannot promote ──────────────────────────


class TestP601ScannerSelfReport:
    def test_scanner_confirmation_with_proof_shaped_evidence_cannot_promote(self):
        finding = {
            "id": "f-scan",
            "type": "SQL_INJECTION",
            "status": "CONFIRMED",
            "confidence": 0.99,
            "verified": True,
            "source_tool": "nuclei",
            "evidence": {
                "proof_status": "reproduced",
                "proof_evidence_refs": ["scanner/output.json"],
                "verified": True,
            },
        }

        # The persistence guard downgrades the scanner's claim to PENDING: its
        # source tool is not a verifier, whatever keys it wrote.
        processed = FindingPersistenceService("eng-p6", finding_repo=None)._preprocess(
            [finding]
        )[0]
        assert processed["status"] == "PENDING"

    def test_promoter_refuses_a_reproduction_without_a_contract(self):
        promoted = promote_finding(
            {"id": "f-1", "type": "SQL_INJECTION", "confidence": 0.2},
            0.99,
            True,
            evidence_refs=["evidence/request.txt"],
        )
        assert promoted["status"] == "PENDING"
        assert promoted["proof_status"] == ProofStatus.REPRODUCED.value


# ── P6-02: a supported issue is independently reproduced ─────────────────


class TestP602RealReproduction:
    def test_sqli_differential_reproduces_against_a_local_fixture(self):
        with serve(vulnerable_sqli_handler()) as base:
            finding = sqli_finding(f"{base}/search")

            outcome = _reproduce(_engine(), finding, base)

        assert outcome["reproduced"] is True
        assert outcome["supported"] is True
        assert outcome["completed"] is True
        assert outcome["blocked"] is False
        assert outcome["contract_id"] == "sql-injection-differential-response"
        assert outcome["control_refs"] == ["control:same-request-benign-value"]
        evidence = outcome["evidence"]
        assert evidence["request"] and evidence["control_request"]
        assert evidence["response"]["status"] == 500
        assert evidence["control_response"]["status"] == 200
        assert "sql syntax" in evidence["injection_markers"]
        assert evidence["control_markers"] == []

    def test_open_redirect_chain_reproduces_against_authorized_destinations(self):
        seen: list[str] = []
        with serve(sink_handler(seen)) as sink, serve(redirect_handler()) as base:
            finding = {
                "id": "f-redirect",
                "type": "OPEN_REDIRECT",
                "severity": "MEDIUM",
                "endpoint": f"{base}/go",
                "parameter": "next",
                "redirect_target": f"{sink}/landing",
            }

            outcome = _reproduce(_engine(), finding, base)

        assert outcome["reproduced"] is True
        assert outcome["contract_id"] == "open-redirect-external-chain"
        assert outcome["evidence"]["redirect_chain"][-1].startswith(f"{sink}/landing")
        assert seen == ["/landing"]


# ── P6-03: a negative control returns NOT_REPRODUCED ─────────────────────


class TestP603NegativeControl:
    def test_a_safe_endpoint_is_a_completed_negative(self):
        with serve(safe_handler()) as base:
            outcome = _reproduce(_engine(), sqli_finding(f"{base}/search"), base)

        assert outcome["reproduced"] is False
        assert outcome["completed"] is True
        promoted = _promote(outcome, contract=SQLI_CONTRACT)
        assert promoted["status"] == "PENDING"
        assert promoted["proof_status"] == ProofStatus.NOT_REPRODUCED.value


# ── P6-04: insufficient evidence returns INCONCLUSIVE ────────────────────


class TestP604InsufficientEvidence:
    def test_markers_in_both_responses_cannot_confirm(self):
        with serve(ambiguous_sqli_handler()) as base:
            outcome = _reproduce(_engine(), sqli_finding(f"{base}/search"), base)

        assert outcome["reproduced"] is None
        assert outcome["completed"] is True
        promoted = _promote(outcome, contract=SQLI_CONTRACT)
        assert promoted["proof_status"] == ProofStatus.INCONCLUSIVE.value
        assert promoted["status"] != "CONFIRMED"


# ── P6-05: missing verifier capability returns UNSUPPORTED ───────────────


class TestP605MissingVerifier:
    def test_command_injection_has_no_python_verifier(self):
        finding = {
            "id": "f-cmdi",
            "type": "COMMAND_INJECTION",
            "severity": "CRITICAL",
            "endpoint": "http://127.0.0.1:1/?cmd=id",
        }

        outcome = _reproduce(_engine(), finding, "http://127.0.0.1:1")

        assert outcome["supported"] is False
        assert outcome["reproduced"] is None
        assert resolve_contract("COMMAND_INJECTION", implementation="python") is None
        promoted = _promote(outcome, contract=None)
        assert promoted["proof_status"] == ProofStatus.UNSUPPORTED.value


# ── P6-06: missing authorization returns BLOCKED ─────────────────────────


class TestP606MissingAuthorization:
    def test_no_scope_blocks_the_verification(self):
        finding = sqli_finding("https://example.com/search")
        outcome = ReproductionEngine(allow_internal=True).reproduce(
            finding,
            "https://example.com",
            engagement_id="",
            allowed_targets=[],
            mode="allowlist",
        )

        assert outcome["blocked"] is True
        assert outcome["reproduced"] is None
        assert outcome["completed"] is False
        assert outcome["blocked_reason"]
        promoted = _promote(outcome, contract=SQLI_CONTRACT)
        assert promoted["proof_status"] == ProofStatus.BLOCKED.value
        assert promoted["status"] != "CONFIRMED"


# ── P6-07: a failed verifier execution does not establish absence ────────


class TestP607FailedExecution:
    def test_a_connection_failure_is_inconclusive_not_negative(self):
        class Boom:
            async def request(self, *args, **kwargs):
                raise RuntimeError("connection reset before response")

            async def aclose(self):
                pass

        outcome = ReproductionEngine(Boom(), allow_internal=True).reproduce(
            sqli_finding("http://127.0.0.1:1/search"),
            "http://127.0.0.1:1",
            engagement_id="eng-p6",
            allowed_targets=["127.0.0.1"],
        )

        assert outcome["completed"] is False
        assert outcome["error"]
        assert outcome["reproduced"] is None
        promoted = _promote(outcome, contract=SQLI_CONTRACT)
        assert promoted["proof_status"] == ProofStatus.INCONCLUSIVE.value
        assert promoted["proof_status"] != ProofStatus.NOT_REPRODUCED.value


# ── P6-08: confidence alone cannot establish reproduction ────────────────


class TestP608ConfidenceIsNotProof:
    def test_maximum_confidence_without_a_reproduction_stays_pending(self):
        promoted = promote_finding(
            {"id": "f-1", "type": "SQL_INJECTION", "confidence": 0.2},
            1.0,
            None,
            evidence_refs=["evidence/request.txt"],
            control_refs=["control:same-request-benign-value"],
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["proof_status"] == ProofStatus.SUSPECTED.value


# ── P6-09: scanner proof-shaped fields cannot satisfy provenance ─────────


class TestP609ScannerProofShape:
    def test_scanner_source_tool_is_refused_even_with_verifier_shaped_keys(self):
        evidence = {
            "proof_status": "reproduced",
            "real_http": True,
            "proof_evidence_refs": ["scanner/output.json"],
            "verification": {"verified": True},
        }

        error = verifier_provenance_error(evidence, source_tool="nuclei")

        assert error is not None
        assert "not a verifier" in error

    def test_verifier_source_tool_with_a_legacy_shape_is_refused(self):
        """A legacy shape without the verifier block is no longer proof."""
        evidence = {
            "proof_status": "reproduced",
            "real_http": True,
            "proof_evidence_refs": ["evidence/request.txt"],
        }

        error = verifier_provenance_error(evidence, source_tool="finding_verifier")

        assert error is not None
        assert "verifier-identity block" in error

    def test_a_partial_contract_block_is_refused(self):
        evidence = {
            "proof_status": "reproduced",
            "real_http": True,
            "proof_evidence_refs": ["evidence/request.txt"],
            "verification_contract_id": "sql-injection-differential-response",
            # version/verifier/timestamp deliberately missing
        }

        error = verifier_provenance_error(evidence, source_tool="verification_agent")

        assert error is not None
        assert "incomplete" in error

    def test_a_complete_but_fabricated_contract_block_is_refused(self):
        evidence = {
            "proof_status": "reproduced",
            "real_http": True,
            "proof_evidence_refs": ["evidence/request.txt"],
            "verification_contract_id": "made-up-by-a-scanner",
            "verification_contract_version": "1.0.0",
            "verifier_id": "scanner.invented",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-03T00:00:00+00:00",
        }

        error = verifier_provenance_error(evidence, source_tool="nuclei")

        assert error is not None
        assert "does not exist" in error

    def test_a_complete_catalogue_block_survives_being_merged_onto_a_scanner_row(self):
        """The block names the verifier that ran, so the merged row is auditable."""
        evidence = {
            "proof_status": "reproduced",
            "real_http": True,
            "proof_evidence_refs": ["evidence/request.txt"],
            "verification_contract_id": SQLI_CONTRACT.contract_id,
            "verification_contract_version": SQLI_CONTRACT.version,
            "verifier_id": SQLI_CONTRACT.verifier_id,
            "verifier_version": SQLI_CONTRACT.verifier_version,
            "verification_timestamp": "2026-12-03T00:00:00+00:00",
        }

        assert verifier_provenance_error(evidence, source_tool="nuclei") is None
        # ... but the same block with a mismatched verifier is refused.
        forged = {**evidence, "verifier_id": "scanner.invented"}
        assert verifier_provenance_error(forged, source_tool="nuclei") is not None


# ── P6-10: required evidence and control references are enforced ─────────


class TestP610EvidenceAndControls:
    def test_a_reproduction_with_no_refs_or_controls_cannot_confirm(self):
        promoted = promote_finding(
            {"id": "f-1", "type": "SQL_INJECTION", "confidence": 0.2},
            0.9,
            True,
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["proof_status"] == ProofStatus.REPRODUCED.value

    def test_a_control_reference_alone_is_auditable_proof(self):
        promoted = promote_finding(
            {"id": "f-1", "type": "SQL_INJECTION", "confidence": 0.2},
            0.9,
            True,
            control_refs=["control:same-request-benign-value"],
            contract=SQLI_CONTRACT,
            verifier_version=SQLI_CONTRACT.verifier_version,
            real_http=True,
        )

        assert promoted["status"] == "CONFIRMED"


# ── P6-11: out-of-scope destinations are rejected ────────────────────────


class TestP611OutOfScope:
    def test_an_endpoint_outside_the_allowlist_is_blocked_before_traffic(self):
        finding = sqli_finding("http://out-of-scope.example/search")
        outcome = ReproductionEngine(allow_internal=True).reproduce(
            finding,
            "http://out-of-scope.example",
            engagement_id="eng-p6",
            allowed_targets=["allowed.example"],
            mode="allowlist",
        )

        assert outcome["blocked"] is True
        assert outcome["reproduced"] is None
        assert "not in authorized scope" in outcome["blocked_reason"].lower() or (
            "scope" in outcome["blocked_reason"].lower()
        )


# ── P6-12: redirects to unauthorized destinations are blocked ────────────


class TestP612RedirectBlocked:
    def test_a_redirect_out_of_scope_is_not_followed(self):
        seen: list[str] = []
        with serve(sink_handler(seen)) as sink, serve(redirect_handler()) as base:
            # Only the redirect origin is authorized; the sink port is not.
            base_port = base.rsplit(":", 1)[1]
            finding = {
                "id": "f-redirect",
                "type": "OPEN_REDIRECT",
                "severity": "MEDIUM",
                "endpoint": f"{base}/go",
                "parameter": "next",
                "redirect_target": f"{sink}/landing",
            }
            outcome = ReproductionEngine(allow_internal=True).reproduce(
                finding,
                base,
                engagement_id="eng-p6",
                allowed_targets=[f"127.0.0.1:{base_port}"],
                mode="allowlist",
            )

        assert outcome["blocked"] is True
        assert seen == [], "the verifier must not contact an unauthorized redirect target"


# ── P6-14: failed and empty attempts never establish absence ─────────────


class TestP614EmptyAndFailed:
    @pytest.mark.parametrize(
        "reproduced, completed, expected",
        [
            (None, True, ProofStatus.SUSPECTED),
            (None, False, ProofStatus.INCONCLUSIVE),
            (False, False, ProofStatus.INCONCLUSIVE),
        ],
    )
    def test_no_signal_or_failure_is_never_a_negative(self, reproduced, completed, expected):
        assert (
            proof_status_for(reproduced=reproduced, completed=completed) is expected
        )


# ── P6-15: placeholder verifiers cannot produce reproduction ─────────────


class TestP615NoPlaceholderProof:
    def test_xss_has_no_python_contract_and_returns_unsupported(self):
        import asyncio

        from tools.finding_verifier import verify_xss

        assert resolve_contract("xss", implementation="python") is None
        result = asyncio.run(
            verify_xss(
                "http://127.0.0.1:1/?q=1",
                "<script>alert(1)</script>",
                engagement_id="eng-p6",
            )
        )

        assert result["verified"] is False
        assert result["proof_status"] == ProofStatus.UNSUPPORTED.value

    def test_python_only_supports_categories_with_a_real_oracle(self):
        from tools.verification.verifier_registry import has_real_verifier

        categories = set(supported_categories("python"))
        assert {
            "sql_injection",
            "open_redirect",
            "lfi",
            "jwt",
            "csrf",
        } <= categories
        assert {
            "bola",
            "bopla",
            "business_flow",
            "session_lifecycle",
            "upload",
            "graphql_authz",
            "ai_prompt_injection",
            "mass_assignment",
            "rate_limit",
            "static_secret",
            "static_code_sqli",
            "static_credential_storage",
            "static_client_currency",
            "static_ai_config",
        } <= categories
        assert all(has_real_verifier(category, "python") for category in categories)

    def test_the_new_python_contracts_name_real_verifier_identities(self):
        for contract in (LFI_CONTRACT, JWT_CONTRACT, CSRF_CONTRACT):
            assert contract is not None
            assert contract.supports("python") is True
            assert contract.verifier_id.startswith("finding_verifier.")
            assert contract.verifier_version == "1.0.0"
            assert contract.required_controls


# ── P6-16: the submission gate holds every non-reproduced status ─────────


class TestP616SubmissionGate:
    def _finding(self, proof: str) -> dict:
        return {
            "id": "f-1",
            "type": "SQL_INJECTION",
            "title": "SQL injection",
            "severity": "HIGH",
            "confidence": 0.9,
            "impact": "An attacker can read arbitrary rows.",
            "proof_status": proof,
            "request": "GET /search?q=1 HTTP/1.1\nHost: shop.example.com",
            "response": "HTTP/1.1 500 Internal Server Error",
            "in_scope": True,
        }

    @pytest.mark.parametrize(
        "proof",
        ["suspected", "not_reproduced", "inconclusive", "unsupported", "blocked"],
    )
    def test_no_non_reproduced_status_can_be_submitted(self, proof: str):
        result = evaluate_submission(self._finding(proof))

        assert result.decision is not GateDecision.SUBMIT
        assert result.is_submittable is False

    @pytest.mark.parametrize("proof", ["suspected", "inconclusive"])
    def test_incomplete_verification_is_held_not_submitted(self, proof: str):
        result = evaluate_submission(self._finding(proof))

        assert result.decision is GateDecision.HOLD
        assert Q_REPRODUCIBLE in result.blocking

    def test_annotation_requires_reproduction_by_default(self):
        finding = self._finding("suspected")
        finding.pop("proof_status")

        annotated = annotate_finding(finding)

        assert annotated["submission_ready"] is False
        assert annotated["submission_decision"] == "hold"

    def test_a_reproduced_finding_still_runs_the_remaining_questions(self):
        annotated = annotate_finding(self._finding("reproduced"))

        assert annotated["submission_ready"] is True


# ── P6-17: linkage rules (unit half; the durable half is in the PG suite) ─


class TestP617Linkage:
    def test_contract_catalogue_is_versioned_and_keyed(self):
        contract = SQLI_CONTRACT
        assert contract is not None
        assert contract.version == "1.0.0"
        assert contract.verifier_version == "1.0.0"
        assert contract.supports("python") is True
        assert contract.supports("typescript") is False
        assert REDIRECT_CONTRACT is not None


# ── P6-19: LFI is a differential file-read oracle ───────────────────────


class TestP619LFI:
    def test_traversal_with_a_benign_control_reproduces(self):
        with serve(vulnerable_lfi_handler()) as base:
            outcome = _reproduce(_engine(), lfi_finding(f"{base}/read"), base)

        assert outcome["reproduced"] is True
        assert outcome["supported"] is True
        assert outcome["completed"] is True
        assert outcome["contract_id"] == "lfi-path-traversal-differential"
        assert outcome["control_refs"] == ["control:same-request-benign-filename"]
        evidence = outcome["evidence"]
        assert "root:x:0:0:" in evidence["injection_markers"]
        assert evidence["control_markers"] == []
        assert evidence["response"]["status"] == 200

        promoted = _promote(outcome, contract=LFI_CONTRACT)
        assert promoted["status"] == "CONFIRMED"
        assert promoted["proof_status"] == ProofStatus.REPRODUCED.value

    def test_a_safe_endpoint_is_a_completed_negative(self):
        with serve(safe_lfi_handler()) as base:
            outcome = _reproduce(_engine(), lfi_finding(f"{base}/read"), base)

        assert outcome["reproduced"] is False
        assert outcome["completed"] is True
        assert outcome["proof_status"] == ProofStatus.NOT_REPRODUCED.value

    def test_markers_in_both_responses_are_inconclusive(self):
        with serve(ambiguous_lfi_handler()) as base:
            outcome = _reproduce(_engine(), lfi_finding(f"{base}/read"), base)

        assert outcome["reproduced"] is None
        assert outcome["inconclusive"] is True
        assert outcome["proof_status"] == ProofStatus.INCONCLUSIVE.value


# ── P6-20: JWT tampering is an authorization oracle ─────────────────────


class TestP620JWT:
    def test_alg_none_accepted_while_invalid_signature_is_denied(self):
        with serve(jwt_handler("vulnerable")) as base:
            outcome = _reproduce(_engine(), jwt_finding(f"{base}/admin"), base)

        assert outcome["reproduced"] is True
        assert outcome["contract_id"] == "jwt-none-algorithm-http"
        assert outcome["control_refs"] == ["control:invalid-signature-token"]
        evidence = outcome["evidence"]
        assert evidence["forged_accepted"] is True
        assert evidence["control_accepted"] is False
        # The declared token never travels into evidence.
        assert "declared_token_fingerprint" in evidence
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in json.dumps(evidence)

        promoted = _promote(outcome, contract=JWT_CONTRACT)
        assert promoted["status"] == "CONFIRMED"

    def test_a_secure_endpoint_is_a_completed_negative(self):
        with serve(jwt_handler("secure")) as base:
            outcome = _reproduce(_engine(), jwt_finding(f"{base}/admin"), base)

        assert outcome["reproduced"] is False
        assert outcome["proof_status"] == ProofStatus.NOT_REPRODUCED.value

    def test_an_endpoint_that_accepts_everything_is_inconclusive(self):
        with serve(jwt_handler("permissive")) as base:
            outcome = _reproduce(_engine(), jwt_finding(f"{base}/admin"), base)

        assert outcome["reproduced"] is None
        assert outcome["inconclusive"] is True
        assert outcome["proof_status"] == ProofStatus.INCONCLUSIVE.value

    def test_a_finding_without_a_token_is_unsupported(self):
        with serve(jwt_handler("vulnerable")) as base:
            finding = jwt_finding(f"{base}/admin", evidence={})
            outcome = _reproduce(_engine(), finding, base)

        assert outcome["supported"] is False
        assert outcome["proof_status"] == ProofStatus.UNSUPPORTED.value


# ── P6-21: CSRF is a token-enforcement oracle ───────────────────────────


class TestP621CSRF:
    def test_a_tokenless_request_with_an_invalid_token_control_reproduces(self):
        with serve(csrf_handler("vulnerable")) as base:
            outcome = _reproduce(_engine(), csrf_finding(f"{base}/profile"), base)

        assert outcome["reproduced"] is True
        assert outcome["supported"] is True
        assert outcome["contract_id"] == "csrf-token-boundary"
        assert outcome["control_refs"] == ["control:invalid-csrf-token"]
        evidence = outcome["evidence"]
        assert evidence["tokenless_accepted"] is True
        assert evidence["invalid_token_rejected"] is True

        promoted = _promote(outcome, contract=CSRF_CONTRACT)
        assert promoted["status"] == "CONFIRMED"
        assert promoted["proof_status"] == ProofStatus.REPRODUCED.value

    def test_a_secure_endpoint_is_a_completed_negative(self):
        with serve(csrf_handler("secure")) as base:
            outcome = _reproduce(_engine(), csrf_finding(f"{base}/profile"), base)

        assert outcome["reproduced"] is False
        assert outcome["proof_status"] == ProofStatus.NOT_REPRODUCED.value

    def test_an_endpoint_that_accepts_everything_is_inconclusive(self):
        with serve(csrf_handler("permissive")) as base:
            outcome = _reproduce(_engine(), csrf_finding(f"{base}/profile"), base)

        assert outcome["reproduced"] is None
        assert outcome["inconclusive"] is True
        assert outcome["proof_status"] == ProofStatus.INCONCLUSIVE.value

    def test_a_get_finding_is_not_state_changing_and_is_unsupported(self):
        with serve(csrf_handler("vulnerable")) as base:
            finding = csrf_finding(f"{base}/profile", method="GET")
            outcome = _reproduce(_engine(), finding, base)

        assert outcome["supported"] is False
        assert outcome["proof_status"] == ProofStatus.UNSUPPORTED.value
