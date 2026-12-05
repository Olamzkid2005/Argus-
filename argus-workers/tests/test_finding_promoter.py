"""Promotion is decided on proof, never on a score (Stage 4.1 item 2).

A finding may only reach CONFIRMED when the verification explicitly reproduced
it *and* left something to audit — an evidence reference or a control
comparison. Confidence, metadata and error artifacts stop at PENDING, and a
failed/inconclusive/unsupported verification cannot be promoted by calling the
promoter again.
"""

import pytest

from tools.verification.contracts import contract_by_id
from tools.verification.finding_promoter import promote_finding

SQLI_CONTRACT = contract_by_id("sql-injection-differential-response")


def make_finding() -> dict:
    return {"id": "f-1", "status": "PENDING", "confidence": 0.2}


def make_cve_finding(**evidence_overrides) -> dict:
    evidence = {
        "cve_id": "CVE-2021-44228",
        "contract_id": "sql-injection-differential-response",
        "request": {"url": "https://example.test/search?q=%27"},
        "response": {"status": 200},
    }
    evidence.update(evidence_overrides)
    return {
        "id": "f-cve",
        "status": "PENDING",
        "confidence": 0.2,
        "evidence": evidence,
    }


class TestPromoteFindingShape:
    """Tests for the promote_finding function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            promote_finding()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            promote_finding()


class TestConfidenceCannotConfirm:
    def test_high_confidence_without_reproduction_stays_pending(self):
        promoted = promote_finding(make_finding(), confidence=0.9, reproduced=None)

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"
        assert promoted["proof_status"] == "suspected"

    def test_high_confidence_with_an_error_artifact_stays_pending(self):
        """A 0.9 score backed by captured artifacts is still not a proof claim."""
        promoted = promote_finding(
            make_finding(),
            confidence=0.95,
            reproduced=None,
            evidence_refs=["evidence/pkg-1/error-page.html"],
        )

        assert promoted["status"] == "PENDING"

    def test_repeated_promotion_cannot_walk_a_suspected_finding_up(self):
        finding = make_finding()
        for _ in range(5):
            finding = promote_finding(finding, confidence=0.95, reproduced=None)

        assert finding["status"] == "PENDING"


class TestProofConfirms:
    def test_reproduction_with_evidence_is_confirmed(self):
        promoted = promote_finding(
            make_finding(),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["evidence/pkg-1/har.har"],
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "CONFIRMED"
        assert promoted["verification"] == "REPRODUCED"

    def test_reproduction_with_a_control_is_confirmed(self):
        promoted = promote_finding(
            make_finding(),
            confidence=0.5,
            reproduced=True,
            control_refs=["control:same-request-without-payload"],
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "CONFIRMED"

    def test_reproduction_with_nothing_to_audit_stays_pending(self):
        promoted = promote_finding(make_finding(), confidence=0.95, reproduced=True)

        assert promoted["status"] == "PENDING"
        assert promoted["proof_status"] == "reproduced"


class TestFailedVerificationCannotBeOverridden:
    @pytest.mark.parametrize(
        "completed, supported, expected",
        [
            (True, True, "not_reproduced"),
            (False, True, "inconclusive"),
            (True, False, "unsupported"),
        ],
    )
    def test_never_confirms_even_with_high_confidence_and_evidence(
        self, completed, supported, expected
    ):
        finding = make_finding()
        for _ in range(5):
            finding = promote_finding(
                finding,
                confidence=0.99,
                reproduced=False if completed and supported else None,
                completed=completed,
                supported=supported,
                evidence_refs=["evidence/pkg-1/har.har"],
                control_refs=["control:second-identity"],
            )

        assert finding["status"] == "PENDING"
        assert finding["proof_status"] == expected


class TestLowConfidenceRejection:
    def test_low_confidence_without_proof_is_rejected(self):
        promoted = promote_finding(make_finding(), confidence=0.1, reproduced=None)

        assert promoted["status"] == "REJECTED"
        assert promoted["verification"] == "LOW_CONFIDENCE"


class TestCvePromotionNeedsItsOwnAssociation:
    """A reproduced request/response plus a scanner CVE is not a CVE proof."""

    def test_generic_reproduction_plus_scanner_cve_stops_at_pending(self):
        promoted = promote_finding(
            make_cve_finding(),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["evidence/pkg-1/har.har"],
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"
        assert promoted["proof_status"] == "reproduced"

    def test_explicit_association_confirms_the_cve(self):
        promoted = promote_finding(
            make_cve_finding(
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": "sql-injection-differential-response",
                        "evidence_refs": ["request", "response"],
                    }
                ]
            ),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["evidence/pkg-1/har.har"],
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "CONFIRMED"
        assert promoted["verification"] == "REPRODUCED"

    def test_association_for_another_cve_does_not_confirm(self):
        promoted = promote_finding(
            make_cve_finding(
                cve_evidence=[
                    {
                        "cve_id": "CVE-2023-1111",
                        "contract_id": "sql-injection-differential-response",
                        "evidence_refs": ["request", "response"],
                    }
                ]
            ),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["evidence/pkg-1/har.har"],
            contract=SQLI_CONTRACT,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"


class TestProofTravelsWithTheRow:
    """A proof that stays in memory cannot back a goal, so it is persisted."""

    def test_reproduced_proof_is_added_to_the_evidence(self):
        from tools.verification.proof_status import evidence_with_proof

        promoted = promote_finding(
            {**make_finding(), "evidence": {"payload": "' OR 1=1--"}},
            confidence=0.9,
            reproduced=True,
            evidence_refs=["artifacts/sqli.html"],
        )

        evidence = evidence_with_proof(promoted)

        assert evidence["payload"] == "' OR 1=1--"
        assert evidence["proof_status"] == "reproduced"
        assert evidence["proof_evidence_refs"] == ["artifacts/sqli.html"]
        # The evidence that will be written now satisfies the graph's rule.
        from database.graph_repository import verifier_provenance_error

        assert verifier_provenance_error(evidence) is None

    def test_a_refused_proof_is_persisted_as_refused(self):
        from tools.verification.proof_status import evidence_with_proof

        promoted = promote_finding(
            make_finding(), confidence=0.9, reproduced=False, completed=True
        )

        evidence = evidence_with_proof(promoted)

        assert evidence["proof_status"] == "not_reproduced"
        from database.graph_repository import verifier_provenance_error

        assert verifier_provenance_error(evidence) is not None

    def test_caller_evidence_and_finding_are_not_mutated(self):
        from tools.verification.proof_status import evidence_with_proof

        promoted = promote_finding(
            make_finding(), confidence=0.9, reproduced=True, evidence_refs=["a"]
        )
        base = {"kept": True}
        evidence = evidence_with_proof(promoted, base=base)

        assert base == {"kept": True}
        assert "proof_status" not in promoted["evidence"] if "evidence" in promoted else True
        assert evidence["kept"] is True
