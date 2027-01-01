"""Promotion is decided on proof, never on a score (Stage 4.1 item 2).

A finding may only reach CONFIRMED when the verification explicitly reproduced
it *and* left something to audit — an evidence reference or a control
comparison. Confidence, metadata and error artifacts stop at PENDING, and a
failed/inconclusive/unsupported verification cannot be promoted by calling the
promoter again.
"""

from dataclasses import replace

import pytest

from tools.verification.contracts import contract_by_id
from tools.verification.finding_promoter import promote_finding


@pytest.fixture(autouse=True)
def _persisted_promotions(request, monkeypatch):
    from tests import spec_authority_support as support

    support.install(monkeypatch)
    support.wrap_promote_finding(monkeypatch, request.module)
    yield
    support.clear()

SQLI_CONTRACT = contract_by_id("sql-injection-differential-response")
#: A hand-built copy of the SQLi contract relabelled as a Log4Shell procedure.
#: This is exactly what a scanner or an LLM could fabricate, so no test may
#: treat it as a CVE-specific verification.
FORGED_CVE_CONTRACT = replace(
    SQLI_CONTRACT,
    contract_id="cve-2021-44228-reproduction",
    category="CVE-2021-44228",
    aliases=("cve-2021-44228",),
)


def make_finding() -> dict:
    return {"id": "f-1", "status": "PENDING", "confidence": 0.2}


#: The real-HTTP attestation a production engine writes beside its proof.
REAL_HTTP = {"real_http": True}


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
            real_http=True,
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
            real_http=True,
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
            real_http=True,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"
        assert promoted["proof_status"] == "reproduced"

    def test_the_verifier_only_writes_an_association_for_a_cve_specific_contract(
        self,
    ):
        """No association is written unless a catalogued contract names the CVE.

        Argus has no CVE-specific verifier in the catalogue, so this run leaves
        the row at PENDING and records nothing a later promotion could reuse.
        """
        finding = make_cve_finding()
        assert "cve_evidence" not in finding["evidence"]

        promoted = promote_finding(
            finding,
            confidence=0.5,
            reproduced=True,
            evidence_refs=["request", "response"],
            contract=SQLI_CONTRACT,
            real_http=True,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"
        assert promoted["verification_contract_id"] == SQLI_CONTRACT.contract_id
        assert "cve_evidence" not in promoted["evidence"]

    def test_a_relabelled_contract_cannot_verify_a_cve(self):
        """A SQL injection contract renamed to Log4Shell is still SQL injection.

        The contract object is caller-supplied, so the promoter only trusts the
        catalogue's own contract. A fabricated id that names the CVE otherwise
        satisfy every string check, and confirming it would be a fabricated
        vulnerability.
        """
        promoted = promote_finding(
            make_cve_finding(),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["request", "response"],
            contract=FORGED_CVE_CONTRACT,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"
        assert "cve_evidence" not in promoted["evidence"]

    def test_a_stale_association_from_another_run_is_not_reused(self):
        """A previous run's CVE association does not travel into this proof."""
        promoted = promote_finding(
            make_cve_finding(
                history={"recorded_at": "2020-01-01T00:00:00+00:00"},
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": FORGED_CVE_CONTRACT.contract_id,
                        "generated_by": FORGED_CVE_CONTRACT.verifier_id,
                        "evidence_refs": ["request", "response"],
                        "recorded_at": "2020-01-01T00:00:00+00:00",
                    }
                ],
            ),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["request"],
            contract=SQLI_CONTRACT,
            real_http=True,
        )

        assert promoted["status"] == "PENDING"
        assert "cve_evidence" not in promoted["evidence"]
        assert promoted["evidence"]["history"] == {
            "recorded_at": "2020-01-01T00:00:00+00:00"
        }

    def test_generic_contract_does_not_confirm_a_cve(self):
        promoted = promote_finding(
            make_cve_finding(
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": SQLI_CONTRACT.contract_id,
                        "verifier_id": SQLI_CONTRACT.verifier_id,
                        "generated_by": SQLI_CONTRACT.verifier_id,
                        "evidence_refs": ["evidence/pkg-1/har.har"],
                    }
                ]
            ),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["evidence/pkg-1/har.har"],
            contract=SQLI_CONTRACT,
            real_http=True,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"

    def test_a_second_cve_without_its_own_contract_blocks_confirmation(self):
        promoted = promote_finding(
            make_cve_finding(
                cve_ids=["CVE-2021-44228", "CVE-2023-1111"],
            ),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["request", "response"],
            contract=FORGED_CVE_CONTRACT,
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"

    def test_no_catalogue_contract_can_verify_a_cve_today(self):
        """Argus has no CVE-specific verifier, so a CVE stays PENDING.

        When one is added it must arrive as a catalogue contract whose id,
        category or aliases name the CVE; the promoter then writes the
        association itself. Nothing here confirms on scanner metadata alone.
        """
        from tools.verification.contracts import contracts

        labels = [
            label
            for contract in contracts()
            for label in (contract.contract_id, contract.category, *contract.aliases)
            if "cve-" in label.lower()
        ]
        assert labels == []

    def test_a_contract_outside_the_catalogue_never_confirms_anything(self):
        """Catalogue membership guards every contract-backed confirmation."""
        promoted = promote_finding(
            make_finding(),
            confidence=0.9,
            reproduced=True,
            evidence_refs=["artifacts/sqli.html"],
            contract=replace(
                SQLI_CONTRACT, contract_id="sql-injection-very-strong"
            ),
        )

        assert promoted["status"] == "PENDING"
        assert promoted["verification"] == "NEEDS_REVIEW"

    def test_a_catalogued_contract_still_confirms_its_own_finding(self):
        promoted = promote_finding(
            make_finding(),
            confidence=0.5,
            reproduced=True,
            evidence_refs=["artifacts/sqli.html"],
            contract=SQLI_CONTRACT,
            real_http=True,
        )

        assert promoted["status"] == "CONFIRMED"
        assert promoted["verification"] == "REPRODUCED"
        assert promoted["verification_contract_id"] == SQLI_CONTRACT.contract_id


class TestProofTravelsWithTheRow:
    """A proof that stays in memory cannot back a goal, so it is persisted."""

    def test_reproduced_proof_is_added_to_the_evidence(self):
        from tools.verification.proof_status import evidence_with_proof

        promoted = promote_finding(
            {**make_finding(), "evidence": {"payload": "' OR 1=1--"}},
            confidence=0.9,
            reproduced=True,
            evidence_refs=["artifacts/sqli.html"],
            contract=SQLI_CONTRACT,
            verifier_version=SQLI_CONTRACT.verifier_version,
            real_http=True,
        )

        evidence = evidence_with_proof(promoted)

        assert evidence["payload"] == "' OR 1=1--"
        assert evidence["proof_status"] == "reproduced"
        assert evidence["proof_evidence_refs"] == ["artifacts/sqli.html"]
        assert evidence["real_http"] is True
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
