"""Evidence-backed coverage states.

Every case drives the real engine with fixture evidence. Availability is always
injected so a test never depends on which binaries happen to be installed.
"""

from __future__ import annotations

import pytest

from security_coverage.capabilities import load_tool_registry
from security_coverage.engine import (
    ATTEMPTED,
    BLOCKED,
    FAILED,
    INCONCLUSIVE,
    NOT_APPLICABLE,
    NOT_STARTED,
    PARTIALLY_COMPLETED,
    PLANNED,
    VERIFIED,
    evaluate_coverage,
)
from security_coverage.evidence import CoverageAnnotation
from security_coverage.taxonomy import load_taxonomy
from tests.security_coverage_support import (
    annotation,
    base_objective,
    evidence,
    execution,
    finding,
    minimal_taxonomy,
    service,
    verification,
    write_yaml,
)

pytestmark = pytest.mark.unit

SQLI = "WEB.INJECTION.SQL_INJECTION"
XSS = "WEB.INJECTION.CROSS_SITE_SCRIPTING"


def _record(result, objective_id):
    record = result.by_id(objective_id)
    assert record is not None, objective_id
    return record


def test_registered_capability_without_execution_is_not_started() -> None:
    result = service().evaluate(evidence())
    record = _record(result, "RECON.SURFACE.SUBDOMAIN_ENUM")
    assert record.availability_state == "supported"
    assert record.execution_state == NOT_STARTED
    assert record.completed is False
    assert record.evidence_backed is False
    assert "no_execution_recorded" in record.reasons


def test_planned_annotation_is_not_execution() -> None:
    result = service().evaluate(
        evidence(annotations=(annotation(SQLI, "planned", reason="next sprint"),))
    )
    record = _record(result, SQLI)
    assert record.execution_state == PLANNED
    assert record.completed is False
    assert record.attempted is False


def test_failed_execution_is_failed_not_completed() -> None:
    result = service().evaluate(
        evidence(executions=(execution("sqlmap", success=False),))
    )
    record = _record(result, SQLI)
    assert record.execution_state == FAILED
    assert record.completed is False
    assert record.evidence_backed is False
    assert record.verified is False


def test_successful_execution_alone_is_not_evidence_backed() -> None:
    result = service().evaluate(evidence(executions=(execution("sqlmap"),)))
    record = _record(result, SQLI)
    assert record.execution_state == PARTIALLY_COMPLETED
    assert record.completed is True
    assert record.evidence_backed is False
    assert record.verified is False
    assert "missing_required_evidence:finding" in record.reasons
    assert "missing_required_evidence:verification" in record.reasons


def test_successful_execution_with_finding_but_no_verification_is_partial() -> None:
    result = service().evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
        )
    )
    record = _record(result, SQLI)
    assert record.execution_state == PARTIALLY_COMPLETED
    assert record.evidence_backed is False
    assert record.verified is False
    assert record.findings_matched == 1


def test_independently_verified_result_requires_an_auditable_artifact() -> None:
    verified_evidence = evidence(
        executions=(execution("sqlmap"),),
        findings=(finding("f1", "SQL_INJECTION"),),
        verifications=(
            verification("f1", evidence_refs=("evidence/f1/request.txt",)),
        ),
    )
    record = _record(service().evaluate(verified_evidence), SQLI)
    assert record.execution_state == VERIFIED
    assert record.verified is True
    assert record.evidence_backed is True
    assert record.evidence_refs == ("evidence/f1/request.txt",)
    assert record.finding_ids == ("f1",)

    no_artifact = evidence(
        executions=(execution("sqlmap"),),
        findings=(finding("f1", "SQL_INJECTION"),),
        verifications=(verification("f1", evidence_refs=(), artifact_paths=()),),
    )
    record = _record(service().evaluate(no_artifact), SQLI)
    assert record.execution_state == PARTIALLY_COMPLETED
    assert record.verified is False
    assert record.verifications_reproduced == 1


def test_reproduced_verification_without_the_finding_is_not_attributed() -> None:
    result = service().evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            verifications=(verification("missing-finding"),),
        )
    )
    record = _record(result, SQLI)
    assert record.verified is False
    assert result.unattributed_verifications
    assert result.unattributed_verifications[0].reason == "verification_finding_not_persisted"


def test_blocked_annotation_is_reported_as_blocked() -> None:
    result = service().evaluate(
        evidence(annotations=(annotation(SQLI, "blocked", reason="WAF blocks all probes"),))
    )
    record = _record(result, SQLI)
    assert record.execution_state == BLOCKED
    assert record.completed is False
    assert any("annotation:blocked" in reason for reason in record.reasons)


def test_verification_overrides_a_stale_blocked_annotation() -> None:
    result = service().evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(verification("f1"),),
            annotations=(annotation(SQLI, "blocked", reason="earlier attempt was blocked"),),
        )
    )
    record = _record(result, SQLI)
    assert record.execution_state == VERIFIED
    assert "stale_annotation:blocked" in record.reasons


def test_inconclusive_annotation_is_not_a_negative_result() -> None:
    result = service().evaluate(
        evidence(
            annotations=(annotation(XSS, "inconclusive", reason="payload blocked"),)
        )
    )
    record = _record(result, XSS)
    assert record.execution_state == INCONCLUSIVE
    assert record.verified is False


def test_not_applicable_is_distinct_from_not_tested() -> None:
    result = service().evaluate(
        evidence(
            annotations=(
                annotation(
                    "SESS.LIFECYCLE.CSRF",
                    "not_applicable",
                    reason="target has no state-changing endpoints",
                ),
            )
        )
    )
    record = _record(result, "SESS.LIFECYCLE.CSRF")
    assert record.execution_state == NOT_APPLICABLE
    assert record.in_scope is False

    untouched = _record(result, "SESS.LIFECYCLE.SESSION_FIXATION")
    assert untouched.execution_state == NOT_STARTED
    assert untouched.in_scope is True


def test_out_of_scope_target_kind_is_not_applicable() -> None:
    result = service().evaluate(
        evidence(target_kinds=("web",), target="https://example.com")
    )
    api_record = _record(result, "API.SPEC.GRAPHQL_TESTING")
    assert api_record.applicable is False
    assert api_record.execution_state == NOT_APPLICABLE
    assert "objective_not_applicable_to_target" in api_record.reasons


def test_duplicate_execution_events_do_not_multiply_coverage() -> None:
    duplicate = execution("sqlmap")
    result = service().evaluate(
        evidence(
            executions=(duplicate, duplicate),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(verification("f1"),),
        )
    )
    record = _record(result, SQLI)
    assert record.executions_succeeded == 2
    assert record.completed is True
    assert record.verified is True


def test_duplicate_verification_rows_are_one_attempt() -> None:
    duplicate = verification("f1")
    result = service().evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(duplicate, duplicate),
        )
    )
    record = _record(result, SQLI)
    assert record.verifications_matched == 1


def test_finding_without_verification_support_is_not_verified() -> None:
    result = service().evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(verification("f1", proof_status="suspected"),),
        )
    )
    record = _record(result, SQLI)
    assert record.verified is False
    assert record.verifications_reproduced == 0


def test_negative_verification_does_not_become_evidence_backed_pass() -> None:
    result = service().evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(verification("f1", proof_status="not_reproduced"),),
        )
    )
    record = _record(result, SQLI)
    assert record.verifications_negative == 1
    assert record.verified is False
    assert record.evidence_backed is False


def test_annotation_from_another_taxonomy_version_is_ignored() -> None:
    result = service().evaluate(
        evidence(
            annotations=(
                annotation(SQLI, "planned", taxonomy_version="0.9.0"),
            )
        )
    )
    record = _record(result, SQLI)
    assert record.execution_state == NOT_STARTED
    assert "stale_taxonomy_annotation_ignored" in record.reasons


def test_annotation_cannot_declare_verified_coverage() -> None:
    with pytest.raises(ValueError):
        CoverageAnnotation(
            objective_id=SQLI,
            state="verified",
            reason="just trust me",
            taxonomy_version="1.0.0",
        )
    with pytest.raises(ValueError):
        CoverageAnnotation(
            objective_id=SQLI,
            state="executed",
            reason="the tool ran",
            taxonomy_version="1.0.0",
        )


def test_annotation_requires_a_reason() -> None:
    with pytest.raises(ValueError):
        CoverageAnnotation(
            objective_id=SQLI,
            state="not_applicable",
            reason="   ",
            taxonomy_version="1.0.0",
        )


def test_supporting_only_execution_is_attempted_not_completed(tmp_path) -> None:
    taxonomy_path = tmp_path / "taxonomy.yaml"
    write_yaml(taxonomy_path, minimal_taxonomy(base_objective()))
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(
        mappings_path,
        {
            "mapping_version": "1.0.0",
            "taxonomy_version": "1.0.0",
            "provenance": {
                "source": "test",
                "reviewed_at": "2026-12-06",
                "reviewed_by": "test",
                "method": "test",
            },
            "mappings": [
                {
                    "objective": "TEST.CAT.OBJ",
                    "capability": "web_recon",
                    "relationship": "supporting",
                    "tools": ["subfinder"],
                    "tests": "feeds the objective but does not test it",
                    "preconditions": ["none"],
                    "target_kinds": ["web"],
                    "permissions": ["none"],
                    "evidence_types": ["execution"],
                    "limitations": ["supporting only"],
                    "reviewed_at": "2026-12-06",
                }
            ],
        },
    )
    from security_coverage.capabilities import load_mappings

    taxonomy = load_taxonomy(taxonomy_path=taxonomy_path)
    registry = load_tool_registry()
    mappings = load_mappings(taxonomy=taxonomy, registry=registry, path=mappings_path)
    result = evaluate_coverage(
        taxonomy=taxonomy,
        mappings=mappings,
        registry=registry,
        evidence=evidence(executions=(execution("subfinder"),)),
    )
    record = _record(result, "TEST.CAT.OBJ")
    assert record.execution_state == ATTEMPTED
    assert record.completed is False
    assert "prerequisite_only_execution" in record.reasons


def test_taxonomy_records_unsupported_objectives_without_inventing_execution() -> None:
    result = service().evaluate(evidence())
    record = _record(result, "WEB.INJECTION.HTTP_REQUEST_SMUGGLING")
    assert record.status == "unsupported"
    assert record.availability_state == "unsupported"
    assert record.execution_state == NOT_STARTED
    assert record.completed is False


def test_evidence_limitations_are_preserved_in_the_result() -> None:
    result = service().evaluate(
        evidence(limitations=("run_id_does_not_scope_execution_rows",))
    )
    assert result.limitations == ("run_id_does_not_scope_execution_rows",)


def test_cve_match_without_verification_is_never_verified_coverage() -> None:
    """A CVE finding is an observation, not a proof of verified coverage."""
    result = service().evaluate(
        evidence(findings=(finding("f-cve", "CVE"),))
    )
    assert all(record.verified is False for record in result.records)
