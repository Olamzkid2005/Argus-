"""Cross-entry-point assessment lifecycle contract: Python CLI side.

The TypeScript /assess lifecycle test reads the same fixture
(``contracts/assessment-lifecycle-contract.json``). Every outcome invariant
that guards completion, authorization, persistence and verification must be
enforced by both supported entry points.
"""

from __future__ import annotations

import json
from pathlib import Path

from assessment_outcome import classify_findings, decide_outcome

_FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "assessment-lifecycle-contract.json"
)


def _contract() -> dict:
    return json.loads(_FIXTURE.read_text(encoding="utf-8"))


def _python_outcome(facts: dict):
    phases = list(facts.get("phases") or [])
    findings = [
        {"status": row.get("status"), "type": "sqli"}
        for row in facts.get("findings") or []
    ]
    llm = (
        {
            "degraded": True,
            "reasons": ["provider returned 403"],
            "failed_calls": 1,
            "non_retryable": 1,
        }
        if facts.get("llm_degraded")
        else {"degraded": False, "reasons": [], "failed_calls": 0, "non_retryable": 0}
    )
    return decide_outcome(
        phase_results=phases,
        expected_phases=tuple(row["phase"] for row in phases) or None,
        findings=findings,
        llm=llm,
        missing_tools=list(facts.get("missing_tools") or []),
        degradation_ledger=[],
        authorized=bool(facts.get("authorized", True)),
        persistence_ok=bool(facts.get("persistence_ok", True)),
        interrupted=bool(facts.get("interrupted", False)),
        execution_failed=bool(facts.get("execution_failed", False)),
    )


def test_python_cli_matches_shared_assessment_lifecycle_contract():
    contract = _contract()
    assert contract["contract"] == "argus.assessment_lifecycle.v1"
    assert len(contract["cases"]) >= 8

    for case in contract["cases"]:
        outcome = _python_outcome(case["facts"])
        expected = case["expect"]["python_status"]
        assert outcome.status.value == expected, (
            f"case {case['id']!r}: Python CLI outcome {outcome.status.value!r} "
            f"!= contract {expected!r} ({outcome.limitations})"
        )
        if expected != "COMPLETED":
            assert outcome.status.value != "COMPLETED", case["id"]


def test_python_cli_exit_codes_match_shared_contract():
    contract = _contract()
    cases = {case["id"]: case for case in contract["cases"]}

    clean = _python_outcome(cases["clean_verified"]["facts"])
    assert clean.exit_code == 0

    gaps = _python_outcome(cases["unverified_candidates_are_not_completion"]["facts"])
    assert gaps.status.value == "COMPLETED_WITH_GAPS"
    assert gaps.exit_code == 0

    persistence = _python_outcome(cases["persistence_failure_is_failed"]["facts"])
    assert persistence.status.value == "FAILED"
    assert persistence.exit_code == 4

    denied = _python_outcome(cases["authorization_denied_is_failed"]["facts"])
    assert denied.status.value == "FAILED"
    assert denied.exit_code == 3
    assert any(item.get("kind") == "authorization_denied" for item in denied.limitations)

    interrupted = _python_outcome(cases["interrupted_is_not_completion"]["facts"])
    assert interrupted.status.value == "INTERRUPTED"
    assert interrupted.exit_code == 130


def test_unverified_observation_is_not_presented_as_verified():
    classification = classify_findings([
        {"id": "f-1", "type": "sqli", "status": "PENDING"},
    ])
    assert classification["counts"]["verified"] == 0
    assert classification["counts"]["candidates"] == 1
    assert classification["verified"] == []
