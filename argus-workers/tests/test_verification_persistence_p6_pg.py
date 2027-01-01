"""P6-13 / P6-17 — verification results survive a process restart.

These tests use a real PostgreSQL server (the repository's ``pg_dsn`` fixture:
a configured test database, otherwise an ephemeral ``pgserver`` cluster). They
record through the production repository, drop the process-wide connection pool
to simulate a worker restart, and read the result back through a *new*
repository instance. Nothing is mocked.

They also pin tenant/asset linkage: the same finding id in two engagements must
never resolve to the other engagement's verification, and an unsupported or
blocked result must survive with the reason that explains it.
"""

from __future__ import annotations

import uuid

import pytest

from database.migrations.runner import run_migrations
from database.repositories.verification_repository import VerificationRepository
from tests.continuity_support import active_dsn, reset_connection_pool
from tools.verification.contracts import contract_by_id

pytestmark = [pytest.mark.integration, pytest.mark.requires_db]

SQLI_CONTRACT = contract_by_id("sql-injection-differential-response")


@pytest.fixture(scope="module")
def database(pg_dsn):
    with active_dsn(pg_dsn):
        run_migrations()
        yield pg_dsn


def _engagement() -> str:
    return f"ENG-p6-{uuid.uuid4()}"


def _record_reproduced(repo: VerificationRepository, engagement_id: str, finding_id: str):
    return repo.record(
        engagement_id=engagement_id,
        finding_id=finding_id,
        target="http://127.0.0.1:8000/search?q=1",
        asset_id="asset-p6-1",
        contract=SQLI_CONTRACT,
        proof_status="reproduced",
        reproduced=True,
        evidence_refs=["evidence/f-p6/request.txt", "evidence/f-p6/response.json"],
        control_refs=["control:same-request-benign-value"],
        evidence={
            "contract_id": SQLI_CONTRACT.contract_id,
            "contract_version": SQLI_CONTRACT.version,
            "artifacts": [
                {"path": "evidence/f-p6/request.txt", "type": "request", "hash": "abc"}
            ],
        },
        scope_context={"engagement_id": engagement_id, "mode": "allowlist"},
        authorization_context={"authorized": True, "reason": ""},
    )


def test_a_reproduced_result_survives_a_fresh_repository(database):
    engagement_id = _engagement()
    finding_id = str(uuid.uuid4())

    row_id = _record_reproduced(VerificationRepository(), engagement_id, finding_id)
    assert row_id

    # Simulate a worker restart: the pool and any cached state are dropped.
    reset_connection_pool()

    rows = VerificationRepository().load_for_finding(engagement_id, finding_id)

    assert len(rows) == 1
    stored = rows[0]
    assert str(stored["id"]) == row_id
    assert stored["proof_status"] == "reproduced"
    assert stored["contract_id"] == SQLI_CONTRACT.contract_id
    assert stored["contract_version"] == SQLI_CONTRACT.version
    assert stored["verifier_id"] == SQLI_CONTRACT.verifier_id
    assert stored["verifier_version"] == SQLI_CONTRACT.verifier_version
    assert stored["target"].startswith("http://127.0.0.1:8000/search")
    assert stored["asset_id"] == "asset-p6-1"
    assert stored["control_refs"] == ["control:same-request-benign-value"]
    assert stored["authorization_context"]["authorized"] is True
    assert stored["evidence"]["commit" if False else "contract_id"] == SQLI_CONTRACT.contract_id


def test_a_blocked_result_survives_without_being_turned_into_a_negative(database):
    engagement_id = _engagement()
    finding_id = str(uuid.uuid4())
    repo = VerificationRepository()

    changed = repo.record(
        engagement_id=engagement_id,
        finding_id=finding_id,
        target="https://out-of-scope.example/",
        contract=SQLI_CONTRACT,
        proof_status="blocked",
        reproduced=None,
        blocked_reason="endpoint is not in the engagement's authorized scope",
        completed=False,
        evidence={"reason": "scope"},
        scope_context={"mode": "allowlist"},
        authorization_context={"authorized": False, "reason": "out of scope"},
    )
    assert changed

    reset_connection_pool()
    stored = VerificationRepository().latest_for_finding(engagement_id, finding_id)

    assert stored is not None
    assert stored["proof_status"] == "blocked"
    assert stored["reproduced"] is None
    assert stored["completed"] is False
    assert "not in the engagement's authorized scope" in stored["blocked_reason"]
    assert stored["authorization_context"]["authorized"] is False


def test_an_unsupported_result_survives_without_contract_fields(database):
    engagement_id = _engagement()
    finding_id = str(uuid.uuid4())

    changed = VerificationRepository().record(
        engagement_id=engagement_id,
        finding_id=finding_id,
        target="http://127.0.0.1:1/",
        contract=None,
        proof_status="unsupported",
        reproduced=None,
        evidence={"unsupported_type": "COMMAND_INJECTION"},
        error="no real python verifier exists for issue type 'COMMAND_INJECTION'",
    )
    assert changed

    reset_connection_pool()
    stored = VerificationRepository().latest_for_finding(engagement_id, finding_id)

    assert stored is not None
    assert stored["proof_status"] == "unsupported"
    assert stored["contract_id"] == ""
    assert stored["supported"] is False
    assert "COMMAND_INJECTION" in stored["error"]


def test_a_reproduced_row_without_a_contract_is_refused(database):
    repo = VerificationRepository()
    assert (
        repo.record(
            engagement_id=_engagement(),
            finding_id=str(uuid.uuid4()),
            target="https://example.com/",
            contract=None,
            proof_status="reproduced",
            reproduced=True,
            evidence_refs=["evidence/x"],
        )
        is None
    )


def test_engagements_never_see_each_others_verification(database):
    finding_id = str(uuid.uuid4())
    first = _engagement()
    second = _engagement()
    repo = VerificationRepository()

    assert _record_reproduced(repo, first, finding_id)
    assert (
        repo.record(
            engagement_id=second,
            finding_id=finding_id,
            target="http://127.0.0.1:9000/other",
            asset_id="asset-p6-2",
            contract=SQLI_CONTRACT,
            proof_status="not_reproduced",
            reproduced=False,
            evidence_refs=["evidence/other/response.json"],
            control_refs=["control:same-request-benign-value"],
        )
        is not None
    )

    reset_connection_pool()
    fresh = VerificationRepository()
    first_rows = fresh.load_for_finding(first, finding_id)
    second_rows = fresh.load_for_finding(second, finding_id)

    assert [row["proof_status"] for row in first_rows] == ["reproduced"]
    assert [row["proof_status"] for row in second_rows] == ["not_reproduced"]
    assert first_rows[0]["asset_id"] == "asset-p6-1"
    assert second_rows[0]["asset_id"] == "asset-p6-2"
    assert fresh.latest_for_finding(first, "missing-finding") is None


def test_identical_replays_are_idempotent_but_a_changed_result_is_kept(database):
    engagement_id = _engagement()
    finding_id = str(uuid.uuid4())
    repo = VerificationRepository()

    first = _record_reproduced(repo, engagement_id, finding_id)
    second = _record_reproduced(repo, engagement_id, finding_id)
    assert first == second, "the same result with the same key must replay, not duplicate"

    changed = repo.record(
        engagement_id=engagement_id,
        finding_id=finding_id,
        target="http://127.0.0.1:8000/search?q=1",
        asset_id="asset-p6-1",
        contract=SQLI_CONTRACT,
        proof_status="not_reproduced",
        reproduced=False,
        evidence_refs=["evidence/f-p6/response.json"],
        control_refs=["control:same-request-benign-value"],
    )
    assert changed and changed != first

    rows = repo.load_for_finding(engagement_id, finding_id)
    assert {row["proof_status"] for row in rows} == {"reproduced", "not_reproduced"}


def test_a_browser_proof_is_persisted_with_contract_provenance_and_evidence(database):
    from tools.verification.browser_submission import persist_browser_proof
    from tools.verification.contracts import contract_by_id

    contract = contract_by_id("bola-object-access")
    assert contract is not None
    engagement_id = _engagement()
    finding_id = str(uuid.uuid4())

    result = persist_browser_proof(
        {
            "engagement_id": engagement_id,
            "finding_id": finding_id,
            "finding_type": "bola",
            "target": "https://example.com/api/invoices/42",
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "verifier": contract.verifier_id,
            "proof_status": "reproduced",
            "passed": True,
            "real_http": True,
            "summary": "accessor received owner's data",
            "verified_at": "2026-01-01T00:00:00+00:00",
            "identity": [
                {"role": "victim", "username": "alice"},
                {"role": "attacker", "username": "mallory"},
            ],
            "evidence": {
                "evidence_refs": ["evidence/bola/owner-response.html"],
                "control_refs": ["second-identity:attacker denied"],
                "artifacts": [
                    {"path": "evidence/bola/owner-response.html", "type": "response"}
                ],
            },
        },
        repo=VerificationRepository(),
    )
    assert result["persisted"] is True
    assert result["verification_result_id"]

    reset_connection_pool()
    stored = VerificationRepository().latest_for_finding(engagement_id, finding_id)
    assert stored is not None
    assert stored["proof_status"] == "reproduced"
    assert stored["contract_id"] == contract.contract_id
    assert stored["verifier_id"] == contract.verifier_id
    assert stored["evidence_refs"] == ["evidence/bola/owner-response.html"]
    assert stored["evidence"]["verification_contract_id"] == contract.contract_id
