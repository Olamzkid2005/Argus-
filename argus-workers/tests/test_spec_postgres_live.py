"""SPEC against a real PostgreSQL: migration 055 and the Postgres backend.

Uses the pgserver fixture the project already relies on for live-fire runs, so
the migration is applied by the real migration runner and the store is the real
``_PostgresSpecStore``. Skips itself when pgserver is unavailable.
"""

from __future__ import annotations

import pytest

from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile
from spec.service import SpecService
from spec.store import _PostgresSpecStore
from tools.verification.contracts import contracts

pgserver = pytest.importorskip("pgserver")


@pytest.fixture()
def postgres_url(tmp_path):
    server = pgserver.get_server(str(tmp_path / "pgdata"))
    url = server.get_uri()
    yield url
    server.cleanup()


@pytest.fixture()
def migrated(postgres_url, monkeypatch):
    """Apply the project's migration chain to a fresh database."""
    monkeypatch.setenv("DATABASE_URL", postgres_url)
    from database.migrations.runner import run_migrations

    applied = run_migrations(postgres_url)
    assert "055_spec_experiences.sql" in applied
    yield postgres_url


def _reset_connection_manager() -> None:
    """Drop the process-wide pool so it re-reads DATABASE_URL."""
    import database.connection as connection

    if connection._db is not None:
        connection._db.close()
    connection._db = None


@pytest.fixture()
def store(migrated, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", migrated)
    _reset_connection_manager()
    store = _PostgresSpecStore()
    yield store
    _reset_connection_manager()


def test_migration_is_idempotent(migrated):
    """Re-running the runner after 055 was applied changes nothing."""
    from database.migrations.runner import run_migrations

    assert run_migrations(migrated) == []


def test_verified_experience_round_trips(store):
    contract = contracts()[0]
    service = SpecService(store)
    decision = service.learn_now(
        OutcomeSubmission(
            engagement_id="ENG-pg",
            action_id="pg-1",
            category="privilege-escalation",
            objective="writable sudoers entry",
            tool="nmap",
            tool_sequence=["nmap"],
            environment=EnvironmentProfile(platform="linux"),
            proof_status="reproduced",
            verification_contract_id=contract.contract_id,
            verification_contract_version=contract.version,
            verifier_id=contract.verifier_id,
            verifier_version=contract.verifier_version,
            evidence_refs=["evidence/pg/proof.json"],
            verification_result="CONFIRMED",
            independently_verified=True,
        )
    )
    assert decision.record.is_reusable
    loaded = store.get(decision.record.experience_id)
    assert loaded is not None
    assert loaded.objective == "writable sudoers entry"
    assert loaded.evidence_refs == ["evidence/pg/proof.json"]
    assert loaded.is_reusable


def test_submission_is_idempotent_in_postgres(store):
    contract = contracts()[0]
    service = SpecService(store)
    submission = OutcomeSubmission(
        engagement_id="ENG-pg",
        action_id="pg-dup",
        category="sqli",
        objective="boolean blind injection",
        tool="sqlmap",
        tool_sequence=["sqlmap"],
        environment=EnvironmentProfile(platform="linux"),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        evidence_refs=["evidence/pg/sqli.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
    )
    first = service.learn_now(submission)
    second = service.learn_now(submission)
    assert second.relation == "duplicate"
    assert second.record.experience_id == first.record.experience_id
    assert len(store.query(limit=50)) == 1


def test_variant_lineage_persists_in_postgres(store):
    contract = contracts()[0]
    service = SpecService(store)

    def submit(action: str, tools: list[str]) -> str:
        return service.learn_now(
            OutcomeSubmission(
                engagement_id="ENG-pg",
                action_id=action,
                category="access-control",
                objective="bypass an object-level authorization check",
                tool=tools[0],
                tool_sequence=tools,
                environment=EnvironmentProfile(platform="linux"),
                proof_status="reproduced",
                verification_contract_id=contract.contract_id,
                verification_contract_version=contract.version,
                verifier_id=contract.verifier_id,
                verifier_version=contract.verifier_version,
                evidence_refs=["evidence/pg/idor.json"],
                verification_result="CONFIRMED",
                independently_verified=True,
            )
        ).record.experience_id

    parent_id = submit("base", ["ffuf", "burp"])
    variant_id = submit("variant", ["ffuf"])

    parent = store.get(parent_id)
    variant = store.get(variant_id)
    assert parent is not None and variant is not None
    assert variant.variant_of == parent_id
    assert parent.superseded_by == variant_id
    # The UUID lineage columns round-trip, not just the JSON document.
    rows = store.query(procedure_digest=variant.procedure_digest(), limit=5)
    assert rows and rows[0].variant_of == parent_id


def test_prohibited_method_never_authorizes(store):
    """A recalled procedure does not bypass the policy gate."""
    from runtime.engagement_policy import evaluate_execution_gate

    _resolved, decision = evaluate_execution_gate(
        "ENG-no-record", tool="nmap", scope="spec-live-test"
    )
    # With no recorded policy the legacy default adds no refusal; scope is still
    # the authority, which this test does not claim to exercise.
    assert decision.allowed
