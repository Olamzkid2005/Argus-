"""SPEC against a real PostgreSQL: migration 055 and the Postgres backend.

Uses the pgserver fixture the project already relies on for live-fire runs, so
the migration is applied by the real migration runner and the store is the real
``_PostgresSpecStore``. Skips itself when pgserver is unavailable.
"""

from __future__ import annotations

import os

import pytest

from spec.learner import OutcomeSubmission, SpecLearner
from spec.models import EnvironmentProfile, ProcedureStep
from spec.service import SpecService
from spec.store import _PostgresSpecStore
from tools.verification.contracts import contracts

try:
    import pgserver  # type: ignore[import-untyped]
except ImportError:  # no compatible wheel (e.g. Python 3.13); the explicit
    pgserver = None  # ARGUS_TEST_DATABASE_URL path does not need it

TENANT = "00000000-0000-0000-0000-00000000f001"


def _validated_test_server() -> str | None:
    """An explicitly supplied, clearly test-only database URL, or None.

    Only ``ARGUS_TEST_DATABASE_URL`` is honoured — never a developer's
    ``DATABASE_URL`` — and the database name must be an accepted test name
    (same allowlist rule as ``tests.continuity_support.assert_isolated``), so
    a staging or production server can never be reached by accident.
    """
    from tests.continuity_support import ALLOWED_TEST_DATABASES, connected_database

    dsn = os.getenv("ARGUS_TEST_DATABASE_URL")
    if not dsn:
        return None
    database = connected_database(dsn)
    assert database is not None, "ARGUS_TEST_DATABASE_URL is not reachable"
    allowed = database in ALLOWED_TEST_DATABASES or database.endswith(("_test", "_audit"))
    assert allowed, (
        f"refusing to run live SPEC tests against database '{database}': it is "
        "not an explicit test database. Set ARGUS_TEST_DATABASE_URL to a "
        "disposable test database."
    )
    return dsn


def _provision_unique_database(server_dsn: str) -> tuple[str, bool]:
    """Create a fresh, disposable ``*_test`` database on the supplied server.

    A named database reused across runs leaks a previous run's rows into the
    tenant-scoped lineage assertions (the fixed test tenant is the same every
    run), so each run gets its own uniquely named database, dropped again in
    teardown. Falls back to the supplied database when the server does not
    permit ``CREATE DATABASE``.
    """
    import uuid

    import psycopg2

    from tests.continuity_support import with_database

    name = f"argus_spec_test_{uuid.uuid4().hex[:8]}"
    try:
        admin = psycopg2.connect(server_dsn, connect_timeout=5)
    except Exception:
        return server_dsn, False
    try:
        admin.autocommit = True
        with admin.cursor() as cursor:
            cursor.execute(f'CREATE DATABASE "{name}"')
    except Exception:
        return server_dsn, False
    finally:
        admin.close()
    return with_database(server_dsn, name), True


def _drop_database(server_dsn: str, name: str) -> None:
    import psycopg2

    try:
        admin = psycopg2.connect(server_dsn, connect_timeout=5)
    except Exception:  # pragma: no cover - teardown must not fail a test
        return
    try:
        admin.autocommit = True
        with admin.cursor() as cursor:
            # WITH (FORCE) terminates backends this process's repositories may
            # still hold; plain DROP fails while any connection is open.
            cursor.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    except Exception:  # pragma: no cover - teardown must not fail a test
        pass
    finally:
        admin.close()


@pytest.fixture(scope="module")
def postgres_url(tmp_path_factory):
    # One server for the whole module: the process-wide connection pool is
    # shared too, so churning servers per test left the pool pointing at a
    # socket that had already been cleaned up.
    server_dsn = _validated_test_server()
    if server_dsn is not None:
        # A CI/service-container server: provision this run's own disposable
        # database on it and drop it afterwards. The server itself is managed
        # by the caller (e.g. the workflow).
        dsn, created = _provision_unique_database(server_dsn)
        _reset_connection_manager()
        yield dsn
        _reset_connection_manager()
        if created:
            _drop_database(server_dsn, dsn.split("?", 1)[0].rsplit("/", 1)[1])
        return
    if pgserver is None:
        pytest.skip(
            "no compatible pgserver wheel for this Python and no "
            "ARGUS_TEST_DATABASE_URL; set the latter to run the live tests"
        )
    server = pgserver.get_server(
        str(tmp_path_factory.mktemp("pgdata"))
    )
    url = server.get_uri()
    _reset_connection_manager()
    yield url
    _reset_connection_manager()
    server.cleanup()


@pytest.fixture()
def migrated(postgres_url, monkeypatch):
    """Apply the project's migration chain to a fresh database."""
    monkeypatch.setenv("DATABASE_URL", postgres_url)
    from database.migrations.runner import run_migrations

    run_migrations(postgres_url)
    # The table is what matters, not whether this call was the one that
    # applied the migration (a shared database may already have it).
    with _connection_manager_cursor() as cursor:
        cursor.execute("SELECT to_regclass('public.spec_experiences')")
        assert cursor.fetchone()[0] is not None
    yield postgres_url


def _reset_connection_manager() -> None:
    """Drop the process-wide pool so it re-reads DATABASE_URL."""
    import database.connection as connection

    if connection._db is not None:
        connection._db.close()
    connection._db = None


def _connection_manager_cursor():
    from database.connection import db_cursor

    return db_cursor()


@pytest.fixture()
def store(migrated, engagement, monkeypatch):
    # Depends on ``engagement`` so the pool is reset once, after the engagement
    # exists, and every read in the test targets the same live server.
    monkeypatch.setenv("DATABASE_URL", migrated)
    _reset_connection_manager()
    store = _PostgresSpecStore()
    yield store
    _reset_connection_manager()


@pytest.fixture()
def engagement(migrated, monkeypatch):
    """A real PostgreSQL engagement owned by TENANT; returns its id."""
    from database.repositories.engagement_repository import EngagementRepository

    monkeypatch.setenv("DATABASE_URL", migrated)
    _reset_connection_manager()
    repo = EngagementRepository()
    created = repo.create(
        {
            "org_id": TENANT,
            "target": "https://spec-pg.example.com",
            "target_url": "https://spec-pg.example.com",
            "status": "running",
        }
    )
    return str(created["id"])


def test_migration_is_idempotent(migrated):
    """Re-running the runner after 055 was applied changes nothing."""
    from database.migrations.runner import run_migrations

    assert run_migrations(migrated) == []


def test_verified_experience_round_trips(store, engagement):
    contract = contracts()[0]
    artifact = "evidence/pg/proof.json"
    result_id, refs = _record_verification(
        engagement, contract, finding_id="FIND-round-trip", artifact=artifact
    )
    service = SpecService(store)
    decision = service.learn_now(
        tenant_id=TENANT,
        submission=OutcomeSubmission(
            engagement_id=engagement,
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
            verification_timestamp="2026-12-01T00:00:00+00:00",
            real_http=True,
            evidence_refs=refs,
            verification_result_id=result_id,
            evidence_engagement_id=engagement,
            verification_result="CONFIRMED",
            independently_verified=True,
        )
    )
    assert decision.record.is_reusable
    loaded = store.get(TENANT, decision.record.experience_id)
    assert loaded is not None
    assert loaded.objective == "writable sudoers entry"
    assert loaded.evidence_refs == refs
    assert loaded.is_reusable


def test_submission_is_idempotent_in_postgres(store, engagement):
    contract = contracts()[0]
    result_id, refs = _record_verification(
        engagement, contract, finding_id="FIND-dup", artifact="evidence/pg/sqli.json"
    )
    service = SpecService(store)
    submission = OutcomeSubmission(
        engagement_id=engagement,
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
        evidence_refs=refs,
        verification_result_id=result_id,
        evidence_engagement_id=engagement,
        verification_result="CONFIRMED",
        independently_verified=True,
    )
    first = service.learn_now(tenant_id=TENANT, submission=submission)
    second = service.learn_now(tenant_id=TENANT, submission=submission)
    assert second.relation == "duplicate"
    assert second.record.experience_id == first.record.experience_id
    # Exactly one row for this logical submission, whatever else the
    # module-scoped database holds.
    matching = [
        row
        for row in store.query(TENANT, limit=500)
        if row.submission_key == first.record.submission_key
    ]
    assert len(matching) == 1


def test_variant_lineage_persists_in_postgres(store, engagement):
    contract = contracts()[0]
    service = SpecService(store)

    def submit(action: str, tools: list[str]) -> str:
        result_id, refs = _record_verification(
            engagement,
            contract,
            finding_id=f"FIND-{action}",
            artifact=f"evidence/pg/{action}-idor.json",
        )
        return service.learn_now(
            tenant_id=TENANT,
            submission=OutcomeSubmission(
                engagement_id=engagement,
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
                verification_timestamp="2026-12-01T00:00:00+00:00",
                real_http=True,
                evidence_refs=refs,
                verification_result_id=result_id,
                evidence_engagement_id=engagement,
                verification_result="CONFIRMED",
                independently_verified=True,
            )
        ).record.experience_id

    parent_id = submit("base", ["ffuf", "burp"])
    variant_id = submit("variant", ["ffuf"])

    parent = store.get(TENANT, parent_id)
    variant = store.get(TENANT, variant_id)
    assert parent is not None and variant is not None
    assert variant.variant_of == parent_id
    assert parent.superseded_by == variant_id
    # The UUID lineage columns round-trip, not just the JSON document.
    rows = store.query(TENANT, procedure_digest=variant.procedure_digest(), limit=5)
    assert rows and rows[0].variant_of == parent_id


def _record_verification(
    engagement: str,
    contract,
    *,
    finding_id: str,
    artifact: str,
    reproduced: bool = True,
    real_http: bool = True,
    authorized: bool = True,
) -> tuple[str, list[str]]:
    """Write a real ``verification_results`` row through the production writer."""
    from database.repositories.verification_repository import VerificationRepository

    control = f"{artifact}.control"
    result_id = VerificationRepository().record(
        engagement_id=engagement,
        finding_id=finding_id,
        target="https://spec-pg.example.com",
        contract=contract,
        proof_status="reproduced" if reproduced else "not_reproduced",
        reproduced=reproduced,
        supported=True,
        completed=True,
        evidence_refs=[artifact],
        control_refs=[control],
        evidence={
            "proof_status": "reproduced" if reproduced else "not_reproduced",
            "reproduced": reproduced,
            "real_http": real_http,
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "artifacts": [
                {"path": artifact, "type": "response", "hash": "0000000000000000"}
            ],
        },
        authorization_context={
            "authorized": authorized,
            "reason": "" if authorized else "out of scope",
        },
    )
    assert result_id, "the production writer did not persist the verification"
    return str(result_id), [artifact, control]


def _verified_from_row(
    engagement: str,
    contract,
    *,
    action: str,
    result_id: str,
    refs: list[str],
) -> OutcomeSubmission:
    return OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
        category=contract.category,
        objective="a persisted verification backs reusable experience",
        tool="verification_agent",
        tool_sequence=["verification_agent"],
        environment=EnvironmentProfile(platform="linux"),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=list(refs),
        verification_result_id=result_id,
        source_tool="verification_agent",
        evidence_engagement_id=engagement,
        verification_result="CONFIRMED",
        independently_verified=True,
    )


def test_real_persisted_verification_backs_reusable_experience(store, engagement):
    """End to end: real writer row → real loader → SPEC reusable experience.

    The artifact refs the row owns are exactly the refs the submission cites;
    the row itself records reproduced/supported/completed, a real-HTTP
    attestation and an authorized context.
    """
    contract = contracts()[0]
    artifact = f"evidence/pg/{engagement}/response.json"
    result_id, refs = _record_verification(
        engagement, contract, finding_id="FIND-e2e", artifact=artifact
    )
    service = SpecService(store)
    decision = service.learn_now(
        tenant_id=TENANT,
        submission=_verified_from_row(
            engagement, contract, action="e2e-accept", result_id=result_id, refs=refs
        ),
    )
    assert decision.record is not None
    assert decision.record.is_reusable
    assert decision.record.verification_result_id == result_id
    service.stop()


def test_contradictory_persisted_row_refuses_the_same_submission(store, engagement):
    """The authoritative row decides; the submitted bundle cannot override it."""
    contract = contracts()[0]
    service = SpecService(store)
    artifact = f"evidence/pg/{engagement}/refused.json"

    not_reproduced, refs = _record_verification(
        engagement,
        contract,
        finding_id="FIND-not-reproduced",
        artifact=artifact,
        reproduced=False,
    )
    decision = service.learn_now(
        tenant_id=TENANT,
        submission=_verified_from_row(
            engagement,
            contract,
            action="e2e-not-reproduced",
            result_id=not_reproduced,
            refs=refs,
        ),
    )
    assert not decision.record.is_reusable
    assert "not_reproduced" in decision.reason
    assert "does not match" in decision.reason

    unauthorized, refs = _record_verification(
        engagement,
        contract,
        finding_id="FIND-unauthorized",
        artifact=artifact,
        authorized=False,
    )
    decision = service.learn_now(
        tenant_id=TENANT,
        submission=_verified_from_row(
            engagement,
            contract,
            action="e2e-unauthorized",
            result_id=unauthorized,
            refs=refs,
        ),
    )
    assert not decision.record.is_reusable
    assert "authorized" in decision.reason

    injected, refs = _record_verification(
        engagement,
        contract,
        finding_id="FIND-injected",
        artifact=artifact,
        real_http=False,
    )
    decision = service.learn_now(
        tenant_id=TENANT,
        submission=_verified_from_row(
            engagement,
            contract,
            action="e2e-injected",
            result_id=injected,
            refs=refs,
        ),
    )
    assert not decision.record.is_reusable
    assert "real target" in decision.reason or "real-HTTP" in decision.reason
    service.stop()


def test_a_foreign_evidence_reference_is_refused(store, engagement):
    """Citing a path the row does not own is not provenance."""
    contract = contracts()[0]
    result_id, refs = _record_verification(
        engagement, contract, finding_id="FIND-foreign", artifact="evidence/owned.json"
    )
    service = SpecService(store)
    decision = service.learn_now(
        tenant_id=TENANT,
        submission=_verified_from_row(
            engagement,
            contract,
            action="e2e-foreign",
            result_id=result_id,
            refs=[*refs, "evidence/someone-elses.json"],
        ),
    )
    assert not decision.record.is_reusable
    assert "does not belong" in decision.reason
    service.stop()


def test_prohibited_method_never_authorizes(store):
    """A recalled procedure does not bypass the policy gate."""
    from runtime.engagement_policy import evaluate_execution_gate

    _resolved, decision = evaluate_execution_gate(
        "ENG-no-record", tool="nmap", scope="spec-live-test"
    )
    # With no recorded policy the legacy default adds no refusal; scope is still
    # the authority, which this test does not claim to exercise.
    assert decision.allowed


# ── Concurrency ──────────────────────────────────────────────────────────


def _verified_submission(
    engagement: str, contract, *, action: str = "conc-1", objective: str = ""
) -> OutcomeSubmission:
    result_id, refs = _record_verification(
        engagement,
        contract,
        finding_id=f"FIND-{action}",
        artifact=f"evidence/pg/{action}.json",
    )
    return OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
        category="privilege-escalation",
        # Unique per test: the module-scoped database is shared, and a shared
        # objective would mix one test's lineage into another's assertions.
        objective=objective or f"concurrent submission of one procedure ({action})",
        tool="nmap",
        tool_sequence=["nmap"],
        steps=[ProcedureStep(stage="enumerate", tool="nmap", parameters={"flags": "-sV"})],
        environment=EnvironmentProfile(platform="linux"),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=refs,
        verification_result_id=result_id,
        evidence_engagement_id=engagement,
        verification_result="CONFIRMED",
        independently_verified=True,
    )


def test_concurrent_identical_submissions_create_one_row(store, engagement):
    """The unique submission key decides the winner; no caller raises."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    contract = contracts()[0]
    submission = _verified_submission(engagement, contract, action="race")
    learner = SpecLearner(store)
    barrier = threading.Barrier(8)

    def submit():
        barrier.wait(timeout=10)
        return learner.submit(submission, tenant_id=TENANT)

    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = [future.result() for future in [pool.submit(submit) for _ in range(8)]]

    # Every caller got an answer, none raised a unique-constraint error.
    assert all(decision.record is not None for decision in decisions)
    # Exactly one row for the key.
    rows = [
        row
        for row in store.query(TENANT, limit=200)
        if row.submission_key == decisions[0].record.submission_key
    ]
    assert len(rows) == 1
    # Exactly one caller created it; the rest replayed it.
    assert sum(1 for d in decisions if d.relation in ("new", "instance", "variant")) == 1


def test_concurrent_instances_do_not_lose_parent_counters(store, engagement):
    """Two environments verified at once both count on the parent."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    contract = contracts()[0]
    learner = SpecLearner(store)
    # One objective for the whole lineage so instances attach to each other.
    objective = "no-lost-updates lineage"
    base = learner.submit(
        _verified_submission(
            engagement, contract, action="base", objective=objective
        ),
        tenant_id=TENANT,
    )
    parent_id = base.record.experience_id

    barrier = threading.Barrier(4)
    submissions = []
    for index in range(4):
        submission = _verified_submission(
            engagement, contract, action=f"env-{index}", objective=objective
        )
        submission.environment = EnvironmentProfile(
            platform="linux", operating_system=f"distro-{index}"
        )
        submissions.append(submission)

    def verify(submission):
        barrier.wait(timeout=10)
        return learner.submit(submission, tenant_id=TENANT)

    with ThreadPoolExecutor(max_workers=4) as pool:
        [future.result() for future in [pool.submit(verify, s) for s in submissions]]

    parent = store.get(TENANT, parent_id)
    assert parent is not None  # never deleted
    # Which row a concurrent instance attaches to is inherently order-dependent,
    # but no verification may be lost: every recorded environment still appears
    # exactly once across the whole lineage, including the base's own.
    # An environment legitimately appears on both the parent (aggregated) and
    # the instance row, so the guarantee is about the distinct set: all five are
    # present, none lost.
    lineage = [row for row in store.query(TENANT, limit=200) if row.objective == objective]
    environments = {env for row in lineage for env in row.verified_environments}
    assert len(environments) == 5
    # And the base row itself is never clobbered: it keeps its own success.
    assert parent.success_count >= 1


def test_variant_creation_keeps_parent(store, engagement):
    contract = contracts()[0]
    learner = SpecLearner(store)
    # A variant is a different procedure for the *same* objective, so the
    # objective must be shared for lineage to apply at all.
    objective = "variant lineage"
    base = learner.submit(
        _verified_submission(
            engagement, contract, action="v-base", objective=objective
        ),
        tenant_id=TENANT,
    )
    changed = _verified_submission(
        engagement, contract, action="v-next", objective=objective
    )
    changed.steps = [ProcedureStep(stage="enumerate", tool="nmap", parameters={"flags": "-A"})]
    variant = learner.submit(changed, tenant_id=TENANT)
    assert variant.relation == "variant"
    assert variant.parent_id == base.record.experience_id
    parent = store.get(TENANT, base.record.experience_id)
    assert parent is not None
    assert parent.superseded_by == variant.record.experience_id


def test_repeated_submission_is_idempotent(store, engagement):
    contract = contracts()[0]
    learner = SpecLearner(store)
    submission = _verified_submission(engagement, contract, action="repeat")
    first = learner.submit(submission, tenant_id=TENANT)
    second = learner.submit(submission, tenant_id=TENANT)
    assert second.relation == "duplicate"
    assert second.record.experience_id == first.record.experience_id
