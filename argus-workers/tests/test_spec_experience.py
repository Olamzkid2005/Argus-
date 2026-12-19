"""SPEC experience lifecycle: recording, verification gate, lineage, matching.

Every test drives the real entry points (``SpecService`` / ``SpecLearner``)
against a real SQLite store in a temporary directory. The verification
fixtures use the actual shared contract catalogue, so "verified" here means the
same thing it means in production: a catalogued contract, the verifier that ran
it, a reproduced proof and captured evidence.
"""

from __future__ import annotations

import threading
import time

import pytest

from spec.learner import OutcomeSubmission, SpecLearner
from spec.matcher import RecallQuery, rank_experiences
from spec.models import (
    EnvironmentProfile,
    ExperienceRecord,
    ProcedureStep,
    ReusabilityProfile,
)
from spec.service import SpecService
from spec.store import SpecStore, _SQLiteSpecStore
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

#: The tenant every test engagement belongs to.
TENANT = "00000000-0000-0000-0000-00000000a001"


@pytest.fixture()
def db_path(tmp_path, monkeypatch) -> str:
    """Local store path with real engagements the tenant resolver can read."""
    path = str(tmp_path / "spec.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    support.seed_engagement(path, "ENG-a", TENANT)
    support.seed_engagement(path, "ENG-b", TENANT)
    return path


@pytest.fixture()
def store(db_path) -> SpecStore:
    return _SQLiteSpecStore(db_path)


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    """Serve test-registered verification rows; unknown ids fail closed."""
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def service(store) -> SpecService:
    return SpecService(store, queue_size=8)


@pytest.fixture()
def engagement(db_path) -> str:
    """A second real local engagement owned by TENANT, and its id.

    Recall resolves the tenant from the engagement record (never from the
    caller), so the tests provide a real record rather than passing a tenant in.
    """
    from database.sqlite_backend import SQLiteEngagementRepo

    created = SQLiteEngagementRepo(db_path).create(
        {
            "org_id": TENANT,
            "target": "https://example.com",
            "target_url": "https://example.com",
            "status": "running",
        }
    )
    return str(created["id"])


@pytest.fixture()
def contract():
    return contracts()[0]


def verified_submission(
    contract,
    *,
    engagement: str = "ENG-a",
    action: str = "act-1",
    objective: str = "privilege escalation via misconfigured sudo rule",
    category: str = "privilege-escalation",
    environment: EnvironmentProfile | None = None,
    tools: list[str] | None = None,
) -> OutcomeSubmission:
    submission = OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
        category=category,
        objective=objective,
        tool="nmap",
        tool_sequence=tools or ["nmap", "enum4linux"],
        steps=[
            ProcedureStep(stage="enumerate", tool="nmap", parameters={"flags": "-sV"}),
            ProcedureStep(stage="exploit", tool="enum4linux"),
        ],
        rationale="the target exposed a writable sudoers entry",
        expected_result="a shell as another user",
        environment=environment or EnvironmentProfile(platform="linux"),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        # The canonical verifier block also needs when it ran and the
        # engine's real-HTTP attestation; without them it is not provenance.
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=["evidence/pkg-1/artifact.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
        actual_result="obtained a shell as www-data",
        state_change="uid changed from 1000 to 33",
    )
    # Reusable experience requires the verification row the production path
    # persisted; local mode has no table, so the test registers that row.
    return support.persist(submission)


# ── Recording ─────────────────────────────────────────────────────────────


def test_verified_procedure_is_stored_as_reusable(service, contract):
    decision = service.learn_now(tenant_id=TENANT, submission=verified_submission(contract))
    assert decision.recorded
    assert decision.relation == "new"
    assert decision.record.state == "verified"
    assert decision.record.is_reusable
    stored = service.get_experience(TENANT, decision.record.experience_id)
    assert stored is not None
    assert stored.verification_contract_id == contract.contract_id
    assert stored.evidence_refs == ["evidence/pkg-1/artifact.json"]


def test_unverified_attempt_cannot_enter_the_verified_catalogue(service):
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-unverified",
        category="sqli",
        objective="probe a login form",
        tool="sqlmap",
        proof_status="suspected",
        independently_verified=True,  # a caller's claim alone is not enough
        evidence_refs=["evidence/whatever.json"],
        verification_contract_id="made-up-contract",
        verification_contract_version="1.0",
        verifier_id="self",
        verifier_version="1.0",
    )
    decision = service.learn_now(tenant_id=TENANT, submission=submission)
    assert decision.recorded
    assert decision.relation == "diagnostic"
    assert decision.record.record_kind == "diagnostic"
    assert not decision.record.is_reusable
    assert "no reproduced proof status" in decision.reason


def test_exit_zero_style_success_without_contract_is_diagnostic(service):
    """A tool that "succeeded" but proved nothing is history, not experience."""
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-zero",
        category="misconfiguration",
        objective="check an exposed admin panel",
        tool="nuclei",
        proof_status="reproduced",
        independently_verified=True,
        evidence_refs=["evidence/x.json"],
        # no contract, no verifier
    )
    decision = service.learn_now(tenant_id=TENANT, submission=submission)
    assert decision.relation == "diagnostic"
    assert not decision.record.independently_verified


def test_duplicate_submissions_are_idempotent(service, contract):
    submission = verified_submission(contract, action="act-dup")
    first = service.learn_now(tenant_id=TENANT, submission=submission)
    second = service.learn_now(tenant_id=TENANT, submission=submission)
    assert second.relation == "duplicate"
    assert second.record.experience_id == first.record.experience_id
    assert len(service.list_experiences(TENANT)) == 1


def test_inconclusive_verification_is_not_learned(service):
    """Neither reusable experience nor a diagnosable failure: nothing happened."""
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-inconclusive",
        category="sqli",
        objective="probe a parameter",
        tool="sqlmap",
        proof_status="inconclusive",
    )
    decision = service.learn_now(tenant_id=TENANT, submission=submission)
    assert not decision.recorded
    assert "nothing was established" in decision.reason
    assert service.list_experiences(TENANT) == []


def test_secrets_and_target_hosts_are_redacted_before_storage(service, contract):
    submission = verified_submission(contract, action="act-secret")
    submission.steps = [
        ProcedureStep(
            stage="auth",
            tool="curl",
            parameters={
                "password": "hunter2",
                "url": "https://victim.customer.example.com/admin",
            },
        )
    ]
    submission.actual_result = (
        "logged in with Authorization: Bearer abcdef123456 and token=deadbeef"
    )
    submission.environment.prerequisites = ["a session cookie for 10.1.2.3"]
    decision = service.learn_now(tenant_id=TENANT, submission=submission)
    stored = service.get_experience(TENANT, decision.record.experience_id)
    serialized = str(stored.to_dict())
    assert "hunter2" not in serialized
    assert "victim.customer.example.com" not in serialized
    assert "abcdef123456" not in serialized
    assert "10.1.2.3" not in serialized
    # The shape survives so the procedure stays meaningful.
    assert stored.steps[0].parameters.get("password") == "[REDACTED]"
    assert "<target-host>" in stored.steps[0].parameters.get("url", "")


# ── Recall ────────────────────────────────────────────────────────────────


def _insert_verified(store, *, objective: str, category: str = "privilege-escalation",
                     environment: EnvironmentProfile | None = None,
                     evidence_env: str = "linux-debian", experience_id: str = "") -> ExperienceRecord:
    record = ExperienceRecord(
        experience_id=experience_id or ExperienceRecord().experience_id,
        tenant_id=TENANT,
        category=category,
        objective=objective,
        tool_sequence=["nmap"],
        source_engagement_id="ENG-origin",
        environment=environment or EnvironmentProfile(platform="linux"),
        state="verified",
        outcome="verified",
        independently_verified=True,
        evidence_refs=["evidence/pkg/artifact.json"],
        proof_status="reproduced",
        verified_environment_count=1,
        verified_environments=[evidence_env],
        success_count=1,
        reusability=ReusabilityProfile(
            applicability_confidence=0.8,
            last_verified_at="2026-12-01T00:00:00+00:00",
        ),
    )
    store.save(record)
    return record


def test_relevant_experience_is_recalled_across_engagements(service, store, engagement):
    _insert_verified(
        store, objective="privilege escalation via writable sudoers"
    )
    result = service.recall_for_objective(
        "privilege escalation through a writable sudo rule",
        engagement_id=engagement,
        environment=EnvironmentProfile(platform="linux"),
    )
    assert result.applicable
    assert "<spec_recall>" in result.packet
    assert "evidence/pkg/artifact.json" in result.packet
    assert "HISTORICAL INTELLIGENCE" in result.packet


def test_irrelevant_experience_is_excluded(service, store, engagement):
    _insert_verified(store, objective="SQL injection in a search parameter", category="sqli")
    result = service.recall_for_objective(
        "privilege escalation via sudoers",
        engagement_id=engagement,
        category="privilege-escalation",
        environment=EnvironmentProfile(platform="linux"),
    )
    assert not result.applicable
    assert result.packet == ""


def test_incompatible_platform_is_a_hard_exclusion_not_a_low_score(service, store, engagement):
    _insert_verified(
        store,
        objective="escalate through a setuid binary",
        environment=EnvironmentProfile(platform="windows"),
    )
    result = service.recall_for_objective(
        "escalate through a setuid binary",
        engagement_id=engagement,
        environment=EnvironmentProfile(platform="linux"),
    )
    assert result.matches
    assert not result.applicable
    assert any("platform" in reason for reason in result.matches[0].exclusion_reasons)
    # A high textual similarity did not resurrect it.
    assert result.matches[0].score <= 0.25


def test_missing_privilege_excludes(service, store, engagement):
    _insert_verified(
        store,
        objective="dump a local credential store",
        environment=EnvironmentProfile(platform="linux", privileges=["root"]),
    )
    result = service.recall_for_objective(
        "dump a local credential store",
        engagement_id=engagement,
        environment=EnvironmentProfile(
            platform="linux", privileges=["low-privilege user"]
        ),
    )
    assert not result.applicable
    assert any("required privilege" in r for r in result.matches[0].exclusion_reasons)


def test_unknown_environment_is_reported_as_difference_not_match(service, store, engagement):
    _insert_verified(
        store,
        objective="enumerate an LDAP service",
        environment=EnvironmentProfile(platform="linux", operating_system="debian"),
    )
    result = service.recall_for_objective(
        "enumerate an LDAP service",
        engagement_id=engagement,
        environment=EnvironmentProfile(),
    )
    assert result.applicable  # unknown is not incompatible
    assert any("does not declare" in d for d in result.matches[0].differences)


def test_diagnostics_are_never_recalled_as_baseline(service, engagement):
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-fail",
        category="privilege-escalation",
        objective="exploit a sudo rule",
        tool="sudo",
        failed=True,
        error="the rule was read-only",
        environment=EnvironmentProfile(platform="linux"),
    )
    service.learn_now(tenant_id=TENANT, submission=submission)
    result = service.recall_for_objective(
        "exploit a sudo rule",
        engagement_id=engagement,
        environment=EnvironmentProfile(platform="linux"),
    )
    assert not result.applicable
    assert result.packet == ""


def test_prohibited_method_is_not_recommended(store):
    """A prohibited method excludes through the registry's tool mapping.

    The experience's tools (nmap) are authored as reconnaissance, so a
    reconnaissance prohibition excludes it; a data-extraction prohibition
    does not, because the mapping is by tool metadata, not by string equality
    between a SPEC category and a policy category.
    """
    _insert_verified(store, objective="enumerate the target", category="recon")
    records = store.query(TENANT, limit=10)

    prohibited = rank_experiences(
        records,
        RecallQuery(
            objective="enumerate the target",
            environment=EnvironmentProfile(platform="linux"),
            prohibited_methods=("reconnaissance",),
        ),
    )
    assert prohibited and not prohibited[0].applicable
    assert any("prohibits" in r for r in prohibited[0].exclusion_reasons)

    unrelated = rank_experiences(
        records,
        RecallQuery(
            objective="enumerate the target",
            environment=EnvironmentProfile(platform="linux"),
            prohibited_methods=("data-extraction",),
        ),
    )
    assert unrelated[0].applicable


# ── Improvement and lineage ──────────────────────────────────────────────


def test_second_environment_creates_an_instance_and_keeps_the_parent(service, store):
    first = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(
            contracts()[0],
            action="act-1",
            environment=EnvironmentProfile(platform="linux", operating_system="debian"),
        )
    )
    parent_id = first.record.experience_id
    second = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(
            contracts()[0],
            action="act-2",
            environment=EnvironmentProfile(platform="linux", operating_system="ubuntu"),
        )
    )
    assert second.relation == "instance"
    assert second.parent_id == parent_id
    parent = service.get_experience(TENANT, parent_id)
    assert parent is not None  # never overwritten or deleted
    assert parent.verified_environment_count == 2
    assert parent.success_count == 2
    assert parent.reusability.applicability_confidence > 0.5


def test_same_environment_again_is_a_revalidation_not_a_new_environment(service):
    contract = contracts()[0]
    environment = EnvironmentProfile(platform="linux", operating_system="debian")
    first = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(contract, action="act-1", environment=environment)
    )
    second = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(contract, action="act-2", environment=environment)
    )
    assert second.relation == "instance"
    parent = service.get_experience(TENANT, first.record.experience_id)
    assert parent.verified_environment_count == 1
    assert second.record.state == "revalidated"


def test_changed_procedure_is_a_variant_and_history_is_preserved(service):
    contract = contracts()[0]
    base = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(contract, action="act-base", tools=["nmap", "enum4linux"])
    )
    parent_id = base.record.experience_id
    variant = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(contract, action="act-variant", tools=["nmap"])
    )
    assert variant.relation == "variant"
    assert variant.record.variant_of == parent_id
    assert variant.record.differences_from_parent
    parent = service.get_experience(TENANT, parent_id)
    assert parent is not None
    assert parent.superseded_by == variant.record.experience_id
    # Both procedures remain retrievable.
    ids = {r.experience_id for r in service.list_experiences(TENANT)}
    assert {parent_id, variant.record.experience_id} <= ids


def test_superseded_experience_ranks_behind_its_variant(store):
    """Both stay recallable, but a bounded shortlist prefers the improved one."""
    parent = _insert_verified(store, objective="escalate through a cron job")
    parent.superseded_by = "variant-id"
    store.update(parent)
    variant = _insert_verified(
        store,
        objective="escalate through a cron job",
        experience_id="variant-id",
    )
    matches = rank_experiences(
        store.query(TENANT, limit=10),
        RecallQuery(
            objective="escalate through a cron job",
            environment=EnvironmentProfile(platform="linux"),
        ),
    )
    applicable = [m for m in matches if m.applicable]
    assert [m.record.experience_id for m in applicable][0] == variant.experience_id
    assert any(m.record.experience_id == parent.experience_id for m in matches)


def test_failure_does_not_invalidate_an_experience_verified_elsewhere(service, store):
    contract = contracts()[0]
    verified = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(
            contract,
            action="act-verified",
            environment=EnvironmentProfile(platform="linux", operating_system="debian"),
        )
    )
    experience_id = verified.record.experience_id
    # A failure in a different environment is diagnostic only.
    service.learn_now(tenant_id=TENANT, submission=
        OutcomeSubmission(
            engagement_id="ENG-b",
            action_id="act-fail",
            category="privilege-escalation",
            objective=verified.record.objective,
            tool="nmap",
            tool_sequence=["nmap", "enum4linux"],
            steps=[ProcedureStep(stage="enumerate", tool="nmap"),
                   ProcedureStep(stage="exploit", tool="enum4linux")],
            environment=EnvironmentProfile(platform="windows"),
            failed=True,
            error="no sudo on Windows",
        )
    )
    still = service.get_experience(TENANT, experience_id)
    assert still.state == "verified"
    assert still.reusability.applicability_confidence == pytest.approx(0.5) or still.reusability.applicability_confidence > 0


def test_failure_in_the_same_environment_marks_stale_without_deleting(service):
    contract = contracts()[0]
    environment = EnvironmentProfile(platform="linux", operating_system="debian")
    verified = service.learn_now(tenant_id=TENANT, submission=
        verified_submission(contract, action="act-verified", environment=environment)
    )
    experience_id = verified.record.experience_id
    # The failure must be of the *same procedure* (same steps and parameter
    # template), otherwise the digest differs and it is correctly unrelated.
    parent = service.get_experience(TENANT, experience_id)
    service.learn_now(tenant_id=TENANT, submission=
        OutcomeSubmission(
            engagement_id="ENG-b",
            action_id="act-fail",
            category=parent.category,
            objective=parent.objective,
            tool="nmap",
            tool_sequence=list(parent.tool_sequence),
            steps=list(parent.steps),
            environment=environment,
            failed=True,
            error="the sudo rule was patched",
        )
    )
    stale = service.get_experience(TENANT, experience_id)
    assert stale is not None
    assert stale.state == "stale"
    assert stale.failure_count == 1
    assert stale.reusability.known_failure_conditions


# ── Background queue ────────────────────────────────────────────────────


def test_background_learning_is_bounded_and_drains(service, contract):
    for index in range(4):
        assert service.submit_outcome(tenant_id=TENANT, submission=
            verified_submission(contract, action=f"bg-{index}", objective=f"objective {index}")
        )
    assert service.drain(timeout=10)
    assert service.pending() == 0
    assert service.learned == 4
    service.stop()


def test_queue_drops_instead_of_blocking(store, contract, monkeypatch):
    service = SpecService(store, queue_size=1)
    gate = threading.Event()

    def blocked_learn(submission, **kwargs):
        gate.wait(timeout=5)
        return SpecLearner(store).submit(submission, **kwargs)

    monkeypatch.setattr(service, "learn_now", blocked_learn)
    # The worker takes the first item and blocks inside it; the queue (size 1)
    # then holds exactly one more and every further submission is dropped
    # immediately instead of waiting for the worker.
    assert service.submit_outcome(tenant_id=TENANT, submission=verified_submission(contract, action="b-1"))
    deadline = time.monotonic() + 2
    while service.pending() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert service.submit_outcome(tenant_id=TENANT, submission=verified_submission(contract, action="b-2"))
    assert not service.submit_outcome(tenant_id=TENANT, submission=verified_submission(contract, action="b-3"))
    assert service.dropped == 1
    gate.set()
    assert service.drain(timeout=5)
    service.stop()


def test_stats_report_the_catalogue(service, contract):
    service.learn_now(tenant_id=TENANT, submission=verified_submission(contract, action="stats-1"))
    stats = service.stats(TENANT)
    assert stats["total"] == 1
    assert stats["experiences"] == 1
    assert stats["reusable"] == 1
    assert stats["by_state"]["verified"] == 1


def test_orderly_shutdown_learns_accepted_work(store, contract):
    """stop() drains what was accepted instead of discarding it."""
    service = SpecService(store, queue_size=8)
    for index in range(3):
        assert service.submit_outcome(
            tenant_id=TENANT,
            submission=verified_submission(contract, action=f"shutdown-{index}",
                                           objective=f"objective {index}"),
        )
    service.stop(timeout=10)
    assert service.pending() == 0
    assert service.dropped == 0
    assert len(store.list_all(TENANT, limit=10)) == 3


def test_concurrent_variants_never_overwrite_the_winning_lineage_pointer(tmp_path):
    """Two variants racing against one parent keep one deterministic winner."""
    store = _SQLiteSpecStore(str(tmp_path / "lineage.db"))
    parent = ExperienceRecord(
        tenant_id=TENANT,
        objective="same objective",
        category="privilege-escalation",
        source_engagement_id="",
        state="verified",
        independently_verified=True,
    )
    store.save(parent)
    variants = [
        ExperienceRecord(
            tenant_id=TENANT,
            objective="same objective",
            category="privilege-escalation",
            source_engagement_id="",
            variant_of=parent.experience_id,
            state="verified",
            independently_verified=True,
        )
        for _ in range(6)
    ]
    for variant in variants:
        store.save(variant)
    results: list[bool] = []
    lock = threading.Lock()

    def claim(variant):
        won = store.set_superseded_by_if_empty(
            TENANT, parent.experience_id, variant.experience_id
        )
        with lock:
            results.append(won)

    threads = [threading.Thread(target=claim, args=(v,)) for v in variants]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sum(1 for won in results if won) == 1
    loaded = store.get(TENANT, parent.experience_id)
    winners = [v for v in variants if v.experience_id == loaded.superseded_by]
    assert len(winners) == 1
    # All variant rows survive; the loser did not overwrite lineage.
    assert all(store.get(TENANT, v.experience_id) is not None for v in variants)


def test_redaction_strips_url_queries_fragments_and_dynamic_ids():
    from spec.redaction import sanitize_text

    text = sanitize_text(
        "https://customer.example.com/users/12345/reset-link?token=abc#frag "
        "and https://user:pass@host.example.com/admin/"
        "550e8400-e29b-41d4-a716-446655440000"
    )
    assert "token=abc" not in text
    assert "frag" not in text
    assert "12345" not in text
    assert "user:pass" not in text
    assert "550e8400-e29b-41d4-a716-446655440000" not in text
    # The safe route shape survives.
    assert "/users/<id>/reset-link" in text
    assert "/admin/<uuid>" in text


def test_shutdown_counts_undrained_work_instead_of_losing_it_silently(
    store, contract, monkeypatch
):
    service = SpecService(store, queue_size=8)
    monkeypatch.setattr(service, "learn_now", lambda *a, **k: None)
    # No worker: the jobs stay queued, so a zero drain bound genuinely cannot
    # consume them. Letting a worker race the zero timeout made the assertion
    # depend on scheduling (one job could finish before stop() looked).
    monkeypatch.setattr(service, "_ensure_worker", lambda: None)
    for index in range(2):
        assert service.submit_outcome(
            tenant_id=TENANT,
            submission=verified_submission(contract, action=f"lost-{index}"),
        )
    # A zero bound cannot drain: the work is reported as dropped, not hidden.
    service.stop(timeout=0)
    assert service.dropped == 2


def test_verification_submission_key_identity_is_tenant_evidence_and_result():
    from spec.learner import verification_submission_key

    base = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-1",
        evidence_engagement_id="ENG-a",
        verification_result_id="vr-1",
    )
    same = OutcomeSubmission(
        engagement_id="ENG-b",
        action_id="act-2",
        evidence_engagement_id="ENG-a",
        verification_result_id="vr-1",
    )
    assert verification_submission_key(base, TENANT) == verification_submission_key(
        same, TENANT
    )
    assert verification_submission_key(base, TENANT) != verification_submission_key(
        base, "another-tenant"
    )
    other_evidence = OutcomeSubmission(
        engagement_id="ENG-a",
        evidence_engagement_id="ENG-b",
        verification_result_id="vr-1",
    )
    assert verification_submission_key(
        base, TENANT
    ) != verification_submission_key(other_evidence, TENANT)
    other_result = OutcomeSubmission(
        engagement_id="ENG-a",
        evidence_engagement_id="ENG-a",
        verification_result_id="vr-2",
    )
    assert verification_submission_key(
        base, TENANT
    ) != verification_submission_key(other_result, TENANT)


def test_drain_engagement_does_not_wait_for_another_tenants_queued_work(
    service, contract, monkeypatch
):
    monkeypatch.setattr(service, "_ensure_worker", lambda: None)
    assert service.submit_outcome(
        tenant_id=TENANT,
        submission=verified_submission(contract, engagement="ENG-a", action="q-a"),
    )
    # ENG-b has no queued work; draining it must not wait on ENG-a's global job.
    assert service.drain_engagement("ENG-b", timeout=0.05) is True
    assert service.pending_for("ENG-a") == 1
    assert service.pending_for("ENG-b") == 0
