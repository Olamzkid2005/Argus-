"""Isolation, governance and secret-leakage tests for Incremental Intelligence."""

from __future__ import annotations

import json
import sqlite3

import pytest

from incremental_intelligence.access import (
    access_from_record,
    resolve_engagement_access,
)
from incremental_intelligence.service import (
    IncrementalIntelligenceService,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    _SQLiteIncrementalIntelligenceStore,
    reset_incremental_store,
)
from spec.models import ProcedureStep
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import incremental_support as helper
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT_A = "00000000-0000-0000-0000-0000000c0001"
TENANT_B = "00000000-0000-0000-0000-0000000c0002"
OBJECTIVE = "bypass a login form using default administrative credentials"
CATEGORY = "authentication-weakness"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "incremental-security.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    reset_incremental_store()
    reset_incremental_service()
    yield path
    reset_incremental_service()
    reset_spec_store()


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def spec_store(db_path):
    return _SQLiteSpecStore(db_path)


@pytest.fixture()
def spec(spec_store):
    service = SpecService(spec_store)
    yield service
    service.stop()


@pytest.fixture()
def contract():
    return contracts()[0]


@pytest.fixture()
def intelligence(db_path, spec_store):
    store = _SQLiteIncrementalIntelligenceStore(db_path)
    service = IncrementalIntelligenceService(store=store, spec_store=spec_store)
    yield service
    store.close()


def _eng(db_path, tenant=TENANT_A, extra=None, scope=None) -> str:
    metadata = helper.login_context_metadata(extra=extra)
    return helper.new_engagement(
        db_path,
        org_id=tenant,
        metadata=metadata,
        authorized_scope=scope,
    )


def _seed(intelligence, spec, contract, engagement_id, tenant=TENANT_A, **kwargs):
    helper.learn_verified(
        spec,
        tenant_id=tenant,
        engagement_id=engagement_id,
        contract=contract,
        action_id=kwargs.pop("action_id", "sec-a"),
        **kwargs,
    )
    return intelligence.accumulate_for_engagement(engagement_id)


def test_cross_tenant_isolation(db_path, spec, contract, intelligence):
    eng_a = _eng(db_path, TENANT_A)
    eng_b = _eng(db_path, TENANT_B)
    acc_a = _seed(intelligence, spec, contract, eng_a, TENANT_A)
    assert acc_a.created == 1
    intel_id = acc_a.records[0]["intelligence_id"]

    result = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY, limit=5
    )
    assert result.available and result.authorized
    assert result.recommendations == []
    assert result.avoid == []
    assert result.packet == ""
    # The record is hidden from every B read path.
    assert intelligence.get_intelligence(eng_b, intel_id) is None
    assert intelligence.history(eng_b, intel_id) == []
    assert intelligence.list_intelligence(eng_b) == []
    assert intelligence.usage_history(eng_b) == []
    assert intelligence.store.get_head(TENANT_B, intel_id) is None
    assert intelligence.store.query_heads_reporting(TENANT_B)[0] == []
    assert not intelligence.record_usage(
        eng_b, intel_id, decision="applied", purpose="test"
    )
    assert not intelligence.invalidate_intelligence(
        eng_b, intel_id, reason="cross-tenant attempt"
    ).recorded
    assert intelligence.store.get_head(TENANT_A, intel_id).state == "current"

    # Tenant B cannot link to or record usage for a tenant A record directly.
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO incremental_intelligence_links "
                "(org_id, from_intelligence_id, to_intelligence_id, relation, detail, created_at) "
                "VALUES (?, ?, ?, 'related_to', '', 'now')",
                (TENANT_B, intel_id, intel_id),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO incremental_intelligence_usage "
                "(org_id, intelligence_id, intelligence_version, engagement_id, purpose, decision, detail, created_at) "
                "VALUES (?, ?, 1, ?, 'test', 'retrieved', '{}', 'now')",
                (TENANT_B, intel_id, eng_b),
            )
        conn.rollback()
    finally:
        conn.close()

    # A record cannot be inserted under a tenant that does not own its source.
    _seed(intelligence, spec, contract, eng_a, TENANT_A, action_id="sec-a2")
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE incremental_intelligence SET org_id = ? WHERE intelligence_id = ?",
                (TENANT_B, intel_id),
            )
        conn.rollback()
    finally:
        conn.close()


def test_links_usage_and_versions_are_append_only(db_path, spec, contract, intelligence):
    eng_a = _eng(db_path)
    acc = _seed(intelligence, spec, contract, eng_a)
    intel_id = acc.records[0]["intelligence_id"]
    # A second verified procedure gives a second head for a valid link.
    from spec.learner import OutcomeSubmission

    alt = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="append-only-alt-tool",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="curl",
        tool_sequence=["httpx", "curl"],
        environment=helper.default_environment(),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=[f"evidence/{eng_a}/alt.json"],
        verification_result="CONFIRMED",
        evidence_engagement_id=eng_a,
        independently_verified=True,
        actual_result="authenticated session obtained another way",
    )
    support.persist(alt)
    spec.learn_now(tenant_id=TENANT_A, submission=alt)
    acc2 = intelligence.accumulate_for_engagement(eng_a)
    assert acc2.created == 1
    second_id = next(
        row["intelligence_id"] for row in acc2.records if row["action"] == "created"
    )
    assert intel_id != second_id
    assert intelligence.store.append_link(
        TENANT_A, intel_id, second_id, "variant_of", "alternate tool"
    )
    assert intelligence.record_usage(
        eng_a, intel_id, decision="retrieved", purpose="test"
    )
    conn = sqlite3.connect(db_path)
    try:
        # The version row must match the current head; direct bad inserts fail.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO incremental_intelligence_versions "
                "(org_id, intelligence_id, version, intelligence_key, kind, state, "
                "verification_status, source_engagement_id, source_experience_id, record, created_at) "
                "VALUES (?, ?, 99, 'x', 'verified_angle', 'current', 'verified', ?, '', '{}', 'now')",
                (TENANT_A, intel_id, eng_a),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE incremental_intelligence_links SET relation = 'changed' "
                "WHERE org_id = ? AND from_intelligence_id = ?",
                (TENANT_A, intel_id),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM incremental_intelligence_links WHERE org_id = ? AND from_intelligence_id = ?",
                (TENANT_A, intel_id),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE incremental_intelligence_usage SET decision = 'tampered' "
                "WHERE org_id = ? AND intelligence_id = ?",
                (TENANT_A, intel_id),
            )
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM incremental_intelligence_usage WHERE org_id = ? AND intelligence_id = ?",
                (TENANT_A, intel_id),
            )
        conn.rollback()
    finally:
        conn.close()


def test_explicit_access_and_sharing_controls_fail_closed(
    db_path, spec, contract, intelligence
):
    # Source engagement opts out of sharing.
    eng_private = _eng(
        db_path, extra={"intelligence_sharing": False}
    )
    acc = _seed(intelligence, spec, contract, eng_private, action_id="priv-1")
    intel_id = acc.records[0]["intelligence_id"]
    reader = _eng(db_path)
    result = intelligence.retrieve(
        reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert result.recommendations == []
    assert any(
        "does not share intelligence" in " ".join(item.exclusions)
        for item in result.excluded
    )
    assert intelligence.get_intelligence(reader, intel_id) is None
    assert intelligence.history(reader, intel_id) == []

    # Reader engagement opts out of using shared intelligence.
    eng_reader_off = _eng(
        db_path, extra={"intelligence_access": False}
    )
    result_off = intelligence.retrieve(
        eng_reader_off, objective=OBJECTIVE, category=CATEGORY
    )
    assert result_off.authorized is False
    assert "disabled" in result_off.reason
    assert result_off.packet == ""
    assert intelligence.accumulate_for_engagement(eng_reader_off).authorized is False
    assert intelligence.list_intelligence(eng_reader_off) == []
    assert intelligence.summary(eng_reader_off)["available"] is False
    # Source sharing opt-out also blocks accumulation under access opt-out.
    assert access_from_record(
        eng_reader_off,
        {"org_id": TENANT_A, "metadata": {"use_shared_intelligence": "maybe"}},
    ).read_enabled is False
    # Other accepted spellings disable access as well.
    assert access_from_record(
        eng_reader_off,
        {"org_id": TENANT_A, "metadata": {"allow_cross_engagement_intelligence": "no"}},
    ).share_enabled is False
    assert resolve_engagement_access(eng_reader_off).read_enabled is False

    # Malformed explicit metadata fails closed instead of defaulting to allow.
    malformed = access_from_record(
        "eng-malformed",
        {
            "org_id": TENANT_A,
            "metadata": '{"intelligence_access": ',
            "authorized_scope": None,
        },
    )
    assert malformed.read_enabled is False
    assert malformed.share_enabled is False
    assert "malformed" in malformed.reason
    non_object = access_from_record(
        "eng-non-object",
        {"org_id": TENANT_A, "metadata": '["not", "an", "object"]'},
    )
    assert non_object.read_enabled is False
    # An engagement with no tenant is refused.
    no_tenant = access_from_record(
        "eng-no-tenant", {"org_id": None, "metadata": {}}
    )
    assert no_tenant.read_enabled is False and no_tenant.tenant_id == ""

    # A corrupted stored metadata field makes the real access resolver fail
    # closed rather than guess the default.
    helper.new_engagement(
        db_path, org_id=TENANT_A, metadata=helper.login_context_metadata()
    )
    corrupted = _eng(db_path)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE engagements SET metadata = '{broken' WHERE id = ?",
            (corrupted,),
        )
        conn.commit()
    finally:
        conn.close()
    resolved = resolve_engagement_access(corrupted)
    assert resolved.read_enabled is False
    assert resolved.share_enabled is False


def test_project_isolation(db_path, spec, contract, intelligence):
    eng_p1 = _eng(db_path, extra={"project_id": "proj-alpha"})
    acc = _seed(intelligence, spec, contract, eng_p1)
    intel_id = acc.records[0]["intelligence_id"]

    same_project = _eng(db_path, extra={"project_id": "proj-alpha"})
    allowed = intelligence.retrieve(
        same_project, objective=OBJECTIVE, category=CATEGORY
    )
    assert [item.record.intelligence_id for item in allowed.recommendations] == [
        intel_id
    ]

    other_project = _eng(db_path, extra={"project_id": "proj-beta"})
    denied = intelligence.retrieve(
        other_project, objective=OBJECTIVE, category=CATEGORY
    )
    assert denied.recommendations == []
    assert any(
        "project isolation" in " ".join(item.exclusions)
        for item in denied.excluded
    )
    assert intelligence.get_intelligence(other_project, intel_id) is None

    no_project = _eng(db_path)
    denied_missing = intelligence.retrieve(
        no_project, objective=OBJECTIVE, category=CATEGORY
    )
    assert denied_missing.recommendations == []
    assert any(
        "project id is missing" in " ".join(item.exclusions)
        for item in denied_missing.excluded
    )

    # Project id in authorized_scope is honoured too.
    scope_project = helper.new_engagement(
        db_path,
        org_id=TENANT_A,
        metadata=helper.login_context_metadata(),
        authorized_scope={"project_id": "proj-alpha"},
    )
    assert resolve_engagement_access(scope_project).project_id == "proj-alpha"
    assert intelligence.retrieve(
        scope_project, objective=OBJECTIVE, category=CATEGORY
    ).recommendations


def test_secrets_and_raw_evidence_do_not_leak(
    db_path, spec_store, contract, intelligence
):
    eng_a = _eng(db_path)
    spec = SpecService(spec_store)
    secret_bearer = "sk-live-SECRET-abc123"
    secret_password = "hunter2-very-secret"
    secret_original_ref = "token=supersecretref987"
    from spec.learner import OutcomeSubmission

    submission = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="secret-1",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="hydra",
        tool_sequence=["httpx", "hydra"],
        steps=[
            ProcedureStep(
                stage="discover",
                tool="httpx",
                parameters={
                    "path": "/login",
                    "headers": {"Authorization": f"Bearer {secret_bearer}"},
                    "password": secret_password,
                },
                expected_observation=f"session cookie and token {secret_bearer}",
            ),
            ProcedureStep(
                stage="brute-force",
                tool="hydra",
                parameters={"service": "http-post-form", "password": secret_password},
            ),
        ],
        rationale=f"login accepted credentials with Authorization: Bearer {secret_bearer}",
        expected_result=f"an authenticated session with password {secret_password}",
        environment=helper.default_environment(),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=[f"evidence/{eng_a}/login-proof.json"],
        verification_result="CONFIRMED",
        evidence_engagement_id=eng_a,
        independently_verified=True,
        actual_result=f"authenticated as admin using {secret_password} and {secret_bearer}",
        state_change="session cookie obtained",
    )
    support.persist(submission)
    decision = spec.learn_now(tenant_id=TENANT_A, submission=submission)
    assert decision.record is not None and decision.record.is_reusable
    exp_id = decision.record.experience_id

    acc = intelligence.accumulate_for_engagement(
        eng_a,
        finding_references={exp_id: f"finding ref {secret_original_ref}"},
    )
    assert acc.created == 1, acc.to_dict()
    intel_id = acc.records[0]["intelligence_id"]
    head = intelligence.get_intelligence(eng_a, intel_id)
    result = intelligence.retrieve(eng_a, objective=OBJECTIVE, category=CATEGORY)
    blobs = [
        json.dumps(head.to_dict(), default=str),
        json.dumps(head.to_public_dict(), default=str),
        json.dumps(acc.to_dict(), default=str),
        json.dumps(intelligence.history(eng_a, intel_id)[0].to_dict(), default=str),
        json.dumps(intelligence.list_intelligence(eng_a), default=str),
        json.dumps(result.to_dict(), default=str),
        result.packet,
    ]
    for blob in blobs:
        assert secret_bearer not in blob
        assert secret_password not in blob
        assert secret_original_ref not in blob
        assert "Authorization" not in blob or "Bearer" not in blob
    public = head.to_public_dict()
    assert public["historical"] is True
    assert public["authorization"]["grants_execution"] is False
    # Only evidence identifiers cross the boundary, never raw evidence bodies.
    assert public["provenance"][0]["evidence_refs"] == [
        f"evidence/{eng_a}/login-proof.json"
    ]
    assert "stdout" not in public and "raw_evidence" not in public
    assert "output" not in public


def test_secret_in_finding_reference_is_sanitized(db_path, spec, contract, intelligence):
    eng_a = _eng(db_path)
    learned = helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_a,
        contract=contract,
        action_id="ref-secret",
    )
    intelligence.accumulate_for_engagement(
        eng_a,
        finding_references={
            learned.experience_id: "Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload"
        },
    )
    head = intelligence.get_intelligence(
        eng_a, intelligence.list_intelligence(eng_a)[0]["intelligence_id"]
    )
    assert "eyJhbGciOiJIUzI1NiJ9" not in json.dumps(head.to_dict(), default=str)
