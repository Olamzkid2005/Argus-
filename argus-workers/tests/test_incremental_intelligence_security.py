"""Isolation, governance and secret-leakage tests for Incremental Intelligence."""

from __future__ import annotations

import copy
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from incremental_intelligence.access import (
    access_from_record,
    resolve_engagement_access,
)
from incremental_intelligence.models import STATE_CURRENT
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


def test_read_apis_surface_access_refusal_instead_of_empty_success(db_path, intelligence):
    eng = _eng(db_path, extra={"intelligence_access": False})
    listed = intelligence.list_intelligence(eng)
    assert listed.available is False
    assert listed.incomplete
    assert "disabled" in listed.reason
    history = intelligence.usage_history(eng)
    assert history.available is False
    assert history.incomplete
    assert "disabled" in history.reason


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
    # Source engagement opts out of sharing: accumulation is refused so its
    # discovery never enters the shared store at all.
    eng_private = _eng(
        db_path, extra={"intelligence_sharing": False}
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_private,
        contract=contract,
        action_id="priv-1",
    )
    acc = intelligence.accumulate_for_engagement(eng_private)
    assert acc.available is True and acc.authorized is False
    assert "sharing is disabled" in acc.reason
    assert acc.created == 0 and acc.records == []
    assert intelligence.store.query_heads_reporting(TENANT_A)[0] == []
    reader = _eng(db_path)
    result = intelligence.retrieve(
        reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert result.recommendations == []
    assert result.packet == ""

    # Sharing turned off after accumulation hides the record from readers;
    # every contributing source is checked live.
    eng_shared = _eng(db_path)
    shared = _seed(
        intelligence, spec, contract, eng_shared, action_id="share-live"
    )
    intel_id = shared.records[0]["intelligence_id"]
    visible = intelligence.retrieve(
        reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert visible.recommended_ids() == [intel_id]
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE engagements SET metadata = ? WHERE id = ?",
            (
                json.dumps(
                    helper.login_context_metadata(
                        extra={"intelligence_sharing": False}
                    )
                ),
                eng_shared,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    revoked = intelligence.retrieve(
        reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert revoked.recommendations == []
    assert revoked.packet == ""
    assert any(
        "does not share intelligence" in " ".join(item.exclusions)
        for item in revoked.excluded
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
    assert malformed.mutation_enabled is False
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


def test_same_key_discoveries_across_projects_never_merge_or_leak(
    db_path, spec, contract, intelligence
):
    eng_alpha = _eng(db_path, extra={"project_id": "proj-alpha"})
    eng_beta = _eng(db_path, extra={"project_id": "proj-beta"})
    alpha_ref = f"evidence/{eng_alpha}/alpha-proof.json"
    beta_ref = f"evidence/{eng_beta}/beta-proof.json"
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_alpha,
        contract=contract,
        action_id="project-alpha",
        evidence_refs=[alpha_ref],
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_beta,
        contract=contract,
        action_id="project-beta",
        evidence_refs=[beta_ref],
    )
    acc_alpha = intelligence.accumulate_for_engagement(eng_alpha)
    acc_beta = intelligence.accumulate_for_engagement(eng_beta)
    assert acc_alpha.created == 1 and acc_alpha.updated == 0
    assert acc_beta.created == 1 and acc_beta.updated == 0
    alpha_id = acc_alpha.records[0]["intelligence_id"]
    beta_id = acc_beta.records[0]["intelligence_id"]
    assert alpha_id != beta_id
    head_alpha = intelligence.get_intelligence(eng_alpha, alpha_id)
    head_beta = intelligence.get_intelligence(eng_beta, beta_id)
    assert head_alpha.project_id == "proj-alpha"
    assert head_beta.project_id == "proj-beta"
    assert head_alpha.intelligence_key != head_beta.intelligence_key
    assert [p.source_engagement_id for p in head_alpha.provenance] == [eng_alpha]
    assert [p.source_engagement_id for p in head_beta.provenance] == [eng_beta]
    heads = intelligence.store.query_heads_reporting(TENANT_A)[0]
    assert len(heads) == 2

    alpha_reader = _eng(db_path, extra={"project_id": "proj-alpha"})
    result_alpha = intelligence.retrieve(
        alpha_reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert result_alpha.recommended_ids() == [alpha_id]
    assert alpha_ref in result_alpha.packet
    assert eng_beta not in result_alpha.packet and beta_ref not in result_alpha.packet
    beta_reader = _eng(db_path, extra={"project_id": "proj-beta"})
    result_beta = intelligence.retrieve(
        beta_reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert result_beta.recommended_ids() == [beta_id]
    assert beta_ref in result_beta.packet
    assert eng_alpha not in result_beta.packet and alpha_ref not in result_beta.packet
    assert [item["intelligence_id"] for item in intelligence.list_intelligence(alpha_reader)] == [
        alpha_id
    ]
    assert [item["intelligence_id"] for item in intelligence.list_intelligence(beta_reader)] == [
        beta_id
    ]


def test_same_key_discovery_from_non_sharing_source_never_enters_record(
    db_path, spec, contract, intelligence
):
    eng_shared = _eng(db_path)
    eng_private = _eng(db_path, extra={"intelligence_sharing": False})
    shared_ref = f"evidence/{eng_shared}/shared-proof.json"
    private_ref = f"evidence/{eng_private}/private-proof.json"
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_shared,
        contract=contract,
        action_id="share-key-a",
        evidence_refs=[shared_ref],
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_private,
        contract=contract,
        action_id="share-key-b",
        evidence_refs=[private_ref],
    )
    acc_shared = intelligence.accumulate_for_engagement(eng_shared)
    acc_private = intelligence.accumulate_for_engagement(eng_private)
    assert acc_shared.created == 1
    assert acc_private.authorized is False and acc_private.created == 0
    assert "sharing is disabled" in acc_private.reason
    shared_id = acc_shared.records[0]["intelligence_id"]
    heads = intelligence.store.query_heads_reporting(TENANT_A)[0]
    assert [head.intelligence_id for head in heads] == [shared_id]
    head = intelligence.get_intelligence(eng_shared, shared_id)
    assert [p.source_engagement_id for p in head.provenance] == [eng_shared]
    reader = _eng(db_path)
    result = intelligence.retrieve(
        reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert result.recommended_ids() == [shared_id]
    assert shared_ref in result.packet
    assert eng_private not in result.packet and private_ref not in result.packet


def test_aggregated_record_hidden_when_any_contributor_loses_sharing(
    db_path, spec, contract, intelligence
):
    eng_a = _eng(db_path, extra={"project_id": "proj-shared"})
    eng_b = _eng(db_path, extra={"project_id": "proj-shared"})
    eng_c = _eng(db_path, extra={"project_id": "proj-shared"})
    ref_a = f"evidence/{eng_a}/a.json"
    ref_b = f"evidence/{eng_b}/b.json"
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_a,
        contract=contract,
        action_id="agg-a",
        evidence_refs=[ref_a],
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_b,
        contract=contract,
        action_id="agg-b",
        evidence_refs=[ref_b],
    )
    acc_a = intelligence.accumulate_for_engagement(eng_a)
    acc_b = intelligence.accumulate_for_engagement(eng_b)
    assert acc_a.created == 1
    assert acc_b.updated == 1
    intel_id = acc_a.records[0]["intelligence_id"]
    head = intelligence.get_intelligence(eng_c, intel_id)
    assert {p.source_engagement_id for p in head.provenance} == {eng_a, eng_b}
    before = intelligence.retrieve(
        eng_c, objective=OBJECTIVE, category=CATEGORY
    )
    assert before.recommended_ids() == [intel_id]
    assert ref_a in before.packet and ref_b in before.packet
    assert any(
        event["intelligence_id"] == intel_id
        for event in intelligence.usage_history(eng_c)
    )

    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE engagements SET metadata = ? WHERE id = ?",
            (
                json.dumps(
                    helper.login_context_metadata(
                        extra={
                            "project_id": "proj-shared",
                            "intelligence_sharing": False,
                        }
                    )
                ),
                eng_b,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    after = intelligence.retrieve(
        eng_c, objective=OBJECTIVE, category=CATEGORY
    )
    assert after.recommendations == []
    assert after.packet == ""
    assert any(
        "does not share intelligence" in " ".join(item.exclusions)
        for item in after.excluded
    )
    assert intelligence.get_intelligence(eng_c, intel_id) is None
    assert intelligence.history(eng_c, intel_id) == []
    assert intelligence.usage_history(eng_c) == []
    assert intelligence.usage_history(eng_c, intelligence_id=intel_id) == []
    summary_after = intelligence.summary(eng_c)
    assert summary_after["usage"]["events_for_engagement"] == 0
    assert summary_after["usage"]["by_decision"] == {}
    assert summary_after["usage"]["by_purpose"] == {}
    assert ref_a not in json.dumps(after.to_dict(), default=str)
    assert ref_b not in json.dumps(after.to_dict(), default=str)


def test_tampered_mixed_project_provenance_record_is_rejected(
    db_path, spec, contract, intelligence
):
    eng_alpha = _eng(db_path, extra={"project_id": "proj-alpha"})
    eng_beta = _eng(db_path, extra={"project_id": "proj-beta"})
    alpha_ref = f"evidence/{eng_alpha}/alpha.json"
    beta_ref = f"evidence/{eng_beta}/beta.json"
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_alpha,
        contract=contract,
        action_id="tamper-a",
        evidence_refs=[alpha_ref],
    )
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_beta,
        contract=contract,
        action_id="tamper-b",
        evidence_refs=[beta_ref],
    )
    alpha_id = intelligence.accumulate_for_engagement(eng_alpha).records[0][
        "intelligence_id"
    ]
    beta_id = intelligence.accumulate_for_engagement(eng_beta).records[0][
        "intelligence_id"
    ]
    alpha_record = intelligence.store.get_head(TENANT_A, alpha_id).to_dict()
    beta_record = intelligence.store.get_head(TENANT_A, beta_id).to_dict()
    alpha_record["provenance"] = [
        *alpha_record["provenance"],
        *beta_record["provenance"],
    ]
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE incremental_intelligence SET record = ?, "
            "version = version + 1 WHERE org_id = ? AND intelligence_id = ?",
            (json.dumps(alpha_record, sort_keys=True), TENANT_A, alpha_id),
        )
        conn.commit()
    finally:
        conn.close()

    alpha_reader = _eng(db_path, extra={"project_id": "proj-alpha"})
    result_alpha = intelligence.retrieve(
        alpha_reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert alpha_id not in result_alpha.recommended_ids()
    assert result_alpha.packet == ""
    assert any(
        "project isolation" in " ".join(item.exclusions)
        for item in result_alpha.excluded
    )
    assert intelligence.get_intelligence(alpha_reader, alpha_id) is None
    assert beta_ref not in json.dumps(result_alpha.to_dict(), default=str)
    beta_reader = _eng(db_path, extra={"project_id": "proj-beta"})
    result_beta = intelligence.retrieve(
        beta_reader, objective=OBJECTIVE, category=CATEGORY
    )
    assert result_beta.recommended_ids() == [beta_id]
    assert alpha_id not in result_beta.recommended_ids()
    assert alpha_ref not in result_beta.packet and eng_alpha not in result_beta.packet


def test_spec_record_with_mismatched_source_and_evidence_engagement_is_rejected(
    db_path, spec_store, spec, contract, intelligence
):
    """Incremental Intelligence refuses a SPEC row whose proof names another engagement."""
    eng_a = _eng(db_path)
    eng_b = _eng(db_path)
    learned = helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_a,
        contract=contract,
        action_id="mismatch-proof",
        evidence_refs=[f"evidence/{eng_a}/proof.json"],
    )
    record = spec_store.query(TENANT_A, source_engagement_id=eng_a)[0]
    assert record.experience_id == learned.experience_id
    # Same tenant, different engagement: the stored provenance is inconsistent.
    record.evidence_engagement_id = eng_b
    spec_store.update(record)

    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 0
    assert acc.records == []
    assert acc.skipped == 1
    assert any(
        "evidence engagement differs" in error for error in acc.errors
    ), acc.errors


def test_diagnostic_spec_record_with_mismatched_evidence_is_skipped(
    db_path, spec_store, spec, contract, intelligence
):
    """A diagnostic record cannot enter intelligence with inconsistent provenance."""
    from spec.learner import OutcomeSubmission

    eng_a = _eng(db_path)
    eng_b = _eng(db_path)
    submission = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="mismatch-diagnostic",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="hydra",
        tool_sequence=["hydra"],
        environment=helper.default_environment(),
        error="the login endpoint rejected every candidate credential (http 401)",
        actual_result="no valid credential found",
        failed=True,
    )
    support.persist(submission)
    decision = spec.learn_now(tenant_id=TENANT_A, submission=submission)
    assert decision.record is not None
    assert decision.record.record_kind == "diagnostic"
    record = spec_store.get(TENANT_A, decision.record.experience_id)
    assert record is not None
    record.evidence_engagement_id = eng_b
    spec_store.update(record)

    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 0
    assert acc.records == []
    assert acc.skipped == 1
    assert any("evidence engagement differs" in error for error in acc.errors), acc.errors
    heads, _ = intelligence.store.query_heads_reporting(TENANT_A)
    assert heads == []


def _assert_mismatched_state_record_is_skipped(
    *, spec_store, spec, contract, intelligence, db_path, state: str
) -> None:
    eng_a = _eng(db_path)
    eng_b = _eng(db_path)
    learned = helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_a,
        contract=contract,
        action_id=f"mismatch-{state}",
        evidence_refs=[f"evidence/{eng_a}/proof.json"],
    )
    # Accumulate normally first so the mismatch would otherwise mutate a head.
    first = intelligence.accumulate_for_engagement(eng_a)
    assert first.created == 1
    head_id = first.records[0]["intelligence_id"]
    head_before = intelligence.store.get_head(TENANT_A, head_id)
    assert head_before is not None
    assert head_before.state == STATE_CURRENT

    record = spec_store.get(TENANT_A, learned.experience_id)
    assert record is not None
    record.state = state
    record.evidence_engagement_id = eng_b
    spec_store.update(record)

    acc = intelligence.accumulate_for_engagement(eng_a)
    assert acc.created == 0
    assert acc.updated == 0
    assert acc.conflicted == 0
    assert acc.records == []
    assert acc.skipped == 1
    assert any("evidence engagement differs" in error for error in acc.errors), acc.errors
    head_after = intelligence.store.get_head(TENANT_A, head_id)
    assert head_after is not None
    assert head_after.state == STATE_CURRENT
    assert head_after.version == head_before.version
    assert head_after.source_engagement_id == eng_a
    assert head_after.evidence_engagement_id == eng_a
    heads, _ = intelligence.store.query_heads_reporting(TENANT_A)
    assert [head.intelligence_id for head in heads] == [head_id]


def test_stale_spec_record_with_mismatched_evidence_is_skipped(
    db_path, spec_store, spec, contract, intelligence
):
    """A stale verified record with mismatched provenance is refused."""
    _assert_mismatched_state_record_is_skipped(
        spec_store=spec_store,
        spec=spec,
        contract=contract,
        intelligence=intelligence,
        db_path=db_path,
        state="stale",
    )


def test_invalidated_spec_record_with_mismatched_evidence_is_skipped(
    db_path, spec_store, spec, contract, intelligence
):
    """An invalidated verified record with mismatched provenance is refused."""
    _assert_mismatched_state_record_is_skipped(
        spec_store=spec_store,
        spec=spec,
        contract=contract,
        intelligence=intelligence,
        db_path=db_path,
        state="invalidated",
    )


def test_read_access_does_not_allow_mutation_or_supersession(
    db_path, spec, contract, intelligence
):
    eng_owner = _eng(db_path)
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_owner,
        contract=contract,
        action_id="ro-a",
    )
    acc_a = intelligence.accumulate_for_engagement(eng_owner)
    assert acc_a.created == 1
    intel_a = acc_a.records[0]["intelligence_id"]
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=eng_owner,
        contract=contract,
        action_id="ro-b",
        tool_sequence=["httpx", "curl"],
        evidence_refs=[f"evidence/{eng_owner}/alt.json"],
    )
    acc_b = intelligence.accumulate_for_engagement(eng_owner)
    intel_b = next(
        row["intelligence_id"]
        for row in acc_b.records
        if row["action"] == "created"
    )
    assert intel_b != intel_a

    reader = _eng(db_path)
    reader_access = resolve_engagement_access(reader)
    assert reader_access.read_enabled is True
    assert reader_access.mutation_enabled is False
    denied_invalidate = intelligence.invalidate_intelligence(
        reader, intel_a, reason="read-only attempt"
    )
    assert not denied_invalidate.recorded
    assert "read access does not permit" in denied_invalidate.reason
    denied_stale = intelligence.mark_stale_intelligence(
        reader, intel_a, reason="read-only stale attempt"
    )
    assert not denied_stale.recorded
    assert "read access does not permit" in denied_stale.reason
    denied_supersede = intelligence.mark_superseded(
        reader, intel_a, superseded_by=intel_b, reason="read-only supersession"
    )
    assert not denied_supersede.recorded
    assert "mutation permission" in denied_supersede.reason
    assert intelligence.apply_staleness(
        reader, now=datetime.now(UTC) + timedelta(days=400)
    ) == []
    unchanged = intelligence.get_intelligence(reader, intel_a)
    assert unchanged.state == STATE_CURRENT
    assert unchanged.version == 1
    assert unchanged.lifecycle_events == []

    governance = _eng(db_path, extra={"intelligence_mutation": True})
    governance_proof = helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=governance,
        contract=contract,
        action_id="ro-governance-proof",
        tool_sequence=["httpx", "gobuster"],
        evidence_refs=["evidence/removal-check.json"],
    )
    backed = intelligence.invalidate_intelligence(
        governance,
        intel_a,
        reason="evidence showed the endpoint was removed",
        evidence_refs=list(governance_proof.evidence_refs),
    )
    assert backed.recorded and backed.record is not None
    assert len(backed.record.provenance) == 1
    backed_event = backed.record.lifecycle_events[-1]
    assert backed_event["actor_engagement_id"] == governance
    assert backed_event["reason"] == "evidence showed the endpoint was removed"
    assert backed_event["basis"] == "evidence_backed_invalidation"
    assert backed_event["evidence_backed"] is True
    assert backed_event["evidence_refs"] == list(governance_proof.evidence_refs)
    assert backed_event["validated_evidence_refs"] == list(
        governance_proof.evidence_refs
    )
    operator = intelligence.invalidate_intelligence(
        governance,
        intel_b,
        reason="operator removed the knowledge",
    )
    assert operator.recorded and operator.record is not None
    operator_event = operator.record.lifecycle_events[-1]
    assert operator_event["actor_engagement_id"] == governance
    assert operator_event["basis"] == "operator_requested_invalidation"
    assert operator_event["evidence_backed"] is False
    assert operator_event["evidence_refs"] == []

    # An explicit mutation deny also blocks the source engagement itself.
    owner_read_only = _eng(db_path, extra={"intelligence_mutation": False})
    helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=owner_read_only,
        contract=contract,
        action_id="ro-owner",
        tool_sequence=["httpx", "ffuf"],
        evidence_refs=[f"evidence/{owner_read_only}/ro.json"],
    )
    owned = intelligence.accumulate_for_engagement(owner_read_only)
    assert owned.created == 1
    owned_id = owned.records[0]["intelligence_id"]
    own_attempt = intelligence.invalidate_intelligence(
        owner_read_only, owned_id, reason="owner read-only attempt"
    )
    assert not own_attempt.recorded
    assert "explicitly disabled" in own_attempt.reason
    assert (
        intelligence.get_intelligence(owner_read_only, owned_id).state
        == STATE_CURRENT
    )


def test_invalidation_evidence_requires_actor_authority_and_is_sanitized(
    db_path, spec, contract, intelligence
):
    owner = _eng(db_path)
    governance = _eng(db_path, extra={"intelligence_mutation": True})
    intel_ids: list[str] = []
    for action, tools, ref in (
        ("ev-valid", ["httpx", "hydra"], f"evidence/{owner}/ev-valid.json"),
        ("ev-fake", ["httpx", "curl"], f"evidence/{owner}/ev-fake.json"),
        ("ev-foreign", ["httpx", "ffuf"], f"evidence/{owner}/ev-foreign.json"),
    ):
        helper.learn_verified(
            spec,
            tenant_id=TENANT_A,
            engagement_id=owner,
            contract=contract,
            action_id=action,
            tool_sequence=tools,
            evidence_refs=[ref],
        )
        acc = intelligence.accumulate_for_engagement(owner)
        created = next(
            row["intelligence_id"]
            for row in acc.records
            if row["action"] == "created"
        )
        intel_ids.append(created)
    governance_proof = helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=governance,
        contract=contract,
        action_id="ev-governance",
        tool_sequence=["httpx", "gobuster"],
        evidence_refs=["evidence/governance-removal.json"],
    )

    valid = intelligence.invalidate_intelligence(
        governance,
        intel_ids[0],
        reason="authoritative evidence shows removal",
        evidence_refs=list(governance_proof.evidence_refs),
    )
    assert valid.recorded and valid.record is not None
    valid_event = valid.record.lifecycle_events[-1]
    assert valid_event["basis"] == "evidence_backed_invalidation"
    assert valid_event["evidence_backed"] is True
    assert valid_event["validated_evidence_refs"] == list(
        governance_proof.evidence_refs
    )

    secret_ref = "https://user:supersecret@example.com/evidence?token=topsecret123"
    fabricated = intelligence.invalidate_intelligence(
        governance,
        intel_ids[1],
        reason="fabricated check",
        evidence_refs=[secret_ref],
    )
    assert fabricated.recorded and fabricated.record is not None
    fake_event = fabricated.record.lifecycle_events[-1]
    assert fake_event["basis"] == "operator_requested_invalidation"
    assert fake_event["evidence_backed"] is False
    assert fake_event["validated_evidence_refs"] == []
    assert "supersecret" not in json.dumps(fake_event)
    assert "topsecret123" not in json.dumps(fake_event)
    assert "supersecret" not in json.dumps(fabricated.record.to_public_dict())
    # Even an older unsanitized event is redacted when exposed publicly.
    legacy = copy.deepcopy(fabricated.record)
    legacy.lifecycle_events[-1]["evidence_refs"] = [secret_ref]
    legacy_public = legacy.to_public_dict()
    assert "supersecret" not in json.dumps(legacy_public)
    assert "topsecret123" not in json.dumps(legacy_public)

    foreign = intelligence.invalidate_intelligence(
        governance,
        intel_ids[2],
        reason="owner evidence is not the actor's evidence",
        evidence_refs=[f"evidence/{owner}/ev-foreign.json"],
    )
    assert foreign.recorded and foreign.record is not None
    foreign_event = foreign.record.lifecycle_events[-1]
    assert foreign_event["basis"] == "operator_requested_invalidation"
    assert foreign_event["evidence_backed"] is False
    assert foreign_event["validated_evidence_refs"] == []


def test_invalidation_evidence_requires_positive_attestation_and_real_refs(
    db_path, spec, contract, intelligence
):
    owner = _eng(db_path)

    def make_target(label: str) -> str:
        helper.learn_verified(
            spec,
            tenant_id=TENANT_A,
            engagement_id=owner,
            contract=contract,
            action_id=f"positive-{label}",
            objective=f"{OBJECTIVE} {label}",
            category=CATEGORY,
            tool_sequence=["httpx", "hydra"],
            evidence_refs=[f"evidence/{owner}/{label}.json"],
        )
        acc = intelligence.accumulate_for_engagement(owner)
        return next(
            row["intelligence_id"]
            for row in acc.records
            if row["action"] == "created"
        )

    def checker(label: str, mutate, *, expect_backed: bool = False):
        target_id = make_target(label)
        governance = _eng(db_path, extra={"intelligence_mutation": True})
        proof = helper.learn_verified(
            spec,
            tenant_id=TENANT_A,
            engagement_id=governance,
            contract=contract,
            action_id=f"gov-{label}",
            tool_sequence=["httpx", "gobuster"],
            evidence_refs=[f"evidence/{governance}/{label}.json"],
        )
        row = support.RECORDS[proof.verification_result_id]
        mutate(row)
        decision = intelligence.invalidate_intelligence(
            governance,
            target_id,
            reason=f"positive attestation case {label}",
            evidence_refs=list(proof.evidence_refs),
        )
        assert decision.recorded and decision.record is not None, decision
        event = decision.record.lifecycle_events[-1]
        expected = (
            "evidence_backed_invalidation"
            if expect_backed
            else "operator_requested_invalidation"
        )
        assert event["basis"] == expected, (label, event)
        assert event["evidence_backed"] is expect_backed, (label, event)
        return proof, event

    # Positive control: SQLite's integer boolean 1 and JSON-string
    # authorization are normalized as explicit true attestations.
    _, valid_event = checker(
        "sqlite-valid",
        lambda row: row.update(
            {
                "completed": 1,
                "authorization_context": json.dumps({"authorized": True}),
            }
        ),
        expect_backed=True,
    )
    assert valid_event["validated_evidence_refs"]

    cases = {
        "missing-auth": lambda row: row.pop("authorization_context", None),
        "none-auth": lambda row: row.update({"authorization_context": None}),
        "empty-auth": lambda row: row.update({"authorization_context": {}}),
        "malformed-auth": lambda row: row.update(
            {"authorization_context": "{not-json"}
        ),
        "unauthorized": lambda row: row.update(
            {"authorization_context": {"authorized": False}}
        ),
        "missing-completed": lambda row: row.pop("completed", None),
        "none-completed": lambda row: row.update({"completed": None}),
        "false-completed": lambda row: row.update({"completed": False}),
        "sqlite-zero-completed": lambda row: row.update({"completed": 0}),
    }
    for label, mutate in cases.items():
        checker(label, mutate, expect_backed=False)

    # A verification record ID must not substitute for an actual captured
    # evidence reference, even when the row itself has captured references.
    bare_id_target = make_target("bare-verification-id")
    bare_governance = _eng(db_path, extra={"intelligence_mutation": True})
    bare_proof = helper.learn_verified(
        spec,
        tenant_id=TENANT_A,
        engagement_id=bare_governance,
        contract=contract,
        action_id="gov-bare-verification-id",
        tool_sequence=["httpx", "gobuster"],
        evidence_refs=[f"evidence/{bare_governance}/bare.json"],
    )
    assert support.RECORDS[bare_proof.verification_result_id]["evidence_refs"]
    bare = intelligence.invalidate_intelligence(
        bare_governance,
        bare_id_target,
        reason="bare verification id is not evidence",
        evidence_refs=[bare_proof.verification_result_id],
    )
    assert bare.recorded and bare.record is not None
    bare_event = bare.record.lifecycle_events[-1]
    assert bare_event["basis"] == "operator_requested_invalidation"
    assert bare_event["evidence_backed"] is False
    assert bare_event["validated_evidence_refs"] == []


def test_conflicting_controls_deny_and_conflicting_projects_fail_closed():
    read_conflict = access_from_record(
        "eng-read-conflict",
        {
            "org_id": TENANT_A,
            "metadata": {"intelligence_access": True},
            "authorized_scope": {"intelligence_access": False},
        },
    )
    assert read_conflict.read_enabled is False
    assert "deny overrides" in read_conflict.reason
    reverse_read_conflict = access_from_record(
        "eng-read-conflict-2",
        {
            "org_id": TENANT_A,
            "metadata": {"intelligence_access": False},
            "authorized_scope": {"intelligence_access": True},
        },
    )
    assert reverse_read_conflict.read_enabled is False
    alias_conflict = access_from_record(
        "eng-alias-conflict",
        {
            "org_id": TENANT_A,
            "metadata": {
                "intelligence_access": True,
                "use_shared_intelligence": False,
            },
        },
    )
    assert alias_conflict.read_enabled is False
    share_conflict = access_from_record(
        "eng-share-conflict",
        {
            "org_id": TENANT_A,
            "metadata": {"intelligence_sharing": True},
            "authorized_scope": {"share_intelligence": "no"},
        },
    )
    assert share_conflict.share_enabled is False
    mutation_conflict = access_from_record(
        "eng-mutation-conflict",
        {
            "org_id": TENANT_A,
            "metadata": {"intelligence_mutation": True},
            "authorized_scope": {"intelligence_mutation": False},
        },
    )
    assert mutation_conflict.mutation_enabled is False

    project_conflict = access_from_record(
        "eng-project-conflict",
        {
            "org_id": TENANT_A,
            "metadata": {"project_id": "proj-alpha"},
            "authorized_scope": {"project_id": "proj-beta"},
        },
    )
    assert project_conflict.read_enabled is False
    assert project_conflict.share_enabled is False
    assert project_conflict.mutation_enabled is False
    assert project_conflict.project_id == ""
    assert "conflicting project ids" in project_conflict.reason
    invalid_project = access_from_record(
        "eng-project-invalid",
        {
            "org_id": TENANT_A,
            "metadata": {"project_id": ["proj-alpha"]},
        },
    )
    assert invalid_project.read_enabled is False
    assert "invalid project id" in invalid_project.reason
    matching_project = access_from_record(
        "eng-project-match",
        {
            "org_id": TENANT_A,
            "metadata": {"project_id": "proj-alpha", "intelligence_access": True},
            "authorized_scope": {"project_id": "proj-alpha", "intelligence_access": True},
        },
    )
    assert matching_project.project_id == "proj-alpha"
    assert matching_project.read_enabled is True
    assert matching_project.share_enabled is True
    assert matching_project.mutation_enabled is False
