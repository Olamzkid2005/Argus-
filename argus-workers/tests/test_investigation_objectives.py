"""Stage 1 acceptance tests (OBJ-01..OBJ-10)."""

from __future__ import annotations

import os
import uuid

import pytest

from database.investigation_repository import (
    InvestigationRepository,
    NotFoundError,
    OptimisticConcurrencyError,
    RepositoryValidationError,
    TenantIsolationError,
)
from investigation_intelligence.contracts import (
    InvalidStateTransition,
    ObjectiveContract,
    ObjectiveContractError,
    evaluate_completion_contract,
    validate_transition,
)
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.plan_service import InvestigationPlanService
from tests.investigation_support import (
    claim_ready,
    commit_plan,
    make_contract,
    open_repo,
)


def _objective_service(repo):
    return ObjectiveContractService(repo)


class TestObjectivePersistence:
    def test_obj01_objective_survives_restart_without_agent_context(self, tmp_path):
        repo = open_repo(tmp_path)
        contract = make_contract(
            objective_id="obj-persist",
            required_capabilities=("endpoint_inventory",),
            provenance={"source": "lab", "path_id": "path-1"},
            candidate_path_refs=("path-1",),
        )
        commit_plan(repo, [contract], plan_id="plan-01")
        row = repo.get_objective("eng-1", "obj-persist")
        assert row is not None
        assert row["status"] == "PROPOSED"
        assert row["owner_agent_id"] == ""
        repo.close()

        reopened = InvestigationRepository(db_path=str(tmp_path / "investigation.db"))
        restored = reopened.get_objective("eng-1", "obj-persist")
        assert restored is not None
        assert restored["title"] == contract.title
        assert restored["required_capabilities"] == ["endpoint_inventory"]
        assert restored["candidate_path_refs"] == ["path-1"]
        assert restored["provenance"]["path_id"] == "path-1"
        assert restored["completion_contract"]["conditions"][0]["type"] == "evidence_exists"
        assert reopened.get_plan("eng-1", "plan-01") is not None
        reopened.close()

    def test_obj01_objective_fields_round_trip(self, tmp_path):
        repo = open_repo(tmp_path)
        contract = make_contract(
            objective_id="obj-fields",
            priority=0.9,
            confidence=0.8,
            hypothesis_refs=("hyp-1",),
            prerequisites={"all": [{"type": "fact", "key": "app_inventory"}]},
            policy_requirements={"tools": ["httpx"], "targets": ["https://app.example.test"]},
        )
        commit_plan(repo, [contract])
        row = repo.get_objective("eng-1", "obj-fields")
        restored = ObjectiveContract.from_dict(row)
        assert restored.priority == 0.9
        assert restored.confidence == 0.8
        assert restored.hypothesis_refs == ("hyp-1",)
        assert restored.prerequisites["all"][0]["key"] == "app_inventory"
        assert restored.policy_requirements["tools"] == ["httpx"]
        repo.close()


class TestObjectiveContractValidation:
    def test_obj02_required_fields_are_validated(self):
        contract = make_contract(objective_id="", title="", description="")
        errors = contract.validate()
        joined = " | ".join(errors)
        assert "objective_id is required" in joined
        assert "title is required" in joined
        assert "description is required" in joined

    @pytest.mark.parametrize(
        "field,value,needle",
        [
            ("objective_type", "not_a_type", "objective_type"),
            ("target_refs", (), "target_refs"),
            ("priority", 1.5, "priority"),
            ("confidence", -0.1, "confidence"),
            ("evidence_requirements", (), "evidence_requirements"),
            ("completion_contract", {"conditions": []}, "conditions"),
            ("prerequisites", {"type": "nonsense"}, "unsupported prerequisite type"),
            ("retry_policy", {"max_retries": -1}, "max_retries"),
        ],
    )
    def test_obj02_invalid_fields_rejected(self, field, value, needle):
        kwargs = {field: value}
        contract = make_contract(**kwargs)
        errors = contract.validate()
        assert any(needle in error for error in errors), errors
        with pytest.raises(ObjectiveContractError):
            contract.validate_or_raise()

    def test_obj02_self_dependency_and_duplicate_objectives_rejected(self, tmp_path):
        repo = open_repo(tmp_path)
        bad = make_contract(objective_id="obj-self", dependencies=("obj-self",))
        with pytest.raises(ObjectiveContractError):
            commit_plan(repo, [bad])
        contract = make_contract(objective_id="obj-dup")
        commit_plan(repo, [contract])
        with pytest.raises(ObjectiveContractError):
            commit_plan(repo, [make_contract(objective_id="obj-dup")], plan_id="plan-2")
        repo.close()


class TestObjectiveLifecycle:
    def test_obj03_invalid_transitions_are_rejected(self):
        with pytest.raises(InvalidStateTransition):
            validate_transition("PROPOSED", "COMPLETED")
        with pytest.raises(InvalidStateTransition):
            validate_transition("RUNNING", "COMPLETED")
        with pytest.raises(InvalidStateTransition):
            validate_transition(
                "BLOCKED", "READY", prerequisites_satisfied=False
            )
        with pytest.raises(InvalidStateTransition):
            validate_transition(
                "AWAITING_VERIFICATION", "COMPLETED", completion_verified=False
            )
        with pytest.raises(InvalidStateTransition):
            validate_transition("COMPLETED", "RUNNING")
        with pytest.raises(InvalidStateTransition):
            validate_transition("STALLED", "READY", recovery_decision=False)
        with pytest.raises(InvalidStateTransition):
            validate_transition("SUPERSEDED", "READY")
        # Valid paths do not raise.
        validate_transition("BLOCKED", "READY", prerequisites_satisfied=True)
        validate_transition(
            "AWAITING_VERIFICATION", "COMPLETED", completion_verified=True
        )
        validate_transition("STALLED", "READY", recovery_decision=True)
        validate_transition(
            "FAILED", "READY", recovery_decision=True, retry_allowed=True
        )

    def test_obj03_service_rejects_completion_without_verification(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        commit_plan(repo, [make_contract(objective_id="obj-1")], plan_id="plan-1")
        service.transition("eng-1", "obj-1", "READY")
        service.transition("eng-1", "obj-1", "ASSIGNED")
        service.transition("eng-1", "obj-1", "RUNNING")
        row = service.transition("eng-1", "obj-1", "AWAITING_VERIFICATION")
        with pytest.raises(InvalidStateTransition):
            service.transition(
                "eng-1",
                "obj-1",
                "COMPLETED",
                expected_version=row["version"],
                completion_verified=False,
            )
        completed = service.transition(
            "eng-1",
            "obj-1",
            "COMPLETED",
            expected_version=row["version"],
            completion_verified=True,
        )
        assert completed["status"] == "COMPLETED"
        with pytest.raises(InvalidStateTransition):
            service.transition("eng-1", "obj-1", "RUNNING")
        repo.close()

    def test_obj03_preconditions_guard_blocked_to_ready(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        contract = make_contract(
            objective_id="obj-blocked",
            prerequisites={"all": [{"type": "fact", "key": "identity_known"}]},
        )
        commit_plan(repo, [contract])
        service.transition("eng-1", "obj-blocked", "BLOCKED", reason="identity unknown")
        ok, reason = service.evaluate_readiness(
            "eng-1", "obj-blocked", prerequisite_context={"facts": []}
        )
        assert ok is False
        assert "identity_known" in reason
        ok, _ = service.evaluate_readiness(
            "eng-1",
            "obj-blocked",
            prerequisite_context={"facts": ["identity_known"]},
        )
        assert ok is True
        assert repo.get_objective("eng-1", "obj-blocked")["status"] == "READY"
        repo.close()


class TestCompletionContracts:
    def test_obj04_typed_evaluators(self):
        evidence_context = {
            "evidence": [
                {
                    "evidence_id": "ev-1",
                    "evidence_type": "http_observation",
                    "verification_status": "verified",
                }
            ],
            "assets": [{"asset_id": "asset-1", "canonical_key": "app.example.test"}],
            "endpoints": ["/api/orders"],
            "identities": ["svc-app"],
            "relationships": [
                {
                    "relationship_id": "rel-1",
                    "source_node": "app-a",
                    "relationship_type": "RUNS_AS",
                    "target_node": "svc-app",
                    "state": "CONFIRMED",
                    "evidence_refs": ["ev-1"],
                }
            ],
            "hypotheses_tested": [{"hypothesis_id": "hyp-1", "status": "tested"}],
            "negative_results": [
                {"key": "no-admin-route", "evidence_refs": ["ev-neg"]}
            ],
            "verification_records": [
                {
                    "finding_id": "f-1",
                    "contract_id": "c-1",
                    "contract_version": "1",
                    "verifier_id": "v-1",
                    "proof_status": "reproduced",
                }
            ],
            "findings": [
                {
                    "finding_id": "f-1",
                    "status": "CONFIRMED",
                    "verifier_id": "v-1",
                    "contract_id": "c-1",
                }
            ],
            "attack_path_prerequisites": ["runtime_identity_known"],
            "coverage_objectives": [{"objective_id": "cov-1", "evidence_backed": True}],
            "target_identities": ["https://app.example.test"],
        }
        contract = {
            "contract_version": 1,
            "all_conditions_required": True,
            "conditions": [
                {"type": "evidence_exists", "evidence_type": "http_observation", "require_verified": True},
                {"type": "asset_discovered", "target": "asset-1"},
                {"type": "endpoint_identified", "endpoint": "/api/orders"},
                {"type": "identity_established", "identity": "svc-app"},
                {
                    "type": "relationship_observed",
                    "source": "app-a",
                    "relationship_type": "RUNS_AS",
                    "target": "svc-app",
                },
                {"type": "hypothesis_tested", "hypothesis_id": "hyp-1"},
                {"type": "negative_result_established", "key": "no-admin-route"},
                {"type": "verification_record_exists", "finding_id": "f-1"},
                {"type": "finding_independently_verified", "finding_id": "f-1"},
                {"type": "attack_path_prerequisite_established", "key": "runtime_identity_known"},
                {"type": "coverage_objective_satisfied", "objective_id": "cov-1"},
                {"type": "target_identity_established", "target": "https://app.example.test"},
            ],
        }
        verdict = evaluate_completion_contract(contract, evidence_context)
        assert verdict.status == "PASS", verdict.to_dict()
        # Missing evidence fails rather than passing by default.
        failed = evaluate_completion_contract(
            {
                "contract_version": 1,
                "all_conditions_required": True,
                "conditions": [
                    {"type": "evidence_exists", "evidence_type": "http_observation"},
                    {"type": "relationship_observed", "relationship_id": "missing"},
                ],
            },
            {},
        )
        assert failed.status == "FAIL"
        assert not failed.satisfied
        # Self-asserted independence, string relationship IDs and string
        # coverage IDs do not carry evidence and must fail closed.
        forged = evaluate_completion_contract(
            {
                "contract_version": 1,
                "all_conditions_required": True,
                "conditions": [
                    {"type": "finding_independently_verified", "finding_id": "f-1"},
                    {"type": "relationship_observed", "relationship_id": "rel-1"},
                    {"type": "coverage_objective_satisfied", "objective_id": "cov-1"},
                ],
            },
            {
                "findings": [
                    {
                        "finding_id": "f-1",
                        "status": "CONFIRMED",
                        "independently_verified": True,
                        "verifier_provenance": True,
                    }
                ],
                "relationships": ["rel-1"],
                "coverage_satisfied": ["cov-1"],
            },
        )
        assert forged.status == "FAIL"
        assert not forged.satisfied

    def test_obj05_unsupported_condition_cannot_pass(self):
        contract = {
            "contract_version": 1,
            "all_conditions_required": False,
            "conditions": [
                {"type": "evidence_exists", "evidence_type": "http_observation"},
                {"type": "made_up_condition", "required": True},
            ],
        }
        verdict = evaluate_completion_contract(
            contract,
            {"evidence": [{"evidence_id": "ev-1", "evidence_type": "http_observation"}]},
        )
        assert verdict.status == "UNSUPPORTED"
        assert verdict.satisfied is False

    def test_obj04_tool_success_alone_does_not_complete_objective(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        contract = make_contract(
            objective_id="obj-verify",
            completion_contract={
                "contract_version": 1,
                "all_conditions_required": True,
                "conditions": [
                    {"type": "evidence_exists", "evidence_type": "http_observation"},
                    {"type": "verification_record_exists", "required": True},
                ],
            },
        )
        commit_plan(repo, [contract])
        row = claim_ready(repo, "obj-verify")
        row = service.transition("eng-1", "obj-verify", "RUNNING", expected_version=row["version"])
        attempt = service.record_attempt(
            "eng-1", "obj-verify", agent_id="agent-a", result_classification="completed"
        )
        service.record_evidence(
            "eng-1",
            objective_id="obj-verify",
            attempt_id=attempt["attempt_id"],
            evidence_id="ev-1",
            evidence_type="http_observation",
            verification_status="unverified",
        )
        row = service.transition(
            "eng-1",
            "obj-verify",
            "AWAITING_VERIFICATION",
            expected_version=repo.get_objective("eng-1", "obj-verify")["version"],
        )
        result = service.verify_completion("eng-1", "obj-verify")
        assert result["satisfied"] is False
        assert result["verdict"]["status"] == "FAIL"
        assert repo.get_objective("eng-1", "obj-verify")["status"] == "AWAITING_VERIFICATION"
        repo.close()

    def test_obj04_completion_requires_verification_then_completes(self, tmp_path):
        repo = open_repo(tmp_path)
        contract = make_contract(
            objective_id="obj-done",
            completion_contract={
                "contract_version": 1,
                "all_conditions_required": True,
                "conditions": [
                    {"type": "evidence_exists", "evidence_type": "http_observation", "require_verified": True},
                    {"type": "verification_record_exists", "required": True},
                ],
            },
        )
        commit_plan(repo, [contract])
        row = claim_ready(repo, "obj-done")
        service = _objective_service(repo)
        service.transition("eng-1", "obj-done", "RUNNING", expected_version=row["version"])
        attempt = service.record_attempt(
            "eng-1", "obj-done", agent_id="agent-a", result_classification="completed"
        )
        service.record_evidence(
            "eng-1",
            objective_id="obj-done",
            attempt_id=attempt["attempt_id"],
            evidence_id="ev-verify",
            evidence_type="http_observation",
            verification_status="verified",
            provenance={
                "verifier_id": "verifier-1",
                "contract_id": "contract-1",
                "proof_status": "reproduced",
            },
        )
        service.transition(
            "eng-1",
            "obj-done",
            "AWAITING_VERIFICATION",
            expected_version=repo.get_objective("eng-1", "obj-done")["version"],
        )
        result = service.verify_completion("eng-1", "obj-done")
        assert result["satisfied"] is True
        assert result["transitioned"] is True
        assert repo.get_objective("eng-1", "obj-done")["status"] == "COMPLETED"
        repo.close()


class TestEvidenceAndHistory:
    def test_obj06_evidence_links_objective_and_attempt_with_provenance(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        commit_plan(repo, [make_contract(objective_id="obj-ev")])
        row = claim_ready(repo, "obj-ev")
        service.transition("eng-1", "obj-ev", "RUNNING", expected_version=row["version"])
        attempt = service.record_attempt(
            "eng-1",
            "obj-ev",
            agent_id="agent-a",
            result_classification="completed",
            tool_executions=[{"tool": "httpx", "status": "success"}],
            policy_decisions=[{"allowed": True, "rule": "scope"}],
        )
        link = service.record_evidence(
            "eng-1",
            objective_id="obj-ev",
            attempt_id=attempt["attempt_id"],
            evidence_id="ev-provenance",
            evidence_type="http_observation",
            source="httpx",
            target_ref="https://app.example.test",
            original_artifact_ref="evidence/eng-1/httpx-001.json",
            content_digest="sha256:abc",
            provenance={"tool": "httpx", "artifact": "httpx-001.json"},
            policy_decision={"allowed": True, "scope": "authorize_target"},
        )
        assert link["objective_id"] == "obj-ev"
        assert link["attempt_id"] == attempt["attempt_id"]
        assert link["evidence_id"] == "ev-provenance"
        assert link["content_digest"] == "sha256:abc"
        assert link["provenance"]["tool"] == "httpx"
        assert link["policy_decision"]["allowed"] is True
        listed = repo.list_evidence("eng-1", objective_id="obj-ev", attempt_id=attempt["attempt_id"])
        assert len(listed) == 1
        # Idempotent re-link does not duplicate.
        again = service.record_evidence(
            "eng-1",
            objective_id="obj-ev",
            attempt_id=attempt["attempt_id"],
            evidence_id="ev-provenance",
            evidence_type="http_observation",
            content_digest="sha256:abc",
        )
        assert again["id"] == link["id"]
        assert len(repo.list_evidence("eng-1", objective_id="obj-ev")) == 1
        # A mismatched attempt/objective is rejected.
        other = service.record_attempt(
            "eng-1", "obj-ev", agent_id="agent-a", result_classification="completed"
        )
        commit_plan(repo, [make_contract(objective_id="obj-other")], plan_id="plan-2")
        with pytest.raises(TenantIsolationError):
            service.record_evidence(
                "eng-1",
                objective_id="obj-other",
                attempt_id=other["attempt_id"],
                evidence_id="ev-bad",
                evidence_type="http_observation",
            )
        repo.close()

    def test_obj07_execution_history_is_append_only(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        commit_plan(repo, [make_contract(objective_id="obj-history")])
        claim_ready(repo, "obj-history")
        first = service.record_attempt(
            "eng-1",
            "obj-history",
            agent_id="agent-a",
            result_classification="failed",
            errors=("timeout",),
        )
        second = service.record_attempt(
            "eng-1",
            "obj-history",
            agent_id="agent-b",
            result_classification="completed",
        )
        assert first["attempt_number"] == 1
        assert second["attempt_number"] == 2
        assert first["attempt_id"] != second["attempt_id"]
        attempts = repo.list_attempts("eng-1", "obj-history")
        assert [a["attempt_number"] for a in attempts] == [1, 2]
        assert attempts[0]["errors"] == ["timeout"]
        assert attempts[1]["agent_id"] == "agent-b"
        assert not hasattr(repo, "update_attempt")
        assert not hasattr(repo, "delete_attempt")
        with pytest.raises(RepositoryValidationError):
            repo.record_attempt(
                "eng-1",
                {
                    "attempt_id": "dup",
                    "objective_id": "obj-history",
                    "attempt_number": 1,
                    "result_classification": "failed",
                },
            )
        repo.close()

    def test_obj07_retry_with_new_attempt_keeps_previous(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        commit_plan(repo, [make_contract(objective_id="obj-retry")])
        claim_ready(repo, "obj-retry")
        service.transition(
            "eng-1", "obj-retry", "RUNNING",
            expected_version=repo.get_objective("eng-1", "obj-retry")["version"],
        )
        service.record_attempt(
            "eng-1", "obj-retry", agent_id="agent-a", result_classification="failed"
        )
        row = service.transition(
            "eng-1", "obj-retry", "FAILED", reason="attempt failed"
        )
        assert row["status"] == "FAILED"
        assert service.retry_budget_remaining("eng-1", "obj-retry") is True
        with pytest.raises(InvalidStateTransition):
            service.transition("eng-1", "obj-retry", "READY")
        ready = service.transition(
            "eng-1",
            "obj-retry",
            "READY",
            recovery_decision=True,
            retry_allowed=True,
        )
        assert ready["status"] == "READY"
        assert len(repo.list_attempts("eng-1", "obj-retry")) == 1
        repo.close()


    def test_obj07_retry_budget_counts_retries_after_first_failure(self, tmp_path):
        repo = open_repo(tmp_path)
        service = _objective_service(repo)
        commit_plan(
            repo,
            [
                make_contract(
                    objective_id="obj-retry-budget",
                    retry_policy={"max_retries": 2, "stall_seconds": 300},
                )
            ],
        )
        claimed = claim_ready(repo, "obj-retry-budget")
        service.transition(
            "eng-1",
            "obj-retry-budget",
            "RUNNING",
            expected_version=claimed["version"],
        )
        for expected_remaining in (True, True, False):
            service.record_attempt(
                "eng-1",
                "obj-retry-budget",
                agent_id="agent-a",
                result_classification="failed",
            )
            row = service.transition(
                "eng-1",
                "obj-retry-budget",
                "FAILED",
                expected_version=repo.get_objective("eng-1", "obj-retry-budget")["version"],
                reason="boom",
            )
            assert (
                service.retry_budget_remaining("eng-1", "obj-retry-budget")
                is expected_remaining
            )
            if expected_remaining:
                service.transition(
                    "eng-1",
                    "obj-retry-budget",
                    "READY",
                    expected_version=row["version"],
                    recovery_decision=True,
                    retry_allowed=True,
                )
                assigned = repo.claim_objective(
                    "eng-1", "obj-retry-budget", "agent-a"
                )
                assert assigned is not None
                service.transition(
                    "eng-1",
                    "obj-retry-budget",
                    "RUNNING",
                    expected_version=assigned["version"],
                )
        assert len(repo.list_attempts("eng-1", "obj-retry-budget")) == 3
        repo.close()


class TestIsolation:
    def test_obj08_superseded_objective_cannot_execute(self, tmp_path):
        repo = open_repo(tmp_path)
        plan_service = __import__(
            "investigation_intelligence.plan_service", fromlist=["InvestigationPlanService"]
        ).InvestigationPlanService(repo)
        commit_plan(repo, [make_contract(objective_id="obj-old")], plan_id="plan-1")
        plan_service.replan(
            "eng-1",
            trigger_event="evidence_contradicted",
            reason="replace obsolete objective",
            new_objectives=[make_contract(objective_id="obj-new")],
            supersede_objective_ids=["obj-old"],
        )
        old = repo.get_objective("eng-1", "obj-old")
        assert old["status"] == "SUPERSEDED"
        assert old["superseded_by"] is not None
        assert repo.claim_objective("eng-1", "obj-old", "agent-a") is None
        service = _objective_service(repo)
        with pytest.raises(InvalidStateTransition):
            service.transition("eng-1", "obj-old", "READY")
        from tests.investigation_support import make_scheduler

        scheduler = make_scheduler(repo)
        claimed = scheduler.claim_next("agent-a")
        assert claimed is not None
        assert claimed["objective_id"] == "obj-new"
        assert scheduler.claim_next("agent-b") is None
        repo.close()

    def test_obj09_access_is_engagement_scoped(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [make_contract(engagement_id="eng-a", objective_id="obj-a")],
            engagement_id="eng-a",
            plan_id="plan-a",
        )
        assert repo.get_objective("eng-b", "obj-a") is None
        assert repo.list_objectives("eng-b") == []
        assert repo.get_plan("eng-b", "plan-a") is None
        with pytest.raises(TenantIsolationError):
            repo.save_plan_revision(
                "eng-a",
                plan_id="plan-cross",
                revision=2,
                objectives=[
                    make_contract(
                        engagement_id="eng-b",
                        objective_id="obj-b",
                        plan_id="plan-cross",
                    )
                ],
            )
        with pytest.raises(ObjectiveContractError):
            commit_plan(
                repo,
                [make_contract(engagement_id="eng-b", objective_id="obj-b")],
                engagement_id="eng-a",
                plan_id="plan-x",
            )
        service = _objective_service(repo)
        with pytest.raises(NotFoundError):
            service.transition("eng-b", "obj-a", "CANCELLED")
        assert repo.list_attempts("eng-b", "obj-a") == []
        repo.close()


class TestPersistenceBackends:
    def test_obj10_sqlite_and_postgres_migration_parity(self):
        import re
        from pathlib import Path

        from database.investigation_repository import SCHEMA_SQL

        migrations_dir = (
            Path(__file__).resolve().parent.parent / "database" / "migrations"
        )
        migrations = [
            (migrations_dir / "065b_investigation_intelligence.sql").read_text(),
            (
                migrations_dir / "074_offensive_investigation_strategy_engine.sql"
            ).read_text(),
            (
                migrations_dir / "075_offensive_incremental_observation_cursor.sql"
            ).read_text(),
            (
                migrations_dir / "076_offensive_execution_ledger_and_retries.sql"
            ).read_text(),
            (
                migrations_dir
                / "077_offensive_graph_reconciliation_and_retry_lifecycle.sql"
            ).read_text(),
            (
                migrations_dir
                / "078_offensive_graph_sync_retry_lease.sql"
            ).read_text(),
        ]
        tables_repo = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA_SQL))
        tables_migration = set().union(
            *(
                set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", migration))
                for migration in migrations
            )
        )
        assert tables_repo == tables_migration
        assert "investigation_intel_objectives" in tables_repo
        assert "objective_attempts" in tables_repo
        assert "attack_path_candidates" in tables_repo
        assert "investigation_events" in tables_repo

    def test_obj10_sqlite_restart_and_optimistic_concurrency(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(repo, [make_contract(objective_id="obj-opt")])
        row = repo.get_objective("eng-1", "obj-opt")
        updated = repo.update_objective(
            "eng-1",
            "obj-opt",
            {"title": "Updated title"},
            expected_version=row["version"],
        )
        assert updated["title"] == "Updated title"
        assert updated["version"] == row["version"] + 1
        with pytest.raises(OptimisticConcurrencyError):
            repo.update_objective(
                "eng-1",
                "obj-opt",
                {"title": "Stale write"},
                expected_version=row["version"],
            )
        repo.close()
        reopened = InvestigationRepository(db_path=str(tmp_path / "investigation.db"))
        assert reopened.get_objective("eng-1", "obj-opt")["title"] == "Updated title"
        reopened.close()

    def test_obj10_postgres_parity_when_database_is_reachable(self):
        dsn = os.getenv("ARGUS_TEST_DATABASE_URL") or os.getenv("DATABASE_URL")
        if not dsn:
            pytest.skip("no reachable PostgreSQL DSN in this environment")
        try:
            import psycopg2

            with psycopg2.connect(dsn, connect_timeout=3):
                pass
        except Exception:
            pytest.skip("PostgreSQL DSN not reachable in this environment")
        # The PostgreSQL test runs the same repository behaviour against the
        # migration-backed database when one is available in CI.

        from database.migrations.runner import run_migrations

        run_migrations(dsn)
        repo = InvestigationRepository(connection_string=dsn)
        engagement_id = f"pg-test-{uuid.uuid4().hex[:8]}"
        try:
            plan_service = InvestigationPlanService(repo)
            plan_service.commit_plan(
                engagement_id,
                [make_contract(engagement_id=engagement_id, objective_id="obj-pg")],
                plan_id=f"plan-{engagement_id}",
            )
            row = repo.get_objective(engagement_id, "obj-pg")
            assert row is not None and row["status"] == "PROPOSED"
            repo.update_objective(
                engagement_id,
                "obj-pg",
                {"priority": 0.9},
                expected_version=row["version"],
            )
            assert repo.get_objective(engagement_id, "obj-pg")["priority"] == 0.9
        finally:
            repo.close()
