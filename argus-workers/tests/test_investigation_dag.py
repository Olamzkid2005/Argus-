"""Stage 2 acceptance tests (DAG-01..DAG-12)."""

from __future__ import annotations

import threading
import time

import pytest

from database.investigation_repository import ClaimLostError, InvestigationRepository
from investigation_intelligence.contracts import (
    InvalidStateTransition,
    ObjectiveContractError,
    ObjectiveStatus,
)
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.plan_service import InvestigationPlanService
from investigation_intelligence.scheduler import ObjectiveScheduler, RateBudget
from tests.investigation_support import (
    claim_ready,
    commit_plan,
    complete_objective,
    make_contract,
    make_scheduler,
    open_repo,
)


class TestPlanPersistenceAndValidation:
    def test_dag01_plans_are_versioned_dags(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(objective_id="obj-a", priority=0.8),
                make_contract(objective_id="obj-b", dependencies=("obj-a",)),
            ],
            plan_id="plan-v1",
        )
        plan_service = InvestigationPlanService(repo)
        second = plan_service.replan(
            "eng-1",
            trigger_event="new_evidence",
            reason="add dependent follow-up",
            new_objectives=[
                make_contract(objective_id="obj-c", dependencies=("obj-b",))
            ],
        )
        assert second["plan"]["revision"] == 2
        assert second["plan"]["parent_plan_id"] == "plan-v1"
        assert second["plan"]["reason"] == "add dependent follow-up"
        plans = repo.list_plans("eng-1")
        assert [p["plan_id"] for p in plans] == ["plan-v1", second["plan"]["plan_id"]]
        dep_rows = repo._fetchall(
            "SELECT objective_id, depends_on_objective_id FROM objective_dependencies "
            "WHERE engagement_id = ? ORDER BY objective_id",
            ("eng-1",),
        )
        assert {"objective_id": "obj-b", "depends_on_objective_id": "obj-a"} in dep_rows
        repo.close()

    def test_dag02_cycles_are_rejected_before_persistence(self, tmp_path):
        repo = open_repo(tmp_path)
        with pytest.raises(ObjectiveContractError) as excinfo:
            commit_plan(
                repo,
                [
                    make_contract(objective_id="obj-x", dependencies=("obj-y",)),
                    make_contract(objective_id="obj-y", dependencies=("obj-x",)),
                ],
            )
        assert "cycle" in str(excinfo.value).lower()
        assert repo.list_plans("eng-1") == []
        assert repo.list_objectives("eng-1") == []
        # Unknown dependency reference is also rejected.
        with pytest.raises(ObjectiveContractError):
            commit_plan(
                repo,
                [make_contract(objective_id="obj-z", dependencies=("missing",))],
            )
        repo.close()

    def test_dag01_dag_validation_reports_ready_frontier(self, tmp_path):
        repo = open_repo(tmp_path)
        plan_service = InvestigationPlanService(repo)
        result = plan_service.validate_plan(
            "eng-1",
            [
                make_contract(objective_id="obj-root"),
                make_contract(objective_id="obj-child", dependencies=("obj-root",)),
                make_contract(
                    objective_id="obj-fact",
                    prerequisites={"all": [{"type": "fact", "key": "scope_known"}]},
                ),
            ],
            policy_validator=lambda obj: [] if obj.policy_requirements.get("allowed", True) else ["denied"],
        )
        assert result.valid
        assert "obj-root" in result.ready_frontier
        assert "obj-child" not in result.ready_frontier
        assert "obj-fact" not in result.ready_frontier
        repo.close()


class TestSchedulingAndDependencies:
    def test_dag03_blocked_objectives_cannot_be_claimed(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(objective_id="obj-first", priority=0.1),
                make_contract(
                    objective_id="obj-second",
                    priority=1.0,
                    dependencies=("obj-first",),
                ),
            ],
        )
        scheduler = make_scheduler(repo)
        first_claim = scheduler.claim_next("agent-a")
        assert first_claim is not None
        assert first_claim["objective_id"] == "obj-first"
        # The dependent objective is high priority but blocked and cannot be claimed.
        second_claim = scheduler.claim_next("agent-b")
        assert second_claim is None
        frontier = scheduler.ready_frontier()
        blocked = next(e for e in frontier if e["objective_id"] == "obj-second")
        assert blocked["eligible"] is False
        assert any("dependency_incomplete" in item for item in blocked["blockers"])
        # Complete the predecessor, then the dependent becomes claimable.
        repo.release_objective_claim(
            "eng-1", "obj-first", claim_token=first_claim["claim_token"]
        )
        complete_objective(repo, objective_id="obj-first")
        claimed_second = scheduler.claim_next("agent-b")
        assert claimed_second is not None
        assert claimed_second["objective_id"] == "obj-second"
        repo.close()

    def test_dag04_independent_objectives_claimed_concurrently(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(
                    objective_id="obj-auth",
                    required_capabilities=("authentication_mapping",),
                    priority=0.7,
                ),
                make_contract(
                    objective_id="obj-inventory",
                    required_capabilities=("endpoint_inventory",),
                    priority=0.6,
                ),
            ],
        )
        scheduler = make_scheduler(
            repo,
            capabilities_by_agent={
                "agent-auth": {"authentication_mapping"},
                "agent-inv": {"endpoint_inventory"},
            },
            max_concurrent_per_engagement=2,
            max_concurrent_per_agent=1,
        )
        claims = []
        errors = []

        def worker(agent):
            try:
                claims.append(scheduler.claim_next(agent))
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("agent-auth",)),
            threading.Thread(target=worker, args=("agent-inv",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        assert not errors
        assert len([c for c in claims if c is not None]) == 2
        assert len(scheduler._active_claims(scheduler._now_iso())) == 2
        repo.close()

    def test_dag05_prerequisite_groups_all_any_and_conditional(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(
                    objective_id="obj-any",
                    prerequisites={
                        "any": [
                            {"type": "condition", "key": "authenticated_session"},
                            {"type": "condition", "key": "anonymous_route_authorized"},
                        ]
                    },
                ),
                make_contract(
                    objective_id="obj-all",
                    prerequisites={
                        "all": [
                            {"type": "fact", "key": "runtime_identity"},
                            {"type": "capability", "capability": "permission_observation"},
                        ]
                    },
                ),
                make_contract(
                    objective_id="obj-conditional",
                    prerequisites={
                        "if": {"type": "condition", "key": "auth_required"},
                        "then": {"type": "condition", "key": "authenticated_session"},
                        "else": {"type": "condition", "key": "anonymous_route_authorized"},
                    },
                ),
            ],
        )
        scheduler = make_scheduler(
            repo,
            capabilities_by_agent={"agent-a": {"*"}},
        )
        promoted = scheduler.promote_ready(
            prerequisite_context={
                "conditions": ["anonymous_route_authorized"],
                "facts": ["runtime_identity"],
                "capabilities": ["permission_observation"],
            }
        )
        assert set(promoted["ready"]) == {"obj-any", "obj-all", "obj-conditional"}
        assert repo.get_objective("eng-1", "obj-any")["status"] == "READY"
        repo.close()

    def test_dag06_capability_matching_selects_eligible_agents(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(
                    objective_id="obj-db",
                    required_capabilities=("database_permission_observation",),
                )
            ],
        )
        scheduler = make_scheduler(
            repo,
            capabilities_by_agent={
                "agent-web": {"endpoint_inventory"},
                "agent-db": {"database_permission_observation"},
            },
        )
        assert scheduler.claim_next("agent-web") is None
        frontier = scheduler.ready_frontier()
        assert frontier[0]["eligible"] is True
        assert frontier[0]["candidate_agents"] == ["agent-db"]
        claimed = scheduler.claim_next("agent-db")
        assert claimed is not None
        assert claimed["assigned_agent_id"] == "agent-db"
        repo.close()

    def test_dag07_policy_is_revalidated_at_dispatch(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(repo, [make_contract(objective_id="obj-policy")])
        state = {"calls": 0, "allow": True, "reason": "allowed initially"}

        def policy_gate(objective, targets):
            state["calls"] += 1
            # First call is the frontier pre-check; later calls are the
            # dispatch-time revalidation immediately before claiming.
            if state["calls"] == 1:
                return True, "frontier allowed"
            return state["allow"], state["reason"]

        scheduler = make_scheduler(repo, policy_gate=policy_gate)
        assert scheduler.promote_ready()["ready"] == ["obj-policy"]
        assert repo.get_objective("eng-1", "obj-policy")["status"] == "READY"
        state["allow"] = False
        state["reason"] = "testing window closed"
        assert scheduler.claim_next("agent-a") is None
        assert repo.get_objective("eng-1", "obj-policy")["status"] == "READY"
        assert state["calls"] >= 2
        denied_decision = repo.list_decisions("eng-1")[0]
        assert denied_decision["trigger_event"] == "dispatch_policy_denied"
        assert denied_decision["policy_decisions"][0]["allowed"] is False
        state["allow"] = True
        state["reason"] = "window reopened"
        claimed = scheduler.claim_next("agent-a")
        assert claimed is not None
        repo.close()

    def test_dag07_scope_denial_blocks_dispatch(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(
                    objective_id="obj-scope",
                    target_refs=("https://outside.example.test",),
                    policy_requirements={"targets": ["https://outside.example.test"]},
                )
            ],
        )
        scheduler = make_scheduler(
            repo,
            scope_check=lambda target: "outside" not in target,
        )
        assert scheduler.claim_next("agent-a") is None
        frontier = scheduler.ready_frontier()
        assert frontier[0]["policy_eligible"] is False
        assert any("scope" in item for item in frontier[0]["blockers"])
        repo.close()

    def test_dag08_shared_rate_budget_respected(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(
            repo,
            [
                make_contract(objective_id=f"obj-{i}", priority=0.9 - i * 0.1)
                for i in range(3)
            ],
        )
        budget = RateBudget(max_actions=2, window_seconds=60)
        scheduler_one = make_scheduler(repo, rate_budget=budget, clock=lambda: 1000.0)
        scheduler_two = make_scheduler(repo, rate_budget=budget, clock=lambda: 1000.0)
        first = scheduler_one.claim_next("agent-a")
        second = scheduler_two.claim_next("agent-b")
        third = scheduler_one.claim_next("agent-a")
        assert first is not None and second is not None
        assert third is None
        assert budget.try_consume("engagement:eng-1", 1000.0) is False
        assert budget.blocked_count >= 1
        assert budget.remaining("engagement:eng-1", 1000.0) == 0
        # After the window passes, budget recovers.
        assert budget.remaining("engagement:eng-1", 1061.0) == 2
        repo.close()

    def test_dag09_replanning_preserves_completed_verified_work(self, tmp_path):
        repo = open_repo(tmp_path)
        plan_service = InvestigationPlanService(repo)
        commit_plan(
            repo,
            [
                make_contract(objective_id="obj-done", priority=0.9),
                make_contract(objective_id="obj-obsolete", priority=0.5),
            ],
        )
        scheduler = make_scheduler(repo)
        # Complete obj-done with verified evidence.
        first = scheduler.claim_next("agent-a")
        assert first["objective_id"] == "obj-done"
        # Put it through AWAITING_VERIFICATION using the helper's flow.
        service = ObjectiveContractService(repo)
        # The helper expects READY; move back to READY is not allowed from ASSIGNED
        # unless released, so release then complete via helper path.
        row = repo.get_objective("eng-1", "obj-done")
        row = service.transition("eng-1", "obj-done", "RUNNING", expected_version=row["version"])
        attempt = service.record_attempt(
            "eng-1", "obj-done", agent_id="agent-a", result_classification="completed"
        )
        service.record_evidence(
            "eng-1",
            objective_id="obj-done",
            attempt_id=attempt["attempt_id"],
            evidence_id="ev-done",
            evidence_type="http_observation",
            verification_status="verified",
            provenance={
                "verifier_id": "verifier-1",
                "contract_id": "contract-1",
                "proof_status": "reproduced",
            },
        )
        row = service.transition(
            "eng-1", "obj-done", "AWAITING_VERIFICATION", expected_version=row["version"]
        )
        result = service.verify_completion("eng-1", "obj-done")
        assert result["satisfied"] is True
        completed_before = repo.get_objective("eng-1", "obj-done")
        assert completed_before["status"] == "COMPLETED"
        revisions = plan_service.replan(
            "eng-1",
            trigger_event="evidence_changed",
            reason="replace obsolete objective",
            new_objectives=[make_contract(objective_id="obj-new")],
            supersede_objective_ids=["obj-obsolete"],
        )
        assert revisions["plan"]["parent_plan_id"] is not None
        assert "obj-done" in revisions["plan"]["retained_completed"]
        completed_after = repo.get_objective("eng-1", "obj-done")
        assert completed_after["status"] == "COMPLETED"
        assert completed_after["version"] == completed_before["version"]
        obsolete_after = repo.get_objective("eng-1", "obj-obsolete")
        assert obsolete_after["status"] == "SUPERSEDED"
        assert repo.get_objective("eng-1", "obj-new")["status"] == "PROPOSED"
        # A completed objective cannot be superseded.
        with pytest.raises(ObjectiveContractError):
            plan_service.replan(
                "eng-1",
                trigger_event="bad",
                reason="must not supersede completed",
                supersede_objective_ids=["obj-done"],
            )
        repo.close()


class TestFencingRecoveryAndRestart:
    def test_dag10_stale_worker_cannot_commit_after_takeover(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(repo, [make_contract(objective_id="obj-fence")])
        now = [1000.0]
        scheduler = make_scheduler(
            repo, clock=lambda: now[0], lease_seconds=30
        )
        claim_a = scheduler.claim_next("agent-a")
        assert claim_a is not None and claim_a["claim_token"]
        token_a = claim_a["claim_token"]
        # Before expiry, another worker cannot take over.
        assert scheduler.claim_next("agent-b") is None
        # Advance past the lease; agent-b takes over.
        now[0] = 1040.0
        claim_b = scheduler.claim_next("agent-b")
        assert claim_b is not None
        assert claim_b["assigned_agent_id"] == "agent-b"
        token_b = claim_b["claim_token"]
        assert token_b != token_a
        # Stale worker heartbeat and completion are refused.
        with pytest.raises(ClaimLostError):
            repo.heartbeat_objective(
                "eng-1", "obj-fence", claim_token=token_a, now=now[0]
            )
        service = ObjectiveContractService(repo, clock=lambda: now[0])
        with pytest.raises(ClaimLostError):
            repo.update_claimed_objective(
                "eng-1",
                "obj-fence",
                claim_token=token_a,
                new_status=ObjectiveStatus.AWAITING_VERIFICATION,
                now=now[0],
            )
        # Current owner can heartbeat and finish.
        beat = repo.heartbeat_objective(
            "eng-1", "obj-fence", claim_token=token_b, now=now[0]
        )
        assert beat["lease_expires_at"] > beat["last_heartbeat_at"]
        changed = repo.update_claimed_objective(
            "eng-1",
            "obj-fence",
            claim_token=token_b,
            new_status=ObjectiveStatus.AWAITING_VERIFICATION,
            now=now[0],
        )
        assert changed["status"] == "AWAITING_VERIFICATION"
        assert changed["claim_token"] is None
        repo.close()

    def test_dag11_restart_restores_plan_and_active_work(self, tmp_path):
        repo = open_repo(tmp_path)
        commit_plan(repo, [make_contract(objective_id="obj-active")])
        scheduler = make_scheduler(repo, clock=lambda: 2000.0)
        claimed = scheduler.claim_next("agent-a")
        assert claimed is not None
        token = claimed["claim_token"]
        assert claimed["status"] == "ASSIGNED"
        repo.close()

        restarted = InvestigationRepository(db_path=str(tmp_path / "investigation.db"))
        assert restarted.latest_plan("eng-1")["plan_id"] == "plan-1"
        row = restarted.get_objective("eng-1", "obj-active")
        assert row["status"] == "ASSIGNED"
        assert row["claim_token"] == token
        assert row["assigned_agent_id"] == "agent-a"
        # A fresh scheduler does not double-claim live work.
        scheduler_after = make_scheduler(restarted, clock=lambda: 2010.0)
        assert scheduler_after.claim_next("agent-b") is None
        # The restored claim can still be heartbeated.
        beat = restarted.heartbeat_objective(
            "eng-1", "obj-active", claim_token=token, now=2010.0
        )
        assert beat["status"] == "ASSIGNED"
        restarted.close()

    def test_dag12_retries_preserve_previous_attempts(self, tmp_path):
        repo = open_repo(tmp_path)
        service = ObjectiveContractService(repo)
        commit_plan(repo, [make_contract(objective_id="obj-r")])
        row = claim_ready(repo, "obj-r")
        service.transition("eng-1", "obj-r", "RUNNING", expected_version=row["version"])
        first = service.record_attempt(
            "eng-1",
            "obj-r",
            agent_id="agent-a",
            result_classification="failed",
            errors=("boom",),
            recovery_action="retry",
        )
        row = repo.get_objective("eng-1", "obj-r")
        row = service.transition(
            "eng-1", "obj-r", "FAILED", expected_version=row["version"], reason="boom"
        )
        service.transition(
            "eng-1",
            "obj-r",
            "READY",
            expected_version=row["version"],
            recovery_decision=True,
            retry_allowed=True,
        )
        claimed = make_scheduler(repo).claim_next("agent-b")
        assert claimed is not None
        row = service.transition(
            "eng-1", "obj-r", "RUNNING", expected_version=claimed["version"]
        )
        second = service.record_attempt(
            "eng-1",
            "obj-r",
            agent_id="agent-b",
            result_classification="completed",
        )
        attempts = repo.list_attempts("eng-1", "obj-r")
        assert len(attempts) == 2
        assert attempts[0]["attempt_id"] == first["attempt_id"]
        assert attempts[1]["attempt_id"] == second["attempt_id"]
        assert attempts[0]["result_classification"] == "failed"
        assert repo.get_objective("eng-1", "obj-r")["attempt_count"] == 2
        repo.close()


def test_scope_denial_covers_target_refs_even_when_policy_targets_exist(tmp_path):
    repo = open_repo(tmp_path)
    commit_plan(
        repo,
        [
            make_contract(
                objective_id="obj-scope-union",
                target_refs=("https://outside.example.test",),
                policy_requirements={"targets": ["https://inside.example.test"]},
            )
        ],
    )
    scheduler = make_scheduler(
        repo, scope_check=lambda target: "outside" not in target
    )
    assert scheduler.claim_next("agent-a") is None
    frontier = scheduler.ready_frontier()
    assert frontier[0]["policy_eligible"] is False
    assert any("scope" in item for item in frontier[0]["blockers"])
    repo.close()


def test_ready_frontier_considers_all_capable_agents_for_concurrency(tmp_path):
    repo = open_repo(tmp_path)
    commit_plan(
        repo,
        [
            make_contract(
                objective_id="obj-first",
                required_capabilities=("shared",),
                priority=1.0,
            ),
            make_contract(
                objective_id="obj-second",
                required_capabilities=("shared",),
                priority=0.5,
            ),
        ],
    )
    scheduler = make_scheduler(
        repo,
        capabilities_by_agent={
            "agent-a": {"shared"},
            "agent-b": {"shared"},
        },
        max_concurrent_per_engagement=2,
        max_concurrent_per_agent=1,
    )
    first = scheduler.claim_next("agent-a")
    assert first is not None and first["objective_id"] == "obj-first"
    frontier = scheduler.ready_frontier()
    entry = next(e for e in frontier if e["objective_id"] == "obj-second")
    assert entry["eligible"] is True
    second = scheduler.claim_next("agent-b")
    assert second is not None and second["objective_id"] == "obj-second"
    assert second["assigned_agent_id"] == "agent-b"
    repo.close()


def test_policy_gate_unsupported_truthy_result_is_denied(tmp_path):
    repo = open_repo(tmp_path)
    commit_plan(repo, [make_contract(objective_id="obj-gate-object")])
    scheduler = make_scheduler(repo, policy_gate=lambda objective, targets: object())
    assert scheduler.claim_next("agent-a") is None
    frontier = scheduler.ready_frontier()
    assert frontier[0]["policy_eligible"] is False
    assert "unsupported" in frontier[0]["policy_reason"]
    repo.close()
