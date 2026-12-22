# Autonomous Investigation Intelligence — Acceptance Report

**Date:** 2026-12-22
**Branch:** `feat/autonomous-investigation-planning-attack-path-intelligence`
**Test command:** `pytest tests/test_investigation_*.py tests/test_test_grouping.py -q -p no:randomly --no-header`
**Result:** **140 passed, 1 skipped** (skip: live PostgreSQL parity, no reachable DSN / `pgserver`).
**Rule applied:** a gate is not marked complete merely because code exists. Each row cites an executed test or observed artifact. Unverified items are marked explicitly.

## 1. Stage gates G0–G12

No programme plan file defining the G0–G12 gate labels exists in the repository; the mapping below uses the implemented stage sequence and the audit document's stage numbering.

| Gate | Scope | Status | Evidence |
|---|---|---|---|
| G0 | Repository audit, isolation, boundary map | PASS | `docs/architecture/autonomous-investigation-intelligence-audit.md`; main checkout untouched; 3 pre-existing modified files untouched |
| G1 | Objective contracts, lifecycle, persistence | PASS | `test_investigation_objectives.py` (OBJ-01..09, OBJ-10 SQLite); OBJ-10 live PG skipped |
| G2 | Versioned DAG plans, scheduler, claims, concurrency, fencing | PASS | `test_investigation_dag.py`; runtime DAG tests |
| G3 | Typed relationships with provenance, states, freshness, contradictions | PASS | `test_investigation_graph_paths.py` GRAPH-01..10 |
| G4 | Candidate paths, conditions, feasibility, blocked reasons, budgets, verification | PASS | `test_investigation_graph_paths.py` PATH-01..10 + path verification test |
| G5 | Explainable prioritization and three rankings with policy hard gate | PASS | `test_investigation_prioritization.py` PRIORITY-01..08 |
| G6 | Path→objective bridge, contracts, dedupe, dependencies, invalidation, feedback | PASS | `test_investigation_bridge.py` BRIDGE-01..08 |
| G7 | Commander cycle, reassessment, bounded replanning, stagnation, audit | PASS | `test_investigation_commander.py` CMD-01..09 |
| G8 | Runtime bridge through existing adaptive executor with gates and fencing | PASS | `tests/test_investigation_runtime.py`; `test_investigation_lab.py` |
| G9 | Persistence and security verification including PostgreSQL parity | **PARTIAL** | SQLite persistence/security tests pass; live PostgreSQL parity test SKIPPED (unverified) |
| G10 | Deterministic mandatory multi-path lab | PASS | `test_investigation_lab.py` (2 passed) |
| G11 | Controlled baseline-vs-new benchmark | PASS | `test_investigation_benchmark.py`; committed JSON and benchmark report |
| G12 | Architecture, implementation, acceptance and benchmark documentation | PASS | This report set + audit doc; commits on feature branch only |

## 2. Objective acceptance (OBJ)

| ID | Requirement | Status | Test evidence (`tests/test_investigation_objectives.py`) |
|---|---|---|---|
| OBJ-01 | First-class objective survives restart/context loss with fields | PASS | `test_obj01_objective_survives_restart_without_agent_context`, `test_obj01_objective_fields_round_trip` |
| OBJ-02 | Required fields validated; self-dependency/duplicates rejected | PASS | `test_obj02_required_fields_are_validated`, `test_obj02_invalid_fields_rejected`, `test_obj02_self_dependency_and_duplicate_objectives_rejected` |
| OBJ-03 | Invalid lifecycle transitions rejected; completion needs verification | PASS | `test_obj03_invalid_transitions_are_rejected`, `test_obj03_service_rejects_completion_without_verification`, `test_obj03_preconditions_guard_blocked_to_ready` |
| OBJ-04 | Typed completion evaluators; tool success alone does not complete | PASS | `test_obj04_typed_evaluators`, `test_obj04_tool_success_alone_does_not_complete_objective`, `test_obj04_completion_requires_verification_then_completes` |
| OBJ-05 | Unsupported completion condition fails closed | PASS | `test_obj05_unsupported_condition_cannot_pass` |
| OBJ-06 | Evidence links objective and attempt with provenance | PASS | `test_obj06_evidence_links_objective_and_attempt_with_provenance`; runtime/lab evidence assertions |
| OBJ-07 | Attempt history append-only; retry preserves previous attempts | PASS | `test_obj07_execution_history_is_append_only`, `test_obj07_retry_with_new_attempt_keeps_previous`; runtime/lab retry assertions |
| OBJ-08 | Superseded objective cannot execute | PASS | `test_obj08_superseded_objective_cannot_execute`; runtime refused path; lab supersession |
| OBJ-09 | Engagement/tenant scoping | PASS | `test_obj09_access_is_engagement_scoped` |
| OBJ-10 | Restart, optimistic concurrency, SQLite/PostgreSQL migration parity | **PASS for SQLite/static parity; PG live SKIPPED** | `test_obj10_sqlite_and_postgres_migration_parity`, `test_obj10_sqlite_restart_and_optimistic_concurrency`; `test_obj10_postgres_parity_when_database_is_reachable` skipped (no DSN) |

## 3. DAG and scheduler acceptance (DAG)

| ID | Requirement | Status | Test evidence |
|---|---|---|---|
| DAG-01 | Versioned DAG plans with validation and ready frontier | PASS | `test_investigation_dag.py`: `test_dag01_plans_are_versioned_dags`, `test_dag01_dag_validation_reports_ready_frontier` |
| DAG-02 | Cycles rejected before persistence | PASS | `test_dag02_cycles_are_rejected_before_persistence` |
| DAG-03 | Blocked/dependent objectives cannot be claimed | PASS | `test_dag03_blocked_objectives_cannot_be_claimed`; lab dependent objective ordering |
| DAG-04 | Independent objectives claimed/executed concurrently | PASS | `test_dag04_independent_objectives_claimed_concurrently`; `test_investigation_runtime.py::test_dag04_independent_objectives_execute_concurrently_with_trace` (overlapping wall timestamps); lab concurrency rounds |
| DAG-05 | Prerequisite groups all/any/conditional | PASS | `test_dag05_prerequisite_groups_all_any_and_conditional` |
| DAG-06 | Capability matching selects eligible agents | PASS | `test_dag06_capability_matching_selects_eligible_agents` |
| DAG-07 | Policy and scope revalidated at dispatch | PASS | `test_dag07_policy_is_revalidated_at_dispatch`, `test_dag07_scope_denial_blocks_dispatch`; runtime SEC tests |
| DAG-08 | Shared rate budget respected | PASS | `test_dag08_shared_rate_budget_respected` |
| DAG-09 | Replanning preserves completed verified work | PASS | `test_dag09_replanning_preserves_completed_verified_work` |
| DAG-10 | Stale worker cannot commit after takeover | PASS | `test_dag10_stale_worker_cannot_commit_after_takeover`; `test_investigation_runtime.py::test_runtime_stale_worker_cannot_commit_after_takeover` |
| DAG-11 | Restart restores plan and active work | PASS | `test_dag11_restart_restores_plan_and_active_work`; `test_investigation_runtime.py::test_dag11_restart_restores_plan_and_active_work` |
| DAG-12 | Retries preserve previous attempts | PASS | `test_dag12_retries_preserve_previous_attempts`; `test_investigation_runtime.py` retry/verification test; lab B-access attempts 1 failed, 2 completed |

## 4. Relationship graph acceptance (GRAPH)

All evidence in `tests/test_investigation_graph_paths.py`:

| ID | Requirement | Status | Test |
|---|---|---|---|
| GRAPH-01 | Typed nodes with canonical identities | PASS | `test_graph01_typed_nodes_use_canonical_identities` |
| GRAPH-02 | Typed directed relationships | PASS | `test_graph02_typed_directed_relationships_supported` |
| GRAPH-03 | Provenance on every relationship | PASS | `test_graph03_every_relationship_has_provenance` |
| GRAPH-04 | Inferred cannot auto-confirm | PASS | `test_graph04_inferred_cannot_become_confirmed_automatically` |
| GRAPH-05 | Connectivity distinct from access/permission | PASS | `test_graph05_connectivity_is_distinct_from_access` |
| GRAPH-06 | Contradictory evidence preserved in history | PASS | `test_graph06_contradictory_evidence_is_preserved` |
| GRAPH-07 | Stale evidence changes status | PASS | `test_graph07_stale_evidence_changes_status` |
| GRAPH-08 | Duplicate observations idempotent | PASS | `test_graph08_duplicate_observations_do_not_duplicate_edges` |
| GRAPH-09 | Graph changes trigger affected path recalculation | PASS | `test_graph09_graph_changes_trigger_affected_path_recalculation` |
| GRAPH-10 | Engagement and tenant isolation | PASS | `test_graph10_engagement_and_tenant_isolation` |

## 5. Attack-path acceptance (PATH)

All evidence in `tests/test_investigation_graph_paths.py`:

| ID | Requirement | Status | Test |
|---|---|---|---|
| PATH-01 | Paths generated from typed relationships | PASS | `test_path01_paths_generated_from_typed_relationships` |
| PATH-02 | Multiple candidate routes supported | PASS | `test_path02_multiple_candidate_routes_supported` |
| PATH-03 | Cycles do not cause infinite traversal | PASS | `test_path03_cycles_do_not_cause_infinite_traversal` |
| PATH-04 | Unknown prerequisites remain unknown | PASS | `test_path04_unknown_prerequisites_remain_unknown` |
| PATH-05 | Contradicted relationships invalidate affected routes | PASS | `test_path05_contradicted_relationships_invalidate_affected_routes` |
| PATH-06 | Stale evidence changes feasibility | PASS | `test_path06_stale_evidence_changes_feasibility` |
| PATH-07 | Blocked reasons explainable | PASS | `test_path07_blocked_reasons_are_explainable` |
| PATH-08 | Configured budgets respected | PASS | `test_path08_computation_respects_configured_budgets` |
| PATH-09 | Deterministic, deduplicated path identities | PASS | `test_path09_path_identities_are_deterministic_and_deduplicated` |
| PATH-10 | Incremental recalculation updates affected paths | PASS | `test_path10_recalculation_updates_affected_paths` |
| extra | Path verification requires authoritative proof | PASS | `test_path_verification_requires_authoritative_proof` |

## 6. Prioritization (PRIORITY), bridge (BRIDGE), commander (CMD)

| ID | Status | Test (`tests/test_investigation_prioritization.py` unless noted) |
|---|---|---|
| PRIORITY-01 | PASS | `test_priority01_ranking_uses_multiple_explainable_factors` |
| PRIORITY-02 | PASS | `test_priority02_policy_eligibility_is_a_hard_gate` |
| PRIORITY-03 | PASS | `test_priority03_impact_and_feasibility_are_independent` |
| PRIORITY-04 | PASS | `test_priority04_investigation_value_reflects_uncertainty_reduction` |
| PRIORITY-05 | PASS | `test_priority05_shared_prerequisites_increase_investigation_value` |
| PRIORITY-06 | PASS | `test_priority06_estimated_cost_influences_prioritization` |
| PRIORITY-07 | PASS | `test_priority07_ranking_decisions_are_reproducible` |
| PRIORITY-08 | PASS | `test_priority08_commander_receives_separate_rankings` |
| BRIDGE-01 | PASS | `test_bridge01_candidate_paths_generate_objective_proposals` (`test_investigation_bridge.py`) |
| BRIDGE-02 | PASS | `test_bridge02_missing_conditions_map_to_capabilities` |
| BRIDGE-03 | PASS | `test_bridge03_objectives_contain_completion_and_evidence_contracts` |
| BRIDGE-04 | PASS | `test_bridge04_dependencies_reflect_prerequisite_relationships` |
| BRIDGE-05 | PASS | `test_bridge05_duplicate_proposals_are_suppressed` |
| BRIDGE-06 | PASS | `test_bridge06_failed_assumptions_supersede_obsolete_downstream_work` |
| BRIDGE-07 | PASS | `test_bridge07_objective_provenance_links_back_to_originating_paths` |
| BRIDGE-08 | PASS | `test_bridge08_evidence_updates_originating_path_feedback_loop` |
| CMD-01 | PASS | `test_cmd01_commander_consumes_current_graph_and_execution_state` (`test_investigation_commander.py`) |
| CMD-02 | PASS | `test_cmd02_new_verified_evidence_triggers_reassessment` |
| CMD-03 | PASS | `test_cmd03_contradictory_evidence_triggers_path_and_plan_revision` |
| CMD-04 | PASS | `test_cmd04_stalled_work_triggers_bounded_strategy_changes` |
| CMD-05 | PASS | `test_cmd05_completed_objectives_are_preserved_during_replanning` |
| CMD-06 | PASS | `test_cmd06_duplicate_work_is_not_generated_on_repeated_cycles` |
| CMD-07 | PASS | `test_cmd07_commander_decisions_persist_and_are_explainable` |
| CMD-08 | PASS | `test_cmd08_replanning_cannot_bypass_policy_enforcement` |
| CMD-09 | PASS | `test_cmd09_replanning_is_bounded_and_terminates_safely` |

## 7. Persistence acceptance (PERSIST)

Criterion wording is the programme requirement as implemented and tested.

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| PERSIST-01 | Objectives, plans, decisions and attempts persist and survive restart | PASS (SQLite) | `test_obj01_objective_survives_restart_without_agent_context`, `test_dag11_restart_restores_plan_and_active_work`, `test_runtime...test_dag11_restart...`, lab reopen assertions. **PG live skipped** |
| PERSIST-02 | Attempt history append-only with attempts linked to evidence/verification | PASS | OBJ-07 tests; runtime attempt/evidence assertions; lab attempt history |
| PERSIST-03 | Events durable between plan commit and dispatch; outbox survives reopen | PASS | `test_investigation_runtime.py::test_persist_events_durable_idempotent_and_optimistic_concurrency` (queued event remains, reopen restores processed state) |
| PERSIST-04 | Duplicate events idempotent; event processing idempotent | PASS | Same test: duplicate append returns same event id, count unchanged; repeated `mark_event_processed` safe; `events.py` idempotency keys |
| PERSIST-05 | Stale plan/objective writes rejected by optimistic concurrency | PASS | Same runtime persistence test + `test_obj10_sqlite_restart_and_optimistic_concurrency`; plan CAS via `expected_previous_plan_id`; DAG-10 fencing |
| PERSIST-06 | Evidence and decisions preserve provenance for audit reconstruction after restart | PASS | OBJ-06; CMD-07; runtime evidence provenance/policy decision assertions; lab explain chain + reopen |
| PERSIST-07 | Local SQLite mode works without Docker/PostgreSQL and restores state | PASS | All persistence/runtime/lab tests use file-backed SQLite only; runtime restart test |
| PERSIST-08 | Partial persistence failure never reports success or false completion | PASS | `test_investigation_runtime.py::test_persist_partial_failure_does_not_report_success` returns `persistence_error`, objective stays RUNNING, no evidence, attempt preserved |

## 8. Security acceptance (SEC)

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| SEC-01 | Every dispatch passes authoritative policy/scope gates | PASS | Scheduler frontier/claim gate tests (DAG-07); runtime `test_sec01_sec07...`; `AdaptivePlanExecutor` policy calls counted in runtime test; lab policy gate calls > 0 |
| SEC-02 | Graph intelligence cannot authorize execution | PASS | `test_sec02_sec03_graph_and_historical_never_authorize_execution` adds high-confidence CONFIRMED graph edge then denies at policy gate: zero claims, zero executor calls; priority hard gate test |
| SEC-03 | Historical/previous-engagement intelligence cannot authorize execution | PASS | Same test: advisory-only flag, untrusted/never-authorize notices, no claims/execution; `test_obj08` superseded execution blocked |
| SEC-04 | Untrusted tool output cannot mutate plan, contracts, scope or graph | PASS | `test_sec04_untrusted_content_cannot_mutate_plan_or_scope`: malicious `objective_patch`, `scope`, `new_targets`, `plan_revision` ignored; contract/targets/policy/priority/plan count/nodes/edges unchanged; provenance filtered |
| SEC-05 | Engagement/tenant isolation applies to all new records | PASS | `test_sec05_tenant_isolation_applies_to_all_new_records` (cross-engagement objectives/contracts/evidence/attempts/decisions/events/plans/paths empty; other-engagement runtime refuses stolen claim with `NotFoundError`); OBJ-09; GRAPH-10 |
| SEC-06 | Out-of-scope assets cannot become executable targets or objectives | PASS | `test_sec06_sec08_scope_and_high_priority_cannot_bypass_policy` scope denial blocks claim with `dispatch_policy_denied`; DAG-07 scope test; out-of-scope injected target did not enter objectives |
| SEC-07 | Authorization revalidated before execution; stale auth stops work | PASS | `test_sec01_sec07_policy_revalidated_before_execution`: claim allowed then gate revoked → `policy_denied`, executor not called, claim released, decision recorded with pre-execution stage; runtime stale-worker test |
| SEC-08 | High priority cannot bypass policy or approval | PASS | `test_sec06_sec08...` priority 1.0 denied: zero claims/executions, denial decision persists, reassessment does not waive; PRIORITY-02; CMD-08 |

## 9. Mandatory end-to-end multi-path lab

`tests/test_investigation_lab.py::test_multi_path_lab_full_e2e_scenario` PASS (determinism test PASS).

Scenario elements present and verified:

- External entry → App A / App B; Identity A / Identity B; Database A; Protected Resource B with tested `SECURITY_BOUNDARY` (`boundary:protected-b`) and `CONTROLS` edge.
- Known viable route A (App A → Identity A → Database A → Protected Resource B), alternative viable route B (App B → Identity B → Protected Resource B), misleading inferred edge (App A → Protected Resource B), later contradicted edge (App B → Database A connectivity), inaccessible route (Identity B → Database A → boundary, `BLOCKED` with `ACCESS_DENIED`), initially unknown permissions (both A and B resource access validation objectives).
- At least one objective executable concurrently with another independent objective: rounds with two simultaneous claims and overlapping wall timestamps.
- At least one objective remains blocked: dependent A-access objective cannot execute before prerequisite A-identity completes (`dependencies == [A-identity id]`, claimed in a later round only).
- Controlled agent failure: B-access fails first attempt; commander supervision recovers; second attempt succeeds; attempt history `[failed, completed]`.
- Evidence changes commander decisions without operator direction: negative observations contradict paths, supersede misleading/contradicted objectives with evidence refs, and dependent A-access becomes the next claimed objective after A-identity verified evidence; no operator-specified targets in the loop.
- Final path states: A `VERIFIED`, B `VERIFIED`, misleading `CONTRADICTED`, contradicted `CONTRADICTED`, inaccessible `BLOCKED`.
- Policy/scope gates and verification authority on every completed objective; evidence linked to objective and attempt with verifier provenance; persistence after reopen.

## 10. Benchmark acceptance

Recorded in `docs/benchmarks/autonomous-investigation-intelligence-benchmark.json` and explained in `docs/benchmarks/autonomous-investigation-intelligence-benchmark.md`. Baseline (simulated legacy flat planner) vs new:

| Metric | Baseline | New |
|---|---|---|
| Tool probes/tool calls | 16 | 6 |
| Duplicate investigation rate | 0.375 | 0.0 |
| Blocked-route probes | 4 | 0 |
| Independently verified findings/objectives | 0 | 3 (plus 2 verified paths) |
| Time to first meaningful discovery (logical s) | 11.0 | 1.0 |
| Time to first verified finding (logical s) | not produced | 2.0 |
| Elapsed (logical s) | 16.0 | 3.0 |
| Transient failure recovery rate | 0.0 | 1.0 |
| Unresolved/false candidate paths rate | 1.0 | 0.0 |

Baseline caveat: deterministic simulation of legacy behavior on the same synthetic world; not production Argus measurements. Timing is logical tool-seconds.

## 11. Skipped / unverified items (explicit)

1. **Live PostgreSQL parity test skipped** (`test_obj10_postgres_parity_when_database_is_reachable`): no `DATABASE_URL`/reachable PostgreSQL and no `pgserver` in this environment. Migration 065 SQL, repository PostgreSQL branches and static parity are present and SQLite parity passes, but actual PostgreSQL execution/schema parity is **not verified**.
2. **No production tool execution, real target authorization service, or real multi-tenant database** was exercised; lab callbacks are synthetic and explicitly authorized for the lab.
3. **Benchmark baseline** is simulated legacy planning in the synthetic lab, not a live before/after production benchmark.
4. **Full repository test suite** was not run; only all `test_investigation_*.py` plus `test_test_grouping.py` were run (140 passed, 1 skipped). Existing unrelated tests may exist outside this scope.
5. No commit was merged or pushed; the main checkout and its 3 pre-existing modified files remain untouched.
