# Argus Shared-State Coordination — Acceptance Matrix

**Branch:** `feat/argus-shared-state-coordination`
**Worktree:** `.worktrees/argus-shared-state-coordination`
**Base SHA:** `deb7fa31f6404aabfc1d7e345826e5f274ef3499`

## Command aliases (exact commands executed)

| Alias | Command (run from `argus-workers/`) | Exact result |
| --- | --- | --- |
| **C1** | `/Users/mac/Documents/Argus-/argus-workers/venv/bin/python -m pytest tests/test_coordination_*.py -q` | **188 passed in 46.91s** |
| **C2** | `/Users/mac/Documents/Argus-/argus-workers/venv/bin/python -m pytest tests/test_coordination_postgres.py -q` | **9 passed** (ephemeral `pgserver` cluster) |
| **C3** | `/Users/mac/Documents/Argus-/argus-workers/.venv/bin/ruff check coordination tests/test_coordination_*.py tests/coordination_support.py` | **All checks passed!** |
| **C4** | `/Users/mac/Documents/Argus-/argus-workers/venv/bin/python scripts/check_graph_import_boundary.py` | **C-18 import boundary OK** |
| **C5** | `... pytest tests/test_graph_claims.py tests/test_sqlite_backend.py tests/test_migration.py tests/test_migration_bootstrap.py tests/test_test_grouping.py tests/test_incremental_intelligence_persistence.py tests/test_spec_verification_provenance.py tests/test_spec_tenant_isolation.py tests/test_llms_txt.py tests/test_cli_compliance.py tests/test_cli.py -q` | **249 passed in 42.65s** |
| **C6** | `... pytest tests/test_control_plane.py tests/test_todo_stage_gate.py -q` | **32 passed, 32 skipped** (`DATABASE_URL not reachable`) |
| **C7** | `... pytest tests/test_coordination_simulation.py -q` | **2 passed** |
| **C8** | `... pytest tests/test_cli_compliance.py tests/test_cli.py -q` | **94 passed** (includes `coordination` subcommand registry; also covered inside C5) |

Every row below was executed as part of C1 (unless C2/C7 is named) and all tests
passed. Source roots: `coordination/` = `argus-workers/coordination/`;
`migration` = `argus-workers/database/migrations/065_shared_state_coordination.sql`;
`tests/` = `argus-workers/tests/`. "Evidence" names the exact test(s) proving the
criterion; "Limitation" records anything not fully demonstrated.

---

## 1. Announce domain (`coord_announcements`, `coord_announcement_acks`)

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-ANN-01 | Agents retrieve relevant announcements | `api.read_announcements` filters by engagement + role; `store.list_announcements` — `coordination/api.py`, `store.py` | `tests/test_coordination_api.py::test_announcements_acknowledgement_roles_supersede_and_expiry`; `tests/test_coordination_store.py::test_announcements_active_expired_superseded_filtering_and_ack`; C7 stage1 | **PASS** (C1 188 passed; C7 2 passed) |
| AC-ANN-02 | No cross-tenant/engagement announcements | context-derived engagement filter on every read/write | `tests/test_coordination_api.py::test_engagement_and_tenant_isolation`; C7 stage1 `cross_engagement_records_invisible` | **PASS** |
| AC-ANN-03 | New directives visible without restart | reads query the DB each call; no cached context | `test_announcements_acknowledgement_roles_supersede_and_expiry`; C7 stage1 | **PASS** |
| AC-ANN-04 | Superseded announcements remain auditable | `superseded_by` retained; `active_only=False/include_superseded=True`; event `announcement.superseded` | `test_announcements_active_expired_superseded_filtering_and_ack`; `test_announcements_acknowledgement_roles_supersede_and_expiry` | **PASS** |
| AC-ANN-05 | Strategy cannot silently override policy | announcements are advisory data; `check_announcement` + scope check on task creation; directive to evil target still refused | `tests/test_coordination_governance.py::test_announcement_cannot_override_policy_or_alter_scope`; C7 stage11 (out-of-scope after directive) | **PASS** |
| AC-ANN-06 | Distinguish active vs historical | `active` flag computed from `superseded_by`/`expires_at`; `active_only`/`include_superseded` | `test_announcements_acknowledgement_roles_supersede_and_expiry`; store filtering test | **PASS** |

## 2. Assign domain (`coord_assignments`)

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-ASG-01 | Agent retrieves its current assignments | `api.read_assignments` (own active; commander `all_agents=True`) | `test_assignments_visibility_reallocation_release_and_audit`; `tests/test_coordination_dag.py` auto-claim tests | **PASS** |
| AC-ASG-02 | Commander allocates/reallocates responsibilities | `api.create_assignment`, `reallocate_assignment` (releases old + creates new) | `test_establish_mission_publishes_directive_objectives_assignments_and_is_idempotent`, `test_assignments_visibility_reallocation_release_and_audit` | **PASS** |
| AC-ASG-03 | Assignment ownership auditable | `assignment.created` / `assignment.released` events, `assigned_by`, `released_at` | `test_assignments_visibility_reallocation_release_and_audit`; `test_every_mutation_is_auditable_in_event_log` | **PASS** |
| AC-ASG-04 | Agent cannot impersonate another | `verify_context` re-reads registry; no identity params on API | `tests/test_coordination_api.py::test_forged_contexts_are_rejected_and_audited`, `test_mutating_api_signatures_cannot_supply_caller_identity`; `test_agent_cannot_impersonate_another_agent_or_commander` | **PASS** |
| AC-ASG-05 | Expired/released assignments cannot authorize execution | `_authorize_dispatch` requires active assignment; `store.expire_assignments`; expired/released cannot claim/create | `test_unassigned_released_and_expired_assignments_restrict_dispatch` | **PASS** (documented nuance: an already-owned live claim may renew/complete until lease expiry) |
| AC-ASG-06 | Multiple agents collaborate on objective with explicit task ownership | assignments per agent/objective; exclusive task ownership + shared notes/assistance | `test_agents_cannot_manage_or_read_other_agents_assignments`; `tests/test_coordination_worker_loop.py`; C7 stage5 | **PASS** |

## 3. Notes domain (`coord_notes`)

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-NOTE-01 | Every note has attributable author | `author_agent_id`/`author_role` from context; `provenance.source_agent` | `tests/test_coordination_notes.py::test_cross_agent_discovery_visibility_with_provenance`; C7 stage3 | **PASS** |
| AC-NOTE-02 | Every note engagement-scoped | `engagement_id` column; reads filter by context engagement | `test_engagement_and_tenant_isolation`; `test_conflicts_duplicates_stale_and_superseded_notes_preserved` | **PASS** |
| AC-NOTE-03 | Evidence refs resolve to authorized records | `EvidenceValidator.resolve` against `findings`/`verification_results`/artifacts; foreign refs rejected | `test_note_evidence_references_enforced_by_authoritative_engagement`; governance `test_unauthorized evidence` cases | **PASS** |
| AC-NOTE-04 | Agents search/retrieve relevant notes | `read_notes` (bounded, type/task filters), `search_notes` (bounded substring) | `test_task_relevant_retrieval_without_full_history_bounded_by_max_notes`; `test_read_notes_is_bounded_by_max_context_notes` | **PASS** |
| AC-NOTE-05 | New discoveries available to other agents | shared `coord_notes`; events; worker loop context | `test_cross_agent_discovery_visibility_with_provenance`; `test_agent_consumes_peer_discovery_note_and_builds_dependent_subtask`; C7 stages 3–4 | **PASS** |
| AC-NOTE-06 | Conflicting observations preserved | notes are independent rows, no overwrite | `test_conflicts_duplicates_stale_and_superseded_notes_preserved` | **PASS** |
| AC-NOTE-07 | Failed approaches shared | `note_type=FAILED_APPROACH` searchable in engagement | `tests/test_coordination_integration.py::test_failed_approach_note_recallable_in_engagement_not_cross_engagement_verified` | **PASS** |
| AC-NOTE-08 | Stale/superseded without destroying history | `superseded_by`, `stale`, `validation_state`; retained rows | `test_conflicts_duplicates_stale_and_superseded_notes_preserved`; `test_note_supersede_and_stale_history` | **PASS** |
| AC-NOTE-09 | Secrets redacted before publication | `redact_string`/`redact_value` on title/content/target/provenance; `redacted` flag | `test_note_secret_redaction_is_persisted`; `test_secret_redaction_covers_announcements_notes_blockers_and_submissions` | **PASS** |
| AC-NOTE-10 | Notes do not become verified findings | notes never write `findings`; `validation_state=unverified` | `test_publish_note_never_creates_verified_finding`; C7 stage12 | **PASS** |

## 4. Subtasks domain (`coord_tasks`, `coord_task_dependencies`)

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-SUB-01 | Tasks created by commander and authorized agents | `api.create_subtask` requires commander or active assignment | `test_agent_creates_justified_follow_up_subtasks_for_other_agents`; `test_agent_created_derived_task_with_dependency_and_traceable_origin`; C7 stage3 | **PASS** |
| AC-SUB-02 | Agents discover eligible tasks independently | `api.find_available_subtasks` + `AutonomousAgent.discover_work` | `test_independent_task_discovery_and_claim_without_commander_instruction`; `test_find_available_subtasks_respects_capabilities_leases_and_dependencies` | **PASS** |
| AC-SUB-03 | Parent-child relationships | `parent_task_id`, `depth`, `children` in details | `tests/test_coordination_dag.py::test_parent_child_nested_tree_depth_children_and_root_objectives` | **PASS** |
| AC-SUB-04 | Dependencies enforced | `coord_task_dependencies` + claim-time dependency check | `test_dependencies_block_claim_and_find_available_until_accept_unlocks` | **PASS** |
| AC-SUB-05 | Blocked tasks not claimable prematurely | initial BLOCKED status + dependency check in claim | same + `test_blocked_task_not_available` assertion in C7 stage4 | **PASS** |
| AC-SUB-06 | Exclusive ownership where required | atomic claim guard + unique live `claim_token` | `tests/test_coordination_claims.py::test_sqlite_concurrent_claim_same_task_has_exactly_one_winner`, `test_lease_expiry_no_duplicate_active_execution_and_accepts_new_owner_submission`; C2 concurrency test | **PASS** |
| AC-SUB-07 | Explicitly authorized collaborative ownership supported | `coord_tasks.collaborative` + `coord_task_participants` table; joining a live collaborative task mints a distinct fenced participant token/lease; collaborators progress/renew/release/submit; accept/cancel/recover invalidates all participant tokens; exclusive tasks remain single-owner — `coordination/store.py`, `api.py`, `schema_sqlite.py`, `migration` | `tests/test_coordination_dag.py::test_collaborative_task_allows_explicit_authorized_multiple_owners`; `tests/test_coordination_claims.py` exclusive concurrency tests; migration column test | **PASS** (C1 188 passed; collaborative join is capability/assignment-gated and audited via `task.collaborator_joined`) |
| AC-SUB-08 | Tasks survive application/orchestrator restarts | DB persistence; new store/api reads same state | `test_claim_and_lease_persist_across_store_restart`; `test_dag_state_survives_store_and_api_restart`; C7 stage10 | **PASS** |
| AC-SUB-09 | Failed tasks retried under bounded policy | `max_retries`, `attempt_count`, `recover_expired_leases`/`force_recover_task` | `tests/test_coordination_resources.py::test_max_retries_and_retry_exhaustion` | **PASS** |
| AC-SUB-10 | Cancelled tasks cannot continue | `cancel_task` clears claim, bumps fencing; claim rejects CANCELLED | `test_cancellation_blocks_claim_records_reason_and_accepted_cancel_rejected` | **PASS** |
| AC-SUB-11 | Completion conditions explicit/machine-checkable | `validate_completion_conditions` + acceptance evaluator conditions | `tests/test_coordination_acceptance.py` condition tests (always/min_evidence/deliverable/min_structured_keys/field_required/finding_linked/verification_ref_present/note_published/custom) | **PASS** |
| AC-SUB-12 | Idempotent creation | default dedupe key + `ON CONFLICT DO NOTHING` + partial unique index | `test_dedupe_creation_and_explicit_empty_dedupe_key_allows_duplicates`; C7 stage3 (3/3 duplicate probes deduped); C2 dedupe concurrency | **PASS** |

## 5. Landed domain (`coord_landed`)

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-LAND-01 | Agents submit completed work | `api.submit_landed_work` under live fenced claim | `test_incomplete_submission_rejected_with_actionable_reasons_and_history_preserved`; C7 stage6 | **PASS** |
| AC-LAND-02 | Submissions linked to task | `coord_landed.task_id`, `attempt_number`, `claim_token` | `tests/test_coordination_store.py::test_submissions_idempotency_rejection_grace_and_findings_untouched`; `test_get_task_details_returns_related_records` | **PASS** |
| AC-LAND-03 | Required deliverables checked | acceptance `required_deliverables` + `deliverable` condition | `test_required_evidence_and_required_deliverables_are_enforced`; `test_completion_condition_deliverable` | **PASS** |
| AC-LAND-04 | Evidence references validated | `validate_evidence_refs` at submission and acceptance | `test_invalid_and_foreign_evidence_refs_rejected_at_submission_and_audited` | **PASS** |
| AC-LAND-05 | Incomplete submissions rejected | acceptance reasons + task REJECTED | `test_incomplete_submission_rejected_with_actionable_reasons_and_history_preserved` | **PASS** |
| AC-LAND-06 | Accepted work auditable | `reviewer_id`, `reviewed_at`, `acceptance_checks`, events | `test_accepted_submission_unlocks_dependent_task_and_emits_unblocked_event`; `test_every_mutation_is_auditable_in_event_log` | **PASS** |
| AC-LAND-07 | Rejected work corrected/resubmitted | `REJECTED → SUBMITTED` transition, lease grace, same token | `test_rejected_work_corrected_and_resubmitted_with_same_token_preserves_evidence`; worker loop `test_rejection_then_revision_with_valid_evidence_is_accepted` | **PASS** |
| AC-LAND-08 | Submitted work cannot grant verified status | acceptance never writes findings/verification; forged structured output ignored | `test_landed_submission_cannot_forge_finding_verification`; `test_acceptance_does_not_mark_findings_verified_or_add_verified_flag`; C7 stage11–12 | **PASS** |
| AC-LAND-09 | Existing verification authority sole authority | no verification writes in coordination; provenance guard downgrades forged VERIFIED | `test_landed_submission_cannot_forge_finding_verification`; C7 stage12 `forged_verified_status_downgraded` | **PASS** |
| AC-LAND-10 | Accepted work unlocks dependent tasks | `_propagate_dependents_tx` on accept | `test_accepted_submission_unlocks_dependent_task_and_emits_unblocked_event`; `test_dependencies_block_claim_and_find_available_until_accept_unlocks`; C7 stage6 | **PASS** |

## 6. Typed coordination API (`coordination/api.py`, `identity.py`, `governance.py`)

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-API-01 | Identity from trusted runtime context | `AgentContext` built by `register_runtime_agent`/`agent_context_from_runtime`; `verify_context` | `test_agent_context_from_runtime_builds_context_from_registry` | **PASS** |
| AC-API-02 | Cannot supply another agent's identity | no identity parameters on mutations; provenance from ctx; forged contexts rejected | `test_mutating_api_signatures_cannot_supply_caller_identity`; `test_forged_contexts_are_rejected_and_audited` | **PASS** |
| AC-API-03 | Tenant isolation enforced | `org_id` from ctx + stored/verified; cross-tenant refs rejected | `test_engagement_and_tenant_isolation`; governance cross-tenant test; C7 stage11 | **PASS** |
| AC-API-04 | Engagement isolation enforced | every read/write scoped by `ctx.engagement_id` | same | **PASS** |
| AC-API-05 | Authorization checked | read ctx, mutation ctx, commander, assignment/claim checks | `test_unregistered_terminated_and_cancelled_agents_are_restricted`, `test_non_commander_cannot_perform_privileged_mutations` | **PASS** |
| AC-API-06 | Every mutation auditable | `emit_event` on every store mutation | `test_every_mutation_is_auditable_in_event_log` | **PASS** |
| AC-API-07 | Cannot modify verification records | coordination has no verification write path | `test_acceptance_does_not_mark_findings_verified_or_add_verified_flag`; `test_landed_submission_cannot_forge_finding_verification` | **PASS** |
| AC-API-08 | Cannot bypass AEE/Engagement Policy | policy gate on claim; AEE remains execution boundary (coordination never executes tools) | `test_deny_gate_blocks_claim_without_mutation`, `test_production_gate_uses_coordination_scope_for_policy_decision`, `test_expired_engagement_policy_blocks_claim_without_mutation` | **PASS** |
| AC-API-09 | Coordination cannot authorize out-of-scope execution | scope check on `create_subtask`/`claim_subtask`; advisory notes/announcements | `test_task_cannot_expand_engagement_scope_and_legacy_out_of_scope_claim_is_rejected`; governance announcement/note tests; C7 stage11 | **PASS** |
| AC-API-10 | Input validation prevents malformed tasks/refs/transitions | enum checks, condition validation, dependency/cycle, lease bounds, state machine | `test_malformed_inputs_are_rejected_by_validation`; `test_negative_limits_are_clamped_to_bounded_reads`; store state machine tests | **PASS** |
| AC-API-11 | Secret-bearing content redacted | `redact_string`/`redact_value` on notes/announcements/blockers/submissions/progress | `test_secret_redaction_covers_announcements_notes_blockers_and_submissions`; `test_note_secret_redaction_is_persisted` | **PASS** |
| AC-API-12 | Read and mutation separately authorized | `_context` (read) vs `_context(mutation=True)` + `_authorize_dispatch`/`_authorize_execution` | `test_unassigned_released_and_expired_assignments_restrict_dispatch`; `test_unregistered_terminated_and_cancelled_agents_are_restricted` | **PASS** |

## 7. Atomic claiming / leases / fencing

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-CLAIM-01 | Concurrent agents cannot acquire same exclusive task | guarded conditional `UPDATE` inside write transaction/SKIP LOCKED | `tests/test_coordination_claims.py::test_sqlite_concurrent_claim_same_task_has_exactly_one_winner`; `tests/test_coordination_postgres.py::test_postgres_concurrent_claim_same_task_has_exactly_one_winner` (C2) | **PASS** (C1 + C2 9 passed) |
| AC-CLAIM-02 | Claims atomic | select+conditional update in one transaction | same | **PASS** |
| AC-CLAIM-03 | Expired claims recoverable | `recover_expired_leases` | `test_lease_expiry_recovery_requeues_fences_and_blocks_old_owner`; `test_postgres_lease_recovery_and_stale_token_rejection` | **PASS** |
| AC-CLAIM-04 | Stale agent cannot renew after losing ownership | token/owner/expiry guard in `renew_lease` | `test_lease_renewal_valid_wrong_token_wrong_agent_and_expiry`; C7 stage8 `stale_owner_rejected` | **PASS** |
| AC-CLAIM-05 | Old workers cannot publish using expired ownership | `_require_live_claim` on submit/progress/release | `test_stale_worker_cannot_publish_after_ownership_transfer`; governance same; C7 stages7,11 | **PASS** |
| AC-CLAIM-06 | Lease renewal requires valid current ownership | guard repeated in UPDATE (`claim_token`, owner, lease > now) | `test_lease_renewal_valid_wrong_token_wrong_agent_and_expiry` | **PASS** |
| AC-CLAIM-07 | Claiming idempotent | same live owner + task_id returns existing claim without attempt increment | `test_idempotent_claim_same_owner_and_different_agent_blocked_while_live` | **PASS** |
| AC-CLAIM-08 | Concurrent claim tests on SQLite and PostgreSQL | 8 threads SQLite, 8 connections PostgreSQL | SQLite claims suite; C2 postgres suite | **PASS** (C2 ran, not skipped) |
| AC-CLAIM-09 | Lease expiry does not cause duplicate active executions | recovery clears ownership + fencing; only one live owner | `test_lease_expiry_no_duplicate_active_execution_and_accepts_new_owner_submission`; C7 `duplicate_execution_rate == 0.0` | **PASS** |
| AC-CLAIM-10 | Fencing prevents stale workers committing after reassignment | `claim_token` + `fencing_version` guards | `test_fencing_version_increases_on_claim_release_and_recovery`; `test_stale_worker_cannot_publish_after_ownership_transfer`; C7 stages7/8/11 | **PASS** |

## 8. Dynamic task decomposition / DAG

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-DECOMP-01 | Agents create authorized subtasks | `create_subtask` authorized by commander/active assignment; worker loop applies executor subtasks | `tests/test_coordination_worker_loop.py::test_agent_creates_justified_follow_up_subtasks_for_other_agents`; `tests/test_coordination_dag.py::test_agent_created_derived_task_with_dependency_and_traceable_origin`; C7 stage3 | **PASS** |
| AC-DECOMP-02 | Explicit parent or documented root objective | `parent_task_id` + `objective_id` (root default `root`); depth derived | `test_parent_child_nested_tree_depth_children_and_root_objectives` | **PASS** |
| AC-DECOMP-03 | Dependency cycles rejected | DFS cycle check in `store.add_dependency`; self-dependency rejected | `test_dependency_cycle_and_self_dependency_rejected_without_persisting`; C7 stage11 `dependency_cycle_injection` | **PASS** |
| AC-DECOMP-04 | New tasks cannot bypass scope | `governance.check_targets` on create; `GovernanceViolation` + audit | `tests/test_coordination_governance.py::test_task_cannot_expand_engagement_scope_and_legacy_out_of_scope_claim_is_rejected`; C7 stage11 | **PASS** |
| AC-DECOMP-05 | Duplicate tasks detected/deduplicated | default dedupe key + partial unique `ON CONFLICT DO NOTHING RETURNING` | `test_dedupe_creation_and_explicit_empty_dedupe_key_allows_duplicates`; C7 stage3 (3/3 probes deduped); C2 dedupe concurrency | **PASS** |
| AC-DECOMP-06 | Newly discovered work available to eligible agents | follow-up tasks created via shared store with capabilities/priority; discovery lists them | `test_agent_creates_justified_follow_up_subtasks_for_other_agents`; C7 stages 3–4 | **PASS** |
| AC-DECOMP-07 | Dependencies unlock automatically | `_propagate_dependents_tx` on accept → READY + `task.unblocked` | `test_dependencies_block_claim_and_find_available_until_accept_unlocks`; `test_accepted_submission_unlocks_dependent_task_and_emits_unblocked_event` | **PASS** |
| AC-DECOMP-08 | Failed prerequisites propagate explicit state | `_recompute_task_status_tx` + BFS propagation sets `FAILED` with `dependency_failed:<id>` | `test_cancelled_prerequisite_fails_dependent_and_transitive_descendants`; `test_failed_prerequisite_fails_dependent_and_transitive_descendants` | **PASS** |
| AC-DECOMP-09 | Creation traceable to discovery/decision | `origin_note_id`, `origin_event`, `created_by_agent_id`, `task.created` event | `test_agent_created_derived_task_with_dependency_and_traceable_origin`; C7 stage4 | **PASS** |
| AC-DECOMP-10 | No uncontrolled/infinite expansion | depth/children/total/creation-rate/queue limits + 50-edge cap | `tests/test_coordination_resources.py::test_max_task_depth_rejects_deep_child`, `test_max_children_per_task_rejects_overflow`, `test_max_tasks_per_engagement_rejects_new_task`, `test_max_task_creation_per_window_recovers_after_window`, `test_max_queue_size_rejects_when_queue_full` | **PASS** |
| AC-DECOMP-11 | Priorities change with evidence | `set_task_priority` (commander + replan/tick) | `test_priority_change_changes_claim_order_emits_event_and_preserves_note`; commander `test_stagnation_after_window_triggers_tick_replan_and_announcement`; C7 stage9 | **PASS** |
| AC-DECOMP-12 | DAG recoverable after restart | persisted tasks/dependencies/statuses | `test_dag_state_survives_store_and_api_restart`; C7 stage10 | **PASS** |

## 9. Shared discovery and investigation intelligence

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-KNOW-01 | Discovery available to other eligible agents | shared `coord_notes`, read/search by engagement | `tests/test_coordination_notes.py::test_cross_agent_discovery_visibility_with_provenance`; worker loop `test_agent_consumes_peer_discovery_note_and_builds_dependent_subtask`; C7 stage3 | **PASS** |
| AC-KNOW-02 | Task-relevant retrieval without whole history | `read_notes`/`search_notes` filters + bounded limits; `retrieve_notes_for_task` | `test_task_relevant_retrieval_without_full_history_bounded_by_max_notes` | **PASS** |
| AC-KNOW-03 | Knowledge has source attribution | `provenance` (agent, role, task, engagement, timestamp, evidence refs, types) | `test_cross_agent_discovery_visibility_with_provenance`; C7 stage3 `provenance_source_agent` | **PASS** |
| AC-KNOW-04 | Evidence provenance preserved | `evidence_refs` stored on note + provenance; validated | `test_cross_agent_discovery_visibility_with_provenance`; `test_note_evidence_references_enforced_by_authoritative_engagement` | **PASS** |
| AC-KNOW-05 | Conflicting observations preserved | independent note rows, no overwrite | `test_conflicts_duplicates_stale_and_superseded_notes_preserved` | **PASS** |
| AC-KNOW-06 | Stale observations identifiable | `stale` flag + `validation_state=stale`; `mark_note_stale`; `include_stale` filter | `test_conflicts_duplicates_stale_and_superseded_notes_preserved`; `test_note_supersede_and_stale_history` | **PASS** (note: `search_notes` does not auto-filter stale; documented limitation) |
| AC-KNOW-07 | Duplicate discoveries identified without destroying evidence | `duplicate_of` set on new row; both rows + evidence retained | `test_conflicts_duplicates_stale_and_superseded_notes_preserved` | **PASS** |
| AC-KNOW-08 | Asset discoveries integrate with asset graph | `KnowledgeBridge.publish` → `record_recon_asset`; `graph_ref` stored; live `DualGraphActivator` on PostgreSQL writes `graph_assets` (`asset_type='endpoint'`) | `tests/test_coordination_notes.py::test_dual_graph_integration_records_assets_and_hypotheses_through_port`; `tests/test_coordination_postgres.py::test_postgres_real_dual_graph_bridge_writes_asset_and_hypothesis` (C2); C4 boundary OK | **PASS** (verified against real orchestrator graph service on PostgreSQL) |
| AC-KNOW-09 | Investigation discoveries integrate with investigation graph | `KnowledgeBridge` → `record_hypothesis` → `graph_nodes(kind='hint', payload.type='hypothesis')` + `graph_ref` | `tests/test_coordination_postgres.py::test_postgres_real_dual_graph_bridge_writes_asset_and_hypothesis` (asserts `graph_nodes` row); notes port test; C4 boundary OK | **PASS** (verified against real orchestrator graph service on PostgreSQL) |
| AC-KNOW-10 | Graph changes can generate relevant follow-up work | discoveries published as notes; agents/commander create follow-up tasks referencing `origin_note_id`; graph port failure isolated | C7 stages 3–4; worker loop discovery/follow-up tests; `tests/test_coordination_commander.py::test_new_note_and_accepted_task_are_meaningful_progress` | **PASS** (follow-up creation is driven by shared notes/commander events, not by a listener on graph tables) |

## 10. Agent self-organization

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-SELF-01 | Find work without new commander instruction | `AutonomousAgent.discover_work`/`run_once` via `find_available_subtasks` | `tests/test_coordination_worker_loop.py::test_independent_task_discovery_and_claim_without_commander_instruction` | **PASS** |
| AC-SELF-02 | Create justified follow-up work | executor subtask specs → `create_subtask` with origin/parent | `test_agent_creates_justified_follow_up_subtasks_for_other_agents`; C7 stage3 | **PASS** |
| AC-SELF-03 | Consume other agents' discoveries | `read_context`/`read_notes`/`search_notes` → dependent task | `test_agent_consumes_peer_discovery_note_and_builds_dependent_subtask`; C7 stage4 | **PASS** |
| AC-SELF-04 | Request assistance through shared state | `request_task_assistance` creates record + claimable follow-up task | `test_assistance_request_creates_claimable_specialist_task`; C7 stage5 | **PASS** |
| AC-SELF-05 | Avoid claiming already-owned exclusive work | claim guard + available filter excludes live-owned | `tests/test_coordination_claims.py::test_idempotent_claim_same_owner_and_different_agent_blocked_while_live`; `test_find_available_subtasks_respects_capabilities_leases_and_dependencies` | **PASS** |
| AC-SELF-06 | Do not repeat equivalent completed tasks | ACCEPTED not claimable; available excludes terminal | `test_duplicate_avoidance_after_acceptance` | **PASS** |
| AC-SELF-07 | Progress possible while commander unavailable | agents rely on assignments/directives persisted; commander not called in absence stage | `test_autonomy_during_commander_absence`; commander `test_agents_continue_independent_work_without_commander`; C7 stage9 (0 commander mutations during absence) | **PASS** |
| AC-SELF-08 | Work bounded by resources/engagement limits | central `ResourceLimits` in store/API | `test_max_tasks_bounds_loop`, `test_max_concurrent_tasks_backpressure_stops_gracefully`, `tests/test_coordination_resources.py` | **PASS** |

## 11. Commander / strategic orchestration

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-CMD-01 | Establish an initial mission | `CommanderService.establish_mission` (directive + objectives + root tasks + assignments, idempotent) | `test_establish_mission_publishes_directive_objectives_assignments_and_is_idempotent`; C7 stage1 | **PASS** |
| AC-CMD-02 | Agents continue independent execution without continuous commander interaction | `AutonomousAgent` + persisted assignments/directives | `test_agents_continue_independent_work_without_commander`; worker loop tests; C7 stage9 | **PASS** |
| AC-CMD-03 | Commander observes shared state | `observe()` authoritative snapshot | `test_observe_reflects_authoritative_state` | **PASS** |
| AC-CMD-04 | Replan when meaningful evidence changes | `evaluate_events`/`tick`/`replan`; meaningful vs non-progress classification | `test_new_note_and_accepted_task_are_meaningful_progress`, `test_stagnation_after_window_triggers_tick_replan_and_announcement` | **PASS** |
| AC-CMD-05 | Detect stagnant investigations | stagnation window over durable meaningful-progress timestamps | `test_stagnation_after_window_triggers_tick_replan_and_announcement`, `test_heartbeats_and_bare_progress_are_not_meaningful_and_never_replan`; `tests/test_coordination_store.py::test_latest_event_timestamp_returns_true_latest_beyond_poll_batch` | **PASS** |
| AC-CMD-06 | Reprioritize without losing evidence | `replan(reprioritize=...)` via `set_task_priority`; notes/submissions untouched | `test_replan_reprioritizes_preserves_evidence_and_cancels_safely`; C7 stage9 | **PASS** |
| AC-CMD-07 | Cancel obsolete tasks safely | `replan(cancel_tasks=...)` → `cancel_task`; dependents explicitly fail | same + `test_cancelled_prerequisite_fails_dependent_and_transitive_descendants` | **PASS** |
| AC-CMD-08 | Commander cannot authorize policy-violating execution | typed API governance checks apply to commander ctx too | `test_commander_cannot_create_out_of_scope_tasks`, `test_commander_claim_is_refused_by_denying_governance_gate` | **PASS** |
| AC-CMD-09 | Commander recovery loses no coordination state | durable cursor + `recover()`/`observe()`/`evaluate_events` | `test_commander_recovery_restores_cursor_observation_and_pending_events`; C7 stage9 | **PASS** |

## 12. Agent supervision and failure recovery

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-SUP-01 | Agent liveness observable | `coord_agents.last_heartbeat_at/heartbeat_sequence`, heartbeat events, observability | `test_heartbeat_sequence_increments`; api `test_heartbeat_updates_liveness_not_progress_and_status_visibility`; observability agents projection | **PASS** |
| AC-SUP-02 | Heartbeat distinct from meaningful progress | heartbeat never updates `last_progress_at`; progress via notes/submissions/progress calls | `tests/test_coordination_supervision.py::test_heartbeat_alone_does_not_reset_stagnation`; api heartbeat test; C7 stage8 | **PASS** |
| AC-SUP-03 | Stagnant agents detected | progress age > grace while heartbeats recent | `test_grace_period_respected`, `test_heartbeat_alone_does_not_reset_stagnation`; C7 stage8 | **PASS** |
| AC-SUP-04 | Stagnation recovery does not kill unrelated agents | per-agent evaluation; interrupt callback only for affected | `test_only_affected_worker_interrupted`, `test_staleness_termination_only_interrupts_affected_worker`; C7 stage8 `only_affected_worker_interrupted` | **PASS** |
| AC-SUP-05 | Failed workers cannot retain ownership indefinitely | failure timeout → FAILED + `force_recover_task` only for agents owning active work; idle agents are not failed by heartbeat timeout | `test_failure_recovery_returns_task_to_ready_and_another_agent_claims`; `test_idle_agent_without_task_is_not_failed_by_heartbeat_timeout`; C7 stage7 | **PASS** |
| AC-SUP-06 | Lease expiry and recovery safe | `recover_expired_leases` (owned tasks only) clears claim + bumps fencing | `test_lease_expiry_recovery_independent_of_liveness`; claims recovery tests; C2 PG recovery test | **PASS** |
| AC-SUP-07 | Replacement cannot overlap with still-running exclusive predecessor | STRAGNANT first; recovery only after confirmed termination; unconfirmed leaves task owned | `tests/test_coordination_supervision_recovery.py::test_replace_cannot_overlap_until_interrupt_confirmed`; C7 stage8 `no_overlap_while_unconfirmed` | **PASS** |
| AC-SUP-08 | Partial evidence survives recovery | notes/progress/submissions retained; recovery only touches task claim fields | `test_partial_evidence_survives_stagnation`; C7 stage7 `partial_evidence_preserved` | **PASS** |
| AC-SUP-09 | Recovered tasks preserve history and attempts | `attempt_count`, `fencing_version`, events, submissions retained | `test_recovered_task_preserves_attempt_history_and_counters`; C7 stage7/10 | **PASS** |
| AC-SUP-10 | Supervisor restart preserves recoverable state | all state in DB; new supervisor resumes | `test_supervisor_restart_continues_state`; C7 stage10 | **PASS** |

## 13. Landed acceptance and verification boundary

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-VER-01 | Submissions undergo acceptance checks | `coordination/acceptance.py::evaluate_submission` invoked in `submit_landed_work`/`review_submission` | `tests/test_coordination_acceptance.py` (all 17); C7 stage6 | **PASS** |
| AC-VER-02 | Missing required evidence causes rejection | `required_evidence` check + `min_evidence` condition | `test_required_evidence_and_required_deliverables_are_enforced`; C7 stage6 | **PASS** |
| AC-VER-03 | Evidence references validated | `validate_evidence_refs`/`EvidenceValidator` | `test_invalid_and_foreign_evidence_refs_rejected_at_submission_and_audited` | **PASS** |
| AC-VER-04 | Rejected submissions preserve history | all `coord_landed` rows retained; task REJECTED with reason | `test_incomplete_submission_rejected_with_actionable_reasons_and_history_preserved` (asserts 2 submission rows) | **PASS** |
| AC-VER-05 | Accepted submissions unlock dependencies | `_propagate_dependents_tx` on accept | `test_accepted_submission_unlocks_dependent_task_and_emits_unblocked_event` | **PASS** |
| AC-VER-06 | Verified status only from existing verification authority | acceptance never writes findings/verification; forged structured output ignored; provenance guard downgrades | `test_acceptance_does_not_mark_findings_verified_or_add_verified_flag`; governance forge test; C7 stage12 | **PASS** |
| AC-VER-07 | Verification freshness requirements remain enforced | existing `spec/verification_authority.validate_record` unchanged and required for SPEC submissions | `tests/test_coordination_integration.py::test_submit_spec_candidate_requires_authoritative_verification`; C5 existing provenance/spec suites 155 passed | **PASS** (freshness logic lives in the existing authority and was not modified) |
| AC-VER-08 | Reports cannot treat unverified submissions as verified vulnerabilities | acceptance record has only `acceptance_status`; findings stay PENDING/UNVERIFIED | `test_report_accuracy_accepted_submission_distinct_from_verified_findings`; C7 stage12 | **PASS** |

## 14. SPEC and Incremental Intelligence

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-INT-01 | SPEC remains engagement-scoped | `CoordinationIntelligence.recall_spec` passes engagement + tenant to `SpecService` | `tests/test_coordination_integration.py::test_spec_recall_is_tenant_scoped_and_cross_engagement_within_tenant` | **PASS** |
| AC-INT-02 | Incremental Intelligence tenant/project-scoped | delegates to `IncrementalIntelligenceService.retrieve` (access gates preserved) | `test_incremental_retrieve_respects_tenant_project_and_access_gates` | **PASS** |
| AC-INT-03 | Learning requires existing validation/authorization | `submit_spec_candidate` loads + validates authoritative verification record before `submit_outcome` | `test_submit_spec_candidate_requires_authoritative_verification`; `test_published_note_cannot_become_durable_intelligence` | **PASS** |
| AC-INT-04 | Evidence provenance preserved | verification record evidence refs passed through existing learner | same tests | **PASS** |
| AC-INT-05 | Sharing restrictions remain enforced | tenant/project/access gates in existing services; disabled flags return empty | `test_incremental_retrieve_respects_tenant_project_and_access_gates`, `test_feature_flags_disable_adapters_without_raising` | **PASS** |
| AC-INT-06 | Failed approaches inform engagement without becoming verified intelligence | `FAILED_APPROACH` notes retrievable in engagement; `propose_note_lesson` refuses promotion | `test_failed_approach_note_recallable_in_engagement_not_cross_engagement_verified` | **PASS** |
| AC-INT-07 | No duplicate learning engine | adapters only; no spec/intelligence tables in coordination schema | `test_no_duplicate_learning_engine_or_extra_tables`; migration table comparison test | **PASS** |

## 15. Event-driven updates and efficient polling

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-EVT-01 | Agents discover newly published work | events + `find_available_subtasks` after task creation events | worker loop discovery tests; C7 stages 2–4 | **PASS** |
| AC-EVT-02 | No continuous full-table scans | bounded indexed reads; `read_events` capped by `max_poll_batch`; bounded context reads | `test_events_cursor_poll_filter_and_batch_bound`; `test_context_retrieval_is_bounded_by_limits` | **PASS** |
| AC-EVT-03 | Notifications cannot cause duplicate execution | no notification dependency; atomic claim + unique claim token | claims concurrency tests; C7 duplicate_execution_rate 0 | **PASS** |
| AC-EVT-04 | Lost notifications do not lose authoritative state | DB is source of truth; events durable; cursor re-read possible | `test_event_log_idempotency_bounds_filters_and_cursors`; `test_events_cursor_poll_filter_and_batch_bound` | **PASS** |
| AC-EVT-05 | Reconnection resumes from durable state | `coord_cursors` + `poll_events(advance=True)`; commander recovery | `test_commander_recovery_restores_cursor_observation_and_pending_events`; C7 stage10 | **PASS** |
| AC-EVT-06 | Polling/notification activity bounded | `max_poll_batch` (default 100) enforced even if caller asks more | `test_events_cursor_poll_filter_and_batch_bound`; resources bounded retrieval test | **PASS** |
| AC-EVT-07 | Agents retrieve only relevant coordination context | `AutonomousAgent.read_context` bounded notes/chars + capability-filtered work | `test_task_relevant_retrieval_without_full_history_bounded_by_max_notes`; worker loop read_context tests; C7 measurements `context_chars_read` | **PASS** |

## 16. Observability and dashboard

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-OBS-01 | Operators inspect active agents | `CoordinationObservability.agents` | `tests/test_coordination_observability.py::test_overview_agents_coordination_and_task_details_reflect_api_state` | **PASS** |
| AC-OBS-02 | Operators inspect task hierarchy | `overview` (objectives/coverage/DAG counts) + `task_details` children | same test | **PASS** |
| AC-OBS-03 | Task ownership and dependencies | `task_details` owner/dependencies/dependents/children | same test | **PASS** |
| AC-OBS-04 | Inspect shared discoveries | `coordination` notes counts + notes APIs; snapshot includes notes/timeline | same test; `test_event_timeline_is_ordered_and_reconstructable` | **PASS** |
| AC-OBS-05 | Trace submitted work to evidence | `task_details` submissions with evidence refs counts/acceptance history | same test | **PASS** |
| AC-OBS-06 | Identify stagnation and recovery | agents progress-age vs heartbeat-age + recovery events | observability test; C7 stage8 | **PASS** |
| AC-OBS-07 | Reconstruct coordination history | ordered `event_timeline` + snapshot | `test_event_timeline_is_ordered_and_reconstructable` | **PASS** |
| AC-OBS-08 | Dashboard information reflects authoritative backend state | `CoordinationObservability` projections + `argus coordination` CLI operator dashboard (`cli/cmd/coordination.py`, `cli/main.py`) render directly from the authoritative store, redacted, no claim tokens | `tests/test_coordination_observability.py::test_operator_cli_coordination_view_reflects_authoritative_state`, `test_snapshot_reflects_authoritative_store_changes`, `test_snapshot_redacts_secrets_and_never_exposes_claim_token`; C8 CLI tests | **PASS** — operator dashboard (CLI + snapshot/markdown) matches the store projection; the existing TypeScript TUI screen itself was not modified (documented follow-up) |

## 17. Resource management

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-RES-01 | Concurrent execution bounded | `max_concurrent_tasks` / `max_concurrent_agents` in `claim_task` | `tests/test_coordination_resources.py::test_max_concurrent_tasks_backpressure`, `test_max_concurrent_agents_blocks_third_agent_claim` | **PASS** |
| AC-RES-02 | Task creation bounded | depth/children/total/rate/queue limits in `_create_task_tx` | `test_max_task_depth_rejects_deep_child`, `test_max_children_per_task_rejects_overflow`, `test_max_tasks_per_engagement_rejects_new_task`, `test_max_task_creation_per_window_recovers_after_window`, `test_max_queue_size_rejects_when_queue_full` | **PASS** |
| AC-RES-03 | Retry policies bounded | `max_retries` clamped by central limit; lease recovery exhaustion | `test_max_retries_and_retry_exhaustion`; supervision `test_force_recovery_exhausted_retries_fails_and_dependents_propagate` | **PASS** |
| AC-RES-04 | Context retrieval bounded | `max_context_notes`, `max_context_chars`, `max_poll_batch`, evidence ref cap | `test_context_retrieval_is_bounded_by_limits`, `test_read_notes_is_bounded_by_max_context_notes`, `test_max_evidence_refs_per_submission_rejected`, `test_negative_limits_are_clamped_to_bounded_reads` | **PASS** |
| AC-RES-05 | Database polling bounded | `read_events` caps limit at `max_poll_batch`; durable cursors | `test_events_cursor_poll_filter_and_batch_bound`; resource bounded retrieval test | **PASS** |
| AC-RES-06 | Queue saturation causes controlled backpressure | `ResourceLimitError` with `limit`; worker loop returns `backpressure` gracefully | `test_queue_saturation_backpressure_preserves_state_and_recovers`, `test_max_concurrent_tasks_backpressure_stops_gracefully`, `test_max_queue_size_rejects_when_queue_full` | **PASS** |
| AC-RES-07 | Resource exhaustion does not corrupt coordination state | failures raised before mutation; store remains usable | `test_queue_saturation_backpressure_preserves_state_and_recovers`; `tests/test_coordination_postgres.py::test_postgres_connection_usable_after_failed_operation` (C2) | **PASS** |

## 18. Database reliability and migrations

| ID | Expected | Actual implementation & source | Test / evidence | Result / limitation |
| --- | --- | --- | --- | --- |
| AC-DB-01 | Existing deployments migrate safely | additive idempotent `migration`; no existing table altered; runner applies in filename order | `tests/test_coordination_migration.py::test_pg_migration_has_no_explicit_transaction_control_and_uses_if_not_exists`, `test_migration_runner_discovers_065_and_sorts_it_after_064`; C2 migration test | **PASS** |
| AC-DB-02 | SQLite tests pass | all SQLite coordination suites | **C1: 188 passed** | **PASS** |
| AC-DB-03 | PostgreSQL tests pass when configured test DB available | real PG claims/recovery/dedupe/migration tests via `pg_dsn` | **C2: 9 passed** (ephemeral `pgserver` cluster; external DSN command in report) | **PASS** (external DSN not configured in this environment; ephemeral server used) |
| AC-DB-04 | Concurrent claims safe | guarded conditional update + SKIP LOCKED / BEGIN IMMEDIATE | SQLite claims suite + C2 concurrent claim test | **PASS** |
| AC-DB-05 | Restart recovery works | DB persistence; restart tests + simulation | `test_claim_and_lease_persist_across_store_restart`, `test_dag_state_survives_store_and_api_restart`, `test_supervisor_restart_continues_state`; C7 stage10 | **PASS** |
| AC-DB-06 | Foreign-key and integrity constraints hold | unique indexes (dedupe, claim_token, idempotency, submission_key), state machines, evidence/ref checks; no cross-table FK by design (documented) | `test_dedupe_creation_and_explicit_empty_dedupe_key_allows_duplicates`, `test_schema_creation_is_idempotent`, `test_required_columns_exist_in_both_schemas`; C2 dedupe concurrency | **PASS** (no cross-table foreign keys added intentionally to preserve local-mode text ids; uniqueness/state integrity enforced in schema+store) |
| AC-DB-07 | Migration and rollback behaviour documented | migration header + design §2.4 + plan | `tests/test_coordination_migration.py` (rollback/IF NOT EXISTS assertions); discovery/design docs | **PASS** |
| AC-DB-08 | Existing Argus engagement workflows remain functional | no existing table/flow altered; regression suites run | **C5: 249 passed**; **C6: 32 passed, 32 skipped** (pre-existing `DATABASE_URL` skip guard) | **PASS** |

## 19. Security invariants (section 15 of the brief)

All are covered by `tests/test_coordination_governance.py` (C1) and simulation stage 11 (C7); mutations refused at these boundaries are audited as `security.rejection` events (7 in the simulation run).

| # | Invariant | Evidence | Result |
| --- | --- | --- | --- |
| SI-01 | A task cannot expand engagement scope | governance `test_task_cannot_expand_engagement_scope_and_legacy_out_of_scope_claim_is_rejected`; C7 stage11 | **PASS** |
| SI-02 | A note cannot grant execution permission | governance `test_note_cannot_grant_execution_permission_for_out_of_scope_target` | **PASS** |
| SI-03 | An announcement cannot override policy | governance `test_announcement_cannot_override_policy_or_alter_scope`; C7 stage11 | **PASS** |
| SI-04 | An assignment cannot authorize a prohibited tool | governance `test_assignment_cannot_authorize_prohibited_policy_and_denial_is_audited`; `test_deny_gate_blocks_claim_without_mutation` | **PASS** |
| SI-05 | A task claim cannot bypass target validation | governance legacy out-of-scope claim test; C7 stage11 | **PASS** |
| SI-06 | An agent cannot impersonate another agent | `test_agent_cannot_impersonate_another_agent_or_commander`; api forged context tests; `test_claim_tokens_are_never_exposed_by_read_or_other_agent_responses`; C7 stage11 | **PASS** |
| SI-07 | An expired lease cannot authorize new execution | governance `test_expired_lease_cannot_authorize_new_execution`; claims expiry tests | **PASS** |
| SI-08 | A stale worker cannot publish authoritative results | governance `test_stale_worker_cannot_publish_after_ownership_transfer`; C7 stages 7/8/11 | **PASS** |
| SI-09 | A landed submission cannot forge verification | governance `test_landed_submission_cannot_forge_finding_verification`; acceptance tests; C7 stage12 | **PASS** |
| SI-10 | A cross-tenant reference cannot be consumed | governance `test_cross_tenant_and_cross_engagement_isolation`; api isolation test; C7 stage11 | **PASS** |
| SI-11 | Agent-generated content is untrusted input | governance `test_malformed_inputs_are_rejected_by_validation`; api validation tests | **PASS** |
| SI-12 | Coordination mutations are audited | governance `test_every_mutation_is_auditable_in_event_log`; `test_forged_cross_tenant_context_does_not_write_audit_into_victim_engagement`; `security.rejection` events in api/governance/simulation tests | **PASS** |

Malicious-input matrix from the brief: claim another engagement's task (rejected, C7 stage11); note with unauthorized evidence refs (rejected + audited); forged agent identity (rejected + audited); modify another agent's assignment (rejected, `test_agent_cannot_modify_another_agents_assignments_or_release_their_task`); create task outside scope (rejected + audited); publish false verification status (finding unchanged; accepted submission does not verify); renew expired lease (LeaseExpiredError); submit after ownership transfer (ClaimLostError); inject secrets into notes (redacted); dependency cycle (DependencyCycleError); flood duplicate subtasks (dedupe + rate limit, `test_duplicate_subtask_flood_reuses_task_and_rate_limit_still_applies`).

## 20. Definition of Done

| # | Requirement | Status / evidence |
| --- | --- | --- |
| 1 | Shared coordination database authoritative | **PASS** — store + all domains + persistence tests + C7 restart stage |
| 2 | Five domains work | **PASS** — store/api suites + C7 |
| 3 | Agents discover tasks independently | **PASS** — worker loop tests + C7 stage2 |
| 4 | Task claiming transactionally safe | **PASS** — SQLite 8-thread + PostgreSQL 8-connection tests |
| 5 | Leases and fencing work | **PASS** — claims/supervision/governance tests + C7 |
| 6 | Agents create justified subtasks | **PASS** — worker loop + DAG + C7 stage3 |
| 7 | Dependencies enforced | **PASS** — DAG tests + C7 stages 4/6 |
| 8 | Agents publish and consume discoveries | **PASS** — notes + worker loop + C7 stages 3–4 |
| 9 | Investigation DAG updates correctly | **PASS** — DAG/acceptance tests + C7 |
| 10 | Agents request assistance | **PASS** — worker loop assistance test + C7 stage5 |
| 11 | Commander strategic without micromanaging | **PASS** — commander tests + C7 (60% of tasks agent-created, commander absence) |
| 12 | Agents continue during commander unavailability | **PASS** — commander absence tests + C7 stage9 |
| 13 | Supervision and recovery work | **PASS** — supervision suites + C7 stages 7–8 |
| 14 | Stale workers cannot commit after transfer | **PASS** — fencing/stale tests + C7 stages 7/8/11 |
| 15 | Landed submissions undergo acceptance validation | **PASS** — acceptance suite + C7 stage6 |
| 16 | Verified findings require existing verification authority | **PASS** — provenance guard + acceptance separation tests + C7 stage12 |
| 17 | SPEC and Incremental Intelligence correctly separated | **PASS** — integration suite (8 tests) |
| 18 | Existing governance enforced | **PASS** — governance suite (17) + SI-01..12 |
| 19 | SQLite and PostgreSQL compatibility demonstrated | **PASS** — SQLite C1 + PostgreSQL C2 (ephemeral pgserver; external command provided) |
| 20 | Coordination survives application restart | **PASS** — restart tests + C7 stage10 |
| 21 | Deterministic multi-agent simulation passes | **PASS** — C7 2 passed |
| 22 | Existing Argus regression suites pass | **PASS** — C5 249 passed; C6 32 passed / 32 skipped (pre-existing DB guard); C4 boundary OK |
| 23 | Security tests pass | **PASS** — governance suite + api isolation + simulation stage11 |
| 24 | Performance measurements documented | **PASS** — report §13 + simulation `measurements` |
| 25 | All documentation and acceptance matrices complete | **PASS** — discovery, design, plan, report and this matrix written and current (12 tables, collaborative ownership, live dual-graph test, CLI dashboard); remaining follow-ups are listed in the report |

## 21. Summary

* **160 acceptance criteria:** **160 PASS**, 0 PARTIAL, 0 FAIL, 0 BLOCKED
  (final review closed `AC-SUB-07` collaborative ownership, `AC-KNOW-08/09`
  live dual-graph writes and `AC-OBS-08` operator dashboard projection).
* **12 security invariants:** 12 PASS.
* **25 Definition-of-Done items:** 25 PASS.
* **Final deep-audit hardening:** fencing-token confidentiality across all
  cross-agent reads/projections (new test), PostgreSQL `FOR UPDATE` ownership
  locking + `SKIP LOCKED` recovery + fencing-guarded recovery + concurrent
  idempotent-submission race handling, dependency-endpoint cycle locking,
  negative-limit clamping, idle-agent supervision fix, commander stagnation via
  aggregate latest-event query, assistance dedupe/audit, and read-only CLI check.
* **Not run / skipped:** `mypy` unavailable (not installed; no mypy CI target);
  77 pre-existing `requires_db` regression tests skipped for missing external
  `DATABASE_URL` (not weakened). PostgreSQL coordination tests ran and passed
  (9 passed) via the repository's ephemeral pgserver fixture; an external
  `ARGUS_TEST_DATABASE_URL` command is documented in the report.
* **Remaining work / documented limitations:** wiring the existing TypeScript TUI
  dashboard screen to the new coordination view (the CLI/snapshot operator view
  already reflects authoritative state); per-engagement monetary budget and
  wall-clock agent watchdog enforcement (left to existing Argus resource
  management); optional stale filtering in `search_notes` (stale is flagged and
  excluded by task-context retrieval); benchmark comparison against a live-model
  baseline was not run (no improvement figures claimed).
