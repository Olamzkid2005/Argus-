# Argus Shared-State Coordination — Discovery Report

**Purpose.** This report records the discovery work behind the shared-state multi-agent coordination runtime: what Argus already has, what must be reused rather than duplicated, what is genuinely new, and the compatibility and risk boundaries of adding it.

**Implementation location.** The runtime is a new additive package at `argus-workers/coordination/` plus PostgreSQL migration `argus-workers/database/migrations/065_shared_state_coordination.sql` and its SQLite twin `argus-workers/coordination/schema_sqlite.py`. It does not replace the exploration graph, findings/hypotheses stores, verification authority, SPEC, Incremental Intelligence, Engagement Policy, AEE, continuity journal or metrics store.

---

## Phase 0 baseline

- **Original branch:** `master`
- **Original HEAD:** `deb7fa31f6404aabfc1d7e345826e5f274ef3499`
- **Original working tree:** already had three modified user files, left untouched:
  - `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts`
  - `Argus-Tui/packages/opencode/test/argus/unit/argus-intelligence.test.ts`
  - `argus-workers/tools/run_intel_brief.py`
- **Isolation:** all implementation work is in `/Users/mac/Documents/Argus-/.worktrees/argus-shared-state-coordination` on branch `feat/argus-shared-state-coordination`. The original working tree was not modified and no commits were made for this report.
- **Foundation commit in the worktree:** `e02bdbbd` (`feat(coordination): shared-state coordination foundation (store, API, governance, acceptance)`).
- **Baseline test command and result (verified in the worktree):**
  `cd argus-workers && pytest tests/test_graph_claims.py tests/test_sqlite_backend.py -q`
  → `63 passed, 1 warning in 3.47s`.

This baseline confirms the two existing substrates touched most closely — the shared graph claim protocol and the local SQLite engagement store — pass unchanged before and alongside the additive coordination package.

---

## 1. Existing capabilities that can be reused

Argus already contains durable coordination mechanisms. The shared-state runtime reuses their semantics and, where safe, their services directly; it does not create a second copy of an authoritative system.

### 1.1 Database connection, migrations and local SQLite storage

- `argus-workers/database/connection.py`: `local_mode_active()` reads `ARGUS_LOCAL_MODE`; `ConnectionManager` (singleton) owns the psycopg2 pool, statement timeout, SSL mode and `get_connection`/`connection`/`cursor`; `get_db()`, `db_connection()`, `db_cursor()` are entry points; `LocalModeError`/`log_db_skip()` establish clean local-mode skipping.
- `argus-workers/database/migrations/runner.py`: `run_migrations()` applies `.sql`/`.py` files in filename-sorted order, tracks them in `_migrations` (`filename`, `applied_at`, `status`, `error_message`), runs each migration in its own transaction and records failures as `failed`. Helpers: `_ensure_tracking_table()`, `_bootstrap_base_schema()` (applies `database/init/*.sql`), `_get_migration_files()`, `_required_extension()` (optional `-- Requires-Extension:` skip), `rollback_last_migration()`, `get_migration_status()`.
- `argus-workers/database/sqlite_backend.py`: `_ensure_tables()` creates local `engagements`, `findings`, `hypotheses`, `ctf_objectives`, `ctf_flags`, observation snapshots, `tool_run_outcomes`, `subagent_results` with idempotent `CREATE TABLE IF NOT EXISTS` and additive `ALTER TABLE` upgrades. `SQLiteEngagementRepo` and `SQLiteFindingRepo` are the local stores read by governance/evidence checks.
- Migration examples to match: `055_spec_experiences.sql`, `056_metric_counters.sql`, `059_incremental_intelligence.sql`, `061_stage_plans.sql`, `042_agent_continuity_journal.sql` all document additive/idempotent SQL, no explicit `BEGIN/COMMIT`, and `TEXT` engagement ids where local engagements are supported.

### 1.2 Lease/fencing claim protocol

- `argus-workers/database/graph_claims.py` is the shared protocol: `validate_lease_seconds()`, `LEASE_GRANT_SQL`/`LEASE_CLEAR_SQL`, `claimable_sql()`, `live_claim_sql()` and `claim_token_matches()`.
- Existing implementations: `argus-workers/database/graph_repository.py` uses it in `claim_recon_todo()`, `heartbeat_recon_todo()`, `complete_recon_todo()`, `release_recon_todo()`, `claim_todo()`, `heartbeat_todo()`, `complete_todo()`, `claim_intent_node()` and related methods. `argus-workers/control_plane/store.py` uses lease + fencing semantics for `acquire_lease()`/`heartbeat_lease()`/`release_lease()` and task leases.
- Coordination preserves the same semantics in `coordination/store.py` (`claim_task`, `_require_live_claim`, `renew_lease`, `release_task`, `recover_expired_leases`, `force_recover_task`) using an explicit `fencing_version` counter plus per-claim `claim_token`, dialect-neutral transactions and injected epoch clocks. Coordination task rows live in the additive `coord_tasks` table and are not written through the graph repository.

### 1.3 Planner todos, dependencies, stage plans and DAG claims

- Schema: `033_graph_tables.sql`, `036_planner_event_loop.sql`, `037_graph_production_loop.sql`, `061_stage_plans.sql` define `planner_todos`, `planner_todo_dependencies`, `stage_plans`, `stage_gate_events`; `061` adds plan/item/stage columns, evidence refs, outcomes and supersession.
- `argus-workers/database/graph_repository.py`: `create_todo()`, `add_todo_dependency()`, `find_todos_for_engagement()`, `find_open_todos_for_engagement()`, `get_todo()`; fenced `claim_todo()`, `heartbeat_todo()`, `complete_todo()`, `release_recon_todo()`, `supersede_open_todos()`; stage plans via `begin_stage_plan()`, `commit_stage_plan()`, `fetch_todo_snapshot()`, `record_stage_gate_event()`, `find_stage_plan_items()`.
- `argus-workers/database/dispatcher_graph.py` `DispatcherGraph` mirrors those methods (`claim_todo`, `heartbeat_todo`, `complete_todo`, `begin_stage_plan`, `commit_stage_plan`, `record_stage_gate_event`, etc.) behind `dispatcher_owned` / C-18 ownership.
- `argus-workers/orchestrator_pkg/todo_orchestration/` (`service.py`, `gate.py`, `planner.py`, `contracts.py`) implements the stage-gate protocol (`ensure_stage_plan`, claim, complete with evidence, replan) on `DispatcherGraph` without importing the write surface.
- Coordination relationship: the coordination DAG (`coord_tasks`, `coord_task_dependencies`) is an agent-facing dynamic work queue, not a replacement for planner/stage todos. It reuses concepts (dependency gating, priority, fencing leases, dedupe, supersession, evented transitions) without touching planner-owned tables.

### 1.4 Delegation store and hierarchy

- `argus-workers/agent/delegation/store.py` `PostgresDelegationStore` persists `delegation_tasks`, `delegation_subtasks`, `delegation_actions`, `delegation_patches`, `delegation_reports`, `delegation_memory` (migrations `038_delegation_hierarchy.sql`, `039_delegation_completion_condition.sql`) with `create_task()`, `insert_plan()`, `claim_next_subtask()`, `transition_subtask()`, `resolve_subtask()`, `reconcile_stale_subtasks()`, `finalize_task()`, `record_action()`, `add_memory()`/`search_memory()`.
- Supporting modules: `argus-workers/agent/delegation/models.py`, `worker.py`, `generator.py`, `refiner.py`, `reporter.py`, `memorist.py`, `registry.py`.
- Coordination relationship: delegation remains the orchestrator-led structured task plan/hierarchy; the runtime adds a self-organizing shared state surface and does not modify or replace delegation tables/services.

### 1.5 Control plane

- `argus-workers/control_plane/store.py` `PostgresControlPlaneStore` owns workers, leases, tasks, reason checkpoints and bootstrap reservation; migration `040_control_plane.sql` defines `control_plane_workers`, `control_plane_leases`, `control_plane_tasks`, `control_plane_reason_checkpoints`, `control_plane_bootstrap`.
- `control_plane/dispatcher.py` `ControlPlaneDispatcher` (`tick`, `run_bootstrap`, `run_reason`, `run_explore`, `cancel`); `control_plane/scheduler.py` (`choose_worker`, `global_capacity_available`, `WorkerView`); `contracts.py` defines typed worker protocol; `task_service.py`, `worker_bridge.py`, `integrated.py`, `intelligence.py`, `intelligence_submission.py`, `rollout_*` bridge MCP workers and shared intelligence submissions.
- Coordination relationship: the control plane remains the trusted dispatcher/single writer for worker jobs and graph-adjacent intelligence. Coordination is not a second dispatcher; it is a shared-state layer for agents, calling the same policy/scope authorities.

### 1.6 Continuity journal and execution timeline

- `argus-workers/agent/continuity_repository.py`: `ContinuityJournal` (`append`, `events`, `last_sequence`, `latest_event`, `count`) with `PostgresContinuityJournal` and `SQLiteContinuityJournal`, plus `get_continuity_journal()`/`open_continuity_journal()`. `append()` redacts payloads, validates fields and supports idempotency keys. Migration `042_agent_continuity_journal.sql` defines append-only `agent_continuity_events` with per-engagement sequence.
- `argus-workers/agent/execution_timeline.py`: `build_execution_timeline(engagement_id, journal=None)`, `ActionTimeline`, `ExecutionTimeline`.
- Coordination relationship: `CoordinationAPI._journal()` forwards selected meaningful coordination events to the existing journal best-effort with a coordination idempotency key. `coord_events` stays the coordination cursor source of truth, not a journal replacement.

### 1.7 Observation index

- `argus-workers/agent/observation_index.py`: `ObservationIndex` (`record`, `entries`, `claim_emission`, `mark_emission_emitted`, `release_emission`), typed `ObservationIdentity`/`EmissionClaim`, `get_observation_index()`. Migration `051_observation_index.sql` defines `agent_observation_index` as a narrow lookup projection with append-only provenance while the journal remains canonical.
- Coordination does not duplicate observation identity/emission claiming; landed submissions cite evidence/finding/verification ids resolved against authoritative stores.

### 1.8 Metrics counters

- `argus-workers/metrics/counters.py`: persistent atomic `increment_counter(name, amount=1, *, tags=..., backend="auto"|"postgres"|"sqlite", db_path=...)` and `get_counter()`. Migration `056_metric_counters.sql` defines `metric_counters`.
- Coordination reuses it via `CoordinationAPI._metric()` (lazy import; telemetry errors swallowed). Counters: `argus.coordination.note_published`, `task_claimed`, `task_created`, `assistance_requested`, `task_accepted`, `task_rejected`, `lease_recovered`.

### 1.9 SPEC (Security Procedure & Experience Cache)

- `argus-workers/spec/service.py` `SpecService` (`recall_for_objective`, `submit_outcome`, `get_experience`), `spec_enabled()`, `get_spec_service()`; `spec/learner.py`, `spec/store.py`, `spec/models.py`, `spec/recall.py`, `spec/tenancy.py`, `spec/matcher.py`, `spec/deterministic.py`. Migration `055_spec_experiences.sql` defines `spec_experiences` with tenant ownership and idempotent submission keys.
- Coordination relationship: `coordination/integration.py` `CoordinationIntelligence.recall_spec()` calls `SpecService.recall_for_objective(...)`; `submit_spec_candidate()` only submits after `spec/verification_authority.py` validates a persisted verification; raw coordination notes are refused by `propose_note_lesson()`.

### 1.10 Incremental Intelligence

- `argus-workers/incremental_intelligence/` (`service.py`, `store.py`, `models.py`, `recall.py`, `relevance.py`, `context.py`, `access.py`, `planner.py`, `memory.py`), entry points `IncrementalIntelligenceService.retrieve()`, `record_usage()`, `get_incremental_service()`, `incremental_intelligence_enabled()`. Migrations `059_incremental_intelligence.sql`, `060_incremental_intelligence_keyset_indexes.sql` define head/version/link/usage tables.
- Coordination relationship: `CoordinationIntelligence.retrieve_intelligence()` delegates to `IncrementalIntelligenceService.retrieve(..., purpose="coordination")`, preserving tenant/project/access filtering and returning bounded serialized recommendations/avoid records.

### 1.11 Verification authority and finding provenance

- `argus-workers/spec/verification_authority.py`: `load_verification_for_finding()`, `load_verification_record()` (fails closed when no authoritative row exists), `validate_record()` (engagement, finding, proof status, contract/verifier provenance, captured evidence refs, timestamps).
- `argus-workers/database/verification_provenance.py`: `verifier_provenance_error()`, `verifier_proof_shape_error()`, `guard_persisted_status()` (unproven `CONFIRMED`/`VERIFIED` downgraded to `PENDING` in both PostgreSQL and SQLite finding stores).
- Migration `048_verification_contracts.sql` defines `verification_results` (`proof_status` vocabulary, contract/verifier fields, evidence/control/artifact refs, payload digest).
- Coordination relationship: acceptance only verifies `verification_refs` resolve to existing `verification_results`; it never writes a verification row or upgrades a finding. Learning submissions go through the authority loader/validator before SPEC.

### 1.12 Engagement Policy

- `argus-workers/runtime/engagement_policy.py`: `EngagementPolicy`, `PolicyDecision`, `resolve_engagement_policy()`, `record_policy_decision()` and the single pre-execution gate `evaluate_execution_gate(engagement_id, *, tool=None, scope, now=None, use_cache=True)` → `(ResolvedPolicy, PolicyDecision)`. It evaluates expiry, testing windows, authentication, permitted/prohibited methods, clamps rate limits, records refusals, and denies on unevaluable policy.
- Coordination relationship: `coordination/governance.py` `ArgusGovernanceGate.check_policy()` calls `evaluate_execution_gate(..., scope="coordination")` and fails closed; API mutations call `_require_policy()`.

### 1.13 Scope validator and effective scope

- `argus-workers/tools/scope_validator.py`: single parser/authorization entry point `authorize_target(...)` plus `parse_target()`, `validate_target_scope()`, `TargetAuthorization`, `ScopeValidator`, `ExecutionScopeValidator`, `build_execution_scope_validator()`.
- `argus-workers/tools/effective_scope.py`: `resolve_effective_scope(engagement_id, loader=None)`, `EffectiveScope`, `scope_fingerprint()`; three-valued resolution (valid record wins, missing may fall through to env, invalid/unreadable denies).
- Coordination reuse: `ArgusGovernanceGate.check_targets()` reads engagement `authorized_scope` (or `resolve_effective_scope`) and delegates every target to `authorize_target(...)` with allowlist/blocked entries; missing/empty/unreadable scope denies.

### 1.14 AEE (Agent Execution Environment)

- `argus-workers/aee/manager.py` `AEEManager`: `request_environment()`, `execute_script()`, `collect_artifacts()`, `finalize_task()`, `cancel()`, `reconcile_abandoned_sessions()`; `ExecutionBudget`/`ResourceAllocator` bound sessions/execution seconds; `_check_scope()` and `_check_engagement_policy()` enforce scope and policy at the execution boundary. Contracts/models in `aee/contracts.py`, `profiles.py`, `workspace.py`, `backend.py`, `persistence.py`.
- Coordination relationship: AEE remains the authoritative isolation/execution boundary. Coordination manages claims, assignments and acceptance only; injected executors must still execute through AEE/tool paths. No second sandbox, budget allocator or egress engine.

### 1.15 Dual graph and C-18 ownership

- `argus-workers/orchestrator_pkg/planning/spec_graph_activation.py` `DualGraphActivator`: `record_recon_asset()`, `record_asset_relationship()`, `record_finding()`, `record_hypothesis()`, `link_evidence_to_entity()`, `link_investigation_entities()`, `query_for_planner()`, `prioritize_plan()`.
- `argus-workers/database/dispatcher_graph.py` exposes dispatcher-owned graph writes (`ensure_asset`, `create_node`, `attach_edge`, `create_todo`, `claim_todo`, `record_stage_gate_event`, etc.) wrapped by `dispatcher_owned`.
- `argus-workers/database/graph_ownership.py` enforces C-18 at runtime (`dispatcher_write_scope`, `require_graph_write_owner`) and statically (`find_import_boundary_violations`); `argus-workers/scripts/check_graph_import_boundary.py` is the CI check.
- Coordination reuse: `coordination/knowledge.py` `KnowledgeBridge` takes a duck-typed port and calls `record_recon_asset`, `record_hypothesis`, `record_finding`; `default_graph_port()` lazily builds `DualGraphActivator` in Postgres mode. Coordination never imports `database.graph_repository`, `database.dispatcher_graph` or `database.graph_ingest`.

### 1.16 Redaction helpers

- `argus-workers/utils/logging_utils.py`: `redact_string()`, `redact_value()`, `redact_tool_arguments()`, `redact_dict()`, `SecretsRedactionFilter`, `RedactedLogger`, `get_redacted_logger()`.
- `argus-workers/spec/redaction.py`: `sanitize_text()`, `sanitize_value()`, `sanitize_record_fields()` for cross-engagement SPEC records, reusing `utils.logging_utils.redact_string` and generalizing target-specific values.
- Coordination reuse: `CoordinationAPI` redacts announcement/note/task/submission/assistance text with `redact_string` and structured payloads with `redact_value` before persistence, marking redacted notes/announcements.

---

## 2. Existing capabilities that need modification / integration points

The design is additive. No existing authoritative service is rewritten and migration 065 alters no existing table.

### 2.1 New coordination package (`argus-workers/coordination/`)

- `db.py` — dialect-neutral `Database`, `Tx`, `?`→`%s` translation, SQLite `BEGIN IMMEDIATE` + WAL/busy timeout, PostgreSQL `READ COMMITTED` transactions, unique-violation helpers, epoch clock helper.
- `schema_sqlite.py` — idempotent SQLite DDL (`COORDINATION_TABLES`, `SCHEMA_SQL`).
- `models.py` — typed enums (`AnnouncementType`, `AssignmentStatus`, `NoteType`, `KnowledgeType`, `ValidationState`, `TaskStatus`, `AgentLifecycle`, `AcceptanceStatus`, `AssistanceStatus`), transition tables, `AgentContext`, `ResourceLimits`, JSON/capability/condition helpers.
- `errors.py` — typed error hierarchy (`CoordinationError`, validation/scope/authorization/identity/claim/lease/dependency/resource/acceptance/governance/not-found/storage errors).
- `identity.py` — `register_runtime_agent`, `agent_context_from_runtime`, `verify_context`, `agent_is_terminated`, `is_terminal_agent`; re-reads registry on each API call so payloads cannot impersonate another agent.
- `store.py` — single persistence surface for `coord_*` tables, events/cursors, claims/leases/recovery, DAG propagation, submissions/reviews, agents, assistance requests.
- `api.py` — only supported agent/commander entry point; derives identity from `AgentContext`, enforces tenant/engagement scope and authorization, validates enums/transitions/limits, redacts, emits metrics/journal events.
- `governance.py` — `GovernanceGate`, `ArgusGovernanceGate`, `PermissiveGovernanceGate`, `EvidenceValidator`, `validate_evidence_refs()`.
- `acceptance.py` — machine-checkable `evaluate_submission()`/`AcceptanceResult` for deliverables, evidence, findings, verification refs, scope and completion conditions (`always`, `min_evidence`, `deliverable`, `min_structured_keys`, `field_required`, `finding_linked`, `verification_ref_present`, `note_published`, `custom`).
- `knowledge.py` — `KnowledgeBridge`/`default_graph_port()` optional dual-graph publication.
- `integration.py` — `CoordinationIntelligence` adapter over SPEC, Incremental Intelligence and `spec.verification_authority`; feature-gated, fail-soft recall/retrieval, fail-closed learning.
- `commander.py` — `CommanderService` strategic loop.
- `supervision.py` — `AgentSupervisor`, `SupervisionPolicy`, `SupervisionReport`, `build_supervisor()`.
- `worker_loop.py` — `AutonomousAgent`, `ExecutorResult`.
- `observability.py` — coordination observability helpers (present in the worktree alongside the above).
- `__init__.py` — public exports.

### 2.2 Integration points into existing systems

- **Governance:** policy → `runtime.engagement_policy.evaluate_execution_gate`; targets → `tools.scope_validator.authorize_target` + `tools.effective_scope.resolve_effective_scope`; evidence → `findings`/`verification_results`/engagement evidence directory.
- **Graph publication:** duck-typed `KnowledgeBridge` port → default `DualGraphActivator` via `orchestrator_pkg.planning.engagement_intelligence` (Postgres only; skipped in local SQLite mode).
- **SPEC / Incremental Intelligence:** lazy access via `spec.service.get_spec_service()`, `incremental_intelligence.service.get_incremental_service()`, `spec.verification_authority`; no schema changes to `spec_experiences` or `incremental_intelligence*`.
- **Telemetry:** lazy `metrics.counters.increment_counter`; best-effort journal append through an injected journal object (`CoordinationAPI._journal`).
- **Tests grouping:** `argus-workers/tests/grouping.py` is the only pre-existing file changed by the foundation commit, registering the coordination suites.
- **Peripheral systems unchanged:** control plane, delegation store, todo orchestration, continuity repository, observation index, verification authority, provenance guard, AEE manager, redaction utilities, metrics counters and existing migrations/tables. Coordination consumes them through adapters/interfaces, not changes to their contracts.

---

## 3. Missing capabilities added by the coordination runtime

Existing systems each own a slice (planner work queues, structured delegation, graph writes, journal, metrics), but none provides a unified agent-facing shared state for autonomous discovery, claiming and coordination without a dispatcher round-trip. The runtime adds:

### 3.1 Five shared-state domains

1. **Announce** — `coord_announcements`, `coord_announcement_acks`; API `publish_announcement`, `read_announcements`, `acknowledge_announcement`, `supersede_announcement`. Types cover directives, objective creation, priority/scope/policy updates, replans, discoveries, blockers and team updates. Only commanders publish authoritative types; ordinary agents publish discovery/blocker/team updates. Supports acknowledgement, expiry, supersession and role filtering.
2. **Assign** — `coord_assignments`; `create_assignment`, `reallocate_assignment`, `release_assignment`, `read_assignments`, `read_assignment_details`, assignment expiry. Assignments establish/extend authority to claim/create work and tie to objective/role/priority/expiry.
3. **Notes** — `coord_notes`; `publish_note`, `read_notes`, `search_notes`, `supersede_note`, `mark_note_stale`. Carries note/knowledge type, evidence refs, confidence/relevance, provenance, validation state, dedupe key, supersession/duplicate/stale markers and `graph_ref`. Notes never become verified findings and raw notes never become durable learning inputs.
4. **Subtasks** — `coord_tasks`, `coord_task_dependencies`, `coord_assistance_requests`; `find_available_subtasks`, `get_task_details`, `create_subtask`, `claim_subtask`, `update_task_progress`, `report_task_blocker`, `request_task_assistance`, `renew_task_lease`, `release_task`, `cancel_task`, `set_task_priority`, `add_task_dependency`, `recover_expired_leases`. Supports capabilities, priority, retries, dedupe, depth/child limits, parent/objective lineage, completion conditions/deliverables/evidence, collaborative/assistance follow-up tasks, waiting/blocked reasons, progress and lease/fencing ownership.
5. **Landed** — `coord_landed`; `submit_landed_work`, `review_submission`, `read_submissions`. Records deliverable summary, structured output, evidence/graph/finding/verification refs, attempts and acceptance checks. Acceptance unlocks dependents but never grants verification.

### 3.2 Typed API and trusted identity

`CoordinationAPI` is the single supported entry point; no raw SQL or client DB credentials reach agents. Every method derives identity from an `AgentContext` built by `coordination.identity` from the registered agent row, and enforces tenant/engagement isolation, commander vs agent authorization, active-assignment or live-claim execution authorization, terminated/cancelled-agent refusal, input validation, redaction, metrics and journal emission.

### 3.3 Autonomous claiming

`CoordinationStore.claim_task()` atomically selects highest-priority eligible work, checks capabilities/dependencies, enforces concurrency bounds and conditionally updates with fresh fencing token/lease. SQLite uses `BEGIN IMMEDIATE`; PostgreSQL uses `SELECT ... FOR UPDATE SKIP LOCKED` plus fencing/status guards. Same live owner re-claim is idempotent; stale workers get `ClaimLostError`/`LeaseExpiredError`. `AutonomousAgent` discovers context, claims, executes, publishes notes/subtasks/assistance/blockers and submits landed work with bounded revisions, without waiting for a commander.

### 3.4 Execution DAG

`coord_task_dependencies` stores `REQUIRED`/`OPTIONAL` edges with cycle rejection (`DependencyCycleError`), existence checks, max-edge limits and status propagation: `READY` only when required prerequisites are `ACCEPTED`; `BLOCKED` while open; `FAILED` (cascading to dependents) when a prerequisite fails/cancels. `add_dependency()` validates and recomputes; completion/submission emits `task.unblocked`/`task.failed`.

### 3.5 Commander

`CommanderService` is an ordinary registered agent with `is_commander=True` and no private mutation path: `establish_mission()` (directive + objective announcements, root tasks, assignments; idempotent via dedupe keys), `observe()`/`investigation_status()`, `evaluate_events()` (durable cursor; separates meaningful progress from heartbeat/lease/progress noise), `tick()` (stagnation, repeated failure, verification rejection, high-confidence discovery), `replan()` (create/reprioritize/cancel via API and publish `INVESTIGATION_REPLANNED`), `recover()` (restore cursor/observation/pending events). Agents continue claiming/submitting if the commander disappears.

### 3.6 Supervisor

`AgentSupervisor`/`SupervisionPolicy`: `heartbeat()` records liveness only and never moves `last_progress_at`; `evaluate()` expires assignments and recovers expired leases independently of liveness, marks active agents `STAGNANT` after the grace window without immediately reclaiming their task, and only force-recovers after the process tree is confirmed terminated (injected `interrupt_agent` callback plus `TERMINATING`/`TERMINATED` lifecycle), preventing overlap. Heartbeat timeout marks `FAILED`, increments failure count and recovers owned tasks preserving attempt history and retry rules.

### 3.7 Acceptance

`coordination/acceptance.py` `evaluate_submission()` validates landed submissions against task-declared requirements and governance/evidence authorities. `review_submission()` lets a commander review pending submissions, but commander acceptance still runs machine checks (custom checks need explicit `acknowledge_custom`). Rejections leave tasks eligible for retry/revision, bounded by `max_retries`.

### 3.8 Observability

- Durable `coord_events` log with monotonic `event_id`, per-engagement ordering, optional idempotency keys, JSON payloads and event vocabulary (`announcement.*`, `assignment.*`, `note.*`, `task.*`, `landed.*`, `agent.*`, `commander.*`).
- Durable consumer cursors `coord_cursors` with `read_events`, `poll_events`, `get_cursor`, `set_cursor`, `last_event_id`, bounded by `max_poll_batch`.
- Structured queries across announcements/assignments/notes/tasks/submissions/agents/assistance/agent status/heartbeats.
- Metrics forwarding via `metrics.counters.increment_counter`; best-effort meaningful event forwarding to continuity journal.

### 3.9 Resource limits

`ResourceLimits` (env-overridable via `ARGUS_COORD_MAX_*`) centralizes non-overridable bounds: concurrent agents/tasks, total tasks, task depth, children per task, retries, lease min/max, creation-rate window, queue size, poll batch, context notes/chars, evidence refs per submission, dependency edges. Enforcement points:

- `claim_task()` — concurrent task/agent limits.
- `_create_task_tx()` — depth, children, total tasks, creation rate, queue and dependency-edge limits.
- `validate_lease_seconds()` — lease bounds.
- `read_events()` / commander polling — poll batch bound.
- API note reads, `CoordinationIntelligence` retrieval and `AutonomousAgent.read_context()` — context note/char bounds.
- `submit_landed_work()` — evidence-ref count bound.
- `max_agent_execution_seconds` is defined for future runtime budget enforcement; no coordination code currently enforces a wall clock on an executing agent (AEE/worker runtime remain the execution budget authority).

---

## 4. Database tables reused vs new coordination tables

### 4.1 Existing tables reused (never modified or duplicated)

Coordination references these only by id/evidence ref and either queries them read-only or delegates to the owning service:

- `engagements` (including local SQLite `engagements`): engagement existence, org ownership, `authorized_scope` reads.
- `findings`, `hypotheses`: evidence/finding reference validation; never written by coordination acceptance.
- `verification_results` (048): verification reference validation and authoritative loading; never written by coordination.
- Exploration graph tables (`graph_assets`, `graph_nodes`, `graph_edges`, `planner_todos`, `planner_todo_dependencies`, `stage_plans`, `stage_gate_events`, etc.): touched only through existing services/`DualGraphActivator` port; coordination stores `graph_ref` on notes and `graph_changes` on submissions.
- `spec_experiences` (055): owned by SPEC; coordination recalls/submits through `SpecService` after verification validation.
- `incremental_intelligence*` (059/060): owned by Incremental Intelligence; retrieved through the service.
- `delegation_*` (038/039), `control_plane_*` (040): untouched.
- `agent_continuity_events` (042): journal target for best-effort event forwarding.
- `agent_observation_index` (051): existing observation/emission authority; not duplicated.
- `metric_counters` (056): coordination metric persistence.

### 4.2 New `coord_*` tables

All identifiers are `TEXT` (engagement ids can be local text ids `ENG-...` or UUIDs; org ids may be UUID or local tenant keys). No foreign keys are declared to authoritative tables — references are id/evidence refs so coordination works on SQLite and PostgreSQL and cannot mutate authoritative rows.

| Table | Domain | Purpose / key columns |
| --- | --- | --- |
| `coord_announcements` | announce | `announcement_id`, org/engagement, author/role, type, title/content, priority, `recipient_roles`, timestamps, expiry, `superseded_by`, `requires_ack` |
| `coord_announcement_acks` | announce | `(announcement_id, agent_id)` + acknowledgement timestamp |
| `coord_assignments` | assign | `assignment_id`, agent/role, objective, responsibility, priority, status (`ASSIGNED`/`RELEASED`/`EXPIRED`/`COMPLETED`), assigned_by, expiry/release fields |
| `coord_notes` | notes | `note_id`, author, source task, note/knowledge type, title/content, evidence refs, confidence/relevance, provenance, validation state, supersession/duplicate/stale/redacted, `graph_ref`, target, dedupe key |
| `coord_tasks` | subtasks | `task_id`, parent/objective, title/description/type, required capabilities, priority/status, owner/role, collaborative flag, timestamps, lease fields, `claim_token`, `fencing_version`, attempts/retries, conditions/deliverables/evidence, failure/cancel/block/wait reasons, dedupe key, depth, supersession, origin note/event, targets, progress, question, assistance request id |
| `coord_task_dependencies` | subtasks | `(task_id, depends_on_task_id)` + `dependency_kind` (`REQUIRED` default / `OPTIONAL`), dependency-side index |
| `coord_landed` | landed | `submission_id`, task/agent/claim token, attempt, summary, structured output, evidence/graph/finding/verification refs, submitted_at, acceptance status/reviewer/rejection/reviewed_at/checks, submission key |
| `coord_agents` | support | `(engagement_id, agent_id)`, org, role, capabilities, lifecycle state, current task, heartbeat/progress/evidence timestamps, failure/retry counts, resource_usage, cancellation state, `is_commander`, termination, session id, progress note, heartbeat sequence |
| `coord_events` | support | `event_id` (BIGSERIAL/autoincrement), org/engagement, event type, agent/task ids, JSON payload, created_at, optional idempotency key; `(engagement_id, event_id)` is the change cursor |
| `coord_cursors` | support | `(engagement_id, consumer)` → `last_event_id`, updated_at |
| `coord_assistance_requests` | support/subtasks | `request_id`, task, requesting agent, required capability, description/evidence/expected deliverable, status, claim/resolve times, `follow_up_task_id` |

Indexes/uniqueness: queue `(engagement_id, status, priority)`, owner/parent lookups, partial unique dedupe `(engagement_id, dedupe_key)`, partial unique claim token, partial unique landed submission key, event idempotency unique index and engagement cursor index.

---

## 5. Required migrations and rollback

### 5.1 PostgreSQL migration 065

File: `argus-workers/database/migrations/065_shared_state_coordination.sql`.

- Creates the eleven `coord_*` tables and indexes with `CREATE TABLE/INDEX IF NOT EXISTS`.
- Schema comments document additive/idempotent intent, `TEXT` identifiers and that coordination references graph/findings/verification/SPEC/incremental intelligence only by id/evidence ref.
- **Runner conventions matched:** filename-sorted application after `064`; no explicit `BEGIN`/`COMMIT` (runner owns transaction); no extension requirement; safe to re-run; no existing table altered.
- **Rollback:** header documents manual reversal:
  `DROP TABLE IF EXISTS coord_assistance_requests, coord_cursors, coord_events, coord_agents, coord_landed, coord_task_dependencies, coord_tasks, coord_notes, coord_assignments, coord_announcement_acks, coord_announcements CASCADE;`
  `runner.rollback_last_migration()` treats SQL rollback as informational, requiring manual application (consistent with other SQL migrations). Stop agents/workers first; dropping coordination tables does not touch authoritative systems, and event/cursor history is lost.

### 5.2 SQLite schema

File: `argus-workers/coordination/schema_sqlite.py`.

- `COORDINATION_TABLES` lists the same eleven tables; `SCHEMA_SQL` mirrors migration 065 with SQLite types (`REAL` timestamps, `INTEGER PRIMARY KEY AUTOINCREMENT` for `event_id`), `IF NOT EXISTS` everywhere, and explains local mode (`~/.argus/assessments/assessments.db` or `ARGUS_COORD_DB`/`ARGUS_LOCAL_DB`) and why coordination shares the local SQLite file with engagements/findings.
- `CoordinationStore.ensure_schema()`: on SQLite executes `SCHEMA_SQL` idempotently (auto-created in local mode/tests); on PostgreSQL checks `to_regclass('public.coord_tasks')` and raises `StorageUnavailable` instructing `python -m database.migrations.runner` if missing.
- **Local rollback:** drop the same `coord_*` tables from local SQLite (or recreate a disposable local assessment DB); authoritative tables untouched.

### 5.3 Migration validation expectations

`tests/grouping.py` registers `test_coordination_migration.py` and `test_coordination_postgres.py`; tests should verify additive idempotent application, table/column expectations, SQLite/PostgreSQL parity and that `ensure_schema()` fails closed on an unmigrated Postgres database.

---

## 6. Existing services that must remain authoritative

Coordination is explicitly not an authority for security truth. Calls into existing systems:

| Authority | Authoritative file(s) | How coordination calls it |
| --- | --- | --- |
| Verification authority | `spec/verification_authority.py`, `database/verification_provenance.py`, `verification_results` (048) | Acceptance validates `verification_refs` against real rows; `submit_spec_candidate()` loads/validates a persisted verification before SPEC learning. Coordination never writes `verification_results`, never upgrades `findings.status`, never treats a landed record as verified. |
| SPEC | `spec/service.py`, `spec/learner.py`, `spec/store.py`, `spec_experiences` (055) | `recall_spec()` calls `SpecService.recall_for_objective()`; `submit_spec_candidate()` calls `SpecService.submit_outcome()` only after verification validation. Raw notes are refused as learning inputs. |
| Incremental Intelligence | `incremental_intelligence/` (`service.py`, `store.py`, `models.py`, `recall.py`, `relevance.py`, `access.py`) | `retrieve_intelligence()` calls `IncrementalIntelligenceService.retrieve(..., purpose="coordination")`; coordination stores no intelligence/version/usage tables. |
| Engagement Policy | `runtime/engagement_policy.py` | `ArgusGovernanceGate.check_policy()` calls `evaluate_execution_gate(engagement_id, tool=..., scope="coordination")`; API mutations call `_require_policy()`; unevaluable policy denies. |
| Scope authorization | `tools/scope_validator.py`, `tools/effective_scope.py` | `check_targets()` reads engagement `authorized_scope` / `resolve_effective_scope()` and calls `authorize_target()` per target; tasks, notes, claims and announcements cannot widen scope. |
| AEE | `aee/manager.py`, `aee/contracts.py`, `aee/persistence.py` | AEE remains isolated execution boundary with budgets, workspaces, policy/scope checks, artifact manifests. Coordination does not create sandboxes/budgets; injected executors must use AEE/tool paths. |
| DispatcherGraph / dual graph | `database/dispatcher_graph.py`, `orchestrator_pkg/planning/spec_graph_activation.py`, `database/graph_ownership.py` | `KnowledgeBridge` calls duck-typed `DualGraphActivator` methods and records only the returned `graph_ref`; `default_graph_port()` is lazy/optional. C-18 forbids direct write-surface imports. |
| Findings/hypotheses repos | `database/sqlite_backend.py`, PostgreSQL repositories, `database/verification_provenance.py` | Acceptance/evidence only reads findings/verifications; coordination never creates/updates finding/hypothesis rows; provenance downgrade rules remain in repositories. |
| Continuity journal/timeline | `agent/continuity_repository.py`, `agent/execution_timeline.py` | `_journal()` optionally appends meaningful coordination events; `coord_events`/`coord_cursors` stay coordination source of truth. Timeline keeps reading the journal. |
| Metrics | `metrics/counters.py`, `metric_counters` (056) | API calls `increment_counter()` for coordination counters; failures ignored so telemetry never blocks coordination. |
| Planner todos/delegation/control plane | `database/graph_repository.py`, `orchestrator_pkg/todo_orchestration/`, `agent/delegation/store.py`, `control_plane/` | Untouched; coordination adds agent-facing shared-state domains and does not replace planner/stage todos, delegation hierarchy or dispatcher jobs. |

---

## 7. Architectural conflicts and how they are resolved

### 7.1 C-18 graph import boundary

**Conflict:** coordination needs to publish discoveries to the asset/investigation graph, but C-18 (`database/graph_ownership.py`, `scripts/check_graph_import_boundary.py`) forbids worker/agent modules from importing `graph_repository`/`dispatcher_graph`/`graph_ingest`.
**Resolution:** `coordination/knowledge.py` uses a duck-typed graph port (`record_recon_asset`, `record_hypothesis`, `record_finding`, `link_evidence_to_entity`), never importing the write surface. `default_graph_port()` lazily imports `EngagementIntelligenceRuntime`/`DualGraphActivator` only when available; failures/absence (including local SQLite) skip graph publication without blocking notes. The static boundary stays green.

### 7.2 PostgreSQL vs SQLite / local mode

**Conflict:** deployments use PostgreSQL while local assessments use SQLite and often have no PostgreSQL engagement/schema; PostgreSQL-only SQL cannot run on SQLite.
**Resolution:** `coordination/db.py` provides one placeholder/transaction layer with dialect-specific backends; `schema_sqlite.py` and migration 065 are explicit twins (same tables/columns, adapted types). `CoordinationStore.from_env()` selects SQLite when `ARGUS_LOCAL_MODE=1` or no `DATABASE_URL` (path: `ARGUS_COORD_DB` → `ARGUS_LOCAL_DB` → `~/.argus/assessments/assessments.db`), else PostgreSQL `DATABASE_URL`. SQLite uses `BEGIN IMMEDIATE` + WAL/busy timeout; PostgreSQL uses `FOR UPDATE SKIP LOCKED` and guarded updates. Epoch-float timestamps plus injected `now` make lease expiry identical on both engines. Graph bridge and some cross-engagement services degrade gracefully in local mode.

### 7.3 Engagement ids text vs UUID

**Conflict:** older PostgreSQL tables use UUID engagement ids/FKs, but local mode uses text ids such as `ENG-...` (documented in migration `026` and `042`); org ids may be UUIDs or local tenant keys.
**Resolution:** all `coord_*` identifiers and `org_id`/`engagement_id` columns are `TEXT` on both engines. Coordination declares no FKs to `engagements` (which would fail for local text ids or SQLite), validating ownership/scope in API and governance via engagement records where available. References to findings/verification/etc. are text ids resolved by authoritative stores, not by type coercion.

### 7.4 Existing planner todos are already a claimable work queue

**Conflict:** `planner_todos`/`planner_todo_dependencies`/`stage_plans` already implement fenced claiming and DAG/evidence rules; a second queue could double-schedule work or fragment authority.
**Resolution:** `coord_tasks`/`coord_task_dependencies` are deliberately an additive agent-facing shared-state queue for self-organizing agents. They do not feed, mutate or replace planner/stage todos, delegation subtasks or control-plane jobs. Planner/stage todos remain owned by orchestrator/`DispatcherGraph`/todo orchestration; delegation remains the structured hierarchy; coordination tasks are created through `CoordinationAPI` with their own dedupe keys and `coord_events`. Operators must not wire both queues to the same logical objective unless a deliberate bridge is added.

### 7.5 No project table — `project_id` on context/access

**Conflict:** the brief mentions project scoping, but Argus has no `projects` table; Incremental Intelligence describes isolation/project scope inside its own context/access model.
**Resolution:** `AgentContext` carries `project_id: str = ""` as a context field (included in `AgentContext.public()`), not as a `coord_*` column; coordination tables scope by `org_id`/`engagement_id`. Project-scoped retrieval/access stays with the owning service (e.g., Incremental Intelligence `ContextProfile`/`EngagementAccess`), which coordination calls without duplicating. No project table is invented.

### 7.6 TUI reads local SQLite, not PostgreSQL

**Conflict:** `Argus-Tui` reads local SQLite state (e.g., `Argus-Tui/packages/opencode/src/argus/engagement/store.ts`, `commands/spec.ts`, `commands/doctor.ts`; the intelligence brief invokes `argus-workers/tools/run_intel_brief.py`, which opens local SQLite when local mode is active). Coordination writes PostgreSQL in deployments and local SQLite in local mode; TUI has no PostgreSQL coordination reader.
**Resolution:** in local mode coordination tables live in the same local SQLite file as engagements/findings (`schema_sqlite.py`), so a future TUI could query them locally. In PostgreSQL deployments TUI does not read `coord_*` tables; briefing/command surfaces must call an API/helper or the existing `run_intel_brief.py` path, not assume direct PostgreSQL access. No TUI change is made.

### 7.7 Continuity journal cursor vs coordination event log

**Conflict:** the continuity journal already has per-engagement monotonic `sequence` and compaction/idempotency semantics; duplicating it could split history, while using it as the coordination change cursor would mix interaction events with coordination state events.
**Resolution:** `coord_events` + `coord_cursors` are the coordination change cursor (`event_id` monotonic per engagement; consumers track their own cursor). `ContinuityJournal` remains canonical ReAct interaction history. `CoordinationAPI._journal()` forwards selected meaningful events best-effort with a coordination idempotency key; timeline/journal behavior is unchanged and a journal outage cannot lose coordination state.

---

## 8. Risks and compatibility concerns

1. **Double scheduling / duplicate work:** planner/stage todos, delegation subtasks, control-plane jobs and `coord_tasks` could schedule the same objective. Mitigations: dedupe keys, idempotent `create_subtask`, unique claim tokens, evented state; coordination does not auto-ingest planner todos or delegation subtasks. Choose one owner per work item or add an explicit bridge later.
2. **Lease semantics and clock injection:** leases compare stored epoch seconds with the caller/store clock (`store.now(now)`), not a database clock; skewed clocks or injected test clocks can make leases look expired/early. Mitigations: one `now` per operation, min/max lease bounds, `fencing_version` guard and `_require_live_claim` on mutations. Keep host clocks synchronized (NTP), never reuse production DB with an artificial clock, and never overlap force-recovery with a still-running process tree (`AgentSupervisor` enforces two-phase stagnation/termination).
3. **Migration safety/idempotency:** migration 065 is additive, has no explicit transaction (runner owns it), and uses `IF NOT EXISTS`. Risk: partial/manual `coord_*` objects or running coordination against unmigrated Postgres (fails closed with `StorageUnavailable`). SQLite `ensure_schema()` executes DDL automatically; conflicting local table names need manual inspection. Rollback is manual drop of `coord_*` tables only; PostgreSQL `rollback_last_migration()` is informational for SQL.
4. **Local-mode behavior:** local SQLite has no PostgreSQL engagement row, so policy/scope/evidence/governance may fall back or deny depending on local `engagements.authorized_scope`; graph bridge is unavailable and SPEC/Incremental Intelligence PostgreSQL services may be disabled/unavailable. Coordination degrades by skipping optional graph publication and returning disabled recall/retrieval, while security checks still fail closed.
5. **Secret leakage:** agent-authored notes/announcements/submissions could contain credentials. Mitigations: text → `utils.logging_utils.redact_string`, structured payloads → `redact_value`; notes/announcements record redaction markers; no raw DB credentials/tokens reach agents. Residual risk: pattern-based redaction may miss novel shapes; combine with AEE egress controls and avoid storing large tool outputs verbatim.
6. **Token exposure:** `coord_tasks.claim_token` is a bearer fencing token returned to the claiming agent and required for heartbeat/progress/release/submit; stored plaintext like existing graph/control-plane tokens. DB read access or oversized logs could expose it. Mitigations: identity from runtime context (never caller `agent_id`), tokens not included in events/payloads, stale-token refusal tests. Database access must stay restricted and raw task rows must not be logged.
7. **Resource exhaustion:** autonomous loops can create many notes/tasks/events. Mitigations: central `ResourceLimits` for concurrent tasks/agents, task count/depth/children, creation rate, queue size, retries, lease bounds, poll batch, context note/char bounds, evidence ref count and dependency edges; `ResourceLimitError` maps to backpressure in `AutonomousAgent`. Residual risk: `max_agent_execution_seconds` is not enforced by the worker loop (AEE budget remains authoritative), caps are per engagement not per process tree, and event-log growth is not compacted. Monitor `coord_tasks`, `coord_events` and coordination metrics.
8. **Backward compatibility:** existing planner todos, delegation, control-plane, continuity journal, SPEC, Incremental Intelligence, AEE and graph paths are unchanged; migration 065 only adds tables. Foundation commit modified only `tests/grouping.py` among existing files; baseline tests `test_graph_claims.py` and `test_sqlite_backend.py` pass (63 passed). Operational risks: small storage/index overhead, extra local SQLite tables, test collection registration, and any future integration mapping coordination tasks onto planner/control-plane work must preserve existing claim/lease semantics.
9. **Governance fail-closed:** production `ArgusGovernanceGate` calls Engagement Policy and scope validator; unavailable authority denies (`GovernanceViolation`/`CoordinationAuthorizationError`). `PermissiveGovernanceGate` is only for focused non-governance unit tests and must not be injected in production.
10. **Identity/privilege escalation:** `AgentContext.identity_source` must be `"runtime"`; `verify_context()` re-checks org, role, capabilities and commander flag against the registered row on every call. Mutation methods never accept caller `agent_id`. Commander-only operations (`cancel_task`, `set_task_priority`, `recover_expired_leases`, `expire_assignments`, assignment management, submission review, authoritative announcement types) enforce the flag.
11. **Note truth inflation:** notes have validation/superseded/stale fields and `graph_ref`, but no path turns a note into a verified finding; acceptance only checks referenced findings/verifications exist and belong to engagement; raw notes are refused as SPEC learning input. Agents may still act on unverified notes — callers must treat `validation_state="unverified"` as planning input and verify through the existing pipeline.
12. **Commander failure/autonomy:** commander is recoverable via durable cursor (`recover()`), and workers continue without it; however replanning is heuristic (stagnation/failure/rejection/high-confidence discovery). Poor thresholds or repeated replans could churn priorities/cancel tasks. Defaults are conservative; tune `CommanderService` thresholds and inspect `commander.*` events.

---

## 9. Exact files and services affected

### 9.1 New package files under `argus-workers/coordination/`

- `__init__.py` — public exports.
- `acceptance.py` — landed-work acceptance checks.
- `api.py` — typed coordination API.
- `commander.py` — commander strategic loop.
- `db.py` — SQLite/PostgreSQL dialect access.
- `errors.py` — typed error hierarchy.
- `governance.py` — policy/scope/evidence bridges.
- `identity.py` — trusted runtime identity.
- `integration.py` — SPEC/Incremental Intelligence adapter.
- `knowledge.py` — duck-typed dual-graph bridge.
- `models.py` — enums, state machines, context, resource limits.
- `schema_sqlite.py` — SQLite coordination DDL.
- `store.py` — single persistence surface.
- `supervision.py` — heartbeat/stagnation/failure supervisor.
- `worker_loop.py` — autonomous agent work loop.
- `observability.py` — coordination observability helpers (present in worktree).

### 9.2 New migration / schema file

- `argus-workers/database/migrations/065_shared_state_coordination.sql` — PostgreSQL `coord_*` tables, indexes, comments and rollback note.
- `argus-workers/coordination/schema_sqlite.py` — SQLite twin DDL.

### 9.3 Tests registered in `argus-workers/tests/grouping.py`

Support code: `argus-workers/tests/coordination_support.py`. Registered suites:

`test_coordination_store.py`, `test_coordination_api.py`, `test_coordination_claims.py`, `test_coordination_dag.py`, `test_coordination_notes.py`, `test_coordination_commander.py`, `test_coordination_supervision.py`, `test_coordination_supervision_recovery.py`, `test_coordination_acceptance.py`, `test_coordination_governance.py`, `test_coordination_observability.py`, `test_coordination_resources.py`, `test_coordination_postgres.py`, `test_coordination_simulation.py`, `test_coordination_integration.py`, `test_coordination_worker_loop.py`, `test_coordination_migration.py`.

At the time of this report, the worktree contains the foundation package plus the newly added commander/integration/observability/supervision/worker-loop modules and corresponding test modules; the remaining registered suites are part of the same additive test surface.

### 9.4 Documentation

- `docs/architecture/argus-shared-state-coordination-discovery.md` — this discovery report (new).
- `argus-workers/coordination/__init__.py` references a companion design document at `docs/architecture/argus-shared-state-coordination-design.md`; implementation documentation should stay consistent with this report and migration comments.

### 9.5 Existing files left unchanged

No existing authoritative file is modified. Unchanged: `argus-workers/database/connection.py`, `database/migrations/runner.py`, `database/sqlite_backend.py`, `database/graph_claims.py`, `database/graph_repository.py`, `database/dispatcher_graph.py`, `database/graph_ownership.py`, `database/verification_provenance.py`; `orchestrator_pkg/` (including `todo_orchestration/` and `planning/spec_graph_activation.py`); `agent/delegation/store.py`, `agent/continuity_repository.py`, `agent/execution_timeline.py`, `agent/observation_index.py`; `control_plane/`; `spec/`; `incremental_intelligence/`; `runtime/engagement_policy.py`; `tools/scope_validator.py`; `tools/effective_scope.py`; `aee/manager.py`; `metrics/counters.py`; `utils/logging_utils.py`; `spec/redaction.py`; all existing migrations and `Argus-Tui` files (including the three modified user files in the original working tree).

---

## Summary

Argus already has authoritative primitives for storage/migrations, fenced claims, stage-plan DAGs, delegation, control-plane dispatch, continuity journaling, observation identity, metrics, SPEC, Incremental Intelligence, verification, Engagement Policy, scope validation, AEE isolation, dual-graph writes and redaction. The shared-state coordination runtime adds an additive, typed, agent-facing coordination layer over a new `coord_*` schema (migration 065 + SQLite twin), reusing those authorities through narrow adapters and preserving C-18, local mode, text engagement ids, existing work queues and backward compatibility. Main open risks are double scheduling if operators wire two work queues to one objective, host clock skew for leases, DB/log exposure of claim tokens despite redaction, and unbounded execution time (AEE remains the execution budget authority).
