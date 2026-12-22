# Argus Shared-State Agent Coordination Runtime — Design

**Branch:** `feat/argus-shared-state-coordination`
**Worktree:** `.worktrees/argus-shared-state-coordination`
**Base SHA:** `deb7fa31f6404aabfc1d7e345826e5f274ef3499`

This document describes the production architecture implemented in
`argus-workers/coordination/` and the PostgreSQL migration
`argus-workers/database/migrations/065_shared_state_coordination.sql`.
The discovery of the existing architecture and the reuse/modify/conflict analysis
is in `docs/architecture/argus-shared-state-coordination-discovery.md`.

---

## 1. Architectural position

The coordination database is the authoritative coordination substrate. Agents are
independent workers that read shared state, discover and claim work, publish
discoveries and submit results without a commander round-trip.

```
                        ┌──────────────────────────────┐
                        │   ARGUS INVESTIGATION        │
                        │   COMMANDER                  │
                        │   (CommanderService)         │
                        │  • mission / directives      │
                        │  • observe shared state      │
                        │  • evidence-driven replan    │
                        │  • priority / cancel / recover│
                        └───────────────┬──────────────┘
                                        │ typed API only
┌───────────────────────────────────────▼────────────────────────────────────┐
│                    SHARED COORDINATION STATE (SQLite/PostgreSQL)           │
│  announce          assign          notes          subtasks        landed   │
│  coord_announce*   coord_assign*   coord_notes    coord_tasks     coord_*  │
│  coord_announcement_acks                           coord_task_     landed   │
│                                                    dependencies             │
│  supporting: coord_agents · coord_events (cursor) · coord_cursors          │
│              coord_assistance_requests                                     │
└───────────────▲───────────────────────────────▲────────────────────────────┘
                │ typed CoordinationAPI (fenced, audited, redacted)
      ┌─────────┴──────────┐          ┌─────────┴──────────┐
      │ INDEPENDENT AGENTS │          │ AGENT SUPERVISION  │
      │ AutonomousAgent    │          │ AgentSupervisor    │
      │ (worker_loop.py)   │          │ (supervision.py)   │
      │ recon/web/api/infra│          │ heartbeat/stagnation│
      └─────────┬──────────┘          │ lease/crash recovery│
                │                     └─────────┬──────────┘
                │                               │
      ┌─────────▼───────────────────────────────▼───────────────────────────┐
      │ EXISTING ARGUS INTELLIGENCE & GOVERNANCE (authoritative, unchanged)│
      │ Engagement Policy · scope_validator · AEE · verification authority  │
      │ findings/hypotheses · Dual Graph (asset + investigation) · SPEC     │
      │ Incremental Intelligence · continuity journal · metrics counters   │
      └─────────────────────────────────────────────────────────────────────┘
```

Nothing above duplicates an existing system:

| Existing authority | How coordination uses it |
| --- | --- |
| Engagement Policy (`runtime/engagement_policy.py`) | `ArgusGovernanceGate.check_policy` calls `evaluate_execution_gate(..., scope="coordination")` before claims; a denial refuses the claim and is audited. |
| Target scope (`tools/scope_validator.py`, `tools/effective_scope.py`) | `check_targets` delegates parsing/matching to `authorize_target` using the engagement's recorded `authorized_scope` (fail closed when absent). |
| Verification authority (`spec/verification_authority.py`, `verification_results`, `database/verification_provenance.py`) | Landed acceptance never writes findings or verification rows. Only the existing verification pipeline can promote a finding; `guard_persisted_status` still downgrades forged `VERIFIED`. |
| Evidence records (`findings`, `verification_results`, evidence artifacts) | `EvidenceValidator` resolves every evidence ref against real engagement records; no coordination evidence table exists. |
| Dual Graph (`DispatcherGraph`, `DualGraphActivator`, `EngagementIntelligenceRuntime`) | `KnowledgeBridge` forwards note discoveries through a duck-typed graph port (default: orchestrator-owned `DualGraphActivator`). Coordination never imports the dispatcher-owned graph write surface (C-18 boundary check passes). |
| SPEC (`spec/service.py`, `spec/learner.py`) | `CoordinationIntelligence.recall_spec` / `submit_spec_candidate` call the real service; raw coordination notes cannot be promoted (`propose_note_lesson` always refuses). |
| Incremental Intelligence (`incremental_intelligence/service.py`) | `retrieve_intelligence` delegates to the real service and preserves its tenant/project/access gates. |
| Continuity journal + metrics counters | Best-effort forwarding from the API (`journal=`), `increment_counter` for coordination metrics; the coordination event log remains the source of truth for coordination cursors. |
| Findings / hypotheses repositories | Never written by coordination. Acceptance only reads finding ids/status to validate references. |

---

## 2. Database design

### 2.1 Engines and access

One implementation runs on both engines (`coordination/db.py`):

* **SQLite** (local mode, `ARGUS_LOCAL_DB` / `ARGUS_COORD_DB` /
  `~/.argus/assessments/assessments.db`): explicit `BEGIN IMMEDIATE` write
  transactions, `PRAGMA journal_mode=WAL`, `busy_timeout=30000`. Schema created
  idempotently from `coordination/schema_sqlite.py`.
* **PostgreSQL** (deployment `DATABASE_URL`): psycopg2 with `RealDictCursor`,
  standard transactions; the atomic claim uses
  `SELECT ... FOR UPDATE SKIP LOCKED`; schema applied by migration
  `065_shared_state_coordination.sql` through the existing migration runner.

SQL is written once per operation with `?` placeholders and translated to `%s`
for psycopg2. Identifiers are `TEXT` (local engagement ids such as
`ENG-...` are not UUIDs). Timestamps are epoch seconds (`REAL` /
`DOUBLE PRECISION`) so one injected clock value (`now`) governs lease expiry
deterministically in tests/simulation and consistently across engines. JSON
columns are redacted JSON text; only status/priority/dedupe columns are queried
structurally.

### 2.2 Tables (12)

| Table | Domain | Purpose / key fields |
| --- | --- | --- |
| `coord_announcements` | announce | directive/objective/priority/scope/replan/discovery/policy/blocker/team updates; `announcement_id`, `org_id`, `engagement_id`, `author_id`, `author_role`, `announcement_type`, `title`, `content`, `priority`, `recipient_roles`, `created_at`, `expires_at`, `superseded_by`, `requires_ack` |
| `coord_announcement_acks` | announce | `(announcement_id, agent_id)`, `acknowledged_at` |
| `coord_assignments` | assign | `assignment_id`, `engagement_id`, `agent_id`, `role`, `objective_id`, `responsibility`, `priority`, `status` (ASSIGNED/RELEASED/EXPIRED/COMPLETED), `created_at`, `assigned_by`, `expires_at`, `released_at`, `release_reason` |
| `coord_notes` | notes | `note_id`, `org_id`, `engagement_id`, `author_agent_id`, `author_role`, `source_task_id`, `note_type` (DISCOVERY/OBSERVATION/HYPOTHESIS/FAILED_APPROACH/BLOCKER/RELATIONSHIP/RECOMMENDATION), `knowledge_type`, `title`, `content`, `evidence_refs`, `confidence`, `relevance`, `provenance`, `validation_state`, `superseded_by`, `duplicate_of`, `stale`, `redacted`, `graph_ref`, `target`, `dedupe_key`, `created_at` |
| `coord_tasks` | subtasks | 40+ columns: `task_id`, `org_id`, `engagement_id`, `parent_task_id`, `objective_id`, `title`, `description`, `task_type`, `required_capabilities`, `priority`, `status`, `owner_agent_id`, `owner_role`, `collaborative`, `created_by_agent_id`, timestamps, `lease_expires_at`, `lease_heartbeat_at`, `claim_token`, `fencing_version`, `attempt_count`, `max_retries`, `retry_policy`, `completion_conditions`, `required_deliverables`, `required_evidence`, failure/cancel/wait/blocked reasons, `dedupe_key`, `depth`, `superseded_by`, `origin_note_id`, `origin_event`, `targets`, `progress`, `last_progress_at`, `question`, `assistance_request_id` |
| `coord_task_dependencies` | subtasks | `(task_id, depends_on_task_id)` PK, `engagement_id`, `dependency_kind` (REQUIRED/OPTIONAL) |
| `coord_landed` | landed | `submission_id`, `org_id`, `engagement_id`, `task_id`, `agent_id`, `claim_token`, `attempt_number`, `deliverable_summary`, `structured_output`, `evidence_refs`, `graph_changes`, `finding_ids`, `verification_refs`, `submitted_at`, `acceptance_status` (PENDING/ACCEPTED/REJECTED), `reviewer_id`, `rejection_reason`, `reviewed_at`, `acceptance_checks`, `submission_key` |
| `coord_agents` | supporting | PK `(engagement_id, agent_id)`, `org_id`, `role`, `capabilities`, `lifecycle_state`, `current_task_id`, `registered_at`, `last_heartbeat_at`, `last_progress_at`, `last_evidence_at`, `failure_count`, `retry_count`, `resource_usage`, `cancellation_state`, `is_commander`, `terminated_at`, `session_id`, `last_progress_note`, `heartbeat_sequence` |
| `coord_events` | supporting | `event_id` cursor, `org_id`, `engagement_id`, `event_type`, `agent_id`, `task_id`, `payload`, `created_at`, `idempotency_key` (partial unique per engagement) |
| `coord_cursors` | supporting | `(engagement_id, consumer)` PK, `last_event_id`, `updated_at` — durable reconnection cursor (commander, etc.) |
| `coord_task_participants` | subtasks (collaborative) | `(task_id, agent_id)` PK, `engagement_id`, `claim_token`, `lease_expires_at`, `lease_heartbeat_at`, `status` (ACTIVE/RELEASED), `joined_at` — explicit collaborator ownership for `collaborative=1` tasks (distinct fenced token/lease per participant) |
| `coord_assistance_requests` | supporting/self-organization | `request_id`, `task_id`, `requesting_agent_id`, `required_capability`, `description`, `evidence_refs`, `expected_deliverable`, `status` (OPEN/CLAIMED/RESOLVED/CANCELLED), `claimed_by`, `claimed_at`, `resolved_at`, `follow_up_task_id` |

Indexes: task queue `(engagement_id, status, priority)`, owner, parent; notes
`(engagement_id, note_type, created_at)` and dedupe; events
`(engagement_id, event_id)` and idempotency; announcements by engagement/org;
assignments by agent/status; landed by task; agents by lifecycle; assistance by
`(engagement_id, status, required_capability)`.
Partial unique indexes: `coord_tasks(engagement_id, dedupe_key)`,
`coord_tasks(claim_token)`, `coord_events(engagement_id, idempotency_key)`,
`coord_landed(engagement_id, submission_key)` (all `WHERE ... IS NOT NULL`).

### 2.3 Isolation

Every record carries `org_id` and `engagement_id` (or is reachable only through a
parent scoped by both). The typed API derives both from the trusted
`AgentContext`, filters every read by `engagement_id`, and rejects any id that
resolves to another engagement/tenant. No foreign keys cross into existing
tables; coordination records reference findings/verification/graph entities by
id only.

### 2.4 Migration

* PostgreSQL: `database/migrations/065_shared_state_coordination.sql` — additive,
  idempotent (`CREATE TABLE/INDEX IF NOT EXISTS`), no `BEGIN/COMMIT` (runner owns
  the transaction), rollback documented in the header (drop the 12 `coord_*`
  tables). Applied by `python -m database.migrations.runner` or
  `run_migrations(dsn)`.
* SQLite: `coordination/schema_sqlite.py` is applied at store construction
  (`ensure_schema`, `executescript`). Dual schema consistency is tested by
  `tests/test_coordination_migration.py`.
* Rollback strategy: forward-only SQL for PostgreSQL (documented `DROP TABLE`
  block); Python/SQLite schema is additive and data-preserving. Existing
  engagement-resumption workflows are unaffected because no existing table is
  altered.

---

## 3. Task state machine and mapping to existing Argus states

States: `PENDING → BLOCKED → READY → ASSIGNED → RUNNING → WAITING → SUBMITTED →
ACCEPTED | REJECTED → RETRYING → FAILED | CANCELLED`.
Legal transitions are defined once in `coordination/models.py`
(`TASK_TRANSITIONS`); every mutation validates through `validate_task_transition`.

Mapping to existing Argus work states (documented, no duplicate scheduler):

| Coordination state | Existing Argus equivalent |
| --- | --- |
| `READY` / `PENDING` / `BLOCKED` | `planner_todos.status = open/blocked` (claimable work), delegation `created` |
| `ASSIGNED` / `RUNNING` | `planner_todos.status = in_progress`, delegation `running`, control-plane `running` |
| `WAITING` | delegation `waiting` (operator input), planner todo `blocked` with wait reason |
| `SUBMITTED` / `ACCEPTED` / `REJECTED` | new: acceptance is distinct from delegation `finished` and from planner todo `done` |
| `RETRYING` / `READY` after recovery | `planner_todos` lease expiry returns `in_progress` to `open` (`graph_claims.claimable_sql`) |
| `FAILED` / `CANCELLED` | delegation `failed/cancelled`, planner todo `blocked/failed/retired/superseded` |
| `SUPERSEDED` (via cancel + `superseded_by`) | planner todo `superseded` |

The coordination queue is the agent-facing shared-state queue. The existing
`planner_todos` / `delegation_subtasks` / control-plane scheduler remain
authoritative for their orchestrator paths; nothing in this change replaces,
disables or re-dispatches them.

---

## 4. Atomic claiming, leases and fencing

`CoordinationStore.claim_task` (both engines):

1. Bounds: `max_concurrent_tasks` / `max_concurrent_agents` count active tasks
   (`ASSIGNED/RUNNING/WAITING/SUBMITTED`); exceeding them raises
   `ResourceLimitError` (controlled backpressure).
2. Candidate selection: `status IN (READY, PENDING, RETRYING)` OR
   `status IN (RUNNING, ASSIGNED) AND (lease_expires_at IS NULL OR <= now)`,
   ordered by `priority DESC, created_at ASC`, bounded batch of 50.
   PostgreSQL appends `FOR UPDATE SKIP LOCKED`; SQLite holds the `BEGIN IMMEDIATE`
   write lock for the whole transaction.
3. Per candidate: capability match (`required_capabilities ⊆ agent capabilities`,
   commander `allow_any`), then dependencies must all be `ACCEPTED` (optional
   dependencies ignored).
4. Conditional update guarded on `task_id`, `fencing_version` and the eligible
   status/expiry predicate, `RETURNING *`. Only one transaction can win.
5. On success: `status=RUNNING`, `owner_agent_id`, `claim_token` (UUID fencing
   token), `lease_expires_at = now + lease`, `lease_heartbeat_at`, `started_at`,
   `attempt_count += 1`, `fencing_version += 1`; event `task.claimed` (token is
   never written to the event payload).

Fencing:

* `renew_lease` requires owner + exact `claim_token` + non-expired lease, and the
  `UPDATE` repeats the guard (`claim_token = ? AND owner_agent_id = ? AND
  lease_expires_at > ?`) so a stale worker cannot renew.
* `progress_task`, `submit_landed`, `release_task` call `_require_live_claim`
  (owner, token, lease > now, allowed status) — a stale token raises
  `ClaimLostError` / `LeaseExpiredError`.
* Recovery (`recover_expired_leases`, `force_recover_task`) clears owner/token/lease
  and increments `fencing_version`; the old token is invalid immediately.
* Idempotent claim: the same live owner claiming the same `task_id` returns the
  existing claim without incrementing attempts; another agent gets `None` while a
  live lease exists.
* Attempts: `max_retries` (default/clamped to central limit, default 3) bounds
  total attempts (`attempt_count <= max_retries` allows another recovery).
* Recovery of expired leases selects only tasks with `owner_agent_id IS NOT NULL`
  so ownerless dependency-blocked tasks are never promoted.

**Collaborative ownership (explicitly authorized):** a task created with
`collaborative=True` keeps exclusive ownership by default except that another
*assigned, capable* agent may join an already-live collaborative task through the
same transactional claim path. Joining mints a separate fenced `claim_token` and
lease row in `coord_task_participants`; both the primary owner and each
collaborator can progress, renew and submit under their own token, a collaborator
`release_task` removes only that participation, and acceptance/cancellation/
recovery invalidates every participant token. Exclusive tasks (`collaborative=0`)
still admit exactly one live owner. The primary owner remains recorded in
`coord_tasks.owner_agent_id`; `get_task_details` exposes all participants.

**Concurrency hardening (final audit):** on PostgreSQL every write path that
authorises an ownership change locks the task row (`SELECT ... FOR UPDATE` inside
`_require_live_claim`, `renew_lease`, `review_submission`, `cancel_task`,
`set_task_priority`, `force_recover_task`), expired-lease recovery uses
`FOR UPDATE SKIP LOCKED`, dependency insertion locks both endpoints in sorted
`task_id` order (preventing concurrent cycle creation), and recovery updates are
guarded by `fencing_version` so a stale pass cannot overwrite a newer ownership
change. Progress/release updates check their guarded row count and raise
`ClaimLostError` if ownership was lost concurrently. Submission insertion uses
`ON CONFLICT DO NOTHING RETURNING` after locking the task row, so a concurrent
retry of the same `submission_key` waits and returns the original row instead of
racing the partial unique index.

**Engine differences are explicit:** PostgreSQL serialises claimers with
`SKIP LOCKED` (concurrent claimers skip locked candidates instead of waiting);
SQLite serialises with its database write lock (`BEGIN IMMEDIATE` + busy
timeout). Both are proven by concurrent-claim tests
(`tests/test_coordination_claims.py` SQLite, `tests/test_coordination_postgres.py`
PostgreSQL).

---

## 5. Task DAG

* `parent_task_id` gives parent/child trees; `depth` is derived from the parent
  and capped by `max_task_depth`; `max_children_per_task` bounds branching; every
  task has an `objective_id` (root objectives default `"root"`).
* `coord_task_dependencies` is the edge table; `add_dependency` performs an
  explicit cycle check (DFS over existing edges + the new edge) and rejects
  self-dependencies/cycles without persisting.
* Creation with dependencies computes initial status: all `ACCEPTED` → `READY`;
  any `FAILED`/`CANCELLED` → `FAILED` with `dependency_failed:<id>`;
  otherwise `BLOCKED` (`blocked_reason = waiting_dependencies`).
* Acceptance of a task runs `_propagate_dependents_tx` iteratively: dependents
  whose required prerequisites are all `ACCEPTED` become `READY` and emit
  `task.unblocked`; dependents of a failed/cancelled prerequisite become `FAILED`
  with an explicit reason and propagate transitively (no silent permanent block).
* Idempotent creation: a default dedupe key
  (`engagement|parent|objective|task_type|normalised title|targets`) is inserted
  with `ON CONFLICT DO NOTHING RETURNING *`; if the row already exists it is
  returned with `created=False`. `dedupe_key=""` explicitly disables dedupe.
* Task supersession = `cancel_task` (records `cancellation_reason`, clears claim,
  increments fencing, propagates dependent failure) plus optional
  `superseded_by` (schema column) for operators/commander.
* The DAG is fully persisted; a new store/API instance reads it unchanged
  (`test_dag_state_survives_store_and_api_restart`).

---

## 6. Typed coordination API (`coordination/api.py`)

No agent receives database credentials or SQL. Every operation takes
`ctx: AgentContext` as the first argument and never accepts `agent_id`,
`author_id`, `created_by_agent_id` or `owner_agent_id` parameters (verified by
signature test). Operations:

```
read_announcements            acknowledge_announcement
read_assignments              read_assignment_details
read_notes                    search_notes
publish_note                  supersede_note / mark_note_stale
find_available_subtasks       get_task_details
claim_subtask                 renew_task_lease
release_task                  create_subtask
update_task_progress          add_task_dependency
submit_landed_work            review_submission
report_task_blocker           request_task_assistance
read_submissions              read_assistance_requests
publish_agent_heartbeat       read_agent_status
read_events                   poll_events
publish_announcement          supersede_announcement
create_assignment             reallocate_assignment / release_assignment
cancel_task                   set_task_priority
recover_expired_leases        expire_assignments
```

Security model:

* **Identity:** `coordination/identity.py` builds `AgentContext` from the
  registered `coord_agents` row (`register_runtime_agent`,
  `agent_context_from_runtime`). `verify_context` re-reads the registry on every
  call and rejects contexts whose role/capabilities/tenant/commander flag differ
  from the registration, or whose `identity_source != "runtime"`. Forged identity
  raises `IdentityError` and writes a `security.rejection` audit event.
* **Authorization:** reads require a verified registered agent; mutations require
  a non-terminated, non-cancelled agent; commander-only operations check
  `is_commander`; claiming/creating/renewing work requires an active assignment
  (commander exempt); an expired/released assignment cannot claim/create
  (in-flight live claims may still progress/submit/renew until lease expiry).
* **Tenant/engagement isolation:** all reads/writes use `ctx.engagement_id` and
  `ctx.org_id`; ids from another engagement resolve to "not found" in that scope;
  evidence refs from another engagement are rejected explicitly.
* **Governance:** `_require_policy` calls `evaluate_execution_gate` before a
  claim; `create_subtask` and `claim_subtask` call `check_targets`; announcements
  are advisory data and never change scope/policy; `POLICY_UPDATE` announcements
  are commander-only and still advisory.
* **Auditing:** every mutation emits a coordination event; every refusal at an
  authorization/scope/policy/evidence/fencing boundary calls `_audit_denial`
  (`security.rejection` event with redacted detail).
* **Redaction:** titles/content/summaries/structured output/progress are passed
  through `utils.logging_utils.redact_string` / `redact_value` before storage;
  `redacted` flag set when text changed; claim tokens never copied into events.
* **Validation:** enum checks (`AnnouncementType`, `NoteType`, `KnowledgeType`,
  `TaskStatus`), completion-condition validation, priority clamping, dependency
  existence/cycle checks, lease bounds, evidence-ref cap, bounded context reads.
  SQL `LIMIT` values are clamped to positive bounded values; negative limits
  cannot become an unbounded SQLite scan.
* **Fencing-token confidentiality:** `claim_token` is returned only to the owner
  that claimed/renewed the task. Read APIs (`find_available_subtasks`,
  `get_task_details`, `read_submissions`), commander observations, review
  responses and assistant-task/priority/cancel/dependency responses strip it;
  `coord_task_participants` read projections omit it; observability strips it
  recursively.

---

## 7. Landed work acceptance vs verification

`coordination/acceptance.py` evaluates a submission against the task's declared
requirements: non-empty deliverable, evidence refs resolve to engagement records,
`required_evidence` count, `required_deliverables` present in structured output,
finding ids belong to the engagement, verification refs resolve, scope compliance
(`check_targets` on task targets), and machine-checkable conditions (`always`,
`min_evidence`, `deliverable`, `min_structured_keys`, `field_required`,
`finding_linked`, `verification_ref_present`, `note_published`, `custom`).
`custom` conditions require a commander's explicit `acknowledge_custom=True`
review, but machine checks still run and cannot be waived.

`submit_landed_work` records the submission under a live fenced claim, then
auto-accepts or rejects it; rejection records actionable reasons, transitions the
task to `REJECTED`, extends the owner's claim by a correction grace window so the
same agent can fix and resubmit, and preserves all submissions. Acceptance moves
the task to `ACCEPTED`, clears the claim, unlocks dependents and emits
`landed.accepted` / `task.accepted`.

**Separation:** acceptance never writes to `findings` or `verification_results`,
never sets `VERIFIED`/`CONFIRMED`, and ignores verification claims embedded in a
submission's structured output. Only the existing Argus verification authority
(`spec/verification_authority.py`, `verification_results`, provenance guards)
can establish verified findings.

---

## 8. Agent lifecycle and supervision (`coordination/supervision.py`)

Lifecycle states: `CREATED → INITIALIZING → RUNNING → WAITING/BLOCKED → STAGNANT
→ RECOVERING → COMPLETED/FAILED → TERMINATING → TERMINATED` (validated by
`AgentLifecycleTransitions`).

`AgentSupervisor.evaluate(engagement_id, now)`:

1. Expires assignments and recovers expired leases
   (`store.recover_expired_leases`, independent of agent liveness).
2. **Failure:** no heartbeat for more than `failure_timeout_seconds` → agent
   `FAILED`, `failure_count += 1`, every owned active task recovered via
   `force_recover_task(reason="agent_failed")` (requeued while attempts remain,
   otherwise `FAILED` with dependents propagated).
   An idle agent that owns **no** active task is never failed by a heartbeat
   timeout (it cannot strand work), so it can still claim work later without
   manual lifecycle repair; its heartbeat age remains visible to operators.
3. **Stagnation:** agent owns an active task and `now - last_progress_at >
   stagnation_grace_seconds` while heartbeats are still recent. Heartbeats never
   update `last_progress_at`, so heartbeats alone do not reset stagnation. First
   pass marks the agent `STAGNANT`; the task is **not** recovered yet. A later
   pass invokes `interrupt_agent(agent_id, reason)`. Only when termination is
   confirmed (`True`, or no callback wired) does the supervisor mark the agent
   `TERMINATING → TERMINATED`, cancel its mutation rights, and recover its task.
   If confirmation fails, the task stays owned (`pending_interruptions`), so a
   replacement cannot overlap a still-running predecessor.
4. Only affected agents are interrupted; unrelated agents' lifecycles are
   untouched.
5. Partial evidence (notes, `task.progress`, submission history) is preserved;
   attempt counters/fencing history remain on the recovered task;
   supervisor state is entirely in the database so a new supervisor resumes.

`force_recover_task` is the single recovery path (also used for stagnation):
clears owner/claim/lease, increments `fencing_version`, requeues or fails.

---

## 9. Autonomous worker loop (`coordination/worker_loop.py`)

`AutonomousAgent(api, ctx, executor)`:

* `read_context()` — bounded announcements (acks required ones), own active
  assignments, recent notes from other agents bounded by `max_context_notes` /
  `max_context_chars`, available subtasks, matching open assistance requests.
* `discover_work()` — `find_available_subtasks` filtered by capabilities,
  dependencies, live ownership, expired leases.
* `execute_task(task)` — claims (idempotent for own claim), heartbeats, calls the
  injected executor, then applies `ExecutorResult`: progress updates, notes,
  follow-up subtasks (parent/objective inherited, optional dependency on current
  task), assistance request, blocker report, handoff release, or landed
  submission. Rejections run an optional `executor.revise(...)` loop (max 2) with
  the same token and submission history preserved. `ResourceLimitError` yields
  `outcome="backpressure"` instead of crashing.
* `run(max_tasks)` — loops claim → execute → search again for additional work,
  without commander instruction; duplicate-avoidance falls out of exclusive
  claims and terminal states.
* Shared-state assistance replaces direct messaging: `request_task_assistance`
  publishes an assistance record + a claimable follow-up task carrying the
  required capability; a specialist discovers and claims it, marking the request
  `CLAIMED`.

---

## 10. Commander (`coordination/commander.py`)

`CommanderService(api, commander_ctx)` owns strategy only:

* `establish_mission(directive, objectives, assignments)` — publishes the
  engagement directive + objective announcements, creates root objective tasks
  (dedupe `objective:<id>` for idempotent restart), creates assignments, emits
  `commander.mission_established`.
* `observe()` — authoritative snapshot: objectives by classification, task
  counts, blocked/ready tasks, agents, note counts, submission counts, pending
  commander-cursor events.
* `evaluate_events(now)` — bounded durable-cursor poll; classifies meaningful
  progress (new notes/discoveries, accepted tasks, landed acceptances, task
  creation/unblocking, assistance requests, commander replans, finding/asset
  events) versus non-progress (`agent.heartbeat`, `task.lease_renewed`, bare
  progress). Stagnation = unfinished non-terminal tasks and no meaningful progress
  within `stagnation_window_seconds`.
* `replan(reason, create_tasks, reprioritize, cancel_tasks)` — applies changes via
  the typed API and publishes `INVESTIGATION_REPLANNED`; cancelling never destroys
  evidence; cursor advances to the replan.
* `tick(auto_replan=True)` — evaluates triggers (stagnation, repeated task
  failures, verification rejection, high-confidence discovery) and performs a
  modest evidence-driven replan (reprioritize tasks tied to discovered targets +
  announcement), never fabricating work for heartbeats alone.
* `recover()` — a fresh commander after restart reloads the durable cursor,
  observations and pending events without losing state.
* All mutations go through the typed API with the commander context, so the
  commander cannot authorize out-of-scope/policy-violating execution.

---

## 11. Events, cursors, polling (`coordination/store.py`)

* Durable `coord_events` with monotonic `event_id` per database (global) and
  bounded reads `read_events(engagement_id, after_event_id, limit, event_types)`
  capped at `limits.max_poll_batch` (default 100).
* `coord_cursors` stores `(engagement_id, consumer) → last_event_id`;
  `poll_events(..., advance=True)` reads after the durable cursor and advances it.
  Lost wake-ups/restarts resume from the cursor; the database is the source of
  truth (events are not notifications).
* Events are idempotent via optional `idempotency_key` (partial unique index).
* Polling/notification activity is bounded by the batch cap and resource limits;
  no full-table scans (queries use indexed engagement/status columns; note search
  uses bounded `instr` substring with limit). Commander stagnation detection uses
  a single `MAX(created_at)` aggregate (`latest_event_timestamp`) rather than a
  forward page scan, so it stays correct for histories larger than one poll batch.
* Key event vocabulary: announcement.*, assignment.*, note.*, task.created/claimed/
  lease_renewed/lease_recovered/progress/waiting/blocked/assistance_requested/
  submitted/accepted/rejected/failed/cancelled/released/priority_changed/
  dependency_added/unblocked, landed.*, agent.registered/heartbeat/progress/
  lifecycle/stagnant/failed/recovered/cancelled, commander.mission_established/
  replanned, security.rejection.

---

## 12. Resource management (`coordination/models.py::ResourceLimits`)

Central `ResourceLimits` (env-overridable `ARGUS_COORD_*`, frozen dataclass,
never writable by agents) enforced in the store/API:

`max_concurrent_agents` (16), `max_concurrent_tasks` (12),
`max_tasks_per_engagement` (500), `max_task_depth` (6),
`max_children_per_task` (20), `max_retries` (3), `max_lease_seconds` (900),
`min_lease_seconds` (2), `task_creation_window_seconds` (60) /
`max_task_creation_per_window` (120), `max_queue_size` (400),
`max_poll_batch` (100), `max_context_notes` (50), `max_context_chars` (12000),
`max_agent_execution_seconds` (1800), `max_evidence_refs_per_submission` (50),
`max_dependency_edges` (50).

Backpressure is explicit (`ResourceLimitError` with `limit` name); saturation does
not corrupt state (verified by resource tests).

---

## 13. Shared discovery and dual-graph bridge (`coordination/knowledge.py`)

* Notes carry provenance (`source_agent`, `source_role`, `source_task`,
  engagement/org, timestamp, evidence refs, note/knowledge type, schema version),
  confidence, relevance, `validation_state` (default `unverified`, never
  automatically verified), duplicate detection (`duplicate_of` while preserving
  both rows + evidence), supersession (`superseded_by`) and staleness (`stale`).
* Conflicting observations are independent rows — never overwritten.
* `KnowledgeBridge` maps asset/endpoint/service/technology/auth discoveries to
  the asset graph via `record_recon_asset(...)` and hypotheses/angles to the
  investigation graph via `record_hypothesis(...)`, storing the returned
  `graph_ref` on the note. The default port is the orchestrator-owned
  `DualGraphActivator` (`default_graph_port`, lazily built from
  `EngagementIntelligenceRuntime._default_graph()`), so the coordination package
  never imports the graph write surface. Graph failure never blocks note
  publication.
* Coordination never becomes a second graph database (no graph tables created or
  written directly).

---

## 14. SPEC and Incremental Intelligence integration (`coordination/integration.py`)

`CoordinationIntelligence` wraps existing services, feature-flag aware:

* `recall_spec(ctx, objective, ...)` → `SpecService.recall_for_objective` with
  engagement + tenant; returns bounded results or disabled result.
* `retrieve_intelligence(ctx, ...)` → `IncrementalIntelligenceService.retrieve`
  (tenant/project/access gates enforced by the service).
* `submit_spec_candidate(ctx, verification_result_id=..., ...)` → loads the
  authoritative verification record via `spec.verification_authority`, validates
  it with `validate_record`, then submits an `OutcomeSubmission` through
  `SpecService.submit_outcome`. Missing/invalid/foreign records are refused.
* `propose_note_lesson(ctx, note_id)` always refuses: raw coordination notes
  cannot become durable cross-engagement intelligence.
* `retrieve_notes_for_task` gives bounded task-relevant context and excludes
  superseded/stale notes.
* No learning engine, experience table or intelligence table is added.

---

## 15. Observability (`coordination/observability.py`)

Read-only `CoordinationObservability(store)` projections from authoritative state:
`overview` (objectives active/completed/blocked + coverage + DAG counts),
`agents` (lifecycle, heartbeat capture age vs meaningful progress age,
resources, failures), `coordination` (active announcements, assignments, notes by
type, queue buckets, open assistance), `task_details` (parent/dependencies/
children/owner/attempts/lease/requirements/submission & acceptance history/
related events), `event_timeline` (ordered, redacted), `snapshot` and `markdown`.
`claim_token` is stripped; payloads passed through `redact_value`.

The existing TUI dashboard reads its own local SQLite and is **not** modified in
this change; the snapshot/markdown/JSON API is the integration surface available
to UI/telemetry consumers. Metrics counters are incremented best-effort via
`metrics.counters.increment_counter` (`argus.coordination.*`).

---

## 16. Configuration

| Variable | Meaning | Default |
| --- | --- | --- |
| `ARGUS_COORD_DB` | SQLite path for coordination tables in local mode | `ARGUS_LOCAL_DB` or `~/.argus/assessments/assessments.db` |
| `DATABASE_URL` | PostgreSQL DSN when not in local mode | — |
| `ARGUS_LOCAL_MODE` | Force local SQLite mode | unset |
| `ARGUS_COORD_MAX_CONCURRENT_AGENTS` | see §12 | 16 |
| `ARGUS_COORD_MAX_CONCURRENT_TASKS` | | 12 |
| `ARGUS_COORD_MAX_TASKS` | | 500 |
| `ARGUS_COORD_MAX_TASK_DEPTH` | | 6 |
| `ARGUS_COORD_MAX_CHILDREN` | | 20 |
| `ARGUS_COORD_MAX_RETRIES` | | 3 |
| `ARGUS_COORD_MAX_LEASE_SECONDS` / `ARGUS_COORD_MIN_LEASE_SECONDS` | | 900 / 2 |
| `ARGUS_COORD_MAX_TASK_CREATION_PER_WINDOW` | | 120 |
| `ARGUS_COORD_MAX_QUEUE` | | 400 |
| `ARGUS_COORD_MAX_POLL` | | 100 |
| `ARGUS_COORD_MAX_CONTEXT_NOTES` / `ARGUS_COORD_MAX_CONTEXT_CHARS` | | 50 / 12000 |
| `ARGUS_COORD_MAX_EVIDENCE_REFS` | | 50 |
| `ARGUS_COORD_MAX_DEPENDENCIES` | | 50 |

---

## 17. File map

| File | Role |
| --- | --- |
| `coordination/errors.py` | typed error hierarchy |
| `coordination/models.py` | enums, state machines, `AgentContext`, `ResourceLimits`, completion-condition validation |
| `coordination/schema_sqlite.py` | SQLite DDL (12 tables) |
| `coordination/db.py` | SQLite/PostgreSQL transaction adapters, query counter |
| `coordination/store.py` | authoritative store: all five domains, claim/lease/fencing, DAG propagation, recovery, events/cursors, agents, assistance |
| `coordination/identity.py` | trusted runtime identity + registry verification |
| `coordination/governance.py` | Engagement Policy/scope/evidence bridge |
| `coordination/knowledge.py` | dual-graph bridge |
| `coordination/acceptance.py` | landed-work acceptance checks (never verification) |
| `coordination/api.py` | typed coordination API with auth, validation, redaction, audit |
| `coordination/supervision.py` | lifecycle, heartbeat, stagnation, failure/lease recovery |
| `coordination/worker_loop.py` | autonomous agent work discovery/execution loop |
| `coordination/commander.py` | strategic mission/observe/replan/tick/recover |
| `coordination/integration.py` | SPEC + Incremental Intelligence adapters |
| `coordination/observability.py` | operator projections (JSON/markdown), redacted |
| `coordination/simulation.py` | deterministic 12-stage multi-agent investigation + measurements |
| `database/migrations/065_shared_state_coordination.sql` | PostgreSQL migration |
| `tests/test_coordination_*.py` (17 files) | 188 tests across unit/DB/concurrency/security/failure/restart/simulation |
| `cli/cmd/coordination.py`, `cli/main.py` | `argus coordination` read-only operator dashboard over the authoritative store |
| `tests/coordination_support.py` | real SQLite harness with injected clock |
| `tests/grouping.py` | explicit test-group registration for the new suites |

---

## 18. Known limitations / deliberately deferred

1. **TUI screen wiring** — the operator coordination view is available through
   the existing CLI (`argus coordination --json|--markdown`) and the observability
   snapshot API (both verified to reflect authoritative backend state), but the
   existing TypeScript TUI dashboard screen was not modified (it reads its own
   local SQLite). Wiring that screen to the new CLI/MCP surface is follow-up work.
2. **Live dual-graph write** — `KnowledgeBridge` is verified both with a graph-port
   double and against the real orchestrator-owned `DualGraphActivator` on
   PostgreSQL (`test_postgres_real_dual_graph_bridge_writes_asset_and_hypothesis`:
   a note writes `graph_assets` and `graph_nodes`), and graph failure never blocks
   note publication. PostgreSQL tests use the repository's ephemeral `pgserver`
   fixture in this environment.
3. **Local-mode policy document** — existing Argus `_read_policy_document` returns
   `None` in SQLite local mode by design; Engagement Policy denial tests therefore
   use the real gate with a patched loader/denying gate. PostgreSQL deployments
   evaluate the recorded policy document normally.
4. **Project-level sharing** — `project_id` is carried on the context/access
   models but coordination notes/tasks are engagement-scoped; no project-level
   sharing layer was added (engagement isolation is stricter). Incremental
   Intelligence's own project isolation is preserved.
5. **Stale notes in search** — `read_notes` includes stale notes by default and
   `search_notes` does not filter stale rows (stale is identified on the record);
   `retrieve_notes_for_task` excludes stale/superseded rows. Callers that require
   fresh data should filter `stale == False`.
6. **Process-tree interruption** — the supervisor delegates actual process
   termination to an injected `interrupt_agent` callback (existing Argus
   supervisor/AEE process management is not duplicated); default `None` assumes
   confirmed termination for in-process simulations.
7. **Budget economics** — concurrency/rate/depth/retry/queue/context/poll limits
   are enforced; per-engagement monetary budgets and a wall-clock execution
   watchdog are left to existing Argus budget/resource management.
8. **Migrations rollback** — SQL rollback is documented (`DROP TABLE` block /
   forward reversal migration, matching repo convention) rather than automatically
   executed by the runner (which only auto-rolls-back Python migrations).
