# Argus Shared-State Agent Coordination Runtime — Implementation Report

**Branch:** `feat/argus-shared-state-coordination`
**Worktree:** `.worktrees/argus-shared-state-coordination`
**Base SHA:** `deb7fa31f6404aabfc1d7e345826e5f274ef3499`
**Implementation branch commits:** `e02bdbbd`, `a7c2a7ba`, `af542fc4`, `af1f7ab2`, plus the final simulation/documentation commit on this branch (see `git log` — no merge performed).
**Original working tree:** untouched (same 3 user-modified files).

---

## 1. Architecture implemented

A database-coordinated, self-organizing multi-agent investigation runtime in
`argus-workers/coordination/`:

* **Five coordination domains** — `announce` (directives/history/acks),
  `assign` (responsibilities/ownership), `notes` (shared discoveries with
  provenance/evidence/validation state), `subtasks` (dynamic work queue + DAG +
  leases/fencing), `landed` (submissions + acceptance history).
* **Supporting tables** — agent registry (`coord_agents`), durable coordination
  event log with cursor (`coord_events`), durable consumer cursors
  (`coord_cursors`), assistance requests (`coord_assistance_requests`).
* **Typed coordination API** (`CoordinationAPI`) over the store; no agent gets
  database credentials or SQL.
* **Trusted identity** (`AgentContext` from registry, never payload).
* **Governance bridge** (Engagement Policy, target scope, evidence resolver).
* **Autonomous worker loop** (`AutonomousAgent`) with capability discovery,
  transactional claiming, follow-up decomposition, shared-state assistance,
  blockers/handoff, rejection/revision.
* **Commander** (`CommanderService`) for strategic mission/directives/observe/
  replan/tick/recover.
* **Supervision** (`AgentSupervisor`) with heartbeat vs progress, stagnation
  grace, termination confirmation before recovery, failure/lease recovery.
* **Acceptance** (`evaluate_submission`) separate from security verification.
* **Intelligence adapters** (`CoordinationIntelligence`) for SPEC + Incremental
  Intelligence.
* **Observability projections** (`CoordinationObservability`) + metrics counters
  + DB query counter.
* **Resource limits** (`ResourceLimits`) centrally enforced.
* **Deterministic 12-stage simulation** (`coordination/simulation.py`) proving the
  full lifecycle with measured coordination metrics.

Existing Argus authorities remain authoritative and were not duplicated:
Engagement Policy, `scope_validator`/`effective_scope`, AEE, verification
authority + `verification_results` + provenance guard, findings/hypotheses
repositories, Dual Graph (`DispatcherGraph`/`DualGraphActivator`),
SPEC (`SpecService`/`SpecLearner`), Incremental Intelligence, continuity
journal/metrics. The C-18 graph import boundary check passes.

---

## 2. Database design & migration details

* Tables (12): `coord_announcements`, `coord_announcement_acks`,
  `coord_assignments`, `coord_notes`, `coord_tasks`,
  `coord_task_dependencies`, `coord_task_participants`, `coord_landed`,
  `coord_agents`, `coord_events`, `coord_cursors`,
  `coord_assistance_requests`.
* PostgreSQL: `argus-workers/database/migrations/065_shared_state_coordination.sql`
  — additive, idempotent (`IF NOT EXISTS`), no explicit `BEGIN/COMMIT` (runner
  owns the transaction), comments on tables, index/partial-unique-index coverage
  for task discovery, dedupe, claim tokens, events/idempotency, landed submission
  keys, engagement-scoped retrieval, rollback `DROP TABLE` block documented in
  the header.
* SQLite: `coordination/schema_sqlite.py` (same 12 tables/columns), applied
  idempotently at store construction (`ensure_schema`).
* Identifier types are `TEXT` (local engagement ids are not UUIDs); timestamps are
  epoch seconds (`REAL` / `DOUBLE PRECISION`) with one injected clock value per
  operation; JSON payloads are redacted JSON text.
* Dual-schema consistency, required columns, idempotency, migration-runner
  discovery/order and rollback documentation are tested in
  `tests/test_coordination_migration.py`.
* Concurrency: SQLite `BEGIN IMMEDIATE` + guarded conditional `UPDATE ... RETURNING`;
  PostgreSQL `FOR UPDATE SKIP LOCKED` + same guarded update. Concurrent claim
  tests pass on both engines (SQLite 8 threads; PostgreSQL 8 connections via
  ephemeral `pgserver`).
* Rollback strategy: PostgreSQL forward-reversal SQL documented (runner does not
  auto-rollback SQL migrations by repo convention); SQLite additive schema; no
  existing table altered; existing engagement workflows unaffected.

---

## 3. Coordination API implemented

`coordination/api.py` — `CoordinationAPI(store, governance=..., knowledge=...,
metrics=..., journal=..., clock=...)` with methods:

* announcements: `read_announcements`, `acknowledge_announcement`,
  `publish_announcement`, `supersede_announcement`
* assignments: `read_assignments`, `read_assignment_details`,
  `create_assignment`, `reallocate_assignment`, `release_assignment`
* notes: `read_notes`, `search_notes`, `publish_note`, `supersede_note`,
  `mark_note_stale`
* subtasks: `find_available_subtasks`, `get_task_details`, `claim_subtask`,
  `renew_task_lease`, `release_task`, `create_subtask`, `update_task_progress`,
  `add_task_dependency`, `report_task_blocker`, `request_task_assistance`,
  `cancel_task`, `set_task_priority`, `recover_expired_leases`,
  `expire_assignments`
* landed: `submit_landed_work`, `review_submission`, `read_submissions`
* agents/events: `publish_agent_heartbeat`, `read_agent_status`, `read_events`,
  `poll_events`, `read_assistance_requests`
* collaborative ownership: `claim_subtask` joins a live `collaborative=1` task as a
  fenced participant (`coord_task_participants`, distinct token/lease); participants
  progress/renew/release/submit with their own token; acceptance/cancel/recovery
  invalidates all participant tokens (`get_task_details` exposes participants).
* operator dashboard: `argus coordination <engagement_id> [--json|--markdown]`
  (`cli/cmd/coordination.py`, registered in `cli/main.py`) renders the read-only
  `CoordinationObservability` snapshot from the authoritative store.

Security behavior: identity derived from trusted runtime context (no
`agent_id`/`author_id`/`created_by_agent_id`/`owner_agent_id` parameters on
mutations), read vs mutation authorization, commander/assignment/claim
authorization, tenant+engagement isolation, Engagement Policy + target scope
enforcement, evidence validation, redaction, input validation, `security.rejection`
audit events, and per-mutation coordination events. All 12 security invariants
are covered by `tests/test_coordination_governance.py` and the simulation stage 11.

---

## 4. Agent execution / lifecycle integration

* `AutonomousAgent` (`coordination/worker_loop.py`) is the shared-state worker
  loop: bounded `read_context`, `discover_work`, `run_once`, `run`, `execute_task`,
  `heartbeat_only`; executor results carry notes/subtasks/assistance/blocker/
  handoff/landed work, optional `revise()` loop on rejection, `ResourceLimitError`
  → `backpressure`.
* `AgentSupervisor` (`coordination/supervision.py`): lifecycle states
  `CREATED/INITIALIZING/RUNNING/WAITING/BLOCKED/STAGNANT/RECOVERING/COMPLETED/FAILED/TERMINATING/TERMINATED`
  with validated transitions; heartbeat vs progress (`last_heartbeat_at` vs
  `last_progress_at`); failure timeout recovery; two-phase stagnation (mark
  STAGNANT → confirm process interruption → TERMINATING/TERMINATED → recover);
  expired lease recovery; records `agent.failed`, `agent.stagnant`,
  `task.lease_recovered`, `security.rejection`; preserves partial evidence and
  attempt history; state is fully in the DB so supervisor restart resumes.
* Existing `ReActAgent`/`AgentRuntime`/delegation/control plane were not replaced;
  the runtime is integrated through the typed API and the shared store, and
  existing `planner_todos`/delegation state semantics are mapped in the design
  document (§3).

---

## 5. Task claiming, leases and fencing results

* `claim_task`: transactional candidate selection + capability/dependency checks +
  guarded conditional update returning the claimed row; `attempt_count += 1`,
  `fencing_version += 1`, `claim_token` minted, lease from injected clock.
* Idempotent claim for the same live owner; other agents get `None`.
* Renewal/progress/submission require owner + token + non-expired lease; stale
  workers get `ClaimLostError`/`LeaseExpiredError`.
* Recovery clears ownership and bumps fencing so old tokens are invalid; attempts
  bounded by `max_retries`; recovery exhausted → terminal `FAILED` with dependents
  propagated.
* Published tests: `tests/test_coordination_claims.py` (10), concurrent SQLite
  claims, expiry/fencing/no-duplicate-active-execution, restart persistence;
  `tests/test_coordination_postgres.py` (5) on PostgreSQL, all passing.

---

## 6. Task DAG results

Parent/child trees, depth/children limits, dependency gating (blocked tasks not
claimable/not returned by discovery), automatic unlock on acceptance, explicit
failure propagation (cancelled/failed prerequisite → dependent and transitive
descendants `FAILED` with reason), cycle/self-dependency rejection without
persisting, idempotent dedupe creation (+ explicit empty key to allow
duplicates), origin traceability, priority reordering, cancellation/supersession,
restart recovery, diamond DAG readiness.
Tests: `tests/test_coordination_dag.py` (11) and `tests/test_coordination_resources.py`.

---

## 7. Commander integration results

`CommanderService`: mission establishment (directive + objective announcements +
root tasks + assignments, idempotent), observation, durable-cursor event
evaluation, meaningful-progress classification, stagnation detection, replan
(create/reprioritize/cancel + `INVESTIGATION_REPLANNED`), tick triggers
(stagnation/repeated failures/verification rejection/high-confidence discovery)
with evidence-driven reprioritization, recovery after restart. Heartbeats and
bare progress never trigger replan. Commander cannot authorize out-of-scope tasks
or bypass a denying governance gate.
Tests: `tests/test_coordination_commander.py` (10); simulation stages 9.

---

## 8. Shared discovery and dual-graph integration

Cross-agent note visibility, provenance, bounded task-relevant retrieval,
conflicting observations preserved, duplicate detection without destroying
evidence, supersession/stale history, persistence redaction, no automatic
finding/verification creation, engagement-scoped evidence validation. Dual-graph
bridge forwards asset/endpoint discoveries (`record_recon_asset`) and
hypotheses (`record_hypothesis`) through an injected port and stores `graph_ref`;
graph failure never blocks publication; no graph tables duplicated; C-18 boundary
OK.
Tests: `tests/test_coordination_notes.py` (8); simulation stages 3–4.
Limitation: live PostgreSQL dual-graph write through the bridge was not run
(port contract proven; default activator construction is orchestrator-owned).

---

## 9. SPEC and Incremental Intelligence results

`CoordinationIntelligence`: tenant/engagement-scoped SPEC recall; Incremental
Intelligence retrieval preserving tenant/project/access gates; SPEC candidate
submission requires an authoritative verification record validated via
`spec/verification_authority.validate_record`; raw coordination notes cannot
become durable intelligence (`propose_note_lesson` refuses); failed approaches
recallable inside the engagement from notes without becoming verified
cross-engagement intelligence; no new learning tables/engine.
Tests: `tests/test_coordination_integration.py` (8).

---

## 10. Governance integration results

Tested in `tests/test_coordination_governance.py` (17) and simulation stage 11:
task cannot expand scope (including after a directive asks it to), note cannot
grant permission, announcement cannot override policy, assignment cannot
authorize a prohibited tool/policy-denied claim, claim cannot bypass target
validation, no impersonation, expired lease cannot authorize, stale worker
cannot publish, landed cannot forge verification (provenance guard downgrades),
cross-tenant/engagement references rejected, untrusted/malformed inputs rejected,
mutations audited, secrets redacted, duplicate flood contained.

---

## 11. Observability

`CoordinationObservability` read-only projections (`overview`, `agents`,
`coordination`, `task_details`, `event_timeline`, `snapshot`, `markdown`) built
from authoritative backend state; claim tokens stripped; payload redaction;
task/agent/coordination/event timeline reconstruction; snapshot reflects direct
store changes. Metrics counters best-effort. Dashboard/TUI wiring not modified
(see limitations). Tests: `tests/test_coordination_observability.py` (4).

---

## 12. Deterministic multi-agent simulation results

`coordination/simulation.py` + `tests/test_coordination_simulation.py` (2 tests,
both passing, deterministic across two runs). Four independent agents + commander
+ shared SQLite database, no LLM, no network, no sleeps; injected clock.

All stage assertions hold:

| Stage | Result |
| --- | --- |
| 1 initial mission | 4 objectives, 4 assignments, all see directive, each sees only own assignment, cross-engagement invisible |
| 2 independent claiming | 4 claims, 4 unique tasks/tokens, 0 duplicate active owners, 4 claim events |
| 3 discovery + task creation | note published unverified with provenance/evidence, visible to other agent, 3 agent-created follow-ups (not commander), dependencies recorded, 3/3 duplicate probes deduped |
| 4 cross-agent consumption | agent used shared note, dependent task references origin note, BLOCKED while dependency open, DAG updated, consumption latency 0.5 logical s |
| 5 dynamic specialization | assistance request + assistance follow-up task created, infra specialist claimed, requester preserved, original task WAITING, assistance accepted |
| 6 submission/rejection | incomplete rejected with reason, task recoverable, corrected resubmission accepted, evidence preserved, dependent unlocked, 2 submission history entries, accepted ≠ verified |
| 7 agent failure | agent FAILED on heartbeat timeout, task recovered, partial evidence preserved, replacement claimed, stale token rejected, recovery 130 logical s |
| 8 stagnation | heartbeats did not reset progress, grace respected, not recovered before confirmation, no overlap while unconfirmed, only infra-agent interrupted, termination confirmed, task recovered, stale owner rejected, replacement claimed, infra TERMINATED |
| 9 commander interruption | agents completed work without commander (0 commander mutations during absence), scope still enforced, commander restart reconstructed state, replan + priority update published |
| 10 full application restart | announcements/assignments/notes/tasks/dependencies/accepted submissions/agent histories survived; 4 expired tasks recovered; investigation continued post-restart (accepted) |
| 11 governance attacks | all 9 attacks rejected; 5 audited rejections in stage + 7 total; findings unchanged; other tenant task unchanged; forged verification accepted submission but finding unverified |
| 12 investigation completion | 10/10 tasks accepted, 0 failed/open, 5/5 objective roots accepted, coverage 100%, 10 accepted submissions + 1 rejected, 9 notes, 0 verified findings by coordination, forged `VERIFIED` downgraded to `PENDING` |

Summary event counts (one run): `task.created` 10, `task.claimed` 16,
`task.accepted` 10, `task.rejected` 1, `landed.accepted` 10, `note.published` 9,
`task.assistance_requested` 1, `task.lease_recovered` 6, `agent.failed` 1,
`agent.stagnant` 1, `security.rejection` 7, `commander.replanned` 1,
`agent.heartbeat` 14.

---

## 13. Performance and coordination measurements

Methodology: wall-clock `perf_counter` for per-call latency; injected logical
clock for durations/recovery; `store.query_count` (SQL statements) for DB query
volume; durable event-log counts for progress/polling rates. No LLM calls (0)
because the simulation uses deterministic fake agents — this measures the
coordination substrate, not model cost. Values from one representative run
(variation between runs only in wall-clock fields):

| Measurement | Value |
| --- | --- |
| claim latency (ms, count 4) | total 2089.6, avg 522.4, max 2068.6 |
| task completion logical seconds (count 3) | total 650.5, avg 216.8 |
| task creation rate (tasks / logical second) | 0.015 |
| duplicate task rate (dedupe probes) | 1.0 (3/3 identical probes deduped) |
| duplicate execution rate | 0.0 |
| lease recovery logical seconds | 350.5 |
| agent failure recovery logical seconds | 130.0 |
| discovery publication latency (ms avg) | ~4.3 |
| cross-agent discovery consumption latency (logical s) | 0.5 |
| DB query volume (SQL statements) | 1622 |
| coordination poll volume (`read_events` calls) | 10 |
| agent idle logical seconds | 650.5 |
| meaningful progress rate | 0.548 |
| commander intervention frequency (commander-created tasks / total tasks) | 0.4 |
| model calls spent on coordination | 0 |
| context chars read / estimated tokens (chars // 4) | 39874 / 9968 |
| wall clock for full 12-stage simulation | ~2–3 s |

**Baseline comparison (honest):** no before/after benchmark of the old
commander-dispatched path was run against a live model workload in this
environment, so no improvement percentage is claimed. The measured properties of
the new substrate are: 0 model calls for coordination, 0.4 commander-created
task fraction (60% of tasks created by agents themselves from discoveries),
0 duplicate executions, bounded query/poll volume (1622 SQL statements and 10
event-log reads for an entire 12-stage multi-agent investigation), and
deterministic recovery times driven by configured timeouts/lease expiry.

---

## 14. Test commands and exact results

All commands run from `argus-workers/` in the worktree.

```
/Users/mac/Documents/Argus-/argus-workers/venv/bin/python -m pytest tests/test_coordination_*.py -q
=> 188 passed in 46.91s
```

Per suite (collected/executed, all passed):

| Suite | Tests |
| --- | --- |
| `tests/test_coordination_acceptance.py` | 17 |
| `tests/test_coordination_api.py` | 25 |
| `tests/test_coordination_claims.py` | 10 |
| `tests/test_coordination_commander.py` | 12 |
| `tests/test_coordination_dag.py` | 13 |
| `tests/test_coordination_governance.py` | 19 |
| `tests/test_coordination_integration.py` | 8 |
| `tests/test_coordination_migration.py` | 6 |
| `tests/test_coordination_notes.py` | 8 |
| `tests/test_coordination_observability.py` | 5 |
| `tests/test_coordination_postgres.py` | 9 |
| `tests/test_coordination_resources.py` | 13 |
| `tests/test_coordination_simulation.py` | 2 |
| `tests/test_coordination_store.py` | 13 |
| `tests/test_coordination_supervision_recovery.py` | 7 |
| `tests/test_coordination_supervision.py` | 10 |
| `tests/test_coordination_worker_loop.py` | 11 |

PostgreSQL: `tests/test_coordination_postgres.py` ran (not skipped) against an
ephemeral `pgserver` cluster provided by the repository's `pg_dsn` fixture:
`9 passed` (including live dual-graph bridge, collaborative participant paths, concurrent idempotent submission race and full progress/submit/accept/note-stale paths). To run against an external test database:

```
ARGUS_TEST_DATABASE_URL=postgresql://user:<password>@host:5432/argus_test \
  python -m pytest tests/test_coordination_postgres.py -q
```

Migration apply check:
`python -m database.migrations.runner` (or `run_migrations(dsn)`) applies
`065_shared_state_coordination.sql`; verified in the PostgreSQL test.

Lint:

```
/Users/mac/Documents/Argus-/argus-workers/.venv/bin/ruff check coordination tests/test_coordination_*.py tests/coordination_support.py
=> All checks passed!
```

Boundary check:

```
/Users/mac/Documents/Argus-/argus-workers/venv/bin/python scripts/check_graph_import_boundary.py
=> C-18 import boundary OK: no worker/agent module imports the graph write surface.
```

Regression suites executed:

```
pytest tests/test_graph_claims.py tests/test_sqlite_backend.py tests/test_migration.py \
  tests/test_migration_bootstrap.py tests/test_test_grouping.py \
  tests/test_incremental_intelligence_persistence.py \
  tests/test_spec_verification_provenance.py tests/test_spec_tenant_isolation.py \
  tests/test_llms_txt.py tests/test_cli_compliance.py tests/test_cli.py -q
=> 249 passed

pytest tests/test_control_plane.py tests/test_todo_stage_gate.py -q
=> 32 passed, 32 skipped
```

### Skipped tests and reasons

* In the regression run above, 77 tests in `tests/test_task_delegation.py` (and
  related `requires_db` cases in the trio) skipped with
  `DATABASE_URL not reachable in this environment` — the pre-existing skip guard
  when no external PostgreSQL DSN is configured. They are unrelated to the new
  code and were not weakened.
* No coordination test is skipped in the full coordination run; the PostgreSQL
  coordination suite ran against the ephemeral cluster.
* `mypy` could not be run: not installed in the provided environments and the
  repository has no mypy CI target.

---

## 14.1 Final deep-audit hardening

The final audit found and fixed these issues (all covered by new tests):

* **Fencing-token confidentiality** — `claim_token` is stripped from every
  cross-agent read/projection/mutation response that does not belong to the
  caller (available tasks, task details incl. children/submissions/participants,
  submission reads, review/submit/priority/cancel/dependency/assistance/recovery
  responses), plus commander `observe`/`recover`, `list_participants` and
  observability snapshots. Before the fix a collaborative primary's live token
  (and other agents' tokens via task details/submissions) was readable by other
  agents. Tests: `test_claim_tokens_are_never_exposed_by_read_or_other_agent_responses`,
  `test_observe_and_recover_never_expose_claim_tokens`.
* **PostgreSQL ownership races** — task/submission/review/cancel/priority/renew
  paths lock rows with `FOR UPDATE`, lease recovery uses `FOR UPDATE SKIP LOCKED`,
  dependency edges lock both endpoints sorted (blocks concurrent cycle creation),
  recovery updates are `fencing_version`-guarded, progress/release verify their
  guarded row count, and concurrent idempotent submissions use
  `ON CONFLICT DO NOTHING RETURNING` after the task lock.
* **Rejected-task recovery**, **announcement/submission/assignment idempotency**
  and post-creation dependency recomputation (fixed in the prior review round).
* **Limits & redaction** — negative SQL `LIMIT` values clamped; completion
  conditions, question, graph changes and resource usage redacted; structured
  output type validated; cross-tenant rejection audit isolated to registered
  agents; `note.stale` event used for stale transitions.
* **Supervision** — idle agents owning no active task are no longer marked
  `FAILED` by heartbeat timeout (they cannot strand work and can claim later);
  `test_idle_agent_without_task_is_not_failed_by_heartbeat_timeout`.
* **Commander stagnation** — replaced a forward scan capped at `max_scan` events
  (which could see only old events on long investigations) with a single
  `MAX(created_at)` aggregate (`store.latest_event_timestamp`);
  `test_latest_event_timestamp_returns_true_latest_beyond_poll_batch`.
* **Assistance** — progress transitions go through the fenced claim guard
  (stale-token denials audited) and repeated identical requests dedupe onto the
  existing request/follow-up task.
* **Read-only CLI** — `argus coordination --db` refuses a missing file instead of
  creating a new empty database.

## 15. Known limitations / remaining work

1. **TUI screen wiring** — the operator coordination view is available via the
   existing CLI (`argus coordination --json|--markdown`) and the observability
   snapshot API, both verified to reflect authoritative backend state; the
   existing TypeScript TUI dashboard screen was not modified (it reads its own
   local SQLite). Wiring that screen to the new surface is follow-up work.
2. **Live dual-graph write** — now exercised against the real orchestrator-owned
   `DualGraphActivator` on PostgreSQL
   (`test_postgres_real_dual_graph_bridge_writes_asset_and_hypothesis`), in
   addition to the graph-port double and failure-isolation tests.
3. **Collaborative ownership** — implemented via
   `coord_task_participants` (separate fenced token/lease per participant, join/
   progress/renew/release/submit, invalidation on accept/cancel/recovery) and
   covered by `test_collaborative_task_allows_explicit_authorized_multiple_owners`;
   exclusive tasks remain single-owner.
4. **Local-mode policy documents** — existing `_read_policy_document` returns
   `None` in SQLite local mode; policy denial is covered via patched loader/deny
   gate. Deployment PostgreSQL evaluates the recorded policy document normally.
5. **Project-level sharing** — `project_id` is carried on context/access but
   notes/tasks are engagement-scoped; no project-level sharing layer was added
   (Incremental Intelligence's project isolation is preserved).
6. **Stale notes in search** — `read_notes` includes stale by default and
   `search_notes` does not filter `stale`; stale is flagged on the record and
   `retrieve_notes_for_task` excludes it. Callers needing freshness must filter.
7. **Process-tree termination** — delegated to an injected `interrupt_agent`
   callback (existing Argus supervision/AEE owns process management); default
   `None` assumes confirmed termination in in-process simulation.
8. **Budget/watchdog** — concurrency/rate/depth/retry/queue/context/poll/evidence
   limits are enforced; per-engagement monetary budgets and a wall-clock agent
   execution watchdog are left to existing Argus budget/resource management
   (`max_agent_execution_seconds` is configured but not actively enforced by a
   watchdog in this package; supervision handles runaway work via stagnation/lease).
9. **Benchmark baseline** — no live-model before/after comparison was run; no
   improvement figures are claimed, only measured coordination metrics.
10. **mypy/type check** — not run (tool unavailable); target is Python 3.11/3.13
    compatible syntax; `ruff` passes.
