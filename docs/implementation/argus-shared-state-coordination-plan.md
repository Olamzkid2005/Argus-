# Argus Shared-State Coordination — Implementation Plan & Execution Record

**Status:** implemented and tested in the isolated worktree.
**Branch:** `feat/argus-shared-state-coordination`
**Worktree:** `.worktrees/argus-shared-state-coordination`

---

## 0. Repository isolation

| Item | Value |
| --- | --- |
| Original branch | `master` |
| Original HEAD SHA | `deb7fa31f6404aabfc1d7e345826e5f274ef3499` |
| Original working tree (user changes, untouched) | `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts`, `Argus-Tui/packages/opencode/test/argus/unit/argus-intelligence.test.ts`, `argus-workers/tools/run_intel_brief.py` |
| Implementation branch | `feat/argus-shared-state-coordination` |
| Worktree | `/Users/mac/Documents/Argus-/.worktrees/argus-shared-state-coordination` |
| Base SHA | `deb7fa31f6404aabfc1d7e345826e5f274ef3499` |
| Auto-merge | not performed |
| Original working tree after work | unchanged (same 3 modified files) |

The worktree was created with `git worktree add -b feat/argus-shared-state-coordination .worktrees/argus-shared-state-coordination deb7fa31...`. All implementation and tests ran in the worktree. Existing Argus worktrees (`.worktrees/*`) were inspected before creating a new one; none matched this branch.

Baseline test command/result before any change:

```
cd argus-workers && python -m pytest tests/test_graph_claims.py tests/test_sqlite_backend.py -q
63 passed in 1.64s
```

Test interpreter used throughout (worktree has no own venv):
`/Users/mac/Documents/Argus-/argus-workers/venv/bin/python -m pytest ...`
(Lint: `/Users/mac/Documents/Argus-/argus-workers/.venv/bin/ruff check ...`.)

---

## Phase 0 — Discovery and baseline

* Inspected agent execution (`agent/react_agent.py`, `agent_runtime.py`,
  `delegation/*`, `swarm.py`, `blitz/*`), task management (`control_plane/*`,
  `orchestrator_pkg/todo_orchestration/*`, `planning/*`), database
  (`database/connection.py`, `migrations/runner.py`, `sqlite_backend.py`,
  `init/01-schema.sql`, recent migrations), investigation state
  (`graph_repository.py`, `dispatcher_graph.py`, `spec_graph_activation.py`,
  findings/hypotheses repos), intelligence (`spec/*`,
  `incremental_intelligence/*`), governance (`runtime/engagement_policy.py`,
  `tools/scope_validator.py`, `tools/effective_scope.py`, AEE,
  `spec/verification_authority.py`, `database/verification_provenance.py`),
  observability (`agent/continuity_repository.py`,
  `agent/execution_timeline.py`, `agent/observation_index.py`,
  `metrics/counters.py`, `metrics/feedback.py`, TUI dashboard paths).
* Output: `docs/architecture/argus-shared-state-coordination-discovery.md`.
* Decision: build the coordination layer as a new Python package
  `argus-workers/coordination/` on the existing SQLite/PostgreSQL database
  infrastructure, reusing claim/fencing vocabulary from `database/graph_claims.py`
  and event/cursor patterns from the continuity journal; do not duplicate
  schedulers, graph, evidence, verification or learning engines.

## Phase 1 — Shared-state foundation

* Added `coordination/errors.py`, `models.py`, `schema_sqlite.py`, `db.py`,
  `store.py` core (events/cursors, announcements, assignments, notes).
* Added PostgreSQL migration `database/migrations/065_shared_state_coordination.sql`
  (11 `coord_*` tables, indexes, partial unique indexes, comments, rollback note).
* Added `coordination/identity.py` (`AgentContext`, `register_runtime_agent`,
  `verify_context`) and `coordination/governance.py`
  (`ArgusGovernanceGate`, `EvidenceValidator`, `validate_evidence_refs`).
* Tenant/engagement scoping enforced on every operation; `org_id`/`engagement_id`
  stored on every row and always derived from the trusted context.
* Status: complete.

## Phase 2 — Task ownership and claiming

* Implemented `_create_task_tx`, dependency/cycle checks, `claim_task`,
  `renew_lease`, `release_task`, `progress_task`, `_propagate_dependents_tx`,
  `recover_expired_leases`, `force_recover_task`, `cancel_task`,
  `set_task_priority`.
* SQLite claim = `BEGIN IMMEDIATE` write transaction + guarded conditional
  `UPDATE ... RETURNING`; PostgreSQL claim = `FOR UPDATE SKIP LOCKED` + same
  guarded update. Leases use one injected clock (`now`) per operation, defaulting
  to real time. Fencing token (`claim_token`) + `fencing_version` prevent stale
  workers from renewing/progressing/submitting.
* Status: complete; concurrency proven on both engines.

## Phase 3 — Autonomous task discovery

* `find_available_subtasks`, capability filtering, dependency satisfaction,
  expired-lease candidate inclusion, `AutonomousAgent.discover_work/run_once/run`.
* Status: complete.

## Phase 4 — Dynamic task decomposition

* Parent/child trees, `depth`, `coord_task_dependencies`, cycle rejection,
  dedupe/idempotent creation, explicit failure propagation, origin traceability,
  collaborative ownership (`collaborative` flag + `coord_task_participants` with
  per-participant fenced tokens; exclusive tasks remain single-owner),
  (`origin_note_id`, `origin_event`, `created_by_agent_id`), priority changes,
  cancellation/supersession.
* Status: complete.

## Phase 5 — Shared investigation knowledge

* `coord_notes` with provenance, evidence refs, confidence/relevance,
  validation state (never auto-verified), duplicate detection, supersession,
  staleness, redaction.
* `EvidenceValidator` resolves refs against real `findings` /
  `verification_results` / evidence artifacts; cross-engagement refs rejected.
* `KnowledgeBridge` (`coordination/knowledge.py`) forwards discoveries to the
  existing asset/investigation graph via a duck-typed port (default
  orchestrator-owned `DualGraphActivator`); no graph write-surface import.
* Status: complete; live PostgreSQL dual-graph write proven by
  `test_postgres_real_dual_graph_bridge_writes_asset_and_hypothesis`.

## Phase 6 — Self-organizing agents

* `AutonomousAgent` (`worker_loop.py`) with bounded context read, claim,
  execution, follow-up subtasks, notes, assistance requests, blockers, handoff,
  rejection/revision loop, backpressure handling.
* Assistance requests are shared-state records + claimable follow-up tasks, not
  direct messages.
* Status: complete.

## Phase 7 — Commander integration

* `CommanderService` (`commander.py`): `establish_mission`, `observe`,
  `evaluate_events`, `replan`, `tick`, `recover`, `investigation_status`.
* Meaningful progress excludes heartbeats/bare progress; stagnation detection is
  evidence-driven; commander mutations go through the typed API.
* Status: complete.

## Phase 8 — Supervision and recovery

* `AgentSupervisor` (`supervision.py`) with lifecycle states, heartbeat vs
  progress separation, failure timeout, two-phase stagnation (advertise → confirm
  interruption → terminate → recover), lease recovery, attempt/fencing history,
  partial evidence preservation, restart resilience.
* `store.record_agent_failure/record_agent_retry` bookkeeping; `coord_agents`
  lifecycle columns.
* Store fixes applied after worker review: rejected-claim progress allowed,
  owned-only lease recovery, PG boolean `CASE WHEN` parameters.
* Status: complete.

## Phase 9 — Acceptance and verification

* `coordination/acceptance.py` + `submit_landed_work` / `review_submission`.
* Acceptance is separate from verification: no findings/verification writes;
  forged `VERIFIED` claims in structured output ignored; provenance guard intact.
* Status: complete.

## Phase 10 — Intelligence and governance

* `coordination/integration.py` wraps SPEC and Incremental Intelligence with
  feature-flag awareness, tenant/engagement scoping, authoritative verification
  requirement for SPEC submissions and explicit refusal to promote raw notes.
* Governance: `evaluate_execution_gate` on claims, `authorize_target` scope checks
  on task creation/claim, announcement authority, injectable `GovernanceGate`
  test seam, `security.rejection` audit events, secret redaction.
* Status: complete.

## Phase 11 — Observability and resource management

* `CoordinationObservability` read-only projections (`overview`, `agents`,
  `coordination`, `task_details`, `event_timeline`, `snapshot`, `markdown`),
  claim-token stripping, redaction; `argus coordination` CLI operator dashboard
  over the authoritative store (`cli/cmd/coordination.py`).
* `ResourceLimits` central enforcement (concurrency, depth, children, total,
  creation rate, queue saturation, retry/exhaustion, lease bounds, poll batch,
  context notes/chars, evidence refs, dependency edges).
* Metrics counters best-effort (`argus.coordination.*`); DB query counter
  (`store.query_count`, `Database.query_count`).
* Status: complete — `argus coordination` CLI operator dashboard + observability snapshot API expose authoritative state; wiring the existing TypeScript TUI screen is documented follow-up (see report).

## Phase 12 — End-to-end validation

* Deterministic 12-stage simulation `coordination/simulation.py` +
  `tests/test_coordination_simulation.py`: mission, independent claiming,
  agent-created subtasks, cross-agent discovery consumption, assistance
  specialization, rejection/correction, agent crash recovery, stagnation/grace/
  no-overlap, commander outage/restart, full application restart, governance
  attacks, investigation completion with verification separation and measurements.
* Test suites: 17 files, 188 tests passing (details in
  `docs/benchmarks/argus-shared-state-coordination-report.md`).
* Status: complete.

---

## Test / quality commands executed

```
# coordination suite (unit, DB, concurrency, security, failure-injection, simulation)
cd argus-workers && /Users/mac/Documents/Argus-/argus-workers/venv/bin/python -m pytest tests/test_coordination_*.py -q
# => 188 passed

# PostgreSQL coordination tests (ephemeral pgserver cluster; pass, not skipped)
... pytest tests/test_coordination_postgres.py -q
# => 5 passed

# graph import boundary (C-18)
... /Users/mac/Documents/Argus-/argus-workers/venv/bin/python scripts/check_graph_import_boundary.py
# => C-18 import boundary OK

# lint
/Users/mac/Documents/Argus-/argus-workers/.venv/bin/ruff check coordination tests/test_coordination_*.py tests/coordination_support.py
# => All checks passed!

# regression subset (existing Argus suites)
... pytest tests/test_graph_claims.py tests/test_sqlite_backend.py tests/test_migration.py \
    tests/test_migration_bootstrap.py tests/test_test_grouping.py \
    tests/test_incremental_intelligence_persistence.py \
    tests/test_spec_verification_provenance.py tests/test_spec_tenant_isolation.py \
    tests/test_llms_txt.py tests/test_cli_compliance.py tests/test_cli.py -q
# => 249 passed

... pytest tests/test_control_plane.py tests/test_todo_stage_gate.py -q
# => 32 passed, 32 skipped (DATABASE_URL not reachable in this environment — pre-existing skip guards)

... pytest tests/test_cli_compliance.py tests/test_cli.py -q
# => 94 passed (after registering the new `coordination` subcommand in the CLI test registry)
```

Type checking: `mypy` is not installed in the available environments and the
repository has no mypy CI target; not run (documented in the report).
Formatting: `ruff check` applied/verified; `ruff format` was not run over existing
repo files to avoid unrelated churn.

---

## Final deep-audit hardening pass

After the initial acceptance run a final audit reviewed security, concurrency and
edge cases and fixed:

* **Fencing-token confidentiality** — `claim_token` is now stripped from all
  cross-agent read/projection responses (`find_available_subtasks`,
  `get_task_details`, `read_submissions`, review/assistant/priority/cancel/
  dependency/recovery responses), `list_participants`, commander `observe`/
  `recover` and observability; covered by
  `test_claim_tokens_are_never_exposed_by_read_or_other_agent_responses` and
  `test_observe_and_recover_never_expose_claim_tokens`.
* **PostgreSQL concurrency/fencing** — `FOR UPDATE` row locks on task/submission
  ownership decisions, `FOR UPDATE SKIP LOCKED` recovery, sorted endpoint locks
  for dependency cycle safety, `fencing_version`-guarded recovery updates,
  row-count checks on progress/release, and race-safe idempotent submission
  insertion (`ON CONFLICT DO NOTHING RETURNING` + post-lock key check).
* **Rejected-task recovery**, **announcement/assignment/submission idempotency**
  and post-creation dependency recomputation (see prior fix round).
* **Input/limit hardening** — negative SQL limits clamped, completion-condition/
  question/graph-change/resource-usage redaction, structured-output type
  validation, cross-tenant audit-event guard, `note.stale` audit event.
* **Supervision** — idle agents owning no active task are not failed by heartbeat
  timeout (they cannot strand work and can claim later).
* **Commander stagnation** — uses one `MAX(created_at)` aggregate query
  (`latest_event_timestamp`) instead of a forward scan bounded by one poll batch.
* **Assistance requests** — share the claim guard (fenced errors audited) and
  dedupe repeated identical requests onto the same follow-up task.
* **Operator CLI** — `argus coordination` refuses a missing `--db` path instead of
  creating an empty database for a read-only view.

New tests added in this pass: claim-token confidentiality, cross-tenant audit
isolation, negative-limit clamping, PostgreSQL collaborative/rejection-correction
paths, PostgreSQL concurrent idempotent submission race, rejected-task grace
lease recovery, leader-idle supervision, latest-event aggregation, commander
observe token stripping.

## Deviations / safe decisions

1. **In-flight claim renewal after assignment expiry** — an expired assignment
   blocks new claims/creation; an already-owned live claim may still renew and
   complete until its lease expires (otherwise a commander pause would orphan
   running work). Documented in design §6.
2. **Lease recovery requires an owner** — ownerless `BLOCKED` dependents are not
   treated as expired leases.
3. **Audit of refusals** — added `security.rejection` events at authorization,
   policy, scope, evidence and fencing boundaries (`_audit_denial`), including
   forged identity contexts (payload redacted, no secrets).
4. **Simulation stage 1/8 replacement capability** — the deterministic team gives
   `recon-agent` the `web` capability and `api-agent` the `infra` capability so a
   suitable replacement agent exists after the web agent crashes and the infra
   agent is terminated for stagnation, while still proving exclusive ownership
   and no overlapping execution.
5. **Supervision policy separation** — the simulation uses a high stagnation
   grace while testing crash timeout and a high failure timeout while testing
   stagnation, so each stage exercises exactly one supervision rule.
6. **PostgreSQL tests use the repository's `pg_dsn` fixture** (ephemeral
   `pgserver` cluster in this environment); with an external test database set
   (`ARGUS_TEST_DATABASE_URL` / `DATABASE_URL` pointing at an allowed `*_test`
   or `*_audit` DB) the same tests run against it.
