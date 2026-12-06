# Phase 7 — Context and Lifecycle

Implementation contract for Phase 7 (S9: context isolation and assessment lifecycle) on
`feat/p7-context-lifecycle`. It records what existed before this phase, what was added, and which
invariants each piece enforces.

Programme roadmap entry: `docs/architecture/source-integration-roadmap.md` §Phase 7.
Plan reference: `docs/Argus_Architecture_Implementation_Plan.md` §Phase 7.

---

## 1. Baseline audit

Phase 7 was marked *partial*. The audit found more working machinery than the roadmap summary
implied, and three genuine gaps. Nothing working was replaced.

| Component | Existing implementation (preserved) | Gap found | Action |
|---|---|---|---|
| Context creation | `agent/continuity_memory.py` reduces the append-only journal into `EngagementMemory`; `agent/continuity_context.py::ContextReconstructor` renders a bounded packet | One packet shape for every phase | Added stage profiles (`agent/context_stages.py`) and stage-aware rendering |
| Context propagation | Stage 3 wiring in `mcp_server.py` (`agent_init`/`agent_next`/`agent_observe`), `agent/continuity_session.py` (`ContinuitySession`), `agent/session_store.py` | No check that a rendered packet belongs to the caller's scope | Added `agent/context_boundary.py`, enforced inside `render()` |
| Context persistence | Migrations `042` (journal), `045` (memory snapshots), `046` (compaction snapshots); `agent/continuity_repository.py` with Postgres + SQLite backends | None | Untouched |
| Context retrieval | `ContinuityMemory.reconstruct`, `ContinuityCompactor.reconstruct_from_snapshot` | None | Untouched |
| Context boundaries | Journal is per engagement; `resolve_identity` refuses a second continuity id in one engagement | No boundary type at packet assembly | Added `ContextBoundary` (identifiers only, no verdict) |
| Context compaction | `agent/continuity_compactor.py` with versioned snapshots that never delete history | None | Untouched; stage rendering consumes the compacted sections unchanged |
| Session lifecycle | `agent/session_store.py`, `ContinuitySession.recover`, `agent/continuity_repository.py` identity rules | None | Untouched |
| Task lifecycle | `state_machine.EngagementStateMachine` (validated transitions, terminal states, row lock) | No engagement-level teardown after the terminal phase | Added closeout wiring in `tasks/base.py` |
| Worker lifecycle | `aee/manager.py::finalize_task` (terminate → persist → verify → destroy/quarantine), `WorkspaceManager` per-task workspaces, `RestrictedSubprocessBackend` | Teardown was per task, never per engagement | `runtime/closeout.py` drives it per engagement, idempotently |
| Recovery and cleanup | `reconcile_abandoned_sessions`, `shutdown_handler.py`, `agent/continuity_session.py` ambiguous-action handling | No durable record of a cleanup attempt; no stale-execution report | `runtime/closeout_store.py` + migration `049`; `detect_stale_executions` |
| Expiration and retention | `tasks/maintenance.py` (results, checkpoints, DLQ), `evidence.retention_days` | No context/session retention decisions documented | Documented in §8; no automatic deletion added |
| Lifecycle observability | `ScanLogger`, `dead_letter_queue.py`, `error_classifier.py`, `metrics/assessment_metrics.py` | No single lifecycle view | `EngagementCloseout.status`, MCP `engagement_lifecycle`, `argus lifecycle status` |
| Pre-gate | `runtime/preflight.py` (environment only) | No read-only pass over prior work, duplicates or plan proposal | `runtime/pre_gate.py` |
| Duplicate-work check | `AdaptiveWorkflowPlanner.deduplicate_tools` (within one plan only) | No comparison against completed work | `DuplicateWorkGate` |

---

## 2. Context assembly (parts A and C)

### Stage profiles

`agent/context_stages.py` defines five canonical stages and maps agent phases onto them
(`PHASE_TO_STAGE`).

| Stage | Sections it may see | Budget | Why |
|---|---|---|---|
| `recon` | discovered endpoints, completed work, failed approaches, recent events, budget, pause | 5000 | Extend coverage instead of repeating discovery |
| `analysis` | the above plus hypotheses, confirmed and unverified findings | 6000 | Reason over observations and evidence |
| `validation` | confirmed/unverified findings, failed approaches, completed work, recent events | 4000 | Confirm one suspected finding, not re-plan discovery |
| `reporting` | confirmed findings, compacted history, budget | 5000 | Report verified results, not open hypotheses |
| `recovery` | every section | 6000 | The whole recorded state is what makes a resume safe |
| `fallback` | recovery state only (mandatory sections) | 2000 | Unrecognised phase: identity + recovery, never the engagement's open work |

Rules that hold for every stage:

- `UNFINISHED ACTIONS`, `NEXT INTENDED ACTION`, the header and the `RULES` block are mandatory and are
  never dropped by stage selection. Cutting them would produce a packet that looks complete while
  hiding an unresolved execution, which is worse than failing.
- Omitted sections are counted and the packet says so (`omission_notice`).
- An unknown *stage name* raises `UnknownContextStage`.
- An unknown, missing or malformed *phase name* raises `UnknownContextPhase` (`resolve_stage`). It
  never receives the full packet. A caller that must still decide for an unrecognised phase has one
  explicit option: `stage=FALLBACK_STAGE` (or `for_phase(..., allow_fallback=True)`), which renders
  only the mandatory recovery state plus the engagement identity header and the rules — no findings,
  endpoints, hypotheses, completed work, recent events or history — and logs why it degraded.
  `ContextReconstructor()` with no stage at all remains the full recovery/compaction render; that is a
  constructor choice for the two callers that need the whole recorded state, not a phase fallback.
- Target/tool text stays inside the existing `UNTRUSTED TARGET / TOOL DATA` block. Stage selection
  never moves a value out of it.

### Boundaries

`agent/context_boundary.py::ContextBoundary` names the engagement, logical execution (continuity id),
worker session and task a packet belongs to. `ContextReconstructor(boundary=...)` checks the
engagement and continuity ids of the reconstructed memory before rendering and raises
`ContextBoundaryError` on a mismatch. It is deliberately identifiers-only: it has no verdict, cannot
grant scope and is never consulted by an authorization decision.

### Backward compatibility

`ContextReconstructor()` with no arguments renders exactly the packet it rendered before (all
sections, 6000 characters, 8 recent events). Existing stage-3 tests pass unchanged.

---

## 3. Read-only pre-gate (part B)

`runtime/pre_gate.py::ReadOnlyPreGate.run(engagement, target, objective, proposed_steps)` returns a
`PreGateReport`:

- `authorized` / `authorization_reason` / `scope_reference` — copied from
  `tools.effective_scope.resolve_effective_scope`, the same authority the execution path uses. A scope
  resolution failure denies.
- `sources` — one `SourceStatus` per reader (`findings`, `verification_results`,
  `continuity_journal`) with row count, or `ok=false` plus a reason. An unreadable source is never
  turned into an empty one.
- `prior_work` — normalised `PriorWorkItem`s.
- `decisions` — one `DuplicateDecision` per proposed step.
- `proposed_plan` — the steps with `admitted`, `duplicate_of` and `reason`. Duplicates are marked,
  never silently dropped.
- `problems` — flat list for alerting.

Read-only is structural, not a promise: the class holds no runner, dispatcher or `ExecutionEngine`,
and a test parses the module's imports to keep it that way. Default readers use
`db_cursor(commit=False)`; the continuity journal is only read.

### Duplicate identity

```
work_key = tool | normalize_target(target) | normalize_endpoint(endpoint) | METHOD | parameter
```

`normalize_target` lower-cases the host and drops the default port; `normalize_endpoint` keeps the
path only. A secondary slot key (`target|endpoint|method|parameter`) catches the same vulnerability
slot named by a different tool — for example a `sqlmap` finding and a
`finding_verifier.sqli_differential` step. A slot whose recorded method is empty (findings rows have
no method column) matches any method: unknown is not a mismatch.

Only *completed* work blocks a step: findings in `CONFIRMED`/`VERIFIED`/`RESOLVED` with evidence
references, and verifications with proof status `reproduced`. A `SUSPECTED` or `inconclusive` attempt
admits a retest.

### What the pre-gate is not

- Not an authorization source. `authorized` never depends on prior work; a test asserts a denied scope
  stays denied when duplicates exist.
- Not an execution path. It does not import the execution engine and dispatch cannot happen from it.
- Not a Phase 10 fix gate. It provides the index and the plan; Phase 10 decides when to re-execute.

---

## 4. Closeout (parts F, G, H)

`runtime/closeout.py::EngagementCloseout.run(engagement_id, outcome=…, reason=…, run_key="final")`
runs six steps and records every result:

| Step | What it does | Evidence rule |
|---|---|---|
| `continuity` | Reads `tool_started`/`tool_completed` events; reports actions whose outcome is unknown | Never writes to the journal, never re-executes an action |
| `workers` | `AEEManager.finalize_task` for every session of this engagement (in memory and on disk) | `finalize_task` terminates, persists artifacts, verifies them and quarantines on failure before any workspace is destroyed |
| `workspaces` | Lists this engagement's workspace directories | A directory without `session.json` is reported, never deleted: its contents are unproven |
| `artifacts` | Counts durable artifact refs and quarantined sessions from finalization | `deleted: 0` — closeout deletes no evidence |
| `auth_sessions` | `EngagementAuthSessions.release(engagement)` | Scoped by engagement; idempotent; skipped explicitly when no store is attached |
| `engagement_state` | `EngagementStateMachine.safe_transition` | Terminal state is never overwritten; an invalid transition is skipped; an `unknown` outcome never transitions |

### Outcome versus status

Two fields, never merged:

- `outcome` — what happened to the execution: `completed`, `failed`, `cancelled`, `interrupted`,
  `unknown`.
- `status` — how cleanup went: `in_progress`, `completed`, `partial`, `failed`.

`outcome=cancelled` + `status=completed` is a correctly cleaned-up cancellation. It is never recorded
as a completion, and it never moves an engagement to `complete` (target state is `failed`, which is
the existing model's terminal failure state; there is no separate `cancelled` state and this phase did
not invent one).

### Idempotency and recovery

- One row per `(engagement_id, run_key)` (default `final`). A completed record is returned with
  `already_closed=true` and no step is repeated.
- A `partial`/`failed`/`in_progress` record is re-run. Every step is idempotent: `finalize_task`
  caches its result, destroying an already-destroyed workspace reports `missing`, and `release()`
  twice returns 0.
- If the record cannot be persisted, teardown still runs and the result is reported as `failed` with
  `could not be persisted` — the cleanup happened, but it is not recoverable from the database, and
  the operator is told that instead of seeing a clean "closed".
- A step that raises becomes a `failed` entry and the remaining steps still run.

### Both paths

### Where closeout is triggered

Teardown hangs off the **engagement** becoming terminal, not off a phase task:

| Boundary | Covers |
|---|---|
| `state_machine.EngagementStateMachine.transition()` / `chain_transition()` (after commit) | Every DB-backed terminal transition: `reporting → complete`, and `→ failed` from recon, scanning, analysis, exploitation, verification, planning, timeout or operator cancellation |
| `tasks/base.py::task_context` `finally` | The in-process task boundary, including deployments where the state machine did not run in this process |
| `argus lifecycle closeout` / MCP `engagement_closeout` | Operator-initiated teardown for local (SQLite) engagements and for explicit recovery |

`closeout_on_terminal_state()` maps `complete → completed` and `failed → failed`; it never raises,
never undoes a committed transition, and is idempotent per engagement. An individual task ending
while the engagement continues (recon → scanning, a retryable failure, a paused run) runs no
closeout — the scaffolding hook checks the *engagement* state, not the task type.

`closeout_context()` remains available for callers that own a block: it runs teardown on the normal
and the exceptional path and re-raises the body's exception, so a cleanup failure never masks the
cause. Cancellation exception types (`OperatorCanceled`, soft/hard time limits, `KeyboardInterrupt`,
asyncio/Celery cancellation) are recorded as `cancelled`/`interrupted`, never as completion.

The engagement-state step resolves the authoritative state before deciding anything. A state that
cannot be read is reported as `unavailable` and no transition is attempted — it is never assumed to
be `created`.

Closeout never changes the reporting task's result: a successful report is not re-run because a
workspace could not be removed; the failure is recorded and logged.

---

## 5. Persistence

Migration `049_engagement_closeout.sql`:

```sql
engagement_closeouts(
    id, engagement_id TEXT, run_key TEXT DEFAULT 'final',
    outcome TEXT, reason TEXT,
    status TEXT CHECK (in_progress|completed|partial|failed),
    steps JSONB, problems JSONB,
    started_at, finished_at, error,
    UNIQUE (engagement_id, run_key)
)
```

`runtime/closeout_store.py` provides `PostgresCloseoutStore` and `SQLiteCloseoutStore` behind one
`CloseoutStore` contract, selected exactly like the continuity journal
(`agent/continuity_repository.py`): `ARGUS_LOCAL_MODE` or a missing `DATABASE_URL` selects SQLite.
`ARGUS_CLOSEOUT_DB` (or `ARGUS_LOCAL_DB`) overrides the SQLite path and defaults to
`~/.argus/assessments/assessments.db`.

Safe migrations: additive `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`, no destructive
change, no rewrite of existing rows, and no new required column on an existing table. Existing
installations continue to work without the table until the migration runs; until then closeout runs
teardown and reports `status=failed` with an explicit "could not be persisted" reason.

SQLite WAL conventions are preserved (`journal_mode=WAL`, `synchronous=NORMAL`), matching the
continuity journal.

---

## 6. Observability

- `EngagementCloseout.status(engagement_id)` returns `closed`, `pending_teardown`, `latest`,
  `history`, `evidence_deleted` (always 0) and `unavailable` when the store cannot be read.
- `detect_stale_executions(stale_after_seconds=…)` reports non-terminal AEE sessions whose
  `session.json` is older than the window (default 6 h, a single documented constant, not a new
  configuration system). It reports; it never terminates or deletes.
- MCP methods: `engagement_pre_gate` (read-only), `engagement_closeout`, `engagement_lifecycle`
  (`include_stale` opt-in).
- CLI: `argus lifecycle status <id> [--stale] [--json]`,
  `argus lifecycle closeout <id> --outcome … [--reason …] [--dry-run] [--json]`, and
  `argus lifecycle pre-gate <id> [--target …] [--step TOOL:ENDPOINT …] [--json]`. The pre-gate
  command prints `Inspection: complete|INCOMPLETE`, lists every unavailable source with its reason
  and exits non-zero on an incomplete inspection, so a script cannot read a partial view as a clean
  result.
- Logging: step results carry identifiers, counts and reasons. `_redact` replaces secret-looking keys
  (`password`, `token`, `authorization`, `cookie`, `dsn`, …) before a detail is stored, and a test
  asserts no credential text reaches the record. Prompt contents are never written.

---

## 7. Invariants and where each is enforced

| Invariant | Enforcement | Test |
|---|---|---|
| No cross-engagement context contamination | `ContextBoundary.check_engagement`; journal per engagement; pre-gate readers per engagement; `release(engagement)` | `test_context_stages.py`, `test_pre_gate.py`, `test_engagement_closeout.py`, `test_lifecycle_boundary.py` |
| No cross-task mutable-state contamination | AEE workspace per session; `EngagementAuthSessions` keyed by `(engagement, identity)` | `test_aee_workspace.py`, `test_engagement_closeout.py` |
| No accidental context loss in propagation | Mandatory sections in every profile; full packet for unknown phases | `test_context_stages.py` |
| No authorization from context or memory | Pre-gate copies scope only; `ContextBoundary` has no verdict; `DuplicateWorkGate` decides work, not rights | `test_pre_gate.py` |
| Unknown phases never receive unrestricted context | `resolve_stage` rejects; the only degradation is the bounded `fallback` profile | `test_context_stages.py` |
| Task failure is not engagement termination | Closeout is keyed on the terminal engagement state, not on a task ending | `test_lifecycle_boundary.py` |
| Missing history is not confirmed absence | `PreGateReport.inspection_complete`, `DuplicateDecision.history_complete`, per-step plan flag, CLI exit code | `test_pre_gate.py`, `test_lifecycle_cli.py` |
| No silent loss of verified evidence in compaction | Compaction module untouched; closeout deletes nothing | Existing `test_agent_continuity_compaction.py` |
| No false successful completion | `unknown` outcome → no transition; terminal never overwritten; invalid transition skipped | `test_engagement_closeout.py` |
| No cancellation read as completion | Separate `outcome`/`status`; cancelled targets `failed` | `test_engagement_closeout.py` |
| No unsafe recovery / automatic re-execution | Closeout reports unresolved actions and journal appends are refused by the fake journal in tests | `test_engagement_closeout.py` |
| No evidence deletion by routine cleanup | `finalize_task` persists before destroy; orphans reported; `deleted: 0` | `test_engagement_closeout.py` |
| No unbounded context growth | Per-stage budgets + existing compaction snapshots | `test_context_stages.py` |
| No secret leakage in context/persistence/logging | Existing untrusted blocks + `_redact` | `test_engagement_closeout.py` |
| No concurrency corruption | Store unique key + ON CONFLICT; AEE locking; pre-gate is stateless | `test_pre_gate.py`, `test_engagement_closeout.py` |
| No architectural duplication | Reuses AEE finalization, state machine, scope resolver, journal and metrics | review |
| No regression to scope/approval controls | Phase 7 adds no execution path; scope middleware untouched | `test_execution_scope_authority.py`, `test_scope_validator.py` |

---

## 8. Retention and expiration

No automatic deletion was added. The rules that apply:

- Context packets are disposable and regenerated per decision; nothing persists them.
- The continuity journal and compaction snapshots are append-only; compaction never deletes history.
- Evidence, artifacts and quarantined bundles are retained by the existing rules in
  `tasks/maintenance.py` and `evidence.retention_days` (`argus.config.yaml`). Closeout does not prune.
- Closeout records are small metadata rows; they are kept as the audit trail of teardown. Purging them
  would defeat the recovery guarantee, so no purge path exists.
- Stale detection reports; the decision to close out or investigate stays with the operator.

---

## 9. Configuration

| Variable | Purpose |
|---|---|
| `ARGUS_LOCAL_MODE` | Selects the SQLite closeout store (existing semantics) |
| `DATABASE_URL` | Enables the PostgreSQL store and migration `049` |
| `ARGUS_CLOSEOUT_DB` / `ARGUS_LOCAL_DB` | SQLite path for the closeout record |

No new required configuration. `DEFAULT_STALE_AFTER_SECONDS` is a code constant (6 h) and
`DEFAULT_RUN_KEY` is `final`; both are explicit arguments where a caller needs otherwise.

---

## 10. Testing

Focused groups (see `tests/grouping.py`):

```
cd argus-workers
pytest tests/test_context_stages.py tests/test_pre_gate.py \
       tests/test_engagement_closeout.py tests/test_lifecycle_boundary.py \
       tests/test_lifecycle_cli.py tests/test_mcp_lifecycle_methods.py -q
pytest tests/ -m group_continuity -q
pytest tests/ -m "group_agent or group_orchestrator" -q
ruff check .
```

The new suites are assigned to `continuity`, `agent`, `orchestrator`, `security`, `workers` and `mcp`
in `EXPLICIT_GROUPS`, so `make test-continuity` and the broader groups include them.

---

## 11. Known limitations

1. Local mode: findings are now read natively from the existing `SQLiteFindingRepo` `findings`
   table (`read_sqlite_findings`, read-only URI connection, no new table). Verification history is
   still reported as **unavailable** in local mode because no `verification_results` table exists
   there; the reason says "unavailable, not empty" and a duplicate decision built on it is marked
   `history_complete=false`.
2. Preliminary browser workers (`tools/_browser_scan_worker.py`) close their Playwright instance in a
   `finally`; there is no durable browser-session registry to close out. Closeout reports the
   `auth_sessions` step only when a store is attached to it.
3. The `workers` step finalizes sessions that are on disk for this engagement. A session whose
   `session.json` is unreadable is skipped with a debug log; it is not guessed at.
4. `engagement_state` can only transition a PostgreSQL-backed engagement. Local engagement ids are
   recorded as `skipped` with the reason, and an unreadable state is reported as unavailable rather
   than assumed to be `created`.
5. Duplicate matching is intentionally conservative; a near-duplicate that differs in method or
   parameter is admitted. Reducing that needs the Phase 10 fix gate.
6. Stale detection covers AEE sessions only. Journal-based staleness would need a heartbeat contract
   that does not exist yet.

## 12. Integration dependencies

- **Phase 6 (engagement policy)** — closeout and the pre-gate read authorization only through
  `tools.effective_scope.resolve_effective_scope` and report the reference. When Phase 6 lands its
  policy envelope, the pre-gate report's `scope_reference`/`authorization_reason` carry it; no Phase 7
  code evaluates policy. No Phase 6 file was modified.
- **Phase 10 (verification-driven orchestration)** — consumes
  `PreGateReport.proposed_plan`/`DuplicateWorkGate`. A duplicate decision is not an authorization, and
  the fix gate must stay behind the deterministic scope check.
- **Phase 3 (evidence-gated memory)** — untouched. Closeout reports and preserves evidence references;
  pre-gate reads findings read-only. Temporary execution context, durable evidence-gated memory and
  authoritative lifecycle state remain three distinct things.
