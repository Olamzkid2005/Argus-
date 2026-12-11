# Durable Job Journal — Architecture Investigation

- **Branch:** `feat/durable-job-journal`
- **Base (branch merge base, verified 2026-12-11):** `f479ea00c097ebab9d17f3811ea4ad74131aedb6`
- **Investigation snapshot:** `13d7053f4d618acae596ef51c89bb9596b4fc682` (the `origin/master` tip when the investigation was written; it moved before the branch was reviewed)
- **Scope of this document:** the investigation below is the original pre-implementation analysis. The final implementation and the independent-review remediation are appended in §7; where this document and §7 disagree, §7 is authoritative.

---

## 1. Existing job lifecycle

There is exactly one background-job registry in the TypeScript runtime, and it is
in-memory:

`Argus-Tui/packages/opencode/src/background/job.ts`

| Element | Location | Behaviour |
|---|---|---|
| `Status` | `:5` | `"running" \| "completed" \| "error" \| "cancelled"` |
| `Info` | `:7` | Public snapshot: id, type, title, status, `started_at`, `completed_at`, output, error, metadata |
| `Active` | `:19` | Internal record: info, `Deferred`, closable `Scope`, settlement `token`, `pending`, `next`, last output |
| `State` | `:29` | `{ jobs: SynchronizedRef<Map<string, Active>>, scope }` |
| `layer` | `:86` | Builds the service per instance |
| `start` | `:174` | Allocates `job_…` id (or uses a given id), forks the run in a child scope, inserts into the map |
| `extend` | `:211` | Attaches another run to a running job; increments `pending` |
| `wait` | `:235` | Awaits the job `Deferred`, with optional timeout |
| `cancel` | `:246` | Marks cancelled, settles the `Deferred`, closes the scope |
| `settle` | `:98` | Decrements `pending`; when zero, resolves status from the `Exit` |

Consumers:

- `src/tool/task.ts:240-267` — background subagent dispatch. `extend` resumes a job
  for a session id; `start` launches one; a forked `wait` injects the result back into
  the parent session.
- `src/session/run-state.ts:33-92` — `cancel(sessionID)` walks the job list and
  cancels every running job belonging to the session or its children (matching
  `metadata.sessionId` / `metadata.parentSessionId`).
- `src/effect/app-runtime.ts:79` registers `BackgroundJob.defaultLayer`.

The `Info` record already carries the ownership information a journal needs:
`metadata.parentSessionId` and `metadata.sessionId` are set by `task.ts:180-185`.

There is a second, unrelated job system in the Python worker
(`argus-workers/agent/session_store.py`, Celery tasks, the Postgres control plane).
It already has durable storage (`control_plane_tasks`, continuity journal,
delegation tables) and is **out of scope**: this branch is about the TypeScript
background job registry that the verified baseline measures as non-durable.

## 2. Current persistence mechanisms

| Mechanism | Location | Durable? |
|---|---|---|
| Background job map | `background/job.ts:92` | **No.** Process memory only; 0 DB writes |
| SQLite + Drizzle (opencode) | `packages/core/src/database` | Yes. WAL, busy timeout 5 s, FK on, versioned TS migrations |
| Engagement SQLite store | `argus/engagement/store.ts` | Yes. Per-engagement DBs, checkpoints, audit log |
| Engagement checkpoints | `argus/engagement/schema.sql.ts:103` | Yes. Plan/policy/actions/usage payload |
| Worker supervisor state | `argus/bridge/supervisor.ts:121` | **No.** Registry, degraded set, recovery timers in memory |
| Session run-state runners | `session/run-state.ts:38` | **No.** `Map<SessionID, Runner>` |
| MCP listing cache | `argus/bridge/tool-listing-cache.ts:68` | **No.** Entries + in-flight records in memory |
| Continuity journal (Python) | `argus-workers/agent/continuity_repository.py` | Yes (SQLite/Postgres) |

The verified baseline (`docs/reports/opencode-v1-v2-baseline-master-57346390.md:222`)
records the job registry as: in-memory `SynchronizedRef<Map>`, 0 `job` tables, 0 DB
writes from `background/job.ts`.

## 3. Restart failure modes

Today, on any process exit (SIGTERM, SIGKILL, crash):

1. **Every running job is lost.** The map dies with the process; nothing knows the
   job existed on the next start.
2. **Parent waiters never settle.** The `Deferred` awaited by the forked `wait` in
   `task.ts:260` is gone, so the parent session never receives the injected result.
3. **A job killed between dispatch and completion has an unknown outcome.** Its
   side effects may or may not have happened, and no record distinguishes the two.
4. **Cancellation is not recorded.** A cancelled job is indistinguishable from one
   that never existed after restart.
5. **No audit trail.** There is no event log of what was started, completed,
   failed, cancelled or interrupted.

The baseline measured `SIGTERM → exit` at 8.68 ms median with 0 orphans, so shutdown
itself is fast; the problem is that nothing is written down first.

## 4. Existing recovery behaviour

- **Background jobs:** none. The baseline marks G6 as `N/A-at-baseline` because
  "baseline resumes 0 jobs".
- **Engagement runs:** `argus/engagement/recovery.ts`, `checkpoint.ts:180`
  (`reconcileActions`): succeeded actions are never replayed, failed/skipped are
  dropped, in-flight read-only actions are retried, in-flight state-changing
  actions are **blocked as ambiguous**. This is the correct precedent for
  job recovery and is reused here conceptually.
- **Worker supervisor:** restarts a *worker process* with bounded attempts and
  backoff (`supervisor.ts:288-360`); it holds no job state and never authorises
  anything (`supervisor.ts:35-38`).
- **Python worker:** continuation journal; `tool_started` without `tool_completed`
  surfaces an `outstanding_action` and is never re-executed automatically.

## 5. Proposed minimal integration points

One journal, owned by the existing job service. No second job manager.

```
background/job.ts  ──(lifecycle transitions)──▶  DurableJobJournal
                                                       │
                                       Drizzle over core Database.Service
                                                       │
                                          durable_jobs / durable_job_events
```

1. **Schema** (`packages/core/src/database/schema.sql.ts` or a dedicated
   `background/sql.ts`): two tables.
   - `durable_jobs`: identity, type, title, status, parent/child links, session
     association, timestamps, execution metadata (JSON), recovery info
     (attempts, last recovery at, reason), output/error.
   - `durable_job_events`: append-only audit log (`created`, `started`,
     `completed`, `failed`, `cancelled`, `interrupted`, `recovered`, `deferred`,
     `abandoned`).
2. **Migration** (`packages/core/src/database/migration/<timestamp>_durable_jobs.ts`,
   registered in `migration.gen.ts`) using the existing TS migration runner.
3. **Repository** (`src/background/journal.ts`): an Effect service over
   `Database.Service`. All state changes are conditional UPDATEs inside a
   transaction (`WHERE status = …`), which gives idempotency and prevents
   duplicate recovery without a new lock manager.
4. **Job service** (`background/job.ts`): write-through on `start`, `extend`,
   `settle`, `cancel`; mark running jobs `interrupted` on shutdown; on first use,
   `recover()` discovers unfinished jobs.
5. **Recovery semantics:**
   - `queued` → left queued (nothing was executed).
   - `running` → `interrupted`; **never** marked successful, **never** blindly
     replayed. A resumed job requires explicit verification/approval by the caller.
   - terminal states are never rewritten.
   - a recovery attempt is a conditional transition, so two recoverers cannot both
     claim the same job.
6. **Security boundaries:** the journal is persistence infrastructure. It does not
   grant permissions; a recovered job keeps the same session/permission context
   and must re-pass any approval gate. No file under the four protected security
   modules is touched.

## 6. Constraints confirmed

- SQLite/Drizzle only; no Postgres or Redis introduced.
- The four protected files (`engagement_policy.py`, `scope_validator.py`, `egress_policy.py`, `aee/manager.py`) are untouched.
- Out of scope: subagent depth caps, graded context shedding, MCP connection pooling, OpenCode v2 migration, permission architecture changes.

---

## 7. Final implementation and independent-review remediation (2026-12-11)

This section records what shipped and what the independent review changed. It
supersedes any conflicting statement in §§1–6 (the investigation text is kept
as written so the original reasoning and the final state remain
_distinguishable_).

### 7.1 What shipped

- `background/sql.ts`: `durable_job` and `durable_job_event` tables (the
  investigation text's plural table names were a proposal, not the shipped
  names).
- `background/journal.ts`: conditional lifecycle transitions inside immediate
  SQLite transactions, recovery classification, deferred-event recording, and
  retention pruning.
- `packages/core/src/database/migration/20261211000000_durable_jobs.ts` and
  `20261211000001_durable_jobs_owner_start.ts`, registered last in
  `migration.gen.ts` (migration count 25 → 27; the second migration adds the
  pid-reuse fingerprint).
- `background/job.ts`: journal-before-execution on `start`, write-through on
  terminal settlement and cancellation, startup recovery, and shutdown
  interruption.
- `tool/task.ts`: passes the spawning session id as `parentId` (job ids in
  this service are session ids).

### 7.2 Review remediation

1. **Stale recovery snapshots (P1).** A recovery pass carries the observed
   owner token into every `running → interrupted` and
   `interrupted → failed` transition, and the conditional `UPDATE` requires
   that token. Deferred events are inserted only when the row still matches
   the observed status, owner token and `last_recovered_at`, all inside the
   same immediate transaction. A job claimed by a new owner between the
   snapshot and the transition is therefore never interrupted, annotated or
   overwritten.
2. **Terminal persistence failure (P1).** `settle()` and `cancel()` perform
   the terminal journal write inside the job-state lock and commit a terminal
   status only when the journal applied it. A failed or rejected write
   produces the distinct `persistence_failed` status, preserves the
   execution output, and keeps the job id in `owned` so shutdown still
   records the interruption. `task.ts` forwards this status to the parent
   session as an error. A finished execution is therefore never presented as
   durably terminal when it is not.
3. **Explicit resume authorization (P1).** The free-text
   `resume({ verification })` input was removed. Replay is available only
   through the typed internal `BackgroundJob.resume({ id, run })` API: the
   journal re-queues an `interrupted` row under a guarded transition, and the
   caller must supply a fresh run effect (the execution context the journal
   cannot reconstruct). Recovery never replays automatically, `start()` still
   fails closed for an interrupted row, and the model has no resume parameter.
   The crash-restart fixture proves exactly one resumed execution after
   SIGKILL.
4. **Retention and sensitive data (P2).** `journal.prune()` deletes terminal
   jobs older than `DEFAULT_TERMINAL_RETENTION_MS` (7 days) in bounded batches
   until the backlog is drained (or `DEFAULT_PRUNE_MAX_BATCHES` is reached);
   their events are removed by the existing cascade. Queued, running and
   interrupted rows are never pruned. Pruning runs best-effort at startup and
   never blocks recovery. Persisted title/output/error/detail values are
   redacted for credential-shaped content, then size-capped; metadata is
   recursively stripped of credential-shaped keys and bounded by
   `JOURNAL_LIMITS` before it is written.
5. **PID reuse (follow-up).** `owner_start` stores a platform start
   fingerprint (Linux starttime ticks, macOS `ps lstart`) beside `owner_pid`.
   Recovery treats a live pid with a different fingerprint as a reused pid and
   marks the job interrupted rather than live. Legacy rows fall back to pid
   liveness, the safe direction.
6. **Investigation corrections:** tables are `durable_job` /
   `durable_job_event`; event ids use the `evt_` prefix; `extend` is not
   separately journaled (it continues execution of an already-recorded job
   rather than introducing a lifecycle state); recovery does not auto-resume
   anything.

### 7.3 Evidence (commands run 2026-12-11 in this worktree)

- `bun run typecheck` (`packages/opencode`, `tsgo --noEmit`): exit 0.
- `bun run typecheck` (`packages/opencode` and `packages/core`): exit 0.
- `bun test --timeout 30000 test/background/ test/tool/task.test.ts test/permission-task.test.ts`:
  73 pass, 0 fail (419 expects), including the crash-restart resume fixture.
- `bun test test/database-migration.test.ts` (`packages/core`): 8 pass,
  0 fail (migration count 27).
- Benchmark re-run: 100/100 interrupted, 0 duplicate events, 0 double
  transitions, third pass 0 state changes, `anomalies: []`. Load average
  4.2–4.6, so the JSON is still flagged `contaminated: true`; timings are
  upper bounds only.
- `test/session/prompt.test.ts`: 48 pass, 1 skip, 5 fail — the same five
  failures reproduce on untouched `origin/master` under the same load, so
  they are pre-existing and not a branch regression.
- G8 Python security suite (same 11 files as the baseline gate): 291 passed,
  0 failed, 3 pre-existing environment warnings.

A new benchmark was run after the PID/recovery changes and the artifact in
`durable-job-journal-benchmark.json` now reflects the hardened tree. The
machine was not idle (load 4.2–4.6), so no clean-machine performance claim is
made.
