# Non-Disruptive Autonomous Self-Maintenance

Argus can detect defects in its own source tree while an engagement is running
and dispatch a supervised fixer that investigates, repairs, and verifies the
defect **in a separate OS process and a separate git worktree**, without
interrupting the active TUI or the engagement. Destructive or security-sensitive
corrections are never applied automatically: the fixer stops before editing and
submits a structured finding to the Authority Coordinator.

Implementation location: `Argus-Tui/packages/opencode/src/argus/self-maintenance/`.

---

## 1. Architecture overview

```
 runtime failure (tool / executor / workflow-runner / session / process)
        │  reportInternalFailure({component, error, context})       (best-effort, synchronous, never throws)
        ▼
 ┌──────────────────────────── RepairCoordinator (in-process) ───────────────────────────┐
 │  captureError → redactSecrets → classifyFailure                                        │
 │    · non-Argus categories ⇒ ignored (no fixer)                                         │
 │    · internal_defect ⇒ fingerprintFailure → dedup / cooldown / concurrency gate        │
 │  RepairStore (root argus.db: repair_records + repair_events)                            │
 │  repair lifecycle: DETECTED → CLASSIFIED → DISPATCHED → INVESTIGATING → …               │
 └───────────────────────────────────────┬────────────────────────────────────────────────┘
                                         │ async dispatch (never awaited by the caller)
                                         ▼
        OutOfProcessFixerDispatcher ── spawn(Process.spawn) ──►  fixer-worker.ts  (separate OS process)
                                                                     │
                                                                     ▼
                                                          runFixer() engine
                                          investigate → reproduce → root cause → risk gate
                                          → git worktree add -b repair/... <baseSha>
                                          → apply correction → regression test
                                          → verify (fail before, pass after, existing checks)
                                          → commit on repair branch → result JSON
                                         │
                    ┌────────────────────┴─────────────────────┐
                    ▼                                          ▼
        verified patch (AWAITING_INTEGRATION)        high risk / unsafe / no source
        left on isolated repair branch               ⇒ ESCALATED + EscalationFinding
                                                       → submitEscalation() → engagement audit_log
                                                       → repair record + repair_events
                                                       → non-blocking TUI toast (tui.toast.show)
```

### New components (`src/argus/self-maintenance/`)

| File | Responsibility |
|---|---|
| `types.ts` | Failure event, classification, repair record, lifecycle statuses, escalation finding, strategy contract. |
| `redaction.ts` | Secret redaction for messages, stacks and evidence; source-location extraction. |
| `classification.ts` | Distinguishes a genuine Argus code defect from external/network/config/permission/environment/policy/third-party/transient failures. |
| `fingerprint.ts` | Stable defect identity (component + error type + normalized stack + operation + tool) for deduplication. |
| `risk.ts` | Protected-surface policy: low-risk isolated corrections vs high-risk / out-of-scope changes. |
| `source.ts` | Trusted Argus source resolution from the module's own location (`PROJECT_ROOT`) or explicit `ARGUS_SOURCE_ROOT`; never `process.cwd()`. Sync and non-blocking (`resolveTrustedSourceAsync`) variants. |
| `persistence.ts` | `RepairPersistence` adapter over the existing `EngagementStore` root DB, plus in-memory and defensive (`SafeRepairPersistence`) wrappers. |
| `coordinator.ts` | `RepairCoordinator` (observe → classify → dedup → dispatch → lifecycle → escalation) and `OutOfProcessFixerDispatcher`. |
| `fixer.ts` | `runFixer()` engine: investigation, risk gate, worktree isolation, correction application, regression verification, commit. |
| `fixer-worker.ts` | Out-of-process worker entry (`bun run fixer-worker.ts request.json result.json`). |
| `strategies.ts` | Strategy loading seam + safe `unavailableStrategy` fallback. |
| `authority.ts` | Submits escalation findings through the existing governance channels. |
| `notify.ts` | Non-blocking repair notifications (`RepairNotice`, GlobalBus `tui.toast.show`). |
| `knowledge.ts` | SPEC / Incremental Intelligence integration with existing governance. |
| `index.ts` | Public entry point: `reportInternalFailure()`, `reportUnexpectedError()`. |

### Existing components reused

- **Persistence**: `EngagementStore` root `argus.db` (`storage/paths.ts`), extended with two idempotent root tables (`repair_records`, `repair_events`) in `_ensureRootTables()` — the same SQL-string migration style the store already uses. No new database.
- **Source root**: `src/argus/shared/path.ts::PROJECT_ROOT` (computed from `import.meta.url`), matching how the rest of Argus locates `argus-workers/`.
- **Process supervision**: `src/util/process.ts::spawn` (abort + timeout + SIGKILL escalation) is used to run the fixer worker.
- **Git**: plain git CLI invoked from the trusted source root; `worktree add` mirrors the semantics of `src/worktree/index.ts` without coupling to the Effect project runtime.
- **TUI notification**: `GlobalBus` (`src/bus/global.ts`) + `tui.toast.show` payload (the same event path used by MCP auth warnings and `TuiEvent.ToastShow` in `cli/cmd/tui/event.ts`).
- **Governance / audit**: `EngagementStore.appendAuditLog` per-engagement `audit_log` (`SELF_REPAIR_ESCALATED` only; SPEC lessons are recorded through the existing SPEC CLI, see §9).
- **Knowledge**: `argus-workers` SPEC CLI (`python -m cli.main spec remember …`) and the existing Incremental Intelligence flag/accumulation gate.
- **Existing failure surfaces**: `argus/planner/executor.ts`, `argus/workflow-runner.ts`, `argus/tui/assessment-run.ts`, `tool/tool.ts`, `session/processor.ts`, `index.ts`, `cli/cmd/tui/worker.ts`.

### Process topology

Argus normally runs as: launcher → TUI process → Bun worker thread (HTTP server,
Effect runtime, sessions) → Python worker child. The repair feature keeps all
source edits, git operations and test execution **out of every one of those**:
the in-process coordinator only classifies/persists and spawns a child process.
The child has its own bounded timeout, abort signal, working directory (the
repair worktree) and environment with `ARGUS_ENGAGEMENT_ID`, `ARGUS_TARGET`,
`ARGUS_RUN_ID`, `ARGUS_MODE`, `OPENCODE_ROUTE` removed.

---

## 2. Failure detection

`reportInternalFailure(raw)` / `reportUnexpectedError(component, error, ctx)` is
called from the failure paths listed below. It is synchronous, returns
immediately, and is wrapped in `try/catch` so a failure in reporting (including a
throwing error getter/proxy) can never reach the TUI or engagement.

### Hook points (existing code extended)

| Location | What it observes |
|---|---|
| `argus/planner/executor.ts` — hybrid tool-result failure, hybrid `catch`, deterministic `executeTool` `catch` | Tool/step failures with `phase`, `engagementId`, `tool`, `runId`, recovery policy |
| `argus/workflow-runner.ts` — phase `catch (execErr)` | Phase-level exceptions with `engagementId`, phase name/id, attempt |
| `argus/tui/assessment-run.ts` — `runAssessment` catch | Assessment-level failures (error still rethrown unchanged) |
| `tool/tool.ts` — `Tool.wrap` via `Effect.tapCause` | Every built-in/MCP tool failure and defect; cause passed through unchanged |
| `session/processor.ts` — `SessionProcessor.halt` | LLM/stream/session failures |
| `index.ts` / `cli/cmd/tui/worker.ts` — `fatal()` | Last-chance process-level uncaught/unhandled rejections |

Instrumented; classification and coordinator tested, hook wiring covered by
inspection unless noted: the hook call sites themselves are not exercised
end-to-end by a dedicated test (the tests cover `reportInternalFailure` itself,
classification, redaction, fingerprinting and the coordinator).

### Classification (`classification.ts`)

Only `internal_defect` is dispatched. Exclusions are evaluated first:

- **policy denials** — `PolicyDenied`, policy rule ids, `ScopeViolationError`, `BrowserScopeError`
- **permission/authorization** — `PermissionDeniedError`, `EACCES`/`EPERM`, `AuthError`, `SecurityError`
- **environment** — `ENOSPC`, `EMFILE`, `ENOMEM`, `KeyNotFoundError`, `EncryptionError`, missing binaries
- **network** — `ECONNREFUSED`, `ENOTFOUND`, `ETIMEDOUT`, DNS, `TARGET_UNREACHABLE`, connection errors
- **config** — `ConfigWriteError`, missing/invalid config, unknown model/tool, skill registry errors
- **transient** — rate limits, 429/503, overloaded, context overflow, temporary unavailability
- **external target** — HTTP status responses, `FORM_NOT_FOUND`, `NO_CREDENTIALS`, empty/negative responses
- **third-party** — provider `APIError`, MCP transport errors, frames only in `node_modules`

A defect requires an explicit defect signal: a JS defect error type
(`TypeError`, `ReferenceError`, …) or a defect message (`is not a function`,
`Cannot read properties of undefined`, invariant failures, …), after all
exclusions. An Argus stack frame alone is never enough — routine operational
errors are also thrown from Argus code. Control-flow/cancellation outcomes
(`MessageAbortedError`, `AbortError`, permission/question rejection, invalid tool
arguments) and expected operational errors (missing file, `oldString` mismatch)
are excluded explicitly. Failures originating in `self-maintenance.*` are
excluded to prevent recursion.

### Failure event fields

`failureId`, `timestamp`, `component`, `errorType`, redacted `message`, redacted
and truncated `stack`, `engagementId`, `runId`, `tool`, `worker`, `agent`,
`phase`, `operation`, `sourceLocation`, redacted `evidence`, `classification`.
Secrets (API keys, bearer/authorization headers, URL userinfo, JWTs, PEM keys,
`*_key`/`*_secret`/`token` assignments, secret-named env vars) are replaced with
`[REDACTED]` before the event leaves the observer.

---

## 3. Automatic fixer dispatch

- `RepairCoordinator.observe()` runs on failure; for a confirmed/substantiated
  Argus defect it creates a repair record and schedules dispatch with
  `queueMicrotask`. There is **no operator prompt**, no awaited fixer and no
  engagement suspension.
- **Deduplication**: `fingerprintFailure()` (component + error type + normalized
  stack frames stripped of line/column and absolute paths + operation + tool).
  A recurrence while a repair is active increments `occurrences`, attaches the
  event and does not dispatch another fixer.
- **Concurrency**: `maxConcurrent` (default 1, `ARGUS_SELF_REPAIR_MAX_CONCURRENT`);
  a slot is reserved synchronously before the dispatch microtask, so concurrent
  `observe()` calls cannot exceed the limit. Extra distinct defects queue
  (`maxPending`, default 20) and beyond that are cancelled
  (`finalOutcome: dispatch_backpressure`); queued repairs are cancelled on
  `shutdown()`.
- **Retries/cooldown**: `maxAttempts` (default 2, `ARGUS_SELF_REPAIR_MAX_ATTEMPTS`);
  after exhaustion the repair is `FAILED` and the fingerprint enters cooldown
  (`ARGUS_SELF_REPAIR_COOLDOWN_MS`, default 5 min). `UNCONFIRMED`, `REJECTED`
  and `ESCALATED` terminal outcomes also set the cooldown so a recurring
  non-verified defect cannot spawn an unbounded number of fixer processes.
  Only a verified repair clears the cooldown.
- **Timeout**: `fixerTimeoutMs` (default 10 min, `ARGUS_SELF_REPAIR_TIMEOUT_MS`);
  the abort signal terminates the worker process, the worker forwards SIGTERM as
  an abort to the fixer engine so it can clean up its worktree/branch, and the
  coordinator prunes any leaked worktree registration/branch best-effort after a
  kill. The repair is marked `FAILED` with a `timeout` event.
- **Shutdown**: `shutdown()` cancels in-flight, scheduled and queued repairs
  (`CANCELLED`, `cancelled_shutdown`) and refuses new dispatch. On startup,
  stale recovery reclaims records left active by a previous owner: records
  persist owner pid/host and are marked `CANCELLED` (`recovered` event) only
  when the owning pid is no longer alive on the same host (a record from
  another host is left alone). A coordinator created in disabled mode never
  opens the repair store.
- **Source precondition**: the trusted source is resolved asynchronously
  (`resolveTrustedSourceAsync`) off the main loop. If it cannot be located,
  validated or is the engagement target, the defect is **escalated** instead of
  guessed at (`finalOutcome: escalated_source_unavailable`).

The fixer process is spawned with the canonical `util/process.ts` helper; its
strategy is loaded from `ARGUS_REPAIR_STRATEGY` (module path). With no strategy
configured it degrades safely to `unconfirmed` and edits nothing.

---

## 4. TUI isolation design

Non-negotiable properties and how they are satisfied:

1. **No restart/termination of the active TUI** — the feature only records, spawns
   a child process and emits an optional event. No TUI lifecycle code is called.
2. **No source editing in the main process** — all edits happen in `fixer-worker.ts`
   (separate OS process) inside a dedicated worktree.
3. **No long tests or blocking git on the event loop** — git/source checks in the
   main process use `resolveTrustedSourceAsync` (async `execFile`); all blocking
   git, file writes and test commands run in the child process.
4. **No unhandled fixer exceptions** — the dispatcher always resolves a
   `FixerResult`; `dispatch()` has a catch-all that marks `FAILED`; the child
   entry has a top-level catch and always writes/prints a result.
5. **No locks held** — the coordinator holds no lock the engagement needs. The
   observation path performs short synchronous SQLite writes (the same style as
   the existing `EngagementStore` audit/checkpoint writes) and one-time lazy
   store construction, opened off the failure hook's stack rather than
   synchronously in `observe()`; a disabled coordinator never opens the repair
   store. It performs no synchronous git, file editing, test execution or
   network I/O on the caller's thread.
6. **No starvation** — bounded concurrency (one repair by default), bounded
   pending queue, bounded output buffers, per-fixer timeout.
7. **Engagement independence** — the engagement never awaits a repair; repair
   records are separate rows in the root DB; repair failures never change
   engagement state.
8. **Non-disruptive visibility** — `notifyRepair()` sends a toast-shaped event on
   `GlobalBus` (`tui.toast.show`, boolean-free, no dialog, no navigation) and
   calls optional listeners with per-listener try/catch. No blocking UI.

**Fatal failure modes not covered**: an in-process defect (or a fixer) cannot
survive `SIGKILL`, a segmentation fault or an unrecoverable OOM of the Argus
process itself. The existing external supervision (`docker compose restart:
unless-stopped`, `start-argus.sh`/launcher, `WorkerSupervisor` for the Python
MCP child) covers restart of the *process*, not execution of a pending repair;
an interrupted repair is recovered as `CANCELLED` on the next start and the
original failure can be reported again. No claim is made that in-process
subagents/fixers survive fatal process termination.

---

## 5. Repair lifecycle and fixer workflow

Statuses: `DETECTED → CLASSIFIED → DISPATCHED → INVESTIGATING → REPRODUCING →
REPAIRING → VERIFYING → VERIFIED`; terminal alternatives `UNCONFIRMED`,
`ESCALATED`, `REJECTED`, `FAILED`, `CANCELLED`, and the delivered terminal state
`AWAITING_INTEGRATION` (a verified patch that has not been merged into the
running tree).

Note on progress states: the in-process dispatcher contract (`onProgress`) emits
`INVESTIGATING/REPRODUCING/REPAIRING/VERIFYING` live. The default
out-of-process worker reports its terminal result only (no IPC progress stream),
so records persisted from it transition `DETECTED → CLASSIFIED → DISPATCHED →
VERIFIED/AWAITING_INTEGRATION` (or another terminal state).

Fixer workflow (`fixer.ts`):

1. **Understand**: derive a root-cause summary from the component/error/stack
   and read candidate Argus source files named in the stack (read-only), no
   live target access. The fixer does not independently establish the root
   cause: the configured strategy supplies the correction and reproduction is
   enforced by tests (step 3).
2. **Isolate**: validate the trusted source, base revision and git work tree;
   `git worktree add -b repair/self-maintenance-<id>-a<attempt> <workRoot>/<id> <baseSha>`
   (attempt-scoped branch, so a crashed attempt never blocks a retry). Git runs
   with hook/attribute isolation (`core.hooksPath=/dev/null`,
   `core.attributesFile=/dev/null`).
3. **Reproduce**: write the strategy's regression test into the worktree only and
   run it against the unfixed base tree — it must fail. A test that passes before
   the correction is `REJECTED` (defect not reproduced). Command-missing/killed
   exits (126/127/143) are treated as infrastructure failures, not reproduction.
   Patch-safety gates run before any edit: the regression test must live in a
   test location, must not already exist, must not also be listed as a correction
   file, the test command must reference it, and at least one existing behaviour
   check must be declared.
4. **Root cause / risk**: derive the correction from the strategy and classify it
   (`classifyRepairRisk`); invalid/escaping paths and protected surfaces stop
   before any edit.
5. **Implement**: write the correction files into the worktree only, through a
   symlink-safe write check (every path component is `lstat`ed and resolved
   inside the worktree, so a symlink already present in the base tree cannot
   redirect the write outside it).
6. **Verify**: re-run the regression test (must pass), then run the declared
   existing checks (all must pass). Verification commands run with an exact
   allowlist environment (no provider keys, tokens or engagement env) and must
   not invoke a shell or inline-eval flags. Any failure rejects/cleans the
   repair; no commit is made. After verification, the worktree must contain
   changes only to the declared correction + regression test (checked via
   `git status --porcelain=v1 -z`); verification commands that create or modify
   any other file cause the repair to be `REJECTED`.
7. **Record**: stage only the declared files with literal pathspecs
   (`:(literal)<path>`) and verify against `git diff --cached --name-only -z`;
   commit on the repair branch with `--no-verify` and an explicit self-repair
   identity, then verify with `git show --name-only -z HEAD` that the committed
   file set is exactly the declared files. The original tree, branch and HEAD
   remain untouched; the worktree/branch stay for authorized integration.

It never suppresses exceptions, weakens validation, deletes failing tests,
merges into the original branch, restarts the TUI or edits the engagement
target/artifacts/config/tool state.

---

## 6. Safe vs high-risk classification (`risk.ts`)

Classification is by impact, not size. Any match forces `high` risk:

- authorization/authentication (`auth/`, `permission/`, `identity/`, `acl`)
- security boundary modules (`security/`, `scope-guard`, `effective_scope`, `subagent-permissions`)
- engagement execution policy (`engagement_policy`, `governance`, `pre_gate`, `planner/executor`, `approval.ts`, replan rules, budgets)
- network egress enforcement (`egress/`, `network_policy`, browser egress, `scope_validator`)
- tool permissions / registry (`argus-tools*`, `tool/registry`, `tool_definitions`, `security-roles.ts`)
- evidence integrity / verification authority (`verification_authority`, `verification-contracts`, `verification/`, `evidence/`, signing/hmac)
- secret management (`encryption`, `credentials`, `secrets/`, keychain, `.env`)
- database schema / migrations (`schema.sql.ts`, `migrations/`, `sqlite_backend`, `database/`)
- shared persistence (`engagement/store.ts`, `storage/paths.ts`, spec/II stores, durable job journal)
- core agent orchestration (`session/prompt`, `processor`, `tools`, `run-state`, `llm`, `background/job`, `tool/task`, `agent/agent`, `workflow-runner`, self-maintenance coordinator/fixer, bridge supervisor)
- critical TUI lifecycle (`cli/cmd/tui/app|thread|worker`, `src/index.ts`, launcher, `tui/assessment-run`)
- runtime process management (`util/process.ts`, process ownership, sandbox/AEE)
- dependency manifests/lockfiles, public interfaces/broad contracts
- any path outside the authorized Argus source scope (`Argus-Tui/packages/opencode/src|test`, `argus-workers/*.py`, `docs/`)
- the whole `Argus-Tui/packages/opencode/src/argus/` tree (deny-by-default for Argus internals)
- all `argus-workers` Python (any `.py` file, including the Python control-plane/orchestration/learning and runtime governance/tool modules)

On high risk the fixer removes the empty worktree, writes nothing, and returns
`escalated` with a structured finding.

### Implemented hardening measures

- **Environment allowlist**: repair commands (worker and verification) run with
  an exact-allowlist environment (`PATH`, `HOME`, `TMPDIR`/`TMP`/`TEMP`,
  `USER`/`LOGNAME`, `SHELL`, locale and platform vars, `BUN_INSTALL`), with
  `NODE_ENV=production` and `GIT_CONFIG_GLOBAL`/`GIT_CONFIG_SYSTEM=/dev/null`.
  No provider keys, tokens or engagement environment (`ARGUS_ENGAGEMENT_ID`,
  `ARGUS_TARGET`, `ARGUS_RUN_ID`, `ARGUS_MODE`, `OPENCODE_ROUTE`) is inherited.
- **Verification command policy**: verification commands that invoke a shell
  (`sh`, `bash`, `zsh`, `cmd`, `powershell`, `eval`, …) or inline-eval flags
  (`-e`/`--eval`/`-p`/`--print`/`-c`/`--exec` on `node`/`bun`/`deno`/`python`/
  `ruby`/`perl`/`php`) are rejected.
- **Git isolation**: git commands run with `core.hooksPath=/dev/null`,
  `core.attributesFile=/dev/null`, `core.autocrlf=false`, and the repair commit
  uses `--no-verify`.
- **Worktree write safety**: per-component `lstat` + `realpathSync` containment
  check before any write; symlinked components/targets are rejected.
- **Git parsing/staging integrity**: `-z` (NUL-separated) parsing for
  `git status --porcelain=v1` and `git diff --cached --name-only`; literal
  pathspec staging (`:(literal)<path>`); post-commit verification of the
  committed file set via `git show --name-only -z HEAD`.
- **Dispatch integrity**: per-attempt branches
  (`repair/self-maintenance-<id>-a<attempt>`), a per-dispatch random attempt
  token echoed in the result file and validated by the dispatcher (a mismatched
  token fails the result), and verified-commit validation (`merge-base
  --is-ancestor <sha> refs/heads/<branch>` plus branch existence).
- **Coordinator lifecycle**: disabled mode never opens the repair store; the
  store is opened lazily off the failure hook's stack; stale recovery is
  owner-pid/host scoped; scheduled and queued repairs are cancelled on
  `shutdown()`.

---

## 7. Authority Coordinator integration

There is no `AuthorityCoordinator` class in the repository. In Argus "Authority
Coordinator" is (a) the `authority-coordinator` agent persona the operator runs
(external prompt) and (b) the deterministic governance/audit records the system
already uses (`audit_log` written by `engagement_policy.record_policy_decision`,
engagement policy/approval modules). This feature submits to those existing
channels and never creates a competing coordinator:

- `submitEscalation()` writes `SELF_REPAIR_ESCALATED` to the engagement's
  `audit_log` via `EngagementStore.appendAuditLog`, with redacted metadata:
  `{ finding, riskClassification, coordinatorDecision: "pending" }`. If the
  audit write is unavailable or silently contained, the submission reports
  `channel: "repair_record"` so the fallback is recorded accurately.
- The full structured finding is stored on the repair record (`escalation`)
  and can be listed with `listEscalations(persistence, engagementId)` — it stays
  available for review even if the audit log cannot be written (`channel:
  "repair_record"` fallback).
- The finding contains: failure id, root cause, affected component, impact and
  severity, diagnostic evidence, proposed correction, risk classification,
  files/interfaces involved, reason for escalation, reproduction evidence, and
  recommended next action.
- **Decision authority stays with the coordinator**: nothing in this feature
  resolves, applies or approves an escalation; `coordinatorDecision` is
  `pending` until an existing governance path updates it.
- When the trusted source is unavailable, a finding is also submitted with the
  reason, instead of guessing at a checkout.

---

## 8. Persistence and observability

Root `argus.db` (`StoragePaths.db`, the same file that holds the engagement
index) gains two idempotent tables via `EngagementStore._ensureRootTables()`:

- `repair_records` — `id, failure_id, fingerprint, engagement_id, run_id,
  component, error_type, status, fixer_identity, source_repo, base_sha,
  repair_branch, worktree_path, root_cause, risk_class, changed_files,
  regression_tests, verification, commit_sha, escalation_status, escalation,
  coordinator_decision, final_outcome, occurrences, attempts, last_error,
  created_at, updated_at, dispatched_at, completed_at`
- `repair_events` — append-only lifecycle journal (`detected`, `classified`,
  `dispatched`, `status`, `occurrence`, `queued`, `verified`,
  `awaiting_integration`, `escalated`, `authority_submitted`, `unconfirmed`,
  `rejected`, `failed`, `timeout`, `retry`, `cancelled`, `recovered`).

`EngagementRepairPersistence` adapts the store; `SafeRepairPersistence` contains
any persistence error (counted in `status().persistenceFailures`) so a locked or
unavailable DB never affects the TUI/engagement. Healthy runs additionally mirror
the engagement-scoped audit entry `SELF_REPAIR_ESCALATED` only. No
`SELF_REPAIR_SPEC_LESSON` audit entry is written: SPEC lessons are recorded
solely through the existing SPEC CLI (§9), and only for verified repairs.

Observability: `coordinator.status()` (active/pending/tracked/observerErrors/
persistenceFailures), `getRecord(id)`, `listRecords(filter)`, persisted
`repair_events`, structured redacted logs/events, and the non-blocking toast.

---

## 9. Knowledge reuse (SPEC / Incremental Intelligence)

- `isVerifiedRepair()` requires status `VERIFIED`/`AWAITING_INTEGRATION`, a
  commit, `reproduced`, `failedBefore` + `passedAfter`, and all checks passing.
  Failed/rejected/unconfirmed/escalated repairs **never** produce a lesson.
- `recordRepairLesson()` (enabled with `ARGUS_REPAIR_SPEC=1`) writes a
  within-engagement SPEC lesson through the existing
  `python -m cli.main spec remember --engagement-id <id>` CLI. Tenant
  resolution, scope isolation and redaction stay in the existing Python SPEC
  service; no new learning engine or direct table writes are introduced.
- Cross-engagement Incremental Intelligence is **not** written directly. It is
  eligible only when the existing II feature flag and an explicit sharing opt-in
  (`ARGUS_REPAIR_SHARE_KNOWLEDGE=1`) are present, and accumulation still happens
  through the existing `accumulate_for_engagement` verification/provenance gate.
  `incrementalSubmitted` is therefore always `false` from this module — a
  code-repair lesson cannot bypass II's verification gate.

---

## 10. Operational behaviour when the fixer fails

| Failure | Behaviour |
|---|---|
| Fixer throws / crashes | `FixerResult{outcome: failed}`; repair `FAILED`; retry within attempt budget, then cooldown; TUI unaffected |
| Fixer process killed (SIGKILL) / exits without result | Dispatcher resolves `failed` with exit code + redacted stderr tail; repair `FAILED` |
| Timeout | Abort signal kills worker; `FAILED` with timeout event; cooldown |
| Invalid/escaping patch path | Risk gate rejects before writing; `ESCALATED` (or `FAILED` for invalid correction path) |
| Regression test passes before fix | `REJECTED` (not reproduced), worktree removed, no commit |
| Regression or existing check fails after fix | `FAILED`/`REJECTED`, worktree removed, no commit |
| Git worktree creation failure | `FAILED` with the git error; original tree untouched |
| Missing/invalid source checkout | `ESCALATED` finding (`escalated_source_unavailable`) |
| Persistence failure | Contained by `SafeRepairPersistence`; in-memory state still tracks the repair; `persistenceFailures` increments |
| Coordinator/audit unavailable | Finding preserved on the repair record; `channel: "repair_record"` |
| Duplicate failures | Deduplicated by fingerprint (occurrence count, no extra fixer) |
| Repair system unavailable / disabled | `ARGUS_SELF_REPAIR=off` or test environment → `observe()` returns ignored; failure paths behave exactly as before |

---

## 11. Test results and acceptance evidence

Focused suite: `Argus-Tui/packages/opencode/test/argus/self-maintenance/`
(7 files, 69 tests). Exact results are recorded in
`docs/benchmarks/non-disruptive-self-maintenance-report.md`.

Key evidence:

- **TUI responsiveness** (`tui-responsiveness.test.ts`): a real
  `createTestRenderer` + `tui()` session stays mounted while a real out-of-process
  fixer worker is spawned (worktree + 1.5 s strategy); the test completes
  multiple render/keyboard-input round-trips (prompt text visible in captured
  frames) while the repair record is still active, then the fixer completes
  independently and the TUI still renders `/assess` with no fatal error. Fixer
  rejection, timeout and a failed repair leave the TUI responsive and the
  pre-existing engagement record intact.
- **Isolation** (`fixer-isolation.test.ts`): after a verified repair the original
  repository has an empty `git status`, unchanged HEAD and branch, the buggy
  source is unchanged, the fix + regression test live in a separate worktree and
  commit on the repair branch, and the unrelated engagement-target file is
  byte-identical.
- **Correctness**: the fixture defect fails its regression test before the fix
  and passes after; an incorrect patch, a non-reproducing regression test and a
  broken existing behaviour check are all rejected without a commit.
- **Escalation**: a proposal touching a protected permission file is never
  written; a structured finding is delivered to the engagement `audit_log`
  (`SELF_REPAIR_ESCALATED`) and retained via `listEscalations()`.
- **System failure modes**: killed worker, timeout, invalid path, worktree
  failure, missing source, persistence outage, audit-log outage, duplicate
  bursts and shutdown are all contained.

---

## 12. Known limitations

- The fixer engine verifies and isolates a correction; it does **not** synthesise
  arbitrary code corrections on its own. The correction comes from a
  `RepairStrategy` loaded by module path (`ARGUS_REPAIR_STRATEGY`). Without a
  strategy the worker degrades to `unconfirmed` and edits nothing. A
  provider-backed strategy plugs into the same `RepairStrategy` interface.
- A strategy module and its verification commands are arbitrary code executed in
  the isolated worker process with the user's normal privileges. The risk gate
  constrains which files may be modified and rejects undeclared changes, repair
  commands run with an exact-allowlist environment (no provider keys, tokens or
  engagement env), git passes null hook/attribute config and `--no-verify`, and
  verification commands reject shells and inline-eval flags — but this module
  does not provide OS-level sandboxing (no container/mount namespace), so only
  configure a trusted strategy and verification commands.
- The fixer's root cause is a summary derived from the error/stack; it is not an
  independent root-cause proof. The strategy supplies the proposed correction and
  reproduction (regression test failing before, passing after) is enforced by
  tests.
- Crash-window test failures at base (`degradation-crash-window`,
  `replan-crash-window`) are pre-existing test-ordering global-state leakage
  (an env var set without restore vs. cached `StoragePaths`), not caused by this
  feature; those files pass in isolation.
- Only defects with an explicit JS defect signal are dispatched; stack frames in
  Argus source alone are not treated as defects (avoids flagging routine
  operational errors thrown from Argus code).
- A verified patch is committed on an isolated repair branch and left as
  `AWAITING_INTEGRATION`; this feature does not merge, hot-reload or restart the
  running TUI (by design — no speculative hot-reload, no editing files being
  executed).
- Fatal failures of the Argus process itself (`SIGKILL`, segfault, unrecoverable
  OOM) cannot be repaired from inside that process; only the existing external
  supervision restarts the process, and an interrupted repair is marked
  `CANCELLED` on the next start.
- The toast notification is delivered over `GlobalBus`/RPC when the coordinator
  runs in the worker-hosted process; TUI-process callers may subscribe through
  `subscribeRepairNotices`. No blocking dialog or forced navigation exists.
- Cross-engagement Incremental Intelligence submission is intentionally left to
  the existing accumulation gate; code-repair lessons are not promoted across
  engagements by this module.
- Argus's Python worker stack is not instrumented with detection hooks; the
  TypeScript runtime paths and process-level fatal handlers are.
- Progress states from the out-of-process worker are not streamed across the
  process boundary; the durable record records the terminal outcome (see §5).
- Repair persistence/cooldown state is held in memory per process plus in the
  repair record; cooldown state is not persisted, so cooldowns are not reloaded
  after a process restart.
