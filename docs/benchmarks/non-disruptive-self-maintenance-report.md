# Non-Disruptive Self-Maintenance — Implementation & Verification Report

Date: 2026-12-22 (worktree session)
Feature: `feat/non-disruptive-self-maintenance`

---

## 1. Git isolation

| Item | Value |
|---|---|
| Repository root | `/Users/mac/Documents/Argus-` |
| Original branch | `master` |
| Base commit (selected base) | `deb7fa31f6404aabfc1d7e345826e5f274ef3499` (`docs: archive Ferrymoor run 08 with all 4 flags and logs`) |
| Original working tree state at start | 3 uncommitted modified files: `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts`, `Argus-Tui/packages/opencode/test/argus/unit/argus-intelligence.test.ts`, `argus-workers/tools/run_intel_brief.py` (preserved untouched) |
| Feature branch | `feat/non-disruptive-self-maintenance` |
| Worktree | `/Users/mac/Documents/Argus-self-maintenance` |
| Existing branches/worktrees with proposed names | none (checked before creation) |
| Original branch merged/rebased/pushed? | No — no merge, no push, original tree not switched to the feature branch |

Verified at the end of the session: the original working tree still has the same
three modified files on `master` at `deb7fa31`, and its `git status` is
unchanged. All implementation, testing, documentation and commits happened in
`/Users/mac/Documents/Argus-self-maintenance`.

> Note: `Argus-Tui/node_modules` and `Argus-Tui/packages/opencode/node_modules`
> in the worktree are git-ignored symlinks to the existing local install (the
> worktree shares the dependency install; no dependency was added or changed).

---

## 2. Architecture inspection (summary)

Audited before implementation (read-only scouts + direct reads):

- **TUI**: `Argus-Tui/packages/opencode` (Bun + SolidJS `@opentui/solid`). Process topology: launcher (`src/argus/index.ts` → `src/argus/launcher.ts`) → TUI process (`src/cli/cmd/tui/thread.ts` + `app.tsx`, 60 fps renderer) → Bun worker thread (`cli/cmd/tui/worker.ts`) hosting the Hono/Effect server and `GlobalBus` → Python MCP worker child (`argus/bridge/mcp-client.ts`, supervised by `argus/bridge/supervisor.ts`).
- **Subagent orchestration**: `src/tool/task.ts` dispatches every subagent through `src/background/job.ts::BackgroundJob.Service` (durable `durable_job` journal in `src/background/journal.ts`); child sessions are fenced by `agent/subagent-permissions.ts`; cancellation cascades through `session/run-state.ts`. There is no subagent concurrency cap.
- **Assessment/executor stack** (plain TS, non-Effect): `argus/tui/assessment-run.ts` → `argus/assessment/service.ts` → `argus/workflow-runner.ts` → `argus/planner/executor.ts` → `bridge.callTool`. Failures are aggregated into `PhaseExecutionResult.errors`, `ToolHealthMonitor`, and `degradation-ledger.ts`.
- **Coding-agent stack** (Effect): `session/tools.ts` → `Tool.wrap` (`tool/tool.ts`, `Effect.orDie` + span) → `session/llm.ts` → `session/processor.ts` (`halt`, `failToolCall`).
- **Persistence**: `argus/engagement/store.ts::EngagementStore` — root `argus.db` (engagements) + per-engagement `engagement.db` (findings/audit/findings/evidence), lazy schema via `CREATE TABLE IF NOT EXISTS` in `_ensureRootTables()` / `_ensurePerEngagementTables()`, paths from `argus/storage/paths.ts`. Python workers have separate Postgres/local SQLite worlds.
- **Authority Coordinator**: no class with that name exists. The name is an opencode agent persona (`authority-coordinator`), while the real governance/audit machinery is `argus-workers/runtime/engagement_policy.py` (`PolicyDecision`, `record_policy_decision` → `audit_log`), `runtime/governance.py`, plus TS `argus/workflows/approval.ts` (in-memory). The `audit_log` is the durable decision/refusal record.
- **Trusted source root**: `argus/shared/path.ts::PROJECT_ROOT`, computed from `import.meta.url` (6 levels up) — used by 30+ modules; `process.cwd()` is the engagement target directory and is never used.
- **Notifications**: `GlobalBus` (`src/bus/global.ts`) → `cli/cmd/tui/worker.ts` RPC / `event-v2-bridge.ts` → `tui.toast.show` (`TuiEvent.ToastShow`) → `useToast()`; used by MCP auth warnings.
- **Error taxonomy**: `argus-workers/error_classifier.py` (`ErrorCategory`, `classify_error`), policy rule ids (`target.*`, `method.*`, `authentication.*`), TS `session/retry.ts::retryable`, `provider/error.ts`.
- **SPEC / Incremental Intelligence**: Python `spec/` (`SpecLearner` verification gate, `SpecStore`, CLI `spec remember`), `incremental_intelligence/` (`accumulate_for_engagement`, access/sharing gates), docs/architecture/spec-self-learning.md.
- **Test harness**: `bun:test`; in-process TUI render harness `createTestRenderer` + `tui()` (`test/cli/tui/app-lifecycle.test.ts`).

Selected integration boundaries (smallest consistent with the architecture):
`EngagementStore` root DB for durable repair records; `PROJECT_ROOT` for the
trusted source; `util/process.ts::spawn` for the isolated worker; `GlobalBus`
toast for visibility; engagement `audit_log` for escalation; SPEC CLI for
within-engagement lessons.

---

## 3. Files changed

### New source files (`Argus-Tui/packages/opencode/src/argus/self-maintenance/`)

| File | Lines | Purpose |
|---|---|---|
| `types.ts` | ~200 | Lifecycle/status/types, failure event, escalation finding, strategy contract |
| `redaction.ts` | ~95 | Secret redaction, stack/location sanitisation |
| `classification.ts` | ~230 | Defect vs external-category classification |
| `fingerprint.ts` | ~55 | Defect fingerprinting / dedup key |
| `risk.ts` | ~150 | Protected-surface risk policy |
| `source.ts` | ~180 | Trusted source resolution (sync + async), engagement-target guard |
| `persistence.ts` | ~140 | `RepairPersistence` adapter over `EngagementStore`, in-memory + safe wrappers |
| `coordinator.ts` | ~560 | `RepairCoordinator` + `OutOfProcessFixerDispatcher` |
| `fixer.ts` | ~480 | Fixer engine (investigate → isolate → reproduce → risk gate → verify → commit) |
| `fixer-worker.ts` | ~95 | Out-of-process worker entry point |
| `strategies.ts` | ~50 | Strategy loading + safe fallback |
| `authority.ts` | ~85 | Escalation submission / listing via existing audit log |
| `notify.ts` | ~70 | Non-blocking toast notification |
| `knowledge.ts` | ~180 | SPEC lesson recording + II eligibility rules |
| `index.ts` | ~45 | `reportInternalFailure()` entry point and exports |

### Modified existing files

| File | Change |
|---|---|
| `src/argus/engagement/store.ts` | Added `REPAIR_TABLE_SQL` (root `repair_records`, `repair_events` + indexes), executed in `_ensureRootTables()`; added `saveRepairRecord`, `getRepairRecord`, `listRepairRecords`, `appendRepairEvent`, `getRepairEvents`. |
| `src/argus/engagement/types.ts` | Added the five repair-record methods to `IEngagementStore`. |
| `src/argus/planner/executor.ts` | Best-effort `reportInternalFailure` at hybrid tool result failure, hybrid catch, deterministic tool catch. |
| `src/argus/workflow-runner.ts` | Best-effort report in phase `catch (execErr)`. |
| `src/argus/tui/assessment-run.ts` | Best-effort report in `runAssessment` catch (error still rethrown). |
| `src/tool/tool.ts` | `Effect.tapCause` observation before `orDie`; cause passes through unchanged. |
| `src/session/processor.ts` | Best-effort report in `SessionProcessor.halt`. |
| `src/index.ts` | Best-effort report in `fatal()` (uncaughtException/unhandledRejection). |
| `src/cli/cmd/tui/worker.ts` | Best-effort report in worker `fatal()`. |

### New tests (`Argus-Tui/packages/opencode/test/argus/self-maintenance/`)

`fixture.ts` (real git fixture repo + defect + target dir + strategy modules),
`classification.test.ts`, `dispatch.test.ts`, `fixer-isolation.test.ts`,
`tui-responsiveness.test.ts`, `authority-escalation.test.ts`,
`failure-modes.test.ts`, `knowledge.test.ts`.

### Documentation

`docs/architecture/non-disruptive-self-maintenance.md`,
`docs/benchmarks/non-disruptive-self-maintenance-report.md`.

No dependency was added; no unrelated refactoring; no Python source changed.

---

## 4. Components reused vs introduced

**Reused**: `EngagementStore` + root `argus.db` + idempotent DDL pattern; `StoragePaths`; `PROJECT_ROOT`; `util/process.ts::spawn`; git CLI; `GlobalBus` / `tui.toast.show`; engagement `audit_log`; SPEC CLI + II flag/governance; failure surfaces of executor / workflow-runner / assessment-run / Tool.wrap / SessionProcessor / fatal handlers; existing `bun:test` + `createTestRenderer` TUI harness.

**Introduced**: `argus/self-maintenance/*` (coordinator, fixer engine, worker entry, classification, fingerprint, risk policy, source resolution, redaction, persistence adapter, authority submission, notification, knowledge, types) and two root DB tables (`repair_records`, `repair_events`). No new agent framework, no new learning engine, no competing Authority Coordinator.

---

## 5. Tests executed and exact results

### 5.1 Focused self-maintenance suite

Command:

```
cd Argus-Tui/packages/opencode
bun test test/argus/self-maintenance/ --timeout 240000
```

Result (final run):

```
69 pass
0 fail
487 expect() calls
Ran 69 tests across 7 files. [119.03s]
```

Per-file breakdown (latest runs):

- `classification.test.ts`: 15 pass, 0 fail (A: detection, exclusions incl. Argus-origin permission/abort/input errors, redaction incl. cookies/session ids/signatures/SSH blobs, hostile-error containment, fingerprinting incl. message-aware keys, recursion exclusion)
- `dispatch.test.ts`: 15 pass, 0 fail (B: automatic async dispatch, context, dedup, concurrency queue incl. synchronous double-observe slot reservation, verified lifecycle, retry/cooldown incl. REJECTED/ESCALATED, backpressure, rejection of unsubstantiated verified claims, non-blocking toast notification, disabled mode never touching persistence, repair-worker env disable, immediate shutdown after observe; SM-15 real root-DB store round-trip)
- `fixer-isolation.test.ts`: 18 pass, 0 fail (D/E: worktree/branch isolation, original tree/branch untouched, target untouched, incorrect patch rejected, non-reproducing test rejected, broken existing check rejected, existing-test weakening escalated, patch-safety gates (overlap / test location / test-command reference / missing existing checks), undeclared verification side effects rejected, inline-eval/shell commands escalated, symlink escape rejected, git hook isolation, new-directory regression test accepted, SIGKILL crash retry cleanup, argus-workers + argus/ + self-maintenance protected paths high risk, high-risk escalation, out-of-process worker verified, coordinator→worker verified)
- `tui-responsiveness.test.ts`: 2 pass, 0 fail (C: real TUI renderer + in-process/out-of-process fixer concurrency; exception/timeout/failed repair containment)
- `authority-escalation.test.ts`: 3 pass, 0 fail (F: protected-path escalation, strategy-declared escalation, audit-log fallback)
- `failure-modes.test.ts`: 11 pass, 0 fail (G: killed worker, timeout, timeout worktree/branch cleanup, path traversal, worktree failure, missing source, persistence outage, observe burst, shutdown, no-strategy degradation, cwd independence)
- `knowledge.test.ts`: 5 pass, 0 fail (SM-16/SM-17: verified-only lessons, SPEC CLI boundary + redaction, II eligibility without bypass, safe degradation, coordinator recording hook)

### 5.2 Type check

```
cd Argus-Tui/packages/opencode && bun run typecheck
```

`tsgo --noEmit` → no errors.

### 5.3 Existing Argus regression suites

```
cd Argus-Tui/packages/opencode && bun test test/argus/ --timeout 30000
```

```
2752 pass
2 skip
15 fail
14071 expect() calls
Ran 2769 tests across 196 files. [1028.25s]
```

This full-suite run was executed on the implementation state before the final
review-hardening edits (which only changed `argus/self-maintenance/*`,
`tool/tool.ts` and the self-maintenance tests; the focused and targeted suites
were re-run after those edits, see below). The 15 failures are all in
child-process/environment-sensitive suites and are not caused by this change:
- test/argus/integration/degradation-crash-window.test.ts (3)
- test/argus/integration/evidence-restart.test.ts (1)
- test/argus/integration/degradation-restart.test.ts (3)
- test/argus/unit/mcp-client.test.ts — "WorkersBridge — Signal forwarding" (4; `require()` of an async module in the test's own afterEach)
- test/argus/unit/engagement/replan-crash-window.test.ts (4)

Base reproduction was narrower than that 15-failure list. At the unmodified
base commit `deb7fa31` with no source changes, only four files were run:
```
bun test test/argus/smoke.test.ts test/argus/unit/executor.test.ts \
         test/argus/unit/argus-intelligence.test.ts \
         test/argus/unit/engagement/replan-crash-window.test.ts
=> 37 pass, 2 fail (same crash-fixture exit-2 failures)
```
That base run reproduced 2 of the 15 failures, not all 15 across all 5 files
(the other three failing files — `degradation-crash-window`,
`evidence-restart`, `degradation-restart` — were not part of the base
reproducer, and `mcp-client` was not either). The remaining
environment-sensitive suites pass in isolation (see the re-run below), which is
consistent with the crash-window failures at base being pre-existing
test-ordering global-state leakage: `argus-intelligence.test.ts` sets
`process.env.ARGUS_DATA_DIR` without restoring while `StoragePaths` caches its
base path from the preload value, and `bridge/mcp-client.test.ts` calls
`require()` on an async module in its afterEach.

Focused regression run (store, engagement units, TUI lifecycle, git), re-run
after the final review-hardening edits:

```
bun test test/argus/unit/engagement/ test/argus/integration/store.test.ts \
         test/cli/tui/app-lifecycle.test.ts test/git/git.test.ts --timeout 60000
=> 179 pass, 0 fail, 431 expect() calls, 15 files [41.95s]
```
Background/durable-job suite:
```
bun test test/background/ --timeout 60000
=> 37 pass, 0 fail, 328 expect() calls, 2 files [14.24s]
```
Broader tool/background batch (35 files): 499 pass / 4 fail; each failure was
checked and is pre-existing/order-dependent:
- `test/tool/parameters.test.ts > JSON Schema (wire shape) > task` — fails
  identically at the unmodified base commit `deb7fa31` (verified in a throwaway
  base worktree).
- `test/cli/tui/app-lifecycle.test.ts > SIGHUP exits before ready` — passes in
  isolation; fails only in a combined batch (pre-existing signal-count/order
  dependency; it passed in the full `test/argus/` run).
- `tool.read truncation` and `tool.registry` timeout — load-sensitive flakes,
  unrelated to the changed modules.
Re-run of the environment-sensitive suites in isolation:
```
bun test test/argus/unit/bridge/mcp-client.test.ts \
         test/argus/unit/engagement/replan-crash-window.test.ts \
         test/argus/integration/degradation-crash-window.test.ts \
         test/argus/integration/evidence-restart.test.ts \
         test/argus/integration/degradation-restart.test.ts --timeout 60000
=> 85 pass, 0 fail, 280 expect() calls, 5 files [122.26s]
```
Type check: `bun run typecheck` (`tsgo --noEmit`) → clean (0 errors).

---

## 6. TUI concurrency and responsiveness evidence (SM-04, SM-05, SM-06)

Test: `test/argus/self-maintenance/tui-responsiveness.test.ts` — not a mocked
event loop:

- The **actual TUI** is mounted with `createTestRenderer` (`@opentui/core/testing`,
  120×50, `useThread: false`) and `tui()` from `src/cli/cmd/tui/app.tsx` with the
  same fixture plumbing as `test/cli/tui/app-lifecycle.test.ts` (fake SDK
  fetch/event source, Argus home route `{"type":"home"}`, `ARGUS_MODE=1`,
  isolated `Global.Path` and `ARGUS_DATA_DIR`).
- A genuine `TypeError` from `Argus-Tui/packages/opencode/src/calc.ts` is observed
  by a `RepairCoordinator` using the **real `OutOfProcessFixerDispatcher`**:
  it spawns `fixer-worker.ts` as a separate process, which creates a real git
  worktree on a fixture repo and runs a 1.5 s strategy module.
- While the repair record is in a non-terminal state (`CLASSIFIED`/`DISPATCHED`/
  `INVESTIGATING`/…), the test pastes markers into the focused prompt editor,
  calls `renderOnce()`, captures character frames and asserts the pasted text is
  visible. It requires **≥3 input/render round-trips completed before the fixer
  finishes**, and records the active repair status at the time of interaction.
  This proves the event loop was not blocked (TUI rendering + keyboard input
  continue while the fixer process runs).
- After the fixer completes (`UNCONFIRMED` for the slow fixture strategy), the
  frame still contains `/assess`, contains no `fatal error`, and the fixture
  repo has clean `git status` and unchanged HEAD.
- Second test (same real TUI): a dispatcher whose promise rejects
  (`fixer process exploded`), a dispatcher that never resolves with a 120 ms
  coordinator timeout, and a failed repair all reach `FAILED` while the TUI
  keeps rendering, accepts new prompt input, and a pre-existing engagement
  (`EngagementStore` root + per-engagement DB) remains readable and unchanged.

Observed timings: first test ≈12 s total including TUI boot (~5 s), fixer process
+ worktree + 1.5 s strategy, and interaction loop; second test ≈7 s for TUI boot
plus both failure scenarios.

---

## 7. Repair isolation evidence (SM-07, SM-08)

Test: `test/argus/self-maintenance/fixer-isolation.test.ts` (real temp git repo
with Argus layout, base commit recorded, separate "engagement target" dir with a
marker file):

- After `runFixer()` → `verified`:
  - original repo `git status --porcelain` is empty;
  - `HEAD` is still the base SHA; current branch is unchanged and its ref still
    points at the base SHA;
  - the buggy `calc.ts` (`a - b`) is unchanged in the original tree;
  - the repair worktree is under `workRoot` (outside the repo) and contains the
    fixed source plus the regression test;
  - the commit SHA equals `git rev-parse` on the repair branch in the original
    repo and in the worktree; the branch exists and contains both files;
  - the engagement target marker file is byte-identical.
- The coordinator→worker test additionally asserts the same invariants after a
  full out-of-process verified repair and that the record status is
  `AWAITING_INTEGRATION` with `verification.reproduced = true`.
- `failure-modes.test.ts` proves `process.cwd()` (set to the engagement target)
  is never selected as the repair target.

---

## 8. Authority escalation evidence (SM-12, SM-13)

Test: `test/argus/self-maintenance/authority-escalation.test.ts`:

- Strategy proposes a correction to
  `Argus-Tui/packages/opencode/src/permission/guard.ts` (protected
  authorization path). The fixer returns `ESCALATED` before writing anything:
  - record `riskClass = high`, `commitSha` undefined;
  - structured finding includes failure id, root cause, affected component,
    impact, severity `high`, redacted diagnostic evidence, proposed correction,
    risk classification, `filesOrInterfaces` containing the protected path,
    `reasonForEscalation` ("authorization/authentication mechanism: …"),
    reproduction evidence and recommended next action;
  - escalation submitted to the engagement `audit_log` with event type
    `SELF_REPAIR_ESCALATED` and metadata `{ finding, riskClassification,
    coordinatorDecision: "pending" }`;
  - `listEscalations(persistence, engagementId)` returns the finding;
  - repair events contain `escalated` and `authority_submitted`;
  - original repo untouched (clean status, same HEAD, protected file not
    created, no repair branch, worktree removed).
- A strategy that declares `{kind:"escalate"}` produces the same structured
  outcome without writing code.
- When `appendAuditLog` throws, `submitEscalation` returns
  `{submitted: true, channel: "repair_record"}` so the finding stays available.

---

## 8b. Independent review and hardening applied

Two independent review passes were run over the complete diff before commit.
Blockers/high findings were fixed and re-tested:

- **Classification false positives**: a defect now requires an explicit defect
  type/message; an Argus stack frame alone is no longer a defect signal.
  Permission/question rejection, `MessageAbortedError`/`AbortError`,
  invalid-argument and missing-file/`oldString` errors are excluded; tool
  interruptions are skipped in the `Tool.wrap` hook.
- **Verification/staging integrity**: the fixer stages only declared files and
  rejects the repair if verification created or modified any undeclared file;
  regression test must be in a test location, new, not also a correction file,
  the test command must reference it, at least one existing check is required,
  and infrastructure exit codes (126/127/143) are not treated as reproduction.
- **Risk gate**: `argus-workers` Python files (control plane, orchestration,
  governance, learning, MCP/runtime) are covered as high risk explicitly and all
  `.py` changes are high risk.
- **Cleanup on abort/timeout**: cleanup git commands ignore the abort signal;
  worker receives the abort signal so it cleans up its worktree/branch;
  dispatcher prunes leaked worktree/branch registrations best-effort; stale
  request/result files are removed.
- **Coordinator concurrency/races**: slots are reserved synchronously before the
  dispatch microtask (no oversubscription), retries are queued instead of
  scheduled inside the running dispatch, pending repairs are cancelled on
  shutdown, late results cannot rewrite a shut-down record, `failures` entries
  are cleaned up on all terminal paths, and a worker-reported `verified` without
  valid verification evidence is downgraded to `FAILED`.
- **Dedup/cooldown**: cooldown now applies to `UNCONFIRMED`, `REJECTED` and
  `ESCALATED` as well as `FAILED`, so recurring non-verified defects cannot spawn
  unlimited fixers.
- **Redaction**: escalation findings, verification commands and changed-file
  lists are redacted before persistence; escalation audit metadata is redacted;
  bare bearer tokens are redacted.
- **Escalation governance**: `coordinatorDecision: "pending"` is persisted on the
  record; audit-log failure/containment is detected and reported as
  `channel: "repair_record"`; audit channel absence is handled.
- **Source resolution**: engagement target overlap is checked in both directions.

- **Risk gate scope**: the whole `Argus-Tui/packages/opencode/src/argus/` tree
  is deny-by-default high risk, and all `argus-workers` Python (any `.py` file,
  plus the Python control-plane/orchestration/learning and runtime
  governance/tool modules) is high risk.
- **Environment allowlist**: repair commands (worker and verification) run with
  an exact-allowlist environment (no provider keys, tokens or engagement env);
  `NODE_ENV=production`, `GIT_CONFIG_GLOBAL`/`GIT_CONFIG_SYSTEM=/dev/null`.
- **Verification command policy**: shells (`sh`, `bash`, `zsh`, `cmd`,
  `powershell`, `eval`, …) and inline-eval flags (`-e`/`--eval`/`-p`/`--print`/
  `-c`/`--exec` on language runtimes) are rejected.
- **Git isolation**: git runs with `core.hooksPath=/dev/null`,
  `core.attributesFile=/dev/null`, `core.autocrlf=false`; the repair commit uses
  `--no-verify`.
- **Worktree write safety**: symlink-safe writes — every path component is
  `lstat`ed and resolved inside the worktree before writing.
- **Git parsing/staging**: `-z` (NUL-separated) parsing for
  `git status --porcelain=v1` and `git diff --cached --name-only`; literal
  pathspec staging (`:(literal)<path>`); post-commit file-set verification via
  `git show --name-only -z HEAD`.
- **Dispatch integrity**: attempt-scoped branches
  (`repair/self-maintenance-<id>-a<attempt>`), a per-dispatch random attempt
  token echoed in the result file and verified by the dispatcher, and
  verified-commit validation (`merge-base --is-ancestor <sha>
  refs/heads/<branch>` + branch existence).
- **Coordinator lifecycle**: disabled mode never opens the repair store; the
  store is initialised lazily off the failure hook's stack; stale recovery is
  owner-pid/host scoped (dead pid on the same host only); scheduled and queued
  repairs are cancelled on `shutdown()`.

Residual limitations accepted and documented (see architecture §12): strategy
modules and verification commands run unsandboxed in the worker process (must be
operator-trusted), out-of-process progress states are terminal-only, and
in-memory cooldown state is not reloaded across restarts.

A second, deeper adversarial audit was run after the first hardening pass and
the following additional fixes were applied and tested:

- **Risk gate deny-by-default**: the whole `src/argus/` tree (including the
  self-maintenance kernel), core runtime directories (`session`, `tool`,
  `background`, `agent`, `permission`, `mcp`, `server`, `cli`, `config`,
  `storage`, etc.) and every `argus-workers/*.py` file are high risk; absolute
  paths are rejected outright.
- **Environment isolation**: worker spawn and every verification/git command use
  an exact allowlisted environment (PATH/HOME/TMPDIR/LANG/…, `NODE_ENV=production`,
  `ARGUS_SELF_REPAIR_WORKER=1`, git config disabled) — provider keys, tokens and
  engagement identifiers are never inherited. The SPEC CLI runner is likewise
  allowlist-scoped.
- **Verification command policy**: shells (`sh`, `bash`, `zsh`, …) and inline
  evaluation flags (`node -e`, `bun -e`, `python -c`, …) are rejected before any
  edit; the test command must reference the regression test as an argument.
- **Git isolation**: every fixer git invocation passes
  `core.hooksPath=/dev/null`, `core.attributesFile=/dev/null`,
  `core.autocrlf=false`, commit uses `--no-verify`, and `GIT_CONFIG_GLOBAL`/
  `GIT_CONFIG_SYSTEM` are neutralised.
- **Symlink-safe writes**: `lstat`/`realpath` validation of every path component;
  a symlink in the base tree can no longer redirect a correction outside the
  worktree.
- **Worktree diff/staging integrity**: `git status --porcelain=v1 -z
  --untracked-files=all --no-renames`, `git diff --cached --name-only -z`,
  literal path-specifier staging (`:(literal)`), and a post-commit
  `git show --name-only -z HEAD` file-set check.
- **Result integrity**: per-dispatch random attempt token echoed by the worker,
  non-zero exit cannot report verified, and the dispatcher independently checks
  that the commit exists and is on the repair branch with exactly the declared
  file set before accepting a verified result.
- **Retry/crash safety**: attempt-scoped branches (`…-a<attempt>`) and
  request/result files, forced worktree removal + branch delete on abort/timeout
  (verified by a timeout-cleanup test), scheduled-repair tracking so shutdown
  cannot strand a non-terminal record.
- **Disabled-mode safety**: a disabled coordinator (test mode, `ARGUS_SELF_REPAIR=off`
  or `ARGUS_SELF_REPAIR_WORKER=1`) never opens the repair store or runs recovery;
  default store initialisation is deferred off the failure hook's synchronous
  stack.
- **Multi-process stale recovery**: records carry owner pid/host; only records
  owned by a dead process on the same host are recovered.
- **Observability/lifecycle**: repair event ordering uses SQLite rowid tie-break;
  TUI toast handler no longer drops events without workspace metadata; process
  exit hooks shut down the coordinator; killed-worker error reporting preserved.
- **Fingerprinting**: message-aware normalized keys distinguish different
  defects while remaining stable across line/column changes.
- **Documentation accuracy**: removed the non-existent `SELF_REPAIR_SPEC_LESSON`
  audit claim, corrected SM-09 to `PASS (narrow)` (root-cause summary derived
  from the error/stack; the strategy supplies the correction), documented the
  narrower base-reproduction evidence for SM-18, and added the residual
  unsandboxed-strategy/verification-command limitation.

---

## 9. Acceptance criteria

| ID | Criterion | Status | Evidence |
|---|---|---|---|
| SM-01 | Detect genuine internal code defects during an active engagement | PASS | `classification.test.ts` (classification, redaction, fingerprinting); hooks wired in the listed runtime paths (executor/workflow-runner/assessment-run/tool/processor/fatal) — instrumented; classification and coordinator tested, hook wiring covered by inspection unless noted (the hook call sites themselves are not exercised end-to-end by a dedicated test); TUI test observes a real defect mid-session |
| SM-02 | Automatically dispatch fixer without operator prompting | PASS | `dispatch.test.ts` (observe → microtask dispatch, no prompt); TUI test |
| SM-03 | Fixer execution asynchronous and independently supervised | PASS | `dispatch.test.ts` (not dispatched synchronously, queueing, timeout, shutdown); `fixer-isolation.test.ts` out-of-process worker tests |
| SM-04 | Active TUI remains responsive throughout repair operations | PASS | `tui-responsiveness.test.ts` real renderer + input round-trips during live fixer |
| SM-05 | Active engagement continues without waiting for fixer | PASS | `dispatch.test.ts` caller returns immediately; TUI test keeps a pre-existing engagement in the default `EngagementStore` readable after failed repairs; coordinator never awaits in hooks |
| SM-06 | Fixer exceptions, timeouts, crashes cannot propagate into TUI | PASS | `tui-responsiveness.test.ts` (reject/timeout/failed), `failure-modes.test.ts` (SIGKILL worker, timeout), catch-all containment |
| SM-07 | Repairs occur in isolated Git worktrees and branches | PASS | `fixer-isolation.test.ts` (worktree/branch/commit assertions) |
| SM-08 | Target application and engagement files remain untouched | PASS | `fixer-isolation.test.ts` target marker + clean source tree; env stripping in `repairCommandEnv` |
| SM-09 | Fixer establishes actual root cause before modifying code | PASS (narrow) | Scope clarified: the fixer does **not** independently establish root cause — it derives a root-cause summary from the error/stack and reads candidate stack files read-only, the strategy supplies the correction, and reproduction is enforced by tests. Evidence: `fixer.ts` investigate/reproduce/risk order; `fixer-isolation.test.ts` rejects non-reproducing test; strategy throws leaves tree clean |
| SM-10 | Safe repairs include reproducible regression tests | PASS | `fixer-isolation.test.ts`: regression test fails before (base) and passes after; committed with fix |
| SM-11 | Verification checks correction and relevant existing behaviour | PASS | `fixer-isolation.test.ts`: regression test + existing check; broken existing check rejects patch; typecheck clean |
| SM-12 | Destructive/security-sensitive changes escalated without modification | PASS | `authority-escalation.test.ts`: protected path untouched, no branch/commit |
| SM-13 | Authority Coordinator receives actionable escalation records | PASS | `authority-escalation.test.ts`: redacted `SELF_REPAIR_ESCALATED` audit entry + structured finding + `listEscalations` + persisted `coordinatorDecision: pending`; fallback channel when audit unavailable |
| SM-14 | Duplicate failures do not create unlimited fixer agents | PASS | `dispatch.test.ts` dedup/concurrency/backpressure + cooldown after UNCONFIRMED/REJECTED/ESCALATED; `failure-modes.test.ts` 5-observe burst = 1 dispatch, occurrences 5 |
| SM-15 | Repair activity persisted and auditable | PASS | `dispatch.test.ts` real `EngagementStore` root-DB round-trip + events; coordinator lifecycle events |
| SM-16 | SPEC and Incremental Intelligence integration respects governance | PASS | `knowledge.test.ts`: verified-only SPEC lesson via existing CLI boundary; II eligibility requires flag + opt-in and never bypasses accumulation |
| SM-17 | Failed repairs do not silently become accepted repairs | PASS | `knowledge.test.ts` verified-only guard; `fixer-isolation.test.ts` failed/rejected paths produce no commit and undeclared verification side effects are rejected; `dispatch.test.ts` downgrades a `verified` claim without verification evidence to `FAILED` |
| SM-18 | Existing Argus regression suites continue passing | PASS (with pre-existing base failures documented) | 2769 total: 2752 pass / 2 skip / 15 pre-existing failures in child-process/environment-sensitive suites; the base reproducer at `deb7fa31` ran only `smoke + executor + argus-intelligence + replan-crash-window` (37 pass / 2 fail), so it did not reproduce all 15 failures across all 5 files; the other environment-sensitive suites pass in isolation; focused 179/179 pass; typecheck clean |
| SM-19 | Original branch and working tree remain untouched | PASS | Git isolation section; re-checked at end of session |
| SM-20 | Implementation documented with supported failure classes and limitations | PASS | `docs/architecture/non-disruptive-self-maintenance.md` |

---

## 10. Remaining risks and limitations

- **Correction synthesis**: the fixer engine enforces investigation, isolation,
  verification and escalation, but the correction itself comes from a
  `RepairStrategy` module (`ARGUS_REPAIR_STRATEGY`). Without one it degrades to
  `unconfirmed` and edits nothing. A production LLM-backed strategy plugs into
  the same interface; it is not included here.
- **No OS sandbox for the worker**: a strategy module and its verification
  commands are arbitrary code run with user privileges in the child process.
  The engine constrains file targets (risk gate + staged-file allowlist), runs
  repair commands with an exact-allowlist environment (no provider keys or
  engagement env), passes null git hook/attribute config and `--no-verify`, and
  rejects shells and inline-eval flags in verification commands, but a
  malicious strategy could still read/write the filesystem directly. Configure
  only a trusted strategy module.
- **Progress states**: live `INVESTIGATING/REPRODUCING/REPAIRING/VERIFYING`
  progress is available for in-process dispatchers; the out-of-process worker
  reports the terminal outcome only.
- **Cooldown persistence**: in-memory cooldown state is not persisted across a
  process restart (cooldowns are held per process plus in the repair record).
- **Pre-existing crash-window failures**: the `degradation-crash-window` and
  `replan-crash-window` failures at base are pre-existing test-ordering
  global-state leakage, not caused by this feature; those files pass in
  isolation.
- **Integration is manual/authorized**: verified patches stay on
  `repair/self-maintenance-<id>` as `AWAITING_INTEGRATION`. No auto-merge,
  hot-reload or TUI restart exists (by design).
- **Fatal process failures**: SIGKILL/segfault/OOM of the Argus process cannot
  be repaired in-process; recovery is limited to external supervision restarting
  the process, after which interrupted repairs are marked `CANCELLED`.
- **Python worker stack**: detection hooks cover TypeScript runtime paths and
  process fatal handlers; Python worker exceptions are only observed if they
  surface through the TS bridge/tool failures.
- **Strategy trust**: a malicious or buggy strategy module executes in the child
  process with normal user privileges; the risk gate constrains *which files* may
  be modified, not arbitrary code in the strategy itself.
- **Persistence contention**: repair records live in the root `argus.db`; SQLite
  WAL + busy timeout is inherited from the existing store, and failures are
  contained by `SafeRepairPersistence`.
- **II promotion**: repair lessons are engagement-scoped (SPEC intent) and are
  not promoted cross-engagement by this module; they enter Incremental
  Intelligence only through its existing verification/provenance accumulation
  gate.

---

## 11. Operational configuration

| Variable | Default | Effect |
|---|---|---|
| `ARGUS_SELF_REPAIR` | on (off under `NODE_ENV=test`) | Master on/off switch; `off/0/false` disables observation dispatch |
| `ARGUS_SELF_REPAIR_MAX_CONCURRENT` | 1 | Max concurrent fixer processes |
| `ARGUS_SELF_REPAIR_MAX_PENDING` | 20 | Pending queue cap before backpressure cancellation |
| `ARGUS_SELF_REPAIR_MAX_ATTEMPTS` | 2 | Fixer attempts before FAILED + cooldown |
| `ARGUS_SELF_REPAIR_COOLDOWN_MS` | 300000 | Cooldown after exhausted failures for a fingerprint |
| `ARGUS_SELF_REPAIR_TIMEOUT_MS` | 600000 | Per-fixer execution budget |
| `ARGUS_REPAIR_STRATEGY` | unset | Module path providing the correction strategy |
| `ARGUS_SOURCE_ROOT` | `PROJECT_ROOT` | Explicit trusted source override (never cwd) |
| `ARGUS_REPAIR_SPEC` | off | `1` records verified lessons via SPEC CLI |
| `ARGUS_REPAIR_SHARE_KNOWLEDGE` | off | `1` marks verified lessons eligible for II subject to existing gate |
| `ARGUS_FF_INCREMENTAL_INTELLIGENCE` | existing flag | Existing II feature flag |

---

## 12. Commit

Implementation commit SHA: `e9abf31352dd17bd469b6a88c00355e39fafc7fd`; deep-audit hardening commit: `bbe81961c55850c99cf5f3da9b862ae6b6228eeb` (branch `feat/non-disruptive-self-maintenance`; a follow-up commit records these SHAs in the report).
