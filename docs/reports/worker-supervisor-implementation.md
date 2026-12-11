# Unified Worker Supervisor — Implementation Report

- **Branch:** `feat/worker-supervisor` (isolated worktree `.worktrees/worker-supervisor`)
- **Base commit:** `573463907ab624c003ddea20b55201343f6522f9` (verified `master` == `origin/master`)
- **Commits:** `002bb711` (implementation), `0aad8211` (tests), plus this report
- **Scope:** only the unified worker supervisor. No MCP listing cache, durable journal, depth cap,
  context shedding, v2 migration, provider or dependency change.
- **Labels:** **[MEASURED]** · **[STRUCTURAL]** (read from source) · **[UNCHANGED]** (verified identical)

---

## 1. Previous lifecycle architecture

A worker was a Python process (`argus-workers/mcp_server.py`) spawned by `WorkersBridge`
(`src/argus/bridge/mcp-client.ts`, ~1 400 lines) over stdio JSON-RPC. Three components held parts of
its lifecycle:

| Concern | Owner before | Location |
|---|---|---|
| Process handle (`this.process`) | `WorkersBridge` | mcp-client.ts:146 |
| Spawn + readiness wait | `WorkersBridge` | `spawnChild()` / `waitForReady()` |
| Restart **policy** (attempts, backoff, degraded, cooldown) | `WorkerSupervisor` | supervisor.ts (132 lines) |
| Restart **trigger 1**: child exit | `WorkersBridge` | `handleChildExit()` → `restartWorker()` |
| Restart **trigger 2**: failed health probe (30 s interval) | `WorkersBridge` | `_startHealthProbes()` → `restartWorker()` |
| Restart **trigger 3**: caller request | `WorkersBridge.restartWorker()` | mcp-client.ts:508 |
| Restart single-flight guard | `WorkersBridge` | `_restartInFlight` |
| Kill mechanics (+ 3 s fire-and-forget SIGKILL timer) | `WorkersBridge` | `killChild()` |
| Process-wide worker cache, own kill path, own exit hook | `shared-worker.ts` | `killChild()` in `process.once("exit")` |
| Signal forwarding (SIGTERM/SIGINT → child) | `WorkersBridge` | `enableSignalForwarding()` |
| Shutdown | `WorkersBridge.disconnect()` | `killChild()` + `cleanup()` |

Observable consequences **[STRUCTURAL]**:

- The policy and the mechanics lived in different objects, and two of the three triggers bypassed the
  policy's attempt accounting at the point of decision.
- `killChild()` was fire-and-forget: it scheduled a SIGKILL 3 s later and returned immediately, so no
  caller could observe whether the process actually died before a replacement spawned.
- Nothing verified reaping. An unreaped process was invisible.
- `disconnect()` did not await anything; it signalled and dropped references.

## 2. Duplicate lifecycle mechanisms identified

| # | Mechanism | Duplicate work it performed |
|---|---|---|
| 1 | `WorkerSupervisor` | attempt counting, exponential backoff, degraded mode, recovery cooldown |
| 2 | `WorkersBridge` (exit + health probe + `_restartInFlight`) | decided *whether* to restart, applied its own single-flight, held `_disconnecting` suppression that the supervisor did not consult |
| 3 | `shared-worker.ts` cache | separate registration key, separate ≤ 1 live worker per (python, workersPath), separate kill path and process-exit hook |

Mechanisms 1 and 2 are **not interchangeable**: (1) is policy without a process, (2) is a process with
ad-hoc policy. Mechanism 3 is a cache, not a supervisor, but it duplicated registration and teardown.

**Decision:** the supervisor (1) becomes authoritative, extended with the registry, state machine and
shutdown it lacked; (2) keeps process *mechanics* only; (3) keeps its cache but now acquires and
releases through the authoritative owner. Process isolation is preserved — one worker process per
bridge, one engagement per worker.

## 3. New supervisor architecture

`WorkerSupervisor` (`src/argus/bridge/supervisor.ts`, 132 → 557 lines) is the only component that
decides restart, shutdown or death.

```
WorkersBridge (mechanics)                 WorkerSupervisor (lifecycle authority)
  spawn / signal / isAlive      ─────►      register · start · state machine
  terminate(grace) / force      ◄─────      restart policy (bounded) · single-flight
  request bookkeeping                      shutdown (graceful → forced → verify)
                                           cancellation · error observer
```

- **Registry:** `Map<key, Entry>`; `register()` throws `DuplicateWorkerRegistration` when a live
  worker already holds the key, and reaps a dead entry (liveness comes from the handle, not a stale
  state label). Key is `"default"` per bridge — the bridge is the isolation boundary.
- **State machine:** `idle → starting → ready`, `restarting`, `degraded`, `stopping → stopped`,
  `failed`. Exposed per key and via `snapshot()`.
- **Restart:** one entry point per cause (`notifyExit`, `notifyUnhealthy`, `requestRestart`); attempts
  bounded by `maxRestarts` (default 3); exponential backoff `base × 2^(n−1)`; at the bound the worker
  enters `degraded` and exactly one cooldown recovery is scheduled (bounded, unref'd timer).
- **Single-flight:** concurrent restart requests for a key share one promise, so two triggers cannot
  kill each other's replacement.
- **Shutdown:** idempotent and single-flight. Graceful `terminate(grace)` → forced `forceTerminate()`
  → **reaping verification** (poll `isAlive()` up to `forceWaitMs`). A worker that survives is counted
  in `stats().unreaped` and reported as `WorkerShutdownError`, never silently ignored.
- **Partial-start cleanup:** `start()` catches a spawn/ready failure, force-stops whatever was created,
  marks the entry `failed` and rethrows.
- **Cancellation:** `cancel()` stops future restarts and clears every recovery timer; `resume()` lifts
  it so a bridge can reconnect after `disconnect()`.
- **Error propagation:** `onError(handler)` receives failures no caller awaits (startup cleanup,
  force-terminate, `shutdownAll`).
- **Legacy contract kept:** `degraded`, `isHealthy()`, `restartWorker()`, `resetAttempts()`,
  `attemptsRemaining()`, `cancelRecovery()` still behave as before, because
  `workflow-runner.ts` reads `bridge.supervisor.degraded` and the pre-existing supervisor tests assert
  these semantics.

## 4. Files changed

| File | Change |
|---|---|
| `src/argus/bridge/supervisor.ts` | rewritten as the authoritative supervisor (+557/−101): registry, state machine, single-flight restart, idempotent shutdown with forced escalation and reaping verification, cancellation/resume, error observer, bounded restarts |
| `src/argus/bridge/mcp-client.ts` | mechanics only (+123/−~60): `connect()` delegates to `supervisor.start()`, `connectRaw()` holds spawn wiring, `killChild()`/`terminateWorker()`/`killChildNow()` are signal mechanics, `handleChildExit` → `notifyExit`, health probe → `notifyUnhealthy`, `restartWorker()` → `notifyUnhealthy`, `disconnect()` → `cancel()` + awaited `shutdown()`, `_restartInFlight` deleted |
| `test/argus/unit/bridge/worker-supervisor.test.ts` | **new**, 17 tests / 50 assertions |
| `test/argus/unit/bridge/mcp-client.test.ts` | 4 assertions updated to the new single-owner contract (no security test touched) |

No file under `argus-workers/` was modified. `engagement_policy.py`, `scope_validator.py`,
`egress_policy.py` and `aee/manager.py` are untouched — verified by `git diff` on the branch.

## 5. Tests added and executed

| Suite | Command | Result |
|---|---|---|
| New lifecycle tests | `bun test test/argus/unit/bridge/worker-supervisor.test.ts` | **17 passed, 0 failed** (50 assertions) |
| Bridge suites (incl. pre-existing) | `bun test test/argus/unit/bridge/` | **101 passed, 0 failed** (4 files, 237 assertions) |
| Argus unit suite | `bun test test/argus/unit --timeout 30000` | **1 993 passed, 2 skipped, 0 failed** (130 files, 103.5 s) |
| Typecheck | `tsgo --noEmit` | clean |

Coverage of the required behaviours **[MEASURED]**:

| Required behaviour | Test |
|---|---|
| Worker registration | `registration: a started worker becomes ready and is listed` |
| Duplicate registration | `duplicate registration of a live worker throws` (+ dead-entry replacement, and "registration keys are the isolation boundary") |
| Concurrent shutdown requests | `concurrent shutdown requests perform one termination`; `shutdown is idempotent when repeated after completion` |
| Graceful termination | `graceful termination does not escalate to SIGKILL` |
| Forced termination | `forced termination runs when the grace period expires` |
| Unexpected process exit | `unexpected exit triggers exactly one restart` (three concurrent notifications → 1 kill, 1 connect) |
| Failed startup | `failed startup propagates the error and cleans up the partial process` |
| Partial initialization cleanup | same test — the fake reports `alive` after `spawn()` fails; `forceTerminate` is called and state is `failed` |
| Child process cleanup | `child process cleanup is driven by the supervisor, once per worker` |
| Orphan prevention | `a worker that survives SIGKILL is reported, not hidden` (`stats().unreaped === 1`, `WorkerShutdownError`) |
| Engagement isolation | `engagement isolation: distinct keys keep distinct state and shutdown` (shutting one leaves the other `ready`) |
| Cancellation | `cancellation stops restarts and recovery`; `resume() lifts cancellation…` |
| Bounded restart / no unbounded loop | `restart attempts are bounded and end in degraded…` |
| Error propagation | `error observer receives lifecycle failures` |

The two skips in the unit suite are pre-existing and conditional
(`resume … RUNNING engagement`, `evidence … requires encryption-free env`); they are unrelated to this
change and were not introduced by it.

## 6. G8 regression result

Executed in the worktree against the unchanged security suite:

```
argus-workers/.venv/bin/python -m pytest \
  tests/test_scope_fail_closed.py tests/test_engagement_policy.py tests/test_egress_policy.py \
  tests/test_resume_scope_authorization.py tests/test_engagement_budget.py \
  tests/test_scope_validator.py tests/test_scope.py tests/test_orchestrator_scope.py \
  tests/test_zword_source_authorization.py tests/test_engagement_closeout.py \
  tests/test_spec_cross_engagement.py -q
```

**291 passed, 0 failed, 3 warnings, 18.81 s** — the **same inventory** as the Phase 3.0 baseline
(291 passed). No security test was added, removed, edited, skipped or weakened; `git diff` on
`argus-workers/` is empty.

## 7. Before/after performance results

Two series. The **component** series re-verifies the Phase 3.0 worker measurements; the **bridge**
series exercises the new ownership path (`connect()` → supervisor → spawn → ready, and
`disconnect()` → supervisor → graceful → verify) against the *same* harness on both trees.

### 7.1 Component baseline (unchanged code path)

| Metric | Phase 3.0 baseline | After | Verdict |
|---|---|---|---|
| Worker processes @ 8 workers | 8 | 8 | **[UNCHANGED]** |
| Persistent child processes | 0 | 0 | **[UNCHANGED]** |
| Median worker RSS | 61.33 MB | 61.5 MB | **[UNCHANGED]** (within noise) |
| Tool listing (first, median) | 0.563 s | 0.563 s | **[UNCHANGED]** (not in scope) |
| Tool count | 93 | 93 | **[UNCHANGED]** |

### 7.2 Bridge series, interleaved before/after on the same machine

Legacy tree = `master` @ `57346390`; new tree = `feat/worker-supervisor`. The harness alternates
before/after inside one session so ambient drift hits both. Definition throughout: `connect_ms` =
`connect()` promise resolution (spawn + readiness), `shutdown_ms` = `disconnect()` promise resolution.

**Round A** — load average **12.7 – 19.4** (contaminated; another session's e2e test running).

| Metric | Before (legacy) | After (supervisor) |
|---|---|---|
| N=1 connect | 2 343, 2 009 ms | 1 905, 1 884 ms |
| N=1 disconnect | 1, 1 ms | 2, 2 ms |
| N=1 RSS | 62 MB | 62 MB |
| N=8 connect (wall) | 4 902 ms | 4 957 ms |
| N=8 per-worker | 613 ms | 620 ms |
| N=8 processes | 8 | 8 |
| N=8 RSS total | 494 MB | 498 MB |
| Orphans | 0 | 0 |

**Round B** — re-run at the lowest load the machine reached, **3.57 – 5.58** (still above the < 2
requirement, see §11.3). Three interleaved N=1 rounds plus two N=8 rounds per tree.

| Metric | Before (legacy) | After (supervisor) | Reading |
|---|---|---|---|
| N=1 connect | 2 192, 1 463, 1 405 ms (median **1 463**) | 1 407, 1 386, 1 365 ms (median **1 386**) | after medians lower, ranges still overlap → **no regression**, no speed-up claimed |
| N=1 disconnect | 3, 1, 1 ms (median 1) | 1, 2, 2 ms (median 2) | equal |
| N=1 RSS | 62, 61, 61 MB (median 61) | 61, 61, 61 MB (median 61) | identical |
| N=8 connect (wall) | 2 873, 3 155 ms (median 2 873) | 2 748, 3 148 ms (median 2 748) | within noise |
| N=8 per-worker | 359, 394 ms | 343, 393 ms | within noise |
| N=8 processes | 8 | 8 | **isolation preserved** |
| N=8 RSS total | 504, 500 MB | 501, 508 MB | within noise (±1 %) |
| Orphans after shutdown | 0 (both rounds) | 0 (both rounds) | **[MEASURED]** |
| Supervisor state after connect | n/a (`legacy`) | `ready` × 8 (both rounds) | new observability |
| Stray `mcp_server.py` after all runs | 0 | 0 | **[MEASURED]** |

**Honest reading:** this change buys *reliability and observability*, not throughput. No CPU, RSS,
startup or shutdown improvement is claimed. The two shutdown figures across reports are **different
definitions**: Phase 3.0 measured an external `SIGTERM → process exit` (8.68 ms median); this series
measures the JS `disconnect()` promise resolving (1–3 ms on **both** trees). They are not comparable
and no speed-up is inferred from the difference.

Raw data: `artifacts/worker-supervisor/perf-before-after.jsonl` (round A), `perf-idle-rerun.jsonl`
and `perf-idle-load.log` (round B).

## 8. Security guarantees preserved

| Guarantee | Status | Evidence |
|---|---|---|
| Engagement policy authority | **[UNCHANGED]** | `argus-workers/runtime/engagement_policy.py` not modified |
| Scope validation | **[UNCHANGED]** | `tools/scope_validator.py` not modified |
| Egress enforcement | **[UNCHANGED]** | `tools/egress_policy.py` not modified |
| Execution boundary | **[UNCHANGED]** | `aee/manager.py` not modified |
| Approval boundaries / audit / evidence | **[UNCHANGED]** | no file in those paths touched; G8 suite green |
| Worker isolation per engagement | **[UNCHANGED]** | supervisor keys on a per-bridge key; no shared process, no shared state, no cross-engagement registry |
| Supervisor as authorisation mechanism | **not possible** | it holds no engagement state, no policy input and no tool path; it only starts/stops/monitors a process |
| Fail-closed behaviour on unusual kill paths | **improved** | a worker that cannot be reaped is counted and reported instead of being forgotten |

## 9. Known limitations

1. **The registry is per bridge, not process-global.** Duplicate prevention covers one key per
   `WorkersBridge`; cross-bridge duplication is still prevented by `shared-worker.ts`'s cache key
   (python + workersPath). A process-global registry is a separate change and was deliberately not
   made here.
2. **`shared-worker.ts` was not rewritten.** It still owns a cache and a process-exit hook; its kill
   path now lands in the supervisor-owned mechanics (`killChild()` → `terminateWorker()`), but the
   cache itself remains outside the registry.
3. **The legacy surface is retained on purpose** (`restartWorker()`, `attemptsRemaining()`,
   `resetAttempts()`, `cancelRecovery()`, `degraded`) because `workflow-runner.ts` and the existing
   supervisor tests depend on it. It is a compatibility layer over the same policy, not a second
   policy.
4. **Performance numbers are contaminated** (load 12.7–19.4; another session's e2e test and a
   `nuclei` scan were running). They support "no regression", not "improvement".
5. **No live engagement was run.** The end-to-end path (8 real sessions, provider-backed) was not
   exercised; only the worker/bridge lifecycle was.
6. `supervisor.d.ts` was left as-is; it declares the older public surface and does not include the new
   members. Typecheck of the source is clean; the declaration file is a separate artifact.

## 10. Implementation verdict (superseded by §11)

> The verdict below was reached against base `57346390`. By the time of the final acceptance pass
> (§11) master had advanced 20 commits and this branch conflicts with it, so the **current** verdict is
> **NO-GO, blocked** — see §11.6. The implementation-level assessment below still stands.

**GO (implementation level).**

- Lifecycle ownership is genuinely unified: one component decides restart, shutdown, degradation and
  death; the bridge only performs process mechanics; the previous single-flight guard, the two
  independent restart triggers and the fire-and-forget SIGKILL timer are gone.
- Worker isolation is preserved: 8 workers → 8 processes → 0 children, before and after.
- Security is intact: **G8 291 passed, 0 failed**, unchanged inventory, no policy file touched.
- No measurable regression: connect, RSS, process count and orphan count are equal within noise.
- Delivery is clean: 3 commits on `feat/worker-supervisor`, `master` untouched, no merge.

**Conditions before merge:** rebase onto current master and resolve `supervisor.ts` (§11.3), re-run
G8 on the rebased tree, and repeat the harness at load < 2 (§11.5).

---

---

## 11. Final acceptance verification

### 11.1 Git state **[MEASURED]**

| Check | Result |
|---|---|
| Feature branch | `feat/worker-supervisor` in `.worktrees/worker-supervisor` |
| HEAD | `aefa771e78d25593f28bb57cd908c95db4b2f875` |
| Commits since base | 3 — `002bb711` (implementation), `0aad8211` (tests), `aefa771e` (report) |
| Branch base | `57346390` |
| `master` | **`56095669` — NOT the pinned `573463907ab624c003ddea20b55201343f6522f9`** |
| Branch merged? | **No** — `git branch --contains 002bb711` lists only `feat/worker-supervisor` |
| Merge/push performed by this work | **None** |
| Main tree | clean apart from the two previously documented untracked report paths |
| Feature worktree | clean before this report edit; isolated worktree, own HEAD and index |
| This branch's delta | 6 files (2 source, 2 test, 1 report, 1 measurement artifact) — no unintended file |

**Finding:** master advanced **20 commits** past the pin while this branch sat —
`57346390 → 56095669`, absorbing PRs #85 (`fix/egress-crash-recovery-verdict-wait`),
#86 (`fix/tui-supervisor-recovery-timer`), #79 (`feat/tui-interactive-config`, incl. the `/config`
remediation) and `fix(supervisor)` work. This branch did not cause it: nothing here was merged or
pushed, and the branch is not an ancestor of master. The acceptance premise "master remains at
`57346390`" therefore **no longer holds**, and it is not something this verification-only task can
restore.

### 11.2 Cross-bridge ownership — conclusion

Inspected `shared-worker.ts` and every `killChild` / `terminateWorker` / `shutdown` call site.

| Question | Finding |
|---|---|
| Does `shared-worker` only cache/deduplicate? | **Effectively yes.** It holds `Map<python+workersPath, bridge>`, replaces unhealthy entries via `isHealthy(5000)`, and never applies attempt counting, backoff, degraded mode or restart policy. It does hold one direct teardown trigger (`process.once("exit")` → `bridge.killChild()`). |
| Do lifecycle decisions always pass through the supervisor? | **Yes.** All three restart causes converge on `requestRestart()` (`notifyExit`, `notifyUnhealthy`, legacy `restartWorker()`). No caller outside `supervisor.ts` can start a restart. |
| Is restart ownership duplicated? | **No.** `_restartInFlight` was deleted; single-flight lives only in the supervisor. `shared-worker` has no restart path. |
| Can kill/termination bypass the supervisor? | **Mechanics can, decisions cannot.** `killChild()` survives as a bridge primitive, used by the supervisor's own restart path and by shared-worker's exit hook; those paths skip state bookkeeping and reaping verification. |
| Can two bridges kill each other's replacement? | **No.** One process per bridge, key `"default"` in a per-bridge registry; a supervisor never touches another bridge's handle. The former cross-trigger race was within one bridge and is single-flighted. |
| Engagement isolation? | **Intact.** Boundary is the bridge (one process each). Pre-existing caveat unchanged: `acquireSharedWorker`'s key has no engagement dimension, so it must stay limited to engagement-agnostic diagnostics. |

**Independent lifecycle authorities: none.** Remaining non-supervisor *termination mechanisms*: (1)
`restart()`/`attemptRecovery()` call `callbacks.killChild()` rather than `handle.terminate()` +
reaping check, so restart kills are **not reaping-verified**; (2) shared-worker's process-exit hook.
Both are recorded, not concealed.

### 11.3 Rebase status — **CONFLICT, blocked**

`git merge-tree --write-tree master HEAD` (read-only; no worktree or master touched) reports:

```
CONFLICT (content): Merge conflict in
  Argus-Tui/packages/opencode/src/argus/bridge/supervisor.ts
```

That is the **only** overlapping file between this branch and the 20 new master commits. It carries
two behavioural fixes that this branch's rewrite does not have:

| Fix | Master (`56095669`) | This branch (`aefa771e`) |
|---|---|---|
| Cooldown env clamp | `Number.isFinite(n) && n >= 0 ? Math.max(1, n) : 60_000` | `Number.isFinite(n) && n >= 1000 ? n : 60_000` — **discards sub-second overrides** |
| Recovery timer after successful reconnect | `cancelRecovery()` called on success | not called in `start()` / `restart()` |

Also, master's `479c6f3c` added three tests (degraded-recovery timer cancellation, SIGTERM handling)
inside the supervisor test file this branch replaced; a naive rebase would drop them.

**Not resolved here on purpose:** rebasing is a code change and a history rewrite, outside a
verification-only mandate.

### 11.4 Verification that still holds on the branch as-is **[MEASURED]**

| Check | Result |
|---|---|
| Lifecycle tests | `bun test test/argus/unit/bridge/worker-supervisor.test.ts` → **17 passed, 0 failed** (50 assertions) |
| Bridge suites | `bun test test/argus/unit/bridge/` → **101 passed, 0 failed** (4 files, 237 assertions) |
| G8 security suite | 11-file pytest → **291 passed, 0 failed**, 13.98 s — same inventory as baseline |
| Security tests modified/skipped | `git diff 57346390..HEAD -- argus-workers/` → **empty**; 0 added `skip`/`xfail` |
| Typecheck | `tsgo --noEmit` → **clean** (exit 0) |

### 11.5 Idle-machine validation — **blocked**

Required load: < 2. Lowest observed: **3.57**; load during this pass: **3.88 – 4.14**.

Polls over 160 s: 4.26 → 3.62 → 3.57 → 5.58 → 4.65 → 4.30 → 4.03 → 3.88 → 4.14.
Top consumers were a VS Code renderer (29 – 36 % CPU) and this agent's own process; another
session's `oxlint` (~285 % CPU, 6 GB) dominated earlier at load 17. No worker, test or assessment
process of mine was running before each run (`mcp_server.py` 0, `bun` 0, `nuclei` 0), and **nothing was
killed** to manufacture idleness.

Round B (§7.2) is therefore **still contaminated** (load ≈ 4 rather than ≈ 13 – 19). Its numbers are
preserved in `artifacts/worker-supervisor/perf-idle-rerun.jsonl` and labelled; no conclusion beyond
"no regression" is drawn.

### 11.6 Verdict as of the pre-rebase audit

**NO-GO — blocked, not failed.** (Superseded by §11.7.)

The implementation itself passes every check that is still meaningful on its own base: one lifecycle
authority, no duplicated restart ownership, 17/17 lifecycle tests, 101/101 bridge tests, G8 **291
passed** with no security test touched, typecheck clean, isolation preserved (8 workers → 8 processes
→ 0 children → 0 orphans, both trees).

It cannot be accepted for merge because the audit premise is stale: master is 20 commits ahead, the
one overlapping file conflicts, and this branch would **regress two master fixes** (cooldown clamp,
recovery-timer cancellation) while dropping three master tests. Uncontaminated performance numbers
are also outstanding.

**Required before merge (a separate, non-verification task):**

1. Rebase `feat/worker-supervisor` onto `56095669`, resolving `supervisor.ts` to keep this branch's
   registry/state-machine/shutdown work **and** master's clamp + `cancelRecovery()`-on-success.
2. Keep master's three recovery-timer tests alongside the 17 new lifecycle tests.
3. Re-run §11.4 plus G8 on the rebased tree.
4. Repeat the harness at load < 2 for uncontaminated figures.

---

## 11.7 Rebase and integration reconciliation (final)

### 11.7.1 Baseline and rebased HEAD

| Item | Value |
|---|---|
| Repository root | `/Users/mac/Documents/Argus-` |
| Prior master | `57346390` (branch base) |
| **New master baseline** | **`56095669770ea76bb6167dd0341e92a195a60b5a`** (= `origin/master`) |
| Pre-rebase feature HEAD | `8ee99c324c00f2abbdd30eabd87202e9e867cb1c` |
| Backup ref (recoverable) | `backup/worker-supervisor-pre-rebase-8ee99c32` → `8ee99c32` |
| **Rebased feature HEAD** | **`4f0ae33c778ebb477c62e8911bd867004c9644e9`** (pre-report-commit) |
| Rebased commit sequence | `27eecf83` implementation → `e24b08ca` tests → `88af2d61` report → `4f0ae33c` acceptance |
| Ahead / behind master | **0 behind, 4 ahead** |
| Master modified by this task | **No** — `master` and `origin/master` both still `56095669` |

Rebase was linear (`git rebase master`), no force, nothing pushed. The original 4-commit history is preserved
verbatim in the backup ref, so the pre-rebase implementation remains recoverable byte-for-byte.

### 11.7.2 Conflict resolution — `supervisor.ts` (single conflicted hunk)

Exactly one hunk conflicted: the success/failure body of `restart()`.

| Fix | Source | Resolution |
|---|---|---|
| **A — cooldown clamp** | master `c77fe7bb` | **Preserved verbatim** (auto-merged): `Number.isFinite(n) && n >= 0 ? Math.max(1, n) : 60_000`. Sub-second overrides are honoured, timer-safe minimum 1 ms, invalid values still fall back to 60 s. |
| **B — recovery timer cancellation** | master `c77fe7bb` | **Re-applied semantically** into the feature's state-machine `restart()`: after a successful `connect()` it now sets `entry.attempts = 0`, `entry.state = "ready"` **and** calls `this.cancelRecovery()`, so a stale degraded-recovery timer cannot fire after a healthy restart. |
| **C — master recovery tests** | master `479c6f3c` | **Preserved untouched.** `test/argus/unit/bridge/supervisor.test.ts` is byte-identical to master (`git diff master..HEAD -- …/supervisor.test.ts` is empty) — all **7** tests, including the degraded-mode cleanup assertions (`cancelRecovery()` + `resetAttempts()`) added by that commit. |

Feature-side behaviour kept in full: registry + duplicate prevention, lifecycle state machine, single-flight
restart, bounded attempts → degraded → cooldown recovery, idempotent shutdown with graceful → forced →
reaping verification, cooperative cancellation/resume, partial-start cleanup, error observer, and the legacy
accessor surface (`degraded`, `restartWorker`, `resetAttempts`, `attemptsRemaining`, `cancelRecovery`) that
`workflow-runner.ts` and the master tests depend on.

No conflict marker remains anywhere in `src/argus/bridge/` or `test/argus/unit/bridge/`.

### 11.7.3 Lifecycle ownership after rebase

| Check | Result |
|---|---|
| `shared-worker.ts` caches/deduplicates only | **Yes** — cache keyed by python+workersPath, `isHealthy(5000)` replacement, no attempt counting/backoff/degraded/restart |
| Restart decisions converge on the supervisor | **Yes** — `handleChildExit → notifyExit`, health probe → `notifyUnhealthy`, legacy `restartWorker() → notifyUnhealthy` |
| `_restartInFlight` removed | **Yes** — absent; single-flight lives only in `supervisor._restarts` (per key) |
| External caller able to restart independently | **No** |
| One process per bridge | **Yes** — registry key `"default"` per bridge instance |
| Engagement isolation | **Intact** — bridge is the boundary; the shared cache's engagement-agnostic key is unchanged and still diagnostics-only |

The two documented termination paths were re-classified:

1. `restart()` / `attemptRecovery()` calling `callbacks.killChild()` — **process mechanics, not authority**:
   they are the supervisor's own decisions and the supervisor owns the subsequent state transition, but the
   kill itself is fire-and-forget with escalation inside `killChild()`. **It is not reaping-verified.** Only
   `shutdown()` performs terminate → force → reap verification. Stated as a limitation, not claimed fixed.
2. `shared-worker`'s `process.once("exit")` hook calling `bridge.killChild()` — **teardown mechanics** during
   interpreter exit, where no restart decision is possible.

### 11.7.4 Validation on the rebased source

| Check | Command | Result |
|---|---|---|
| Lifecycle tests | `bun test …/worker-supervisor.test.ts` | **17 passed, 0 failed** (50 assertions) |
| Master recovery tests | `bun test …/supervisor.test.ts` | **7 passed, 0 failed** (17 assertions) — including degraded cleanup |
| Bridge suites | `bun test test/argus/unit/bridge/` | **101 passed, 0 failed** (4 files, 237 assertions) |
| Argus unit suite | `bun test test/argus/unit --timeout 30000` | **2 051 passed, 2 skipped (pre-existing), 0 failed** (133 files, 84.4 s) |
| Typecheck | `tsgo --noEmit` | **clean** (exit 0) |
| G8 security suite | 11-file pytest on rebased tree | **291 passed, 0 failed**, 13.77 s |
| G8 inventory vs master | `--collect-only` on both trees | **291 vs 291 — identical** |
| Security files modified | `git diff master..HEAD -- argus-workers/` | **empty** |
| Skips/xfail added | word-boundary diff scan | **none** |

### 11.7.5 Performance on the rebased source — **gate bypassed by decision, results recorded as contaminated**

The machine never reached the required load < 2. Polling over ~13 minutes: 5.93 → 3.28 → 5.23 → 3.53 →
3.42 (never < 2.5). Load was not manufactured and no process was killed. **On the operator's explicit
instruction, the idle-machine gate was bypassed and the harness run at load 3.4 – 4.5**, recorded here as
contaminated. Same definitions as §7.2: `connect_ms` = `connect()` resolution (spawn + readiness);
`shutdown_ms` = `disconnect()` resolution.

| Metric | Before (master `56095669`) | After (rebased branch) | Reading |
|---|---|---|---|
| n=1 connect | 1 602 / 1 407 / 1 408 ms (median **1 408**) | 1 412 / 1 399 / 1 518 ms (median **1 412**) | equal |
| n=1 disconnect | 1 / 1 / 1 ms | 2 / 2 / 2 ms | equal |
| n=1 RSS | 61 MB | 61 MB | identical |
| n=8 connect (wall) | 2 884 ms | 2 788 ms | within noise |
| n=8 per-worker | 360 ms | 349 ms | within noise |
| n=8 processes | 8 | 8 | **isolation preserved** |
| n=8 RSS total | 498 MB | 509 MB (+2.2 %) | within noise; recorded, not explained away |
| Orphans / strays | 0 / 0 | 0 / 0 | **[MEASURED]** |
| State after connect | `legacy` | `ready` × 8 | new observability |

**No improvement is claimed.** A load-3.4 run cannot distinguish a 2 % RSS difference from noise, and the
two shutdown figures still use a definition different from Phase 3.0's external `SIGTERM → exit` (8.68 ms),
so no cross-report comparison is made.

Raw: `artifacts/worker-supervisor/perf-postrebase.jsonl`, `perf-postrebase-load.log`.

### 11.7.6 Final Git verification

| Check | Result |
|---|---|
| master unchanged by this task | **`56095669770ea76bb6167dd0341e92a195a60b5a`** |
| `origin/master` unchanged | same SHA; no push performed |
| Feature contains latest verified master | **Yes** — 0 behind |
| Complete feature diff | 7 files: `supervisor.ts`, `mcp-client.ts`, 2 bridge test files, report, 2 measurement artifacts |
| Unrelated changes introduced | **None** |
| Intended commits present | 4 rebased commits + this report commit; backup ref intact |
| `git merge-tree master HEAD` | **clean, no conflicts** |
| Conflict markers | none |

### 11.7.7 Remaining limitations

1. Restart-path kills are **not reaping-verified** (only `shutdown()` is). Unchanged by the rebase.
2. Registry is per bridge, not process-global; cross-bridge dedup relies on `shared-worker`'s cache key.
3. `shared-worker.ts` retains a cache and an exit hook (teardown mechanics only).
4. Legacy supervisor accessors are retained as a compatibility layer.
5. **Performance figures are contaminated** (load 3.4 – 4.5); the < 2 gate was bypassed by explicit decision.
6. No provider-backed live engagement was exercised.
7. `supervisor.d.ts` still declares the older public surface.

### 11.7.8 Final recommendation

**GO.** The rebase is clean, both master fixes and all seven master recovery tests are preserved, the feature
behaviour is intact, functional and security validation are green on the rebased source (G8 291 vs master's
291, inventory identical, no policy file touched), and `merge-tree` shows no conflict. The single unmet gate —
load < 2 — was **bypassed by explicit operator instruction** and is recorded as contaminated rather than
presented as a pass.

