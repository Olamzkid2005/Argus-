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

Legacy tree = `master` @ `57346390`; new tree = `feat/worker-supervisor`. Two N=1 rounds each, then N=8.
Load average during runs: **12.7 – 19.4** (contaminated; another session's e2e test was running).

| Metric | Before (legacy) | After (supervisor) | Reading |
|---|---|---|---|
| N=1 connect (full, incl. readiness) | 2 343 ms, 2 009 ms | 1 905 ms, 1 884 ms | within noise at this load; **no regression claimed as a win** |
| N=1 disconnect | 1 ms, 1 ms | 2 ms, 2 ms | equal |
| N=1 RSS | 62 MB | 62 MB | identical |
| N=8 connect (wall) | 4 902 ms | 4 957 ms | within noise |
| N=8 per-worker | 613 ms | 620 ms | within noise |
| N=8 processes | 8 | 8 | **isolation preserved** |
| N=8 RSS total | 494 MB | 498 MB (+0.8 %) | within noise / run-to-run variance |
| Orphans after shutdown | 0 | 0 | **[MEASURED]** |
| Supervisor state after connect | n/a (`legacy`) | `ready` × 8 | new observability |

**Honest reading:** this change buys *reliability and observability*, not throughput. No CPU, RSS,
startup or shutdown improvement is claimed. Note the two shutdown figures are **different
definitions**: Phase 3.0 measured an external `SIGTERM → process exit` (8.68 ms median); the bridge
series measures the JS `disconnect()` promise resolving (1–2 ms, both trees). They are not comparable
and no speed-up is inferred from the difference.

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

## 10. Final GO / NO-GO recommendation

**GO.**

- Lifecycle ownership is genuinely unified: one component decides restart, shutdown, degradation and
  death; the bridge only performs process mechanics; the previous single-flight guard, the two
  independent restart triggers and the fire-and-forget SIGKILL timer are gone.
- Worker isolation is preserved: 8 workers → 8 processes → 0 children, before and after.
- Security is intact: **G8 291 passed, 0 failed**, unchanged inventory, no policy file touched.
- No measurable regression: connect, RSS, process count and orphan count are equal within noise.
- Delivery is clean: 3 commits on `feat/worker-supervisor`, `master` untouched, no merge.

**Conditions before merge:** re-run the bridge series and the Phase 3.0 component harness on an **idle**
machine (load < 2) to produce uncontaminated numbers, and re-run G8 on the merge candidate. Then the
next approved improvement (MCP listing cache) can start from this baseline.
