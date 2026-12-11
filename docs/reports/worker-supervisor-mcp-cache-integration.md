# Worker Supervisor publication + MCP tool-listing cache integration

## 1. Repository and branch identity

| Item | Value |
|---|---|
| Repository root | `/Users/mac/Documents/Argus-` |
| Integration branch | `feat/worker-supervisor-mcp-list-cache` |
| Worktree | `.worktrees/worker-supervisor-mcp-list-cache` |
| Base | `origin/master` = `3de0b4658e9a87c326f97cdfaca745b0cb7997c3` |
| Remote | `https://github.com/Olamzkid2005/Argus-.git` |

One branch and one worktree were used for the whole task. `master` was not modified and no other
worktree was touched.

## 2. Unpublished master commit reconciliation

The task brief expected local master to be 6 commits ahead of `origin/master`, with the Worker
Supervisor merge (`8e2297db`) unpublished. **That is no longer the state**: after `git fetch`,
`master` and `origin/master` are identical at `3de0b465` (ahead/behind `0 0`). The Worker
Supervisor merge and its supporting commits are already on the remote default branch.

The previously unpublished range `56095669..8e2297db` was audited commit by commit:

| SHA | Message | Purpose | In this publication |
|---|---|---|---|
| `27eecf83` | feat(bridge): make one supervisor own the worker lifecycle | implementation | yes (already on origin/master) |
| `e24b08ca` | test(bridge): cover unified worker lifecycle | tests | yes |
| `88af2d61` | docs(report): unified worker supervisor implementation | report | yes |
| `4f0ae33c` | docs(report): final acceptance verification (NO-GO, blocked) | report | yes |
| `299178e4` | docs(report): rebase onto 56095669 | report | yes |
| `8e2297db` | Merge branch `feat/worker-supervisor` | merge | yes |

All six belong to the Worker Supervisor publication; none is unrelated work. Because they are
already published, the integration branch starts from a base that **contains** the supervisor,
and this PR adds the MCP listing cache on top of it. There was no unrelated work to separate and
no reason to stop.

## 3. Worker Supervisor code review

Reviewed line by line: `supervisor.ts`, `mcp-client.ts`, `shared-worker.ts`, `types.ts`,
`worker-supervisor.test.ts`, `supervisor.test.ts`, `mcp-client.test.ts`.

| Check | Result |
|---|---|
| One authoritative lifecycle decision-maker | Yes. Restart decisions converge on `notifyExit` / `notifyUnhealthy` / `requestRestart`; `shared-worker.ts` only caches and deduplicates. |
| Duplicate registration rejection | `register()` throws `DuplicateWorkerRegistration` for a live key; dead entries are reaped first. |
| Single-flight restart | `requestRestart` stores the in-flight promise per key; concurrent triggers share it. |
| Bounded restart attempts | `attempts >= maxRestarts` enters degraded instead of looping. |
| Degraded state and cooldown recovery | `enterDegraded` schedules one recovery timer per key. |
| Cooldown configuration clamping | `Number.isFinite(n) && n >= 0 ? Math.max(1, n) : 60_000`. |
| Recovery timer cancellation after recovery | `cancelRecovery()` after a successful reconnect in `restart()`. |
| Idempotent shutdown | `shutdown()` shares one promise; repeated calls return it. |
| Graceful then bounded forced termination | `terminate(graceMs)` → `forceTerminate()` → `waitForDeath(forceWaitMs)`. |
| Reaping verification | Only on the `shutdown()` path; an unreaped worker increments `_unreaped` and throws. |
| Partial-start cleanup | A failed `start()` force-stops the partial process before rethrowing. |
| Cooperative cancel/resume | `cancel()` clears recovery timers and blocks restarts; `resume()` lifts it. |
| Error observation | `onError` receives lifecycle failures no caller is awaiting. |
| Engagement isolation | Registration keys are the isolation boundary; `engagementId` is carried on the handle. |
| Orphan processes | 8 workers → 8 processes → 0 orphans after shutdown (measured). |

**Known limitation (preserved, not claimed fixed):** `restart()` and `attemptRecovery()` still call
`callbacks.killChild()` without the reap verification `shutdown()` performs. The kill is
fire-and-forget with escalation inside `killChild()`.

**Minor inconsistency observed:** the constructor doc comment says backoff is "base, base*2,
base*4", but `backoffMs * 2^(attempts-1)` gives base, 2×base, 4×base for attempts 1..3. The
comment describes the intent, the code is what runs; behaviour is bounded either way.

`supervisor.d.ts` still declares the older public surface (pre-existing limitation).

## 4. MCP architecture before implementation

- `WorkersBridge.getTools()` was the **only** TypeScript `list_tools` call site. It issued an RPC
  every call and kept `_mcpToolsCache` with no TTL, no generation awareness, no single-flight and
  no invalidation.
- `spawnChild()` calls `getTools()` on every connect, so every spawn paid a listing RPC.
- Other callers: the executor's periodic drift check (`quickDriftCheck` / `detectDrift`), TUI
  `/tools`, `cli.ts`, `workflow-runner.ts`, and the status-check script.
- `shared-worker.ts` caches one bridge per `(python, workersPath)` pair.
- The Python side: `list_tools` returns `server.get_tools()` (`mcp_server.py`), built from the
  `ToolRegistry` (`argus-workers/agent/tool_registry.py`).

## 5. MCP cache architecture

`ToolListingCache<ToolDefinition>` (`src/argus/bridge/tool-listing-cache.ts`), owned by the
bridge. No second registry and no second server-management layer were added; the existing
`WorkersBridge`/`WorkerSupervisor` remain the only owners.

- Bounded LRU (`maxEntries` 16 default), TTL 5 minutes default.
- `getOrFetch(key, generation, fetch, isCurrent)`: a hit returns without an RPC, a miss fetches,
  and concurrent misses for one key share the in-flight promise. `isCurrent` prevents a fetch
  that resolves after a restart from being stored.
- Statistics: entries, in-flight, hits, misses, coalesced.

## 6. Cache identity and invalidation design

Key = NUL-joined `server` + `config` + `engagement` + `generation`:

| Part | Value |
|---|---|
| server | `pythonPath` + `workersPath` |
| config | `scope:<engagement scope>` |
| engagement | `engagementId ?? target ?? "default"` |
| generation | incremented in `connectRaw()` (every spawn) and `disconnect()` |

Invalidation: TTL expiry, LRU eviction, `getTools({ refresh: true })`, unknown-tool error,
`disconnect()`, and generation change (old entries simply never match again). The last known
listing is retained as a fallback so a failed listing after restart degrades as before.

Call-time revalidation: before dispatch, a tool absent from a known listing triggers **one**
bounded refresh, then is rejected if still absent. A tool present in the listing is dispatched to
the live worker, which remains authoritative. A cache hit never authorizes anything.

## 7. Engagement isolation analysis

Entries are keyed by engagement scope, so two bridges serving different engagements cannot share
a listing even though they talk to the same server binary. `invalidateEngagement()` exists for
teardown. The cache holds no policy, scope, egress or credential state, so it cannot widen an
engagement's authority; the Python `engagement_policy` and `scope_validator` still decide every
call. Tests cover engagement separation at both the cache and bridge level.

## 8. Files changed

| File | Change |
|---|---|
| `Argus-Tui/packages/opencode/src/argus/bridge/tool-listing-cache.ts` | new: bounded listing cache |
| `Argus-Tui/packages/opencode/src/argus/bridge/mcp-client.ts` | generation, engagement scope, cache-backed `getTools`, revalidation, stale-tool invalidation |
| `Argus-Tui/packages/opencode/test/argus/unit/bridge/tool-listing-cache.test.ts` | new: 14 cache tests |
| `Argus-Tui/packages/opencode/test/argus/unit/bridge/tool-listing-bridge.test.ts` | new: 14 bridge tests |
| `Argus-Tui/packages/opencode/script/bench-tool-listing-cache.ts` | new: measurement harness |
| `Argus-Tui/packages/opencode/script/bench-worker-supervisor.ts` | new: supervisor measurement |
| `docs/reports/artifacts/mcp-list-cache/*.json` | raw measurements |

No `argus-workers/` file was changed. No protected file (`engagement_policy.py`,
`scope_validator.py`, `egress_policy.py`, `aee/manager.py`) was touched.

## 9. Tests executed

| Check | Command | Result |
|---|---|---|
| Bridge suites | `bun test test/argus/unit/bridge/` | **129 passed, 0 failed** (302 assertions, 6 files) |
| Worker Supervisor lifecycle | within the above | 17 passed |
| Master recovery tests | within the above | 7 passed |
| Full Argus unit suite | `bun test test/argus/unit --timeout 30000` | **2079 passed, 2 skipped (pre-existing), 0 failed** (135 files, 85 s) |
| Typecheck | `tsgo --noEmit` | clean (exit 0) |

## 10. G8 security results

Same 11-file command as the Worker Supervisor report:

```
291 passed, 0 failed (15.56 s)
--collect-only: 291 tests collected
```

The inventory is identical to the established baseline (291), no test was added, removed,
modified or skipped, and `git diff origin/master -- argus-workers/` is empty.

## 11. Before/after performance measurements

**All figures below were taken at load 3.3 – 12.5 (8-core machine), so they are contaminated.**
The idle gate (load < 2) was never reachable. No process was killed to manufacture clean results.
Raw: `docs/reports/artifacts/mcp-list-cache/`.

### MCP listing cache (real worker, 93 tools)

| Metric | Result |
|---|---|
| Cold listing (miss) | ~89 – 194 ms (varies with load) |
| Warm listing (hit) | **~0.03 – 0.05 ms** |
| Concurrent cold misses (8 callers) | **1 `list_tools` RPC**, ~130 – 168 ms |
| Reconnect | generation 1 → 3, **1 RPC** for the new generation |
| Stale-tool recovery | entry invalidated, **1 RPC** on next listing |
| Cache memory | ~75 MB process RSS total (worker dominates); cache holds ≤ 16 small entries |

The behavioural counts (warm hits, coalescing, generation miss, invalidation) are deterministic
and independent of load. The latency figures are not.

### Worker Supervisor (8 workers)

| Metric | Baseline | This run |
|---|---|---|
| Processes / workers | 8 / 8 | **8 / 8** |
| Child processes at baseline | 0 | 0 |
| Median worker RSS | 61.33 MB | 68.8 – 69.1 MB (load-dependent) |
| Shutdown (disconnect resolution) | 8.68 ms external SIGTERM→exit | 0.06 ms median (different definition, not comparable) |
| Orphans | 0 | **0** |
| Supervisor states | — | `ready` × 8 |

No improvement is claimed from these timings. The structural results (isolation, no orphans,
all ready) are load-independent.

## 12. Known limitations

1. Restart-path kills are not reap-verified (only `shutdown()` is).
2. `shared-worker.ts` keeps a process-wide cache with an engagement-agnostic key; it is used for
   diagnostics/TUI commands, not for authorization.
3. The listing cache is per bridge; cross-bridge sharing does not happen (deliberately, for
   engagement isolation).
4. Revalidation only catches a tool **absent** from the listing. A tool that disappeared while
   still present in a cached listing is caught by the worker's unknown-tool error, which
   invalidates the entry.
5. Performance figures are contaminated by machine load.
6. `supervisor.d.ts` declares the older public surface.
7. No provider-backed live engagement was exercised.

## 13. Complete review findings

- Fixed during review: `invalidateToolListing()` originally cleared `_toolsEverFetched`, so a
  restart whose listing fetch failed would report "tools never successfully fetched" instead of
  falling back to the last known listing. It now drops only the cache entry.
- Revalidation was initially a synchronous reject on a listing miss; it was changed to one
  bounded refresh so a tool published since the listing is not refused.
- An in-flight generation check in the cache was dead logic (generation is part of the key); it
  was replaced by the `isCurrent` guard.
- The benchmark counters initially wrapped `sendRequest` (bypassed by `this.sendRequest`) and
  misread the cache stats; they now count cache misses minus coalesced callers.
- No duplicate lifecycle authority, unbounded retry, cross-engagement leakage, unsafe replay or
  third lifecycle manager was found in the final diff.
- The MCP cache uses the supervisor's lifecycle correctly: generation bumps happen in the spawn
  and teardown paths owned by the supervisor, and invalidation is on the shutdown path.

## 14. Final acceptance decision

**GO for review.** Both changes are integrated on one branch: the Worker Supervisor is included
(as it is already on the base) and the MCP listing cache is implemented, tested (129 bridge tests,
2079 unit tests), typechecked, and security-validated (G8 291/291, inventory unchanged, no
policy file touched). Engagement isolation and Python policy authority are preserved. The
performance conclusions are limited by machine load and are reported as contaminated rather than
claimed as improvements. The PR is left open for external review; it has not been merged.
