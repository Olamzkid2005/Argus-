# Worker Supervisor publication + MCP tool-listing cache integration

## 1. Repository and branch identity

| Item | Value |
|---|---|
| Repository root | `/Users/mac/Documents/Argus-` |
| Integration branch | `feat/worker-supervisor-mcp-list-cache` |
| Worktree | `.worktrees/worker-supervisor-mcp-list-cache` |
| Base | `origin/master` = `3de0b4658e9a87c326f97cdfaca745b0cb7997c3` |
| Reviewed PR HEAD | `0cde985504e4e6a9cfca38f99db638d984cb94fe` (PR #87) |
| Remote | `https://github.com/Olamzkid2005/Argus-.git` |

One branch and one worktree were used. `master` was not modified and no other worktree was
touched.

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
and this PR adds the MCP listing cache on top of it.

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
| Orphan processes | 8 workers → 8 processes → 0 surviving worker PIDs (measured, §11). |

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
- The Python side: `list_tools` returns `server.get_tools()` (`mcp_server.py`), the **server-level**
  tool listing built from the `ToolRegistry` (`argus-workers/agent/tool_registry.py`). The Python
  implementation does not filter the listing per engagement; engagement policy is enforced per
  invocation inside `call_tool`, not in `list_tools`.

## 5. MCP cache architecture

`ToolListingCache<ToolDefinition>` (`src/argus/bridge/tool-listing-cache.ts`), instantiated
**per `WorkersBridge` instance** (`private readonly _toolListingCache`). There is no process-wide
or shared-worker listing cache, so two bridges never share a listing whatever their key. No
second registry and no second server-management layer were added; the existing
`WorkersBridge`/`WorkerSupervisor` remain the only owners.

- Bounded LRU (`maxEntries` 16 default), TTL 5 minutes default.
- `getOrFetch(key, generation, fetch, isCurrent)`: a hit returns without an RPC, a miss fetches,
  and concurrent misses for one key share the in-flight promise. `isCurrent` prevents a fetch
  that resolves after a restart from being stored.
- Statistics: entries, in-flight, hits, misses, coalesced, stale discards.

## 6. Cache identity, invalidation and refresh semantics

Key = NUL-joined `server` + `config` + `engagement` + `generation`:

| Part | Value |
|---|---|
| server | `pythonPath` + `workersPath` |
| config | `scope:<engagement scope>` |
| engagement | `engagementId ?? target ?? "default"` |
| generation | incremented in `connectRaw()` (every spawn) and `disconnect()` |

**Scope vs engagement identity.** The key's `engagement` field is the engagement *identity* only
when the caller passes `engagementId`. Otherwise it is derived from the `target`, which is a
proxy: two engagements against the same target, or one engagement whose target changes, are
distinguished only by the target string. This is conservative (it can cause a miss and a refetch,
never a wrong shared entry) because the cache is per bridge, but it is not the same as true
engagement identity. Callers that need exact identity pass `engagementId`.

**Invalidation.** A fetch may store its result only while it is still the in-flight record
registered for its key. Every invalidation removes that record, so an invalidated request can
never repopulate the cache, in either completion order. An in-flight record is removed only by its
owner, so an old request cannot delete a newer request's reference.
`invalidateOlderThan` and `invalidateEngagement` also remove outstanding records of the affected
generation/engagement; `clear()` removes every record. `disconnect()` invalidates the key of the
generation that was live, then advances the generation.

**Refresh semantics.**
- Ordinary access (`getTools()`) may fall back to the last known listing when the worker cannot
  answer, as before; `listingStale()` and `listingError()` make the fallback observable.
- Explicit refresh (`getTools({ refresh: true })`) requires a fresh listing and throws on
  failure; it never returns the old listing as if it were fresh.
- `detectDrift()` uses an explicit refresh and propagates failure, so it cannot compute a
  supposedly live report from a stale listing.
- `revalidateToolBeforeCall()` refreshes once when a tool is missing from a known listing, or
  when a previous worker answer marked the listing stale. If the refresh fails, it does **not**
  reject: a stale listing cannot prove a tool invalid, so the call proceeds to the worker, which
  remains authoritative.

**Unknown-tool handling.** The Python server answers an unknown tool with an ordinary MCP result
(`MCPToolResult(success=False, error="Unknown tool: …").to_dict()` → `isError: true` with the
message as content), not a thrown JSON-RPC error. The bridge therefore detects the specific
unknown/stale-tool text in the **response path**, never `isError` alone, so an unrelated tool
failure (timeout, binary error) does not invalidate the listing. On detection it invalidates the
entry, sets a refresh-required flag for the next invocation, and does **not** replay the call.

## 7. Engagement isolation analysis

The listing cache is per bridge and keyed by engagement scope, so two bridges serving different
engagements cannot share a listing. The cache holds no policy, scope, egress or credential state,
so it cannot widen an engagement's authority: every invocation still passes through the Python
`engagement_policy` and `scope_validator`. Engagement-specific tool filtering is **not** claimed:
the Python `list_tools` returns the server-level listing. Tests cover engagement separation at
both the cache and bridge level.

## 8. Files changed

| File | Change |
|---|---|
| `Argus-Tui/packages/opencode/src/argus/bridge/tool-listing-cache.ts` | bounded listing cache with epoch-guarded invalidation |
| `Argus-Tui/packages/opencode/src/argus/bridge/mcp-client.ts` | generation, engagement scope, cache-backed `getTools`, refresh semantics, response-path unknown-tool handling |
| `Argus-Tui/packages/opencode/src/argus/bridge/mcp-client.d.ts` | constructor options and `getTools({ refresh })` |
| `Argus-Tui/packages/opencode/test/argus/unit/bridge/tool-listing-cache.test.ts` | cache tests including invalidation races |
| `Argus-Tui/packages/opencode/test/argus/unit/bridge/tool-listing-bridge.test.ts` | bridge tests including the real MCP response shape |
| `Argus-Tui/packages/opencode/script/bench-tool-listing-cache.ts` | measurement harness |
| `Argus-Tui/packages/opencode/script/bench-worker-supervisor.ts` | supervisor measurement |
| `docs/reports/artifacts/mcp-list-cache/*.json` | raw measurements |

No `argus-workers/` file was changed. No protected file (`engagement_policy.py`,
`scope_validator.py`, `egress_policy.py`, `aee/manager.py`) was touched.

## 9. Tests executed

Final run on this branch after the remediation:

| Check | Command | Result |
|---|---|---|
| Bridge suites | `bun test test/argus/unit/bridge/` | **139 passed, 0 failed** (6 files) |
| Worker Supervisor lifecycle | within the above | 17 passed |
| Master recovery tests | within the above | 7 passed |
| Full Argus unit suite | `bun test test/argus/unit --timeout 30000` | **2089 passed, 2 skipped (pre-existing), 0 failed** (135 files, 83 s) |
| Typecheck | `tsgo --noEmit` | clean (exit 0) |

New regression tests in this remediation:

- Cache: invalidated request cannot store (old resolves after invalidate); old request cannot
  delete a newer in-flight reference; newer result not overwritten by an older one (new resolves
  first); `clear()` blocks pending repopulation; engagement invalidation blocks outstanding
  requests; generation invalidation blocks only older requests.
- Bridge: real MCP unknown-tool result invalidates and forces a refresh on the next invocation;
  a failed refresh after that answer stays pending for the next invocation; unrelated tool
  failure does not invalidate; ordinary listing fallback is marked stale; explicit refresh throws
  instead of returning the stale listing; `detectDrift()` propagates a failed refresh;
  `disconnect()` removes the live generation's entry.

## 10. G8 security results

Same 11-file command as the Worker Supervisor report, re-established on this tree:

```
291 passed, 0 failed (13.53 s)
--collect-only: 291 tests collected
```

The inventory is identical to the established baseline (291). No security test was added,
removed, modified or skipped, and `git diff origin/master -- argus-workers/` is empty.

## 11. Before/after performance measurements

**All figures were taken at load 3.0 – 12.5 (8-core machine), so they are contaminated.** The idle
gate (load < 2) was never reachable. No process was killed to manufacture clean results. The
harnesses report `contaminated: null` when the load cannot be read (unknown, not clean).
Raw: `docs/reports/artifacts/mcp-list-cache/` (earlier contaminated runs are kept alongside the
remediated ones).

### MCP listing cache (real worker, 93 tools)

| Metric | Result |
|---|---|
| Cold listing (miss) | ~90 – 194 ms (varies with load) |
| Warm listing (hit) | **~0.04 ms** |
| Concurrent cold misses (8 callers) | **1 `list_tools` RPC**, ~74 – 168 ms |
| Reconnect | generation 1 → 3, **1 RPC** for the new generation |
| Stale-tool recovery | entry invalidated, **1 RPC** on the next invocation |
| Memory | Bun parent RSS ~75 MB and Python worker RSS ~69 MB reported **separately**; the cache itself is at most 16 small metadata entries |

The behavioural counts (warm hits, coalescing, generation miss, invalidation) are deterministic
and independent of load. The latency figures are not.

### Worker Supervisor (8 workers)

| Metric | Baseline | This run |
|---|---|---|
| Processes / workers | 8 / 8 | **8 / 8** |
| Child processes at baseline | 0 | 0 |
| Median worker RSS | 61.33 MB | 68.9 MB (load-dependent) |
| Shutdown (disconnect resolution) | 8.68 ms external SIGTERM→exit | 0.09 ms median (different definition, not comparable) |
| Survivors / orphans | 0 | **0** (verified by recorded PID) |
| Supervisor states | — | `ready` × 8 |

No improvement is claimed from these timings. The structural results (isolation, no surviving
worker PIDs, all ready) are load-independent.

## 12. Known limitations

1. Restart-path kills are not reap-verified (only `shutdown()` is).
2. `shared-worker.ts` keeps a process-wide bridge cache with an engagement-agnostic key; it is
   used for diagnostics/TUI commands, not for authorization.
3. The listing cache is per bridge; cross-bridge sharing does not happen (deliberately).
4. Revalidation only catches a tool **absent** from the listing. A tool that disappeared while
   still present in a cached listing is caught by the worker's unknown-tool answer, which
   invalidates the entry.
5. The engagement key is exact only when `engagementId` is passed; otherwise it is target-derived
   (conservative: extra misses, never a wrong shared entry).
6. The Python `list_tools` is server-level; the cache does not add engagement-specific filtering.
7. Performance figures are contaminated by machine load.
8. `supervisor.d.ts` declares the older public surface.
9. No provider-backed live engagement was exercised.

## 13. Complete review findings

Addressed in this remediation (from the PR #87 review):

| Finding | Resolution |
|---|---|
| Unknown-tool answers arrive as `isError` results, so catch-block invalidation never fired | Detection moved to the response path, keyed on the specific message, with a refresh-required flag |
| `invalidate()` could not stop an in-flight request from repopulating the cache | Per-key epochs plus owner-checked in-flight records |
| Explicit refresh could silently return the old listing | `getTools({ refresh })` throws on failure; ordinary fallback is marked stale and observable; `detectDrift()` propagates |
| `disconnect()` invalidated the *next* generation's key, not the live one | It now invalidates the live generation's key before advancing |
| Benchmarks could leave workers running and mixed process memory | `try/finally` cleanup, recorded PIDs with verified termination, separate Bun/Python RSS, unknown load reported as unknown |
| Documentation overstated engagement-specific behaviour | §4–§7 corrected: per-bridge cache, target-derived scope, server-level listing, per-invocation policy |

Earlier review findings, still standing:

- `invalidateToolListing()` originally cleared `_toolsEverFetched`, so a restart whose listing
  fetch failed would report "tools never successfully fetched" instead of falling back. Fixed
  before the first PR; the fallback is now also labelled when stale.
- Revalidation was initially a synchronous reject on a listing miss; it now performs one bounded
  refresh (and does not reject when the refresh itself fails).
- An in-flight generation check was dead logic; replaced by the `isCurrent` guard.
- No duplicate lifecycle authority, unbounded retry, cross-engagement leakage, unsafe replay or
  third lifecycle manager was found in the final diff.

## 14. Final acceptance decision

**GO for review.** All six review findings on PR #87 are addressed with source changes and
deterministic regression tests: the real MCP unknown-tool shape is handled without replay, cache
invalidation is race-safe in both completion orders, explicit refresh cannot masquerade as stale
data, disconnect invalidates the live generation, the benchmarks clean up and verify by PID, and
the documentation matches the implementation. Validation: 139 bridge tests, 2089 unit tests (2
pre-existing skips), clean typecheck, G8 291/291 with an unchanged inventory and no policy file
touched. Engagement isolation and the Python policy boundary are preserved. Performance
conclusions remain limited by machine load and are reported as contaminated. The PR stays open
for external review and has not been merged.
