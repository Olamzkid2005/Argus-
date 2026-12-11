# OpenCode v1 vs v2 — Architecture and Migration Study (Argus, Phase 2)

- **Date:** 2026-12-10
- **Mode:** strictly read-only. No dependency changes, no code modifications, no upstream remote added,
  no merges/cherry-picks/rebase, no builds, no application tests or benchmarks, no commits or pushes.
  `docs/provenance/opencode.md` was not touched.
- **Labels:** **[VERIFIED]** read directly from source this session · **[INFERRED]** follows from
  verified code but not directly executed · **[UNRESOLVED]** not establishable from available evidence.
- **Rule applied throughout:** a mechanism existing in source is evidence of *capability*, never of
  *quality or magnitude*. No performance number in this document is measured or estimated from code
  shape; all such statements are marked unmeasured.

---

## 1. Verified upstream target version and SHA

### 1.1 Baselines under comparison

| Role | Identity | Status |
|---|---|---|
| Argus foundation (upstream) | `b6f76e29c56362318e30fd9e4aeeaa50e852f9d2` — release label `1.15.13`, `dev` @ 2026-06-03 | **[VERIFIED]** (pinned in `docs/provenance/opencode.md`) |
| Argus import commit | `5a3ff1b065be68ecbc6cb9940c57e5c365a0298a` | **[VERIFIED]** |
| Argus master baseline | `573463907ab624c003ddea20b55201343f6522f9` | **[VERIFIED]** |
| Comparison foundation on disk | `Argus-Tui/packages/opencode` (778 `src` files, 198 of them Argus modules) | **[VERIFIED]** |
| **v2 comparison target** | **`v2.5.1` → `d98c6c183c72d0f9aa66108721b2a27c04936df2`** | **[VERIFIED]** |

The foundation snapshot remains a **best match, not a recorded pin**: the exact imported upstream
SHA is unprovable because Argus's import is a squashed single commit (see provenance §2 and §12).
This uncertainty does not affect the v1↔v2 comparison materially — every v1 claim below is attributed
to a *specific file present in this repository*, not to an upstream commit claim.

### 1.2 Resolving v2.5.0 versus v2.5.1

Both are real, stable GitHub releases; the difference is a patch release one day apart:

| Tag | Commit | Published (UTC) | Prerelease |
|---|---|---|---|
| `v2.5.0` | `e6b216fd824d02493c7696e0dd012ddead3e6135` | 2026-12-09T05:18:41Z | no |
| **`v2.5.1`** | **`d98c6c183c72d0f9aa66108721b2a27c04936df2`** | **2026-12-09T20:39:51Z** | no |

`compare/v2.5.0...v2.5.1` → **64 commits, 300 files**, dominated by **provider/protocol work**:
`packages/ai/src/protocols/open-responses.ts` (+12/−9), `packages/ai/src/protocols/utils/lifecycle.ts`
(+16/−3), `packages/ai/src/provider.ts` (+18/−4), `*-compatible.ts` providers (+9/−9 each), plus
`CHANGELOG.md` (+101) and `bun.lock`. **[VERIFIED]**

**Decision: v2.5.1 is the comparison target.** v2.5.0 differs from it mainly in the exact layer Argus
would depend on most (provider/streaming lifecycle), so comparing against v2.5.0 would be comparing
against a known-superseded provider layer.

### 1.3 A separate, not-comparable release line

`cli-rs-v0.1.0-preview.5` (published 2026-12-10T06:35:57Z, **prerelease: true**) carries 2,268 files
under `packages/cli-rs` — a Rust reimplementation with its own parity fixtures. It is a **preview
line, not part of the v2.5.1 stable surface**, and is excluded from this study except as a
forward-looking note (§6.5). **[VERIFIED]**

### 1.4 Method

Source was read from `raw.githubusercontent.com` pinned to the two SHAs above, plus the recursive
Git tree API for the v2 tree (`truncated: false`, 17,917 entries / 16,164 blobs). Argus-side evidence
was read from the local working tree at `master`. No checkout, remote or dependency state was altered.

---

## 2. Architectural differences

### 2.1 Shape

| Dimension | v1 (Argus foundation) | v2.5.1 | Status |
|---|---|---|---|
| Engine packaging | one monolith: `packages/opencode` (778 `src` files) | **34 packages**; engine split into `core`, `ai`, `session-ui`, `tui`, `cli`, `server`, `protocol`, `schema`, `data`, `client` | **[VERIFIED]** |
| Package namespace | `@opencode-ai/*` | `@opencode/*` | **[VERIFIED]** |
| Tree-path hits for `@opencode-ai/llm`, `@opencode-ai/core`, `@opencode-ai/sdk` in v2 | **0 / 0 / 0** | — | **[VERIFIED]** |
| Provider layer | wraps **20 `@ai-sdk/*` packages** (`@ai-sdk/anthropic`, `…/openai`, `…/google`, …) | **in-house `packages/ai`**: 79 protocol implementations, **zero `@ai-sdk/*` dependencies**; deps only `@aws-sdk/credential-providers`, `@smithy/*`, `aws4fetch`, `effect`, `google-auth-library` | **[VERIFIED]** |
| PTY | in-process native `@lydell/node-pty` (`packages/core/src/pty.ts`) | **`packages/process-daemon`** — Rust daemon (`Cargo.toml`, `build.rs`, `ghostty-revision`, npm shim `opencode-pty.js`) | **[VERIFIED]** |
| Background work | in-memory `SynchronizedRef<Map<string, Active>>` (`src/background/job.ts`, 277 lines) | **durable `job` table** (`job/sql.ts`, JSON `recovery` column + 3 indexes) with `job/recovery.ts`, `job/list.ts` | **[VERIFIED]** |
| Session context accounting | no `context-usage` module | `session/context-usage.ts` (1,033 lines) + `context-usage-classify.ts` | **[VERIFIED]** |
| Compaction | `session/compaction.ts` 639 lines | `compaction.ts` **1,341 lines** + `compaction-background.ts` + `compaction-subagents.ts` | **[VERIFIED]** |
| Plugin system | `Hooks` with a 21-key event map (`tool.execute.before/after`, `tool.definition`, `permission.ask`, `shell.env`, …) via `trigger()` | typed **hook domains** (`aisdk`, `session`, `permission`, `push`, `shell`, `tool`) + **3 plugin hosts** (server `promise`, `tui`, `gui`) + packaged builtins (`packages/plugins/*`) | **[VERIFIED]** |
| MCP | 4 files / 1,606 lines, no pooling, no saved listings | 13 files incl. `pool.ts` (491), `resilience.ts`, `lifecycle.ts`, `connection.ts`, `client.ts` (1,294) | **[VERIFIED]** |

### 2.2 What this means structurally

v1 is a **single-package agent runtime**; v2 is a **platform with an explicit extension contract**. The
v2 split matters to Argus more than any individual feature: the engine Argus carries is 778 files of
monolith, while upstream now ships that same functionality behind `@opencode/core` + `@opencode/ai`
with `@opencode/plugin` as the documented insertion point. **[INFERRED]**

The rename is not cosmetic: any path `@opencode-ai/*` in Argus's code is dead on v2, and `ProviderV2`
does not exist anywhere in the v2 tree (0 path hits). **[VERIFIED]**

---

## 3. Feature-by-feature comparison

Each row states the upstream evidence, the Argus-side counterpart, the difference, and the practical
benefit. Feature-flag status is called out explicitly.

### A. Agent orchestration

| Capability | v1 (this repo) | v2.5.1 | Benefit to Argus |
|---|---|---|---|
| Subagent dispatch | `src/tool/task.ts`: `agent.get(subagent_type)`, new child session, `task_id` to resume | `session/execution/subagent-report.ts`, `subagent-completion.ts`; dispatch through `SessionExecution` | Same primitive; v2 formalises completion reporting |
| Background subagents | **feature-flagged**: `task.ts:123` — `"Background subagents require OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true"`; state in `background/job.ts` in-memory | **durable by default**: `subagent-job.ts` starts a `Job` with `recovery`, `background: true`, `execution.resume(id, { continued })` | Argus long-running assessments survive process restart without a flag |
| Cancellation / restart semantics | job state lost on process exit | `subagent-job.ts`: on interrupt, `jobs.isCancelled(id)` decides interrupt vs. leave resumable — "A server shutdown interrupts this job but must leave the child resumable" | Directly relevant to Argus's multi-hour engagements |
| Nested depth control | none found in v1 | `subagent-depth.ts` + `config.entries()` → `experimental.subagent_depth ?? 1` — **experimental flag** | Bounded recursion for assessment trees |
| Parallel execution | `Promise`-level fan-out inside a turn; no durable queue | `job.ts` + `run-coordinator.ts` (209 lines) + `SessionInboxTable` ordering | Scheduling with persisted ordering |
| Per-agent model selection | `agent.get()` returns agent config | `agent.ts` `Selection`/`select()` + `packages/app/src/providers/models/agent.ts` (agent-model binding, with tests) | Model-per-role for planner vs. verifier |
| Agent-to-agent communication | child session messages | `session/inbox.ts`, `hook-message.ts`, `background-result.ts` | Structured child→parent results |

**Difference that matters:** v1's background delegation is an **experimental flag over volatile state**;
v2's is a **durable, recoverable job with defined cancellation semantics**. **[VERIFIED]**

**Migration implication:** adoption requires the v2 `Job` table + `SessionExecution` API — i.e. the
database layer, not a copy-paste of one file.

### B. Memory and context management

| Capability | v1 | v2.5.1 | Difference |
|---|---|---|---|
| Compaction trigger | threshold from model limits; `preserveRecentBudget` clamped to the model's usable input (2k–8k preserve window; `session/compaction.ts:42-43`) | `RESERVE_SHARE = 0.15`, `RESERVE_MIN = 16_000`, `SHRINK_STEPS = [0.85, 0.7, 0.5, 0.35]` | v2 compacts on a *reserve share* and can shrink in four graded steps instead of one cut |
| Background summary | none | `compaction.ts`: `PRECOMPUTE_LEAD = 60_000`, `CACHE_LIFETIME = 5 min`, `CACHE_MARGIN = 30_000`, `PRECOMPUTED_TAIL_SHARE = 0.4`, `PRECOMPUTE_MAX_FAILURES = 2` | Summaries are precomputed off the critical path and swapped in — a latency mechanism, **magnitude unmeasured** |
| Transcript degradation | single summarisation | `TRANSCRIPT_LEVELS = [0, OUTPUTS_CLIPPED, OUTPUTS_REMOVED, USER_ONLY, OMITTED]`, `TRANSCRIPT_CLIP = 2_000` | Graded history shedding before full summary |
| Token estimation for media | not present in v1 `session/` | `IMAGE_TOKEN_ESTIMATE 1_500`, `PDF_TOKEN_ESTIMATE 2_000`, `VIDEO_BASE64_PER_TOKEN 500`, `AUDIO_BASE64_PER_TOKEN 650` | Prevents context overruns from evidence attachments (screenshots, PDFs) |
| Context accounting | no module | `context-usage.ts` 1,033 lines + classifier | Turns "did we overflow" into a measured quantity |
| Compaction of background work | n/a | `compaction-background.ts`: renders `<background-work>` with running jobs (max 20, command truncated to 200 chars) | A resumed run knows what was in flight |
| Subagent-aware compaction | n/a | `compaction-subagents.ts` | Child reasoning does not pollute parent summary |

**Important correction to a common assumption:** none of this evidence supports "v2 uses less RAM".
Every mechanism above is about **context-window management and summarisation latency**, and several
of them (precomputed summaries held in cache, cached transcripts) can *increase* resident memory.
v2's context machinery is a quality/latency play, not a memory-footprint play. **[INFERRED]**

### C. Runtime and resource efficiency

| Capability | v1 | v2.5.1 | Status |
|---|---|---|---|
| PTY ownership | in-process `@lydell/node-pty` per session | `packages/process-daemon` (Rust) — PTY survives client process, one daemon | **[VERIFIED]** mechanism only |
| Durable job state | in-memory map | SQLite `job` table + `job/recovery.ts` | **[VERIFIED]** |
| Process/session affinity | `src/effect/instance-ref.ts`, InstanceStore | `session/affinity.ts` | **[VERIFIED]** |
| Idle/background work | `session/status.ts`, `background/job.ts` | `session/background.ts` (125), `background-result.ts`, `interaction-settlement.ts` | **[VERIFIED]** |
| Startup fetch of MCP tools | every start lists tools from every server | `resilience.ts` saved listings, `SAVED_TTL_MS = 30 days` + `prune` | **[VERIFIED]** |
| Cold-start retry | none (single connect with timeout) | `nextColdStartRetry`: 2s, 8s, 32s, 128s, 512s, 2048s then stop (`COLD_START_RETRIES = 6`) | **[VERIFIED]** |

**What is measurable and what is not.** A Rust PTY daemon and a SQLite job table are *structural*
changes. Whether Argus would see lower CPU, lower RSS or faster startup is **unmeasured and not
inferred here**. Argus's dominant cost is not the engine's idle footprint but the Python worker
(10,188 `.py` files) and browser automation. **[INFERRED]**

### D. MCP and tool infrastructure

| Capability | v1 (Argus fork) | v2.5.1 | Evidence |
|---|---|---|---|
| Connection pooling | **none** — one client per server per location | `mcp/pool.ts` (491 lines): ref-counted shared connections keyed by server+credential; "the last to let go closes it"; servers that refuse the pooled handshake are marked `unpoolable` and never retried into it | **[VERIFIED]** |
| Reconnection | reconnect on failure; no backoff schedule | `resilience.nextRetry`: `BACKOFF_MS 1_000`, `MAX_BACKOFF_MS 10_000` exponential | **[VERIFIED]** |
| Connection state machine | implicit | `lifecycle.ts` `Phase` = Starting / Idle / NeedsAuth / Failed / Disabled, with retained tools carried on Failed | **[VERIFIED]** |
| Tool discovery caching | none (`listTools` on every start) | saved tool listings, TTL 30 days, pruned, keyed by fields that change the listing only | **[VERIFIED]** |
| Heartbeats | none | `client.ts`: `MISSED_HEARTBEATS = 3`, `UNGRANTED_SILENCE = 30s × 3` | **[VERIFIED]** |
| Transports | stdio, StreamableHTTP, SSE | stdio, StreamableHTTP (+ event-stream module); SSE not present in v2 client | **[VERIFIED]** |
| OAuth handling | `mcp/auth.ts`, `oauth-provider.ts` | `mcp/oauth.ts`, credential-keyed pooling | **[VERIFIED]** |

**Why this matters to Argus specifically:** Argus launches its Python worker as a **stdio child
process** (`src/argus/bridge/mcp-client.ts:358` → `spawn(this.pythonPath, [this.workersPath])`) with
its own restart/backoff supervisor (`bridge/supervisor.ts`, 132 lines, exponential backoff
`base × 2^(n−1)`, degraded mode after max restarts). v2's MCP pool, phase state machine and
cold-start ladder are the **same problem solved inside the engine** — for Argus they would mean
duplicating two supervisors, or deleting one. **[VERIFIED]** / **[INFERRED]**

### E. Provider and SDK architecture

| Capability | v1 | v2.5.1 | Breaking? |
|---|---|---|---|
| Provider adapters | 20 `@ai-sdk/*` packages | 79 in-house protocols in `packages/ai/src/protocols/**` | **Yes** — total replacement |
| Provider type surface | `@opencode-ai/llm` (`LLM`, `Model`, `LLMClient`, `RequestExecutor`), `@opencode-ai/core/provider` (`ProviderV2`) | `@opencode/ai`, `@opencode/schema`; `ProviderV2` does not exist | **Yes** |
| Streaming lifecycle | AI SDK's | `protocols/utils/lifecycle.ts` (the file v2.5.1 patched) | Changed |
| Model discovery | `models-dev` plugin + `src/provider/model-status.ts` | `plugin/models-dev.ts`, `config/plugin/agent.ts` | Changed shape |
| Structured outputs / tool calling | AI SDK tool schema | own schema + `plugin/tool-input-repair.ts` | Changed |
| Agent SDK interface | `@opencode-ai/sdk` (`packages/sdk/js`) | `@opencode/client` + `@opencode/protocol` (+ `packages/sdk` still present) | Renamed/reshaped |
| Runtime adapter | `src/opencode-runtime.ts` — 58-line interface (`IProviderManager`, `ISessionStore`, `IRuntimeEvents`, `ICommandRegistry`, `IConfigManager`, `IFeatureFlags`) | no equivalent single runtime façade identified | **[UNRESOLVED]** |

**Breaking-change blast radius for Argus is small but hard:** Argus's own TS code imports
`@opencode-ai/llm` (2 files) and `@opencode-ai/core/provider` (1 file) — see §7. That is the entire
compile-blocking surface on the TS side. **[VERIFIED]**

### F. Extensibility and plugin architecture

| Capability | v1 | v2.5.1 |
|---|---|---|
| Hook contract | one 21-key `Hooks` map (`tool.execute.before/after`, `tool.definition`, `permission.ask`, `shell.env`, `chat.*`, …), dispatched via `Plugin.trigger()` | typed domains `aisdk · session · permission · push · shell · tool`, per-domain failure channels; `PluginHooks.has/trigger` with provider scoping |
| Plugin entry | npm module exporting `server(input)` (v1 compatibility path still detected) | `@opencode/plugin` with `src/promise/*` (server), `src/tui/*`, `src/gui/*` hosts; `source.ts/.bun.ts/.node.ts/.package.ts` loaders |
| Isolation / lifecycle | none — plugins run in-process | `plugin/supervisor.ts` (288 lines): restart to a working version, install/update orchestration |
| Built-in plugin catalogue | 10 auth provider plugins imported directly (`plugin/index.ts:63-78`) | `packages/plugins/*` packaged extensions (`cloudflare-artifacts`, `figma`, …) with their own tests |
| Permission surface for extensions | `permission.ask` hook only | `permission` **domain** + `@opencode/plugin` `permission.ts` types |
| Sandboxing | in-process | in-process + **lab-marked** surfaces (`packages/lab`, `*.lab.tsx`), `plugin-browser` |

**Assessment:** v2's extension architecture is real and documented, not aspirational. It is also
**in-process** (no sandbox boundary), which is the decisive security fact for Argus (§5). **[VERIFIED]**

---

## 4. Argus integration compatibility matrix

Measured against the local tree at `57346390`. Coupling metric: 184 TS files under
`src/argus/**`, **659 import lines** — 507 relative (internal), 203 external, **10** `@/` engine-internal,
**4** `@opencode-ai/*` workspace packages. **[VERIFIED]**

| Argus component | Lives in | Depends on engine for | v1→v2 impact | Adaptation needed |
|---|---|---|---|---|
| Engagement policy enforcement | `argus-workers/runtime/engagement_policy.py` (1,740 lines) | nothing — pure Python, authoritative | **none** | none |
| Scope validation | `argus-workers/tools/scope_validator.py` (1,654) | nothing | **none** | none |
| Egress policy | `argus-workers/tools/egress_policy.py` (412) | nothing | **none** | none |
| AEE execution boundary | `argus-workers/aee/manager.py` (1,529) + `aee/contracts.py` | nothing | **none** | none |
| Python MCP workers | `argus-workers/**` (10,188 `.py`) | transport only (stdio) | **low** (transport contract stable) | none for strategy A; supervisor de-duplication for B/C |
| Worker supervisor | `src/argus/bridge/supervisor.ts` (132) | engine spawn/timeout utilities | **low** | reconcile with v2 MCP lifecycle if B/C |
| MCP bridge client | `src/argus/bridge/mcp-client.ts` | `@modelcontextprotocol/sdk` directly | **low** | none (Argus owns its own client) |
| Evidence store | `src/argus/engagement/store.ts` + `schema.sql.ts` + `migrations/` | `bun:sqlite` + `drizzle-orm` | **medium** — v2 moved to its own `database/` + drizzle migrations | re-point to v2 Database service, or keep own DB (recommended) |
| Planner / model registry | `src/argus/planner/model-registry.ts`, `llm-service.ts` | **`@opencode-ai/llm`, `@opencode-ai/core/provider`, 6 `@/` internals** | **HIGH — compile-blocking** | rewrite against `@opencode/ai` |
| Security roles / tool specs | `src/argus/agents/security-roles.ts` | `@/tool/argus-tools.specs.generated` | **medium** | re-point generated specs to v2 tool registry |
| Tool registry | `src/argus/commands/*` + `argus-workers/tool_definitions.py` | engine `Tool` type | **medium** | map to v2 `tool` hook domain |
| CLI | `src/argus/cli.ts`, `src/cli/cmd/*` (27 cmd files) | engine yargs wiring | **medium** | v2 CLI is `packages/cli` (Rust CLI is preview only) |
| TUI | `src/argus/tui/**` (26 files) | v1 `@opentui/*` TUI internals | **high** | v2 TUI is `@opencode/tui` + `session-ui` — different component model |
| Dashboard | `argus-platform/` | **no `@opencode-ai/sdk` imports (0)** | **none** | none |
| Report generation | `src/argus/reporting/generator.ts` | own engagement store | **low** | none |
| ARTEX/CAIRN intelligence | `argus-workers/**` (Python) | nothing | **none** | none |
| Security coverage taxonomy | `argus-workers/**` | nothing | **none** | none |
| Verification contracts | `argus-workers/**` | nothing | **none** | none |
| SQLite persistence | both sides (`bun:sqlite` TS, Python DB) | engine drizzle helpers | **low–medium** | keep both; no forced migration |

**Reading of the matrix:** Argus's *security authority is entirely Python-side and engine-independent*.
The genuinely engine-coupled surface is narrow: **planner/LLM routing (3 files), tool specs (1), TUI
(26), CLI (27), evidence store (1 module family)**. That is what a migration would cost. **[VERIFIED]**

---

## 5. Security regression assessment

**The question:** can any upstream v2 feature bypass engagement authorization, approval boundaries,
scope validation, execution limits or audit evidence?

**Answer: not directly — but the plugin and MCP surfaces create new *paths to* bypass, and both are
concentrations of risk that must be treated as trusted-code boundaries, not sandboxes.**

### 5.1 Where Argus authority actually lives

| Authority | Implementation | Engine dependency |
|---|---|---|
| Engagement policy (mode, windows, approvals, budget) | `argus-workers/runtime/engagement_policy.py` (1,740 lines; every unknown value denies — `PolicyAuthorityUnavailable`, `PolicyDenied`, `PolicyValidationError`) | **none** |
| Scope validation | `argus-workers/tools/scope_validator.py` (1,654) | none |
| Egress policy | `argus-workers/tools/egress_policy.py` (412) | none |
| Execution boundary | `argus-workers/aee/manager.py` (1,529) + `contracts.py` | none |
| Budget / rate accounting | `argus-workers/runtime/engagement_budget.py` | none |

All four are Python and are covered by fail-closed tests in-tree
(`tests/test_scope_fail_closed.py`, `test_engagement_policy.py`, `test_egress_policy.py`,
`test_resume_scope_authorization.py`). **[VERIFIED]** This is the single most important fact in the
study: **replacing the engine cannot, by itself, relax Argus's security policy**, because the policy
is not implemented in the engine.

### 5.2 What genuinely changes the attack surface

| Risk | Evidence | Assessment |
|---|---|---|
| **Plugins can alter permission outcomes** | v1: `permission.ask` hook may write `status: "allow" \| "deny" \| "ask"` (`Argus-Tui/packages/plugin/src/index.ts:261`). v2: `PermissionHooks.evaluate` exposes a **mutable `effect: Permission.Effect`** field (`packages/plugin/src/promise/permission.ts`) | **[VERIFIED]** Equal capability in both lines. Argus must never express engagement policy as a plugin hook |
| **Plugins are in-process, unsandboxed** | v2 `plugin/supervisor.ts` handles install/restart only; no isolate/jail; `packages/lab` and `*.lab.tsx` mark experimental surfaces, not sandboxes | **[VERIFIED]** An extension can reach any engine state Argus's process can |
| **`tool.execute.before` is reject-only** | `core/src/plugin/hooks.ts`: failure channels are `NoFailures` for every domain "only tool execute.before may fail: a Tool.Error rejects the call before it runs" | **[VERIFIED]** Positive: extensions can block a call but cannot *authorize* one |
| **MCP connection pooling crosses engagement boundaries** | v2 pool key = config + credential + cwd + workspaceID (`mcp/pool.ts`, `RemoteKey`/`LocalKey`); **no engagement dimension**. Argus currently binds a worker to one engagement: `EngagementState(self.engagement_id)` (`orchestrator_pkg/orchestrator.py:596`) | **[VERIFIED]/[INFERRED]** Pooling would change the one-worker-one-engagement assumption. **Critical blocker for B/C/D** unless pooling is disabled for Argus servers |
| **Saved tool listings (30-day TTL)** | `mcp/resilience.ts` `SAVED_TTL_MS`, `prune` | **[VERIFIED]** A stale listing can advertise tools the server no longer has. For a security tool that is a correctness/no-op risk. Argus must re-validate at call time |
| **Reconnect backoff** | `nextRetry` 1s→10s; `nextColdStartRetry` 2/8/32/128/512/2048s | **[VERIFIED]** Reconnect-after-approval semantics (does a retry re-execute a gated action?) — **[UNRESOLVED]**, needs a focused read before adoption |
| **Rust PTY daemon** | `packages/process-daemon` | **[VERIFIED]** New local IPC surface outside the Node process; audit scope grows |

### 5.3 Security verdict per strategy

- **A / B:** security authority untouched (Python). Backported mechanics are engine-local; the only
  new exposure is whatever is deliberately ported. **No regression expected.**
- **C:** porting the security engine onto v2 means re-implementing AEE gates against a changed
  `permission` + `tool` model **and** a pooled MCP client, in one step. Highest regression risk in the
  study — the failure mode is silent (a gate that no longer fires), which tests catch only if ported.
- **D:** Argus keeps its own enforcement in services, so policy survives; but the extension host is
  in-process and its API can change between v2 minors, so *capability* drift replaces *policy* drift.

---

## 6. Resource-efficiency opportunities

**No memory, CPU or latency improvement is claimed anywhere in this section.** Each item is a
mechanism that *could* yield an improvement measurable only by benchmark (§12). Several can increase
usage — cached summaries and retained tool listings are memory costs.

| # | Mechanism | v2 evidence | Argus today | Expected direction | Measurable by |
|---|---|---|---|---|---|
| 1 | Out-of-process PTY | `packages/process-daemon` (Rust, ghostty) | in-process `@lydell/node-pty` (`packages/core/src/pty.ts`) | fewer in-process native handles; extra daemon RSS | RSS + handle count during 10 concurrent shell tools |
| 2 | Durable job table | `job/sql.ts` + `job/recovery.ts` | in-memory `Map` (`background/job.ts`) | no re-work after crash; more disk writes | restart-recovery time |
| 3 | MCP saved tool listings | `resilience.ts` (`SAVED_TTL_MS` 30d) | `listTools` on every start (`mcp/index.ts:129,190`) | faster cold start; staleness risk | time-to-first-tool-call |
| 4 | MCP connection pooling | `mcp/pool.ts` | one client per server per location | fewer processes for many sessions | worker/child process count |
| 5 | Cold-start retry ladder | `nextColdStartRetry` | none | fewer failed starts, slower failure signal | start success rate under flaky server |
| 6 | Precomputed compaction | `PRECOMPUTE_LEAD 60k`, `CACHE_LIFETIME 5m` | synchronous summarise | shorter stalls at threshold; +RAM | p99 turn latency at 80 % context |
| 7 | Graded transcript shedding | `TRANSCRIPT_LEVELS` | single summarise | less repeated summarisation | tokens re-summarised per session |
| 8 | Subagent depth cap | `experimental.subagent_depth` (default 1) | unbounded nesting | bounds runaway fan-out | child session count per engagement |

**Argus-specific duplication found (highest-value, lowest-risk fix):** Argus maintains *two*
lifecycle supervisors for the same Python worker — `src/argus/bridge/supervisor.ts` (exponential
backoff, degraded mode) and the engine's own MCP reconnect/backoff (`nextRetry`), which v2 formalises
and v1 approximates. Whichever strategy is chosen, one of the two should own the policy. **[VERIFIED]**

**Where Argus's cost actually sits:** 10,188 Python files, browser automation and the assessment
pipeline — not the TypeScript engine's idle footprint. Engine-level efficiency work (items 1–5) is
therefore unlikely to move end-to-end assessment cost materially. **[INFERRED]**

---

## 7. Migration complexity

### 7.1 Measured coupling (the honest number)

| Metric | Value | Method |
|---|---|---|
| Argus TS modules | 184 files (`src/argus/**`) | `find` |
| Import lines | 659 | `grep -c '^import .* from'` |
| — relative (internal to Argus) | 507 | pathspec classification |
| — external packages | 203 | ditto |
| — engine internals `@/…` | **7** | ditto |
| — own modules via `@/argus/…` | 3 | ditto (not engine coupling) |
| — workspace packages `@opencode-ai/*` | **4** | ditto |
| **Compile-blocking for v2** | **3 files** | `planner/llm-service.ts`, `planner/model-registry.ts`, `agents/security-roles.ts` |

The 7 engine-internal `@/` imports are concentrated in exactly two files: `planner/model-registry.ts`
(Installation, InstanceStore, InstanceRef, Provider, Auth, LLMNative — six) and
`agents/security-roles.ts` (generated tool specs — one). The other three `@/` imports resolve to
`@/argus/…`, i.e. Argus's own modules, and carry no migration cost. Everything else Argus wrote is
self-contained. **[VERIFIED]**

### 7.2 Scale of the target

| Area | v2.5.1 files | v2.5.1 code |
|---|---|---|
| `packages/core` | 621 | 4,877 KB |
| `packages/ai` | 295 | 1,492 KB |
| `packages/app` | 1,007 | 15,594 KB |
| `packages/tui` + `session-ui` | 575 | 4,583 KB |
| `packages/cli` | 230 | — |
| `packages/cli-rs` (preview only) | 628 | 1,474 KB |

(excluding `*.test.*` and test directories) **[VERIFIED]**

### 7.3 Complexity drivers

1. **Provider layer replacement** — v1's AI-SDK wrappers have no v2 analogue; `@opencode/ai` is a new
   API. Argus's planner is the only consumer, which caps the work but makes it unavoidable. **[VERIFIED]**
2. **TUI model change** — 26 Argus TUI files against `@opencode/tui` + `@opencode/session-ui`, which
   are different packages with a different component contract. **[VERIFIED]**
3. **Database ownership** — v2 owns a `database/` with its own migrations; Argus owns
   `src/argus/engagement/{schema.sql.ts,migrations}` via `bun:sqlite`+drizzle. Two migration systems
   in one process is workable but must be sequenced. **[VERIFIED]**
4. **MCP lifecycle collision** — see §5.2: pooling vs. one-engagement-per-worker. **[VERIFIED]**
5. **Lost history** — no merge base exists (squashed import), so no upstream diff can be applied; all
   adoption is manual. **[VERIFIED]**

### 7.4 Effort bands

Estimates, explicitly **not** measured, based on the coupling above (1 engineer):

| Strategy | Effort | Confidence |
|---|---|---|
| A — retain + selective backport | 1–2 person-weeks (backport set) | medium |
| B — incremental v2 components | 6–10 person-weeks | medium |
| C — full v2 migration | 26–40 person-weeks | low |
| D — extension-based | 14–24 person-weeks (after B) | low |

---

## 8. Four-strategy comparison

### Strategy A — Retain 1.x + selective backport

- **Benefits:** zero migration risk; security engine untouched; all 184 Argus TS modules and the
  Python worker tree keep working; benchmarkable immediately.
- **Complexity:** low. **Regression risk:** minimal. **Performance potential:** low (no new
  mechanisms unless hand-ported). **Security:** unchanged. **Maintenance:** **poor** — upstream
  deleted `packages/opencode` on 2026-07-21 (`44b6938b…`), so no upstream fixes arrive; provider churn
  is manual forever. **Compatibility:** frozen at `1.15.13`-era provider surface.
- **Effort:** 1–2 pw.

### Strategy B — Incremental v2 integration (selected components, keep security engine)

- **Benefits:** captures the mechanisms with the best evidence-to-risk ratio — durable job/recovery
  semantics (§3A), MCP resilience + saved listings + single supervisor (§3D, §6), subagent depth cap,
  graded compaction — without moving the engine or the security engine.
- **Complexity:** medium (6–10 pw): port `job` table + recovery into Argus's existing drizzle
  surface, adopt saved-listing caching inside Argus's own MCP client, cap subagent depth, unify the
  two supervisors.
- **Regression risk:** medium-low; each item is independently revertible.
- **Performance potential:** modest, measurable at §12 gates.
- **Security:** **preserved** — no policy code moves. Requires the MCP pooling decision (§5.2) to be
  answered *before* any pooling is enabled.
- **Maintenance:** medium; still on an unmaintained line but with the most valuable behaviours
  re-homed into Argus-owned code (which survives a later migration).
- **Compatibility:** no engine API churn; Argus keeps `@opencode-ai/*` imports.
- **Effort:** 6–10 pw.

### Strategy C — Full v2 migration

- **Benefits:** all §3 capabilities at once; current upstream security fixes; correct architecture
  long-term.
- **Complexity:** high (26–40 pw): planner/provider rewrite, TUI rewrite (26 files), CLI rework (27
  commands), evidence-store re-point, MCP lifecycle reconciliation, security-gate port + re-verify.
- **Regression risk:** **highest** — gates that silently stop firing; 445 commits of Argus work must
  be revalidated against a moved baseline.
- **Performance potential:** real but unproven for Argus (§6).
- **Security:** risky *as a single step* (§5.3).
- **Maintenance:** best after completion. **Compatibility:** total break of `@opencode-ai/*`.
- **Effort:** 26–40 pw.

### Strategy D — Extension-based architecture (Argus as extensions on current v2)

- **Benefits:** smallest Argus-owned surface (delete the 778-file fork); upstream updates become
  routine; v2 plugin API is real (`@opencode/plugin`: 6 hook domains, 3 hosts, packaged builtins).
- **Complexity:** high but incremental (14–24 pw).
- **Regression risk:** medium-high — depends on the plugin API's stability across v2 minors; host is
  in-process, so §5.2 risks apply.
- **Performance potential:** inherits upstream. **Security:** policy stays in Argus services (survives),
  but capability surface drifts with the plugin API.
- **Maintenance:** **best** (no fork to carry).
- **Compatibility:** Argus becomes a plugin consumer; CLI/TUI surface must be re-provided.
- **Effort:** 14–24 pw.

### What must stay in Argus core under both B and D

Engagement policy, scope validation, egress policy, AEE gates, budget/rate accounting, evidence
persistence and report generation. None of these depend on the engine, and none may become a plugin
hook (§5.2). **[VERIFIED]**

---

## 9. Migration decision matrix

Scores 1–5 (5 best). Weights reflect the brief's constraints: security authority preservation and
benchmark readiness dominate.

| Criterion | Weight | A | B | C | D |
|---|---|---|---|---|---|
| Agent orchestration | 0.10 | 2 | 3 | 5 | 4 |
| Memory / context efficiency | 0.10 | 2 | 3 | 5 | 4 |
| Runtime performance | 0.05 | 2 | 3 | 4 | 4 |
| MCP reliability | 0.05 | 2 | 4 | 5 | 4 |
| **Security boundary preservation** | **0.20** | **5** | **5** | **2** | **3** |
| Provider compatibility | 0.05 | 2 | 3 | 5 | 4 |
| Development complexity | 0.15 | 5 | 3 | 1 | 2 |
| Maintainability | 0.15 | 2 | 4 | 4 | 5 |
| Benchmark readiness | 0.15 | 5 | 4 | 2 | 3 |
| **Weighted total** | 1.00 | **3.50** | **3.75** | **3.15** | **3.50** |

Scoring rationale (abbreviated; each verdict traces to §3–§7):

- **A** wins on security/complexity/readiness and loses everything on maintainability: it is the only
  strategy with no new exposure *and* the only one that cannot receive upstream fixes.
- **B** scores 5 on security because no policy code moves, and 4 on maintainability because the
  mechanisms it adopts become Argus-owned code that survives a future migration.
- **C** is the only strategy scoring 1 on development complexity and 2 on security: it moves the
  security engine and the MCP lifecycle in one step, and 445 Argus commits must be revalidated.
- **D** ties A: best maintainability, worst-of-the-three non-A security (in-process host + API drift).

**Critical blockers (must be resolved before B/C/D proceed past prototyping):**

1. MCP pooling vs. one-worker-per-engagement (§5.2) — **blocking for any adoption of v2 MCP**.
2. Reconnect/retry semantics after a gated approval (§5.2) — **[UNRESOLVED]**.
3. Plugin permission mutability (§5.2) — Argus policy must never be expressed as a hook.
4. Planner/provider rewrite scope — 3 files, but they are the LLM path for every Argus plan.
5. No merge base: every adoption is manual (§7.3).

---

## 10. Recommended strategy

**Recommendation: Strategy B — incremental v2 integration of specific, independently revertible
mechanisms, with the security engine and the 1.x engine retained. Migration to v2 (C) is a NO-GO.
Strategy D is the correct long-term destination, gated behind the benchmark criteria in §12.**

Why B and not A: A's security and readiness scores are ideal, but it leaves Argus on a line that
upstream deleted on 2026-07-21 (`44b6938b`, "removed packages/opencode"), with manual provider upkeep
forever. B keeps every security property A has (no policy code moves) while re-homing the four
mechanisms whose value is best evidenced and whose blast radius is smallest.

Why B and not C or D now: C's security score of 2 reflects a single-step move of both the engine and
the MCP lifecycle, with no merge base and 445 Argus commits to revalidate. D is the better end state
but depends on a plugin API that is still moving across v2 minors, and on the same unanswered MCP
pooling question.

### 10.1 The adoption set for B (ranked by evidence-to-risk)

| Rank | Mechanism | Why now | Blocking question |
|---|---|---|---|
| 1 | **Single supervisor for the Python worker** | Removes a verified duplication (`bridge/supervisor.ts` vs engine MCP backoff) with no new dependency | none |
| 2 | **Saved MCP tool listings with TTL + explicit re-validation** | Directly reduces per-start `listTools` cost (`mcp/index.ts:129,190`) | stale-tool correctness must be enforced at call time |
| 3 | **Durable job/recovery semantics for assessment jobs** | Argus runs multi-hour engagements; v1's job state is an in-memory `Map` | none — implement in Argus's own store, not the engine's |
| 4 | **Subagent depth cap** | Prevents runaway fan-out in assessment trees | none |
| 5 | **Graded transcript shedding + media token estimates** | Bounds context overruns from evidence attachments | none |
| — | **MCP connection pooling** | Best-in-class upstream, but crosses engagement boundaries | **deferred pending §5.2 item 1** |

### 10.2 Explicitly rejected for now

- Adopting `@opencode/ai` / provider rewrite (belongs to C or D).
- Any plugin-hosted implementation of security policy (§5.2).
- MCP pooling before the engagement-isolation question is answered.
- Adopting `process-daemon` (Rust) as a dependency — new IPC surface, no measured Argus benefit.

---

## 11. Suggested implementation sequence

Sequenced so every step is independently releasable and revertible, and none touches the security
path.

1. **Freeze the baseline (0 effort).** The provenance pin from `docs/provenance/opencode.md` is the
   reference commit for all measurements. Record benchmark baselines before any change (§12).
2. **Supervisor unification (1–2 pw).** One owner for worker restart/backoff; delete the duplicate;
   add a regression test that degraded mode still engages and recovers.
3. **MCP listing cache (1–2 pw).** Cache `listTools` results with a TTL keyed by server+credential;
   re-validate a tool's existence before `tools/call`; add stale-listing tests.
4. **Durable job journal in Argus's own store (2–3 pw).** Persist assessment job state + recovery
   descriptors; resume on startup; assert idempotency of resumed steps (no double-execution of a
   gated action).
5. **Subagent depth cap + context guards (1 pw).** Config-driven depth limit; media token estimates
   before attach; graded shedding thresholds.
6. **Benchmark gate (§12).** Only if gates pass, escalate to a D feasibility spike: package Argus's
   highest-churn surfaces (TUI/CLI) against `@opencode/plugin` on a throwaway checkout — no merge into
   `master`, no engine replacement.
7. **Re-run this study** against whatever v2 minor is current when the spike starts; the plugin API
   and `packages/ai` both moved inside one release cycle (v2.5.0 → v2.5.1).

Steps 2–5 are engine-local and survive any later migration, which is why they are first.

---

## 12. Benchmark acceptance criteria

**Nothing below has been run.** These are the gates Argus must pass before any further migration
decision is taken. They are written to be falsifiable and to forbid the failure mode of adopting
upstream machinery for its own sake.

### 12.1 Measurement preconditions

- Same hardware, same model endpoints, same engagement fixture set; 5 runs per case, report median
  and p95.
- Baseline = `master` @ `57346390` plus the provenance pin; candidate = branch with steps 2–5.
- Two engagement classes: (a) short single-target assessment, (b) multi-hour multi-target engagement
  with ≥ 3 background subagents.

### 12.2 Gates (all must hold for a *benefit* claim)

| # | Metric | Gate | Rationale |
|---|---|---|---|
| G1 | Worker/child process count during 8 concurrent sessions | candidate ≤ baseline | A backport must not multiply processes |
| G2 | Time from CLI start to first tool call (warm cache) | candidate ≤ baseline | Saved listings must not regress cold path |
| G3 | Time to first tool call (cold, no cache) | candidate ≤ baseline + 10 % | Caching cost must be bounded |
| G4 | p95 turn latency at 80 % context | candidate ≤ baseline | Graded shedding must not add stalls |
| G5 | Peak RSS, class (b) engagement | candidate ≤ baseline + 5 % | Precomputed summaries cost memory; the budget is explicit |
| G6 | Restart recovery: jobs resumed after `SIGTERM` | ≥ baseline, and zero duplicated gated executions | Correctness, not speed |
| G7 | Subagent depth observed under adversarial plan | ≤ configured limit, always | Bounds fan-out |
| G8 | **Security invariant suite** (scope, egress, budget, approval) | **100 % pass, no test modified** | Non-negotiable; any edit to a security test invalidates the result |
| G9 | Audit evidence completeness for a resumed engagement | identical record count to uninterrupted run | Recovery must not lose evidence |
| G10 | Stale-MCP-tool behaviour | a removed tool returns a clean error, never a silent success | Guards the TTL risk |

### 12.3 Interpretation rules

- G8 failing, or any change to a security test to make it pass, is an automatic stop and a rollback.
- Improvement on G1–G5 without G8–G10 passing is **not** a benefit.
- Reaching all gates justifies a **D feasibility spike**, not a migration commitment.
- No gate may be satisfied by disabling an Argus policy feature.

---

## GO / NO-GO

| Decision | Verdict |
|---|---|
| **Migrate Argus to OpenCode v2 (Strategy C)** | **NO-GO.** Single-step replacement of the engine *and* the MCP lifecycle, no merge base, 445 commits to revalidate, and a security boundary that fails silently if mis-ported. |
| **Adopt the incremental backport set (Strategy B)** | **GO** — steps 2–5 of §11, each independently revertible, none touching the Python security engine. |
| **MCP connection pooling** | **NO-GO until** the engagement-isolation question (§5.2) is answered. |
| **Extension-based re-architecture (Strategy D)** | **NOT YET** — correct destination; blocked on §12 gates and on the v2 plugin API stabilising. |
| **Keep carrying the 778-file fork unchanged indefinitely (Strategy A alone)** | **NO-GO** — upstream deleted the package; the longer this runs, the wider the eventual gap. |

**Bottom line:** retain the 1.x foundation and the Python security authority, adopt four verified
upstream mechanisms inside Argus's own code, and decide between full migration (C) and extension
architecture (D) only after the §12 gates have been measured.

---

## Appendix A — Unresolved questions

1. **[UNRESOLVED]** The exact imported v1 upstream SHA (provenance §12) — affects nothing in this
   study's conclusions, which are attributed to files present in this repository.
2. **[UNRESOLVED]** Whether v2's MCP reconnect/retry can re-execute an action after a gated approval
   (§5.2). Must be answered before pooling or resilience adoption.
3. **[UNRESOLVED]** Whether one Python worker can safely serve multiple engagements. Argus currently
   constructs `EngagementState(self.engagement_id)` per worker; v2 pooling would change that
   assumption.
4. **[UNRESOLVED]** No v2 analogue of the 58-line `opencode-runtime.ts` façade was identified
   (`IProviderManager`, `ISessionStore`, `IRuntimeEvents`, `ICommandRegistry`, `IConfigManager`,
   `IFeatureFlags`). If none exists, Strategy D's "keep Argus as services" design needs a new
   boundary definition.
5. **[UNRESOLVED]** What `packages/data` (126 files) and `packages/session-ui` ownership means for a
   host that embeds Argus's dashboard alongside the TUI.
6. **[UNRESOLVED]** v2 `cli-rs` (Rust, preview only) may eventually replace the TS CLI; no decision
   should be made against a prerelease line.

## Appendix B — Evidence index (files read for this study)

**v2.5.1 (`d98c6c18…`) — upstream**
`packages/core/src/agent.ts` · `session/{subagent-job,subagent-depth,subagent-completion,background,run-coordinator}.ts` ·
`session/{compaction,compaction-background,compaction-subagents,context,context-usage}.ts` ·
`util/token.ts` · `job.ts` · `job/{recovery,sql,list}.ts` · `mcp/{pool,resilience,lifecycle,connection,client}.ts` ·
`plugin/{hooks,supervisor}.ts` · `permission.ts` · `packages/ai/package.json` · `packages/ai/src/provider.ts` ·
`packages/plugin/src/permission.ts` · `packages/plugin/src/promise/permission.ts` · `packages/plugin/package.json`

**v1 (this repository)**
`Argus-Tui/packages/opencode/src/{tool/task.ts,background/job.ts,session/compaction.ts,mcp/index.ts,plugin/index.ts}` ·
`Argus-Tui/packages/plugin/src/index.ts` · `Argus-Tui/packages/core/src/pty.ts` ·
`Argus-Tui/packages/opencode/src/{opencode-runtime.ts,argus/**}` (184 files scanned) ·
`argus-workers/{runtime/engagement_policy.py,runtime/engagement_state.py,tools/scope_validator.py,tools/egress_policy.py,aee/manager.py,tools/mcp_bridge.py,orchestrator_pkg/orchestrator.py}`

**Method notes:** v2 sources pinned by SHA via `raw.githubusercontent.com`; v2 tree enumerated via the
Git trees API (`truncated: false`); comparisons by Git blob SHA-1 for provenance and by direct source
inspection for architecture. No build, test, dependency install or benchmark was executed.

**Deliverable map to the brief:** §1 → item 1 · §2 → item 2 · §3 → item 3 · §4 → item 4 · §5 → item 5 ·
§6 → item 6 · §7 → item 7 · §8 → item 8 · §9 (decision matrix, requested in §6 of the brief) ·
§10 → item 9 · §11 → item 10 · §12 → item 11 · GO/NO-GO → closing requirement.
