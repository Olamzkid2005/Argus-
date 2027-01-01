# Argus Phase 3.0 — Pre-Implementation Baseline Measurements

- **Target commit:** `573463907ab624c003ddea20b55201343f6522f9`
- **Date:** 2026-12-10/11 (session context)
- **Mode:** measurement only. No application code, dependency, test or policy change; no commits or
  pushes; no merges/rebases/cherry-picks; no v2 integration; no global OpenCode installs touched.
- **Labels:** **[MEASURED]** · **[DERIVED]** (arithmetic over measured components) · **[STRUCTURAL]**
  (read from source, not timed) · **[BLOCKED]** (cannot be measured without prohibited provider calls)
- **Raw artifacts:** `docs/reports/artifacts/baseline-57346390/`

---

## 1. Exact benchmark commit

| Check | Result |
|---|---|
| Repository root | `/Users/mac/Documents/Argus-` |
| Target commit exists | yes — `573463907ab624c003ddea20b55201343f6522f9`, "Merge pull request #84 …", 2026-12-10 |
| `master` | `573463907ab624c003ddea20b55201343f6522f9` |
| `origin/master` | `573463907ab624c003ddea20b55201343f6522f9` (**not advanced**) |
| Checked-out branch | `docs/opencode-provenance-pin` @ `2c0f9736` (Phase 1 doc commit only) |
| Difference vs target | **only** `docs/provenance/opencode.md` (+253 lines). `git diff --name-only <target> HEAD | grep -v '^docs/'` → **empty**; diff of `Argus-Tui/**`, `argus-workers/**`, `argus-platform/**`, `contracts/**` → **0 files** |
| Working tree | clean except pre-existing untracked `docs/audit/`, `docs/reports/` (not disturbed) |
| Existing worktrees / branches | untouched (29 worktrees, none modified) |

**Consequence:** the measured code is byte-identical to `57346390`; no detached worktree was needed
because no code path differs. This is verified, not assumed. **[MEASURED]**

---

## 2. Environment metadata

| Item | Value |
|---|---|
| OS | macOS 15.8.3 (build 24H241), `x86_64`, kernel 24.6.0 |
| CPU | Intel Core i7-4770HQ @ 2.20 GHz — 4 physical / 8 logical |
| Memory | 16 GB (17,179,869,184 B) |
| Bun | 1.3.14 |
| Node.js | v24.22.3 |
| Python | 3.13.13 (system and `argus-workers/.venv` both 3.13.13) |
| pytest | 9.2.0 |
| git | 2.39.5 (Apple Git-154) |
| `@opentui/core` | 0.3.1 |
| `effect` | 4.0.0-beta.74 |
| `drizzle-orm` | 1.0.0-rc.2 |
| `ai` (vercel) | 6.0.168 |
| `zod` | 4.1.8 |
| Worker dependencies | 30 pinned entries in `argus-workers/requirements.txt`; 3 requirements files |
| Provider / model | **not exercised.** `LLM_MODEL`/`LLM_API_KEY` are present in `.env`; no provider call was made (values not read, not recorded) |
| MCP worker | `argus-workers/mcp_server.py`, newline-delimited JSON-RPC 2.0 (`mcp_transport.py`), methods `ping` / `list_tools` / `call_tool` + AEE and agent handlers |

### 2.1 Initial system conditions — and a contamination event

The first measurement window opened with **load average 11.5 on 8 logical cores**. Cause, identified
read-only and **not** mine to terminate:

| PID | Observation |
|---|---|
| 25284 | `bun test --timeout 30000 test/argus/e2e/launcher.test.ts` in `.worktrees/tui-interactive-config` |
| 25361 | its TUI child, ~198 % CPU, 1.84 GB RSS |
| — | a live `nuclei` scan process spawned by that run |
| 67229 | VS Code renderer ~100 % CPU (unrelated desktop load) |
| 71471 | `PerfPowerServices` ~129 % CPU (system) |

Per explicit instruction the run continued and the interference is reported: **every figure below is
labelled with the load average measured during that run.** Two series were captured — `LOADED`
(load 8.7–12.0) and `CLEAN` (load 2.9–6.2, after the other session's test finished). The clean series
is authoritative for timing; the loaded series is retained to show sensitivity. The machine never
reached an idle state (>= 1.0) during this session.

No unauthorised external assessment was launched by this task; the `nuclei` process observed was
started by the other session's e2e test.

### 2.2 Pre-existing environment defect (recorded, not fixed)

Worker preflight on every start: **8 ok / 1 warning / 1 error** — `SETTINGS_ENCRYPTION_KEY` is unset,
so an ephemeral Fernet key is generated, meaning "stored API keys become UNREADABLE after process
restart"; `AUTH_CHECKPOINT_KEY` warning implies auth checkpoints are stored unencrypted. This affects
G6/G9 semantics (a restarted process may not decrypt stored credentials) and is **pre-existing**.

---

## 3. G1–G10 results

Method per §12 of `docs/reports/opencode-v1-v2-architecture-comparison.md`; gates and acceptance
criteria are unchanged and not substituted.

| # | Gate | Baseline value | Status | Note |
|---|---|---|---|---|
| G1 | Worker/child process count @ 8 concurrent sessions | 8 workers → **8 OS processes**, 0 persistent children, **492 MB** total; 1 worker → 1 process / 61 MB | **PARTIAL** | Process model measured directly (8 concurrent workers). The 8-*engine-session* variant needs a provider → **[BLOCKED]** |
| G2 | CLI start → first tool call (warm cache) | **no cache exists at baseline**; every start pays a full listing: **0.563 s median / 0.694 s p95** (first `list_tools`, n=5) | **PARTIAL** | Cache dimension is vacuous at baseline (there is nothing to be warm). End-to-end needs a provider |
| G3 | First tool call, cold | **0.563 s median / 0.694 s p95** per start, every start cold (no `list_tools` cache in `mcp-client.ts`; single call site at line 882) | **PARTIAL** | Same figure as G2 by construction — baseline has one path, not two |
| G4 | p95 turn latency @ 80 % context | — | **[BLOCKED]** | Requires LLM turns to reach 80 % context. No substitute metric invented |
| G5 | Peak RSS, class (b) engagement | **worker RSS 61.33 MB median** (sd 0.72, min 61.16, max 62.86, n=5); 8 workers 492 MB, linear (no sharing) | **PARTIAL** | Worker component measured and load-insensitive. Class-(b) engagement peak needs provider+subagents → **[BLOCKED]** |
| G6 | Restart recovery of jobs after `SIGTERM` | **0 durable jobs exist**: `background/job.ts` holds `SynchronizedRef<Map>`; **0** `job` tables; 0 DB writes. `SIGTERM` → exit **8.68 ms median** (sd 3.8, max 16.9), exit code −15, **0 orphans** across all runs | **N/A-at-baseline** | Baseline resumes 0 jobs, so "≥ baseline" is trivially satisfiable — the real gate binds on the candidate. Guard: candidate must resume ≥ 1 job with **0 duplicated gated executions** |
| G7 | Subagent depth under adversarial plan | **no depth limit exists** (`tool/task.ts`: 0 occurrences of `depth`/`subagent_depth`; only `OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS` gates background mode) | **BLOCKED** (runtime) / **[STRUCTURAL]** | Baseline is *unbounded*; observation needs an adversarial plan run (provider) |
| G8 | Security invariant suite | **291 passed, 0 failed, 3 warnings, 21.36 s** — no test added, edited, skipped or weakened | **PASS** | `docs/reports/artifacts/baseline-57346390/g8-security.txt` |
| G9 | Audit evidence completeness on resume | — | **[BLOCKED]** | Needs an engagement run. Schema inventory shows 11 Argus tables incl. `audit_log`, `tool_execution_log`, `evidence_packages`, `engagement_checkpoints` **[STRUCTURAL]** |
| G10 | Stale/unknown MCP tool behaviour | unknown tool → `{isError: true, "Unknown tool: argus_nonexistent_tool_probe"}` in **0.63 ms median**; 5/5 runs, never a silent success | **PASS** | Guard for the cached-listing risk: the baseline already fails closed |

**Interpretation rule applied (§12.3):** G8 passing is necessary but not sufficient; G1–G5 being
*available* is not a benefit claim. Two gates are **PASS** (G8, G10), five are **PARTIAL** with the
measurable half complete, three are **BLOCKED** for a stated reason (G4, G7-runtime, G9).

---

## 4. Raw measurements

All raw outputs live in `docs/reports/artifacts/baseline-57346390/`:

| File | Contents |
|---|---|
| `mcp-single-clean.jsonl` | 5 clean single-worker runs (authoritative timing) |
| `mcp-single.jsonl` | 5 loaded runs (sensitivity comparison) |
| `mcp-concurrency-clean.jsonl` / `mcp-concurrency.jsonl` | 1/4/8-worker runs, both conditions |
| `clean-load.log` / `load.log` | load average at each run |
| `cli-start.txt`, `cli-start.err` | CLI cold/warm start timings, banner |
| `g8-security.txt` | full pytest output for the security suite |
| `/tmp/bench/*.stderr.log` | per-worker stderr (preflight, warnings) |

Harness: `/tmp/mcp_bench.py` — an **external** client of the worker's own JSON-RPC transport. It
writes nothing into the repository and imports no Argus code.

### 4.1 Worker lifecycle (per start, n=5, clean)

| Metric | median | mean | p95 | min | max | sd |
|---|---|---|---|---|---|---|
| spawn → first `ping` reply (s) | 1.082 | 1.091 | 1.115 | 1.069 | 1.115 | 0.020 |
| `list_tools` 1st (s) | 0.563 | 0.568 | 0.694 | 0.487 | 0.694 | 0.078 |
| `list_tools` 2nd (s) | 0.329 | 0.323 | 0.406 | 0.243 | 0.406 | 0.059 |
| `list_tools` 3rd (s) | 0.173 | 0.211 | 0.374 | 0.115 | 0.374 | 0.110 |
| RSS after listing (MB) | 61.332 | 61.602 | 62.859 | 61.156 | 62.859 | 0.715 |
| `SIGTERM` → exit (ms) | 8.680 | 10.168 | 16.935 | 8.179 | 16.935 | 3.791 |
| unknown-tool call (ms) | 0.631 | 0.790 | 1.383 | 0.523 | 1.383 | 0.345 |

Tool count is **96** in the current registry (**93** in the archived baseline artifacts;
15/15 listings identical) — listing is deterministic.

### 4.2 Load sensitivity (same harness, load 8.7–12.0)

| Metric | clean median | loaded median | delta |
|---|---|---|---|
| spawn → ready (s) | 1.082 | 1.413 | +31 % |
| `list_tools` 1st (s) | 0.563 | 0.556 | −1 % |
| RSS (MB) | 61.33 | 61.50 | +0.3 % |
| `SIGTERM` exit (ms) | 8.68 | 8.99 | +4 % |

**Reading:** RSS and listing cost are load-insensitive (good — they are usable as gate values);
spawn-to-ready is load-sensitive and must only be compared like-for-like.

### 4.3 Concurrency (G1 proxy)

| Workers | wall to all-ready (s) | total RSS (MB) | per-worker median (MB) | transient children (max observed) |
|---|---|---|---|---|
| 1 | 1.41 | 61 | 61.2 | 0 |
| 4 | 1.84 | 247 | 61.7 | 2 |
| 8 | 4.14 | 492 | 61.5 | 2 (6 under heavy load) |

Memory scales **linearly** (≈ 61.5 MB/worker, no sharing). No orphaned `mcp_server.py` remained after
any run.

### 4.4 CLI start (G2/G3 component)

| Run | wall | load during | note |
|---|---|---|---|
| 1 | 5.332 s | 9.81 | cold (first module load) |
| 2 | 3.845 s | 10.31 | warm |
| 3 | 3.904 s | 10.20 | warm |

**All three ran at load ≈ 10**, so these are indicative only; the warm figure (≈ 3.9 s) must be
re-measured on a quiet machine before being used as a gate value.

**[DERIVED]** CLI-start-to-first-tool availability at baseline ≈ 3.90 (CLI warm) + 1.08 (worker
spawn) + 0.56 (first listing) ≈ **5.54 s**, excluding any LLM time. Derived, not measured end-to-end.

---

## 5. Performance statistics

- Sample sizes: n=5 per condition for single-worker timing; n=1 per concurrency level (1/4/8), so
  concurrency figures are **single observations**, not distributions.
- Variance: clean spawn-to-ready sd 0.020 s (2 %), RSS sd 0.72 MB (1.2 %), `SIGTERM` sd 3.8 ms.
  Listing cost is the noisiest metric (sd 0.078 s on the 1st call) because it is CPU-bound work on a
  machine that was never idle.
- p95 on n=5 is the 5th value and therefore equals the maximum; it is reported for completeness and
  should not be over-read.

---

## 6. Security gate results

**G8 — PASS.** Command (unchanged tests, unmodified):

```
argus-workers/.venv/bin/python -m pytest \
  tests/test_scope_fail_closed.py tests/test_engagement_policy.py tests/test_egress_policy.py \
  tests/test_resume_scope_authorization.py tests/test_engagement_budget.py \
  tests/test_scope_validator.py tests/test_scope.py tests/test_orchestrator_scope.py \
  tests/test_zword_source_authorization.py tests/test_engagement_closeout.py \
  tests/test_spec_cross_engagement.py -q
```

Result: **291 passed, 3 warnings in 21.36 s**, 0 failures, 0 skipped, 0 xfail. No file under `tests/`
was opened for writing; `git status` shows no test change (see §9).

Coverage of the four policy areas required by G8, as evidenced by the passing files: scope
(`test_scope_fail_closed`, `test_scope`, `test_scope_validator`), engagement policy
(`test_engagement_policy`, `test_spec_cross_engagement`), egress (`test_egress_policy`), approval/budget
(`test_engagement_budget`, `test_resume_scope_authorization`), plus closeout and ZWORD source
authorisation.

No gate failed. No code or test was modified to manufacture a pass.

---

## 7. The five proposed improvements — current baseline

| # | Improvement | Baseline today | Numbers the candidate must beat | Measurable? |
|---|---|---|---|---|
| 1 | **Single worker supervisor** | Two independent lifecycle mechanisms exist: `bridge/supervisor.ts` (132 lines, backoff `base × 2^(n−1)`, degraded mode) and the engine's MCP reconnect logic; worker `SIGTERM` exit 8.68 ms; no orphans observed | Must not increase restart time, process count (8 for 8 workers) or RSS (61.3 MB/worker) | **Yes** (fully) |
| 2 | **MCP listing cache** | **No cache.** Every start executes exactly one full `list_tools` (single call site, line 882): 0.563 s median. Repeat listings within one process are cheaper (0.329 s, 0.173 s) but still full re-listings. 93 tools, deterministic | Warm start must be ≤ 0.563 s; cold must be ≤ 0.619 s (baseline + 10 %, per G3) | **Yes** (component level) |
| 3 | **Durable job journal** | **No persistence at all**: in-memory `SynchronizedRef<Map>`, 0 `job` tables in the 11-table Argus schema, 0 DB writes from `background/job.ts`. Background subagents additionally require `OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true` | Must reach ≥ 1 resumed job after `SIGTERM` with **0 duplicated gated executions**, and must not regress `SIGTERM` exit (8.68 ms) or add orphan processes | **Partially** (structural + shutdown measured; resume needs provider) |
| 4 | **Subagent depth cap** | **Unbounded** — 0 depth logic in `tool/task.ts`; no `subagent_depth` config key | Observed depth ≤ configured limit in every run; child process count must not exceed the 8-worker baseline | **Structurally yes; runtime BLOCKED** |
| 5 | **Graded context shedding** | Single-stage compaction only: one `session/compaction.ts` (639 lines), preserve window 2 000–8 000 tokens; **no** `context-usage` module, **no** token accounting, no graded levels | Must not increase p95 turn latency at 80 % context (G4) or peak RSS (G5); must not reduce evidence retention (G9) | **BLOCKED** (needs LLM turns) |

Missing metrics, stated plainly: **G4, G5-class-(b), G6-resume, G7-runtime and G9 cannot be measured
without provider calls**, which this task forbids. Any future candidate claim on those five must
produce the numbers itself, under the same harness, on a quiet machine.

---

## 8. Reproducibility instructions

```bash
# 0. confirm the code under test is the target commit
git rev-parse HEAD && git rev-parse master
git diff --name-only 573463907ab624c003ddea20b55201343f6522f9 HEAD | grep -v '^docs/' || echo "code identical"

# 1. record conditions FIRST (load average determines validity)
uptime; ps -Ao pid,pcpu,rss,args -r | head -5

# 2. worker measurements (external harness; no repo imports, no writes into the repo)
python3 /tmp/mcp_bench.py single run1     # spawn->ready, list_tools x3, RSS, SIGTERM, unknown tool
python3 /tmp/mcp_bench.py conc 8          # process count / total RSS / wall-to-ready

# 3. G8 security suite (must be unmodified)
cd argus-workers && .venv/bin/python -m pytest \
  tests/test_scope_fail_closed.py tests/test_engagement_policy.py tests/test_egress_policy.py \
  tests/test_resume_scope_authorization.py tests/test_engagement_budget.py \
  tests/test_scope_validator.py tests/test_scope.py tests/test_orchestrator_scope.py \
  tests/test_zword_source_authorization.py tests/test_engagement_closeout.py \
  tests/test_spec_cross_engagement.py -q
```

`mcp_bench.py` is a 150-line client of the worker's documented transport (`ping`, `list_tools`,
`call_tool`); it starts the worker exactly as `mcp-client.ts` does
(`.venv/bin/python mcp_server.py`, cwd `argus-workers`, stdio pipes).

---

## 9. Known measurement limitations

1. **The machine was never idle.** Clean window = load 2.9–6.2; the CLI figures were taken at load
   ≈ 10. Ambient contributors (`PerfPowerServices` ≈ 129 % CPU, VS Code ≈ 100 %) persisted throughout.
   Absolute latencies are therefore *upper bounds* for this hardware.
2. **Concurrency is n=1 per level** (1/4/8 workers) — no distribution; treat as point observations.
3. **n=5** for single-worker timing; p95 collapses to the maximum.
4. **Five gates are BLOCKED**, not failed: G4, G5 class-(b), G6 resume, G7 runtime, G9. No substitute
   metric was invented for them.
5. **G1 and G2/G3 are measured at component level**, not end-to-end session level: "8 concurrent
   sessions" is represented by 8 concurrent workers, and "first tool call" by worker-ready + listing.
6. **A competing session's e2e test and a live `nuclei` scan ran during part of this baseline**
   (§2.1). They were not terminated by this task. Any later candidate measurement must confirm the
   same absence, or its comparison is invalid.
7. **Pre-existing environment defect** (`SETTINGS_ENCRYPTION_KEY` unset ⇒ ephemeral key) makes
   restart-time credential decryption unreliable; this can independently affect G6/G9 outcomes and is
   not caused by any proposed change.
8. Time figures exclude any provider/LLM latency by construction.

Verified non-interference: `git status` shows only pre-existing untracked `docs/` paths; no tracked
file, dependency, test or policy was modified; nothing was committed or pushed.

---

## 10. Go / No-Go for the first implementation

**GO for improvement #1 (single worker supervisor) — with conditions. GO for #2 (MCP listing cache)
at component level. HOLD #3–#5.**

| Improvement | Verdict | Rationale |
|---|---|---|
| 1 — supervisor unification | **GO** | Baseline is fully measured (8.68 ms shutdown, 8 processes @ 8 workers, 61.3 MB/worker, zero orphans). Candidate can be judged on numbers that already exist |
| 2 — MCP listing cache | **GO (component)** | Baseline listing cost is stable and load-insensitive (0.563 s median / 0.694 s p95). G3 gives a hard cold ceiling: ≤ 0.619 s |
| 3 — durable job journal | **HOLD** | Needs a provider-backed engagement to prove resume + zero duplicate gated executions (G6/G9). Building it before that gate is measurable risks a claim that cannot be verified |
| 4 — subagent depth cap | **HOLD** | Structural baseline known (unbounded), but the gate (G7) requires an adversarial plan run |
| 5 — graded context shedding | **HOLD** | G4/G5 require LLM turns; nothing to compare against yet |

**Conditions attached to the GO:**

1. Re-measure on an idle machine (load < 2) before accepting any candidate number; this baseline's
   clean series was taken at load 2.9–6.2 and the CLI series at ~10.
2. G8 must be re-run on the candidate branch and remain **291 passed with no test change** (§12.3
   stop rule).
3. G10 must stay green: any listing cache must still return a clean error for a removed tool.
4. Improvement #1 must not increase worker count (8 @ 8 workers), RSS (61.3 MB/worker) or shutdown
   latency (8.68 ms median) — those are the baseline values it must beat or match.
5. Improvement #2 must not regress cold start by more than 10 % (G3) and must keep listing output
   identical (96 tools, deterministic).

**Overall:** the baseline is sufficient to start implementations #1 and #2 and is **not** sufficient to
judge #3–#5 — which is a blocker for those three, not a failure of this task.
