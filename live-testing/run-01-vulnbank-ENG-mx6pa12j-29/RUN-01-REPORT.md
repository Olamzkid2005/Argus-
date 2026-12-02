# RUN 1 — official live test — FAILED (frontend crash)

- Date: 2026-12-02 23:31–23:39 local (22:31–22:38Z trace)
- Target: `https://www.vulnbank.org/`
- Engagement: `ENG-mx6pa12j-29` (SQLite `~/.argus/argus.db`, status RUNNING)
- Planner LLM: `refuseless/deepseek-v4.1-flash-abliterated-fast` via `https://api.refuseless.com/v1`, 5k maxTokens, reasoning on
- Driver: user in frontend TUI, assistant monitoring backend/logs/DB
- Result: **FAILED — TUI fatal crash at ~23:39, backend stalled at phase 5/18**
- Progress: **4/18 phases complete = 22.2%** (recon + 3 replan phases), 5th running when UI died. 45 findings in engagement DB. 146 `event finding` lines in trace (includes observations).

## Timeline (local times)

- 23:19 — backend watcher live (`/tmp/argus-monitor.log`, pid 99307), tracking stale `ENG-mx4ju17v-28`
- 23:27 — TUI boots (`bun run ... packages/opencode/src/index.ts`, pid 1823, high CPU → fan spin). User saw "local qwen" in opencode switcher — confirmed that is only TUI chat model (`~/.config/opencode/opencode.jsonc` → `argus-local-qwen3-8b` → `localhost:11434`), `ollama ps` empty, not the engagement planner.
- 23:31:22 — `Target validated`, `Engagement created ENG-mx6pa12j-29`, watcher auto-switches (23:31:30)
- 23:31:22.779Z–23:31:32.231Z — LLM planning call **9.45s**, plan ready **9 phases**, `code_analysis` correctly auto-skipped (needs repo target), MCP workers connected, 10 tools skipped (worker cannot run), lock acquired
- 23:31:33 — Phase 1/9 recon running (screenshot 01)
- 23:34:52 — Phase recon complete: **77 new findings from 87 observations**. LLM replan suggests VULN_SCAN, AUTH_TEST, XSS…
- 23:35:06 — Replan: 9 → **18 phases**. Phase 2/18 replan-content_discovery running (screenshot 03 shows overlap bug here)
- 23:36:04 — content_discovery complete: 0 new from 42 obs. Phase 3/18 xss_detection
- 23:36:19 — xss complete: 0 findings. Phase 4/18 sqli_detection
- 23:38:01 — sqli complete: **17 findings**. Phase 5/18 vulnerability_scanning starts
- 23:38:20 — LLM replan suggests WEB_RECON… then trace stops
- 23:39 — TUI fatal error (screenshot 04), run ends from operator view. Backend engagement row still RUNNING, phase `replan-vulnerability_scanning` still RUNNING in engagement DB.

Screenshots (in `./screenshots/`):
- `01-2331-planning-recon-started.png` — 11:31:53pm — planning done, 9 phases, recon running, 0 findings
- `02-2332-recon-running.png` — 11:32:07pm — (second capture, same early stage)
- `03-2335-recon-complete-replan-overlap.png` — 11:35:49pm — recon completed 87 findings, replan box overlapping/ghosting, WAF Cloudflare hit, duplicate Swagger reasoning lines
- `04-2339-fatal-crash-textnode.png` — 11:39:15pm — `Error: TextNodeRenderable only accepts strings...` at `scan.tsx:538`, via `scan-store.ts:324/393`

## Backend state at failure

Engagement DB `~/.argus/engagements/ENG-mx6pa12j-29/engagement.db.decrypted`:
- phases: recon COMPLETED, replan-content_discovery COMPLETED, replan-xss_detection COMPLETED, replan-sqli_detection COMPLETED, replan-vulnerability_scanning RUNNING, rest PENDING (13 pending)
- findings by severity: 0:20, 1:2, 2:17, 3:6 = 45 rows
- `tool_execution_log` in engagement DB: 0 rows (tools logged elsewhere / worker bridge — needs follow-up)

Global DB `~/.argus/argus.db`: only engagement row (no phases — TUI local mode drives phases in-memory, confirmed phases table empty for this ENG at 23:31).

## LLM verification (done live during run)

- System prompt read? **Yes.** `llm-service.ts:suggestPhases()` prompt with exact capability strings + Rules 1–8 was honored: `target_analysis` rendered in UI ("Target is https://www.vulnbank.org/, a public, intentionally vulnerable online-banking..."), 9 suggestions in priority order using exact strings.
- Time taken: planning call **~9.45s wall** (start 22:31:22.779Z, complete 22:31:32.231Z). TTFT **not instrumented** — `opencode-server.ts:prompt()` only returns final `{input,output,reasoning}` tokens, only logged with `ARGUS_DEBUG_PLANNER=1`. No first-token timestamp in trace.
- Cost right now: **unknown.** Same reason — tokens discarded unless debug flag on. Refuseless has no per-token price in repo (`config/custom_models.json` only has baseURL/model/desc). Worker ledger authoritative for total, not planner.
- To get live numbers next run: `ARGUS_DEBUG_PLANNER=1` → backend logs `raw reply ... tokens={...}` per planning + replan call.

## Issues encountered + fixes (run 1)

1. **Fan spin + "local qwen in switcher" confusion** — cause: TUI `bun` at ~93% CPU building UI, not Ollama (`ollama ps` empty, `ollama serve` idle). Switcher entry comes from `~/.config/opencode/opencode.jsonc` provider `argus-local-qwen3-8b`. No action — explained as frontend-only, planner is refuseless cloud.
2. **"See its thinking in frontend"** — gap found: `scan-store.ts` saves per-suggestion `reasoning` but `scan.tsx` planning box only rendered `capabilities.join()`. Replan box did render reasoning.
3. **Replan overlap/ghosting (screenshot 03)** — root: replan rows used `<box flexDirection="row">` with `→ caps` + long reasoning side-by-side → OpenTUI wrap overlap (`LLM wReplanr (2 i analysis) ecurity_analysis`), plus `scan-store` appended exact duplicate re-emits → two identical Swagger lines. Fix applied (unreleased): planning + replan switched to column layout (`caps` line + muted reasoning below, `clip(280)` + `pad(120)`), dedupe guard in `scan-store.ts` `llm_replan_analysis`.
4. **Fatal crash (screenshot 04, run-killer)** — `TextNodeRenderable only accepts strings` at `scan.tsx:538` triggered from `scan-store.ts:324` (`llm_planning_complete` setStore). Happened after fix #3 was applied to working tree but **before TUI restart**?/or after restart — TUI process pid 1823 started 23:27, edits made ~23:37–23:38, crash 23:39. Prime suspect is a non-string child reaching `<text>` in the edited boxes (number child like `({len} analysis)`, or `undefined` reasoning into `clip()`). `oxlint` on both files: 0 errors, 8 pre-existing warnings. **Fix NOT yet landed/verified — this is why run 1 is marked FAILED.**
   - Uncommitted changes at crash: `M Argus-Tui/.../scan.tsx`, `M Argus-Tui/.../scan-store.ts`, `?? live-testing/`

## Percentage / where it got to

- Plan: 9 → replanned 18. Completed: recon, replan-content_discovery, replan-xss_detection, replan-sqli_detection (4/18 = **22.2% phases**).
- Findings: recon 77 new / 87 obs, sqli 17, others 0. Engagement DB 45 findings. WAF Cloudflare detected. Strongest lead per LLM: exposed Swagger UI (`/api/docs/swagger-ui.css`, `/api/docs/index.css`).
- Did NOT reach: vulnerability_scanning (interrupted), api_docs_analysis, auth_detection, graphql, browser_verification, jwt, cloud_enum, verification, reporting.

## Kill (done post-crash)

- Confirmed orphaned: global DB row still `RUNNING`, trace frozen at `22:38:20Z` (phase 5/18 start), no writes for 6+ min, TUI pid 1823 stuck on fatal screen. No separate worker proc (TUI drives the loop) — nothing else to SIGKILL.
- Killed via control-plane DB (same write `EngagementStore.updateStatus()` does): `UPDATE engagements SET status='INTERRUPTED', version=version+1, updated_at=<now-ms> WHERE id='ENG-mx6pa12j-29' AND status='RUNNING'` → now `INTERRUPTED`, version 3.
- Per-engagement audit log NOT appended: `appendAuditLog()` writes the encrypted per-engagement DB (`engagement.db`, SQLCipher `data` file — `sqlite3` reports "file is not a database"), and the plaintext `engagement.db.decrypted` temp copy was wiped to 0 bytes at 23:44 by TUI secure cleanup. So kill is recorded in global DB only.
- Left TUI proc 1823 alone (operator's terminal showing crash screen — needs Reset/restart by operator).
- Watcher (`/tmp/argus-monitor.log`) still polling; will auto-track next engagement on restart.

## Fixes applied post-run-1 (uncommitted, need TUI restart + run 2 to verify)

Crash root cause: `@opentui` `<text>` only accepts string children — raw numbers (`{len}`, `{passed}`, `{current}/{total}`), `undefined` (`reasoning`, `targetAnalysis`), and nested `<text>`/`<b>` throw `TextNodeRenderable only accepts strings...` on re-render (store update → `_insertNode`). Pre-existing code got away with it until a branch re-rendered post-update.

- `scan.tsx`: every `<text>` child now a single template-string (`{`...`}`); removed nested `<text>` (verification line flattened) and `<b>`; `clip()` now `(text ?? "")`; `capabilities`/`errors`/`reasoning` null-guarded (`?? []` / `?? ""`); header counts, progress bar, duration, log entries, error box all stringified.
- `scan-store.ts`: `llm_replan_analysis` dedupe guard (drop exact duplicate label+caps+reasoning re-emits → no ghost double rows).
- `oxlint` on both files: **0 errors** (23 pre-existing-style warnings, mostly `no-floating-promises` on untouched code).
- NOT yet runtime-verified — TUI was still on crashed pid 1823 at fix time. Needs cold restart + run 2.

## Next (for run 2)

1. Cold-restart TUI (fresh `bun run`), confirm dashboard renders with no engagement before starting.
2. Re-run same target (fresh engagement) with `ARGUS_DEBUG_PLANNER=1` to capture tokens/TTFT/cost.
3. Keep this folder as-is for audit; new run gets `run-02-.../`.
