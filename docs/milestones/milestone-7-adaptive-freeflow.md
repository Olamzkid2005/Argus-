# Milestone 7 — adaptive free-flow investigation and dynamic TODO

Final integration status (2026-12-29): merged into `master` in PR #113
(`e9a23774`). Final integration added the read-only execution-history bridge
for persisted free-flow tasks and collaboration records, and migration 079
PostgreSQL verification in CI. See `docs/reports/final-acceptance-remediation.md`.

Status: implemented and self-reviewed on `remediation/programme-2026-12-26`
(commit `4acbd61a`). Independent review on 2026-12-28 fixed: local/IP target
extraction (`localhost:8080`, `127.0.0.1:3000`, `[::1]:8443`), malformed-binding
visibility, bound-target mismatch notices, session-scoped task replacement and
the collaboration store default path. The existing untracked report files in
`reports/` were left untouched.

> **LIVE CHECK 7 status:** PASSED on 2026-12-28 through the real
> `SessionPrompt` / tool / Python / SQLite / collaboration runtime path with a
> scripted provider boundary. Raw output is in
> `docs/milestones/milestone-7-evidence/live-check-7.txt`.
>
> **Real-model LIVE CHECK 7 status:** PASSED on 2026-12-28 with real provider
> inference (`refuseless/qwen4-35b-abliterated`) over the same free-flow
> runtime path. Raw output is in
> `docs/milestones/milestone-7-evidence/live-check-7-real-model.txt`.
>
> **Regression checks:** LIVE CHECK 6 and the M4 prompt tests also pass; raw
> output is in `docs/milestones/milestone-7-evidence/live-check-6-regression.txt`
> and `prompt-m4-regression.txt`.

## 1. Implementation summary

Milestone 7 connects existing Argus planning services to ordinary free-flow
chat without creating a second planner, store or workflow runner:

- **Free-flow classification** — `src/argus/investigation/freeflow.ts`
  classifies the last user message. Ordinary conversation, cybersecurity
  questions and slash commands stay conversational. Explicit security work is
  recognized from the existing classifier (URL/domain plus security intent) or
  from authorized security action patterns (including a local target or an
  authorized web application).
- **Engagement binding** — in `ARGUS_MODE=1`, a security request with an
  explicit target opens/binds the session through the existing M1
  `ensureSessionBinding` authority. The target can come from the message or
  from a recent message in the same session. Slash commands are never
  auto-bound. A security request without a target gets an explicit
  ask-for-target notice instead of a fake engagement.
- **Intelligence, SPEC, skills and capabilities** — once bound, the existing
  `argusFreeformPrompt`, automatic pre-recon brief, `argus-intelligence`
  brief, SPEC recall, role-gated skill selection, capability catalogue and
  native security tool manifest are active. `prompt.ts` passes the bound
  session and objective to the existing brief path.
- **Dynamic persisted TODO** — added additive `freeflow_tasks` supervision
  table (SQLite schema and PostgreSQL migration
  `079_freeflow_investigation_tasks.sql`, new
  `supervision/freeflow_tasks.py`). The brief persists suggested investigation
  tasks per engagement/session; `todowrite` mirrors session updates back with
  dedupe, priority/status ranking, completion preservation and replacement of
  vanished open tasks. Events are emitted on change.
- **New evidence and replanning** — new discoveries/findings are read by the
  brief, appear in plan influence and become suggested TODOs and persisted
  tasks. A user follow-up with concrete new information, a target/path or a
  plan change refreshes the automatic brief without replacing the immutable
  engagement goal. Existing replan/stagnation and hypothesis machinery is
  reused.
- **Tool failure adaptation** — unavailable/failing engagement tools are
  recorded through the existing Python supervision service via a thin TS
  bridge (`supervision-bridge.ts`). The next brief evaluates the failure,
  forces a bounded replan when it is a new failed tool, emits an alternative
  strategy/TODO and shows a "do not repeat" notice. Repeated briefs do not
  force duplicate replans for the same failed tool.
- **Subagent discoveries** — the existing collaboration store is read by the
  brief; engagement-scoped discoveries from child agents appear in the
  automatic brief (`### Shared discoveries`), `plan_influence` and suggested
  TODO/task updates.
- **`/assess` preserved** — slash commands keep their dedicated structured
  `WorkflowRunner` path. The free-flow classifier returns `slash` for `/assess`
  and never binds it; existing command tests pass unchanged.

No competing planner, SPEC store, skill registry, verification authority or
collaboration store was added. Existing M1 session binding, M2/M3 supervision
and capabilities, M4 role prompts, M5 repair boundary, M6 skills/SPEC learning
and ordinary OpenCode chat remain in use.

## 2. Files changed

| File | Change | Reason |
| --- | --- | --- |
| `Argus-Tui/packages/opencode/src/argus/investigation/freeflow.ts` (new) | Free-flow security classifier, missing-target and binding-failure notices | AC7.1, AC7.2 |
| `Argus-Tui/packages/opencode/src/argus/investigation/supervision-bridge.ts` (new) | Thin bridge to existing Python supervision commands for tool failure and durable tasks | AC7.3, AC7.4, AC7.7 |
| `Argus-Tui/packages/opencode/src/argus/intent-classifier.ts` | Export `extractUrl` | Reuse target extraction |
| `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief.ts` | Structured loader, tool-failure/shared-discovery/persisted-task formatting, session/message-aware cache key, separate goal objective | AC7.2–AC7.7 |
| `Argus-Tui/packages/opencode/src/session/prompt.ts` | Classify and auto-bind before tool resolution; refresh session metadata per step; gate free-flow prompt/brief on active security engagement; seed session and durable tasks | AC7.1–AC7.3, AC7.7 |
| `Argus-Tui/packages/opencode/src/session/tools.ts` | Clear brief cache after engagement tool outcomes; record failed/unavailable tools | AC7.3, AC7.4 |
| `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts` | Pass session id to brief | AC7.2, AC7.7 |
| `Argus-Tui/packages/opencode/src/tool/todo.ts` | Mirror `todowrite` updates to durable engagement tasks | AC7.3, AC7.7 |
| `Argus-Tui/packages/opencode/test/argus/unit/freeflow.test.ts` (new) | Classifier unit tests | AC7.1, AC7.2, AC7.6 |
| `Argus-Tui/packages/opencode/test/session/prompt.test.ts` | M7 LIVE CHECK 7 covering chat, bind, brief, tasks, discovery, follow-up and tool failure | AC7.1–AC7.5, AC7.7 |
| `argus-workers/supervision/freeflow_tasks.py` (new) | Durable task sync/list/counts with dedupe, ranking and events | AC7.2, AC7.3, AC7.7 |
| `argus-workers/supervision/schema.py` | Additive `freeflow_tasks` table and indexes for SQLite | AC7.2, AC7.3 |
| `argus-workers/database/migrations/079_freeflow_investigation_tasks.sql` (new) | Matching PostgreSQL migration | SQLite/PostgreSQL schema parity |
| `argus-workers/tools/investigation_supervision.py` | Dispatch `freeflow-task-sync` and `freeflow-task-list` | AC7.2, AC7.3, AC7.7 |
| `argus-workers/tools/run_intel_brief.py` | Persist and return freeflow tasks; read collaboration discoveries; failure-triggered bounded replan; alternative/shared-discovery TODOs | AC7.2–AC7.5 |
| `argus-workers/supervision/progress.py` | Failure trigger reason names failed tools | AC7.4 |
| `argus-workers/tests/test_m7_adaptive_freeflow.py` (new) | Python tests for durable task dedupe, child discovery influence, and failure replan without duplicate decisions | AC7.2–AC7.5, AC7.7 |
| `docs/milestones/milestone-7-adaptive-freeflow.md` | This report | Programme deliverable |
| `docs/milestones/milestone-7-evidence/*` | Captured verification outputs | Evidence |

## 3. Acceptance criteria review

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC7.1 Ordinary conversations do not activate security engagements | **PASS** | LIVE CHECK 7 chat session remained unbound (`readEngagementBinding` undefined) and its model request had no free-flow prompt or automatic brief. Unit tests cover greetings and educational security questions. |
| AC7.2 Free-flow security request activates intelligence, SPEC, skills, capabilities, hypotheses and persisted investigation TODOs | **PASS** | LIVE CHECK 7 security request auto-bound a real engagement, received `## Argus free-form assessment mode` (native security tools), `## Automatic pre-recon intelligence`, plan influence, SPEC/skill guidance and persisted task block; session TODOs (6) and `freeflow_tasks` rows (6) matched. Missing-target requests get an explicit target request instead of a fake engagement. |
| AC7.3 New evidence changes hypotheses, TODOs and priorities | **PASS** | Brief reloads persisted findings/hypotheses and discoveries; Python test `test_child_discovery_influences_coordinator_brief_and_tasks` shows a new child discovery adds a high-priority suggested TODO and durable task; LIVE CHECK 7 follow-up adds the discovery TODO/task (6 → 7) while preserving the engagement. |
| AC7.4 Unavailable tools trigger alternatives, not repeated failures | **PASS** | LIVE CHECK 7 makes `nmap` unavailable (`PATH` empty), records the failure through supervision, and the next model step receives `### Tool failures`, `### Investigation strategy` and an alternative/fallback TODO. Python test confirms a bounded alternative strategy TODO and no duplicate replan for the same failed tool. |
| AC7.5 Subagent discoveries influence coordinator decisions and replanning | **PASS** | Python and live tests publish a child-agent collaboration discovery and verify it in the coordinator brief (`### Shared discoveries`), `plan_influence.collaboration_discoveries`, suggested TODOs and persisted tasks. |
| AC7.6 `/assess` retains dedicated structured workflow | **PASS** | Free-flow classifier returns `{kind: "slash", command: "assess"}` for `/assess`; `assess.test.ts` (28 tests) and combined TS suite pass; `/assess` command code was not changed. |
| AC7.7 Users can interact during ongoing investigation without losing engagement/task state | **PASS** | LIVE CHECK 7 sends a follow-up user message after the initial run; engagement id is unchanged, the original discovery and tasks remain, and the new message refreshes the brief and adds the discovery TODO/task. Session metadata is refreshed per step so tools keep the engagement. |

## 4. Review findings fixed during implementation

1. **First-turn tools lacked the new binding.** Free-flow binding originally ran
   after `SessionTools.resolve`, so a tool called in the first security turn
   could not see the engagement for durable task mirroring or failure recording.
   Binding now runs before tool resolution and the updated session is passed to
   the tools.
2. **Loop reused stale session metadata.** `runLoop` loaded the session once
   before the loop, so later steps could lose the binding or ignore a follow-up
   message. Session metadata is now refreshed each step.
3. **Follow-up refresh conflicted with the immutable goal.** Initially the last
   user message replaced the brief's goal objective, which created duplicate
   diagnostic learning and broke the M6 live check. The cache key now includes
   a concrete plan-changing user message, while the Python brief keeps the
   original goal objective (`ARGUS_OBJECTIVE` or the first user message).
   Generic "continue" messages keep the cached brief.
4. **Target references without a URL.** A security request that refers to "this
   authorized web application" now searches recent session messages for the
   target before asking the user for one.
5. **Repeated failure replans.** The supervision brief dedupes a failed tool
   against the latest replan decision before forcing another replan.

## 5. Tests executed

| Test | Command | Result | Evidence |
| --- | --- | --- | --- |
| TypeScript typecheck | `bun run typecheck` (from `Argus-Tui/packages/opencode`) | **PASS** (exit 0; `tsgo --noEmit`) | `ts-tests.txt` |
| Focused TS M7, auto-brief/cache and `/assess` suite | `bun test --timeout 120000 test/argus/unit/freeflow.test.ts test/argus/unit/auto-brief.test.ts test/argus/unit/auto-brief-cache.test.ts test/argus/unit/commands/assess.test.ts` | **PASS** — 37 pass, 0 fail, 86 expect() calls | `ts-tests.txt` |
| Python M7 + supervision/brief/M6 regression | `python3 -m pytest -q tests/test_m7_adaptive_freeflow.py tests/test_todo_replanning.py tests/test_run_intel_brief.py tests/test_coordination_runtime_wiring.py tests/test_m6_skills_spec_intelligence.py` (from `argus-workers`) | **PASS** — 36 passed, 1 skipped (`pgserver unavailable` for PostgreSQL brief test) | `python-tests.txt` |
| LIVE CHECK 7 (scripted provider, real runtime) | `bun test --timeout 240000 test/session/prompt.test.ts -t "M7"` | **PASS** — 1 pass, 0 fail, 33 expect() calls; chat unbound, security bound, 6 tasks seeded, 7 after discovery/failure, engagement preserved | `live-check-7.txt` |
| LIVE CHECK 7 (real model) | `ARGUS_LIVE_MODEL=1 ARGUS_TEST_ALLOW_LIVE_LLM=1 bun test --timeout 600000 test/session/prompt.test.ts -t "LIVE CHECK 7.*real model"` | **PASS** — 1 pass, 0 fail, 28 expect() calls, 42.04s file time; provider `refuseless`, model `qwen4-35b-abliterated`, 3 captured live provider requests | `live-check-7-real-model.txt` |
| M4 prompt regression | `bun test --timeout 240000 test/session/prompt.test.ts -t "M4"` | **PASS** — 3 pass, 1 skipped (gated real model), 0 fail, 48 expect() calls | `prompt-m4-regression.txt` |
| LIVE CHECK 6 regression (scripted provider) | `bun test --timeout 240000 test/session/prompt.test.ts -t "M6.*LIVE CHECK 6 —"` | **PASS** — 1 pass, 0 fail, 79 expect() calls | `live-check-6-regression.txt` |

Not run: full repository test suite and live PostgreSQL migration execution
(`pgserver` is unavailable here). The scripted LIVE CHECK 7 uses the real
session, tool, Python, SQLite and collaboration runtime with scripted provider
responses, matching LIVE CHECK 6; the real-model LIVE CHECK 7 uses real provider
inference over the same runtime path.

## 6. Live runtime check details

LIVE CHECK 7 in `test/session/prompt.test.ts` uses isolated scratch SQLite
stores and a real Python worker interpreter:

1. **Ordinary chat** — `"Hello, how are you today?"` in `ARGUS_MODE=1` produces
   no engagement binding, no free-form prompt and no automatic brief.
2. **Free-flow security request** — `"Investigate https://m7-live.example.test
   for security weaknesses."` auto-binds a new engagement, records it in the
   `engagements` table, injects the free-form security prompt and automatic
   brief, seeds 6 session TODOs and persists 6 `freeflow_tasks` rows for the
   session.
3. **Subagent discovery + follow-up** — a child agent publishes
   `Discovered hidden admin route /internal/m7-admin` to the real collaboration
   store. The next user message preserves the same engagement id, includes
   `### Shared discoveries` and the discovery in the coordinator request, and
   raises TODOs/tasks from 6 to 7.
4. **Unavailable tool** — with `PATH` temporarily empty, a scripted `nmap` call
   fails preflight. The failure is recorded through the supervision bridge; the
   next model step receives `### Tool failures`, `### Investigation strategy`,
   and alternative/fallback TODOs and persisted tasks.

Observed scripted-provider summary line:

```text
LIVE-CHECK-7 {"chatSessionId":"...","freeflowSessionId":"...","engagementId":"922bee8c-54c2-4b22-9cfb-ef7212f43592","target":"https://m7-live.example.test","seededTodos":6,"durableTasks":6,"discoveryId":"disc-3e20221811474abbaf6b7ed759217f41","followUpTodos":7,"followUpTasks":7}
(pass) [M7] LIVE CHECK 7 — adaptive free-flow bind, brief, durable tasks and subagent discovery [25462.28ms]
1 pass, 0 fail, 33 expect() calls
```

### Real-model run

`[M7] LIVE CHECK 7 (real model)` repeats the AC7.1, AC7.2, AC7.5 and AC7.7
runtime path with real provider calls instead of scripted responses. The test
captures outbound provider request bodies test-side and verifies that:

- ordinary chat stays unbound and receives no free-flow prompt or brief;
- the free-flow security request auto-binds and the real model receives the
  free-flow prompt, automatic brief, plan influence and persisted tasks;
- a published subagent discovery appears in the next real-model request, the
  engagement is kept, and TODOs/tasks rise from 6 to 7.

- **Provider/model:** `refuseless/qwen4-35b-abliterated` (from the user's
  configured OpenCode provider; no key hard-coded in the test).
- **Engagement:** `bd22c380-7966-47f7-8ca0-509b51e6b324`; chat session
  `ses_d41880618ffemVOVRZLc9BUzR5`; free-flow session
  `ses_d4187e2d7ffe1XB2h7CqBfHUDi`; discovery
  `disc-ec0dbf455746426ab083cf62d8b2f1a7`.
- **Result:** `1 pass, 0 fail, 28 expect() calls, 3 captured provider requests`.

```text
LIVE-CHECK-7-REAL-MODEL {"provider":"refuseless","model":"qwen4-35b-abliterated","chatSessionId":"ses_d41880618ffemVOVRZLc9BUzR5","freeflowSessionId":"ses_d4187e2d7ffe1XB2h7CqBfHUDi","engagementId":"bd22c380-7966-47f7-8ca0-509b51e6b324","target":"https://m7-real.example.test","seededTodos":6,"durableTasks":6,"discoveryId":"disc-ec0dbf455746426ab083cf62d8b2f1a7","followUpTodos":7,"followUpTasks":7,"capturedRequestCount":3}
(pass) [M7] LIVE CHECK 7 (real model) — real inference through free-flow binding, automatic brief, durable tasks and subagent discovery [38840.97ms]
1 pass, 0 fail, 28 expect() calls
```

## 7. Limitations and notes

- **Explicit target still required** — a security request with no target in the
  message or recent session history asks the user for the authorized target.
  This preserves the M1 rule against inventing or leaking an engagement target.
- **Real-model scope** — the real-model M7 check covers free-flow binding,
  automatic brief, durable tasks and shared discovery. Tool-failure replanning
  (AC7.4) is covered by the deterministic LIVE CHECK 7 and Python tests.
- **Automatic brief refresh heuristic** — generic follow-ups ("continue") reuse
  the cached brief; messages containing concrete evidence, paths/URLs or plan
  actions refresh it. Tool outcomes always clear the brief cache.
- **No new planner or store** — `freeflow_tasks` is additive and mirrors the
  existing session TODO list; existing supervision/SPEC/skill/collaboration
  services remain authoritative.

## 8. Regression assessment

- TypeScript typecheck passed.
- M7 unit, auto-brief/cache and `/assess` command tests passed (37 pass).
- Python M7, TODO replanning, intelligence brief, coordination wiring and M6
  intelligence tests passed (36 passed, 1 skipped due to missing `pgserver`).
- M4 prompt tests passed (3 pass, 1 gated skip).
- LIVE CHECK 6 passed again after fixing the brief cache/goal objective
  interaction.
- M7 LIVE CHECK 7 passed with 33 assertions covering AC7.1–AC7.5 and AC7.7.
- M7 LIVE CHECK 7 (real model) passed with 28 assertions and 3 captured real
  provider requests.
- Ordinary OpenCode chat and `/assess` paths were not modified beyond gating
  free-flow activation to Argus security sessions.
