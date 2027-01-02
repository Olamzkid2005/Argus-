# `/mission` Implementation Report

Base commit (at branch time): `8cedc82d07da03bd0606f983f7127f6e467d57ed`; rebased onto current `master` `242e53617d25a48c12a2bfcd5c4257bfad51ee88`.
Branch: `feat/freeflow-persistent-mission-mode`.
Worktree: `../Argus-mission-worktree`.
Nothing was merged into master; the branch was rebased onto current master and pushed to origin. The primary working tree was not modified by this work.

## A. Architecture audit (runtime call graph and integration matrix)

Actual Free-flow call graph:

```
TUI prompt (src/cli/cmd/tui/component/prompt/index.tsx)
  ├─ "/" command match -> ARGUS_TUI_COMMANDS / findArgusTuiCommand (src/argus/tui-commands.ts)
  │     └─ non-assessment command handler -> context {sessionID, history, bindEngagement,
  │           readSession, runMissionCycle, notify}
  │           └─ output posted with sdk.client.session.prompt({ noReply: true })
  ├─ free text -> sdk.client.session.prompt -> HTTP /session/:id/message
  │     └─ SessionPrompt.prompt (src/session/prompt.ts:1261) -> loop() -> runLoop()
  │           ├─ free-flow binding gate (prompt.ts:1480-1556, ARGUS_MODE=1,
  │           │     classifyFreeflowIntent -> ensureSessionBinding source="freeform")
  │           ├─ SessionTools.resolve -> model call -> tool execution (agent delegation, MCP)
  │           ├─ free-flow runtime gate (prompt.ts:1830-1950, evaluateFreeflowGate)
  │           └─ turn completion: runLoop breaks after lastAssistant.finish (prompt.ts:1366)
  │                 -> compaction prune -> returns last assistant message; Runner -> idle
  └─ mission supervisor (src/argus/mission/runtime.ts) is a separate outer loop:
        await prompt(sessionID, mission cycle brief) -> the whole turn above runs ->
        retrieve intelligence -> verify -> reconcile -> checkpoint -> schedule next cycle
```

| Component | Existing implementation | Actual runtime caller | Read path | Write path | Mission integration | Evidence |
|---|---|---|---|---|---|---|
| Free-flow runtime | Implemented and connected | `SessionPrompt.prompt` → `runLoop` | session msgs, binding | messages, parts, metadata | Cycle executor calls the real `session.prompt` endpoint; no parallel model pipeline | `mission/runtime.ts` `tick`; live tmux cycles |
| Command registration / mode detection | Implemented and connected | `prompt/index.tsx` ARGUS_TUI_COMMANDS + `findArgusTuiCommand` | session metadata via `session.get` | session prompt output | `/mission` command + `checkMissionEligibility` | `commands/mission.ts`, `mission/eligibility.ts`, BT-01..05 |
| WorkflowRunner / adaptive planning | Implemented and connected for `/assess` | `assessment/service.ts` (not used for Free-flow) | engagement store | workflow state | Not duplicated; mission uses Free-flow turns whose model uses existing planner tools; objective reconciliation in `mission/objectives.ts` | audit note; no parallel runner |
| Authority Coordinator | Implemented and connected (agent persona `authority-coordinator`) | `prompt.ts` default agent in Argus mode; collaborations via `argus-collaboration` tool | agent prompt/skills | task/supervision records | Mission runs its cycles as the session's current agent (Authority Coordinator); delegation results recorded | BT-27/28; live agent label |
| Agent supervisor/governor | Implemented and connected | `src/tool/task.ts` + `engagement/subagent-supervision.ts` | progress snapshots | supervision records | Mission records delegated tasks (`metrics.agentAssignments`, objective `taskIds`) and does not treat agent completion as objective completion | BT-27/28 |
| Shared agent communications / delegation | Implemented and connected | `argus-collaboration` tool → `engagement/collaboration-lifecycle.ts` | task/message stores | results | Same tool path inside each mission turn; mission verifies returned evidence | BT-27/28 |
| Runtime capability awareness | Implemented and connected | `buildCapabilityCatalogue` (tool `argus-capabilities`) | registry + permissions + probes | — | `ProductionMissionIntelligence.retrieve` builds the catalogue and puts executable/unavailable/requires-approval into each cycle brief | `mission/intelligence.ts`; BT-21 |
| Skill discovery/loading | Implemented and connected | `loadSkillGuidanceForPlanning` | skill library + policy | — | Retrieved and refreshed per cycle; newly relevant skills appear in later cycle briefs | BT-20 |
| SPEC | Implemented and connected (Python bridge) | `run_intel_brief.py` (`spec_recall`, `spec_learning`); `argus spec remember` CLI | brief | verified findings submitted via existing CLI | `ProductionMissionIntelligence.retrieve/recordLearnings`; unverified observations rejected | BT-11/12/13; live brief/skills/todos |
| Incremental Intelligence | Implemented and connected (governed) | `run_intel_brief.py` `incremental_intelligence`; existing `runtime.closeout._step_incremental_intelligence` → `accumulate_for_engagement` | brief; governed contribution hook | verified findings submitted through existing accumulation gate | Retrieved each cycle; authorized source only; verified findings contributed via existing governance; unverified never promoted | BT-14/15 |
| Asset/infrastructure graph | Implemented and connected (brief) | `run_intel_brief.py` `graph` | brief | graph discovery objectives linked via reconciliation | Asset graph placed in cycle brief; discoveries create linked objectives idempotently | BT-16/18/19 |
| Investigation graph | Implemented and connected (brief) | `run_intel_brief.py` `graph.hypotheses`/`hypotheses` | brief | mission objectives reference hypotheses | Hypotheses seed optional objectives and influence priority/prompt | BT-17 |
| Evidence capture / verification | Implemented and connected | `EngagementStore` findings + `evidence/integrity.verifyPackage`; brief verification block | findings/packages | evidence refs in mission record/report | Completion requires verified evidence; report refs point to persisted items | `mission/intelligence.ts` `verifyEvidence`; BT-41/42/47 |
| Engagement identity / governance | Implemented and connected | `session-binding.ts` (`readEngagementBinding`), `run-context.ts` (`lookupRunEngagement`, scope) | session metadata, Python store | — | Eligibility from binding source; per-cycle `checkAuthorization` revalidates existence/target/scope status | `mission/eligibility.ts`, `intelligence.checkAuthorization`; BT-02/03/38 |
| Task/execution ledgers | Implemented and connected (assess workflows) | `workflow-runner.ts`, `orchestration/ledger.ts` | task store | ledger | Mission keeps durable mission record + event ledger; does not duplicate task ledger | `mission/store.ts`; live evidence ledger |
| Checkpoint / recovery | Implemented and connected | `engagement/checkpoint.ts`, `resume.ts` | checkpoint | checkpoint | Mission checkpoints after every cycle; restart recovery reconciles in-flight cycles without replay | BT-29/30/31/32/33/52 |
| AEE / execution history | Implemented (separate repair event store; session history export) | `self-maintenance/persistence.ts`, `observability/history.ts` | — | — | Mission events in durable ledger + session notifications; not duplicated into AEE store (documented limitation) | BT-48 |
| Provider/model config | Implemented and connected | `SessionPrompt` provider registry | config/env | — | Cycle prompts go through the session's configured provider/model | live tmux mock provider + real-provider smoke |
| TUI status/reporting | Implemented and connected | `/mission status/report` command output in session; terminal events notified | mission store | mission store | Live status derived from persisted state + lease health; final report auto-published | BT-45/46/48/52; live tmux |

New components introduced and why:

- `src/argus/mission/*` — a persistence/continuity layer that had no existing equivalent (no durable mission state machine or supervisor over completed turns existed). It reuses the prompt path, intelligence bridge, skills, capabilities, evidence verification and engagement authority rather than reimplementing them.
- `recordVerifiedSpecNote` in `self-maintenance/knowledge.ts` — reuses the existing SPEC remember CLI/runner already used for repair lessons.

## B. Implementation files

- `src/argus/mission/types.ts` — durable mission/objective/report types.
- `src/argus/mission/state-machine.ts` — validated lifecycle transitions.
- `src/argus/mission/config.ts` — duration/budget configuration (env + yaml + defaults).
- `src/argus/mission/store.ts` — atomic JSON store, event ledger, exclusive file lease (expiry + dead-pid reclaim).
- `src/argus/mission/eligibility.ts` — Free-flow-only gate.
- `src/argus/mission/objectives.ts` — objective model, verification-gated completion, reopening, out-of-scope recording.
- `src/argus/mission/intelligence.ts` — adapters for SPEC, Incremental Intelligence, dual graph, skills, capabilities, evidence, learning.
- `src/argus/mission/runtime.ts` — persistent supervisor, cycle execution, progress/stagnation, controls, recovery.
- `src/argus/mission/report.ts` — deterministic report and elapsed time.
- `src/argus/mission/host.ts` — TUI host, executor/notify wiring, event delivery.
- `src/argus/commands/mission.ts` — `/mission` command surface.
- Wiring: `tui-commands.ts`, `intent-classifier.ts`, `cli/cmd/tui/component/prompt/index.tsx`.
- Docs: `docs/mission-mode.md`.
- Tests: `test/argus/unit/mission/*.test.ts` (69 tests).

## C. Acceptance criteria mapping

| AC | Implementation | Test | Result |
|---|---|---|---|
| AC-01 Free-flow only | `eligibility.ts`, `commands/mission.ts` | BT-01/02/03 | pass |
| AC-02 Durable creation | `runtime.start`, `store.save`, lease | BT-01/04, BT-29 | pass |
| AC-03 Cross-turn continuation | `runtime.runLoop`/`startLoop`, executor | BT-06/07/10, live cycles 1→3→5 | pass |
| AC-04 Full intelligence integration | `intelligence.ts`, runtime prompt/reconciliation | BT-11..22 | pass |
| AC-05 Feedback loop | post-turn retrieval, learnings, objective reconciliation | BT-12/18/20/22 | pass |
| AC-06 Adaptive objectives | `objectives.ts`, `linkGraphDiscovery`, out-of-scope | BT-23/24/25/26 | pass |
| AC-07 Collaboration | delegation recording + verification gate | BT-27/28 | pass |
| AC-08 Progress/stagnation | `evaluateProgress`, attempts exhaustion | BT-09/44 | pass |
| AC-09 Pause/resume/steer/stop | `runtime.pause/resume/steer/stop` | BT-34..37, live pause/steer/resume | pass |
| AC-10 Restart recovery | `recoverOnStartup`, dead-pid lease reclaim | BT-30..33/52, live kill+restart | pass |
| AC-11 Completion verification | `verifyCompletionGate`, `applyObjectiveVerification` | BT-41/42, BT-13/28 | pass |
| AC-12 Time/resource controls | `config.ts`, budget gates, `report.ts` | BT-39/40/43 | pass |
| AC-13 Reporting/observability | `report.ts`, `host.ts` notify, event ledger | BT-45/46/47/48 | pass |
| AC-14 Regression safety | see F | 190 + 139 + 37 tests pass | pass |
| AC-15 Live tmux | see E | live transcripts | pass (deterministic local mock provider) |

## D. Behavioural tests (BT-01..BT-52)

Test command: `cd Argus-Tui/packages/opencode && bun test test/argus/unit/mission/ --timeout 30000`.

All 69 test cases pass (covers BT-01 through BT-52). Test titles are prefixed with the BT id.
Notable shared coverage: BT-49/50 are represented by the regression runs in F; BT-51/52 have dedicated tests.

## E. Live tmux verification

Environment: tmux 3.6b; Bun 1.3.14; temp project `/private/tmp/argus-mission-live/project`
with a local HTTP fixture on `127.0.0.1:47831` and a deterministic local
OpenAI-compatible provider mock on `127.0.0.1:47832` (used because the configured
external free model returned "The free model has been deprecated" — a real-model
smoke test was attempted first; the deterministic mock still goes through the real
provider interface, Free-flow command path, tool execution, mission scheduler,
intelligence bridge, storage and reporting).

Start command (inside tmux session `argus-mission-live`):

```
cd /private/tmp/argus-mission-live/project && env ARGUS_MODE=1 \
  ARGUS_DATA_DIR=/tmp/argus-mission-live/data5 XDG_DATA_HOME=... \
  ARGUS_PYTHON=<worktree>/argus-workers/.venv/bin/python3 \
  ARGUS_SCOPE_MODE=allowlist ARGUS_ALLOWED_TARGETS=127.0.0.1,localhost \
  OPENCODE_MODELS_URL=http://127.0.0.1:47832 \
  ARGUS_MISSION_DURATION_SECONDS=300 ARGUS_MISSION_MAX_CYCLES=3 \
  ARGUS_MISSION_CYCLE_DELAY_MS=3000 bin/argus
```

Observed:

- Free-flow binding from the TUI message; real read tool execution; intelligence
  brief loaded (SPEC/graph/skills/todos shown in TUI).
- `/mission start ...` acknowledged with a mission id; status derived from persisted state.
- Cycles 1, 2, 3 ran automatically with no further user message (cycle prompts recorded
  in the session; mock tool calls `read` and `argus-intelligence` executed through the
  real tool pipeline). Cycle budget exhausted → `TIMED_OUT` with partial report.
- `/mission status` showed cycle, objectives, budgets, elapsed/active time, `lease live`.
- Pause/steer/resume run: `/mission pause` → PAUSED with paused interval; `/mission steer`
  persisted; `/mission resume` → RUNNING; the next cycle brief contained the steering text.
- Crash/restart run: killed the TUI process during cycle 4 (`inFlight=true`); after restart
  the same mission id was recovered, cycle 4 reconciled (note recorded, no replay), cycle 5
  started automatically, lease re-acquired. A later duration timeout auto-published the
  final report into the session transcript and released the lease.
- `/mission stop` produced STOPPED, `endedAt`, report, lease release. Restarting with the
  same data dir left the stopped mission STOPPED (cycles unchanged, not resumed).

Evidence captures: `/tmp/argus-mission-live/evidence/*.txt` (startup, bind, status,
paused, steered, resumed, recovered, stopped) and durable mission records under
`/tmp/argus-mission-live/data*/missions/`.

## F. Regression results

| Command | Result |
|---|---|
| `bun test test/argus/unit/mission/ --timeout 30000` | 69 pass, 0 fail |
| `bun test test/argus/unit/tui-commands.test.ts test/argus/unit/intent-classifier.test.ts test/argus/unit/freeflow.test.ts` | 79 pass, 0 fail |
| `bun test test/argus/unit/assessment/ test/argus/unit/commands/ test/argus/unit/argus-collaboration.test.ts test/argus/unit/argus-collaboration-sharing.test.ts test/argus/unit/tui-commands-assessment.test.ts test/argus/unit/tui-commands-blitz.test.ts test/argus/unit/commands-spec.test.ts` | 139 pass, 0 fail |
| `bun test test/argus/integration/restart-resume-durability.test.ts test/argus/integration/resume-flow.test.ts test/argus/integration/verify-flow.test.ts` | 37 pass, 0 fail |
| `bun run typecheck` (tsgo --noEmit) | exit 0 |
| Broad unit batch incl. skills/capabilities/tui/evidence/auto-brief | 405 pass, 12 fail in `dual-db-store.test.ts` when bundled with other files; that file passes 13/13 when run alone and was not modified by this work (pre-existing cross-file environment interference) |

## G. Code review notes

- No parallel model pipeline, agent supervisor, planner, graph engine, SPEC store or
  evidence system was introduced; mission uses the real prompt path and existing adapters.
- Lifecycle transitions are validated; terminal states cannot resume; leases prevent
  duplicate ownership; recovery never replays in-flight cycles.
- Completion is gated on verified evidence and authoritative completion/verification state;
  unverified claims are rejected and reopened objectives are supported.
- Objective growth is bounded (`maxObjectives`) and out-of-scope discoveries are recorded
  without creating investigable objectives.
- Remaining limitations (documented): Python-bridge dependency for SPEC/II/graph; AEE
  event store not duplicated; cooperative cancellation of in-flight turns; capability
  catalogue uses an empty rule set while the tool pipeline enforces real permissions.

## H. Git

- Current base after final rebase: `242e53617d25a48c12a2bfcd5c4257bfad51ee88`
- Branch: `feat/freeflow-persistent-mission-mode`
- Worktree: `/Users/mac/Documents/Argus-mission-worktree`
- Commits after final rebase: see `git log --oneline origin/master..HEAD` (mission mode, Incremental Intelligence contribution, lease heartbeat, review fixes and report updates).
- Push status: pushed to `origin/feat/freeflow-persistent-mission-mode`; master untouched.

## I. Pre-approval verification addendum

### 1. Branch integration with the newer primary checkout

The `8cedc82d..origin/master` range contained 30 commits (then `242e5361`). Only two
upstream-touched files overlap this branch: `src/argus/self-maintenance/knowledge.ts`
and `src/cli/cmd/tui/component/prompt/index.tsx`.

- `knowledge.ts`: upstream switched Python resolution to `resolveDefaultPython()`.
  The rebase kept that for `recordRepairLesson`; this branch's `recordVerifiedSpecNote`
  now uses `resolveDefaultPython()` too.
- `prompt/index.tsx`: upstream added natural-language assessment confirmation in
  `submitInner`; the merge kept that block, and mission bootstrap only sets up the
  mission host/recovery before it, so assessment confirmation behaviour is unchanged.
- `intent-classifier.ts` conflict: master moved to registry-derived `SLASH_COMMANDS`;
  we kept master's implementation (automatically includes `/mission`) and dropped the
  fixed-size assertion.

After final rebase: `bun run typecheck` exit 0; mission/TUI/freeflow/capabilities batch
174 pass, 0 fail.

### 2. Incremental Intelligence contribution

- `ProductionMissionIntelligence.recordLearnings` now invokes the existing governed
  accumulation hook (`runtime.closeout._step_incremental_intelligence` →
  `accumulate_for_engagement`) when verified findings with evidence exist.
- The hook enforces feature flags, read/share access, tenant boundary and SPEC
  verification provenance; the adapter never writes cross-engagement records directly.
- Outcome (`completed` / `skipped` / `unavailable` / `error`, counts, reason) persists in
  `mission.intelligence.incrementalContribution` and appears in the report under
  Incremental Intelligence as governed contribution.
- Live local hook check returned `status: "skipped"`, `authorized: false` with reason
  "encountered no owning tenant; cross-engagement SPEC recall is refused" — honest
  governance refusal, not a claimed contribution.
- Tests cover verified submission + accumulation, governed skip propagation, unverified
  exclusion, once-only submission across cycles, and report rendering (mission suite 84 pass).

### 3. Combined-test failures (root cause)

Pre-existing test isolation bug, not caused by mission changes:

- `test/preload.ts` sets `ARGUS_ALLOW_PLAINTEXT_FALLBACK=1` for the whole test process.
- `test/argus/unit/engagement-store.test.ts` deletes that env var in `afterAll` instead
  of restoring the prior value (same pattern in several other suites).
- Later `EngagementStore` writes then fail closed with `requireWriteKey`.

Proof:
- `dual-db-store.test.ts` alone: 13 pass, 0 fail.
- A preload that only deletes `ARGUS_ALLOW_PLAINTEXT_FALLBACK` reproduces 11 failures
  with the same missing-master-key error.
- Same combined failure exists on clean upstream `master` `242e5361`
  (`engagement-store + dual-db`: 55 pass, 11 fail).
- Combined batch without `engagement-store.test.ts`: 364 pass, 0 fail.

The capabilities failure seen on base `ed42df85` was fixed by upstream `242e5361`.

### 4. Real-provider smoke test

- `refuseless` / `deepseek-v4.1-flash-fast` (user's configured model): TUI and direct
  API both returned HTTP 403 Forbidden — provider-side rejection.
- With the user's approval, used working real model `openrouter/free` via the configured
  OpenAI-compatible endpoint in a real tmux TUI: real model performed a complete
  Free-flow turn with tool calls (read fixtures, shell/project inspection, 24 session
  steps logged), then mission `MSN-mydlmw10-1-1a3f2e58` was started interactively and
  the real model ran mission cycle 1 (tools/thoughts observed; record `cycles: 1`).
  The cycle was stopped early with `/mission stop` (STOPPED + report persisted) because
  free-model reasoning turns exceed the smoke-test budget.
- That long real-model turn exposed and fixed a lease-heartbeat defect: the lease was
  only renewed between cycles, so a cycle longer than the 60s TTL appeared stale in
  `/mission status`. `runtime.ts` now renews the lease on a heartbeat timer while a
  cycle is in flight; regression test added; mission suite 84 pass, 0 fail.
- Evidence captures: `/tmp/argus-mission-real/evidence/`.

### 5. Independent review findings and fixes

An independent read-only reviewer inspected the branch. All CRITICAL and HIGH findings
were fixed and covered by regression tests:

- **Cross-process lease atomicity** — lease acquire/refresh/release now run under a
  short-lived cross-process lock directory and write the lease atomically
  (temp file + rename); same-holder refresh persists its expiry. Dead-pid takeover and
  expiry are decided inside the lock, eliminating split-brain acquisition.
- **Stale control overwrite** — `tick` rechecks lease ownership, aborts without saving
  if the lease was lost, never mutates terminal records, and commits through
  `commitCycle` which reloads the freshest durable record and merges control fields
  (status, pause intervals, steering, blockers, report) so pause/stop/steer landing
  during async post-turn intelligence are never overwritten. Paused turns now record
  their cycle result instead of being discarded.
- **Verification bypass** — executor/model-claimed findings and evidence references are
  now verified through `intelligence.verifyEvidence` before entering
  `verifiedFindings`/`evidenceRefs`; unverified claims are recorded as unverified and
  rejected. Findings from another engagement can no longer verify evidence
  (`getFindingEngagementId` must match the mission engagement). Failed brief retrieval
  clears cached verified refs.
- **Lease ownership during turns** — heartbeat refresh failure sets a lost-lease flag
  and stops the cycle without touching durable state.
- **Recovery edge cases** — interrupted `INITIALIZING` missions fail closed
  (no invalid transition, lease released); per-record recovery is wrapped so one
  failure cannot abort others; resume/recovery validate session, engagement and target
  identity against the persisted mission.
- **Command/store isolation** — mission ids are validated before path use; status/report
  lookups are restricted to the originating session; `/mission start` no longer
  reports "started" when initialization returned BLOCKED/FAILED.
- **Bounded state / duplicate learning** — verified findings are submitted to
  SPEC/Incremental Intelligence once (`knowledgeSubmitted`), unverified observations and
  attempts are bounded, out-of-scope records are capped, objective-limit events no
  longer spam, and per-mission config is persisted and used after recovery.
- **TUI executor fidelity** — the prompt executor extracts tool calls and token usage
  from the completed turn, reports interruption, and aborts the server-side session when
  the mission runtime signals cancellation. Report wording no longer labels
  elapsed-minus-explicit-pauses as pure active time (unmeasured downtime is called out).
- **Regression tests added**: concurrent control races (stop during cycle, pause during
  post-turn intelligence), interrupted INITIALIZING recovery, eligibility identity
  mismatch, path traversal, unverified evidence rejection, once-only knowledge
  submission, lease heartbeat across long turns, cross-engagement finding rejection.

Remaining known limitations (documented, non-blocking): Python-bridge dependence for
SPEC/II/graph; corrupt mission JSON files are skipped on list (not quarantined); some
secondary record events are persisted on the record without also being appended to the
event ledger; control commands from a second process rely on the same whole-record
commit discipline as the owning worker.

### 6. Second review pass — additional fixes

A focused re-review verified the lease/verification/identity fixes and found two
remaining critical/high paths, both fixed:

- **Stale `terminate()`/`finalize()` during async post-turn work** — terminal
  transitions now re-read durable state, require current lease ownership, reject
  invalid transitions, and preserve concurrent pause/steer/control fields and events
  before saving. `finalize()` refuses to save or release a lease it does not own.
  `evaluateCompletion`/`evaluateProgress` also re-check durable RUNNING state before
  transitioning, and a paused cycle records its completed cycle through
  `commitCycle` instead of being dropped. Regression tests cover pause and stop
  during post-turn intelligence and completion attempts.
- **Crash-safety of the lease lock directory** — the lock now records owner pid/host/
  timestamp and reclaims stale locks (dead same-host pid or age > 2s) so a crash
  holding the lock cannot permanently wedge a mission. Tampered mission JSON whose id
  does not match its filename is ignored; event-ledger writes validate the id.
- **Fail-closed verification result** — `verifiedRefs` trusts only
  `verifyEvidence.verified` (a `verified:false, missing:[]` result can no longer promote
  claimed refs), covered by a regression test.
- **Bounds and isolation** — `attempts`, `verifiedFindings` and `evidenceRefs` are
  bounded; `commitCycle` merges concurrent control events; `start()` no longer mutates
  the process-wide config when a per-mission override is provided; lease acquisition
  errors during recovery are isolated per record; the injected-runtime host path
  attaches the event sink when notifications are configured; dead response logic in
  `missionPromptResult` was removed; brief-verified refs also honor local engagement
  ownership.

Mission suite now: 84 pass, 0 fail.
