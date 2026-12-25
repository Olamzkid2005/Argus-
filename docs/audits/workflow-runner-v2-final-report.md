# Workflow Runner 2.0 — Final Implementation Report

## A. Git isolation

- Branch: `feat/workflow-runner-orchestration-v2`
- Worktree: `.worktrees/workflow-runner-orchestration-v2`
- Base branch: `master` (same as `origin/master` at start)
- Base commit: `4949a57c9c041ed63e47091bbed4eff549449d0f`
- Final commit: single commit on the new branch on top of the base commit (see `git log -1 feat/workflow-runner-orchestration-v2`). Nothing pushed.
- Working-tree status after commit: clean (untracked node_modules symlinks are ignored; original worktree `.tmp/` and `scan-evidence-9987f5b7/` were never touched).

## B. Audit findings

- Existing components reused: `EngagementStore` (per-engagement SQLite, checkpoints, optimistic lock, audit log), `WorkflowRunner`, `resumeCommand`, `InProcessExecutor`, `WorkersBridge`, `completion-gate`, `checkpoint`, `recovery`, scope validator, existing verification chain.
- Existing bugs already fixed before this branch (not reimplemented): resume duplicate work, checkpoint persistence failure handling, degradation ledger durability, resume finalization status, read-only retry, worker disconnect teardown, goal ledger completion gate.
- Newly confirmed gaps:
  1. `EngagementStore.updateStatus` and `savePhase(s)` accepted any status transition; terminal engagement could be set back to RUNNING and `SKIPPED/FAILED → COMPLETED` was possible.
  2. Resume had no execution-ownership protection against two concurrent owners.
  3. No durable task abstraction, execution-attempt ledger, idempotency key, failure classification, or recommendation intake interface.
  4. No task-level evidence association / completion contract / honest task outcome summary.
- Issues deliberately left untouched: planner, executor concurrency model, MCP bridge, Python worker, verification authority, reporting pipeline, SPEC/Incremental Intelligence internals, Offensive Intelligence/Strategy Engine. The historical timing-sensitive runner test was fixed separately in a follow-up commit.

## C. Implementation summary (source locations)

### State and lifecycle
- `Argus-Tui/packages/opencode/src/argus/engagement/lifecycle.ts` — validated transitions for engagement, phase and task; terminal-state rules; explicit re-execution requires reason.
- `Argus-Tui/packages/opencode/src/argus/engagement/store.ts` — `updateStatus` validates + audits `STATUS_TRANSITION`; `savePhase`/`savePhases` validate phase transitions (with optional `allowReexecution` reason) and audit `PHASE_TRANSITION`; optimistic locking retained.
- `Argus-Tui/packages/opencode/src/argus/commands/resume.ts` — resume retry records explicit re-execution decision; ownership claim/release; early release on validation refusals.
- `Argus-Tui/packages/opencode/src/argus/workflow-runner.ts` — ownership claim for existing-engagement runs; release in teardown.

### Task orchestration and scheduling
- `src/argus/orchestration/types.ts` — `AssessmentTask`, `TaskExecutionRecord`, `EngagementOwner`, `ITaskStore`, `asTaskStore`.
- `src/argus/orchestration/scheduler.ts` — pure `selectSchedulableTasks`: dependency resolution, concurrency slots, budget, capability blocking, priority + age boost, terminal exclusion.
- `src/argus/orchestration/recommendations.ts` — `validateRecommendation`, dedup key, source allowlist, forbidden execution fields, scope/origin checks, generation bounds, dependency validation.
- `src/argus/workflow-runner.ts` — `submitRecommendation(engagementId, recommendation)` validated intake (no execution).

### Recovery and idempotency
- `src/argus/orchestration/failure.ts` — `classifyFailure`, `decideRecovery` (bounded retry, reconcile, block, fail, escalate).
- `src/argus/orchestration/ledger.ts` — `decideExecutionStart`, `beginTaskExecution`, `completeTaskExecution`, stable execution ids, attempt numbering, reconcile-before-retry, duplicate detection.

### Checkpoint and resume
- Existing checkpoint code unchanged; lifecycle fixes ensure `INTERRUPTED → COMPLETED*` finalization works.
- `EngagementStore.claimEngagementOwner` / `releaseEngagementOwner` / `getEngagementOwner` — atomic single-statement lease upsert on root DB `engagement_locks`; expiry takeover; used by resume and existing-engagement runner runs.

### Evidence and verification
- `src/argus/orchestration/completion.ts` — `associateEvidence` (engagement/task match), `evaluateCompletionContract` (required evidence, verification proof, dependencies, non-terminal status), `summarizeTaskOutcomes` (honest COMPLETED/PARTIAL/FAILED/BLOCKED with gaps).

### Worker lifecycle
- Not modified. Existing `WorkersBridge` / `WorkerSupervisor` and disconnect-in-finally contracts retain their behaviour; regression tests pass.

### Security and isolation
- Recommendation payloads with execution-shaped fields (`command`, `tool`, `args`, `payload`, `execute`, `approved`, ...) and unknown sources (including `llm`) are rejected.
- Scope/origin check plus existing scope validator; cross-engagement payloads rejected; terminal engagements reject new work.
- No new policy, scope, approval or verification authority introduced.

## D. Acceptance criteria

| Area | Passed | Failed | Blocked | Evidence |
|---|---:|---:|---:|---|
| A. State and lifecycle | 10 | 0 | 0 | lifecycle tests, lifecycle-store tests, existing completion-gate tests |
| B. Task orchestration | 8 | 0 | 2 | scheduler/recommendation/ledger tests; scheduler not wired into main phase loop; task evidence not auto-evaluated in executor |
| C. Recovery and resumption | 9 | 0 | 2 | ledger/failure tests, existing resume tests, ownership race; no new live worker-kill integration test |
| D. Evidence and verification | 5 | 0 | 2 | completion contract tests, existing verification/completion tests; task contracts not yet fed automatically from phase execution |
| E. Concurrency and isolation | 4 | 0 | 2 | isolation tests + real two-process ownership race; MCP response attribution relies on existing tests |
| F. Security and architectural integrity | 8 | 0 | 0 | recommendation security tests, bridge/executor regression tests, unchanged governance |
| G. Maintainability | 5 | 0 | 1 | cohesive new modules, idempotent DDL, audit entries, docs; main runner/phase loop not refactored |

"Passed" counts reflect implemented and tested items; items marked as not wired into the main phase execution loop are counted under Blocked/limited rather than claimed complete.

## E. Behavioural tests

- New suite: `53 pass, 0 fail, 238 expect() calls` across 6 files.
- Typecheck: `bun run typecheck` exit 0.
- Runner/store/checkpoint/resume regression: `214 pass, 1 fail` across 10 files before the test fix. The single failure was the pre-existing timing-sensitive test `WorkflowRunner > does not wait on the worker ledger before committing the post-replan checkpoint`, caused by network auto-provisioning delaying phase start past its 2-second timer (it also failed on unmodified `master` alone). Fixed by setting `ARGUS_AUTO_PROVISION_CREDENTIALS=0` only for that test and raising its timer to 10s; the test now passes 3/3 runs with unchanged assertions.
- Resume finalization/setup/teardown/consistency + lifecycle rerun: `56 pass, 0 fail`.
- Bridge/supervisor/executor regression: `117 pass, 0 fail`.
- Execution classes run: real SQLite persistence tests, real two-process ownership race, deterministic scheduler/recovery/evidence tests, existing runner/resume integration tests using test doubles.

## F. Remaining limitations

1. The new task model and scheduler are persisted and enforced at the API/service level, but the main `WorkflowRunner.run` phase loop still executes phases directly through the planner/executor. It does not yet create phase-backed tasks or consume `selectSchedulableTasks` to dispatch phases.
2. Task completion contracts and evidence association are enforced by explicit service calls; they are not yet automatically invoked for every executor result inside the run loop.
3. No new end-to-end test kills a live Python worker during a side-effecting tool call. The reconcile-before-retry behaviour is verified at the ledger/decision layer with real SQLite persistence; worker lifecycle relies on existing bridge/supervisor tests.
4. No per-row optimistic locking on phase/task tables; concurrent writers are prevented by the single-owner lease, not by row version checks.
5. The previously timing-sensitive runner test is now deterministic (network auto-provisioning disabled for that test, timer increased to 10s; verified 3/3). No other timing-sensitive tests were changed.
6. Existing reports do not yet include task-level outcome summaries; the summary function exists for future reporting integration.

## G. Final verdict

**PARTIALLY IMPLEMENTED**

The lifecycle enforcement, ownership isolation, task/execution ledger, idempotency, failure classification, bounded recovery decisions, scheduler, validated recommendation intake and task evidence completion contracts are implemented and verified with passing tests. Full integration of task scheduling and evidence contracts into the existing phase execution loop was not done, so the strict "fully implemented and verified" bar is not met.

## H. Git delivery

- Commit: one commit on `feat/workflow-runner-orchestration-v2` containing source, tests and these four documents.
- Branch status: local branch only; not merged, not pushed.
- Original worktree and `master` were not modified; all changes are inside `.worktrees/workflow-runner-orchestration-v2`.
- Waiting for review and explicit approval before integration.
