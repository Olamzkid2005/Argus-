# Workflow Runner 2.0 — Final Implementation Report

## A. Git isolation

- Branch: `feat/workflow-runner-orchestration-v2`
- Worktree: `.worktrees/workflow-runner-orchestration-v2`
- Base branch: `master` (same as `origin/master` at start)
- Base commit: `4949a57c9c041ed63e47091bbed4eff549449d0f`
- Commits: `a9269ee0` (initial orchestration), `e3cc6f46` (deterministic timing test), both pushed to `origin/feat/workflow-runner-orchestration-v2`, plus the runtime orchestration integration follow-up commit `736f3d4a` on the same branch (pushed to `origin/feat/workflow-runner-orchestration-v2`).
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
- `src/argus/orchestration/types.ts` — `AssessmentTask`, `TaskCompletionContract`, `TaskExecutionRecord`, `EngagementOwner`, `ITaskStore`, `asTaskStore`.
- `src/argus/orchestration/scheduler.ts` — pure `selectSchedulableTasks`: dependency resolution, concurrency slots, budget, capability blocking, priority + age boost, terminal exclusion.
- `src/argus/orchestration/recommendations.ts` — `validateRecommendation`, dedup key, source allowlist, forbidden execution fields, scope/origin checks, generation bounds, dependency validation, optional completion contract.
- `src/argus/orchestration/runtime.ts` — runtime helpers that connect the task model to real execution: `ensurePhaseTasks`, `createPhaseTask`, `syncPhaseTaskPriorities`, `queueTaskForExecution`, `reconcileInterruptedTasks`, `admitDynamicTasks`, `materializeDynamicPhase`, `taskEvidenceFromFindings`, `evidenceRefs`, `forceTaskStatus`.
- `src/argus/workflow-runner.ts` — runtime integration in `run()`: planned phases become persisted tasks; each phase is gated through `selectSchedulableTasks`; completed tasks are never re-executed; ineligible tasks are blocked without reaching the executor; every attempt is opened/completed in the ledger around `executor.execute`; results are evaluated against the task completion contract; dynamic recommendations are admitted and scheduled; `submitRecommendation` validated intake (no execution).
- `src/argus/commands/resume.ts` — runtime integration in resume: recovers task queue, reconciles interrupted RUNNING/IN_FLIGHT tasks, re-evaluates completed/failed/skipped task state from persisted phases, gates each phase through the scheduler, records ledger attempts, evaluates completion contracts, and avoids replaying completed work.

### Recovery and idempotency
- `src/argus/orchestration/failure.ts` — `classifyFailure`, `decideRecovery` (bounded retry, reconcile, block, fail, escalate).
- `src/argus/orchestration/ledger.ts` — `decideExecutionStart`, `beginTaskExecution`, `completeTaskExecution`, stable execution ids, attempt numbering, reconcile-before-retry, duplicate detection. Attempts explicitly marked `reconciled: ...` on restart may proceed as a new attempt; unresolved uncertain attempts still require reconciliation.

### Checkpoint and resume
- Existing checkpoint code unchanged; lifecycle fixes ensure `INTERRUPTED → COMPLETED*` finalization works.
- `EngagementStore.claimEngagementOwner` / `releaseEngagementOwner` / `getEngagementOwner` — atomic single-statement lease upsert on root DB `engagement_locks`; expiry takeover; used by resume and existing-engagement runner runs.

### Evidence and verification
- `src/argus/orchestration/completion.ts` — `associateEvidence` (engagement/task match), `evaluateCompletionContract` (required evidence, verification proof, dependencies, non-terminal status), `summarizeTaskOutcomes` (honest COMPLETED/PARTIAL/FAILED/BLOCKED with gaps).
- Runtime integration converts executor findings into task evidence records (`taskEvidenceFromFindings`), evaluates each task's completion contract on both run and resume paths, blocks task completion with a `verification_failure` execution record when requirements are missing, and downgrades the phase so the engagement cannot report clean completion.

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
| B. Task orchestration | 10 | 0 | 0 | scheduler/recommendation/ledger tests; runtime-integration tests prove scheduler gating, real task persistence, ineligible blocking and dynamic recommendation execution in `WorkflowRunner.run()` |
| C. Recovery and resumption | 11 | 0 | 1 | ledger/failure tests, existing resume tests, ownership race; runtime-integration tests prove interrupted task reconciliation, failure state and no replay of completed work; no new live worker-kill integration test |
| D. Evidence and verification | 7 | 0 | 0 | completion contract tests, runtime-integration missing-evidence test, existing verification/completion tests; contracts are evaluated in the real run and resume paths |
| E. Concurrency and isolation | 4 | 0 | 1 | isolation tests + real two-process ownership race; MCP response attribution relies on existing tests |
| F. Security and architectural integrity | 8 | 0 | 0 | recommendation security tests, bridge/executor regression tests, unchanged governance |
| G. Maintainability | 6 | 0 | 0 | cohesive new modules, runtime helper module, idempotent DDL, audit entries, docs |

"Passed" counts reflect implemented and tested items; the remaining blocked/limited item is the absence of a new live worker-kill end-to-end test (existing bridge/supervisor tests and deterministic ledger reconciliation cover the behaviour).

## E. Behavioural tests

- New behavioural suite (including runtime integration): `59 pass, 0 fail, 301 expect() calls` across 7 files.
- Typecheck: `bun run typecheck` exit 0.
- Follow-up integration + resume regression: `101 pass, 0 fail, 418 expect() calls` across 10 files.
- `test/argus/unit/workflow-runner.test.ts` full file: `58 pass, 0 fail, 154 expect() calls`.
- The previously timing-sensitive test `WorkflowRunner > does not wait on the worker ledger before committing the post-replan checkpoint` now synchronizes on the explicit `phase_start` event for the inserted phase and is isolated from network auto-provisioning (`ARGUS_AUTO_PROVISION_CREDENTIALS=0` only for that test); its assertion is unchanged and it passed both focused and full-file runs.
- Resume finalization/setup/teardown/consistency + lifecycle rerun (previous stage): `56 pass, 0 fail`.
- Bridge/supervisor/executor regression (previous stage, unchanged code): `117 pass, 0 fail`.
- Execution classes run: real SQLite persistence tests, real two-process ownership race, instrumented real `WorkflowRunner.run()` and `resumeCommand()` integration with injected planner/executor/bridge, deterministic scheduler/recovery/evidence tests, existing runner/resume integration tests using test doubles.

## F. Remaining limitations

1. No new end-to-end test kills a live Python worker during a side-effecting tool call. Task-level reconciliation is verified with a deterministic real-store interrupted attempt and existing bridge/supervisor tests; a live kill test was not added.
2. No per-row optimistic locking on phase/task tables; concurrent writers are prevented by the single-owner lease, not by row version checks.
3. Existing report generation does not yet include task-level outcome summaries; the summary function exists for future reporting integration, and runtime status/phase/task outcomes are now honest.
4. Live LLM/provider calls were not made; model-dependent replan suggestions were stubbed in tests.
5. Existing verification authority, policy layer, planner, executor concurrency model, MCP bridge, Python worker and excluded programmes were not modified.

## G. Final verdict

**FULLY IMPLEMENTED** (for the approved Workflow Runner 2.0 orchestration scope)

The task model, scheduler, execution ledger, completion contracts and resume queue are now authoritative in the real `WorkflowRunner.run()` and `resumeCommand()` paths, not only at the service level. Instrumented integration tests prove scheduler selection, ledger recording, ineligible-task blocking, evidence-gated completion, dynamic recommendation scheduling/dedup, recoverable failure state and resume reconciliation without replaying completed work. Lifecycle enforcement, ownership isolation, recommendation security and existing regression suites remain green. The limitations listed above are non-blocking for this scope.

## H. Git delivery

- Commits on `feat/workflow-runner-orchestration-v2`: `a9269ee0` and `e3cc6f46` (pushed to `origin/feat/workflow-runner-orchestration-v2`), plus the runtime orchestration integration follow-up commit `736f3d4a` (pushed to `origin/feat/workflow-runner-orchestration-v2`).
- Branch status: not merged; all commits pushed to `origin/feat/workflow-runner-orchestration-v2`.
- Original worktree and `master` were not modified; all changes are inside `.worktrees/workflow-runner-orchestration-v2`.
- Waiting for review and explicit approval before integration or further push.
