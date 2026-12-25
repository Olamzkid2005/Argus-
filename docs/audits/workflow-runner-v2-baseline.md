# Workflow Runner 2.0 — Stage Zero Baseline Audit

## Git baseline

- Repository: `/Users/mac/Documents/Argus-`
- Base branch: `master` (matches `origin/master`)
- Base commit: `4949a57c9c041ed63e47091bbed4eff549449d0f` — `test: fix leaked swarm patch, stale assertions and supervision cleanup hang`
- Programme branch: `feat/workflow-runner-orchestration-v2`
- Worktree: `.worktrees/workflow-runner-orchestration-v2`
- Original worktree state at start: branch `master`, untracked `.tmp/` and `scan-evidence-9987f5b7/` (left untouched)
- Existing branch/worktree with the required name: none. Created from `master`.

## Existing implementation overview

| Area | Owner | Implementation | Observed gap before this branch |
|---|---|---|---|
| Assessment lifecycle | `WorkflowRunner.run` (`src/argus/workflow-runner.ts`) + `EngagementStore.updateStatus` | Creates/reuses engagement, runs phases, persists findings and checkpoints | `updateStatus` accepted any status → any status (terminal reopening possible); no audited transition history |
| Phase transitions | `WorkflowRunner` / `resumeCommand` + `EngagementStore.savePhase(s)` | Writes phase rows at start/end boundary | `savePhase(s)` accepted any status; `SKIPPED → COMPLETED` and `FAILED → COMPLETED` were possible without a recorded decision |
| Task tracking | none (phases were the only work unit) | Planner emits phases; replan inserts phases | No first-class task with stable id, dependencies, priority, idempotency and evidence references |
| Execution state | `EngagementStore` per-engagement SQLite + `engagement_checkpoints` | Checkpoints at phase boundaries, findings/phases in per-engagement DB | No durable per-attempt execution ledger or idempotency key |
| Checkpointing | `writeRunCheckpoint` / `saveRunCheckpoint` + `engagement/checkpoint.ts` | Synchronous phase-boundary and post-replan checkpoints; failure raises and invalidates completion | Already strong; unchanged |
| Resumption | `commands/resume.ts` + `validateCheckpoint` | Restores saved plan, scope, limits, replan budget, degradation ledger; blocks ambiguous state-changing in-flight work | No execution-ownership lease: two concurrent resumes could race on the same engagement |
| Retries | `WorkflowRunner` autonomous phase loop | One retry in autonomous mode | No failure classification; retry policy was per-mode, not per-failure class |
| Worker failure handling | `bridge/mcp-client.ts`, `bridge/supervisor.ts`, runner disconnect contract | Bridge connect/disconnect guarded in `finally`; disconnect failure forces FAILED | Not changed by this programme; existing lifecycle retained |
| Duplicate prevention | `findingIdentity` + `mergeFinding`; idempotency of resume phase rows | Findings merged by identity; completed phases skipped on resume | No idempotency ledger for task/execution requests |
| Concurrency isolation | Per-engagement SQLite DBs; `tui/scan-store.ts` keyed state | Engagement data scoped by `engagement_id`; optimistic `version` on engagements | No cross-process owner lease on one engagement; no task/execution isolation tests |
| Evidence association | Findings carry `evidence` + `verification_result`; browser proof persisted to Python ledger | Completion gate prevents clean COMPLETED with unverified candidates | No task-level evidence association / completion contract |
| Completion decisions | `engagement/completion-gate.ts` (`decideRunOutcome`) + `goal-conclusion.ts` | Distinguishes COMPLETED / COMPLETED_WITH_GAPS / DEGRADED / PARTIAL / FAILED / INTERRUPTED | Task-level honest summary was absent |
| Dynamic task insertion | `WorkflowPlanner.replan` (rule, LLM, chain, hypothesis) | Inserts replan phases with bounded budgets | No validated external recommendation intake (engagement/scope/shape/dedup/generation bounds) |
| Policy enforcement | Existing gates in executor / approval audit; Python scope validator | Approval decisions audited; scope validator on runner and browser | Unchanged; recommendation intake rejects execution-instruction fields |
| Reporting handoff | `reporting/generator.ts` from persisted store | Reports read persisted findings/phases/checkpoint | Unchanged; task summaries available for future report extension |

Runtime flow traced: CLI/TUI → `runAssessment`/`WorkflowRunner.run` → `WorkflowPlanner` → `InProcessExecutor` → `WorkersBridge` → Python MCP → tool execution → verification → checkpoint/findings persistence → completion gate → report.

## Historical concern re-audit

| Historical concern | Classification | Evidence |
|---|---|---|
| WorkflowRunner God Object | Partially addressed (existing); not expanded further | Runner remains large (~3.1k lines), but new orchestration logic is in separate modules under `src/argus/orchestration/` and `engagement/lifecycle.ts` |
| Shared singleton ScanStore cross-engagement interference | Existing architecture uses engagement-keyed state map in `tui/scan-store.ts`; not re-audited by new tests | Not modified by this branch |
| Incorrect `SKIPPED → COMPLETED` transitions | **Still reproducible before branch; fixed now** | `store.savePhase` had no transition check. New `lifecycle.ts` + store enforcement; test `lifecycle-store.test.ts > a skipped phase cannot become completed` |
| MCP bridge/process leaks | Existing disconnect-in-finally contract; `mcp-client` tests exist | Not modified; runner tests cover disconnect-on-error |
| Excessive coupling to `phaseId` | Existing; task abstraction added now with independent `taskId` | `orchestration/types.ts`, `orchestration/scheduler.ts` |
| Hybrid dispatch rejecting worker-blocked tools | Existing approach: `setWorkerToolStatus` + capability-gap skip | Not modified |
| Recovery budget inconsistencies | Existing checkpoint replan usage persisted; task retry bound added | `orchestration/failure.ts`; tests `retry limit reached` |
| Incorrect fallback accounting | Existing degradation ledger; not modified | Not applicable to new modules |
| Worker crashes leaving misleading states | Existing disconnect contract; unchanged | Not modified in this programme |
| Resumption duplicating completed work | Fixed and covered by existing tests | `resume-flow.test.ts > completed work is not retried on a valid checkpoint` |
| Checkpoint persistence failures | Fixed and covered by existing tests | `resume-finalization.test.ts`, `resume-outcome-consistency.test.ts` |
| Inconsistent phase/engagement status | Partially addressed before; strengthened now | Lifecycle validators + `INTERRUPTED → COMPLETED` allowed for finalize; tests in `lifecycle.test.ts`, `resume-finalization.test.ts` |
| Concurrent assessments sharing mutable execution state | Partially addressed (per-engagement DB); strengthened now | Cross-process ownership lease + isolation tests in `isolation-ownership.test.ts` |

## Baseline test results (before changes)

Commands run from `Argus-Tui/packages/opencode`:

```bash
bun test test/argus/unit/engagement/checkpoint.test.ts \
  test/argus/unit/engagement/checkpoint-store.test.ts \
  test/argus/unit/engagement/completion-gate.test.ts \
  test/argus/unit/engagement/recovers.test.ts --timeout 30000
# 57 pass, 0 fail

bun test test/argus/unit/workflow-runner.test.ts \
  test/argus/unit/workflow-runner-self-healing.test.ts \
  test/argus/unit/engagement-store.test.ts \
  test/argus/integration/resume-flow.test.ts \
  test/argus/integration/restart-resume-durability.test.ts \
  test/argus/integration/resume-readonly-retry.test.ts \
  test/argus/integration/resume-finalization.test.ts \
  test/argus/integration/resume-outcome-consistency.test.ts \
  test/argus/unit/engagement/recovers.test.ts --timeout 60000
# 192 pass, 0 fail, 581 expect() calls
```

Environment notes:
- Node modules were linked from the main checkout for running tests in the worktree; no dependencies were installed or changed.
- No Docker used. Tests use local bun:sqlite temporary databases and in-process test doubles.
- `WorkflowRunner > does not wait on the worker ledger before committing the post-replan checkpoint` is timing-sensitive: it uses a 2-second timer. It passed in the baseline full-file run, later failed under load, and **reproduces on unmodified `master` when run alone**. Root cause: network auto-credential provisioning delays phase start past the timer; fixed in the test by disabling auto-provisioning for that test and increasing the timer (see validation report).

## Gaps selected for implementation

1. Validated engagement and phase status transitions enforced in the store, with audit records.
2. Cross-process engagement execution-ownership lease used by resume and existing-engagement runner runs.
3. Lightweight durable task record and execution-attempt ledger with idempotency keys and attempt history.
4. Failure classification and bounded recovery decisions.
5. Dependency-aware, concurrency/budget-bounded task scheduler.
6. Validated structured recommendation intake (engagement, scope, source, shape, duplicate, generation bounds) exposed through `WorkflowRunner.submitRecommendation`.
7. Task-level evidence association, completion contracts and honest outcome summary.

Deliberately not changed: planner, executor, MCP bridge, Python worker, verification authority, reporting pipeline, SPEC/Incremental Intelligence internals, Offensive Intelligence/Strategy Engine.
