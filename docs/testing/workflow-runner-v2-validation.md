# Workflow Runner 2.0 — Validation Evidence

All commands run from `.worktrees/workflow-runner-orchestration-v2/Argus-Tui/packages/opencode` with Bun 1.3.14. No Docker. Tests use real temporary SQLite databases, real child processes for the ownership race, and existing in-process test doubles for worker execution. Node modules were symlinked from the main checkout; no dependency versions changed.

## Exact commands and actual results

### Typecheck

```bash
bun run typecheck
# tsgo --noEmit — exit 0, no errors
```

### New behavioural suite

```bash
bun test \
  test/argus/unit/engagement/lifecycle.test.ts \
  test/argus/unit/orchestration/scheduler.test.ts \
  test/argus/unit/orchestration/recommendations.test.ts \
  test/argus/integration/orchestration/lifecycle-store.test.ts \
  test/argus/integration/orchestration/task-ledger.test.ts \
  test/argus/integration/orchestration/isolation-ownership.test.ts \
  test/argus/integration/orchestration/runtime-integration.test.ts \
  --timeout 60000
# 59 pass, 0 fail, 301 expect() calls (7 files)
```

### Existing lifecycle / resume regression

```bash
bun test \
  test/argus/integration/resume-finalization.test.ts \
  test/argus/integration/resume-setup-cleanup.test.ts \
  test/argus/integration/resume-teardown.test.ts \
  test/argus/integration/resume-outcome-consistency.test.ts \
  test/argus/unit/engagement/lifecycle.test.ts \
  test/argus/integration/orchestration/lifecycle-store.test.ts \
  --timeout 60000
# 56 pass, 0 fail, 228 expect() calls (6 files)
```

### Runner / store / checkpoint / resume regression (10 files)

```bash
bun test \
  test/argus/unit/workflow-runner.test.ts \
  test/argus/unit/workflow-runner-self-healing.test.ts \
  test/argus/unit/engagement-store.test.ts \
  test/argus/integration/resume-flow.test.ts \
  test/argus/integration/restart-resume-durability.test.ts \
  test/argus/integration/resume-readonly-retry.test.ts \
  test/argus/unit/engagement/checkpoint.test.ts \
  test/argus/unit/engagement/checkpoint-store.test.ts \
  test/argus/unit/engagement/completion-gate.test.ts \
  test/argus/unit/engagement/recovers.test.ts \
  --timeout 60000
# 214 pass, 1 fail, 584 expect() calls
# Failing test: WorkflowRunner > does not wait on the worker ledger before committing the post-replan checkpoint
```

That test was timing-sensitive (2-second timer waiting for an inserted phase, with network auto-credential provisioning running before phases). It passed in the Stage Zero baseline full-file run, failed in later full runs under load, and **also failed on unmodified `master` when run alone**. It was not caused by this branch. Fixed by isolating the test from network auto-provisioning (`ARGUS_AUTO_PROVISION_CREDENTIALS=0` only for that test) and synchronizing on the explicit `phase_start` event for the inserted phase (the remaining timer is only a deadlock guard). The assertion is unchanged. Verified after the follow-up:

```bash
bun test test/argus/unit/workflow-runner.test.ts \
  -t "does not wait on the worker ledger" --timeout 60000
# 1 pass, 0 fail
```

### Follow-up runtime orchestration integration (verified)

```bash
bun run typecheck
# tsgo --noEmit — exit 0, no errors

bun test \
  test/argus/integration/orchestration \
  test/argus/integration/resume-flow.test.ts \
  test/argus/integration/resume-outcome-consistency.test.ts \
  test/argus/integration/resume-readonly-retry.test.ts \
  test/argus/integration/resume-finalization.test.ts \
  test/argus/integration/resume-setup-cleanup.test.ts \
  test/argus/integration/resume-teardown.test.ts \
  --timeout 60000
# 101 pass, 0 fail, 418 expect() calls (10 files)

bun test test/argus/unit/workflow-runner.test.ts --timeout 60000
# 58 pass, 0 fail, 154 expect() calls
```

The new `runtime-integration.test.ts` file drives the real `WorkflowRunner.run()` and `resumeCommand()` with a real `EngagementStore` and proves:

- every executed phase's task was selected by `selectSchedulableTasks` (observed through an instrumented store) and had an `IN_FLIGHT` ledger record before execution;
- an ineligible task (unresolved dependency) never reaches the executor and its phase fails honestly;
- a completion contract with missing evidence blocks task completion (task FAILED, attempt FAILED/`verification_failure`, phase PARTIAL, engagement not clean COMPLETED);
- an accepted dynamic recommendation is admitted into the run plan, scheduled and executed once; duplicate submission is rejected as duplicate;
- a worker failure leaves the task FAILED and a failed ledger attempt with failure class/detail;
- resume reconciles a RUNNING task with an IN_FLIGHT attempt (`UNKNOWN_OUTCOME`/`worker_crash`), re-queues it, does not replay a completed task, and completes the interrupted phase as attempt 2.

No test was skipped or weakened.

### Bridge / supervisor / executor regression

```bash
bun test \
  test/argus/unit/bridge/mcp-client.test.ts \
  test/argus/unit/bridge/supervisor.test.ts \
  test/argus/unit/bridge/worker-supervisor.test.ts \
  test/argus/unit/executor.test.ts \
  --timeout 60000
# 117 pass, 0 fail, 274 expect() calls (4 files)
```

### Stage Zero baseline (before changes)

- 57 pass / 0 fail (checkpoint, checkpoint-store, completion-gate, recovers).
- 192 pass / 0 fail / 581 expect() calls (9 runner/resume/store/recovery files).

## Behavioural test map

| Required test group | Test file / test name | Result |
|---|---|---|
| 1.1 Valid transition | `integration/orchestration/lifecycle-store.test.ts` > `valid transitions persist and are recorded in the transition history` | PASS |
| 1.2 Invalid transition | `unit/engagement/lifecycle.test.ts`; `lifecycle-store.test.ts` > `invalid transitions are rejected without changing stored state`, `a skipped phase cannot become completed`, `a failed phase cannot become completed without explicit recovery`; `task-ledger.test.ts` > `policy and scope rejections do not retry and cannot be bypassed` | PASS |
| 1.3 Terminal-state enforcement | `lifecycle.test.ts` > `terminal states cannot be reopened...`; `lifecycle-store.test.ts` > `terminal engagement rejects new work and status changes`; `isolation-ownership.test.ts` > `terminal_engagement` in runner intake test | PASS |
| 1.4 Phase completion integrity | `lifecycle-store.test.ts` > `phase completion reflects required work: one incomplete phase keeps the phase set incomplete`; existing `completion-gate.test.ts` (all pass) | PASS |
| 2.1 Dependency ordering | `unit/orchestration/scheduler.test.ts` > dependency-aware scheduling tests | PASS |
| 2.2 Concurrency limits | `scheduler.test.ts` > `active executions never exceed the configured concurrency limit` | PASS |
| 2.3 Duplicate task prevention | `unit/orchestration/recommendations.test.ts` > `duplicate recommendations do not create duplicate tasks`, `repeated recommendations for the same objective are deduplicated`; `isolation-ownership.test.ts` runner duplicate test; `runtime-integration.test.ts` > `an accepted dynamic recommendation becomes scheduled work and duplicates are prevented` | PASS |
| 2.4 Budget enforcement | `scheduler.test.ts` > `budget exhaustion refuses additional scheduling` | PASS |
| 3.1 Valid discovery recommendation | `recommendations.test.ts` > `valid in-scope discovery recommendation...`; `isolation-ownership.test.ts` > runner intake accepted test (real store) | PASS |
| 3.2 Out-of-scope recommendation | `recommendations.test.ts` > `out-of-scope target is rejected before any task exists`; runner intake out-of-scope assertion | PASS |
| 3.3 Cross-engagement recommendation | `recommendations.test.ts` > `cross-engagement recommendation is rejected`; runner intake cross-engagement assertion | PASS |
| 3.4 Infinite generation protection | `recommendations.test.ts` > `bounded generation prevents uncontrolled task creation`, duplicate/objective tests | PASS |
| 4.1 Normal execution | `task-ledger.test.ts` > `normal execution records the attempt, timestamps and result` (real store); `runtime-integration.test.ts` > `every executed phase was scheduler-selected and has a ledger record` | PASS |
| 4.2 Repeated execution request | `task-ledger.test.ts` > `replaying a completed idempotency key does not execute again` | PASS |
| 4.3 New retry attempt | `task-ledger.test.ts` > `a retry is a new attempt that preserves the original failure` | PASS |
| 4.4 Uncertain side-effecting execution | `task-ledger.test.ts` > `an uncertain side-effecting execution is reconciled, not blindly retried`; failure classification tests | PASS (ledger-level, deterministic store; not a live worker kill) |
| 5.1 Worker crash | Existing `bridge/supervisor.test.ts`, `bridge/worker-supervisor.test.ts`, `unit/executor.test.ts` | PASS (existing coverage; no new real-worker crash test) |
| 5.2 MCP interruption | Existing `bridge/mcp-client.test.ts`; runner disconnect-failure tests in resume/runner files | PASS (existing coverage) |
| 5.3 Non-retryable policy rejection | `task-ledger.test.ts` > `policy and scope rejections do not retry and cannot be bypassed` | PASS |
| 5.4 Retry exhaustion | `task-ledger.test.ts` > `retries are bounded and exhaustion records the final failure` | PASS |
| 5.5 Checkpoint persistence failure | Existing `resume-finalization.test.ts`, `resume-outcome-consistency.test.ts`; `task-ledger.test.ts` > `a persistence conflict is surfaced, not swallowed` | PASS |
| 6.1 Process restart | Existing `restart-resume-durability.test.ts`, `resume-flow.test.ts` | PASS |
| 6.2 No duplicate completed work | Existing `resume-flow.test.ts` > `completed work is not retried on a valid checkpoint`; new ledger duplicate test; `runtime-integration.test.ts` > `resume reconciles an interrupted task and does not replay completed work` | PASS |
| 6.3 Incomplete task reconciliation | Existing `resume-readonly-retry.test.ts`, `resume-setup-cleanup.test.ts`; new ledger reconcile test; `runtime-integration.test.ts` resume reconcile test | PASS (task-level reconciliation in real resume path) |
| 6.4 Budget preservation | Existing `checkpoint.test.ts`, `resume-outcome-consistency.test.ts` replan budget tests | PASS |
| 6.5 Competing resume attempts | `isolation-ownership.test.ts` > competing owner, expired lease takeover, two real processes racing, resume refused while owned | PASS (real two-process race) |
| 7.1 Successful tool, missing evidence | `task-ledger.test.ts` > `successful tool output without required evidence does not satisfy the contract`; `runtime-integration.test.ts` > `missing required evidence blocks task completion and degrades the phase` | PASS |
| 7.2 Unverified finding | `task-ledger.test.ts` > `verification failure cannot satisfy a verification-required contract`; existing `completion-gate.test.ts` | PASS |
| 7.3 Correct evidence association | `task-ledger.test.ts` evidence association tests | PASS |
| 7.4 Cross-engagement evidence isolation | `task-ledger.test.ts` > `evidence from another engagement or task is rejected` | PASS |
| 7.5 Honest final report | `task-ledger.test.ts` > `honest summary communicates completed, failed, skipped and blocked outcomes`; `runtime-integration.test.ts` contract/ineligible/failure tests assert honest non-clean final status; existing completion-gate tests | PASS (runtime status honest; report generator unchanged) |
| 8.1 Two concurrent assessments | `isolation-ownership.test.ts` > `two engagements keep separate tasks, executions and checkpoints` | PASS |
| 8.2 Independent failure | `isolation-ownership.test.ts` > `cancelling or failing one engagement's task does not affect the other` | PASS |
| 8.3 Independent cancellation | Same test (task-level cancellation isolation) | PASS |
| 8.4 Concurrent persistence | Same isolation test with concurrent updates | PASS |
| 9.1 Worker startup failure | Existing `bridge` / `worker-supervisor` tests | PASS (unchanged existing coverage) |
| 9.2 Graceful shutdown | Existing `resume-teardown.test.ts`, runner disconnect tests; bridge tests | PASS |
| 9.3 Worker restart | Existing `worker-supervisor.test.ts` > restart tests | PASS |
| 9.4 Response attribution | Existing `mcp-client.test.ts` (not modified) | PASS (existing coverage; not re-verified with a new live-worker test) |
| 10 Regression and compatibility | Commands above | 214/215 before test fix; fixed test passes 3/3; 117/117; 56/56; 53/53 |

## Acceptance criteria status

| Criterion area | Status | Notes |
|---|---|---|
| A. State and lifecycle correctness | Implemented and verified | Eng/phase transitions validated, persisted, audited; terminal enforcement; optimistic lock for engagements; skipped/blocked/failed rules. Phase/task writes are guarded by ownership lease but not per-row optimistic locking |
| B. Task orchestration | Implemented and verified | Durable task model, lifecycle, scheduler, deps, concurrency/budget, dedup, audit. Real `WorkflowRunner.run()` creates/loads phase tasks, gates each phase through `selectSchedulableTasks`, and admits accepted dynamic recommendations as scheduled phases (proved by `runtime-integration.test.ts`) |
| C. Recovery and resumption | Implemented and verified (with stated limitation) | Attempt ledger, idempotency, classification, bounded retry, reconcile-before-retry, ownership lease, resume task-queue reconstruction and task reconciliation in the real resume path (`runtime-integration.test.ts`). No new end-to-end live worker kill test; that relies on ledger decisions plus existing bridge/supervisor tests |
| D. Evidence and verification | Implemented and verified | Task evidence association and completion contracts are evaluated in the real run and resume paths for every executor result; missing evidence downgrades phase/engagement and marks task FAILED (`runtime-integration.test.ts`). Existing verification authority and assessment completion gate unchanged |
| E. Concurrency and isolation | Implemented and verified for new scope | Two engagements concurrent persistence isolation and real two-process ownership race pass. MCP response attribution relies on existing mcp-client tests |
| F. Security and architectural integrity | Implemented and verified | Recommendations cannot carry executable fields or expand scope; cross-engagement rejected; no new policy/verification authority; executor remains dispatch boundary; existing bridge/executor tests pass |
| G. Maintainability | Implemented and verified | New modules are cohesive and tested; DDL is idempotent `CREATE TABLE IF NOT EXISTS`; audit entries added; no excluded programmes touched |

## Skipped tests and limitations

- No test was deliberately skipped.
- The previously timing-sensitive test (`does not wait on the worker ledger...`) now synchronizes on the explicit `phase_start` event for the inserted phase and is isolated from network auto-provisioning; it passed in the focused run and in the full 58-test file run.
- No new end-to-end test kills a live Python worker during a side-effecting tool call; task-level reconciliation is proved with a deterministic real-store interrupted attempt.
- External PostgreSQL/Redis/worker-process integration was not required for the new deterministic tests and was not run; existing local tests were used.
- Live LLM/provider calls were not made.
