# Workflow Runner 2.0 — Architecture

## Scope and boundaries

This increment strengthens the existing Workflow Runner. It does not replace the planner, executor, MCP bridge, Python worker, verification system or intelligence engines.

| Responsibility | Owner |
|---|---|
| Engagement coordination | `WorkflowRunner` (`src/argus/workflow-runner.ts`) |
| Engagement/phase transition validation | `src/argus/engagement/lifecycle.ts`, enforced by `EngagementStore` |
| Durable state (engagements, phases, findings, checkpoints, tasks, execution attempts, owner leases) | `EngagementStore` (`src/argus/engagement/store.ts`) |
| Task lifecycle, scheduling | `src/argus/orchestration/scheduler.ts` |
| Recommendation validation | `src/argus/orchestration/recommendations.ts`, exposed by `WorkflowRunner.submitRecommendation` |
| Execution attempts / idempotency | `src/argus/orchestration/ledger.ts` |
| Failure classification / recovery | `src/argus/orchestration/failure.ts` |
| Evidence association / completion contracts | `src/argus/orchestration/completion.ts` |
| Phase planning | `WorkflowPlanner` (unchanged) |
| Execution dispatch | `InProcessExecutor` (unchanged) |
| Policy, scope, approval | Existing governance systems (unchanged; recommendations carry no executable fields) |
| Verification, SPEC, Incremental Intelligence | Existing systems (unchanged; consume through established interfaces) |

## State and lifecycle semantics

### Engagement states

Existing vocabulary retained: `CREATED`, `RUNNING`, `PAUSED`, `INTERRUPTED`, `PARTIAL`, `COMPLETED`, `COMPLETED_WITH_GAPS`, `DEGRADED`, `FAILED`.

- All transitions go through `validateEngagementTransition`.
- Terminal states (`COMPLETED`, `COMPLETED_WITH_GAPS`, `DEGRADED`, `FAILED`) cannot move to RUNNING/PAUSED/PARTIAL without `allowReexecution` plus a reason. A late failure may correct a stale completed outcome to `FAILED` (honest invalidation, not reopening).
- `INTERRUPTED` may be finalized directly to a terminal outcome on resume when no phase work remains.
- `EngagementStore.updateStatus` validates, persists with optimistic locking, and appends a `STATUS_TRANSITION` audit entry.

### Phase states

Existing vocabulary retained: `PENDING`, `RUNNING`, `COMPLETED`, `PARTIAL`, `FAILED`, `SKIPPED`.

- `savePhase` / `savePhases` validate the new status against the stored row.
- `SKIPPED` and `FAILED` cannot become `COMPLETED` without an explicit `allowReexecution` + reason. `COMPLETED`/`PARTIAL` cannot re-run without the same explicit decision (used by resume read-only retry).
- Status changes are audited as `PHASE_TRANSITION`.

### Task states

New lightweight task abstraction in `orchestration/types.ts`:

- Fields: `taskId`, `engagementId`, `phaseId?`, `objective`, `source`, `sourceId?`, `status`, `dependencies`, `priority`, `attemptCount`, `executionId?`, `evidenceReferences`, `capabilities?`, `dedupKey`, `createdAt`, `updatedAt`.
- States: `PENDING → READY → RUNNING → COMPLETED`; alternatives `RUNNING → FAILED | BLOCKED | CANCELLED`; `FAILED/BLOCKED → READY` for recovery; `PENDING/READY → SKIPPED`; `PENDING/READY/RUNNING → CANCELLED`.
- Completed/skipped/cancelled tasks cannot reopen without explicit `allowReexecution` with reason.
- Persisted in the per-engagement DB table `assessment_tasks` with a unique `(engagement_id, dedup_key)` index.

## Persistence model

Added to the per-engagement SQLite schema (created idempotently on open, no destructive migration):

- `assessment_tasks` — task records.
- `task_executions` — one row per execution attempt: `executionId`, `taskId`, `engagementId`, `idempotencyKey`, `attemptNumber`, `status`, worker identity, result reference, evidence references, failure classification/detail, recovery decision, checkpoint reference, timestamps. Unique `(engagement_id, idempotency_key, attempt_number)`.
- Root-DB `engagement_locks` — one lease row per engagement (`owner_id`, pid, host, claimed/expires timestamps) for cross-process ownership.

Existing tables (`phases`, `findings`, `engagement_checkpoints`, `audit_log`, etc.) are unchanged. No existing data store was duplicated.

## Scheduling model

`selectSchedulableTasks(tasks, constraints)` is pure:

- A dependency must exist and be `COMPLETED`; missing or `FAILED`/`SKIPPED` dependencies block the task with a reason.
- Only `PENDING`/`READY` tasks are candidates; terminal work is never re-scheduled.
- Unavailable capabilities park the task as blocked.
- Concurrency limit = `concurrencyLimit - RUNNING tasks`; zero slots stops scheduling.
- Budget bounds the number of tasks started; exhausted budget refuses new work.
- Ordering: effective priority descending (priority + age boost after `starvationAfterMs`), then creation time, then task id.
- `maxTasksPerCycle` caps a scheduling cycle.

Execution itself still goes through `InProcessExecutor` and remains sequential per the existing design unless the executor supports concurrency; no parallel execution was enabled.

## Recovery and resumption

- `classifyFailure` distinguishes: transient infrastructure, permanent tool, policy rejection, scope rejection, approval required, invalid input, worker crash, provider failure, timeout, persistence failure, verification failure, unknown outcome.
- `decideRecovery` maps classification + attempt count + side-effect flag to one decision: `retry` (bounded), `reconcile`, `block`, `fail`, `escalate`.
  - Policy/scope/invalid/permanent/verification failures never retry.
  - Approval-required stays blocked until approval is granted.
  - Unknown outcome or interrupted side-effecting work requires reconciliation before retry.
  - Retry stops at `maxAttempts` and records failure.
- `decideExecutionStart` / `beginTaskExecution`:
  - Existing `COMPLETED` attempt with the same idempotency key → `duplicate`; no new execution.
  - `IN_FLIGHT` / `UNKNOWN_OUTCOME` / `unknown_outcome` attempt → `reconcile`; no new attempt.
  - `BLOCKED` attempt → `blocked`.
  - Otherwise a new attempt number with a stable execution id (`sha256(engagement|task|key|attempt)`), persisted as `IN_FLIGHT`, then updated on completion.
- Ownership: `claimEngagementOwner` atomically inserts/refreshes/takes over an expired lease in a single SQLite statement. Resume and runner runs with an existing engagement claim the lease; a competing owner is refused with an audit entry (`RESUME_OWNERSHIP_REFUSED`). Leases are released in the teardown `finally`.

## Evidence-aware completion

- `associateEvidence` rejects evidence whose `engagementId` or `taskId` does not match the task (cross-engagement isolation).
- `evaluateCompletionContract` checks: task not skipped/blocked/failed/cancelled, required dependencies completed, minimum associated evidence count, and (if required) confirmed verification proof (`verified === true` and proof status reproduced/verified/confirmed/proven).
- `summarizeTaskOutcomes` returns `COMPLETED` only when every task is completed and lists gaps for failed/blocked/skipped/cancelled/pending/running work.
- The existing assessment-level `decideRunOutcome` completion gate is unchanged and remains authoritative for engagement completion.

## Dynamic recommendation intake

`WorkflowRunner.submitRecommendation(engagementId, recommendation)`:

1. Rejects unknown or terminal engagements.
2. Rejects cross-engagement payloads.
3. Rejects unknown sources; accepted sources include discovery, replan, spec, incremental-intelligence, dual-graph, offensive-intelligence, operator, recovery.
4. Rejects any payload carrying execution-shaped fields (`command`, `tool`, `args`, `payload`, `execute`, `approved`, ...): a recommendation names an objective and capabilities only.
5. Validates an explicit target against the engagement origin and the existing scope validator.
6. Deduplicates by source id or normalized objective/capabilities; returns the existing task.
7. Enforces task-count and per-objective generation bounds and validates dependencies exist.
8. Persists a `PENDING` task and returns its id. It never executes anything; execution remains behind the scheduler, policy, approval and executor boundaries.

## Integration boundaries

- SPEC, Incremental Intelligence, Dual Graph and Offensive Intelligence can call the intake interface; their internals are untouched.
- No new policy, scope or verification authority was added.
- The TypeScript executor remains the dispatch boundary; no change was made to the MCP route or Python ReActAgent protocol.
