/**
 * Execution ledger: one durable record per execution attempt.
 *
 * The ledger answers three questions before any work starts:
 *   - has this idempotency key already completed? (do not run it again)
 *   - is an earlier attempt still in flight or of unknown outcome? (reconcile
 *     first; never blindly repeat a side effect)
 *   - otherwise, what is the next attempt number and its stable identity?
 */

import { createHash } from "crypto"
import type {
  AssessmentTask,
  ITaskStore,
  TaskExecutionRecord,
} from "./types"
import type { FailureClass, ExecutionStatus } from "./types"

export interface StartDecisionInput {
  engagementId: string
  taskId: string
  idempotencyKey: string
  existingAttempts: TaskExecutionRecord[]
  sideEffecting?: boolean
  /**
   * Total attempt budget across resumes. When set, attempts already recorded
   * (and the persisted task attempt_count) count against it, so a re-run of
   * the same task cannot retry forever.
   */
  maxAttempts?: number
  /** Persisted assessment_tasks.attempt_count, when available. */
  attemptCount?: number
}

export type ExecutionStartDecision =
  | { action: "execute"; attemptNumber: number }
  | { action: "duplicate"; attempt: TaskExecutionRecord }
  | { action: "reconcile"; attempt?: TaskExecutionRecord; reason: string }
  | { action: "blocked"; attempt?: TaskExecutionRecord; reason: string }

export function nextAttemptNumber(existingAttempts: TaskExecutionRecord[], idempotencyKey: string): number {
  const matching = existingAttempts.filter((attempt) => attempt.idempotencyKey === idempotencyKey)
  return matching.reduce((max, attempt) => Math.max(max, attempt.attemptNumber), 0) + 1
}

/**
 * Decide whether the next call for an idempotency key may execute.
 * Order matters: a completed attempt always wins, then an uncertain/in-flight
 * attempt must be reconciled, then an explicit block.
 */
export function decideExecutionStart(input: StartDecisionInput): ExecutionStartDecision {
  const matching = input.existingAttempts
    .filter((attempt) => attempt.idempotencyKey === input.idempotencyKey)
    .sort((a, b) => a.attemptNumber - b.attemptNumber)

  const completed = matching.find((attempt) => attempt.status === "COMPLETED")
  if (completed) return { action: "duplicate", attempt: completed }

  // An attempt explicitly reconciled on restart ("reconciled: ...") is no
  // longer an open uncertainty: the outcome was recorded and the task was
  // re-queued, so a new attempt may proceed.
  const uncertain = matching.find(
    (attempt) =>
      !(typeof attempt.recoveryDecision === "string" && attempt.recoveryDecision.startsWith("reconciled")) &&
      (attempt.status === "UNKNOWN_OUTCOME" ||
        attempt.status === "IN_FLIGHT" ||
        attempt.failureClass === "unknown_outcome"),
  )
  if (uncertain) {
    return {
      action: "reconcile",
      attempt: uncertain,
      reason:
        uncertain.status === "IN_FLIGHT"
          ? `attempt ${uncertain.attemptNumber} was left in flight; reconcile before retrying`
          : `attempt ${uncertain.attemptNumber} has an uncertain outcome; reconcile before retrying`,
    }
  }

  const blocked = matching.find((attempt) => attempt.status === "BLOCKED")
  if (blocked) {
    return {
      action: "blocked",
      attempt: blocked,
      reason: `attempt ${blocked.attemptNumber} is blocked${blocked.failureClass ? ` by ${blocked.failureClass}` : ""}`,
    }
  }

  // Total attempt budget: attempts persisted from earlier runs (and the task's
  // persisted attempt_count) count against the budget, so resuming a run
  // cannot bypass the retry bound.
  const usedAttempts = Math.max(matching.length, input.attemptCount ?? 0)
  if (input.maxAttempts !== undefined && input.maxAttempts > 0 && usedAttempts >= input.maxAttempts) {
    const latest = matching[matching.length - 1] ?? input.existingAttempts[input.existingAttempts.length - 1]
    return {
      action: "blocked",
      ...(latest ? { attempt: latest } : {}),
      reason: `total attempt budget exhausted (${usedAttempts}/${input.maxAttempts})`,
    }
  }

  // A side-effecting execution has no external idempotency guarantee: no
  // prior attempt exists for this key, so a first attempt may proceed. Any
  // later attempt only reaches here when earlier ones are known failures.
  return { action: "execute", attemptNumber: nextAttemptNumber(input.existingAttempts, input.idempotencyKey) }
}

export function stableExecutionId(
  engagementId: string,
  taskId: string,
  idempotencyKey: string,
  attemptNumber: number,
): string {
  const digest = createHash("sha256")
    .update(`${engagementId}|${taskId}|${idempotencyKey}|${attemptNumber}`)
    .digest("hex")
    .slice(0, 16)
  return `exec-${digest}`
}

export interface BeginExecutionParams {
  engagementId: string
  taskId: string
  idempotencyKey: string
  workerIdentity?: string
  sideEffecting?: boolean
  /** Total attempt budget across resumes for this task. */
  maxAttempts?: number
  now?: Date
}

export type BeginExecutionResult =
  | { started: true; record: TaskExecutionRecord; nextTask: AssessmentTask }
  | { started: false; action: "duplicate" | "reconcile" | "blocked"; attempt?: TaskExecutionRecord; reason: string }

/**
 * Record a new IN_FLIGHT attempt when the ledger allows one. The task row is
 * updated with the new attempt count and execution id in the same call.
 */
export function beginTaskExecution(
  store: ITaskStore,
  task: AssessmentTask,
  params: Omit<BeginExecutionParams, "engagementId" | "taskId">,
): BeginExecutionResult {
  const existingAttempts = store.getTaskExecutions(task.engagementId, task.taskId)
  const decision = decideExecutionStart({
    engagementId: task.engagementId,
    taskId: task.taskId,
    idempotencyKey: params.idempotencyKey,
    existingAttempts,
    sideEffecting: params.sideEffecting,
    maxAttempts: params.maxAttempts,
    attemptCount: task.attemptCount,
  })
  if (decision.action === "duplicate") {
    return { started: false, action: "duplicate", attempt: decision.attempt, reason: "idempotency key already completed" }
  }
  if (decision.action === "reconcile") {
    return { started: false, action: "reconcile", attempt: decision.attempt, reason: decision.reason }
  }
  if (decision.action === "blocked") {
    return {
      started: false,
      action: "blocked",
      ...(decision.attempt ? { attempt: decision.attempt } : {}),
      reason: decision.reason,
    }
  }

  const now = (params.now ?? new Date()).toISOString()
  const record: TaskExecutionRecord = {
    executionId: stableExecutionId(task.engagementId, task.taskId, params.idempotencyKey, decision.attemptNumber),
    taskId: task.taskId,
    engagementId: task.engagementId,
    idempotencyKey: params.idempotencyKey,
    attemptNumber: decision.attemptNumber,
    status: "IN_FLIGHT",
    workerIdentity: params.workerIdentity,
    ...(params.sideEffecting !== undefined ? { sideEffecting: params.sideEffecting } : {}),
    evidenceReferences: [],
    startedAt: now,
    createdAt: now,
  }
  // Move through the declared task lifecycle: PENDING -> READY -> RUNNING.
  // A task re-queued from FAILED or BLOCKED follows the same path.
  const readyTask =
    task.status === "READY" || task.status === "RUNNING"
      ? task
      : { ...task, status: "READY" as const, updatedAt: now }
  const nextTask = {
    ...readyTask,
    status: "RUNNING" as const,
    attemptCount: Math.max(task.attemptCount, decision.attemptNumber),
    executionId: record.executionId,
    updatedAt: now,
  }
  if (typeof store.beginTaskExecutionAtomic === "function") {
    // One transaction: an attempt cannot exist without its task transition.
    const committed = store.beginTaskExecutionAtomic(record, nextTask)
    return { started: true, record, nextTask: committed }
  }
  // Fallback for narrow test doubles that do not implement atomic start.
  store.recordTaskExecution(record)
  const ready = task.status === "READY" || task.status === "RUNNING" || task.status === "PENDING"
    ? store.saveTask({ ...task, status: "READY", updatedAt: now })
    : store.saveTask({ ...task, status: "READY", updatedAt: now }, { allowReexecution: true, reason: "execution start" })
  const saved = store.saveTask({
    ...ready,
    status: "RUNNING",
    attemptCount: Math.max(task.attemptCount, decision.attemptNumber),
    executionId: record.executionId,
    updatedAt: now,
  })
  return { started: true, record, nextTask: saved }
}

export interface CompleteExecutionParams {
  status: ExecutionStatus
  resultReference?: string
  evidenceReferences?: string[]
  failureClass?: FailureClass
  failureDetail?: string
  recoveryDecision?: string
  checkpointId?: string
  now?: Date
}

export function completeTaskExecution(
  store: ITaskStore,
  engagementId: string,
  executionId: string,
  params: CompleteExecutionParams,
): void {
  const now = (params.now ?? new Date()).toISOString()
  store.updateTaskExecution(engagementId, executionId, {
    status: params.status,
    ...(params.resultReference !== undefined ? { resultReference: params.resultReference } : {}),
    ...(params.evidenceReferences !== undefined ? { evidenceReferences: params.evidenceReferences } : {}),
    ...(params.failureClass !== undefined ? { failureClass: params.failureClass } : {}),
    ...(params.failureDetail !== undefined ? { failureDetail: params.failureDetail } : {}),
    ...(params.recoveryDecision !== undefined ? { recoveryDecision: params.recoveryDecision } : {}),
    ...(params.checkpointId !== undefined ? { checkpointId: params.checkpointId } : {}),
    completedAt: now,
  })
}
