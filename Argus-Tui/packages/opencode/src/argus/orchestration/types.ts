/**
 * Durable orchestration records for the Workflow Runner.
 *
 * A phase describes an assessment objective; a task is one unit of work a
 * recommendation or recovery path asks the runner to schedule. An execution
 * attempt records one try at running a task, keyed by an idempotency key so a
 * replay cannot silently run the same work twice.
 */

import type { TaskStatus } from "../engagement/lifecycle"

export type { TaskStatus }

export type TaskSource =
  | "plan"
  | "replan"
  | "discovery"
  | "spec"
  | "incremental-intelligence"
  | "dual-graph"
  | "offensive-intelligence"
  | "operator"
  | "recovery"

export interface TaskCompletionContract {
  /**
   * Minimum number of evidence references associated with the task (finding
   * ids, evidence package ids, or verification result ids).
   */
  requiredEvidenceCount?: number
  /** Verification must have confirmed the claimed outcome. */
  verificationRequired?: boolean
}

export interface AssessmentTask {
  taskId: string
  engagementId: string
  phaseId?: string
  objective: string
  source: TaskSource
  sourceId?: string
  status: TaskStatus
  dependencies: string[]
  priority: number
  attemptCount: number
  executionId?: string
  evidenceReferences: string[]
  capabilities?: string[]
  /** Scope-validated target for dynamic recommendations; empty means plan target. */
  target?: string
  /** Evidence/verification requirements enforced before the task may complete. */
  completionContract?: TaskCompletionContract
  /** Stable key used to reject duplicate recommendations. */
  dedupKey: string
  createdAt: string
  updatedAt: string
}

export type FailureClass =
  | "transient_infrastructure"
  | "permanent_tool"
  | "policy_rejection"
  | "scope_rejection"
  | "approval_required"
  | "invalid_input"
  | "worker_crash"
  | "provider_failure"
  | "timeout"
  | "persistence_failure"
  | "verification_failure"
  | "unknown_outcome"

export type ExecutionStatus =
  | "IN_FLIGHT"
  | "COMPLETED"
  | "FAILED"
  | "BLOCKED"
  | "CANCELLED"
  | "UNKNOWN_OUTCOME"
  | "SKIPPED"

export interface TaskExecutionRecord {
  executionId: string
  taskId: string
  engagementId: string
  idempotencyKey: string
  attemptNumber: number
  status: ExecutionStatus
  workerIdentity?: string
  /** Whether the attempt may have changed target or external state. */
  sideEffecting?: boolean
  resultReference?: string
  evidenceReferences: string[]
  failureClass?: FailureClass
  failureDetail?: string
  recoveryDecision?: string
  checkpointId?: string
  startedAt?: string
  completedAt?: string
  createdAt: string
}

export interface EngagementOwner {
  engagementId: string
  ownerId: string
  pid?: number
  host?: string
  claimedAt: string
  expiresAt: string
  /** Monotonic lease version; renewal requires the current token. */
  fencingToken?: number
}

/** Narrow optional interface implemented by EngagementStore. */
export interface ITaskStore {
  saveTask(task: AssessmentTask, options?: { allowReexecution?: boolean; reason?: string }): AssessmentTask
  getTask(engagementId: string, taskId: string): AssessmentTask | null
  listTasks(engagementId: string): AssessmentTask[]
  transitionTask(
    engagementId: string,
    taskId: string,
    status: TaskStatus,
    options?: { allowReexecution?: boolean; reason?: string },
  ): AssessmentTask
  recordTaskExecution(attempt: TaskExecutionRecord): void
  updateTaskExecution(
    engagementId: string,
    executionId: string,
    patch: Partial<Pick<TaskExecutionRecord,
      "status" | "workerIdentity" | "sideEffecting" | "resultReference" | "evidenceReferences" |
      "failureClass" | "failureDetail" | "recoveryDecision" | "checkpointId" |
      "startedAt" | "completedAt">>,
  ): void
  getTaskExecutions(engagementId: string, taskId?: string): TaskExecutionRecord[]
  claimEngagementOwner(
    engagementId: string,
    ownerId: string,
    ttlMs?: number,
  ): { acquired: boolean; owner: EngagementOwner | null }
  releaseEngagementOwner(engagementId: string, ownerId: string): boolean
  getEngagementOwner(engagementId: string): EngagementOwner | null
  /** Optional atomic task+attempt start; stores that support it use one transaction. */
  beginTaskExecutionAtomic?(attempt: TaskExecutionRecord, task: AssessmentTask): AssessmentTask
  /** Renew a lease only when ownerId and fencingToken still match. */
  renewEngagementOwner?(engagementId: string, ownerId: string, fencingToken: number, ttlMs?: number): { renewed: boolean; owner: EngagementOwner | null }
}

/** Duck-type access so test doubles without orchestration methods still work. */
export function asTaskStore(store: unknown): ITaskStore | null {
  const candidate = store as Partial<ITaskStore> | null | undefined
  if (!candidate) return null
  const required: Array<keyof ITaskStore> = [
    "saveTask",
    "getTask",
    "listTasks",
    "transitionTask",
    "recordTaskExecution",
    "updateTaskExecution",
    "getTaskExecutions",
    "claimEngagementOwner",
    "releaseEngagementOwner",
    "getEngagementOwner",
  ]
  for (const key of required) {
    if (typeof candidate[key] !== "function") return null
  }
  return candidate as ITaskStore
}
