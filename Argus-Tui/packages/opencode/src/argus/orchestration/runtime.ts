/**
 * Runtime orchestration helpers shared by WorkflowRunner.run() and resume.
 *
 * These helpers make the task store, scheduler and execution ledger
 * authoritative in the real assessment path: planned phases become persisted
 * tasks, dynamic recommendations become runnable phases, interrupted attempts
 * are reconciled on restart, and findings become task evidence records.
 */

import { createHash } from "crypto"
import type { PhaseRecord } from "../engagement/types"
import type { NormalizedFinding } from "../shared/types"
import type { AssessmentPlan, PhaseExecutionRequest } from "../planner/types"
import type {
  AssessmentTask,
  ITaskStore,
  TaskCompletionContract,
} from "./types"
import type { TaskEvidenceRecord } from "./completion"

export function phaseTaskId(engagementId: string, phaseId: string): string {
  const digest = createHash("sha256").update(`${engagementId}|phase|${phaseId}`).digest("hex").slice(0, 16)
  return `task-phase-${digest}`
}

function nowIso(): string {
  return new Date().toISOString()
}

function planTask(
  engagementId: string,
  phase: PhaseExecutionRequest,
  index: number,
): AssessmentTask {
  const now = nowIso()
  return {
    taskId: phaseTaskId(engagementId, phase.phaseId),
    engagementId,
    phaseId: phase.phaseId,
    objective: phase.name,
    source: "plan",
    status: "PENDING",
    dependencies: [],
    // Plan order is the execution order for the sequential executor.
    priority: 1000 - Math.min(index, 999),
    attemptCount: 0,
    evidenceReferences: [],
    ...(phase.requiredCapabilities?.length ? { capabilities: [...phase.requiredCapabilities] } : {}),
    ...(((phase.config as { completionContract?: TaskCompletionContract } | undefined)?.completionContract)
      ? { completionContract: (phase.config as { completionContract?: TaskCompletionContract }).completionContract }
      : {}),
    dedupKey: `plan:${phase.phaseId}`,
    createdAt: now,
    updatedAt: now,
  }
}

function findTaskForPhase(tasks: AssessmentTask[], phaseId: string): AssessmentTask | undefined {
  return tasks.find((task) => task.phaseId === phaseId || task.dedupKey === `plan:${phaseId}`)
}

/**
 * Create or recover one persisted task per planned phase. Existing tasks keep
 * their status, attempts and evidence so a resumed queue is not reset.
 */
export function ensurePhaseTasks(
  taskStore: ITaskStore,
  params: { engagementId: string; plan: AssessmentPlan },
): Map<string, AssessmentTask> {
  const result = new Map<string, AssessmentTask>()
  const tasks = [...taskStore.listTasks(params.engagementId)]
  params.plan.phases.forEach((phase, index) => {
    const existing = findTaskForPhase(tasks, phase.phaseId)
    if (existing) {
      result.set(phase.phaseId, existing)
      return
    }
    const created = taskStore.saveTask(planTask(params.engagementId, phase, index))
    tasks.push(created)
    result.set(phase.phaseId, created)
  })
  return result
}

/** Create (or recover) the task for a replanned phase inserted at `index`. */
export function createPhaseTask(
  taskStore: ITaskStore,
  engagementId: string,
  phase: PhaseExecutionRequest,
  index: number,
): AssessmentTask {
  const existing = findTaskForPhase(taskStore.listTasks(engagementId), phase.phaseId)
  if (existing) return existing
  return taskStore.saveTask(planTask(engagementId, phase, index))
}

/**
 * Keep PENDING/READY phase task priorities aligned with the current plan
 * order after replanning inserts or removes phases.
 */
export function syncPhaseTaskPriorities(
  taskStore: ITaskStore,
  engagementId: string,
  plan: AssessmentPlan,
): void {
  const tasks = taskStore.listTasks(engagementId)
  plan.phases.forEach((phase, index) => {
    const task = findTaskForPhase(tasks, phase.phaseId)
    if (!task) return
    if (task.status !== "PENDING" && task.status !== "READY") return
    const priority = 1000 - Math.min(index, 999)
    if (task.priority === priority) return
    taskStore.saveTask({ ...task, priority, updatedAt: nowIso() })
  })
}

/** Move a retryable task back into the queue before executing it again. */
export function queueTaskForExecution(
  taskStore: ITaskStore,
  task: AssessmentTask,
  reason: string,
): AssessmentTask {
  let current = task
  if (current.status === "FAILED" || current.status === "BLOCKED") {
    current = taskStore.saveTask(
      { ...current, status: "READY", updatedAt: nowIso() },
      { reason },
    )
  } else if (
    current.status === "SKIPPED" ||
    current.status === "CANCELLED" ||
    current.status === "COMPLETED"
  ) {
    current = taskStore.saveTask(
      { ...current, status: "READY", updatedAt: nowIso() },
      { allowReexecution: true, reason },
    )
  }
  return current
}

/**
 * Reconcile tasks left RUNNING by a terminated process: the in-flight
 * attempt is recorded as an unknown outcome and the task is re-queued, so
 * resume starts a new attempt instead of replaying a completed one.
 */
export function reconcileInterruptedTasks(
  taskStore: ITaskStore,
  engagementId: string,
): { reconciled: string[]; blocked: string[]; readOnlyRetry: string[] } {
  const reconciled: string[] = []
  const blocked: string[] = []
  const readOnlyRetry: string[] = []
  const tasks = taskStore.listTasks(engagementId)
  const byId = new Map(tasks.map((task) => [task.taskId, task]))
  // Scan every IN_FLIGHT attempt, including orphans whose task is not RUNNING
  // (for example after a crash between ledger insert and task transition).
  for (const attempt of taskStore.getTaskExecutions(engagementId)) {
    if (attempt.status !== "IN_FLIGHT") continue
    const task = byId.get(attempt.taskId)
    const readOnly = attempt.sideEffecting === false
    taskStore.updateTaskExecution(engagementId, attempt.executionId, {
      status: "UNKNOWN_OUTCOME",
      failureClass: "worker_crash",
      failureDetail: "the process that owned this execution terminated before recording an outcome",
      // A read-only action has no target side effect to reconcile. Any other
      // interrupted action stays unresolved until a real reconciliation runs.
      recoveryDecision: readOnly
        ? "reconciled: read-only execution has no target side effects; safe to retry"
        : "reconcile: interrupted execution outcome is unknown",
      completedAt: nowIso(),
    })
    if (!task) continue
    if (readOnly) {
      if (task.status === "RUNNING" || task.status === "FAILED" || task.status === "BLOCKED") {
        let current = task
        if (current.status === "RUNNING") {
          current = taskStore.saveTask({ ...current, status: "BLOCKED", updatedAt: nowIso() }, {
            reason: "interrupted read-only execution awaits restart",
          })
        }
        taskStore.saveTask({ ...current, status: "READY", updatedAt: nowIso() }, {
          reason: "read-only interrupted execution safely re-queued on restart",
        })
      }
      readOnlyRetry.push(task.taskId)
    } else {
      if (task.status === "RUNNING" || task.status === "PENDING" || task.status === "READY") {
        taskStore.saveTask({ ...task, status: "BLOCKED", updatedAt: nowIso() }, {
          reason: "interrupted side-effecting execution has an unknown outcome; reconciliation required",
        })
      }
      blocked.push(task.taskId)
    }
    reconciled.push(task.taskId)
  }
  // A task left RUNNING without any IN_FLIGHT attempt is also unresolved.
  for (const task of taskStore.listTasks(engagementId)) {
    if (task.status !== "RUNNING") continue
    taskStore.saveTask({ ...task, status: "BLOCKED", updatedAt: nowIso() }, {
      reason: "task was RUNNING without an active execution; reconciliation required",
    })
    if (!blocked.includes(task.taskId)) blocked.push(task.taskId)
    if (!reconciled.includes(task.taskId)) reconciled.push(task.taskId)
  }
  return { reconciled, blocked, readOnlyRetry }
}

/**
 * Record an explicit, successful reconciliation of an uncertain attempt.
 * Only after this succeeds may the ledger allow a new side-effecting attempt.
 */
export function recordReconciliation(
  taskStore: ITaskStore,
  params: {
    engagementId: string
    executionId: string
    outcome: "confirmed_not_applied" | "confirmed_applied" | "confirmed_safe_to_retry"
    detail?: string
  },
): { reconciled: boolean; task: AssessmentTask | null } {
  const attempts = taskStore.getTaskExecutions(params.engagementId)
  const attempt = attempts.find((entry) => entry.executionId === params.executionId)
  if (!attempt) return { reconciled: false, task: null }
  if (attempt.status !== "UNKNOWN_OUTCOME") return { reconciled: false, task: null }
  const decision = params.outcome === "confirmed_applied"
    ? "reconciled: external reconciliation confirmed the operation was applied"
    : params.outcome === "confirmed_not_applied"
      ? "reconciled: external reconciliation confirmed the operation was not applied"
      : "reconciled: reconciliation confirmed a retry is safe"
  taskStore.updateTaskExecution(params.engagementId, params.executionId, {
    recoveryDecision: `${decision}${params.detail ? ` (${params.detail})` : ""}`,
    failureDetail: params.detail ?? attempt.failureDetail,
    completedAt: attempt.completedAt ?? nowIso(),
  })
  const task = taskStore.getTask(params.engagementId, attempt.taskId)
  if (!task) return { reconciled: true, task: null }
  let next = task
  if (next.status === "BLOCKED" || next.status === "FAILED") {
    next = taskStore.saveTask({ ...next, status: "READY", updatedAt: nowIso() }, {
      reason: "reconciled uncertain execution may be retried",
    })
  }
  return { reconciled: true, task: next }
}

/** Build a runnable phase for an accepted dynamic task. */
export function materializeDynamicPhase(
  task: AssessmentTask,
  plan: AssessmentPlan,
): PhaseExecutionRequest {
  return {
    phaseId: task.taskId,
    name: task.objective,
    workflowName: plan.workflow,
    target: task.target || plan.phases[0]?.target || "",
    requiredCapabilities: (task.capabilities ?? []) as PhaseExecutionRequest["requiredCapabilities"],
    config: { engagementId: task.engagementId },
    previousPhaseResults: [],
    toolExecution: "sequential",
    replanCycle: true,
  }
}

/**
 * Admit pending dynamic recommendations (tasks with no phase) into the run
 * plan. Returns the phases appended so the caller can configure credentials.
 */
export function admitDynamicTasks(
  taskStore: ITaskStore,
  params: {
    engagementId: string
    plan: AssessmentPlan
    phaseRecords: Map<string, PhaseRecord>
    phaseTasks: Map<string, AssessmentTask>
    configurePhase?: (phase: PhaseExecutionRequest) => void
  },
): PhaseExecutionRequest[] {
  const admitted: PhaseExecutionRequest[] = []
  const tasks = taskStore.listTasks(params.engagementId)
  const plannedPhaseIds = new Set(params.plan.phases.map((phase) => phase.phaseId))
  for (const task of tasks) {
    if (task.phaseId) {
      // A task associated with a phase that is not in the runnable plan would
      // otherwise stay pending forever. Block it visibly instead of orphaning.
      if (!plannedPhaseIds.has(task.phaseId) && !params.phaseRecords.has(task.phaseId) &&
          (task.status === "PENDING" || task.status === "READY")) {
        taskStore.saveTask({ ...task, status: "BLOCKED", updatedAt: nowIso() }, {
          reason: `recommendation phase ${task.phaseId} does not exist in the plan`,
        })
      }
      continue
    }
    if (task.status !== "PENDING" && task.status !== "READY") continue
    if (params.phaseRecords.has(task.taskId)) continue
    // Dependency and capability eligibility is decided by the scheduler when
    // the phase is reached; here we only materialize accepted work.
    const phase = materializeDynamicPhase(task, params.plan)
    if (!phase.target) phase.target = params.plan.phases[0]?.target ?? ""
    params.configurePhase?.(phase)
    // Persist the phase association before mutating the plan: a write failure
    // must not create a runnable phase whose task cannot be retrieved.
    const updated = taskStore.saveTask({ ...task, phaseId: phase.phaseId, updatedAt: nowIso() })
    const record: PhaseRecord = {
      id: phase.phaseId,
      engagementId: params.engagementId,
      name: phase.name,
      status: "PENDING",
      capabilities: phase.requiredCapabilities,
      executionMode: phase.toolExecution ?? "sequential",
      replanCycle: true,
    }
    params.plan.phases.push(phase)
    params.phaseRecords.set(phase.phaseId, record)
    params.phaseTasks.set(phase.phaseId, updated)
    admitted.push(phase)
  }
  return admitted
}

/**
 * Convert a phase result's findings into task evidence records. A finding's
 * own id and its captured evidence package ids are associated with this task
 * and execution; verification metadata travels with the reference.
 */
export function taskEvidenceFromFindings(
  engagementId: string,
  taskId: string,
  executionId: string,
  findings: NormalizedFinding[],
): TaskEvidenceRecord[] {
  const records: TaskEvidenceRecord[] = []
  const seen = new Set<string>()
  const add = (evidenceRef: string, finding: NormalizedFinding) => {
    if (!evidenceRef || seen.has(evidenceRef)) return
    seen.add(evidenceRef)
    const verification = finding.verificationResult
    records.push({
      engagementId,
      taskId,
      executionId,
      evidenceRef,
      verified: verification?.passed === true,
      proofStatus: verification?.proofStatus,
      createdAt: nowIso(),
    })
  }
  for (const finding of findings) {
    add(finding.id, finding)
    const packages = Array.isArray(finding.evidence) ? finding.evidence : []
    for (const pkg of packages) {
      const id = (pkg as { packageId?: unknown }).packageId
      if (typeof id === "string" && id.length > 0) add(id, finding)
    }
    const verificationId = finding.verificationResult?.verificationResultId
    if (typeof verificationId === "string" && verificationId.length > 0) add(verificationId, finding)
  }
  return records
}

export function evidenceRefs(records: TaskEvidenceRecord[]): string[] {
  return [...new Set(records.map((record) => record.evidenceRef))]
}

/**
 * Move a task to a target status through the shortest valid transition path.
 * Used when the runner reaches a terminal phase outcome out of band (phase
 * preflight failure, capability skip, stop request). Returns the updated task,
 * or null when no valid path exists.
 */
export function forceTaskStatus(
  taskStore: ITaskStore,
  engagementId: string,
  taskId: string,
  target: import("./types").TaskStatus,
  reason: string,
): AssessmentTask | null {
  const paths: Record<string, string[]> = {
    COMPLETED: ["PROCESS", "COMPLETED"],
    FAILED: ["PROCESS", "FAILED"],
    SKIPPED: ["SKIP"],
    BLOCKED: ["PROCESS", "BLOCKED"],
  }
  let current = taskStore.getTask(engagementId, taskId)
  if (!current) return null
  if (current.status === target) return current
  const path = paths[target] ?? [target]
  for (const step of path) {
    if (current.status === target) break
    if (step === "PROCESS") {
      if (current.status === "PENDING" || current.status === "FAILED" || current.status === "BLOCKED") {
        current = taskStore.saveTask({ ...current, status: "READY", updatedAt: nowIso() }, { reason })
      }
      if (current.status === "READY") {
        current = taskStore.saveTask({ ...current, status: "RUNNING", updatedAt: nowIso() }, { reason })
      }
    } else if (step === "SKIP") {
      if (current.status === "PENDING" || current.status === "READY" || current.status === "RUNNING" || current.status === "BLOCKED") {
        current = taskStore.saveTask({ ...current, status: "SKIPPED", updatedAt: nowIso() }, { reason })
      }
    } else {
      if (current.status !== target) {
        current = taskStore.saveTask({ ...current, status: target as AssessmentTask["status"], updatedAt: nowIso() }, { reason })
      }
    }
  }
  return current.status === target ? current : null
}

/** Narrow helper for callers that only hold an IEngagementStore reference. */
export function taskStoreFor(store: unknown): ITaskStore | null {
  const candidate = store as Partial<ITaskStore> | null | undefined
  if (!candidate) return null
  if (
    typeof candidate.listTasks === "function" &&
    typeof candidate.saveTask === "function" &&
    typeof candidate.getTask === "function" &&
    typeof candidate.recordTaskExecution === "function" &&
    typeof candidate.getTaskExecutions === "function"
  ) {
    return candidate as ITaskStore
  }
  return null
}

