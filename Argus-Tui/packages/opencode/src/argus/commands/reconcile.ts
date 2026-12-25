import { EngagementStore } from "../engagement/store"
import { recordReconciliation, taskStoreFor } from "../orchestration/runtime"

export type ReconcileOutcome = "confirmed_not_applied" | "confirmed_applied" | "confirmed_safe_to_retry"

export const RECONCILE_OUTCOMES: readonly ReconcileOutcome[] = [
  "confirmed_not_applied",
  "confirmed_applied",
  "confirmed_safe_to_retry",
]

export interface ReconcileCommandResult {
  reconciled: boolean
  taskId?: string
  taskStatus?: string
  reason?: string
}

/**
 * Operator reconciliation for an attempt left in UNKNOWN_OUTCOME.
 *
 * Only after an explicit outcome is recorded may the ledger allow a new
 * side-effecting attempt for the task. The underlying `recordReconciliation`
 * is the single authority; this wrapper gives the CLI/TUI a real entry point
 * to it.
 */
export async function reconcileCommand(
  engagementId: string,
  executionId: string,
  outcome: ReconcileOutcome,
  detail?: string,
): Promise<ReconcileCommandResult> {
  if (!RECONCILE_OUTCOMES.includes(outcome)) {
    return { reconciled: false, reason: `unknown reconciliation outcome: ${outcome}` }
  }
  const store = new EngagementStore()
  const taskStore = taskStoreFor(store)
  if (!taskStore) {
    return { reconciled: false, reason: "this engagement store does not support task executions" }
  }
  const result = recordReconciliation(taskStore, {
    engagementId,
    executionId,
    outcome,
    ...(detail ? { detail } : {}),
  })
  if (!result.reconciled) {
    return {
      reconciled: false,
      reason: `no UNKNOWN_OUTCOME execution ${executionId} found for engagement ${engagementId}`,
    }
  }
  return {
    reconciled: true,
    ...(result.task ? { taskId: result.task.taskId, taskStatus: result.task.status } : {}),
  }
}

export function formatReconcileResult(result: ReconcileCommandResult): string {
  if (!result.reconciled) {
    return `Reconciliation refused: ${result.reason ?? "unknown reason"}`
  }
  const task = result.taskId ? ` — task ${result.taskId} is now ${result.taskStatus}` : ""
  return `Reconciliation recorded${task}`
}
