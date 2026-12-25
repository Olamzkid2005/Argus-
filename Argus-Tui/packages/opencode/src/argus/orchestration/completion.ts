/**
 * Evidence-aware completion contracts and honest outcome summaries.
 *
 * Tool execution success, evidence collection and finding verification are
 * separate outcomes. A task may only satisfy an evidence-required contract
 * when evidence is associated with that exact engagement and task, and a
 * verification-required contract only when verification actually confirmed
 * the claim. A skipped, blocked or failed task stays visible in the summary.
 */

import type { AssessmentTask, TaskStatus } from "./types"

export interface CompletionContract {
  /**
   * Minimum number of evidence references associated with the task.
   * A reference is a retained finding id, a captured evidence package id, or
   * a verification result id attached to this task. A finding id counts as a
   * reference to the retained finding record; it does not by itself claim a
   * captured proof package unless the verification requirement is also met.
   */
  requiredEvidenceCount?: number
  /** Verification must have confirmed the claimed outcome. */
  verificationRequired?: boolean
  /** Dependencies that must be COMPLETED before the task can complete. */
  requiredDependencies?: string[]
}

export interface TaskEvidenceRecord {
  engagementId: string
  taskId: string
  executionId?: string
  evidenceRef: string
  verified?: boolean
  proofStatus?: string
  createdAt?: string
}

export interface CompletionEvaluation {
  satisfied: boolean
  missing: string[]
}

/**
 * Attach evidence to a task. Evidence from another engagement or another task
 * is rejected: it can never satisfy this task's completion contract.
 */
export function associateEvidence(
  evidence: TaskEvidenceRecord,
  task: Pick<AssessmentTask, "engagementId" | "taskId">,
): { ok: true } | { ok: false; reason: string } {
  if (!evidence || typeof evidence !== "object") {
    return { ok: false, reason: "evidence record is missing" }
  }
  const ref = typeof evidence.evidenceRef === "string" ? evidence.evidenceRef.trim() : ""
  if (ref.length === 0) {
    return { ok: false, reason: "evidence reference is empty" }
  }
  if (evidence.engagementId !== task.engagementId) {
    return {
      ok: false,
      reason: `evidence belongs to engagement ${evidence.engagementId}, not ${task.engagementId}`,
    }
  }
  if (evidence.taskId !== task.taskId) {
    return {
      ok: false,
      reason: `evidence belongs to task ${evidence.taskId}, not ${task.taskId}`,
    }
  }
  return { ok: true }
}

const CONFIRMED_PROOF = new Set(["reproduced", "verified", "confirmed", "proven"])

export function evaluateCompletionContract(
  contract: CompletionContract | undefined,
  task: Pick<AssessmentTask, "engagementId" | "taskId" | "dependencies" | "status">,
  evidence: TaskEvidenceRecord[],
  dependencyStatuses?: Record<string, TaskStatus>,
): CompletionEvaluation {
  const missing: string[] = []

  if (task.status === "SKIPPED" || task.status === "BLOCKED" || task.status === "FAILED" || task.status === "CANCELLED") {
    missing.push(`task status is ${task.status}`)
  }

  for (const dep of contract?.requiredDependencies ?? []) {
    if (dependencyStatuses && dependencyStatuses[dep] !== "COMPLETED") {
      missing.push(`required dependency ${dep} is ${dependencyStatuses[dep] ?? "missing"}`)
    }
  }

  const associated = evidence.filter((item) => associateEvidence(item, task).ok)

  const requiredCount = Math.max(0, contract?.requiredEvidenceCount ?? 0)
  if (associated.length < requiredCount) {
    missing.push(`requires ${requiredCount} evidence reference(s), found ${associated.length}`)
  }

  if (contract?.verificationRequired) {
    // Missing proof status is not confirmation: a bare passed flag is suspected proof.
    const verified = associated.some(
      (item) =>
        item.verified === true &&
        typeof item.proofStatus === "string" &&
        CONFIRMED_PROOF.has(item.proofStatus.toLowerCase()),
    )
    if (!verified) {
      missing.push("verification required but no confirmed proof is associated with the task")
    }
  }

  return { satisfied: missing.length === 0, missing }
}

export interface TaskOutcomeSummary {
  status: "COMPLETED" | "PARTIAL" | "FAILED" | "BLOCKED"
  counts: Record<TaskStatus, number>
  gaps: string[]
}

/** Honest assessment-level summary of task outcomes. */
export function summarizeTaskOutcomes(tasks: AssessmentTask[]): TaskOutcomeSummary {
  const counts: Record<TaskStatus, number> = {
    PENDING: 0,
    READY: 0,
    RUNNING: 0,
    COMPLETED: 0,
    FAILED: 0,
    BLOCKED: 0,
    SKIPPED: 0,
    CANCELLED: 0,
  }
  for (const task of tasks) counts[task.status] += 1

  const gaps: string[] = []
  for (const status of ["FAILED", "BLOCKED", "SKIPPED", "CANCELLED", "PENDING", "READY", "RUNNING"] as TaskStatus[]) {
    if (counts[status] > 0) {
      const ids = tasks.filter((task) => task.status === status).slice(0, 5).map((task) => task.taskId).join(", ")
      gaps.push(`${counts[status]} task(s) ${status}${ids ? `: ${ids}` : ""}`)
    }
  }

  if (tasks.length === 0) return { status: "COMPLETED", counts, gaps: [] }
  if (gaps.length === 0) return { status: "COMPLETED", counts, gaps: [] }
  if (counts.COMPLETED === 0 && counts.FAILED === tasks.length) {
    return { status: "FAILED", counts, gaps }
  }
  if (counts.COMPLETED === 0 && counts.BLOCKED > 0 && counts.FAILED === 0 && counts.PENDING + counts.READY + counts.RUNNING === 0) {
    return { status: "BLOCKED", counts, gaps }
  }
  return { status: "PARTIAL", counts, gaps }
}
