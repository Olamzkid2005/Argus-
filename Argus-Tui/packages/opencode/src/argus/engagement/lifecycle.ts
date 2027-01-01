/**
 * Lifecycle state machines for engagements, phases and tasks.
 *
 * Every status transition goes through one of these validators. They are pure
 * functions so the same rules guard the store (persistence) and any caller
 * that decides what to schedule next. The rules encode the lifecycle contract:
 *
 *  - a terminal engagement is not reopened without an explicit decision;
 *  - a skipped or blocked phase cannot silently become completed;
 *  - a completed phase cannot execute again without an auditable re-execution;
 *  - a task only moves along the declared task state machine.
 */

import type { EngagementStatus, PhaseStatus } from "./types"

export interface TransitionOptions {
  /**
   * Explicit, auditable decision to re-run work that already reached a
   * terminal or skipped state (for example a read-only resume retry).
   */
  allowReexecution?: boolean
  /** Reason recorded for the decision. Required when allowReexecution is set. */
  reason?: string
}

export interface TransitionResult {
  ok: boolean
  reason?: string
}

const OK: TransitionResult = { ok: true }

const TERMINAL_ENGAGEMENT: ReadonlySet<EngagementStatus> = new Set([
  "COMPLETED",
  "COMPLETED_WITH_GAPS",
  "DEGRADED",
  "FAILED",
])

/** Valid next states for each engagement status. */
const ENGAGEMENT_TRANSITIONS: Record<EngagementStatus, ReadonlySet<EngagementStatus>> = {
  // A run that fails during planning or validation never left CREATED, so any
  // outcome is a valid first transition.
  CREATED: new Set([
    "CREATED",
    "RUNNING",
    "PAUSED",
    "INTERRUPTED",
    "PARTIAL",
    "COMPLETED",
    "COMPLETED_WITH_GAPS",
    "DEGRADED",
    "FAILED",
  ]),
  RUNNING: new Set([
    "RUNNING",
    "PAUSED",
    "INTERRUPTED",
    "PARTIAL",
    "COMPLETED",
    "COMPLETED_WITH_GAPS",
    "DEGRADED",
    "FAILED",
  ]),
  PAUSED: new Set(["PAUSED", "RUNNING", "INTERRUPTED", "FAILED"]),
  INTERRUPTED: new Set([
    "INTERRUPTED",
    "RUNNING",
    "PAUSED",
    // A process that died after recording the last phase can be finalized on
    // resume without re-executing work.
    "PARTIAL",
    "COMPLETED",
    "COMPLETED_WITH_GAPS",
    "DEGRADED",
    "FAILED",
  ]),
  PARTIAL: new Set([
    "PARTIAL",
    "RUNNING",
    "PAUSED",
    "INTERRUPTED",
    "COMPLETED",
    "COMPLETED_WITH_GAPS",
    "DEGRADED",
    "FAILED",
  ]),
  COMPLETED: new Set(["COMPLETED"]),
  COMPLETED_WITH_GAPS: new Set(["COMPLETED_WITH_GAPS"]),
  DEGRADED: new Set(["DEGRADED"]),
  FAILED: new Set(["FAILED"]),
}

export function isTerminalEngagementStatus(status: EngagementStatus): boolean {
  return TERMINAL_ENGAGEMENT.has(status)
}

export function validateEngagementTransition(
  from: EngagementStatus,
  to: EngagementStatus,
  options?: TransitionOptions,
): TransitionResult {
  if (!(to in ENGAGEMENT_TRANSITIONS)) {
    return { ok: false, reason: `unknown engagement status: ${String(to)}` }
  }
  if (from === to) return OK
  // FAILED is an honest correction, not a reopening: a late persistence or
  // teardown failure must replace a stale completed outcome with FAILED.
  if (to === "FAILED") return OK
  if (ENGAGEMENT_TRANSITIONS[from]?.has(to)) return OK
  if (TERMINAL_ENGAGEMENT.has(from) && options?.allowReexecution) {
    if (!options.reason || options.reason.trim().length === 0) {
      return {
        ok: false,
        reason: `reopening ${from} engagement requires an explicit reason`,
      }
    }
    return OK
  }
  return {
    ok: false,
    reason: `invalid engagement transition ${from} -> ${to}`,
  }
}

const TERMINAL_PHASE: ReadonlySet<PhaseStatus> = new Set(["COMPLETED", "PARTIAL", "FAILED", "SKIPPED"])

/** Valid next states for each phase status. */
const PHASE_TRANSITIONS: Record<PhaseStatus, ReadonlySet<PhaseStatus>> = {
  PENDING: new Set(["PENDING", "RUNNING", "FAILED", "SKIPPED", "COMPLETED", "PARTIAL"]),
  RUNNING: new Set(["RUNNING", "COMPLETED", "PARTIAL", "FAILED", "SKIPPED"]),
  // FAILED and SKIPPED are terminal unless an explicit recovery re-executes
  // the phase. A failed phase must never become COMPLETED implicitly.
  FAILED: new Set(["FAILED"]),
  SKIPPED: new Set(["SKIPPED"]),
  // COMPLETED and PARTIAL are terminal unless an explicit re-execution is
  // recorded (for example a read-only resume retry).
  COMPLETED: new Set(["COMPLETED"]),
  PARTIAL: new Set(["PARTIAL"]),
}

export function isTerminalPhaseStatus(status: PhaseStatus): boolean {
  return TERMINAL_PHASE.has(status)
}

export function validatePhaseTransition(
  from: PhaseStatus,
  to: PhaseStatus,
  options?: TransitionOptions,
): TransitionResult {
  if (!(to in PHASE_TRANSITIONS)) {
    return { ok: false, reason: `unknown phase status: ${String(to)}` }
  }
  if (from === to) return OK
  if (PHASE_TRANSITIONS[from]?.has(to)) return OK
  if (TERMINAL_PHASE.has(from) && options?.allowReexecution) {
    if (!options.reason || options.reason.trim().length === 0) {
      return {
        ok: false,
        reason: `re-executing ${from} phase requires an explicit reason`,
      }
    }
    return OK
  }
  return {
    ok: false,
    reason: `invalid phase transition ${from} -> ${to}`,
  }
}

export type TaskStatus =
  | "PENDING"
  | "READY"
  | "RUNNING"
  | "COMPLETED"
  | "FAILED"
  | "BLOCKED"
  | "SKIPPED"
  | "CANCELLED"

export const TASK_STATUSES: readonly TaskStatus[] = [
  "PENDING",
  "READY",
  "RUNNING",
  "COMPLETED",
  "FAILED",
  "BLOCKED",
  "SKIPPED",
  "CANCELLED",
]

const TERMINAL_TASK: ReadonlySet<TaskStatus> = new Set([
  "COMPLETED",
  "SKIPPED",
  "CANCELLED",
])

const TASK_TRANSITIONS: Record<TaskStatus, ReadonlySet<TaskStatus>> = {
  PENDING: new Set(["PENDING", "READY", "SKIPPED", "CANCELLED", "BLOCKED"]),
  READY: new Set(["READY", "RUNNING", "PENDING", "SKIPPED", "CANCELLED", "BLOCKED"]),
  RUNNING: new Set(["RUNNING", "COMPLETED", "FAILED", "BLOCKED", "CANCELLED", "SKIPPED"]),
  // A failed task may be retried through READY or parked as blocked. It cannot
  // jump straight to COMPLETED: recovery is a recorded transition.
  FAILED: new Set(["FAILED", "READY", "BLOCKED", "CANCELLED"]),
  // A blocked task (policy, scope, approval, reconciliation) stays blocked
  // until the blocker is cleared and the task is re-queued as READY.
  BLOCKED: new Set(["BLOCKED", "READY", "FAILED", "CANCELLED", "SKIPPED"]),
  COMPLETED: new Set(["COMPLETED"]),
  SKIPPED: new Set(["SKIPPED"]),
  CANCELLED: new Set(["CANCELLED"]),
}

export function isTerminalTaskStatus(status: TaskStatus): boolean {
  return TERMINAL_TASK.has(status)
}

export function validateTaskTransition(
  from: TaskStatus,
  to: TaskStatus,
  options?: TransitionOptions,
): TransitionResult {
  if (!(to in TASK_TRANSITIONS)) {
    return { ok: false, reason: `unknown task status: ${String(to)}` }
  }
  if (from === to) return OK
  if (TASK_TRANSITIONS[from]?.has(to)) return OK
  if (TERMINAL_TASK.has(from) && options?.allowReexecution) {
    if (!options.reason || options.reason.trim().length === 0) {
      return {
        ok: false,
        reason: `re-executing a ${from} task requires an explicit reason`,
      }
    }
    if (to !== "READY" && to !== "PENDING") {
      return { ok: false, reason: `a reopened ${from} task must return to READY, not ${to}` }
    }
    return OK
  }
  return {
    ok: false,
    reason: `invalid task transition ${from} -> ${to}`,
  }
}

export type ExecutionLifecycleStatus =
  | "IN_FLIGHT"
  | "COMPLETED"
  | "FAILED"
  | "BLOCKED"
  | "CANCELLED"
  | "UNKNOWN_OUTCOME"
  | "SKIPPED"

const EXECUTION_TRANSITIONS: Record<ExecutionLifecycleStatus, ReadonlySet<ExecutionLifecycleStatus>> = {
  // An in-flight attempt may reach any terminal outcome. A completed attempt
  // is terminal: a later status change must be a new attempt, not a rewrite.
  IN_FLIGHT: new Set([
    "IN_FLIGHT",
    "COMPLETED",
    "FAILED",
    "BLOCKED",
    "CANCELLED",
    "UNKNOWN_OUTCOME",
    "SKIPPED",
  ]),
  // Reconciliation resolves an uncertain outcome to a terminal status.
  UNKNOWN_OUTCOME: new Set([
    "UNKNOWN_OUTCOME",
    "COMPLETED",
    "FAILED",
    "BLOCKED",
    "CANCELLED",
    "SKIPPED",
  ]),
  COMPLETED: new Set(["COMPLETED"]),
  FAILED: new Set(["FAILED"]),
  BLOCKED: new Set(["BLOCKED"]),
  CANCELLED: new Set(["CANCELLED"]),
  SKIPPED: new Set(["SKIPPED"]),
}

export function validateExecutionTransition(
  from: ExecutionLifecycleStatus | string,
  to: ExecutionLifecycleStatus | string,
): TransitionResult {
  if (!(to in EXECUTION_TRANSITIONS)) {
    return { ok: false, reason: `unknown execution status: ${String(to)}` }
  }
  if (from === to) return OK
  const allowed = EXECUTION_TRANSITIONS[from as ExecutionLifecycleStatus]
  if (!allowed) {
    return { ok: false, reason: `unknown execution status: ${String(from)}` }
  }
  if (allowed.has(to as ExecutionLifecycleStatus)) return OK
  return {
    ok: false,
    reason: `invalid execution transition ${from} -> ${to}`,
  }
}
