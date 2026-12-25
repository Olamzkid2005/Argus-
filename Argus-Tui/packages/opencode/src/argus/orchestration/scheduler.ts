/**
 * Dependency-aware, bounded task scheduling.
 *
 * The scheduler is pure: it decides which persisted tasks may start now. It
 * never executes tools. Dependencies must be completed (not skipped or
 * failed), the concurrency limit and budget are hard bounds, unavailable
 * capabilities park the task as blocked, and priority ordering is stable with
 * an age boost so low-priority work cannot starve forever.
 */

import { isTerminalTaskStatus } from "../engagement/lifecycle"
import type { AssessmentTask } from "./types"

export interface ScheduleConstraints {
  /** Maximum number of tasks allowed to be RUNNING at the same time. */
  concurrencyLimit: number
  /** Remaining execution budget in the same unit as task cost (default 1). */
  budgetRemaining?: number
  /** Cost of starting one task (default 1). */
  taskCost?: number
  /** Cap on tasks returned in this scheduling cycle. */
  maxTasksPerCycle?: number
  /** Capabilities no installed tool can currently run. */
  unavailableCapabilities?: string[]
  /** Age after which a waiting task gets a priority boost. */
  starvationAfterMs?: number
  now?: number
}

export interface BlockedTask {
  taskId: string
  reason: string
}

export interface ScheduleDecision {
  /** Tasks that may start now, in execution order. */
  eligible: AssessmentTask[]
  /** Tasks that cannot run now, with the exact reason. */
  blocked: BlockedTask[]
  /** Why no new task was scheduled, when applicable. */
  stoppedReason?: string
}

function dependenciesResolved(
  task: AssessmentTask,
  byId: Map<string, AssessmentTask>,
): { ok: true } | { ok: false; reason: string } {
  for (const depId of task.dependencies ?? []) {
    const dep = byId.get(depId)
    if (!dep) return { ok: false, reason: `missing dependency ${depId}` }
    if (dep.status === "COMPLETED") continue
    if (isTerminalTaskStatus(dep.status)) {
      return { ok: false, reason: `dependency ${depId} ended ${dep.status}` }
    }
    return { ok: false, reason: `waiting on dependency ${depId} (${dep.status})` }
  }
  return { ok: true }
}

export function selectSchedulableTasks(
  tasks: AssessmentTask[],
  constraints: ScheduleConstraints,
): ScheduleDecision {
  const now = constraints.now ?? Date.now()
  const taskCost = constraints.taskCost ?? 1
  const byId = new Map(tasks.map((task) => [task.taskId, task]))
  const active = tasks.filter((task) => task.status === "RUNNING").length
  const limit = Math.max(0, Math.floor(constraints.concurrencyLimit))
  let slots = Math.max(0, limit - active)
  const maxPerCycle = constraints.maxTasksPerCycle ?? Number.POSITIVE_INFINITY
  const unavailable = new Set(constraints.unavailableCapabilities ?? [])
  const starvationAfterMs = constraints.starvationAfterMs ?? Number.POSITIVE_INFINITY

  const blocked: BlockedTask[] = []
  const candidates: AssessmentTask[] = []

  for (const task of tasks) {
    if (task.status !== "PENDING" && task.status !== "READY") continue
    if (task.status === "READY" || task.dependencies.length === 0) {
      // Eligible for dependency checking below.
    }
    const dependency = dependenciesResolved(task, byId)
    if (!dependency.ok) {
      blocked.push({ taskId: task.taskId, reason: dependency.reason })
      continue
    }
    const missingCapability = (task.capabilities ?? []).find((cap) => unavailable.has(cap))
    if (missingCapability) {
      blocked.push({ taskId: task.taskId, reason: `capability unavailable: ${missingCapability}` })
      continue
    }
    candidates.push(task)
  }

  const effectivePriority = (task: AssessmentTask): number => {
    const createdAt = Date.parse(task.createdAt)
    const waiting = Number.isFinite(createdAt) ? now - createdAt : 0
    const boost = waiting >= starvationAfterMs ? 1 : 0
    return (Number.isFinite(task.priority) ? task.priority : 0) + boost
  }

  candidates.sort((a, b) => {
    const priority = effectivePriority(b) - effectivePriority(a)
    if (priority !== 0) return priority
    const age = Date.parse(a.createdAt) - Date.parse(b.createdAt)
    if (Number.isFinite(age) && age !== 0) return age
    return a.taskId.localeCompare(b.taskId)
  })

  let stoppedReason: string | undefined
  let budget = constraints.budgetRemaining
  if (budget !== undefined && budget < taskCost) {
    stoppedReason = "execution budget exhausted"
    budget = 0
  }
  if (slots === 0) {
    stoppedReason = stoppedReason ?? "concurrency limit reached"
  }

  const eligible: AssessmentTask[] = []
  for (const task of candidates) {
    if (eligible.length >= maxPerCycle) {
      stoppedReason = stoppedReason ?? "per-cycle task cap reached"
      break
    }
    if (slots <= 0) {
      stoppedReason = stoppedReason ?? "concurrency limit reached"
      break
    }
    if (budget !== undefined) {
      if (budget < taskCost) {
        stoppedReason = "execution budget exhausted"
        break
      }
    }
    eligible.push(task)
    slots -= 1
    if (budget !== undefined) budget -= taskCost
  }

  return { eligible, blocked, ...(stoppedReason ? { stoppedReason } : {}) }
}
