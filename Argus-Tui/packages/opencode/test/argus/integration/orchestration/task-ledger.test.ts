import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "@argus/engagement/store"
import type { AssessmentTask } from "@argus/orchestration/types"
import {
  beginTaskExecution,
  completeTaskExecution,
  decideExecutionStart,
  nextAttemptNumber,
} from "@argus/orchestration/ledger"
import { classifyFailure, decideRecovery } from "@argus/orchestration/failure"
import {
  associateEvidence,
  evaluateCompletionContract,
  summarizeTaskOutcomes,
} from "@argus/orchestration/completion"

let dir: string
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "argus-orch-ledger-"))
})
afterAll(() => {
  try { rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ }
})

function setup(name: string) {
  const store = new EngagementStore(join(dir, `${name}.db`))
  const eng = store.createEngagement("https://target.example", "assessment")
  store.updateStatus(eng.id, "RUNNING")
  return { store, eng }
}

function task(engagementId: string, id: string, overrides: Partial<AssessmentTask> = {}): AssessmentTask {
  const now = "2026-12-25T10:00:00.000Z"
  return {
    taskId: id,
    engagementId,
    objective: `objective ${id}`,
    source: "discovery",
    status: "PENDING",
    dependencies: [],
    priority: 0,
    attemptCount: 0,
    evidenceReferences: [],
    dedupKey: `dedup:${id}`,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  }
}

describe("execution ledger and idempotency (Test 4.1 - 4.4)", () => {
  test("normal execution records the attempt, timestamps and result", () => {
    const { store, eng } = setup("normal")
    const t = store.saveTask(task(eng.id, "T1"))
    const started = beginTaskExecution(store, t, { idempotencyKey: "idem-1", workerIdentity: "worker-a" })
    expect(started.started).toBe(true)
    if (!started.started) return
    expect(started.record.status).toBe("IN_FLIGHT")
    expect(started.record.attemptNumber).toBe(1)
    expect(started.nextTask.status).toBe("RUNNING")
    expect(started.nextTask.attemptCount).toBe(1)

    completeTaskExecution(store, eng.id, started.record.executionId, {
      status: "COMPLETED",
      resultReference: "result-1",
      evidenceReferences: ["ev-1"],
    })
    store.transitionTask(eng.id, "T1", "COMPLETED")

    const attempts = store.getTaskExecutions(eng.id, "T1")
    expect(attempts).toHaveLength(1)
    expect(attempts[0].status).toBe("COMPLETED")
    expect(attempts[0].resultReference).toBe("result-1")
    expect(attempts[0].evidenceReferences).toEqual(["ev-1"])
    expect(attempts[0].startedAt).toBeTruthy()
    expect(attempts[0].completedAt).toBeTruthy()
    store.close()
  })

  test("replaying a completed idempotency key does not execute again", () => {
    const { store, eng } = setup("duplicate")
    const t = store.saveTask(task(eng.id, "T1"))
    const first = beginTaskExecution(store, t, { idempotencyKey: "idem-1" })
    expect(first.started).toBe(true)
    if (!first.started) return
    completeTaskExecution(store, eng.id, first.record.executionId, { status: "COMPLETED" })
    const completedTask = store.transitionTask(eng.id, "T1", "COMPLETED")

    const second = beginTaskExecution(store, completedTask, { idempotencyKey: "idem-1" })
    expect(second.started).toBe(false)
    if (second.started) return
    expect(second.action).toBe("duplicate")
    expect(store.getTaskExecutions(eng.id, "T1")).toHaveLength(1)
    expect(store.getTask(eng.id, "T1")!.status).toBe("COMPLETED")
    store.close()
  })

  test("a retry is a new attempt that preserves the original failure", () => {
    const { store, eng } = setup("retry")
    const t = store.saveTask(task(eng.id, "T1"))
    const first = beginTaskExecution(store, t, { idempotencyKey: "idem-1" })
    expect(first.started).toBe(true)
    if (!first.started) return
    completeTaskExecution(store, eng.id, first.record.executionId, {
      status: "FAILED",
      failureClass: "transient_infrastructure",
      failureDetail: "connection refused",
    })
    const failedTask = store.transitionTask(eng.id, "T1", "FAILED")

    const second = beginTaskExecution(store, failedTask, { idempotencyKey: "idem-1" })
    expect(second.started).toBe(true)
    if (!second.started) return
    expect(second.record.attemptNumber).toBe(2)
    expect(second.record.executionId).not.toBe(first.record.executionId)
    expect(second.nextTask.status).toBe("RUNNING")

    const attempts = store.getTaskExecutions(eng.id, "T1")
    expect(attempts).toHaveLength(2)
    expect(attempts[0].status).toBe("FAILED")
    expect(attempts[0].failureClass).toBe("transient_infrastructure")
    expect(attempts[1].status).toBe("IN_FLIGHT")
    store.close()
  })

  test("an uncertain side-effecting execution is reconciled, not blindly retried", () => {
    const { store, eng } = setup("uncertain")
    const t = store.saveTask(task(eng.id, "T1"))
    const first = beginTaskExecution(store, t, { idempotencyKey: "idem-side", sideEffecting: true })
    expect(first.started).toBe(true)
    if (!first.started) return
    completeTaskExecution(store, eng.id, first.record.executionId, {
      status: "UNKNOWN_OUTCOME",
      failureClass: "unknown_outcome",
      failureDetail: "connection lost after tool ran",
    })
    const uncertainTask = store.transitionTask(eng.id, "T1", "BLOCKED")

    const second = beginTaskExecution(store, uncertainTask, { idempotencyKey: "idem-side", sideEffecting: true })
    expect(second.started).toBe(false)
    if (second.started) return
    expect(second.action).toBe("reconcile")
    expect(store.getTaskExecutions(eng.id, "T1")).toHaveLength(1)

    const decision = decideExecutionStart({
      engagementId: eng.id,
      taskId: "T1",
      idempotencyKey: "idem-side",
      existingAttempts: store.getTaskExecutions(eng.id, "T1"),
      sideEffecting: true,
    })
    expect(decision.action).toBe("reconcile")
    expect(nextAttemptNumber(store.getTaskExecutions(eng.id, "T1"), "idem-side")).toBe(2)
    store.close()
  })

  test("a persistence conflict is surfaced, not swallowed", () => {
    const { store, eng } = setup("persist-conflict")
    const t = store.saveTask(task(eng.id, "T1"))
    const started = beginTaskExecution(store, t, { idempotencyKey: "idem-1" })
    expect(started.started).toBe(true)
    if (!started.started) return
    expect(() =>
      store.recordTaskExecution({ ...started.record }),
    ).toThrow()
    store.close()
  })
})

describe("failure classification and bounded recovery (Test 4.3, 4.4, 5.3, 5.4)", () => {
  test("classifies distinct failure families", () => {
    expect(classifyFailure("blocked by policy: destructive action denied")).toBe("policy_rejection")
    expect(classifyFailure("target is out of scope")).toBe("scope_rejection")
    expect(classifyFailure("approval required before command")).toBe("approval_required")
    expect(classifyFailure("request timed out")).toBe("timeout")
    expect(classifyFailure("worker crashed: mcp connection closed")).toBe("worker_crash")
    expect(classifyFailure("verification failed: no repro")).toBe("verification_failure")
    expect(classifyFailure("sqlite database is locked")).toBe("persistence_failure")
    expect(classifyFailure("tool not installed")).toBe("permanent_tool")
    expect(classifyFailure({ message: "mystery", sideEffecting: true })).toBe("unknown_outcome")
  })

  test("policy and scope rejections do not retry and cannot be bypassed", () => {
    for (const cls of ["policy_rejection", "scope_rejection", "invalid_input", "permanent_tool"] as const) {
      const result = decideRecovery(cls, { attemptCount: 1, maxAttempts: 5 })
      expect(result.retry).toBe(false)
      expect(result.decision).toBe("fail")
    }
    // A task that failed with a policy rejection cannot jump to COMPLETED.
    const { store, eng } = setup("policy-task")
    const t = store.saveTask(task(eng.id, "T1"))
    const blocked = store.saveTask({ ...t, status: "BLOCKED", updatedAt: new Date().toISOString() })
    expect(() => store.saveTask({ ...blocked, status: "COMPLETED" })).toThrow(/invalid task transition BLOCKED -> COMPLETED/)
    store.close()
  })

  test("approval-required work stays blocked until approval is granted", () => {
    const blocked = decideRecovery("approval_required", { attemptCount: 1 })
    expect(blocked.decision).toBe("block")
    expect(blocked.requiresHuman).toBe(true)
    const granted = decideRecovery("approval_required", { attemptCount: 1, approvalGranted: true })
    expect(granted.decision).toBe("retry")
  })

  test("retries are bounded and exhaustion records the final failure", () => {
    const retry = decideRecovery("timeout", { attemptCount: 1, maxAttempts: 2 })
    expect(retry.decision).toBe("retry")
    expect(retry.retry).toBe(true)
    const exhausted = decideRecovery("timeout", { attemptCount: 2, maxAttempts: 2 })
    expect(exhausted.decision).toBe("fail")
    expect(exhausted.exhausted).toBe(true)
    expect(exhausted.retry).toBe(false)
  })

  test("unknown outcome requires reconciliation before retry; verification failure never passes", () => {
    const uncertain = decideRecovery("unknown_outcome", { attemptCount: 1 })
    expect(uncertain.decision).toBe("reconcile")
    expect(uncertain.requiresReconciliation).toBe(true)
    const reconciled = decideRecovery("unknown_outcome", { attemptCount: 1, reconciled: true })
    expect(reconciled.decision).toBe("retry")
    const verification = decideRecovery("verification_failure", { attemptCount: 1 })
    expect(verification.decision).toBe("fail")
  })
})

describe("evidence association and honest completion (Test 7.1 - 7.5)", () => {
  test("successful tool output without required evidence does not satisfy the contract", () => {
    const taskRef = { engagementId: "ENG-1", taskId: "T1", dependencies: [], status: "RUNNING" as const }
    const evaluation = evaluateCompletionContract(
      { requiredEvidenceCount: 1 },
      taskRef,
      [],
    )
    expect(evaluation.satisfied).toBe(false)
    expect(evaluation.missing.join(" ")).toContain("requires 1 evidence")
  })

  test("verification failure cannot satisfy a verification-required contract", () => {
    const taskRef = { engagementId: "ENG-1", taskId: "T1", dependencies: [], status: "RUNNING" as const }
    const evidence = [{ engagementId: "ENG-1", taskId: "T1", evidenceRef: "ev-1", verified: false, proofStatus: "inconclusive" }]
    const result = evaluateCompletionContract({ requiredEvidenceCount: 1, verificationRequired: true }, taskRef, evidence)
    expect(result.satisfied).toBe(false)
    expect(result.missing.join(" ")).toContain("verification required")

    const confirmed = [{ engagementId: "ENG-1", taskId: "T1", evidenceRef: "ev-1", verified: true, proofStatus: "reproduced" }]
    expect(evaluateCompletionContract({ requiredEvidenceCount: 1, verificationRequired: true }, taskRef, confirmed).satisfied).toBe(true)
  })

  test("evidence from another engagement or task is rejected", () => {
    const taskRef = { engagementId: "ENG-1", taskId: "T1" }
    expect(associateEvidence({ engagementId: "ENG-2", taskId: "T1", evidenceRef: "ev-1" }, taskRef).ok).toBe(false)
    expect(associateEvidence({ engagementId: "ENG-1", taskId: "T2", evidenceRef: "ev-1" }, taskRef).ok).toBe(false)
    expect(associateEvidence({ engagementId: "ENG-1", taskId: "T1", evidenceRef: "ev-1" }, taskRef).ok).toBe(true)
  })

  test("honest summary communicates completed, failed, skipped and blocked outcomes", () => {
    const tasks = [
      task("ENG-1", "T1", { status: "COMPLETED" }),
      task("ENG-1", "T2", { status: "FAILED" }),
      task("ENG-1", "T3", { status: "SKIPPED" }),
      task("ENG-1", "T4", { status: "BLOCKED" }),
    ]
    const summary = summarizeTaskOutcomes(tasks)
    expect(summary.status).toBe("PARTIAL")
    expect(summary.counts.COMPLETED).toBe(1)
    expect(summary.counts.FAILED).toBe(1)
    expect(summary.counts.SKIPPED).toBe(1)
    expect(summary.counts.BLOCKED).toBe(1)
    expect(summary.gaps.length).toBeGreaterThanOrEqual(3)

    const allCompleted = summarizeTaskOutcomes([task("ENG-1", "T1", { status: "COMPLETED" })])
    expect(allCompleted.status).toBe("COMPLETED")
    expect(allCompleted.gaps).toEqual([])
  })
})
