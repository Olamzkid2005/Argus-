import { describe, expect, test } from "bun:test"
import {
  validateEngagementTransition,
  validatePhaseTransition,
  validateTaskTransition,
  isTerminalEngagementStatus,
  isTerminalTaskStatus,
} from "@argus/engagement/lifecycle"

describe("engagement lifecycle transitions", () => {
  test("valid lifecycle path is accepted", () => {
    expect(validateEngagementTransition("CREATED", "RUNNING").ok).toBe(true)
    expect(validateEngagementTransition("RUNNING", "COMPLETED").ok).toBe(true)
    expect(validateEngagementTransition("RUNNING", "COMPLETED_WITH_GAPS").ok).toBe(true)
    expect(validateEngagementTransition("RUNNING", "PAUSED").ok).toBe(true)
    expect(validateEngagementTransition("PAUSED", "RUNNING").ok).toBe(true)
    expect(validateEngagementTransition("INTERRUPTED", "RUNNING").ok).toBe(true)
    expect(validateEngagementTransition("PARTIAL", "RUNNING").ok).toBe(true)
  })

  test("invalid transition is rejected", () => {
    const result = validateEngagementTransition("CREATED", "CREATED")
    expect(result.ok).toBe(true) // same status is an idempotent write
    const pausedToCompleted = validateEngagementTransition("PAUSED", "COMPLETED")
    expect(pausedToCompleted.ok).toBe(false)
    expect(pausedToCompleted.reason).toContain("invalid engagement transition")
  })

  test("terminal states cannot be reopened without an explicit reason", () => {
    for (const terminal of ["COMPLETED", "COMPLETED_WITH_GAPS", "DEGRADED", "FAILED"] as const) {
      expect(isTerminalEngagementStatus(terminal)).toBe(true)
      expect(validateEngagementTransition(terminal, "RUNNING").ok).toBe(false)
      expect(validateEngagementTransition(terminal, "RUNNING", { allowReexecution: true }).ok).toBe(false)
      expect(
        validateEngagementTransition(terminal, "RUNNING", {
          allowReexecution: true,
          reason: "operator reopened assessment",
        }).ok,
      ).toBe(true)
    }
    // A late failure may correct a stale completed outcome to FAILED, which is
    // not a reopening.
    expect(validateEngagementTransition("COMPLETED", "FAILED").ok).toBe(true)
  })
})

describe("phase lifecycle transitions", () => {
  test("skipped and blocked-like states cannot silently become completed", () => {
    expect(validatePhaseTransition("SKIPPED", "COMPLETED").ok).toBe(false)
    expect(validatePhaseTransition("FAILED", "COMPLETED").ok).toBe(false)
    expect(validatePhaseTransition("PENDING", "COMPLETED").ok).toBe(true) // phase may complete in one step at finalization
  })

  test("completed phase re-execution requires an explicit reason", () => {
    expect(validatePhaseTransition("COMPLETED", "RUNNING").ok).toBe(false)
    expect(validatePhaseTransition("COMPLETED", "RUNNING", { allowReexecution: true }).ok).toBe(false)
    expect(
      validatePhaseTransition("COMPLETED", "RUNNING", { allowReexecution: true, reason: "read-only resume retry" }).ok,
    ).toBe(true)
    expect(validatePhaseTransition("RUNNING", "FAILED").ok).toBe(true)
  })
})

describe("task lifecycle transitions", () => {
  test("normal task lifecycle is accepted", () => {
    expect(validateTaskTransition("PENDING", "READY").ok).toBe(true)
    expect(validateTaskTransition("READY", "RUNNING").ok).toBe(true)
    expect(validateTaskTransition("RUNNING", "COMPLETED").ok).toBe(true)
    expect(validateTaskTransition("RUNNING", "FAILED").ok).toBe(true)
    expect(validateTaskTransition("RUNNING", "BLOCKED").ok).toBe(true)
  })

  test("invalid jumps are rejected", () => {
    expect(validateTaskTransition("PENDING", "COMPLETED").ok).toBe(false)
    expect(validateTaskTransition("SKIPPED", "COMPLETED").ok).toBe(false)
    expect(validateTaskTransition("BLOCKED", "COMPLETED").ok).toBe(false)
    expect(validateTaskTransition("FAILED", "COMPLETED").ok).toBe(false)
    expect(validateTaskTransition("FAILED", "READY").ok).toBe(true)
    expect(validateTaskTransition("BLOCKED", "READY").ok).toBe(true)
  })

  test("completed task re-execution needs an explicit auditable decision", () => {
    expect(isTerminalTaskStatus("COMPLETED")).toBe(true)
    expect(validateTaskTransition("COMPLETED", "READY").ok).toBe(false)
    expect(validateTaskTransition("COMPLETED", "READY", { allowReexecution: true }).ok).toBe(false)
    expect(
      validateTaskTransition("COMPLETED", "READY", { allowReexecution: true, reason: "operator rerun" }).ok,
    ).toBe(true)
    expect(
      validateTaskTransition("COMPLETED", "RUNNING", { allowReexecution: true, reason: "operator rerun" }).ok,
    ).toBe(false)
  })
})
