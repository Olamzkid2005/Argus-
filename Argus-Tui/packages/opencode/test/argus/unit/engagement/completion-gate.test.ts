import { describe, test, expect } from "bun:test"
import { decideRunOutcome } from "../../../../src/argus/engagement/completion-gate"
import type { NormalizedFinding } from "../../../../src/argus/shared/types"

function finding(status: NormalizedFinding["status"]): NormalizedFinding {
  return {
    id: `f-${status}-${Math.random().toString(36).slice(2)}`,
    title: "Test finding",
    description: "test",
    severity: 3,
    confidence: 3,
    status,
    subtype: "sqli",
  } as NormalizedFinding
}

describe("decideRunOutcome", () => {
  test("COMPLETED when every phase completed and nothing remains open", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [
        { name: "recon", status: "COMPLETED" },
        { name: "verification", status: "COMPLETED" },
      ],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 1, confirmed: 1 },
      goalsCreated: 1,
      goalsProven: 1,
    })
    expect(outcome.status).toBe("COMPLETED")
    expect(outcome.gaps).toEqual([])
  })

  test("COMPLETED_WITH_GAPS when PENDING findings remain (DEF-019)", () => {
    const pending = Array.from({ length: 63 }, () => finding("PENDING"))
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verification", status: "COMPLETED" }],
      findings: pending,
      verification: { attempted: 0, confirmed: 0 },
      goalsCreated: 1,
      goalsProven: 0,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("unverified candidates: 63"))).toBe(true)
    expect(outcome.gaps.some((g) => g.includes("goal unproven"))).toBe(true)
  })

  test("COMPLETED_WITH_GAPS when verification was attempted but none confirmed", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verification", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 3, confirmed: 0 },
      goalsCreated: 1,
      goalsProven: 1,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("verification inconclusive"))).toBe(true)
  })

  test("DEGRADED when LLM analysis fell back", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "scan", status: "COMPLETED" }],
      degradations: ["llm: provider returned 403 — placeholder analysis used"],
    })
    expect(outcome.status).toBe("DEGRADED")
  })

  test("PARTIAL when a phase did not finish", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [
        { name: "scan", status: "FAILED" },
        { name: "verification", status: "COMPLETED" },
      ],
    })
    expect(outcome.status).toBe("PARTIAL")
  })

  test("FAILED on execution error", () => {
    const outcome = decideRunOutcome({
      executionError: true,
      phaseStatuses: [{ name: "scan", status: "COMPLETED" }],
    })
    expect(outcome.status).toBe("FAILED")
  })

  test("INTERRUPTED when the run was stopped", () => {
    const outcome = decideRunOutcome({
      stopped: true,
      phaseStatuses: [{ name: "scan", status: "COMPLETED" }],
    })
    expect(outcome.status).toBe("INTERRUPTED")
  })

  test("COMPLETED_WITH_GAPS when a phase is PARTIAL or steps degraded", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "scan", status: "PARTIAL" }],
      degradations: ["phase_failed: scan step skipped"],
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("partial phase"))).toBe(true)
    expect(outcome.gaps.some((g) => g.includes("degraded steps"))).toBe(true)
  })

  test("an empty scan is COMPLETED, not a gap", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "recon", status: "COMPLETED" }],
      findings: [],
      goalsCreated: 1,
      goalsProven: 0,
    })
    expect(outcome.status).toBe("COMPLETED")
  })
})
