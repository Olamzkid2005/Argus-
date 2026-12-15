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

  // Phase 12.1 / DEF-019: partial goal proof is a gap. The old gate only
  // noticed a goal gap when zero goals were proven.
  test("3 goals created and 3 proven is COMPLETED", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 3, confirmed: 3 },
      goalsCreated: 3,
      goalsProven: 3,
    })
    expect(outcome.status).toBe("COMPLETED")
  })

  test("3 goals created and 2 proven is COMPLETED_WITH_GAPS", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 3, confirmed: 2 },
      goalsCreated: 3,
      goalsProven: 2,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("1 of 3 goal(s) not proven"))).toBe(true)
  })

  test("3 goals created and 0 proven is COMPLETED_WITH_GAPS", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("PENDING")],
      verification: { attempted: 3, confirmed: 0 },
      goalsCreated: 3,
      goalsProven: 0,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("3 of 3 goal(s) not proven"))).toBe(true)
  })

  test("0 goals created with findings is an incomplete ledger", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 1, confirmed: 1 },
      goalsCreated: 0,
      goalsProven: 0,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("goal ledger incomplete"))).toBe(true)
  })

  test("no findings and no goals is COMPLETED", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "recon", status: "COMPLETED" }],
      findings: [],
      verification: { attempted: 0, confirmed: 0 },
      goalsCreated: 0,
      goalsProven: 0,
    })
    expect(outcome.status).toBe("COMPLETED")
  })

  test("missing goal evidence is a gap, not zero", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 1, confirmed: 1 },
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("goal evidence unavailable"))).toBe(true)
  })

  test("missing verification evidence is a gap, not zero", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      goalsCreated: 1,
      goalsProven: 1,
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("verification evidence unavailable"))).toBe(true)
  })

  test("a non-critical optional degradation is a gap, not DEGRADED", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "recon", status: "COMPLETED" }],
      findings: [],
      verification: { attempted: 0, confirmed: 0 },
      degradations: ["blitz: phase recon ran without subagents"],
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
  })

  test("a persistence error is FAILED even when phases look complete", () => {
    const outcome = decideRunOutcome({
      persistenceError: true,
      phaseStatuses: [{ name: "recon", status: "COMPLETED" }],
      findings: [],
    })
    expect(outcome.status).toBe("FAILED")
  })

  // Phase 12.2: the shared goal ledger separates finding-level proof
  // obligations from the assessment-level goal, so a fully verified run can
  // reach COMPLETED without an unproven assessment goal left over.
  test("a fully verified run with findings completes through the goal ledger contract", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 1, confirmed: 1 },
      findingGoalsCreated: 1,
      findingGoalsProven: 1,
      assessmentGoal: "proven",
    })
    expect(outcome.status).toBe("COMPLETED")
    expect(outcome.gaps).toEqual([])
  })

  test("an open assessment goal is a gap even when finding goals are proven", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("CONFIRMED")],
      verification: { attempted: 1, confirmed: 1 },
      findingGoalsCreated: 1,
      findingGoalsProven: 1,
      assessmentGoal: "open",
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("assessment goal still open"))).toBe(true)
  })

  test("partial finding goals are reported by the ledger contract", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "verify", status: "COMPLETED" }],
      findings: [finding("PENDING")],
      verification: { attempted: 1, confirmed: 0 },
      findingGoalsCreated: 2,
      findingGoalsProven: 1,
      assessmentGoal: "open",
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((g) => g.includes("1 of 2 goal(s) not proven"))).toBe(true)
  })

  test("a planner-dropped phase reason appears in the outcome gaps", () => {
    const outcome = decideRunOutcome({
      phaseStatuses: [{ name: "scan", status: "COMPLETED" }],
      findings: [],
      verification: { attempted: 0, confirmed: 0 },
      degradations: ["capability-missing: code_analysis (no installed tool for code_analysis)"],
    })
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps).toContain(
      "degradation: capability-missing: code_analysis (no installed tool for code_analysis)",
    )
  })
})
