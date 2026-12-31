import { describe, test, expect } from "bun:test"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { decideRunOutcome, type RunOutcomeInput } from "../../../../src/argus/engagement/completion-gate"
import type { NormalizedFinding } from "../../../../src/argus/shared/types"

interface ContractCase {
  id: string
  facts: {
    authorized: boolean
    persistence_ok: boolean
    interrupted: boolean
    execution_failed: boolean
    phases: Array<{ phase: string; status: string }>
    findings: Array<{ status: string }>
    verification?: { attempted: number; confirmed: number }
    goals?: { created: number; proven: number }
    llm_degraded: boolean
    missing_tools: string[]
    degradations: string[]
  }
  expect: { python_status: string; ts_status: string }
}

interface LifecycleContract {
  contract: string
  cases: ContractCase[]
}

const contractPath = resolve(import.meta.dir, "../../../../../../../contracts/assessment-lifecycle-contract.json")

function contract(): LifecycleContract {
  return JSON.parse(readFileSync(contractPath, "utf-8")) as LifecycleContract
}

function finding(status: string): NormalizedFinding {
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

function tsInput(facts: ContractCase["facts"]): RunOutcomeInput {
  return {
    authorizationDenied: !facts.authorized,
    persistenceError: !facts.persistence_ok,
    stopped: facts.interrupted,
    executionError: facts.execution_failed,
    phaseStatuses: facts.phases.map((phase) => ({
      name: phase.phase,
      status: phase.status.toUpperCase(),
    })),
    findings: facts.findings.map((row) => finding(row.status.toUpperCase())),
    ...(facts.verification ? { verification: facts.verification } : {}),
    ...(facts.goals
      ? { goalsCreated: facts.goals.created, goalsProven: facts.goals.proven }
      : {}),
    degradations: facts.degradations,
  }
}

describe("shared assessment lifecycle contract (TUI /assess side)", () => {
  test("TS lifecycle outcomes match the shared Python CLI contract fixture", () => {
    const shared = contract()
    expect(shared.contract).toBe("argus.assessment_lifecycle.v1")
    expect(shared.cases.length).toBeGreaterThanOrEqual(8)

    for (const item of shared.cases) {
      const outcome = decideRunOutcome(tsInput(item.facts))
      expect(outcome.status).toBe(item.expect.ts_status as never)
      if (item.expect.ts_status !== "COMPLETED") {
        expect(outcome.status).not.toBe("COMPLETED")
      }
      if (outcome.status === "COMPLETED_WITH_GAPS") {
        expect(outcome.gaps.length).toBeGreaterThan(0)
      }
    }
  })

  test("unverified candidates produce explicit gaps, never clean completion", () => {
    const shared = contract()
    const item = shared.cases.find((c) => c.id === "unverified_candidates_are_not_completion")!
    const outcome = decideRunOutcome(tsInput(item.facts))
    expect(outcome.status).toBe("COMPLETED_WITH_GAPS")
    expect(outcome.gaps.some((gap) => gap.includes("unverified candidates"))).toBe(true)
    expect(outcome.gaps.some((gap) => gap.includes("goal unproven"))).toBe(true)
  })

  test("authorization refusal and persistence failure both force FAILED in the decision helper", () => {
    const shared = contract()
    for (const id of ["authorization_denied_is_failed", "persistence_failure_is_failed"]) {
      const item = shared.cases.find((c) => c.id === id)!
      expect(decideRunOutcome(tsInput(item.facts)).status).toBe("FAILED")
    }
  })

  test("authorization refusal is a decision-helper contract, not a persisted entry-point outcome", () => {
    // WorkflowRunner.run validates the target before engagement creation/status
    // update and throws; it does not call decideRunOutcome with a denial fact.
    // This asserts the documented distinction so the fixture is not misread.
    const shared = contract()
    const item = shared.cases.find((c) => c.id === "authorization_denied_is_failed")!
    expect(tsInput(item.facts).authorizationDenied).toBe(true)
    expect(decideRunOutcome(tsInput(item.facts)).reasons).toContain("authorization denied")
  })
})
