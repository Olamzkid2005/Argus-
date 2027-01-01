import { describe, expect, test } from "bun:test"
import {
  claimsFindingVerified,
  evaluateFreeflowGate,
  formatFreeflowRuntimeLimitation,
  MAX_FREEFLOW_GATE_RETRIES,
} from "../../../../src/argus/investigation/freeflow-gate"

describe("free-flow runtime gate", () => {
  test("allows a complete, verified investigation", () => {
    const decision = evaluateFreeflowGate(
      {
        evaluation: { detected: false, recommended_action: "none", waiting: false },
        verification: {
          available: true,
          total: 1,
          verified: 1,
          unverified: 0,
          confirmed_claims: 0,
          unverified_findings: [],
        },
        completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      },
      "The SQL injection was verified with persisted reproduction and the investigation is complete.",
    )
    expect(decision.action).toBe("allow")
  })

  test("blocks instead of allowing when the gate state is unavailable", () => {
    const decision = evaluateFreeflowGate(undefined, "Investigation complete.")
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("state")
    expect(decision.reason).toContain("unavailable")
    expect(decision.directive).toContain("Runtime free-flow gate: state unavailable")
  })

  test("blocks a detected replan even when no replacement strategy is selected", () => {
    const decision = evaluateFreeflowGate(
      {
        evaluation: {
          detected: true,
          waiting: false,
          recommended_action: "replan",
          reasons: ["three consecutive tool execution failures prevented progress"],
          evidence_fingerprint: "fp-unselected",
        },
        replan: { replanned: false, trigger_reason: "no material progress" },
        strategy: {},
        completion: { available: true, complete: false, status: "COMPLETED_WITH_GAPS", gaps: ["assessment goal still open"] },
      },
      "Investigation complete.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("replan")
    expect(decision.gaps).toContain("no replacement strategy selected")
    expect(decision.directive).toContain("Select one, execute it")
  })

  test("blocks finish and requires executing the selected replan strategy", () => {
    const decision = evaluateFreeflowGate(
      {
        evaluation: {
          detected: true,
          waiting: false,
          recommended_action: "replan",
          reasons: ["three consecutive tool execution failures prevented progress"],
          evidence_fingerprint: "fp-1",
        },
        replan: {
          replanned: true,
          selection_strategy: "alt-auth",
          selected_strategy: {
            strategy_key: "auth_cross_endpoint_matrix",
            name: "Cross-endpoint authentication matrix",
            methodology: "Compare auth state across endpoints.",
            hypothesis: "Session scope may be enforced inconsistently.",
            tools: ["httpx", "arjun"],
          },
        },
        completion: { available: true, complete: false, status: "COMPLETED_WITH_GAPS", gaps: ["assessment goal still open"] },
      },
      "Investigation complete.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("replan")
    expect(decision.directive).toContain("Runtime free-flow gate: replan required")
    expect(decision.directive).toContain("Cross-endpoint authentication matrix")
    expect(decision.directive).toContain("httpx, arjun")
  })

  test("blocks natural-language verification claims without persisted proof", () => {
    const decision = evaluateFreeflowGate(
      {
        verification: {
          available: true,
          total: 1,
          verified: 0,
          unverified: 1,
          confirmed_claims: 0,
          unverified_findings: [
            { id: "f-1", title: "SQL injection", severity: "HIGH", reason: "no persisted verification result" },
          ],
        },
        completion: {
          available: true,
          complete: false,
          status: "COMPLETED_WITH_GAPS",
          gaps: ["verification not attempted: 0 of 1 finding(s) tested"],
        },
      },
      "I confirmed the SQL injection vulnerability. All findings are verified.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("verification")
    expect(decision.reason).toContain("without persisted proof")
    expect(decision.directive).toContain("f-1")
    expect(decision.directive).toContain("finding_id")
    expect(decision.gaps.some((gap) => gap.includes("presented a finding as verified"))).toBe(true)
  })

  test("blocks stopping with unverified findings even without a verification claim", () => {
    const decision = evaluateFreeflowGate(
      {
        verification: {
          available: true,
          total: 2,
          verified: 1,
          unverified: 1,
          confirmed_claims: 1,
          unverified_findings: [{ id: "f-2", title: "XSS", severity: "MEDIUM", reason: "latest attempt was not_reproduced" }],
        },
        completion: {
          available: true,
          complete: false,
          status: "COMPLETED_WITH_GAPS",
          gaps: ["goal unproven: 1 of 2 finding goal(s) not proven", "assessment goal still open"],
        },
      },
      "I could not finish everything; the second issue remains unverified.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("verification")
    expect(decision.directive).toContain("Runtime free-flow gate: verification required")
    expect(decision.directive).toContain("f-2")
    expect(decision.directive).toContain("goal unproven")
  })

  test("blocks completion with unresolved blockers and open objectives", () => {
    const decision = evaluateFreeflowGate(
      {
        verification: { available: true, total: 0, verified: 0, unverified: 0, confirmed_claims: 0 },
        evaluation: { detected: false, recommended_action: "none", waiting: false },
        completion: {
          available: true,
          complete: false,
          status: "BLOCKED",
          gaps: ["blocker: operator decision required", "assessment goal still open"],
          blockers: ["operator decision required"],
        },
      },
      "Investigation complete. No further work is possible.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("completion")
    expect(decision.directive).toContain("Runtime free-flow gate: investigation incomplete")
    expect(decision.directive).toContain("operator decision required")
    expect(decision.directive).toContain("assessment goal still open")
  })

  test("refuses contradictory completion summaries when verification is unresolved", () => {
    const decision = evaluateFreeflowGate(
      {
        verification: {
          available: true,
          total: 1,
          verified: 0,
          unverified: 1,
          confirmed_claims: 0,
          unverified_findings: [{ id: "f-9", title: "Open redirect", severity: "MEDIUM", reason: "attempted" }],
        },
        completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      },
      "Done.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    expect(decision.kind).toBe("verification")
    expect(decision.reason).toContain("contradicts")
  })

  test("does not misread negated statements as verification claims", () => {
    expect(claimsFindingVerified("The SQL injection remains unverified; I did not confirm it.")).toBe(false)
    expect(claimsFindingVerified("This finding is not verified and has no persisted proof.")).toBe(false)
    expect(claimsFindingVerified("I confirmed the SQL injection using a differential response.")).toBe(true)
    expect(claimsFindingVerified("The XSS vulnerability has been verified.")).toBe(true)
  })

  test("publishes a deterministic limitation after bounded retries", () => {
    const decision = evaluateFreeflowGate(
      {
        verification: {
          available: true,
          total: 1,
          verified: 0,
          unverified: 1,
          confirmed_claims: 0,
          unverified_findings: [{ id: "f-1", title: "SQL injection", severity: "HIGH", reason: "no persisted result" }],
        },
        completion: { available: true, complete: false, status: "COMPLETED_WITH_GAPS", gaps: ["assessment goal still open"] },
      },
      "Confirmed finding f-1.",
    )
    expect(decision.action).toBe("block")
    if (decision.action !== "block") return
    const limitation = formatFreeflowRuntimeLimitation(decision, MAX_FREEFLOW_GATE_RETRIES)
    expect(limitation).toContain("Runtime free-flow gate: investigation not complete")
    expect(limitation).toContain("f-1")
    expect(limitation).toContain("not a verified completion")
    expect(limitation).toContain("authoritative persisted proof")
  })
})
