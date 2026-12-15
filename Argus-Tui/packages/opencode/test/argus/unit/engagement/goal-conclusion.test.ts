import { describe, expect, test } from "bun:test"
import {
  GOAL_PROOF_SEVERITY,
  goalConclusionForFinding,
  goalLedgerForFindings,
  verificationAccounting,
} from "@argus/engagement/goal-conclusion"
import { Confidence, Severity } from "@argus/planner/types"
import { ProofStatus } from "@argus/shared/types"
import type { EvidencePackage, VerificationResult } from "@argus/shared/types"
import type { NormalizedFinding } from "@argus/planner/types"

function makeFinding(overrides?: Partial<NormalizedFinding>): NormalizedFinding {
  return {
    id: "f-1",
    title: "Reflected XSS in search",
    severity: Severity.HIGH,
    confidence: Confidence.HIGH,
    status: "PENDING",
    description: "payload reflected",
    tool: "nuclei",
    phase: "scan",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  }
}

function verification(overrides?: Partial<VerificationResult>): VerificationResult {
  return {
    passed: true,
    proofStatus: ProofStatus.REPRODUCED,
    confidence: 0.95,
    summary: "alert fired",
    verifier: "xss-browser",
    verifiedAt: new Date().toISOString(),
    controls: [
      { kind: "baseline-request", description: "same request without payload", outcome: "no execution" },
    ],
    ...overrides,
  }
}

function evidence(): EvidencePackage[] {
  return [
    {
      packageId: "pkg-1",
      findingId: "f-1",
      artifacts: [{ path: "evidence/xss.png", type: "screenshot" as never }],
      packageHash: "hash",
      createdAt: new Date().toISOString(),
    } as EvidencePackage,
  ]
}

describe("goal conclusion requires proof, not a passing verifier", () => {
  test("a bare passed=true (suspected) never concludes a goal", () => {
    // The exact regression the independent review found: the run's goal loop
    // tested `passed === true`, so an HTTP probe concluded an objective while
    // the report refused to call the finding confirmed.
    const finding = makeFinding({
      severity: Severity.HIGH,
      verificationResult: verification({
        passed: true,
        proofStatus: ProofStatus.SUSPECTED,
        controls: [],
      }),
    })
    expect(goalConclusionForFinding(finding)).toBeNull()
  })

  test("a reproduced verification with a control concludes the goal", () => {
    const conclusion = goalConclusionForFinding(
      makeFinding({ verificationResult: verification() }),
    )
    expect(conclusion).not.toBeNull()
    expect(conclusion!.state).toBe("proven")
    expect(conclusion!.provenBy).toEqual(["f-1"])
    expect(conclusion!.id).toBe("goal-f-1")
  })

  test("a reproduced verification with captured evidence (no controls) concludes it", () => {
    const conclusion = goalConclusionForFinding(
      makeFinding({
        verificationResult: verification({ controls: [] }),
        evidence: evidence(),
      }),
    )
    expect(conclusion).not.toBeNull()
  })

  test("reproduced with neither controls nor evidence does not conclude it", () => {
    const conclusion = goalConclusionForFinding(
      makeFinding({ verificationResult: verification({ controls: [] }) }),
    )
    expect(conclusion).toBeNull()
  })

  test("a failed or unsupported verification never concludes it", () => {
    for (const proofStatus of [
      ProofStatus.NOT_REPRODUCED,
      ProofStatus.INCONCLUSIVE,
      ProofStatus.UNSUPPORTED,
    ]) {
      const finding = makeFinding({
        verificationResult: verification({ passed: false, proofStatus }),
      })
      expect(goalConclusionForFinding(finding)).toBeNull()
    }
  })

  test("full proof of a low-severity finding is a finding, not a goal", () => {
    const finding = makeFinding({
      severity: GOAL_PROOF_SEVERITY - 1,
      verificationResult: verification(),
    })
    expect(goalConclusionForFinding(finding)).toBeNull()
  })
})

describe("verification accounting", () => {
  test("counts only findings a verifier actually ran against", () => {
    const { attempted, confirmed } = verificationAccounting([
      makeFinding({ id: "a", verificationResult: verification() }),
      // No verifier ran on this one: previously it inflated the ratio.
      makeFinding({ id: "b" }),
      makeFinding({ id: "c", verificationResult: verification({ passed: false, proofStatus: ProofStatus.NOT_REPRODUCED }) }),
    ])
    expect(attempted).toBe(2)
    expect(confirmed).toBe(1)
  })

  test("a bare pass is attempted but not confirmed", () => {
    const { attempted, confirmed } = verificationAccounting([
      makeFinding({ verificationResult: verification({ proofStatus: ProofStatus.SUSPECTED, controls: [] }) }),
    ])
    expect(attempted).toBe(1)
    expect(confirmed).toBe(0)
  })

  test("agrees with the confidence engine's proof predicate", () => {
    const finding = makeFinding({ verificationResult: verification({ controls: [] }) })
    // Not proof by either measure, despite passed=true.
    expect(verificationAccounting([finding]).confirmed).toBe(0)
    expect(goalConclusionForFinding(finding)).toBeNull()
  })
})

describe("a closed decision is not proof", () => {
  test("a REJECTED finding never concludes a goal, even with reproduction evidence", () => {
    // The finding still carries the reproduction that once supported it; the
    // rejection is the later, authoritative decision.
    const finding = makeFinding({
      status: "REJECTED",
      verificationResult: verification(),
    })
    expect(goalConclusionForFinding(finding)).toBeNull()
  })

  test("a DISMISSED finding never concludes a goal", () => {
    const finding = makeFinding({
      status: "DISMISSED",
      verificationResult: verification(),
    })
    expect(goalConclusionForFinding(finding)).toBeNull()
  })

  test("a CONFIRMED finding with proof does conclude it", () => {
    const finding = makeFinding({ status: "CONFIRMED", verificationResult: verification() })
    expect(goalConclusionForFinding(finding)).not.toBeNull()
  })
})

describe("confirmed reflects the current disposition, not past proof", () => {
  test("a proof-backed REJECTED finding is an attempt, not a confirmation", () => {
    const { attempted, confirmed } = verificationAccounting([
      makeFinding({ status: "REJECTED", verificationResult: verification() }),
    ])
    // The verifier did run, so the attempt counts; the operator's rejection
    // decides the outcome.
    expect(attempted).toBe(1)
    expect(confirmed).toBe(0)
  })

  test("a proof-backed DISMISSED finding is an attempt, not a confirmation", () => {
    const { attempted, confirmed } = verificationAccounting([
      makeFinding({ status: "DISMISSED", verificationResult: verification() }),
    ])
    expect(attempted).toBe(1)
    expect(confirmed).toBe(0)
  })

  test("a proof-backed PENDING finding still counts as confirmed", () => {
    const { attempted, confirmed } = verificationAccounting([
      makeFinding({ status: "PENDING", verificationResult: verification() }),
    ])
    expect(attempted).toBe(1)
    expect(confirmed).toBe(1)
  })

  test("goal conclusion and accounting agree on closed findings", () => {
    for (const status of ["REJECTED", "DISMISSED"] as const) {
      const finding = makeFinding({ status, verificationResult: verification() })
      expect(goalConclusionForFinding(finding)).toBeNull()
      expect(verificationAccounting([finding]).confirmed).toBe(0)
    }
  })
})

describe("goal ledger (Phase 12.2)", () => {
  test("no findings: no finding-level goals, assessment goal proven", () => {
    const ledger = goalLedgerForFindings([], { id: "goal-assessment" })
    expect(ledger.findingGoalsCreated).toBe(0)
    expect(ledger.findingGoalsProven).toBe(0)
    expect(ledger.assessmentGoal.state).toBe("proven")
    expect(ledger.goalsCreated).toBe(1)
    expect(ledger.goalsProven).toBe(1)
  })

  test("one fully verified HIGH finding concludes its goal and the assessment goal", () => {
    const finding = makeFinding({
      id: "f-high",
      status: "CONFIRMED",
      verificationResult: verification(),
    })
    const ledger = goalLedgerForFindings([finding], { id: "goal-assessment" })
    expect(ledger.findingGoalsCreated).toBe(1)
    expect(ledger.findingGoalsProven).toBe(1)
    expect(ledger.assessmentGoal.state).toBe("proven")
    expect(ledger.goalsCreated).toBe(2)
    expect(ledger.goalsProven).toBe(2)
    expect(ledger.goals[1].provenBy).toEqual(["f-high"])
  })

  test("several fully verified findings each count once", () => {
    const findings = ["a", "b", "c"].map((id) =>
      makeFinding({ id, status: "CONFIRMED", verificationResult: verification() }),
    )
    const ledger = goalLedgerForFindings(findings)
    expect(ledger.findingGoalsCreated).toBe(3)
    expect(ledger.findingGoalsProven).toBe(3)
    expect(ledger.assessmentGoal.state).toBe("proven")
    expect(ledger.goalsCreated).toBe(4)
    expect(ledger.goalsProven).toBe(4)
  })

  test("an unresolved HIGH candidate leaves a finding goal and the assessment goal open", () => {
    const ledger = goalLedgerForFindings([makeFinding({ id: "f-pending", status: "PENDING" })])
    expect(ledger.findingGoalsCreated).toBe(1)
    expect(ledger.findingGoalsProven).toBe(0)
    expect(ledger.assessmentGoal.state).toBe("open")
    expect(ledger.goalsCreated).toBe(2)
    expect(ledger.goalsProven).toBe(0)
  })

  test("rejected and dismissed findings create no goal obligation", () => {
    const findings = [
      makeFinding({ id: "r", status: "REJECTED", verificationResult: verification() }),
      makeFinding({ id: "d", status: "DISMISSED", verificationResult: verification() }),
    ]
    const ledger = goalLedgerForFindings(findings)
    expect(ledger.findingGoalsCreated).toBe(0)
    expect(ledger.findingGoalsProven).toBe(0)
    expect(ledger.assessmentGoal.state).toBe("proven")
    expect(ledger.goalsProven).toBe(ledger.goalsCreated)
  })

  test("partially proven goals stay open", () => {
    const findings = [
      makeFinding({ id: "proven", status: "CONFIRMED", verificationResult: verification() }),
      makeFinding({ id: "pending", status: "PENDING" }),
    ]
    const ledger = goalLedgerForFindings(findings)
    expect(ledger.findingGoalsCreated).toBe(2)
    expect(ledger.findingGoalsProven).toBe(1)
    expect(ledger.assessmentGoal.state).toBe("open")
    expect(ledger.goalsCreated).toBe(3)
    expect(ledger.goalsProven).toBe(1)
  })

  test("a low severity candidate creates no finding goal but keeps the assessment goal open", () => {
    const ledger = goalLedgerForFindings([
      makeFinding({ id: "low", severity: Severity.LOW, status: "PENDING" }),
    ])
    expect(ledger.findingGoalsCreated).toBe(0)
    expect(ledger.assessmentGoal.state).toBe("open")
  })

  test("duplicate rows for one finding are counted once", () => {
    const finding = makeFinding({
      id: "same",
      status: "CONFIRMED",
      verificationResult: verification(),
    })
    const ledger = goalLedgerForFindings([finding, { ...finding }])
    expect(ledger.findingGoalsCreated).toBe(1)
    expect(ledger.findingGoalsProven).toBe(1)
  })
})
