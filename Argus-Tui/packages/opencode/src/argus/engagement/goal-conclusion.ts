import type { NormalizedFinding } from "../shared/types"
import { findingHasProof, isClosedDisposition } from "./confidence"

/**
 * Goal conclusion — the one place where a finding is allowed to prove a goal.
 *
 * A verifier answering `passed: true` is not proof. The browser layer records
 * that outcome as `suspected`; only a `reproduced` verification carrying a
 * control comparison or a captured evidence artifact supports a verified
 * claim. `findingHasProof` is the same predicate the confidence engine uses to
 * promote a finding to VERIFIED/CONFIRMED, so a goal can never be proven by
 * evidence weaker than the one that would confirm the finding itself.
 *
 * This module exists because the run's goal loop previously tested
 * `verificationResult.passed === true` directly, which concluded goals from a
 * bare HTTP probe while the report correctly refused to call that finding
 * confirmed — two standards of evidence inside one run.
 */

export interface GoalConclusion {
  id: string
  objective: string
  state: "proven"
  provenBy: string[]
}

/** Severity at or above which a proven finding concludes a goal (HIGH = 3). */
export const GOAL_PROOF_SEVERITY = 3

/**
 * The goal this finding proves, or null. Requires both real proof and HIGH+
 * severity: a proven low-severity issue is a finding, not a concluded objective.
 */
export function goalConclusionForFinding(
  finding: NormalizedFinding,
  severityFloor: number = GOAL_PROOF_SEVERITY,
): GoalConclusion | null {
  // A rejected or dismissed finding is a closed decision, not proof — even when
  // it still carries the reproduction evidence that once supported it. The
  // confidence engine refuses to finalize those states; concluding a goal from
  // them would contradict that decision. Same predicate, so they cannot drift.
  if (isClosedDisposition(finding)) return null
  if (!findingHasProof(finding)) return null
  if (finding.severity < severityFloor) return null
  return {
    id: `goal-${finding.id}`,
    objective: `prove: ${finding.title}`,
    state: "proven",
    provenBy: [finding.id],
  }
}

/**
 * Verification accounting for the run's intelligence block.
 *
 * `attempted` counts findings a verifier actually ran against — the previous
 * implementation added every finding in the phase, so phases with no verifier
 * for their subtype inflated the "verified" ratio.
 *
 * `confirmed` means *currently confirmed*, not "was ever proven": a REJECTED or
 * DISMISSED finding that still carries historical reproduction evidence is not
 * a confirmed outcome, and reporting it as one would revive a decision the
 * operator has closed. The attempt is still counted, because the verifier did
 * run.
 */
export function verificationAccounting(findings: NormalizedFinding[]): {
  attempted: number
  confirmed: number
} {
  let attempted = 0
  let confirmed = 0
  for (const finding of findings) {
    if (!finding.verificationResult) continue
    attempted++
    if (findingHasProof(finding) && !isClosedDisposition(finding)) confirmed++
  }
  return { attempted, confirmed }
}

/**
 * Goal ledger — the one authoritative contract for fresh and resumed runs.
 *
 * Phase 12.2: the fresh runner always counted the open assessment-level goal
 * in `goalsCreated`, while only proving finding-level goals. A fully verified
 * run therefore reported `1 + N` created and `N` proven forever, and the
 * completion gate marked it `COMPLETED_WITH_GAPS`. Resume copied that shape.
 *
 * The ledger separates the two levels:
 *
 * - A finding-level goal exists for each unique, open, HIGH+ finding that has
 *   a valid proof transition (goalConclusionForFinding). A proven finding
 *   proves its goal; a pending one leaves the goal open. Closed dispositions
 *   (REJECTED/DISMISSED) and findings below the proof severity create no goal.
 * - The assessment-level goal is concluded only when every observed finding is
 *   in a terminal state and every finding-level goal is proven. A run with no
 *   findings concludes it (an empty scan with no open observation is a valid
 *   result); any pending candidate or unproven goal leaves it open.
 *
 * Counts are derived from the findings, never incremented optimistically, so
 * re-reading stored evidence after a restart produces the same ledger.
 */
export type GoalState = "open" | "proven"

export interface GoalRecord {
  id: string
  objective: string
  state: GoalState
  provenBy?: string[]
}

export interface FindingGoalLedger {
  goals: GoalRecord[]
  assessmentGoal: GoalRecord
  findingGoalsCreated: number
  findingGoalsProven: number
  goalsCreated: number
  goalsProven: number
}

const TERMINAL_FINDING_STATUSES = new Set([
  "CONFIRMED",
  "REJECTED",
  "FINALIZED",
  "DISMISSED",
  "VERIFIED",
])

export function goalLedgerForFindings(
  findings: NormalizedFinding[],
  assessment?: { id?: string; objective?: string },
): FindingGoalLedger {
  const seen = new Set<string>()
  const findingGoals: GoalRecord[] = []
  let allTerminal = true

  for (const finding of findings) {
    if (seen.has(finding.id)) continue
    seen.add(finding.id)
    const status = String(finding.status ?? "PENDING").toUpperCase()
    if (!TERMINAL_FINDING_STATUSES.has(status)) allTerminal = false
    // A closed decision, or a finding too weak to carry a goal, has no valid
    // proof transition and is not a required proof obligation.
    if (isClosedDisposition(finding)) continue
    if (finding.severity < GOAL_PROOF_SEVERITY) continue
    const conclusion = goalConclusionForFinding(finding)
    findingGoals.push(
      conclusion ?? {
        id: `goal-${finding.id}`,
        objective: `prove: ${finding.title}`,
        state: "open",
      },
    )
  }

  const findingGoalsProven = findingGoals.filter((goal) => goal.state === "proven").length
  const assessmentProven = allTerminal && findingGoalsProven === findingGoals.length
  const assessmentGoal: GoalRecord = {
    id: assessment?.id ?? "goal-assessment",
    objective: assessment?.objective ?? "substantiate assessment",
    state: assessmentProven ? "proven" : "open",
    ...(assessmentProven
      ? { provenBy: findingGoals.flatMap((goal) => goal.provenBy ?? []) }
      : {}),
  }

  return {
    goals: [assessmentGoal, ...findingGoals],
    assessmentGoal,
    findingGoalsCreated: findingGoals.length,
    findingGoalsProven,
    goalsCreated: 1 + findingGoals.length,
    goalsProven: findingGoalsProven + (assessmentProven ? 1 : 0),
  }
}
