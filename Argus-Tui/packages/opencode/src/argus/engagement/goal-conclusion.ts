import type { NormalizedFinding } from "../shared/types"
import { findingHasProof } from "./confidence"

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
  // them would contradict that decision.
  if (finding.status === "REJECTED" || finding.status === "DISMISSED") return null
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
 * for their subtype inflated the "verified" ratio. `confirmed` counts only
 * proof-backed outcomes, for the same reason as above.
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
    if (findingHasProof(finding)) confirmed++
  }
  return { attempted, confirmed }
}
