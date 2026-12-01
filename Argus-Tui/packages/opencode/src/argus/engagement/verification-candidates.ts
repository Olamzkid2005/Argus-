import type { NormalizedFinding } from "../shared/types"
import { isClosedDisposition } from "./confidence"

/**
 * Which findings a verification pass may spend the budget on.
 *
 * Kept as a predicate because two call sites select candidates independently —
 * the browser verifiers and the MCP HTTP probe — and they had already started to
 * drift. A finding is a candidate only when it is still open (not REJECTED or
 * DISMISSED), severe enough, of a subtype this verifier handles, and not already
 * verified.
 *
 * The closed-disposition rule is the same one finalisation, goal conclusion and
 * accounting use: a decision against a finding closes it, and re-verifying it
 * spends real time and money to reopen a question that has been answered.
 */
export interface CandidateOptions {
  /** Lowest severity worth verifying (HIGH = 3). */
  threshold: number
  /** Subtypes this verifier can handle; undefined means any subtype. */
  subtypes?: ReadonlySet<string>
  /** When true, only findings whose subtype works without credentials. */
  requiresAuth?: boolean
  /** Subtypes that can be checked without credentials. */
  noAuthSubtypes?: ReadonlySet<string>
}

export function isVerificationCandidate(
  finding: NormalizedFinding,
  options: CandidateOptions,
): boolean {
  if (isClosedDisposition(finding)) return false
  if (finding.verificationResult) return false
  if (finding.severity < options.threshold) return false
  if (options.subtypes) {
    if (!finding.subtype || !options.subtypes.has(finding.subtype)) return false
  }
  if (options.requiresAuth === false) {
    if (!options.noAuthSubtypes) return false
    if (!finding.subtype || !options.noAuthSubtypes.has(finding.subtype)) return false
  }
  return true
}

export function selectVerificationCandidates(
  findings: NormalizedFinding[],
  options: CandidateOptions,
): NormalizedFinding[] {
  return findings.filter((finding) => isVerificationCandidate(finding, options))
}
