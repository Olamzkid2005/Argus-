import { Confidence } from "../shared/types"
import type { EvidencePackage, NormalizedFinding } from "../shared/types"
import { proofSupportsVerifiedClaim } from "../browser/proof"

/**
 * Evidence packages attached to a finding.
 *
 * Workers also put free-form evidence objects on the same `evidence` field
 * (an HTTP response block, or Blitz execution ids/tools). Only an array holds
 * evidence packages; treating a plain object as a list used to crash
 * `findingHasProof` with "(finding.evidence ?? []).reduce is not a function"
 * and fail the whole assessment during wrap-up.
 */
export function evidencePackages(
  finding: Pick<NormalizedFinding, "evidence">,
): EvidencePackage[] {
  return Array.isArray(finding.evidence) ? finding.evidence : []
}

/**
 * Whether this finding holds proof strong enough for a verified/confirmed
 * claim: an explicit `reproduced` verification plus a real artifact or control.
 *
 * This is the only thing that can raise confidence above HIGH. Metadata
 * (owasp/cwe/status code) stops at HIGH, a bare `passed: true` is only
 * `suspected`, and a failed/inconclusive/unsupported verification can never be
 * promoted — which is what makes repeated promotion calls harmless.
 */
export function findingHasProof(finding: NormalizedFinding): boolean {
  const artifacts = evidencePackages(finding).reduce(
    (count, pkg) => count + (Array.isArray(pkg?.artifacts) ? pkg.artifacts.length : 0),
    0,
  )
  return proofSupportsVerifiedClaim(finding.verificationResult, {
    evidenceArtifacts: artifacts,
  })
}

const PROMOTION_RULES: Array<{ from: Confidence; to: Confidence; condition: (finding: NormalizedFinding) => boolean }> = [
  {
    from: Confidence.INFORMATIONAL,
    to: Confidence.LOW,
    condition: () => true,
  },
  {
    from: Confidence.LOW,
    to: Confidence.MEDIUM,
    condition: (f) => !!f.tool && f.severity >= 2,
  },
  {
    from: Confidence.MEDIUM,
    to: Confidence.HIGH,
    condition: (f) =>
      (f.owasp !== undefined || f.cwe !== undefined) ||
      // 2xx on an auth check endpoint is a strong signal
      (f.statusCode !== undefined && f.statusCode >= 200 && f.statusCode < 300),
  },
  {
    // VERIFIED is a proof claim: it needs a reproduced verification with real
    // evidence or a control comparison. Evidence packages alone are not proof
    // (an empty or error-only package used to be enough), and neither is a
    // verifier's bare pass.
    from: Confidence.HIGH,
    to: Confidence.VERIFIED,
    condition: (f) => findingHasProof(f),
  },
  {
    // CONFIRMED needs the same proof, reached from VERIFIED. A failed,
    // inconclusive or unsupported verification never satisfies it, so the
    // caller's cascading promote() loop stops at HIGH.
    from: Confidence.VERIFIED,
    to: Confidence.CONFIRMED,
    condition: (f) => findingHasProof(f),
  },
]

/**
 * Whether a finding's disposition is closed: the decision has been made against
 * it and later evidence cannot reopen it.
 *
 * REJECTED and DISMISSED both mean "do not act on this". They are kept in one
 * predicate because the three places that consume it — finalisation, goal
 * conclusion and verification accounting — must never disagree about whether a
 * closed finding counts as a success.
 */
export function isClosedDisposition(finding: Pick<NormalizedFinding, "status">): boolean {
  return finding.status === "REJECTED" || finding.status === "DISMISSED"
}

export class ConfidenceEngine {
  promote(finding: NormalizedFinding): Confidence {
    // A closed finding keeps the confidence it was closed with. Promoting it on
    // historical proof would leave its disposition and its confidence
    // contradicting each other, and the report reads both.
    if (isClosedDisposition(finding)) return finding.confidence
    // Only promote one tier per call — prevents cascade from e.g.
    // INFORMATIONAL to VERIFIED in a single pass based on metadata alone.
    // The executor or workflow runner should call promote() again after
    // independent re-verification (e.g. browser confirmation) to advance
    // further tiers.
    for (const rule of PROMOTION_RULES) {
      if (finding.confidence === rule.from && rule.condition(finding)) {
        return rule.to
      }
    }

    return finding.confidence
  }

  shouldFinalize(finding: NormalizedFinding): boolean {
    if (isClosedDisposition(finding)) return false
    return finding.status === "CONFIRMED" || finding.confidence >= Confidence.VERIFIED
  }
}
