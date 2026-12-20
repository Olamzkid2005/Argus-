import type { NormalizedFinding } from "../shared/types"
import { findingIdentity } from "../engagement/finding-identity"
import { evidencePackages } from "./confidence"

/**
 * Reconcile what a run reported in memory against what the database holds.
 *
 * The audit bundle used to set `reconciled: persisted.length`, which states a
 * relationship it never computed: a bundle could claim the two sides agreed
 * while the run reported findings that were never written, or the store held
 * findings the run never mentioned. External reviewers read this bundle to
 * check the claim "Argus did what it says", so it has to be measured.
 *
 * Identity is the canonical `findingIdentity` (what was found, where, by which
 * tool) — not the id, which is regenerated per phase for the same issue.
 *
 * Depth matters as much as presence: two findings that agree on counts can
 * still disagree on what the evidence actually is, on the disposition, or on
 * the verification that produced them. Those are compared by content.
 */
export interface ReconciliationMismatch {
  identity: string
  reported: string | null
  persisted: string | null
  detail: string
}

export interface Reconciliation {
  reported: number
  persisted: number
  /** Identities present on both sides. */
  matched: number
  /** Reported by the run, absent from the database. */
  missingFromDatabase: ReconciliationMismatch[]
  /** Stored but never reported by this run. */
  unexpectedInDatabase: ReconciliationMismatch[]
  /** Present on both sides with a different confidence. */
  confidenceMismatches: ReconciliationMismatch[]
  /** Present on both sides with a different severity. */
  severityMismatches: ReconciliationMismatch[]
  /** Evidence differs in package identity, package hash or artifact content. */
  evidenceMismatches: ReconciliationMismatch[]
  /** The finding's disposition (PENDING/CONFIRMED/REJECTED/...) differs. */
  statusMismatches: ReconciliationMismatch[]
  /** The verification's authoritative outcome differs. */
  proofStatusMismatches: ReconciliationMismatch[]
  /** A different verifier, or a different verification time. */
  verifierMismatches: ReconciliationMismatch[]
  /** True only when every reported finding is stored with the same outcome. */
  consistent: boolean
}

function describe(finding: NormalizedFinding): string {
  return `severity=${finding.severity} confidence=${finding.confidence} status=${finding.status}`
}

/**
 * A stable description of a finding's evidence: package identity, package hash
 * and every artifact's path and hash.
 *
 * Comparing package *counts* called two completely different evidence sets a
 * match — the same false agreement the old `reconciled: persisted.length` made,
 * one level down. Evidence can only be checked if its content is.
 */
export function evidenceSignature(finding: NormalizedFinding): string[] {
  return evidencePackages(finding)
    .map((pkg) => {
      const artifacts = (Array.isArray(pkg?.artifacts) ? pkg.artifacts : [])
        .map((artifact) => `${artifact.path}#${artifact.hash ?? ""}`)
        .sort()
        .join(",")
      return `${pkg.packageId}:${pkg.packageHash ?? ""}:[${artifacts}]`
    })
    .sort()
}

function sameList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index])
}

export function reconcileFindings(
  reported: NormalizedFinding[],
  persisted: NormalizedFinding[],
): Reconciliation {
  const reportedByIdentity = new Map<string, NormalizedFinding>()
  for (const finding of reported) {
    // Keep the strongest representative when the run accumulated duplicates.
    const key = findingIdentity(finding)
    const existing = reportedByIdentity.get(key)
    if (!existing || finding.severity > existing.severity) {
      reportedByIdentity.set(key, finding)
    }
  }
  const persistedByIdentity = new Map<string, NormalizedFinding>()
  for (const finding of persisted) {
    persistedByIdentity.set(findingIdentity(finding), finding)
  }

  const missingFromDatabase: ReconciliationMismatch[] = []
  const confidenceMismatches: ReconciliationMismatch[] = []
  const severityMismatches: ReconciliationMismatch[] = []
  const evidenceMismatches: ReconciliationMismatch[] = []
  const statusMismatches: ReconciliationMismatch[] = []
  const proofStatusMismatches: ReconciliationMismatch[] = []
  const verifierMismatches: ReconciliationMismatch[] = []
  let matched = 0

  for (const [identity, inMemory] of reportedByIdentity) {
    const stored = persistedByIdentity.get(identity)
    if (!stored) {
      missingFromDatabase.push({
        identity,
        reported: describe(inMemory),
        persisted: null,
        detail: "reported but not persisted",
      })
      continue
    }
    matched++
    if (stored.confidence !== inMemory.confidence) {
      confidenceMismatches.push({
        identity,
        reported: String(inMemory.confidence),
        persisted: String(stored.confidence),
        detail: "confidence differs between the run and the store",
      })
    }
    if (stored.severity !== inMemory.severity) {
      severityMismatches.push({
        identity,
        reported: String(inMemory.severity),
        persisted: String(stored.severity),
        detail: "severity differs between the run and the store",
      })
    }

    const reportedEvidence = evidenceSignature(inMemory)
    const persistedEvidence = evidenceSignature(stored)
    if (!sameList(reportedEvidence, persistedEvidence)) {
      evidenceMismatches.push({
        identity,
        reported: `${reportedEvidence.length} package(s)`,
        persisted: `${persistedEvidence.length} package(s)`,
        detail:
          reportedEvidence.length === persistedEvidence.length
            ? "same package count, different package or artifact identities"
            : "evidence packages differ between the run and the store",
      })
    }

    if (stored.status !== inMemory.status) {
      statusMismatches.push({
        identity,
        reported: inMemory.status,
        persisted: stored.status,
        detail: "disposition differs between the run and the store",
      })
    }

    const reportedProof = inMemory.verificationResult?.proofStatus ?? "none"
    const persistedProof = stored.verificationResult?.proofStatus ?? "none"
    if (reportedProof !== persistedProof) {
      proofStatusMismatches.push({
        identity,
        reported: reportedProof,
        persisted: persistedProof,
        detail: "proof status differs between the run and the store",
      })
    }

    const reportedVerifier = inMemory.verificationResult
    const persistedVerifier = stored.verificationResult
    if (reportedVerifier || persistedVerifier) {
      const reportedBy = `${reportedVerifier?.verifier ?? "none"}@${reportedVerifier?.verifiedAt ?? "none"}`
      const persistedBy = `${persistedVerifier?.verifier ?? "none"}@${persistedVerifier?.verifiedAt ?? "none"}`
      if (reportedBy !== persistedBy) {
        verifierMismatches.push({
          identity,
          reported: reportedBy,
          persisted: persistedBy,
          detail: "verifier identity or verification time differs",
        })
      }
    }
  }

  const unexpectedInDatabase: ReconciliationMismatch[] = []
  for (const [identity, stored] of persistedByIdentity) {
    if (reportedByIdentity.has(identity)) continue
    unexpectedInDatabase.push({
      identity,
      reported: null,
      persisted: describe(stored),
      detail: "stored but never reported by this run",
    })
  }

  const consistent =
    missingFromDatabase.length === 0 &&
    unexpectedInDatabase.length === 0 &&
    confidenceMismatches.length === 0 &&
    severityMismatches.length === 0 &&
    evidenceMismatches.length === 0 &&
    statusMismatches.length === 0 &&
    proofStatusMismatches.length === 0 &&
    verifierMismatches.length === 0

  return {
    reported: reportedByIdentity.size,
    persisted: persistedByIdentity.size,
    matched,
    missingFromDatabase,
    unexpectedInDatabase,
    confidenceMismatches,
    severityMismatches,
    evidenceMismatches,
    statusMismatches,
    proofStatusMismatches,
    verifierMismatches,
    consistent,
  }
}
