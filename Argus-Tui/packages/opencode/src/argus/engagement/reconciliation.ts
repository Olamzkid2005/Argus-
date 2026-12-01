import type { NormalizedFinding } from "../shared/types"
import { findingIdentity } from "../engagement/finding-identity"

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
  /** How many evidence packages each side holds, per matched identity. */
  evidenceMismatches: ReconciliationMismatch[]
  /** True only when every reported finding is stored with the same outcome. */
  consistent: boolean
}

function describe(finding: NormalizedFinding): string {
  return `severity=${finding.severity} confidence=${finding.confidence}`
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
    const reportedEvidence = inMemory.evidence?.length ?? 0
    const persistedEvidence = stored.evidence?.length ?? 0
    if (reportedEvidence !== persistedEvidence) {
      evidenceMismatches.push({
        identity,
        reported: `${reportedEvidence} package(s)`,
        persisted: `${persistedEvidence} package(s)`,
        detail: "evidence packages differ between the run and the store",
      })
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
    evidenceMismatches.length === 0

  return {
    reported: reportedByIdentity.size,
    persisted: persistedByIdentity.size,
    matched,
    missingFromDatabase,
    unexpectedInDatabase,
    confidenceMismatches,
    severityMismatches,
    evidenceMismatches,
    consistent,
  }
}
