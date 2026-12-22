/**
 * Authority Coordinator integration.
 *
 * There is no `AuthorityCoordinator` class in the repository: "Authority
 * Coordinator" is the governance/decision role implemented by (a) the
 * `authority-coordinator` agent persona the operator runs, and (b) the existing
 * persisted governance records — the per-engagement `audit_log` (where
 * `engagement_policy.record_policy_decision` writes refusals) and the durable
 * root records. This module submits a structured escalation finding through
 * exactly those existing mechanisms; it never creates a competing coordinator
 * and never decides on its own.
 */

import type { RepairPersistence } from "./persistence"
import { redactSecrets, redactValue } from "./redaction"
import type { EscalationFinding } from "./types"

export interface AuthoritySubmission {
  submitted: boolean
  channel: "audit_log" | "repair_record"
  submittedAt: number
  reason?: string
}

export const ESCALATION_AUDIT_EVENT = "SELF_REPAIR_ESCALATED"

/**
 * Submit a structured escalation finding. Always leaves the finding available
 * for review even when the engagement audit log cannot be written (the repair
 * record already carries it).
 */
export function submitEscalation(
  persistence: RepairPersistence,
  finding: EscalationFinding,
  engagementId?: string,
): AuthoritySubmission {
  const submittedAt = Date.now()
  if (!engagementId || !persistence.appendAuditLog) {
    return {
      submitted: true,
      channel: "repair_record",
      submittedAt,
      reason: engagementId ? "audit log channel unavailable" : "no engagement scope; finding kept on the repair record",
    }
  }
  // Detect silent containment inside SafeRepairPersistence as well as throws.
  const failuresBefore = typeof (persistence as unknown as { failures?: unknown }).failures === "number"
    ? (persistence as unknown as { failures: number }).failures
    : 0
  try {
    persistence.appendAuditLog(
      engagementId,
      ESCALATION_AUDIT_EVENT,
      redactSecrets(`Self-repair escalation ${finding.findingId}: ${finding.rootCause}`, 500),
      {
        finding: redactValue(finding),
        riskClassification: finding.riskClassification,
        coordinatorDecision: "pending",
      },
    )
    const failuresAfter = typeof (persistence as unknown as { failures?: unknown }).failures === "number"
      ? (persistence as unknown as { failures: number }).failures
      : 0
    if (failuresAfter > failuresBefore) {
      return { submitted: true, channel: "repair_record", submittedAt, reason: "audit log write failed; finding kept on the repair record" }
    }
    return { submitted: true, channel: "audit_log", submittedAt }
  } catch (error) {
    return {
      submitted: true,
      channel: "repair_record",
      submittedAt,
      reason: redactSecrets(error instanceof Error ? error.message : String(error), 200),
    }
  }
}

/** Read escalation findings persisted for an engagement (for the coordinator role). */
export function listEscalations(persistence: RepairPersistence, engagementId?: string): EscalationFinding[] {
  const records = persistence.listRecords({ engagementId, limit: 200 })
  return records
    .filter((record) => record.status === "ESCALATED" && record.escalation)
    .map((record) => record.escalation as EscalationFinding)
}
