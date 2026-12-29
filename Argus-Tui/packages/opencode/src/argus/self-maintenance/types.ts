/**
 * Non-disruptive self-maintenance — shared types.
 *
 * A detected Argus-side defect becomes a FailureEvent, is classified, and
 * (when confirmed/substantiated as an Argus code defect) is dispatched to an
 * isolated fixer that runs outside the active TUI/engagement lifecycle.
 *
 * Everything in this feature is best-effort: none of these structures may
 * throw into the caller's execution path.
 */

/** Repair lifecycle, mirroring the durable record persisted in argus.db. */
export type RepairStatus =
  | "DETECTED"
  | "CLASSIFIED"
  | "DISPATCHED"
  | "INVESTIGATING"
  | "REPRODUCING"
  | "REPAIRING"
  | "VERIFYING"
  | "VERIFIED"
  | "UNCONFIRMED"
  | "ESCALATED"
  | "REJECTED"
  | "FAILED"
  | "CANCELLED"
  | "AWAITING_INTEGRATION"

export const TERMINAL_REPAIR_STATUSES: readonly RepairStatus[] = [
  "VERIFIED",
  "UNCONFIRMED",
  "ESCALATED",
  "REJECTED",
  "FAILED",
  "CANCELLED",
  "AWAITING_INTEGRATION",
]

export function isTerminalRepairStatus(status: RepairStatus): boolean {
  return TERMINAL_REPAIR_STATUSES.includes(status)
}

/**
 * Failure classification. Only `internal_defect` enters the autonomous repair
 * workflow; every other category is excluded and deliberately does not spawn a
 * fixer.
 */
export type FailureCategory =
  | "internal_defect"
  | "external_target"
  | "network"
  | "config"
  | "permission"
  | "environment"
  | "policy_denial"
  | "third_party"
  | "transient"
  | "unknown"

export type RiskClass = "low" | "high"

/** A sanitized, self-contained description of one runtime failure. */
export interface FailureEvent {
  failureId: string
  timestamp: number
  component: string
  errorType: string
  /** Redacted error message. */
  message: string
  /** Redacted, truncated stack trace. */
  stack: string
  engagementId?: string
  runId?: string
  tool?: string
  worker?: string
  agent?: string
  phase?: string
  operation?: string
  sourceLocation?: string
  evidence?: Record<string, unknown>
  classification: FailureClassification
}

export interface FailureClassification {
  category: FailureCategory
  isArgusDefect: boolean
  reason: string
}

/** Raw input handed to the detector. `error` may be anything thrown. */
export interface RawFailure {
  component: string
  error: unknown
  operation?: string
  tool?: string
  agent?: string
  worker?: string
  engagementId?: string
  runId?: string
  phase?: string
  evidence?: Record<string, unknown>
  timestamp?: number
  /** Optional caller-supplied failure id (agent failure-report contract). */
  failureId?: string
  /** Agent failure-report contract fields (programme Part 4.2). */
  sessionId?: string
  parentTaskId?: string
  childTaskId?: string
  failureCategory?: FailureCategory
  input?: unknown
  output?: unknown
  reproductionSteps?: string
  expected?: string
  actual?: string
  logs?: string
  sourceLocation?: string
  blocking?: boolean
}

/** The complete, redacted agent-facing failure report (programme Part 4.2). */
export interface AgentFailureReport {
  failureId: string
  engagementId?: string
  sessionId?: string
  parentTaskId?: string
  childTaskId?: string
  agent?: string
  tool?: string
  component: string
  operation?: string
  failureCategory?: FailureCategory
  classification: FailureClassification
  errorType: string
  errorMessage: string
  timestamp: number
  input?: unknown
  output?: unknown
  reproductionSteps?: string
  expected?: string
  actual?: string
  logs?: string
  sourceLocation?: string
  blocking: boolean
}

export interface RepairVerification {
  reproduced: boolean
  reproduction?: {
    command: string
    failedBefore: boolean
    passedAfter: boolean
  }
  checks: Array<{
    name: string
    command: string
    exitCode: number
    passed: boolean
  }>
  rejectedReason?: string
  verdict?: "VERIFIED" | "VERIFIED_WITH_LIMITATIONS" | "REJECTED" | "INSUFFICIENT_EVIDENCE"
  reasons?: string[]
  candidateCommit?: string
  checkedCommit?: string
}

/** The durable repair record. Persisted in the root argus.db. */
export interface RepairRecord {
  id: string
  failureId: string
  fingerprint: string
  engagementId?: string
  runId?: string
  component?: string
  errorType?: string
  status: RepairStatus
  fixerIdentity?: string
  sourceRepo?: string
  baseSha?: string
  repairBranch?: string
  worktreePath?: string
  rootCause?: string
  riskClass?: RiskClass
  changedFiles: string[]
  regressionTests: string[]
  verification?: RepairVerification
  commitSha?: string
  escalationStatus?: "none" | "pending" | "submitted" | "accepted" | "rejected"
  escalation?: EscalationFinding
  coordinatorDecision?: string
  finalOutcome?: string
  occurrences: number
  attempts: number
  /** Owning process identity, used to recover only truly dead repairs. */
  ownerPid?: number
  ownerHost?: string
  lastError?: string
  createdAt: number
  updatedAt: number
  dispatchedAt?: number
  completedAt?: number
}

export interface RepairEvent {
  id: string
  repairId: string
  kind: string
  detail: string
  metadata?: Record<string, unknown>
  createdAt: number
}

/**
 * Structured escalation finding submitted to the Authority Coordinator when a
 * correction is high-risk or cannot be safely established.
 */
export interface EscalationFinding {
  findingId: string
  failureId: string
  rootCause: string
  affectedComponent: string
  impact: string
  severity: "low" | "medium" | "high" | "critical"
  diagnosticEvidence: Record<string, unknown>
  proposedCorrection: string
  riskClassification: RiskClass
  filesOrInterfaces: string[]
  reasonForEscalation: string
  reproductionEvidence: string
  recommendedNextAction: string
}

/** What the fixer returns to the coordinator. */
export type FixerOutcome =
  | "verified"
  | "awaiting_integration"
  | "escalated"
  | "unconfirmed"
  | "rejected"
  | "failed"
  | "cancelled"

export interface FixerResult {
  outcome: FixerOutcome
  /** Per-dispatch nonce echoed by the worker so a forged result file is rejected. */
  attemptToken?: string
  rootCause?: string
  riskClass?: RiskClass
  riskReasons?: string[]
  changedFiles?: string[]
  regressionTests?: string[]
  verification?: RepairVerification
  commitSha?: string
  repairBranch?: string
  worktreePath?: string
  baseSha?: string
  sourceRepo?: string
  escalation?: EscalationFinding
  error?: string
}

/** Progress emitted by the fixer while it works (best-effort). */
export interface FixerProgress {
  status: RepairStatus
  detail?: string
}

/**
 * A code-correction strategy supplied to the fixer. The engine enforces
 * investigation, reproduction, risk classification, worktree isolation,
 * verification and commit; the strategy only proposes the correction.
 */
export interface RepairStrategy {
  name: string
  propose(input: RepairStrategyInput): Promise<RepairProposal> | RepairProposal
}

export interface RepairStrategyInput {
  failure: FailureEvent
  rootCause: string
  sourceRepo: string
  baseSha: string
  worktreePath: string
  /** Absolute paths of the candidate source files identified from the stack. */
  candidateFiles: string[]
}

export type RepairProposal =
  | {
      kind: "patch"
      /** Files (relative to the worktree) to write as the correction. */
      files: Record<string, string>
      /** Regression test file (relative to the worktree) reproducing the defect. */
      regressionTest: { path: string; content: string }
      /** Command that runs the regression test (must fail before, pass after). */
      testCommand: string[]
      /** Additional existing suites/checks that must keep passing. */
      existingChecks?: Array<{ name: string; command: string[] }>
      rootCause?: string
    }
  | { kind: "unconfirmed"; reason: string }
  | { kind: "escalate"; reason: string; impact?: string; proposedCorrection?: string; severity?: EscalationFinding["severity"] }
