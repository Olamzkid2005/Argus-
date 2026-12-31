import type { EngagementStatus, PhaseStatus } from "./types"
import type { NormalizedFinding } from "../shared/types"
import { GOAL_PROOF_SEVERITY } from "./goal-conclusion"
import { degradationString, isCriticalDegradation, type DegradationEntry } from "./degradation-ledger"

/**
 * Completion gate — Phase 12 / DEF-019.
 *
 * A `COMPLETED` engagement used to be possible with 63/63 PENDING findings,
 * zero evidence packages and an unproven goal. The process reached the end of
 * the phase list, so the run called itself complete. This gate ties the final
 * status to what the run actually established:
 *
 * - `FAILED` — an execution or persistence error means no valid result exists.
 * - `INTERRUPTED` — the operator stopped the run before it finished.
 * - `PARTIAL` — at least one phase did not reach a terminal state.
 * - `DEGRADED` — analysis-critical degradation was recorded (LLM fallback or
 *   failed verification stage).
 * - `COMPLETED_WITH_GAPS` — every phase finished, but explicit limitations
 *   remain (unverified candidates, inconclusive verification, unproven goal,
 *   degraded steps).
 * - `COMPLETED` — every phase finished and no limitation remains.
 */

const TERMINAL_FINDING_STATUSES = new Set([
  "CONFIRMED",
  "REJECTED",
  "FINALIZED",
  "DISMISSED",
])

/** Degradation kinds that mean a critical analysis dependency failed. */
const CRITICAL_DEGRADATION = /^(llm|verification_degraded|analysis)\b/i

const CLOSED_FINDING_STATUSES = new Set(["REJECTED", "DISMISSED"])
const VERIFIED_FINDING_STATUSES = new Set(["CONFIRMED", "VERIFIED", "FINALIZED"])

export interface RunOutcomeInput {
  executionError?: boolean
  /** The effective scope/authorization gate refused the run. */
  authorizationDenied?: boolean
  /** A required durable write failed; no completion claim is valid. */
  persistenceError?: boolean
  stopped?: boolean
  phaseStatuses?: Array<{ name: string; status: PhaseStatus | string }>
  degradations?: string[]
  /** Structured durable degradation entries; takes precedence for gaps. */
  degradationLedger?: DegradationEntry[]
  findings?: NormalizedFinding[]
  /** Omitted when the evidence is unavailable — never read as zero. */
  verification?: { attempted: number; confirmed: number }
  /** Legacy total goal counters. Prefer the ledger contract below. */
  goalsCreated?: number
  goalsProven?: number
  /** Finding-level proof obligations from the shared goal ledger. */
  findingGoalsCreated?: number
  findingGoalsProven?: number
  /** State of the assessment-level goal in the shared goal ledger. */
  assessmentGoal?: "open" | "proven"
}

export interface RunOutcome {
  status: EngagementStatus
  gaps: string[]
  reasons: string[]
}

export function decideRunOutcome(input: RunOutcomeInput): RunOutcome {
  const gaps: string[] = []
  const reasons: string[] = []
  const phases = input.phaseStatuses ?? []
  const degradationLedger = input.degradationLedger ?? []
  const degradations = degradationLedger.length > 0
    ? degradationLedger.map(degradationString)
    : (input.degradations ?? [])
  const findings = input.findings ?? []

  if (input.authorizationDenied) {
    return { status: "FAILED", gaps, reasons: ["authorization denied"] }
  }
  if (input.executionError) {
    return { status: "FAILED", gaps, reasons: ["execution error"] }
  }
  if (input.persistenceError) {
    return { status: "FAILED", gaps, reasons: ["persistence failed"] }
  }
  if (input.stopped) {
    return { status: "INTERRUPTED", gaps, reasons: ["interrupted"] }
  }

  const incomplete = phases.filter(
    (p) => p.status !== "COMPLETED" && p.status !== "PARTIAL",
  )
  if (incomplete.length > 0) {
    return {
      status: "PARTIAL",
      gaps: [
        `phase(s) not complete: ${incomplete.map((p) => `${p.name}=${p.status}`).join(", ")}`,
      ],
      reasons: ["phase incomplete"],
    }
  }

  const partial = phases.filter((p) => p.status === "PARTIAL")
  if (partial.length > 0) {
    gaps.push(`partial phase(s): ${partial.map((p) => p.name).join(", ")}`)
  }

  const pending = findings.filter(
    (f) => !TERMINAL_FINDING_STATUSES.has(String(f.status ?? "PENDING")),
  )
  if (pending.length > 0) {
    const statuses = Array.from(new Set(pending.map((f) => String(f.status ?? "PENDING"))))
    gaps.push(
      `unverified candidates: ${pending.length} finding(s) remain ${statuses.join("/")}`,
    )
  }

  // Missing evidence is a limitation, not a zero. A resumed run must not read
  // "no counters restored" as "nothing was left unproven".
  if (findings.length > 0 && input.verification === undefined) {
    gaps.push(`verification evidence unavailable for ${findings.length} finding(s)`)
  } else {
    const attempted = input.verification?.attempted ?? 0
    const confirmed = input.verification?.confirmed ?? 0
    // A confirmed finding without proof makes the verification inconclusive.
    // Verified-and-rejected-only results are a valid outcome, not a gap.
    const claimsConfirmed = findings.some((f) =>
      VERIFIED_FINDING_STATUSES.has(String(f.status ?? "").toUpperCase()),
    )
    if (attempted > 0 && confirmed === 0 && claimsConfirmed) {
      gaps.push(`verification inconclusive: 0 of ${attempted} attempt(s) confirmed`)
    } else {
      const active = findings.filter(
        (f) => !CLOSED_FINDING_STATUSES.has(String(f.status ?? "PENDING").toUpperCase()),
      )
      if (active.length > 0 && attempted === 0) {
        gaps.push(`verification not attempted: 0 of ${findings.length} finding(s) tested`)
      }
    }
  }

  const hasLedgerContract =
    input.assessmentGoal !== undefined ||
    input.findingGoalsCreated !== undefined ||
    input.findingGoalsProven !== undefined
  if (hasLedgerContract) {
    const created = input.findingGoalsCreated ?? 0
    const proven = input.findingGoalsProven ?? 0
    const eligible = findings.filter(
      (f) =>
        !CLOSED_FINDING_STATUSES.has(String(f.status ?? "PENDING").toUpperCase()) &&
        f.severity >= GOAL_PROOF_SEVERITY,
    )
    if (eligible.length > 0 && created === 0) {
      gaps.push(`goal ledger incomplete: 0 goal(s) recorded for ${findings.length} finding(s)`)
    } else if (proven < created) {
      gaps.push(`goal unproven: ${created - proven} of ${created} goal(s) not proven`)
    }
    if (input.assessmentGoal === "open") {
      gaps.push("assessment goal still open")
    }
  } else if (findings.length > 0) {
    const created = input.goalsCreated
    const proven = input.goalsProven
    // With no findings there is nothing to prove; an empty scan is not a gap.
    if (created === undefined || proven === undefined) {
      gaps.push(`goal evidence unavailable for ${findings.length} finding(s)`)
    } else if (created === 0) {
      gaps.push(`goal ledger incomplete: 0 goal(s) recorded for ${findings.length} finding(s)`)
    } else if (proven < created) {
      gaps.push(`goal unproven: ${created - proven} of ${created} goal(s) not proven`)
    }
  }

  if (degradations.length > 0) {
    gaps.push(`degraded steps: ${degradations.length}`)
    // Keep the exact omission reason visible in the run outcome, not only in
    // the audit log: a planner-dropped phase must say what coverage was lost.
    for (const degradation of degradations) {
      gaps.push(`degradation: ${degradation}`)
    }
  }

  const criticalFromLedger = degradationLedger.some(isCriticalDegradation)
  const criticalFromStrings = degradations.some((d) => CRITICAL_DEGRADATION.test(d))
  if (criticalFromLedger || criticalFromStrings) {
    return { status: "DEGRADED", gaps, reasons: ["critical analysis degraded"] }
  }
  if (gaps.length > 0) {
    return {
      status: "COMPLETED_WITH_GAPS",
      gaps,
      reasons: ["explicit limitations recorded"],
    }
  }
  return { status: "COMPLETED", gaps: [], reasons: [] }
}
