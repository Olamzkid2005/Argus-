import type { EngagementStatus, PhaseStatus } from "./types"
import type { NormalizedFinding } from "../shared/types"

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

export interface RunOutcomeInput {
  executionError?: boolean
  stopped?: boolean
  phaseStatuses?: Array<{ name: string; status: PhaseStatus | string }>
  degradations?: string[]
  findings?: NormalizedFinding[]
  verification?: { attempted: number; confirmed: number }
  goalsCreated?: number
  goalsProven?: number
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
  const degradations = input.degradations ?? []
  const findings = input.findings ?? []

  if (input.executionError) {
    return { status: "FAILED", gaps, reasons: ["execution error"] }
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

  const attempted = input.verification?.attempted ?? 0
  const confirmed = input.verification?.confirmed ?? 0
  if (attempted > 0 && confirmed === 0) {
    gaps.push(`verification inconclusive: 0 of ${attempted} attempt(s) confirmed`)
  }

  const created = input.goalsCreated ?? 0
  const proven = input.goalsProven ?? 0
  // With no findings there is nothing to prove; an empty scan is not a gap.
  if (findings.length > 0 && created > 0 && proven === 0) {
    gaps.push(`goal unproven: 0 of ${created} goal(s) proven`)
  }

  if (degradations.length > 0) {
    gaps.push(`degraded steps: ${degradations.length}`)
  }

  if (degradations.some((d) => CRITICAL_DEGRADATION.test(d))) {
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
