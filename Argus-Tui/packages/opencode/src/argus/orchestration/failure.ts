/**
 * Failure classification and bounded recovery decisions.
 *
 * Recovery depends on what failed, never on a single boolean. A policy or
 * scope rejection is final; an approval requirement parks the task; an
 * uncertain side effect is reconciled before any retry; a transient failure
 * is retried a bounded number of times and then recorded as failed.
 */

import type { FailureClass } from "./types"

export interface FailureInput {
  message?: string
  code?: string
  kind?: string
  /** True when the operation may have changed target or external state. */
  sideEffecting?: boolean
}

const PATTERNS: Array<{ cls: FailureClass; test: RegExp }> = [
  { cls: "approval_required", test: /approval required|requires approval|awaiting approval|confirmation required|needs approval/i },
  { cls: "policy_rejection", test: /policy (rejection|denied|violation)|denied by policy|not permitted by policy|action forbidden|blocked by policy/i },
  { cls: "scope_rejection", test: /out of scope|scope (rejection|violation)|not in allowed|blocked_target|not_in_allowed_targets|not authorized target/i },
  { cls: "verification_failure", test: /verification (failed|failure|unsupported|inconclusive)|proof (rejected|invalid|stale)|not verified/i },
  { cls: "invalid_input", test: /invalid (input|argument|parameter|payload)|validation error|schema (violation|error)/i },
  { cls: "timeout", test: /timeout|timed out|etimedout|deadline exceeded/i },
  { cls: "provider_failure", test: /llm provider|provider (failure|unavailable)|rate limit|429|overloaded|model call failed/i },
  { cls: "persistence_failure", test: /persistence (failed|failure)|sqlite|database (error|locked|busy)|disk (full|error)|write failed|enoent|eacces/i },
  { cls: "worker_crash", test: /worker (crash|crashed|exited|terminated|died)|mcp (connection )?(closed|interrupted)|broken pipe|transport closed/i },
  { cls: "permanent_tool", test: /tool (not found|not installed|unsupported|unavailable)|command not found|binary .* not found|usage error/i },
  { cls: "unknown_outcome", test: /unknown (outcome|state)|outcome uncertain|connection lost after|ambiguous side effect/i },
  { cls: "transient_infrastructure", test: /econnrefused|econnreset|eai_again|temporarily unavailable|temporary failure|502|503|504|network unreachable/i },
]

export function classifyFailure(input: FailureInput | string): FailureClass {
  const text = typeof input === "string" ? input : `${input.kind ?? ""} ${input.code ?? ""} ${input.message ?? ""}`
  for (const { cls, test } of PATTERNS) {
    if (test.test(text)) return cls
  }
  if (typeof input !== "string" && input.sideEffecting) return "unknown_outcome"
  return "transient_infrastructure"
}

export type RecoveryDecision =
  | "retry"
  | "reconcile"
  | "block"
  | "fail"
  | "skip"
  | "escalate"

export interface RecoveryOptions {
  /** Attempts already made for this task (including the failed one). */
  attemptCount: number
  /** Hard upper bound on execution attempts. */
  maxAttempts?: number
  sideEffecting?: boolean
  /** A previous reconciliation confirmed the uncertain side effect's outcome. */
  reconciled?: boolean
  /** An operator or policy authority has granted the required approval. */
  approvalGranted?: boolean
}

export interface RecoveryResult {
  decision: RecoveryDecision
  retry: boolean
  requiresHuman: boolean
  requiresReconciliation: boolean
  exhausted: boolean
  reason: string
}

export function decideRecovery(
  failureClass: FailureClass,
  options: RecoveryOptions,
): RecoveryResult {
  const maxAttempts = Math.max(1, options.maxAttempts ?? 3)
  const attempts = Math.max(0, options.attemptCount)
  const base = {
    retry: false,
    requiresHuman: false,
    requiresReconciliation: false,
    exhausted: false,
  }

  switch (failureClass) {
    case "policy_rejection":
    case "scope_rejection":
    case "invalid_input":
    case "permanent_tool":
      return { ...base, decision: "fail", reason: `${failureClass} is not retryable` }
    case "verification_failure":
      // A failed verification stays a failure; it never converts to success.
      return { ...base, decision: "fail", reason: "verification did not confirm the claimed outcome" }
    case "approval_required":
      if (options.approvalGranted) {
        return { ...base, decision: "retry", retry: true, reason: "approval granted; work may run again" }
      }
      return { ...base, decision: "block", requiresHuman: true, reason: "work is blocked until approval is granted" }
    case "persistence_failure":
      return { ...base, decision: "escalate", requiresHuman: true, reason: "a durable write failed; the run cannot claim a valid outcome" }
    case "unknown_outcome":
      if (options.reconciled) {
        if (attempts >= maxAttempts) {
          return { ...base, decision: "fail", exhausted: true, reason: "recovery budget exhausted after reconciliation" }
        }
        return { ...base, decision: "retry", retry: true, reason: "outcome reconciled; a new attempt is safe" }
      }
      return { ...base, decision: "reconcile", requiresReconciliation: true, reason: "execution outcome is uncertain; reconcile before any retry" }
    case "worker_crash":
    case "transient_infrastructure":
    case "provider_failure":
    case "timeout":
      if (options.sideEffecting && !options.reconciled) {
        return { ...base, decision: "reconcile", requiresReconciliation: true, reason: "side-effecting work was interrupted; reconcile before retrying" }
      }
      if (attempts >= maxAttempts) {
        return { ...base, decision: "fail", exhausted: true, reason: `retry limit reached (${maxAttempts} attempt(s))` }
      }
      return { ...base, decision: "retry", retry: true, reason: `${failureClass} is transient (attempt ${attempts}/${maxAttempts})` }
    default:
      return { ...base, decision: "reconcile", requiresReconciliation: true, reason: "unclassified failure; reconcile before retrying" }
  }
}
