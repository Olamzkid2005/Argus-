/**
 * Runtime enforcement for free-flow security investigations.
 *
 * The automatic intelligence brief reports mandatory replanning, unverified
 * findings and completion gaps. This module turns that state into a runtime
 * gate decision at the conversation boundary: natural-language claims cannot
 * override persisted proof, and an incomplete investigation cannot stop as a
 * clean completion. The coordinator remains free to choose how to investigate;
 * the gate only blocks a finish until the state is actually resolved (or emits
 * a deterministic limitation after bounded corrections).
 */

export type FreeflowGateKind = "replan" | "verification" | "completion" | "state"

export interface FreeflowGateBlock {
  action: "block"
  kind: FreeflowGateKind
  reason: string
  directive: string
  gaps: string[]
  signature: string
}

export interface FreeflowGateAllow {
  action: "allow"
}

export type FreeflowGateDecision = FreeflowGateBlock | FreeflowGateAllow

/** Bounded corrections before the runtime itself publishes the limitation. */
export const MAX_FREEFLOW_GATE_RETRIES = 2

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : value == null ? "" : String(value).trim()
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : []
}

function strings(value: unknown): string[] {
  return list(value)
    .map((item) => text(item))
    .filter(Boolean)
}

function count(value: unknown): number {
  const parsed = typeof value === "number" ? value : Number(value)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0
}

function hasKeys(value: Record<string, unknown>): boolean {
  return Object.keys(value).length > 0
}

/**
 * Detect natural-language claims that a finding is already verified/confirmed.
 * Negated or "unverified" statements are intentionally not claims.
 */
export function claimsFindingVerified(value: string): boolean {
  const content = String(value ?? "")
  if (!content.trim()) return false
  const patterns = [
    /\b(?:verified|confirmed)\s+(?:finding|vulnerability|vuln|issue|exploit|injection|sqli|xss)\b/i,
    /\b(?:finding|vulnerability|vuln|issue|exploit|injection|sqli|xss)\s+(?:is|was|has been|have been|are|were)\s+(?:verified|confirmed)\b/i,
    /\b(?:i|we)\s+(?:have\s+|successfully\s+)?(?:verified|confirmed)\b/i,
    /\b(?:all|every|the)\s+(?:findings?|vulnerabilities|issues)\s+(?:are|were|have been)?\s*(?:verified|confirmed)\b/i,
    /\b(?:confirmed|verified)\s+(?:by|with)\s+(?:reproduction|persisted proof|proof|evidence)\b/i,
    /(?:^|\n)\s*(?:[-*]\s*)?(?:confirmed|verified)\s*[:\-]/i,
  ]
  return patterns.some((pattern) => pattern.test(content))
}

function describeStrategy(selected: Record<string, unknown>, replan: Record<string, unknown>): string[] {
  const lines: string[] = []
  const name = text(selected.name) || text(selected.strategy_key) || text(replan.reason) || "selected strategy"
  lines.push(`- selected strategy: ${name}`)
  if (text(selected.strategy_key) && text(selected.strategy_key) !== name) {
    lines.push(`- strategy key: ${text(selected.strategy_key)}`)
  }
  if (text(selected.methodology)) lines.push(`- method: ${text(selected.methodology).slice(0, 400)}`)
  if (text(selected.hypothesis) || text(replan.hypothesis)) {
    lines.push(`- hypothesis: ${(text(selected.hypothesis) || text(replan.hypothesis)).slice(0, 400)}`)
  }
  const tools = strings(selected.tools).length ? strings(selected.tools) : strings(replan.tools)
  if (tools.length) lines.push(`- tools: ${tools.slice(0, 8).join(", ")}`)
  if (text(selected.expected_evidence)) {
    lines.push(`- expected evidence: ${text(selected.expected_evidence).slice(0, 300)}`)
  }
  return lines
}

function describeUnverified(verification: Record<string, unknown>): string[] {
  const lines: string[] = []
  const rows = list(verification.unverified_findings).map(record)
  for (const row of rows.slice(0, 8)) {
    const id = text(row.id) || "finding"
    const title = text(row.title) || text(row.type) || "unverified finding"
    const severity = text(row.severity) || "UNKNOWN"
    const reason = text(row.reason) || "no persisted reproduced proof"
    lines.push(`- unverified: ${id} ${title} (${severity}) — ${reason}`)
  }
  if (rows.length === 0) {
    const total = count(verification.unverified)
    if (total > 0) lines.push(`- unverified findings: ${total}`)
  }
  const claims = count(verification.confirmed_claims)
  if (claims > 0) lines.push(`- confirmed claims without persisted proof: ${claims}`)
  return lines
}

function replanBlock(
  evaluation: Record<string, unknown>,
  replan: Record<string, unknown>,
  strategy: Record<string, unknown>,
): FreeflowGateBlock | undefined {
  const detected = evaluation.detected === true
  const waiting = evaluation.waiting === true
  const recommended = text(evaluation.recommended_action).toLowerCase()
  const blocker = replan.blocker ?? strategy.blocker
  if (!detected || waiting || recommended !== "replan" || blocker) return undefined
  const active = record(strategy.active)
  const activeStrategy = record(active.strategy)
  const selected = hasKeys(record(replan.selected_strategy))
    ? record(replan.selected_strategy)
    : hasKeys(activeStrategy)
      ? activeStrategy
      : active
  if (!hasKeys(selected)) {
    // A detected replan with no strategy is still a mandatory replan: allowing
    // it would let the coordinator finish on a stagnation signal.
    const reasons = strings(evaluation.reasons)
    const reason =
      reasons.slice(0, 3).join("; ") ||
      text(evaluation.reason) ||
      "investigation is not making material progress"
    return {
      action: "block",
      kind: "replan",
      reason,
      directive: [
        "[Runtime free-flow gate: replan required]",
        "The investigation is stagnating and the runtime requires a strategy change before this turn can finish.",
        `Stagnation evidence: ${reason}`,
        ...(text(replan.trigger_reason) ? [`replan trigger: ${text(replan.trigger_reason).slice(0, 300)}`] : []),
        "No replacement strategy has been selected yet. Select one, execute it with the available tools and produce new evidence (or record an explicit blocker). Do not stop or report completion until this replan has been carried out.",
      ].join("\n"),
      gaps: [`replan required: ${reason}`, "no replacement strategy selected"],
      signature: `replan:unselected:${text(evaluation.evidence_fingerprint) || reason}`,
    }
  }
  const reasons = strings(evaluation.reasons)
  const reason =
    reasons.slice(0, 3).join("; ") ||
    text(evaluation.reason) ||
    "investigation is not making material progress"
  const strategyLines = describeStrategy(selected, replan)
  const gaps = [
    `replan required: ${reason}`,
    ...(text(replan.trigger_reason) ? [`replan trigger: ${text(replan.trigger_reason).slice(0, 300)}`] : []),
    ...(text(selected.name) || text(selected.strategy_key)
      ? [`strategy not executed: ${text(selected.name) || text(selected.strategy_key)}`]
      : ["selected strategy not executed"]),
  ]
  const directive = [
    "[Runtime free-flow gate: replan required]",
    "The investigation is stagnating and the runtime requires a strategy change before this turn can finish.",
    `Stagnation evidence: ${reason}`,
    ...strategyLines,
    "Execute the selected strategy with the available tools and produce new evidence (or record an explicit blocker). Do not stop or report completion until this replan has been carried out.",
  ].join("\n")
  return {
    action: "block",
    kind: "replan",
    reason,
    directive,
    gaps,
    signature: `replan:${text(selected.strategy_key) || text(selected.name)}:${text(evaluation.evidence_fingerprint) || reason}`,
  }
}

function verificationBlock(
  assistantText: string,
  verification: Record<string, unknown>,
  completion: Record<string, unknown>,
): FreeflowGateBlock | undefined {
  if (verification.available !== true) return undefined
  const total = count(verification.total)
  const verified = count(verification.verified)
  const unverified = count(verification.unverified)
  const confirmedClaims = count(verification.confirmed_claims)
  const unresolved = unverified > 0 || confirmedClaims > 0 || (total > 0 && verified < total)
  if (!unresolved) return undefined
  const claims = claimsFindingVerified(assistantText)
  const completionMissing = completion.available === true && completion.complete !== true
  if (!claims && !completionMissing) return undefined
  const rows = describeUnverified(verification)
  const gaps = [...rows, ...strings(completion.gaps)]
  if (claims) {
    gaps.unshift("assistant presented a finding as verified/confirmed without authoritative persisted proof")
  }
  const directive = [
    "[Runtime free-flow gate: verification required]",
    "The latest brief does not have authoritative persisted reproduced proof for every finding.",
    claims
      ? "Natural-language confirmation is not accepted by the runtime. The findings above are not verified and must not be presented as confirmed."
      : "Finish is blocked until each active finding has a persisted verification outcome.",
    ...rows,
    "Call finding_verifier or verification_agent with the finding_id, persist a reproduced result with evidence/control references, and update the finding status. Then re-check the brief.",
    ...(strings(completion.gaps).length ? ["Completion gaps:", ...strings(completion.gaps).map((gap) => `- ${gap}`)] : []),
  ].join("\n")
  return {
    action: "block",
    kind: "verification",
    reason: claims
      ? "finding presented as verified without persisted proof"
      : "unverified findings have no persisted reproduced proof",
    directive,
    gaps,
    signature: `verification:${rows.join("|")}:${claims ? "claim" : "pending"}`,
  }
}

function completionBlock(
  completion: Record<string, unknown>,
  verification: Record<string, unknown>,
  evaluation: Record<string, unknown>,
): FreeflowGateBlock | undefined {
  if (completion.available !== true || completion.complete === true) return undefined
  const gaps = strings(completion.gaps)
  const blockers = strings(completion.blockers)
  const status = text(completion.status) || "INCOMPLETE"
  const reason = gaps[0] || blockers[0] || text(evaluation.reason) || "investigation obligations remain unresolved"
  const directive = [
    "[Runtime free-flow gate: investigation incomplete]",
    `The coordinator attempted to finish while the engagement is ${status}.`,
    ...(gaps.length ? ["Unresolved obligations:", ...gaps.slice(0, 8).map((gap) => `- ${gap}`)] : []),
    ...(blockers.length ? ["Blockers:", ...blockers.slice(0, 5).map((blocker) => `- ${blocker}`)] : []),
    "Continue investigating and resolve these obligations with tools and persisted evidence, or update the verification/finding state.",
    "Do not claim the engagement is complete while these gaps remain.",
  ].join("\n")
  const allGaps = [...gaps, ...blockers]
  return {
    action: "block",
    kind: "completion",
    reason,
    directive,
    gaps: allGaps.length ? allGaps : [reason],
    signature: `completion:${status}:${allGaps.join("|")}`,
  }
}

export function evaluateFreeflowGate(
  brief: Record<string, unknown> | undefined,
  assistantText: string,
): FreeflowGateDecision {
  // Unreadable gate state is unknown, not permission to finish. The prompt loop
  // already handles an unavailable brief explicitly; this keeps the pure
  // evaluator fail-closed for any other caller.
  if (!brief || typeof brief !== "object") {
    return {
      action: "block",
      kind: "state",
      reason: "free-flow gate state is unavailable",
      directive: [
        "[Runtime free-flow gate: state unavailable]",
        "The runtime could not read this engagement's verification and completion state, so this turn cannot finish as a clean completion.",
        "Re-read the engagement brief and retry; if it stays unavailable, record an explicit blocker instead of claiming completion.",
      ].join("\n"),
      gaps: ["gate state unavailable"],
      signature: "state:unavailable",
    }
  }
  const completion = record(brief.completion)
  const verification = record(brief.verification)
  const evaluation = record(brief.evaluation)
  const replan = record(brief.replan)
  const strategy = record(brief.strategy)

  const requiredReplan = replanBlock(evaluation, replan, strategy)
  if (requiredReplan) return requiredReplan

  const unverifiedClaim = verificationBlock(assistantText, verification, completion)
  if (unverifiedClaim) return unverifiedClaim

  // A completion marked complete while verification still reports unresolved
  // findings is contradictory; refuse it rather than trusting the summary.
  if (verification.available === true && completion.available === true && completion.complete === true) {
    const total = count(verification.total)
    const verified = count(verification.verified)
    const unresolved =
      count(verification.unverified) > 0 ||
      count(verification.confirmed_claims) > 0 ||
      (total > 0 && verified < total)
    if (unresolved) {
      const rows = describeUnverified(verification)
      return {
        action: "block",
        kind: "verification",
        reason: "completion summary contradicts unresolved verification gaps",
        directive: [
          "[Runtime free-flow gate: verification required]",
          "The completion summary cannot be trusted while verification still reports unverified findings or confirmed claims without persisted proof.",
          ...rows,
          "Persist authoritative reproduced proof for each finding or mark it rejected before completion.",
        ].join("\n"),
        gaps: rows.length ? rows : ["verification proof is incomplete"],
        signature: `verification:contradiction:${rows.join("|")}`,
      }
    }
  }

  const incomplete = completionBlock(completion, verification, evaluation)
  if (incomplete) return incomplete
  return { action: "allow" }
}

/** Deterministic limitation published when authoritative gate state is missing. */
export function formatFreeflowRuntimeStateUnavailable(reason: string): string {
  const detail = String(reason ?? "").trim() || "authoritative gate state could not be obtained"
  return [
    "[Runtime free-flow gate: authoritative state unavailable]",
    "The runtime could not obtain authoritative investigation state to verify completion.",
    `Reason: ${detail}`,
    "This run is not a verified completion. Unverified findings must not be reported as confirmed, and completion requires authoritative persisted proof. Restore the engagement/runtime state and continue the investigation before reporting completion.",
  ].join("\n")
}

/** Deterministic limitation published when the coordinator ignores the gate. */
export function formatFreeflowRuntimeLimitation(
  decision: FreeflowGateBlock,
  retries: number,
): string {
  const gaps = decision.gaps.length ? decision.gaps : [decision.reason]
  return [
    "[Runtime free-flow gate: investigation not complete]",
    `The runtime blocked ${retries + 1} attempt(s) to finish or claim verification that did not satisfy the mandatory ${decision.kind} requirement.`,
    `Reason: ${decision.reason}`,
    "Unresolved obligations:",
    ...gaps.slice(0, 10).map((gap) => `- ${gap}`),
    "This run is not a verified completion. Unverified findings must not be reported as confirmed, and completion requires authoritative persisted proof. Continue the investigation and resolve these obligations before reporting completion.",
  ].join("\n")
}
