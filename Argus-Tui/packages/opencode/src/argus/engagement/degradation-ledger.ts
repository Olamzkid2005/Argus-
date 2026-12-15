/**
 * Durable structured degradation ledger (Phase 12.3).
 *
 * A run can degrade for different reasons: critical analysis fallback
 * (LLM/verification), optional capability omission, missing tools, or a failed
 * phase. The completion gate must keep those classifications after a restart
 * instead of rebuilding a fresh history from progress strings. Entries are
 * small, structured and deterministic: the same engagement/category/phase/
 * source/reason produces the same stable id, so repeated observations do not
 * double-count and a resumed run adds new evidence without losing old entries.
 */
import { createHash } from "crypto"

export type DegradationCategory =
  | "llm"
  | "verification"
  | "capability-missing"
  | "tool-unavailable"
  | "phase-failed"
  | "phase-denied"
  | "phase-skipped"
  | "phase-partial"
  | "blitz"
  | "execution"
  | "degradation-ledger-missing"
  | "degradation-ledger-corrupt"

export type DegradationCriticality = "critical" | "non-critical"

export interface DegradationEntry {
  /** Stable deterministic id derived from the entry identity. */
  id: string
  engagementId: string
  category: DegradationCategory
  criticality: DegradationCriticality
  /** Whether this degradation affects the confidence in the final result. */
  affectsFinalConfidence: boolean
  phase?: string
  /** Original reason text, kept verbatim for truthful reporting. */
  reason: string
  /** Explicit UTC timestamp of first observation. */
  createdAt: string
  source: string
}

interface CategoryRule {
  category: DegradationCategory
  criticality: DegradationCriticality
  affectsFinalConfidence: boolean
  source: string
}

const RULES: Record<DegradationCategory, CategoryRule> = {
  llm: { category: "llm", criticality: "critical", affectsFinalConfidence: true, source: "llm-service" },
  verification: { category: "verification", criticality: "critical", affectsFinalConfidence: true, source: "verification" },
  "phase-failed": { category: "phase-failed", criticality: "critical", affectsFinalConfidence: true, source: "runtime" },
  "phase-denied": { category: "phase-denied", criticality: "critical", affectsFinalConfidence: true, source: "runtime" },
  "capability-missing": { category: "capability-missing", criticality: "non-critical", affectsFinalConfidence: true, source: "planner" },
  "tool-unavailable": { category: "tool-unavailable", criticality: "non-critical", affectsFinalConfidence: true, source: "tool-health" },
  "phase-skipped": { category: "phase-skipped", criticality: "non-critical", affectsFinalConfidence: true, source: "runtime" },
  "phase-partial": { category: "phase-partial", criticality: "non-critical", affectsFinalConfidence: true, source: "runtime" },
  blitz: { category: "blitz", criticality: "non-critical", affectsFinalConfidence: true, source: "blitz" },
  execution: { category: "execution", criticality: "non-critical", affectsFinalConfidence: true, source: "runtime" },
  "degradation-ledger-missing": {
    category: "degradation-ledger-missing",
    criticality: "non-critical",
    affectsFinalConfidence: true,
    source: "resume",
  },
  "degradation-ledger-corrupt": {
    category: "degradation-ledger-corrupt",
    criticality: "non-critical",
    affectsFinalConfidence: true,
    source: "resume",
  },
}

const ALIASES: Record<string, DegradationCategory> = {
  llm: "llm",
  llm_fallback: "llm",
  "llm-fallback": "llm",
  verification: "verification",
  verification_degraded: "verification",
  "verification-degraded": "verification",
  capability_missing: "capability-missing",
  "capability-missing": "capability-missing",
  capability_omission: "capability-missing",
  tool_unavailable: "tool-unavailable",
  "tool-unavailable": "tool-unavailable",
  missing_tool: "tool-unavailable",
  "missing-tool": "tool-unavailable",
  phase_failed: "phase-failed",
  "phase-failed": "phase-failed",
  phase_denied: "phase-denied",
  "phase-denied": "phase-denied",
  phase_skipped: "phase-skipped",
  "phase-skipped": "phase-skipped",
  phase_partial: "phase-partial",
  "phase-partial": "phase-partial",
  blitz: "blitz",
  execution: "execution",
  "degradation-ledger-missing": "degradation-ledger-missing",
  "degradation-ledger-corrupt": "degradation-ledger-corrupt",
}

export function normalizeDegradationCategory(kind: string): DegradationCategory {
  const key = String(kind ?? "").trim().toLowerCase()
  return ALIASES[key] ?? "execution"
}

export function sourceForCategory(category: DegradationCategory): string {
  return RULES[category].source
}

function cleanReason(reason: unknown): string {
  const text = String(reason ?? "").trim()
  return text.length > 0 ? text : "unspecified degradation"
}

function cleanPhase(phase: unknown): string | undefined {
  if (typeof phase !== "string") return undefined
  const trimmed = phase.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

export function degradationEntryId(
  engagementId: string,
  category: DegradationCategory,
  phase: string | undefined,
  source: string,
  reason: string,
): string {
  const digest = createHash("sha256")
    .update([engagementId, category, phase ?? "", source, reason].join("\u0000"))
    .digest("hex")
    .slice(0, 24)
  return `deg-${digest}`
}

export interface CreateDegradationParams {
  engagementId: string
  category: string
  reason: string
  phase?: string
  source?: string
  createdAt?: string
  /** Only "execution" may explicitly override its classification. */
  criticality?: DegradationCriticality
  affectsFinalConfidence?: boolean
}

export function createDegradationEntry(params: CreateDegradationParams): DegradationEntry {
  const category = normalizeDegradationCategory(params.category)
  const rule = RULES[category]
  const phase = cleanPhase(params.phase)
  const reason = cleanReason(params.reason)
  const source = (params.source ?? rule.source).trim() || rule.source
  // Known categories keep their canonical classification: an optional coverage
  // omission can never become critical and a critical fallback can never be
  // downgraded to an optional gap by a caller or corrupted state.
  const criticality =
    category === "execution" && params.criticality
      ? params.criticality
      : rule.criticality
  const affectsFinalConfidence =
    category === "execution" && typeof params.affectsFinalConfidence === "boolean"
      ? params.affectsFinalConfidence
      : rule.affectsFinalConfidence
  const createdAt = params.createdAt ?? new Date().toISOString()
  return {
    id: degradationEntryId(params.engagementId, category, phase, source, reason),
    engagementId: params.engagementId,
    category,
    criticality,
    affectsFinalConfidence,
    ...(phase ? { phase } : {}),
    reason,
    createdAt,
    source,
  }
}

export function degradationString(entry: DegradationEntry): string {
  return `${entry.category}: ${entry.reason}`
}

export function isCriticalDegradation(entry: DegradationEntry): boolean {
  return entry.criticality === "critical"
}

export function dedupeDegradationEntries(entries: DegradationEntry[]): DegradationEntry[] {
  const byId = new Map<string, DegradationEntry>()
  for (const entry of entries) {
    const existing = byId.get(entry.id)
    if (!existing) {
      byId.set(entry.id, { ...entry })
      continue
    }
    // Never downgrade a previously critical failure. A critical observation
    // with the same identity upgrades an earlier non-critical claim.
    if (isCriticalDegradation(entry) && !isCriticalDegradation(existing)) {
      existing.criticality = "critical"
      existing.affectsFinalConfidence = true
    }
  }
  return Array.from(byId.values())
}

function issueEntry(
  engagementId: string,
  category: "degradation-ledger-missing" | "degradation-ledger-corrupt",
  reason: string,
): DegradationEntry {
  return createDegradationEntry({
    engagementId,
    category,
    reason,
    source: "resume",
  })
}

function isIsoTimestamp(value: unknown): value is string {
  if (typeof value !== "string" || value.trim().length === 0) return false
  const parsed = Date.parse(value)
  return Number.isFinite(parsed)
}

/**
 * Restore a persisted degradation ledger while preserving criticality and
 * original reasons. Missing or corrupted state becomes an explicit evidence
 * limitation entry (non-critical) instead of silently reading as clean.
 * Valid entries salvaged from a partially corrupted array are kept.
 */
export function restoreDegradationLedger(
  engagementId: string,
  raw: unknown,
): DegradationEntry[] {
  if (raw === undefined) {
    return [
      issueEntry(
        engagementId,
        "degradation-ledger-missing",
        "Degradation ledger state is missing from this checkpoint; previous degradation history is unknown and cannot be assumed clean.",
      ),
    ]
  }

  if (!Array.isArray(raw)) {
    return [
      issueEntry(
        engagementId,
        "degradation-ledger-corrupt",
        `Degradation ledger state is corrupt (expected an array, got ${raw === null ? "null" : typeof raw}); previous degradation history may be incomplete.`,
      ),
    ]
  }

  const restored: DegradationEntry[] = []
  const issues: DegradationEntry[] = []
  let invalidCount = 0

  for (const candidate of raw) {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
      invalidCount++
      continue
    }
    const value = candidate as Record<string, unknown>
    if (typeof value.category !== "string" || !(value.category in ALIASES || value.category in RULES)) {
      invalidCount++
      continue
    }
    if (typeof value.reason !== "string" || value.reason.trim().length === 0) {
      invalidCount++
      continue
    }
    if (typeof value.source !== "string" || value.source.trim().length === 0) {
      invalidCount++
      continue
    }
    if (typeof value.id !== "string" || value.id.trim().length === 0) {
      invalidCount++
      continue
    }
    if (typeof value.engagementId !== "string" || value.engagementId !== engagementId) {
      invalidCount++
      continue
    }
    if (!isIsoTimestamp(value.createdAt)) {
      invalidCount++
      continue
    }
    if (value.phase !== undefined && value.phase !== null && typeof value.phase !== "string") {
      invalidCount++
      continue
    }
    const category = normalizeDegradationCategory(value.category)
    const rule = RULES[category]
    const storedCriticality = value.criticality
    if (storedCriticality !== "critical" && storedCriticality !== "non-critical") {
      invalidCount++
      continue
    }
    if (category !== "execution" && storedCriticality !== rule.criticality) {
      // Keep canonical criticality so a stored critical failure is never
      // downgraded, and an optional gap never becomes critical.
      issues.push(issueEntry(
        engagementId,
        "degradation-ledger-corrupt",
        `Degradation ledger entry "${value.id}" had inconsistent criticality; restored using its canonical ${rule.criticality} classification.`,
      ))
    }
    const criticality =
      category === "execution" ? (storedCriticality as DegradationCriticality) : rule.criticality
    const affects =
      category === "execution" && typeof value.affectsFinalConfidence === "boolean"
        ? value.affectsFinalConfidence
        : rule.affectsFinalConfidence
    const entry = createDegradationEntry({
      engagementId,
      category,
      reason: value.reason,
      phase: cleanPhase(value.phase),
      source: value.source,
      createdAt: value.createdAt,
      criticality,
      affectsFinalConfidence: affects,
    })
    restored.push(entry)
  }

  if (invalidCount > 0) {
    issues.push(issueEntry(
      engagementId,
      "degradation-ledger-corrupt",
      `Degradation ledger state is corrupt: ${invalidCount} invalid entr${invalidCount === 1 ? "y was" : "ies were"} ignored; previous degradation history may be incomplete.`,
    ))
  }

  return dedupeDegradationEntries([...restored, ...issues])
}
