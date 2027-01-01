/**
 * Typed verification-result contract shared with argus-workers (F-10).
 *
 * The Python worker, MCP server and this bridge all speak one envelope:
 *   { contractVersion: 1, state, verified, reason, verifier, evidenceRefs, ... }
 *
 * Parsing is strict and never throws. A parse failure returns state
 * "malformed" so callers can distinguish a broken bridge response from a
 * genuine negative verifier result.
 */

export type VerificationState =
  | "verified"
  | "negative"
  | "inconclusive"
  | "execution_failed"
  | "malformed"

export interface VerificationResult {
  contractVersion: number
  findingId: string
  engagementId: string
  verifier: string
  verifierVersion: string
  state: VerificationState
  verified: boolean | null
  confidence: string
  reason: string
  durationMs: number
  evidenceRefs: string[]
  error: string
  data: Record<string, unknown>
  /** Present when the worker reports whether the result is durable proof. */
  persisted?: boolean
  /** False for a diagnostic reproduction without engagement + finding identity. */
  authoritative?: boolean
  diagnostic?: boolean
  verificationResultId?: string
  /** Proof classification reported by the worker (`proof_status`). */
  proofStatus?: string
  /** Worker summary flag; true only for an authoritative persisted proof. */
  success?: boolean
}

const VALID_STATES = new Set<VerificationState>([
  "verified",
  "negative",
  "inconclusive",
  "execution_failed",
  "malformed",
])

function asString(value: unknown): string {
  return value === null || value === undefined ? "" : String(value)
}

function asRefs(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    : []
}

function malformed(reason: string, expected?: { findingId?: string; engagementId?: string }): VerificationResult {
  return {
    contractVersion: 1,
    findingId: asString(expected?.findingId),
    engagementId: asString(expected?.engagementId),
    verifier: "",
    verifierVersion: "",
    state: "malformed",
    verified: null,
    confidence: "unknown",
    reason,
    durationMs: 0,
    evidenceRefs: [],
    error: reason,
    data: {},
  }
}

/**
 * True only for an authoritative, durably persisted verification of the
 * requested finding and engagement. Missing metadata is not authoritative.
 */
export function isAuthoritativeVerification(
  result: VerificationResult | undefined,
  expected?: { findingId?: string; engagementId?: string },
): boolean {
  if (!result) return false
  if (result.state !== "verified" || result.verified !== true) return false
  if (result.authoritative !== true || result.persisted !== true) return false
  const resultId = asString(result.verificationResultId).trim()
  const findingId = asString(result.findingId).trim()
  const engagementId = asString(result.engagementId).trim()
  if (!resultId || !findingId || !engagementId) return false
  if (expected?.findingId && findingId !== expected.findingId) return false
  if (expected?.engagementId && engagementId !== expected.engagementId) return false
  return true
}

export function parseVerificationResult(
  raw: unknown,
  expected?: { findingId?: string; engagementId?: string },
): VerificationResult {
  let value: unknown = raw
  if (typeof value === "string") {
    const text = value.trim()
    if (!text) return malformed("verification output was empty", expected)
    try {
      value = JSON.parse(text)
    } catch (error) {
      return malformed(`verification output was not valid JSON: ${(error as Error).message}`, expected)
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return malformed("verification output must be a JSON object", expected)
  }
  const obj = value as Record<string, unknown>

  // Canonical envelope (contractVersion 1).
  if ("contractVersion" in obj || "contract_version" in obj || "state" in obj) {
    const version = obj.contractVersion ?? obj.contract_version
    if (version !== 1) {
      return malformed(`unsupported verification contract version: ${asString(version)}`, expected)
    }
    const state = asString(obj.state) as VerificationState
    if (!VALID_STATES.has(state) || state === "malformed") {
      return malformed(`invalid verification state: ${asString(obj.state)}`, expected)
    }
    if (!("verified" in obj)) {
      return malformed("verification result has no 'verified' field", expected)
    }
    const verified = obj.verified
    if (verified !== null && typeof verified !== "boolean") {
      return malformed("'verified' must be true, false or null", expected)
    }
    if (typeof obj.reason !== "undefined" && obj.reason !== null && typeof obj.reason !== "string") {
      return malformed("'reason' must be a string", expected)
    }
    if (state === "verified" && verified !== true) {
      return malformed("verification state 'verified' contradicts verified value", expected)
    }
    if (state === "negative" && verified !== false) {
      return malformed("verification state 'negative' contradicts verified value", expected)
    }
    if (state === "inconclusive" && verified !== null) {
      return malformed("verification state 'inconclusive' contradicts verified value", expected)
    }
    const responseFindingId = asString(obj.findingId ?? obj.finding_id).trim()
    const responseEngagementId = asString(obj.engagementId ?? obj.engagement_id).trim()
    if (obj.authoritative === true && (!responseFindingId || !responseEngagementId)) {
      return malformed(
        "authoritative verification result must include finding_id and engagement_id",
        expected,
      )
    }
    const findingId = responseFindingId
    const engagementId = responseEngagementId
    if (expected?.findingId && findingId && findingId !== expected.findingId) {
      return malformed("verification response finding_id does not match the request", expected)
    }
    if (expected?.engagementId && engagementId && engagementId !== expected.engagementId) {
      return malformed("verification response engagement_id does not match the request", expected)
    }
    const payload = obj.data
    if (payload !== undefined && payload !== null && (typeof payload !== "object" || Array.isArray(payload))) {
      return malformed("'data' must be an object", expected)
    }
    // The producer overwrites `verified` from the final state, so an execution
    // failure is always `verified: null` regardless of what was sent.
    const normalizedVerified = state === "execution_failed" ? null : (verified as boolean | null)
    const proofStatus = asString(obj.proof_status ?? obj.proofStatus)
    return {
      contractVersion: 1,
      findingId: findingId || asString(expected?.findingId),
      engagementId: engagementId || asString(expected?.engagementId),
      verifier: asString(obj.verifier),
      verifierVersion: asString(obj.verifierVersion ?? obj.verifier_version),
      state,
      verified: normalizedVerified,
      confidence: asString(obj.confidence || "low"),
      reason: asString(obj.reason),
      durationMs: Number.isFinite(Number(obj.durationMs ?? obj.duration_ms))
        ? Math.max(0, Math.trunc(Number(obj.durationMs ?? obj.duration_ms)))
        : 0,
      evidenceRefs: asRefs(obj.evidenceRefs ?? obj.evidence_refs ?? (payload as Record<string, unknown> | undefined)?.evidence_refs),
      error: asString(obj.error),
      data: (payload && typeof payload === "object" ? payload : {}) as Record<string, unknown>,
      ...(typeof obj.persisted === "boolean" ? { persisted: obj.persisted } : {}),
      ...(typeof obj.authoritative === "boolean" ? { authoritative: obj.authoritative } : {}),
      ...(typeof obj.diagnostic === "boolean" ? { diagnostic: obj.diagnostic } : {}),
      ...(typeof (obj.verificationResultId ?? obj.verification_result_id) === "string"
        ? { verificationResultId: asString(obj.verificationResultId ?? obj.verification_result_id) }
        : {}),
    ...(proofStatus ? { proofStatus } : {}),
      ...(typeof obj.success === "boolean" ? { success: obj.success } : {}),
    }
  }

  // Legacy envelope { success, data: { verified, reason, ... } } or a bare
  // top-level verified field. Only accepted when unambiguous.
  const data = obj.data
  let source: Record<string, unknown>
  let verified: unknown
  if (data && typeof data === "object" && !Array.isArray(data) && "verified" in (data as Record<string, unknown>)) {
    source = data as Record<string, unknown>
    verified = source.verified
    const top = obj.verified
    if (typeof top === "boolean" && typeof verified === "boolean" && top !== verified) {
      return malformed("legacy verification envelope has contradictory verified values", expected)
    }
  } else if ("verified" in obj && (data === undefined || data === null || data === "")) {
    source = obj
    verified = obj.verified
  } else {
    return malformed("verification result has no recognized verified payload", expected)
  }
  if (verified !== null && typeof verified !== "boolean") {
    return malformed("'verified' must be true, false or null", expected)
  }
  const responseFindingId = asString(obj.findingId ?? obj.finding_id ?? source.finding_id ?? source.findingId).trim()
  const responseEngagementId = asString(obj.engagementId ?? obj.engagement_id ?? source.engagement_id ?? source.engagementId).trim()
  const legacyAuthoritative = obj.authoritative ?? source.authoritative
  if (legacyAuthoritative === true && (!responseFindingId || !responseEngagementId)) {
    return malformed(
      "authoritative verification result must include finding_id and engagement_id",
      expected,
    )
  }
  const findingId = responseFindingId
  const engagementId = responseEngagementId
  if (expected?.findingId && findingId && findingId !== expected.findingId) {
    return malformed("verification response finding_id does not match the request", expected)
  }
  if (expected?.engagementId && engagementId && engagementId !== expected.engagementId) {
    return malformed("verification response engagement_id does not match the request", expected)
  }
  const state: VerificationState =
    asString(obj.error ?? source.error).trim().length > 0 && verified !== true
      ? "execution_failed"
      : verified === true
        ? "verified"
        : verified === false
          ? "negative"
          : "inconclusive"
  const persisted = obj.persisted ?? source.persisted
  const authoritative = obj.authoritative ?? source.authoritative
  const diagnostic = obj.diagnostic ?? source.diagnostic
  const verificationResultId = obj.verificationResultId ?? obj.verification_result_id ?? source.verificationResultId ?? source.verification_result_id
  const success = obj.success ?? source.success
  const proofStatus = asString(source.proof_status ?? source.proofStatus ?? obj.proof_status ?? obj.proofStatus)
  return {
    contractVersion: 1,
    findingId: findingId || asString(expected?.findingId),
    engagementId: engagementId || asString(expected?.engagementId),
    verifier: asString(obj.verifier ?? source.verifier),
    verifierVersion: asString(obj.verifierVersion ?? obj.verifier_version ?? source.verifier_version ?? source.verifierVersion),
    state,
    verified: state === "execution_failed" ? null : (verified as boolean | null),
    confidence: asString(source.confidence ?? obj.confidence ?? "low"),
    reason: asString(obj.reason ?? source.reason),
    durationMs: Number.isFinite(Number(obj.durationMs ?? obj.duration_ms ?? source.duration_ms ?? source.durationMs))
      ? Math.max(0, Math.trunc(Number(obj.durationMs ?? obj.duration_ms ?? source.duration_ms ?? source.durationMs)))
      : 0,
    evidenceRefs: asRefs(obj.evidenceRefs ?? obj.evidence_refs ?? source.evidence_refs ?? source.evidenceRefs),
    error: asString(obj.error ?? source.error),
    data: source,
    ...(typeof persisted === "boolean" ? { persisted } : {}),
    ...(typeof authoritative === "boolean" ? { authoritative } : {}),
    ...(typeof diagnostic === "boolean" ? { diagnostic } : {}),
    ...(typeof verificationResultId === "string" ? { verificationResultId } : {}),
    ...(proofStatus ? { proofStatus } : {}),
    ...(typeof success === "boolean" ? { success } : {}),
  }
}
