export type TargetType = "web_app" | "api" | "spa" | "unknown"
export type AuthState = "none" | "basic" | "session" | "oauth" | "jwt"
export type ExecutionMode = "parallel" | "sequential" | "llm_driven"
export type ErrorRecovery = "retry_once_then_skip" | "skip_and_continue" | "fail_fast"

export interface CredentialRef {
  role: string
  credentialType: string
}

/**
 * The HTTP response a MEDIUM+ finding was derived from.
 *
 * A severity label alone is not checkable: a finding must say which request
 * produced it and what came back, so an operator can confirm or refute it
 * without rerunning the scanner.
 */
export interface ResponseEvidence {
  url?: string
  statusCode?: number
  headers?: Record<string, string>
  bodyBytes?: number
  bodySha256?: string
  /** First 500 characters of the body, HTML-escaped by the scanner. */
  preview?: string
}

export interface NormalizedFinding {
  id: string
  title: string
  severity: Severity
  confidence: Confidence
  status: "PENDING" | "CONFIRMED" | "REJECTED" | "FINALIZED" | "DISMISSED"
  description: string
  subtype?: string
  evidence?: EvidencePackage[]
  /** Raw response for a MEDIUM+ finding; see ResponseEvidence. */
  responseEvidence?: ResponseEvidence
  cve?: string
  cwe?: string
  owasp?: string
  remediation?: string
  tool: string
  phase: string
  created_at: string
  updated_at: string
  finalized_at?: string
  /** HTTP status code observed during finding (e.g., 200, 403, 500) */
  statusCode?: number
  /** The URL/endpoint where this finding was discovered. */
  url?: string
  /** Source tool that generated this finding (e.g., "nuclei", "sqlmap"). */
  source?: string
  /** If true, this finding represents the absence of a finding (negative evidence).
   *  Used by replan to trigger capability insertion on scan misses.
   *  Negative findings are exempt from MAX_REPLANS on first consideration. */
  negative?: boolean
  /** Result from an autonomous browser verification run. */
  verificationResult?: VerificationResult
}

/**
 * What a verification actually established (Stage 4.1).
 *
 * `suspected` is the honest default for a check that passed without the
 * verifier observing the exploit; only an observed reproduction may be
 * `reproduced`. `inconclusive` carries a `VerifierErrorDetail`, `unsupported`
 * marks an issue type that has no real verification yet, and `blocked` means
 * scope, authorization, credentials or policy stopped the check. Neither
 * `inconclusive` nor `blocked` is a negative.
 */
export enum ProofStatus {
  SUSPECTED = "suspected",
  REPRODUCED = "reproduced",
  NOT_REPRODUCED = "not_reproduced",
  INCONCLUSIVE = "inconclusive",
  UNSUPPORTED = "unsupported",
  BLOCKED = "blocked",
}

/** Non-secret identity label used by a verification (never a password/token). */
export interface ProofIdentity {
  role: string
  username?: string
  label?: string
  context?: string
}

/** A comparison the verifier held fixed while testing (baseline/secure twin/etc.). */
export interface ControlReference {
  /** What kind of control this is, e.g. `control-request`, `second-identity`. */
  kind: string
  description: string
  /** Identifier of the request/identity/session when one exists. */
  reference?: string
  /** What the control showed, in the verifier's words. */
  outcome?: string
  /** Evidence artifact path, when the control was captured. */
  evidencePath?: string
}

/** How the verifier's browser/session teardown ended (Stage 4.3 item 3). */
export interface CleanupOutcome {
  ok: boolean
  detail: string
}

/** Where a verification stopped and why. */
export interface VerifierErrorDetail {
  step: "setup" | "execute" | "verify" | "collectEvidence" | "cleanup"
  name: string
  message: string
}

export interface VerificationResult {
  passed: boolean
  /** Authoritative outcome; `confidence` never substitutes for it. */
  proofStatus: ProofStatus
  confidence: number  // 0.0-1.0 float — graded confidence score from the verifier
  summary: string
  verifier: string
  verifiedAt: string
  /** Comparisons the verifier used to reach this result. */
  controls: ControlReference[]
  /** The versioned contract that ran, when the result was built by P6 code. */
  contractId?: string
  contractVersion?: string
  verifierId?: string
  verifierVersion?: string
  /** Present only when the verification could not complete. */
  error?: VerifierErrorDetail
  /** Present only when authorization/scope/policy blocked the check. */
  blockedReason?: string
  /** What happened to the resources the verification opened (Stage 4.3). */
  cleanup?: CleanupOutcome
  /** Identities the verifier used, without credentials (W1.3). */
  identity?: ProofIdentity[]
  /** Authoritative Python verification_results row id (W1.3). */
  verificationResultId?: string
  /** Persisted evidence artifact references captured by the verifier. */
  evidenceRefs?: string[]
}

// Note: This file uses camelCase for in-memory/API transfer.
// The snake_case equivalents are in evidence/types.ts for disk persistence.
// See evidence/types.ts for EvidenceManifest and ArtifactEntry.
export interface ArtifactRef {
  path: string
  type: ArtifactType
  hash?: string
}

export interface EvidencePackage {
  packageId: string
  findingId: string
  artifacts: ArtifactRef[]
  packageHash: string
  createdAt: string
  /** Operator identity who collected this evidence. Part of chain-of-custody. */
  operator?: string
  /** Source tool/verifier that generated this evidence. */
  sourceTool?: string
  /** The assessment phase during collection. */
  phase?: string
  /** Target URL the evidence relates to. */
  targetUrl?: string
  /** Finding this package supports. Persisted as `parent_finding_id`. */
  parentFindingId?: string
  /** Previous package hash for chain-of-custody linkage. Persisted as
   *  `previous_package_hash`; a link, not an append-only ledger. */
  previousPackageHash?: string
  /** Non-secret key id of the HMAC that authenticated the persisted package,
   *  when one was signed. */
  signingKeyId?: string
}

export type ArtifactType = "screenshot" | "request" | "response" | "har" | "log" | "video"

export enum Severity {
  INFO = 0,
  LOW = 1,
  MEDIUM = 2,
  HIGH = 3,
  CRITICAL = 4,
}

export enum Confidence {
  INFORMATIONAL = 0,
  LOW = 1,
  MEDIUM = 2,
  HIGH = 3,
  VERIFIED = 4,
  CONFIRMED = 5,
}

export interface FindingAnalysis {
  findingId: string
  explanation: string
  impact: string[]
  remediation: string[]
  references?: string[]
  model: string
  generatedAt: number
  findingUpdatedAt: number
}
