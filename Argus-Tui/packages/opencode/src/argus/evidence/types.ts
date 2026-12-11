// Note: This file uses snake_case for SQLite/disk persistence.
// The camelCase equivalents are in shared/types.ts for in-memory/API transfer.
// See shared/types.ts for EvidencePackage and ArtifactRef.
export type ArtifactType = "screenshot" | "request" | "response" | "har" | "log" | "video"

export interface ArtifactEntry {
  path: string
  hash: string
  type: ArtifactType
  size_bytes: number
}

/**
 * Algorithm behind `package_hash`. `sha256` proves the manifest and artifact
 * hashes agree with each other; `hmac-sha256` additionally proves the package
 * was written by someone holding the signing key. HMAC is a shared-secret
 * message authentication code, not a public-key signature: anyone who can
 * verify can also forge.
 */
export type PackageHashAlgorithm = "sha256" | "hmac-sha256"

export interface EvidenceManifest {
  package_id: string
  engagement_id: string
  created_at: string
  artifacts: ArtifactEntry[]
  package_hash: string
  /** Algorithm used for `package_hash`. Written by `evidence/custody.ts` on
   *  every new package and covered by the hash itself, so stripping it to
   *  downgrade a signed package to plain SHA-256 changes the digest.
   *  Absent only on manifests written before this field existed; those are
   *  read as plain SHA-256. */
  hash_algorithm?: PackageHashAlgorithm
  /** Non-secret fingerprint (16 hex characters) of the key that produced the
   *  HMAC, when `hash_algorithm` is `hmac-sha256`. Lets an operator tell which
   *  key a package needs after a rotation. Never the key itself. */
  signing_key_id?: string
  /** Operator identity who collected this evidence: `ARGUS_OPERATOR` when set,
   *  otherwise the OS account running Argus (e.g. "cli_user", "autonomous_agent").
   *  Written by `evidence/custody.ts` from trusted execution context — never
   *  from finding text or model output. See ChainOfCustodyContext. */
  operator?: string
  /** Source tool/verifier that generated this evidence (e.g., "xss_verifier", "sqlmap").
   *  Supplied by the component that ran, not by the evidence's own contents. */
  source_tool?: string
  /** The assessment phase during which this evidence was collected (e.g., "scan", "verify"). */
  phase?: string
  /** Target URL or endpoint that the evidence relates to. */
  target_url?: string
  /** Parent finding identifier that this evidence package supports. */
  parent_finding_id?: string
  /** `package_hash` of the most recently created *other* package in the same
   *  engagement at the time this one was written. This is a linked hash, not
   *  an append-only ledger: it records a relationship, it does not prevent
   *  packages from being deleted, truncated or replaced. See
   *  `evidence/custody.ts#previousPackageHash` for the deterministic ordering. */
  previous_package_hash?: string
}

/**
 * Provenance supplied when a package is created.
 *
 * Every field here is expected to come from the component that performed the
 * work — the verifier instance, the CLI command, the collector's environment —
 * never from an LLM-authored finding or report. `operator` is always written
 * (falling back to `ARGUS_OPERATOR` or the OS account); `previous_package_hash`
 * is resolved by `buildManifest()` from the engagement's other packages and is
 * not a caller-supplied value.
 */
export interface ChainOfCustodyContext {
  operator?: string
  source_tool?: string
  phase?: string
  target_url?: string
  parent_finding_id?: string
}

/** Whether the bytes on disk match what the manifest records. */
export type IntegrityStatus = "verified" | "failed" | "unknown"

/**
 * What is known about who produced the package.
 *
 * - `verified`: the HMAC matched a configured key.
 * - `unproven`: the package is unsigned (or predates signing); its contents
 *   can be checked, its authorship cannot.
 * - `failed`: the package claims an HMAC and no configured key reproduced it.
 *   The manifest or an artifact was changed, or the key is not the one used.
 * - `unavailable`: the package claims an HMAC but no key is configured, so
 *   nothing about it can be authenticated.
 * - `unknown`: the manifest declares an algorithm this build does not support.
 */
export type AuthenticityStatus = "verified" | "unproven" | "failed" | "unavailable" | "unknown"

export interface IntegrityReport {
  /**
   * True only when the package is trustworthy under the policy in force:
   * integrity is `verified`, and either the package authenticated or it is
   * unsigned while no signing key is configured. An unsigned package in a
   * key-configured environment is intact but not accepted.
   *
   * `valid` never means "authenticated". Use `authenticated` for that, and
   * `integrity` / `authenticity` to explain a failure.
   */
  valid: boolean
  packageId: string
  manifestHash: string
  computedHash: string
  /** Algorithm the manifest declares, or "unknown" for an unrecognised value. */
  hashAlgorithm: PackageHashAlgorithm | "unknown"
  integrity: IntegrityStatus
  authenticity: AuthenticityStatus
  /** True only when `authenticity` is `verified` and `integrity` is `verified`. */
  authenticated: boolean
  /** True when the manifest declared a keyed MAC, whether or not it could be
   *  checked. A signed package with no key is `signed: true` and
   *  `authenticity: "unavailable"`. */
  signed: boolean
  /** Key id recorded in the manifest, when present. Not secret. */
  keyId?: string
  errors: string[]
  /** Non-fatal policy notes, e.g. an unsigned package in a keyed environment. */
  warnings: string[]
}
