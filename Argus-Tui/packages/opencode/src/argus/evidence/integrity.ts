import { readFileSync, existsSync, createReadStream, statSync, readdirSync } from "fs"
import { createHash, timingSafeEqual } from "crypto"
import { join } from "path"
import type {
  AuthenticityStatus,
  EvidenceManifest,
  IntegrityReport,
  IntegrityStatus,
  PackageHashAlgorithm,
} from "./types"
import { computePackageHash, HASH_ALGORITHM_HMAC, HASH_ALGORITHM_PLAIN } from "./hash"
import {
  EVIDENCE_HMAC_KEY_ENV,
  resolveVerificationKeys,
  type ResolvedSigningKey,
  type SigningKeyInput,
} from "./signing"
import { EncryptedFileHandle } from "../storage/encrypted-file"

function digestsEqual(aHex: string, bHex: string): boolean {
  if (
    typeof aHex !== "string" ||
    typeof bHex !== "string" ||
    aHex.length === 0 ||
    aHex.length !== bHex.length ||
    aHex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(aHex) ||
    !/^[0-9a-fA-F]+$/.test(bHex)
  ) {
    return false
  }
  const a = Buffer.from(aHex, "hex")
  const b = Buffer.from(bHex, "hex")
  return a.length === b.length && timingSafeEqual(a, b)
}

function hashFile(filePath: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const hash = createHash("sha256")
    const stream = createReadStream(filePath)
    stream.on("data", (chunk) => hash.update(chunk))
    stream.on("end", () => resolve(hash.digest("hex")))
    stream.on("error", (err) => reject(err))
  })
}

/**
 * Validate that an artifact path is safe — does not escape the package directory.
 *
 * On Windows, path.join() produces paths with backslash (\\) separators,
 * which are valid and safe. The check normalizes backslashes to forward slashes
 * so that path traversal detection works consistently across platforms.
 *
 * Rejects paths containing "..", absolute paths, null bytes, or forbidden
 * Windows filename characters.
 */
function isValidArtifactPath(artifactPath: string): boolean {
  if (!artifactPath || typeof artifactPath !== "string") return false
  // Normalize backslashes to forward slashes for consistent path traversal checks
  const normalized = artifactPath.replace(/\\/g, "/")
  if (normalized.includes("..")) return false
  if (normalized.startsWith("/")) return false
  if (normalized.includes("\0")) return false
  if (/[<>"|?*]/.test(normalized)) return false
  return true
}

export interface VerifyPackageOptions {
  /**
   * Master key for decrypting encrypted evidence files.
   * If provided, artifact files are decrypted before hash verification.
   * The SHA-256 hash in the manifest is computed on the PLAINTEXT,
   * so files must be decrypted before hashing for correct integrity check.
   */
  masterKey?: Buffer
  /**
   * Authentication key(s) to try.
   *
   * Omitted (the normal path): the configured keyring — `ARGUS_EVIDENCE_HMAC_KEY`
   * plus retired keys from `ARGUS_EVIDENCE_HMAC_KEYS`. The read path and the
   * write path therefore agree without the caller passing anything.
   *
   * `null` (or `""`): no keys at all, environment ignored. Used by callers that
   * need to prove a package is unverifiable without a key, and by tests.
   *
   * A value: that key only.
   */
  hmacKey?: SigningKeyInput | null
  /**
   * When true, evidence files must also be private on disk: manifests and
   * artifacts must have mode 0600. Plain integrity verification intentionally
   * stays permission-agnostic so historical plaintext packages can still have
   * their cryptographic hashes checked.
   */
  checkPermissions?: boolean
  /**
   * Walk the previous_package_hash chain (default true). Internal recursive
   * verification of predecessor packages passes false to avoid re-walking.
   */
  verifyChain?: boolean
}

function checkPrivateFile(filePath: string, label: string, errors: string[]): void {
  try {
    const mode = statSync(filePath).mode & 0o777
    if (mode !== 0o600) {
      errors.push(`${label} has insecure permissions: expected mode 600, found ${mode.toString(8)}`)
    }
  } catch (err) {
    errors.push(`Could not verify permissions for ${label}: ${(err as Error).message}`)
  }
}

function unreadableReport(packageId: string, error: string): IntegrityReport {
  return {
    valid: false,
    packageId,
    manifestHash: "",
    computedHash: "",
    hashAlgorithm: "unknown",
    integrity: "unknown",
    authenticity: "unknown",
    authenticated: false,
    signed: false,
    errors: [error],
    warnings: [],
  }
}

/**
 * Verify an evidence package on disk.
 *
 * The result separates two questions that a single boolean used to conflate:
 *
 * - `integrity`: do the artifacts and the manifest agree with each other?
 * - `authenticity`: does an HMAC prove who wrote them?
 *
 * A historical package with no HMAC can have perfectly intact contents without
 * proving authorship, so it reports `integrity: "verified"` and
 * `authenticity: "unproven"` — never `tampered`. A package that claims an HMAC
 * and cannot be authenticated (no key, wrong key, edited manifest) fails
 * closed: it is never reported as verified.
 *
 * For a signed package, a digest mismatch cannot distinguish "the contents were
 * edited" from "this is not the key that signed it"; the error says both, and
 * the recorded `signing_key_id` identifies the key that is needed.
 */
export async function verifyPackage(
  baseDir: string,
  engagementId: string,
  packageId: string,
  options?: VerifyPackageOptions,
): Promise<IntegrityReport> {
  if (!/^[\w-]+$/.test(packageId)) {
    return unreadableReport(packageId, "Invalid package ID")
  }

  const manifestPath = join(baseDir, engagementId, "artifacts", packageId, "manifest.json")

  if (!existsSync(manifestPath)) {
    const pkgDir = join(baseDir, engagementId, "artifacts", packageId)
    if (existsSync(pkgDir)) {
      return unreadableReport(
        packageId,
        "Legacy bare evidence package has no manifest.json — UNVERIFIABLE",
      )
    }
    return unreadableReport(packageId, "Manifest file not found")
  }

  let manifest: EvidenceManifest
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf-8"))
  } catch (err) {
    return unreadableReport(packageId, `Corrupt manifest JSON: ${(err as Error).message}`)
  }

  const errors: string[] = []
  const warnings: string[] = []
  if (options?.checkPermissions) {
    checkPrivateFile(manifestPath, "manifest.json", errors)
  }

  if (!Array.isArray(manifest.artifacts)) {
    errors.push("Manifest has no artifact list")
    manifest.artifacts = []
  }

  // Stream-based hash for large files to avoid loading entire artifact into memory
  for (const artifact of manifest.artifacts) {
    // Reject path traversal — artifact.path must not escape the package directory
    if (!isValidArtifactPath(artifact.path)) {
      errors.push(`Invalid artifact path: ${artifact.path} — path traversal blocked`)
      continue
    }
    const artifactPath = join(baseDir, engagementId, "artifacts", packageId, artifact.path)
    if (!existsSync(artifactPath)) {
      errors.push(`Artifact missing: ${artifact.path}`)
      continue
    }
    if (options?.checkPermissions) {
      checkPrivateFile(artifactPath, artifact.path, errors)
    }

    let actualHash: string
    if (options?.masterKey && EncryptedFileHandle.isEncryptedFile(artifactPath)) {
      // Encrypted file: decrypt first, then hash the plaintext.
      // isEncryptedFile() guards against a cached master key being applied to
      // plaintext artifacts (e.g. when encryption was never enabled for the
      // engagement) — decryption of plaintext would wrongly mark them tampered.
      const fileId = EncryptedFileHandle.fileIdFromPath(artifact.path)
      try {
        const plaintext = EncryptedFileHandle.readEncrypted(
          artifactPath,
          options.masterKey,
          engagementId,
          fileId,
        )
        actualHash = createHash("sha256").update(plaintext).digest("hex")
      } catch {
        errors.push(`Failed to decrypt ${artifact.path} — file may be corrupted or key may be wrong`)
        continue
      }
    } else {
      actualHash = await hashFile(artifactPath)
    }

    if (actualHash !== artifact.hash) {
      errors.push(`Hash mismatch for ${artifact.path}: expected ${artifact.hash}, got ${actualHash}`)
    }
  }

  // ── Algorithm selection ──
  // A manifest without `hash_algorithm` predates signing and is verified with
  // plain SHA-256. Any other unrecognised value is refused rather than guessed.
  const declared = manifest.hash_algorithm
  const algorithm: PackageHashAlgorithm | "unknown" =
    declared === undefined
      ? HASH_ALGORITHM_PLAIN
      : declared === HASH_ALGORITHM_PLAIN || declared === HASH_ALGORITHM_HMAC
        ? declared
        : "unknown"

  const signed = algorithm === HASH_ALGORITHM_HMAC
  const keyId = typeof manifest.signing_key_id === "string" ? manifest.signing_key_id : undefined

  let keys: ResolvedSigningKey[] = []
  let keyProblem: string | undefined
  try {
    keys = resolveVerificationKeys(options?.hmacKey)
  } catch (err) {
    keyProblem = err instanceof Error ? err.message : String(err)
  }

  let integrity: IntegrityStatus = "unknown"
  let authenticity: AuthenticityStatus = "unknown"
  let computedHash = ""
  let authenticated = false

  if (algorithm === "unknown") {
    errors.push(
      `Unsupported hash_algorithm: ${String(declared)} — this build verifies sha256 and hmac-sha256 only`,
    )
  } else if (algorithm === HASH_ALGORITHM_HMAC) {
    const description = `Package is signed (hmac-sha256${keyId ? `, key id ${keyId}` : ""})`

    if (keyProblem) {
      // Fail closed: a broken keyring must not be read as "unsigned".
      authenticity = "unavailable"
      errors.push(`${description} but the signing key configuration is invalid: ${keyProblem}`)
    } else if (keys.length === 0) {
      // Fail closed: reporting an unchecked MAC as intact would be an unproven
      // claim about authorship.
      authenticity = "unavailable"
      errors.push(
        `${description} but no signing key is available — set ${EVIDENCE_HMAC_KEY_ENV} to verify it`,
      )
    } else {
      const matched = keys.find((candidate) =>
        digestsEqual(
          computePackageHash(manifest, manifest.artifacts, candidate.key),
          manifest.package_hash,
        ),
      )

      if (matched) {
        authenticated = errors.length === 0
        authenticity = "verified"
        integrity = errors.length === 0 ? "verified" : "failed"
        computedHash = manifest.package_hash
      } else {
        // The MAC covers the manifest and the artifact hashes, so a mismatch
        // means the record changed or the key is different — the two cannot be
        // told apart from the package alone.
        computedHash = computePackageHash(manifest, manifest.artifacts, keys[0]!.key)
        authenticity = "failed"
        integrity = "unknown"
        errors.push(
          "Package HMAC does not match: the manifest or its artifacts were modified, " +
            `or the key is not the one that signed it (signed with key id ${keyId ?? "unrecorded"}; ` +
            `tried ${keys.map((candidate) => candidate.keyId).join(", ")})`,
        )
      }
    }
  } else {
    // Plain SHA-256: contents can be checked, authorship cannot be proven.
    computedHash = computePackageHash(manifest, manifest.artifacts, null)
    const hashValid = computedHash === manifest.package_hash
    if (!hashValid) {
      errors.push("Package hash does not match computed hash")
    }
    integrity = hashValid && errors.length === 0 ? "verified" : "failed"
    authenticity = "unproven"

    if (keyProblem) {
      authenticity = "unavailable"
      errors.push(
        `Package is unsigned and the configured signing key is unusable (${keyProblem}); failing closed`,
      )
    } else if (keys.length > 0) {
      warnings.push(
        "Package is unsigned (hash_algorithm: sha256) but a signing key is configured — " +
          "it may predate signing, or its algorithm field may have been changed; authorship is unproven",
      )
    }
  }

  // Enforce the previous_package_hash chain. The manifest records the hash of
  // the most recent other package in the engagement; verify that predecessor
  // exists, verifies, and recursively link back. A broken chain is not intact.
  if (options?.verifyChain !== false && typeof manifest.previous_package_hash === "string" && manifest.previous_package_hash.length > 0) {
    const chainErrors = await verifyChainFrom(baseDir, engagementId, manifest, options)
    if (chainErrors.length > 0) {
      errors.push(...chainErrors)
      integrity = "failed"
    }
  }

  // A key-configured environment only accepts signed packages. Integrity alone
  // is not enough to call an unsigned package trustworthy there, but it is
  // reported as intact rather than tampered.
  const unsignedInKeyedEnvironment = algorithm === HASH_ALGORITHM_PLAIN && keys.length > 0 && !keyProblem
  const valid = integrity === "verified" && !unsignedInKeyedEnvironment && !keyProblem

  return {
    valid,
    packageId,
    manifestHash: typeof manifest.package_hash === "string" ? manifest.package_hash : "",
    computedHash,
    hashAlgorithm: algorithm,
    integrity,
    authenticity,
    authenticated: authenticated && integrity === "verified",
    signed,
    keyId,
    errors,
    warnings,
  }
}

/**
 * Walk previous_package_hash links back to the start of the engagement's chain.
 * A missing predecessor, a predecessor that does not verify, or a cycle makes
 * the chain broken: the package cannot be reported as INTACT.
 */
async function verifyChainFrom(
  baseDir: string,
  engagementId: string,
  manifest: EvidenceManifest,
  options?: VerifyPackageOptions,
): Promise<string[]> {
  const errors: string[] = []
  const seen = new Set<string>()
  if (typeof manifest.package_hash === "string" && manifest.package_hash.length > 0) {
    seen.add(manifest.package_hash)
  }
  let cursor = typeof manifest.previous_package_hash === "string" ? manifest.previous_package_hash : ""
  let depth = 0

  while (cursor.length > 0 && depth < 1000) {
    if (seen.has(cursor)) {
      errors.push("previous_package_hash chain contains a cycle")
      break
    }
    seen.add(cursor)

    const artifactsDir = join(baseDir, engagementId, "artifacts")
    let predecessor: { packageId: string; packageHash: string; previousHash?: string } | null = null
    if (existsSync(artifactsDir)) {
      let names: string[] = []
      try {
        names = readdirSync(artifactsDir).sort()
      } catch (err) {
        errors.push(`Could not read artifacts directory for chain verification: ${(err as Error).message}`)
        break
      }
      for (const name of names) {
        if (name === manifest.package_id) continue
        const candidatePath = join(artifactsDir, name, "manifest.json")
        if (!existsSync(candidatePath)) continue
        try {
          const candidate = JSON.parse(readFileSync(candidatePath, "utf-8")) as Partial<EvidenceManifest>
          if (candidate.package_hash === cursor) {
            predecessor = {
              packageId: typeof candidate.package_id === "string" ? candidate.package_id : name,
              packageHash: cursor,
              previousHash:
                typeof candidate.previous_package_hash === "string"
                  ? candidate.previous_package_hash
                  : undefined,
            }
            break
          }
        } catch {
          // Corrupt sibling manifest cannot satisfy the link; keep looking.
        }
      }
    }

    if (!predecessor) {
      errors.push(
        `previous_package_hash ${cursor.slice(0, 12)}… does not match any package manifest in this engagement — chain broken`,
      )
      break
    }

    const report = await verifyPackage(baseDir, engagementId, predecessor.packageId, {
      ...options,
      verifyChain: false,
    })
    if (report.integrity !== "verified") {
      const detail = report.errors[0] ?? "integrity not verified"
      errors.push(`Previous package ${predecessor.packageId} failed verification: ${detail}`)
      break
    }

    cursor = predecessor.previousHash ?? ""
    depth++
  }

  return errors
}
