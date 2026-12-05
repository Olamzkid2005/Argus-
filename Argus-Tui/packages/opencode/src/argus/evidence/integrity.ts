import { readFileSync, existsSync, createReadStream, statSync } from "fs"
import { createHash } from "crypto"
import { join } from "path"
import type { EvidenceManifest, IntegrityReport } from "./types"
import { computePackageHash, HASH_ALGORITHM_HMAC, HASH_ALGORITHM_PLAIN } from "./hash"
import { EVIDENCE_HMAC_KEY_ENV, resolveSigningKey } from "./signing"
import { EncryptedFileHandle } from "../storage/encrypted-file"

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
   * HMAC key for verifying tamper-evident package hashes.
   * Omitted, the configured key is used (`ARGUS_EVIDENCE_HMAC_KEY` via
   * `resolveSigningKey()`), so the read path and the write path agree without
   * the caller having to pass anything. Must match the key used when the
   * package was created.
   */
  hmacKey?: string | Buffer
  /**
   * When true, evidence files must also be private on disk: manifests and
   * artifacts must have mode 0600. Plain integrity verification intentionally
   * stays permission-agnostic so historical plaintext packages can still have
   * their cryptographic hashes checked.
   */
  checkPermissions?: boolean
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

export async function verifyPackage(
  baseDir: string,
  engagementId: string,
  packageId: string,
  options?: VerifyPackageOptions,
): Promise<IntegrityReport> {
  if (!/^[\w-]+$/.test(packageId)) {
    return {
      valid: false,
      packageId,
      manifestHash: "",
      computedHash: "",
      hashAlgorithm: "unknown",
      signed: false,
      errors: ["Invalid package ID"],
    }
  }

  const manifestPath = join(baseDir, engagementId, "artifacts", packageId, "manifest.json")

  if (!existsSync(manifestPath)) {
    return {
      valid: false,
      packageId,
      manifestHash: "",
      computedHash: "",
      hashAlgorithm: "unknown",
      signed: false,
      errors: ["Manifest file not found"],
    }
  }

  let manifest: EvidenceManifest
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf-8"))
  } catch (err) {
    return {
      valid: false,
      packageId,
      manifestHash: "",
      computedHash: "",
      hashAlgorithm: "unknown",
      signed: false,
      errors: [`Corrupt manifest JSON: ${(err as Error).message}`],
    }
  }

  const errors: string[] = []
  if (options?.checkPermissions) {
    checkPrivateFile(manifestPath, "manifest.json", errors)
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
  if (declared !== undefined && declared !== HASH_ALGORITHM_PLAIN && declared !== HASH_ALGORITHM_HMAC) {
    errors.push(`Unsupported hash_algorithm: ${String(declared)}`)
  }
  const algorithm =
    declared === HASH_ALGORITHM_HMAC
      ? HASH_ALGORITHM_HMAC
      : declared === undefined || declared === HASH_ALGORITHM_PLAIN
        ? HASH_ALGORITHM_PLAIN
        : "unknown"

  const suppliedKey = options?.hmacKey ?? resolveSigningKey()
  // An empty key is no key: computePackageHash would fall back to plain
  // SHA-256 for it, silently turning a signed package into a mismatch.
  const key = suppliedKey !== null && suppliedKey !== undefined && suppliedKey.length > 0 ? suppliedKey : null

  if (algorithm === HASH_ALGORITHM_HMAC && !key) {
    // Fail closed: a signed package cannot be checked without its key, and
    // reporting it as intact would be an unproven claim about authorship.
    errors.push(
      `Package is signed (hmac-sha256) but no signing key is available — set ${EVIDENCE_HMAC_KEY_ENV}`,
    )
  }
  if (algorithm === HASH_ALGORITHM_PLAIN && key) {
    // A configured key plus an unsigned package means either an old package or
    // a stripped `hash_algorithm`. Neither proves who wrote it.
    errors.push(
      `Package is not signed (hash_algorithm: sha256) but a signing key is configured — authorship cannot be proven`,
    )
  }

  const signed = algorithm === HASH_ALGORITHM_HMAC && key !== null
  const computedHash =
    algorithm === HASH_ALGORITHM_HMAC && !signed
      ? ""
      : computePackageHash(manifest, manifest.artifacts, signed ? key : null)
  const hashValid = computedHash !== "" && computedHash === manifest.package_hash

  // No digest to compare (signed but unverifiable) or an algorithm we refuse
  // was already reported; a bare "mismatch" would only restate that.
  if (!hashValid && computedHash !== "" && algorithm !== "unknown") {
    errors.push("Package hash does not match computed hash")
  }

  return {
    valid: errors.length === 0,
    packageId,
    manifestHash: manifest.package_hash,
    computedHash,
    hashAlgorithm: algorithm,
    signed,
    errors,
  }
}
