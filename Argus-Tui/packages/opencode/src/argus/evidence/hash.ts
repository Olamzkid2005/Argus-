import { createHash, createHmac } from "crypto"
import type { EvidenceManifest, ArtifactEntry, PackageHashAlgorithm } from "./types"
import { parseSigningKey } from "./signing"

/** Unkeyed digest: proves the record is internally consistent. */
export const HASH_ALGORITHM_PLAIN: PackageHashAlgorithm = "sha256"
/** Keyed digest: proves the record was written by the holder of the key. */
export const HASH_ALGORITHM_HMAC: PackageHashAlgorithm = "hmac-sha256"

/**
 * Compute the package_hash for an EvidenceManifest.
 *
 * When an hmacKey is provided, uses HMAC-SHA256 for tamper-evident signing.
 * Without an hmacKey, uses plain SHA-256 (integrity only).
 *
 * Hash = (HMAC-)SHA256(JSON.stringify(manifest, null, 2) + artifact hashes concatenated)
 * The manifest's own package_hash is zeroed out before stringifying so the result
 * is deterministic regardless of the stored hash. Every other manifest field is
 * covered, including `hash_algorithm` — so a signed manifest cannot be relabelled
 * as an unsigned one without breaking the digest.
 *
 * String keys are decoded the same way `resolveSigningKey()` decodes them (hex
 * when the value is all hex digits with an even length, otherwise UTF-8), so
 * the same key text produces the same digest on the write and verify paths.
 *
 * Shared by custody.ts (both writers), verifyPackage, and the tests.
 */
export function computePackageHash(
  manifest: EvidenceManifest,
  artifacts: ArtifactEntry[],
  hmacKey?: string | Buffer | null,
): string {
  const sortedManifest = Object.keys({ ...manifest, package_hash: "" })
    .sort()
    .reduce<Record<string, unknown>>((acc, key) => {
      acc[key] = (manifest as unknown as Record<string, unknown>)[key] ?? ""
      return acc
    }, {})
  sortedManifest.package_hash = ""
  const manifestStr =
    JSON.stringify(sortedManifest, null, 2) +
    artifacts.map((a) => a.hash).join("")

  const key = hmacKey === undefined || hmacKey === null ? null : parseSigningKey(hmacKey)
  if (key && key.length > 0) {
    return createHmac("sha256", key).update(manifestStr).digest("hex")
  }
  return createHash("sha256").update(manifestStr).digest("hex")
}
