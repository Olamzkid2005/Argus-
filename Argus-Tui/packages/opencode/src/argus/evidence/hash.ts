import { createHash, createHmac } from "crypto"
import type { EvidenceManifest, ArtifactEntry, PackageHashAlgorithm } from "./types"
import { decodeKeyMaterial, type SigningKeyInput } from "./signing"

/** Unkeyed digest: proves the record is internally consistent. */
export const HASH_ALGORITHM_PLAIN: PackageHashAlgorithm = "sha256"
/** Keyed digest: proves the record was written by the holder of the key. */
export const HASH_ALGORITHM_HMAC: PackageHashAlgorithm = "hmac-sha256"

/**
 * Compute the package_hash for an EvidenceManifest.
 *
 * When an hmacKey is provided, uses HMAC-SHA256; without one, plain SHA-256.
 * A plain hash detects accidental corruption and naive edits, but anyone who
 * can write the package can recompute it. Only the keyed digest is an
 * authenticity claim.
 *
 * Hash = (HMAC-)SHA256(JSON.stringify(manifest, null, 2) + artifact hashes concatenated)
 * The manifest's own package_hash is zeroed out before stringifying so the result
 * is deterministic regardless of the stored hash. Every other manifest field is
 * covered — provenance, `hash_algorithm` and `signing_key_id` included — so a
 * signed manifest cannot be relabelled as unsigned, re-attributed to another
 * operator, or moved to a different chain link without breaking the digest.
 *
 * String keys are decoded exactly as `resolveSigningKey()` decodes them, so the
 * same configured text produces the same digest on the write and verify paths.
 * Callers should normally pass the decoded `Buffer` from `resolveSigningKey()`
 * or `resolveVerificationKeys()`; a string is accepted for tests and for
 * `computePackageHash()` callers that never touch the environment.
 *
 * Shared by custody.ts (both writers), verifyPackage, and the tests.
 */
export function computePackageHash(
  manifest: EvidenceManifest,
  artifacts: ArtifactEntry[],
  hmacKey?: SigningKeyInput | null,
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

  const key = hmacKey === undefined || hmacKey === null ? null : decodeKeyMaterial(hmacKey).key
  if (key && key.length > 0) {
    return createHmac("sha256", key).update(manifestStr).digest("hex")
  }
  return createHash("sha256").update(manifestStr).digest("hex")
}
