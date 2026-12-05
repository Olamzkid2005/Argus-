/**
 * Signing key management for evidence packages.
 *
 * `computePackageHash()` has always been able to produce an HMAC-SHA256
 * digest, but nothing ever supplied a key, so every package on disk carried a
 * plain SHA-256 hash: an attacker with write access could edit an artifact or
 * a manifest's provenance and recompute the hash. A hash proves the records
 * agree with each other; only a keyed hash proves *who* produced them.
 *
 * The key is resolved from one place — `ARGUS_EVIDENCE_HMAC_KEY` — and the
 * same resolver is used by the write path (`buildManifest()`) and the read
 * path (`verifyPackage()`), so the two cannot drift apart. A signed package
 * records `hash_algorithm: "hmac-sha256"` in the manifest, which is itself
 * covered by the hash: stripping the field changes the digest, so removing
 * the signature to fall back to plain SHA-256 is detected rather than
 * silently trusted.
 *
 * Key format: 64 hex characters (32 random bytes, recommended) or a passphrase
 * of at least 16 bytes. A value that is all hex digits with an even length is
 * decoded as hex; anything else is used as raw UTF-8 bytes. The key is never
 * written to disk, logged, or included in a manifest.
 */

/** Environment variable holding the evidence signing key. */
export const EVIDENCE_HMAC_KEY_ENV = "ARGUS_EVIDENCE_HMAC_KEY"

/** Below this, an HMAC key is guessable; signing is refused rather than faked. */
export const MIN_SIGNING_KEY_BYTES = 16

/** Key material passed to `computePackageHash()`; hex or a raw passphrase. */
export type SigningKeyInput = string | Buffer

let warnedUnusableKey = false

/**
 * Decode key material. Hex in, bytes out; anything else is treated as the raw
 * UTF-8 bytes of the passphrase. Never throws.
 */
export function parseSigningKey(raw: SigningKeyInput): Buffer {
  if (Buffer.isBuffer(raw)) return raw
  const trimmed = raw.trim()
  const hex = /^0[xX]/.test(trimmed) ? trimmed.slice(2) : trimmed
  if (hex.length > 0 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex)) {
    return Buffer.from(hex, "hex")
  }
  return Buffer.from(trimmed, "utf-8")
}

/**
 * The configured signing key, or null when evidence is unsigned.
 *
 * Resolved per call (not cached at module load) so a long-running process can
 * be re-keyed and so tests can set the variable after import — the same
 * approach `keychainServiceName()` uses for the encryption keychain.
 *
 * A key that is too short disables signing instead of failing collection:
 * losing evidence because of a misconfigured environment is worse than
 * recording an unsigned package with a loud error. The error is printed once
 * per process so a collection loop cannot flood the log.
 */
export function resolveSigningKey(): Buffer | null {
  const raw = process.env[EVIDENCE_HMAC_KEY_ENV]
  if (!raw || raw.trim().length === 0) return null

  const key = parseSigningKey(raw)
  if (key.length < MIN_SIGNING_KEY_BYTES) {
    if (!warnedUnusableKey) {
      warnedUnusableKey = true
      console.error(
        `[evidence] ${EVIDENCE_HMAC_KEY_ENV} is only ${key.length} bytes; ` +
          `at least ${MIN_SIGNING_KEY_BYTES} are required. Evidence packages are being written ` +
          `UNSIGNED (plain SHA-256). Set a 64-hex-character key to sign them.`,
      )
    }
    return null
  }
  return key
}

/**
 * True when signing is configured. Callers that report provenance use this to
 * state whether the operator can expect signed packages.
 */
export function isSigningEnabled(): boolean {
  return resolveSigningKey() !== null
}
