/**
 * Authentication key management for evidence packages.
 *
 * `computePackageHash()` has always been able to produce an HMAC-SHA256
 * digest, but nothing ever supplied a key, so every package on disk carried a
 * plain SHA-256 hash: an attacker with write access could edit an artifact or
 * a manifest's provenance and recompute the hash. A plain hash proves the
 * record is internally consistent; a keyed hash (HMAC, a message
 * authentication code under a shared secret — not a public-key signature)
 * proves the record was produced by someone holding the key.
 *
 * This module is the only place that reads key material. The write path
 * (`buildManifest()`), the read path (`verifyPackage()`) and the tests all go
 * through `resolveSigningKey()` / `resolveVerificationKeys()`, so they cannot
 * interpret the environment differently. The decoded bytes — never the
 * configured text — are what `computePackageHash()` receives.
 *
 * ## Accepted encodings
 *
 * The value of `ARGUS_EVIDENCE_HMAC_KEY` is decoded deterministically:
 *
 * | Value                                   | Bytes                    |
 * | --------------------------------------- | ------------------------ |
 * | `hex:<hex digits, even length>`         | hex-decoded              |
 * | `utf8:<text>`                           | UTF-8 bytes of `<text>`  |
 * | `0x<hex digits>`                        | hex-decoded              |
 * | 64 hex characters (no prefix)           | hex-decoded (32 bytes)   |
 * | anything else                           | UTF-8 bytes              |
 *
 * `openssl rand -hex 32` prints 64 lowercase hex characters, so it is decoded
 * as exactly those 32 random bytes. A passphrase that happens to consist of 64
 * hex characters must be prefixed with `utf8:` to be used as text instead.
 * Malformed prefixed values are refused rather than guessed at.
 *
 * ## Strength
 *
 * A key shorter than `MIN_SIGNING_KEY_BYTES` (16 bytes / 128 bits) is refused
 * with a `SigningKeyError`. It is never silently downgraded to an unsigned
 * package: a configured key that cannot be used stops the write (and the
 * verification) instead of producing evidence that only looks protected.
 *
 * ## Rotation
 *
 * Every MAC records `signing_key_id` — a non-secret 16-hex-character
 * fingerprint of the key. The primary key signs new packages. Keys used
 * previously can be kept for verification only in
 * `ARGUS_EVIDENCE_HMAC_KEYS` (newline- or comma-separated). Rotating the
 * primary key therefore keeps older packages verifiable while new ones are
 * signed with the new key. Both variables must be backed up: losing the key a
 * package was signed with makes that package unverifiable forever, because the
 * MAC cannot be recomputed.
 *
 * The key itself is never written to a manifest, a log line, an error message
 * or CLI output. Only its id is.
 */

import { createHash } from "crypto"

/** Primary signing key. Used to sign new packages. */
export const EVIDENCE_HMAC_KEY_ENV = "ARGUS_EVIDENCE_HMAC_KEY"

/** Additional, previously used keys, accepted for verification only. */
export const EVIDENCE_HMAC_RETIRED_KEYS_ENV = "ARGUS_EVIDENCE_HMAC_KEYS"

/** Below this, an HMAC key is guessable; signing is refused rather than faked. */
export const MIN_SIGNING_KEY_BYTES = 16

/** Length (hex characters) of the non-secret key fingerprint. */
export const KEY_ID_LENGTH = 16

/** Key material as supplied by configuration or code. */
export type SigningKeyInput = string | Buffer

/** How the configured text was interpreted. */
export type KeyEncoding = "hex" | "utf8" | "raw"

/** A validated key and its non-secret fingerprint. */
export interface SigningKey {
  key: Buffer
  keyId: string
  encoding: KeyEncoding
}

/** A key plus where it came from, for reporting. */
export interface ResolvedSigningKey extends SigningKey {
  source: "environment" | "retired" | "explicit"
}

/**
 * A configured key cannot be used. The message never contains key material:
 * only lengths, encodings and the variable name are safe to print.
 */
export class SigningKeyError extends Error {
  override readonly name = "SigningKeyError"
}

/** Non-secret fingerprint of a decoded key: first 8 bytes of SHA-256, hex. */
export function keyIdFor(key: Buffer): string {
  return createHash("sha256").update(key).digest("hex").slice(0, KEY_ID_LENGTH)
}

function assertHex(text: string, variable: string): Buffer {
  if (text.length === 0 || text.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(text)) {
    throw new SigningKeyError(
      `${variable} uses the hex: encoding but is not an even-length hexadecimal string`,
    )
  }
  return Buffer.from(text, "hex")
}

/**
 * Decode key material. Never touches the environment and never validates
 * strength, so `computePackageHash()` can accept an already-resolved key
 * without a second policy pass.
 *
 * Throws `SigningKeyError` only for a malformed *explicitly prefixed* value,
 * where guessing would make the encoding ambiguous.
 */
export function decodeKeyMaterial(raw: SigningKeyInput, variable = "signing key"): SigningKey {
  if (Buffer.isBuffer(raw)) {
    return { key: raw, keyId: keyIdFor(raw), encoding: "raw" }
  }

  const trimmed = raw.trim()

  if (trimmed.startsWith("hex:")) {
    const key = assertHex(trimmed.slice(4), variable)
    return { key, keyId: keyIdFor(key), encoding: "hex" }
  }
  if (trimmed.startsWith("utf8:")) {
    const key = Buffer.from(trimmed.slice(5), "utf-8")
    return { key, keyId: keyIdFor(key), encoding: "utf8" }
  }
  if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
    const key = assertHex(trimmed.slice(2), variable)
    return { key, keyId: keyIdFor(key), encoding: "hex" }
  }
  // Unprefixed: 64 hex characters is the documented `openssl rand -hex 32`
  // output. Every other shape is a passphrase, which is also the only way to
  // read a hex-looking passphrase without a `utf8:` prefix.
  if (trimmed.length === 64 && /^[0-9a-fA-F]+$/.test(trimmed)) {
    const key = Buffer.from(trimmed, "hex")
    return { key, keyId: keyIdFor(key), encoding: "hex" }
  }
  const key = Buffer.from(trimmed, "utf-8")
  return { key, keyId: keyIdFor(key), encoding: "utf8" }
}

/**
 * Decode key material and enforce the minimum strength.
 *
 * Returns the decoded bytes and their id; throws `SigningKeyError` for a key
 * that is too short or malformed. Nothing is logged here — callers decide,
 * and the message is safe to print.
 */
export function parseSigningKey(raw: SigningKeyInput, variable = "signing key"): SigningKey {
  const decoded = decodeKeyMaterial(raw, variable)
  if (decoded.key.length < MIN_SIGNING_KEY_BYTES) {
    throw new SigningKeyError(
      `${variable} is only ${decoded.key.length} bytes after ${decoded.encoding === "hex" ? "hex decoding" : "UTF-8 encoding"}; ` +
        `at least ${MIN_SIGNING_KEY_BYTES} are required. Use a 64-hex-character key (the output of \`openssl rand -hex 32\`).`,
    )
  }
  return decoded
}

/**
 * The signing key for new packages, or null when evidence is unsigned.
 *
 * - `undefined`: read `ARGUS_EVIDENCE_HMAC_KEY`; absent or blank means unsigned.
 * - `null`: explicit opt-out. The environment is ignored, so tests and imports
 *   of historical evidence can write an unsigned package in a keyed
 *   environment on purpose.
 * - any other value: that key, source `explicit`.
 *
 * A configured key that is malformed or too short throws. Writing an unsigned
 * package under a key-configured environment would be exactly the silent
 * downgrade this module exists to prevent.
 */
/** `null`, `""` and an empty Buffer all mean "no key", without env fallback. */
function isExplicitOptOut(explicit: SigningKeyInput | null | undefined): boolean {
  if (explicit === null) return true
  if (typeof explicit === "string") return explicit.trim().length === 0
  if (Buffer.isBuffer(explicit)) return explicit.length === 0
  return false
}

export function resolveSigningKey(explicit?: SigningKeyInput | null): ResolvedSigningKey | null {
  if (isExplicitOptOut(explicit)) return null

  if (explicit !== undefined) {
    return { ...parseSigningKey(explicit as SigningKeyInput, "explicit signing key"), source: "explicit" }
  }

  const raw = process.env[EVIDENCE_HMAC_KEY_ENV]
  if (!raw || raw.trim().length === 0) return null
  return {
    ...parseSigningKey(raw, EVIDENCE_HMAC_KEY_ENV),
    source: "environment",
  }
}

/** Split a multi-key variable into individual key values. */
function splitKeyList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
}

/**
 * All keys verification may try: the primary key first, then retired keys.
 *
 * `explicit` behaves like `resolveSigningKey()`'s: `null` means "no keys at
 * all" (no environment fallback), a value means that key only, `undefined`
 * means the environment. Retired keys come from
 * `ARGUS_EVIDENCE_HMAC_KEYS` and are only ever used to verify.
 *
 * Throws `SigningKeyError` when any configured key is unusable — a keyring
 * with a corrupt entry is a configuration error, not something to skip.
 */
export function resolveVerificationKeys(explicit?: SigningKeyInput | null): ResolvedSigningKey[] {
  if (isExplicitOptOut(explicit)) return []
  if (explicit !== undefined) {
    return [
      { ...parseSigningKey(explicit as SigningKeyInput, "explicit signing key"), source: "explicit" },
    ]
  }

  const primary = resolveSigningKey()
  const keys: ResolvedSigningKey[] = primary ? [primary] : []

  const retiredRaw = process.env[EVIDENCE_HMAC_RETIRED_KEYS_ENV]
  if (retiredRaw) {
    for (const entry of splitKeyList(retiredRaw)) {
      keys.push({
        ...parseSigningKey(entry, EVIDENCE_HMAC_RETIRED_KEYS_ENV),
        source: "retired",
      })
    }
  }

  // Deduplicate by fingerprint; the primary key wins.
  const seen = new Set<string>()
  return keys.filter((entry) => {
    if (seen.has(entry.keyId)) return false
    seen.add(entry.keyId)
    return true
  })
}

/**
 * Non-throwing description of the configured keyring, for status output.
 * Contains no key material.
 */
export function signingKeyStatus(): {
  configured: boolean
  usable: boolean
  keyId?: string
  retiredKeyIds: string[]
  error?: string
} {
  const raw = process.env[EVIDENCE_HMAC_KEY_ENV]
  if (!raw || raw.trim().length === 0) {
    return { configured: false, usable: false, retiredKeyIds: [] }
  }
  try {
    const decoded = parseSigningKey(raw, EVIDENCE_HMAC_KEY_ENV)
    let retiredKeyIds: string[] = []
    try {
      retiredKeyIds = resolveVerificationKeys()
        .filter((entry) => entry.source === "retired")
        .map((entry) => entry.keyId)
    } catch {
      // A corrupt retired entry is reported by verification itself; status
      // still reports the primary key as usable.
      retiredKeyIds = []
    }
    return {
      configured: true,
      usable: true,
      keyId: decoded.keyId,
      retiredKeyIds,
    }
  } catch (err) {
    return {
      configured: true,
      usable: false,
      retiredKeyIds: [],
      error: err instanceof Error ? err.message : "signing key is unusable",
    }
  }
}

/**
 * True when a usable signing key is configured. Never throws: an unusable key
 * reports false here and fails loudly where a package is written or verified.
 */
export function isSigningEnabled(): boolean {
  return signingKeyStatus().usable
}
