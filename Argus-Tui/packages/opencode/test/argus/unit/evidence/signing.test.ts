/**
 * Evidence authentication: key material, signing, and the integrity /
 * authenticity split on verification.
 *
 * These tests exercise the real writers (`ArtifactStore`, `EvidenceCollector`)
 * and the real `verifyPackage()`, not the hashing helper alone. The keyring is
 * driven through the environment exactly as an operator would configure it.
 */
import { describe, it, expect, beforeEach, afterEach } from "bun:test"
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync, mkdirSync, readdirSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { createHash } from "crypto"
import { ArtifactStore } from "../../../../src/argus/evidence/store"
import { EvidenceCollector } from "../../../../src/argus/evidence/collector"
import { verifyPackage } from "../../../../src/argus/evidence/integrity"
import { computePackageHash } from "../../../../src/argus/evidence/hash"
import type { ArtifactEntry, EvidenceManifest } from "../../../../src/argus/evidence/types"
import {
  EVIDENCE_HMAC_KEY_ENV,
  EVIDENCE_HMAC_RETIRED_KEYS_ENV,
  MIN_SIGNING_KEY_BYTES,
  SigningKeyError,
  decodeKeyMaterial,
  keyIdFor,
  parseSigningKey,
  resolveSigningKey,
  resolveVerificationKeys,
  signingKeyStatus,
} from "../../../../src/argus/evidence/signing"

const HEX_KEY = "0123456789abcdef".repeat(4) // 64 hex chars = 32 bytes
const OTHER_HEX_KEY = "fedcba9876543210".repeat(4)
const PASSPHRASE = "correct horse battery staple"

let baseDir: string
let savedPrimary: string | undefined
let savedRetired: string | undefined

function setPrimary(value?: string): void {
  if (value === undefined) delete process.env[EVIDENCE_HMAC_KEY_ENV]
  else process.env[EVIDENCE_HMAC_KEY_ENV] = value
}

function setRetired(value?: string): void {
  if (value === undefined) delete process.env[EVIDENCE_HMAC_RETIRED_KEYS_ENV]
  else process.env[EVIDENCE_HMAC_RETIRED_KEYS_ENV] = value
}

function manifestPath(engagementId: string, packageId: string): string {
  return join(baseDir, engagementId, "artifacts", packageId, "manifest.json")
}

beforeEach(() => {
  baseDir = mkdtempSync(join(tmpdir(), "evidence-signing-test-"))
  savedPrimary = process.env[EVIDENCE_HMAC_KEY_ENV]
  savedRetired = process.env[EVIDENCE_HMAC_RETIRED_KEYS_ENV]
  setPrimary(undefined)
  setRetired(undefined)
})

afterEach(() => {
  setPrimary(savedPrimary)
  setRetired(savedRetired)
  try {
    rmSync(baseDir, { recursive: true, force: true })
  } catch {}
})

// ── Key material ──────────────────────────────────────────────────────────

describe("signing key material", () => {
  it("returns no key when nothing is configured", () => {
    expect(resolveSigningKey()).toBeNull()
    expect(resolveVerificationKeys()).toEqual([])
  })

  it("treats a blank value as no key", () => {
    setPrimary("   ")
    expect(resolveSigningKey()).toBeNull()
  })

  it("decodes exactly the 32 bytes printed by `openssl rand -hex 32`", () => {
    setPrimary(HEX_KEY)
    const resolved = resolveSigningKey()
    expect(resolved).not.toBeNull()
    expect(resolved!.key.toString("hex")).toBe(HEX_KEY)
    expect(resolved!.key.length).toBe(32)
    expect(resolved!.encoding).toBe("hex")
    expect(resolved!.source).toBe("environment")
  })

  it("computes a stable, non-secret key id", () => {
    const decoded = parseSigningKey(HEX_KEY)
    expect(decoded.keyId).toMatch(/^[0-9a-f]{16}$/)
    expect(decoded.keyId).toBe(keyIdFor(Buffer.from(HEX_KEY, "hex")))
    expect(decoded.keyId).not.toContain(HEX_KEY)
  })

  it("accepts a 0x-prefixed hex key", () => {
    expect(resolveSigningKey(`0x${HEX_KEY}`)!.key.toString("hex")).toBe(HEX_KEY)
  })

  it("accepts an explicit hex: prefix and refuses malformed hex", () => {
    expect(decodeKeyMaterial(`hex:${HEX_KEY}`).key.toString("hex")).toBe(HEX_KEY)
    expect(() => decodeKeyMaterial("hex:not-hex")).toThrow(SigningKeyError)
    expect(() => decodeKeyMaterial("0x123")).toThrow(SigningKeyError)
  })

  it("uses a passphrase as UTF-8 bytes", () => {
    const resolved = parseSigningKey(PASSPHRASE)
    expect(resolved.key.toString("utf-8")).toBe(PASSPHRASE)
    expect(resolved.encoding).toBe("utf8")
  })

  it("requires utf8: to use a hex-looking passphrase as text instead of a key", () => {
    const asHex = decodeKeyMaterial(HEX_KEY)
    const asText = decodeKeyMaterial(`utf8:${HEX_KEY}`)
    expect(asHex.key.length).toBe(32)
    expect(asText.key.length).toBe(64)
    expect(asHex.keyId).not.toBe(asText.keyId)
  })

  it("refuses a key below the minimum strength instead of signing with it", () => {
    expect(() => parseSigningKey("tooshort")).toThrow(SigningKeyError)
    try {
      parseSigningKey("tooshort")
    } catch (err) {
      expect((err as Error).message).toContain(String(MIN_SIGNING_KEY_BYTES))
      // The message names the problem, never the secret.
      expect((err as Error).message).not.toContain("tooshort")
    }
  })

  it("refuses an unusable environment key rather than returning null", () => {
    setPrimary("tooshort")
    expect(() => resolveSigningKey()).toThrow(SigningKeyError)
    expect(() => resolveVerificationKeys()).toThrow(SigningKeyError)
  })

  it("lets an explicit key override the environment, and null opt out of it", () => {
    setPrimary(HEX_KEY)
    const explicit = Buffer.from(OTHER_HEX_KEY, "hex")
    expect(resolveSigningKey(explicit)!.key.equals(explicit)).toBe(true)
    expect(resolveSigningKey(null)).toBeNull()
    expect(resolveVerificationKeys(null)).toEqual([])
    expect(resolveVerificationKeys("").length).toBe(0)
  })

  it("reads retired keys for verification, primary first and deduplicated", () => {
    setPrimary(HEX_KEY)
    setRetired(`${OTHER_HEX_KEY}\n${HEX_KEY}`)
    const keys = resolveVerificationKeys()
    expect(keys.map((entry) => entry.keyId)).toEqual([
      keyIdFor(Buffer.from(HEX_KEY, "hex")),
      keyIdFor(Buffer.from(OTHER_HEX_KEY, "hex")),
    ])
  })

  it("refuses a corrupt retired key instead of skipping it", () => {
    setPrimary(HEX_KEY)
    setRetired("short")
    expect(() => resolveVerificationKeys()).toThrow(SigningKeyError)
  })

  it("reports key status without throwing and without leaking the key", () => {
    expect(signingKeyStatus()).toMatchObject({ configured: false, usable: false })

    setPrimary("tooshort")
    const broken = signingKeyStatus()
    expect(broken.configured).toBe(true)
    expect(broken.usable).toBe(false)
    expect(broken.error).toBeDefined()
    expect(JSON.stringify(broken)).not.toContain("tooshort")

    setPrimary(HEX_KEY)
    expect(signingKeyStatus()).toMatchObject({
      configured: true,
      usable: true,
      keyId: keyIdFor(Buffer.from(HEX_KEY, "hex")),
    })
  })
})

// ── Writes ────────────────────────────────────────────────────────────────

describe("package writers", () => {
  it("ArtifactStore signs with HMAC-SHA256 when a key is configured", async () => {
    setPrimary(HEX_KEY)
    const manifest = await new ArtifactStore(baseDir).createPackage("eng-store", "find-1", [], {
      source_tool: "store-test",
      phase: "verify",
    })

    expect(manifest.hash_algorithm).toBe("hmac-sha256")
    expect(manifest.signing_key_id).toBe(keyIdFor(Buffer.from(HEX_KEY, "hex")))
    expect(manifest.package_hash).toBe(
      computePackageHash(manifest, [], Buffer.from(HEX_KEY, "hex")),
    )
    // A keyed digest is not the plain digest of the same bytes.
    expect(manifest.package_hash).not.toBe(computePackageHash(manifest, [], null))

    const result = await verifyPackage(baseDir, "eng-store", "find-1")
    expect(result.valid).toBe(true)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("verified")
    expect(result.authenticated).toBe(true)
    expect(result.errors).toEqual([])
  })

  it("EvidenceCollector signs the same way as ArtifactStore", async () => {
    setPrimary(HEX_KEY)
    const collector = new EvidenceCollector(baseDir)
    const collectedArtifact = await collector.saveRequest("eng-both", "find-1", "GET / HTTP/1.1")
    const viaCollector = await collector.createPackage("eng-both", "find-1", [collectedArtifact], {
      source_tool: "collector-test",
      phase: "scan",
    })

    // The store writes the manifest only; its package gets an artifact written
    // through the same collector helpers so both packages are complete.
    const storeArtifact = await new EvidenceCollector(baseDir).saveRequest(
      "eng-both-2",
      "find-1",
      "GET / HTTP/1.1",
    )
    const viaStore = await new ArtifactStore(baseDir).createPackage(
      "eng-both-2",
      "find-1",
      [storeArtifact],
      { source_tool: "collector-test", phase: "scan" },
    )

    // Same inputs, same authentication semantics: algorithm and key id match,
    // and both verify as authenticated.
    expect(viaCollector.hash_algorithm).toBe("hmac-sha256")
    expect(viaCollector.hash_algorithm).toBe(viaStore.hash_algorithm)
    expect(viaCollector.signing_key_id).toBe(viaStore.signing_key_id)

    for (const engagementId of ["eng-both", "eng-both-2"]) {
      const result = await verifyPackage(baseDir, engagementId, "find-1")
      expect(result.errors).toEqual([])
      expect(result.authenticated).toBe(true)
      expect(result.hashAlgorithm).toBe("hmac-sha256")
    }
  })

  it("writes an unsigned package when no key is configured", async () => {
    const manifest = await new ArtifactStore(baseDir).createPackage("eng-plain", "find-1", [])
    expect(manifest.hash_algorithm).toBe("sha256")
    expect(manifest.signing_key_id).toBeUndefined()

    const result = await verifyPackage(baseDir, "eng-plain", "find-1")
    expect(result.valid).toBe(true)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("unproven")
    expect(result.authenticated).toBe(false)
  })

  it("honours an explicit null as a deliberate unsigned write", async () => {
    setPrimary(HEX_KEY)
    const manifest = await new ArtifactStore(baseDir).createPackage("eng-opt-out", "find-1", [], {}, {
      signingKey: null,
    })
    expect(manifest.hash_algorithm).toBe("sha256")
    expect(manifest.signing_key_id).toBeUndefined()
  })

  it("refuses to write at all when the configured key is unusable", async () => {
    setPrimary("tooshort")
    const store = new ArtifactStore(baseDir)
    await expect(store.createPackage("eng-broken", "find-1", [])).rejects.toThrow(SigningKeyError)
    // No unsigned package may be left behind as a silent fallback.
    expect(existsSync(manifestPath("eng-broken", "find-1"))).toBe(false)
  })
})

// ── Verification outcomes ─────────────────────────────────────────────────

describe("verification outcomes", () => {
  it("authenticates a signed package with the correct key", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-ok", "find-1", [])

    const result = await verifyPackage(baseDir, "eng-ok", "find-1")
    expect(result.authenticated).toBe(true)
    expect(result.authenticity).toBe("verified")
    expect(result.keyId).toBe(keyIdFor(Buffer.from(HEX_KEY, "hex")))
    expect(result.valid).toBe(true)
  })

  it("fails a signed package verified with a different key, without calling it tampered", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-wrong", "find-1", [])

    setPrimary(OTHER_HEX_KEY)
    const result = await verifyPackage(baseDir, "eng-wrong", "find-1")

    expect(result.valid).toBe(false)
    expect(result.signed).toBe(true)
    expect(result.integrity).toBe("unknown")
    expect(result.authenticity).toBe("failed")
    expect(result.authenticated).toBe(false)
    expect(result.errors.join(" ")).toContain("Package HMAC does not match")
    expect(result.errors.join(" ")).toContain("modified")
    // Diagnostics identify the keys involved by id, never by value.
    expect(result.errors.join(" ")).toContain(keyIdFor(Buffer.from(HEX_KEY, "hex")))
    expect(result.errors.join(" ")).not.toContain(OTHER_HEX_KEY)
    expect(result.errors.join(" ")).not.toContain(HEX_KEY)
  })

  it("fails closed when a signed package has no key available", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-nokey", "find-1", [])

    setPrimary(undefined)
    const result = await verifyPackage(baseDir, "eng-nokey", "find-1")

    expect(result.valid).toBe(false)
    expect(result.signed).toBe(true)
    expect(result.authenticity).toBe("unavailable")
    expect(result.integrity).toBe("unknown")
    expect(result.authenticated).toBe(false)
    // No digest is produced, so nothing can be mistaken for a match.
    expect(result.computedHash).toBe("")
    expect(result.errors.join(" ")).toContain(EVIDENCE_HMAC_KEY_ENV)
  })

  it("never falls back to plain SHA-256 for a signed package given no key", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-nofallback", "find-1", [])

    // Even with the environment key present, an explicit opt-out must mean
    // "no key", not "check it as an unsigned package".
    const result = await verifyPackage(baseDir, "eng-nofallback", "find-1", { hmacKey: null })
    expect(result.authenticity).toBe("unavailable")
    expect(result.authenticity).not.toBe("unproven")
    expect(result.valid).toBe(false)
  })

  it("verifies with a retired key after rotation", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-rotate", "find-1", [])

    // Rotate: new primary, old key retained for verification only.
    setPrimary(OTHER_HEX_KEY)
    setRetired(HEX_KEY)
    const result = await verifyPackage(baseDir, "eng-rotate", "find-1")

    expect(result.authenticated).toBe(true)
    expect(result.keyId).toBe(keyIdFor(Buffer.from(HEX_KEY, "hex")))
  })

  it("reports a legacy unsigned package as intact and unproven, not tampered", async () => {
    const manifest = await new ArtifactStore(baseDir).createPackage("eng-legacy", "find-1", [], {}, {
      signingKey: null,
    })

    const withoutKey = await verifyPackage(baseDir, "eng-legacy", "find-1")
    expect(withoutKey.valid).toBe(true)
    expect(withoutKey.integrity).toBe("verified")
    expect(withoutKey.authenticity).toBe("unproven")
    expect(withoutKey.errors).toEqual([])

    // In a key-configured environment the package is still intact, but it is
    // not accepted and it is not called tampered.
    setPrimary(HEX_KEY)
    const withKey = await verifyPackage(baseDir, "eng-legacy", "find-1")
    expect(withKey.valid).toBe(false)
    expect(withKey.integrity).toBe("verified")
    expect(withKey.authenticity).toBe("unproven")
    expect(withKey.errors).toEqual([])
    expect(withKey.warnings.join(" ")).toContain("authorship is unproven")
    expect(withKey.manifestHash).toBe(manifest.package_hash)
    expect(withKey.computedHash).toBe(manifest.package_hash)
  })

  it("reads a manifest written before hash_algorithm existed as plain SHA-256", async () => {
    const engagementId = "eng-pre-field"
    const packageId = "find-1"
    const dir = join(baseDir, engagementId, "artifacts", packageId)
    mkdirSync(join(dir, "requests"), { recursive: true })
    const content = "GET /legacy HTTP/1.1"
    writeFileSync(join(dir, "requests", "req.txt"), content)
    const artifacts: ArtifactEntry[] = [
      {
        path: "requests/req.txt",
        hash: createHash("sha256").update(content).digest("hex"),
        type: "request",
        size_bytes: content.length,
      },
    ]
    const manifest: EvidenceManifest = {
      package_id: packageId,
      engagement_id: engagementId,
      created_at: "2026-01-01T00:00:00.000Z",
      artifacts,
      package_hash: "",
    }
    // Pre-field manifests were hashed exactly this way.
    manifest.package_hash = computePackageHash(manifest, artifacts, null)
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2))

    const result = await verifyPackage(baseDir, engagementId, packageId)
    expect(result.hashAlgorithm).toBe("sha256")
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("unproven")
    expect(result.valid).toBe(true)
  })

  it("refuses an algorithm it does not implement", async () => {
    await new ArtifactStore(baseDir).createPackage("eng-algo", "find-1", [])
    const path = manifestPath("eng-algo", "find-1")
    const manifest = JSON.parse(readFileSync(path, "utf-8"))
    manifest.hash_algorithm = "sha1-with-mac"
    writeFileSync(path, JSON.stringify(manifest, null, 2))

    const result = await verifyPackage(baseDir, "eng-algo", "find-1")
    expect(result.hashAlgorithm).toBe("unknown")
    expect(result.integrity).toBe("unknown")
    expect(result.authenticity).toBe("unknown")
    expect(result.valid).toBe(false)
    expect(result.errors.join(" ")).toContain("Unsupported hash_algorithm")
  })
})

// ── Tamper matrix ─────────────────────────────────────────────────────────

describe("tampering with a signed package", () => {
  const METADATA_FIELDS = [
    "operator",
    "source_tool",
    "phase",
    "target_url",
    "parent_finding_id",
    "previous_package_hash",
    "created_at",
    "package_id",
    "signing_key_id",
  ] as const

  async function signedFixture(engagementId: string): Promise<void> {
    setPrimary(HEX_KEY)
    const collector = new EvidenceCollector(baseDir)
    // A prior package gives the fixture a real previous_package_hash link.
    await new ArtifactStore(baseDir).createPackage(engagementId, "find-prior", [])
    const artifact = await collector.saveResponse(engagementId, "find-1", "HTTP/1.1 200 OK")
    await collector.createPackage(engagementId, "find-1", [artifact], {
      source_tool: "xss",
      phase: "verify",
      target_url: "https://app.example.com/search",
      parent_finding_id: "F-1",
    })
  }

  for (const field of METADATA_FIELDS) {
    it(`invalidates the HMAC when ${field} is modified`, async () => {
      const engagementId = `eng-tamper-${field}`
      await signedFixture(engagementId)

      const path = manifestPath(engagementId, "find-1")
      const stored = JSON.parse(readFileSync(path, "utf-8")) as Record<string, unknown>
      expect(stored[field]).toBeDefined()
      stored[field] = `${String(stored[field])}-edited`
      writeFileSync(path, JSON.stringify(stored, null, 2))

      const result = await verifyPackage(baseDir, engagementId, "find-1")
      expect(result.authenticated).toBe(false)
      expect(result.valid).toBe(false)
      // No key-less attacker can re-authenticate the edited record.
      expect(result.authenticity).toBe("failed")
    })
  }

  it("invalidates the HMAC when a manifest is relabelled as unsigned", async () => {
    await signedFixture("eng-downgrade")
    const path = manifestPath("eng-downgrade", "find-1")
    const stored = JSON.parse(readFileSync(path, "utf-8"))
    stored.hash_algorithm = "sha256"
    writeFileSync(path, JSON.stringify(stored, null, 2))

    const result = await verifyPackage(baseDir, "eng-downgrade", "find-1")
    expect(result.hashAlgorithm).toBe("sha256")
    expect(result.integrity).toBe("failed")
    expect(result.valid).toBe(false)
  })

  it("detects modified artifact contents", async () => {
    await signedFixture("eng-artifact")
    const reqDir = join(baseDir, "eng-artifact", "artifacts", "find-1", "responses")
    const [file] = readdirSync(reqDir)
    writeFileSync(join(reqDir, file!), "HTTP/1.1 500 tampered")

    const result = await verifyPackage(baseDir, "eng-artifact", "find-1")
    expect(result.valid).toBe(false)
    // The manifest is still the one the key holder signed; the artifact no
    // longer matches it. Integrity catches that, authenticity does not need to.
    expect(result.authenticity).toBe("verified")
    expect(result.authenticated).toBe(false)
    expect(result.integrity).toBe("failed")
    expect(result.errors.join(" ")).toContain("Hash mismatch")
  })
})

// ── Secret containment ────────────────────────────────────────────────────

describe("secret containment", () => {
  it("never writes the key into manifest, results or errors", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-secret", "find-1", [], {
      source_tool: "secret-test",
    })

    const onDisk = readFileSync(manifestPath("eng-secret", "find-1"), "utf-8")
    expect(onDisk).not.toContain(HEX_KEY)
    expect(onDisk).toContain(keyIdFor(Buffer.from(HEX_KEY, "hex")))

    setPrimary(OTHER_HEX_KEY)
    setRetired(HEX_KEY)
    const ok = await verifyPackage(baseDir, "eng-secret", "find-1")
    setRetired(undefined)
    const bad = await verifyPackage(baseDir, "eng-secret", "find-1")

    for (const report of [ok, bad]) {
      const serialized = JSON.stringify(report)
      expect(serialized).not.toContain(HEX_KEY)
      expect(serialized).not.toContain(OTHER_HEX_KEY)
    }
  })

  it("never writes the passphrase into a manifest", async () => {
    setPrimary(PASSPHRASE)
    await new ArtifactStore(baseDir).createPackage("eng-pass", "find-1", [])
    const onDisk = readFileSync(manifestPath("eng-pass", "find-1"), "utf-8")
    expect(onDisk).not.toContain(PASSPHRASE)
  })
})

describe("verification fail-closed and constant-time comparison", () => {
  it("accepts an intact unsigned package in an unkeyed environment", async () => {
    setPrimary(undefined)
    await new ArtifactStore(baseDir).createPackage("eng-unkeyed", "find-1", [])

    const result = await verifyPackage(baseDir, "eng-unkeyed", "find-1")
    expect(result.valid).toBe(true)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("unproven")
  })

  it("rejects an intact unsigned package when a valid HMAC key is configured", async () => {
    setPrimary(undefined)
    await new ArtifactStore(baseDir).createPackage("eng-unsigned-keyed", "find-1", [])

    setPrimary(HEX_KEY)
    const result = await verifyPackage(baseDir, "eng-unsigned-keyed", "find-1")
    expect(result.valid).toBe(false)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("unproven")
  })

  it("fails closed for an intact unsigned package when the configured HMAC key is malformed", async () => {
    setPrimary(undefined)
    await new ArtifactStore(baseDir).createPackage("eng-unsigned-malformed", "find-1", [])

    setPrimary("hex:not-valid-hex")
    const result = await verifyPackage(baseDir, "eng-unsigned-malformed", "find-1")
    expect(result.valid).toBe(false)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("unavailable")
    expect(result.errors.join(" ")).toContain("unusable")
  })

  it("fails closed for an intact unsigned package when the configured HMAC key is too short", async () => {
    setPrimary(undefined)
    await new ArtifactStore(baseDir).createPackage("eng-unsigned-short", "find-1", [])

    setPrimary("too-short")
    const result = await verifyPackage(baseDir, "eng-unsigned-short", "find-1")
    expect(result.valid).toBe(false)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("unavailable")
    expect(result.errors.join(" ")).toContain("unusable")
  })

  it("verifies a correctly signed package with the correct key", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-signed-ok", "find-1", [])

    const result = await verifyPackage(baseDir, "eng-signed-ok", "find-1")
    expect(result.valid).toBe(true)
    expect(result.integrity).toBe("verified")
    expect(result.authenticity).toBe("verified")
    expect(result.authenticated).toBe(true)
  })

  it("rejects a signed package with an incorrect key", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-signed-wrong", "find-1", [])

    setPrimary(OTHER_HEX_KEY)
    const result = await verifyPackage(baseDir, "eng-signed-wrong", "find-1")
    expect(result.valid).toBe(false)
    expect(result.authenticity).toBe("failed")
    expect(result.authenticated).toBe(false)
  })

  it("handles a malformed stored digest without throwing", async () => {
    setPrimary(HEX_KEY)
    await new ArtifactStore(baseDir).createPackage("eng-bad-digest", "find-1", [])

    const path = manifestPath("eng-bad-digest", "find-1")
    const stored = JSON.parse(readFileSync(path, "utf-8")) as Record<string, unknown>
    stored.package_hash = "not-valid-hex-digest!"
    writeFileSync(path, JSON.stringify(stored, null, 2))

    const result = await verifyPackage(baseDir, "eng-bad-digest", "find-1")
    expect(result.valid).toBe(false)
    expect(result.authenticity).toBe("failed")
    expect(result.authenticated).toBe(false)
  })
})
