import { describe, it, expect, beforeEach, afterEach } from "bun:test"
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { createHash, createHmac } from "crypto"
import { ArtifactStore } from "../../../../src/argus/evidence/store"
import { verifyPackage } from "../../../../src/argus/evidence/integrity"
import { computePackageHash } from "../../../../src/argus/evidence/hash"
import {
  EVIDENCE_HMAC_KEY_ENV,
  MIN_SIGNING_KEY_BYTES,
  parseSigningKey,
  resolveSigningKey,
} from "../../../../src/argus/evidence/signing"

const HEX_KEY = "1234567890abcdef".repeat(4) // 64 hex chars = 32 bytes
const OTHER_HEX_KEY = "fedcba0987654321".repeat(4)

let baseDir: string
let originalKey: string | undefined

beforeEach(() => {
  baseDir = mkdtempSync(join(tmpdir(), "evidence-signing-test-"))
  originalKey = process.env[EVIDENCE_HMAC_KEY_ENV]
  delete process.env[EVIDENCE_HMAC_KEY_ENV]
})

afterEach(() => {
  if (originalKey === undefined) delete process.env[EVIDENCE_HMAC_KEY_ENV]
  else process.env[EVIDENCE_HMAC_KEY_ENV] = originalKey
  try { rmSync(baseDir, { recursive: true, force: true }) } catch {}
})

function manifestPath(engagementId: string, packageId: string): string {
  return join(baseDir, engagementId, "artifacts", packageId, "manifest.json")
}

describe("evidence signing key resolution", () => {
  it("returns null when no key is configured", () => {
    expect(resolveSigningKey()).toBeNull()
  })

  it("decodes 64 hex characters into 32 bytes", () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    const key = resolveSigningKey()
    expect(key).not.toBeNull()
    expect(key!.length).toBe(32)
    expect(key!.toString("hex")).toBe(HEX_KEY)
  })

  it("decodes a 0x-prefixed hex key", () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = `0x${HEX_KEY}`
    expect(resolveSigningKey()!.toString("hex")).toBe(HEX_KEY)
  })

  it("treats a non-hex value as raw UTF-8 key material", () => {
    const passphrase = "correct horse battery staple"
    process.env[EVIDENCE_HMAC_KEY_ENV] = passphrase
    expect(resolveSigningKey()!.toString("utf-8")).toBe(passphrase)
  })

  it("disables signing when the key is shorter than the minimum", () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = "tooshort"
    expect(parseSigningKey("tooshort").length).toBeLessThan(MIN_SIGNING_KEY_BYTES)
    // Unusable key: refuse to fake a signature rather than sign with 8 bytes.
    expect(resolveSigningKey()).toBeNull()
  })

  it("ignores a blank key", () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = "   "
    expect(resolveSigningKey()).toBeNull()
  })
})

describe("signed evidence packages", () => {
  it("writes an unsigned package with an explicit sha256 label when no key is set", async () => {
    const store = new ArtifactStore(baseDir)
    const manifest = await store.createPackage("eng-plain", "find-1", [])

    expect(manifest.hash_algorithm).toBe("sha256")
    expect(manifest.package_hash).toMatch(/^[0-9a-f]{64}$/)

    const result = await verifyPackage(baseDir, "eng-plain", "find-1")
    expect(result.valid).toBe(true)
    expect(result.hashAlgorithm).toBe("sha256")
    expect(result.signed).toBe(false)
    expect(result.computedHash).toBe(manifest.package_hash)
  })

  it("signs the package hash with HMAC-SHA256 when a key is configured", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    const store = new ArtifactStore(baseDir)
    const manifest = await store.createPackage("eng-signed", "find-1", [], {
      source_tool: "xss_verifier",
      phase: "verify",
    })

    expect(manifest.hash_algorithm).toBe("hmac-sha256")

    const key = Buffer.from(HEX_KEY, "hex")
    expect(manifest.package_hash).toBe(computePackageHash(manifest, [], key))
    // The keyed digest is not the plain digest of the same bytes: an attacker
    // without the key cannot reproduce it.
    expect(manifest.package_hash).not.toBe(computePackageHash(manifest, [], null))
    expect(manifest.package_hash).not.toBe(
      createHash("sha256").update(JSON.stringify(manifest)).digest("hex"),
    )

    // Independent reconstruction, using only the persisted manifest.
    const sorted = {
      artifacts: [],
      created_at: manifest.created_at,
      engagement_id: "eng-signed",
      hash_algorithm: "hmac-sha256",
      operator: manifest.operator,
      package_hash: "",
      package_id: "find-1",
      phase: "verify",
      source_tool: "xss_verifier",
    }
    const expected = createHmac("sha256", key)
      .update(JSON.stringify(sorted, null, 2))
      .digest("hex")
    expect(manifest.package_hash).toBe(expected)

    const result = await verifyPackage(baseDir, "eng-signed", "find-1")
    expect(result.valid).toBe(true)
    expect(result.hashAlgorithm).toBe("hmac-sha256")
    expect(result.signed).toBe(true)
    expect(result.errors).toEqual([])
  })

  it("persists the algorithm so verification does not need to be told", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    await new ArtifactStore(baseDir).createPackage("eng-persist", "find-1", [])

    const stored = JSON.parse(readFileSync(manifestPath("eng-persist", "find-1"), "utf-8"))
    expect(stored.hash_algorithm).toBe("hmac-sha256")
  })

  it("detects provenance edited in a signed manifest", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    await new ArtifactStore(baseDir).createPackage("eng-tamper", "find-1", [], {
      source_tool: "xss_verifier",
    })

    const path = manifestPath("eng-tamper", "find-1")
    const stored = JSON.parse(readFileSync(path, "utf-8"))
    // Re-attributing evidence is the attack the signature exists to catch:
    // without the key the attacker cannot recompute the HMAC.
    stored.source_tool = "manual_report"
    writeFileSync(path, JSON.stringify(stored, null, 2))

    const result = await verifyPackage(baseDir, "eng-tamper", "find-1")
    expect(result.valid).toBe(false)
    expect(result.errors).toContain("Package hash does not match computed hash")
  })

  it("refuses to call a signed package intact when no key is available", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    await new ArtifactStore(baseDir).createPackage("eng-nokey", "find-1", [])

    delete process.env[EVIDENCE_HMAC_KEY_ENV]
    const result = await verifyPackage(baseDir, "eng-nokey", "find-1")

    expect(result.valid).toBe(false)
    expect(result.signed).toBe(false)
    expect(result.computedHash).toBe("")
    expect(result.errors.join(" ")).toContain(EVIDENCE_HMAC_KEY_ENV)
  })

  it("rejects a signed package verified with the wrong key", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    await new ArtifactStore(baseDir).createPackage("eng-wrong", "find-1", [])

    process.env[EVIDENCE_HMAC_KEY_ENV] = OTHER_HEX_KEY
    const result = await verifyPackage(baseDir, "eng-wrong", "find-1")

    expect(result.valid).toBe(false)
    expect(result.signed).toBe(true)
    expect(result.errors).toContain("Package hash does not match computed hash")
  })

  it("reports an unsigned package as unproven once a key is configured", async () => {
    const store = new ArtifactStore(baseDir)
    await store.createPackage("eng-legacy", "find-1", [], {}, { signingKey: null })

    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    const result = await verifyPackage(baseDir, "eng-legacy", "find-1")

    expect(result.valid).toBe(false)
    expect(result.hashAlgorithm).toBe("sha256")
    expect(result.errors.join(" ")).toContain("authorship cannot be proven")
  })

  it("honours an explicit key instead of the environment", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    const explicit = Buffer.from(OTHER_HEX_KEY, "hex")
    const store = new ArtifactStore(baseDir)
    const manifest = await store.createPackage("eng-explicit", "find-1", [], {}, {
      signingKey: explicit,
    })

    expect(manifest.hash_algorithm).toBe("hmac-sha256")
    expect(manifest.package_hash).toBe(computePackageHash(manifest, [], explicit))

    const withExplicit = await verifyPackage(baseDir, "eng-explicit", "find-1", {
      hmacKey: explicit,
    })
    expect(withExplicit.valid).toBe(true)

    // The environment key is a different key and must not validate it.
    const withEnv = await verifyPackage(baseDir, "eng-explicit", "find-1")
    expect(withEnv.valid).toBe(false)
  })

  it("chains signed packages through previous_package_hash", async () => {
    process.env[EVIDENCE_HMAC_KEY_ENV] = HEX_KEY
    const store = new ArtifactStore(baseDir)
    const first = await store.createPackage("eng-chain", "find-a", [])
    const second = await store.createPackage("eng-chain", "find-b", [], {
      source_tool: "bola_verifier",
    })

    expect(second.previous_package_hash).toBe(first.package_hash)
    expect(first.hash_algorithm).toBe("hmac-sha256")
    expect(second.hash_algorithm).toBe("hmac-sha256")

    for (const id of ["find-a", "find-b"]) {
      const result = await verifyPackage(baseDir, "eng-chain", id)
      expect(result.valid).toBe(true)
      expect(result.signed).toBe(true)
    }
  })
})
