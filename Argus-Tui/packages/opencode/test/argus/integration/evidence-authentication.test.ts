/**
 * Evidence authentication end to end.
 *
 * Unit coverage proves the key math; this file proves the flows: both writers,
 * the `evidence show` / `evidence verify-package` CLI surfaces, every browser
 * verifier's evidence path, custody metadata surviving a round trip through
 * disk, and the four verification outcomes staying distinct.
 */
import { describe, it, expect, beforeEach, afterEach } from "bun:test"
import { mkdtempSync, writeFileSync, readFileSync, rmSync, readdirSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EvidenceCollector } from "../../../src/argus/evidence/collector"
import { ArtifactStore } from "../../../src/argus/evidence/store"
import { verifyPackage } from "../../../src/argus/evidence/integrity"
import { packageProvenance } from "../../../src/argus/evidence/custody"
import { evidenceCommand } from "../../../src/argus/commands/evidence"
import {
  EVIDENCE_HMAC_KEY_ENV,
  EVIDENCE_HMAC_RETIRED_KEYS_ENV,
  keyIdFor,
} from "../../../src/argus/evidence/signing"
import type { EvidenceManifest } from "../../../src/argus/evidence/types"
import type { EvidencePackage } from "../../../src/argus/shared/types"
import { StoredXSSVerifier } from "../../../src/argus/browser/verifiers/xss"
import { SSRFVerifier } from "../../../src/argus/browser/verifiers/ssrf"
import { LFIVerifier } from "../../../src/argus/browser/verifiers/lfi"
import { JWTVerifier } from "../../../src/argus/browser/verifiers/jwt"
import { BOLAVerifier } from "../../../src/argus/browser/verifiers/bola"
import { PrivilegeEscalationVerifier } from "../../../src/argus/browser/verifiers/priv-esc"
import { SecretsExposureVerifier } from "../../../src/argus/browser/verifiers/secrets"

const TARGET = "https://app.example.com"
const HEX_KEY = "0123456789abcdef".repeat(4)
const OTHER_HEX_KEY = "fedcba9876543210".repeat(4)
const KEY_ID = keyIdFor(Buffer.from(HEX_KEY, "hex"))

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

function readManifest(engagementId: string, packageId: string): EvidenceManifest {
  return JSON.parse(
    readFileSync(join(baseDir, engagementId, "artifacts", packageId, "manifest.json"), "utf-8"),
  )
}

function show(engagementId: string, packageId: string): Promise<string> {
  return evidenceCommand("show", [engagementId, packageId], {
    evidenceBaseDir: baseDir,
    store: {} as never,
  })
}

function verifyCommand(engagementId: string, packageId: string): Promise<string> {
  return evidenceCommand("verify-package", [engagementId, packageId], {
    evidenceBaseDir: baseDir,
    store: {} as never,
  })
}

async function makeSignedPackage(engagementId: string, packageId: string): Promise<EvidenceManifest> {
  const collector = new EvidenceCollector(baseDir)
  const request = await collector.saveRequest(engagementId, packageId, "GET /search?q=x HTTP/1.1")
  return collector.createPackage(engagementId, packageId, [request], {
    source_tool: "collector",
    phase: "verify",
    target_url: `${TARGET}/search?q=x`,
    parent_finding_id: packageId,
  })
}

beforeEach(() => {
  baseDir = mkdtempSync(join(tmpdir(), "evidence-auth-flow-"))
  savedPrimary = process.env[EVIDENCE_HMAC_KEY_ENV]
  savedRetired = process.env[EVIDENCE_HMAC_RETIRED_KEYS_ENV]
  setPrimary(HEX_KEY)
  setRetired(undefined)
})

afterEach(() => {
  setPrimary(savedPrimary)
  setRetired(savedRetired)
  try {
    rmSync(baseDir, { recursive: true, force: true })
  } catch {}
})

// ── Writers ───────────────────────────────────────────────────────────────

describe("signed package creation", () => {
  it("EvidenceCollector produces an authenticated package with custody metadata", async () => {
    const manifest = await makeSignedPackage("eng-flow", "find-1")

    expect(manifest.hash_algorithm).toBe("hmac-sha256")
    expect(manifest.signing_key_id).toBe(KEY_ID)
    expect(manifest.operator).toBeTruthy()
    expect(manifest.source_tool).toBe("collector")
    expect(manifest.phase).toBe("verify")
    expect(manifest.target_url).toBe(`${TARGET}/search?q=x`)
    expect(manifest.parent_finding_id).toBe("find-1")

    const stored = readManifest("eng-flow", "find-1")
    expect(stored.package_hash).toBe(manifest.package_hash)

    const result = await verifyPackage(baseDir, "eng-flow", "find-1")
    expect(result.authenticated).toBe(true)
    expect(result.errors).toEqual([])
  })

  it("ArtifactStore produces an authenticated package", async () => {
    const manifest = await new ArtifactStore(baseDir).createPackage("eng-store", "find-1", [], {
      source_tool: "store",
      phase: "scan",
    })
    expect(manifest.hash_algorithm).toBe("hmac-sha256")

    const result = await verifyPackage(baseDir, "eng-store", "find-1")
    expect(result.authenticated).toBe(true)
  })

  it("both writers reject an unusable key instead of writing unsigned", async () => {
    setPrimary("short")
    await expect(
      new ArtifactStore(baseDir).createPackage("eng-broken", "find-1", []),
    ).rejects.toThrow()
    await expect(
      new EvidenceCollector(baseDir).createPackage("eng-broken", "find-2", []),
    ).rejects.toThrow()
    expect(() => readManifest("eng-broken", "find-1")).toThrow()
  })
})

// ── CLI ───────────────────────────────────────────────────────────────────

describe("evidence show", () => {
  it("reports an authenticated package", async () => {
    await makeSignedPackage("eng-show-auth", "find-1")
    const output = await show("eng-show-auth", "find-1")

    expect(output).toContain("Valid: true")
    expect(output).toContain("Integrity: verified")
    expect(output).toContain(`Authenticity: verified (hmac-sha256, key id ${KEY_ID})`)
    expect(output).toContain("Status: INTACT (AUTHENTICATED)")
    expect(output).not.toContain("TAMPERED")
  })

  it("reports an intact unsigned package as unauthenticated, not tampered", async () => {
    // Written before signing existed, then read in a key-configured environment.
    await new ArtifactStore(baseDir).createPackage("eng-show-legacy", "find-1", [], {}, {
      signingKey: null,
    })
    const output = await show("eng-show-legacy", "find-1")

    expect(output).toContain("Valid: false")
    expect(output).toContain("Integrity: verified")
    expect(output).toContain("Authenticity: unproven")
    expect(output).toContain("Warning:")
    expect(output).toContain("Status: INTACT (UNAUTHENTICATED)")
    expect(output).not.toContain("TAMPERED")
  })

  it("reports a signed package with no key as unverifiable", async () => {
    await makeSignedPackage("eng-show-nokey", "find-1")
    setPrimary(undefined)
    const output = await show("eng-show-nokey", "find-1")

    expect(output).toContain("Valid: false")
    expect(output).toContain(`Authenticity: unavailable (signed with hmac-sha256, key id ${KEY_ID}, no key configured)`)
    expect(output).toContain("Status: UNVERIFIABLE (SIGNING KEY UNAVAILABLE)")
    expect(output).not.toContain("TAMPERED")
  })

  it("reports a package with modified contents as tampered", async () => {
    await makeSignedPackage("eng-show-tamper", "find-1")
    const reqDir = join(baseDir, "eng-show-tamper", "artifacts", "find-1", "requests")
    const [file] = readdirSync(reqDir)
    writeFileSync(join(reqDir, file!), "GET /evil HTTP/1.1")

    const output = await show("eng-show-tamper", "find-1")
    expect(output).toContain("Integrity: failed")
    // The MAC still covers a genuine manifest; the label must say so without
    // implying the package is trustworthy.
    expect(output).toContain("Authenticity: verified for the manifest only")
    expect(output).toContain("artifact bytes were modified")
    expect(output).toContain("Trust: NOT TRUSTWORTHY")
    expect(output).toContain("Status: TAMPERED")
  })
})

describe("evidence verify-package", () => {
  it("authenticates a signed package", async () => {
    await makeSignedPackage("eng-verify-auth", "find-1")
    const output = await verifyCommand("eng-verify-auth", "find-1")

    expect(output).toContain("OK — AUTHENTICATED")
    expect(output).toContain(`key id ${KEY_ID}`)
    expect(output).not.toContain("INVALID")
    expect(output).not.toContain("UNVERIFIABLE")
  })

  it("accepts an unsigned package when no key is configured", async () => {
    await new ArtifactStore(baseDir).createPackage("eng-verify-plain", "find-1", [], {}, {
      signingKey: null,
    })
    setPrimary(undefined)
    const output = await verifyCommand("eng-verify-plain", "find-1")

    expect(output).toContain("OK — INTACT, NOT AUTHENTICATED")
    expect(output).not.toContain("INVALID")
    expect(output).not.toContain("TAMPERED")
  })

  it("does not accept an unsigned package in a key-configured environment", async () => {
    await new ArtifactStore(baseDir).createPackage("eng-verify-legacy", "find-1", [], {}, {
      signingKey: null,
    })
    const output = await verifyCommand("eng-verify-legacy", "find-1")

    expect(output).toContain("INTACT, NOT AUTHENTICATED")
    expect(output).toContain("authorship is unproven")
    expect(output).not.toContain("TAMPERED")
    expect(output).not.toContain("OK — AUTHENTICATED")
  })

  it("reports a signed package without its key as unverifiable", async () => {
    await makeSignedPackage("eng-verify-nokey", "find-1")
    setPrimary(undefined)
    const output = await verifyCommand("eng-verify-nokey", "find-1")

    expect(output).toContain("UNVERIFIABLE")
    expect(output).toContain("needs its signing key")
    expect(output).not.toContain("OK")
  })

  it("reports a wrong key as authentication failure", async () => {
    await makeSignedPackage("eng-verify-wrong", "find-1")
    setPrimary(OTHER_HEX_KEY)
    const output = await verifyCommand("eng-verify-wrong", "find-1")

    expect(output).toContain("INVALID — AUTHENTICATION FAILED")
    expect(output).toContain("Package HMAC does not match")
  })

  it("reports tampered contents as invalid", async () => {
    await makeSignedPackage("eng-verify-tamper", "find-1")
    const reqDir = join(baseDir, "eng-verify-tamper", "artifacts", "find-1", "requests")
    const [file] = readdirSync(reqDir)
    writeFileSync(join(reqDir, file!), "GET /evil HTTP/1.1")

    const output = await verifyCommand("eng-verify-tamper", "find-1")
    expect(output).toContain("INVALID — TAMPERED")
    expect(output).toContain("evidence package not trustworthy")
    expect(output).toContain("Hash mismatch")
  })

  it("still rejects a nonexistent package", async () => {
    const output = await verifyCommand("eng-missing", "find-1")
    expect(output).toContain("INVALID")
    expect(output).toContain("not found")
  })
})

// ── Verifier integrations ─────────────────────────────────────────────────

describe("browser verifier evidence is signed", () => {
  type VerifierFactory = (
    collector: EvidenceCollector,
    engagementId: string,
    findingId: string,
  ) => { collectEvidence(): Promise<EvidencePackage> }

  const expectedTool: Record<string, string> = {
    xss: "stored-xss",
    ssrf: "ssrf",
    lfi: "lfi",
    jwt: "jwt",
    bola: "bola",
    privesc: "privilege-escalation",
    secrets: "secrets-exposure",
  }

  const factories: Record<string, VerifierFactory> = {
    xss: (collector, engagementId, findingId) =>
      new StoredXSSVerifier(
        {} as never,
        {
          url: `${TARGET}/search?q=x`,
          parameter: "q",
          method: "GET",
          encoding: "url",
          victimUrl: `${TARGET}/search?q=x`,
          source: "finding",
          evidenceRef: findingId,
        } as never,
        collector,
        engagementId,
        findingId,
      ),
    ssrf: (collector, engagementId, findingId) =>
      new SSRFVerifier({} as never, TARGET, "/fetch?url=", collector, engagementId, findingId),
    lfi: (collector, engagementId, findingId) =>
      new LFIVerifier({} as never, TARGET, "?file=", collector, engagementId, findingId),
    jwt: (collector, engagementId, findingId) =>
      new JWTVerifier({} as never, TARGET, "/admin", undefined, collector, engagementId, findingId),
    bola: (collector, engagementId, findingId) =>
      new BOLAVerifier(
        {} as never,
        TARGET,
        { resource: { url: `${TARGET}/api/users/1` } } as never,
        collector,
        engagementId,
        findingId,
      ),
    privesc: (collector, engagementId, findingId) =>
      new PrivilegeEscalationVerifier(
        {} as never,
        TARGET,
        ["/admin"],
        { username: "low", password: "low" } as never,
        collector,
        engagementId,
        findingId,
      ),
    secrets: (collector, engagementId, findingId) =>
      new SecretsExposureVerifier(
        {} as never,
        TARGET,
        "/",
        collector,
        engagementId,
        findingId,
      ),
  }

  for (const [key, factory] of Object.entries(factories)) {
    it(`${key} records signed, attributable evidence`, async () => {
      const engagementId = `eng-verifier-${key}`
      const findingId = `find-${key}`
      const collector = new EvidenceCollector(baseDir)

      const verifier = factory(collector, engagementId, findingId)
      const pkg = await verifier.collectEvidence()

      expect(pkg.sourceTool).toBe(expectedTool[key])
      expect(pkg.phase).toBe("verify")
      expect(pkg.parentFindingId).toBe(findingId)
      expect(pkg.signingKeyId).toBe(KEY_ID)
      expect(pkg.packageHash).toBeTruthy()

      const manifest = readManifest(engagementId, findingId)
      expect(manifest.hash_algorithm).toBe("hmac-sha256")
      expect(manifest.source_tool).toBe(expectedTool[key])
      expect(manifest.parent_finding_id).toBe(findingId)
      expect(manifest.package_hash).toBe(pkg.packageHash)

      const result = await verifyPackage(baseDir, engagementId, findingId)
      expect(result.authenticated).toBe(true)
      expect(result.hashAlgorithm).toBe("hmac-sha256")
    })
  }
})

// ── Custody persistence ───────────────────────────────────────────────────

describe("custody metadata round trip", () => {
  it("survives persistence and verification without losing a field", async () => {
    const collector = new EvidenceCollector(baseDir)
    const priorArtifact = await collector.saveLog("eng-custody", "find-prior", "cleanup done")
    await new ArtifactStore(baseDir).createPackage("eng-custody", "find-prior", [priorArtifact], {
      source_tool: "prior",
      phase: "scan",
    })
    const prior = readManifest("eng-custody", "find-prior")

    const artifact = await collector.saveLog("eng-custody", "find-1", "cleanup done")
    const manifest = await collector.createPackage("eng-custody", "find-1", [artifact], {
      source_tool: "stored-xss",
      phase: "verify",
      target_url: `${TARGET}/search?q=x`,
      parent_finding_id: "F-1",
    })

    // Snake-case persisted shape.
    const stored = readManifest("eng-custody", "find-1")
    expect(stored.operator).toBe(manifest.operator)
    expect(stored.source_tool).toBe("stored-xss")
    expect(stored.phase).toBe("verify")
    expect(stored.target_url).toBe(`${TARGET}/search?q=x`)
    expect(stored.parent_finding_id).toBe("F-1")
    expect(stored.previous_package_hash).toBe(prior.package_hash)
    expect(stored.signing_key_id).toBe(KEY_ID)

    // Camel-case in-memory shape: every persisted provenance field maps.
    const provenance = packageProvenance(stored)
    expect(provenance.operator).toBe(manifest.operator!)
    expect(provenance.sourceTool).toBe("stored-xss")
    expect(provenance.phase).toBe("verify")
    expect(provenance.targetUrl).toBe(`${TARGET}/search?q=x`)
    expect(provenance.parentFindingId).toBe("F-1")
    expect(provenance.previousPackageHash).toBe(prior.package_hash)
    expect(provenance.signingKeyId).toBe(KEY_ID)

    // Verification reads the same record and authenticates it.
    const result = await verifyPackage(baseDir, "eng-custody", "find-1")
    expect(result.authenticated).toBe(true)
    expect(result.manifestHash).toBe(manifest.package_hash)
  })

  it("records the operator from the execution environment, not from a caller", async () => {
    const savedOperator = process.env.ARGUS_OPERATOR
    process.env.ARGUS_OPERATOR = "ci-runner"
    try {
      const manifest = await new ArtifactStore(baseDir).createPackage(
        "eng-operator",
        "find-1",
        [],
        { source_tool: "store", operator: "claimed-by-a-model" },
      )
      // An explicit, trusted operator still wins over the environment…
      expect(manifest.operator).toBe("claimed-by-a-model")

      const fromEnv = await new ArtifactStore(baseDir).createPackage("eng-operator-2", "find-1", [])
      // …and with no explicit value the environment is used.
      expect(fromEnv.operator).toBe("ci-runner")
    } finally {
      if (savedOperator === undefined) delete process.env.ARGUS_OPERATOR
      else process.env.ARGUS_OPERATOR = savedOperator
    }
  })

  it("prefers the persisted record over caller-supplied provenance", async () => {
    const manifest = await new ArtifactStore(baseDir).createPackage("eng-precedence", "find-1", [], {
      source_tool: "store",
      phase: "verify",
      parent_finding_id: "F-1",
    })

    const provenance = packageProvenance(manifest, {
      source_tool: "spoofed-tool",
      phase: "spoofed-phase",
      parent_finding_id: "spoofed-finding",
    })
    expect(provenance.sourceTool).toBe("store")
    expect(provenance.phase).toBe("verify")
    expect(provenance.parentFindingId).toBe("F-1")
  })

  it("links each package to the deterministic predecessor", async () => {
    const store = new ArtifactStore(baseDir)
    const first = await store.createPackage("eng-chain", "find-a", [])
    const second = await store.createPackage("eng-chain", "find-b", [])
    const third = await store.createPackage("eng-chain", "find-c", [])

    expect(first.previous_package_hash).toBeUndefined()
    expect(second.previous_package_hash).toBe(first.package_hash)
    expect(third.previous_package_hash).toBe(second.package_hash)

    for (const id of ["find-a", "find-b", "find-c"]) {
      expect((await verifyPackage(baseDir, "eng-chain", id)).authenticated).toBe(true)
    }
  })
})
