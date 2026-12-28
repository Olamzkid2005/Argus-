import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "../../../src/argus/engagement/store"
import { EncryptionManager } from "../../../src/argus/storage/encryption"
import {
  EncryptedDbHandle,
  sweepEngagementScratchFiles,
  sweepEngagementsDir,
} from "../../../src/argus/storage/encrypted-db"
import { StoragePaths } from "../../../src/argus/storage/paths"
import { CredentialStore } from "../../../src/argus/engagement/credentials"
import { initEncryptionManager, destroyEncryptionManager } from "../helpers/encryption-test-utils"

let root: string

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "argus-fail-closed-"))
})

afterAll(async () => {
  try { await destroyEncryptionManager() } catch { /* best-effort */ }
  try { rmSync(root, { recursive: true, force: true }) } catch { /* best-effort */ }
})

const savedEnv = process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
afterEach(async () => {
  if (savedEnv === undefined) delete process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
  else process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK = savedEnv
  try { await destroyEncryptionManager() } catch { /* best-effort */ }
})

function makeStore(name: string): EngagementStore {
  return new EngagementStore(join(root, `${name}.db`))
}

function finding(id: string) {
  return {
    id,
    title: "Finding",
    severity: 3,
    confidence: 2,
    status: "PENDING" as const,
    description: "test",
    tool: "nuclei",
    phase: "phase-1",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  }
}

describe("missing encryption key blocks protected writes", () => {
  test("default configuration refuses plaintext rather than silently downgrading", async () => {
    await destroyEncryptionManager()
    delete process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
    EngagementStore.encryptionEnabled = true
    const store = makeStore("blocked")
    try {
      const eng = store.createEngagement("https://blocked.example.test", "assessment")
      expect(() => store.saveFindings(eng.id, [finding("f-blocked")])).toThrow(
        /Refusing to write plaintext/,
      )
    } finally {
      store.close()
    }
  })

  test("explicit operator override allows the legacy plaintext path", async () => {
    await destroyEncryptionManager()
    process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK = "1"
    EngagementStore.encryptionEnabled = true
    const store = makeStore("override")
    try {
      const eng = store.createEngagement("https://override.example.test", "assessment")
      store.saveFindings(eng.id, [finding("f-override")])
      expect(store.getFindings(eng.id)).toHaveLength(1)
      expect(store.getEngagement(eng.id)?.storageVersion).toBe(2)
    } finally {
      store.close()
    }
  })

  test("with a key, a new engagement database is encrypted from the first write", async () => {
    const key = await initEncryptionManager()
    EngagementStore.encryptionEnabled = true
    const store = makeStore("encrypted")
    try {
      const eng = store.createEngagement("https://encrypted.example.test", "assessment")
      store.saveFindings(eng.id, [finding("f-encrypted")])
      expect(store.getEngagement(eng.id)?.storageVersion).toBe(3)

      // Flush by closing all cached handles, then inspect the file on disk.
      ;(store as unknown as { _closeAllEngagementDbs(): void })._closeAllEngagementDbs()
      const dbPath = StoragePaths.engagementDbPath(eng.id)
      expect(existsSync(dbPath)).toBe(true)
      const raw = readFileSync(dbPath)
      expect(raw.subarray(0, 16).toString("hex")).not.toBe("53514c69746520666f726d6174203300")
      expect(() =>
        EncryptionManager.decryptEngagementDb(raw, key, eng.id),
      ).not.toThrow()
    } finally {
      store.close()
    }
  })
})

describe("credential writes", () => {
  test("refuse plaintext credentials without a key or explicit override", async () => {
    await destroyEncryptionManager()
    delete process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
    const store = new CredentialStore(join(root, "creds.json"))
    expect(() =>
      store.save({ roles: { admin: { username: "a", password: "pw" } } }),
    ).toThrow(/Refusing to write credentials in plaintext/)
  })
})

describe("crash recovery of decrypted scratch files", () => {
  test("a scratch file whose owner PID is dead is swept immediately", () => {
    const dir = join(root, "engagements", "ENG-dead-owner")
    const path = join(dir, "engagement.db")
    const scratch = path + ".decrypted"
    mkdirSync(dir, { recursive: true })
    writeFileSync(path, "encrypted")
    writeFileSync(scratch, "plaintext from crashed run")
    // A PID that cannot exist; the fresh mtime must not keep the file alive.
    writeFileSync(path + ".owner", "999999999")

    const removed = sweepEngagementsDir(join(root, "engagements"))
    expect(removed).toContain(scratch)
    expect(existsSync(scratch)).toBe(false)
  })
})

describe("PID reuse does not pin a stale plaintext copy forever", () => {
  // process.ppid is a live PID that is not this process, so it stands in for a
  // foreign owner whose PID (after a crash) has been reused.
  function seedForeignOwner(dir: string, path: string, opts: { scratch: boolean; ageMs: number }) {
    mkdirSync(dir, { recursive: true })
    writeFileSync(path, "encrypted")
    writeFileSync(path + ".owner", JSON.stringify({ pid: process.ppid, start: Date.now() - opts.ageMs }))
    if (opts.scratch) writeFileSync(path + ".decrypted", "plaintext")
    const stamp = new Date(Date.now() - opts.ageMs)
    utimesSync(path + ".owner", stamp, stamp)
    if (existsSync(path + ".decrypted")) utimesSync(path + ".decrypted", stamp, stamp)
  }

  test("a fresh live owner still protects its scratch copy", () => {
    const dir = join(root, "engagements", "ENG-live-owner")
    const path = join(dir, "engagement.db")
    seedForeignOwner(dir, path, { scratch: true, ageMs: 5_000 })
    // Immediate (open-style) sweep must never reclaim a live foreign owner.
    sweepEngagementScratchFiles(path)
    expect(existsSync(path + ".decrypted")).toBe(true)
    // A directory sweep keeps a recently-active owner too.
    sweepEngagementsDir(join(root, "engagements"))
    expect(existsSync(path + ".decrypted")).toBe(true)
  })

  test("a live owner idle beyond the ceiling is reclaimed by the directory sweep", () => {
    const dir = join(root, "engagements", "ENG-stale-owner")
    const path = join(dir, "engagement.db")
    const day = 24 * 60 * 60 * 1000
    seedForeignOwner(dir, path, { scratch: true, ageMs: day + 60_000 })
    const removed = sweepEngagementsDir(join(root, "engagements"))
    expect(removed).toContain(path + ".decrypted")
    expect(existsSync(path + ".decrypted")).toBe(false)
  })
})

describe("concurrent open protection", () => {
  function seedForOpen(name: string, opts: { scratch: boolean }): string {
    const dir = join(root, "engagements", name)
    const path = join(dir, "engagement.db")
    mkdirSync(dir, { recursive: true })
    writeFileSync(path, "not-a-real-ciphertext")
    writeFileSync(path + ".owner", JSON.stringify({ pid: process.ppid, start: Date.now() }))
    if (opts.scratch) writeFileSync(path + ".decrypted", "plaintext of another session")
    return path
  }

  test("refuses to open while another live process holds a scratch copy", () => {
    const path = seedForOpen("ENG-concurrent", { scratch: true })
    let code: string | undefined
    try {
      EncryptedDbHandle.openSync(path, Buffer.alloc(32), "ENG-concurrent")
    } catch (err) {
      code = (err as { code?: string }).code
    }
    expect(code).toBe("CONCURRENT_OPEN")
  })

  test("replaces a stale foreign marker whose scratch copy is already gone", () => {
    const path = seedForOpen("ENG-stale-marker", { scratch: false })
    // No scratch copy exists, so the guard must not fire; the create-fresh
    // branch should open cleanly (and be closable).
    let threwConcurrent = false
    let handle: EncryptedDbHandle | undefined
    try {
      handle = EncryptedDbHandle.openSync(path, Buffer.alloc(32), "ENG-stale-marker")
    } catch (err) {
      threwConcurrent = (err as { code?: string }).code === "CONCURRENT_OPEN"
    } finally {
      try { handle?.close() } catch { /* best-effort */ }
    }
    expect(threwConcurrent).toBe(false)
  })
})
