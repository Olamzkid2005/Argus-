import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "../../../src/argus/engagement/store"
import { EncryptionManager } from "../../../src/argus/storage/encryption"
import { sweepEngagementsDir } from "../../../src/argus/storage/encrypted-db"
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
