/**
 * Phase 12.3 / P2 — real pre-12.2 SQLite database migration.
 *
 * The fixture is created as raw old-schema SQLite (findings without the
 * `verification_result` and `evidence` columns, phases without `continuity_id`)
 * and then opened through the real EngagementStore. Existing rows must survive
 * unchanged and a legacy finding must accept verification proof.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { Database } from "bun:sqlite"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { StoragePaths } from "../../../src/argus/storage/paths"
import { ProofStatus } from "../../../src/argus/shared/types"
import type { NormalizedFinding } from "../../../src/argus/shared/types"

let workRoot: string
let engagementId: string
let rootPath: string
let engPath: string

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-legacy-migration-"))
  engagementId = `ENG-legacy-${Date.now().toString(36)}`
  rootPath = join(workRoot, "legacy.db")
  engPath = StoragePaths.engagementDbPath(engagementId)
  mkdirSync(StoragePaths.engagementDir(engagementId), { recursive: true })

  // Realistic pre-Phase-12.2 root DB row: storage_version=2 (per-engagement DB),
  // no verification/evidence columns exist in the findings table below.
  const root = new Database(rootPath)
  root.exec(`
    CREATE TABLE engagements (
      id TEXT PRIMARY KEY, target TEXT NOT NULL, workflow TEXT NOT NULL,
      workflow_version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'CREATED',
      schema_version INTEGER NOT NULL DEFAULT 1,
      storage_version INTEGER NOT NULL DEFAULT 2,
      version INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
    );
  `)
  const now = Date.parse("2026-12-01T10:00:00.000Z")
  root.query(
    `INSERT INTO engagements
      (id, target, workflow, workflow_version, status, schema_version, storage_version, version, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    engagementId, "https://legacy.example.test", "full_assessment", 1,
    "INTERRUPTED", 1, 2, 1, now, now,
  )
  root.close()

  // Realistic pre-12.2 per-engagement DB: findings has url and response_evidence
  // but NOT verification_result / evidence; phases lacks continuity_id.
  const legacy = new Database(engPath)
  legacy.exec(`
    CREATE TABLE findings (
      id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
      title TEXT NOT NULL, severity INTEGER NOT NULL, confidence INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING', description TEXT, subtype TEXT,
      cve TEXT, cwe TEXT, owasp TEXT, remediation TEXT, tool TEXT, phase TEXT,
      url TEXT, response_evidence TEXT, created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL, finalized_at INTEGER,
      negative INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX idx_findings_engagement ON findings(engagement_id);
    CREATE TABLE phases (
      id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
      name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
      capabilities TEXT DEFAULT '[]', execution_mode TEXT,
      started_at INTEGER, completed_at INTEGER, error TEXT,
      replan_cycle INTEGER NOT NULL DEFAULT 0
    );
  `)
  legacy.query(
    `INSERT INTO findings
      (id, engagement_id, title, severity, confidence, status, description, subtype, tool, phase, url, response_evidence, created_at, updated_at, negative)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    "legacy-finding-1", engagementId, "Missing security headers", 2, 3,
    "PENDING", "Headers absent on the legacy response", "missing_headers",
    "web_scanner", "scan", "https://legacy.example.test/", JSON.stringify({ statusCode: 200 }),
    now, now, 0,
  )
  legacy.query(
    `INSERT INTO findings
      (id, engagement_id, title, severity, confidence, status, description, subtype, tool, phase, url, response_evidence, created_at, updated_at, negative)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    "legacy-finding-2", engagementId, "Exposed debug endpoint", 3, 4,
    "CONFIRMED", "legacy proof absent", "exposed_debug",
    "web_scanner", "scan", "https://legacy.example.test/debug", null,
    now, now, 0,
  )
  legacy.close()
})

afterAll(() => {
  const paths = new Set<string>([workRoot])
  try {
    paths.add(StoragePaths.engagementDir(engagementId))
  } catch {}
  for (const path of paths) {
    try { rmSync(path, { recursive: true, force: true }) } catch {}
  }
})

function proof() {
  const verifiedAt = "2026-12-15T09:00:00.000Z"
  return {
    passed: true,
    proofStatus: ProofStatus.REPRODUCED,
    confidence: 0.95,
    summary: "legacy finding reproduced after migration",
    verifier: "migration-test",
    verifiedAt,
    controls: [
      { kind: "baseline-request", description: "same request without payload", outcome: "no execution" },
    ],
  }
}

function evidence() {
  return [
    {
      packageId: "pkg-legacy-1",
      findingId: "legacy-finding-2",
      packageHash: "a".repeat(64),
      createdAt: "2026-12-15T09:00:00.000Z",
      artifacts: [
        { type: "response" as const, path: "/tmp/legacy-proof.txt", hash: "b".repeat(64) },
      ],
    },
  ]
}

describe("pre-Phase-12.2 SQLite migration", () => {
  test("old-schema findings migrate without losing data and accept verification proof", () => {
    const previousEncryption = EngagementStore.encryptionEnabled
    EngagementStore.encryptionEnabled = false

    let store: EngagementStore | null = null
    try {
      store = new EngagementStore(rootPath)

      // Opening through the store ran the additive column migrations.
      const columnsAfterOpen = store.getFindings(engagementId)
      expect(columnsAfterOpen.map((f) => f.id).sort()).toEqual([
        "legacy-finding-1",
        "legacy-finding-2",
      ])

      const raw = new Database(engPath)
      const columnNames = (raw.query("PRAGMA table_info(findings)").all() as { name: string }[])
        .map((c) => c.name)
      expect(columnNames).toContain("verification_result")
      expect(columnNames).toContain("evidence")
      raw.close()

      const phaseColumns = (() => {
        const db = new Database(engPath)
        try {
          return (db.query("PRAGMA table_info(phases)").all() as { name: string }[]).map((c) => c.name)
        } finally {
          db.close()
        }
      })()
      expect(phaseColumns).toContain("continuity_id")

      // Existing IDs, statuses and fields unchanged.
      const loaded = store.getFindings(engagementId)
      const first = loaded.find((f) => f.id === "legacy-finding-1")!
      const second = loaded.find((f) => f.id === "legacy-finding-2")!
      expect(first.title).toBe("Missing security headers")
      expect(first.severity).toBe(2)
      expect(first.confidence).toBe(3)
      expect(first.status).toBe("PENDING")
      expect(first.description).toBe("Headers absent on the legacy response")
      expect(first.subtype).toBe("missing_headers")
      expect(first.tool).toBe("web_scanner")
      expect(first.phase).toBe("scan")
      expect(first.url).toBe("https://legacy.example.test/")
      expect(first.responseEvidence?.statusCode).toBe(200)
      expect(first.verificationResult).toBeUndefined()
      expect(first.evidence).toBeUndefined()
      expect(second.title).toBe("Exposed debug endpoint")
      expect(second.severity).toBe(3)
      expect(second.status).toBe("CONFIRMED")
      expect(second.url).toBe("https://legacy.example.test/debug")

      // Update a previously existing finding with verification evidence.
      const updated: NormalizedFinding = {
        ...second,
        verificationResult: proof(),
        evidence: evidence(),
      }
      store.saveFindings(engagementId, [updated])

      store.close()
      store = null

      // Reopen: migration must be idempotent and proof must survive.
      store = new EngagementStore(rootPath)
      const reopened = store.getFindings(engagementId)
      expect(reopened).toHaveLength(2)
      const persisted = reopened.find((f) => f.id === "legacy-finding-2")!
      expect(persisted.status).toBe("CONFIRMED")
      expect(persisted.verificationResult?.passed).toBe(true)
      expect(persisted.verificationResult?.proofStatus).toBe(ProofStatus.REPRODUCED)
      expect(persisted.verificationResult?.summary).toContain("migration")
      expect(persisted.evidence).toHaveLength(1)
      expect(persisted.evidence?.[0]?.packageId).toBe("pkg-legacy-1")
      const untouched = reopened.find((f) => f.id === "legacy-finding-1")!
      expect(untouched.title).toBe("Missing security headers")
      expect(untouched.verificationResult).toBeUndefined()

      store.close()
      store = null

      // Repeated migration invocation is safe.
      store = new EngagementStore(rootPath)
      expect(store.getFindings(engagementId)).toHaveLength(2)
      expect(store.getFindings(engagementId).find((f) => f.id === "legacy-finding-2")?.verificationResult?.proofStatus)
        .toBe(ProofStatus.REPRODUCED)
    } finally {
      try { store?.close() } catch {}
      EngagementStore.encryptionEnabled = previousEncryption
    }
  })
})
