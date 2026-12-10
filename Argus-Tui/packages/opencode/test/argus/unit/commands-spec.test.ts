import { describe, it, expect } from "bun:test"
import { Database } from "bun:sqlite"
import { mkdtempSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { specCommand } from "../../../src/argus/commands/spec"

function freshDb(): string {
  const dir = mkdtempSync(join(tmpdir(), "argus-spec-"))
  return join(dir, "assessments.db")
}

function seed(dbPath: string): void {
  const db = new Database(dbPath)
  db.exec(`
    CREATE TABLE spec_experiences (
      experience_id TEXT PRIMARY KEY,
      record_kind TEXT NOT NULL DEFAULT 'experience',
      category TEXT NOT NULL DEFAULT '',
      objective TEXT NOT NULL DEFAULT '',
      state TEXT NOT NULL DEFAULT 'observed',
      outcome TEXT NOT NULL DEFAULT 'attempted',
      source_engagement_id TEXT NOT NULL DEFAULT '',
      evidence_engagement_id TEXT NOT NULL DEFAULT '',
      procedure_digest TEXT NOT NULL DEFAULT '',
      environment_identity TEXT NOT NULL DEFAULT '',
      submission_key TEXT NOT NULL DEFAULT '',
      variant_of TEXT,
      superseded_by TEXT,
      independently_verified INTEGER NOT NULL DEFAULT 0,
      verified_environment_count INTEGER NOT NULL DEFAULT 0,
      success_count INTEGER NOT NULL DEFAULT 0,
      failure_count INTEGER NOT NULL DEFAULT 0,
      record TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    INSERT INTO spec_experiences
      (experience_id, record_kind, category, objective, state, independently_verified, updated_at, created_at)
    VALUES
      ('exp-1', 'experience', 'privilege-escalation', 'sudo misconfiguration', 'verified', 1, '2026-12-01', '2026-12-01'),
      ('exp-2', 'diagnostic', 'sqli', 'failed blind injection', 'attempted', 0, '2026-12-02', '2026-12-02');
  `)
  db.close()
}

describe("/spec command", () => {
  it("reports an empty catalogue when the table does not exist yet", async () => {
    const output = await specCommand("list", freshDb())
    expect(output).toBe("No experiences recorded yet.")
  })

  it("returns empty JSON in --json mode for a fresh database", async () => {
    const output = await specCommand("list --json", freshDb())
    const parsed = JSON.parse(output)
    expect(parsed.total).toBe(0)
  })

  it("lists recorded experiences, most recent first", async () => {
    const dbPath = freshDb()
    seed(dbPath)
    const output = await specCommand("list", dbPath)
    expect(output).toContain("[privilege-escalation]")
    expect(output).toContain("[sqli]")
    // exp-2 was updated later, so it comes first.
    expect(output.indexOf("failed blind injection")).toBeLessThan(
      output.indexOf("sudo misconfiguration")
    )
  })

  it("marks an unverified row as not verified even when its state is attempted", async () => {
    const dbPath = freshDb()
    seed(dbPath)
    const output = await specCommand("list", dbPath)
    expect(output).toContain("not verified")
  })

  it("summarises state counts and the reusable total in stats", async () => {
    const dbPath = freshDb()
    seed(dbPath)
    const output = await specCommand("stats", dbPath)
    expect(output).toContain("verified: 1")
    expect(output).toContain("attempted: 1")
    expect(output).toContain("reusable verified procedures: 1")
  })

  it("returns JSON stats", async () => {
    const dbPath = freshDb()
    seed(dbPath)
    const stats = JSON.parse(await specCommand("stats --json", dbPath))
    expect(stats.byState.verified).toBe(1)
    expect(stats.reusable).toBe(1)
  })

  it("rejects unknown actions with usage instead of touching the database", async () => {
    const output = await specCommand("delete", freshDb())
    expect(output).toContain("Usage: /spec")
  })

  it("treats a missing database as an empty catalogue, not an error", async () => {
    const output = await specCommand("list", "/nonexistent/directory/argus.db")
    expect(output).toBe("No experiences recorded yet.")
  })

  it("reports an unreadable catalogue instead of throwing", async () => {
    // Exists, but is not a SQLite database.
    const dir = mkdtempSync(join(tmpdir(), "argus-spec-bad-"))
    const bad = join(dir, "not-a-db.sqlite")
    writeFileSync(bad, "this is not a database")
    const output = await specCommand("list", bad)
    expect(output).toContain("SPEC catalogue unavailable")
  })
})
