import { afterEach, describe, expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import fs from "node:fs/promises"
import os from "node:os"
import path from "node:path"

// Synthetic values only.
const JSON_SECRET = "synthetic-audit-json-secret"
const NESTED_SECRET = "synthetic-audit-nested-secret"
const REVERT_SECRET = "synthetic-audit-revert-secret"
const FILE_SECRET = "synthetic-audit-file-secret"
const SUMMARY_SECRET = "synthetic-audit-summary-secret"

const script = path.join(import.meta.dir, "../../script/session-secret-audit.ts")
const packageDir = path.join(import.meta.dir, "../..")
const dirs: string[] = []

async function tmpdir() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "argus-audit-test-"))
  dirs.push(dir)
  return dir
}

afterEach(async () => {
  for (const dir of dirs.splice(0)) await fs.rm(dir, { recursive: true, force: true }).catch(() => {})
})

type AuditResult = {
  code: number
  stdout: string
  stderr: string
  json: {
    status: "complete" | "partial"
    complete: boolean
    databases: Array<{
      file: string
      active_rows_scanned: number
      wal: { present: boolean; scanned: boolean; note: string }
    }>
    findings: Array<{ location: string; row?: string; field: string; categories: string[] }>
    share_tokens: Array<{ location: string; row: string; classification: string }>
    incomplete: Array<{ kind: string; location: string; detail: string }>
    categories: Record<string, number>
  }
}

function audit(dir: string, extra: string[] = [], format = "json"): AuditResult {
  const proc = Bun.spawnSync(["bun", "run", script, "--data", dir, `--${format}`, ...extra], {
    cwd: packageDir,
    stdout: "pipe",
    stderr: "pipe",
  })
  const stdout = proc.stdout.toString()
  const parsed = (() => {
    if (format !== "json") return undefined
    try {
      return JSON.parse(stdout)
    } catch {
      return undefined
    }
  })()
  return { code: proc.exitCode ?? -1, stdout, stderr: proc.stderr.toString(), json: parsed }
}

function makeDatabase(dir: string) {
  const db = new Database(path.join(dir, "opencode.db"))
  db.run("CREATE TABLE message (id text primary key, data text)")
  db.run("CREATE TABLE part (id text primary key, data text)")
  db.run(
    "CREATE TABLE session (id text primary key, title text, metadata text, revert text, summary_diffs text, share_url text)",
  )
  return db
}

describe("session secret audit", () => {
  test("detects structured JSON credentials, revert data and share URLs in a complete scan", async () => {
    const dir = await tmpdir()
    const db = makeDatabase(dir)
    db.run("INSERT INTO message VALUES (?, ?)", [
      "msg_1",
      JSON.stringify({ role: "user", text: JSON.stringify({ password: JSON_SECRET }) }),
    ])
    db.run("INSERT INTO part VALUES (?, ?)", [
      "prt_1",
      JSON.stringify({ type: "tool", state: { input: { api_token: NESTED_SECRET } } }),
    ])
    db.run("INSERT INTO session VALUES (?, ?, ?, ?, ?, ?)", [
      "ses_1",
      "rotate",
      JSON.stringify({ DB_PASSWORD: JSON_SECRET }),
      JSON.stringify({ messageID: "msg_1", snapshot: "snap-1", diff: `+DB_PASSWORD=${REVERT_SECRET}` }),
      JSON.stringify([{ file: "app.env", additions: 1, deletions: 0, patch: `+DB_PASS=${SUMMARY_SECRET}` }]),
      "https://opncd.ai/share/Jsj3hNIW",
    ])
    db.close()
    await fs.mkdir(path.join(dir, "tool-output"), { recursive: true })
    await fs.writeFile(
      path.join(dir, "tool-output", "tool_1"),
      JSON.stringify({ page: 2, nested: { credentials: { password: FILE_SECRET } } }),
    )

    const result = audit(dir)
    expect(result.code).toBe(0)
    expect(result.json.status).toBe("complete")
    expect(result.json.complete).toBe(true)
    expect(result.json.incomplete).toEqual([])
    expect(result.json.findings.length).toBeGreaterThan(0)
    expect(result.json.categories["structured-credential"]).toBeGreaterThanOrEqual(4)
    expect(result.json.categories["credential-assignment"]).toBeGreaterThanOrEqual(1)
    expect(result.json.findings.some((item) => item.field === "revert.diff")).toBe(true)
    expect(result.json.findings.some((item) => item.field === "summary_diffs[0].patch")).toBe(true)
    expect(result.json.categories["credential-assignment"]).toBeGreaterThanOrEqual(2)
    expect(result.json.share_tokens).toHaveLength(1)
    expect(result.json.share_tokens[0]?.classification).toBe("access-bearing-read-token")
    expect(result.json.databases[0]?.active_rows_scanned).toBe(3)
    expect(result.json.databases[0]?.wal.scanned).toBe(false)
    expect(result.json.databases[0]?.wal.note).toContain("NOT inspected")
    // Never print secret values.
    for (const secret of [JSON_SECRET, NESTED_SECRET, REVERT_SECRET, FILE_SECRET, SUMMARY_SECRET]) {
      expect(result.stdout).not.toContain(secret)
    }
  })

  test("stays complete against an older session table without summary_diffs", async () => {
    const dir = await tmpdir()
    const db = new Database(path.join(dir, "opencode.db"))
    db.run("CREATE TABLE session (id text primary key, title text, metadata text, revert text, share_url text)")
    db.run("INSERT INTO session VALUES (?, ?, ?, ?, ?)", [
      "ses_old",
      "legacy",
      JSON.stringify({ status: 200 }),
      null,
      null,
    ])
    db.close()

    const result = audit(dir)
    expect(result.code).toBe(0)
    expect(result.json.status).toBe("complete")
    expect(result.json.findings).toEqual([])
    expect(result.json.databases[0]?.active_rows_scanned).toBe(1)
  })

  test("reports a missing data directory as a partial scan", async () => {
    const result = audit(path.join(os.tmpdir(), "argus-audit-does-not-exist"))
    expect(result.code).toBe(2)
    expect(result.json.status).toBe("partial")
    expect(result.json.complete).toBe(false)
    expect(result.json.incomplete[0]?.kind).toBe("missing-data-dir")
  })

  test("reports oversized files instead of silently skipping them", async () => {
    const dir = await tmpdir()
    await fs.mkdir(path.join(dir, "log"))
    await fs.writeFile(path.join(dir, "log", "run.log"), "x".repeat(1024))
    const result = audit(dir, ["--max-bytes", "16"])
    expect(result.code).toBe(2)
    expect(result.json.status).toBe("partial")
    expect(result.json.incomplete.some((item) => item.kind === "too-large")).toBe(true)
  })

  test("reports when the traversal limit is reached", async () => {
    const dir = await tmpdir()
    await fs.mkdir(path.join(dir, "tool-output"))
    await fs.writeFile(path.join(dir, "tool-output", "tool_1"), "one")
    await fs.writeFile(path.join(dir, "tool-output", "tool_2"), "two")
    const result = audit(dir, ["--max-files", "1"])
    expect(result.code).toBe(2)
    expect(result.json.status).toBe("partial")
    expect(result.json.incomplete.some((item) => item.kind === "traversal-limit")).toBe(true)
  })

  test("reports unreadable files", async () => {
    if (process.getuid?.() === 0) return // root ignores file modes
    const dir = await tmpdir()
    await fs.mkdir(path.join(dir, "log"))
    const file = path.join(dir, "log", "run.log")
    await fs.writeFile(file, "plain")
    await fs.chmod(file, 0o000)
    try {
      const result = audit(dir)
      expect(result.code).toBe(2)
      expect(result.json.status).toBe("partial")
      expect(result.json.incomplete.some((item) => item.kind === "unreadable")).toBe(true)
    } finally {
      await fs.chmod(file, 0o600)
    }
  })

  test("reports unreadable directories", async () => {
    if (process.getuid?.() === 0) return
    const dir = await tmpdir()
    const nested = path.join(dir, "storage")
    await fs.mkdir(nested)
    await fs.chmod(nested, 0o000)
    try {
      const result = audit(dir)
      expect(result.json.status).toBe("partial")
      expect(result.json.incomplete.some((item) => item.kind === "unreadable")).toBe(true)
    } finally {
      await fs.chmod(nested, 0o700)
    }
  })

  test("never claims a clean result when the scan is partial", async () => {
    const dir = await tmpdir()
    await fs.mkdir(path.join(dir, "tool-output"))
    await fs.writeFile(path.join(dir, "tool-output", "tool_1"), "x".repeat(1024))
    const result = audit(dir, ["--max-bytes", "16"], "human")
    expect(result.code).toBe(2)
    expect(result.stdout).toContain("scan status: PARTIAL")
    expect(result.stdout).toContain("NOT CLEAN")
  })
})
