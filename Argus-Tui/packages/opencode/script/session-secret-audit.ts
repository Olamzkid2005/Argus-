/**
 * Read-only audit for credential material that older Argus builds persisted
 * before session redaction existed.
 *
 * The scan never prints a secret value. It reports the table/row, the detected
 * credential categories, the database WAL/SHM companion files, tool-output
 * files, diagnostic logs and the JSON storage tree so an operator can decide
 * what to rotate and which files to retain or destroy.
 *
 * Run from packages/opencode:
 *   bun run script/session-secret-audit.ts
 *   bun run script/session-secret-audit.ts --data /path/to/argus/data --json
 */
import { Database } from "bun:sqlite"
import fs from "node:fs/promises"
import path from "node:path"
import { Global } from "@opencode-ai/core/global"
import { detectSecrets, redactText, type SecretKind } from "@opencode-ai/core/util/redaction"

type Finding = {
  location: string
  row?: string
  categories: SecretKind[]
}

type Report = {
  data_dir: string
  databases: Array<{ file: string; exists: boolean; size: number; companions: string[] }>
  findings: Finding[]
  unreadable: string[]
  categories: Partial<Record<SecretKind, number>>
}

const args = process.argv.slice(2)
const json = args.includes("--json")
const dataIndex = args.indexOf("--data")
const dataDir = dataIndex >= 0 && args[dataIndex + 1] ? path.resolve(args[dataIndex + 1]!) : Global.Path.data

const MAX_SCAN_BYTES = 64 * 1024 * 1024

function addCategories(report: Report, categories: SecretKind[]) {
  for (const category of categories) report.categories[category] = (report.categories[category] ?? 0) + 1
}

function inspectText(report: Report, location: string, row: string | undefined, text: string) {
  if (!text) return
  const categories = detectSecrets(text)
  if (categories.length === 0 && redactText(text) === text) return
  addCategories(report, categories.length > 0 ? categories : ["credential-assignment"])
  report.findings.push({ location, row, categories })
}

async function listFiles(root: string, filter: (file: string) => boolean, max = 5000) {
  const out: string[] = []
  const walk = async (dir: string) => {
    if (out.length >= max) return
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => [])
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) await walk(full)
      else if (filter(full)) out.push(full)
      if (out.length >= max) return
    }
  }
  await walk(root)
  return out
}

function tableNames(db: Database) {
  const rows = db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]
  return new Set(rows.map((row) => row.name))
}

function scanDatabase(report: Report, file: string) {
  const db = new Database(file, { readonly: true })
  try {
    const tables = tableNames(db)
    const targets: Array<{ table: string; query: string; label: string }> = [
      { table: "message", query: "SELECT id, data FROM message", label: "message" },
      { table: "part", query: "SELECT id, data FROM part", label: "part" },
      { table: "session_message", query: "SELECT id, data FROM session_message", label: "session_message" },
      {
        table: "session",
        query: "SELECT id, title || ' ' || coalesce(metadata, '') AS data FROM session",
        label: "session",
      },
    ]
    for (const target of targets) {
      if (!tables.has(target.table)) continue
      const rows = db.query(target.query).iterate() as Iterable<{ id: string; data: string | null }>
      for (const row of rows) inspectText(report, `${path.basename(file)}:${target.label}`, row.id, row.data ?? "")
    }
  } finally {
    db.close()
  }
}

const report: Report = {
  data_dir: dataDir,
  databases: [],
  findings: [],
  unreadable: [],
  categories: {},
}

const entries = await fs.readdir(dataDir, { withFileTypes: true }).catch(() => [])
for (const entry of entries) {
  if (!entry.isFile() || !entry.name.endsWith(".db")) continue
  const file = path.join(dataDir, entry.name)
  const stat = await fs.stat(file).catch(() => undefined)
  const companions = await Promise.all(
    ["-wal", "-shm"].map(async (suffix) => {
      const companion = file + suffix
      const info = await fs.stat(companion).catch(() => undefined)
      return info ? `${path.basename(companion)} (${info.size} bytes)` : `${path.basename(companion)} (absent)`
    }),
  )
  report.databases.push({ file: path.basename(file), exists: true, size: stat?.size ?? 0, companions })
  try {
    scanDatabase(report, file)
  } catch (error) {
    report.unreadable.push(`${path.basename(file)}: ${error instanceof Error ? error.message : "unreadable"}`)
  }
}

for (const [label, root] of [
  ["tool-output", path.join(dataDir, "tool-output")],
  ["log", path.join(dataDir, "log")],
  ["storage", path.join(dataDir, "storage")],
] as const) {
  const files = await listFiles(root, () => true)
  for (const file of files) {
    const stat = await fs.stat(file).catch(() => undefined)
    if (!stat || stat.size > MAX_SCAN_BYTES) continue
    const text = await fs.readFile(file, "utf8").catch(() => "")
    inspectText(report, `${label}:${path.relative(root, file)}`, undefined, text)
  }
}

if (json) {
  process.stdout.write(JSON.stringify(report, null, 2) + "\n")
} else {
  const rows = report.findings.length
  process.stdout.write(`Argus session secret audit (read-only)\n`)
  process.stdout.write(`data dir: ${report.data_dir}\n`)
  for (const database of report.databases) {
    process.stdout.write(
      `database: ${database.file} size=${database.size} companions=${database.companions.join(", ")}\n`,
    )
  }
  for (const error of report.unreadable) process.stdout.write(`unreadable: ${error}\n`)
  process.stdout.write(`affected rows/files: ${rows}\n`)
  for (const [category, count] of Object.entries(report.categories).toSorted()) {
    process.stdout.write(`  ${category}: ${count}\n`)
  }
  if (rows > 0) {
    process.stdout.write(`affected locations (no values shown):\n`)
    for (const finding of report.findings) {
      process.stdout.write(
        `  ${finding.location}${finding.row ? ` id=${finding.row}` : ""} [${finding.categories.join(",")}]\n`,
      )
    }
  }
  process.stdout.write(`No secret value is printed by this script.\n`)
}
