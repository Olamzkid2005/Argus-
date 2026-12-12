/**
 * Read-only audit for credential material that older Argus builds persisted
 * before session redaction existed.
 *
 * The scan never prints a secret value. It reports table/row/field locations,
 * credential categories, WAL/SHM companion files, tool-output files,
 * diagnostic logs and the JSON storage tree, and it distinguishes a complete
 * scan from a partial one (missing data dir, unreadable file/dir, oversized
 * file, traversal limit). A partial scan is never reported as clean.
 *
 * Run from packages/opencode:
 *   bun run script/session-secret-audit.ts
 *   bun run script/session-secret-audit.ts --data /path/to/data --json
 *   bun run script/session-secret-audit.ts --max-files 500 --max-bytes 1048576
 *
 * Exit codes: 0 = complete scan, 2 = partial scan.
 */
import { Database } from "bun:sqlite"
import fs from "node:fs/promises"
import { statSync } from "node:fs"
import path from "node:path"
import { Global } from "@opencode-ai/core/global"
import { detectSecrets, isSensitiveKey, type SecretKind } from "@opencode-ai/core/util/redaction"

type Category = SecretKind | "structured-credential" | "share-token"

type Finding = {
  location: string
  row?: string
  field: string
  categories: Category[]
}

type ShareToken = {
  location: string
  row: string
  classification: "access-bearing-read-token"
  action: "unshare revokes server-side; rotate by unsharing and re-sharing"
}

type Incomplete = {
  kind: "missing-data-dir" | "unreadable" | "too-large" | "traversal-limit" | "max-depth" | "unreadable-database"
  location: string
  detail: string
}

type DbReport = {
  file: string
  size: number
  active_rows_scanned: number
  wal: { present: boolean; size: number; scanned: false; note: string }
  shm: { present: boolean; size: number }
}

type Report = {
  status: "complete" | "partial"
  complete: boolean
  data_dir: string
  limits: { max_files: number; max_bytes: number }
  databases: DbReport[]
  findings: Finding[]
  share_tokens: ShareToken[]
  incomplete: Incomplete[]
  categories: Partial<Record<Category, number>>
}

const args = process.argv.slice(2)
const json = args.includes("--json")

function flag(name: string) {
  const index = args.indexOf(name)
  if (index < 0) return undefined
  const raw = args[index + 1]
  if (!raw) return undefined
  const value = Number.parseInt(raw, 10)
  return Number.isFinite(value) && value > 0 ? value : undefined
}

const dataDir = (() => {
  const index = args.indexOf("--data")
  if (index >= 0 && args[index + 1]) return path.resolve(args[index + 1]!)
  return Global.Path.data
})()

const maxFiles = flag("--max-files") ?? 5000
const maxBytes = flag("--max-bytes") ?? 64 * 1024 * 1024
const MAX_DEPTH = 64

const report: Report = {
  status: "complete",
  complete: true,
  data_dir: dataDir,
  limits: { max_files: maxFiles, max_bytes: maxBytes },
  databases: [],
  findings: [],
  share_tokens: [],
  incomplete: [],
  categories: {},
}

function incomplete(kind: Incomplete["kind"], location: string, detail: string) {
  report.incomplete.push({ kind, location, detail })
}

function addCategories(categories: Category[]) {
  for (const category of categories) report.categories[category] = (report.categories[category] ?? 0) + 1
}

function finding(location: string, row: string | undefined, field: string, categories: Category[]) {
  addCategories(categories)
  report.findings.push({ location, row, field, categories })
}

function inspectString(text: string, location: string, row: string | undefined, field: string) {
  const categories = detectSecrets(text) as Category[]
  if (categories.length > 0) finding(location, row, field, categories)
}

/**
 * Recursive structured inspection. Key-based detection catches opaque values
 * (`{"DB_PASSWORD":"opaque"}`) that text rules cannot recognize; string values
 * still go through the pattern rules.
 */
function inspectValue(
  value: unknown,
  location: string,
  row: string | undefined,
  field: string,
  depth = 0,
  seen = new WeakSet<object>(),
) {
  if (depth > MAX_DEPTH) {
    incomplete("max-depth", location, `value at ${field} exceeded audit depth; content below it was not inspected`)
    return
  }
  if (typeof value === "string") {
    inspectString(value, location, row, field)
    return
  }
  if (value === null || typeof value !== "object") return
  if (seen.has(value)) return
  seen.add(value)
  if (Array.isArray(value)) {
    value.forEach((item, index) => inspectValue(item, location, row, `${field}[${index}]`, depth + 1, seen))
    return
  }
  for (const [key, item] of Object.entries(value)) {
    const next = field ? `${field}.${key}` : key
    if (isSensitiveKey(key) && (item === null || typeof item !== "object")) {
      finding(location, row, next, ["structured-credential"])
      continue
    }
    inspectValue(item, location, row, next, depth + 1, seen)
  }
}

function inspectSerialized(text: string | null, location: string, row: string | undefined, field: string) {
  if (!text) return
  try {
    inspectValue(JSON.parse(text), location, row, field)
  } catch {
    inspectString(text, location, row, field)
  }
}

function inspectFileText(text: string, location: string) {
  const trimmed = text.trimStart()
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      inspectValue(JSON.parse(text), location, undefined, "")
      return
    } catch {
      // Not valid JSON; fall back to pattern matching.
    }
  }
  inspectString(text, location, undefined, "")
}

function tableColumns(db: Database, table: string) {
  const rows = db.query(`PRAGMA table_info(${JSON.stringify(table)})`).all() as { name: string }[]
  return new Set(rows.map((row) => row.name))
}

function scanDatabase(file: string) {
  const name = path.basename(file)
  const db = new Database(file, { readonly: true })
  try {
    const tables = new Set(
      (db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map(
        (row) => row.name,
      ),
    )
    let scanned = 0

    for (const table of ["message", "part", "session_message"]) {
      if (!tables.has(table)) continue
      const rows = db.query(`SELECT id, data FROM ${table}`).iterate() as Iterable<{ id: string; data: string | null }>
      for (const row of rows) {
        scanned++
        inspectSerialized(row.data, `${name}:${table}`, row.id, "")
      }
    }

    if (tables.has("session")) {
      const columns = tableColumns(db, "session")
      const selected = ["title", "metadata", "revert", "summary_diffs", "share_url"].filter((column) =>
        columns.has(column),
      )
      const projection = ["id", ...selected].join(", ")
      const rows = db.query(`SELECT ${projection} FROM session`).iterate() as Iterable<Record<string, string | null>>
      for (const row of rows) {
        scanned++
        const id = String(row["id"])
        for (const column of selected) {
          if (column === "share_url") continue
          if (column === "title") inspectString(row["title"] ?? "", `${name}:session`, id, "title")
          else inspectSerialized(row[column] ?? null, `${name}:session`, id, column)
        }
        if (row["share_url"]) {
          report.share_tokens.push({
            location: `${name}:session`,
            row: id,
            classification: "access-bearing-read-token",
            action: "unshare revokes server-side; rotate by unsharing and re-sharing",
          })
        }
      }
    }

    const stat = { wal: 0, shm: 0 }
    for (const suffix of ["-wal", "-shm"] as const) {
      const companion = statSize(file + suffix)
      if (companion) stat[suffix === "-wal" ? "wal" : "shm"] = companion
    }
    report.databases.push({
      file: name,
      size: statSize(file),
      active_rows_scanned: scanned,
      wal: {
        present: stat.wal > 0,
        size: stat.wal,
        scanned: false,
        note: "WAL frames are NOT inspected. A clean active-row scan does not prove stale WAL page images or backups are clean.",
      },
      shm: { present: stat.shm > 0, size: stat.shm },
    })
  } finally {
    db.close()
  }
}

// Synchronous stat keeps the database loop simple without threading promises
// through it. Read-only metadata only.
function statSize(file: string) {
  try {
    return statSync(file).size
  } catch {
    return 0
  }
}

async function exists(file: string) {
  return fs.stat(file).then(
    (stat) => stat,
    () => undefined,
  )
}

async function listFiles(root: string, label: string) {
  const out: string[] = []
  let limitHit = false
  const walk = async (dir: string) => {
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch((error: unknown) => {
      incomplete(
        "unreadable",
        `${label}:${path.relative(root, dir) || "."}`,
        `directory not readable: ${message(error)}`,
      )
      return []
    })
    for (const entry of entries) {
      if (out.length >= maxFiles) {
        limitHit = true
        return
      }
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) await walk(full)
      else if (entry.isFile()) out.push(full)
    }
  }
  await walk(root)
  if (limitHit) {
    incomplete("traversal-limit", label, `traversal stopped after ${maxFiles} files; remaining files were not scanned`)
  }
  return out
}

function message(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

// 1. Validate the requested data directory before scanning anything.
const rootStat = await exists(dataDir)
if (!rootStat) {
  incomplete("missing-data-dir", dataDir, "data directory does not exist")
} else if (!rootStat.isDirectory()) {
  incomplete("unreadable", dataDir, "data path is not a directory")
} else {
  await fs.access(dataDir, fs.constants.R_OK).catch((error: unknown) => {
    incomplete("unreadable", dataDir, `data directory not readable: ${message(error)}`)
  })

  // 2. SQLite databases (active rows only).
  const entries = await fs.readdir(dataDir, { withFileTypes: true }).catch((error: unknown) => {
    incomplete("unreadable", dataDir, `data directory not readable: ${message(error)}`)
    return []
  })
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".db")) continue
    const file = path.join(dataDir, entry.name)
    try {
      scanDatabase(file)
    } catch (error) {
      incomplete("unreadable-database", path.basename(file), `database not readable: ${message(error)}`)
    }
  }

  // 3. Files: tool-output, logs and the JSON storage tree.
  for (const [label, dir] of [
    ["tool-output", path.join(dataDir, "tool-output")],
    ["log", path.join(dataDir, "log")],
    ["storage", path.join(dataDir, "storage")],
  ] as const) {
    const dirStat = await exists(dir)
    if (!dirStat) continue
    if (!dirStat.isDirectory()) {
      incomplete("unreadable", label, "path is not a directory")
      continue
    }
    for (const file of await listFiles(dir, label)) {
      const relative = `${label}:${path.relative(dir, file)}`
      const stat = await exists(file)
      if (!stat) {
        incomplete("unreadable", relative, "file not readable")
        continue
      }
      if (stat.size > maxBytes) {
        incomplete("too-large", relative, `file is ${stat.size} bytes, above the ${maxBytes} byte scan limit`)
        continue
      }
      const text = await fs.readFile(file, "utf8").catch((error: unknown) => {
        incomplete("unreadable", relative, `file not readable: ${message(error)}`)
        return undefined
      })
      if (text !== undefined) inspectFileText(text, relative)
    }
  }
}

report.complete = report.incomplete.length === 0
report.status = report.complete ? "complete" : "partial"

if (json) {
  process.stdout.write(JSON.stringify(report, null, 2) + "\n")
} else {
  process.stdout.write(`Argus session secret audit (read-only)\n`)
  process.stdout.write(`data dir: ${report.data_dir}\n`)
  process.stdout.write(`scan status: ${report.status.toUpperCase()}\n`)
  for (const database of report.databases) {
    process.stdout.write(
      `database: ${database.file} size=${database.size} active_rows_scanned=${database.active_rows_scanned}\n`,
    )
    process.stdout.write(
      `  wal: present=${database.wal.present} size=${database.wal.size} scanned=false (${database.wal.note})\n`,
    )
    process.stdout.write(`  shm: present=${database.shm.present} size=${database.shm.size}\n`)
  }
  process.stdout.write(`affected rows/files: ${report.findings.length}\n`)
  for (const [category, count] of Object.entries(report.categories).toSorted((a, b) => a[0].localeCompare(b[0]))) {
    process.stdout.write(`  ${category}: ${count}\n`)
  }
  if (report.findings.length > 0) {
    process.stdout.write(`affected locations (field names only, no values):\n`)
    for (const item of report.findings) {
      process.stdout.write(
        `  ${item.location}${item.row ? ` id=${item.row}` : ""} field=${item.field || "-"} [${item.categories.join(",")}]\n`,
      )
    }
  }
  if (report.share_tokens.length > 0) {
    process.stdout.write(
      `share URLs (access-bearing read tokens, not leaked credentials): ${report.share_tokens.length}\n`,
    )
    for (const item of report.share_tokens) {
      process.stdout.write(`  ${item.location} id=${item.row} ${item.classification}\n`)
    }
  }
  if (report.incomplete.length > 0) {
    process.stdout.write(`incomplete scan (${report.incomplete.length} issue(s)):\n`)
    for (const item of report.incomplete) {
      process.stdout.write(`  [${item.kind}] ${item.location}: ${item.detail}\n`)
    }
    if (report.findings.length === 0) {
      process.stdout.write(
        `NOT CLEAN: the scan was incomplete, so zero findings does NOT establish that this data is secret-free.\n`,
      )
    }
  }
  process.stdout.write(`No secret value is printed by this script.\n`)
}

process.exit(report.complete ? 0 : 2)
