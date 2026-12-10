/**
 * /spec — inspect the SPEC experience catalogue (read-only).
 *
 * SPEC stores verified procedures in the local assessment SQLite database
 * (`spec_experiences`, written by the Python worker). This command only reads:
 * learning happens in the assessment loop, never from the dashboard.
 *
 * The table is created by the Python store on first use, so a fresh install may
 * not have it yet. That is reported as "nothing recorded", not as an error.
 */

import { existsSync } from "fs"

import { StoragePaths } from "../storage/paths"

type Row = Record<string, any>

type Statement = {
  all: (...params: unknown[]) => Row[]
  get: (...params: unknown[]) => Row | null
}

type DatabaseLike = {
  query: (sql: string) => Statement
  close: () => void
}

function openDatabase(dbPath: string): DatabaseLike {
  // bun:sqlite is only available under Bun; the same lazy require the
  // engagement store uses keeps this importable in other runtimes.
  const { createRequire } = require("module") as typeof import("module")
  const _require = createRequire(import.meta.url)
  const Database = _require("bun:sqlite").Database
  const db = new Database(dbPath, { readonly: true })
  return {
    query: (sql: string) => db.query(sql) as Statement,
    close: () => db.close(),
  }
}

const EMPTY = "No experiences recorded yet."

function emptyResult(json: boolean): string {
  return json
    ? JSON.stringify({ total: 0, note: "no experiences recorded yet" }, null, 2)
    : EMPTY
}

function renderList(db: DatabaseLike, json: boolean): string {
  const rows = db
    .query(
      "SELECT experience_id, record_kind, category, objective, state, independently_verified, verified_environment_count, updated_at FROM spec_experiences ORDER BY updated_at DESC LIMIT 20"
    )
    .all()
  if (json) return JSON.stringify(rows, null, 2)
  if (rows.length === 0) return EMPTY
  const lines = ["Recent SPEC experiences (most recent first):", ""]
  for (const row of rows) {
    const status = row.independently_verified ? row.state : "not verified"
    lines.push(
      `  ${row.record_kind === "diagnostic" ? "diagnostic" : "experience"}  ${status}` +
        `  [${row.category || "-"}]  ${String(row.objective).slice(0, 60)}`
    )
  }
  return lines.join("\n")
}

function renderStats(db: DatabaseLike, json: boolean): string {
  const rows = db
    .query("SELECT state, COUNT(*) as count FROM spec_experiences GROUP BY state")
    .all()
  const reusable = db
    .query(
      "SELECT COUNT(*) as count FROM spec_experiences WHERE record_kind='experience' AND state IN ('verified','revalidated') AND independently_verified=1"
    )
    .get()
  const stats = {
    byState: Object.fromEntries(rows.map((r) => [r.state, r.count])),
    reusable: reusable?.count ?? 0,
  }
  return json
    ? JSON.stringify(stats, null, 2)
    : [
        "SPEC experience catalogue",
        "========================",
        ...rows.map((r) => `  ${r.state}: ${r.count}`),
        `  reusable verified procedures: ${stats.reusable}`,
      ].join("\n")
}

export async function specCommand(
  args: string,
  dbPath: string = StoragePaths.db
): Promise<string> {
  const tokens = args.trim().split(/\s+/).filter(Boolean)
  const action = tokens[0] || "list"
  const json = tokens.includes("--json")

  if (!["list", "stats"].includes(action)) {
    return "Usage: /spec [list|stats] [--json]  (read-only; learning happens during assessments)"
  }

  // A read-only open cannot create the file. A missing database simply means
  // no assessment has written anything yet, so it is an empty catalogue rather
  // than an error (and this command never creates one).
  if (!existsSync(dbPath)) {
    return emptyResult(json)
  }

  // bun:sqlite opens lazily: a file that is not a database only fails when the
  // first statement runs, so the probe and the queries share this one guard.
  let db: DatabaseLike | null = null
  try {
    db = openDatabase(dbPath)
    const probe = db
      .query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='spec_experiences'"
      )
      .get()
    if (!probe) {
      return emptyResult(json)
    }
    return action === "stats" ? renderStats(db, json) : renderList(db, json)
  } catch (error) {
    return `SPEC catalogue unavailable: ${error instanceof Error ? error.message : String(error)}`
  } finally {
    db?.close()
  }
}
