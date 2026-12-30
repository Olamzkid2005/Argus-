/**
 * /spec — inspect the SPEC experience catalogue.
 *
 * The TUI holds no SPEC persistence of its own: it delegates to the Python
 * SPEC CLI (`argus spec ...`), which is the single source of truth and knows
 * which backend this deployment uses (PostgreSQL or local SQLite). A second
 * TypeScript reader of the SQLite file would silently show a different
 * database than the one the worker writes to.
 *
 * Read-only: learning happens during assessments, never from the dashboard.
 */

import { spawn } from "child_process"
import { existsSync, readFileSync } from "fs"
import { homedir } from "os"
import { join } from "path"

import { resolveDefaultPython } from "../bridge/mcp-client"
import { PROJECT_ROOT } from "../shared/path"
import * as Log from "@opencode-ai/core/util/log"

const WORKERS_DIR = join(PROJECT_ROOT, "argus-workers")

/** The engagement the current TUI run opened, if it recorded one. */
function runEngagementId(): string {
  const configured = (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim()
  if (configured) return configured
  const dataDir = (process.env.ARGUS_DATA_DIR ?? "").trim() || join(homedir(), ".argus")
  const path = join(dataDir, "run-engagement.json")
  try {
    if (!existsSync(path)) return ""
    const parsed = JSON.parse(readFileSync(path, "utf-8")) as { engagementId?: unknown }
    return typeof parsed.engagementId === "string" ? parsed.engagementId.trim() : ""
  } catch {
    return ""
  }
}

const USAGE =
  "Usage: /spec [list|show <id>|stats|recall <objective>|audit] [--json] [--engagement-id <id>]  " +
  "(read-only; learning happens during assessments)"

type Exec = (python: string, args: string[]) => Promise<string>

/** Run the Python CLI and capture stdout. */
const runPython: Exec = (python, args) =>
  new Promise((resolve, reject) => {
    const child = spawn(python, args, {
      cwd: WORKERS_DIR,
      stdio: ["ignore", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString()
    })
    child.stderr.on("data", (d: Buffer) => {
      const text = d.toString()
      stderr += text
      for (const line of text.split(/\r?\n/)) {
        if (line.trim()) Log.Default.info("spec", { stream: "stderr", line })
      }
    })
    child.on("error", reject)
    child.on("close", (code) => {
      // The spec CLI exits 0 for a successful read (including an empty
      // catalogue) and non-zero only for a real failure, which it prints.
      if (code === 0) resolve(stdout)
      else reject(new Error(stderr.trim() || stdout.trim() || `exit code ${code}`))
    })
  })

/** Test seam: never spawn a real Python process in a unit test. */
let execPython: Exec = runPython

export function setSpecExecutor(executor: Exec | undefined): void {
  execPython = executor ?? runPython
}

export async function specCommand(
  args: string,
  python: string = resolveDefaultPython()
): Promise<string> {
  // Quote-aware tokenization: a recall objective is one CLI argument even
  // when it contains spaces (the Python parser takes it as a single positional).
  const tokens = (args.match(/"[^"]*"|\S+/g) ?? []).map((token) =>
    token.length >= 2 && token.startsWith('"') && token.endsWith('"')
      ? token.slice(1, -1)
      : token,
  )
  const action = tokens[0] || "list"
  if (!["list", "show", "stats", "recall", "audit"].includes(action)) {
    return USAGE
  }

  // Local runs keep their engagements in the SQLite assessment store, and the
  // CLI resolves a SPEC tenant from that record only in local mode. Without
  // this flag a local catalogue is unreachable: every read reports "a tenant
  // context is required" even when the run's engagement exists.
  const localDb = (process.env.ARGUS_RUN_DB ?? process.env.ARGUS_LOCAL_DB ?? "").trim()
  const local = process.env.DATABASE_URL ? [] : ["--local"]
  const db = localDb && !process.env.DATABASE_URL ? ["--db", localDb] : []
  // Name the run's engagement when the operator did not. The catalogue is
  // still read per tenant — this only supplies the id, never a global read.
  const suppliedTenant = tokens.includes("--engagement-id")
  const runTenant = suppliedTenant ? "" : runEngagementId()
  const tenant = suppliedTenant || !runTenant ? [] : ["--engagement-id", runTenant]
  const hasTenant = suppliedTenant || !!runTenant
  const argv = ["-m", "cli.main", "spec", action, "--json", ...local, ...db, ...tenant, ...tokens.slice(1)]
  try {
    const output = await execPython(python, argv)
    const rows = JSON.parse(output)
    if (action === "stats") {
      const byState = rows.byState ?? rows.by_state ?? {}
      const lines = ["SPEC experience catalogue", "========================"]
      for (const [state, count] of Object.entries(byState)) {
        lines.push(`  ${state}: ${count}`)
      }
      lines.push(`  reusable verified procedures: ${rows.reusable ?? 0}`)
      return lines.join("\n")
    }
    if (action === "show" || action === "recall" || action === "audit") {
      return JSON.stringify(rows, null, 2)
    }
    if (!Array.isArray(rows) || rows.length === 0) {
      return "No experiences recorded yet."
    }
    const lines = ["Recent SPEC experiences (most recent first):", ""]
    for (const row of rows.slice(0, 20)) {
      const status = row.independently_verified ? row.state : "not verified"
      const kind =
        row.record_kind === "diagnostic" || row.record_kind === "intent"
          ? row.record_kind
          : "experience"
      // An intent is a stated meaning, not a procedure: show the meaning, not
      // just the phrase, or the line reads like a technique it never was.
      const body = kind === "intent" && row.intent_meaning
        ? `${String(row.intent_phrase || row.objective)} means ${String(row.intent_meaning)}`
        : String(row.objective)
      lines.push(
        `  ${kind}  ${status}  [${row.category || "-"}]  ${body.slice(0, 60)}`
      )
    }
    return lines.join("\n")
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    // A fresh installation has no engagement yet, so the CLI cannot select a
    // tenant. That is not a backend failure: tell the operator what to do.
    if (!hasTenant && message.includes("tenant context")) {
      return (
        "No SPEC experiences yet: no engagement is active. " +
        "Run /assess <target> first, or pass /spec list --engagement-id <id>."
      )
    }
    // Other failures keep the CLI's own reason (unavailable store, bad id).
    return `SPEC unavailable: ${message}`
  }
}
