/**
 * Shared per-engagement rate budget for native shell commands in Argus mode.
 *
 * Argus native tools already use the Python shared budget (schema-compatible
 * SQLite file). Shell commands used to bypass it, so curl loops from one agent
 * could spend another agent's rate budget. This module uses the same file and
 * tables, adds response provenance to shell metadata, and updates 429
 * backpressure. It is best effort: a missing Bun sqlite or store error never
 * blocks a command.
 */
import { createRequire } from "node:module"
import { homedir } from "os"
import { join } from "path"

const _require = createRequire(import.meta.url)
const EDGE_HEADERS = [
  "cf-ray",
  "cf-cache-status",
  "cf-request-id",
  "x-amz-cf-id",
  "x-azure-ref",
  "x-served-by",
  "x-cache",
  "akamai-grn",
]
const CHALLENGE_MARKERS = [
  "just a moment",
  "checking your browser",
  "cf-challenge",
  "captcha",
  "attention required! | cloudflare",
  "access denied | cloudflare",
]

type SqliteDb = {
  exec(sql: string): void
  close(): void
  query(sql: string): {
    get(...args: unknown[]): unknown
    all(...args: unknown[]): unknown[]
    run(...args: unknown[]): unknown
  }
}

function openBudgetDb(): SqliteDb | undefined {
  try {
    const Database = _require("bun:sqlite").Database as new (path: string) => SqliteDb
    const configured = (process.env.ARGUS_RATE_BUDGET_DB ?? "").trim()
    const dataDir = (process.env.ARGUS_DATA_DIR ?? "").trim()
    const root = dataDir || join(homedir(), ".argus")
    const path = configured || join(root, "rate-budget.sqlite")
    const db = new Database(path)
    db.exec("PRAGMA busy_timeout = 5000")
    db.exec(`
      CREATE TABLE IF NOT EXISTS rate_budget_slots (
        engagement_id TEXT NOT NULL,
        host TEXT NOT NULL,
        ts REAL NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rate_budget_lookup
        ON rate_budget_slots(engagement_id, host, ts);
      CREATE TABLE IF NOT EXISTS rate_budget_backpressure (
        engagement_id TEXT NOT NULL,
        host TEXT NOT NULL,
        consecutive_429s INTEGER NOT NULL DEFAULT 0,
        current_rps REAL NOT NULL DEFAULT 0,
        window_end REAL NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL DEFAULT 0,
        PRIMARY KEY (engagement_id, host)
      );
    `)
    return db
  } catch {
    return undefined
  }
}

export function extractCommandHosts(command: string): string[] {
  const hosts = new Set<string>()
  const pattern = /https?:\/\/([A-Za-z0-9._-]+)/gi
  let match: RegExpExecArray | null
  while ((match = pattern.exec(String(command || ""))) !== null) {
    const host = match[1].toLowerCase().replace(/\.$/, "")
    if (host) hosts.add(host)
  }
  return [...hosts]
}

function baseRps(): number {
  const parsed = Number(process.env.ARGUS_BASH_RATE_RPS ?? "")
  if (!Number.isFinite(parsed) || parsed <= 0) return 10
  return Math.min(1000, parsed)
}

function isRateLimitedOutput(output: string): boolean {
  const lower = String(output || "").toLowerCase()
  if (!lower.includes("429")) return false
  return (
    lower.includes("rate") ||
    lower.includes("too many requests") ||
    lower.includes("http/1.1 429") ||
    lower.includes("http/2 429")
  )
}

export async function acquireShellRateBudget(command: string): Promise<void> {
  const engagementId = (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim()
  if (!engagementId) return
  const hosts = extractCommandHosts(command)
  if (hosts.length === 0) return
  const base = baseRps()
  for (const host of hosts) {
    for (let attempts = 0; attempts < 600; attempts++) {
      const db = openBudgetDb()
      if (!db) return
      let wait = 0
      try {
        const now = Date.now() / 1000
        db.exec("BEGIN IMMEDIATE")
        const row = db
          .query(
            "SELECT consecutive_429s, current_rps, window_end FROM rate_budget_backpressure WHERE engagement_id = ? AND host = ?",
          )
          .get(engagementId, host) as
          | { consecutive_429s?: number; current_rps?: number; window_end?: number }
          | undefined
        let effective = base
        if (row) {
          if (row.window_end && now > Number(row.window_end)) {
            db.query("DELETE FROM rate_budget_backpressure WHERE engagement_id = ? AND host = ?").run(
              engagementId,
              host,
            )
          } else if (Number(row.current_rps) > 0) {
            effective = Math.min(base, Number(row.current_rps))
          }
        }
        const limit = Math.max(1, Math.floor(effective))
        db.query("DELETE FROM rate_budget_slots WHERE engagement_id = ? AND host = ? AND ts <= ?").run(
          engagementId,
          host,
          now - 1,
        )
        const rows = db
          .query(
            "SELECT ts FROM rate_budget_slots WHERE engagement_id = ? AND host = ? ORDER BY ts ASC",
          )
          .all(engagementId, host) as Array<{ ts: number }>
        if (rows.length < limit) {
          db.query("INSERT INTO rate_budget_slots (engagement_id, host, ts) VALUES (?, ?, ?)").run(
            engagementId,
            host,
            now,
          )
          db.exec("COMMIT")
          wait = -1
        } else {
          const oldest = Number(rows[0]?.ts ?? now)
          wait = Math.max(0.01, oldest + 1 - now)
          db.exec("COMMIT")
        }
      } catch {
        try {
          db.exec("ROLLBACK")
        } catch {
          // ignore rollback errors
        }
        return
      } finally {
        db.close()
      }
      if (wait < 0) break
      await new Promise((resolve) => setTimeout(resolve, Math.min(wait, 1) * 1000))
    }
  }
}

export function recordShellRateOutcome(command: string, output: string, success: boolean): void {
  const engagementId = (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim()
  if (!engagementId) return
  const hosts = extractCommandHosts(command)
  if (hosts.length === 0) return
  const rateLimited = isRateLimitedOutput(output)
  if (!rateLimited && !success) return
  const base = baseRps()
  for (const host of hosts) {
    const db = openBudgetDb()
    if (!db) return
    try {
      const now = Date.now() / 1000
      db.exec("BEGIN IMMEDIATE")
      if (rateLimited) {
        const row = db
          .query(
            "SELECT consecutive_429s FROM rate_budget_backpressure WHERE engagement_id = ? AND host = ?",
          )
          .get(engagementId, host) as { consecutive_429s?: number } | undefined
        const consecutive = Number(row?.consecutive_429s ?? 0) + 1
        const current =
          consecutive >= 3
            ? Math.max(1, base * 0.1)
            : consecutive >= 2
              ? Math.max(1, base * 0.25)
              : Math.max(1, base * 0.5)
        db.query(
          `INSERT INTO rate_budget_backpressure
             (engagement_id, host, consecutive_429s, current_rps, window_end, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(engagement_id, host) DO UPDATE SET
               consecutive_429s = excluded.consecutive_429s,
               current_rps = excluded.current_rps,
               window_end = excluded.window_end,
               updated_at = excluded.updated_at`,
        ).run(engagementId, host, consecutive, current, now + 60, now)
      } else {
        db.query("DELETE FROM rate_budget_backpressure WHERE engagement_id = ? AND host = ?").run(
          engagementId,
          host,
        )
      }
      db.exec("COMMIT")
    } catch {
      try {
        db.exec("ROLLBACK")
      } catch {
        // ignore rollback errors
      }
    } finally {
      db.close()
    }
  }
}

export interface ShellResponseProvenance {
  layer: "origin" | "edge" | "challenge"
  status_code: number | null
  edge_reached: boolean
  origin_reached: boolean
  challenge: boolean
  challenge_marker: string
  server: string
}

export function classifyShellProvenance(output: string): ShellResponseProvenance | undefined {
  const raw = String(output || "")
  if (!raw.trim()) return undefined
  const statusMatches = [...raw.matchAll(/HTTP\/\d(?:\.\d)?\s+(\d{3})/gi)]
  const status = statusMatches.length ? Number(statusMatches[statusMatches.length - 1][1]) : null
  const headers: Record<string, string> = {}
  for (const match of raw.matchAll(
    /^\s*(server|cf-ray|cf-mitigated|cf-cache-status|cf-request-id|x-amz-cf-id|x-azure-ref|x-served-by|x-cache|akamai-grn|x-powered-by|x-aspnet-version|x-nginx|x-apache)\s*:\s*(.+?)\s*$/gim,
  )) {
    const key = match[1].toLowerCase()
    if (!(key in headers)) headers[key] = match[2].slice(0, 200)
  }
  const lower = raw.toLowerCase()
  const marker = CHALLENGE_MARKERS.find((item) => lower.includes(item)) ?? ""
  const edge = Object.keys(headers).some((name) => EDGE_HEADERS.includes(name)) ||
    (headers.server ?? "").includes("cloudflare") ||
    (headers.server ?? "").includes("akamai")
  const challenge = headers["cf-mitigated"] === "challenge" || Boolean(marker)
  if (status === null && !edge && !challenge) return undefined
  const layer = challenge ? "challenge" : edge ? "edge" : "origin"
  return {
    layer,
    status_code: status,
    edge_reached: layer !== "origin",
    origin_reached: layer !== "challenge",
    challenge,
    challenge_marker: marker,
    server: (headers.server ?? "").slice(0, 80),
  }
}
