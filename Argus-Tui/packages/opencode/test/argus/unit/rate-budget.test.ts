import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  acquireShellRateBudget,
  classifyShellProvenance,
  extractCommandHosts,
  recordShellRateOutcome,
} from "../../../src/argus/rate-budget"

describe("argus shell rate budget", () => {
  test("extracts unique http hosts from shell commands", () => {
    expect(
      extractCommandHosts(
        "curl https://API.Example.test/v1 && curl -s http://api.example.test/v2 https://other.test/x",
      ),
    ).toEqual(["api.example.test", "other.test"])
    expect(extractCommandHosts("ls -la")).toEqual([])
  })

  test("classifies edge challenge output and origin output", () => {
    const challenge = classifyShellProvenance(
      "HTTP/2 403\nserver: cloudflare\ncf-ray: 123\ncf-mitigated: challenge\n\nJust a moment...",
    )
    expect(challenge?.layer).toBe("challenge")
    expect(challenge?.origin_reached).toBe(false)
    expect(challenge?.status_code).toBe(403)
    expect(classifyShellProvenance("HTTP/1.1 200 OK\nserver: nginx\n\nok")?.layer).toBe("origin")
    expect(classifyShellProvenance("plain output only")).toBeUndefined()
  })

  test("shares slots and records 429 backpressure in the SQLite budget", async () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-rate-budget-"))
    const dbPath = join(dir, "rate-budget.sqlite")
    process.env.ARGUS_RATE_BUDGET_DB = dbPath
    process.env.ARGUS_ENGAGEMENT_ID = "eng-shell-budget"
    process.env.ARGUS_BASH_RATE_RPS = "100"
    try {
      await acquireShellRateBudget("curl https://target.test/api")
      const Database = (await import("bun:sqlite")).Database
      const db = new Database(dbPath)
      const slots = db
        .query("SELECT engagement_id, host FROM rate_budget_slots")
        .all() as Array<{ engagement_id: string; host: string }>
      expect(slots).toEqual([{ engagement_id: "eng-shell-budget", host: "target.test" }])

      recordShellRateOutcome(
        "curl https://target.test/api",
        "HTTP/1.1 429 Too Many Requests\nRetry-After: 5",
        false,
      )
      const pressure = db
        .query("SELECT consecutive_429s, current_rps FROM rate_budget_backpressure")
        .get() as { consecutive_429s: number; current_rps: number }
      expect(pressure.consecutive_429s).toBe(1)
      expect(pressure.current_rps).toBe(50)
      db.close()
    } finally {
      delete process.env.ARGUS_RATE_BUDGET_DB
      delete process.env.ARGUS_ENGAGEMENT_ID
      delete process.env.ARGUS_BASH_RATE_RPS
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
