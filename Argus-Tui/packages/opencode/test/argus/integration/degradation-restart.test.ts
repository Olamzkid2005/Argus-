/**
 * Phase 12.3 — durable structured degradation history across real process
 * restarts. Separate Bun processes share only the real SQLite database.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { buildCheckpoint } from "../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../src/argus/browser/scope-guard"
import type { PhaseRecord } from "../../../src/argus/engagement/types"
import { StoragePaths } from "../../../src/argus/storage/paths"

const TARGET = "https://example.com"
const FIXTURE = join(import.meta.dir, "fixtures", "degradation-restart-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../..")

let workRoot: string
const cleanup: string[] = []
const savedScopeMode = process.env.ARGUS_SCOPE_MODE
const savedAllowedTargets = process.env.ARGUS_ALLOWED_TARGETS

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-degradation-restart-"))
  process.env.ARGUS_SCOPE_MODE = "allowlist"
  process.env.ARGUS_ALLOWED_TARGETS = "example.com"
})

afterAll(() => {
  for (const path of cleanup) {
    try { rmSync(path, { force: true }) } catch {}
  }
  try { rmSync(workRoot, { recursive: true, force: true }) } catch {}
  if (savedScopeMode === undefined) delete process.env.ARGUS_SCOPE_MODE
  else process.env.ARGUS_SCOPE_MODE = savedScopeMode
  if (savedAllowedTargets === undefined) delete process.env.ARGUS_ALLOWED_TARGETS
  else process.env.ARGUS_ALLOWED_TARGETS = savedAllowedTargets
})

function forgetEngagement(engagementId: string): void {
  try {
    const path = StoragePaths.engagementDbPath(engagementId)
    cleanup.push(path, `${path}-wal`, `${path}-shm`)
  } catch {}
}

async function child(
  mode: "fresh-crash" | "fresh-clean" | "resume",
  scenario: "llm" | "verification" | "capability",
  dbPath: string,
  engagementId: string,
  outPath?: string,
) {
  const args = ["run", FIXTURE, mode, scenario, dbPath, engagementId]
  if (outPath) args.push(outPath)
  const proc = Bun.spawn([process.execPath, ...args], {
    cwd: PACKAGE_ROOT,
    env: { ...process.env, ARGUS_LLM_MAX_REPLANS: "0", ARGUS_MAX_REPLANS: "0" },
    stdout: "pipe",
    stderr: "pipe",
  })
  let timedOut = false
  const killer = setTimeout(() => {
    timedOut = true
    proc.kill("SIGKILL")
  }, 120_000)
  const [stdout, stderr, status] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]).finally(() => clearTimeout(killer))
  if (timedOut) throw new Error(`fixture ${mode}/${scenario} timed out\nstdout:\n${stdout}\nstderr:\n${stderr}`)
  if (status !== 0) throw new Error(`fixture ${mode}/${scenario} exited ${status}\nstdout:\n${stdout}\nstderr:\n${stderr}`)
}

function plan(scenario: "llm" | "verification" | "capability") {
  const p = (id: string, name: string) => ({
    phaseId: id,
    name,
    workflowName: "test-workflow",
    target: TARGET,
    requiredCapabilities: [],
    config: {},
    previousPhaseResults: [],
    toolExecution: "sequential" as const,
    replanCycle: true,
  })
  return {
    workflow: "test-workflow",
    phases: [p("phase-scan", "scan"), p("phase-report", "report")],
    errorRecovery: {},
    planCreatedAt: new Date().toISOString(),
    ...(scenario === "capability"
      ? { degradations: ["code_analysis (no installed tool for code_analysis)"] }
      : {}),
  }
}

function prepareEngagement(dbPath: string, scenario: "llm" | "verification" | "capability") {
  const store = new EngagementStore(dbPath)
  const engagement = store.createEngagement(TARGET, "test-workflow")
  store.updateStatus(engagement.id, "RUNNING")
  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const planValue = plan(scenario)
  const phases: PhaseRecord[] = planValue.phases.map((p) => ({
    id: p.phaseId,
    engagementId: engagement.id,
    name: p.name,
    status: "PENDING",
    capabilities: [],
    executionMode: "sequential",
    replanCycle: true,
  }))
  store.savePhases(engagement.id, phases)
  store.saveCheckpoint(
    buildCheckpoint({
      engagement,
      plan: planValue,
      phases,
      scope: scopeEntriesFor(TARGET),
      budgetUsage: {
        llmCalls: 0,
        llmFailures: 0,
        inputTokens: 0,
        outputTokens: 0,
        costUsd: 0,
        costKnown: true,
        toolCalls: 0,
        requestCount: 0,
      },
      startedAt: started,
      now: new Date(Date.parse(started) + 1000),
    }),
  )
  store.close()
  forgetEngagement(engagement.id)
  return engagement.id
}

function readSummary(path: string) {
  return JSON.parse(readFileSync(path, "utf8")) as {
    status: string
    findings: number
    checkpointEntries: Array<{
      id: string
      category: string
      criticality: string
      affectsFinalConfidence: boolean
      reason: string
      phase?: string
      createdAt: string
      source: string
      engagementId: string
    }> | null
    outcomeAudits: string[]
    result?: string
  }
}

async function runScenario(
  dbName: string,
  scenario: "llm" | "verification" | "capability",
) {
  const dbPath = join(workRoot, `${dbName}.db`)
  const engagementId = prepareEngagement(dbPath, scenario)
  await child("fresh-crash", scenario, dbPath, engagementId)

  const store = new EngagementStore(dbPath)
  let statusAfterCrash: string | undefined
  let ledgerAfterCrash: any
  try {
    statusAfterCrash = store.getEngagement(engagementId)?.status
    ledgerAfterCrash = (store.getLatestCheckpoint(engagementId) as any)?.degradationLedger
  } finally {
    store.close()
  }

  const outPath = join(workRoot, `${dbName}.json`)
  await child("resume", scenario, dbPath, engagementId, outPath)
  return { engagementId, dbPath, statusAfterCrash, ledgerAfterCrash, summary: readSummary(outPath) }
}

describe("durable degradation history across real process restarts", () => {
  test("Scenario A — LLM fallback before crash stays DEGRADED after resume", async () => {
    const run = await runScenario("llm", "llm")

    expect(run.statusAfterCrash).toBe("RUNNING")
    expect(Array.isArray(run.ledgerAfterCrash)).toBe(true)
    const llm = run.ledgerAfterCrash.find((e: any) => e.category === "llm")
    expect(llm).toBeDefined()
    expect(llm.criticality).toBe("critical")
    expect(llm.affectsFinalConfidence).toBe(true)
    expect(llm.reason).toContain("HTTP 403")

    expect(run.summary.status).toBe("DEGRADED")
    expect(run.summary.outcomeAudits.some((m) => m.startsWith("DEGRADED"))).toBe(true)
    expect(run.summary.outcomeAudits.some((m) => m === "COMPLETED")).toBe(false)
    const restored = run.summary.checkpointEntries?.find((e) => e.category === "llm")
    expect(restored?.reason).toContain("HTTP 403")
    expect(restored?.criticality).toBe("critical")

    // Fresh uninterrupted execution with the same facts produces the same outcome.
    const cleanDb = join(workRoot, "llm-clean.db")
    const cleanId = prepareEngagement(cleanDb, "llm")
    const cleanOut = join(workRoot, "llm-clean.json")
    await child("fresh-clean", "llm", cleanDb, cleanId, cleanOut)
    const clean = readSummary(cleanOut)
    expect(clean.status).toBe("DEGRADED")
    expect(clean.outcomeAudits.some((m) => m.startsWith("DEGRADED"))).toBe(true)
  }, 60_000)

  test("Scenario B — verification degradation before crash is not reclassified clean", async () => {
    const run = await runScenario("verification", "verification")

    expect(run.statusAfterCrash).toBe("RUNNING")
    expect(Array.isArray(run.ledgerAfterCrash)).toBe(true)
    const verification = run.ledgerAfterCrash.find((e: any) => e.category === "verification")
    expect(verification).toBeDefined()
    expect(verification.criticality).toBe("critical")
    expect(verification.affectedFinalConfidence === true || verification.affectsFinalConfidence === true).toBe(true)
    expect(verification.reason).toContain("managed browser unavailable")

    expect(run.summary.status).toBe("DEGRADED")
    expect(run.summary.outcomeAudits.some((m) => m.startsWith("DEGRADED"))).toBe(true)
    expect(run.summary.outcomeAudits.some((m) => m === "COMPLETED")).toBe(false)
    expect(run.summary.checkpointEntries?.some((e) => e.category === "verification")).toBe(true)
  }, 60_000)

  test("Scenario C — capability omission stays COMPLETED_WITH_GAPS with the original reason", async () => {
    const run = await runScenario("capability", "capability")

    expect(run.statusAfterCrash).toBe("RUNNING")
    const entries = run.ledgerAfterCrash.filter((e: any) => e.category === "capability-missing")
    expect(entries).toHaveLength(1)
    expect(entries[0].criticality).toBe("non-critical")
    expect(entries[0].affectsFinalConfidence).toBe(true)
    expect(entries[0].reason).toBe("code_analysis (no installed tool for code_analysis)")

    expect(run.summary.status).toBe("COMPLETED_WITH_GAPS")
    const capabilityEntries = run.summary.checkpointEntries?.filter((e) => e.category === "capability-missing") ?? []
    expect(capabilityEntries).toHaveLength(1)
    expect(capabilityEntries[0].reason).toBe("code_analysis (no installed tool for code_analysis)")
    expect(capabilityEntries[0].criticality).toBe("non-critical")
    const outcome = run.summary.outcomeAudits.filter((m) => m.includes("COMPLETED_WITH_GAPS")).pop()
    expect(outcome).toContain("capability-missing: code_analysis (no installed tool for code_analysis)")
    expect(run.summary.outcomeAudits.some((m) => m.startsWith("DEGRADED"))).toBe(false)
  }, 60_000)
})
