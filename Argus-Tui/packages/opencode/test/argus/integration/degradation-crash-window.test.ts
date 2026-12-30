/**
 * Phase 12.4 / P2 — TypeScript degradation crash windows.
 *
 * A degradation entry recorded after one phase checkpoint and before the next
 * one used to survive only in memory. The first process below is terminated by
 * the store wrapper on the first checkpoint that carries the new entry, in a
 * separate Bun process that shares only the real SQLite database; the second
 * process resumes and must recover the exact category, criticality and original
 * reason. Test doubles: worker bridge, executor, managed browser, planner (no
 * live scanner/LLM/browser exists here).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { buildCheckpoint } from "../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../src/argus/browser/scope-guard"
import { StoragePaths } from "../../../src/argus/storage/paths"
import type { PhaseRecord } from "../../../src/argus/engagement/types"
import type { AssessmentPlan } from "../../../src/argus/planner/types"
import type { NormalizedFinding } from "../../../src/argus/shared/types"

const TARGET = "https://example.com"
const FIXTURE = join(import.meta.dir, "fixtures", "degradation-crash-window-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../..")

type Scenario =
  | "llm-after-checkpoint"
  | "verification-before-checkpoint"
  | "resume-partial"

let workRoot: string
const cleanup: string[] = []
const savedScopeMode = process.env.ARGUS_SCOPE_MODE
const savedAllowedTargets = process.env.ARGUS_ALLOWED_TARGETS

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-degradation-crash-window-"))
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
  mode: "fresh-crash" | "resume-crash" | "resume",
  scenario: Scenario,
  dbPath: string,
  engagementId: string,
  outPath?: string,
): Promise<{ status: number; stdout: string; stderr: string }> {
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
  return { status, stdout, stderr }
}

function plan(): AssessmentPlan {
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
    phases: [p("phase-recon", "recon"), p("phase-scan", "vuln_scan"), p("phase-report", "report")],
    errorRecovery: {},
    planCreatedAt: new Date().toISOString(),
  }
}

function prepareEngagement(dbPath: string): string {
  const store = new EngagementStore(dbPath)
  const engagement = store.createEngagement(TARGET, "test-workflow")
  store.updateStatus(engagement.id, "RUNNING")
  const started = engagement.createdAt
  const planValue = plan()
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

interface LedgerEntry {
  id: string
  category: string
  criticality: string
  affectsFinalConfidence: boolean
  reason: string
  phase?: string
  createdAt: string
  source: string
  engagementId: string
}

interface Summary {
  status: string
  checkpointEntries: LedgerEntry[] | null
  outcomeAudits: string[]
  message?: string
}

function readSummary(path: string): Summary {
  return JSON.parse(readFileSync(path, "utf8")) as Summary
}

function ledgerAfterCrash(dbPath: string, engagementId: string): {
  status: string | undefined
  entries: LedgerEntry[] | undefined
} {
  const store = new EngagementStore(dbPath)
  try {
    return {
      status: store.getEngagement(engagementId)?.status,
      entries: (store.getLatestCheckpoint(engagementId) as { degradationLedger?: LedgerEntry[] } | undefined)
        ?.degradationLedger,
    }
  } finally {
    store.close()
  }
}

async function runWindow(dbName: string, scenario: Scenario) {
  const dbPath = join(workRoot, `${dbName}.db`)
  const engagementId = prepareEngagement(dbPath)
  const crash = await child("fresh-crash", scenario, dbPath, engagementId)
  // The fixture exits 2 only when it was terminated right after the ledger
  // checkpoint. Any other exit means the degradation never became durable.
  if (crash.status !== 2) {
    throw new Error(
      `fresh child did not crash on the ledger checkpoint (exit ${crash.status})\nstdout:\n${crash.stdout}\nstderr:\n${crash.stderr}`,
    )
  }
  const afterCrash = ledgerAfterCrash(dbPath, engagementId)
  const outPath = join(workRoot, `${dbName}.json`)
  const resumed = await child("resume", scenario, dbPath, engagementId, outPath)
  if (resumed.status !== 0) {
    throw new Error(
      `resume child exited ${resumed.status}\nstdout:\n${resumed.stdout}\nstderr:\n${resumed.stderr}`,
    )
  }
  return { engagementId, afterCrash, summary: readSummary(outPath) }
}

describe("TypeScript degradation crash windows", () => {
  test("an LLM fallback recorded after the phase checkpoint survives a restart", async () => {
    const run = await runWindow("llm-after-checkpoint", "llm-after-checkpoint")

    // The first process died after the flush and before the next checkpoint.
    expect(run.afterCrash.status).toBe("RUNNING")
    const crashed = run.afterCrash.entries ?? []
    const llmAtCrash = crashed.filter((e) => e.category === "llm")
    expect(llmAtCrash).toHaveLength(1)
    expect(llmAtCrash[0].criticality).toBe("critical")
    expect(llmAtCrash[0].affectsFinalConfidence).toBe(true)
    expect(llmAtCrash[0].reason).toContain("HTTP 403")

    // The second process recovered the same entry, not a re-derived string.
    expect(run.summary.status).toBe("DEGRADED")
    const restored = (run.summary.checkpointEntries ?? []).filter((e) => e.category === "llm")
    expect(restored).toHaveLength(1)
    expect(restored[0].id).toBe(llmAtCrash[0].id)
    expect(restored[0].reason).toBe(llmAtCrash[0].reason)
    expect(restored[0].criticality).toBe("critical")
    expect(run.summary.outcomeAudits.some((m) => m.startsWith("DEGRADED"))).toBe(true)
    expect(run.summary.outcomeAudits.some((m) => m === "COMPLETED")).toBe(false)
  })

  test("a verification degradation recorded before the next checkpoint survives a restart", async () => {
    const run = await runWindow("verification-before-checkpoint", "verification-before-checkpoint")

    expect(run.afterCrash.status).toBe("RUNNING")
    const crashed = run.afterCrash.entries ?? []
    const verificationAtCrash = crashed.filter((e) => e.category === "verification")
    expect(verificationAtCrash).toHaveLength(1)
    expect(verificationAtCrash[0].criticality).toBe("critical")
    expect(verificationAtCrash[0].affectsFinalConfidence).toBe(true)
    expect(verificationAtCrash[0].reason).toContain("managed browser unavailable")

    expect(run.summary.status).toBe("DEGRADED")
    const restored = (run.summary.checkpointEntries ?? []).filter((e) => e.category === "verification")
    expect(restored).toHaveLength(1)
    expect(restored[0].id).toBe(verificationAtCrash[0].id)
    expect(restored[0].reason).toBe(verificationAtCrash[0].reason)
    expect(restored[0].criticality).toBe("critical")
    expect(run.summary.outcomeAudits.some((m) => m.startsWith("DEGRADED"))).toBe(true)
  })

  test("a resume records a partial-phase degradation durably before the phase checkpoint", async () => {
    const dbPath = join(workRoot, "resume-partial.db")
    const engagementId = prepareEngagement(dbPath)

    const crash = await child("resume-crash", "resume-partial", dbPath, engagementId)
    if (crash.status !== 2) {
      throw new Error(
        `resume child did not crash on the degradation audit (exit ${crash.status})\nstdout:\n${crash.stdout}\nstderr:\n${crash.stderr}`,
      )
    }
    const afterCrash = ledgerAfterCrash(dbPath, engagementId)
    const partialAtCrash = (afterCrash.entries ?? []).filter((e) => e.category === "phase-partial")
    expect(partialAtCrash).toHaveLength(1)
    expect(partialAtCrash[0].reason).toContain("scan coverage incomplete")
    expect(partialAtCrash[0].criticality).toBe("non-critical")

    // The second process finds the phase terminal (PARTIAL) and finalizes.
    const outPath = join(workRoot, "resume-partial.json")
    const resumed = await child("resume", "resume-partial", dbPath, engagementId, outPath)
    if (resumed.status !== 0) {
      throw new Error(`resume child exited ${resumed.status}\n${resumed.stdout}\n${resumed.stderr}`)
    }
    const summary = readSummary(outPath)
    expect(summary.status).toBe("COMPLETED_WITH_GAPS")
    const restored = (summary.checkpointEntries ?? []).filter((e) => e.category === "phase-partial")
    expect(restored).toHaveLength(1)
    expect(restored[0].id).toBe(partialAtCrash[0].id)
    expect(restored[0].reason).toBe(partialAtCrash[0].reason)
  })
})

// ── Checkpoint persistence failure while saving a degradation ──────────────

const registries = {
  loadAll() {},
  load() {},
  getWorkflow() { return null },
  listWorkflows() { return [] },
  findByCapabilities() { return null },
  addWorkflow() {},
  listTools() { return [] },
  getToolsByCapability() { return [] },
  getTool() { return undefined },
  selectBest() { return [] },
  setWorkerToolStatus() { return [] },
  setConfig() {},
  getCapabilities() { return [] },
  getToolTimeout() { return 60 },
  getWorkerBlockReason() { return undefined },
  isWorkerBlocked() { return false },
}

const completed = (phaseId: string) => ({
  phaseId,
  status: "completed" as const,
  findings: [] as NormalizedFinding[],
  artifacts: [],
  errors: [],
  durationMs: 1,
})

const silentBridge = {
  supervisor: { degraded: false },
  connect: async () => {},
  disconnect: async () => {},
  getTools: async () => [],
  acquireEngagementLock: async () => ({ acquired: true }),
  setRegistryTools() {},
  phaseComplete: async () => ({
    stop: false,
    next_capabilities: [],
    reasoning: "LLM unavailable: provider returned HTTP 403",
    fallback: true,
  }),
  getAttackGraph: async () => ({ chains: [], chain_plans: [] }),
  getAttackGraphSnapshot: async () => ({ nodes: [], edges: [] }),
  budgetStatus: async () => ({ engagementId: "", toolCalls: 0, executedTools: [], identities: [], sessions: 0 }),
}

describe("degradation ledger persistence failures are surfaced", () => {
  test("a failed degradation checkpoint write finalizes FAILED and keeps the original reason", async () => {
    const { WorkflowRunner } = await import("../../../src/argus/workflow-runner")
    const dbPath = join(workRoot, "persist-failure.db")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "test-workflow")
    store.updateStatus(engagement.id, "RUNNING")
    const planValue = plan()

    // The real store persists everything except a checkpoint that carries the
    // LLM fallback entry: that write fails, as a full disk would.
    const realSave = store.saveCheckpoint.bind(store)
    let failedLedgerWrite = false
    store.saveCheckpoint = ((checkpoint: unknown) => {
      const ledger = (checkpoint as { degradationLedger?: Array<{ category?: string }> }).degradationLedger ?? []
      if (ledger.some((entry) => entry.category === "llm")) {
        failedLedgerWrite = true
        throw new Error("checkpoint store rejected the ledger write")
      }
      realSave(checkpoint as never)
    }) as typeof store.saveCheckpoint

    const runner = new WorkflowRunner({
      store,
      workflowRegistry: registries,
      toolRegistry: registries,
      planner: { plan: () => ({ ...planValue, phases: [planValue.phases[0]] }), replan: () => null },
      executor: {
        loadGates() {},
        setOnProgress() {},
        setToolConfig() {},
        setFeatureFlags() {},
        setExecutionOptions() {},
        getToolHealth() { return [] },
        getApprovalDecisions() { return [] },
        async execute(p: { phaseId: string }) {
          return completed(p.phaseId) as never
        },
      },
      bridge: silentBridge,
      confidenceEngine: { promote: (f: { confidence?: number }) => f.confidence ?? 0, shouldFinalize: () => false },
      credStore: {
        load() {},
        listRoles: () => [],
        getDefaultCredentials: () => null,
        getAllCredentials: () => ({}),
      },
      openManagedBrowser: (async () => {
        throw new Error("managed browser unavailable")
      }) as never,
    } as never)

    const result = await runner.run({ target: TARGET, engagementId: engagement.id, useLLM: true })
    try {
      expect(failedLedgerWrite).toBe(true)
      // Persistence failure wins: the run cannot claim a durable result.
      expect(result.success).toBe(false)
      expect(result.error).toContain("checkpoint store rejected the ledger write")
      expect(store.getEngagement(engagement.id)?.status).toBe("FAILED")
      const audits = store.getAuditLog(engagement.id)
      const persistence = audits
        .filter((entry) => entry.eventType === "PERSISTENCE_FAILED")
        .map((entry) => entry.message)
      expect(persistence.join(" | ")).toContain("degradation ledger")
      expect(persistence.join(" | ")).toContain("checkpoint store rejected the ledger write")
      // The original degradation reason was not replaced by the write error.
      expect(result.degradations?.some((d) => d.startsWith("llm:") && d.includes("HTTP 403"))).toBe(true)
    } finally {
      store.close()
    }
  })
})
