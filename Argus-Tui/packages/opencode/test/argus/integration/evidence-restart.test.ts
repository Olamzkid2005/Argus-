/**
 * Phase 12.2 — real process-restart evidence preservation.
 *
 * One child process runs the real workflow runner against the real SQLite
 * store, verifies a HIGH finding and dies hard during the next phase. A
 * second, separate process opens the same database, resumes the engagement,
 * and reconstructs verification/goal evidence. The final outcome must match
 * an uninterrupted run: the proof is neither lost nor double-counted.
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
const FIXTURE = join(import.meta.dir, "fixtures", "evidence-restart-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../..")

let workRoot: string
const cleanup: string[] = []
const savedScopeMode = process.env.ARGUS_SCOPE_MODE
const savedAllowedTargets = process.env.ARGUS_ALLOWED_TARGETS

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-evidence-restart-"))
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
  dbPath: string,
  engagementId: string,
  outPath?: string,
) {
  const args = ["run", FIXTURE, mode, dbPath, engagementId]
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
  if (timedOut) throw new Error(`fixture ${mode} timed out\nstdout:\n${stdout}\nstderr:\n${stderr}`)
  if (status !== 0) throw new Error(`fixture ${mode} exited ${status}\nstdout:\n${stdout}\nstderr:\n${stderr}`)
}

function plan() {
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
  }
}

function prepareEngagement(dbPath: string) {
  const store = new EngagementStore(dbPath)
  const engagement = store.createEngagement(TARGET, "test-workflow")
  store.updateStatus(engagement.id, "RUNNING")
  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const planValue = plan()
  const phases: PhaseRecord[] = planValue.phases.map((p, index) => ({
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
    findingIds: string[]
    proofStatuses: Array<string | null>
    findingStatuses: string[]
    verification: { attempted: number; confirmed: number }
    ledger: {
      assessmentGoal: string
      findingGoalsCreated: number
      findingGoalsProven: number
      goalsCreated: number
      goalsProven: number
    }
    outcomeAudits: string[]
  }
}

describe("real process restart preserves verified evidence and proven goals", () => {
  test("crash, reopen in a new process, resume: same outcome as uninterrupted run", async () => {
    // Baseline: uninterrupted execution of the same workflow.
    const cleanDb = join(workRoot, "clean.db")
    const cleanId = prepareEngagement(cleanDb)
    const cleanOut = join(workRoot, "clean.json")
    await child("fresh-clean", cleanDb, cleanId, cleanOut)
    const clean = readSummary(cleanOut)
    expect(clean.status).toBe("COMPLETED")
    expect(clean.findings).toBe(1)
    expect(clean.verification).toEqual({ attempted: 1, confirmed: 1 })
    expect(clean.ledger).toEqual({
      assessmentGoal: "proven",
      findingGoalsCreated: 1,
      findingGoalsProven: 1,
      goalsCreated: 2,
      goalsProven: 2,
    })

    // First process: verifies the finding, persists it at the phase boundary,
    // then dies hard during the next phase.
    const dbPath = join(workRoot, "crash.db")
    const engagementId = prepareEngagement(dbPath)
    await child("fresh-crash", dbPath, engagementId)

    const afterCrash = new EngagementStore(dbPath)
    try {
      const stored = afterCrash.getFindings(engagementId)
      expect(stored).toHaveLength(1)
      expect(stored[0].status).toBe("CONFIRMED")
      expect(String(stored[0].verificationResult?.proofStatus)).toBe("reproduced")
      expect(stored[0].verificationResult?.controls?.length).toBe(1)
      // Not finalized: the first process died before the final outcome.
      expect(afterCrash.getEngagement(engagementId)?.status).toBe("RUNNING")
    } finally {
      afterCrash.close()
    }

    // Second, separate process: reconstruct and finish.
    const resumeOut = join(workRoot, "resumed.json")
    await child("resume", dbPath, engagementId, resumeOut)
    const resumed = readSummary(resumeOut)

    expect(resumed.status).toBe("COMPLETED")
    expect(resumed.findings).toBe(1)
    expect(resumed.findingIds).toEqual(["f-restart-high"])
    expect(resumed.proofStatuses).toEqual(["reproduced"])
    expect(resumed.findingStatuses).toEqual(["CONFIRMED"])
    expect(resumed.verification).toEqual(clean.verification)
    expect(resumed.ledger).toEqual(clean.ledger)
    expect(resumed.ledger.goalsCreated).toBe(2)
    expect(resumed.ledger.goalsProven).toBe(2)
    expect(resumed.outcomeAudits.some((m) => m === "COMPLETED")).toBe(true)
    expect(resumed.outcomeAudits.some((m) => m.startsWith("COMPLETED_WITH_GAPS"))).toBe(false)
  }, 120_000)
})
