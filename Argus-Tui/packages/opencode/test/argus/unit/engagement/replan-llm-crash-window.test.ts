import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { spawnSync } from "child_process"
import { EngagementStore } from "@argus/engagement/store"
import { buildCheckpoint } from "@argus/engagement/checkpoint"
import { scopeEntriesFor } from "@argus/browser/scope-guard"
import { StoragePaths } from "@argus/storage/paths"

/**
 * The LLM crash window, with real process death and real persisted storage.
 *
 * The rule-driven crash-window tests cannot prove anything about the LLM
 * allowance: they run with `llmMaxReplans = 0`, so an LLM counter restored as 0
 * looks identical to one restored as spent. Here the cycle is spent by the real
 * `WorkflowPlanner` on an LLM suggestion (the model itself is stubbed at the
 * planner's LLM seam), the process is hard-killed immediately after the replan
 * checkpoint is written, and a new process opens that checkpoint.
 */

const TARGET = "https://example.com"
const FIXTURE = join(import.meta.dir, "fixtures", "replan-crash-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../../..")

let workRoot: string
const cleanup: string[] = []

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-replan-llm-crash-"))
})

afterAll(() => {
  for (const path of cleanup) {
    try { rmSync(path, { recursive: true, force: true }) } catch { /* best-effort */ }
  }
  try { rmSync(workRoot, { recursive: true, force: true }) } catch { /* best-effort */ }
})

/**
 * Restore environment variables exactly, including the difference between
 * "unset" and "set to an empty string". `delete` on a variable that was
 * inherited (from `.env` or the developer's shell) silently changes the rest of
 * the session, so ownership is checked with `hasOwnProperty`.
 */
function captureEnv(names: string[]): () => void {
  const saved = names.map((name) => ({
    name,
    wasSet: Object.prototype.hasOwnProperty.call(process.env, name),
    value: process.env[name],
  }))
  return () => {
    for (const { name, wasSet, value } of saved) {
      if (wasSet) process.env[name] = value ?? ""
      else delete process.env[name]
    }
  }
}

function forgetEngagement(engagementId: string): void {
  try {
    const path = StoragePaths.engagementDbPath(engagementId)
    cleanup.push(path, `${path}-wal`, `${path}-shm`)
  } catch {
    // Storage location unavailable — nothing to clean up.
  }
}

function runChild(
  mode: "fresh-llm" | "resume-llm",
  dbPath: string,
  engagementId: string,
  env: Record<string, string>,
) {
  return spawnSync(process.execPath, ["run", FIXTURE, mode, dbPath, engagementId], {
    cwd: PACKAGE_ROOT,
    env: { ...process.env, ...env },
    encoding: "utf8",
    timeout: 120_000,
  })
}

function expectCrashExit(child: ReturnType<typeof runChild>): void {
  if (child.status !== 0) {
    throw new Error(
      `crash fixture exited ${child.status} instead of dying at the LLM-inserted phase\n` +
        `stdout:\n${child.stdout}\nstderr:\n${child.stderr}`,
    )
  }
}

/** Execute the remaining plan with a stub, recording exactly what runs. */
async function resumeInProcess(store: EngagementStore, engagementId: string) {
  const { resumeCommand } = await import("@argus/commands/resume")
  const executed: string[] = []
  const result = await resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: { connect: async () => {}, disconnect: async () => {} } as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(phase: { phaseId: string }) {
        executed.push(phase.phaseId)
        return {
          phaseId: phase.phaseId, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 0,
        } as never
      },
    } as never,
    onProgress: () => {},
  })
  return { executed, result }
}

function llmInsertedPhases(checkpoint: { plan: { phases: Array<{ config: Record<string, unknown> }> } }) {
  return checkpoint.plan.phases.filter(
    (phase) => (phase.config.replan as { source?: string } | undefined)?.source === "replan-llm",
  )
}

describe("replan crash window (LLM allowance, hard process termination)", () => {
  test("a fresh run that dies after an LLM replan keeps that phase and the spent LLM cycle", async () => {
    const dbPath = join(workRoot, "fresh-llm.db")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "RUNNING")
    store.close()
    forgetEngagement(engagement.id)

    // Rule budget 0: only the LLM can account for the inserted phase.
    const child = runChild("fresh-llm", dbPath, engagement.id, {
      ARGUS_MAX_REPLANS: "0",
      ARGUS_LLM_MAX_REPLANS: "1",
    })
    expectCrashExit(child)

    const reopened = new EngagementStore(dbPath)
    try {
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint).not.toBeNull()
      // Killed before finalization: this is the state the crash left behind.
      expect(checkpoint!.completedAt).toBeUndefined()

      const inserted = llmInsertedPhases(checkpoint!)
      expect(inserted).toHaveLength(1)
      const insertedId = (inserted[0] as unknown as { phaseId: string }).phaseId
      // The invocation identity is durable with the phase it produced.
      expect((inserted[0].config.replan as { cycleId?: string }).cycleId).toMatch(/^cycle-/)

      // One LLM cycle spent, recorded before the phase ran.
      expect(checkpoint!.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 0, llmMaxReplans: 1 })
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === insertedId)?.status)
        .toBe("RUNNING")

      // A changed environment asks for far more allowance than was approved.
      const restoreEnv = captureEnv(["ARGUS_MAX_REPLANS", "ARGUS_LLM_MAX_REPLANS", "ARGUS_PLANNER_LLM"])
      process.env.ARGUS_MAX_REPLANS = "99"
      process.env.ARGUS_LLM_MAX_REPLANS = "99"
      let outcome: Awaited<ReturnType<typeof resumeInProcess>>
      try {
        outcome = await resumeInProcess(reopened, engagement.id)
      } finally {
        restoreEnv()
      }

      // The inserted phase survived the restart and ran exactly once...
      if (outcome.executed.length !== 1 || outcome.executed[0] !== insertedId) {
        throw new Error(`DIAG resume executed ${JSON.stringify(outcome.executed)} message=${JSON.stringify(outcome.result)}`)
      }
      // ...no second LLM cycle was granted, so nothing new was inserted...
      expect(llmInsertedPhases(reopened.getLatestCheckpoint(engagement.id)!)).toHaveLength(1)
      expect(
        reopened.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
      ).toHaveLength(1)
      // ...and the approved limits are still the ones on disk.
      const final = reopened.getLatestCheckpoint(engagement.id)!
      expect(final.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(final.limits).toMatchObject({ maxReplans: 0, llmMaxReplans: 1 })
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED")
    } finally {
      reopened.close()
    }
  })

  test("a resumed run that dies after an LLM replan keeps that phase and the spent LLM cycle", async () => {
    const dbPath = join(workRoot, "resume-llm.db")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "INTERRUPTED")
    forgetEngagement(engagement.id)

    const startedAt = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
    const plan = {
      workflow: "full_assessment",
      phases: [
        {
          phaseId: "phase-1", name: "recon", workflowName: "full_assessment", target: TARGET,
          requiredCapabilities: [], config: {}, previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: false,
        },
      ],
      errorRecovery: {},
      planCreatedAt: "2026-11-14T10:00:00.000Z",
    }
    const phases = [
      {
        id: "phase-1", engagementId: engagement.id, name: "recon", status: "PENDING" as const,
        capabilities: [], executionMode: "sequential" as const, replanCycle: false,
      },
    ]
    store.savePhases(engagement.id, phases)
    store.saveCheckpoint(buildCheckpoint({
      engagement,
      plan: plan as never,
      phases: phases as never,
      scope: scopeEntriesFor(engagement.target),
      // One LLM cycle approved and none spent yet: the resumed run may spend it.
      limits: { maxReplans: 0, llmMaxReplans: 1 },
      replanUsage: { rule: 0, llm: 0 },
      budgetUsage: {
        llmCalls: 0, llmFailures: 0, inputTokens: 0, outputTokens: 0,
        costUsd: 0, costKnown: true, toolCalls: 0, requestCount: 0,
      },
      startedAt,
      now: new Date(Date.parse(startedAt) + 2000),
    }))
    store.close()

    const child = runChild("resume-llm", dbPath, engagement.id, {
      ARGUS_MAX_REPLANS: "99",
      ARGUS_LLM_MAX_REPLANS: "99",
    })
    expectCrashExit(child)

    const reopened = new EngagementStore(dbPath)
    try {
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint!.completedAt).toBeUndefined()
      const inserted = llmInsertedPhases(checkpoint!)
      expect(inserted).toHaveLength(1)
      const insertedId = (inserted[0] as unknown as { phaseId: string }).phaseId
      // The environment asked for 99; the approval on disk was 1, and it is spent.
      expect(checkpoint!.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 0, llmMaxReplans: 1 })
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === insertedId)?.status)
        .toBe("RUNNING")

      const restoreEnv = captureEnv(["ARGUS_MAX_REPLANS", "ARGUS_LLM_MAX_REPLANS"])
      process.env.ARGUS_MAX_REPLANS = "99"
      process.env.ARGUS_LLM_MAX_REPLANS = "99"
      let outcome: Awaited<ReturnType<typeof resumeInProcess>>
      try {
        outcome = await resumeInProcess(reopened, engagement.id)
      } finally {
        restoreEnv()
      }

      expect(outcome.executed.filter((id) => id === insertedId)).toHaveLength(1)
      expect(llmInsertedPhases(reopened.getLatestCheckpoint(engagement.id)!)).toHaveLength(1)
      expect(reopened.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 0, llm: 1 })
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED")
    } finally {
      reopened.close()
    }
  })
})
