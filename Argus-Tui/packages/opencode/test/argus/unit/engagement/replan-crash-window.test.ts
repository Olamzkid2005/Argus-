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
 * The crash window is real process death, so these tests really kill a child
 * process (`process.exit` in the fixture) immediately before an inserted replan
 * phase executes — no `finally`, no final checkpoint — then reopen the
 * engagement from storage and resume it.
 *
 * They fail if a replan decision is only durable in memory: the inserted phase
 * is missing from the checkpoint plan, or its consumed cycle is granted again.
 */

const TARGET = "https://example.com"
const FIXTURE = join(import.meta.dir, "fixtures", "replan-crash-child.ts")
const PACKAGE_ROOT = join(import.meta.dir, "../../../..")

/**
 * Restore environment variables exactly, including the difference between
 * "unset" and "set to an empty string". `delete` on a variable this test never
 * set would erase a value inherited from `.env` or the developer's shell and
 * contaminate every later test in the run, so ownership is explicit here.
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

let workRoot: string
const cleanup: string[] = []

beforeAll(() => {
  workRoot = mkdtempSync(join(tmpdir(), "argus-replan-crash-"))
})

afterAll(() => {
  for (const path of cleanup) {
    try { rmSync(path, { recursive: true, force: true }) } catch { /* best-effort */ }
  }
  try { rmSync(workRoot, { recursive: true, force: true }) } catch { /* best-effort */ }
})

function freshDbPath(name: string): string {
  return join(workRoot, `${name}.db`)
}

/** Remove the per-engagement database a test created, so runs do not accumulate. */
function forgetEngagement(engagementId: string): void {
  try {
    const path = StoragePaths.engagementDbPath(engagementId)
    cleanup.push(path, `${path}-wal`, `${path}-shm`)
  } catch {
    // Storage location unavailable — nothing to clean up.
  }
}

function runChild(
  mode: "fresh" | "resume",
  dbPath: string,
  engagementId: string,
  env: Record<string, string>,
) {
  return spawnSync(process.execPath, ["run", FIXTURE, mode, dbPath, engagementId], {
    cwd: PACKAGE_ROOT,
    env: { ...process.env, ARGUS_LLM_MAX_REPLANS: "0", ...env },
    encoding: "utf8",
    timeout: 120_000,
  })
}

function expectCrashExit(child: ReturnType<typeof runChild>): void {
  if (child.status !== 0) {
    throw new Error(
      `crash fixture exited ${child.status} instead of dying at the inserted phase\n` +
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

describe("replan crash window (hard process termination)", () => {
  test("a fresh run that dies after replanning keeps the inserted phase and the spent cycle", async () => {
    const dbPath = freshDbPath("fresh")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "RUNNING")
    store.close()
    forgetEngagement(engagement.id)

    const child = runChild("fresh", dbPath, engagement.id, { ARGUS_MAX_REPLANS: "1" })
    expectCrashExit(child)

    // Reopened from storage, not from the runner's memory.
    const reopened = new EngagementStore(dbPath)
    try {
      expect(reopened.getEngagement(engagement.id)!.status).toBe("RUNNING")
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint).not.toBeNull()
      // No finalization checkpoint: this is the state the crash left behind.
      expect(checkpoint!.completedAt).toBeUndefined()

      const inserted = checkpoint!.plan.phases.filter((phase) => phase.replanCycle)
      expect(inserted.map((phase) => phase.phaseId)).toEqual(["replan-1-manual"])
      expect(checkpoint!.replanUsage).toEqual({ rule: 1, llm: 0 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 1, llmMaxReplans: 0 })
      expect(checkpoint!.actions.some((action) => action.id === "replan-1-manual")).toBe(true)

      // Killed as the phase started: the record must not claim it completed.
      const storedPhases = reopened.getPhases(engagement.id)
      expect(storedPhases.find((phase) => phase.id === "replan-1-manual")?.status).toBe("RUNNING")

      // Resume with an environment that asks for a much larger budget: the
      // recorded limit is the approval, not the current environment.
      const restoreEnv = captureEnv(["ARGUS_MAX_REPLANS", "ARGUS_LLM_MAX_REPLANS"])
      process.env.ARGUS_MAX_REPLANS = "99"
      process.env.ARGUS_LLM_MAX_REPLANS = "99"
      let outcome: Awaited<ReturnType<typeof resumeInProcess>>
      try {
        outcome = await resumeInProcess(reopened, engagement.id)
      } finally {
        restoreEnv()
      }

      // The inserted phase survived, ran exactly once, and did not reappear.
      expect(outcome.executed[0]).toBe("replan-1-manual")
      expect(outcome.executed.filter((id) => id === "replan-1-manual")).toHaveLength(1)
      expect(
        reopened.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
      ).toHaveLength(1)
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED")
      expect(reopened.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 1, llm: 0 })
    } finally {
      reopened.close()
    }
  })

  test("a resumed run that dies after another replan keeps every inserted phase and both counters", async () => {
    const dbPath = freshDbPath("resumed")
    const store = new EngagementStore(dbPath)
    const engagement = store.createEngagement(TARGET, "assessment")
    store.updateStatus(engagement.id, "INTERRUPTED")
    forgetEngagement(engagement.id)

    const startedAt = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
    const plan = {
      workflow: "full_assessment",
      phases: [
        {
          phaseId: "phase-recon", name: "recon", workflowName: "full_assessment", target: TARGET,
          requiredCapabilities: [], config: {}, previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: false,
        },
        {
          phaseId: "phase-sqlmap", name: "sqlmap", workflowName: "full_assessment", target: TARGET,
          requiredCapabilities: [], config: {}, previousPhaseResults: [],
          toolExecution: "sequential", replanCycle: false,
        },
      ],
      errorRecovery: {},
      planCreatedAt: "2026-11-14T10:00:00.000Z",
    }
    const phases = [
      {
        id: "phase-recon", engagementId: engagement.id, name: "recon", status: "COMPLETED" as const,
        capabilities: [], executionMode: "sequential" as const, replanCycle: false,
        startedAt, completedAt: new Date(Date.parse(startedAt) + 1000).toISOString(),
      },
      {
        id: "phase-sqlmap", engagementId: engagement.id, name: "sqlmap", status: "PENDING" as const,
        capabilities: [], executionMode: "sequential" as const, replanCycle: false,
      },
    ]
    store.savePhases(engagement.id, phases)
    const findingAt = new Date().toISOString()
    store.saveFindings(engagement.id, [{
      id: "finding-graphql-crash", title: "GraphQL endpoint exposed", severity: "MEDIUM",
      confidence: "MEDIUM", status: "PENDING", description: "GraphQL introspection is enabled",
      subtype: "graphql", tool: "web_scanner", phase: "recon",
      created_at: findingAt, updated_at: findingAt, url: "https://example.com/graphql",
    }] as never)
    store.saveCheckpoint(buildCheckpoint({
      engagement,
      plan: plan as never,
      phases: phases as never,
      scope: scopeEntriesFor(engagement.target),
      limits: { maxReplans: 1, llmMaxReplans: 0 },
      replanUsage: { rule: 0, llm: 0 },
      budgetUsage: {
        llmCalls: 0, llmFailures: 0, inputTokens: 0, outputTokens: 0,
        costUsd: 0, costKnown: true, toolCalls: 1, requestCount: 0,
      },
      startedAt,
      now: new Date(Date.parse(startedAt) + 2000),
    }))
    store.close()

    // The child's environment asks for 99 cycles; the checkpoint says 1.
    const child = runChild("resume", dbPath, engagement.id, { ARGUS_MAX_REPLANS: "99" })
    expectCrashExit(child)

    const reopened = new EngagementStore(dbPath)
    try {
      const checkpoint = reopened.getLatestCheckpoint(engagement.id)
      expect(checkpoint!.completedAt).toBeUndefined()
      const inserted = checkpoint!.plan.phases.filter((phase) => phase.replanCycle)
      expect(inserted).toHaveLength(1)
      expect(inserted[0].phaseId.startsWith("replan-1-")).toBe(true)
      // Both counters and both limits survived the crash exactly as spent.
      expect(checkpoint!.replanUsage).toEqual({ rule: 1, llm: 0 })
      expect(checkpoint!.limits).toMatchObject({ maxReplans: 1, llmMaxReplans: 0 })
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === "phase-sqlmap")?.status)
        .toBe("COMPLETED")
      // It was killed after the phase started and before it completed: the
      // stored record must say exactly that, not claim work that never ran.
      expect(reopened.getPhases(engagement.id).find((phase) => phase.id === inserted[0].phaseId)?.status)
        .toBe("RUNNING")

      const outcome = await resumeInProcess(reopened, engagement.id)
      const insertedId = inserted[0].phaseId
      // Nothing disappeared, and nothing ran twice.
      if (JSON.stringify(outcome.executed) !== JSON.stringify([insertedId])) {
        throw new Error(`DIAG resume executed ${JSON.stringify(outcome.executed)} message=${JSON.stringify(outcome.result)}`)
      }
      expect(
        reopened.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
      ).toHaveLength(1)
      expect(reopened.getLatestCheckpoint(engagement.id)!.plan.phases.filter((phase) => phase.replanCycle))
        .toHaveLength(1)
      expect(reopened.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 1, llm: 0 })
      expect(reopened.getEngagement(engagement.id)!.status).toBe("COMPLETED")
    } finally {
      reopened.close()
    }
  })
})
