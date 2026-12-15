/**
 * Phase 12.3 — every resume setup operation below the worker connection is
 * covered by the same cleanup contract. A setup failure must disconnect the
 * worker exactly once, keep the original error visible, and record FAILED.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { buildCheckpoint } from "../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../src/argus/browser/scope-guard"
import type { AssessmentPlan } from "../../../src/argus/planner/types"
import type { PhaseRecord } from "../../../src/argus/engagement/types"
import type { NormalizedFinding } from "../../../src/argus/shared/types"

let dbDir: string
let counter = 0

beforeAll(() => {
  dbDir = mkdtempSync(join(tmpdir(), "argus-resume-setup-cleanup-"))
})

afterAll(() => {
  try { rmSync(dbDir, { recursive: true, force: true }) } catch {}
})

function planWith(phaseStatus: "PENDING" | "COMPLETED" = "PENDING"): AssessmentPlan {
  return {
    workflow: "full_assessment",
    phases: [
      {
        phaseId: "phase-scan",
        name: "vuln_scan",
        workflowName: "full_assessment",
        target: "https://example.com",
        requiredCapabilities: [],
        config: {},
        previousPhaseResults: [],
        toolExecution: "sequential",
        replanCycle: true,
      },
    ],
    errorRecovery: {},
    planCreatedAt: "2026-12-15T08:00:00.000Z",
  }
}

function seedEngagement(phaseStatus: "PENDING" | "COMPLETED" = "PENDING") {
  counter++
  const store = new EngagementStore(join(dbDir, `setup-${counter}.db`))
  const engagement = store.createEngagement("https://example.com", "full_assessment")
  store.updateStatus(engagement.id, "INTERRUPTED")
  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const phases: PhaseRecord[] = [
    {
      id: "phase-scan",
      engagementId: engagement.id,
      name: "vuln_scan",
      status: phaseStatus,
      capabilities: [],
      executionMode: "sequential",
      replanCycle: true,
      ...(phaseStatus === "COMPLETED"
        ? { startedAt: started, completedAt: new Date(Date.parse(started) + 500).toISOString() }
        : {}),
    },
  ]
  store.savePhases(engagement.id, phases)
  store.saveCheckpoint(
    buildCheckpoint({
      engagement,
      plan: planWith(phaseStatus),
      phases,
      scope: scopeEntriesFor(engagement.target),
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
  return { store, engagementId: engagement.id }
}

const okExecution = async (phase: { phaseId: string }) => ({
  phaseId: phase.phaseId,
  status: "completed" as const,
  findings: [] as NormalizedFinding[],
  artifacts: [],
  errors: [],
  durationMs: 1,
})

function makeBridge(options?: {
  connect?: () => Promise<void>
  disconnect?: () => Promise<void>
  getTools?: () => Promise<unknown[]>
}) {
  let connects = 0
  let disconnects = 0
  return {
    value: {
      connect: async () => {
        connects++
        await options?.connect?.()
      },
      disconnect: async () => {
        disconnects++
        await options?.disconnect?.()
      },
      ...(options?.getTools ? { getTools: options.getTools } : {}),
    },
    get connects() { return connects },
    get disconnects() { return disconnects },
  }
}

async function runResume(options: {
  phaseStatus?: "PENDING" | "COMPLETED"
  prepareStore?: (store: EngagementStore, phaseStatus: "PENDING" | "COMPLETED") => void
  bridge?: ReturnType<typeof makeBridge>
  executor?: {
    loadGates: (workflow?: string) => void
    setOnProgress: (cb: (event: any) => void) => void
    execute: (phase: { phaseId: string }) => Promise<any>
  }
}) {
  const phaseStatus = options.phaseStatus ?? "PENDING"
  const { store, engagementId } = seedEngagement(phaseStatus)
  options.prepareStore?.(store, phaseStatus)
  const b = options.bridge ?? makeBridge()
  const message = await (await import("../../../src/argus/commands/resume")).resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: b.value as never,
    executorOverride: options.executor ?? {
      loadGates() {},
      setOnProgress() {},
      execute: okExecution,
    },
    onProgress: () => {},
  })
  const audits = store.getAuditLog(engagementId).map((entry) => ({
    event: entry.eventType,
    message: entry.message,
  }))
  let status: string | undefined
  try { status = store.getEngagement(engagementId)?.status } catch {}
  return { message, store, engagementId, b, audits, status }
}

function expectFailure(
  result: Awaited<ReturnType<typeof runResume>>,
  errorText: string,
) {
  expect(result.b.disconnects).toBe(1)
  expect(result.message).toContain(errorText)
  expect(result.status).toBe("FAILED")
  expect(result.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.includes("FAILED"))).toBe(true)
}

describe("complete resume setup cleanup contract", () => {
  test("bridge.connect() throws: disconnects once and reports the original error", async () => {
    const b = makeBridge({
      connect: async () => { throw new Error("connect exploded") },
    })
    const r = await runResume({ bridge: b })
    expectFailure(r, "connect exploded")
  })

  test("bridge.connect() partially succeeds then throws: conservative cleanup", async () => {
    let partial = false
    const b = makeBridge({
      connect: async () => {
        partial = true
        throw new Error("partial connect exploded")
      },
    })
    const r = await runResume({ bridge: b })
    expect(partial).toBe(true)
    expectFailure(r, "partial connect exploded")
  })

  test("worker tool discovery failure is handled through the lifecycle", async () => {
    const b = makeBridge({
      getTools: async () => { throw new Error("tool discovery exploded") },
    })
    const r = await runResume({ bridge: b })
    expectFailure(r, "tool discovery exploded")
  })

  test("executor.loadGates() throws: disconnects once and records FAILED", async () => {
    const r = await runResume({
      executor: {
        loadGates() { throw new Error("loadGates exploded") },
        setOnProgress() {},
        execute: okExecution,
      },
    })
    expectFailure(r, "loadGates exploded")
  })

  test("loading saved phases throws: disconnects once", async () => {
    const r = await runResume({
      prepareStore: (store) => {
        const real = store.getPhases.bind(store)
        let calls = 0
        store.getPhases = (id: string) => {
          calls++
          if (calls === 1) return real(id)
          throw new Error("loading saved phases exploded")
        }
      },
    })
    expectFailure(r, "loading saved phases exploded")
  })

  test("loading findings throws: disconnects once", async () => {
    const r = await runResume({
      prepareStore: (store) => {
        store.getFindings = () => {
          throw new Error("loading findings exploded")
        }
      },
    })
    expectFailure(r, "loading findings exploded")
  })

  test("RESUME_START audit failure: disconnects once", async () => {
    const r = await runResume({
      prepareStore: (store) => {
        const real = store.appendAuditLog.bind(store)
        store.appendAuditLog = (id, event, message, meta) => {
          if (event === "RESUME_START") throw new Error("resume audit exploded")
          return real(id, event, message, meta)
        }
      },
    })
    expectFailure(r, "resume audit exploded")
  })

  test("RUNNING status transition failure: disconnects once", async () => {
    const r = await runResume({
      prepareStore: (store) => {
        const real = store.updateStatus.bind(store)
        store.updateStatus = (id, status) => {
          if (status === "RUNNING") throw new Error("running status exploded")
          return real(id, status)
        }
      },
    })
    expectFailure(r, "running status exploded")
  })

  test("phase-record persistence fails: disconnects once", async () => {
    const r = await runResume({
      prepareStore: (store) => {
        store.savePhases = () => {
          throw new Error("phase record save exploded")
        }
      },
    })
    expectFailure(r, "phase record save exploded")
  })

  test("no remaining phase and disconnect succeeds: disconnects once", async () => {
    const b = makeBridge()
    const r = await runResume({ phaseStatus: "COMPLETED", bridge: b })
    expect(r.b.connects).toBe(1)
    expect(r.b.disconnects).toBe(1)
    expect(r.message).toContain("All phases already completed")
  })

  test("no remaining phase and disconnect fails: FAILED and disconnect failure visible", async () => {
    const b = makeBridge({
      disconnect: async () => { throw new Error("disconnect dead on completed plan") },
    })
    const r = await runResume({ phaseStatus: "COMPLETED", bridge: b })
    expect(r.b.disconnects).toBe(1)
    expect(r.message).toContain("disconnect dead on completed plan")
    expect(r.status).toBe("FAILED")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.includes("FAILED"))).toBe(true)
  })
})
