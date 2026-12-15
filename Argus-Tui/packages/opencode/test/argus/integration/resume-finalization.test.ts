/**
 * Phase 12.4 / P1 — a resume with no remaining phase is still a resume.
 *
 * `resume.ts` used to short-circuit when every phase was already terminal: it
 * disconnected the worker, returned "All phases already completed", and never
 * recomputed or persisted the outcome. An engagement that crashed after its
 * last phase but before the final status write therefore stayed INTERRUPTED
 * while `argus resume` reported success, and its saved degradation history never
 * reached the completion gate.
 *
 * These tests seed exactly that state and assert the *persisted* status (read
 * back through a second store over the same database file), not the message.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { EngagementStore } from "../../../src/argus/engagement/store"
import { buildCheckpoint } from "../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../src/argus/browser/scope-guard"
import { createDegradationEntry } from "../../../src/argus/engagement/degradation-ledger"
import type { DegradationEntry } from "../../../src/argus/engagement/degradation-ledger"
import type { AssessmentPlan } from "../../../src/argus/planner/types"
import type { PhaseRecord, PhaseStatus } from "../../../src/argus/engagement/types"
import type { NormalizedFinding } from "../../../src/argus/shared/types"

const TARGET = "https://example.com"
let dbDir: string
let counter = 0

beforeAll(() => {
  dbDir = mkdtempSync(join(tmpdir(), "argus-resume-finalization-"))
})

afterAll(() => {
  try { rmSync(dbDir, { recursive: true, force: true }) } catch {}
})

function plan(): AssessmentPlan {
  return {
    workflow: "full_assessment",
    phases: [
      {
        phaseId: "phase-scan",
        name: "vuln_scan",
        workflowName: "full_assessment",
        target: TARGET,
        requiredCapabilities: [],
        config: {},
        previousPhaseResults: [],
        toolExecution: "sequential",
        replanCycle: true,
      },
      {
        phaseId: "phase-report",
        name: "report",
        workflowName: "full_assessment",
        target: TARGET,
        requiredCapabilities: [],
        config: {},
        previousPhaseResults: [],
        toolExecution: "sequential",
        replanCycle: true,
      },
    ],
    errorRecovery: {},
    planCreatedAt: "2026-12-16T08:00:00.000Z",
  }
}

interface SeedOptions {
  /** Statuses for phase-scan and phase-report. Default: both COMPLETED. */
  statuses?: [PhaseStatus, PhaseStatus]
  /** Entries stored in the checkpoint's durable ledger. */
  ledgerFor?: (engagementId: string) => DegradationEntry[]
  /** Omit the ledger field entirely (legacy checkpoint). */
  omitLedgerField?: boolean
}

function seed(options: SeedOptions = {}) {
  counter++
  const dbPath = join(dbDir, `finalization-${counter}.db`)
  const store = new EngagementStore(dbPath)
  const engagement = store.createEngagement(TARGET, "full_assessment")
  store.updateStatus(engagement.id, "INTERRUPTED")
  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const completed = new Date(Date.parse(started) + 1000).toISOString()
  const statuses = options.statuses ?? ["COMPLETED", "COMPLETED"]
  const planValue = plan()
  const phases: PhaseRecord[] = planValue.phases.map((p, index) => ({
    id: p.phaseId,
    engagementId: engagement.id,
    name: p.name,
    status: statuses[index],
    capabilities: [],
    executionMode: "sequential",
    replanCycle: true,
    startedAt: started,
    ...(statuses[index] === "COMPLETED" || statuses[index] === "PARTIAL"
      ? { completedAt: completed }
      : {}),
  }))
  store.savePhases(engagement.id, phases)

  const ledger = options.ledgerFor?.(engagement.id)
  const checkpoint = buildCheckpoint({
      engagement,
      plan: planValue,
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
      ...(options.omitLedgerField ? {} : { degradationLedger: ledger ?? [] }),
      startedAt: started,
      now: new Date(Date.parse(completed) + 1000),
    })
  if (options.omitLedgerField) {
    // A checkpoint written before Phase 12.3 has no such field at all.
    delete (checkpoint as { degradationLedger?: DegradationEntry[] }).degradationLedger
  }
  store.saveCheckpoint(checkpoint)
  return { store, dbPath, engagementId: engagement.id }
}

function degradation(
  engagementId: string,
  category: string,
  reason: string,
  phase?: string,
): DegradationEntry {
  return createDegradationEntry({ engagementId, category, reason, phase })
}

function makeBridge(options?: { disconnect?: () => Promise<void> }) {
  let connects = 0
  let disconnects = 0
  return {
    value: {
      connect: async () => { connects++ },
      disconnect: async () => {
        disconnects++
        await options?.disconnect?.()
      },
    },
    get connects() { return connects },
    get disconnects() { return disconnects },
  }
}

/** Read the status through a fresh store so durability, not memory, is asserted. */
function persistedStatus(dbPath: string, engagementId: string): string | undefined {
  const reopened = new EngagementStore(dbPath)
  try {
    return reopened.getEngagement(engagementId)?.status
  } finally {
    reopened.close()
  }
}

async function finalize(options: {
  seed?: SeedOptions
  prepareStore?: (store: EngagementStore) => void
  bridge?: ReturnType<typeof makeBridge>
  executorCalls?: string[]
} = {}) {
  const seeded = seed(options.seed)
  options.prepareStore?.(seeded.store)
  const bridge = options.bridge ?? makeBridge()
  const executed: string[] = options.executorCalls ?? []
  const message = await (await import("../../../src/argus/commands/resume")).resumeCommand(seeded.engagementId, {
    storeOverride: seeded.store,
    bridgeOverride: bridge.value as never,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      async execute(phase: { phaseId: string }) {
        executed.push(phase.phaseId)
        return {
          phaseId: phase.phaseId,
          status: "completed" as const,
          findings: [] as NormalizedFinding[],
          artifacts: [],
          errors: [],
          durationMs: 1,
        }
      },
    },
    onProgress: () => {},
  })
  const audits = seeded.store.getAuditLog(seeded.engagementId).map((entry) => ({
    event: entry.eventType,
    message: entry.message,
  }))
  const checkpoint = seeded.store.getLatestCheckpoint(seeded.engagementId)
  const status = persistedStatus(seeded.dbPath, seeded.engagementId)
  seeded.store.close()
  return { message, audits, checkpoint, status, bridge, executed }
}

describe("no-remaining-phase resume finalization", () => {
  test("all phases complete with a clean ledger persists COMPLETED", async () => {
    const r = await finalize()
    expect(r.executed).toEqual([]) // nothing was re-executed
    expect(r.status).toBe("COMPLETED")
    expect(r.bridge.disconnects).toBe(1)
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message === "COMPLETED")).toBe(true)
    expect(r.audits.some((a) => a.event === "RESUME_COMPLETE")).toBe(true)
  })

  test("a previously INTERRUPTED engagement is never left INTERRUPTED", async () => {
    const r = await finalize()
    expect(r.status).not.toBe("INTERRUPTED")
    expect(r.message).toContain("All phases already completed")
    expect(r.message).toContain("final outcome COMPLETED")
  })

  test("a persisted critical LLM fallback finalizes as DEGRADED with its original reason", async () => {
    const r = await finalize({
      seed: {
        ledgerFor: (engagementId) => [
          degradation(
            engagementId,
            "llm",
            "phase vuln_scan complete feedback used fallback (LLM unavailable): provider returned HTTP 403",
            "vuln_scan",
          ),
        ],
      },
    })
    expect(r.status).toBe("DEGRADED")
    const restored = (r.checkpoint as any)?.degradationLedger as DegradationEntry[]
    const entry = restored.find((e) => e.category === "llm")
    expect(entry).toBeDefined()
    expect(entry!.criticality).toBe("critical")
    expect(entry!.affectsFinalConfidence).toBe(true)
    expect(entry!.reason).toContain("HTTP 403")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.startsWith("DEGRADED"))).toBe(true)
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message === "COMPLETED")).toBe(false)
  })

  test("a non-critical capability omission finalizes as COMPLETED_WITH_GAPS", async () => {
    const r = await finalize({
      seed: {
        ledgerFor: (engagementId) => [
          degradation(
            engagementId,
            "capability-missing",
            "code_analysis (no installed tool for code_analysis)",
          ),
        ],
      },
    })
    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    const outcome = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcome?.message).toContain("COMPLETED_WITH_GAPS")
    expect(outcome?.message).toContain("capability-missing: code_analysis (no installed tool for code_analysis)")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.startsWith("DEGRADED"))).toBe(false)
  })

  test("a terminal PARTIAL phase finalizes as COMPLETED_WITH_GAPS", async () => {
    const r = await finalize({ seed: { statuses: ["PARTIAL", "COMPLETED"] } })
    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.includes("partial phase"))).toBe(true)
  })

  test("a legacy checkpoint without a ledger records the limitation, not a clean run", async () => {
    const r = await finalize({ seed: { omitLedgerField: true } })
    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    const restored = (r.checkpoint as any)?.degradationLedger as DegradationEntry[]
    expect(restored.some((e) => e.category === "degradation-ledger-missing")).toBe(true)
  })

  test("a disconnect failure in the no-remaining-phase path persists FAILED", async () => {
    const bridge = makeBridge({
      disconnect: async () => { throw new Error("disconnect dead on completed plan") },
    })
    const r = await finalize({ bridge })
    expect(r.bridge.disconnects).toBe(1)
    expect(r.status).toBe("FAILED")
    expect(r.message).toContain("disconnect dead on completed plan")
    const outcome = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcome?.message).toContain("FAILED")
    expect(outcome?.message).toContain("disconnect dead on completed plan")
  })

  test("a final status persistence failure is reported and never reads as COMPLETED", async () => {
    const r = await finalize({
      prepareStore: (store) => {
        const real = store.updateStatus.bind(store)
        store.updateStatus = (id: string, status: Parameters<typeof real>[1]) => {
          if (status === "COMPLETED" || status === "COMPLETED_WITH_GAPS" || status === "DEGRADED") {
            throw new Error("final status write failed")
          }
          return real(id, status)
        }
      },
    })
    // The clean status was never written; the failure status was.
    expect(r.status).toBe("FAILED")
    expect(r.message).toContain("Resume failed")
    expect(r.message).toContain("final status write failed")
    expect(r.audits.some((a) => a.event === "PERSISTENCE_FAILED" && a.message.includes("final status"))).toBe(true)
    const outcome = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcome?.message).toContain("FAILED")
  })

  test("a final outcome audit persistence failure persists FAILED", async () => {
    const r = await finalize({
      prepareStore: (store) => {
        const real = store.appendAuditLog.bind(store)
        store.appendAuditLog = (id: string, event: string, message: string, meta?: any) => {
          if (event === "RUN_OUTCOME") throw new Error("outcome audit write failed")
          return real(id, event, message, meta)
        }
      },
    })
    expect(r.status).toBe("FAILED")
    expect(r.message).toContain("Resume failed")
    expect(r.message).toContain("outcome audit write failed")
    expect(r.audits.some((a) => a.event === "PERSISTENCE_FAILED")).toBe(true)
  })
})
