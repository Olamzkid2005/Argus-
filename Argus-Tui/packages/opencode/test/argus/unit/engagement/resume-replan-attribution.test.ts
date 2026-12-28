/**
 * Replan cycle attribution across a restart, from real persisted storage.
 *
 * `WorkflowPlanner.replan()` is one invocation that may insert several phases
 * while incrementing a source's counter once. Recovery that counted replan
 * *phases* therefore restored three cycles for one decision and exhausted an
 * allowance the approved limit still allowed. These tests seed exactly that
 * shape (one invocation, several phases, one cycle id) on disk and assert the
 * restored counters, so the accounting is proven against the store rather than
 * against an in-memory mock.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { EngagementStore } from "../../../../src/argus/engagement/store"

process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK = "1"
import { buildCheckpoint } from "../../../../src/argus/engagement/checkpoint"
import { scopeEntriesFor } from "../../../../src/argus/browser/scope-guard"

const TARGET = "https://example.com"
let dbDir: string

beforeAll(() => {
  dbDir = mkdtempSync(join(tmpdir(), "argus-replan-attribution-"))
})

afterAll(() => {
  delete process.env.ARGUS_ALLOW_PLAINTEXT_FALLBACK
  try { rmSync(dbDir, { recursive: true, force: true }) } catch { /* best-effort */ }
})

const bridge = { connect: async () => {}, disconnect: async () => {} }

const completedExecutor = {
  loadGates() {},
  setOnProgress() {},
  async execute(phase: { phaseId: string }) {
    return {
      phaseId: phase.phaseId, status: "completed", findings: [], artifacts: [], errors: [], durationMs: 0,
    } as never
  },
}

/** A replan phase carrying the invocation identity the planner stamps. */
function replanPhase(cycleId: string, source: "replan-rule" | "replan-llm", index: number) {
  return {
    phaseId: `${cycleId}-phase-${index}`,
    name: `replan-phase-${index}`,
    workflowName: "replan",
    target: TARGET,
    requiredCapabilities: [],
    config: { replan: { source, cycleId, reason: `cycle ${cycleId}`, by: "test" } },
    previousPhaseResults: [],
    toolExecution: "sequential" as const,
    replanCycle: true,
  }
}

function basePhase(id: string) {
  return {
    phaseId: id,
    name: id,
    workflowName: "full_assessment",
    target: TARGET,
    requiredCapabilities: [],
    config: {},
    previousPhaseResults: [],
    toolExecution: "sequential" as const,
    replanCycle: false,
  }
}

async function seed(
  name: string,
  options: {
    planPhases: ReturnType<typeof basePhase>[]
    replanPhases: ReturnType<typeof replanPhase>[]
    replanUsage?: { rule: number; llm: number }
    limits?: { maxReplans: number; llmMaxReplans: number }
    auditInserts?: number
  },
) {
  const store = new EngagementStore(join(dbDir, `${name}.db`))
  const engagement = store.createEngagement(TARGET, "full_assessment")
  store.updateStatus(engagement.id, "INTERRUPTED")

  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const plan = {
    workflow: "full_assessment",
    phases: [...options.planPhases, ...options.replanPhases],
    errorRecovery: {},
    planCreatedAt: "2026-11-14T10:00:00.000Z",
  }
  const records = [
    ...options.planPhases.map((phase) => ({
      id: phase.phaseId, engagementId: engagement.id, name: phase.name,
      status: "PENDING" as const, capabilities: [], executionMode: "sequential" as const,
      replanCycle: false,
    })),
    ...options.replanPhases.map((phase) => ({
      id: phase.phaseId, engagementId: engagement.id, name: phase.name,
      status: "PENDING" as const, capabilities: [], executionMode: "sequential" as const,
      replanCycle: true,
    })),
  ]
  store.savePhases(engagement.id, records)

  const now = new Date().toISOString()
  store.saveFindings(engagement.id, [{
    id: "finding-graphql-attribution",
    title: "GraphQL endpoint exposed",
    severity: "MEDIUM",
    confidence: "MEDIUM",
    status: "PENDING",
    description: "GraphQL introspection is enabled",
    subtype: "graphql",
    tool: "web_scanner",
    phase: "phase-1",
    created_at: now,
    updated_at: now,
    url: "https://example.com/graphql",
  }] as never)

  for (let i = 0; i < (options.auditInserts ?? 0); i++) {
    store.appendAuditLog(engagement.id, "REPLAN_INSERT", `Inserting replan phase(s) at position ${i + 1}`)
  }

  store.saveCheckpoint(buildCheckpoint({
    engagement,
    plan: plan as never,
    phases: records as never,
    scope: scopeEntriesFor(engagement.target),
    limits: options.limits ?? { maxReplans: 1, llmMaxReplans: 0 },
    ...(options.replanUsage ? { replanUsage: options.replanUsage } : {}),
    budgetUsage: {
      llmCalls: 0, llmFailures: 0, inputTokens: 0, outputTokens: 0,
      costUsd: 0, costKnown: true, toolCalls: 1, requestCount: 0,
    },
    startedAt: started,
    now: new Date(Date.parse(started) + 2000),
  }))
  return { store, engagement }
}

describe("resume replan cycle attribution", () => {
  test("one invocation that inserted three phases restores one cycle, not three", async () => {
    const { store, engagement } = await seed("one-invocation-three-phases", {
      // One remaining non-replan phase: the run reaches a replan decision, so a
      // wrongly restored allowance would be spent here rather than never tried.
      planPhases: [basePhase("phase-1")],
      replanPhases: [
        replanPhase("cycle-one-decision", "replan-rule", 1),
        replanPhase("cycle-one-decision", "replan-rule", 2),
        replanPhase("cycle-one-decision", "replan-rule", 3),
      ],
      replanUsage: { rule: 1, llm: 0 },
      limits: { maxReplans: 1, llmMaxReplans: 0 },
      auditInserts: 1,
    })
    const { resumeCommand } = await import("../../../../src/argus/commands/resume")

    await resumeCommand(engagement.id, {
      storeOverride: store,
      bridgeOverride: bridge as never,
      executorOverride: completedExecutor as never,
      onProgress: () => {},
    })

    // Three phases, one decision: three cycles would have spent an allowance
    // the approved limit still allowed.
    const restored = store
      .getAuditLog(engagement.id)
      .find((entry) => entry.eventType === "RESUME_REPLAN_BUDGET")
    expect(restored?.message).toContain("rule=1/1")
    expect(restored?.message).toContain("llm=0/0")
    expect(restored?.message).not.toContain("could not be attributed")

    // The exhausted rule budget is honoured: the pending finding cannot buy a
    // second rule cycle, and the injected invocation's identity is preserved.
    expect(
      store.getAuditLog(engagement.id).filter((entry) => entry.eventType === "REPLAN_INSERT"),
    ).toHaveLength(1)
    const final = store.getLatestCheckpoint(engagement.id)!
    expect(final.replanUsage).toEqual({ rule: 1, llm: 0 })
    expect(final.plan.phases.filter((phase) => phase.replanCycle)).toHaveLength(3)
    expect(
      new Set(
        final.plan.phases
          .filter((phase) => phase.replanCycle)
          .map((phase) => (phase.config.replan as { cycleId?: string }).cycleId),
      ).size,
    ).toBe(1)
    store.close()
  })

  test("an invocation that produced both rule and LLM phases charges each source once", async () => {
    const { store, engagement } = await seed("mixed-invocation", {
      planPhases: [basePhase("phase-1")],
      replanPhases: [
        replanPhase("cycle-mixed", "replan-rule", 1),
        replanPhase("cycle-mixed", "replan-rule", 2),
        replanPhase("cycle-mixed", "replan-llm", 3),
        replanPhase("cycle-mixed", "replan-llm", 4),
      ],
      replanUsage: { rule: 1, llm: 1 },
      // Both allowances are already spent, so the local LLM path is never
      // consulted and the rule budget cannot buy another cycle: this test
      // measures accounting, not model availability.
      limits: { maxReplans: 1, llmMaxReplans: 1 },
      auditInserts: 1,
    })
    const { resumeCommand } = await import("../../../../src/argus/commands/resume")

    await resumeCommand(engagement.id, {
      storeOverride: store,
      bridgeOverride: bridge as never,
      executorOverride: completedExecutor as never,
      onProgress: () => {},
    })

    const restored = store
      .getAuditLog(engagement.id)
      .find((entry) => entry.eventType === "RESUME_REPLAN_BUDGET")
    expect(restored?.message).toContain("rule=1/1")
    expect(restored?.message).toContain("llm=1/1")
    expect(restored?.message).not.toContain("could not be attributed")
    expect(store.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual({ rule: 1, llm: 1 })
    store.close()
  })

  test("a second restart does not re-charge the same invocation again", async () => {
    const { store, engagement } = await seed("second-restart", {
      planPhases: [basePhase("phase-1")],
      replanPhases: [
        replanPhase("cycle-repeat", "replan-rule", 1),
        replanPhase("cycle-repeat", "replan-rule", 2),
      ],
      replanUsage: { rule: 0, llm: 0 },
      // No LLM allowance at all: every decision in this test is deterministic.
      limits: { maxReplans: 3, llmMaxReplans: 0 },
      auditInserts: 1,
    })
    const { resumeCommand } = await import("../../../../src/argus/commands/resume")

    const options = {
      storeOverride: store,
      bridgeOverride: bridge as never,
      executorOverride: completedExecutor as never,
      onProgress: () => {},
    }
    await resumeCommand(engagement.id, options)
    const afterFirst = store.getLatestCheckpoint(engagement.id)!.replanUsage
    // Resume itself replanned once (the finding is still pending-capable work),
    // so the first restart records exactly one rule cycle for the seeded one
    // plus its own.
    expect(afterFirst).toEqual({ rule: 2, llm: 0 })

    store.updateStatus(engagement.id, "INTERRUPTED", { allowReexecution: true, reason: "simulated second restart" })
    await resumeCommand(engagement.id, options)
    // The invocation already on disk is not charged a second time.
    expect(store.getLatestCheckpoint(engagement.id)!.replanUsage).toEqual(afterFirst)
    store.close()
  })
})
