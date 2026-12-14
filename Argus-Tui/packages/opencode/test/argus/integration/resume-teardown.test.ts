/**
 * Phase 12.1 / DEF-016 — resume teardown and persistence lifecycle.
 *
 * A resume used to run checkpoint/status/audit/findings writes one after
 * another inside `finally`; the first throw skipped `bridge.disconnect()` and
 * left the MCP worker (and the CLI) alive. These tests fail each durable write
 * and assert that the worker is still disconnected, the result is a failure,
 * and the original execution error is not replaced by a cleanup error.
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

beforeAll(() => {
  dbDir = mkdtempSync(join(tmpdir(), "argus-resume-teardown-"))
})

afterAll(() => {
  try {
    rmSync(dbDir, { recursive: true, force: true })
  } catch {}
})

function plan(): AssessmentPlan {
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
    planCreatedAt: "2026-12-14T08:00:00.000Z",
  }
}

function interruptedEngagement(dbName: string) {
  const store = new EngagementStore(join(dbDir, dbName))
  const engagement = store.createEngagement("https://example.com", "full_assessment")
  store.updateStatus(engagement.id, "INTERRUPTED")
  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const phases: PhaseRecord[] = [
    {
      id: "phase-scan",
      engagementId: engagement.id,
      name: "vuln_scan",
      status: "PENDING",
      capabilities: [],
      executionMode: "sequential",
      replanCycle: true,
    },
  ]
  store.savePhases(engagement.id, phases)
  store.saveCheckpoint(
    buildCheckpoint({
      engagement,
      plan: plan(),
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

function bridge() {
  let disconnects = 0
  return {
    value: {
      connect: async () => {},
      disconnect: async () => {
        disconnects++
      },
    },
    get disconnects() {
      return disconnects
    },
  }
}

async function resume(dbName: string, prepare: (store: EngagementStore) => void, execute = okExecution) {
  const { store, engagementId } = interruptedEngagement(dbName)
  prepare(store)
  const b = bridge()
  const message = await (await import("../../../src/argus/commands/resume")).resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: b.value,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      execute,
    },
  })
  return { message, store, b }
}

describe("resume teardown", () => {
  test("normal resume writes results and disconnects", async () => {
    const { message, store, b } = await resume("normal.db", () => {})
    expect(message).not.toContain("Resume failed")
    expect(b.disconnects).toBe(1)
    expect(store.getEngagement(store.listEngagements()[0].id)!.status).toBe("COMPLETED")
  })

  test("a failed findings write is a failure and still disconnects", async () => {
    const { message, store, b } = await resume("findings.db", (s) => {
      s.saveFindings = () => {
        throw new Error("findings write failed")
      }
    })
    expect(b.disconnects).toBe(1)
    expect(message).toContain("Resume failed")
    expect(message).toContain("findings write failed")
    expect(store.getEngagement(store.listEngagements()[0].id)!.status).toBe("FAILED")
  })

  test("a failed final status write still disconnects and is reported", async () => {
    const { message, store, b } = await resume("status.db", (s) => {
      const real = s.updateStatus.bind(s)
      let calls = 0
      s.updateStatus = (id, status) => {
        calls++
        // The transitional RUNNING write succeeds; the final write does not.
        if (calls === 1) return real(id, status)
        throw new Error("status write failed")
      }
    })
    expect(b.disconnects).toBe(1)
    expect(message).toContain("Resume failed")
    expect(message).toContain("status write failed")
  })

  test("a failed checkpoint write is a failure and still disconnects", async () => {
    const { message, b } = await resume("checkpoint.db", (s) => {
      s.saveCheckpoint = () => {
        throw new Error("checkpoint write failed")
      }
    })
    expect(b.disconnects).toBe(1)
    expect(message).toContain("Resume failed")
    expect(message).toContain("checkpoint write failed")
  })

  test("a failed outcome audit write is a failure and still disconnects", async () => {
    const { message, b } = await resume("audit.db", (s) => {
      const real = s.appendAuditLog.bind(s)
      s.appendAuditLog = (id, event, msg, meta) => {
        if (event === "RUN_OUTCOME") throw new Error("audit write failed")
        return real(id, event, msg, meta)
      }
    })
    expect(b.disconnects).toBe(1)
    expect(message).toContain("Resume failed")
    expect(message).toContain("audit write failed")
  })

  test("a closed engagement database before final status still disconnects", async () => {
    const { store, engagementId } = interruptedEngagement("closed-final.db")
    const b = bridge()
    const message = await (await import("../../../src/argus/commands/resume")).resumeCommand(engagementId, {
      storeOverride: store,
      bridgeOverride: b.value,
      executorOverride: {
        loadGates() {},
        setOnProgress() {},
        async execute(phase) {
          // The engagement database closes while the phase is running, as it
          // does when teardown races the final persistence writes.
          store.close()
          return okExecution(phase)
        },
      },
    })
    expect(b.disconnects).toBe(1)
    expect(message).toContain("Resume failed")
  })

  test("the original execution error survives failed cleanup", async () => {
    const { message, b } = await resume(
      "original.db",
      (s) => {
        s.saveFindings = () => {
          throw new Error("cleanup failed too")
        }
      },
      async () => {
        throw new Error("executor exploded")
      },
    )
    expect(b.disconnects).toBe(1)
    expect(message).toContain("executor exploded")
  })

  test("multiple failed writes still disconnect once", async () => {
    const { message, b } = await resume("multiple.db", (s) => {
      s.saveFindings = () => {
        throw new Error("findings failed")
      }
      s.saveCheckpoint = () => {
        throw new Error("checkpoint failed")
      }
      const real = s.appendAuditLog.bind(s)
      s.appendAuditLog = (id, event, msg, meta) => {
        if (event === "RUN_OUTCOME" || event === "RESUME_COMPLETE") {
          throw new Error("audit failed")
        }
        return real(id, event, msg, meta)
      }
    })
    expect(b.disconnects).toBe(1)
    expect(message).toContain("Resume failed")
  })
})
