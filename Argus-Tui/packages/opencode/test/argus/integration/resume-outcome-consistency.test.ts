/**
 * Phase 12.2 — resume outcome consistency:
 * - planner-dropped phases produce the same limitation as the fresh runner;
 * - the shared goal ledger lets verified findings reach COMPLETED;
 * - disconnect, completion-audit, status, findings and multi-write failures
 *   cannot leave a stale successful status.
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
  dbDir = mkdtempSync(join(tmpdir(), "argus-resume-outcome-"))
})

afterAll(() => {
  try {
    rmSync(dbDir, { recursive: true, force: true })
  } catch {}
})

function phase(id: string, name: string) {
  return {
    phaseId: id,
    name,
    workflowName: "full_assessment",
    target: "https://example.com",
    requiredCapabilities: [],
    config: {},
    previousPhaseResults: [],
    toolExecution: "sequential" as const,
    replanCycle: true,
  }
}

function plan(phases: ReturnType<typeof phase>[], degradations?: string[]): AssessmentPlan {
  return {
    workflow: "full_assessment",
    phases,
    errorRecovery: {},
    planCreatedAt: "2026-12-14T08:00:00.000Z",
    ...(degradations ? { degradations } : {}),
  }
}

function verifiedFinding(id = "f-high"): NormalizedFinding {
  const now = new Date().toISOString()
  return {
    id,
    title: "SQL injection in id parameter",
    description: "reproduced with a control",
    severity: 3,
    confidence: 5,
    status: "CONFIRMED",
    subtype: "sqli",
    tool: "sqlmap",
    phase: "scan",
    created_at: now,
    updated_at: now,
    verificationResult: {
      passed: true,
      proofStatus: "reproduced" as never,
      confidence: 0.95,
      summary: "payload reproduced",
      verifier: "test",
      verifiedAt: now,
      controls: [
        { kind: "baseline-request", description: "same request without payload", outcome: "no execution" },
      ],
    },
  } as NormalizedFinding
}

function interruptedEngagement(
  dbName: string,
  opts: { phases: ReturnType<typeof phase>[]; completed?: string[]; degradations?: string[]; findings?: NormalizedFinding[] },
) {
  const store = new EngagementStore(join(dbDir, dbName))
  const engagement = store.createEngagement("https://example.com", "full_assessment")
  store.updateStatus(engagement.id, "INTERRUPTED")
  const started = new Date(Date.parse(engagement.createdAt) + 1000).toISOString()
  const completed = new Set(opts.completed ?? [])
  const phases: PhaseRecord[] = opts.phases.map((p) => ({
    id: p.phaseId,
    engagementId: engagement.id,
    name: p.name,
    status: completed.has(p.phaseId) ? "COMPLETED" : "PENDING",
    capabilities: [],
    executionMode: "sequential",
    replanCycle: true,
    ...(completed.has(p.phaseId)
      ? { startedAt: started, completedAt: new Date(Date.parse(started) + 500).toISOString() }
      : {}),
  }))
  store.savePhases(engagement.id, phases)
  if (opts.findings?.length) store.saveFindings(engagement.id, opts.findings)
  store.saveCheckpoint(
    buildCheckpoint({
      engagement,
      plan: plan(opts.phases, opts.degradations),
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

const okExecution = async (p: { phaseId: string }) => ({
  phaseId: p.phaseId,
  status: "completed" as const,
  findings: [] as NormalizedFinding[],
  artifacts: [],
  errors: [],
  durationMs: 1,
})

function bridge(disconnect?: () => Promise<void>) {
  let attempts = 0
  return {
    value: {
      connect: async () => {},
      disconnect: async () => {
        attempts++
        if (disconnect) await disconnect()
      },
    },
    get attempts() {
      return attempts
    },
  }
}

async function runResume(
  dbName: string,
  opts: {
    phases: ReturnType<typeof phase>[]
    completed?: string[]
    degradations?: string[]
    findings?: NormalizedFinding[]
    prepare?: (store: EngagementStore) => void
    disconnect?: () => Promise<void>
    execute?: (phase: { phaseId: string }) => Promise<any>
  },
) {
  const { store, engagementId } = interruptedEngagement(dbName, opts)
  opts.prepare?.(store)
  const b = bridge(opts.disconnect)
  const message = await (await import("../../../src/argus/commands/resume")).resumeCommand(engagementId, {
    storeOverride: store,
    bridgeOverride: b.value,
    executorOverride: {
      loadGates() {},
      setOnProgress() {},
      execute: opts.execute ?? okExecution,
    },
  })
  const audits = store.getAuditLog(engagementId).map((e) => ({ event: e.eventType, message: e.message }))
  return { message, store, b, engagementId, audits, status: store.getEngagement(engagementId)?.status }
}

describe("planner-dropped phases on resume", () => {
  test("resume records the same capability-missing limitation and cannot complete cleanly", async () => {
    const dropped = "code_analysis (no installed tool for code_analysis)"
    const r = await runResume("dropped.db", {
      phases: [phase("phase-scan", "scan")],
      degradations: [dropped],
    })

    expect(r.b.attempts).toBe(1)
    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    expect(r.audits).toContainEqual({
      event: "PHASE_SKIPPED",
      message: dropped,
    })
    expect(r.audits.some((a) => a.event === "RUN_DEGRADED" && a.message === `capability-missing: ${dropped}`)).toBe(true)
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("COMPLETED_WITH_GAPS")
    expect(outcomeAudit?.message).toContain(`capability-missing: ${dropped}`)
  })
})

describe("resume degradation-ledger evidence limitations", () => {
  test("a legacy checkpoint without a degradation ledger is COMPLETED_WITH_GAPS, not clean", async () => {
    const r = await runResume("missing-ledger.db", {
      phases: [phase("phase-scan", "scan")],
      prepare: (s) => {
        const real = s.getLatestCheckpoint.bind(s)
        s.getLatestCheckpoint = (id) => {
          const checkpoint = real(id)
          if (!checkpoint) return checkpoint
          const legacy = { ...checkpoint } as Record<string, unknown>
          delete legacy.degradationLedger
          return legacy as never
        }
      },
    })

    expect(r.b.attempts).toBe(1)
    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    expect(r.audits).toContainEqual({
      event: "DEGRADATION_LEDGER_LIMITATION",
      message: expect.stringContaining("degradation-ledger-missing"),
    })
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("COMPLETED_WITH_GAPS")
    expect(outcomeAudit?.message).toContain("degradation-ledger-missing")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message === "COMPLETED")).toBe(false)
  })

  test("a corrupt degradation ledger is preserved as a non-critical limitation, not clean", async () => {
    const r = await runResume("corrupt-ledger.db", {
      phases: [phase("phase-scan", "scan")],
      prepare: (s) => {
        const real = s.getLatestCheckpoint.bind(s)
        s.getLatestCheckpoint = (id) => {
          const checkpoint = real(id)
          if (!checkpoint) return checkpoint
          return { ...checkpoint, degradationLedger: { broken: true } } as never
        }
      },
    })

    expect(r.b.attempts).toBe(1)
    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    expect(r.audits).toContainEqual({
      event: "DEGRADATION_LEDGER_LIMITATION",
      message: expect.stringContaining("degradation-ledger-corrupt"),
    })
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("COMPLETED_WITH_GAPS")
    expect(outcomeAudit?.message).toContain("degradation-ledger-corrupt")
    expect(r.status).not.toBe("DEGRADED")
  })
})

describe("resume goal accounting", () => {
  test("a verified finding stored before resume reaches COMPLETED without a goal gap", async () => {
    const r = await runResume("verified.db", {
      phases: [phase("phase-scan", "scan"), phase("phase-report", "report")],
      completed: ["phase-scan"],
      findings: [verifiedFinding()],
    })

    expect(r.b.attempts).toBe(1)
    expect(r.status).toBe("COMPLETED")
    const outcomeAudits = r.audits.filter((a) => a.event === "RUN_OUTCOME")
    expect(outcomeAudits.some((a) => a.message === "COMPLETED")).toBe(true)
    expect(outcomeAudits.some((a) => a.message.includes("goal"))).toBe(false)
    expect(r.store.getFindings(r.engagementId)).toHaveLength(1)
  })

  test("an unresolved HIGH finding keeps the assessment goal open on resume", async () => {
    const pending = { ...verifiedFinding("f-pending"), status: "PENDING" as const, confidence: 2 }
    delete (pending as any).verificationResult
    const r = await runResume("pending.db", {
      phases: [phase("phase-scan", "scan"), phase("phase-report", "report")],
      completed: ["phase-scan"],
      findings: [pending],
    })

    expect(r.status).toBe("COMPLETED_WITH_GAPS")
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("assessment goal still open")
  })
})

describe("resume teardown failures", () => {
  const phases = [phase("phase-scan", "scan")]

  test("a successful resume disconnects exactly once", async () => {
    const r = await runResume("success.db", { phases })
    expect(r.b.attempts).toBe(1)
    expect(r.message).not.toContain("Resume failed")
    expect(r.status).toBe("COMPLETED")
  })

  test("disconnect throws: FAILED status and failure evidence are persisted", async () => {
    const r = await runResume("disconnect.db", {
      phases,
      disconnect: async () => {
        throw new Error("worker still alive")
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.message).toContain("worker still alive")
    expect(r.status).toBe("FAILED")
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("FAILED")
    expect(outcomeAudit?.message).toContain("worker still alive")
  })

  test("completion audit fails: stale COMPLETED is replaced by FAILED evidence", async () => {
    const r = await runResume("completion-audit.db", {
      phases,
      prepare: (s) => {
        const real = s.appendAuditLog.bind(s)
        let failed = false
        s.appendAuditLog = (id, event, msg, meta) => {
          if (event === "RESUME_COMPLETE" && !failed) {
            failed = true
            throw new Error("completion audit failed")
          }
          return real(id, event, msg, meta)
        }
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.message).toContain("completion audit failed")
    expect(r.status).toBe("FAILED")
    const outcomes = r.audits.filter((a) => a.event === "RUN_OUTCOME")
    expect(outcomes.some((a) => a.message.includes("FAILED") && a.message.includes("completion audit failed"))).toBe(true)
    const completes = r.audits.filter((a) => a.event === "RESUME_COMPLETE")
    expect(completes.some((a) => a.message.startsWith("Resume failed"))).toBe(true)
    expect(completes.some((a) => a.message.startsWith("Resume completed"))).toBe(false)
  })

  test("final status write fails once: corrected FAILED status is persisted", async () => {
    const r = await runResume("status.db", {
      phases,
      prepare: (s) => {
        const real = s.updateStatus.bind(s)
        let failed = false
        s.updateStatus = (id, status) => {
          if (status !== "RUNNING" && status !== "FAILED" && !failed) {
            failed = true
            throw new Error("status write failed")
          }
          return real(id, status)
        }
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.message).toContain("status write failed")
    expect(r.status).toBe("FAILED")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.includes("FAILED"))).toBe(true)
  })

  test("findings write fails: FAILED status and evidence are persisted", async () => {
    const r = await runResume("findings.db", {
      phases,
      prepare: (s) => {
        s.saveFindings = () => {
          throw new Error("findings write failed")
        }
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.message).toContain("findings write failed")
    expect(r.status).toBe("FAILED")
    expect(r.audits.some((a) => a.event === "RUN_OUTCOME" && a.message.includes("FAILED"))).toBe(true)
  })

  test("multiple finalization writes fail: disconnect once and no COMPLETED status", async () => {
    const r = await runResume("multiple.db", {
      phases,
      prepare: (s) => {
        s.saveFindings = () => {
          throw new Error("findings failed")
        }
        s.saveCheckpoint = () => {
          throw new Error("checkpoint failed")
        }
        s.updateStatus = (id, status) => {
          if (status !== "RUNNING") throw new Error("status failed")
        }
        const real = s.appendAuditLog.bind(s)
        s.appendAuditLog = (id, event, msg, meta) => {
          if (event === "RUN_OUTCOME" || event === "RESUME_COMPLETE" || event === "PERSISTENCE_FAILED") {
            throw new Error("audit failed")
          }
          return real(id, event, msg, meta)
        }
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.status).not.toBe("COMPLETED")
    expect(r.message).toContain("Resume failed")
  })

  test("execution failure plus disconnect failure keeps the original error", async () => {
    const r = await runResume("original.db", {
      phases,
      execute: async () => {
        throw new Error("executor exploded")
      },
      disconnect: async () => {
        throw new Error("disconnect dead")
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.message).toContain("executor exploded")
    expect(r.status).toBe("FAILED")
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("executor exploded")
  })

  test("persistence failure plus disconnect failure reports both and disconnects once", async () => {
    const r = await runResume("persist-disconnect.db", {
      phases,
      prepare: (s) => {
        s.saveFindings = () => {
          throw new Error("findings broke")
        }
      },
      disconnect: async () => {
        throw new Error("disconnect broke")
      },
    })
    expect(r.b.attempts).toBe(1)
    expect(r.status).toBe("FAILED")
    expect(r.message).toContain("findings broke")
    expect(r.message).toContain("disconnect broke")
    const outcomeAudit = r.audits.filter((a) => a.event === "RUN_OUTCOME").pop()
    expect(outcomeAudit?.message).toContain("findings broke")
    expect(outcomeAudit?.message).toContain("disconnect broke")
  })
})
