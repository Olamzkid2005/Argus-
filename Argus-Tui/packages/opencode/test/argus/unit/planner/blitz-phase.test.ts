import { describe, expect, test } from "bun:test"
import { blitzRpcTimeoutMs, runBlitzPhase, type BlitzPhaseResponse } from "../../../../src/argus/planner/blitz-phase"
import type { PhaseExecutionRequest } from "../../../../src/argus/planner/types"
import type { ProgressEvent } from "../../../../src/argus/shared/progress"

function phase(overrides: Partial<PhaseExecutionRequest> = {}): PhaseExecutionRequest {
  return {
    phaseId: "phase-scan",
    name: "scan",
    target: "https://target.test",
    requiredCapabilities: [],
    toolExecution: "sequential",
    config: { engagementId: "ENG-1" },
    ...overrides,
  } as unknown as PhaseExecutionRequest
}

function deps(response: BlitzPhaseResponse | (() => Promise<BlitzPhaseResponse>), events: ProgressEvent[] = []) {
  const activities: Array<{ kind: string; message: string }> = []
  const calls: any[] = []
  return {
    calls,
    activities,
    deps: {
      bridge: {
        blitzPhase: async (params: any) => {
          calls.push(params)
          return typeof response === "function" ? response() : response
        },
      } as any,
      toolRegistry: {
        selectBest: () => [{ name: "nuclei" }, { name: "httpx" }],
      } as any,
      phase: phase(),
      remainingMs: 60_000,
      emitProgress: (event: ProgressEvent) => events.push(event),
      observe: (activity: any) => activities.push(activity),
      shouldCancel: undefined as (() => boolean) | undefined,
    },
  }
}

describe("runBlitzPhase", () => {
  test("maps a Blitz phase response into a PhaseExecutionResult with provenance", async () => {
    const { deps: d, activities, calls } = deps({
      phase: "scan",
      activated: true,
      degraded: false,
      decision: {
        delegate: true,
        reasoning: "two independent surfaces",
        agents: [
          { id: "api", role: "API Analyst", objective: "probe the API" },
          { id: "auth", role: "Auth Analyst", objective: "probe login" },
        ],
      },
      waves: [{ wave: 0, agents: [{ id: "api", role: "API Analyst" }] }],
      reports: [
        {
          agent_id: "api",
          role: "API Analyst",
          phase: "scan",
          objective: "probe the API",
          status: "completed",
          findings: [{ title: "IDOR", type: "IDOR" }],
          tool_executions: [{ execution_id: "e1", tool: "nuclei", success: true, findings_count: 1 }],
        },
        {
          agent_id: "auth",
          role: "Auth Analyst",
          phase: "scan",
          objective: "probe login",
          status: "completed",
          findings: [],
          tool_executions: [{ execution_id: "e2", tool: "httpx", success: true, findings_count: 0 }],
        },
      ],
      findings: [
        {
          title: "IDOR on /api/orders",
          type: "IDOR",
          severity: "HIGH",
          endpoint: "https://target.test/api/orders",
          source_agent: "api",
          source_role: "API Analyst",
          evidence_refs: ["e1"],
        },
      ],
      synthesis: { agents: 2, findings_total: 1, confirmed: 0, suspected: 1, duplicates_removed: 0, conflicts: [], gaps: [] },
    })

    const result = await runBlitzPhase(d)

    expect(result).not.toBeNull()
    expect(result!.status).toBe("completed")
    expect(result!.findings).toHaveLength(1)
    expect(result!.findings[0]!.tool).toBe("blitz:api")
    expect(result!.findings[0]!.source).toBe("blitz")
    expect(result!.findings[0]!.description).toContain("API Analyst")
    expect(result!.actionRecords).toHaveLength(2)
    expect(result!.actionRecords![0]!.source).toBe("blitz")
    expect(calls[0]).toMatchObject({
      engagement_id: "ENG-1",
      phase: "scan",
      target: "https://target.test",
      allowed_tools: ["nuclei", "httpx"],
    })
    expect(activities.map((a) => a.kind)).toContain("decision")
    expect(activities.map((a) => a.kind)).toContain("synthesis")
    expect(activities.map((a) => a.kind)).toContain("completed")
  })

  test("returns null and reports degradation when the supervisor degrades", async () => {
    const { deps: d, activities } = deps({
      phase: "scan",
      activated: false,
      degraded: true,
      degraded_reason: "LLM planning unavailable: provider down",
    })

    const result = await runBlitzPhase(d)

    expect(result).toBeNull()
    const degraded = activities.find((a) => a.kind === "degraded")
    expect(degraded?.message).toContain("provider down")
  })

  test("returns null when the LLM chose no delegation, so the ordinary phase runs", async () => {
    const { deps: d, activities } = deps({
      phase: "scan",
      activated: true,
      degraded: false,
      decision: { delegate: false, reasoning: "nothing worth splitting", agents: [] },
      reports: [],
    })

    const result = await runBlitzPhase(d)

    expect(result).toBeNull()
    expect(activities.map((a) => a.kind)).toContain("no_delegation")
  })

  test("does not call the worker without an engagement id", async () => {
    const { deps: d, calls, activities } = deps({
      phase: "scan",
      activated: true,
      degraded: false,
    })
    d.phase = phase({ config: {} })

    const result = await runBlitzPhase(d)

    expect(result).toBeNull()
    expect(calls).toHaveLength(0)
    expect(activities[0]!.message).toContain("engagement")
  })

  test("marks a phase partial when some agents failed but findings landed", async () => {
    const { deps: d } = deps({
      phase: "scan",
      activated: true,
      degraded: false,
      decision: { delegate: true, reasoning: "x", agents: [{ id: "a", role: "A", objective: "o" }] },
      reports: [
        { agent_id: "a", role: "A", phase: "scan", objective: "o", status: "failed", errors: ["boom"] },
      ],
      findings: [{ title: "F", type: "XSS", source_agent: "a" }],
      errors: ["agent a (A) finished failed: boom"],
    })

    const result = await runBlitzPhase(d)

    expect(result!.status).toBe("partial")
    expect(result!.errors).toContain("agent a (A) finished failed: boom")
  })

  test("propagates operator cancellation to the worker's agent loop", async () => {
    const cancelled: string[] = []
    const { deps: d } = deps({
      phase: "scan",
      activated: true,
      degraded: false,
      cancelled: true,
      decision: { delegate: true, reasoning: "x", agents: [{ id: "a", role: "A", objective: "o" }] },
      reports: [{ agent_id: "a", role: "A", phase: "scan", objective: "o", status: "cancelled" }],
      findings: [],
    })
    ;(d.bridge as any).cancelAgent = async (engagementId: string) => {
      cancelled.push(engagementId)
      return { cancelled: true }
    }
    d.shouldCancel = () => true

    const result = await runBlitzPhase(d)

    expect(cancelled).toContain("ENG-1")
    expect(result!.errors.join(" ")).toContain("cancelled")
  })

  test("RPC timeout is configurable and has a safe default", () => {
    expect(blitzRpcTimeoutMs({} as NodeJS.ProcessEnv)).toBeGreaterThan(0)
    expect(blitzRpcTimeoutMs({ ARGUS_BLITZ_RPC_TIMEOUT_MS: "900000" } as NodeJS.ProcessEnv)).toBe(900000)
    expect(blitzRpcTimeoutMs({ ARGUS_BLITZ_RPC_TIMEOUT_MS: "nope" } as NodeJS.ProcessEnv)).toBeGreaterThan(0)
  })
})
