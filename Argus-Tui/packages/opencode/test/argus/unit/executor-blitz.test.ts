import { describe, expect, test } from "bun:test"
import { InProcessExecutor } from "../../../src/argus/planner/executor"
import { ConfidenceEngine } from "../../../src/argus/engagement/confidence"
import type { PhaseExecutionRequest } from "../../../src/argus/planner/types"
import { Capability } from "../../../src/argus/shared/capabilities"

class MockToolRegistry {
  getToolsByCapability(_cap?: string) {
    return [
      {
        name: "test-tool",
        capabilities: ["web_recon"],
        requires_auth: false,
        destructive: false,
        supports_api: false,
        supports_web: true,
        timeout_seconds: 300,
      },
    ]
  }
  selectBest(caps: any[]) {
    return caps.flatMap((cap) => this.getToolsByCapability(cap))
  }
  getTool(name: string) {
    if (name === "test-tool") {
      return { name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 300 }
    }
    return undefined
  }
  getToolTimeout(_name: string) {
    return 300
  }
  listTools() {
    return []
  }
  load() {}
  getWorkerBlockReason(_name: string) {
    return undefined
  }
  setWorkerToolStatus() {
    return []
  }
  isWorkerBlocked(_name: string) {
    return false
  }
}

function makePhase(overrides: Partial<PhaseExecutionRequest> = {}): PhaseExecutionRequest {
  return {
    phaseId: "phase-0-test",
    name: "scan",
    target: "https://example.com",
    requiredCapabilities: [Capability.WEB_RECON],
    config: { engagementId: "ENG-1" },
    previousPhaseResults: [],
    ...overrides,
  } as PhaseExecutionRequest
}

function makeBridge(blitzPhase: (params: any) => Promise<any>) {
  return {
    blitzPhase,
    callTool: async () => ({ success: true, data: [], durationMs: 10 }),
    supervisor: { degraded: false },
    quickDriftCheck: async () => true,
    detectDrift: async () => ({}),
  } as any
}

describe("InProcessExecutor Blitz mode", () => {
  test("executes a phase through the adaptive supervisor when Blitz is active", async () => {
    let blitzCalls = 0
    const bridge = makeBridge(async (params) => {
      blitzCalls++
      expect(params.engagement_id).toBe("ENG-1")
      expect(params.phase).toBe("scan")
      return {
        phase: "scan",
        activated: true,
        degraded: false,
        decision: { delegate: true, reasoning: "split", agents: [{ id: "a", role: "A", objective: "o" }] },
        reports: [
          {
            agent_id: "a",
            role: "A",
            phase: "scan",
            objective: "o",
            status: "completed",
            findings: [{ title: "x" }],
            tool_executions: [{ execution_id: "e", tool: "test-tool", success: true, findings_count: 1 }],
          },
        ],
        findings: [
          {
            title: "Blitz finding",
            type: "XSS",
            severity: "HIGH",
            endpoint: "https://example.com/search",
            source_agent: "a",
            source_role: "A",
            evidence_refs: ["e"],
          },
        ],
        synthesis: { agents: 1, findings_total: 1, confirmed: 0, suspected: 1 },
      }
    })
    const executor = new InProcessExecutor(new MockToolRegistry() as any, bridge, new ConfidenceEngine())
    executor.loadGates("test")
    const activities: Array<{ kind: string; message: string }> = []
    executor.setBlitzMode(true, (activity) => activities.push(activity))

    const result = await executor.execute(makePhase())

    expect(blitzCalls).toBe(1)
    expect(result.status).toBe("completed")
    expect(result.findings).toHaveLength(1)
    expect(result.findings[0]!.title).toBe("Blitz finding")
    expect(result.findings[0]!.tool).toBe("blitz:a")
    expect(activities.map((a) => a.kind)).toContain("decision")
    expect(activities.map((a) => a.kind)).toContain("completed")
  })

  test("falls back to the ordinary phase and reports the degradation when Blitz cannot activate", async () => {
    let normalCalls = 0
    const bridge = makeBridge(async () => ({
      phase: "scan",
      activated: false,
      degraded: true,
      degraded_reason: "LLM planning unavailable: provider down",
    })) as any
    bridge.callTool = async () => {
      normalCalls++
      return { success: true, data: [], durationMs: 10 }
    }
    const executor = new InProcessExecutor(new MockToolRegistry() as any, bridge, new ConfidenceEngine())
    executor.loadGates("test")
    const activities: Array<{ kind: string; message: string }> = []
    executor.setBlitzMode(true, (activity) => activities.push(activity))

    const result = await executor.execute(makePhase())

    expect(activities.find((a) => a.kind === "degraded")?.message).toContain("provider down")
    // The fallback must reach the phase result so the run can report it.
    expect(result.degradations?.join(" ")).toContain("provider down")
    expect(normalCalls).toBeGreaterThan(0)
    expect(result.status).not.toBe("failed")
  })

  test("a deliberate no-delegation decision is not a degradation", async () => {
    const bridge = makeBridge(async () => ({
      phase: "scan",
      activated: true,
      degraded: false,
      decision: { delegate: false, reasoning: "no specialist work needed", agents: [] },
      reports: [],
      findings: [],
    })) as any
    let normalCalls = 0
    bridge.callTool = async () => {
      normalCalls++
      return { success: true, data: [], durationMs: 10 }
    }
    const executor = new InProcessExecutor(new MockToolRegistry() as any, bridge, new ConfidenceEngine())
    executor.loadGates("test")
    const activities: Array<{ kind: string; message: string }> = []
    executor.setBlitzMode(true, (activity) => activities.push(activity))

    const result = await executor.execute(makePhase())

    expect(activities.map((a) => a.kind)).toContain("no_delegation")
    expect(activities.map((a) => a.kind)).not.toContain("degraded")
    expect(result.degradations ?? []).toHaveLength(0)
    expect(normalCalls).toBeGreaterThan(0)
  })

  test("does not touch Blitz when the mode is off", async () => {
    let blitzCalls = 0
    const bridge = makeBridge(async () => {
      blitzCalls++
      throw new Error("must not be called")
    })
    const executor = new InProcessExecutor(new MockToolRegistry() as any, bridge, new ConfidenceEngine())
    executor.loadGates("test")

    await executor.execute(makePhase())

    expect(blitzCalls).toBe(0)
  })
})
