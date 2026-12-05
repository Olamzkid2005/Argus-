/**
 * Worker integration: selected skills reach the Python worker through the
 * existing `agent_init` context boundary — no new transport, no new dispatch
 * path — and only the skills attached to this phase are sent.
 */

import { describe, expect, test } from "bun:test"

process.env.ARGUS_LLM_TRANSPORT = "direct"

import { InProcessExecutor } from "../../../../src/argus/planner/executor"
import { Capability } from "../../../../src/argus/planner/capabilities"
import { ConfidenceEngine } from "../../../../src/argus/engagement/confidence"
import type { PhaseExecutionRequest } from "../../../../src/argus/planner/types"
import { SkillRegistry } from "../../../../src/argus/skills/registry"
import type { SkillReference } from "../../../../src/argus/skills/types"

const registry = SkillRegistry.load()

function makePhase(skills?: SkillReference[]): PhaseExecutionRequest {
  return {
    phaseId: "phase-skill-1",
    name: "recon",
    workflowName: "test",
    target: "https://example.com",
    requiredCapabilities: [Capability.WEB_RECON],
    config: skills ? { skills } : {},
    previousPhaseResults: [],
    toolExecution: "llm_driven",
  }
}

function makeExecutor(bridge: Record<string, unknown>) {
  const toolRegistry = {
    getToolsByCapability: () => [
      { name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 },
    ],
    getTool: (name: string) =>
      name === "test-tool"
        ? { name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 }
        : undefined,
    getToolTimeout: () => 120,
    listTools: () => [],
    load: () => {},
    getWorkerBlockReason: () => undefined,
    setWorkerToolStatus: () => [],
    isWorkerBlocked: () => false,
  }
  const workflowRegistry = {
    getWorkflow: () => ({ name: "test", approval_required: {} }),
    loadAll: () => [],
    listWorkflows: () => [],
    findByCapabilities: () => null,
    addWorkflow: () => {},
  }
  const completeBridge = {
    callTool: async () => ({ success: true, data: "ok", durationMs: 5 }),
    connect: async () => {},
    disconnect: async () => {},
    supervisor: { resetAttempts: () => {}, restartWorker: async () => {} },
    isHealthy: async () => true,
    on: () => {},
    llmStatus: () => "AVAILABLE" as const,
    getTools: async () => [],
    detectDrift: async () => ({ missing_from_registry: [], missing_from_mcp: [], capability_gaps: [] }),
    quickDriftCheck: async () => true,
    killChild: () => {},
    restartWorker: async () => {},
    resetCircuitBreaker: () => {},
    agentObserve: async () => ({ session_id: "sess-1", done: false }),
    ...bridge,
  }
  return new InProcessExecutor(toolRegistry as any, completeBridge as any, new ConfidenceEngine(), workflowRegistry as any)
}

function discoveredRefs(): SkillReference[] {
  const record = registry
    .list()
    .find((candidate) => candidate.technologies.includes("graphql") && candidate.phases.includes("vuln_scan"))
  if (!record) throw new Error("fixture library has no graphql/vuln_scan skill")
  return [
    {
      id: record.id,
      libraryVersion: registry.libraryVersion,
      contentHash: record.contentHash,
      reason: "technology: graphql",
    },
  ]
}

describe("worker skill delivery", () => {
  test("the phase's selected skill reaches agent_init with bounded content and metadata", async () => {
    const refs = discoveredRefs()
    let captured: any
    const exec = makeExecutor({
      agentInit: async (params: any) => {
        captured = params
        return { session_id: "sess-1", plan: ["test-tool"], reasoning: "test", phase: "phase-skill-1" }
      },
      agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
    })
    exec.loadGates("test")
    const result = await exec.execute(makePhase(refs))
    expect(result.errors.some((error) => error.includes("skill"))).toBe(false)

    expect(captured.context.skills).toBeDefined()
    expect(captured.context.skills.length).toBe(1)
    const delivered = captured.context.skills[0]
    expect(delivered.id).toBe(refs[0].id)
    expect(delivered.contentHash).toBe(refs[0].contentHash)
    expect(delivered.libraryVersion).toBe(registry.libraryVersion)
    expect(delivered.reason).toBe("technology: graphql")
    expect(delivered.source.repository.length).toBeGreaterThan(0)
    expect(delivered.source.licence.length).toBeGreaterThan(0)
    expect(typeof delivered.body).toBe("string")
    expect(delivered.body.length).toBeGreaterThan(0)
    expect(delivered.body.length).toBeLessThanOrEqual(64 * 1024 + 200)
    // The reference itself is not mistaken for a tool.
    expect(captured.context.skills.every((skill: any) => !("tool" in skill))).toBe(true)
  })

  test("no skill is delivered when the phase has none selected", async () => {
    let captured: any
    const exec = makeExecutor({
      agentInit: async (params: any) => {
        captured = params
        return { session_id: "sess-1", plan: ["test-tool"], reasoning: "test", phase: "phase-skill-1" }
      },
      agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
    })
    exec.loadGates("test")
    await exec.execute(makePhase())
    expect(captured.context.skills).toBeUndefined()
    expect(captured.context.previousFindings).toEqual([])
  })

  test("an unresolvable reference is reported and does not substitute another document", async () => {
    const bad: SkillReference = {
      id: "web-exploit/does-not-exist",
      libraryVersion: registry.libraryVersion,
      contentHash: "0".repeat(64),
      reason: "stale reference",
    }
    let captured: any
    const exec = makeExecutor({
      agentInit: async (params: any) => {
        captured = params
        return { session_id: "sess-1", plan: ["test-tool"], reasoning: "test", phase: "phase-skill-1" }
      },
      agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
    })
    exec.loadGates("test")
    const result = await exec.execute(makePhase([bad]))
    expect(captured.context.skills).toBeUndefined()
    expect(result.errors.some((error) => error.includes("skill unavailable"))).toBe(true)
  })

  test("a malformed reference is rejected instead of being coerced", async () => {
    let captured: any
    const exec = makeExecutor({
      agentInit: async (params: any) => {
        captured = params
        return { session_id: "sess-1", plan: ["test-tool"], reasoning: "test", phase: "phase-skill-1" }
      },
      agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
    })
    exec.loadGates("test")
    const result = await exec.execute(makePhase([{ id: 42 } as unknown as SkillReference]))
    expect(captured.context.skills).toBeUndefined()
    expect(result.errors.some((error) => error.includes("malformed skill reference"))).toBe(true)
  })

  test("MCP dispatch is unchanged when skills are present", async () => {
    const refs = discoveredRefs()
    const dispatched: string[] = []
    const exec = makeExecutor({
      agentInit: async () => ({ session_id: "sess-1", plan: ["test-tool"], reasoning: "test", phase: "phase-skill-1" }),
      agentNext: async () => ({ session_id: "sess-1", tool: "test-tool", reasoning: "go", done: false }),
      callTool: async (name: string) => {
        dispatched.push(name)
        return { success: true, data: "ok", durationMs: 5 }
      },
    })
    exec.loadGates("test")
    await exec.execute(makePhase(refs))
    expect(dispatched).toContain("test-tool")
  })
})
