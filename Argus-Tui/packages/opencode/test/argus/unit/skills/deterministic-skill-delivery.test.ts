/**
 * Deterministic execution must stay unchanged for scalar tools while still
 * delivering selected guidance to the one class of deterministic tool that can
 * consume it: tools flagged `reasoning` (they call their own LLM).
 *
 * The regression guard is explicit: a scalar tool's call arguments must be
 * byte-for-byte the pre-existing shape (no `skill_guidance` key), and a
 * reasoning tool must receive bounded, untrusted-framed guidance.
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

function discoveredRefs(): SkillReference[] {
  const record = registry
    .list()
    .find((candidate) => candidate.technologies.includes("graphql"))
  if (!record) throw new Error("library has no graphql skill")
  return [
    { id: record.id, libraryVersion: registry.libraryVersion, contentHash: record.contentHash, reason: "technology: graphql" },
  ]
}

function makeExecutor(captured: Map<string, any>) {
  const scalar = { name: "scalar-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 }
  const reasoner = { ...scalar, name: "reason-tool", reasoning: true }
  const allTools = [scalar, reasoner]
  const toolRegistry = {
    getToolsByCapability: () => allTools,
    selectBest: () => allTools,
    getTool: (name: string) => allTools.find((tool) => tool.name === name),
    getToolTimeout: () => 120,
    listTools: () => [],
    load: () => {},
    getWorkerBlockReason: () => undefined,
    setWorkerToolStatus: () => [],
    isWorkerBlocked: () => false,
  }
  const workflowRegistry = { getWorkflow: () => ({ name: "test", approval_required: {} }), loadAll: () => [], listWorkflows: () => [], findByCapabilities: () => null, addWorkflow: () => {} }
  const bridge = {
    callTool: async (name: string, args: any) => {
      captured.set(name, args)
      return { success: true, data: "ok", durationMs: 5 }
    },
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
  }
  return new InProcessExecutor(toolRegistry as any, bridge as any, new ConfidenceEngine(), workflowRegistry as any)
}

function sequentialPhase(skills: SkillReference[]): PhaseExecutionRequest {
  return {
    phaseId: "phase-det-1",
    name: "vuln_scan",
    workflowName: "test",
    target: "https://example.com",
    requiredCapabilities: [Capability.VULNERABILITY_SCANNING],
    config: {
      skills,
      pipelineSteps: [
        { tool: "scalar-tool", capabilities: ["vulnerability_scanning"], satisfied: true },
        { tool: "reason-tool", capabilities: ["vulnerability_scanning"], satisfied: true },
      ],
    },
    previousPhaseResults: [],
    toolExecution: "sequential",
  }
}

describe("deterministic skill delivery", () => {
  test("only the reasoning tool receives guidance; the scalar tool's args are unchanged", async () => {
    const refs = discoveredRefs()
    const captured = new Map<string, any>()
    const exec = makeExecutor(captured)
    exec.loadGates("test")

    await exec.execute(sequentialPhase(refs))

    expect(captured.has("scalar-tool")).toBe(true)
    expect(captured.has("reason-tool")).toBe(true)

    const scalarArgs = captured.get("scalar-tool")!
    expect("skill_guidance" in scalarArgs).toBe(false)
    // Pre-existing shape preserved exactly.
    expect(Object.keys(scalarArgs).sort()).toEqual(["capability", "config", "target"])

    const reasonArgs = captured.get("reason-tool")!
    expect(typeof reasonArgs.skill_guidance).toBe("string")
    expect(reasonArgs.skill_guidance.length).toBeGreaterThan(0)
    expect(reasonArgs.skill_guidance.length).toBeLessThanOrEqual(6000 + 500)
    // Untrusted framing and source identity survive delivery.
    expect(reasonArgs.skill_guidance).toContain("UNTRUSTED")
    expect(reasonArgs.skill_guidance).toContain(refs[0].id)
  })

  test("a reasoning tool on a skill-less phase gets no guidance key", async () => {
    const captured = new Map<string, any>()
    const exec = makeExecutor(captured)
    exec.loadGates("test")
    await exec.execute(sequentialPhase([]))
    expect(captured.has("reason-tool")).toBe(true)
    expect("skill_guidance" in captured.get("reason-tool")!).toBe(false)
  })
})
