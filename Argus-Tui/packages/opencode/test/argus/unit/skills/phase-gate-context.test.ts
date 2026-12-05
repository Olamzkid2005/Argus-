/**
 * Phase gate context: technology fingerprints and recon signals are separate
 * inputs to `ToolRegistry.passesGates()`.
 *
 * `requires.tech_contains` is checked against `techStack` only, so tech the
 * planner already knows (`phase.config.techStack`) must land there — otherwise
 * a tool whose technology requirement *is* satisfied disappears from the
 * phase's eligible set. Conversely, a finding that merely mentions a technology
 * in its title is not a technology fingerprint and must not satisfy
 * `tech_contains`.
 */

import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"

process.env.ARGUS_LLM_TRANSPORT = "direct"

import { InProcessExecutor } from "../../../../src/argus/planner/executor"
import { Capability } from "../../../../src/argus/planner/capabilities"
import { ConfidenceEngine } from "../../../../src/argus/engagement/confidence"
import type { PhaseExecutionRequest, PhaseExecutionResult } from "../../../../src/argus/planner/types"
import type { WorkflowDefinition } from "../../../../src/argus/workflows/types"
import { ToolRegistry } from "../../../../src/argus/workflows/tool-registry"
import { Confidence, Severity } from "../../../../src/argus/shared/types"
import type { NormalizedFinding } from "../../../../src/argus/shared/types"

const toolsYaml = `tools:
  - name: plain-recon
    label: Plain Recon
    capabilities:
      - web_recon
    requires_auth: false
    destructive: false
    supports_api: true
    supports_web: true
    timeout_seconds: 60
    scoring:
      confidence_score: 50
      coverage_score: 50

  - name: python-tool
    label: Python Stack Tool
    capabilities:
      - web_recon
    requires_auth: false
    destructive: false
    supports_api: true
    supports_web: true
    timeout_seconds: 60
    requires:
      tech_contains:
        - python
    scoring:
      confidence_score: 60
      coverage_score: 60

  - name: graphql-tool
    label: GraphQL Tool
    capabilities:
      - web_recon
    requires_auth: false
    destructive: false
    supports_api: true
    supports_web: true
    timeout_seconds: 60
    requires:
      tech_contains:
        - graphql
    scoring:
      confidence_score: 70
      coverage_score: 70
`

function loadRegistry(): { registry: ToolRegistry; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "argus-gate-context-"))
  const file = join(dir, "tools.yaml")
  writeFileSync(file, toolsYaml, "utf-8")
  const registry = new ToolRegistry()
  registry.load(file)
  return { registry, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

function finding(overrides: Partial<NormalizedFinding>): NormalizedFinding {
  return {
    id: "f-1",
    title: "GraphQL introspection enabled",
    severity: Severity.MEDIUM,
    confidence: Confidence.MEDIUM,
    status: "PENDING",
    description: "introspection query returned the schema",
    subtype: "misconfiguration",
    tool: "test-tool",
    phase: "recon",
    created_at: new Date(0).toISOString(),
    updated_at: new Date(0).toISOString(),
    ...overrides,
  }
}

function reconResult(findings: NormalizedFinding[]): PhaseExecutionResult {
  return { phaseId: "recon", status: "completed", findings, artifacts: [], errors: [], durationMs: 1 }
}

function makePhase(previous: PhaseExecutionResult[], techStack?: string[]): PhaseExecutionRequest {
  return {
    phaseId: "phase-gate-1",
    name: "recon",
    workflowName: "test",
    target: "https://example.com",
    requiredCapabilities: [Capability.WEB_RECON],
    config: techStack ? { techStack } : {},
    previousPhaseResults: previous,
    toolExecution: "llm_driven",
  }
}

function makeExecutor(toolRegistry: ToolRegistry) {
  let captured: any
  const bridge = {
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
    agentInit: async (params: any) => {
      captured = params
      return { session_id: "sess-1", plan: [], reasoning: "test", phase: "phase-gate-1" }
    },
    agentNext: async () => ({ session_id: "sess-1", done: true, reasoning: "done" }),
    agentObserve: async () => ({ session_id: "sess-1", done: false }),
  }
  const workflowRegistry = {
    getWorkflow: () => ({ name: "test", approval_required: {} }),
    loadAll: () => [],
    listWorkflows: () => [],
    findByCapabilities: () => null,
    addWorkflow: () => {},
  }
  const executor = new InProcessExecutor(
    toolRegistry,
    bridge as any,
    new ConfidenceEngine(),
    workflowRegistry as any,
  )
  executor.loadGates("test")
  return { executor, selection: () => (captured.selectionTools as Array<{ tool: string }>).map((entry) => entry.tool) }
}

describe("phase gate context", () => {
  test("configured phase techStack satisfies requires.tech_contains in the eligible set", async () => {
    const { registry, cleanup } = loadRegistry()
    try {
      const { executor, selection } = makeExecutor(registry)
      await executor.execute(makePhase([], ["Python 3.11"]))
      expect(selection()).toContain("plain-recon")
      expect(selection()).toContain("python-tool")
      // No graphql evidence at all — that gate stays closed.
      expect(selection()).not.toContain("graphql-tool")
    } finally {
      cleanup()
    }
  })

  test("a non-technology finding title does not satisfy requires.tech_contains", async () => {
    const { registry, cleanup } = loadRegistry()
    try {
      const { executor, selection } = makeExecutor(registry)
      await executor.execute(makePhase([reconResult([finding({})])]))
      expect(selection()).not.toContain("graphql-tool")
      expect(selection()).toContain("plain-recon")
    } finally {
      cleanup()
    }
  })

  test("a technology finding does satisfy requires.tech_contains", async () => {
    const { registry, cleanup } = loadRegistry()
    try {
      const { executor, selection } = makeExecutor(registry)
      await executor.execute(
        makePhase([reconResult([finding({ title: "GraphQL API", subtype: "technology" })])]),
      )
      expect(selection()).toContain("graphql-tool")
    } finally {
      cleanup()
    }
  })
})

// The planner computes eligibility with its own tech context. If that context
// stops at the plan, execution re-derives it from findings alone and drops a
// tool the planner had just approved — so this test goes through `plan()` and
// then hands the real phase object to the executor.
describe("planner → executor technology context", () => {
  const unavailableLLM = {
    suggestPhases: async () => ({ targetAnalysis: "", suggestedPhases: [] }),
    suggestReplan: async () => null,
    getModelId: () => "unavailable",
  }

  function workflow(): WorkflowDefinition {
    return {
      name: "tech-workflow",
      label: "Tech Workflow",
      version: 1,
      phases: [
        {
          name: "recon",
          required_capabilities: [Capability.WEB_RECON],
          execution: "llm_driven",
          error_recovery: "retry_once_then_skip",
        },
      ],
    } as WorkflowDefinition
  }

  test("technology known only at plan time still makes its tool eligible at execution", async () => {
    const { WorkflowPlanner } = await import("../../../../src/argus/planner/planner")
    const { registry, cleanup } = loadRegistry()
    try {
      const workflowRegistry = {
        findByCapabilities: () => workflow(),
        loadAll: () => [workflow()],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, registry, { llm: unavailableLLM as any })
      const plan = await planner.plan("https://example.com", { techStack: ["Python 3.11"] })

      const recon = plan.phases.find((phase) => phase.name === "recon")
      expect(recon).toBeDefined()
      // The gap this covers: the phase must carry the planner's tech context.
      expect((recon!.config as { techStack?: string[] }).techStack).toEqual(["Python 3.11"])

      const { executor, selection } = makeExecutor(registry)
      await executor.execute(recon!)
      expect(selection()).toContain("python-tool")
    } finally {
      cleanup()
    }
  })

  test("a replanned phase keeps the replan context's technology", async () => {
    const { WorkflowPlanner } = await import("../../../../src/argus/planner/planner")
    const { registry, cleanup } = loadRegistry()
    try {
      const workflowRegistry = {
        findByCapabilities: () => workflow(),
        loadAll: () => [workflow()],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, registry, { llm: unavailableLLM as any })
      const phases = await planner.replan({
        target: "https://example.com",
        targetType: "web_app",
        authState: "none",
        findings: [
          {
            ...finding({}),
            id: "f-sqli",
            title: "SQL injection in search",
            subtype: "sqli_reflective",
          },
        ],
        executedCapabilities: new Set(),
        insertedPhases: new Set(),
        replanCount: 0,
        techStack: ["Python 3.11"],
      } as any)

      const replanned = phases ?? []
      expect(replanned.length).toBeGreaterThan(0)
      for (const phase of replanned) {
        expect((phase.config as { techStack?: string[] }).techStack).toEqual(["Python 3.11"])
      }
    } finally {
      cleanup()
    }
  })

  // Chain-generated exploitation phases are built by a separate path in
  // `replan()` and start with `previousPhaseResults: []`, so the config copy is
  // the only technology the executor's gate context can see.
  test("a chain-generated replan phase keeps the technology too", async () => {
    const { WorkflowPlanner } = await import("../../../../src/argus/planner/planner")
    const { registry, cleanup } = loadRegistry()
    try {
      const workflowRegistry = {
        findByCapabilities: () => workflow(),
        loadAll: () => [workflow()],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, registry, { llm: unavailableLLM as any })
      const phases = await planner.replan({
        target: "https://example.com",
        targetType: "web_app",
        authState: "none",
        findings: [],
        executedCapabilities: new Set(),
        insertedPhases: new Set(),
        replanCount: 0,
        techStack: ["Python 3.11"],
        chainPlans: [
          {
            chain_id: "chain-1",
            name: "Exposed admin surface",
            severity: "HIGH",
            risk_score: 8,
            prerequisite_finding_types: [],
            suggested_capabilities: ["web_recon"],
            description: "Attack graph correlated recon into an exploitation phase",
          },
        ],
      } as any)

      const chainPhase = (phases ?? []).find((phase) => phase.workflowName === "chain_exploitation")
      expect(chainPhase).toBeDefined()
      expect(chainPhase!.previousPhaseResults).toEqual([])
      expect((chainPhase!.config as { techStack?: string[] }).techStack).toEqual(["Python 3.11"])

      // Execute the planner's own phase (hybrid path so the eligibility set is
      // observable); the config under test is unchanged.
      const { executor, selection } = makeExecutor(registry)
      await executor.execute({ ...chainPhase!, toolExecution: "llm_driven" })
      expect(selection()).toContain("python-tool")
    } finally {
      cleanup()
    }
  })
})
