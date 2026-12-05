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
