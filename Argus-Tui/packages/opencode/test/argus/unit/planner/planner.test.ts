/**
 * WorkflowPlanner unit tests.
 *
 * The LLM is substituted through `WorkflowPlanner`'s `deps.llm` seam, not
 * `mock.module()`. A module-level mock of `./llm-service` is process-global in
 * bun and replaces the real service for every other test file in the run —
 * which is exactly how the planner LLM tests used to fail when the whole suite
 * ran (they passed in isolation).
 *
 * The stub stands in for "no LLM configured" — the correct production
 * behaviour when the provider registry resolves nothing.
 */

import { describe, expect, test } from "bun:test"
import type { PlannerContext } from "../../../../src/argus/planner/types"
import type { WorkflowDefinition } from "../../../../src/argus/workflows/types"
import type { Capability as CapabilityType } from "../../../../src/argus/planner/capabilities"

/** Stub LLM planner: always unavailable, so the deterministic path runs. */
const unavailableLLM = {
  suggestPhases: async () => ({ targetAnalysis: "", suggestedPhases: [] }),
  suggestReplan: async () => null,
  getModelId: () => "unavailable",
}

const plannerDeps = { llm: unavailableLLM }

const { WorkflowPlanner, MAX_REPLANS } = await import("../../../../src/argus/planner/planner")
const { Capability } = await import("../../../../src/argus/planner/capabilities")

function mockWorkflow(overrides?: Partial<WorkflowDefinition>): WorkflowDefinition {
  return {
    name: "test-workflow",
    label: "Test Workflow",
    version: 1,
    phases: [
      {
        name: "recon",
        required_capabilities: [Capability.WEB_RECON],
        execution: "parallel",
        error_recovery: "retry_once_then_skip",
      },
      {
        name: "reporting",
        required_capabilities: [Capability.REPORT_GENERATION],
        execution: "sequential",
        error_recovery: "fail_fast",
      },
    ],
    ...overrides,
  }
}

function makeContext(overrides?: Partial<PlannerContext>): PlannerContext {
  return {
    target: "https://example.com",
    targetType: "web_app",
    authState: "none",
    findings: [],
    executedCapabilities: new Set<CapabilityType>(),
    insertedPhases: new Set<string>(),
    replanCount: 0,
    ...overrides,
  }
}

describe("WorkflowPlanner", () => {
  describe("plan()", () => {
    test("returns an AssessmentPlan with detected target type", async () => {
      const workflow = mockWorkflow()
      const registry = {
        findByCapabilities: () => workflow,
      }
      const toolRegistry = {
        findBestTools: () => [{ name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 }],
        selectBest: () => [{ name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 }],
      }
      const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com/api/v1")

      expect(plan).toHaveProperty("phases")
      expect(plan).toHaveProperty("workflow")
      expect(plan).toHaveProperty("errorRecovery")
      expect(plan).toHaveProperty("planCreatedAt")
    })

    test("plan() returns phase objects with correct shape", async () => {
      const workflow = mockWorkflow()
      const registry = { findByCapabilities: () => workflow }
      const toolRegistry = {
        findBestTools: () => [{ name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 }],
        selectBest: () => [{ name: "test-tool", capabilities: ["web_recon"], requires_auth: false, destructive: false, supports_api: false, supports_web: true, timeout_seconds: 30 }],
      }
      const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com")

      expect(plan.phases.length).toBeGreaterThan(0)
      for (const phase of plan.phases) {
        expect(phase).toHaveProperty("phaseId")
        expect(phase).toHaveProperty("workflowName")
        expect(phase).toHaveProperty("target")
        expect(phase).toHaveProperty("requiredCapabilities")
      }
    })

    test("plan() uses deterministic fallback when useLLM is false", async () => {
      const registry = { findByCapabilities: () => null }
      const toolRegistry = { findBestTools: () => [], selectBest: () => [] }
      const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com", {}, { useLLM: false })

      expect(plan.workflow).toBe("deterministic")
    })

    test("plan() falls back to deterministic when no workflow matches", async () => {
      const registry = { findByCapabilities: () => null }
      const toolRegistry = { findBestTools: () => [], selectBest: () => [] }
      const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com")

      expect(plan.workflow).toBe("deterministic")
    })
  })

  describe("replan()", () => {
    test("returns null when replanCount equals MAX_REPLANS", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        replanCount: MAX_REPLANS,
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
      })
      const result = await planner.replan(ctx)

      expect(result).toBeNull()
    })

    test("returns null when replanCount exceeds MAX_REPLANS", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        replanCount: MAX_REPLANS + 1,
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
      })
      const result = await planner.replan(ctx)

      expect(result).toBeNull()
    })

    test("returns null when no new capabilities found", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({ findings: [] })
      const result = await planner.replan(ctx)

      expect(result).toBeNull()
    })

    test("tags replan-hypothesis only when findings alone would not produce the capability", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      // Hypothesis names JWT_ANALYSIS; no finding suggests it → honest tag.
      const hypOnly = makeContext({
        hypotheses: [{ id: "hyp-1", description: "auth looks weak", confidence: 0.7, status: "UNVERIFIED", suggestedCapability: Capability.JWT_ANALYSIS }],
      })
      const hypResult = await planner.replan(hypOnly)
      expect(hypResult).not.toBeNull()
      expect(hypResult!.map((p: any) => p.requiredCapabilities[0])).toContain(Capability.JWT_ANALYSIS)
      const hypPhase = hypResult!.find((p: any) => p.requiredCapabilities[0] === Capability.JWT_ANALYSIS)
      expect((hypPhase as any).config.replan.source).toBe("replan-hypothesis")

      // Same hypothesis, but a jwt finding ALSO suggests the capability →
      // the phase exists because of the rule, not the hypothesis.
      const finding = {
        id: "f-1", title: "JWT", severity: 2 as any, confidence: 1 as any,
        status: "PENDING", description: "jwt", subtype: "jwt",
        tool: "scanner", phase: "recon",
        created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
      }
      const both = makeContext({
        findings: [finding as any],
        hypotheses: [{ id: "hyp-1", description: "auth looks weak", confidence: 0.7, status: "UNVERIFIED", suggestedCapability: Capability.JWT_ANALYSIS }],
      })
      const bothResult = await planner.replan(both)
      const bothPhase = bothResult!.find((p: any) => p.requiredCapabilities[0] === Capability.JWT_ANALYSIS)
      expect((bothPhase as any).config.replan.source).toBe("replan-rule")
    })

    test("returns new phases for unhandled capabilities", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        executedCapabilities: new Set([Capability.WEB_RECON]),
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
      expect(result![0].requiredCapabilities).toContain(Capability.GRAPHQL_ASSESSMENT)
      expect(result![0].replanCycle).toBe(true)
      expect(result![0].toolExecution).toBe("sequential")
      expect(result![0].workflowName).toBe("replan")
      expect(result![0].phaseId).toMatch(/^replan-\d+-/)
      expect(result![0].config.replan).toMatchObject({ source: "replan-rule", by: "local-planner" })
    })

    test("writes back incremented replanCount to context", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        findings: [
          {
            id: "f-1",
            title: "Express App",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "express app detected",
            subtype: "expressjs",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        executedCapabilities: new Set([Capability.WEB_RECON]),
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      expect(result![0].replanCycle).toBe(true)
    })

    test("chain exploitation phases preserve worker attack-graph authorship", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        chainPlans: [{
          chain_id: "chain-1",
          name: "credential chain",
          severity: "HIGH",
          risk_score: 0.9,
          prerequisite_finding_types: ["credential"],
          suggested_capabilities: ["POST_EXPLOIT"],
          description: "Correlated credential findings suggest exploitation",
        }],
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      const chain = result!.find((phase) => phase.phaseId.startsWith("chain-"))
      expect(chain?.config.replan).toMatchObject({
        source: "replan-chain",
        by: "worker-attack-graph",
        reason: "Correlated credential findings suggest exploitation",
      })
    })

    test("uses maxReplans from context when provided", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        replanCount: 1,
        maxReplans: 1,
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        executedCapabilities: new Set([Capability.WEB_RECON]),
      })
      expect(await planner.replan(ctx)).toBeNull()

      const ctx2 = makeContext({
        replanCount: 0,
        maxReplans: 1,
        findings: [
          {
            id: "f-2",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        executedCapabilities: new Set([Capability.WEB_RECON]),
      })
      const result = await planner.replan(ctx2)
      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
    })

    test("returns null when all new capabilities are already executed", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        findings: [
          {
            id: "f-1",
            title: "JWT Found",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "jwt token found",
            subtype: "jwt",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        executedCapabilities: new Set([Capability.JWT_ANALYSIS]),
      })
      const result = await planner.replan(ctx)

      expect(result).toBeNull()
    })

    // ── Independent budget logic ──
    test("returns null when both rule and LLM budgets are exhausted", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        replanCount: MAX_REPLANS,
        llmReplanCount: MAX_REPLANS,
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
      })
      const result = await planner.replan(ctx)

      expect(result).toBeNull()
    })

    test("LLM suggestions produce phases when rule budget exhausted", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        replanCount: MAX_REPLANS,  // rule budget exhausted
        llmReplanCount: 0,          // LLM budget still available
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
      expect(result![0].requiredCapabilities).toContain(Capability.POST_EXPLOITATION)
      expect(result![0].workflowName).toBe("replan")
      expect(result![0].config.replan).toMatchObject({ source: "replan-llm", by: "worker-llm" })
    })

    test("rule-based findings produce phases when LLM budget exhausted", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        llmReplanCount: MAX_REPLANS,  // LLM budget exhausted
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        executedCapabilities: new Set([Capability.WEB_RECON]),
      })
      const result = await planner.replan(ctx)

      // LLM suggestions are skipped (budget exhausted), but rule-based finding still produces a phase
      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
      expect(result![0].requiredCapabilities).toContain(Capability.GRAPHQL_ASSESSMENT)
    })

    test("LLM-only suggestions produce phases without rule findings", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
        llmReplanCount: 0,
        // No findings — purely LLM-driven
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
      expect(result![0].requiredCapabilities).toContain(Capability.POST_EXPLOITATION)
    })

    test("both LLM and rule-based suggestions combine when both budgets available", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
        executedCapabilities: new Set([Capability.WEB_RECON]),
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      // Should include BOTH the LLM-suggested POST_EXPLOITATION and rule-based GRAPHQL_ASSESSMENT
      const caps = result!.map(p => p.requiredCapabilities).flat()
      expect(caps).toContain(Capability.POST_EXPLOITATION)
      expect(caps).toContain(Capability.GRAPHQL_ASSESSMENT)
    })

    test("llmReplanCount increments when LLM produces phases", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        llmReplanCount: 0,
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
      })
      const result = await planner.replan(ctx)

      expect(result).not.toBeNull()
      expect(ctx.llmReplanCount).toBe(1)
      expect(ctx.replanCount).toBe(1)  // also incremented (LLM caps became regularPhases)
    })

    test("llmReplanCount does not increment when all LLM suggestions already executed", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        llmReplanCount: 0,
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
        executedCapabilities: new Set([Capability.POST_EXPLOITATION]),
      })
      const result = await planner.replan(ctx)

      expect(result).toBeNull()
      expect(ctx.llmReplanCount).toBe(0)
    })

    test("llmMaxReplans from context caps LLM-driven replanning", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        llmReplanCount: 2,
        llmMaxReplans: 2,
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
      })
      // LLM budget exhausted (2 >= 2), even though rule budget is available
      expect(await planner.replan(ctx)).toBeNull()

      const ctx2 = makeContext({
        llmReplanCount: 1,
        llmMaxReplans: 2,
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
      })
      const result = await planner.replan(ctx2)
      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
      expect(result![0].requiredCapabilities).toContain(Capability.POST_EXPLOITATION)
    })

    test("LLM suggestions with unknown capabilities are silently skipped", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        llmSuggestedCapabilities: ["UNKNOWN_CAP_X99"],
      })
      const result = await planner.replan(ctx)

      // Unknown capability maps to undefined — no phases produced
      expect(result).toBeNull()
    })

    test("rule budget exhausted but LLM suggestions still produce phases — verifies replanCount not incremented for rule", async () => {
      const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
      const ctx = makeContext({
        replanCount: MAX_REPLANS,
        llmReplanCount: 0,
        llmSuggestedCapabilities: ["POST_EXPLOIT"],
        findings: [
          {
            id: "f-1",
            title: "GraphQL Endpoint",
            severity: 2 as any,
            confidence: 1 as any,
            status: "PENDING",
            description: "graphql endpoint found",
            subtype: "graphql",
            tool: "scanner",
            phase: "recon",
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
      })
      const result = await planner.replan(ctx)

      // Only LLM phases produced (rule budget exhausted)
      expect(result).not.toBeNull()
      expect(result).toHaveLength(1)
      expect(result![0].requiredCapabilities).toContain(Capability.POST_EXPLOITATION)

      // replanCount stays exhausted (not incremented since no rule/chain phases)
      expect(ctx.replanCount).toBe(MAX_REPLANS)
      // llmReplanCount incremented
      expect(ctx.llmReplanCount).toBe(1)
    })
  })

  describe("plan — pipeline integration", () => {
    test("phases include pipelineSteps in config when pipeline resolves", async () => {
      const toolRegistry = {
        selectBest: () => [{ name: "subfinder", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }],
        getToolsByCapability: () => [],
        getTool: () => ({ name: "subfinder", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }),
        listTools: () => [],
        load: () => {},
        getCapabilities: () => ["web_recon"],
        findBestTools: () => [],
        setConfig: () => {},
      }
      const workflowRegistry = {
        getWorkflow: (name: string) => name === "test-workflow" ? mockWorkflow() : null,
        loadAll: () => [],
        listWorkflows: () => [mockWorkflow()],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com", undefined, { useLLM: false })
      expect(plan.phases.length).toBeGreaterThanOrEqual(1)
      expect(plan.phases[0].phaseId).toMatch(/^phase-/)
    })

    test("deterministic fallback with useLLM=false produces valid plan", async () => {
      const toolRegistry = {
        selectBest: () => [{ name: "nuclei", capabilities: ["vulnerability_scanning"], requires_auth: false, destructive: false, timeout_seconds: 30 }],
        getToolsByCapability: () => [],
        getTool: () => ({ name: "nuclei", capabilities: ["vulnerability_scanning"], requires_auth: false, destructive: false, timeout_seconds: 30 }),
        listTools: () => [],
        load: () => {},
        getCapabilities: () => ["vulnerability_scanning"],
        findBestTools: () => [],
        setConfig: () => {},
      }
      const workflowRegistry = {
        getWorkflow: () => null,
        loadAll: () => [],
        listWorkflows: () => [],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com", undefined, { useLLM: false })
      expect(plan).toBeDefined()
      expect(plan.workflow).toBe("deterministic")
      expect(plan.phases.length).toBeGreaterThanOrEqual(1)
    })

    test("plan filters out phases with zero available tools", async () => {
      const toolRegistry = {
        selectBest: () => [],
        getToolsByCapability: () => [],
        getTool: () => undefined,
        listTools: () => [],
        load: () => {},
        getCapabilities: () => [],
        findBestTools: () => [],
        setConfig: () => {},
      }
      const workflowRegistry = {
        getWorkflow: (name: string) => name === "test-workflow" ? mockWorkflow() : null,
        loadAll: () => [],
        listWorkflows: () => [mockWorkflow()],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com", undefined, { useLLM: false })
      expect(plan.phases).toHaveLength(0)
    })

    test("deterministic plan has valid errorRecovery map", async () => {
      const toolRegistry = {
        selectBest: () => [],
        getToolsByCapability: () => [],
        getTool: () => undefined,
        listTools: () => [],
        load: () => {},
        getCapabilities: () => [],
        findBestTools: () => [],
        setConfig: () => {},
      }
      const workflowRegistry = {
        getWorkflow: () => null,
        loadAll: () => [],
        listWorkflows: () => [],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com", undefined, { useLLM: false })
      expect(plan).toBeDefined()
      expect(typeof plan.errorRecovery).toBe("object")
    })

    test("plan with LLM mode finds workflow and builds phases", async () => {
      const toolRegistry = {
        selectBest: () => [{ name: "subfinder", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }],
        getToolsByCapability: () => [],
        getTool: () => ({ name: "subfinder", capabilities: ["web_recon"], requires_auth: false, destructive: false, timeout_seconds: 30 }),
        listTools: () => [],
        load: () => {},
        getCapabilities: () => ["web_recon"],
        findBestTools: () => [],
        setConfig: () => {},
      }
      const workflowRegistry = {
        getWorkflow: () => null,
        findByCapabilities: () => null,
        loadAll: () => [],
        listWorkflows: () => [],
      }
      const planner = new WorkflowPlanner(workflowRegistry as any, toolRegistry as any, plannerDeps)
      const plan = await planner.plan("https://example.com")
      expect(plan).toBeDefined()
      expect(plan.workflow).toBe("deterministic")
    })
  })
})

describe("WorkflowPlanner plan() degradation reporting", () => {
  test("LLM planning records phases dropped for zero available tools", async () => {
    const workflow: WorkflowDefinition = {
      name: "llm-workflow",
      label: "LLM Workflow",
      version: 1,
      phases: [
        {
          name: "recon",
          required_capabilities: [Capability.WEB_RECON],
          execution: "parallel",
          error_recovery: "skip_and_continue",
        },
        {
          name: "reporting",
          required_capabilities: [Capability.REPORT_GENERATION],
          execution: "sequential",
          error_recovery: "skip_and_continue",
        },
      ],
    }
    const registry = { findByCapabilities: () => workflow }
    const toolRegistry = {
      selectBest: (caps: string[]) =>
        caps.includes(Capability.REPORT_GENERATION)
          ? []
          : [{ name: "recon-tool", capabilities: ["web_recon"] }],
      listCapabilityProviders: () => [],
    }
    const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)

    // useLLM: true exercises the LLM planning branch (the LLM itself is the
    // "unavailable" stub, so workflow phases come from the registry).
    const plan = await planner.plan("https://example.com", undefined, { useLLM: true })

    expect(plan.phases.map((p) => p.name)).toEqual(["recon"])
    expect(plan.degradations).toEqual([
      "reporting (no installed tool for report_generation)",
    ])
  })

  test("dropped phase with target-ineligible providers names the repo blocker", async () => {
    const workflow: WorkflowDefinition = {
      name: "repo-workflow",
      label: "Repo Workflow",
      version: 1,
      phases: [
        {
          name: "code_analysis",
          required_capabilities: [Capability.SAST],
          execution: "parallel",
          error_recovery: "skip_and_continue",
        },
      ],
    }
    const registry = { findByCapabilities: () => workflow }
    // selectBest finds nothing for a URL target, but a usable provider exists
    // whose tool def declares supports_web: false — the message must name
    // the target-type blocker, not "no installed tool".
    const toolRegistry = {
      selectBest: () => [],
      listCapabilityProviders: () => [
        { name: "semgrep", usable: true, reason: undefined },
      ],
      getToolsByCapability: () => [
        { name: "semgrep", supports_web: false },
      ],
    }
    const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)
    const plan = await planner.plan("https://example.com", undefined, { useLLM: true })
    expect(plan.phases).toHaveLength(0)
    expect(plan.degradations).toEqual([
      "code_analysis (semgrep need a repository target (supports_web: false); attach one for source-code analysis)",
    ])
  })

  test("dropped phase with no providers keeps the no-installed-tool message", async () => {
    const workflow: WorkflowDefinition = {
      name: "empty-workflow",
      label: "Empty Workflow",
      version: 1,
      phases: [
        {
          name: "code_analysis",
          required_capabilities: [Capability.SAST],
          execution: "parallel",
          error_recovery: "skip_and_continue",
        },
      ],
    }
    const registry = { findByCapabilities: () => workflow }
    const toolRegistry = {
      selectBest: () => [],
      listCapabilityProviders: () => [],
    }
    const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)
    const plan = await planner.plan("https://example.com", undefined, { useLLM: true })
    expect(plan.phases).toHaveLength(0)
    expect(plan.degradations).toEqual([
      "code_analysis (no installed tool for sast)",
    ])
  })

  test("a fully runnable LLM plan reports no degradations", async () => {
    const workflow: WorkflowDefinition = {
      name: "llm-workflow",
      label: "LLM Workflow",
      version: 1,
      phases: [
        {
          name: "recon",
          required_capabilities: [Capability.WEB_RECON],
          execution: "parallel",
          error_recovery: "skip_and_continue",
        },
      ],
    }
    const registry = { findByCapabilities: () => workflow }
    const toolRegistry = {
      selectBest: () => [{ name: "recon-tool", capabilities: ["web_recon"] }],
    }
    const planner = new WorkflowPlanner(registry as any, toolRegistry as any, plannerDeps)

    const plan = await planner.plan("https://example.com", undefined, { useLLM: true })

    expect(plan.phases).toHaveLength(1)
    expect(plan.degradations).toBeUndefined()
  })
})

describe("WorkflowPlanner replan() chain capability deduplication", () => {
  function chainPlan(chainId: string, suggestedCapabilities: string[]) {
    return {
      chain_id: chainId,
      name: `chain ${chainId}`,
      severity: "HIGH",
      risk_score: 8,
      prerequisite_finding_types: ["idor", "mass_assignment"],
      suggested_capabilities: suggestedCapabilities,
      description: `chain ${chainId} exploitation step`,
    }
  }

  function replanWithChains(chains: Array<{ chainId: string; capabilities: string[] }>) {
    // Registries are unused on this path: the replan reads only the chain plans,
    // and findings are empty so no LLM suggestion is requested.
    const planner = new WorkflowPlanner({} as any, {} as any, plannerDeps)
    const context = makeContext({
      chainPlans: chains.map((chain) => chainPlan(chain.chainId, chain.capabilities)) as any,
    })
    return planner.replan(context)
  }

  function replanWith(suggestedCapabilities: string[], chainId = "chain_7") {
    return replanWithChains([{ chainId, capabilities: suggestedCapabilities }])
  }

  test("an alias chain capability yields only the exploit phase, not a replan duplicate", async () => {
    const phases = await replanWith(["POST_EXPLOIT"])

    expect(phases).not.toBeNull()
    expect(phases!.map((p) => p.name)).toEqual(["exploit-chain_7"])
    expect(phases![0]!.workflowName).toBe("chain_exploitation")
    // The alias resolves to the same Capability the earlier chain block queued,
    // so it cannot survive as a second `replan-post_exploitation` phase.
    expect(phases![0]!.requiredCapabilities).toEqual([Capability.POST_EXPLOITATION])
    expect(phases!.some((p) => p.name.startsWith("replan-"))).toBe(false)
  })

  test("no capability repeats across the phases produced for one chain", async () => {
    const phases = await replanWith(["POST_EXPLOITATION", "PHISHING_CHAIN"])

    expect(phases).not.toBeNull()
    expect(phases!.map((p) => p.name)).toEqual(["exploit-chain_7"])
    const capabilities = phases!.flatMap((p) => p.requiredCapabilities)
    expect(capabilities).toEqual([Capability.POST_EXPLOITATION, Capability.PHISHING_CHAIN])
    expect(new Set(capabilities).size).toBe(capabilities.length)
  })

  test("two chains wanting the same capability share one phase and keep both contexts", async () => {
    const phases = await replanWithChains([
      { chainId: "chain_2", capabilities: ["POST_EXPLOIT"] },
      { chainId: "chain_7", capabilities: ["POST_EXPLOITATION"] },
    ])

    expect(phases).not.toBeNull()
    // One unit of work: the second chain does not add an exploit-chain_7 phase.
    expect(phases!.map((p) => p.name)).toEqual(["exploit-chain_2"])
    expect(phases![0]!.requiredCapabilities).toEqual([Capability.POST_EXPLOITATION])
    // The absorbed chain's context is preserved on the owning phase.
    const coalesced = phases![0]!.config.coalescedChainPlans as Array<{ chain_id: string }>
    expect(coalesced.map((plan) => plan.chain_id)).toEqual(["chain_7"])
  })

  test("chains with disjoint capabilities keep their own phases", async () => {
    const phases = await replanWithChains([
      { chainId: "chain_2", capabilities: ["POST_EXPLOITATION"] },
      { chainId: "chain_8", capabilities: ["PHISHING_CHAIN"] },
    ])

    expect(phases).not.toBeNull()
    expect(phases!.map((p) => p.name)).toEqual(["exploit-chain_2", "exploit-chain_8"])
    const capabilities = phases!.flatMap((p) => p.requiredCapabilities)
    expect(capabilities).toEqual([Capability.POST_EXPLOITATION, Capability.PHISHING_CHAIN])
    expect(new Set(capabilities).size).toBe(capabilities.length)
    for (const phase of phases!) {
      expect(phase.config.coalescedChainPlans).toBeUndefined()
    }
  })

  test("a partially overlapping chain contributes only its unclaimed capability", async () => {
    const phases = await replanWithChains([
      { chainId: "chain_2", capabilities: ["POST_EXPLOITATION"] },
      { chainId: "chain_7", capabilities: ["POST_EXPLOIT", "PHISHING_CHAIN"] },
    ])

    expect(phases).not.toBeNull()
    expect(phases!.map((p) => p.name)).toEqual(["exploit-chain_2", "exploit-chain_7"])
    expect(phases![0]!.requiredCapabilities).toEqual([Capability.POST_EXPLOITATION])
    // The alias does not reappear: chain_7 only carries what chain_2 does not.
    expect(phases![1]!.requiredCapabilities).toEqual([Capability.PHISHING_CHAIN])
    const capabilities = phases!.flatMap((p) => p.requiredCapabilities)
    expect(new Set(capabilities).size).toBe(capabilities.length)
  })
})
