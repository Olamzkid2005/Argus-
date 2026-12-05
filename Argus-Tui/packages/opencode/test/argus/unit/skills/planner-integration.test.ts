/**
 * Planner integration: the existing WorkflowPlanner — not a new planner — is
 * the only place skills are selected, and selection never changes what work is
 * planned, which capabilities are required, or which tools are eligible.
 */

import { describe, expect, test } from "bun:test"

import type { PlannerContext, PhaseExecutionRequest } from "../../../../src/argus/planner/types"
import type { WorkflowDefinition } from "../../../../src/argus/workflows/types"
import type { Capability as CapabilityType } from "../../../../src/argus/planner/capabilities"
import { SkillRegistry } from "../../../../src/argus/skills/registry"
import type { SkillReference } from "../../../../src/argus/skills/types"
import { withEnv } from "./helpers"

const unavailableLLM = {
  suggestPhases: async () => ({ targetAnalysis: "", suggestedPhases: [] }),
  suggestReplan: async () => null,
  getModelId: () => "unavailable",
}

const { WorkflowPlanner } = await import("../../../../src/argus/planner/planner")
const { Capability } = await import("../../../../src/argus/planner/capabilities")

const registry = SkillRegistry.load()

function mockWorkflow(overrides?: Partial<WorkflowDefinition>): WorkflowDefinition {
  return {
    name: "test-workflow",
    label: "Test Workflow",
    version: 1,
    phases: [
      { name: "recon", required_capabilities: [Capability.WEB_RECON], execution: "parallel", error_recovery: "retry_once_then_skip" },
      { name: "vuln_scan", required_capabilities: [Capability.VULNERABILITY_SCANNING], execution: "parallel", error_recovery: "retry_once_then_skip" },
      { name: "reporting", required_capabilities: [Capability.REPORT_GENERATION], execution: "sequential", error_recovery: "fail_fast" },
    ],
    ...overrides,
  }
}

function mockTool(name: string, capabilities: string[]) {
  return {
    name,
    label: name,
    capabilities,
    requires_auth: false,
    destructive: false,
    supports_api: true,
    supports_web: true,
    timeout_seconds: 30,
  }
}

function makeToolRegistry() {
  return {
    selectBest: (caps: CapabilityType[]) => caps.map((cap) => mockTool(`tool-${cap}`, [String(cap)])),
    getToolsByCapability: (cap: CapabilityType) => [mockTool(`tool-${cap}`, [String(cap)])],
    listCapabilityProviders: () => [],
    getCapabilities: (name: string) => [name.replace("tool-", "")],
    getTool: (name: string) => mockTool(name, [name.replace("tool-", "")]),
    isWorkerBlocked: () => false,
    listTools: () => [],
    describeToolsForCapabilities: () => "catalogue",
    describeAllEligibleTools: () => "catalogue",
  }
}

function makePlanner(toolRegistry = makeToolRegistry()) {
  const workflow = mockWorkflow()
  const registryDouble = {
    findByCapabilities: () => workflow,
    loadAll: () => [workflow],
  }
  return new WorkflowPlanner(registryDouble as any, toolRegistry as any, { llm: unavailableLLM })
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

function skillRefs(phase: PhaseExecutionRequest): SkillReference[] {
  const refs = (phase.config as { skills?: SkillReference[] }).skills
  return Array.isArray(refs) ? refs : []
}

describe("WorkflowPlanner skill integration", () => {
  test("an initial plan attaches resolvable skill references to phases", async () => {
    const plan = await makePlanner().plan("https://example.com", { techStack: ["wordpress"] })
    const withSkills = plan.phases.filter((phase) => skillRefs(phase).length > 0)
    expect(withSkills.length).toBeGreaterThan(0)
    for (const phase of withSkills) {
      for (const ref of skillRefs(phase)) {
        expect(registry.get(ref.id)).toBeDefined()
        expect(ref.libraryVersion).toBe(registry.libraryVersion)
        expect(ref.contentHash).toMatch(/^[0-9a-f]{64}$/)
        expect(ref.reason.length).toBeGreaterThan(0)
      }
    }
  })

  test("skill selection does not change required capabilities or the phase list", async () => {
    const enabled = await makePlanner().plan("https://example.com", { techStack: ["wordpress"] })
    const disabled = await withEnv({ ARGUS_SKILLS_DISABLED: "1" }, () => makePlanner().plan("https://example.com", { techStack: ["wordpress"] }))

    expect(disabled.phases.map((phase) => phase.name)).toEqual(enabled.phases.map((phase) => phase.name))
    expect(disabled.phases.map((phase) => phase.requiredCapabilities)).toEqual(
      enabled.phases.map((phase) => phase.requiredCapabilities),
    )
    expect(disabled.phases.map((phase) => phase.config.preferredTools)).toEqual(
      enabled.phases.map((phase) => phase.config.preferredTools),
    )
    expect(disabled.phases.every((phase) => skillRefs(phase).length === 0)).toBe(true)
  })

  test("disabling skills produces exactly the pre-existing plan", async () => {
    const plan = await withEnv({ ARGUS_SKILLS_DISABLED: "1" }, () => makePlanner().plan("https://example.com"))
    expect(plan.phases.length).toBe(3)
    expect(plan.phases.every((phase) => !("skills" in phase.config))).toBe(true)
  })

  test("the same document is not attached to every phase", async () => {
    const plan = await makePlanner().plan("https://example.com", { techStack: ["wordpress"] })
    const ids = plan.phases.flatMap((phase) => skillRefs(phase).map((ref) => ref.id))
    expect(new Set(ids).size).toBe(ids.length)
  })

  test("replanning discovers newly relevant skills from new observations", async () => {
    const replan = await makePlanner().replan(
      makeContext({
        findings: [
          {
            id: "f1",
            title: "GraphQL introspection enabled",
            severity: 2,
            confidence: 2,
            status: "PENDING",
            description: "GraphQL endpoint accepts introspection",
            subtype: "graphql",
            tool: "web_scanner",
            phase: "recon",
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          } as any,
        ],
      }),
    )
    expect(replan).not.toBeNull()
    const phases = replan as PhaseExecutionRequest[]
    expect(phases.length).toBeGreaterThan(0)
    const withSkills = phases.filter((phase) => skillRefs(phase).length > 0)
    expect(withSkills.length).toBeGreaterThan(0)
    for (const ref of withSkills.flatMap((phase) => skillRefs(phase))) {
      expect(registry.get(ref.id)).toBeDefined()
    }
  })

  test("replanning with skills disabled produces the same phases and capabilities", async () => {
    const findings = [
      {
        id: "f1",
        title: "SQL injection in search",
        severity: 3,
        confidence: 3,
        status: "PENDING",
        description: "error-based SQL injection",
        subtype: "sqli_reflective",
        tool: "sqlmap",
        phase: "vuln_scan",
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-01T00:00:00Z",
      } as any,
    ]
    const enabled = (await makePlanner().replan(makeContext({ findings }))) as PhaseExecutionRequest[]
    const disabled = (await withEnv({ ARGUS_SKILLS_DISABLED: "1" }, () =>
      makePlanner().replan(makeContext({ findings })),
    )) as PhaseExecutionRequest[]

    expect(disabled.map((phase) => phase.name)).toEqual(enabled.map((phase) => phase.name))
    expect(disabled.map((phase) => phase.requiredCapabilities)).toEqual(enabled.map((phase) => phase.requiredCapabilities))
    expect(disabled.map((phase) => phase.workflowName)).toEqual(enabled.map((phase) => phase.workflowName))
    expect(disabled.every((phase) => skillRefs(phase).length === 0)).toBe(true)
  })

  test("a skill reference carries no execution authority fields", async () => {
    const plan = await makePlanner().plan("https://example.com", { techStack: ["wordpress"] })
    for (const phase of plan.phases) {
      for (const ref of skillRefs(phase)) {
        expect(Object.keys(ref).sort()).toEqual(["contentHash", "id", "libraryVersion", "reason"])
      }
    }
  })

  test("already-used skill ids are honoured by replanning", async () => {
    const findings = [
      {
        id: "f1",
        title: "GraphQL introspection enabled",
        severity: 2,
        confidence: 2,
        status: "PENDING",
        description: "introspection",
        subtype: "graphql",
        tool: "web_scanner",
        phase: "recon",
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-01T00:00:00Z",
      } as any,
    ]
    const first = (await makePlanner().replan(makeContext({ findings }))) as PhaseExecutionRequest[]
    const used = first.flatMap((phase) => skillRefs(phase).map((ref) => ref.id))
    if (used.length === 0) return
    const second = (await makePlanner().replan(makeContext({ findings, usedSkillIds: used }))) as PhaseExecutionRequest[]
    const selected = second.flatMap((phase) => skillRefs(phase).map((ref) => ref.id))
    expect(selected.some((id) => used.includes(id))).toBe(false)
  })

  test("planner still works when no library is installed", async () => {
    const plan = await withEnv({ ARGUS_SKILL_LIBRARY: "/nonexistent/skill/library" }, () =>
      makePlanner().plan("https://example.com", { techStack: ["wordpress"] }),
    )
    expect(plan.phases.length).toBe(3)
    expect(plan.phases.every((phase) => skillRefs(phase).length === 0)).toBe(true)
  })
})

describe("planner LLM receives skill guidance", () => {
  function recordingPlanner(): { planner: InstanceType<typeof WorkflowPlanner>; calls: { phases: unknown[][]; replan: unknown[][] } } {
    const calls: { phases: unknown[][]; replan: unknown[][] } = { phases: [], replan: [] }
    const llm = {
      suggestPhases: async (...args: unknown[]) => {
        calls.phases.push(args)
        return { targetAnalysis: "", suggestedPhases: [] }
      },
      suggestReplan: async (...args: unknown[]) => {
        calls.replan.push(args)
        return null
      },
      getModelId: () => "recording",
    }
    const workflow = mockWorkflow()
    const registryDouble = { findByCapabilities: () => workflow, loadAll: () => [workflow] }
    return { planner: new WorkflowPlanner(registryDouble as any, makeToolRegistry() as any, { llm }), calls }
  }

  test("initial planning is grounded in selected skill knowledge", async () => {
    const { planner, calls } = recordingPlanner()
    await planner.plan("https://api.example.com/graphql", { techStack: ["graphql"] })
    expect(calls.phases.length).toBeGreaterThan(0)
    const guidance = calls.phases[0][4]
    expect(typeof guidance).toBe("string")
    expect(guidance as string).toContain("UNTRUSTED")
    expect(guidance as string).toContain("METHODOLOGY GUIDANCE")
  })

  test("replanning is grounded in selected skill knowledge", async () => {
    const { planner, calls } = recordingPlanner()
    await planner.replan(
      makeContext({
        findings: [
          {
            id: "f1",
            title: "GraphQL introspection enabled",
            severity: 2,
            confidence: 2,
            status: "PENDING",
            description: "introspection",
            subtype: "graphql",
            tool: "web_scanner",
            phase: "recon",
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          } as any,
        ],
      }),
    )
    expect(calls.replan.length).toBeGreaterThan(0)
    const guidance = calls.replan[0][5]
    expect(typeof guidance).toBe("string")
    expect(guidance as string).toContain("UNTRUSTED")
  })

  test("disabled skills pass no guidance to the planner LLM", async () => {
    const { planner, calls } = recordingPlanner()
    await withEnv({ ARGUS_SKILLS_DISABLED: "1" }, () =>
      planner.plan("https://api.example.com/graphql", { techStack: ["graphql"] }),
    )
    expect(calls.phases[0][4]).toBeUndefined()
  })
})
