import { describe, expect, test } from "bun:test"
import { chainPlan, finding, makeContext, newPlanner } from "./fixtures/replan-context"

const { WorkflowPlanner } = await import("../../../../src/argus/planner/planner")
const { Capability } = await import("../../../../src/argus/planner/capabilities")

const unavailableLLM = {
  suggestPhases: async () => ({ targetAnalysis: "", suggestedPhases: [] }),
  suggestReplan: async () => null,
  getModelId: () => "unavailable",
}

describe("WorkflowPlanner bug fixes", () => {
  test("no-workflow fallback applies deterministic zero-tool filtering, degradations and gates", async () => {
    const gates: unknown[] = []
    const toolRegistry = {
      findBestTools: () => [],
      selectBest: (caps: string[], _targetType: string, gate?: unknown) => {
        gates.push(gate)
        return caps.includes(Capability.WEB_RECON)
          ? [{ name: "recon-tool", capabilities: ["web_recon"] }]
          : []
      },
      listCapabilityProviders: () => [],
      getToolsByCapability: () => [],
    }
    const workflowRegistry = { findByCapabilities: () => null }
    const planner = new WorkflowPlanner(
      workflowRegistry as any,
      toolRegistry as any,
      { llm: unavailableLLM },
    )

    const plan = await planner.plan("https://example.com", {
      techStack: ["react"],
    })

    expect(plan.workflow).toBe("deterministic")
    expect(plan.phases.map((p) => p.name)).toEqual(["recon"])
    expect(plan.degradations && plan.degradations.length).toBeGreaterThan(0)
    expect(
      gates.some((gate: any) => gate?.techStack?.includes("react")),
    ).toBe(true)
  })

  test("unknown chain capability names are dropped instead of creating an invalid phase", async () => {
    const unknown = await newPlanner().replan(
      makeContext({
        chainPlans: [chainPlan("chain_bad", ["NOT_A_REAL_CAPABILITY"])] as never,
      }),
    )
    expect(unknown).toBeNull()

    const mixed = await newPlanner().replan(
      makeContext({
        chainPlans: [
          chainPlan("chain_mixed", ["NOT_A_REAL_CAPABILITY", "POST_EXPLOITATION"]),
        ] as never,
      }),
    )
    expect(mixed).not.toBeNull()
    expect(mixed).toHaveLength(1)
    expect(mixed![0].requiredCapabilities).toEqual([Capability.POST_EXPLOITATION])
  })

  test("negative-finding retry lookup normalizes subtype casing", async () => {
    const ctx = makeContext({
      findings: [
        { ...finding("GRAPHQL", "f-upper"), negative: true } as never,
      ],
      executedCapabilities: new Set([Capability.GRAPHQL_ASSESSMENT]),
    })
    const phases = await newPlanner().replan(ctx)
    expect(phases).not.toBeNull()
    expect(phases!.map((p) => p.requiredCapabilities)).toEqual([
      [Capability.GRAPHQL_ASSESSMENT],
    ])
  })
})
