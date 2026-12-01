/**
 * A replan cycle is one planner invocation, not one phase.
 *
 * These tests pin the contract `resume` relies on: an invocation stamps one
 * identity on every phase it inserts, a source's counter moves once per
 * invocation however many phases it produced, and an invocation that produced
 * both rule-driven and LLM-driven phases charged both.
 */

import { describe, expect, test } from "bun:test"
import { chainPlan, cycleIdsOf, finding, makeContext, newPlanner } from "./fixtures/replan-context"

describe("WorkflowPlanner replan() cycle identity", () => {
  test("one invocation that inserts three phases consumes exactly one cycle", async () => {
    // `ssti` raises two capabilities (template scanning and the confirmed
    // injection follow-up), so this single invocation inserts four phases.
    const context = makeContext({
      findings: [
        finding("graphql", "f-graphql"),
        finding("jwt", "f-jwt"),
        finding("ssti", "f-ssti"),
      ] as never,
    })

    const phases = await newPlanner().replan(context)

    expect(phases!.length).toBeGreaterThan(1)
    expect(phases!.map((phase) => phase.name)).toEqual([
      "replan-graphql_assessment",
      "replan-jwt_analysis",
      "replan-post_exploitation",
      "replan-template_scanning",
    ])
    // The budget is spent per decision, not per phase.
    expect(context.replanCount).toBe(1)
    expect(context.llmReplanCount ?? 0).toBe(0)
    // Every phase names the same invocation, so recovery counts it once.
    const cycleIds = cycleIdsOf(phases!)
    expect(cycleIds.size).toBe(1)
    expect([...cycleIds][0]).toMatch(/^cycle-/)
    for (const phase of phases!) {
      expect((phase.config.replan as { source?: string }).source).not.toBe("replan-llm")
    }
  })

  test("one invocation that produces rule and LLM phases charges each source once", async () => {
    const context = makeContext({
      findings: [finding("graphql", "f-graphql")] as never,
      llmSuggestedCapabilities: ["jwt_analysis"],
    })

    const phases = await newPlanner().replan(context)

    expect(phases).toHaveLength(2)
    expect(context.replanCount).toBe(1)
    expect(context.llmReplanCount).toBe(1)
    const sources = phases!
      .map((phase) => (phase.config.replan as { source?: string }).source)
      .sort()
    expect(sources).toEqual(["replan-llm", "replan-rule"])
    expect(cycleIdsOf(phases!).size).toBe(1)
  })

  test("a chain phase names the same invocation as the rule phases it ships with", async () => {
    const context = makeContext({
      findings: [finding("graphql", "f-graphql")] as never,
      chainPlans: [chainPlan("chain_7", ["POST_EXPLOITATION"])] as never,
    })

    const phases = await newPlanner().replan(context)

    expect(phases).toHaveLength(2)
    expect(context.replanCount).toBe(1)
    expect(cycleIdsOf(phases!).size).toBe(1)
    const chainPhase = phases!.find((phase) => phase.workflowName === "chain_exploitation")!
    expect((chainPhase.config.replan as { source?: string }).source).toBe("replan-chain")
  })

  test("two invocations carry two distinct identities", async () => {
    // The identity belongs to the invocation, not to the planner instance.
    const planner = newPlanner()
    const first = await planner.replan(makeContext({
      findings: [finding("graphql", "f-1")] as never,
    }))
    const second = await planner.replan(makeContext({
      replanCount: 1,
      findings: [finding("jwt", "f-2")] as never,
    }))

    const firstId = [...cycleIdsOf(first!)][0]
    const secondId = [...cycleIdsOf(second!)][0]
    expect(firstId).toMatch(/^cycle-/)
    expect(secondId).toMatch(/^cycle-/)
    expect(firstId).not.toBe(secondId)
  })
})
