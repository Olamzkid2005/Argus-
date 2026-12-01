/**
 * Rule and LLM replan budgets are independent, and an LLM allowance may never
 * authorize rule-scoped work.
 *
 * Attack-chain exploitation is rule-budget work. When the approved rule
 * allowance is spent, a remaining LLM allowance buys LLM suggestions only: no
 * chain phase may be inserted and neither counter may be moved by rule content.
 */

import { describe, expect, test } from "bun:test"
import { chainPlan, finding, makeContext, newPlanner } from "./fixtures/replan-context"

const { Capability } = await import("../../../../src/argus/planner/capabilities")

describe("WorkflowPlanner replan() rule budget enforcement", () => {
  test("an exhausted rule budget does not authorize attack-chain phases", async () => {
    const context = makeContext({
      // Rule budget spent, LLM allowance intact: the combination that used to
      // let the chain block insert rule-scoped work for free.
      replanCount: 1,
      maxReplans: 1,
      llmReplanCount: 0,
      llmMaxReplans: 2,
      findings: [finding("graphql", "f-graphql")] as never,
      chainPlans: [chainPlan("chain_7", ["POST_EXPLOITATION"])] as never,
      llmSuggestedCapabilities: ["jwt_analysis"],
    })

    const phases = await newPlanner().replan(context)

    expect(phases).not.toBeNull()
    // Only the eligible LLM suggestion runs...
    expect(phases!.map((phase) => phase.name)).toEqual(["replan-jwt_analysis"])
    expect(phases!.some((phase) => phase.workflowName === "chain_exploitation")).toBe(false)
    // ...the rule capability the finding would normally raise is not inserted...
    expect(phases!.some((phase) => phase.requiredCapabilities.includes(Capability.GRAPHQL_ASSESSMENT))).toBe(false)
    // ...and neither counter is moved by rule/chain content.
    expect(context.replanCount).toBe(1)
    expect(context.llmReplanCount).toBe(1)
    expect((phases![0]!.config.replan as { source?: string }).source).toBe("replan-llm")
  })

  test("an exhausted rule budget with no LLM content inserts nothing", async () => {
    const context = makeContext({
      replanCount: 1,
      maxReplans: 1,
      llmReplanCount: 0,
      llmMaxReplans: 2,
      chainPlans: [chainPlan("chain_7", ["POST_EXPLOITATION"])] as never,
    })

    const phases = await newPlanner().replan(context)

    expect(phases).toBeNull()
    expect(context.replanCount).toBe(1)
    expect(context.llmReplanCount ?? 0).toBe(0)
  })

  test("both budgets exhausted refuse every source including chains", async () => {
    const context = makeContext({
      replanCount: 1,
      maxReplans: 1,
      llmReplanCount: 1,
      llmMaxReplans: 1,
      findings: [finding("graphql", "f-graphql")] as never,
      chainPlans: [chainPlan("chain_7", ["POST_EXPLOITATION"])] as never,
      llmSuggestedCapabilities: ["jwt_analysis"],
    })

    expect(await newPlanner().replan(context)).toBeNull()
    expect(context.replanCount).toBe(1)
    expect(context.llmReplanCount).toBe(1)
  })

  test("an available rule budget still produces chain phases", async () => {
    // The guard must bound chain work, not forbid it.
    const context = makeContext({
      replanCount: 0,
      maxReplans: 1,
      chainPlans: [chainPlan("chain_7", ["POST_EXPLOITATION"])] as never,
    })

    const phases = await newPlanner().replan(context)

    expect(phases!.map((phase) => phase.workflowName)).toEqual(["chain_exploitation"])
    expect(context.replanCount).toBe(1)
  })
})
