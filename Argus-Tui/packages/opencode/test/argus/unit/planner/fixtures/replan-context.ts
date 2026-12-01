/**
 * Shared context builders for the replan budget tests.
 *
 * Kept in one place so the rule-budget and cycle-accounting suites describe the
 * same target, findings and chain shape, and a change to the shapes cannot make
 * one suite drift from the other.
 */

import type { PlannerContext } from "../../../../../src/argus/planner/types"
import type { Capability as CapabilityType } from "../../../../../src/argus/planner/capabilities"

const { WorkflowPlanner } = await import("../../../../../src/argus/planner/planner")

/** No LLM configured: the deterministic path runs, LLM counters stay put. */
const unavailableLLM = {
  suggestPhases: async () => ({ targetAnalysis: "", suggestedPhases: [] }),
  suggestReplan: async () => null,
  getModelId: () => "unavailable",
}

export const plannerDeps = { llm: unavailableLLM }
export const AT = "2026-01-01T00:00:00.000Z"

export function makeContext(overrides?: Partial<PlannerContext>): PlannerContext {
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

export function finding(subtype: string, id: string) {
  return {
    id,
    title: `${subtype} signal`,
    severity: "MEDIUM",
    confidence: "MEDIUM",
    status: "PENDING",
    description: `${subtype} observed`,
    subtype,
    negative: false,
    tool: "web_scanner",
    phase: "recon",
    created_at: AT,
    updated_at: AT,
  }
}

export function chainPlan(chainId: string, suggestedCapabilities: string[]) {
  return {
    chain_id: chainId,
    name: `chain ${chainId}`,
    severity: "HIGH",
    risk_score: 8,
    prerequisite_finding_types: ["idor"],
    suggested_capabilities: suggestedCapabilities,
    description: `chain ${chainId} exploitation step`,
  }
}

export function newPlanner(): InstanceType<typeof WorkflowPlanner> {
  return new WorkflowPlanner({} as never, {} as never, plannerDeps)
}

export function cycleIdsOf(phases: Array<{ config: Record<string, unknown> }>): Set<string> {
  return new Set(
    phases.map((phase) => (phase.config.replan as { cycleId?: string } | undefined)?.cycleId ?? ""),
  )
}
