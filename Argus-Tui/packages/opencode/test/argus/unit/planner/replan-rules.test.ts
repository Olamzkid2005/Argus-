import { describe, expect, test } from "bun:test"
import { determineNewCapabilities, synthesizeHypotheses, capabilitiesFromHypotheses } from "@argus/planner/replan-rules"
import { Capability } from "@argus/planner/capabilities"
import type { PlannerContext, NormalizedFinding, Hypothesis } from "@argus/planner/types"

function makeContext(overrides?: Partial<PlannerContext>): PlannerContext {
  return {
    target: "https://example.com",
    targetType: "web_app",
    authState: "none",
    findings: [],
    executedCapabilities: new Set<Capability>(),
    insertedPhases: new Set<string>(),
    replanCount: 0,
    ...overrides,
  }
}

function makeFinding(subtype?: string): NormalizedFinding {
  return {
    id: "f-1",
    title: "Test Finding",
    severity: 2 as any,
    confidence: 1 as any,
    status: "PENDING",
    description: "a finding",
    tool: "scanner",
    phase: "recon",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    subtype,
  }
}

describe("determineNewCapabilities", () => {
  test("returns empty set when no findings have subtypes", () => {
    const ctx = makeContext({ findings: [makeFinding(undefined), makeFinding(undefined)] })
    const result = determineNewCapabilities(ctx)
    expect(result.size).toBe(0)
  })

  test("returns empty set when all detected subtypes are already in executedCapabilities", () => {
    const ctx = makeContext({
      findings: [makeFinding("graphql")],
      executedCapabilities: new Set([Capability.GRAPHQL_ASSESSMENT]),
    })
    const result = determineNewCapabilities(ctx)
    expect(result.size).toBe(0)
  })

  test("adds GRAPHQL_ASSESSMENT for graphql subtype", () => {
    const ctx = makeContext({ findings: [makeFinding("graphql")] })
    const result = determineNewCapabilities(ctx)
    expect(result.has(Capability.GRAPHQL_ASSESSMENT)).toBe(true)
    expect(result.size).toBe(1)
  })

  test("adds VULNERABILITY_SCANNING for expressjs subtype (no dedicated Express CVE scanner)", () => {
    const ctx = makeContext({ findings: [makeFinding("expressjs")] })
    const result = determineNewCapabilities(ctx)
    expect(result.has(Capability.VULNERABILITY_SCANNING)).toBe(true)
    expect(result.size).toBe(1)
  })

  test("adds API_DOCS_ANALYSIS for swagger and openapi subtypes", () => {
    const ctx = makeContext({ findings: [makeFinding("swagger"), makeFinding("openapi")] })
    const result = determineNewCapabilities(ctx)

    expect(result.has(Capability.API_DOCS_ANALYSIS)).toBe(true)
  })

  test("adds JWT_ANALYSIS for jwt subtype", () => {
    const ctx = makeContext({ findings: [makeFinding("jwt")] })
    const result = determineNewCapabilities(ctx)
    expect(result.has(Capability.JWT_ANALYSIS)).toBe(true)
    expect(result.size).toBe(1)
  })

  test("adds SSRF_CHECK for ssrf_parameters subtype", () => {
    const ctx = makeContext({ findings: [makeFinding("ssrf_parameters")] })
    const result = determineNewCapabilities(ctx)
    expect(result.has(Capability.SSRF_CHECK)).toBe(true)
    expect(result.size).toBe(1)
  })

  test("adds SQLI_DETECTION for sqli_reflective and sqli_blind subtypes", () => {
    const ctx = makeContext({
      findings: [makeFinding("sqli_reflective"), makeFinding("sqli_blind")],
    })
    const result = determineNewCapabilities(ctx)
    expect(result.has(Capability.SQLI_DETECTION)).toBe(true)
  })

  test("deduplicates when multiple findings map to same capability", () => {
    const ctx = makeContext({
      findings: [makeFinding("sqli_reflective"), makeFinding("sqli_blind")],
    })
    const result = determineNewCapabilities(ctx)
    expect(result.size).toBe(1)
  })

  test("handles empty findings array", () => {
    const ctx = makeContext({ findings: [] })
    const result = determineNewCapabilities(ctx)
    expect(result.size).toBe(0)
  })

  test("handles null/undefined subtype", () => {
    const ctx = makeContext({
      findings: [makeFinding(undefined), makeFinding(null as any)],
    })
    const result = determineNewCapabilities(ctx)
    expect(result.size).toBe(0)
  })
})

describe("synthesizeHypotheses", () => {
  function actionable(overrides?: Partial<NormalizedFinding>): NormalizedFinding {
    return { ...makeFinding("graphql"), severity: 3 as any, url: "https://example.com/graphql", ...overrides }
  }
  test("synthesizes an UNVERIFIED hypothesis naming the follow-up capability", () => {
    const hyps = synthesizeHypotheses([actionable()], new Set())
    expect(hyps).toHaveLength(1)
    expect(hyps[0].status).toBe("UNVERIFIED")
    expect(hyps[0].confidence).toBeGreaterThanOrEqual(0.6)
    expect(hyps[0].suggestedCapability).toBe(Capability.GRAPHQL_ASSESSMENT)
  })
  test("synthesizes Juice-observed scanner subtypes to their verifiers", () => {
    const mk = (subtype: string) => ({ ...actionable(), subtype, url: `https://example.com/${subtype}` })
    const hyps = synthesizeHypotheses([
      mk("mass_assignment"), mk("graphql_depth_limit_missing"),
      mk("exposed_sensitive_file"), mk("exposed_debug_endpoint"),
    ], new Set())
    const byCap = new Map(hyps.map((h) => [h.suggestedCapability, h]))
    expect(byCap.get(Capability.API_PROBING)).toBeTruthy()
    expect(byCap.get(Capability.GRAPHQL_ASSESSMENT)).toBeTruthy()
    expect(byCap.get(Capability.CONTENT_DISCOVERY)).toBeTruthy()
    expect(byCap.get(Capability.SECURITY_ANALYSIS)).toBeTruthy()
  })
  test("skips findings whose follow-up capability already executed", () => {
    const hyps = synthesizeHypotheses([actionable()], new Set([Capability.GRAPHQL_ASSESSMENT]))
    expect(hyps).toHaveLength(0)
  })
  test("skips informational and negative findings", () => {
    const info = { ...actionable(), subtype: "technology_detection" }
    const neg = { ...actionable(), negative: true } as NormalizedFinding
    expect(synthesizeHypotheses([info, neg], new Set())).toHaveLength(0)
  })
  test("dedupes per subtype+endpoint and bounds the set", () => {
    const dupes = Array.from({ length: 40 }, (_, i) =>
      actionable({ id: `f-${i}`, url: i % 2 === 0 ? "https://example.com/a" : "https://example.com/b" }))
    const hyps = synthesizeHypotheses(dupes, new Set())
    expect(hyps.length).toBeLessThanOrEqual(25)
    // two distinct endpoints → two hypotheses, not forty
    expect(hyps).toHaveLength(2)
  })
})

describe("capabilitiesFromHypotheses", () => {
  function hyp(overrides?: Partial<Hypothesis>): Hypothesis {
    return { id: "hyp-1", description: "possible sql injection", confidence: 0.7, status: "UNVERIFIED", ...overrides }
  }
  test("honors an explicit suggestedCapability without keyword matching", () => {
    const caps = capabilitiesFromHypotheses([hyp({ description: "something odd", suggestedCapability: Capability.JWT_ANALYSIS })])
    expect(caps.has(Capability.JWT_ANALYSIS)).toBe(true)
  })
  test("ignores below-threshold and non-UNVERIFIED hypotheses", () => {
    const low = hyp({ confidence: 0.5 })
    const done = hyp({ status: "CONFIRMED" })
    expect(capabilitiesFromHypotheses([low, done]).size).toBe(0)
  })
  test("synthesized hypotheses feed the decision loop", () => {
    const finding = { ...makeFinding("jwt"), severity: 3 as any, url: "https://example.com/api" }
    const hyps = synthesizeHypotheses([finding], new Set())
    expect(hyps).toHaveLength(1)
    const caps = capabilitiesFromHypotheses(hyps)
    expect(caps.has(Capability.JWT_ANALYSIS)).toBe(true)
  })
})
