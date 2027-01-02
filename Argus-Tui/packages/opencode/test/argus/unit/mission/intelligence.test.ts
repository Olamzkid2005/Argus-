import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { ScriptedMissionIntelligence, ProductionMissionIntelligence, normalizeIntelligenceBrief } from "../../../../src/argus/mission/intelligence"
import { makeHarness, startMission, verifiedCycle, type Harness } from "./helpers"

let harness: Harness | undefined

beforeEach(() => {
  process.env.ARGUS_MODE = "1"
})

afterEach(() => {
  harness?.cleanup()
  harness = undefined
})

describe("BT-11 SPEC retrieval", () => {
  test("verified SPEC recall is made available during mission planning", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      specRecall: {
        available: true,
        packet: "SPEC: object-id scoping was previously confirmed on /records/{id}",
      },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.prompts[0]).toContain("SPEC: object-id scoping was previously confirmed")
    expect(intelligence.retrieved.length).toBeGreaterThanOrEqual(1)
    const final = harness.store.get(record.id)!
    expect(final.intelligence.specRecall).toBeDefined()
  })
})

describe("BT-12 SPEC update", () => {
  test("verified observations are submitted through the existing learning pathway with evidence", async () => {
    harness = makeHarness({
      executor: async (input) => ({
        ok: true,
        findings: [
          {
            id: "finding-7",
            title: "IDOR on /records",
            verified: true,
            evidenceRefs: ["finding:finding-7"],
          },
        ],
        evidenceRefs: ["finding:finding-7"],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    harness.intelligence.verifiedEvidence.add("finding:finding-7")
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.verifiedFindings.map((item) => item.id)).toContain("finding-7")
    expect(harness.intelligence.learnings.contributed).toBe(1)
    expect(final.intelligence.specLearning).toBeDefined()
  })

  test("ProductionMissionIntelligence submits only evidence-backed verified findings", async () => {
    const submitted: Array<{ engagementId: string; phrase: string; meaning: string }> = []
    const accumulated: string[] = []
    const adapter = new ProductionMissionIntelligence({
      specSubmitter: async (input) => {
        submitted.push(input)
        return true
      },
      incrementalAccumulator: async (engagementId) => {
        accumulated.push(engagementId)
        return { status: "completed" as const, available: true, authorized: true, created: 1, updated: 0 }
      },
      briefRunner: async () =>
        ({
          available: true,
          spec_recall: { available: true, packet: "spec packet" },
          incremental_intelligence: { available: true, authorized: true, recommendations: [{ intelligence_id: "ii-1" }] },
          graph: { available: true, hypotheses: [{ description: "id scoping hypothesis" }] },
          verification: { available: true, total: 1, verified: 1, unverified: 0, unverified_findings: [] },
          completion: { available: true, complete: false, status: "INCOMPLETE", gaps: ["goal open"] },
          evaluation: { detected: false, recommended_action: "none", reasons: [] },
          spec_learning: { available: true, accepted: 0 },
        }) as never,
    })
    const missionRecord = {
      id: "MSN-prod",
      engagementId: "ENG-abc123-1",
    } as never
    const result = await adapter.recordLearnings({
      mission: missionRecord,
      verifiedFindings: [
        { id: "f-verified", title: "Verified", evidenceRefs: ["finding:f-verified"] },
        { id: "f-unverified", title: "No evidence", evidenceRefs: [] },
      ],
      observations: [],
    })
    expect(result.contributed).toBe(1)
    expect(result.rejected.map((item) => item.id)).toEqual(["f-unverified"])
    expect(submitted).toHaveLength(1)
    expect(submitted[0].engagementId).toBe("ENG-abc123-1")
    expect(accumulated).toEqual(["ENG-abc123-1"])
    expect(result.incrementalContribution?.status).toBe("completed")
    expect(result.incrementalContribution?.created).toBe(1)
  })

  test("Incremental Intelligence contribution uses the governed accumulation hook and reports skips", async () => {
    const calls: string[] = []
    const adapter = new ProductionMissionIntelligence({
      specSubmitter: async () => true,
      incrementalAccumulator: async (engagementId) => {
        calls.push(engagementId)
        return {
          status: "skipped" as const,
          available: true,
          authorized: false,
          reason: "intelligence sharing is disabled for this engagement",
        }
      },
    })
    const missionRecord = { id: "MSN-ii", engagementId: "ENG-abc123-1" } as never
    const verified = await adapter.recordLearnings({
      mission: missionRecord,
      verifiedFindings: [{ id: "f-1", title: "Verified", evidenceRefs: ["finding:f-1"] }],
      observations: [],
    })
    expect(calls).toEqual(["ENG-abc123-1"])
    expect(verified.incrementalContribution?.status).toBe("skipped")
    expect(verified.incrementalContribution?.authorized).toBe(false)
    expect(verified.incrementalContribution?.reason).toContain("sharing is disabled")

    const unverified = await adapter.recordLearnings({
      mission: missionRecord,
      verifiedFindings: [{ id: "f-2", title: "Unproven", evidenceRefs: [] }],
      observations: [],
    })
    expect(calls).toEqual(["ENG-abc123-1"])
    expect(unverified.incrementalContribution?.status).toBe("skipped")
    expect(unverified.contributed).toBe(0)
    expect(unverified.rejected.map((item) => item.id)).toEqual(["f-2"])
  })
})

describe("BT-13 SPEC rejection", () => {
  test("an observation claimed verified without evidence is never promoted to verified knowledge", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        findings: [{ id: "f-inconsistent", title: "Unproven claim", verified: true, evidenceRefs: [] }],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.verifiedFindings).toHaveLength(0)
    expect(final.unverifiedObservations.some((item) => item.id === "f-inconsistent")).toBe(true)
    expect(final.events.some((event) => event.kind === "mission.verification_rejected")).toBe(true)
    expect(harness.intelligence.learnings.contributed).toBe(0)
  })
})

describe("BT-14 Incremental Intelligence retrieval", () => {
  test("authorized cross-engagement records influence mission planning", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      incrementalIntelligence: {
        available: true,
        authorized: true,
        recommendations: [{ intelligence_id: "ii-1", summary: "previously verified auth bypass pattern" }],
        avoid: [],
      },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.prompts[0]).toContain("previously verified auth bypass pattern")
    expect(harness.store.get(record.id)!.intelligence.incrementalIntelligence).toBeDefined()
  })
})

describe("BT-15 Incremental Intelligence governance", () => {
  test("verified mission findings are contributed through the existing governed pathway and reported", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      incrementalIntelligence: { available: true, authorized: true, recommendations: [] },
    })
    intelligence.nextIncrementalContribution = {
      status: "completed",
      available: true,
      authorized: true,
      created: 1,
      updated: 0,
    }
    intelligence.verifiedEvidence.add("finding:f-ok")
    harness = makeHarness({
      intelligence,
      executor: async () => ({
        ok: true,
        findings: [{ id: "f-ok", title: "Verified", verified: true, evidenceRefs: ["finding:f-ok"] }],
        evidenceRefs: ["finding:f-ok"],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(intelligence.incrementalAccumulationCalls).toEqual([final.engagementId])
    expect(final.intelligence.incrementalContribution?.status).toBe("completed")
    const built = harness.runtime.report(record.id)
    expect(built.report.incrementalContribution?.created).toBe(1)
    const { formatMissionReport } = await import("../../../../src/argus/mission/report")
    expect(formatMissionReport(built.report)).toContain("governed contribution")
  })

  test("unverified findings never trigger an Incremental Intelligence contribution", async () => {
    const intelligence = new ScriptedMissionIntelligence()
    harness = makeHarness({
      intelligence,
      executor: async () => ({
        ok: true,
        findings: [{ id: "f-claim", title: "Claimed", verified: true, evidenceRefs: [] }],
        observations: [{ id: "obs-1", summary: "unproven observation", verified: false }],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(intelligence.incrementalAccumulationCalls).toHaveLength(0)
    expect(final.intelligence.incrementalContribution?.status).toBe("skipped")
    expect(final.verifiedFindings).toHaveLength(0)
  })

  test("a verified finding is submitted to SPEC/Incremental Intelligence only once across cycles", async () => {
    const intelligence = new ScriptedMissionIntelligence()
    intelligence.verifiedEvidence.add("finding:f-once")
    let cycles = 0
    harness = makeHarness({
      intelligence,
      executor: async () => {
        cycles += 1
        return {
          ok: true,
          findings: [{ id: "f-once", title: "Verified once", verified: true, evidenceRefs: ["finding:f-once"] }],
          evidenceRefs: ["finding:f-once"],
        }
      },
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const afterFirst = harness.store.get(record.id)!
    const contributedFirst = intelligence.learnings.contributed
    await harness.runtime.tick(record.id)
    const afterSecond = harness.store.get(record.id)!
    expect(cycles).toBe(2)
    expect(contributedFirst).toBe(1)
    expect(intelligence.incrementalAccumulationCalls).toHaveLength(1)
    expect(afterFirst.knowledgeSubmitted).toContain("f-once")
    expect(afterSecond.knowledgeSubmitted).toContain("f-once")
  })

  test("an unauthorized incremental source is reported unavailable and contributes nothing", async () => {
    const brief = normalizeIntelligenceBrief({
      incremental_intelligence: { available: true, authorized: false, reason: "sharing policy denies cross-engagement use" },
    })
    expect(brief.sources.incremental_intelligence.status).toBe("unavailable")
    expect(brief.sources.incremental_intelligence.detail).toContain("sharing policy")
    const intelligence = new ScriptedMissionIntelligence({
      incrementalIntelligence: { available: true, authorized: false, reason: "sharing policy denies cross-engagement use" },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    // Nothing unverified is promoted to knowledge.
    expect(final.verifiedFindings).toHaveLength(0)
    expect(harness.intelligence.learnings.contributed).toBe(0)
  })
})

describe("BT-16 Asset graph retrieval", () => {
  test("asset and infrastructure relationships are queried and influence planning", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      assetGraph: {
        available: true,
        entities: [{ id: "svc-1", type: "service", name: "records-api", port: 8443 }],
        relationships: [{ from: "host-1", to: "svc-1", type: "exposes" }],
      },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.prompts[0]).toContain("records-api")
    expect(harness.prompts[0]).toContain("Asset/infrastructure graph")
  })
})

describe("BT-17 Investigation graph retrieval", () => {
  test("hypotheses and observations from the investigation graph drive prioritisation", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      investigationGraph: {
        hypotheses: [
          { description: "Check object id scoping on /records/{id}", status: "unverified" },
          { description: "Compare admin and user response bodies", status: "unverified" },
        ],
        objectives: [{ id: "graph-obj-1", description: "Map records endpoints" }],
      },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(harness.prompts[0]).toContain("Check object id scoping on /records/{id}")
    expect(final.objectives.some((item) => item.description.includes("Check object id scoping"))).toBe(true)
    expect(final.objectives.some((item) => item.createdBy === "intelligence")).toBe(true)
  })
})

describe("BT-18 Graph update", () => {
  test("a new verified observation creates a linked child objective through the mission graph reconciliation", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        graphUpdates: [
          { domain: "investigation" as const, ref: "hyp-2", summary: "id scoping untested on /records/{id}" },
        ],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    const root = final.objectives.find((item) => item.parentId === undefined)
    const child = final.objectives.find((item) => item.intelligenceRefs.includes("hyp-2"))
    expect(child).toBeDefined()
    expect(child!.parentId).toBe(root!.id)
    expect(child!.reason).toContain("graph observation")
    expect(final.events.some((event) => event.kind === "mission.objective_created")).toBe(true)
  })
})

describe("BT-19 Graph reconciliation idempotency", () => {
  test("the same graph discovery submitted twice does not duplicate objectives", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        graphUpdates: [
          { domain: "investigation" as const, ref: "hyp-9", summary: "same relationship" },
          { domain: "investigation" as const, ref: "hyp-9", summary: "same relationship" },
        ],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.objectives.filter((item) => item.intelligenceRefs.includes("hyp-9"))).toHaveLength(1)
  })
})

describe("BT-20 Dynamic skill discovery", () => {
  test("a skill not loaded initially is discovered later and made available to planning", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      skills: { selected: [{ id: "recon-baseline", name: "Recon baseline", reason: "initial" }], loaded: [], problems: [] },
    })
    let retrieval = 0
    intelligence.onRetrieve = () => {
      retrieval += 1
      if (retrieval > 1) {
        intelligence.state.skills = {
          selected: [{ id: "idor-testing", name: "IDOR testing", reason: "objective now targets object ids" }],
          loaded: [{ id: "idor-testing", name: "IDOR testing", chars: 1200 }],
          problems: [],
          guidance: "Test object ownership boundaries on /records/{id}.",
        }
      }
    }
    harness = makeHarness({
      intelligence,
      executor: async (input) => {
        if (input.cycle === 1) {
          return { ok: true, observations: [{ id: "obs", summary: "object id parameter discovered" }] }
        }
        return { ok: true }
      },
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.intelligence.skills?.selected.map((item) => item.id)).toContain("idor-testing")
    expect(harness.prompts[1]).toContain("idor-testing")
    expect(harness.prompts[1]).toContain("Test object ownership boundaries")
  })
})

describe("BT-21 Capability availability", () => {
  test("unavailable capabilities are never planned as executable", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      capabilities: {
        executable: ["read", "bash"],
        requiresApproval: ["exploit"],
        restricted: [],
        unavailable: ["nikto"],
        denied: ["sqlmap"],
      },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.prompts[0]).toContain("Unavailable (do not plan as executable): nikto")
    expect(harness.prompts[0]).toContain("Requires approval: exploit")
  })

  test("catalogue uses real runtime capability awareness", async () => {
    const { buildCapabilityCatalogue } = await import("../../../../src/argus/capabilities/catalog")
    const catalogue = buildCapabilityCatalogue({
      role: "authority-coordinator",
      rules: [{ permission: "nikto", action: "deny", pattern: "*" } as never],
      registeredTools: ["read", "nikto"],
    })
    expect(catalogue.summary.denied).toContain("nikto")
    const read = catalogue.tools.find((item) => item.tool === "read")
    expect(read).toBeDefined()
    expect(["executable", "requires_approval"]).toContain(read!.state)
  })
})

describe("BT-22 Intelligence feedback", () => {
  test("a verified discovery changes the context and priorities of a subsequent cycle", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      investigationGraph: { hypotheses: [{ description: "initial hypothesis", priority: 10 }] },
    })
    let cycle = 0
    harness = makeHarness({
      intelligence,
      executor: async () => {
        cycle += 1
        if (cycle === 1) {
          intelligence.verifiedEvidence.add("finding:f-new")
          intelligence.state.verification = {
            available: true,
            total: 1,
            verified: 1,
            unverified: 0,
            unverifiedFindings: [],
          }
          return {
            ok: true,
            findings: [
              { id: "f-new", title: "IDOR confirmed", verified: true, evidenceRefs: ["finding:f-new"] },
            ],
            evidenceRefs: ["finding:f-new"],
          }
        }
        return { ok: true }
      },
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.verifiedFindings.map((item) => item.id)).toContain("f-new")
    expect(harness.prompts[1]).toContain("Verified findings from earlier cycles")
    expect(harness.prompts[1]).toContain("f-new")
    expect(final.evidenceRefs).toContain("finding:f-new")
  })
})
