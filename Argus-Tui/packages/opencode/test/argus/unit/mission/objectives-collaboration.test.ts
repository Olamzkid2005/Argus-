import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { ScriptedMissionIntelligence } from "../../../../src/argus/mission/intelligence"
import { ObjectiveError, allRequiredObjectivesComplete } from "../../../../src/argus/mission/objectives"
import { makeHarness, startMission, verifiedCycle, type Harness } from "./helpers"

let harness: Harness | undefined

beforeEach(() => {
  process.env.ARGUS_MODE = "1"
})

afterEach(() => {
  harness?.cleanup()
  harness = undefined
})

describe("BT-23 Objective creation", () => {
  test("initial objectives are created and persisted with stable ids and parent links", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      verification: {
        available: true,
        total: 2,
        verified: 0,
        unverified: 2,
        unverifiedFindings: [
          { id: "f-1", title: "Reflected input", reason: "no persisted proof" },
          { id: "f-2", title: "Object id scoping", reason: "no persisted proof" },
        ],
      },
    })
    harness = makeHarness({ intelligence })
    const record = await startMission(harness, { autoRun: false })
    const first = harness.store.get(record.id)!
    expect(first.objectives.length).toBeGreaterThanOrEqual(3)
    const ids = first.objectives.map((item) => item.id)
    expect(new Set(ids).size).toBe(ids.length)
    const root = first.objectives.find((item) => item.parentId === undefined)
    expect(root?.createdBy).toBe("user")
    const children = first.objectives.filter((item) => item.parentId === root!.id)
    expect(children.length).toBeGreaterThanOrEqual(2)
    for (const child of children) {
      expect(child.status).toBe("PENDING")
      expect(child.reason).toBeTruthy()
      expect(child.scope).toBe("in_scope")
    }
    // Stable across reload from disk.
    const reloaded = harness.store.get(record.id)!
    expect(reloaded.objectives.map((item) => item.id)).toEqual(ids)
  })

  test("objective completion without verification or evidence is rejected", async () => {
    harness = makeHarness()
    const record = await startMission(harness, { autoRun: false })
    const stored = harness.store.get(record.id)!
    const { applyObjectiveVerification } = await import("../../../../src/argus/mission/objectives")
    const objective = stored.objectives[0]
    applyObjectiveVerification(stored, objective.id, { verified: true, evidenceRefs: [] }, harness.clock.now())
    expect(objective.status).not.toBe("COMPLETED")
    const { setObjectiveStatus } = await import("../../../../src/argus/mission/objectives")
    expect(() => setObjectiveStatus(objective, "COMPLETED", harness!.clock.now())).toThrow(ObjectiveError)
  })
})

describe("BT-24 Dynamic child objective", () => {
  test("an in-scope discovery creates a child objective linked to its parent with a reason", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        graphUpdates: [
          { domain: "asset" as const, ref: "asset-42", summary: "records-api exposes /v2/records" },
        ],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    const root = final.objectives.find((item) => item.parentId === undefined)!
    const child = final.objectives.find((item) => item.intelligenceRefs.includes("asset-42"))!
    expect(child.parentId).toBe(root.id)
    expect(child.createdBy).toBe("discovery")
    expect(child.reason).toBeTruthy()
    expect(child.status).toBe("PENDING")
  })
})

describe("BT-25 Scope expansion rejection", () => {
  test("an out-of-scope discovery is recorded but not investigated", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        observations: [
          { id: "oos-1", summary: "third-party domain external.example.com linked", scope: "out_of_scope" as const },
        ],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    const before = harness.store.get(record.id)!.objectives.length
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.objectives.length).toBe(before)
    expect(final.outOfScope.map((item) => item.ref)).toContain("oos-1")
    expect(final.objectives.some((item) => item.description.includes("external.example.com"))).toBe(false)
    await harness.runtime.tick(record.id)
    expect(harness.prompts[1]).toContain("do not investigate without authorization")
  })
})

describe("BT-26 Objective reopening", () => {
  test("contradictory evidence reopens a previously completed objective", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      verification: {
        available: true,
        total: 1,
        verified: 0,
        unverified: 1,
        unverifiedFindings: [{ id: "f-1", title: "Suspected IDOR", reason: "not yet reproduced" }],
      },
    })
    harness = makeHarness({ intelligence })
    let tick = 0
    harness.runtime.setExecutor(async (input) => {
      tick += 1
      if (tick === 1) {
        intelligence.verifiedEvidence.add("finding:f-1")
        intelligence.state.verification = {
          available: true,
          total: 1,
          verified: 1,
          unverified: 0,
          unverifiedFindings: [],
        }
        return { ok: true }
      }
      // Contradictory new evidence: the finding is no longer verified.
      intelligence.verifiedEvidence.delete("finding:f-1")
      intelligence.state.verification = {
        available: true,
        total: 1,
        verified: 0,
        unverified: 1,
        unverifiedFindings: [{ id: "f-1", title: "Suspected IDOR", reason: "reproduction now fails" }],
      }
      return { ok: true }
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    let final = harness.store.get(record.id)!
    const objective = final.objectives.find((item) => item.intelligenceRefs.includes("f-1") || item.description.includes("f-1"))
    expect(objective).toBeDefined()
    expect(objective!.status).toBe("COMPLETED")
    await harness.runtime.tick(record.id)
    final = harness.store.get(record.id)!
    const reopened = final.objectives.find((item) => item.id === objective!.id)!
    expect(reopened.status).not.toBe("COMPLETED")
    expect(final.events.some((event) => event.kind === "objective.reopened")).toBe(true)
  })
})

describe("BT-27 Agent delegation", () => {
  test("delegated tasks retain parent ownership and results return to the mission", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        strategy: "delegate specialist",
        delegated: [
          { taskId: "task-1", agent: "recon-specialist", status: "assigned" },
          { taskId: "task-2", agent: "web-specialist", status: "completed" },
        ],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.metrics.agentAssignments).toBe(2)
    const owner = final.objectives.find((item) => item.taskIds.includes("task-1"))
    expect(owner).toBeDefined()
    expect(final.events.filter((event) => event.kind === "mission.delegated")).toHaveLength(2)
    // Agent completion alone never completes the objective.
    expect(final.objectives.some((item) => item.status === "COMPLETED")).toBe(false)
    expect(allRequiredObjectivesComplete(final)).toBe(false)
  })
})

describe("BT-28 Invalid delegated result", () => {
  test("an unsupported subagent result is not treated as a verified finding", async () => {
    harness = makeHarness({
      executor: async () => ({
        ok: true,
        delegated: [{ taskId: "task-9", agent: "web-specialist", status: "completed" }],
        observations: [
          { id: "subagent-claim-1", summary: "subagent claims SQL injection is confirmed", verified: true },
        ],
      }),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.verifiedFindings).toHaveLength(0)
    expect(final.unverifiedObservations.some((item) => item.id === "subagent-claim-1")).toBe(true)
    expect(final.objectives.every((item) => item.status !== "COMPLETED")).toBe(true)
    expect(final.status).toBe("RUNNING")
  })
})

describe("completion verification gate", () => {
  test("a mission with verified evidence completes only when the evidence verifies", async () => {
    harness = makeHarness({
      executor: async (input) => verifiedCycle(harness!.intelligence, input),
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("COMPLETED")
    expect(final.completionRationale).toContain("independently verified")
  })
})
