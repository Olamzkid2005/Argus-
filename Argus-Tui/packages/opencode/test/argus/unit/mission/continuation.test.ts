import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { makeHarness, startMission, verifiedCycle, type Harness } from "./helpers"
import type { MissionCycleResult } from "../../../../src/argus/mission/types"

let harness: Harness | undefined

beforeEach(() => {
  process.env.ARGUS_MODE = "1"
})

afterEach(() => {
  harness?.cleanup()
  harness = undefined
})

describe("BT-06 cross-turn continuation", () => {
  test("schedules a second cycle after the first assistant turn completes, with no user message", async () => {
    let calls = 0
    harness = makeHarness({
      executor: async (input) => {
        calls += 1
        if (input.cycle === 1) {
          return {
            ok: true,
            text: "first turn completed; found an observation",
            observations: [{ id: "obs-1", summary: "fixture exposes /api/records", verified: false }],
          }
        }
        return verifiedCycle(harness!.intelligence, input)
      },
    })
    // Start via the runtime's own supervisor (autoRun), not by calling tick.
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.cycles).toBeGreaterThanOrEqual(2)
    expect(final.completedCycles).toBeGreaterThanOrEqual(2)
    expect(final.status).toBe("COMPLETED")
    // The second cycle ran after the first turn returned; prompts were built by the runtime.
    const types = final.events.map((event) => event.kind)
    expect(types).toContain("mission.cycle_started")
    expect(final.events.filter((event) => event.kind === "mission.cycle_started").length).toBeGreaterThanOrEqual(2)
    expect(calls).toBe(final.completedCycles)
  })
})

describe("BT-07 multiple cycles", () => {
  test("executes at least four scripted cycles with advancing state", async () => {
    harness = makeHarness({
      executor: async (input) => {
        if (input.cycle < 4) {
          return {
            ok: true,
            text: `cycle ${input.cycle}`,
            observations: [{ id: `obs-${input.cycle}`, summary: `observation from cycle ${input.cycle}` }],
            strategy: `strategy-${input.cycle % 2 === 0 ? "a" : "b"}`,
          }
        }
        return verifiedCycle(harness!.intelligence, input)
      },
    })
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.cycles).toBe(4)
    expect(final.completedCycles).toBe(4)
    expect(final.unverifiedObservations.map((item) => item.id)).toEqual(["obs-1", "obs-2", "obs-3"])
    expect(final.strategyHistory.length).toBeGreaterThanOrEqual(2)
    expect(final.report).toBeDefined()
  })
})

describe("BT-08 updated context", () => {
  test("new observation from cycle one is available to cycle two planning", async () => {
    harness = makeHarness({
      executor: async (input) => {
        if (input.cycle === 1) {
          return {
            ok: true,
            observations: [{ id: "obs-1", summary: "discovered /api/records returns object ids" }],
          }
        }
        return { ok: true, observations: [{ id: "obs-2", summary: `received ${input.cycle}` }] }
      },
    })
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    await harness.runtime.tick(record.id)
    expect(harness.prompts.length).toBeGreaterThanOrEqual(2)
    expect(harness.prompts[0]).not.toContain("discovered /api/records returns object ids")
    expect(harness.prompts[1]).toContain("discovered /api/records returns object ids")
    expect(harness.executorCalls[1].cycle).toBe(2)
  })
})

describe("BT-09 no repeated identical work", () => {
  test("a repeatedly failing action becomes exhausted and triggers replan/blocker instead of infinite repeat", async () => {
    harness = makeHarness({
      config: { maxRetries: 2, stagnationThreshold: 2, maxCycles: 12 },
      executor: async () => ({
        ok: true,
        toolCalls: [{ tool: "nikto", signature: "nikto -h https://lab.example.test --json", ok: false }],
      }),
    })
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    const attempt = final.attempts["nikto -h https://lab.example.test --json"]
    expect(attempt).toBeDefined()
    expect(attempt.exhausted).toBe(true)
    expect(attempt.count).toBeGreaterThan(2)
    expect(final.replanDirectives.some((item) => item.includes("exhausted"))).toBe(true)
    const promptAfterExhaustion = harness.prompts.find((prompt) => prompt.includes("exhausted"))
    expect(promptAfterExhaustion).toBeDefined()
    expect(final.status).toBe("BLOCKED")
    expect(final.blockers.length).toBeGreaterThan(0)
  })
})

describe("BT-10 concurrent turn completion", () => {
  test("only one supervisor loop is scheduled and cycles advance once per completion", async () => {
    let release: (() => void) | undefined
    let calls = 0
    harness = makeHarness({
      executor: async (input) => {
        calls += 1
        if (input.cycle === 1) {
          await new Promise<void>((resolve) => {
            release = resolve
          })
          return { ok: true, observations: [{ id: "obs-a", summary: "first cycle done" }] }
        }
        return verifiedCycle(harness!.intelligence, input)
      },
    })
    const record = await startMission(harness, { autoRun: true })
    // Wait until the first cycle is actually in flight.
    for (let i = 0; i < 50 && !release; i++) await Promise.resolve()
    // Simulate multiple concurrent completion/trigger events.
    harness.runtime.startLoop(record.id)
    harness.runtime.startLoop(record.id)
    harness.runtime.startLoop(record.id)
    release?.()
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    const startedEvents = final.events.filter((event) => event.kind === "mission.cycle_started")
    expect(startedEvents.map((event) => event.cycle)).toEqual(
      Array.from({ length: final.cycles }, (_, index) => index + 1),
    )
    expect(final.cycles).toBe(2)
    expect(calls).toBe(2)
  })
})
