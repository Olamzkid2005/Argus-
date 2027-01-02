import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { findArgusTuiCommand } from "../../../../src/argus/tui-commands"
import { configureMissionHost, resetMissionHost } from "../../../../src/argus/mission/host"
import { canTransition, transitionMission, InvalidMissionTransitionError } from "../../../../src/argus/mission/state-machine"
import { MissionEligibilityError } from "../../../../src/argus/mission/runtime"
import { ScriptedMissionIntelligence } from "../../../../src/argus/mission/intelligence"
import {
  eligibleEligibility,
  freeflowMetadata,
  makeEligibleContext,
  makeHarness,
  startMission,
  verifiedCycle,
  type Harness,
} from "./helpers"

let harness: Harness
const previousMode = process.env.ARGUS_MODE

beforeEach(() => {
  process.env.ARGUS_MODE = "1"
})

afterEach(() => {
  if (previousMode === undefined) delete process.env.ARGUS_MODE
  else process.env.ARGUS_MODE = previousMode
  resetMissionHost()
  harness?.cleanup()
})

async function mission(args: string, context?: Parameters<NonNullable<ReturnType<typeof findArgusTuiCommand>>["handler"]>[1]) {
  return findArgusTuiCommand("mission")!.handler(args, context)
}

describe("BT-01 Free-flow mission start", () => {
  test("starts a mission from an eligible Free-flow session and executes a cycle", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true, executor: async (input) => verifiedCycle(harness.intelligence, input) })
    const output = await mission("start Investigate the local fixture and validate observations", makeEligibleContext("ses_free", freeflowMetadata()))
    expect(output).toContain("Mission MSN-")
    expect(output).toContain("status: RUNNING")
    const record = harness.store.latestForSession("ses_free")
    expect(record).toBeDefined()
    expect(record!.objective).toBe("Investigate the local fixture and validate observations")
    await harness.runtime.wait(record!.id)
    const final = harness.store.get(record!.id)!
    expect(final.cycles).toBeGreaterThanOrEqual(1)
    expect(final.status).toBe("COMPLETED")
  })

  test("rejects mission start when ARGUS_MODE is off", async () => {
    process.env.ARGUS_MODE = "0"
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const output = await mission("start test", makeEligibleContext("ses_free", freeflowMetadata()))
    expect(output).toContain("Mission rejected")
    expect(output).toContain("ARGUS_MODE=1")
    expect(harness.store.list()).toHaveLength(0)
  })
})

describe("BT-02 /assess isolation", () => {
  test("rejects /mission start in an /assess session and changes nothing", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const metadata = freeflowMetadata("ENG-assess-1", "https://assess.example.test", "assess")
    const output = await mission("start investigate this", makeEligibleContext("ses_assess", metadata))
    expect(output).toContain("Mission rejected (assess)")
    expect(output).toContain("/assess")
    expect(output).toContain("remains unchanged")
    expect(harness.store.list()).toHaveLength(0)
    expect(metadata["argus.engagement"].source).toBe("assess")
  })
})

describe("BT-03 ordinary OpenCode isolation", () => {
  test("rejects /mission start in an unbound ordinary conversation", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const output = await mission("start investigate this", makeEligibleContext("ses_plain", {}))
    expect(output).toContain("Mission rejected (ordinary)")
    expect(output).toContain("does not convert an ordinary OpenCode conversation")
    expect(harness.store.list()).toHaveLength(0)
  })

  test("opens a free-flow engagement from the first prompt when the objective names a target", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const metadata: Record<string, unknown> = {}
    const context = {
      sessionID: "ses_plain",
      readSession: async () => ({ id: "ses_plain", metadata }),
      ensureEngagement: async (target: string) => {
        const engagementId = "ENG-abc123-1"
        metadata["argus.engagement"] = {
          engagementId,
          target,
          boundAt: 1_700_000_000_000,
          source: "freeform",
        }
        return { engagementId, target }
      },
    }
    const output = await mission(
      "start Find all flags at https://50078e79f6f97aef36dd.ctfbox.net/",
      context,
    )
    expect(output).toContain("Mission MSN-")
    expect(output).toContain("status: RUNNING")
    const record = harness.store.latestForSession("ses_plain")
    expect(record).toBeDefined()
    expect(record!.target).toBe("https://50078e79f6f97aef36dd.ctfbox.net/")
    await harness.runtime.wait(record!.id)
  })

  test("rejects when session metadata cannot be read (fail closed)", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const output = await mission("start investigate this", { sessionID: "ses_plain" })
    expect(output).toContain("Mission rejected")
    expect(harness.store.list()).toHaveLength(0)
  })
})

describe("BT-04 duplicate start", () => {
  test("rejects a second start for the same session without creating a second loop", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    await startMission(harness, { autoRun: false })
    const context = makeEligibleContext("ses_freeflow", freeflowMetadata())
    const output = await mission("start another mission", context)
    expect(output).toContain("Mission rejected")
    expect(output).toContain("active mission")
    expect(harness.store.list()).toHaveLength(1)
  })

  test("MissionRuntime.start throws MissionEligibilityError for an ineligible eligibility", async () => {
    harness = makeHarness()
    await expect(
      harness.runtime.start({
        sessionId: "ses_x",
        objective: "x",
        eligibility: { eligible: false, kind: "assess", reason: "assess session" },
      }),
    ).rejects.toBeInstanceOf(MissionEligibilityError)
    expect(harness.store.list()).toHaveLength(0)
  })
})

describe("BT-05 invalid transitions", () => {
  test("terminal states cannot return to RUNNING", () => {
    for (const terminal of ["COMPLETED", "TIMED_OUT", "STOPPED", "FAILED"] as const) {
      expect(canTransition(terminal, "RUNNING")).toBe(false)
      const record = { status: terminal, statusReason: undefined } as { status: typeof terminal; statusReason?: string }
      expect(() => transitionMission(record, "RUNNING")).toThrow(InvalidMissionTransitionError)
    }
  })

  test("valid transitions are applied and invalid ones rejected", () => {
    expect(canTransition("CREATED", "INITIALIZING")).toBe(true)
    expect(canTransition("INITIALIZING", "RUNNING")).toBe(true)
    expect(canTransition("RUNNING", "PAUSED")).toBe(true)
    expect(canTransition("PAUSED", "RUNNING")).toBe(true)
    expect(canTransition("RUNNING", "COMPLETED")).toBe(true)
    expect(canTransition("CREATED", "COMPLETED")).toBe(false)
    expect(canTransition("PAUSED", "COMPLETED")).toBe(false)
    const record = { status: "CREATED" as const, statusReason: undefined as string | undefined }
    expect(transitionMission(record, "INITIALIZING", "init")).toBe("INITIALIZING")
    expect(record.statusReason).toBe("init")
    expect(() => transitionMission(record, "PAUSED")).toThrow(InvalidMissionTransitionError)
  })
})

describe("mission command surface", () => {
  test("/mission shows help with all documented subcommands", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const output = await mission("", makeEligibleContext("ses_none", freeflowMetadata()))
    for (const sub of ["start", "status", "pause", "resume", "stop", "steer", "report"]) {
      expect(output).toContain(`/mission ${sub}`)
    }
  })

  test("unknown subcommand returns usage, not an implicit start", async () => {
    harness = makeHarness()
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const output = await mission("frobnicate", makeEligibleContext("ses_free", freeflowMetadata()))
    expect(output).toContain("Unknown /mission subcommand")
    expect(harness.store.list()).toHaveLength(0)
  })
})

describe("intelligence adapter default behaviour", () => {
  test("Scripted adapter reports sources truthfully", async () => {
    const adapter = new ScriptedMissionIntelligence({ specRecall: { available: true, packet: "spec" } })
    const missionRecord = {
      id: "MSN-1",
      sessionId: "ses",
      engagementId: "ENG-1",
      target: "https://x.test",
      objective: "o",
      status: "RUNNING" as const,
      cycles: 0,
      completedCycles: 0,
      createdAt: 1,
      startedAt: 1,
      updatedAt: 1,
      lastProgressAt: 1,
      lastHeartbeatAt: 1,
      lastCheckpointAt: 1,
      objectives: [],
      steering: [],
      outOfScope: [],
      intelligence: { sources: {} },
      evidenceRefs: [],
      verifiedFindings: [],
      unverifiedObservations: [],
      events: [],
      attempts: {},
      toolActivity: [],
      strategyHistory: [],
      blockers: [],
      pauseIntervals: [],
      failedStrategies: [],
      stagnationCount: 0,
      replanDirectives: [],
      metrics: { toolCalls: 0, modelTokensEstimate: 0, agentAssignments: 0 },
    }
    const state = await adapter.retrieve({ mission: missionRecord, objective: "o" })
    expect(state.sources.spec.status).toBe("connected")
    expect(state.sources.incremental_intelligence.status).toBe("unavailable")
  })
})
