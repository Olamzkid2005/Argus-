import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import {
  configureMissionHost,
  missionCycleExecutorFromPrompt,
  resetMissionHost,
  setMissionNotify,
} from "../../../../src/argus/mission/host"
import { findArgusTuiCommand } from "../../../../src/argus/tui-commands"
import { ProductionMissionIntelligence, ScriptedMissionIntelligence } from "../../../../src/argus/mission/intelligence"
import type { MissionIntelligenceAdapter } from "../../../../src/argus/mission/intelligence"
import type { MissionRecord } from "../../../../src/argus/mission/types"
import { freeflowMetadata, makeEligibleContext, makeHarness, startMission, type Harness } from "./helpers"

const harnesses: Harness[] = []
const previousMode = process.env.ARGUS_MODE

function track(harness: Harness): Harness {
  harnesses.push(harness)
  return harness
}

beforeEach(() => {
  process.env.ARGUS_MODE = "1"
})

afterEach(() => {
  if (previousMode === undefined) delete process.env.ARGUS_MODE
  else process.env.ARGUS_MODE = previousMode
  resetMissionHost()
  for (const harness of harnesses) harness.cleanup()
  harnesses.length = 0
})

function adapterWithAuthorization(
  hook: (missionId: string) => void | Promise<void>,
): ScriptedMissionIntelligence {
  class HookedIntelligence extends ScriptedMissionIntelligence {
    override async checkAuthorization(input: Parameters<MissionIntelligenceAdapter["checkAuthorization"]>[0]) {
      await hook(input.id)
      return super.checkAuthorization(input)
    }
  }
  return new HookedIntelligence()
}

describe("review hardening: control races during async authorization", () => {
  test("pause during the authorization await is not clobbered and no cycle runs", async () => {
    let runtimeRef: Harness["runtime"] | undefined
    let missionId = ""
    let armed = false
    const intelligence = adapterWithAuthorization(async () => {
      if (armed) runtimeRef!.pause(missionId)
    })
    const harness = track(makeHarness({ intelligence, executor: async () => ({ ok: true }) }))
    runtimeRef = harness.runtime
    const record = await startMission(harness, { autoRun: false })
    missionId = record.id
    armed = true
    await harness.runtime.tick(record.id)
    const after = harness.store.get(record.id)!
    expect(after.status).toBe("PAUSED")
    expect(after.pauseIntervals).toHaveLength(1)
    expect(after.cycles).toBe(0)
    expect(harness.executorCalls).toHaveLength(0)
    expect(after.inFlight).toBeUndefined()
  })

  test("stop during the authorization await is not clobbered and no cycle runs", async () => {
    let runtimeRef: Harness["runtime"] | undefined
    let missionId = ""
    let armed = false
    const intelligence = adapterWithAuthorization(async () => {
      if (armed) runtimeRef!.stop(missionId)
    })
    const harness = track(makeHarness({ intelligence, executor: async () => ({ ok: true }) }))
    runtimeRef = harness.runtime
    const record = await startMission(harness, { autoRun: false })
    missionId = record.id
    armed = true
    await harness.runtime.tick(record.id)
    const after = harness.store.get(record.id)!
    expect(after.status).toBe("STOPPED")
    expect(after.report).toBeDefined()
    expect(harness.store.leaseIsLive(record.id)).toBe(false)
    expect(after.cycles).toBe(0)
    expect(harness.executorCalls).toHaveLength(0)
  })

  test("steer recorded during the authorization await survives the cycle checkpoint", async () => {
    let runtimeRef: Harness["runtime"] | undefined
    let missionId = ""
    let armed = false
    const intelligence = adapterWithAuthorization(async () => {
      if (armed) runtimeRef!.steer(missionId, "focus on the admin endpoint first")
    })
    const harness = track(makeHarness({ intelligence, executor: async () => ({ ok: true, text: "done" }) }))
    runtimeRef = harness.runtime
    const record = await startMission(harness, { autoRun: false })
    missionId = record.id
    armed = true
    await harness.runtime.tick(record.id)
    const after = harness.store.get(record.id)!
    expect(after.status).toBe("RUNNING")
    expect(after.cycles).toBe(1)
    expect(after.steering.map((item) => item.instruction)).toContain("focus on the admin endpoint first")
    // The next cycle brief must include the surviving steering instruction.
    expect(harness.prompts[0]).toContain("focus on the admin endpoint first")
  })
})

describe("review hardening: start lease failure", () => {
  test("a mission whose lease cannot be acquired ends FAILED instead of stuck INITIALIZING", async () => {
    const harness = track(makeHarness())
    ;(harness.store as unknown as { acquireLease: () => { acquired: boolean; heldBy: string } }).acquireLease =
      () => ({ acquired: false, heldBy: "worker-other" })
    const record = await harness.runtime.start({
      sessionId: "ses_freeflow",
      objective: "lease contention",
      eligibility: {
        eligible: true,
        sessionId: "ses_freeflow",
        engagementId: "ENG-abc123-1",
        target: "https://lab.example.test",
      },
      autoRun: false,
    })
    expect(record.status).toBe("FAILED")
    const persisted = harness.store.get(record.id)!
    expect(persisted.status).toBe("FAILED")
    expect(persisted.report).toBeDefined()
    expect(persisted.statusReason).toContain("lease")
  })

  test("the /mission start command reports a lease failure instead of success", async () => {
    const harness = track(makeHarness())
    ;(harness.store as unknown as { acquireLease: () => { acquired: boolean; heldBy: string } }).acquireLease =
      () => ({ acquired: false, heldBy: "worker-other" })
    configureMissionHost({ runtime: harness.runtime, reset: true, executor: async () => ({ ok: true }) })
    const output = await findArgusTuiCommand("mission")!.handler(
      "start investigate the fixture",
      makeEligibleContext("ses_free", freeflowMetadata()),
    )
    expect(output).toContain("could not start")
    expect(output).not.toContain("started.")
    const stored = harness.store.latestForSession("ses_free")!
    expect(stored.status).toBe("FAILED")
  })
})

describe("review hardening: recovery must not touch a live local loop", () => {
  test("recoverOnStartup skips a mission already supervised by this process", async () => {
    let release: (() => void) | undefined
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    let entered = false
    const harness = track(
      makeHarness({
        config: { maxCycles: 1 },
        executor: async () => {
          entered = true
          await gate
          return { ok: true }
        },
      }),
    )
    const record = await harness.runtime.start({
      sessionId: "ses_freeflow",
      objective: "live loop",
      eligibility: {
        eligible: true,
        sessionId: "ses_freeflow",
        engagementId: "ENG-abc123-1",
        target: "https://lab.example.test",
      },
      autoRun: true,
    })
    for (let i = 0; i < 200 && !entered; i++) await new Promise((resolve) => setTimeout(resolve, 5))
    expect(entered).toBe(true)
    const inFlight = harness.store.get(record.id)!
    expect(inFlight.inFlight).toBeDefined()
    const recovery = await harness.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toHaveLength(0)
    expect(recovery.skipped.some((item) => item.id === record.id && item.reason.includes("already running"))).toBe(true)
    const during = harness.store.get(record.id)!
    expect(during.inFlight).toBeDefined()
    expect(during.recoveryNotes ?? []).toHaveLength(0)
    release?.()
    await harness.runtime.wait(record.id)
    const finished = harness.store.get(record.id)!
    expect(finished.cycles).toBe(1)
    expect(finished.recoveryNotes ?? []).toHaveLength(0)
  })
})

describe("review hardening: engine edges", () => {
  test("an operator stop from another worker ends the mission and releases its lease", async () => {
    const first = track(makeHarness({ workerId: "worker-a" }))
    const record = await startMission(first, { autoRun: false })
    const second = track(makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-b" }))
    const stopped = second.runtime.stop(record.id)
    expect(stopped.status).toBe("STOPPED")
    expect(stopped.report).toBeDefined()
    expect(first.store.leaseIsLive(record.id)).toBe(false)
    // The original owner's late cycle must not revive or modify the record.
    const after = await first.runtime.tick(record.id)
    expect(after.status).toBe("STOPPED")
    expect(first.store.get(record.id)!.status).toBe("STOPPED")
    expect(first.store.get(record.id)!.cycles).toBe(0)
  })

  test("a stop landing during recovery authorization is not overwritten", async () => {
    const first = track(makeHarness({ workerId: "worker-a" }))
    const record = await startMission(first, { autoRun: false })
    first.clock.advance(61_000)
    let secondRef: Harness["runtime"] | undefined
    const intelligence = adapterWithAuthorization(async () => {
      secondRef!.stop(record.id)
    })
    const second = track(
      makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-b", intelligence }),
    )
    secondRef = second.runtime
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toHaveLength(0)
    expect(second.store.get(record.id)!.status).toBe("STOPPED")
    expect(second.store.leaseIsLive(record.id)).toBe(false)
  })

  test("ProductionMissionIntelligence.checkAuthorization fails closed on a missing or denied scope", async () => {
    const mission = {
      id: "MSN-1",
      engagementId: "ENG-1",
      target: "https://lab.example.test",
    } as MissionRecord
    const missingScope = new ProductionMissionIntelligence({
      lookupEngagement: () => ({ found: true, target: "https://lab.example.test", status: "active" }),
    })
    expect((await missingScope.checkAuthorization(mission)).authorized).toBe(false)
    const denied = new ProductionMissionIntelligence({
      lookupEngagement: () => ({
        found: true,
        target: "https://lab.example.test",
        status: "active",
        scope: { authorized: false, source: "allowlist" },
      }),
    })
    expect((await denied.checkAuthorization(mission)).authorized).toBe(false)
    const allowed = new ProductionMissionIntelligence({
      lookupEngagement: () => ({
        found: true,
        target: "https://lab.example.test",
        status: "active",
        scope: { authorized: true, source: "allowlist" },
      }),
    })
    expect((await allowed.checkAuthorization(mission)).authorized).toBe(true)
    const wrongTarget = new ProductionMissionIntelligence({
      lookupEngagement: () => ({
        found: true,
        target: "https://other.example.test",
        status: "active",
        scope: { authorized: true, source: "allowlist" },
      }),
    })
    expect((await wrongTarget.checkAuthorization(mission)).authorized).toBe(false)
  })
})

describe("review hardening: command and host edges", () => {
  test("/mission resume is rejected when no execution host is configured", async () => {
    const harness = track(makeHarness())
    harness.runtime.setExecutor(undefined)
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const record = await startMission(harness, { autoRun: false })
    harness.runtime.pause(record.id)
    const output = await findArgusTuiCommand("mission")!.handler(
      "resume",
      makeEligibleContext("ses_freeflow", freeflowMetadata()),
    )
    expect(output).toContain("rejected")
    expect(harness.store.get(record.id)!.status).toBe("PAUSED")
  })

  test("setMissionNotify attaches the transcript sink to an injected runtime", async () => {
    const harness = track(makeHarness())
    configureMissionHost({ runtime: harness.runtime, reset: true })
    const notifications: string[] = []
    setMissionNotify(async (text) => {
      notifications.push(text)
    })
    const record = await startMission(harness, { autoRun: false })
    harness.runtime.stop(record.id)
    expect(notifications.some((text) => text.includes("Mission Report"))).toBe(true)
  })

  test("missionCycleExecutorFromPrompt preserves interruption on a failed turn", async () => {
    const executor = missionCycleExecutorFromPrompt(async () => ({
      ok: false,
      error: "aborted",
      interrupted: true,
    }))
    const controller = new AbortController()
    const result = await executor({
      missionId: "MSN-x",
      sessionId: "ses",
      engagementId: "ENG",
      target: "https://x.test",
      cycle: 1,
      objective: "o",
      prompt: "p",
      signal: controller.signal,
    })
    expect(result.ok).toBe(false)
    expect(result.interrupted).toBe(true)
  })
})
