import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { makeHarness, startMission, verifiedCycle, type Harness } from "./helpers"
import { ScriptedMissionIntelligence } from "../../../../src/argus/mission/intelligence"

let harnesses: Harness[] = []

function track(harness: Harness): Harness {
  harnesses.push(harness)
  return harness
}

beforeEach(() => {
  process.env.ARGUS_MODE = "1"
})

afterEach(() => {
  for (const harness of harnesses) harness.cleanup()
  harnesses = []
})

describe("BT-29 Durable checkpoint", () => {
  test("essential mission state is persisted after a meaningful cycle with an event ledger", async () => {
    const harness = track(
      makeHarness({
        executor: async (input) => ({
          ok: true,
          observations: [{ id: "obs-1", summary: "verified later" }],
          toolCalls: [{ tool: "read", ok: true }],
        }),
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    const before = harness.store.get(record.id)!
    const checkpointBefore = before.lastCheckpointAt
    harness.clock.advance(500)
    await harness.runtime.tick(record.id)
    const after = harness.store.get(record.id)!
    expect(after.lastCheckpointAt).toBeGreaterThan(checkpointBefore)
    expect(after.cycles).toBe(1)
    expect(after.completedCycles).toBe(1)
    expect(after.toolActivity).toHaveLength(1)
    expect(after.unverifiedObservations.map((item) => item.id)).toContain("obs-1")
    const file = harness.store.missionPath(record.id)
    expect(existsSync(file)).toBe(true)
    const onDisk = JSON.parse(readFileSync(file, "utf-8"))
    expect(onDisk.id).toBe(record.id)
    expect(onDisk.cycles).toBe(1)
    const ledger = harness.store.eventLedgerPath(record.id)
    expect(readFileSync(ledger, "utf-8")).toContain("mission.cycle_started")
  })
})

describe("BT-30 Restart recovery", () => {
  test("an interrupted eligible mission resumes from persisted state with the same id", async () => {
    const first = track(
      makeHarness({
        executor: async () => ({
          ok: true,
          observations: [{ id: "obs-1", summary: "cycle one observation" }],
        }),
      }),
    )
    const record = await startMission(first, { autoRun: false })
    await first.runtime.tick(record.id)
    first.clock.advance(61_000)
    const second = track(
      makeHarness({
        dir: first.dir,
        clock: first.clock,
        workerId: "worker-two",
        executor: async (input) => verifiedCycle(first.intelligence, input),
      }),
    )
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toContain(record.id)
    const recovered = second.store.get(record.id)!
    expect(recovered.id).toBe(record.id)
    expect(recovered.status).toBe("RUNNING")
    expect(recovered.cycles).toBe(1)
    expect(recovered.unverifiedObservations.map((item) => item.id)).toContain("obs-1")
    expect(recovered.objectives.length).toBeGreaterThanOrEqual(1)
    expect(recovered.lastResumedAt).toBeDefined()
    expect(recovered.events.some((event) => event.kind === "mission.recovered")).toBe(true)
    expect(second.store.leaseIsLive(record.id)).toBe(true)
  })
})

describe("BT-31 No duplicate execution on recovery", () => {
  test("an interrupted in-flight cycle is reconciled without replaying the ambiguous action", async () => {
    const first = track(makeHarness())
    const record = await startMission(first, { autoRun: false })
    const stored = first.store.get(record.id)!
    stored.cycles = 1
    stored.inFlight = { cycle: 2, startedAt: first.clock.now(), kind: "cycle", reconciled: false }
    first.store.save(stored)
    first.clock.advance(61_000)
    const secondCalls: number[] = []
    const second = track(
      makeHarness({
        dir: first.dir,
        clock: first.clock,
        workerId: "worker-two",
        executor: async (input) => {
          secondCalls.push(input.cycle)
          return { ok: true }
        },
      }),
    )
    await second.runtime.recoverOnStartup({ autoRun: false })
    const recovered = second.store.get(record.id)!
    expect(recovered.cycles).toBe(2)
    expect(recovered.inFlight).toBeUndefined()
    expect(recovered.attempts["cycle:2:interrupted"]).toBeDefined()
    expect(recovered.recoveryNotes?.some((note) => note.includes("interrupted"))).toBe(true)
    expect(recovered.events.some((event) => event.kind === "mission.recovery_reconciled")).toBe(true)
    // No executor call happened during recovery itself (no blind replay).
    expect(secondCalls).toHaveLength(0)
    await second.runtime.tick(recovered.id)
    expect(secondCalls).toEqual([3])
    expect(second.prompts[0]).toContain("do not repeat an ambiguous state-changing action")
  })
})

describe("lease heartbeat during a long cycle", () => {
  test("a long-running model turn keeps its execution lease alive", async () => {
    const harness = track(
      makeHarness({
        config: { leaseTtlMs: 60, heartbeatMs: 10 },
        executor: async () => {
          // The turn runs past the original TTL; the heartbeat must renew it.
          harness.clock.advance(100)
          await new Promise((resolve) => setTimeout(resolve, 70))
          return { ok: true }
        },
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.store.leaseIsLive(record.id)).toBe(true)
    expect(harness.runtime.status(record.id).text).not.toContain("stale")
  })
})

describe("BT-32 Lease contention", () => {
  test("only one worker obtains execution ownership of a mission", async () => {
    const first = track(makeHarness({ workerId: "worker-a" }))
    const record = await startMission(first, { autoRun: false })
    expect(first.store.acquireLease(record.id, "worker-b", 60_000).acquired).toBe(false)
    const second = track(
      makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-b" }),
    )
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toHaveLength(0)
    expect(recovery.skipped[0].reason).toContain("lease held")
    expect(second.executorCalls).toHaveLength(0)
  })

  test("an expired lease can be taken over by a recovering worker", async () => {
    const first = track(makeHarness({ workerId: "worker-a" }))
    const record = await startMission(first, { autoRun: false })
    first.clock.advance(61_000)
    expect(first.store.acquireLease(record.id, "worker-b", 60_000).acquired).toBe(true)
  })

  test("a lease held by a dead process on this host is reclaimed before its TTL", async () => {
    const first = track(makeHarness({ workerId: "worker-a" }))
    const record = await startMission(first, { autoRun: false })
    const leasePath = first.store.leasePath(record.id)
    const lease = JSON.parse(readFileSync(leasePath, "utf-8"))
    lease.pid = 2_147_483_000
    writeFileSync(leasePath, JSON.stringify(lease))
    expect(first.store.acquireLease(record.id, "worker-b", 60_000).acquired).toBe(true)
  })
})

describe("BT-33 Stopped mission recovery", () => {
  test("a stopped mission is not automatically resumed after restart", async () => {
    const first = track(makeHarness())
    const record = await startMission(first, { autoRun: false })
    first.runtime.stop(record.id)
    first.clock.advance(61_000)
    const second = track(makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-two" }))
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toHaveLength(0)
    expect(second.store.get(record.id)!.status).toBe("STOPPED")
    expect(second.store.leaseIsLive(record.id)).toBe(false)
  })

  test("a mission whose deadline passed during downtime is timed out, not resumed", async () => {
    const first = track(makeHarness({ config: { durationMs: 1000 } }))
    const record = await startMission(first, { autoRun: false })
    first.clock.advance(61_000)
    const second = track(makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-two", config: { durationMs: 1000 } }))
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toHaveLength(0)
    expect(second.store.get(record.id)!.status).toBe("TIMED_OUT")
  })
})

describe("BT-34 Pause", () => {
  test("pause prevents new work scheduling and records the pause interval", async () => {
    const harness = track(makeHarness())
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    harness.clock.advance(1000)
    const paused = harness.runtime.pause(record.id)
    expect(paused.status).toBe("PAUSED")
    expect(paused.pauseIntervals).toHaveLength(1)
    expect(harness.store.leaseIsLive(record.id)).toBe(true)
    const cyclesBefore = paused.cycles
    await harness.runtime.tick(record.id)
    harness.runtime.startLoop(record.id)
    await harness.runtime.wait(record.id)
    const after = harness.store.get(record.id)!
    expect(after.status).toBe("PAUSED")
    expect(after.cycles).toBe(cyclesBefore)
    expect(harness.executorCalls).toHaveLength(1)
  })

  test("in-flight cancellation is reported honestly", async () => {
    const harness = track(
      makeHarness({
        executor: async () => {
          harness.runtime.pause(missionId)
          return { ok: true, interrupted: true }
        },
      }),
    )
    let missionId = ""
    const record = await startMission(harness, { autoRun: false })
    missionId = record.id
    await harness.runtime.tick(record.id)
    const after = harness.store.get(record.id)!
    expect(after.status).toBe("PAUSED")
    expect(after.events.some((event) => event.kind === "mission.cancel_requested")).toBe(true)
  })
})

describe("BT-35 Resume", () => {
  test("resume continues outstanding work from persisted state", async () => {
    const harness = track(
      makeHarness({
        executor: async (input) => {
          if (input.cycle === 1) return { ok: true, observations: [{ id: "obs-1", summary: "first cycle work" }] }
          return verifiedCycle(harness!.intelligence, input)
        },
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.store.get(record.id)!.status).toBe("RUNNING")
    harness.runtime.pause(record.id)
    harness.clock.advance(5000)
    const resumed = harness.runtime.resume(record.id, { autoRun: false })
    expect(resumed.status).toBe("RUNNING")
    expect(resumed.pauseIntervals[0].resumedAt).toBeDefined()
    expect(resumed.lastResumedAt).toBeDefined()
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("COMPLETED")
    expect(final.cycles).toBe(2)
  })
})

describe("BT-36 Steer", () => {
  test("steering is persisted and influences subsequent planning without erasing evidence", async () => {
    const harness = track(makeHarness())
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const stored = harness.store.get(record.id)!
    stored.unverifiedObservations.push({ id: "obs-keep", summary: "keep this evidence", at: harness.clock.now() })
    stored.evidenceRefs.push("evidence-keep")
    harness.store.save(stored)
    const steered = harness.runtime.steer(record.id, "Prioritize validating the newly discovered relationship.")
    expect(steered.steering).toHaveLength(1)
    await harness.runtime.tick(record.id)
    expect(harness.prompts[1]).toContain("Prioritize validating the newly discovered relationship.")
    expect(harness.prompts[1]).toContain("keep this evidence")
    const final = harness.store.get(record.id)!
    expect(final.steering[0].instruction).toContain("Prioritize validating")
    expect(final.unverifiedObservations.some((item) => item.id === "obs-keep")).toBe(true)
    expect(final.evidenceRefs).toContain("evidence-keep")
  })
})

describe("BT-37 Stop", () => {
  test("stop creates a terminal state, releases the lease and produces a partial report", async () => {
    const harness = track(makeHarness())
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const stopped = harness.runtime.stop(record.id)
    expect(stopped.status).toBe("STOPPED")
    expect(stopped.endedAt).toBeDefined()
    expect(harness.store.leaseIsLive(record.id)).toBe(false)
    expect(stopped.report).toBeDefined()
    expect(stopped.report!.objectiveSummary.incomplete.length).toBeGreaterThan(0)
    const report = harness.runtime.report(record.id)
    expect(report.text).toContain("stopped by the operator")
    expect(report.text).toContain("Actual elapsed time")
    expect(() => harness.runtime.resume(record.id)).toThrow()
  })
})

describe("review regressions: concurrency, control races and recovery", () => {
  test("stop during an in-flight cycle is never overwritten by the late cycle result", async () => {
    let runtimeRef: Harness["runtime"] | undefined
    const harness = track(
      makeHarness({
        executor: async (input) => {
          runtimeRef!.stop(input.missionId)
          return { ok: true, observations: [{ id: "late", summary: "late result" }] }
        },
      }),
    )
    runtimeRef = harness.runtime
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("STOPPED")
    expect(final.report).toBeDefined()
    expect(harness.store.leaseIsLive(record.id)).toBe(false)
  })

  test("pause during post-turn intelligence preserves PAUSED and records the completed cycle", async () => {
    let runtimeRef: Harness["runtime"] | undefined
    let missionId = ""
    const intelligence = new ScriptedMissionIntelligence()
    let retrievals = 0
    intelligence.onRetrieve = () => {
      retrievals += 1
      if (retrievals === 2) runtimeRef!.pause(missionId)
    }
    const harness = track(
      makeHarness({
        intelligence,
        executor: async () => ({ ok: true, observations: [{ id: "obs-paused", summary: "captured" }] }),
      }),
    )
    runtimeRef = harness.runtime
    const record = await startMission(harness, { autoRun: false })
    missionId = record.id
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("PAUSED")
    expect(final.cycles).toBe(1)
    expect(final.completedCycles).toBe(1)
    expect(final.pauseIntervals).toHaveLength(1)
    expect(final.unverifiedObservations.map((item) => item.id)).toContain("obs-paused")
  })

  test("interrupted INITIALIZING mission fails closed without leaking its lease", async () => {
    const first = track(makeHarness())
    const record = await startMission(first, { autoRun: false })
    const stored = first.store.get(record.id)!
    stored.status = "INITIALIZING"
    first.store.save(stored)
    first.store.releaseLease(record.id, first.runtime.workerId)
    const second = track(makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-two" }))
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toHaveLength(0)
    expect(recovery.skipped.some((item) => item.id === record.id)).toBe(true)
    expect(second.store.get(record.id)!.status).toBe("FAILED")
    expect(second.store.leaseIsLive(record.id)).toBe(false)
  })

  test("resume and recovery reject eligibility that no longer matches mission identity", async () => {
    const first = track(makeHarness())
    const record = await startMission(first, { autoRun: false })
    first.runtime.pause(record.id)
    const wrong = {
      eligible: true as const,
      sessionId: record.sessionId,
      engagementId: "ENG-other-9",
      target: record.target,
    }
    expect(() => first.runtime.resume(record.id, { eligibility: wrong })).toThrow()
    expect(first.store.get(record.id)!.status).toBe("PAUSED")
    // Recovery identity validation applies to a RUNNING mission.
    const running = await first.runtime.start({
      sessionId: "ses_running_identity",
      objective: "identity check",
      eligibility: {
        eligible: true,
        sessionId: "ses_running_identity",
        engagementId: record.engagementId,
        target: record.target,
      },
      autoRun: false,
    })
    first.clock.advance(61_000)
    const second = track(makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-two" }))
    const recovery = await second.runtime.recoverOnStartup({
      autoRun: false,
      eligibilityFor: async () => ({
        eligible: true as const,
        sessionId: running.sessionId,
        engagementId: "ENG-other-9",
        target: running.target,
      }),
    })
    expect(recovery.recovered).toHaveLength(0)
    expect(second.store.get(running.id)!.status).toBe("FAILED")
  })

  test("invalid mission ids cannot escape the mission directory", () => {
    const harness = track(makeHarness())
    expect(harness.store.get("../../etc/passwd")).toBeUndefined()
    expect(harness.store.get("MSN-ok")?.id).toBeUndefined()
  })

  test("stop during post-turn intelligence is not overwritten by completion/stagnation", async () => {
    let runtimeRef: Harness["runtime"] | undefined
    let missionId = ""
    const intelligence = new ScriptedMissionIntelligence({
      completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      verification: { available: true, total: 0, verified: 0, unverified: 0, unverifiedFindings: [] },
    })
    let retrievals = 0
    intelligence.onRetrieve = () => {
      retrievals += 1
      if (retrievals === 2) runtimeRef!.stop(missionId)
    }
    const harness = track(makeHarness({ intelligence, executor: async () => ({ ok: true }) }))
    runtimeRef = harness.runtime
    const record = await startMission(harness, { autoRun: false })
    missionId = record.id
    // Verify via a completed root objective would not resurrect the mission.
    const stored = harness.store.get(record.id)!
    stored.objectives[0].status = "COMPLETED"
    stored.objectives[0].verification = { verified: true, checkedAt: harness.clock.now() }
    stored.evidenceRefs.push("evidence-x")
    harness.intelligence.verifiedEvidence.add("evidence-x")
    harness.store.save(stored)
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("STOPPED")
    expect(final.report).toBeDefined()
    expect(harness.store.leaseIsLive(record.id)).toBe(false)
  })

  test("a stale lease lock left by a dead process is reclaimed", async () => {
    const harness = track(makeHarness({ workerId: "worker-a" }))
    const record = await startMission(harness, { autoRun: false })
    harness.store.releaseLease(record.id, "worker-a")
    const lockDir = `${harness.store.leasePath(record.id)}.lock`
    mkdirSync(lockDir)
    writeFileSync(join(lockDir, "owner"), JSON.stringify({ pid: 2_147_483_000, host: "host", at: Date.now() }))
    // Owner host differs but the lock is older than the grace window in this
    // synthetic case; a dead same-host pid is the common crash case.
    const ownerFile = join(lockDir, "owner")
    const owner = JSON.parse(readFileSync(ownerFile, "utf-8"))
    owner.host = require("node:os").hostname()
    owner.at = Date.now() - 60_000
    writeFileSync(ownerFile, JSON.stringify(owner))
    const lease = harness.store.acquireLease(record.id, "worker-b", 60_000)
    expect(lease.acquired).toBe(true)
  })

  test("a tampered mission file whose id does not match its filename is ignored", () => {
    const harness = track(makeHarness())
    writeFileSync(
      join(harness.dir, "MSN-tampered.json"),
      JSON.stringify({ id: "../../outside", sessionId: "s", createdAt: 0 }),
    )
    expect(harness.store.list().some((item) => item.id === "../../outside")).toBe(false)
    expect(harness.store.get("../../outside")).toBeUndefined()
  })
})
