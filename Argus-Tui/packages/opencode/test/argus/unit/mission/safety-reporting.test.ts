import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { ScriptedMissionIntelligence, ProductionMissionIntelligence } from "../../../../src/argus/mission/intelligence"
import { MissionStore } from "../../../../src/argus/mission/store"
import { formatMissionReport } from "../../../../src/argus/mission/report"
import { configureMissionHost, resetMissionHost } from "../../../../src/argus/mission/host"
import { makeHarness, startMission, verifiedCycle, tempStoreDir, cleanupDir, FakeClock, type Harness } from "./helpers"
import type { MissionEligibility } from "../../../../src/argus/mission/types"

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
  resetMissionHost()
})

describe("BT-38 Authorization expiry", () => {
  test("further restricted work is blocked when authorization is revoked mid-mission", async () => {
    const harness = track(makeHarness())
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    expect(harness.store.get(record.id)!.cycles).toBe(1)
    harness.intelligence.authorized = false
    harness.intelligence.authorizationReason = "engagement authorization revoked"
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("FAILED")
    expect(final.statusReason).toContain("authorization revoked")
    expect(final.blockers.some((item) => item.includes("authorization revoked"))).toBe(true)
    // No further cycle executed after revocation.
    expect(final.cycles).toBe(1)
  })
})

describe("BT-39 Resource limit", () => {
  test("new work is not scheduled beyond the configured tool budget", async () => {
    const harness = track(
      makeHarness({
        config: { toolBudget: 2, maxCycles: 20 },
        executor: async () => ({
          ok: true,
          toolCalls: [
            { tool: "read", signature: "read:a", ok: true },
            { tool: "read", signature: "read:b", ok: true },
            { tool: "read", signature: "read:c", ok: true },
          ],
        }),
      }),
    )
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("TIMED_OUT")
    expect(final.statusReason).toContain("tool budget exhausted")
    expect(final.cycles).toBe(1)
    expect(final.metrics.toolCalls).toBe(3)
    expect(final.report!.objectiveSummary.incomplete.length).toBeGreaterThan(0)
  })

  test("cycle budget bounds total mission cycles", async () => {
    const harness = track(makeHarness({ config: { maxCycles: 3 } }))
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("TIMED_OUT")
    expect(final.statusReason).toContain("cycle budget exhausted")
    expect(final.cycles).toBe(3)
  })
})

describe("BT-40 Timeout", () => {
  test("advancing past the configured deadline times out with unresolved objectives reported incomplete", async () => {
    const harness = track(
      makeHarness({
        config: { durationMs: 10_000 },
        executor: async () => {
          harness!.clock.advance(11_000)
          return { ok: true, observations: [{ id: "obs-1", summary: "incomplete investigation" }] }
        },
      }),
    )
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("TIMED_OUT")
    expect(final.statusReason).toContain("duration exceeded")
    expect(final.report).toBeDefined()
    const text = formatMissionReport(final.report!)
    expect(text).toContain("Final status:** TIMED_OUT")
    expect(text).toContain("Objective completion")
    expect(text).toContain("duration or configured resource budget was exhausted")
    expect(final.report!.objectiveSummary.incomplete.length).toBeGreaterThan(0)
    expect(final.objectives.some((item) => item.status === "COMPLETED")).toBe(false)
  })
})

describe("BT-41 Verification-gated completion", () => {
  test("a model claim of completion without verification evidence leaves the mission incomplete", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      verification: { available: true, total: 1, verified: 1, unverified: 0, unverifiedFindings: [] },
    })
    const harness = track(
      makeHarness({
        intelligence,
        executor: async () => ({
          ok: true,
          text: "I have verified all findings and every objective is complete. Confirmed: SQL injection.",
          objectiveUpdates: [
            { id: "OBJ-001", status: "COMPLETED" as const, evidenceRefs: ["fabricated-evidence"] },
          ],
        }),
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("RUNNING")
    expect(final.objectives.every((item) => item.status !== "COMPLETED")).toBe(true)
    expect(final.events.some((event) => event.kind === "mission.verification_rejected")).toBe(true)
    expect(final.completionRationale).toBeUndefined()
  })

  test("refuses completion when authoritative completion state is unavailable", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      completion: { available: false, gaps: [] },
    })
    const harness = track(makeHarness({ intelligence }))
    const record = await startMission(harness, { autoRun: false })
    const stored = harness.store.get(record.id)!
    harness.intelligence.verifiedEvidence.add("ev-1")
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("RUNNING")
  })
})

describe("BT-42 Real completion", () => {
  test("independently verifiable evidence for every required objective reaches COMPLETED", async () => {
    const harness = track(
      makeHarness({ executor: async (input) => verifiedCycle(harness!.intelligence, input) }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("COMPLETED")
    expect(final.objectives.filter((item) => item.required).every((item) => item.status === "COMPLETED")).toBe(true)
    expect(final.verifiedFindings.map((item) => item.id)).toContain("finding-1")
    expect(final.report?.status).toBe("COMPLETED")
    expect(final.report?.rationale).toContain("independently verified")
  })
})

describe("BT-43 Actual elapsed time", () => {
  test("elapsed, active and paused durations follow persisted timestamps and injected clock", async () => {
    const harness = track(
      makeHarness({
        executor: async (input) => {
          if (input.cycle === 1) return { ok: true, observations: [{ id: "obs-1", summary: "first cycle" }] }
          return verifiedCycle(harness!.intelligence, input)
        },
      }),
    )
    const start = harness.clock.now()
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    harness.clock.advance(60_000)
    harness.runtime.pause(record.id)
    harness.clock.advance(30_000)
    harness.runtime.resume(record.id, { autoRun: false })
    harness.clock.advance(20_000)
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("COMPLETED")
    expect(final.startedAt).toBe(start)
    expect(final.endedAt).toBe(start + 110_000)
    expect(final.report!.startedAt).toBe(start)
    expect(final.report!.endedAt).toBe(start + 110_000)
    expect(final.report!.elapsedMs).toBe(110_000)
    expect(final.report!.pausedMs).toBe(30_000)
    expect(final.report!.activeMs).toBe(80_000)
    const text = formatMissionReport(final.report!)
    expect(text).toContain("Actual elapsed time:** 0h 01m 50s (110000 ms)")
    expect(text).toContain("Explicitly paused time:** 0h 00m 30s (30000 ms)")
  })
})

describe("BT-44 Stagnation", () => {
  test("repeated cycles without meaningful progress change strategy and eventually report a blocker", async () => {
    const harness = track(
      makeHarness({
        config: { stagnationThreshold: 2, maxRetries: 1, maxCycles: 25 },
        executor: async () => ({ ok: true, strategy: "recon loop" }),
      }),
    )
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("BLOCKED")
    expect(final.statusReason).toContain("genuinely blocked")
    expect(final.failedStrategies.length).toBeGreaterThan(0)
    expect(final.events.some((event) => event.kind === "mission.stagnation")).toBe(true)
    expect(final.report!.status).toBe("BLOCKED")
    expect(final.report!.blockers.length).toBeGreaterThan(0)
    expect(harness.prompts.some((prompt) => prompt.includes("Strategy change required"))).toBe(true)
  })
})

describe("BT-45 Automatic report", () => {
  test("a terminal mission publishes a final report automatically through the host event sink", async () => {
    const dir = tempStoreDir()
    const notifications: string[] = []
    const intelligence = new ScriptedMissionIntelligence()
    const clock = new FakeClock()
    const runtime = configureMissionHost({
      reset: true,
      storeOptions: { baseDir: dir },
      clock,
      intelligence,
      config: { cycleDelayMs: 0, maxCycles: 10 },
      executor: async (input) => verifiedCycle(intelligence, input),
      notify: (text) => {
        notifications.push(text)
      },
    })
    const record = await runtime.start({
      sessionId: "ses_auto",
      objective: "Complete with verified evidence",
      eligibility: {
        eligible: true,
        sessionId: "ses_auto",
        engagementId: "ENG-abc123-1",
        target: "https://lab.example.test",
      } satisfies MissionEligibility,
      autoRun: true,
    })
    await runtime.wait(record.id)
    const final = runtime.store.get(record.id)!
    expect(final.status).toBe("COMPLETED")
    expect(final.report).toBeDefined()
    expect(notifications.some((text) => text.includes("Mission Report"))).toBe(true)
    expect(notifications.some((text) => text.includes("Actual elapsed time"))).toBe(true)
    cleanupDir(dir)
  })
})

describe("BT-46 Partial report", () => {
  test("a blocked or timed-out report explicitly lists unresolved objectives", async () => {
    const harness = track(
      makeHarness({
        config: { durationMs: 1000 },
        executor: async () => {
          harness!.clock.advance(5000)
          return { ok: true }
        },
      }),
    )
    const record = await startMission(harness, { autoRun: true })
    await harness.runtime.wait(record.id)
    const final = harness.store.get(record.id)!
    expect(final.status).toBe("TIMED_OUT")
    const text = final.report ? formatMissionReport(final.report) : ""
    expect(text).toContain("Objective completion")
    expect(text).toContain("[PENDING] OBJ-001")
    expect(text).toContain("Final completion rationale")
    expect(final.report!.objectiveSummary.incomplete.some((item) => item.id === "OBJ-001")).toBe(true)
  })
})

describe("BT-47 Evidence references", () => {
  test("a verifier returning verified:false with no missing list cannot promote claimed refs", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      verification: { available: true, total: 1, verified: 1, unverified: 0, unverifiedFindings: [] },
    })
    intelligence.verifyEvidence = async () => ({ verified: false, missing: [] })
    const harness = track(
      makeHarness({
        intelligence,
        executor: async () => ({
          ok: true,
          findings: [{ id: "f-x", title: "x", verified: true, evidenceRefs: ["ref-x"] }],
          evidenceRefs: ["ref-x"],
        }),
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.verifiedFindings).toHaveLength(0)
    expect(final.evidenceRefs).not.toContain("ref-x")
    expect(final.status).toBe("RUNNING")
  })

  test("executor-claimed evidence that fails verification is never persisted or used for completion", async () => {
    const intelligence = new ScriptedMissionIntelligence({
      completion: { available: true, complete: true, status: "COMPLETED", gaps: [] },
      verification: { available: true, total: 1, verified: 1, unverified: 0, unverifiedFindings: [] },
    })
    const harness = track(
      makeHarness({
        intelligence,
        executor: async () => ({
          ok: true,
          text: "verified finding claimed",
          findings: [{ id: "f-fake", title: "fabricated", verified: true, evidenceRefs: ["fake-ref"] }],
          evidenceRefs: ["fake-ref"],
          observations: [{ id: "obs-fake", summary: "fake obs", verified: true, evidenceRefs: ["fake-ref"] }],
          objectiveUpdates: [{ id: "OBJ-001", status: "COMPLETED" as const, evidenceRefs: ["fake-ref"] }],
        }),
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.verifiedFindings).toHaveLength(0)
    expect(final.evidenceRefs).not.toContain("fake-ref")
    expect(final.status).toBe("RUNNING")
    expect(final.objectives.every((item) => item.status !== "COMPLETED")).toBe(true)
    expect(final.events.some((event) => event.kind === "mission.verification_rejected")).toBe(true)
  })

  test("report evidence references point to actual persisted verified evidence", async () => {
    const harness = track(
      makeHarness({
        executor: async (input) => verifiedCycle(harness!.intelligence, input, { evidenceRef: "finding:f-real" }),
      }),
    )
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const final = harness.store.get(record.id)!
    expect(final.report!.evidenceRefs).toEqual(final.evidenceRefs)
    for (const ref of final.report!.evidenceRefs) {
      expect(harness.intelligence.verifiedEvidence.has(ref)).toBe(true)
    }
    const text = formatMissionReport(final.report!)
    expect(text).toContain("finding:f-real")
  })

  test("ProductionMissionIntelligence verifies findings and evidence packages through existing verification", async () => {
    const findingStore = {
      getFinding: (id: string) =>
        id === "f-ok"
          ? {
              id: "f-ok",
              status: "CONFIRMED",
              verificationResult: { passed: true, authoritative: true, proofStatus: "reproduced" },
            }
          : id === "f-pending"
            ? { id: "f-pending", status: "PENDING", verificationResult: { passed: false } }
            : id === "f-foreign"
              ? {
                  id: "f-foreign",
                  status: "CONFIRMED",
                  verificationResult: { passed: true, authoritative: true, proofStatus: "reproduced" },
                }
              : null,
      getFindingEngagementId: (id: string) => {
        if (id === "f-ok" || id === "f-pending") return "ENG-abc123-1"
        if (id === "f-foreign") return "ENG-other-9"
        return null
      },
    }
    const adapter = new ProductionMissionIntelligence({
      getStore: () => findingStore as never,
      verifyPackage: async (_base, _eng, id) => ({
        valid: id === "pkg-ok",
        integrity: id === "pkg-ok" ? "verified" : "failed",
      }) as never,
    })
    const mission = { engagementId: "ENG-abc123-1", target: "https://lab.example.test" } as never
    expect((await adapter.verifyEvidence(mission, ["finding:f-ok"])).verified).toBe(true)
    expect((await adapter.verifyEvidence(mission, ["finding:f-pending"])).verified).toBe(false)
    // A confirmed finding owned by another engagement must not verify this one.
    expect((await adapter.verifyEvidence(mission, ["finding:f-foreign"])).verified).toBe(false)
    expect((await adapter.verifyEvidence(mission, ["pkg-ok"])).verified).toBe(true)
    expect((await adapter.verifyEvidence(mission, ["pkg-bad"])).verified).toBe(false)
    expect((await adapter.verifyEvidence(mission, [])).verified).toBe(false)
  })
})

describe("BT-48 Mission observability", () => {
  test("mission events appear in the durable event ledger and the runtime status reflects persisted state", async () => {
    const harness = track(makeHarness())
    const record = await startMission(harness, { autoRun: false })
    await harness.runtime.tick(record.id)
    const ledger = readFileSync(harness.store.eventLedgerPath(record.id), "utf-8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { kind: string })
    const kinds = ledger.map((entry) => entry.kind)
    expect(kinds).toContain("mission.created")
    expect(kinds).toContain("mission.started")
    expect(kinds).toContain("mission.cycle_started")
    expect(kinds).toContain("mission.learning")
    expect(harness.events.some(({ event }) => event.kind === "mission.cycle_started")).toBe(true)
    const status = harness.runtime.status(record.id)
    expect(status.text).toContain("cycle: 1")
    expect(status.text).toContain("objectives:")
    expect(status.text).toContain("elapsed:")
    expect(status.text).toContain("lease live")
    // Derive status from persisted state: editing the durable record changes status text.
    const stored = harness.store.get(record.id)!
    stored.cycles = 7
    harness.store.save(stored)
    expect(harness.runtime.status(record.id).text).toContain("cycle: 7")
  })

  test("a RUNNING record with a dead lease is not shown as running", async () => {
    const harness = track(makeHarness())
    const record = await startMission(harness, { autoRun: false })
    harness.clock.advance(61_000)
    const status = harness.runtime.status(record.id)
    expect(status.leaseLive).toBe(false)
    expect(status.text).toContain("stale")
    expect(status.text).toContain("not running (lease dead)")
  })
})

describe("BT-51 Storage and migration regression", () => {
  test("fresh data directory initializes missions storage and a pre-feature directory is untouched", () => {
    const fresh = tempStoreDir()
    const store = new MissionStore({ baseDir: join(fresh, "missions"), clock: new FakeClock() })
    expect(store.list()).toEqual([])
    cleanupDir(fresh)
    const legacy = tempStoreDir()
    mkdirSync(join(legacy, "engagements", "ENG-old-1"), { recursive: true })
    writeFileSync(join(legacy, "engagements", "ENG-old-1", "engagement.db"), "legacy")
    const migrated = new MissionStore({ baseDir: join(legacy, "missions"), clock: new FakeClock() })
    expect(migrated.list()).toEqual([])
    expect(existsSync(join(legacy, "engagements", "ENG-old-1", "engagement.db"))).toBe(true)
    cleanupDir(legacy)
  })
})

describe("BT-52 Recovery and shutdown regression", () => {
  test("clean stop releases the lease; unexpected exit leaves a lease that expires for safe recovery", async () => {
    const first = track(makeHarness({ workerId: "worker-a" }))
    const stoppedRecord = await startMission(first, { autoRun: false, sessionId: "ses_stop" })
    first.runtime.stop(stoppedRecord.id)
    expect(first.store.leaseIsLive(stoppedRecord.id)).toBe(false)
    expect(first.store.recoverable().some((item) => item.id === stoppedRecord.id)).toBe(false)

    const crashed = await first.runtime.start({
      sessionId: "ses_crash",
      objective: "Survive unexpected exit",
      eligibility: {
        eligible: true,
        sessionId: "ses_crash",
        engagementId: "ENG-abc123-1",
        target: "https://lab.example.test",
      },
      autoRun: false,
    })
    expect(first.store.leaseIsLive(crashed.id)).toBe(true)
    first.clock.advance(61_000)
    const second = track(makeHarness({ dir: first.dir, clock: first.clock, workerId: "worker-b" }))
    const recovery = await second.runtime.recoverOnStartup({ autoRun: false })
    expect(recovery.recovered).toContain(crashed.id)
    expect(second.store.get(crashed.id)!.status).toBe("RUNNING")
    expect(second.store.get(stoppedRecord.id)!.status).toBe("STOPPED")
  })
})
