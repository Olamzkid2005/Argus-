import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import {
  EngagementRepairPersistence,
  MemoryRepairPersistence,
  RepairCoordinator,
  resolveTrustedSourceAsync,
  type DispatchRequest,
  type DispatcherHandle,
  type FixerDispatcher,
  type FixerResult,
  type RepairNotice,
  type RepairPersistence,
  type RepairRecord,
} from "../../../src/argus/self-maintenance"
import { canonicalPath } from "../../../src/argus/self-maintenance/source"
import { EngagementStore } from "../../../src/argus/engagement/store"
import { makeFixtureSource, type FixtureSource } from "./fixture"

async function waitFor(condition: () => boolean, message = "condition", timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (condition()) return
    await Bun.sleep(5)
  }
  throw new Error(`timed out waiting for ${message}`)
}

class FakeDispatcher implements FixerDispatcher {
  requests: DispatchRequest[] = []
  private resolvers: Array<(result: FixerResult) => void> = []
  private cancels: Array<() => void> = []

  dispatch(request: DispatchRequest): DispatcherHandle {
    this.requests.push(request)
    let resolveOuter!: (result: FixerResult) => void
    const promise = new Promise<FixerResult>((resolve) => {
      resolveOuter = resolve
    })
    this.resolvers.push(resolveOuter)
    this.cancels.push(() => resolveOuter({ outcome: "cancelled" }))
    return { promise, cancel: () => resolveOuter({ outcome: "cancelled" }) }
  }

  resolve(index: number, result: FixerResult): void {
    this.resolvers[index]?.(result)
  }
}

function defect(component: string, error: Error = new TypeError("split is not a function")): { component: string; error: Error; engagementId: string; tool: string } {
  error.stack = `${error.name}: ${error.message}\n    at run (Argus-Tui/packages/opencode/src/argus/planner/${component.replace(/\./g, "_")}.ts:10:5)`
  return { component, error, engagementId: "ENG-DISPATCH", tool: "calibration" }
}

let fixtures: FixtureSource[] = []
let tempDirs: string[] = []

function fixture(): FixtureSource {
  const created = makeFixtureSource()
  fixtures.push(created)
  return created
}

afterEach(() => {
  for (const item of fixtures) item.cleanup()
  fixtures = []
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
  tempDirs = []
})

function makeCoordinator(options: Partial<ConstructorParameters<typeof RepairCoordinator>[0]> & { fixture: FixtureSource; dispatcher: FixerDispatcher; persistence?: MemoryRepairPersistence; notices?: RepairNotice[] }) {
  const persistence = options.persistence ?? new MemoryRepairPersistence()
  const notices = options.notices ?? []
  const coordinator = new RepairCoordinator({
    persistence,
    dispatcher: options.dispatcher,
    sourceResolver: () => resolveTrustedSourceAsync({ rootOverride: options.fixture.root }),
    workRoot: options.fixture.workRoot,
    enabled: true,
    maxConcurrent: options.maxConcurrent ?? 1,
    maxAttempts: options.maxAttempts ?? 2,
    cooldownMs: options.cooldownMs ?? 60_000,
    fixerTimeoutMs: options.fixerTimeoutMs ?? 5_000,
    maxPending: options.maxPending ?? 20,
    notify: (notice) => notices.push(notice),
  })
  return { coordinator, persistence, notices }
}

describe("automatic dispatch (SM-02, SM-03)", () => {
  test("a genuine defect is dispatched automatically without operator prompting, asynchronously", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence, notices } = makeCoordinator({ fixture: fixtureSource, dispatcher })

    const observed = coordinator.observe(defect("argus.planner.executor"))
    expect(observed.repairId).toBeTruthy()
    expect(observed.category).toBe("internal_defect")

    // Dispatch is scheduled, never performed synchronously in the caller.
    expect(dispatcher.requests).toHaveLength(0)

    await waitFor(() => dispatcher.requests.length === 1, "dispatch scheduled")
    const request = dispatcher.requests[0]
    expect(request.failure.component).toBe("argus.planner.executor")
    expect(request.failure.message).toContain("split is not a function")
    expect(request.failure.engagementId).toBe("ENG-DISPATCH")
    expect(request.failure.tool).toBe("calibration")
    expect(canonicalPath(request.source.root)).toBe(canonicalPath(fixtureSource.root))
    expect(request.source.headSha).toBe(fixtureSource.baseSha)
    expect(request.workRoot).toBe(fixtureSource.workRoot)
    expect(request.failure.classification.category).toBe("internal_defect")

    // Starting notification was delivered non-blockingly.
    expect(notices.some((notice) => notice.kind === "repair_started")).toBe(true)

    const record = coordinator.getRecord(observed.repairId!)!
    expect(record.status).toBe("DISPATCHED")
    expect(canonicalPath(record.sourceRepo!)).toBe(canonicalPath(fixtureSource.root))
    expect(record.baseSha).toBe(fixtureSource.baseSha)
    expect(record.attempts).toBe(1)

    // Persisted lifecycle events exist from detection through dispatch.
    const kinds = persistence.getEvents(observed.repairId!).map((event) => event.kind)
    expect(kinds).toContain("detected")
    expect(kinds).toContain("classified")
    expect(kinds).toContain("dispatched")

    dispatcher.resolve(0, { outcome: "unconfirmed", rootCause: "not reproducible", error: "defect not confirmed" })
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "UNCONFIRMED", "terminal status")
    expect(persistence.getRecord(observed.repairId!)?.status).toBe("UNCONFIRMED")
  })

  test("repeated identical failures are deduplicated while a repair is active", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({ fixture: fixtureSource, dispatcher })

    const first = coordinator.observe(defect("argus.planner.executor"))
    await waitFor(() => dispatcher.requests.length === 1, "first dispatch")
    const second = coordinator.observe(defect("argus.planner.executor"))
    const third = coordinator.observe(defect("argus.planner.executor"))

    expect(second.repairId).toBe(first.repairId)
    expect(second.deduplicated).toBe(true)
    expect(third.deduplicated).toBe(true)
    expect(dispatcher.requests).toHaveLength(1)

    const record = persistence.getRecord(first.repairId!)!
    expect(record.occurrences).toBe(3)
    expect(persistence.getEvents(first.repairId!).filter((event) => event.kind === "occurrence")).toHaveLength(2)

    dispatcher.resolve(0, { outcome: "unconfirmed", error: "not confirmed" })
    await waitFor(() => coordinator.getRecord(first.repairId!)?.status === "UNCONFIRMED", "done")
  })

  test("concurrency limits queue a second distinct defect and the engagement loop is never awaited", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({ fixture: fixtureSource, dispatcher, maxConcurrent: 1 })

    const a = coordinator.observe(defect("argus.component.alpha"))
    await waitFor(() => dispatcher.requests.length === 1, "first dispatch")
    const b = coordinator.observe(defect("argus.component.beta"))

    expect(b.queued).toBe(true)
    expect(dispatcher.requests).toHaveLength(1)
    expect(coordinator.status().active).toBe(1)
    expect(coordinator.status().pending).toBe(1)
    expect(persistence.getEvents(b.repairId!).map((event) => event.kind)).toContain("queued")

    dispatcher.resolve(0, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => dispatcher.requests.length === 2, "queued repair dispatched after slot freed")
    expect(dispatcher.requests[1].failure.component).toBe("argus.component.beta")
    dispatcher.resolve(1, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => coordinator.getRecord(b.repairId!)?.status === "UNCONFIRMED", "second done")
    expect(coordinator.status().active).toBe(0)
  })

  test("two synchronous distinct observations dispatch only one and queue the other", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({ fixture: fixtureSource, dispatcher, maxConcurrent: 1 })

    // No await between observations: the concurrency slot must be reserved synchronously.
    const first = coordinator.observe(defect("argus.component.sync-alpha"))
    const second = coordinator.observe(defect("argus.component.sync-beta"))
    expect(first.queued).toBeUndefined()
    expect(second.queued).toBe(true)
    expect(second.deduplicated).toBeUndefined()
    expect(second.repairId).not.toBe(first.repairId)

    await waitFor(() => dispatcher.requests.length === 1, "first synchronous dispatch")
    expect(dispatcher.requests).toHaveLength(1)
    expect(dispatcher.requests[0].failure.component).toBe("argus.component.sync-alpha")
    expect(coordinator.status().active).toBe(1)
    expect(coordinator.status().pending).toBe(1)
    const queuedRecord = persistence.getRecord(second.repairId!)!
    expect(queuedRecord.status).toBe("CLASSIFIED")
    expect(queuedRecord.attempts).toBe(0)
    expect(persistence.getEvents(second.repairId!).map((event) => event.kind)).toContain("queued")

    dispatcher.resolve(0, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => dispatcher.requests.length === 2, "queued observation dispatched after slot frees")
    expect(dispatcher.requests[1].failure.component).toBe("argus.component.sync-beta")
    dispatcher.resolve(1, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => coordinator.getRecord(second.repairId!)?.status === "UNCONFIRMED", "second done")
    coordinator.shutdown()
  })

  test("verified repairs record verification evidence and await authorized integration", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence, notices } = makeCoordinator({ fixture: fixtureSource, dispatcher })

    const observed = coordinator.observe(defect("argus.planner.executor"))
    await waitFor(() => dispatcher.requests.length === 1, "dispatch")
    dispatcher.resolve(0, {
      outcome: "verified",
      rootCause: "add() subtracts instead of adding",
      riskClass: "low",
      changedFiles: ["Argus-Tui/packages/opencode/src/calc.ts", "Argus-Tui/packages/opencode/test/calc.regression.test.ts"],
      regressionTests: ["Argus-Tui/packages/opencode/test/calc.regression.test.ts"],
      verification: {
        reproduced: true,
        reproduction: { command: "bun test test/calc.regression.test.ts", failedBefore: true, passedAfter: true },
        checks: [{ name: "regression-test", command: "bun test ...", exitCode: 0, passed: true }],
      },
      commitSha: "abc123def456",
      repairBranch: "repair/self-maintenance-test",
      worktreePath: join(fixtureSource.workRoot, "wt"),
      baseSha: fixtureSource.baseSha,
      sourceRepo: fixtureSource.root,
    })

    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "AWAITING_INTEGRATION", "verified")
    const record = persistence.getRecord(observed.repairId!)!
    expect(record.verification?.reproduced).toBe(true)
    expect(record.verification?.reproduction?.passedAfter).toBe(true)
    expect(record.commitSha).toBe("abc123def456")
    expect(record.riskClass).toBe("low")
    expect(record.finalOutcome).toBe("verified_patch_awaiting_integration")
    expect(record.completedAt).toBeTruthy()

    const kinds = persistence.getEvents(observed.repairId!).map((event) => event.kind)
    expect(kinds).toContain("verified")
    expect(kinds).toContain("awaiting_integration")
    expect(notices.some((notice) => notice.kind === "repair_verified")).toBe(true)
  })

  test("failed repairs retry within the attempt budget then enter cooldown and suppress duplicates", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({
      fixture: fixtureSource,
      dispatcher,
      maxAttempts: 2,
      cooldownMs: 60_000,
    })

    const observed = coordinator.observe(defect("argus.component.retry"))
    await waitFor(() => dispatcher.requests.length === 1, "first attempt")
    dispatcher.resolve(0, { outcome: "failed", error: "fixer crashed" })
    await waitFor(() => dispatcher.requests.length === 2, "retry attempt")
    dispatcher.resolve(1, { outcome: "failed", error: "fixer crashed again" })
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "FAILED", "failed terminal")

    const record = persistence.getRecord(observed.repairId!)!
    expect(record.attempts).toBe(2)
    expect(record.finalOutcome).toBe("failed")
    expect(persistence.getEvents(observed.repairId!).map((event) => event.kind)).toContain("retry")

    const suppressed = coordinator.observe(defect("argus.component.retry"))
    expect(suppressed.suppressed).toBe(true)
    expect(suppressed.reason).toBe("repair cooldown active")
    expect(dispatcher.requests).toHaveLength(2)
  })

  test("dispatch backpressure cancels beyond the pending limit instead of growing unboundedly", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({
      fixture: fixtureSource,
      dispatcher,
      maxConcurrent: 1,
      maxPending: 1,
    })

    coordinator.observe(defect("argus.component.one"))
    await waitFor(() => dispatcher.requests.length === 1, "first dispatch")
    const queued = coordinator.observe(defect("argus.component.two"))
    expect(queued.queued).toBe(true)
    const dropped = coordinator.observe(defect("argus.component.three"))
    expect(dropped.suppressed).toBe(true)
    expect(dropped.reason).toBe("backpressure")
    const droppedRecord = persistence.getRecord(dropped.repairId!)!
    expect(droppedRecord.status).toBe("CANCELLED")
    expect(droppedRecord.finalOutcome).toBe("dispatch_backpressure")

    dispatcher.resolve(0, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => dispatcher.requests.length === 2, "second dispatch after drain")
    dispatcher.resolve(1, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => coordinator.getRecord(queued.repairId!)?.status === "UNCONFIRMED", "second done")
  })
})

describe("additional safeguards", () => {
  test("a recurring UNCONFIRMED defect is suppressed by cooldown instead of respawning fixers", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({
      fixture: fixtureSource,
      dispatcher,
      maxAttempts: 1,
      cooldownMs: 60_000,
    })
    const first = coordinator.observe(defect("argus.component.unconfirmed"))
    await waitFor(() => dispatcher.requests.length === 1, "first dispatch")
    dispatcher.resolve(0, { outcome: "unconfirmed", error: "could not reproduce" })
    await waitFor(() => coordinator.getRecord(first.repairId!)?.status === "UNCONFIRMED", "unconfirmed")

    const second = coordinator.observe(defect("argus.component.unconfirmed"))
    expect(second.suppressed).toBe(true)
    expect(second.reason).toBe("repair cooldown active")
    expect(dispatcher.requests).toHaveLength(1)
    expect(persistence.listRecords({ fingerprint: persistence.getRecord(first.repairId!)!.fingerprint })).toHaveLength(1)
    coordinator.shutdown()
  })

  test("rejected and escalated repairs enter cooldown and suppress a second identical observation", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({
      fixture: fixtureSource,
      dispatcher,
      maxAttempts: 1,
      cooldownMs: 60_000,
    })

    const rejected = coordinator.observe(defect("argus.component.rejected"))
    await waitFor(() => dispatcher.requests.length === 1, "rejected repair dispatch")
    dispatcher.resolve(0, { outcome: "rejected", error: "patch rejected by verification" })
    await waitFor(() => coordinator.getRecord(rejected.repairId!)?.status === "REJECTED", "rejected terminal")
    expect(persistence.getRecord(rejected.repairId!)!.finalOutcome).toBe("rejected_by_verification")

    const rejectedAgain = coordinator.observe(defect("argus.component.rejected"))
    expect(rejectedAgain.suppressed).toBe(true)
    expect(rejectedAgain.reason).toBe("repair cooldown active")
    expect(dispatcher.requests).toHaveLength(1)

    const escalated = coordinator.observe(defect("argus.component.escalated"))
    await waitFor(() => dispatcher.requests.length === 2, "escalated repair dispatch")
    dispatcher.resolve(1, {
      outcome: "escalated",
      escalation: {
        findingId: "finding-cooldown",
        failureId: "failure-cooldown",
        rootCause: "proposed change touches protected authorization code",
        affectedComponent: "argus.component.escalated",
        impact: "could change access control behaviour",
        severity: "high",
        diagnosticEvidence: {},
        proposedCorrection: "none",
        riskClassification: "high",
        filesOrInterfaces: ["Argus-Tui/packages/opencode/src/argus/authority.ts"],
        reasonForEscalation: "high risk protected path",
        reproductionEvidence: "not attempted",
        recommendedNextAction: "authority review",
      },
    })
    await waitFor(() => coordinator.getRecord(escalated.repairId!)?.status === "ESCALATED", "escalated terminal")
    expect(persistence.getRecord(escalated.repairId!)!.coordinatorDecision).toBe("pending")

    const escalatedAgain = coordinator.observe(defect("argus.component.escalated"))
    expect(escalatedAgain.suppressed).toBe(true)
    expect(escalatedAgain.reason).toBe("repair cooldown active")
    expect(dispatcher.requests).toHaveLength(2)
    coordinator.shutdown()
  })

  test("shutdown immediately after observe cancels before the scheduled microtask runs", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator, persistence } = makeCoordinator({ fixture: fixtureSource, dispatcher })

    const observed = coordinator.observe(defect("argus.component.shutdown-race"))
    expect(observed.repairId).toBeTruthy()
    // Shut down synchronously before the queued dispatch microtask can execute.
    coordinator.shutdown()

    await Promise.resolve()
    await Bun.sleep(10)
    const record = persistence.getRecord(observed.repairId!)!
    expect(record.status).toBe("CANCELLED")
    expect(record.finalOutcome).toBe("cancelled_shutdown")
    expect(persistence.getEvents(observed.repairId!).map((event) => event.kind)).toContain("cancelled")
    expect(dispatcher.requests).toHaveLength(0)
  })

  test("a disabled coordinator never touches persistence", () => {
    class CountingPersistence implements RepairPersistence {
      calls = 0
      saveRecord(): void {
        this.calls++
        throw new Error("persistence must not be touched when disabled")
      }
      getRecord(): never {
        this.calls++
        throw new Error("persistence must not be touched when disabled")
      }
      listRecords(): never {
        this.calls++
        throw new Error("persistence must not be touched when disabled")
      }
      appendEvent(): void {
        this.calls++
        throw new Error("persistence must not be touched when disabled")
      }
      getEvents(): never {
        this.calls++
        throw new Error("persistence must not be touched when disabled")
      }
    }
    const persistence = new CountingPersistence()
    const coordinator = new RepairCoordinator({
      persistence,
      enabled: false,
      sourceResolver: () => ({ ok: false, reason: "unused" }),
      notify: () => {},
    })
    const observed = coordinator.observe(defect("argus.component.disabled"))
    expect(observed.ignored).toBe(true)
    expect(observed.reason).toBe("self-repair disabled")
    expect(observed.repairId).toBeNull()
    expect(coordinator.status().enabled).toBe(false)
    expect(persistence.calls).toBe(0)
    coordinator.shutdown()
  })

  test("ARGUS_SELF_REPAIR_WORKER disables a coordinator constructed without explicit enabled", () => {
    const previousWorker = process.env.ARGUS_SELF_REPAIR_WORKER
    const previousNodeEnv = process.env.NODE_ENV
    const previousSelfRepair = process.env.ARGUS_SELF_REPAIR
    try {
      process.env.ARGUS_SELF_REPAIR_WORKER = "1"
      process.env.NODE_ENV = "production"
      delete process.env.ARGUS_SELF_REPAIR
      const coordinator = new RepairCoordinator({ persistence: new MemoryRepairPersistence() })
      expect(coordinator.status().enabled).toBe(false)
      coordinator.shutdown()
    } finally {
      if (previousWorker === undefined) delete process.env.ARGUS_SELF_REPAIR_WORKER
      else process.env.ARGUS_SELF_REPAIR_WORKER = previousWorker
      if (previousNodeEnv === undefined) delete process.env.NODE_ENV
      else process.env.NODE_ENV = previousNodeEnv
      if (previousSelfRepair === undefined) delete process.env.ARGUS_SELF_REPAIR
      else process.env.ARGUS_SELF_REPAIR = previousSelfRepair
    }
  })

  test("a worker claiming verified without valid verification evidence is treated as failed", async () => {
    const fixtureSource = fixture()
    const dispatcher = new FakeDispatcher()
    const { coordinator } = makeCoordinator({ fixture: fixtureSource, dispatcher, maxAttempts: 1 })
    const observed = coordinator.observe(defect("argus.component.bogus"))
    await waitFor(() => dispatcher.requests.length === 1, "dispatch")
    dispatcher.resolve(0, {
      outcome: "verified",
      commitSha: "deadbeef",
      riskClass: "low",
      changedFiles: ["a.ts"],
      regressionTests: ["a.test.ts"],
      // no verification evidence
    })
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "FAILED", "bogus verified rejected")
    const record = coordinator.getRecord(observed.repairId!)!
    expect(record.lastError).toContain("without valid verification evidence")
    expect(record.status).not.toBe("AWAITING_INTEGRATION")
    coordinator.shutdown()
  })

  test("repair notifications are delivered non-blockingly as a TUI toast event", async () => {
    const { notifyRepair, buildNotice, subscribeRepairNotices } = await import("../../../src/argus/self-maintenance")
    const { GlobalBus } = await import("../../../src/bus/global")
    const notices: any[] = []
    const events: any[] = []
    const unsubscribe = subscribeRepairNotices((notice) => notices.push(notice))
    const onEvent = (event: any) => events.push(event)
    GlobalBus.on("event", onEvent)
    try {
      notifyRepair(buildNotice("repair_started", "rep-1", "investigating internal defect"))
    } finally {
      GlobalBus.off("event", onEvent)
      unsubscribe()
    }
    expect(notices).toHaveLength(1)
    expect(notices[0].kind).toBe("repair_started")
    expect(notices[0].variant).toBe("info")
    expect(events.some((event) => event.payload?.type === "tui.toast.show")).toBe(true)
    expect(events.some((event) => event.payload?.properties?.title)).toBe(true)
  })
})

describe("repair record persistence (SM-15)", () => {
  test("repair records and lifecycle events round-trip through the root argus.db store", () => {
    const dir = mkdtempSync(join(tmpdir(), "argus-selfrepair-db-"))
    tempDirs.push(dir)
    const store = new EngagementStore(join(dir, "argus.db"))
    try {
      const persistence = new EngagementRepairPersistence(store)
      const record: RepairRecord = {
        id: "rep-db-1",
        failureId: "fail-db-1",
        fingerprint: "fp-1",
        engagementId: "ENG-DB-1",
        runId: "run-1",
        component: "argus.planner.executor",
        errorType: "TypeError",
        status: "AWAITING_INTEGRATION",
        fixerIdentity: "self-repair-worker",
        sourceRepo: "/tmp/source",
        baseSha: "deadbeef",
        repairBranch: "repair/self-maintenance-rep-db-1",
        worktreePath: "/tmp/wt",
        rootCause: "wrong operator",
        riskClass: "low",
        changedFiles: ["a.ts", "a.test.ts"],
        regressionTests: ["a.test.ts"],
        verification: {
          reproduced: true,
          reproduction: { command: "bun test a.test.ts", failedBefore: true, passedAfter: true },
          checks: [{ name: "regression-test", command: "bun test a.test.ts", exitCode: 0, passed: true }],
        },
        commitSha: "c0ffee",
        escalationStatus: "none",
        occurrences: 3,
        attempts: 1,
        createdAt: 1000,
        updatedAt: 2000,
        dispatchedAt: 1500,
        completedAt: 2000,
      }
      persistence.saveRecord(record)
      const loaded = persistence.getRecord("rep-db-1")
      expect(loaded).not.toBeNull()
      expect(loaded!.status).toBe("AWAITING_INTEGRATION")
      expect(loaded!.changedFiles).toEqual(["a.ts", "a.test.ts"])
      expect(loaded!.verification?.reproduction?.passedAfter).toBe(true)
      expect(loaded!.occurrences).toBe(3)
      expect(loaded!.commitSha).toBe("c0ffee")

      persistence.saveRecord({ ...record, status: "FAILED", finalOutcome: "failed", lastError: "boom" })
      expect(persistence.listRecords({ status: "FAILED" })).toHaveLength(1)
      expect(persistence.listRecords({ fingerprint: "fp-1" })[0].status).toBe("FAILED")

      persistence.appendEvent("rep-db-1", "detected", "detected", { component: "argus.planner.executor" })
      persistence.appendEvent("rep-db-1", "failed", "boom")
      const events = persistence.getEvents("rep-db-1")
      // Events appended in the same millisecond tie-break on a random id in
      // EngagementStore, so assert membership rather than insertion order.
      expect(events).toHaveLength(2)
      expect(events.map((event) => event.kind).sort()).toEqual(["detected", "failed"])
      expect(events.find((event) => event.kind === "detected")?.metadata?.component).toBe("argus.planner.executor")

      persistence.appendAuditLog?.("ENG-DB-1", "SELF_REPAIR_ESCALATED", "escalation", { findingId: "f-1" })
      const audit = store.getAuditLog("ENG-DB-1")
      expect(audit.some((entry) => entry.eventType === "SELF_REPAIR_ESCALATED")).toBe(true)
    } finally {
      store.close()
    }
  })
})
