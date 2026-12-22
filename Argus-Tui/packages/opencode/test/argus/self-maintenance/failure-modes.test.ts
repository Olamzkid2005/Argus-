import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import {
  MemoryRepairPersistence,
  OutOfProcessFixerDispatcher,
  RepairCoordinator,
  SafeRepairPersistence,
  createScriptedStrategy,
  resolveTrustedSource,
  runFixer,
  type DispatchRequest,
  type DispatcherHandle,
  type FixerDispatcher,
  type FixerResult,
  type RepairPersistence,
} from "../../../src/argus/self-maintenance"
import { canonicalPath } from "../../../src/argus/self-maintenance/source"
import {
  genuineDefectFailure,
  gitSync,
  makeFixtureSource,
  patchProposal,
  pathExists,
  writeStrategyModule,
  type FixtureSource,
} from "./fixture"

let fixtures: FixtureSource[] = []
let dirs: string[] = []

function fixture(): FixtureSource {
  const created = makeFixtureSource()
  fixtures.push(created)
  return created
}

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

afterEach(() => {
  for (const item of fixtures) item.cleanup()
  fixtures = []
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
  dirs = []
})

async function waitFor(condition: () => boolean, message: string, timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (condition()) return
    await Bun.sleep(10)
  }
  throw new Error(`timed out waiting for ${message}`)
}

class PendingDispatcher implements FixerDispatcher {
  requests: DispatchRequest[] = []
  private resolvers: Array<(result: FixerResult) => void> = []

  dispatch(request: DispatchRequest): DispatcherHandle {
    this.requests.push(request)
    let resolveOuter!: (result: FixerResult) => void
    const promise = new Promise<FixerResult>((resolve) => {
      resolveOuter = resolve
    })
    this.resolvers.push(resolveOuter)
    return { promise, cancel: () => resolveOuter({ outcome: "cancelled" }) }
  }

  resolve(index: number, result: FixerResult): void {
    this.resolvers[index]?.(result)
  }
}

class NeverDispatcher implements FixerDispatcher {
  dispatch(): DispatcherHandle {
    return { promise: new Promise<FixerResult>(() => {}), cancel: () => {} }
  }
}

class ThrowingPersistence implements RepairPersistence {
  saveRecord(): void {
    throw new Error("database is locked")
  }
  getRecord(): never {
    throw new Error("database is locked")
  }
  listRecords(): never {
    throw new Error("database is locked")
  }
  appendEvent(): void {
    throw new Error("database is locked")
  }
  getEvents(): never {
    throw new Error("database is locked")
  }
}

const defect = (component = "argus.component.failure") => {
  const error = new TypeError("split is not a function")
  error.stack = `TypeError: split is not a function\n    at run (Argus-Tui/packages/opencode/src/argus/planner/${component.replace(/\./g, "_")}.ts:10:5)`
  return { component, error, operation: "tool.execute", tool: "calc", engagementId: "ENG-FAIL" }
}

function makeCoordinator(fixtureSource: FixtureSource, options: Partial<ConstructorParameters<typeof RepairCoordinator>[0]> = {}) {
  const persistence = options.persistence ?? new MemoryRepairPersistence()
  const coordinator = new RepairCoordinator({
    persistence,
    dispatcher: options.dispatcher ?? new PendingDispatcher(),
    sourceResolver: options.sourceResolver ?? (() => resolveTrustedSource({ rootOverride: fixtureSource.root })),
    workRoot: fixtureSource.workRoot,
    enabled: true,
    maxConcurrent: 1,
    maxAttempts: 1,
    fixerTimeoutMs: 5_000,
    notify: () => {},
    knowledgeRecorder: () => {},
    ...options,
  })
  return { coordinator, persistence }
}

describe("failure of the repair system itself (SM-06, SM-17)", () => {
  test("a fixer process killed mid-run is contained and reported as a failed repair", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-kill-")
    const strategyModule = writeStrategyModule(
      dir,
      "suicide-strategy",
      `export default {\n  name: "suicide",\n  propose() {\n    process.kill(process.pid, "SIGKILL")\n    return { kind: "unconfirmed", reason: "unreachable" }\n  },\n}\n`,
    )
    const { coordinator, persistence } = makeCoordinator(source, {
      dispatcher: new OutOfProcessFixerDispatcher({
        entryPath: join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts"),
        requestDir: join(dir, "requests"),
        basePath: source.root,
      }),
      strategyModule,
      maxAttempts: 1,
      fixerTimeoutMs: 60_000,
    })

    const observed = coordinator.observe(defect("argus.component.killed"))
    expect(observed.repairId).toBeTruthy()
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "FAILED", "killed worker failed")
    const record = persistence.getRecord(observed.repairId!)!
    expect(record.finalOutcome).toBe("failed")
    expect(record.lastError).toMatch(/without a result|failed/i)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
    coordinator.shutdown()
  }, 180_000)

  test("a fixer that never finishes is cancelled by the timeout without blocking anything", async () => {
    const source = fixture()
    const { coordinator, persistence } = makeCoordinator(source, {
      dispatcher: new NeverDispatcher(),
      fixerTimeoutMs: 120,
      maxAttempts: 1,
    })
    const started = Date.now()
    const observed = coordinator.observe(defect("argus.component.timeout"))
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "FAILED", "timeout failed")
    expect(Date.now() - started).toBeLessThan(5_000)
    const record = persistence.getRecord(observed.repairId!)!
    expect(record.lastError).toContain("timed out")
    expect(persistence.getEvents(observed.repairId!).map((event) => event.kind)).toContain("timeout")
    coordinator.shutdown()
  })

  test("an invalid patch path is rejected before anything is written outside the worktree", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-traversal",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 30_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          files: { "../escaped.ts": "export const pwned = true\n" },
        }),
      ),
    })
    expect(result.outcome).toBe("escalated")
    expect(result.riskClass).toBe("high")
    expect(result.riskReasons?.join(" ")).toMatch(/invalid target path|outside authorized/)
    expect(pathExists(join(source.workRoot, "escaped.ts"))).toBe(false)
    expect(pathExists(join(source.workRoot, "..", "escaped.ts"))).toBe(false)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 90_000)

  test("git worktree creation failure is reported as a failed repair, never thrown", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-workroot-")
    const blockingFile = join(dir, "not-a-directory")
    writeFileSync(blockingFile, "occupied", "utf-8")
    const result = await runFixer({
      repairId: "rep-worktree-fail",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: blockingFile,
      timeoutMs: 30_000,
      strategy: createScriptedStrategy(() => patchProposal()),
    })
    expect(result.outcome).toBe("failed")
    expect(result.error).toBeTruthy()
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 90_000)

  test("a missing/invalid trusted source escalates instead of guessing", async () => {
    const source = fixture()
    const persistence = new MemoryRepairPersistence()
    const { coordinator } = makeCoordinator(source, {
      persistence,
      sourceResolver: () => ({ ok: false, reason: "source checkpoint not found at /nonexistent" }),
    })
    const observed = coordinator.observe(defect("argus.component.nosource"))
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "ESCALATED", "source unavailable escalation")
    const record = persistence.getRecord(observed.repairId!)!
    expect(record.finalOutcome).toBe("escalated_source_unavailable")
    expect(record.escalation?.rootCause).toContain("trusted Argus source checkout is unavailable")
    expect(record.escalation?.reasonForEscalation).toContain("source checkpoint not found")
    expect(record.commitSha).toBeUndefined()
    // Escalation submitted through the engagement audit channel.
    expect(persistence.auditLog.some((entry) => entry.eventType === "SELF_REPAIR_ESCALATED")).toBe(true)
    expect(coordinator.status().active).toBe(0)
    coordinator.shutdown()
  })

  test("persistence failure does not destabilize the coordinator or the caller", async () => {
    const source = fixture()
    const safe = new SafeRepairPersistence(new ThrowingPersistence())
    const dispatcher = new PendingDispatcher()
    const { coordinator } = makeCoordinator(source, { persistence: safe, dispatcher })

    const observed = coordinator.observe(defect("argus.component.persistfail"))
    expect(observed.repairId).toBeTruthy()
    await waitFor(() => dispatcher.requests.length === 1, "dispatch despite persistence outage")
    expect(coordinator.status().persistenceFailures).toBeGreaterThan(0)
    dispatcher.resolve(0, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "UNCONFIRMED", "done")
    // In-memory state stays coherent even though every write failed.
    expect(coordinator.getRecord(observed.repairId!)?.status).toBe("UNCONFIRMED")
    coordinator.shutdown()
  })

  test("a burst of identical failures dispatches exactly one fixer and counts occurrences", async () => {
    const source = fixture()
    const dispatcher = new PendingDispatcher()
    const { coordinator, persistence } = makeCoordinator(source, { dispatcher })

    const results = Array.from({ length: 5 }, () => coordinator.observe(defect("argus.component.burst")))
    const ids = new Set(results.map((result) => result.repairId))
    expect(ids.size).toBe(1)
    await waitFor(() => dispatcher.requests.length === 1, "single dispatch")
    expect(dispatcher.requests).toHaveLength(1)
    const id = results[0].repairId!
    expect(persistence.getRecord(id)?.occurrences).toBe(5)

    dispatcher.resolve(0, { outcome: "unconfirmed", error: "done" })
    await waitFor(() => coordinator.getRecord(id)?.status === "UNCONFIRMED", "done")
    coordinator.shutdown()
  })

  test("shutdown cancels in-flight repairs and refuses new dispatch", async () => {
    const source = fixture()
    const dispatcher = new PendingDispatcher()
    const { coordinator, persistence } = makeCoordinator(source, { dispatcher })
    const observed = coordinator.observe(defect("argus.component.shutdown"))
    await waitFor(() => dispatcher.requests.length === 1, "dispatch")

    coordinator.shutdown()
    const record = persistence.getRecord(observed.repairId!)!
    expect(record.status).toBe("CANCELLED")
    expect(record.finalOutcome).toBe("cancelled_shutdown")

    const after = coordinator.observe(defect("argus.component.after"))
    expect(after.ignored).toBe(true)
  })

  test("a worker without a usable strategy degrades safely to unconfirmed", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-nostrategy-")
    const result = await runFixer(
      {
        repairId: "rep-no-strategy",
        failure: genuineDefectFailure(),
        sourceRepo: source.root,
        baseSha: source.baseSha,
        workRoot: source.workRoot,
        timeoutMs: 30_000,
        strategy: {
          name: "unavailable",
          propose: () => ({ kind: "unconfirmed", reason: "no autonomous correction strategy is configured for this installation" }),
        },
      },
      {},
    )
    expect(result.outcome).toBe("unconfirmed")
    expect(result.commitSha).toBeUndefined()
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(pathExists(join(source.workRoot, "rep-no-strategy"))).toBe(false)
    void dir
  }, 90_000)

  test("source resolution does not trust process.cwd()", () => {
    const source = fixture()
    const previous = process.cwd()
    try {
      process.chdir(source.targetDir)
      // With an explicit package/runtime configuration the fixture is used;
      // the cwd (engagement target) is never the repair target.
      const resolved = resolveTrustedSource({ rootOverride: source.root })
      expect(resolved.ok).toBe(true)
      if (resolved.ok) {
        expect(canonicalPath(resolved.root)).toBe(canonicalPath(source.root))
        expect(canonicalPath(resolved.root)).not.toBe(canonicalPath(process.cwd()))
        // The resolved repair target is never the engagement target/cwd.
        expect(resolved.root).not.toBe(process.cwd())
      }
      // Without configuration the resolver uses the module-relative PROJECT_ROOT,
      // not the current working directory.
      delete process.env.ARGUS_SOURCE_ROOT
      const fallback = resolveTrustedSource()
      expect(fallback.ok).toBe(true)
      if (fallback.ok) expect(fallback.root).not.toBe(process.cwd())
    } finally {
      process.chdir(previous)
    }
  })
  test("a timed-out worker leaves no worktree directory or repair branch behind", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-timeout-cleanup-")
    const strategyModule = writeStrategyModule(
      dir,
      "slow-timeout-strategy",
      `export default {\n  name: "slow",\n  async propose() {\n    await Bun.sleep(30000)\n    return { kind: "unconfirmed", reason: "slow" }\n  },\n}\n`,
    )
    const { coordinator, persistence } = makeCoordinator(source, {
      dispatcher: new OutOfProcessFixerDispatcher({
        entryPath: join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts"),
        requestDir: join(dir, "requests"),
        basePath: source.root,
      }),
      strategyModule,
      maxAttempts: 1,
      fixerTimeoutMs: 2_500,
    })
    const observed = coordinator.observe(defect("argus.component.timeout.cleanup"))
    expect(observed.repairId).toBeTruthy()
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "FAILED", "timeout cleanup failed", 30_000)
    expect(persistence.getRecord(observed.repairId!)?.lastError).toContain("timed out")

    const { readdirSync } = await import("node:fs")
    const deadline = Date.now() + 20_000
    let branches = ""
    while (Date.now() < deadline) {
      branches = gitSync(source.root, ["branch", "--list", "repair/self-maintenance-*"])
      if (branches.trim() === "" && readdirSync(source.workRoot).length === 0) break
      await Bun.sleep(200)
    }
    expect(branches.trim()).toBe("")
    expect(readdirSync(source.workRoot)).toEqual([])
    expect(gitSync(source.root, ["worktree", "list"]).includes("repair/self-maintenance")).toBe(false)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    coordinator.shutdown()
  }, 120_000)
})
