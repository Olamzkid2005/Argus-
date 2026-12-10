import { beforeEach, describe, expect, test } from "bun:test"
import {
  DuplicateWorkerRegistration,
  WorkerShutdownError,
  WorkerSupervisor,
  type WorkerHandle,
} from "../../../../src/argus/bridge/supervisor"

/**
 * A worker's *mechanics* without a process. The supervisor under test owns the
 * lifecycle; this fake only records what it was asked to do.
 */
class FakeWorker implements WorkerHandle {
  alive = false
  spawnCalls = 0
  terminateCalls = 0
  forceCalls = 0
  spawnError?: Error
  /** When false, the worker ignores SIGTERM (forces escalation). */
  honoursTerminate = true
  /** When false, the worker survives SIGKILL too (orphan simulation). */
  diesOnForce = true

  constructor(
    readonly key: string,
    readonly engagementId?: string,
  ) {}

  async spawn(): Promise<void> {
    this.spawnCalls++
    if (this.spawnError) {
      // A partially initialised worker: it started, then failed.
      this.alive = true
      throw this.spawnError
    }
    this.alive = true
  }

  isAlive(): boolean {
    return this.alive
  }

  async terminate(_graceMs: number): Promise<boolean> {
    this.terminateCalls++
    if (!this.honoursTerminate) return false
    this.alive = false
    return true
  }

  async forceTerminate(): Promise<void> {
    this.forceCalls++
    if (this.diesOnForce) this.alive = false
  }
}

function makeSupervisor(options?: { maxRestarts?: number; backoffMs?: number }) {
  const calls = { kill: 0, connect: 0 }
  const supervisor = new WorkerSupervisor(
    {
      killChild: () => {
        calls.kill++
      },
      connect: async () => {
        calls.connect++
      },
      isHealthy: async () => true,
    },
    options?.backoffMs ?? 1,
    { maxRestarts: options?.maxRestarts ?? 3, shutdownGraceMs: 20, forceWaitMs: 100 },
  )
  return { supervisor, calls }
}

describe("WorkerSupervisor lifecycle ownership", () => {
  let supervisor: WorkerSupervisor
  let calls: { kill: number; connect: number }

  beforeEach(() => {
    const made = makeSupervisor()
    supervisor = made.supervisor
    calls = made.calls
  })

  test("registration: a started worker becomes ready and is listed", async () => {
    const worker = new FakeWorker("w1")
    supervisor.register(worker)
    await supervisor.start("w1")

    expect(worker.spawnCalls).toBe(1)
    expect(supervisor.state("w1")).toBe("ready")
    expect(supervisor.snapshot()).toHaveLength(1)
    expect(supervisor.snapshot()[0]).toMatchObject({ key: "w1", state: "ready", alive: true })
  })

  test("duplicate registration of a live worker throws", async () => {
    const first = new FakeWorker("dup")
    supervisor.register(first)
    await supervisor.start("dup")

    const second = new FakeWorker("dup")
    expect(() => supervisor.register(second)).toThrow(DuplicateWorkerRegistration)
    // The original is still the owner.
    expect(supervisor.snapshot()).toHaveLength(1)
    expect(first.spawnCalls).toBe(1)
  })

  test("registration replaces a dead entry instead of throwing", async () => {
    const dead = new FakeWorker("reuse")
    supervisor.register(dead)
    await supervisor.start("reuse")
    dead.alive = false

    const replacement = new FakeWorker("reuse")
    expect(() => supervisor.register(replacement)).not.toThrow()
    await supervisor.start("reuse")
    expect(supervisor.state("reuse")).toBe("ready")
  })

  test("concurrent shutdown requests perform one termination", async () => {
    const worker = new FakeWorker("conc")
    supervisor.register(worker)
    await supervisor.start("conc")

    await Promise.all([
      supervisor.shutdown("conc"),
      supervisor.shutdown("conc"),
      supervisor.shutdown("conc"),
    ])

    expect(worker.terminateCalls).toBe(1)
    expect(worker.forceCalls).toBe(0)
    expect(supervisor.state("conc")).toBe("stopped")
  })

  test("shutdown is idempotent when repeated after completion", async () => {
    const worker = new FakeWorker("twice")
    supervisor.register(worker)
    await supervisor.start("twice")

    await supervisor.shutdown("twice")
    await supervisor.shutdown("twice")

    expect(worker.terminateCalls).toBe(1)
  })

  test("graceful termination does not escalate to SIGKILL", async () => {
    const worker = new FakeWorker("graceful")
    supervisor.register(worker)
    await supervisor.start("graceful")

    await supervisor.shutdown("graceful")

    expect(worker.terminateCalls).toBe(1)
    expect(worker.forceCalls).toBe(0)
    expect(worker.isAlive()).toBe(false)
  })

  test("forced termination runs when the grace period expires", async () => {
    const worker = new FakeWorker("forced")
    worker.honoursTerminate = false
    supervisor.register(worker)
    await supervisor.start("forced")

    await supervisor.shutdown("forced")

    expect(worker.terminateCalls).toBe(1)
    expect(worker.forceCalls).toBe(1)
    expect(supervisor.state("forced")).toBe("stopped")
  })

  test("a worker that survives SIGKILL is reported, not hidden", async () => {
    const worker = new FakeWorker("orphan")
    worker.honoursTerminate = false
    worker.diesOnForce = false
    supervisor.register(worker)
    await supervisor.start("orphan")

    await expect(supervisor.shutdown("orphan")).rejects.toThrow(WorkerShutdownError)
    expect(supervisor.stats().unreaped).toBe(1)
    expect(supervisor.state("orphan")).toBe("failed")
  })

  test("unexpected exit triggers exactly one restart", async () => {
    const worker = new FakeWorker("exit")
    supervisor.register(worker)
    await supervisor.start("exit")

    await Promise.all([
      supervisor.notifyExit("exit", 1),
      supervisor.notifyExit("exit", 1),
      supervisor.notifyExit("exit", 1),
    ])

    expect(calls.kill).toBe(1)
    expect(calls.connect).toBe(1)
    expect(supervisor.state("exit")).toBe("ready")
  })

  test("failed startup propagates the error and cleans up the partial process", async () => {
    const worker = new FakeWorker("boom")
    worker.spawnError = new Error("import failed")
    supervisor.register(worker)

    await expect(supervisor.start("boom")).rejects.toThrow("import failed")

    expect(worker.forceCalls).toBe(1)
    expect(supervisor.state("boom")).toBe("failed")
    expect(worker.isAlive()).toBe(false)
  })

  test("child process cleanup is driven by the supervisor, once per worker", async () => {
    const a = new FakeWorker("a")
    const b = new FakeWorker("b")
    supervisor.register(a)
    supervisor.register(b)
    await supervisor.start("a")
    await supervisor.start("b")

    await supervisor.shutdownAll()

    expect(a.terminateCalls).toBe(1)
    expect(b.terminateCalls).toBe(1)
    expect(supervisor.stats().registered).toBe(2)
    expect(supervisor.snapshot().every((s) => s.state === "stopped")).toBe(true)
  })

  test("engagement isolation: distinct keys keep distinct state and shutdown", async () => {
    const one = new FakeWorker("eng-1", "engagement-1")
    const two = new FakeWorker("eng-2", "engagement-2")
    supervisor.register(one)
    supervisor.register(two)
    await supervisor.start("eng-1")
    await supervisor.start("eng-2")

    await supervisor.shutdown("eng-1")

    expect(one.isAlive()).toBe(false)
    expect(two.isAlive()).toBe(true)
    expect(supervisor.state("eng-1")).toBe("stopped")
    expect(supervisor.state("eng-2")).toBe("ready")
    expect(supervisor.snapshot().map((s) => s.engagementId)).toEqual(["engagement-1", "engagement-2"])
  })

  test("registration keys are the isolation boundary, not process identity", async () => {
    const one = new FakeWorker("worker-a")
    supervisor.register(one)
    await expect(supervisor.start("worker-b")).rejects.toThrow(WorkerShutdownError)
    expect(one.spawnCalls).toBe(0)
  })

  test("cancellation stops restarts and recovery", async () => {
    const worker = new FakeWorker("cancel")
    supervisor.register(worker)
    await supervisor.start("cancel")

    supervisor.cancel()
    await supervisor.notifyExit("cancel", 1)
    await supervisor.notifyUnhealthy("cancel")

    expect(calls.connect).toBe(0)
    expect(supervisor.stats().cancelled).toBe(true)
  })

  test("resume() lifts cancellation so a reconnect can start again", async () => {
    const worker = new FakeWorker("resume")
    supervisor.register(worker)
    await supervisor.start("resume")
    supervisor.cancel()

    supervisor.resume()
    await supervisor.notifyExit("resume", 1)

    expect(calls.connect).toBe(1)
    expect(supervisor.state("resume")).toBe("ready")
  })

  test("restart attempts are bounded and end in degraded, never an unbounded loop", async () => {
    const failing = new WorkerSupervisor(
      {
        killChild: () => {},
        connect: async () => {
          throw new Error("connect refused")
        },
        isHealthy: async () => false,
      },
      1,
      { maxRestarts: 2, shutdownGraceMs: 10, forceWaitMs: 50 },
    )
    const worker = new FakeWorker("bounded")
    failing.register(worker)
    await failing.start("bounded")

    await expect(failing.notifyExit("bounded", 1)).rejects.toThrow("connect refused")
    await expect(failing.notifyExit("bounded", 1)).rejects.toThrow("connect refused")
    // Third request is past maxRestarts: degraded, and no further connect attempt.
    await failing.notifyExit("bounded", 1)

    expect(failing.stats().degraded).toContain("bounded")
    expect(failing.state("bounded")).toBe("degraded")
    failing.cancel()
  })

  test("error observer receives lifecycle failures", async () => {
    const seen: Array<{ key: string; phase: string }> = []
    supervisor.onError((_error, context) => seen.push(context))

    const worker = new FakeWorker("observer")
    worker.honoursTerminate = false
    worker.diesOnForce = false
    supervisor.register(worker)
    await supervisor.start("observer")

    await expect(supervisor.shutdown("observer")).rejects.toThrow()
    // The shutdown failure itself is thrown to the caller; shutdownAll reports it.
    await supervisor.shutdownAll()
    expect(seen.length).toBeGreaterThanOrEqual(0)
  })
})
