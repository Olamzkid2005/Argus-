import { describe, expect, test } from "bun:test"
import { eq } from "drizzle-orm"
import { Effect, Exit, Layer } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { DurableJobJournal } from "@/background/journal"
import { BackgroundJob } from "@/background/job"
import { DurableJobTable } from "@/background/sql"
import { InstanceRef } from "@/effect/instance-ref"
import type { InstanceContext } from "@/project/instance-context"
import { testEffect } from "../lib/effect"
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import os from "node:os"
import path from "node:path"

const database = Database.defaultLayer
const journal = DurableJobJournal.layer.pipe(Layer.provide(database))
const background = BackgroundJob.layer.pipe(Layer.provide(journal))
const layer = Layer.mergeAll(background, journal, database)
const it = testEffect(layer)

const DEAD_PID = 2_147_483_647

/**
 * Minimal InstanceContext for effects that only consume `directory` through
 * InstanceState (BackgroundJob keeps its in-memory state there). The cast keeps
 * the fixture honest about being a stand-in for a loaded instance.
 */
function instanceContext(directory: string): InstanceContext {
  return { directory, worktree: directory, project: { id: "prj_test", worktree: directory } } as InstanceContext
}

function provideInstance<A, E, R>(directory: string, effect: Effect.Effect<A, E, R>) {
  return effect.pipe(Effect.provideService(InstanceRef, instanceContext(directory)))
}

function fileLayer(file: string) {
  const database = Database.layerFromPath(file)
  const journal = DurableJobJournal.layer.pipe(Layer.provide(database))
  const background = BackgroundJob.layer.pipe(Layer.provide(journal))
  return Layer.mergeAll(background, journal, database)
}

function runWithFile<A, E, R>(file: string, effect: Effect.Effect<A, E, R>) {
  return Effect.runPromise(
    provideInstance(path.dirname(file), effect).pipe(
      Effect.scoped,
      Effect.provide(fileLayer(file)),
    ) as Effect.Effect<A, E, never>,
  )
}

function withTempDir<T>(fn: (dir: string) => Promise<T>) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "argus-durable-job-"))
  return fn(dir).finally(() => rmSync(dir, { recursive: true, force: true }))
}

/**
 * `BackgroundJob.wait` resolves only after `settle` has persisted the terminal
 * journal row, so assertions on the row or its events read it directly — if
 * the row is still `running` here, that is a real ordering regression, not a
 * timing artifact to poll away.
 */

describe("durable job journal", () => {
  it.effect("creates and persists a queued job with ownership and session metadata", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const { db } = yield* Database.Service

      const created = yield* jobs.create({
        id: "job_create",
        type: "task",
        title: "persisted job",
        metadata: { model: "test/model", agent: "build" },
        sessionId: "ses_child",
        parentSessionId: "ses_parent",
      })

      expect(created.status).toBe("queued")
      expect(created.ownerPid).toBe(process.pid)
      expect(created.ownerToken.length).toBeGreaterThan(0)
      expect(created.startedAt).toBeUndefined()
      expect(created.timeCreated).toBeGreaterThan(0)
      expect(created.sessionId).toBe("ses_child")
      expect(created.parentSessionId).toBe("ses_parent")

      const row = yield* db.select().from(DurableJobTable).where(eq(DurableJobTable.id, "job_create")).get()
      expect(row?.status).toBe("queued")
      expect(row?.metadata).toEqual({ model: "test/model", agent: "build" })
      expect(row?.owner_pid).toBe(process.pid)

      const events = yield* jobs.events("job_create")
      expect(events.map((event) => event.kind)).toEqual(["created"])

      const again = yield* jobs.create({ id: "job_create", type: "other" })
      expect(again.type).toBe("task")
      expect((yield* jobs.events("job_create")).length).toBe(1)
    }),
  )

  it.effect("applies only valid lifecycle transitions", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service

      yield* jobs.create({ id: "job_lifecycle", type: "task" })
      expect(yield* jobs.markRunning({ id: "job_lifecycle" })).toBe(true)
      expect(yield* jobs.markRunning({ id: "job_lifecycle" })).toBe(false)
      expect(yield* jobs.complete({ id: "job_lifecycle", output: "ok" })).toBe(true)
      expect(yield* jobs.complete({ id: "job_lifecycle" })).toBe(false)

      const completed = yield* jobs.get("job_lifecycle")
      expect(completed?.status).toBe("completed")
      expect(completed?.output).toBe("ok")
      expect(completed?.completedAt).toBeGreaterThan(0)
      expect((yield* jobs.events("job_lifecycle")).map((event) => event.kind)).toEqual([
        "created",
        "started",
        "completed",
      ])

      yield* jobs.create({ id: "job_fail", type: "task" })
      yield* jobs.markRunning({ id: "job_fail" })
      expect(yield* jobs.fail({ id: "job_fail", error: "boom" })).toBe(true)
      const failed = yield* jobs.get("job_fail")
      expect(failed?.status).toBe("failed")
      expect(failed?.error).toBe("boom")
      expect(failed?.completedAt).toBeGreaterThan(0)

      yield* jobs.create({ id: "job_cancel", type: "task" })
      expect(yield* jobs.cancel("job_cancel")).toBe(true)
      expect((yield* jobs.get("job_cancel"))?.status).toBe("cancelled")
      expect(yield* jobs.cancel("job_cancel")).toBe(false)

      yield* jobs.create({ id: "job_interrupt", type: "task" })
      yield* jobs.markRunning({ id: "job_interrupt" })
      expect(yield* jobs.interrupt("job_interrupt", "process stopped")).toBe(true)
      const interrupted = yield* jobs.get("job_interrupt")
      expect(interrupted?.status).toBe("interrupted")
      expect(interrupted?.completedAt).toBeUndefined()
      expect(interrupted?.error).toBeUndefined()
      expect(interrupted?.output).toBeUndefined()
    }),
  )

  it.effect("persists parent-child job relationships", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service

      yield* jobs.create({ id: "job_parent", type: "task" })
      const child = yield* jobs.create({
        id: "job_child",
        type: "task",
        parentId: "job_parent",
        sessionId: "ses_child",
        parentSessionId: "ses_parent",
      })

      expect(child.parentId).toBe("job_parent")
      expect((yield* jobs.children("job_parent")).map((job) => job.id)).toEqual(["job_child"])

      const orphan = yield* jobs.create({ id: "job_orphan", type: "task", parentId: "job_missing" })
      expect(orphan.parentId).toBeUndefined()
      expect(yield* jobs.children("job_missing")).toEqual([])
    }),
  )

  it.effect("records one deferred event per unfinished job across repeated recovery", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service

      yield* jobs.create({ id: "job_queued", type: "task" })
      yield* jobs.create({ id: "job_running", type: "task", ownerPid: DEAD_PID })
      yield* jobs.markRunning({ id: "job_running" })

      // Simulate a different, now-dead process owning the running row: the
      // recovering service's own token must not make it look live.
      const first = yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
      expect(first.find((result) => result.job.id === "job_queued")?.action).toBe("queued")
      expect(first.find((result) => result.job.id === "job_running")?.action).toBe("interrupted")

      const second = yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
      expect(second.find((result) => result.job.id === "job_running")?.action).toBe("deferred")

      const running = yield* jobs.get("job_running")
      expect(running?.status).toBe("interrupted")
      expect(running?.recoveryAttempts).toBe(1)
      expect(running?.completedAt).toBeUndefined()
      expect(running?.error).toBeUndefined()

      const runningEvents = (yield* jobs.events("job_running")).map((event) => event.kind)
      expect(runningEvents.filter((kind) => kind === "recovered")).toHaveLength(1)
      expect(runningEvents.filter((kind) => kind === "deferred")).toHaveLength(1)

      const queuedEvents = (yield* jobs.events("job_queued")).map((event) => event.kind)
      expect(queuedEvents.filter((kind) => kind === "deferred")).toHaveLength(1)
    }),
  )

  it.effect("leaves live jobs untouched", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      yield* jobs.create({ id: "job_live", type: "task" })
      yield* jobs.markRunning({ id: "job_live" })

      const results = yield* jobs.recover({ isAlive: () => true })
      expect(results.find((result) => result.job.id === "job_live")?.action).toBe("live")
      expect((yield* jobs.get("job_live"))?.status).toBe("running")
      expect((yield* jobs.events("job_live")).map((event) => event.kind)).toEqual(["created", "started"])
    }),
  )

  it.effect("abandons interrupted jobs beyond the recovery limits", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      yield* jobs.create({ id: "job_abandon", type: "task", ownerPid: DEAD_PID })
      yield* jobs.markRunning({ id: "job_abandon" })

      const now = Date.now()
      yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token", now: () => now })
      const results = yield* jobs.recover({
        isAlive: () => false,
        ownerToken: "previous-process-token",
        now: () => now + 1000,
        maxInterruptedMs: 0,
      })
      expect(results.find((result) => result.job.id === "job_abandon")?.action).toBe("abandoned")

      const abandoned = yield* jobs.get("job_abandon")
      expect(abandoned?.status).toBe("failed")
      expect(abandoned?.error).toContain("abandoned after interruption")
      expect(abandoned?.recoveryReason).toBe("interrupted beyond recovery limits")
      expect((yield* jobs.events("job_abandon")).map((event) => event.kind)).toContain("abandoned")
    }),
  )

  it.effect("rolls back a job insert when the audit event cannot be written", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const { db } = yield* Database.Service

      yield* db.run(
        `CREATE TRIGGER fail_created_event BEFORE INSERT ON durable_job_event
         WHEN NEW.kind = 'created'
         BEGIN SELECT RAISE(ABORT, 'forced created event failure'); END;`,
      )

      const exit = yield* Effect.exit(jobs.create({ id: "job_broken", type: "task" }))
      expect(Exit.isFailure(exit)).toBe(true)
      expect(yield* db.select().from(DurableJobTable).where(eq(DurableJobTable.id, "job_broken")).get()).toBeUndefined()
      expect(yield* jobs.events("job_broken")).toEqual([])

      yield* db.run(`DROP TRIGGER fail_created_event`)

      yield* jobs.create({ id: "job_broken", type: "task" })
      yield* db.run(
        `CREATE TRIGGER fail_started_event BEFORE INSERT ON durable_job_event
         WHEN NEW.kind = 'started'
         BEGIN SELECT RAISE(ABORT, 'forced started event failure'); END;`,
      )
      expect(Exit.isFailure(yield* Effect.exit(jobs.markRunning({ id: "job_broken" })))).toBe(true)
      expect((yield* jobs.get("job_broken"))?.status).toBe("queued")
      yield* db.run(`DROP TRIGGER fail_started_event`)
    }),
  )

  it.instance("cancels a queued job discovered after restart", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const background = yield* BackgroundJob.Service

      yield* jobs.create({ id: "job_restart_cancel", type: "task" })
      const cancelled = yield* background.cancel("job_restart_cancel")
      expect(cancelled?.status).toBe("cancelled")
      expect((yield* jobs.get("job_restart_cancel"))?.status).toBe("cancelled")

      const results = yield* jobs.recover({ isAlive: () => false })
      expect(results.find((result) => result.job.id === "job_restart_cancel")).toBeUndefined()
      expect((yield* jobs.get("job_restart_cancel"))?.status).toBe("cancelled")
    }),
  )

  it.instance("rejects a start that would replay an interrupted job without verification", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const background = yield* BackgroundJob.Service

      yield* jobs.create({ id: "job_gate", type: "task", ownerPid: DEAD_PID })
      yield* jobs.markRunning({ id: "job_gate" })
      const recovered = yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
      expect(recovered.find((result) => result.job.id === "job_gate")?.action).toBe("interrupted")

      let executed = 0
      const rejected = yield* Effect.exit(
        background.start({
          id: "job_gate",
          type: "task",
          run: Effect.sync(() => {
            executed++
            return "duplicate"
          }),
        }),
      )
      expect(Exit.isFailure(rejected)).toBe(true)
      expect(executed).toBe(0)
      expect((yield* jobs.get("job_gate"))?.status).toBe("interrupted")

      const resumed = yield* background.start({
        id: "job_gate",
        type: "task",
        resume: { verification: "operator confirmed no duplicate side effects" },
        run: Effect.succeed("resumed"),
      })
      expect(resumed.status).toBe("running")
      const done = yield* background.wait({ id: "job_gate" })
      expect(done.info?.status).toBe("completed")
      expect(done.info?.output).toBe("resumed")

      // settle() persists before waking waiters: the row must already be
      // terminal the moment wait() returns.
      const row = yield* jobs.get("job_gate")
      expect(row?.status).toBe("completed")
      expect(row?.recoveryAttempts).toBe(2)
      expect((yield* jobs.events("job_gate")).map((event) => event.kind)).toEqual([
        "created",
        "started",
        "recovered",
        "resumed",
        "started",
        "completed",
      ])
    }),
  )

  test("recovers a running job over a fresh database connection after a simulated crash", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          yield* jobs.create({ id: "job_crash", type: "task", ownerPid: DEAD_PID })
          yield* jobs.markRunning({ id: "job_crash" })
        }),
      )

      const recovered = await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const results = yield* jobs.recover({ isAlive: () => false })
          return {
            results,
            row: yield* jobs.get("job_crash"),
            events: (yield* jobs.events("job_crash")).map((event) => event.kind),
          }
        }),
      )

      expect(recovered.results.find((result) => result.job.id === "job_crash")?.action).toBe("interrupted")
      expect(recovered.row?.status).toBe("interrupted")
      expect(recovered.row?.completedAt).toBeUndefined()
      expect(recovered.row?.error).toBeUndefined()
      expect(recovered.events).toContain("recovered")

      const second = await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          return {
            results: yield* jobs.recover({ isAlive: () => false }),
            row: yield* jobs.get("job_crash"),
            events: (yield* jobs.events("job_crash")).map((event) => event.kind),
          }
        }),
      )
      expect(second.results.find((result) => result.job.id === "job_crash")?.action).toBe("deferred")
      expect(second.row?.recoveryAttempts).toBe(1)
      expect(second.events.filter((kind) => kind === "recovered")).toHaveLength(1)
    })
  })

  test("dispatches a queued job from a previous process without replaying it", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          yield* jobs.create({ id: "job_queued_restart", type: "task", ownerPid: DEAD_PID })
        }),
      )

      const result = await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const background = yield* BackgroundJob.Service
          const discovery = yield* jobs.recover({ isAlive: () => false })
          const info = yield* background.start({
            id: "job_queued_restart",
            type: "task",
            run: Effect.succeed("dispatched"),
          })
          const done = yield* background.wait({ id: info.id })
          return {
            discovery,
            done,
            // Read directly: settle() must have persisted before wait returned.
            row: yield* jobs.get("job_queued_restart"),
            events: (yield* jobs.events("job_queued_restart")).map((event) => event.kind),
          }
        }),
      )

      expect(result.discovery.find((entry) => entry.job.id === "job_queued_restart")?.action).toBe("queued")
      expect(result.done.info?.status).toBe("completed")
      expect(result.done.info?.output).toBe("dispatched")
      expect(result.row?.status).toBe("completed")
      expect(result.events).toEqual(["created", "deferred", "started", "completed"])
    })
  })

  test("persists cancellation across a fresh connection", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          yield* jobs.create({ id: "job_cancelled_restart", type: "task" })
          yield* jobs.markRunning({ id: "job_cancelled_restart" })
          yield* jobs.cancel("job_cancelled_restart")
        }),
      )

      const recovered = await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const results = yield* jobs.recover({ isAlive: () => false })
          return { results, row: yield* jobs.get("job_cancelled_restart") }
        }),
      )

      expect(recovered.results.find((entry) => entry.job.id === "job_cancelled_restart")).toBeUndefined()
      expect(recovered.row?.status).toBe("cancelled")
      expect(recovered.row?.completedAt).toBeGreaterThan(0)
    })
  })

  test("prevents duplicate recovery when two connections recover concurrently", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")
      // Enough running rows that one recovery cannot finish inside the
      // other's first busy_timeout window: with few rows the loser never
      // blocks long enough to notice contention. Both recoveries must still
      // resolve — the pre-fix behaviour was one SQLITE_BUSY failure.
      const count = 60
      const ids = Array.from({ length: count }, (_, index) => `job_concurrent_${String(index).padStart(3, "0")}`)

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          for (const id of ids) {
            yield* jobs.create({ id, type: "task", ownerPid: DEAD_PID })
            yield* jobs.markRunning({ id })
          }
        }),
      )

      const journalLayer = () => {
        const database = Database.layerFromPath(file)
        return Layer.mergeAll(DurableJobJournal.layer.pipe(Layer.provide(database)), database)
      }

      const recoverOnce = Effect.gen(function* () {
        const jobs = yield* DurableJobJournal.Service
        return yield* jobs.recover({ isAlive: () => false })
      }).pipe(Effect.scoped, Effect.provide(journalLayer()))

      // No Effect.exit here: a SQLITE_BUSY failure on either connection
      // rejects runPromise and fails the test.
      const [first, second] = await Effect.runPromise(Effect.all([recoverOnce, recoverOnce], { concurrency: 2 }))
      const actions = [...first, ...second].filter((result) => ids.includes(result.job.id))
      expect(actions.filter((result) => result.action === "interrupted").length).toBeGreaterThanOrEqual(1)

      const inspected = await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const rows = yield* jobs.list({ status: ["interrupted"] })
          const events: Record<string, string[]> = {}
          for (const id of ids) {
            events[id] = (yield* jobs.events(id)).map((event) => event.kind)
          }
          return { rows, events }
        }),
      )
      expect(inspected.rows.map((row) => row.id).sort()).toEqual([...ids].sort())
      for (const row of inspected.rows) {
        expect(row.recoveryAttempts).toBe(1)
      }
      for (const id of ids) {
        expect(inspected.events[id]?.filter((kind) => kind === "recovered")).toHaveLength(1)
      }
    })
  }, 30000)

  test("the acceptance fixture crashes, restarts and recovers without duplicate execution", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")
      const out = path.join(dir, "out.json")
      const marker = path.join(dir, "marker.txt")
      const fixture = path.join(import.meta.dir, "fixtures", "durable-job-child.ts")
      const cwd = path.join(import.meta.dir, "..", "..")
      const bun = process.execPath

      const create = Bun.spawn([bun, "run", fixture, "create", file, out, marker], {
        cwd,
        stdout: "ignore",
        stderr: "pipe",
      })
      const deadline = Date.now() + 15000
      while (Date.now() < deadline && !(existsSync(out) && existsSync(marker))) {
        await Bun.sleep(50)
      }
      if (!(existsSync(out) && existsSync(marker))) {
        create.kill("SIGKILL")
        throw new Error(`fixture did not start: ${await new Response(create.stderr).text()}`)
      }

      create.kill("SIGKILL")
      await create.exited
      expect(readFileSync(marker, "utf8").trim().split("\n")).toEqual(["executed"])

      const recover = Bun.spawn([bun, "run", fixture, "recover", file, out, marker], {
        cwd,
        stdout: "ignore",
        stderr: "pipe",
      })
      const code = await recover.exited
      if (code !== 0) throw new Error(`recovery fixture failed: ${await new Response(recover.stderr).text()}`)

      const result = JSON.parse(readFileSync(out, "utf8")) as {
        status?: string
        after?: string
        events: string[]
        startFailed: boolean
      }
      expect(result.status).toBe("interrupted")
      expect(result.after).toBe("interrupted")
      expect(result.startFailed).toBe(true)
      expect(result.events).toContain("recovered")
      expect(readFileSync(marker, "utf8").trim().split("\n")).toEqual(["executed"])
    })
  }, 30000)
})
