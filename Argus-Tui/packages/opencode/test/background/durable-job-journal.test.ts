import { describe, expect, test } from "bun:test"
import { Database as SqliteDatabase } from "bun:sqlite"
import { eq, sql } from "drizzle-orm"
import { Effect, Exit, Layer } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { DurableJobJournal, processAlive, processStartFingerprint } from "@/background/journal"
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
    provideInstance(path.dirname(file), effect).pipe(Effect.scoped, Effect.provide(fileLayer(file))) as Effect.Effect<
      A,
      E,
      never
    >,
  )
}

/**
 * Journal-only layer. `BackgroundJob.layer` runs recovery eagerly at build
 * time, which would preempt the deterministic interleavings these tests
 * construct between a recovery snapshot and its guarded transition.
 */
function journalOnlyLayer(file: string) {
  const database = Database.layerFromPath(file)
  return Layer.mergeAll(DurableJobJournal.layer.pipe(Layer.provide(database)), database)
}

function runJournalWithFile<A, E, R>(file: string, effect: Effect.Effect<A, E, R>) {
  return Effect.runPromise(
    provideInstance(path.dirname(file), effect).pipe(
      Effect.scoped,
      Effect.provide(journalOnlyLayer(file)),
    ) as Effect.Effect<A, E, never>,
  )
}

function withTempDir<T>(fn: (dir: string) => Promise<T>) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "argus-durable-job-"))
  return fn(dir).finally(() => rmSync(dir, { recursive: true, force: true }))
}

/**
 * Synchronous side connection used to simulate another process mutating the
 * journal between a recovery pass's snapshot and its guarded transition.
 * Keeping it synchronous makes the interleaving deterministic.
 */
function rawSql<T>(file: string, fn: (db: SqliteDatabase) => T): T {
  const db = new SqliteDatabase(file)
  try {
    return fn(db)
  } finally {
    db.close()
  }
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

  it.instance("keeps interrupted jobs unavailable for restart (no trusted resume path)", () =>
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

      // Repeated attempts cannot replay the job either: the only resume path
      // was removed because no trusted caller can re-establish its context.
      const again = yield* Effect.exit(
        background.start({
          id: "job_gate",
          type: "task",
          run: Effect.sync(() => {
            executed++
            return "duplicate"
          }),
        }),
      )
      expect(Exit.isFailure(again)).toBe(true)
      expect(executed).toBe(0)

      const row = yield* jobs.get("job_gate")
      expect(row?.status).toBe("interrupted")
      expect(row?.recoveryAttempts).toBe(1)
      expect((yield* jobs.events("job_gate")).map((event) => event.kind)).toEqual(["created", "started", "recovered"])
    }),
  )

  test("a stale recovery pass cannot interrupt a job claimed by a new owner", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          yield* jobs.create({ id: "job_claimed", type: "task", ownerPid: DEAD_PID })
          yield* jobs.markRunning({ id: "job_claimed", ownerPid: DEAD_PID })
        }),
      )

      const result = await runJournalWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const results = yield* jobs.recover({
            ownerToken: "stale-recoverer",
            isAlive: (pid) => {
              if (pid !== DEAD_PID) return false
              // A new owner claims the job after this pass took its snapshot.
              rawSql(file, (db) => {
                db.run(
                  "UPDATE durable_job SET status = 'running', owner_token = 'new-owner-token' WHERE id = 'job_claimed'",
                )
                db.run(
                  "INSERT INTO durable_job_event (id, job_id, kind, time_created, time_updated) VALUES ('evt_claimed_started', 'job_claimed', 'started', ?, ?)",
                  [Date.now(), Date.now()],
                )
              })
              return false
            },
          })
          return {
            action: results.find((entry) => entry.job.id === "job_claimed")?.action,
            row: yield* jobs.get("job_claimed"),
            events: (yield* jobs.events("job_claimed")).map((event) => event.kind),
          }
        }),
      )

      expect(result.action).toBe("deferred")
      expect(result.row?.status).toBe("running")
      expect(result.row?.ownerToken).toBe("new-owner-token")
      // The stale pass must not change the new owner's state or append a
      // misleading interruption event.
      expect(result.events).toEqual(["created", "started", "started"])
      expect(result.events.filter((kind) => kind === "recovered" || kind === "interrupted")).toHaveLength(0)
    })
  })

  test("a stale recovery pass cannot double-record an interruption committed by another recoverer", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          yield* jobs.create({ id: "job_double_recover", type: "task", ownerPid: DEAD_PID })
          yield* jobs.markRunning({ id: "job_double_recover", ownerPid: DEAD_PID })
        }),
      )

      const result = await runJournalWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const results = yield* jobs.recover({
            ownerToken: "stale-recoverer",
            isAlive: (pid) => {
              if (pid !== DEAD_PID) return false
              // Another recoverer wins the same guarded transition first.
              rawSql(file, (db) => {
                const now = Date.now()
                db.run(
                  "UPDATE durable_job SET status = 'interrupted', recovery_attempts = 1, last_recovered_at = ?, recovery_reason = 'owner gone' WHERE id = 'job_double_recover'",
                  [now],
                )
                db.run(
                  "INSERT INTO durable_job_event (id, job_id, kind, detail, time_created, time_updated) VALUES ('evt_double_recovered', 'job_double_recover', 'recovered', 'marked interrupted; not replayed', ?, ?)",
                  [now, now],
                )
              })
              return false
            },
          })
          return {
            action: results.find((entry) => entry.job.id === "job_double_recover")?.action,
            row: yield* jobs.get("job_double_recover"),
            events: (yield* jobs.events("job_double_recover")).map((event) => event.kind),
          }
        }),
      )

      expect(result.action).toBe("deferred")
      expect(result.row?.status).toBe("interrupted")
      expect(result.row?.recoveryAttempts).toBe(1)
      expect(result.events.filter((kind) => kind === "recovered")).toHaveLength(1)
    })
  })

  test("a stale recovery pass does not annotate a queued job started by another process", async () => {
    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")

      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          // The running row is ordered first, so its isAlive probe is the
          // deterministic interleaving point before the queued row is visited.
          yield* jobs.create({ id: "job_a_running", type: "task", ownerPid: DEAD_PID })
          yield* jobs.markRunning({ id: "job_a_running", ownerPid: DEAD_PID })
          yield* jobs.create({ id: "job_b_queued", type: "task" })
        }),
      )

      const result = await runJournalWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          const results = yield* jobs.recover({
            ownerToken: "stale-recoverer",
            isAlive: (pid) => {
              if (pid !== DEAD_PID) return false
              rawSql(file, (db) => {
                const now = Date.now()
                db.run(
                  "UPDATE durable_job SET status = 'running', owner_token = 'queued-new-owner', owner_pid = ?, started_at = ? WHERE id = 'job_b_queued'",
                  [process.pid, now],
                )
                db.run(
                  "INSERT INTO durable_job_event (id, job_id, kind, time_created, time_updated) VALUES ('evt_queued_started', 'job_b_queued', 'started', ?, ?)",
                  [now, now],
                )
              })
              return false
            },
          })
          return {
            runningAction: results.find((entry) => entry.job.id === "job_a_running")?.action,
            queuedAction: results.find((entry) => entry.job.id === "job_b_queued")?.action,
            queued: yield* jobs.get("job_b_queued"),
            queuedEvents: (yield* jobs.events("job_b_queued")).map((event) => event.kind),
          }
        }),
      )

      expect(result.runningAction).toBe("interrupted")
      expect(result.queuedAction).toBe("deferred")
      expect(result.queued?.status).toBe("running")
      expect(result.queued?.ownerToken).toBe("queued-new-owner")
      expect(result.queuedEvents).toEqual(["created", "started"])
      expect(result.queuedEvents).not.toContain("deferred")
    })
  })

  it.effect("prunes only terminal jobs past retention and preserves recovery data", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const { db } = yield* Database.Service

      yield* jobs.create({ id: "job_old_completed", type: "task" })
      yield* jobs.markRunning({ id: "job_old_completed" })
      yield* jobs.complete({ id: "job_old_completed", output: "ok" })
      yield* jobs.create({ id: "job_old_failed", type: "task" })
      yield* jobs.markRunning({ id: "job_old_failed" })
      yield* jobs.fail({ id: "job_old_failed", error: "boom" })
      yield* jobs.create({ id: "job_old_cancelled", type: "task" })
      yield* jobs.cancel("job_old_cancelled")
      yield* jobs.create({ id: "job_boundary_completed", type: "task" })
      yield* jobs.markRunning({ id: "job_boundary_completed" })
      yield* jobs.complete({ id: "job_boundary_completed" })
      yield* jobs.create({ id: "job_old_queued", type: "task" })
      yield* jobs.create({ id: "job_old_running", type: "task" })
      yield* jobs.markRunning({ id: "job_old_running" })
      yield* jobs.create({ id: "job_old_interrupted", type: "task" })
      yield* jobs.markRunning({ id: "job_old_interrupted" })
      yield* jobs.interrupt("job_old_interrupted", "owner gone")

      const cutoff = Date.now() - 1000
      const stale = [
        "job_old_completed",
        "job_old_failed",
        "job_old_cancelled",
        "job_old_queued",
        "job_old_running",
        "job_old_interrupted",
      ]
      for (const id of stale) {
        yield* db.run(sql`UPDATE durable_job SET time_updated = ${cutoff - 1} WHERE id = ${id}`)
      }
      yield* db.run(sql`UPDATE durable_job SET time_updated = ${cutoff} WHERE id = ${"job_boundary_completed"}`)

      const pruned = yield* jobs.prune({ terminalOlderThanMs: 1000, now: () => cutoff + 1000 })
      expect(pruned).toBe(3)

      expect(yield* jobs.get("job_old_completed")).toBeUndefined()
      expect(yield* jobs.get("job_old_failed")).toBeUndefined()
      expect(yield* jobs.get("job_old_cancelled")).toBeUndefined()
      const orphaned = yield* db.get(
        sql`SELECT count(*) as count FROM durable_job_event WHERE job_id = ${"job_old_completed"}`,
      )
      expect(orphaned).toEqual({ count: 0 })

      // Active recovery data and the exact retention boundary survive.
      expect((yield* jobs.get("job_old_queued"))?.status).toBe("queued")
      expect((yield* jobs.get("job_old_running"))?.status).toBe("running")
      expect((yield* jobs.get("job_old_interrupted"))?.status).toBe("interrupted")
      expect((yield* jobs.get("job_boundary_completed"))?.status).toBe("completed")
    }),
  )

  it.effect("strips credential-shaped metadata and caps persisted payloads", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service

      const created = yield* jobs.create({
        id: "job_sanitize",
        type: "task",
        title: "t".repeat(2000),
        metadata: {
          sessionId: "ses_keep",
          apiKey: "sk-secret",
          nested: { authorization: "Bearer secret", keep: "yes" },
          long: "x".repeat(2000),
        },
      })

      expect(created.metadata).toEqual({
        sessionId: "ses_keep",
        nested: { keep: "yes" },
        long: `${"x".repeat(512)}…[truncated]`,
      })
      expect(created.title?.endsWith("…[truncated]")).toBe(true)
      expect(created.title?.length).toBeLessThan(2000)

      yield* jobs.markRunning({ id: "job_sanitize" })
      yield* jobs.fail({ id: "job_sanitize", error: "e".repeat(5000) })
      const row = yield* jobs.get("job_sanitize")
      expect(row?.error?.endsWith("…[truncated]")).toBe(true)
      expect(row?.error?.length).toBeLessThan(5000)
      const failed = (yield* jobs.events("job_sanitize")).find((event) => event.kind === "failed")
      expect(failed?.detail?.endsWith("…[truncated]")).toBe(true)
    }),
  )

  it.instance("reports persistence failure instead of a durably terminal completion", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const background = yield* BackgroundJob.Service
      const { db } = yield* Database.Service

      yield* db.run(`DROP TRIGGER IF EXISTS fail_completed_event`)
      yield* db.run(`CREATE TRIGGER fail_completed_event BEFORE INSERT ON durable_job_event
        WHEN NEW.kind = 'completed'
        BEGIN SELECT RAISE(ABORT, 'forced completed event failure'); END;`)

      const result = yield* Effect.ensuring(
        Effect.gen(function* () {
          yield* background.start({ id: "job_persist_complete", type: "task", run: Effect.succeed("executed") })
          const done = yield* background.wait({ id: "job_persist_complete" })
          return {
            done,
            row: yield* jobs.get("job_persist_complete"),
            events: (yield* jobs.events("job_persist_complete")).map((event) => event.kind),
          }
        }),
        db.run(`DROP TRIGGER IF EXISTS fail_completed_event`).pipe(Effect.ignore),
      )

      expect(result.done.info?.status).toBe("persistence_failed")
      expect(result.done.info?.error).toContain("could not be recorded durably")
      expect(result.done.info?.output).toBe("executed")
      expect(result.row?.status).toBe("running")
      expect(result.events).toEqual(["created", "started"])

      // Recovery must not turn the unpersisted result into success.
      const recovered = yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
      expect(recovered.find((entry) => entry.job.id === "job_persist_complete")?.action).toBe("interrupted")
      expect((yield* jobs.get("job_persist_complete"))?.status).toBe("interrupted")
      expect((yield* jobs.events("job_persist_complete")).map((event) => event.kind)).not.toContain("completed")
    }),
  )

  it.instance("reports persistence failure instead of a durably terminal error", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const background = yield* BackgroundJob.Service
      const { db } = yield* Database.Service

      yield* db.run(`DROP TRIGGER IF EXISTS fail_failed_event`)
      yield* db.run(`CREATE TRIGGER fail_failed_event BEFORE INSERT ON durable_job_event
        WHEN NEW.kind = 'failed'
        BEGIN SELECT RAISE(ABORT, 'forced failed event failure'); END;`)

      const result = yield* Effect.ensuring(
        Effect.gen(function* () {
          yield* background.start({
            id: "job_persist_fail",
            type: "task",
            run: Effect.fail(new Error("boom")),
          })
          const done = yield* background.wait({ id: "job_persist_fail" })
          return {
            done,
            row: yield* jobs.get("job_persist_fail"),
            events: (yield* jobs.events("job_persist_fail")).map((event) => event.kind),
          }
        }),
        db.run(`DROP TRIGGER IF EXISTS fail_failed_event`).pipe(Effect.ignore),
      )

      expect(result.done.info?.status).toBe("persistence_failed")
      expect(result.done.info?.error).toContain("could not be recorded durably")
      expect(result.row?.status).toBe("running")
      expect(result.events).toEqual(["created", "started"])
    }),
  )

  it.instance("reports persistence failure instead of a durably terminal cancellation", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const background = yield* BackgroundJob.Service
      const { db } = yield* Database.Service

      yield* db.run(`DROP TRIGGER IF EXISTS fail_cancelled_event`)
      yield* db.run(`CREATE TRIGGER fail_cancelled_event BEFORE INSERT ON durable_job_event
        WHEN NEW.kind = 'cancelled'
        BEGIN SELECT RAISE(ABORT, 'forced cancelled event failure'); END;`)

      const result = yield* Effect.ensuring(
        Effect.gen(function* () {
          yield* background.start({ id: "job_persist_cancel", type: "task", run: Effect.never })
          const cancelled = yield* background.cancel("job_persist_cancel")
          const interrupted = yield* background.shutdown()
          return {
            cancelled,
            interrupted,
            row: yield* jobs.get("job_persist_cancel"),
            events: (yield* jobs.events("job_persist_cancel")).map((event) => event.kind),
          }
        }),
        db.run(`DROP TRIGGER IF EXISTS fail_cancelled_event`).pipe(Effect.ignore),
      )

      expect(result.cancelled?.status).toBe("persistence_failed")
      expect(result.cancelled?.error).toContain("could not be recorded durably")
      expect(result.row?.status).toBe("interrupted")
      // The id stayed in `owned`, so shutdown retried the interruption record.
      expect(result.interrupted).toBe(1)
      expect(result.events).toEqual(["created", "started", "interrupted"])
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

  test("resumes a crashed job exactly once through the trusted internal API", async () => {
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

      const resume = Bun.spawn([bun, "run", fixture, "resume", file, out, marker], {
        cwd,
        stdout: "ignore",
        stderr: "pipe",
      })
      const code = await resume.exited
      if (code !== 0) throw new Error(`resume fixture failed: ${await new Response(resume.stderr).text()}`)

      const result = JSON.parse(readFileSync(out, "utf8")) as {
        before?: string
        status?: string
        output?: string
        rowStatus?: string
        attempts?: number
        events: string[]
      }
      expect(result.before).toBe("interrupted")
      expect(result.status).toBe("completed")
      expect(result.output).toBe("resumed")
      expect(result.rowStatus).toBe("completed")
      expect(result.attempts).toBe(2)
      expect(result.events).toContain("resumed")
      // Exactly one resumed execution: the crashed attempt plus the explicit
      // re-dispatch, never an automatic replay.
      expect(readFileSync(marker, "utf8").trim().split("\n")).toEqual(["executed", "resumed"])
    })
  }, 30000)

  it.instance("resumes an interrupted job only through the typed internal API", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const background = yield* BackgroundJob.Service

      yield* jobs.create({ id: "job_resume", type: "task", ownerPid: DEAD_PID })
      yield* jobs.markRunning({ id: "job_resume" })
      yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
      expect((yield* jobs.get("job_resume"))?.status).toBe("interrupted")

      // start() alone still refuses to replay an interrupted job.
      let executed = 0
      const startExit = yield* Effect.exit(
        background.start({
          id: "job_resume",
          type: "task",
          run: Effect.sync(() => {
            executed++
            return "duplicate"
          }),
        }),
      )
      expect(Exit.isFailure(startExit)).toBe(true)
      expect(executed).toBe(0)

      const info = yield* background.resume({
        id: "job_resume",
        run: Effect.sync(() => {
          executed++
          return "resumed-output"
        }),
      })
      const done = yield* background.wait({ id: info.id })
      expect(done.info?.status).toBe("completed")
      expect(done.info?.output).toBe("resumed-output")
      expect(executed).toBe(1)

      const row = yield* jobs.get("job_resume")
      expect(row?.status).toBe("completed")
      expect(row?.recoveryAttempts).toBe(2)
      expect((yield* jobs.events("job_resume")).map((event) => event.kind)).toEqual([
        "created",
        "started",
        "recovered",
        "resumed",
        "started",
        "completed",
      ])

      // A completed job is terminal and cannot be resumed again.
      const again = yield* Effect.exit(background.resume({ id: "job_resume", run: Effect.succeed("no") }))
      expect(Exit.isFailure(again)).toBe(true)
      expect(executed).toBe(1)
    }),
  )

  test("treats a reused pid as dead when the start fingerprint differs", async () => {
    const fingerprint = processStartFingerprint(process.pid)
    if (fingerprint === undefined) return
    expect(processAlive(process.pid, fingerprint)).toBe(true)
    expect(processAlive(process.pid, "stale:0")).toBe(false)

    await withTempDir(async (dir) => {
      const file = path.join(dir, "jobs.db")
      await runWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          yield* jobs.create({ id: "job_reused", type: "task" })
          yield* jobs.markRunning({ id: "job_reused" })
        }),
      )

      const result = await runJournalWithFile(
        file,
        Effect.gen(function* () {
          const jobs = yield* DurableJobJournal.Service
          rawSql(file, (db) => {
            db.run("UPDATE durable_job SET owner_token = 'old-owner', owner_start = 'stale:0' WHERE id = 'job_reused'")
          })
          const results = yield* jobs.recover({ ownerToken: "new-owner" })
          return {
            results,
            row: yield* jobs.get("job_reused"),
            events: (yield* jobs.events("job_reused")).map((event) => event.kind),
          }
        }),
      )

      expect(result.results.find((entry) => entry.job.id === "job_reused")?.action).toBe("interrupted")
      expect(result.row?.status).toBe("interrupted")
      expect(result.row?.recoveryReason).toContain("reused")
      expect(result.events).toContain("recovered")
    })
  })

  it.effect("redacts credential-shaped content from persisted text", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const aws = "AKIAABCDEFGHIJKLMNOP"
      const bearer = "Bearer abcdefghijklmnopqrstuvwxyz123456"

      yield* jobs.create({ id: "job_secret", type: "task", title: `run ${aws}` })
      yield* jobs.markRunning({ id: "job_secret" })
      yield* jobs.fail({ id: "job_secret", error: `${bearer} password=hunter2hunter2` })

      const row = yield* jobs.get("job_secret")
      expect(row?.title).toContain("[REDACTED]")
      expect(row?.title).not.toContain(aws)
      expect(row?.error).toContain("Bearer [REDACTED]")
      expect(row?.error).not.toContain("abcdefghijklmnopqrstuvwxyz123456")
      expect(row?.error).not.toContain("hunter2hunter2")
      const failed = (yield* jobs.events("job_secret")).find((event) => event.kind === "failed")
      expect(failed?.detail).not.toContain("hunter2hunter2")

      // Metadata string values are scanned too, not just key names.
      const metadata = yield* jobs.create({
        id: "job_secret_meta",
        type: "task",
        metadata: { note: `token=${"a".repeat(24)}`, keep: "safe" },
      })
      expect(metadata.metadata).toEqual({ note: "token=[REDACTED]", keep: "safe" })
    }),
  )

  it.effect("background.get reads a completed job result after a fresh process layer", () =>
    Effect.gen(function* () {
      const dir = mkdtempSync(path.join(os.tmpdir(), "argus-task-restart-"))
      const file = path.join(dir, "state.db")
      const id = "ses_child_result_after_restart"
      try {
        yield* Effect.promise(() =>
          runWithFile(
            file,
            Effect.gen(function* () {
              const background = yield* BackgroundJob.Service
              yield* background.start({
                id,
                type: "task",
                title: "specialist",
                metadata: { objective: "probe legacy partner JWT", agent: "general" },
                run: Effect.succeed("HS256 key confusion works on /api/partner/v1/profile"),
              })
              const waited = yield* background.wait({ id, timeout: 1000 })
              expect(waited.info?.status).toBe("completed")
            }),
          ),
        )

        const recovered = yield* Effect.promise(() =>
          runWithFile(
            file,
            Effect.gen(function* () {
              const background = yield* BackgroundJob.Service
              return yield* background.get(id)
            }),
          ),
        )

        expect(recovered?.status).toBe("completed")
        expect(recovered?.output).toContain("HS256 key confusion")
        expect(recovered?.metadata?.agent).toBe("general")
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }),
  )

  it.effect("drains a terminal backlog across bounded prune batches", () =>
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const { db } = yield* Database.Service
      const cutoff = Date.now() - 1000

      for (let index = 0; index < 5; index++) {
        const id = `job_prune_${index}`
        yield* jobs.create({ id, type: "task" })
        yield* jobs.markRunning({ id })
        yield* jobs.complete({ id })
        yield* db.run(sql`UPDATE durable_job SET time_updated = ${cutoff - 1} WHERE id = ${id}`)
      }

      const pruned = yield* jobs.prune({ terminalOlderThanMs: 1000, now: () => cutoff + 1000, batch: 2 })
      expect(pruned).toBe(5)
      expect(yield* jobs.list({ status: ["completed"] })).toEqual([])
    }),
  )
})
