/**
 * Child process used by the durable job acceptance test.
 *
 * `create` starts a background job that appends exactly one line to the marker
 * file and then blocks forever, so the parent can SIGKILL it mid-flight.
 * `recover` runs in a fresh process and inspects what the journal recorded.
 * `resume` recovers, then re-dispatches the job through the typed internal
 * API with a fresh run effect (the crash-restart acceptance gate).
 */
import { appendFileSync, writeFileSync } from "node:fs"
import { Effect, Exit, Layer } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { DurableJobJournal } from "@/background/journal"
import { BackgroundJob } from "@/background/job"
import { InstanceRef } from "@/effect/instance-ref"
import type { InstanceContext } from "@/project/instance-context"
import path from "node:path"

const [mode, databasePath, outputPath, markerPath] = process.argv.slice(2)
if (!mode || !databasePath || !outputPath || !markerPath) {
  console.error("usage: durable-job-child.ts <create|recover|resume> <db> <output.json> <marker>")
  process.exit(2)
}

// BackgroundJob keeps its in-memory state in InstanceState, which resolves the
// current instance directory from InstanceRef. Only `directory` is consumed.
const directory = path.dirname(path.resolve(databasePath))
const instance = {
  directory,
  worktree: directory,
  project: { id: "prj_acceptance", worktree: directory },
} as InstanceContext

const database = Database.layerFromPath(databasePath)
const journal = DurableJobJournal.layer.pipe(Layer.provide(database))
const background = BackgroundJob.layer.pipe(Layer.provide(journal))
const layer = Layer.mergeAll(background, journal, database)
const jobId = "job_acceptance"

const program = Effect.gen(function* () {
  const jobs = yield* DurableJobJournal.Service
  const backgroundJobs = yield* BackgroundJob.Service

  if (mode === "create") {
    const info = yield* backgroundJobs.start({
      id: jobId,
      type: "acceptance",
      title: "durable job acceptance",
      metadata: { sessionId: "ses_acceptance", parentSessionId: "ses_parent" },
      run: Effect.sync(() => {
        appendFileSync(markerPath, "executed\n")
      }).pipe(Effect.andThen(Effect.never)),
    })
    writeFileSync(outputPath, JSON.stringify({ id: info.id }))
    return yield* Effect.never
  }

  if (mode === "resume") {
    const before = yield* jobs.get(jobId)
    const discovery = yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
    const info = yield* backgroundJobs.resume({
      id: jobId,
      run: Effect.sync(() => {
        appendFileSync(markerPath, "resumed\n")
        return "resumed"
      }),
    })
    const done = yield* backgroundJobs.wait({ id: info.id })
    const row = yield* jobs.get(jobId)
    writeFileSync(
      outputPath,
      JSON.stringify({
        discovery: discovery.find((result) => result.job.id === jobId)?.action,
        before: before?.status,
        status: done.info?.status,
        output: done.info?.output,
        rowStatus: row?.status,
        attempts: row?.recoveryAttempts,
        events: (yield* jobs.events(jobId)).map((event) => event.kind),
      }),
    )
    return
  }

  // The parent process was killed while the job was running. Recovery must
  // report it interrupted and must never replay it.
  const discovery = yield* jobs.recover({ isAlive: () => false, ownerToken: "previous-process-token" })
  const before = yield* jobs.get(jobId)
  const events = yield* jobs.events(jobId)
  const startExit = yield* Effect.exit(
    backgroundJobs.start({
      id: jobId,
      type: "acceptance",
      run: Effect.sync(() => {
        appendFileSync(markerPath, "duplicate\n")
        return "duplicate"
      }),
    }),
  )
  const after = yield* jobs.get(jobId)
  writeFileSync(
    outputPath,
    JSON.stringify({
      discovery: discovery.find((result) => result.job.id === jobId)?.action,
      status: before?.status,
      after: after?.status,
      events: events.map((event) => event.kind),
      startFailed: Exit.isFailure(startExit),
    }),
  )
})

await Effect.runPromise(
  program.pipe(Effect.scoped, Effect.provide(layer), Effect.provideService(InstanceRef, instance)),
)
