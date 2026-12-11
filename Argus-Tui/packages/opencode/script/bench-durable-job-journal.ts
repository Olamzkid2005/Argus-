#!/usr/bin/env bun
/**
 * Durable job journal benchmark.
 *
 * Measures the REAL `background/journal.ts` over a temp file-backed SQLite
 * database (WAL, same pragmas as production `Database.layer`):
 *
 *   1. write overhead of one `create -> markRunning -> complete` cycle, plus a
 *      trivial in-memory `Map` set/get/delete baseline,
 *   2. one recovery pass over M running rows owned by a dead/foreign owner,
 *   3. concurrent recovery from two independent connections over the same file,
 *   4. orphan/duplicate counts after recovery,
 *   5. idempotency of a second recovery pass.
 *
 * The in-memory Map row is a HARNESS BASELINE: it is the cost of the same loop
 * shape with no I/O, so the journal overhead is explicit. It is not a product
 * latency claim and nothing here is a user-facing performance promise.
 *
 * Usage: bun run script/bench-durable-job-journal.ts
 * Writes: docs/reports/durable-job-journal-benchmark.json
 *
 * Machine load is reported with every run. `contaminated` is true when the
 * 1-minute load average is >= 2, which is the same threshold the other bench
 * scripts in this package use.
 */
import { Effect, Exit, Layer } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { DurableJobJournal } from "../src/background/journal"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { arch, cpus, loadavg, platform, tmpdir, totalmem } from "node:os"
import { join } from "node:path"

const N = Number(process.env.ARGUS_BENCH_WRITE_CYCLES ?? 200)
const M = Number(process.env.ARGUS_BENCH_RECOVERY_JOBS ?? 100)
// Discarded cycles so the measured window is not dominated by first-call JIT.
const WARMUP = Number(process.env.ARGUS_BENCH_WARMUP ?? 20)
const DEAD_PID = 2_147_483_647
const OUTPUT = join(import.meta.dir, "../../../../docs/reports/durable-job-journal-benchmark.json")

type Services = DurableJobJournal.Service | Database.Service

function fileLayer(file: string) {
  const database = Database.layerFromPath(file)
  const journal = DurableJobJournal.layer.pipe(Layer.provide(database))
  return Layer.mergeAll(journal, database)
}

/** One scoped connection per call: the sqlite handle is closed on completion. */
function runWithFile<A, E>(file: string, effect: Effect.Effect<A, E, Services>): Promise<A> {
  return Effect.runPromise(effect.pipe(Effect.scoped, Effect.provide(fileLayer(file))))
}

function round(value: number): number {
  return Number(value.toFixed(4))
}

function percentile(sorted: number[], p: number): number {
  const rank = Math.ceil(p * sorted.length)
  return sorted[Math.min(sorted.length - 1, Math.max(0, rank - 1))]!
}

function stats(values: number[]) {
  const sorted = [...values].sort((a, b) => a - b)
  const total = values.reduce((a, b) => a + b, 0)
  return {
    n: values.length,
    median: round(percentile(sorted, 0.5)),
    p95: round(percentile(sorted, 0.95)),
    mean: round(total / values.length),
    min: round(sorted[0]!),
    max: round(sorted[sorted.length - 1]!),
    total: round(total),
  }
}

function machine() {
  const [one, five, fifteen] = loadavg()
  return {
    platform: platform(),
    arch: arch(),
    cpus: cpus().length,
    totalMemMb: Math.round(totalmem() / (1024 * 1024)),
    bun: Bun.version,
    runtime: process.version,
    loadAvg1m: one === undefined ? null : round(one),
    loadAvg5m: five === undefined ? null : round(five),
    loadAvg15m: fifteen === undefined ? null : round(fifteen),
  }
}

/** Same threshold as bench-worker-supervisor / bench-tool-listing-cache. */
function contaminated(load: ReturnType<typeof machine>): boolean | null {
  return load.loadAvg1m === null ? null : load.loadAvg1m >= 2
}

const fmt = (value: number) => value.toFixed(3)
const pct = (part: number, whole: number) => (whole === 0 ? "n/a" : `${((100 * part) / whole).toFixed(1)}%`)

/** Seed `count` rows that are `running` under a foreign (dead) owner. */
async function seedRunningJobs(file: string, count: number, prefix: string) {
  return runWithFile(
    file,
    Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      for (let i = 0; i < count; i++) {
        const id = `${prefix}_${String(i).padStart(3, "0")}`
        yield* jobs.create({ id, type: "bench", ownerPid: DEAD_PID })
        // Claiming must keep the dead owner as well; otherwise markRunning sets
        // the benchmark process's own pid and the row only looks dead because
        // isAlive is overridden below.
        const started = yield* jobs.markRunning({ id, ownerPid: DEAD_PID })
        if (!started) throw new Error(`could not start seeded job ${id}`)
      }
      return count
    }),
  )
}

/** Recovered-event count per job, using the journal's public event log. */
function eventHistogram(jobs: DurableJobJournal.Interface, ids: string[]) {
  return Effect.gen(function* () {
    const recovered: Record<string, number> = {}
    const deferred: Record<string, number> = {}
    for (const id of ids) {
      const events = yield* jobs.events(id)
      recovered[id] = events.filter((event) => event.kind === "recovered").length
      deferred[id] = events.filter((event) => event.kind === "deferred").length
    }
    return { recovered, deferred }
  })
}

function duplicates(perJob: Record<string, number>) {
  const values = Object.values(perJob)
  return {
    maxPerJob: values.length === 0 ? 0 : Math.max(...values),
    jobsWithMoreThanOne: values.filter((count) => count > 1).length,
    extraEvents: values.reduce((sum, count) => sum + Math.max(0, count - 1), 0),
  }
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), "argus-durable-bench-"))
  const loadStart = machine()
  const startedAt = new Date().toISOString()

  try {
    // ── 1. Write overhead: create -> markRunning -> complete ──
    const write = await runWithFile(
      join(dir, "write.db"),
      Effect.gen(function* () {
        const jobs = yield* DurableJobJournal.Service
        const cycles: number[] = []
        const phases = { create: [] as number[], markRunning: [] as number[], complete: [] as number[] }
        for (let i = 0; i < WARMUP + N; i++) {
          const id = `job_write_${i}`
          const t0 = performance.now()
          yield* jobs.create({ id, type: "bench" })
          const t1 = performance.now()
          const started = yield* jobs.markRunning({ id })
          const t2 = performance.now()
          const done = yield* jobs.complete({ id, output: "ok" })
          const t3 = performance.now()
          if (!started || !done) throw new Error(`write cycle ${i} did not transition`)
          if (i < WARMUP) continue
          phases.create.push(t1 - t0)
          phases.markRunning.push(t2 - t1)
          phases.complete.push(t3 - t2)
          cycles.push(t3 - t0)
        }
        return { cycles, phases }
      }),
    )

    // In-memory baseline: the same loop shape with no journal, no SQLite.
    const memory = (() => {
      const map = new Map<string, { status: string; output: string }>()
      const cycles: number[] = []
      const phases = { set: [] as number[], get: [] as number[], delete: [] as number[] }
      for (let i = 0; i < WARMUP + N; i++) {
        const key = `job_${i}`
        const t0 = performance.now()
        map.set(key, { status: "queued", output: "" })
        const t1 = performance.now()
        const entry = map.get(key)
        if (!entry) throw new Error("memory baseline lost its entry")
        entry.status = "running"
        const t2 = performance.now()
        map.delete(key)
        const t3 = performance.now()
        if (i < WARMUP) continue
        phases.set.push(t1 - t0)
        phases.get.push(t2 - t1)
        phases.delete.push(t3 - t2)
        cycles.push(t3 - t0)
      }
      return { cycles, phases }
    })()

    // ── 2 + 5. Recovery over M running rows owned by a dead/foreign owner ──
    const recoveryFile = join(dir, "recovery.db")
    await seedRunningJobs(recoveryFile, M, "job_recover")
    const recovery = await runWithFile(
      recoveryFile,
      Effect.gen(function* () {
        const jobs = yield* DurableJobJournal.Service

        const t0 = performance.now()
        const results = yield* jobs.recover({ isAlive: () => false })
        const recoverMs = performance.now() - t0

        const rows = yield* jobs.list()
        const ids = rows.map((row) => row.id)
        const events = yield* eventHistogram(jobs, ids)

        const before = rows.map((row) => ({
          id: row.id,
          status: row.status,
          attempts: row.recoveryAttempts,
          lastRecoveredAt: row.lastRecoveredAt ?? null,
          reason: row.recoveryReason ?? null,
        }))

        const t1 = performance.now()
        const second = yield* jobs.recover({ isAlive: () => false })
        const secondMs = performance.now() - t1

        const afterRows = yield* jobs.list()
        const afterEvents = yield* eventHistogram(jobs, ids)
        const after = afterRows.map((row) => ({
          id: row.id,
          status: row.status,
          attempts: row.recoveryAttempts,
          lastRecoveredAt: row.lastRecoveredAt ?? null,
          reason: row.recoveryReason ?? null,
        }))

        // The second pass legitimately annotates interrupted rows with their
        // one deferred event. Idempotency is what a further pass must not
        // change, so measure a third pass.
        const t2 = performance.now()
        const third = yield* jobs.recover({ isAlive: () => false })
        const thirdMs = performance.now() - t2
        const finalRows = yield* jobs.list()
        const finalEvents = yield* eventHistogram(jobs, ids)
        const final = finalRows.map((row) => ({
          id: row.id,
          status: row.status,
          attempts: row.recoveryAttempts,
          lastRecoveredAt: row.lastRecoveredAt ?? null,
          reason: row.recoveryReason ?? null,
        }))

        const actions = (input: typeof results) => {
          const counts: Record<string, number> = {}
          for (const result of input) counts[result.action] = (counts[result.action] ?? 0) + 1
          return counts
        }

        return {
          recoverMs,
          secondMs,
          thirdMs,
          firstActions: actions(results),
          secondActions: actions(second),
          thirdActions: actions(third),
          rows,
          ids,
          events,
          afterEvents,
          finalEvents,
          before,
          after,
          final,
        }
      }),
    )

    const statusCount = (status: string) => recovery.rows.filter((row) => row.status === status).length
    const attempts = recovery.rows.map((row) => row.recoveryAttempts)
    const recoveryCorrectness = {
      jobs: recovery.rows.length,
      interrupted: statusCount("interrupted"),
      running: statusCount("running"),
      completed: statusCount("completed"),
      queued: statusCount("queued"),
      failed: statusCount("failed"),
      cancelled: statusCount("cancelled"),
      attemptsAllOne: attempts.every((value) => value === 1),
      attemptsMin: attempts.length === 0 ? null : Math.min(...attempts),
      attemptsMax: attempts.length === 0 ? null : Math.max(...attempts),
      recoveredEventsTotal: Object.values(recovery.events.recovered).reduce((a, b) => a + b, 0),
      ...duplicates(recovery.events.recovered),
    }

    const changed = recovery.after.filter((row, index) => {
      const next = recovery.final[index]!
      return (
        row.id !== next.id ||
        row.status !== next.status ||
        row.attempts !== next.attempts ||
        row.lastRecoveredAt !== next.lastRecoveredAt ||
        row.reason !== next.reason
      )
    })
    const idempotency = {
      ms: round(recovery.thirdMs),
      annotationMs: round(recovery.secondMs),
      allDeferred: Object.keys(recovery.thirdActions).every((action) => action === "deferred"),
      actions: recovery.thirdActions,
      stateChanges: changed.length,
      changedIds: changed.map((row) => row.id),
      recoveredEventsBefore: Object.values(recovery.afterEvents.recovered).reduce((a, b) => a + b, 0),
      recoveredEventsAfter: Object.values(recovery.finalEvents.recovered).reduce((a, b) => a + b, 0),
      deferredEventsAfter: Object.values(recovery.finalEvents.deferred).reduce((a, b) => a + b, 0),
    }

    // ── 3 + 4. Concurrent recovery from two connections over the same file ──
    // Each connection is built inside its own scope and closed when it is done.
    // A loser may fail with SQLITE_BUSY (busy_timeout = 5 s): that is recorded,
    // not hidden, because it is exactly the behaviour being measured.
    const concurrentFile = join(dir, "concurrent.db")
    await seedRunningJobs(concurrentFile, M, "job_concurrent")
    const recoverOnce = Effect.gen(function* () {
      const jobs = yield* DurableJobJournal.Service
      const t = performance.now()
      const exit = yield* jobs.recover({ isAlive: () => false }).pipe(Effect.exit)
      const ms = performance.now() - t
      if (Exit.isSuccess(exit)) return { ok: true, ms, results: exit.value, error: undefined }
      // The SqlError carries the sqlite code in its nested reason, not its message.
      const detail = JSON.stringify(exit.cause).match(/SQLITE_[A-Z_]+/)?.[0] ?? "unknown"
      return { ok: false, ms, results: [], error: `${detail}: recover failed` }
    }).pipe(Effect.scoped, Effect.provide(fileLayer(concurrentFile)))

    // Ticks fired by a 1 ms timer during the concurrent window. bun:sqlite is
    // synchronous, so a busy-wait inside one connection blocks the whole JS
    // thread; a near-zero tick count shows the two recoverers never overlap.
    let ticks = 0
    const ticker = setInterval(() => ticks++, 1)
    const wallStart = performance.now()
    const [first, second] = await Effect.runPromise(Effect.all([recoverOnce, recoverOnce], { concurrency: 2 }))
    const wallMs = performance.now() - wallStart
    clearInterval(ticker)

    const concurrent = await runWithFile(
      concurrentFile,
      Effect.gen(function* () {
        const jobs = yield* DurableJobJournal.Service
        const rows = yield* jobs.list()
        const events = yield* eventHistogram(
          jobs,
          rows.map((row) => row.id),
        )
        return { rows, events }
      }),
    )

    const concurrentActions = (input: typeof first.results) => {
      const counts: Record<string, number> = {}
      for (const result of input) counts[result.action] = (counts[result.action] ?? 0) + 1
      return counts
    }
    const concurrentStatus = (status: string) => concurrent.rows.filter((row) => row.status === status).length
    const concurrentAttempts = concurrent.rows.map((row) => row.recoveryAttempts)
    const concurrentDuplicates = duplicates(concurrent.events.recovered)
    const concurrentCorrectness = {
      jobs: concurrent.rows.length,
      interrupted: concurrentStatus("interrupted"),
      running: concurrentStatus("running"),
      completed: concurrentStatus("completed"),
      jobsTransitionedTwice: concurrentAttempts.filter((value) => value > 1).length,
      attemptsMax: concurrentAttempts.length === 0 ? null : Math.max(...concurrentAttempts),
      ...concurrentDuplicates,
    }

    const loadEnd = machine()
    const report = {
      benchmark: "durable-job-journal",
      generatedAt: startedAt,
      machine: { ...loadStart, loadEnd, contaminated: contaminated(loadStart) },
      samples: {
        writeCycles: N,
        warmupCycles: WARMUP,
        recoveryJobs: M,
        concurrentRecoveryJobs: M,
        concurrentConnections: 2,
      },
      notes: [
        "The in-memory Map row is a harness baseline (same loop shape, no I/O), not a product latency claim.",
        "Recovery timings cover the recover() call only; connection open + migration is excluded.",
        "All timings are wall-clock milliseconds from performance.now() in a single Bun process.",
      ],
      writeOverhead: {
        journalCycle: stats(write.cycles),
        journalPhases: {
          create: stats(write.phases.create),
          markRunning: stats(write.phases.markRunning),
          complete: stats(write.phases.complete),
        },
        memoryBaselineCycle: stats(memory.cycles),
        memoryBaselinePhases: {
          set: stats(memory.phases.set),
          get: stats(memory.phases.get),
          delete: stats(memory.phases.delete),
        },
        overhead: {
          medianMultiple:
            stats(memory.cycles).median === 0 ? null : round(stats(write.cycles).median / stats(memory.cycles).median),
          medianDeltaMs: round(stats(write.cycles).median - stats(memory.cycles).median),
        },
      },
      recovery: {
        recoverMs: round(recovery.recoverMs),
        actions: recovery.firstActions,
        correctness: recoveryCorrectness,
      },
      concurrentRecovery: {
        wallMs: round(wallMs),
        eventLoopTicks: ticks,
        connections: [
          { ok: first.ok, ms: round(first.ms), actions: concurrentActions(first.results), error: first.error },
          { ok: second.ok, ms: round(second.ms), actions: concurrentActions(second.results), error: second.error },
        ],
        errors: [first.error, second.error].filter((error): error is string => error !== undefined),
        correctness: concurrentCorrectness,
      },
      orphanCountsAfterRecovery: {
        unfinishedRunningRows: recoveryCorrectness.running,
        distinctJobs: recovery.rows.length,
        recoveredEventMaxPerJob: recoveryCorrectness.maxPerJob,
        jobsWithMultipleRecoveredEvents: recoveryCorrectness.jobsWithMoreThanOne,
        duplicateRecoveredEvents: recoveryCorrectness.extraEvents,
      },
      idempotency,
      anomalies: [] as string[],
    }

    if (recoveryCorrectness.interrupted !== M)
      report.anomalies.push(`recovery: expected ${M} interrupted, got ${recoveryCorrectness.interrupted}`)
    if (recoveryCorrectness.running !== 0)
      report.anomalies.push(`recovery: ${recoveryCorrectness.running} rows still running`)
    if (recoveryCorrectness.completed !== 0)
      report.anomalies.push(`recovery: ${recoveryCorrectness.completed} rows completed`)
    if (recoveryCorrectness.extraEvents !== 0)
      report.anomalies.push(`recovery: ${recoveryCorrectness.extraEvents} duplicate recovered events`)
    if (!recoveryCorrectness.attemptsAllOne)
      report.anomalies.push(
        `recovery: recoveryAttempts not exactly 1 (min ${recoveryCorrectness.attemptsMin}, max ${recoveryCorrectness.attemptsMax})`,
      )
    if (!idempotency.allDeferred) report.anomalies.push("idempotency: a second pass produced a non-deferred action")
    if (idempotency.stateChanges !== 0)
      report.anomalies.push(`idempotency: ${idempotency.stateChanges} job rows changed`)
    if (idempotency.recoveredEventsAfter !== idempotency.recoveredEventsBefore)
      report.anomalies.push("idempotency: a second pass wrote recovered events")
    const concurrentFailures = report.concurrentRecovery.errors.length
    if (concurrentFailures > 0)
      report.anomalies.push(
        `concurrent: ${concurrentFailures}/2 connections failed with SQLITE_BUSY after the 5 s busy timeout; no duplicate work, but a loser cannot complete`,
      )
    if (concurrentCorrectness.interrupted !== M)
      report.anomalies.push(`concurrent: expected ${M} interrupted, got ${concurrentCorrectness.interrupted}`)
    if (concurrentCorrectness.running !== 0)
      report.anomalies.push(`concurrent: ${concurrentCorrectness.running} rows still running`)
    if (concurrentCorrectness.jobsTransitionedTwice !== 0)
      report.anomalies.push(`concurrent: ${concurrentCorrectness.jobsTransitionedTwice} jobs transitioned twice`)
    if (concurrentDuplicates.extraEvents !== 0)
      report.anomalies.push(`concurrent: ${concurrentDuplicates.extraEvents} duplicate recovered events`)

    mkdirSync(join(import.meta.dir, "../../../../docs/reports"), { recursive: true })
    writeFileSync(OUTPUT, `${JSON.stringify(report, null, 2)}\n`)

    const w = report.writeOverhead
    const table = [
      "",
      `## Durable job journal benchmark`,
      "",
      `- machine: ${loadStart.platform} ${loadStart.arch}, ${loadStart.cpus} cpus, ${loadStart.totalMemMb} MB RAM, Bun ${loadStart.bun}`,
      `- load average 1m/5m/15m: ${loadStart.loadAvg1m} / ${loadStart.loadAvg5m} / ${loadStart.loadAvg15m} at start, ${loadEnd.loadAvg1m} / ${loadEnd.loadAvg5m} / ${loadEnd.loadAvg15m} at end`,
      `- contaminated (load1m >= 2): ${report.machine.contaminated}`,
      "",
      `### 1. Write overhead (n=${N} cycles, ${WARMUP} warmup discarded)`,
      "",
      `| Path | n | median ms | p95 ms | total ms |`,
      `|---|---|---|---|---|`,
      `| Journal create -> markRunning -> complete | ${w.journalCycle.n} | ${fmt(w.journalCycle.median)} | ${fmt(w.journalCycle.p95)} | ${fmt(w.journalCycle.total)} |`,
      `| In-memory Map set -> get -> delete (harness baseline) | ${w.memoryBaselineCycle.n} | ${fmt(w.memoryBaselineCycle.median)} | ${fmt(w.memoryBaselineCycle.p95)} | ${fmt(w.memoryBaselineCycle.total)} |`,
      "",
      `Journal phases (median/p95 ms): create ${fmt(w.journalPhases.create.median)}/${fmt(w.journalPhases.create.p95)}, markRunning ${fmt(w.journalPhases.markRunning.median)}/${fmt(w.journalPhases.markRunning.p95)}, complete ${fmt(w.journalPhases.complete.median)}/${fmt(w.journalPhases.complete.p95)}.`,
      `The Map row is a harness baseline, not a product latency claim.`,
      "",
      `### 2-5. Recovery, concurrency, idempotency (M=${M})`,
      "",
      `| Scenario | n | wall ms | Result |`,
      `|---|---|---|---|`,
      `| Recovery pass (dead owner) | ${recoveryCorrectness.jobs} | ${fmt(report.recovery.recoverMs)} | ${recoveryCorrectness.interrupted} interrupted, ${recoveryCorrectness.running} running, ${recoveryCorrectness.completed} completed |`,
      `| Concurrent recovery (2 connections) | ${concurrentCorrectness.jobs} | ${fmt(report.concurrentRecovery.wallMs)} | ${concurrentCorrectness.interrupted} interrupted, ${concurrentDuplicates.extraEvents} duplicate recovered events, ${concurrentCorrectness.jobsTransitionedTwice} double transitions, ${concurrentFailures}/2 connections failed (SQLITE_BUSY), ${ticks} event-loop ticks |`,
      `| Second recovery pass (deferred annotations) | ${M} | ${fmt(idempotency.annotationMs)} | ${Object.keys(idempotency.actions).length === 0 ? "n/a" : "deferred events recorded"} |`,
      `| Third recovery pass (idempotency) | ${M} | ${fmt(idempotency.ms)} | all deferred: ${idempotency.allDeferred}, ${idempotency.stateChanges} state changes, ${idempotency.recoveredEventsAfter - idempotency.recoveredEventsBefore} new recovered events |`,
      "",
      `| Correctness count | Value |`,
      `|---|---|`,
      `| Unfinished running rows after recovery | ${report.orphanCountsAfterRecovery.unfinishedRunningRows} |`,
      `| Distinct jobs | ${report.orphanCountsAfterRecovery.distinctJobs} |`,
      `| Recovered events max per job | ${report.orphanCountsAfterRecovery.recoveredEventMaxPerJob} |`,
      `| Jobs with >1 recovered event | ${report.orphanCountsAfterRecovery.jobsWithMultipleRecoveredEvents} |`,
      `| Duplicate recovered events | ${report.orphanCountsAfterRecovery.duplicateRecoveredEvents} |`,
      `| recoveryAttempts == 1 for every job | ${recoveryCorrectness.attemptsAllOne} (min ${recoveryCorrectness.attemptsMin}, max ${recoveryCorrectness.attemptsMax}) |`,
      "",
      report.anomalies.length === 0 ? `Anomalies: none.` : `Anomalies: ${report.anomalies.join("; ")}`,
      `JSON: ${OUTPUT}`,
      "",
    ].join("\n")
    console.log(table)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

await main()
