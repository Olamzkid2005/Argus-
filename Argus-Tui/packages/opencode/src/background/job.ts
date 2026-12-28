import { InstanceState } from "@/effect/instance-state"
import { Identifier } from "@/id/id"
import { DurableJobJournal } from "./journal"
import { Log } from "@opencode-ai/core/util/log"
import { Cause, Clock, Context, Deferred, Effect, Exit, Layer, Option, Scope, SynchronizedRef } from "effect"

export type Status = "running" | "completed" | "error" | "cancelled" | "persistence_failed"

export type Info = {
  id: string
  type: string
  title?: string
  status: Status
  started_at: number
  completed_at?: number
  output?: string
  error?: string
  metadata?: Record<string, unknown>
  /** Parent job id when this job was spawned by another background job. */
  parentId?: string
}

type Active = {
  info: Info
  done: Deferred.Deferred<Info>
  scope: Scope.Closeable
  token: object
  pending: number
  next: number
  output?: { sequence: number; text: string }
}

type State = {
  jobs: SynchronizedRef.SynchronizedRef<Map<string, Active>>
  scope: Scope.Scope
  /** Ids this service started; instance shutdown only touches its own work. */
  owned: Set<string>
}

type FinishResult = {
  info?: Info
  done?: Deferred.Deferred<Info>
  scope?: Scope.Closeable
}

export type StartInput = {
  id?: string
  type: string
  title?: string
  metadata?: Record<string, unknown>
  /** Parent job id when this job was spawned by another background job. */
  parentId?: string
  run: Effect.Effect<string, unknown>
}

export type ExtendInput = {
  id: string
  run: Effect.Effect<string, unknown>
}

/**
 * Explicit re-dispatch of a job recovered from a previous process. The caller
 * supplies the fresh run effect, which is the execution context (session,
 * permission checks and tool approvals) the journal cannot reconstruct. This
 * is an internal service API, never a model-facing parameter.
 */
export type ResumeInput = {
  id: string
  type?: string
  title?: string
  metadata?: Record<string, unknown>
  run: Effect.Effect<string, unknown>
}

export type WaitInput = {
  id: string
  timeout?: number
}

export type WaitResult = {
  info?: Info
  timedOut: boolean
}

/**
 * Raised when a start would duplicate or replay an existing durable job.
 * Failing closed is deliberate. Replay is only possible through
 * `resume({ id, run })`, which requires a caller that can re-establish the
 * job's execution context; there is no free-text or automatic path.
 */
export class JobConflictError extends Error {
  constructor(
    readonly id: string,
    readonly status: string,
    message: string,
  ) {
    super(message)
    this.name = "JobConflictError"
  }
}

export interface Interface {
  readonly list: () => Effect.Effect<Info[]>
  readonly get: (id: string) => Effect.Effect<Info | undefined>
  readonly start: (input: StartInput) => Effect.Effect<Info>
  /**
   * Re-dispatch an interrupted job from a previous process. The journal row is
   * re-queued, then claimed and run with the caller-supplied effect. Fails
   * closed when the job is not interrupted, already known in memory, or past
   * its recovery limit. Never exposed to the model as a free-text flag.
   */
  readonly resume: (input: ResumeInput) => Effect.Effect<Info>
  readonly extend: (input: ExtendInput) => Effect.Effect<boolean>
  readonly wait: (input: WaitInput) => Effect.Effect<WaitResult>
  readonly cancel: (id: string) => Effect.Effect<Info | undefined>
  /**
   * Mark every running job owned by this process as interrupted in the
   * journal. Call on graceful shutdown, before the process exits.
   */
  readonly shutdown: () => Effect.Effect<number>
  /**
   * Discover unfinished jobs from previous processes. Never replays them:
   * running jobs whose owner is gone become `interrupted`.
   */
  readonly recover: () => Effect.Effect<DurableJobJournal.RecoveryResult[]>
}

export class Service extends Context.Service<Service, Interface>()("@opencode/BackgroundJob") {}

function snapshot(job: Active): Info {
  return {
    ...job.info,
    ...(job.info.metadata ? { metadata: { ...job.info.metadata } } : {}),
  }
}

function errorText(error: unknown) {
  if (error instanceof Error) return error.message
  return String(error)
}

function infoFromRecord(record: DurableJobJournal.JobRecord): Info {
  const status: Status =
    record.status === "failed"
      ? "error"
      : record.status === "running"
        ? "running"
        : record.status === "completed"
          ? "completed"
          : "cancelled"
  return {
    id: record.id,
    type: record.type,
    title: record.title,
    status,
    started_at: record.startedAt ?? record.timeCreated,
    completed_at: record.completedAt,
    output: record.output,
    error: record.error,
    metadata: record.metadata,
    parentId: record.parentId,
  }
}

const logJournalFailure = (cause: Cause.Cause<unknown>) =>
  Effect.sync(() => {
    Log.Default.warn("durable job journal write failed", { cause: Cause.pretty(cause) })
  })

const metaString = (metadata: Record<string, unknown> | undefined, key: string) => {
  const value = metadata?.[key]
  return typeof value === "string" ? value : undefined
}

export const layer = Layer.effect(
  Service,
  Effect.gen(function* () {
    const journal = Option.getOrUndefined(yield* Effect.serviceOption(DurableJobJournal.Service))

    /** Journal a value-producing transition, returning the fallback when no journal is installed. */
    const persist = <A>(fallback: A, effect: (journal: DurableJobJournal.Interface) => Effect.Effect<A, unknown>) =>
      journal ? effect(journal).pipe(Effect.tapCause(logJournalFailure)) : Effect.succeed(fallback)

    /**
     * Best-effort write used after execution finished or during teardown.
     * Returns whether the journal write completed without error; the boolean
     * result of the transition itself is intentionally not conflated with it.
     */
    const attempt = (effect: (journal: DurableJobJournal.Interface) => Effect.Effect<unknown, unknown>) =>
      journal
        ? effect(journal).pipe(
            Effect.as(true),
            Effect.catchCause((cause) => logJournalFailure(cause).pipe(Effect.as(false))),
          )
        : Effect.succeed(true)

    type PersistOutcome = { ok: true } | { ok: false; error: string }

    /**
     * Apply a durable transition and report whether it actually committed.
     * Unlike `attempt`, a rejected conditional transition (`false`) is a
     * failure too: callers must not present a terminal result the database
     * never accepted. A missing journal means no durability is installed and
     * therefore nothing to confirm.
     */
    const confirm = (
      effect: (journal: DurableJobJournal.Interface) => Effect.Effect<boolean, unknown>,
    ): Effect.Effect<PersistOutcome> =>
      journal
        ? effect(journal).pipe(
            Effect.map((applied) =>
              applied ? ({ ok: true } as const) : ({ ok: false, error: "durable state was not applied" } as const),
            ),
            Effect.catchCause((cause) =>
              logJournalFailure(cause).pipe(
                Effect.as({
                  ok: false,
                  error: DurableJobJournal.truncateText(errorText(Cause.squash(cause)), 500),
                } as const),
              ),
            ),
          )
        : Effect.succeed({ ok: true } as const)

    // Discover work left behind by previous processes before this service
    // hands out any new job. Failure is fatal: starting work without knowing
    // what was already running is how duplicates happen.
    const recovered = journal ? yield* journal.recover().pipe(Effect.tapCause(logJournalFailure), Effect.orDie) : []
    const changed = recovered.filter((result) => result.action === "interrupted" || result.action === "abandoned")
    if (changed.length > 0) {
      Log.Default.info("durable job recovery", {
        recovered: changed.map((result) => ({ id: result.job.id, action: result.action, reason: result.reason })),
      })
    }
    // Retention is best-effort and never blocks startup: terminal history is
    // prunable, recovery data is not.
    if (journal) {
      const pruned = yield* journal.prune().pipe(
        Effect.tapCause(logJournalFailure),
        Effect.catchCause(() => Effect.succeed(0)),
      )
      if (pruned > 0) Log.Default.info("durable job retention", { pruned })
    }

    const state = yield* InstanceState.make<State>(
      Effect.fn("BackgroundJob.state")(function* () {
        const s: State = {
          jobs: yield* SynchronizedRef.make(new Map()),
          scope: yield* Scope.Scope,
          owned: new Set<string>(),
        }
        // Scope teardown is the graceful path (instance disposal, worker
        // shutdown). Abrupt termination is handled by recovery on next start.
        yield* Effect.addFinalizer(() =>
          Effect.forEach(
            [...s.owned],
            (id) => attempt((journal) => journal.interrupt(id, "instance disposed while the job was running")),
            { discard: true },
          ).pipe(Effect.asVoid),
        )
        return s
      }),
    )

    const shutdown = Effect.fn("BackgroundJob.shutdown")(function* () {
      if (!journal) return 0
      return yield* journal.interruptOwned("process shut down while the job was running").pipe(
        Effect.tapCause(logJournalFailure),
        Effect.catchCause(() => Effect.succeed(0)),
      )
    })

    const recover = Effect.fn("BackgroundJob.recover")(function* () {
      if (!journal) return []
      return yield* journal.recover().pipe(Effect.tapCause(logJournalFailure), Effect.orDie)
    })

    const settle = Effect.fn("BackgroundJob.settle")(function* (
      id: string,
      jobToken: object,
      sequence: number,
      exit: Exit.Exit<string, unknown>,
    ) {
      const completed_at = yield* Clock.currentTimeMillis
      const s = yield* InstanceState.get(state)
      // The terminal journal write happens inside the state lock, before the
      // new state is committed. A waiter therefore never observes a terminal
      // status the database did not accept: on failure the job is reported as
      // `persistence_failed`, which is distinct from execution completion and
      // keeps the id in `owned` so shutdown still records the interruption.
      const result = yield* SynchronizedRef.modifyEffect(
        s.jobs,
        (jobs): Effect.Effect<readonly [FinishResult, Map<string, Active>]> =>
          Effect.gen(function* () {
            const job = jobs.get(id)
            if (!job) return [{}, jobs] as const
            if (job.token !== jobToken) return [{}, jobs] as const
            if (job.info.status !== "running") return [{ info: snapshot(job) }, jobs] as const
            const pending = job.pending - 1
            const output =
              Exit.isSuccess(exit) && (!job.output || sequence > job.output.sequence)
                ? { sequence, text: exit.value }
                : job.output
            if (Exit.isSuccess(exit) && pending > 0) {
              return [{}, new Map(jobs).set(id, { ...job, pending, output })] as const
            }
            const interrupted = Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)
            const status: Exclude<Status, "running" | "persistence_failed"> = Exit.isSuccess(exit)
              ? "completed"
              : interrupted
                ? "cancelled"
                : "error"
            const completed: Info = {
              ...job.info,
              status,
              completed_at,
              ...(output ? { output: output.text } : {}),
              ...(Exit.isFailure(exit) ? { error: errorText(Cause.squash(exit.cause)) } : {}),
            }
            let info = completed
            if (journal) {
              const outcome = yield* confirm((journal) =>
                status === "completed"
                  ? journal.complete({ id, output: completed.output })
                  : status === "error"
                    ? journal.fail({ id, error: completed.error ?? "unknown error" })
                    : interrupted
                      ? journal.interrupt(id, "execution was interrupted")
                      : journal.cancel(id),
              )
              if (outcome.ok) s.owned.delete(id)
              else {
                info = {
                  ...completed,
                  status: "persistence_failed",
                  error: `execution ${status} could not be recorded durably: ${outcome.error}`,
                }
              }
            } else {
              s.owned.delete(id)
            }
            return [
              { info: snapshot({ ...job, info }), done: job.done, scope: job.scope },
              new Map(jobs).set(id, { ...job, pending: 0, output, info }),
            ] as const
          }),
      )
      if (result.info && result.done) yield* Deferred.succeed(result.done, result.info).pipe(Effect.ignore)
      if (result.scope) {
        yield* Scope.close(result.scope, Exit.void).pipe(Effect.forkIn(s.scope, { startImmediately: true }))
      }
      return result.info
    })

    const fork = Effect.fn("BackgroundJob.fork")(function* (
      scope: Scope.Scope,
      id: string,
      jobToken: object,
      sequence: number,
      run: Effect.Effect<string, unknown>,
    ) {
      return yield* run.pipe(
        Effect.matchCauseEffect({
          onSuccess: (output) => settle(id, jobToken, sequence, Exit.succeed(output)),
          onFailure: (cause) => settle(id, jobToken, sequence, Exit.failCause(cause)),
        }),
        Effect.asVoid,
        Effect.forkIn(scope, { startImmediately: true }),
      )
    })

    const list: Interface["list"] = Effect.fn("BackgroundJob.list")(function* () {
      return Array.from((yield* SynchronizedRef.get((yield* InstanceState.get(state)).jobs)).values())
        .map(snapshot)
        .toSorted((a, b) => a.started_at - b.started_at)
    })

    const get: Interface["get"] = Effect.fn("BackgroundJob.get")(function* (id) {
      const job = (yield* SynchronizedRef.get((yield* InstanceState.get(state)).jobs)).get(id)
      if (job) return snapshot(job)
      if (!journal) return
      const record = yield* journal.get(id).pipe(
        Effect.catchCause((cause) => logJournalFailure(cause).pipe(Effect.as(undefined))),
      )
      return record ? infoFromRecord(record) : undefined
    })

    const start: Interface["start"] = Effect.fn("BackgroundJob.start")(function* (input: StartInput) {
      return yield* Effect.uninterruptibleMask((restore) =>
        Effect.gen(function* () {
          const s = yield* InstanceState.get(state)
          const id = input.id ?? Identifier.ascending("job")
          const started_at = yield* Clock.currentTimeMillis
          const done = yield* Deferred.make<Info>()
          const metadata = input.metadata

          return yield* SynchronizedRef.modifyEffect(
            s.jobs,
            Effect.fnUntraced(function* (jobs) {
              const existing = jobs.get(id)
              if (existing?.info.status === "running") return [snapshot(existing), jobs] as const

              if (journal) {
                // Journal before execution: a job that runs must already have
                // a row, so a crash can never leave an untracked job behind.
                yield* persist<void>(undefined, (journal) =>
                  journal
                    .create({
                      id,
                      type: input.type,
                      title: input.title,
                      metadata,
                      parentId: input.parentId ?? metaString(metadata, "parentJobId"),
                      sessionId: metaString(metadata, "sessionId"),
                      parentSessionId: metaString(metadata, "parentSessionId"),
                    })
                    .pipe(Effect.asVoid),
                ).pipe(Effect.orDie)

                // A job this process already knows may be deliberately
                // restarted after it finished. A job discovered only in the
                // journal must still be queued; interrupted work is never
                // replayed without a trusted resumption path (none exists).
                const claimed = yield* persist(true, (journal) =>
                  journal.markRunning({ id, allowRestart: existing !== undefined }),
                ).pipe(Effect.orDie)
                if (!claimed) {
                  const latest = yield* persist<DurableJobJournal.JobRecord | undefined>(undefined, (journal) =>
                    journal.get(id),
                  ).pipe(Effect.orDie)
                  return yield* Effect.die(
                    new JobConflictError(
                      id,
                      latest?.status ?? "missing",
                      latest?.status === "running"
                        ? `job ${id} is already running`
                        : `job ${id} is ${latest?.status ?? "missing"}; resume it only through the typed internal API with a fresh run context`,
                    ),
                  )
                }
              }

              const scope = yield* Scope.fork(s.scope, "parallel")
              const jobToken = {}
              s.owned.add(id)
              yield* fork(scope, id, jobToken, 0, restore(input.run))
              const job = {
                info: {
                  id,
                  type: input.type,
                  title: input.title,
                  status: "running" as const,
                  started_at,
                  metadata,
                  parentId: input.parentId,
                },
                done,
                scope,
                token: jobToken,
                pending: 1,
                next: 1,
              }
              return [snapshot(job), new Map(jobs).set(id, job)] as const
            }),
          )
        }),
      )
    })

    const resume: Interface["resume"] = Effect.fn("BackgroundJob.resume")(function* (input: ResumeInput) {
      const s = yield* InstanceState.get(state)
      if (!journal) {
        return yield* Effect.die(new JobConflictError(input.id, "missing", "durable job journal is not installed"))
      }
      const existing = (yield* SynchronizedRef.get(s.jobs)).get(input.id)
      if (existing) {
        return yield* Effect.die(
          new JobConflictError(
            input.id,
            existing.info.status,
            `job ${input.id} is ${existing.info.status}; only a job discovered from a previous process can be resumed`,
          ),
        )
      }
      const row = yield* persist<DurableJobJournal.JobRecord | undefined>(undefined, (journal) =>
        journal.get(input.id),
      ).pipe(Effect.orDie)
      if (!row) return yield* Effect.die(new JobConflictError(input.id, "missing", `job ${input.id} was not found`))
      if (row.status !== "interrupted") {
        return yield* Effect.die(
          new JobConflictError(
            input.id,
            row.status,
            `job ${input.id} is ${row.status}; only interrupted jobs can be resumed`,
          ),
        )
      }
      // The guarded transition re-checks the observed owner, so a concurrent
      // recovery/resume cannot re-queue a row this caller no longer owns.
      const resumed = yield* persist(false, (journal) =>
        journal.resume({ id: input.id, expectedOwnerToken: row.ownerToken }),
      ).pipe(Effect.orDie)
      if (!resumed) {
        return yield* Effect.die(
          new JobConflictError(
            input.id,
            row.status,
            `job ${input.id} could not be resumed; it changed concurrently or reached its retry limit`,
          ),
        )
      }
      return yield* start({
        id: input.id,
        type: input.type ?? row.type,
        title: input.title ?? row.title,
        metadata: input.metadata ?? row.metadata,
        parentId: row.parentId,
        run: input.run,
      })
    })

    const extend: Interface["extend"] = Effect.fn("BackgroundJob.extend")(function* (input: ExtendInput) {
      return yield* Effect.uninterruptibleMask((restore) =>
        Effect.gen(function* () {
          const s = yield* InstanceState.get(state)
          return yield* SynchronizedRef.modifyEffect(
            s.jobs,
            Effect.fnUntraced(function* (jobs) {
              const job = jobs.get(input.id)
              if (!job || job.info.status !== "running") return [false, jobs] as const
              yield* fork(job.scope, input.id, job.token, job.next, restore(input.run))
              return [
                true,
                new Map(jobs).set(input.id, {
                  ...job,
                  pending: job.pending + 1,
                  next: job.next + 1,
                }),
              ] as const
            }),
          )
        }),
      )
    })

    const wait: Interface["wait"] = Effect.fn("BackgroundJob.wait")(function* (input: WaitInput) {
      const job = (yield* SynchronizedRef.get((yield* InstanceState.get(state)).jobs)).get(input.id)
      if (!job) return { timedOut: false }
      if (job.info.status !== "running") return { info: snapshot(job), timedOut: false }
      if (input.timeout === undefined) return { info: yield* Deferred.await(job.done), timedOut: false }
      if (input.timeout <= 0) return { info: snapshot(job), timedOut: true }
      const info = yield* Deferred.await(job.done).pipe(Effect.timeoutOption(input.timeout))
      if (info._tag === "Some") return { info: info.value, timedOut: false }
      return { info: snapshot(job), timedOut: true }
    })

    const cancel: Interface["cancel"] = Effect.fn("BackgroundJob.cancel")(function* (id: string) {
      const completed_at = yield* Clock.currentTimeMillis
      const s = yield* InstanceState.get(state)
      // Same ordering as settle(): commit the durable transition before waking
      // waiters or closing the scope. A cancellation the journal did not
      // accept is reported as `persistence_failed`, never as cancelled.
      const result = yield* SynchronizedRef.modifyEffect(
        s.jobs,
        (jobs): Effect.Effect<readonly [FinishResult, Map<string, Active>]> =>
          Effect.gen(function* () {
            const job = jobs.get(id)
            if (!job) return [{}, jobs] as const
            if (job.info.status !== "running") return [{ info: snapshot(job) }, jobs] as const
            const cancelled: Info = { ...job.info, status: "cancelled", completed_at }
            let info = cancelled
            if (journal) {
              const outcome = yield* confirm((journal) => journal.cancel(id))
              if (outcome.ok) s.owned.delete(id)
              else {
                info = {
                  ...cancelled,
                  status: "persistence_failed",
                  error: `cancellation could not be recorded durably: ${outcome.error}`,
                }
              }
            } else {
              s.owned.delete(id)
            }
            return [
              { info: snapshot({ ...job, info }), done: job.done, scope: job.scope },
              new Map(jobs).set(id, { ...job, pending: 0, info }),
            ] as const
          }),
      )
      if (result.info && result.done) yield* Deferred.succeed(result.done, result.info).pipe(Effect.ignore)
      if (result.scope) yield* Scope.close(result.scope, Exit.void)
      if (result.info) return result.info

      if (!journal) return undefined
      const current = yield* persist<DurableJobJournal.JobRecord | undefined>(undefined, (journal) =>
        journal.get(id),
      ).pipe(Effect.catchCause((cause) => logJournalFailure(cause).pipe(Effect.as(undefined))))
      if (!current) return undefined
      if (current.status === "cancelled") return infoFromRecord(current)
      // A running job belongs to another live process; this service cannot
      // stop it and must not pretend it was cancelled. Queued and interrupted
      // work has no live execution to stop.
      if (current.status === "running" || current.status === "completed" || current.status === "failed")
        return undefined
      if (!(yield* attempt((journal) => journal.cancel(id)))) return undefined
      const row = yield* persist<DurableJobJournal.JobRecord | undefined>(undefined, (journal) => journal.get(id)).pipe(
        Effect.catchCause((cause) => logJournalFailure(cause).pipe(Effect.as(undefined))),
      )
      return row ? infoFromRecord(row) : undefined
    })

    return Service.of({ list, get, start, resume, extend, wait, cancel, shutdown, recover })
  }),
)

export const defaultLayer = layer.pipe(Layer.provide(DurableJobJournal.defaultLayer))

export * as BackgroundJob from "./job"
