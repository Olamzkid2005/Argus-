import { Database } from "@opencode-ai/core/database/database"
import { execFileSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { and, asc, eq, inArray, isNull, lt } from "drizzle-orm"
import { Cause, Context, Effect, Layer, Schedule } from "effect"
import { Identifier } from "@/id/id"
import { DurableJobEventTable, DurableJobTable } from "./sql"
import type { EffectDrizzleQueryError } from "drizzle-orm/effect-core/errors"
import type { SqlError } from "effect/unstable/sql/SqlError"

/**
 * Durable job journal.
 *
 * Persistence infrastructure for `background/job.ts`; it never grants
 * permissions and never re-executes work. `resume` is a typed internal API
 * that only re-queues an interrupted row; the caller must supply fresh
 * execution context (a new run effect) before anything runs. There is no
 * free-text, model-controlled or automatic replay path.
 *
 * Concurrency and idempotency come from conditional updates inside immediate
 * SQLite transactions: a transition only applies when the row is still in the
 * state that was read, so two recoverers cannot both claim the same job and a
 * repeated recovery is a no-op rather than a second execution.
 */

export type JournalError = EffectDrizzleQueryError | SqlError

export type JobStatus = "queued" | "running" | "completed" | "failed" | "cancelled" | "interrupted"

export type EventKind =
  | "created"
  | "started"
  | "completed"
  | "failed"
  | "cancelled"
  | "interrupted"
  | "recovered"
  | "resumed"
  | "deferred"
  | "abandoned"

export type JobRecord = {
  id: string
  type: string
  title?: string
  status: JobStatus
  parentId?: string
  sessionId?: string
  parentSessionId?: string
  ownerPid: number
  ownerToken: string
  /** Platform start fingerprint for `ownerPid`; detects pid reuse. */
  ownerStart?: string
  metadata?: Record<string, unknown>
  output?: string
  error?: string
  recoveryAttempts: number
  lastRecoveredAt?: number
  recoveryReason?: string
  startedAt?: number
  completedAt?: number
  timeCreated: number
  timeUpdated: number
}

export type JobEvent = {
  id: string
  jobId: string
  kind: EventKind
  detail?: string
  metadata?: Record<string, unknown>
  timeCreated: number
}

/**
 * What recovery did with one unfinished job.
 *
 * - `interrupted`: a running job whose owning process is gone. Marked
 *   interrupted; never replayed automatically.
 * - `queued`: recorded but never started, so nothing was executed. Left queued
 *   for an explicit dispatcher.
 * - `live`: still owned by a live process; left untouched.
 * - `deferred`: an interrupted job awaiting an operator decision. There is no
 *   automatic replay and no resume entry point.
 * - `abandoned`: interrupted for too long / too many attempts; marked failed
 *   with an explicit reason.
 */
export type RecoveryAction = "interrupted" | "queued" | "live" | "deferred" | "abandoned"

export type RecoveryResult = {
  job: JobRecord
  action: RecoveryAction
  reason: string
}

export type CreateInput = {
  id: string
  type: string
  title?: string
  parentId?: string
  sessionId?: string
  parentSessionId?: string
  metadata?: Record<string, unknown>
  ownerPid?: number
  ownerToken?: string
  ownerStart?: string
}

export type MarkRunningInput = {
  id: string
  ownerPid?: number
  /**
   * Permit claiming a terminal row that this process is deliberately
   * restarting (the in-memory service only sets this for a job it already
   * knows). Never used for a job discovered after restart.
   */
  allowRestart?: boolean
}

export type RecoverOptions = {
  /** Token of the recovering service. Defaults to this service's token. */
  ownerToken?: string
  /** A job interrupted longer ago than this is abandoned instead of kept. */
  maxInterruptedMs?: number
  /** An interrupted job recovered more often than this is abandoned. */
  maxAttempts?: number
  /**
   * Check liveness of the owning pid. Defaults to {@link processAlive}, which
   * also rejects a reused pid when a start fingerprint is recorded.
   */
  isAlive?: (pid: number, start?: string) => boolean
  /** Clock override for deterministic tests. */
  now?: () => number
}

export interface Interface {
  /** Journal a job that is about to run. Idempotent for the same id. */
  readonly create: (input: CreateInput) => Effect.Effect<JobRecord, JournalError>
  /** queued → running. Returns false when the row could not be claimed. */
  readonly markRunning: (input: MarkRunningInput) => Effect.Effect<boolean, JournalError>
  readonly complete: (input: { id: string; output?: string }) => Effect.Effect<boolean, JournalError>
  readonly fail: (input: { id: string; error: string }) => Effect.Effect<boolean, JournalError>
  readonly cancel: (id: string) => Effect.Effect<boolean, JournalError>
  /**
   * running → interrupted. Used when execution stops for a reason that is not
   * an operator cancellation (shutdown, fiber interrupt).
   */
  readonly interrupt: (id: string, reason: string) => Effect.Effect<boolean, JournalError>
  /** Mark every running job owned by this service as interrupted (shutdown). */
  readonly interruptOwned: (reason: string, ownerToken?: string) => Effect.Effect<number, JournalError>
  /**
   * Re-queue an interrupted job for explicit re-dispatch. This never executes
   * anything; the caller must supply a fresh run effect to the job service.
   * Rejected unless the row is still interrupted and under the retry limit.
   */
  readonly resume: (input: {
    id: string
    maxAttempts?: number
    expectedOwnerToken?: string
  }) => Effect.Effect<boolean, JournalError>
  /** Discover unfinished jobs and record what happened to each. */
  readonly recover: (options?: RecoverOptions) => Effect.Effect<RecoveryResult[], JournalError>
  /**
   * Delete terminal jobs (and their events, by cascade) older than the
   * retention window. Non-terminal rows are never deleted, so recovery data
   * cannot be pruned away.
   */
  readonly prune: (options?: PruneOptions) => Effect.Effect<number, JournalError>
  readonly get: (id: string) => Effect.Effect<JobRecord | undefined, JournalError>
  readonly list: (options?: { status?: JobStatus[] }) => Effect.Effect<JobRecord[], JournalError>
  /** Jobs spawned by `parentId`. */
  readonly children: (parentId: string) => Effect.Effect<JobRecord[], JournalError>
  readonly events: (jobId: string) => Effect.Effect<JobEvent[], JournalError>
}

export class Service extends Context.Service<Service, Interface>()("@opencode/DurableJobJournal") {}

export const defaultPid = () => process.pid

export const DEFAULT_MAX_ATTEMPTS = 3
export const DEFAULT_MAX_INTERRUPTED_MS = 24 * 60 * 60 * 1000

/**
 * Retention and size policy for the durable journal.
 *
 * Terminal jobs are kept for a week so a user can inspect what happened after
 * a restart; after that they are pruned together with their events. Queued,
 * running and interrupted rows are never pruned because recovery depends on
 * them. Persisted payloads are capped and metadata is stripped of
 * credential-shaped keys, so the journal cannot become an unbounded store of
 * secrets or model output.
 */
export const JOURNAL_LIMITS = {
  title: 500,
  output: 16_000,
  error: 4_000,
  detail: 1_000,
  metadataString: 512,
  metadataEntries: 50,
  metadataDepth: 3,
  metadataBytes: 8_000,
} as const

export const DEFAULT_TERMINAL_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
export const DEFAULT_PRUNE_BATCH = 500
/** Upper bound on prune work per call (20 × 500 rows by default). */
export const DEFAULT_PRUNE_MAX_BATCHES = 20

export type PruneOptions = {
  /** Terminal rows whose `time_updated` is older than this are deleted. */
  terminalOlderThanMs?: number
  /** Clock override for deterministic tests. */
  now?: () => number
  /** Maximum rows deleted in one batch. */
  batch?: number
  /** Batches attempted per call; a large backlog drains across bounded work. */
  maxBatches?: number
}

const SENSITIVE_KEY = /token|secret|password|passwd|credential|authorization|api[_-]?key|private[_-]?key|bearer/i

export function truncateText(value: string, max: number): string {
  if (value.length <= max) return value
  return `${value.slice(0, max)}…[truncated]`
}

/**
 * Credential-shaped substrings commonly emitted by tools and model output.
 * Key-name stripping alone is not enough: a valid command result can still
 * contain a token in its stdout/stderr. These patterns are deliberately
 * specific (provider prefixes and `key=value` assignments) to avoid mangling
 * ordinary prose.
 */
const SECRET_PATTERNS: Array<{ pattern: RegExp; replacement: string }> = [
  {
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED PRIVATE KEY]",
  },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: "[REDACTED]" },
  {
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replacement: "[REDACTED]",
  },
  { pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, replacement: "[REDACTED]" },
  { pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: "[REDACTED]" },
  { pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g, replacement: "[REDACTED]" },
  { pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replacement: "[REDACTED]" },
  { pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g, replacement: "[REDACTED]" },
  { pattern: /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{16,}/gi, replacement: "$1 [REDACTED]" },
  {
    pattern:
      /\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[:=]\s*["']?)[^\s"',;]{8,}/gi,
    replacement: "$1[REDACTED]",
  },
]

export function redactSecrets(value: string): string {
  return SECRET_PATTERNS.reduce((text, { pattern, replacement }) => text.replace(pattern, replacement), value)
}

/** Redact before capping, so truncation cannot leave a partial secret behind. */
export function sanitizeText(value: string, max: number): string {
  return truncateText(redactSecrets(value), max)
}

function sanitizeValue(value: unknown, depth: number): unknown {
  if (value === null) return null
  if (typeof value === "string") return sanitizeText(value, JOURNAL_LIMITS.metadataString)
  if (typeof value === "number" || typeof value === "boolean") return value
  if (typeof value !== "object") return undefined
  if (depth >= JOURNAL_LIMITS.metadataDepth) return "[truncated]"
  if (Array.isArray(value)) {
    return value.slice(0, JOURNAL_LIMITS.metadataEntries).map((item) => sanitizeValue(item, depth + 1))
  }
  const out: Record<string, unknown> = {}
  for (const [key, item] of Object.entries(value as Record<string, unknown>).slice(0, JOURNAL_LIMITS.metadataEntries)) {
    if (SENSITIVE_KEY.test(key)) continue
    out[truncateText(key, 128)] = sanitizeValue(item, depth + 1)
  }
  return out
}

/**
 * Strip credential-shaped keys and cap the size of persisted metadata. The
 * journal only needs execution context (session ids, agent/model identity);
 * everything else is best-effort and must not become a secret store.
 */
export function sanitizeMetadata(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined
  const sanitized = sanitizeValue(value, 0) as Record<string, unknown>
  if (JSON.stringify(sanitized).length > JOURNAL_LIMITS.metadataBytes) {
    return { note: "metadata omitted: exceeds durable journal size limit" }
  }
  return sanitized
}

/**
 * A pid is alive when signal 0 succeeds, or fails with EPERM (the process
 * exists but belongs to someone else). ESRCH means it is gone.
 */
export function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM"
  }
}

/**
 * Platform start fingerprint for a pid. A pid alone is not an identity: after
 * the owner dies the OS can reuse the number for an unrelated process. Pairing
 * the pid with its start time lets recovery tell the two apart.
 *
 * - Linux: `/proc/<pid>/stat` field 22 (starttime, clock ticks since boot).
 * - macOS: `ps -p <pid> -o lstart=` (second granularity).
 *
 * Returns undefined when the platform cannot report it.
 */
export function processStartFingerprint(pid: number): string | undefined {
  if (!Number.isInteger(pid) || pid <= 0) return undefined
  try {
    if (process.platform === "linux") {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8")
      const end = stat.lastIndexOf(")")
      const fields = stat
        .slice(end + 2)
        .trim()
        .split(/\s+/)
      const start = fields[19]
      return start === undefined ? undefined : `linux:${start}`
    }
    if (process.platform === "darwin") {
      const output = execFileSync("ps", ["-p", String(pid), "-o", "lstart="], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim()
      return output.length === 0 ? undefined : `darwin:${output}`
    }
  } catch {
    return undefined
  }
  return undefined
}

/**
 * Liveness that also rejects a reused pid. A missing stored fingerprint (legacy
 * row) or an unreadable current one falls back to pid liveness — the safe
 * direction is leaving a possibly-live owner untouched, never replaying it.
 */
export function processAlive(pid: number, start?: string): boolean {
  if (!pidAlive(pid)) return false
  if (start === undefined) return true
  const current = processStartFingerprint(pid)
  return current === undefined || current === start
}

const TERMINAL: JobStatus[] = ["completed", "failed", "cancelled"]

export const isTerminal = (status: JobStatus) => TERMINAL.includes(status)

type JobPatch = Partial<Omit<typeof DurableJobTable.$inferInsert, "id" | "time_created">>

function toRecord(row: typeof DurableJobTable.$inferSelect): JobRecord {
  return {
    id: row.id,
    type: row.type,
    title: row.title ?? undefined,
    status: row.status as JobStatus,
    parentId: row.parent_id ?? undefined,
    sessionId: row.session_id ?? undefined,
    parentSessionId: row.parent_session_id ?? undefined,
    ownerPid: row.owner_pid,
    ownerToken: row.owner_token,
    ownerStart: row.owner_start ?? undefined,
    metadata: (row.metadata ?? undefined) as Record<string, unknown> | undefined,
    output: row.output ?? undefined,
    error: row.error ?? undefined,
    recoveryAttempts: row.recovery_attempts,
    lastRecoveredAt: row.last_recovered_at ?? undefined,
    recoveryReason: row.recovery_reason ?? undefined,
    startedAt: row.started_at ?? undefined,
    completedAt: row.completed_at ?? undefined,
    timeCreated: row.time_created,
    timeUpdated: row.time_updated,
  }
}

function toEvent(row: typeof DurableJobEventTable.$inferSelect): JobEvent {
  return {
    id: row.id,
    jobId: row.job_id,
    kind: row.kind as EventKind,
    detail: row.detail ?? undefined,
    metadata: (row.metadata ?? undefined) as Record<string, unknown> | undefined,
    timeCreated: row.time_created,
  }
}

/**
 * True when a failure is SQLite lock contention. bun:sqlite executes
 * statements synchronously, so a contended `BEGIN IMMEDIATE` blocks the whole
 * thread inside the busy handler (`busy_timeout` = 5 s) until it times out
 * with SQLITE_BUSY — the lock holder cannot commit meanwhile, so the loser
 * always loses the full timeout. Retrying the whole guarded transition after
 * an asynchronous backoff is safe (every transition re-reads state and only
 * applies while the row still matches) and lets the holder finish first.
 * The busy error surfaces wrapped by drizzle, hence the cause-graph walk.
 */
const isBusy = (cause: Cause.Cause<unknown>): boolean => {
  const squashed = Cause.squash(cause) as { reason?: { _tag?: string }; cause?: unknown } | undefined
  if (squashed?.reason?._tag === "LockTimeoutError") return true
  const nested = Cause.squash(cause) as { cause?: { cause?: { code?: string }; code?: string } } | undefined
  return nested?.cause?.cause?.code === "SQLITE_BUSY" || nested?.cause?.code === "SQLITE_BUSY"
}

const busySchedule = Schedule.exponential("10 millis").pipe(Schedule.both(Schedule.recurs(6)))

/**
 * Retry a lock-contended journal write with backoff; other errors pass
 * through unchanged. The busy signal can arrive as a typed failure or as a
 * defect (drizzle wraps driver errors), and `Effect.retry` only sees typed
 * failures, so unwrapping goes through the cause.
 */
const retryBusy = <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
  effect.pipe(
    Effect.catchCause((cause) =>
      isBusy(cause)
        ? Effect.retry(effect, {
            schedule: busySchedule,
            while: (error: E) => isBusy(Cause.fail(error)),
          }).pipe(Effect.catchCause((retryCause) => Effect.failCause(retryCause)))
        : Effect.failCause(cause),
    ),
  )

/**
 * Like {@link retryBusy} for the recovery loop: the predicate inspects the
 * whole cause so a busy error thrown mid-loop (after some jobs were already
 * processed) retries from a fresh snapshot. Re-processing is idempotent —
 * guarded transitions and the once-only deferred event make a second pass a
 * no-op for jobs already handled.
 */
const retryBusyCause = retryBusy

const eventRow = (jobId: string, kind: EventKind, detail?: string, metadata?: Record<string, unknown>) => {
  const now = Date.now()
  return {
    id: Identifier.ascending("event"),
    job_id: jobId,
    kind,
    detail: detail === undefined ? undefined : sanitizeText(detail, JOURNAL_LIMITS.detail),
    metadata: sanitizeMetadata(metadata),
    time_created: now,
    time_updated: now,
  }
}

export const layer = Layer.effect(
  Service,
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    // A fresh token per service construction. It is intentionally not the pid:
    // pids are reused, tokens are not.
    const ownerToken = crypto.randomUUID()
    const ownerStart = processStartFingerprint(process.pid)

    const get = Effect.fn("DurableJobJournal.get")(function* (id: string) {
      const row = yield* db.select().from(DurableJobTable).where(eq(DurableJobTable.id, id)).get()
      return row ? toRecord(row) : undefined
    })

    const create = Effect.fn("DurableJobJournal.create")(function* (input: CreateInput) {
      const now = Date.now()
      return yield* retryBusyCause(
        db.transaction(
          (tx) =>
            Effect.gen(function* () {
              let parentId = input.parentId
              if (parentId) {
                const parent = yield* tx
                  .select({ id: DurableJobTable.id })
                  .from(DurableJobTable)
                  .where(eq(DurableJobTable.id, parentId))
                  .get()
                if (!parent || parentId === input.id) parentId = undefined
              }

              const inserted = yield* tx
                .insert(DurableJobTable)
                .values({
                  id: input.id,
                  type: input.type,
                  title: input.title === undefined ? undefined : sanitizeText(input.title, JOURNAL_LIMITS.title),
                  status: "queued",
                  parent_id: parentId,
                  session_id: input.sessionId,
                  parent_session_id: input.parentSessionId,
                  owner_pid: input.ownerPid ?? defaultPid(),
                  owner_token: input.ownerToken ?? ownerToken,
                  owner_start: input.ownerStart ?? (input.ownerPid === undefined ? ownerStart : undefined),
                  metadata: sanitizeMetadata(input.metadata),
                  time_created: now,
                  time_updated: now,
                })
                .onConflictDoNothing()
                .returning({ id: DurableJobTable.id })
                .get()

              if (inserted) {
                yield* tx
                  .insert(DurableJobEventTable)
                  .values(eventRow(input.id, "created", undefined, { type: input.type }))
                  .run()
              }

              const row = yield* tx.select().from(DurableJobTable).where(eq(DurableJobTable.id, input.id)).get()
              if (!row) return yield* Effect.die(new Error(`durable job ${input.id} vanished after insert`))
              return toRecord(row)
            }),
          { behavior: "immediate" },
        ),
      )
    })

    /**
     * Guarded transition. The row is read, then updated only while it is still
     * in the state that was read; a concurrent transition makes the update a
     * no-op instead of overwriting it.
     */
    const transition = Effect.fnUntraced(function* (input: {
      id: string
      from: JobStatus[]
      set: JobPatch
      event: EventKind
      detail?: string
      metadata?: Record<string, unknown>
      requireOwner?: boolean
      /**
       * Owner token observed when the row was snapshotted. Recovery passes
       * carry this so a row claimed by a new owner between the snapshot and
       * the transition cannot be interrupted by a stale pass.
       */
      expectedOwnerToken?: string
      now?: number
    }) {
      const now = input.now ?? Date.now()
      return yield* retryBusyCause(
        db.transaction(
          (tx) =>
            Effect.gen(function* () {
              const row = yield* tx.select().from(DurableJobTable).where(eq(DurableJobTable.id, input.id)).get()
              if (!row || !input.from.includes(row.status as JobStatus)) return false
              if (input.requireOwner && row.owner_token !== ownerToken) return false
              if (input.expectedOwnerToken !== undefined && row.owner_token !== input.expectedOwnerToken) return false

              const updated = yield* tx
                .update(DurableJobTable)
                .set({ ...input.set, time_updated: now })
                .where(
                  and(
                    eq(DurableJobTable.id, input.id),
                    eq(DurableJobTable.status, row.status),
                    ...(input.requireOwner ? [eq(DurableJobTable.owner_token, ownerToken)] : []),
                    ...(input.expectedOwnerToken !== undefined
                      ? [eq(DurableJobTable.owner_token, input.expectedOwnerToken)]
                      : []),
                  ),
                )
                .returning({ id: DurableJobTable.id })
                .get()
              if (!updated) return false

              yield* tx
                .insert(DurableJobEventTable)
                .values(eventRow(input.id, input.event, input.detail, input.metadata))
                .run()
              return true
            }),
          { behavior: "immediate" },
        ),
      )
    })

    const markRunning = Effect.fn("DurableJobJournal.markRunning")(function* (input: MarkRunningInput) {
      const now = Date.now()
      return yield* retryBusyCause(
        db.transaction(
          (tx) =>
            Effect.gen(function* () {
              const row = yield* tx.select().from(DurableJobTable).where(eq(DurableJobTable.id, input.id)).get()
              if (!row) return false

              const allowed: JobStatus[] = input.allowRestart
                ? ["queued", "completed", "failed", "cancelled"]
                : ["queued"]
              if (!allowed.includes(row.status as JobStatus)) return false

              const updated = yield* tx
                .update(DurableJobTable)
                .set({
                  status: "running",
                  owner_pid: input.ownerPid ?? defaultPid(),
                  owner_token: ownerToken,
                  owner_start: input.ownerPid === undefined ? ownerStart : processStartFingerprint(input.ownerPid),
                  started_at: row.status === "queued" ? (row.started_at ?? now) : now,
                  completed_at: null,
                  output: null,
                  error: null,
                  recovery_reason: null,
                  time_updated: now,
                })
                .where(and(eq(DurableJobTable.id, input.id), eq(DurableJobTable.status, row.status)))
                .returning({ id: DurableJobTable.id })
                .get()
              if (!updated) return false

              yield* tx
                .insert(DurableJobEventTable)
                .values(
                  eventRow(input.id, "started", undefined, {
                    previousStatus: row.status,
                    recoveryAttempts: row.recovery_attempts,
                  }),
                )
                .run()
              return true
            }),
          { behavior: "immediate" },
        ),
      )
    })

    const complete = Effect.fn("DurableJobJournal.complete")(function* (input: { id: string; output?: string }) {
      const now = Date.now()
      return yield* transition({
        id: input.id,
        from: ["running"],
        set: {
          status: "completed",
          output: input.output === undefined ? null : sanitizeText(input.output, JOURNAL_LIMITS.output),
          completed_at: now,
        },
        event: "completed",
        requireOwner: true,
        now,
      })
    })

    const fail = Effect.fn("DurableJobJournal.fail")(function* (input: { id: string; error: string }) {
      const now = Date.now()
      return yield* transition({
        id: input.id,
        from: ["running"],
        set: {
          status: "failed",
          error: sanitizeText(input.error, JOURNAL_LIMITS.error),
          completed_at: now,
        },
        event: "failed",
        detail: input.error,
        requireOwner: true,
        now,
      })
    })

    const cancel = Effect.fn("DurableJobJournal.cancel")(function* (id: string) {
      const now = Date.now()
      return yield* transition({
        id,
        from: ["queued", "running", "interrupted"],
        set: {
          status: "cancelled",
          completed_at: now,
        },
        event: "cancelled",
        now,
      })
    })

    const interrupt = Effect.fn("DurableJobJournal.interrupt")(function* (id: string, reason: string) {
      const now = Date.now()
      return yield* transition({
        id,
        from: ["running"],
        set: {
          status: "interrupted",
          recovery_reason: reason,
          last_recovered_at: now,
        },
        event: "interrupted",
        detail: reason,
        requireOwner: true,
        now,
      })
    })

    const interruptOwned = Effect.fn("DurableJobJournal.interruptOwned")(function* (reason: string, token?: string) {
      const now = Date.now()
      const owner = token ?? ownerToken
      return yield* db.transaction(
        (tx) =>
          Effect.gen(function* () {
            const rows = yield* tx
              .update(DurableJobTable)
              .set({
                status: "interrupted",
                recovery_reason: reason,
                last_recovered_at: now,
                time_updated: now,
              })
              .where(and(eq(DurableJobTable.status, "running"), eq(DurableJobTable.owner_token, owner)))
              .returning({ id: DurableJobTable.id })
              .all()

            for (const row of rows) {
              yield* tx
                .insert(DurableJobEventTable)
                .values(eventRow(row.id, "interrupted", reason))
                .run()
            }
            return rows.length
          }),
        { behavior: "immediate" },
      )
    })

    /**
     * Re-queue an interrupted job. The transition itself executes nothing and
     * grants no permissions; `BackgroundJob.resume` must still create and claim
     * the job with a caller-supplied run effect. Kept here (rather than in the
     * in-memory service) so a stale snapshot cannot overwrite a row that was
     * resumed or abandoned concurrently.
     */
    const resume = Effect.fn("DurableJobJournal.resume")(function* (input: {
      id: string
      maxAttempts?: number
      expectedOwnerToken?: string
    }) {
      const now = Date.now()
      const maxAttempts = input.maxAttempts ?? DEFAULT_MAX_ATTEMPTS
      const current = yield* get(input.id)
      if (!current || current.status !== "interrupted") return false
      if (current.recoveryAttempts >= maxAttempts) return false
      return yield* transition({
        id: input.id,
        from: ["interrupted"],
        set: {
          status: "queued",
          recovery_attempts: current.recoveryAttempts + 1,
          last_recovered_at: now,
          recovery_reason: "resumed by a trusted internal caller with fresh execution context",
          completed_at: null,
          output: null,
          error: null,
        },
        event: "resumed",
        detail: "queued for explicit re-dispatch; recovery never replays automatically",
        expectedOwnerToken: input.expectedOwnerToken,
        now,
      })
    })

    /**
     * Record one deferred event per job, even if recovery runs many times, and
     * only while the row still matches the snapshot the recovery pass read.
     * The state check, conditional update and event insert share one immediate
     * transaction, so a job that was started or claimed by a new owner between
     * the snapshot and this call is neither annotated nor overwritten.
     */
    const recordDeferred = Effect.fnUntraced(function* (
      id: string,
      reason: string,
      now: number,
      expected: { status: JobStatus; ownerToken: string; lastRecoveredAt?: number },
    ) {
      return yield* db.transaction(
        (tx) =>
          Effect.gen(function* () {
            const row = yield* tx
              .select({
                status: DurableJobTable.status,
                ownerToken: DurableJobTable.owner_token,
                lastRecoveredAt: DurableJobTable.last_recovered_at,
              })
              .from(DurableJobTable)
              .where(eq(DurableJobTable.id, id))
              .get()
            if (!row) return false
            if (row.status !== expected.status) return false
            if (row.ownerToken !== expected.ownerToken) return false
            if ((row.lastRecoveredAt ?? undefined) !== expected.lastRecoveredAt) return false

            const existing = yield* tx
              .select({ id: DurableJobEventTable.id })
              .from(DurableJobEventTable)
              .where(and(eq(DurableJobEventTable.job_id, id), eq(DurableJobEventTable.kind, "deferred")))
              .get()
            if (existing) return true

            const updated = yield* tx
              .update(DurableJobTable)
              .set({
                last_recovered_at: now,
                recovery_reason: reason,
                time_updated: now,
              })
              .where(
                and(
                  eq(DurableJobTable.id, id),
                  eq(DurableJobTable.status, expected.status),
                  eq(DurableJobTable.owner_token, expected.ownerToken),
                  expected.lastRecoveredAt === undefined
                    ? isNull(DurableJobTable.last_recovered_at)
                    : eq(DurableJobTable.last_recovered_at, expected.lastRecoveredAt),
                ),
              )
              .returning({ id: DurableJobTable.id })
              .get()
            if (!updated) return false

            yield* tx
              .insert(DurableJobEventTable)
              .values(eventRow(id, "deferred", reason))
              .run()
            return true
          }),
        { behavior: "immediate" },
      )
    })

    const recoverPass = Effect.fnUntraced(function* (options?: RecoverOptions) {
      const token = options?.ownerToken ?? ownerToken
      const maxInterruptedMs = options?.maxInterruptedMs ?? DEFAULT_MAX_INTERRUPTED_MS
      const maxAttempts = options?.maxAttempts ?? DEFAULT_MAX_ATTEMPTS
      // Fingerprint once per pid per pass: on macOS each lookup spawns `ps`,
      // and a live backlog would otherwise pay that cost per row.
      const starts = new Map<number, string | undefined>()
      const startOf = (pid: number) => {
        if (!starts.has(pid)) starts.set(pid, processStartFingerprint(pid))
        return starts.get(pid)
      }
      const isAlive =
        options?.isAlive ??
        ((pid: number, start?: string) => {
          if (!pidAlive(pid)) return false
          if (start === undefined) return true
          const current = startOf(pid)
          return current === undefined || current === start
        })
      const now = options?.now?.() ?? Date.now()
      const ownerGoneReason = (job: JobRecord) => {
        if (job.ownerStart !== undefined && pidAlive(job.ownerPid)) {
          const current = startOf(job.ownerPid)
          if (current !== undefined && current !== job.ownerStart)
            return `owner pid ${job.ownerPid} was reused by another process`
        }
        return `owner pid ${job.ownerPid} is gone`
      }

      const unfinished = yield* db
        .select()
        .from(DurableJobTable)
        .where(inArray(DurableJobTable.status, ["queued", "running", "interrupted"]))
        .orderBy(asc(DurableJobTable.time_created), asc(DurableJobTable.id))
        .all()

      const results: RecoveryResult[] = []
      for (const row of unfinished) {
        // bun:sqlite runs synchronously: without an async yield between jobs
        // a long backlog starves every other fiber (including the lock
        // holder's commit) for the whole pass.
        yield* Effect.yieldNow
        const job = toRecord(row)

        if (job.status === "queued") {
          // Nothing was executed, so there is nothing to verify. It stays
          // queued for an explicit dispatcher; recovery never starts work.
          const recorded = yield* recordDeferred(job.id, "queued job left for explicit dispatch", now, {
            status: "queued",
            ownerToken: job.ownerToken,
            lastRecoveredAt: job.lastRecoveredAt,
          })
          results.push({
            job: (yield* get(job.id)) ?? job,
            action: recorded ? "queued" : "deferred",
            reason: recorded ? "never started; left queued for explicit dispatch" : "state changed concurrently",
          })
          continue
        }

        if (job.status === "running") {
          if (job.ownerToken === token || isAlive(job.ownerPid, job.ownerStart)) {
            results.push({
              job,
              action: "live",
              reason: job.ownerToken === token ? "owned by this process" : `owned by live pid ${job.ownerPid}`,
            })
            continue
          }

          // The owning process is gone. Record the interruption; never report
          // it as success and never replay its side effects.
          const attempts = job.recoveryAttempts + 1
          const reason = ownerGoneReason(job)
          const changed = yield* transition({
            id: job.id,
            from: ["running"],
            set: {
              status: "interrupted",
              recovery_attempts: attempts,
              last_recovered_at: now,
              recovery_reason: reason,
            },
            event: "recovered",
            detail: "marked interrupted; not replayed",
            metadata: { previousOwnerPid: job.ownerPid, previousOwnerStart: job.ownerStart, attempts },
            expectedOwnerToken: job.ownerToken,
            now,
          })
          results.push({
            job: changed ? ((yield* get(job.id)) ?? job) : job,
            action: changed ? "interrupted" : "deferred",
            reason: changed ? "owner gone; marked interrupted" : "state changed concurrently",
          })
          continue
        }

        // interrupted
        const age = now - (job.lastRecoveredAt ?? job.timeUpdated)
        if (job.recoveryAttempts >= maxAttempts || age > maxInterruptedMs) {
          const changed = yield* transition({
            id: job.id,
            from: ["interrupted"],
            set: {
              status: "failed",
              error: `abandoned after interruption: ${job.recoveryAttempts} recovery attempt(s), ${Math.max(
                0,
                Math.round(age / 1000),
              )}s`,
              recovery_reason: "interrupted beyond recovery limits",
              completed_at: now,
              last_recovered_at: now,
            },
            event: "abandoned",
            detail: "interrupted beyond recovery limits",
            expectedOwnerToken: job.ownerToken,
            now,
          })
          results.push({
            job: changed ? ((yield* get(job.id)) ?? job) : job,
            action: changed ? "abandoned" : "deferred",
            reason: "interrupted beyond recovery limits",
          })
          continue
        }

        const recorded = yield* recordDeferred(job.id, "interrupted job awaiting an operator decision", now, {
          status: "interrupted",
          ownerToken: job.ownerToken,
          lastRecoveredAt: job.lastRecoveredAt,
        })
        results.push({
          job: (yield* get(job.id)) ?? job,
          action: "deferred",
          reason: recorded ? "awaiting an operator decision; replay is unavailable" : "state changed concurrently",
        })
      }

      return results
    })

    /**
     * One recovery pass, retried as a whole on SQLITE_BUSY. A busy failure
     * mid-loop re-snapshots and re-processes: guarded transitions and the
     * once-only deferred event make already-handled jobs a no-op, so a
     * concurrent loser completes instead of dying after `busy_timeout`.
     */
    const recover = Effect.fn("DurableJobJournal.recover")(function* (options?: RecoverOptions) {
      return yield* retryBusyCause(recoverPass(options))
    })

    const prune = Effect.fn("DurableJobJournal.prune")(function* (options?: PruneOptions) {
      const cutoff = (options?.now?.() ?? Date.now()) - (options?.terminalOlderThanMs ?? DEFAULT_TERMINAL_RETENTION_MS)
      const batch = Math.max(1, options?.batch ?? DEFAULT_PRUNE_BATCH)
      const maxBatches = Math.max(1, options?.maxBatches ?? DEFAULT_PRUNE_MAX_BATCHES)
      let total = 0
      // Drain in bounded batches so one startup clears a large terminal backlog
      // instead of waiting for one backlog generation per process start. Each
      // batch is its own immediate transaction; non-terminal rows are excluded
      // by the status predicate and events cascade.
      for (let pass = 0; pass < maxBatches; pass++) {
        const deleted = yield* retryBusyCause(
          db.transaction(
            (tx) =>
              Effect.gen(function* () {
                const rows = yield* tx
                  .select({ id: DurableJobTable.id })
                  .from(DurableJobTable)
                  .where(and(inArray(DurableJobTable.status, TERMINAL), lt(DurableJobTable.time_updated, cutoff)))
                  .limit(batch)
                  .all()
                if (rows.length === 0) return 0
                yield* tx
                  .delete(DurableJobTable)
                  .where(
                    inArray(
                      DurableJobTable.id,
                      rows.map((row) => row.id),
                    ),
                  )
                  .run()
                return rows.length
              }),
            { behavior: "immediate" },
          ),
        )
        total += deleted
        if (deleted < batch) break
        yield* Effect.yieldNow
      }
      return total
    })

    const list = Effect.fn("DurableJobJournal.list")(function* (options?: { status?: JobStatus[] }) {
      const status = options?.status
      const rows =
        status && status.length > 0
          ? yield* db
              .select()
              .from(DurableJobTable)
              .where(inArray(DurableJobTable.status, status))
              .orderBy(asc(DurableJobTable.time_created), asc(DurableJobTable.id))
              .all()
          : yield* db
              .select()
              .from(DurableJobTable)
              .orderBy(asc(DurableJobTable.time_created), asc(DurableJobTable.id))
              .all()
      return rows.map(toRecord)
    })

    const children = Effect.fn("DurableJobJournal.children")(function* (parentId: string) {
      const rows = yield* db
        .select()
        .from(DurableJobTable)
        .where(eq(DurableJobTable.parent_id, parentId))
        .orderBy(asc(DurableJobTable.time_created), asc(DurableJobTable.id))
        .all()
      return rows.map(toRecord)
    })

    const events = Effect.fn("DurableJobJournal.events")(function* (jobId: string) {
      const rows = yield* db
        .select()
        .from(DurableJobEventTable)
        .where(eq(DurableJobEventTable.job_id, jobId))
        .orderBy(asc(DurableJobEventTable.time_created), asc(DurableJobEventTable.id))
        .all()
      return rows.map(toEvent)
    })

    return Service.of({
      create,
      markRunning,
      complete,
      fail,
      cancel,
      interrupt,
      interruptOwned,
      resume,
      recover,
      prune,
      get,
      list,
      children,
      events,
    })
  }),
)

export const defaultLayer = layer.pipe(Layer.provide(Database.defaultLayer))

export * as DurableJobJournal from "./journal"
