import { index, integer, sqliteTable, text } from "drizzle-orm/sqlite-core"
import { Timestamps } from "@opencode-ai/core/database/schema.sql"

/**
 * Durable record of every background job.
 *
 * `background/job.ts` remains the single owner of live job execution; this
 * table is its write-through journal. A row is created before a job starts
 * running and every lifecycle transition is persisted, so a fresh process can
 * tell what was queued, what was running when the old process died, and what
 * finished. Status is a closed vocabulary:
 *
 *   queued      recorded, not started
 *   running     executing in this or a previous process
 *   completed   finished successfully
 *   failed      finished with an error, or abandoned after interruption
 *   cancelled   stopped on request
 *   interrupted the owning process died while it was running (never reported
 *               as success; re-dispatch requires the typed internal
 *               `BackgroundJob.resume({ id, run })` caller)
 */
export const DurableJobTable = sqliteTable(
  "durable_job",
  {
    id: text().primaryKey(),
    type: text().notNull(),
    title: text(),
    status: text().notNull(),
    /** Parent job id when this job was spawned by another job. */
    parent_id: text(),
    /** Session that owns the job (subagent session id). */
    session_id: text(),
    /** Session that spawned the job (parent session id). */
    parent_session_id: text(),
    /** Process that last owned the job, kept for diagnostics. */
    owner_pid: integer().notNull(),
    /**
     * Platform start fingerprint for `owner_pid` (Linux starttime ticks or
     * macOS `ps lstart`). A pid is reused after its owner dies; pairing it with
     * this value lets recovery detect the reuse instead of reporting a live
     * owner. Null for legacy rows or platforms that cannot report it.
     */
    owner_start: text(),
    /**
     * Random token for the service instance that claimed the job. Unlike a
     * pid, this is never reused, so a restarted process cannot mistake a
     * previous owner for itself.
     */
    owner_token: text().notNull(),
    /** Free-form execution metadata (model, agent, tool identity, …). */
    metadata: text({ mode: "json" }).$type<Record<string, unknown>>(),
    output: text(),
    error: text(),
    /** Number of recovery attempts made against this job. */
    recovery_attempts: integer().notNull().default(0),
    last_recovered_at: integer(),
    /** Why the job was recovered, deferred or abandoned. */
    recovery_reason: text(),
    /** Set when execution starts; null while the job is queued. */
    started_at: integer(),
    completed_at: integer(),
    ...Timestamps,
  },
  (table) => [
    index("idx_durable_job_status").on(table.status),
    index("idx_durable_job_parent").on(table.parent_id),
    index("idx_durable_job_session").on(table.session_id),
    index("idx_durable_job_owner").on(table.owner_token),
  ],
)

/**
 * Append-only audit trail for a durable job.
 *
 * Event kinds: created, started, completed, failed, cancelled, interrupted,
 * recovered, resumed, deferred, abandoned. Rows are append-only while the job
 * is retained; terminal jobs and their events are pruned after
 * `DEFAULT_TERMINAL_RETENTION_MS`. Queued, running and interrupted jobs are
 * never pruned because recovery depends on them. Metadata, output, error and
 * detail values are size-capped, credential-shaped content is redacted, and
 * metadata is stripped of credential-shaped keys before it is written (see
 * `JOURNAL_LIMITS` and `redactSecrets` in `journal.ts`).
 */
export const DurableJobEventTable = sqliteTable(
  "durable_job_event",
  {
    id: text().primaryKey(),
    job_id: text()
      .notNull()
      .references(() => DurableJobTable.id, { onDelete: "cascade" }),
    kind: text().notNull(),
    detail: text(),
    metadata: text({ mode: "json" }).$type<Record<string, unknown>>(),
    ...Timestamps,
  },
  (table) => [index("idx_durable_job_event_job").on(table.job_id, table.time_created)],
)
