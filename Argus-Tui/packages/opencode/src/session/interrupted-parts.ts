/**
 * Repair tool parts that a previous process left in flight (BUG-005).
 *
 * A `task` part (and every other tool part) is written as `running` when the
 * tool starts and rewritten when it finishes. If the TUI process is killed —
 * terminal closed, SIGKILL, laptop lid — neither the completion nor the abort
 * finalizer in `session/processor.ts` runs, so the row stays `running` forever.
 * On the next launch the session shows a subagent that has been "running" since
 * last week, and nothing distinguishes it from work that is genuinely in flight.
 *
 * ## Why ownership, not age
 *
 * Two Argus instances can share this database (the durable job journal already
 * supports that). "Older than this process" therefore does **not** mean
 * abandoned: the other instance may be running that task right now. Recovery
 * reads the lease the writer recorded (migration 20261212000000 —
 * `owner_token`/`owner_pid`/`owner_start`) and only reclaims a part whose owner
 * is gone:
 *
 * - owner is this process → live, skip;
 * - owner pid is alive **and** its start fingerprint matches → live, skip (a
 *   pid alone cannot prove identity — the OS reuses numbers);
 * - owner is dead, a different process, or absent (legacy row) → reclaim;
 * - re-check before writing: the update is conditional on the row still being
 *   in the state that was read, so a task that completed in the meantime is
 *   never overwritten.
 *
 * ## What it repairs into
 *
 * | state                            | meaning                                        |
 * | -------------------------------- | ---------------------------------------------- |
 * | `completed` / `error`            | left untouched; only in-flight rows are read    |
 * | `error` + `metadata.interrupted` | the run was cut short; the work can be resumed  |
 *
 * Interrupted is `error` plus the `interrupted` marker, not `completed`: a tool
 * that never returned is not a success and must not be replayed as one. The
 * marker is the same one `session/message-v2.ts` honours when it renders the
 * transcript, so the model is told "[Tool execution was interrupted]" rather
 * than being handed a result.
 *
 * Idempotent: the second pass finds nothing, because reclaimed rows are `error`.
 */

import { PartTable } from "@opencode-ai/core/session/sql"
import { Database } from "@opencode-ai/core/database/database"
import type { SessionV1 } from "@opencode-ai/core/v1/session"
import {
  PROCESS_TOKEN,
  processAlive,
} from "@opencode-ai/core/util/process-identity"
import { and, eq, lt } from "drizzle-orm"
import { Effect } from "effect"

/** Why a part was interrupted, in the same words for every repair. */
export const INTERRUPTED_ERROR = "Interrupted: the app closed while this tool was running"

export interface ReconciledPart {
  partID: string
  sessionID: string
  messageID: string
  tool: string
  previousStatus: "pending" | "running"
}

/** A row as read; enough to decide ownership and to guard the write. */
export interface PartSnapshot {
  id: SessionV1.Part["id"]
  session_id: SessionV1.Part["sessionID"]
  message_id: SessionV1.Part["messageID"]
  time_updated: number
  data: unknown
  owner_token: string | null
  owner_pid: number | null
  owner_start: string | null
}

function isToolPart(data: unknown): data is SessionV1.ToolPart {
  if (typeof data !== "object" || data === null) return false
  const part = data as { type?: unknown; state?: unknown }
  return part.type === "tool" && typeof part.state === "object" && part.state !== null
}

/**
 * Whether the snapshot's owner may still be working on it.
 *
 * Absent owner (legacy row) is not proof of life, so it is reclaimed. The same
 * process is always live; another process only counts while its pid and start
 * fingerprint still match.
 */
export function ownerIsLive(snapshot: PartSnapshot): boolean {
  if (!snapshot.owner_token) return false
  if (snapshot.owner_token === PROCESS_TOKEN) return true
  if (snapshot.owner_pid === null || snapshot.owner_pid === undefined) return false
  return processAlive(snapshot.owner_pid, snapshot.owner_start)
}

function interruptedState(state: SessionV1.ToolState, now: number): SessionV1.ToolState {
  const start = "time" in state ? state.time.start : now
  const metadata = "metadata" in state ? (state.metadata ?? {}) : {}
  return {
    status: "error",
    input: state.input,
    error: INTERRUPTED_ERROR,
    metadata: { ...metadata, interrupted: true },
    time: { start, end: Math.max(start + 1, now) },
  }
}

/**
 * Reclaim one snapshot, if and only if it has not changed since it was read.
 *
 * The update is conditional on `time_updated` (bumped by every write to the
 * row) and on the part still being in flight. A completion that lands between
 * the read and this write makes the condition fail, so recovery cannot overwrite
 * a finished task with an interruption.
 *
 * Returns the repaired part, or `undefined` when the row moved on.
 */
export const applyInterruption = (
  snapshot: PartSnapshot,
  now: number = Date.now(),
): Effect.Effect<ReconciledPart | undefined, never, Database.Service> =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    if (!isToolPart(snapshot.data)) return undefined
    const state = snapshot.data.state
    if (state.status !== "pending" && state.status !== "running") return undefined

    const repairedPart: SessionV1.ToolPart = {
      ...snapshot.data,
      state: interruptedState(state, now),
    }

    const applied = yield* db
      .update(PartTable)
      .set({
        data: repairedPart,
        time_updated: Date.now(),
        // The lease is released: the part is no longer anyone's in-flight work.
        owner_token: null,
        owner_pid: null,
        owner_start: null,
      })
      .where(
        and(
          eq(PartTable.id, snapshot.id),
          eq(PartTable.session_id, snapshot.session_id),
          eq(PartTable.time_updated, snapshot.time_updated),
        ),
      )
      .returning({ id: PartTable.id })
      .run()
      .pipe(Effect.orDie)

    if (applied.length === 0) return undefined

    return {
      partID: snapshot.id,
      sessionID: snapshot.session_id,
      messageID: snapshot.message_id,
      tool: snapshot.data.tool,
      previousStatus: state.status,
    }
  })

/**
 * Convert orphaned in-flight tool parts created before *before* to interrupted.
 *
 * `before` — only parts created strictly before this instant are considered, so
 * a part this process has just started can never be rewritten under the running
 * tool. It defaults to "now" at call time.
 *
 * Safe to run on every launch and from any number of processes: a part with a
 * live owner is skipped, and each write is conditional on the snapshot it was
 * decided from.
 */
export const reconcileInterruptedToolParts = (
  before: number = Date.now(),
): Effect.Effect<ReconciledPart[], never, Database.Service> =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const rows = (yield* db
      .select()
      .from(PartTable)
      .where(lt(PartTable.time_created, before))
      .all()
      .pipe(Effect.orDie)) as unknown as PartSnapshot[]

    const repaired: ReconciledPart[] = []
    for (const row of rows) {
      if (!isToolPart(row.data)) continue
      if (row.data.state.status !== "pending" && row.data.state.status !== "running") continue
      if (ownerIsLive(row)) continue
      const result = yield* applyInterruption(row)
      if (result) repaired.push(result)
    }
    return repaired
  })

/**
 * Whether a persisted part is in the interrupted state.
 *
 * A reader that decides "is this task still running?" should use this rather
 * than the raw status: an interrupted part is a failure, never in-flight work.
 */
export function isInterruptedPart(part: SessionV1.Part): boolean {
  if (!isToolPart(part)) return false
  return part.state.status === "error" && part.state.metadata?.interrupted === true
}
