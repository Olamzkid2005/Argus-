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
 * The lifecycle states this repairs into are deliberately narrow:
 *
 * | state                            | meaning                                        |
 * | -------------------------------- | ---------------------------------------------- |
 * | `completed`                      | the tool returned; never rewritten here        |
 * | `error`                          | the tool failed; never rewritten here          |
 * | `error` + `metadata.interrupted` | the run was cut short; the work can be resumed |
 *
 * Interrupted is `error` plus the `interrupted` marker, not `completed`: a tool
 * that never returned is not a success and must not be replayed as one. The
 * marker is the same one `session/message-v2.ts` honours when it renders the
 * transcript, so the model is told "[Tool execution was interrupted]" rather
 * than being handed a result. A fresh process owns no in-flight tool call, so
 * every `running` row older than this process is interrupted by definition.
 */

import { PartTable } from "@opencode-ai/core/session/sql"
import { Database } from "@opencode-ai/core/database/database"
import type { SessionV1 } from "@opencode-ai/core/v1/session"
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

function isToolPart(data: unknown): data is SessionV1.ToolPart {
  if (typeof data !== "object" || data === null) return false
  const part = data as { type?: unknown; state?: unknown }
  return part.type === "tool" && typeof part.state === "object" && part.state !== null
}

/**
 * Convert every in-flight tool part created before *before* to interrupted.
 *
 * `before` — only parts created strictly before this instant are touched, so a
 * part this process has just started can never be rewritten under the running
 * tool. It defaults to "now" at call time.
 *
 * Idempotent: the second call finds nothing, because the rewritten rows are
 * `error`, not `pending`/`running`. Safe to run on every launch.
 */
export const reconcileInterruptedToolParts = (
  before: number = Date.now(),
): Effect.Effect<ReconciledPart[], never, Database.Service> =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const rows = yield* db
      .select()
      .from(PartTable)
      .where(lt(PartTable.time_created, before))
      .all()
      .pipe(Effect.orDie)

    const repaired: ReconciledPart[] = []
    for (const row of rows) {
      if (!isToolPart(row.data)) continue
      const status = row.data.state.status
      if (status !== "pending" && status !== "running") continue

      const state = row.data.state
      const start = "time" in state ? state.time.start : row.time_created
      const end = Math.max(start + 1, row.time_created + 1)
      const metadata = "metadata" in state ? (state.metadata ?? {}) : {}
      const repairedPart: SessionV1.ToolPart = {
        ...row.data,
        state: {
          status: "error",
          input: state.input,
          error: INTERRUPTED_ERROR,
          metadata: { ...metadata, interrupted: true },
          time: { start, end },
        },
      }

      yield* db
        .update(PartTable)
        .set({ data: repairedPart, time_updated: Date.now() })
        .where(and(eq(PartTable.id, row.id), eq(PartTable.session_id, row.session_id)))
        .run()
        .pipe(Effect.orDie)

      repaired.push({
        partID: row.id,
        sessionID: row.session_id,
        messageID: row.message_id,
        tool: row.data.tool,
        previousStatus: status,
      })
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
