/**
 * BUG-005 regression: a tool part left `running` by a killed process.
 *
 * The session store keeps an in-flight tool part as `running` until the tool
 * finishes or the abort finalizer runs. A TUI killed mid-subagent runs neither,
 * so the part stays `running` across launches. These tests seed exactly that
 * state and assert the startup repair:
 *
 * - `running` → `error` + `metadata.interrupted`, never `completed`;
 * - the transcript then tells the model the call was interrupted rather than
 *   handing it a result, so the work is resumable but not replayed as success;
 * - a part this process started (created after the cut-off) is untouched;
 * - a second pass changes nothing (learning is idempotent, and so is repair);
 * - a genuinely completed part is never rewritten.
 */

import { describe, expect, test } from "bun:test"
import { eq } from "drizzle-orm"
import { Effect, Layer } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { PartTable, MessageTable, SessionTable } from "@opencode-ai/core/session/sql"
import { ProjectTable } from "@opencode-ai/core/project/sql"
import type { SessionV1 } from "@opencode-ai/core/v1/session"
import { INTERRUPTED_ERROR, isInterruptedPart, reconcileInterruptedToolParts } from "@/session/interrupted-parts"
import { testEffect } from "../lib/effect"
import { mkdtempSync, rmSync } from "node:fs"
import os from "node:os"
import path from "node:path"

const SESSION_ID = "ses_bug005" as SessionV1.Info["id"]
const MESSAGE_ID = "msg_bug005" as SessionV1.Info["id"]
const PROJECT_ID = "prj_bug005"

function fileLayer(file: string) {
  return Database.layerFromPath(file)
}

function withTempDb<A>(fn: (file: string) => Promise<A>) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "argus-interrupted-parts-"))
  return fn(path.join(dir, "argus.db")).finally(() => rmSync(dir, { recursive: true, force: true }))
}

function run<A, E>(file: string, effect: Effect.Effect<A, E, Database.Service>) {
  return Effect.runPromise(effect.pipe(Effect.scoped, Effect.provide(fileLayer(file))) as Effect.Effect<A, E, never>)
}

/** Seed the four rows a part needs (foreign keys are enforced). */
const seed = (createdAt: number) =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    yield* db
      .insert(ProjectTable)
      .values({ id: PROJECT_ID, worktree: "/tmp/argus-bug005", sandboxes: [] } as never)
      .run()
      .pipe(Effect.orDie)
    yield* db
      .insert(SessionTable)
      .values({
        id: SESSION_ID,
        project_id: PROJECT_ID,
        slug: "bug005",
        directory: "/tmp/argus-bug005",
        title: "BUG-005",
        version: "test",
      } as never)
      .run()
      .pipe(Effect.orDie)
    yield* db
      .insert(MessageTable)
      .values({
        id: MESSAGE_ID,
        session_id: SESSION_ID,
        data: { role: "assistant", time: { created: createdAt } },
      } as never)
      .run()
      .pipe(Effect.orDie)
  })

function part(input: { id: string; status: "pending" | "running" | "completed"; tool: string }): SessionV1.Part {
  const base = {
    id: input.id,
    sessionID: SESSION_ID,
    messageID: MESSAGE_ID,
    type: "tool" as const,
    callID: `call_${input.id}`,
    tool: input.tool,
  }
  if (input.status === "completed") {
    return {
      ...base,
      state: {
        status: "completed",
        input: {},
        output: "done",
        title: input.tool,
        metadata: {},
        time: { start: 1, end: 2 },
      },
    } as unknown as SessionV1.Part
  }
  if (input.status === "pending") {
    return {
      ...base,
      state: { status: "pending", input: {}, raw: "" },
    } as unknown as SessionV1.Part
  }
  return {
    ...base,
    state: { status: "running", input: {}, title: input.tool, metadata: {}, time: { start: 10 } },
  } as unknown as SessionV1.Part
}

const insertPart = (value: SessionV1.Part, createdAt: number) =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const { id, sessionID, messageID, ...data } = value
    yield* db
      .insert(PartTable)
      .values({
        id: id as never,
        session_id: sessionID,
        message_id: messageID as never,
        data: data as never,
        time_created: createdAt,
        time_updated: createdAt,
      } as never)
      .run()
      .pipe(Effect.orDie)
  })

const readPart = (id: string) =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const row = yield* db.select().from(PartTable).where(eq(PartTable.id, id as never)).get().pipe(Effect.orDie)
    if (!row) return undefined
    return { ...(row.data as object), id: row.id, sessionID: row.session_id, messageID: row.message_id } as unknown as SessionV1.Part
  })

const NOW = 1_800_000_000_000
const OLD = NOW - 60_000

describe("BUG-005 interrupted tool parts", () => {
  test("a running task part from a killed process becomes interrupted, not completed", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(part({ id: "prt_task", status: "running", tool: "task" }), OLD)

          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired.map((entry) => entry.partID)).toEqual(["prt_task"])
          expect(repaired[0]!.previousStatus).toBe("running")

          const after = yield* readPart("prt_task")
          expect(after).toBeDefined()
          expect(isInterruptedPart(after!)).toBe(true)
          const state = (after as SessionV1.ToolPart).state
          expect(state.status).toBe("error")
          if (state.status === "error") {
            expect(state.error).toBe(INTERRUPTED_ERROR)
            expect(state.metadata?.interrupted).toBe(true)
          }
        }),
      ),
    ))

  test("a pending part is interrupted too", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(part({ id: "prt_pending", status: "pending", tool: "bash" }), OLD)
          yield* reconcileInterruptedToolParts(NOW)
          const after = yield* readPart("prt_pending")
          expect(isInterruptedPart(after!)).toBe(true)
        }),
      ),
    ))

  test("a part this process started is left running", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(NOW)
          yield* insertPart(part({ id: "prt_live", status: "running", tool: "task" }), NOW + 1)
          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired).toEqual([])
          const after = yield* readPart("prt_live")
          expect((after as SessionV1.ToolPart).state.status).toBe("running")
        }),
      ),
    ))

  test("a completed part is never rewritten", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(part({ id: "prt_done", status: "completed", tool: "task" }), OLD)
          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired).toEqual([])
          const after = yield* readPart("prt_done")
          expect((after as SessionV1.ToolPart).state.status).toBe("completed")
          expect(isInterruptedPart(after!)).toBe(false)
        }),
      ),
    ))

  test("a second pass is idempotent", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(part({ id: "prt_task", status: "running", tool: "task" }), OLD)
          const first = yield* reconcileInterruptedToolParts(NOW)
          const second = yield* reconcileInterruptedToolParts(NOW)
          expect(first).toHaveLength(1)
          expect(second).toEqual([])
        }),
      ),
    ))
})
