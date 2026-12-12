/**
 * BUG-005 regression: cross-process-safe interrupted task recovery.
 *
 * The store is shared: two Argus instances can point at the same database (the
 * durable job journal already supports that). Recovery therefore cannot assume
 * that every in-flight part older than startup is abandoned — that assumption
 * marked another live instance's task interrupted.
 *
 * These tests seed the ownership lease the writer records and assert:
 *
 * - a part owned by a **live** process is left alone;
 * - a part owned by a **dead** process is reclaimed;
 * - a part with **no** owner (legacy row) is reclaimed;
 * - a reused pid is not mistaken for the original owner (start fingerprint);
 * - a part that **completed** between the read and the write is not overwritten
 *   (conditional update on the snapshot);
 * - a reclaimed part renders as interrupted, never completed;
 * - a second pass is idempotent.
 */

import { describe, expect, test } from "bun:test"
import { eq } from "drizzle-orm"
import { Effect } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { PartTable, MessageTable, SessionTable } from "@opencode-ai/core/session/sql"
import { ProjectTable } from "@opencode-ai/core/project/sql"
import { PROCESS_PID, PROCESS_START, PROCESS_TOKEN } from "@opencode-ai/core/util/process-identity"
import type { SessionV1 } from "@opencode-ai/core/v1/session"
import {
  INTERRUPTED_ERROR,
  applyInterruption,
  isInterruptedPart,
  ownerIsLive,
  reconcileInterruptedToolParts,
  type PartSnapshot,
} from "@/session/interrupted-parts"
import { mkdtempSync, rmSync } from "node:fs"
import os from "node:os"
import path from "node:path"

const SESSION_ID = "ses_bug005" as SessionV1.Info["id"]
const MESSAGE_ID = "msg_bug005" as SessionV1.Info["id"]
const PROJECT_ID = "prj_bug005"

/** A pid that cannot be running: the kernel's pid ceiling on Linux, bogus on macOS. */
const DEAD_PID = 2_147_483_647
const NOW = 1_800_000_000_000
const OLD = NOW - 60_000

function withTempDb<A>(fn: (file: string) => Promise<A>) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "argus-interrupted-parts-"))
  return fn(path.join(dir, "argus.db")).finally(() => rmSync(dir, { recursive: true, force: true }))
}

function run<A, E>(file: string, effect: Effect.Effect<A, E, Database.Service>) {
  return Effect.runPromise(
    effect.pipe(Effect.scoped, Effect.provide(Database.layerFromPath(file))) as Effect.Effect<A, E, never>,
  )
}

type Owner = { token: string | null; pid: number | null; start: string | null }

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

function runningPart(id: string, tool = "task"): SessionV1.Part {
  return {
    id,
    sessionID: SESSION_ID,
    messageID: MESSAGE_ID,
    type: "tool",
    callID: `call_${id}`,
    tool,
    state: { status: "running", input: {}, title: tool, metadata: {}, time: { start: 10 } },
  } as unknown as SessionV1.Part
}

function completedPart(id: string, tool = "task"): SessionV1.Part {
  return {
    id,
    sessionID: SESSION_ID,
    messageID: MESSAGE_ID,
    type: "tool",
    callID: `call_${id}`,
    tool,
    state: { status: "completed", input: {}, output: "done", title: tool, metadata: {}, time: { start: 1, end: 2 } },
  } as unknown as SessionV1.Part
}

const insertPart = (value: SessionV1.Part, createdAt: number, owner?: Owner) =>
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
        owner_token: owner?.token ?? null,
        owner_pid: owner?.pid ?? null,
        owner_start: owner?.start ?? null,
      } as never)
      .run()
      .pipe(Effect.orDie)
  })

const readPart = (id: string) =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const row = yield* db.select().from(PartTable).where(eq(PartTable.id, id as never)).get().pipe(Effect.orDie)
    if (!row) return undefined
    return {
      ...(row.data as object),
      id: row.id,
      sessionID: row.session_id,
      messageID: row.message_id,
      owner_token: row.owner_token,
      owner_pid: row.owner_pid,
      owner_start: row.owner_start,
      time_updated: row.time_updated,
    } as unknown as SessionV1.Part & PartSnapshot
  })

/** Simulate the live writer finishing its task between read and recovery. */
const completeOutOfBand = (id: string) =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const completed = completedPart(id)
    const { id: _id, sessionID: _s, messageID: _m, ...data } = completed
    yield* db
      .update(PartTable)
      .set({ data: data as never, time_updated: Date.now() + 1, owner_token: null, owner_pid: null, owner_start: null })
      .where(eq(PartTable.id, id as never))
      .run()
      .pipe(Effect.orDie)
  })

const snapshotOf = (id: string) =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    const row = yield* db.select().from(PartTable).where(eq(PartTable.id, id as never)).get().pipe(Effect.orDie)
    if (!row) return undefined
    return row as unknown as PartSnapshot
  })

describe("BUG-005 interrupted tool parts, across processes", () => {
  test("a part owned by this live process is left running", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(runningPart("prt_ours"), OLD, {
            token: PROCESS_TOKEN,
            pid: PROCESS_PID,
            start: PROCESS_START,
          })

          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired).toEqual([])
          const after = yield* readPart("prt_ours")
          expect((after as SessionV1.ToolPart).state.status).toBe("running")
        }),
      ),
    ))

  test("a part owned by another live process is left running", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          // Another Argus is a live pid we are not; its start fingerprint is
          // unreadable here, so pid liveness is the deciding evidence.
          yield* insertPart(runningPart("prt_other"), OLD, {
            token: "another-process-token",
            pid: process.ppid,
            start: null,
          })

          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired).toEqual([])
          const after = yield* readPart("prt_other")
          expect((after as SessionV1.ToolPart).state.status).toBe("running")
        }),
      ),
    ))

  test("a part whose owner is dead is reclaimed", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(runningPart("prt_dead"), OLD, {
            token: "dead-token",
            pid: DEAD_PID,
            start: null,
          })

          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired.map((entry) => entry.partID)).toEqual(["prt_dead"])
          const after = yield* readPart("prt_dead")
          expect(isInterruptedPart(after!)).toBe(true)
          const state = (after as SessionV1.ToolPart).state
          expect(state.status).toBe("error")
          if (state.status === "error") expect(state.error).toBe(INTERRUPTED_ERROR)
          // The lease is released, so a later pass cannot reclaim it again.
          expect(after!.owner_token).toBeNull()
        }),
      ),
    ))

  test("a part with no owner (legacy row) is reclaimed", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(runningPart("prt_legacy"), OLD)
          const repaired = yield* reconcileInterruptedToolParts(NOW)
          expect(repaired.map((entry) => entry.partID)).toEqual(["prt_legacy"])
        }),
      ),
    ))

  test("a reused pid is not mistaken for the original owner", () => {
    const snapshot: PartSnapshot = {
      id: "prt" as PartSnapshot["id"],
      session_id: "ses" as PartSnapshot["session_id"],
      message_id: "msg" as PartSnapshot["message_id"],
      time_updated: NOW,
      data: {},
      owner_token: "token",
      owner_pid: PROCESS_PID,
      // This process is alive, but its start fingerprint is not this one.
      owner_start: "linux:definitely-not-this-process",
    }
    // Only meaningful where a fingerprint is readable; otherwise pid liveness is
    // the documented fallback and the owner stays untouched.
    if (PROCESS_START === null) {
      expect(ownerIsLive(snapshot)).toBe(true)
    } else {
      expect(ownerIsLive(snapshot)).toBe(false)
    }
  })

  test("a task that completed between the read and the write is not overwritten", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(runningPart("prt_race"), OLD, { token: null, pid: null, start: null })

          // Recovery reads the row...
          const snapshot = yield* snapshotOf("prt_race")
          expect(snapshot).toBeDefined()

          // ...the live writer finishes before recovery writes...
          yield* completeOutOfBand("prt_race")

          // ...and the conditional write must not apply.
          const result = yield* applyInterruption(snapshot!)
          expect(result).toBeUndefined()

          const after = yield* readPart("prt_race")
          expect((after as SessionV1.ToolPart).state.status).toBe("completed")
          expect(isInterruptedPart(after!)).toBe(false)
        }),
      ),
    ))

  test("a completion that lands during a full pass is preserved", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(runningPart("prt_one"), OLD)
          yield* insertPart(runningPart("prt_two"), OLD)

          // Two processes reconciling at once is the realistic race; here the
          // second "process" is the writer completing prt_two first.
          yield* completeOutOfBand("prt_two")
          const repaired = yield* reconcileInterruptedToolParts(NOW)

          expect(repaired.map((entry) => entry.partID)).toEqual(["prt_one"])
          expect((yield* readPart("prt_two"))).toMatchObject({
            state: { status: "completed" },
          } as never)
        }),
      ),
    ))

  test("recovery is idempotent", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed(OLD)
          yield* insertPart(runningPart("prt_task"), OLD)
          const first = yield* reconcileInterruptedToolParts(NOW)
          const second = yield* reconcileInterruptedToolParts(NOW)
          expect(first).toHaveLength(1)
          expect(second).toEqual([])
        }),
      ),
    ))
})
