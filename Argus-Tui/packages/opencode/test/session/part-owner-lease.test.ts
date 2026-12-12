/**
 * The lease the session writer records on an in-flight tool part.
 *
 * Cross-process recovery (see `session/interrupted-parts.ts`) can only leave a
 * live process alone if the writer records *who* owns the part. These tests
 * publish the same `PartUpdated` events the session layer publishes and assert
 * the columns the projector writes:
 *
 * - a running tool part claims a lease for this process;
 * - a lease that already exists is never re-claimed (a second instance must not
 *   adopt — and therefore later interrupt — another instance's live task);
 * - a finished part releases the lease, so nothing can reclaim it.
 */

import { describe, expect, test } from "bun:test"
import { eq } from "drizzle-orm"
import { Effect, Layer } from "effect"
import { Database } from "@opencode-ai/core/database/database"
import { EventV2 } from "@opencode-ai/core/event"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { SessionProjector } from "@opencode-ai/core/session/projector"
import { PartTable, MessageTable, SessionTable } from "@opencode-ai/core/session/sql"
import { ProjectTable } from "@opencode-ai/core/project/sql"
import { PROCESS_PID, PROCESS_START, PROCESS_TOKEN } from "@opencode-ai/core/util/process-identity"
import { mkdtempSync, rmSync } from "node:fs"
import os from "node:os"
import path from "node:path"

const SESSION_ID = "ses_lease" as SessionV1.Info["id"]
const MESSAGE_ID = "msg_lease" as SessionV1.Info["id"]
const PROJECT_ID = "prj_lease"
const PART_ID = "prt_lease" as SessionV1.Part["id"]

function withTempDb<A>(fn: (file: string) => Promise<A>) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "argus-part-lease-"))
  return fn(path.join(dir, "argus.db")).finally(() => rmSync(dir, { recursive: true, force: true }))
}

function layers(file: string) {
  const database = Database.layerFromPath(file)
  return Layer.mergeAll(
    SessionProjector.layer.pipe(Layer.provide(EventV2.defaultLayer), Layer.provide(database)),
    database,
    EventV2.defaultLayer,
  )
}

function run<A, E>(file: string, effect: Effect.Effect<A, E, Database.Service | EventV2.Service>) {
  return Effect.runPromise(
    effect.pipe(Effect.scoped, Effect.provide(layers(file))) as Effect.Effect<A, E, never>,
  )
}

const seed = Effect.gen(function* () {
  const { db } = yield* Database.Service
  yield* db
    .insert(ProjectTable)
    .values({ id: PROJECT_ID, worktree: "/tmp/argus-lease", sandboxes: [] } as never)
    .run()
    .pipe(Effect.orDie)
  yield* db
    .insert(SessionTable)
    .values({
      id: SESSION_ID,
      project_id: PROJECT_ID,
      slug: "lease",
      directory: "/tmp/argus-lease",
      title: "lease",
      version: "test",
    } as never)
    .run()
    .pipe(Effect.orDie)
  yield* db
    .insert(MessageTable)
    .values({ id: MESSAGE_ID, session_id: SESSION_ID, data: { role: "assistant" } } as never)
    .run()
    .pipe(Effect.orDie)
})

function toolPart(state: SessionV1.ToolState): SessionV1.Part {
  return {
    id: PART_ID,
    sessionID: SESSION_ID,
    messageID: MESSAGE_ID,
    type: "tool",
    callID: "call_lease",
    tool: "task",
    state,
  } as unknown as SessionV1.Part
}

const publish = (part: SessionV1.Part) =>
  Effect.gen(function* () {
    const events = yield* EventV2.Service
    yield* events.publish(SessionV1.Event.PartUpdated, {
      sessionID: part.sessionID,
      part,
      time: Date.now(),
    } as never)
  })

const readRow = () =>
  Effect.gen(function* () {
    const { db } = yield* Database.Service
    return yield* db
      .select()
      .from(PartTable)
      .where(eq(PartTable.id, PART_ID))
      .get()
      .pipe(Effect.orDie)
  })

const running: SessionV1.ToolState = {
  status: "running",
  input: {},
  title: "task",
  metadata: {},
  time: { start: 1 },
}

const completed: SessionV1.ToolState = {
  status: "completed",
  input: {},
  output: "done",
  title: "task",
  metadata: {},
  time: { start: 1, end: 2 },
}

describe("part ownership lease", () => {
  test("a running tool part claims a lease for this process", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed
          yield* publish(toolPart(running))
          const row = yield* readRow()
          expect(row?.owner_token).toBe(PROCESS_TOKEN)
          expect(row?.owner_pid).toBe(PROCESS_PID)
          expect(row?.owner_start).toBe(PROCESS_START)
        }),
      ),
    ))

  test("an existing lease is never re-claimed by another writer", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed
          const { db } = yield* Database.Service
          // Another live instance already owns this part.
          yield* publish(toolPart(running))
          yield* db
            .update(PartTable)
            .set({ owner_token: "other-instance", owner_pid: 4242, owner_start: "other" })
            .where(eq(PartTable.id, PART_ID))
            .run()
            .pipe(Effect.orDie)

          // A metadata update on the same running part must not steal it.
          yield* publish({
            ...(toolPart(running) as SessionV1.ToolPart),
            state: { ...running, title: "updated" },
          } as SessionV1.Part)

          const row = yield* readRow()
          expect(row?.owner_token).toBe("other-instance")
          expect(row?.owner_pid).toBe(4242)
        }),
      ),
    ))

  test("a finished part releases the lease", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed
          yield* publish(toolPart(running))
          expect((yield* readRow())?.owner_token).toBe(PROCESS_TOKEN)

          yield* publish(toolPart(completed))
          const row = yield* readRow()
          expect(row?.owner_token).toBeNull()
          expect(row?.owner_pid).toBeNull()
          expect(row?.owner_start).toBeNull()
        }),
      ),
    ))

  test("a non-tool part carries no lease", () =>
    withTempDb((file) =>
      run(
        file,
        Effect.gen(function* () {
          yield* seed
          yield* publish({
            id: PART_ID,
            sessionID: SESSION_ID,
            messageID: MESSAGE_ID,
            type: "text",
            text: "hello",
          } as unknown as SessionV1.Part)
          const row = yield* readRow()
          expect(row?.owner_token).toBeNull()
        }),
      ),
    ))
})
