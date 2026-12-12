import { describe, expect, test } from "bun:test"
import { EventV2 } from "@opencode-ai/core/event"
import { Database } from "@opencode-ai/core/database/database"
import { SessionProjector } from "@opencode-ai/core/session/projector"
import { ProjectTable } from "@opencode-ai/core/project/sql"
import { ProjectV2 } from "@opencode-ai/core/project"
import { ProviderV2 } from "@opencode-ai/core/provider"
import { AbsolutePath } from "@opencode-ai/core/schema"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Effect, Layer } from "effect"
import { sql } from "drizzle-orm"
import { MessageV2 } from "../../src/session/message-v2"
import { MessageID, PartID, SessionID } from "../../src/session/schema"
import { Truncate } from "../../src/tool/truncate"
import { Storage } from "../../src/storage/storage"
import { Global } from "@opencode-ai/core/global"
import * as Log from "@opencode-ai/core/util/log"
import { testEffect } from "../lib/effect"

// Synthetic credentials only. None of these values exist outside this file.
const BEARER = "synthetic-bearer-0123456789"
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c3ludGhldGljLXNpZw"
const API_KEY = "sk-synthetic012345678901234567890"
const PASSWORD = "synthetic-password-value"
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
const DB_PASSWORD = "synthetic-db-password"
const COOKIE = "synthetic-cookie-value"
const PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nsynthetic-key-material\n-----END PRIVATE KEY-----"
const SUBAGENT_TOKEN = "synthetic-subagent-token"

const projectID = ProjectV2.ID.make("global")
const sessionID = SessionID.make("ses_secret_persistence")
const assistantID = MessageID.make("msg_secret_persistence_assistant")
const toolPartID = PartID.make("prt_secret_persistence_tool")
const subtaskPartID = PartID.make("prt_secret_persistence_subtask")
const textPartID = PartID.make("prt_secret_persistence_text")

const layer = Layer.mergeAll(SessionProjector.defaultLayer, EventV2.defaultLayer, Database.defaultLayer)
const t = testEffect(layer)

function sessionInfo() {
  return {
    id: sessionID,
    slug: "secret-persistence",
    projectID,
    directory: "/project",
    title: `Rotate the leaked token ${API_KEY}`,
    version: "0.0.0",
    time: { created: 1, updated: 2 },
    metadata: { target: "example.test", authorization: `Bearer ${BEARER}`, attempts: 3 },
  } satisfies SessionV1.SessionInfo
}

function toolPart() {
  return {
    id: toolPartID,
    sessionID,
    messageID: assistantID,
    type: "tool",
    callID: "call_secret_persistence",
    tool: "bash",
    state: {
      status: "completed",
      input: {
        command: `curl -s -H "Authorization: Bearer ${BEARER}" "https://api.example.test/v1/users/42?token=${SUBAGENT_TOKEN}&page=2"`,
        apiKey: API_KEY,
        password: PASSWORD,
        nested: { credentials: { username: "operator", password: DB_PASSWORD } },
      },
      output:
        `HTTP/1.1 200 OK\nAuthorization: Bearer ${BEARER}\nCookie: session=${COOKIE}\n` +
        `{"jwt":"${JWT}","id":42}\npostgres://dbuser:${DB_PASSWORD}@db.example.test:5432/app`,
      title: "curl /v1/users/42",
      metadata: {
        exit: 0,
        endpoint: "/v1/users/42",
        status: 200,
        aws: AWS_KEY,
        privateKey: PRIVATE_KEY,
      },
      time: { start: 10, end: 20 },
    },
  } satisfies SessionV1.Part
}

function subtaskPart() {
  return {
    id: subtaskPartID,
    sessionID,
    messageID: assistantID,
    type: "subtask",
    prompt: `Test the takeover flow with access_token=${SUBAGENT_TOKEN} against /v1/users/42`,
    description: "BOLA verification of /v1/users/42",
    agent: "explore",
  } satisfies SessionV1.Part
}

function textPart() {
  return {
    id: textPartID,
    sessionID,
    messageID: assistantID,
    type: "text",
    text: `Found bearer ${BEARER} in the response of /v1/users/42 (200 OK).`,
  } satisfies SessionV1.Part
}

function assistantInfo() {
  return {
    id: assistantID,
    sessionID,
    role: "assistant",
    parentID: MessageID.make("msg_secret_persistence_user"),
    agent: "build",
    mode: "build",
    modelID: ProviderV2.ModelID.make("test-model"),
    providerID: ProviderV2.ID.make("test-provider"),
    path: { cwd: "/project", root: "/project" },
    cost: 0,
    tokens: { input: 1, output: 1, reasoning: 0, cache: { read: 0, write: 0 } },
    time: { created: 5 },
  } satisfies SessionV1.Assistant
}

function persist() {
  return Effect.gen(function* () {
    const { db } = yield* Database.Service
    const events = yield* EventV2.Service
    yield* db
      .insert(ProjectTable)
      .values({ id: projectID, worktree: AbsolutePath.make("/project"), sandboxes: [] })
      .run()
      .pipe(Effect.orDie)
    yield* events.publish(SessionV1.Event.Created, { sessionID, info: sessionInfo() })
    yield* events.publish(SessionV1.Event.MessageUpdated, { sessionID, info: assistantInfo() })
    return yield* events.publish(SessionV1.Event.PartUpdated, { sessionID, part: toolPart(), time: 10 })
  })
}

function raw(table: "message" | "part" | "session", id: string) {
  return Effect.gen(function* () {
    const { db } = yield* Database.Service
    if (table === "session") {
      const rows = (yield* db.all(
        sql`SELECT title || ' ' || coalesce(metadata, '') AS data FROM session WHERE id = ${id}`,
      )) as { data: string }[]
      return rows[0]?.data ?? ""
    }
    const rows = (yield* db.all(sql`SELECT data FROM ${sql.identifier(table)} WHERE id = ${id}`)) as {
      data: string
    }[]
    return rows[0]?.data ?? ""
  })
}

describe("session secret redaction at persistence", () => {
  t.live("persists redacted message and part rows while keeping forensic metadata", () =>
    Effect.gen(function* () {
      yield* persist()

      const storedPart = yield* raw("part", toolPartID)
      for (const secret of [BEARER, JWT, API_KEY, PASSWORD, AWS_KEY, DB_PASSWORD, COOKIE, SUBAGENT_TOKEN]) {
        expect(storedPart).not.toContain(secret)
      }
      expect(storedPart).not.toContain("synthetic-key-material")
      // Useful metadata survives.
      expect(storedPart).toContain("call_secret_persistence")
      expect(storedPart).toContain('"tool":"bash"')
      expect(storedPart).toContain('"status":"completed"')
      expect(storedPart).toContain("/v1/users/42")
      expect(storedPart).toContain('"status":200')
      expect(storedPart).toContain("__REDACTED__")
    }),
  )

  t.live("redacts the persisted session title and metadata", () =>
    Effect.gen(function* () {
      yield* persist()
      const title = yield* raw("session", sessionID)
      expect(title).not.toContain(API_KEY)
      expect(title).not.toContain(BEARER)
      expect(title).toMatch(/__REDACTED/)
      const storedPart = yield* raw("part", toolPartID)
      expect(storedPart).not.toContain(BEARER)
    }),
  )

  t.live("keeps the original values in the event payload used for execution", () =>
    Effect.gen(function* () {
      const published = yield* persist()
      const part = published.data.part
      expect(part.type).toBe("tool")
      if (part.type !== "tool" || part.state.status !== "completed") throw new Error("unexpected part shape")
      expect(part.state.input.apiKey).toBe(API_KEY)
      expect(part.state.input.password).toBe(PASSWORD)
      expect(part.state.output).toContain(BEARER)
      expect(part.state.metadata.privateKey).toBe(PRIVATE_KEY)
    }),
  )

  t.live("applies the same protection to subagent prompt parts", () =>
    Effect.gen(function* () {
      yield* persist()
      const events = yield* EventV2.Service
      yield* events.publish(SessionV1.Event.PartUpdated, { sessionID, part: subtaskPart(), time: 11 })
      yield* events.publish(SessionV1.Event.PartUpdated, { sessionID, part: textPart(), time: 12 })

      const storedSubtask = yield* raw("part", subtaskPartID)
      expect(storedSubtask).not.toContain(SUBAGENT_TOKEN)
      expect(storedSubtask).toContain("BOLA verification of /v1/users/42")
      expect(storedSubtask).toContain('"agent":"explore"')

      const storedText = yield* raw("part", textPartID)
      expect(storedText).not.toContain(BEARER)
      expect(storedText).toContain("/v1/users/42 (200 OK)")
    }),
  )

  t.live("reads the session back through the application read path", () =>
    Effect.gen(function* () {
      yield* persist()
      const events = yield* EventV2.Service
      yield* events.publish(SessionV1.Event.PartUpdated, { sessionID, part: subtaskPart(), time: 11 })

      const read = yield* MessageV2.get({ sessionID, messageID: assistantID })
      expect(read.parts.length).toBeGreaterThan(0)
      const serialized = JSON.stringify(read)
      for (const secret of [BEARER, JWT, API_KEY, PASSWORD, AWS_KEY, DB_PASSWORD, COOKIE, SUBAGENT_TOKEN]) {
        expect(serialized).not.toContain(secret)
      }
      expect(serialized).toContain("/v1/users/42")
    }),
  )

  t.live("does not persist credentials from exception-shaped part errors", () =>
    Effect.gen(function* () {
      const events = yield* EventV2.Service
      yield* persist()
      const errorPartID = PartID.make("prt_secret_persistence_error")
      yield* events.publish(SessionV1.Event.PartUpdated, {
        sessionID,
        time: 13,
        part: {
          id: errorPartID,
          sessionID,
          messageID: assistantID,
          type: "tool",
          callID: "call_secret_persistence_error",
          tool: "mcp_call",
          state: {
            status: "error",
            input: { mcp: "target", args: { password: PASSWORD } },
            error: `mcp failed: Authorization: Bearer ${BEARER} rejected while opening postgres://dbuser:${DB_PASSWORD}@db.example.test/app`,
            metadata: { endpoint: "/v1/users/42", status: 401 },
            time: { start: 10, end: 20 },
          },
        },
      })
      const stored = yield* raw("part", errorPartID)
      expect(stored).not.toContain(BEARER)
      expect(stored).not.toContain(DB_PASSWORD)
      expect(stored).not.toContain(PASSWORD)
      expect(stored).toContain('"status":401')
      expect(stored).toContain("/v1/users/42")
    }),
  )
})

const truncateT = testEffect(Truncate.defaultLayer)
const storageT = testEffect(Storage.defaultLayer)

describe("other sink redaction", () => {
  truncateT.live("redacts the persisted truncation file but returns the original preview", () =>
    Effect.gen(function* () {
      const truncate = yield* Truncate.Service
      const body = Array.from({ length: 200 }, (_, i) => `line ${i} Authorization: Bearer ${BEARER}`).join("\n")
      const result = yield* truncate.output(body, { maxLines: 5, maxBytes: 512 })
      expect(result.truncated).toBe(true)
      if (!result.truncated) return
      // Execution keeps the real value in the in-memory preview.
      expect(result.content).toContain(BEARER)
      const onDisk = yield* Effect.promise(() => Bun.file(result.outputPath).text())
      expect(onDisk).not.toContain(BEARER)
      expect(onDisk).toContain("Bearer __REDACTED__")
      yield* Effect.promise(() => Bun.file(result.outputPath).delete())
    }),
  )

  storageT.live("redacts JSON documents written to the storage tree", () =>
    Effect.gen(function* () {
      const storage = yield* Storage.Service
      const key = ["session_diff", `ses_secret_storage_${Date.now()}`]
      yield* storage.write(key, [
        {
          file: "app.env",
          patch: `+DB_PASSWORD=${DB_PASSWORD}\n+Cookie: session=${COOKIE}`,
          additions: 1,
          deletions: 0,
        },
      ])
      const raw = yield* Effect.promise(() => Bun.file(`${Global.Path.data}/storage/${key.join("/")}.json`).text())
      expect(raw).not.toContain(DB_PASSWORD)
      expect(raw).not.toContain(COOKIE)
      expect(raw).toContain("app.env")
      yield* storage.remove(key)
    }),
  )

  test("redacts diagnostic log lines written to disk", async () => {
    const previous = Global.Path.log
    try {
      await Log.init({ print: false })
      const logger = Log.create({ service: "secret-persistence-test" })
      logger.error("target rejected credentials", {
        headers: { Authorization: `Bearer ${BEARER}` },
        url: `https://app.example.test/cb?access_token=${SUBAGENT_TOKEN}`,
        status: 401,
      })
      let text = ""
      for (let i = 0; i < 40; i++) {
        text = await Bun.file(Log.file())
          .text()
          .catch(() => "")
        if (text.includes("target rejected credentials")) break
        await Bun.sleep(25)
      }
      expect(text).toContain("target rejected credentials")
      expect(text).not.toContain(BEARER)
      expect(text).not.toContain(SUBAGENT_TOKEN)
      expect(text).toContain("401")
    } finally {
      Global.Path.log = previous
    }
  })
})
