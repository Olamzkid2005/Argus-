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
import type { Session } from "../../src/session/session"
import { importMessageData, importPartData, importSessionRow } from "../../src/cli/cmd/import"
import { MessageTable, PartTable, SessionTable } from "@opencode-ai/core/session/sql"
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
const JSON_SECRET = "synthetic-json-secret"
const NESTED_JSON_SECRET = "synthetic-nested-json-secret"
const LOG_JSON_SECRET = "synthetic-log-json-secret"
const LOG_PRIMITIVE_SECRET = "synthetic-log-primitive-secret"
const LOG_SESSION_SECRET = "synthetic-log-session-secret"
const ENV_SECRET = "synthetic-env-secret"
const SHARE_URL = "https://opncd.ai/share/Jsj3hNIW"
const REVERT_DIFF = [
  "diff --git a/app.env b/app.env",
  "--- a/app.env",
  "+++ b/app.env",
  "@@ -1,2 +1,4 @@",
  "+DB_PASSWORD=synthetic-db-password",
  "+Authorization: Bearer synthetic-bearer-0123456789",
  " DATABASE_URL=postgres://dbuser:synthetic-db-password@db.example.test/app",
].join("\n")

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

function rawColumn(id: string, column: "title" | "revert" | "share_url" | "summary_diffs") {
  return Effect.gen(function* () {
    const { db } = yield* Database.Service
    const rows = (yield* db.all(
      sql`SELECT coalesce(${sql.identifier(column)}, '') AS data FROM session WHERE id = ${id}`,
    )) as { data: string }[]
    return rows[0]?.data ?? ""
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

  t.live("keeps persisted tool commands executable while redacting literal secrets", () =>
    Effect.gen(function* () {
      yield* persist()
      const events = yield* EventV2.Service
      const heredocPartID = PartID.make("prt_secret_persistence_heredoc")
      const script = [
        "cat > /tmp/auth_flow.py <<'PY'",
        "import requests",
        'headers = {"Authorization": token}',
        'headers["Authorization"] = f"Bearer {token}"',
        'print("Authorization: Bearer {token}")',
        'requests.get("https://api.example.test/v1/users/42?token=${SUBAGENT_TOKEN}", headers=headers)',
        "PY",
        `curl -s -H "Authorization: Bearer ${BEARER}" https://api.example.test/v1/users/42`,
      ].join("\n")
      yield* events.publish(SessionV1.Event.PartUpdated, {
        sessionID,
        time: 21,
        part: {
          id: heredocPartID,
          sessionID,
          messageID: assistantID,
          type: "tool",
          callID: "call_secret_persistence_heredoc",
          tool: "bash",
          state: {
            status: "completed",
            input: { command: script },
            output: "ok",
            title: "write auth flow",
            metadata: { exit: 0 },
            time: { start: 20, end: 21 },
          },
        },
      })
      const stored = yield* raw("part", heredocPartID)
      expect(stored).not.toContain(BEARER)
      expect(stored).not.toContain(SUBAGENT_TOKEN)
      // Script structure, variable names and header names survive.
      expect(stored).toContain("cat > /tmp/auth_flow.py <<'PY'")
      expect(stored).toContain("headers = {")
      expect(stored).toContain(": token}")
      expect(stored).toContain('Bearer {token}')
      expect(stored).toContain("Authorization: Bearer {token}")
      expect(stored).toContain("?token=${SUBAGENT_TOKEN}")
      expect(stored).toContain("Authorization: Bearer __REDACTED__")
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

  t.live("redacts revert diffs persisted through the session update event", () =>
    Effect.gen(function* () {
      yield* persist()
      const events = yield* EventV2.Service
      yield* events.publish(SessionV1.Event.Updated, {
        sessionID,
        info: {
          ...sessionInfo(),
          revert: {
            messageID: assistantID,
            partID: toolPartID,
            snapshot: "snapshot-ref-abc",
            diff: REVERT_DIFF,
          },
        },
      })

      const revert = yield* rawColumn(sessionID, "revert")
      expect(revert).not.toContain(DB_PASSWORD)
      expect(revert).not.toContain(BEARER)
      // Recovery data survives: message id, part id and snapshot reference.
      expect(revert).toContain(String(assistantID))
      expect(revert).toContain(String(toolPartID))
      expect(revert).toContain("snapshot-ref-abc")
      expect(revert).toContain("+DB_PASSWORD=__REDACTED__")
    }),
  )

  t.live("keeps the share URL in its dedicated column but masks it in session content", () =>
    Effect.gen(function* () {
      yield* persist()
      const events = yield* EventV2.Service
      yield* events.publish(SessionV1.Event.Updated, {
        sessionID,
        info: { ...sessionInfo(), share: { url: SHARE_URL } },
      })

      // The session row is the canonical place for the share link; cutting it
      // would break display and the unshare flow.
      expect(yield* rawColumn(sessionID, "share_url")).toBe(SHARE_URL)

      const shareTextID = PartID.make("prt_secret_persistence_share")
      yield* events.publish(SessionV1.Event.PartUpdated, {
        sessionID,
        time: 20,
        part: {
          id: shareTextID,
          sessionID,
          messageID: assistantID,
          type: "text",
          text: `Live share link: ${SHARE_URL}`,
        },
      })
      const stored = yield* raw("part", shareTextID)
      expect(stored).not.toContain("Jsj3hNIW")
      expect(stored).toContain("__REDACTED_SHARE_TOKEN__")
    }),
  )

  t.live("sanitizes imported session rows, revert diffs, messages and parts", () =>
    Effect.gen(function* () {
      yield* persist()
      const { db } = yield* Database.Service
      const importedID = SessionID.make("ses_secret_import")
      const importedInfo = {
        id: importedID,
        projectID,
        slug: "secret-import",
        directory: "/project",
        title: `Rotate the leaked token ${API_KEY}`,
        version: "0.0.0",
        time: { created: 1, updated: 2 },
        summary: {
          additions: 1,
          deletions: 0,
          files: 1,
          diffs: [{ file: "deploy/.env", patch: REVERT_DIFF, additions: 1, deletions: 0 }],
        },
        revert: { messageID: assistantID, snapshot: "import-snapshot-ref", diff: REVERT_DIFF },
      } as unknown as Session.Info

      const row = importSessionRow(importedInfo)
      yield* db.insert(SessionTable).values(row).run().pipe(Effect.orDie)
      expect(yield* rawColumn(importedID, "title")).not.toContain(API_KEY)
      expect(yield* rawColumn(importedID, "title")).toMatch(/__REDACTED/)
      expect(yield* rawColumn(importedID, "revert")).not.toContain(DB_PASSWORD)
      expect(yield* rawColumn(importedID, "revert")).toContain("import-snapshot-ref")
      expect(yield* rawColumn(importedID, "summary_diffs")).not.toContain(DB_PASSWORD)
      expect(yield* rawColumn(importedID, "summary_diffs")).toContain("deploy/.env")

      const message = importMessageData({ ...assistantInfo(), id: MessageID.make("msg_secret_import") })
      yield* db
        .insert(MessageTable)
        .values({ id: message.id, session_id: importedID, time_created: 1, data: message.data })
        .run()
        .pipe(Effect.orDie)
      const storedMessage = yield* raw("message", message.id)
      expect(storedMessage).not.toContain(JSON_SECRET)

      const part = importPartData({
        id: PartID.make("prt_secret_import"),
        sessionID: importedID,
        messageID: message.id,
        type: "tool",
        callID: "call_secret_import",
        tool: "mcp_call",
        state: {
          status: "completed",
          input: { args: { api_token: JSON_SECRET } },
          output: JSON.stringify({ DB_PASSWORD: NESTED_JSON_SECRET, status: 200 }),
          title: "mcp call",
          metadata: {},
          time: { start: 1, end: 2 },
        },
      } as SessionV1.Part)
      yield* db
        .insert(PartTable)
        .values({ id: part.id, message_id: part.messageID, session_id: importedID, data: part.data })
        .run()
        .pipe(Effect.orDie)
      const storedPart = yield* raw("part", part.id)
      expect(storedPart).not.toContain(JSON_SECRET)
      expect(storedPart).not.toContain(NESTED_JSON_SECRET)
      expect(storedPart).toContain("mcp_call")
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

  truncateT.live("redacts JSON-shaped credential fields in persisted truncation files", () =>
    Effect.gen(function* () {
      const truncate = yield* Truncate.Service
      const payload = JSON.stringify({
        status: 200,
        endpoint: "/v1/users/42",
        DB_PASSWORD: JSON_SECRET,
        data: { items: [{ api_token: NESTED_JSON_SECRET }], padding: "x".repeat(1200) },
      })
      const result = yield* truncate.output(payload, { maxLines: 5, maxBytes: 256 })
      expect(result.truncated).toBe(true)
      if (!result.truncated) return
      // A single-line JSON document has no preview lines; the guarantee that
      // matters here is the persisted file, asserted below.
      const onDisk = yield* Effect.promise(() => Bun.file(result.outputPath).text())
      const parsed = JSON.parse(onDisk) as {
        status: number
        endpoint: string
        DB_PASSWORD: string
        data: { items: Array<{ api_token: string }> }
      }
      expect(parsed.DB_PASSWORD).toBe("__REDACTED__")
      expect(parsed.data.items[0]?.api_token).toBe("__REDACTED__")
      expect(parsed.status).toBe(200)
      expect(parsed.endpoint).toBe("/v1/users/42")
      expect(onDisk).not.toContain(JSON_SECRET)
      expect(onDisk).not.toContain(NESTED_JSON_SECRET)
      yield* Effect.promise(() => Bun.file(result.outputPath).delete())
    }),
  )

  truncateT.live("redacts plain-text credential assignments in persisted truncation files", () =>
    Effect.gen(function* () {
      const truncate = yield* Truncate.Service
      const env = [
        "# captured target environment",
        `DB_PASS=${ENV_SECRET}`,
        `SMTP_PASS=${ENV_SECRET}`,
        `PRIVATE_KEY=${ENV_SECRET}`,
        `SESSION_ID=${ENV_SECRET}`,
        "PUBLIC_HOST=app.example.test",
      ]
      const body = [...env, ...Array.from({ length: 60 }, (_, i) => `log line ${i}`)].join("\n")
      const result = yield* truncate.output(body, { maxLines: 20, maxBytes: 512 })
      expect(result.truncated).toBe(true)
      if (!result.truncated) return
      // Live execution still sees the real captured values.
      expect(result.content).toContain(ENV_SECRET)
      const onDisk = yield* Effect.promise(() => Bun.file(result.outputPath).text())
      expect(onDisk).not.toContain(ENV_SECRET)
      expect(onDisk).toContain("DB_PASS=__REDACTED__")
      expect(onDisk).toContain("SMTP_PASS=__REDACTED__")
      expect(onDisk).toContain("PRIVATE_KEY=__REDACTED__")
      expect(onDisk).toContain("SESSION_ID=__REDACTED__")
      expect(onDisk).toContain("PUBLIC_HOST=app.example.test")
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
      const extra = {
        headers: { Authorization: `Bearer ${BEARER}` },
        url: `https://app.example.test/cb?access_token=${SUBAGENT_TOKEN}`,
        body: { password: LOG_JSON_SECRET, nested: JSON.stringify({ DB_PASSWORD: NESTED_JSON_SECRET }) },
        DB_PASS: LOG_PRIMITIVE_SECRET,
        SMTP_PASS: LOG_PRIMITIVE_SECRET,
        PRIVATE_KEY: LOG_PRIMITIVE_SECRET,
        SESSION_ID: LOG_SESSION_SECRET,
        status: 401,
      }
      logger.error("target rejected credentials", extra)
      // The caller's object is never mutated by logging.
      expect(extra.DB_PASS).toBe(LOG_PRIMITIVE_SECRET)
      expect(extra.SESSION_ID).toBe(LOG_SESSION_SECRET)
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
      expect(text).not.toContain(LOG_JSON_SECRET)
      expect(text).not.toContain(NESTED_JSON_SECRET)
      expect(text).not.toContain(LOG_PRIMITIVE_SECRET)
      expect(text).not.toContain(LOG_SESSION_SECRET)
      expect(text).toContain("DB_PASS=__REDACTED__")
      expect(text).toContain("SMTP_PASS=__REDACTED__")
      expect(text).toContain("PRIVATE_KEY=__REDACTED__")
      expect(text).toContain("SESSION_ID=__REDACTED__")
      expect(text).toContain("401")
    } finally {
      Global.Path.log = previous
    }
  })
})
