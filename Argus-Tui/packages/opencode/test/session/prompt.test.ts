import { NodeFileSystem } from "@effect/platform-node"
import { ConfigV1 } from "@opencode-ai/core/v1/config/config"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Database } from "@opencode-ai/core/database/database"
import { eq } from "drizzle-orm"
import { EventV2Bridge } from "@/event-v2-bridge"
import { FetchHttpClient } from "effect/unstable/http"
import { expect } from "bun:test"
import { Cause, Deferred, Duration, Effect, Exit, Fiber, Layer } from "effect"
import path from "path"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { Database as SqliteDatabase } from "bun:sqlite"
import { fileURLToPath, pathToFileURL } from "url"
import { NamedError } from "@opencode-ai/core/util/error"
import { Agent as AgentSvc } from "../../src/agent/agent"
import { BackgroundJob } from "@/background/job"
import { Command } from "../../src/command"
import { Config } from "@/config/config"
import { LSP } from "@/lsp/lsp"
import { MCP } from "../../src/mcp"
import { Permission } from "../../src/permission"
import { Plugin } from "../../src/plugin"
import { Provider as ProviderSvc } from "@/provider/provider"
import { Env } from "../../src/env"
import { Git } from "../../src/git"
import { Image } from "../../src/image/image"

import { Question } from "../../src/question"
import { Todo } from "../../src/session/todo"
import { Session } from "@/session/session"
import { SessionMessageTable } from "@opencode-ai/core/session/sql"
import { LLM } from "../../src/session/llm"
import { MessageV2 } from "../../src/session/message-v2"
import { FSUtil } from "@opencode-ai/core/fs-util"
import { SessionCompaction } from "../../src/session/compaction"
import { SessionSummary } from "../../src/session/summary"
import { Instruction } from "../../src/session/instruction"
import { SessionProcessor } from "../../src/session/processor"
import { SessionPrompt } from "../../src/session/prompt"
import { SessionRevert } from "../../src/session/revert"
import { SessionRunState } from "../../src/session/run-state"
import { MessageID, PartID, SessionID } from "../../src/session/schema"
import { SessionStatus } from "../../src/session/status"
import { SessionV2 } from "@opencode-ai/core/session"
import { Skill } from "../../src/skill"
import { SystemPrompt } from "../../src/session/system"
import { Shell } from "../../src/shell/shell"
import { Snapshot } from "../../src/snapshot"
import { ToolRegistry } from "@/tool/registry"
import { Truncate } from "@/tool/truncate"
import * as Log from "@opencode-ai/core/util/log"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { Ripgrep } from "@opencode-ai/core/filesystem/ripgrep"
import { Format } from "../../src/format"
import { Reference } from "../../src/reference/reference"
import { RepositoryCache } from "../../src/reference/repository-cache"
import { TestInstance } from "../fixture/fixture"
import { awaitWithTimeout, pollWithTimeout, testEffect } from "../lib/effect"
import { reply, TestLLMServer } from "../lib/llm-server"
import { makeFixtureLibrary } from "../argus/unit/skills/helpers"
import { resolveTestPython } from "../argus/unit/helpers/argus-python"
import { PROJECT_ROOT } from "../../src/argus/shared/path"
import { clearAutoBriefCache } from "../../src/argus/prompt/auto-brief-cache"
import { readEngagementBinding, resetSessionBindingCache } from "../../src/argus/engagement/session-binding"
import { readSkillActivations } from "../../src/argus/engagement/skill-activation"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { ProviderV2 } from "@opencode-ai/core/provider"

void Log.init({ print: false })

const summary = Layer.succeed(
  SessionSummary.Service,
  SessionSummary.Service.of({
    summarize: () => Effect.void,
    diff: () => Effect.succeed([]),
    computeDiff: () => Effect.succeed([]),
  }),
)

const ref = {
  providerID: ProviderV2.ID.make("test"),
  modelID: ProviderV2.ModelID.make("test-model"),
}

function withSh<A, E, R>(fx: () => Effect.Effect<A, E, R>) {
  return Effect.acquireUseRelease(
    Effect.sync(() => {
      const prev = process.env.SHELL
      process.env.SHELL = "/bin/sh"
      Shell.preferred.reset()
      return prev
    }),
    () => fx(),
    (prev) =>
      Effect.sync(() => {
        if (prev === undefined) delete process.env.SHELL
        else process.env.SHELL = prev
        Shell.preferred.reset()
      }),
  )
}

function toolPart(parts: SessionV1.Part[]) {
  return parts.find((part): part is SessionV1.ToolPart => part.type === "tool")
}

type CompletedToolPart = SessionV1.ToolPart & { state: SessionV1.ToolStateCompleted }
type ErrorToolPart = SessionV1.ToolPart & { state: SessionV1.ToolStateError }

function completedTool(parts: SessionV1.Part[]) {
  const part = toolPart(parts)
  expect(part?.state.status).toBe("completed")
  return part?.state.status === "completed" ? (part as CompletedToolPart) : undefined
}

function errorTool(parts: SessionV1.Part[]) {
  const part = toolPart(parts)
  expect(part?.state.status).toBe("error")
  return part?.state.status === "error" ? (part as ErrorToolPart) : undefined
}

const mcp = Layer.succeed(
  MCP.Service,
  MCP.Service.of({
    status: () => Effect.succeed({}),
    clients: () => Effect.succeed({}),
    tools: () => Effect.succeed({}),
    prompts: () => Effect.succeed({}),
    resources: () => Effect.succeed({}),
    add: () => Effect.succeed({ status: { status: "disabled" as const } }),
    connect: () => Effect.void,
    disconnect: () => Effect.void,
    getPrompt: () => Effect.succeed(undefined),
    readResource: () => Effect.succeed(undefined),
    startAuth: () => Effect.die("unexpected MCP auth in prompt-effect tests"),
    authenticate: () => Effect.die("unexpected MCP auth in prompt-effect tests"),
    finishAuth: () => Effect.die("unexpected MCP auth in prompt-effect tests"),
    removeAuth: () => Effect.void,
    supportsOAuth: () => Effect.succeed(false),
    hasStoredTokens: () => Effect.succeed(false),
    getAuthStatus: () => Effect.succeed("not_authenticated" as const),
  }),
)

const lsp = Layer.succeed(
  LSP.Service,
  LSP.Service.of({
    init: () => Effect.void,
    status: () => Effect.succeed([]),
    hasClients: () => Effect.succeed(false),
    touchFile: () => Effect.void,
    diagnostics: () => Effect.succeed({}),
    hover: () => Effect.succeed(undefined),
    definition: () => Effect.succeed([]),
    references: () => Effect.succeed([]),
    implementation: () => Effect.succeed([]),
    documentSymbol: () => Effect.succeed([]),
    workspaceSymbol: () => Effect.succeed([]),
    prepareCallHierarchy: () => Effect.succeed([]),
    incomingCalls: () => Effect.succeed([]),
    outgoingCalls: () => Effect.succeed([]),
  }),
)

const status = SessionStatus.layer.pipe(Layer.provideMerge(EventV2Bridge.defaultLayer))
const run = SessionRunState.layer.pipe(Layer.provide(status))
const infra = Layer.mergeAll(NodeFileSystem.layer, CrossSpawnSpawner.defaultLayer)

const processorCreateStarted: Array<() => void> = []
const blockingProcessor = Layer.succeed(
  SessionProcessor.Service,
  SessionProcessor.Service.of({
    create: () => Effect.sync(() => processorCreateStarted.shift()?.()).pipe(Effect.andThen(Effect.never)),
  }),
)

function makePrompt(input?: { processor?: "blocking" }) {
  const deps = Layer.mergeAll(
    Session.defaultLayer,
    Snapshot.defaultLayer,
    LLM.defaultLayer,
    Env.defaultLayer,
    AgentSvc.defaultLayer,
    Command.defaultLayer,
    Permission.defaultLayer,
    Plugin.defaultLayer,
    Config.defaultLayer,
    ProviderSvc.defaultLayer,
    lsp,
    mcp,
    FSUtil.defaultLayer,
    BackgroundJob.defaultLayer,
    status,
    Database.defaultLayer,
    EventV2Bridge.defaultLayer,
  ).pipe(Layer.provideMerge(infra))
  const question = Question.layer.pipe(Layer.provideMerge(deps))
  const todo = Todo.layer.pipe(Layer.provideMerge(deps))
  const registry = ToolRegistry.layer.pipe(
    Layer.provide(Skill.defaultLayer),
    Layer.provide(FetchHttpClient.layer),
    Layer.provide(CrossSpawnSpawner.defaultLayer),
    Layer.provide(RepositoryCache.defaultLayer),
    Layer.provide(Git.defaultLayer),
    Layer.provide(Reference.defaultLayer),
    Layer.provide(Ripgrep.defaultLayer),
    Layer.provide(Format.defaultLayer),
    Layer.provide(RuntimeFlags.layer({ experimentalEventSystem: true })),
    Layer.provideMerge(todo),
    Layer.provideMerge(question),
    Layer.provideMerge(run),
    Layer.provideMerge(deps),
  )
  const trunc = Truncate.layer.pipe(Layer.provideMerge(deps))
  const proc =
    input?.processor === "blocking"
      ? blockingProcessor
      : SessionProcessor.layer.pipe(
          Layer.provide(summary),
          Layer.provide(Image.defaultLayer),
          Layer.provide(RuntimeFlags.layer({ experimentalEventSystem: true })),
          Layer.provideMerge(deps),
        )
  const compact = SessionCompaction.layer.pipe(
    Layer.provide(RuntimeFlags.layer({ experimentalEventSystem: true })),
    Layer.provideMerge(proc),
    Layer.provideMerge(deps),
  )
  return SessionPrompt.layer.pipe(
    Layer.provide(SessionRevert.defaultLayer),
    Layer.provide(Image.defaultLayer),
    Layer.provide(Reference.defaultLayer),
    Layer.provide(summary),
    Layer.provideMerge(run),
    Layer.provideMerge(compact),
    Layer.provideMerge(proc),
    Layer.provideMerge(registry),
    Layer.provideMerge(trunc),
    Layer.provide(Instruction.defaultLayer),
    Layer.provide(SystemPrompt.defaultLayer),
    Layer.provide(RuntimeFlags.layer({ experimentalEventSystem: true })),
    Layer.provideMerge(deps),
    Layer.provide(summary),
  )
}

function makeHttp(input?: { processor?: "blocking" }) {
  return Layer.mergeAll(TestLLMServer.layer, makePrompt(input))
}

function makeHttpNoLLMServer(input?: { processor?: "blocking" }) {
  return makePrompt(input)
}

const it = testEffect(makeHttp())
const noLLMServer = testEffect(makeHttpNoLLMServer())
const raceNoLLMServer = testEffect(makeHttpNoLLMServer({ processor: "blocking" }))
const unix = process.platform !== "win32" ? it.instance : it.instance.skip
const unixNoLLMServer = process.platform !== "win32" ? noLLMServer.instance : noLLMServer.instance.skip

// Config that registers a custom "test" provider with a "test-model" model
// so provider model lookup succeeds inside the loop.
const cfg = {
  provider: {
    test: {
      name: "Test",
      id: "test",
      env: [],
      npm: "@ai-sdk/openai-compatible",
      models: {
        "test-model": {
          id: "test-model",
          name: "Test Model",
          attachment: false,
          reasoning: false,
          temperature: false,
          tool_call: true,
          release_date: "2025-01-01",
          limit: { context: 100000, output: 10000 },
          cost: { input: 0, output: 0 },
          options: {},
        },
      },
      options: {
        apiKey: "test-key",
        baseURL: "http://localhost:1/v1",
      },
    },
  },
}

function providerCfg(url: string) {
  return {
    ...cfg,
    provider: {
      ...cfg.provider,
      test: {
        ...cfg.provider.test,
        options: {
          ...cfg.provider.test.options,
          baseURL: url,
        },
      },
    },
  }
}

const writeText = Effect.fn("test.writeText")(function* (file: string, text: string) {
  const fs = yield* FSUtil.Service
  yield* fs.writeWithDirs(file, text)
})

const ensureDir = Effect.fn("test.ensureDir")(function* (dir: string) {
  const fs = yield* FSUtil.Service
  yield* fs.ensureDir(dir)
})

const writeConfig = Effect.fn("test.writeConfig")(function* (dir: string, config: Partial<ConfigV1.Info>) {
  yield* writeText(
    path.join(dir, "opencode.json"),
    JSON.stringify({ $schema: "https://opencode.ai/config.json", ...config }),
  )
})

const useServerConfig = Effect.fn("test.useServerConfig")(function* (config: (url: string) => Partial<ConfigV1.Info>) {
  const { directory: dir } = yield* TestInstance
  const llm = yield* TestLLMServer
  yield* writeConfig(dir, config(llm.url))
  return { dir, llm }
})

// Wait for a session's runner to enter a busy state. SessionStatus is flipped to
// "busy" inside Runner.startShell's modifyEffect at the same moment the runner
// is registered, so this is a deterministic readiness signal — cancel can't
// no-op once we observe it.
const waitForBusy = (sessionID: SessionID, duration: Duration.Input = "2 seconds") =>
  pollWithTimeout(
    Effect.gen(function* () {
      const status = yield* SessionStatus.Service
      const s = yield* status.get(sessionID)
      return s.type === "busy" ? (true as const) : undefined
    }),
    `session ${sessionID} never became busy`,
    duration,
  )

const hasBash = Effect.sync(() => Bun.which("bash") !== null)

const deferredAsPromise = <A>(deferred: Deferred.Deferred<A>): PromiseLike<A> => ({
  then: (onfulfilled, onrejected) => {
    Effect.runFork(
      Deferred.await(deferred).pipe(
        Effect.match({
          onFailure: (error) => {
            onrejected?.(error)
          },
          onSuccess: (value) => {
            onfulfilled?.(value)
          },
        }),
      ),
    )
    return deferredAsPromise(deferred) as PromiseLike<never>
  },
})

function defer<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void
  const promise = new Promise<T>((done) => {
    resolve = done
  })
  return { promise, resolve }
}

const succeedVoid = (deferred: Deferred.Deferred<void>) => {
  Effect.runSync(Deferred.succeed(deferred, void 0).pipe(Effect.ignore))
}

const user = Effect.fn("test.user")(function* (sessionID: SessionID, text: string) {
  const session = yield* Session.Service
  const msg = yield* session.updateMessage({
    id: MessageID.ascending(),
    role: "user",
    sessionID,
    agent: "build",
    model: ref,
    time: { created: Date.now() },
  })
  yield* session.updatePart({
    id: PartID.ascending(),
    messageID: msg.id,
    sessionID,
    type: "text",
    text,
  })
  return msg
})

const seed = Effect.fn("test.seed")(function* (sessionID: SessionID, opts?: { finish?: string }) {
  const session = yield* Session.Service
  const msg = yield* user(sessionID, "hello")
  const assistant: SessionV1.Assistant = {
    id: MessageID.ascending(),
    role: "assistant",
    parentID: msg.id,
    sessionID,
    mode: "build",
    agent: "build",
    cost: 0,
    path: { cwd: "/tmp", root: "/tmp" },
    tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
    modelID: ref.modelID,
    providerID: ref.providerID,
    time: { created: Date.now() },
    ...(opts?.finish ? { finish: opts.finish } : {}),
  }
  yield* session.updateMessage(assistant)
  yield* session.updatePart({
    id: PartID.ascending(),
    messageID: assistant.id,
    sessionID,
    type: "text",
    text: "hi there",
  })
  return { user: msg, assistant }
})

const addSubtask = (sessionID: SessionID, messageID: MessageID, model = ref) =>
  Effect.gen(function* () {
    const session = yield* Session.Service
    yield* session.updatePart({
      id: PartID.ascending(),
      messageID,
      sessionID,
      type: "subtask",
      prompt: "look into the cache key path",
      description: "inspect bug",
      agent: "general",
      model,
    })
  })

const boot = Effect.fn("test.boot")(function* (input?: { title?: string }) {
  const config = yield* Config.Service
  const prompt = yield* SessionPrompt.Service
  const run = yield* SessionRunState.Service
  const sessions = yield* Session.Service
  yield* config.get()
  const chat = yield* sessions.create(input ?? { title: "Pinned" })
  return { prompt, run, sessions, chat }
})

// Loop semantics

noLLMServer.instance(
  "loop exits immediately when last assistant has stop finish",
  () =>
    Effect.gen(function* () {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* seed(chat.id, { finish: "stop" })

      const result = yield* prompt.loop({ sessionID: chat.id })
      expect(result.info.role).toBe("assistant")
      if (result.info.role === "assistant") expect(result.info.finish).toBe("stop")
    }),
  { config: cfg },
)

it.instance("loop exits without an LLM request for interrupted orphan tool calls", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({ title: "Pinned" })
    const seeded = yield* seed(chat.id, { finish: "stop" })
    yield* sessions.updatePart({
      id: PartID.ascending(),
      messageID: seeded.assistant.id,
      sessionID: chat.id,
      type: "tool",
      callID: "interrupted-call",
      tool: "edit",
      state: {
        status: "error",
        input: {},
        error: "Tool execution aborted",
        metadata: { interrupted: true },
        time: { start: 1, end: 2 },
      },
    })

    const result = yield* prompt.loop({ sessionID: chat.id })
    expect(result.info.id).toBe(seeded.assistant.id)
    expect(yield* llm.hits).toHaveLength(0)
  }),
)

it.instance("loop calls LLM and returns assistant message", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({
      title: "Pinned",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
    })
    yield* prompt.prompt({
      sessionID: chat.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "hello" }],
    })
    yield* llm.text("world")

    const result = yield* prompt.loop({ sessionID: chat.id })
    expect(result.info.role).toBe("assistant")
    const parts = result.parts.filter((p) => p.type === "text")
    expect(parts.some((p) => p.type === "text" && p.text === "world")).toBe(true)
    expect(yield* llm.hits).toHaveLength(1)
  }),
)

noLLMServer.instance.skip(
  "prompt emits v2 prompted and synthetic events (v2 projector disabled)",
  () =>
    Effect.gen(function* () {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })

      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "build",
        noReply: true,
        parts: [
          { type: "text", text: "hello v2" },
          {
            type: "file",
            mime: "text/plain",
            filename: "note.txt",
            url: "data:text/plain;base64,bm90ZSBjb250ZW50",
          },
        ],
      })

      const messages = yield* SessionV2.Service.use((session) => session.messages({ sessionID: chat.id })).pipe(
        Effect.provide(SessionV2.defaultLayer),
      )
      const { db } = yield* Database.Service
      const row = yield* db
        .select()
        .from(SessionMessageTable)
        .where(eq(SessionMessageTable.session_id, chat.id))
        .get()
        .pipe(Effect.orDie)
      expect(messages.find((message) => message.type === "user")).toMatchObject({ type: "user", text: "hello v2" })
      expect(typeof row?.data.time.created).toBe("number")
      expect(messages).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ type: "synthetic", text: expect.stringContaining("Called the Read tool") }),
          expect.objectContaining({ type: "synthetic", text: "note content" }),
        ]),
      )
    }),
  { config: cfg },
)

it.instance("static loop returns assistant text through local provider", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const session = yield* sessions.create({
      title: "Prompt provider",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
    })

    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "hello" }],
    })

    yield* llm.text("world")

    const result = yield* prompt.loop({ sessionID: session.id })
    expect(result.info.role).toBe("assistant")
    expect(result.parts.some((part) => part.type === "text" && part.text === "world")).toBe(true)
    expect(yield* llm.hits).toHaveLength(1)
    expect(yield* llm.pending).toBe(0)
  }),
)

it.instance("static loop consumes queued replies across turns", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const session = yield* sessions.create({
      title: "Prompt provider turns",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
    })

    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "hello one" }],
    })

    yield* llm.text("world one")

    const first = yield* prompt.loop({ sessionID: session.id })
    expect(first.info.role).toBe("assistant")
    expect(first.parts.some((part) => part.type === "text" && part.text === "world one")).toBe(true)

    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "hello two" }],
    })

    yield* llm.text("world two")

    const second = yield* prompt.loop({ sessionID: session.id })
    expect(second.info.role).toBe("assistant")
    expect(second.parts.some((part) => part.type === "text" && part.text === "world two")).toBe(true)

    expect(yield* llm.hits).toHaveLength(2)
    expect(yield* llm.pending).toBe(0)
  }),
)

it.instance("loop continues when finish is tool-calls", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const session = yield* sessions.create({
      title: "Pinned",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
    })
    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "hello" }],
    })
    yield* llm.tool("first", { value: "first" })
    yield* llm.text("second")

    const result = yield* prompt.loop({ sessionID: session.id })
    expect(yield* llm.calls).toBe(2)
    expect(result.info.role).toBe("assistant")
    if (result.info.role === "assistant") {
      expect(result.parts.some((part) => part.type === "text" && part.text === "second")).toBe(true)
      expect(result.info.finish).toBe("stop")
    }
  }),
)

it.instance("glob tool keeps instance context during prompt runs", () =>
  Effect.gen(function* () {
    const { dir, llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const session = yield* sessions.create({
      title: "Glob context",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
    })
    const file = path.join(dir, "probe.txt")
    yield* writeText(file, "probe")

    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "find text files" }],
    })
    yield* llm.tool("glob", { pattern: "**/*.txt" })
    yield* llm.text("done")

    const result = yield* prompt.loop({ sessionID: session.id })
    expect(result.info.role).toBe("assistant")

    const msgs = yield* MessageV2.filterCompactedEffect(session.id)
    const tool = msgs
      .flatMap((msg) => msg.parts)
      .find(
        (part): part is CompletedToolPart =>
          part.type === "tool" && part.tool === "glob" && part.state.status === "completed",
      )
    if (!tool) return

    expect(tool.state.output).toContain(file)
    expect(tool.state.output).not.toContain("No context found for instance")
    expect(result.parts.some((part) => part.type === "text" && part.text === "done")).toBe(true)
  }),
)

it.instance("loop continues when finish is stop but assistant has tool parts", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const session = yield* sessions.create({
      title: "Pinned",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
    })
    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "hello" }],
    })
    yield* llm.push(reply().tool("first", { value: "first" }).stop())
    yield* llm.text("second")

    const result = yield* prompt.loop({ sessionID: session.id })
    expect(yield* llm.calls).toBe(2)
    expect(result.info.role).toBe("assistant")
    if (result.info.role === "assistant") {
      expect(result.parts.some((part) => part.type === "text" && part.text === "second")).toBe(true)
      expect(result.info.finish).toBe("stop")
    }
  }),
)

it.instance("failed subtask preserves metadata on error tool state", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig((url) => ({
      ...providerCfg(url),
      agent: {
        general: {
          model: "test/missing-model",
        },
      },
    }))
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({ title: "Pinned" })
    yield* llm.tool("task", {
      description: "inspect bug",
      prompt: "look into the cache key path",
      subagent_type: "general",
    })
    yield* llm.text("done")
    const msg = yield* user(chat.id, "hello")
    yield* addSubtask(chat.id, msg.id)

    const result = yield* prompt.loop({ sessionID: chat.id })
    expect(result.info.role).toBe("assistant")
    expect(yield* llm.calls).toBe(2)

    const msgs = yield* MessageV2.filterCompactedEffect(chat.id)
    const taskMsg = msgs.find((item) => item.info.role === "assistant" && item.info.agent === "general")
    expect(taskMsg?.info.role).toBe("assistant")
    if (!taskMsg || taskMsg.info.role !== "assistant") return

    const tool = errorTool(taskMsg.parts)
    if (!tool) return

    expect(tool.state.error).toContain("Tool execution failed")
    expect(tool.state.metadata).toBeDefined()
    expect(tool.state.metadata?.sessionId).toBeDefined()
    expect(tool.state.metadata?.model).toEqual({
      providerID: ProviderV2.ID.make("test"),
      modelID: ProviderV2.ModelID.make("missing-model"),
    })
  }),
)

it.instance(
  "running subtask preserves metadata after tool-call transition",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* llm.hang
      const msg = yield* user(chat.id, "hello")
      yield* addSubtask(chat.id, msg.id)

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)

      const tool = yield* pollWithTimeout(
        Effect.gen(function* () {
          const msgs = yield* MessageV2.filterCompactedEffect(chat.id)
          const taskMsg = msgs.find((item) => item.info.role === "assistant" && item.info.agent === "general")
          const tool = taskMsg?.parts.find((part): part is SessionV1.ToolPart => part.type === "tool")
          if (tool?.state.status === "running" && tool.state.metadata?.sessionId) return tool
        }),
        "timed out waiting for running subtask metadata",
      )

      if (tool.state.status !== "running") return
      expect(typeof tool.state.metadata?.sessionId).toBe("string")
      expect(tool.state.title).toBeDefined()
      expect(tool.state.metadata?.model).toBeDefined()

      yield* prompt.cancel(chat.id)
      yield* Fiber.await(fiber)
    }),
  5_000,
)

it.instance(
  "running task tool preserves metadata after tool-call transition",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({
        title: "Pinned",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
      })
      yield* llm.tool("task", {
        description: "inspect bug",
        prompt: "look into the cache key path",
        subagent_type: "general",
      })
      yield* llm.hang
      yield* user(chat.id, "hello")

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)

      const tool = yield* pollWithTimeout(
        Effect.gen(function* () {
          const msgs = yield* MessageV2.filterCompactedEffect(chat.id)
          const assistant = msgs.findLast((item) => item.info.role === "assistant" && item.info.agent === "build")
          const tool = assistant?.parts.find(
            (part): part is SessionV1.ToolPart => part.type === "tool" && part.tool === "task",
          )
          if (tool?.state.status === "running" && tool.state.metadata?.sessionId) return tool
        }),
        "timed out waiting for running task metadata",
      )

      if (tool.state.status !== "running") return
      expect(typeof tool.state.metadata?.sessionId).toBe("string")
      expect(tool.state.title).toBe("inspect bug")
      expect(tool.state.metadata?.model).toBeDefined()

      yield* prompt.cancel(chat.id)
      yield* Fiber.await(fiber)
    }),
  10_000,
)

it.instance(
  "loop sets status to busy then idle",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const status = yield* SessionStatus.Service

      yield* llm.hang

      const chat = yield* sessions.create({})
      yield* user(chat.id, "hi")

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)
      expect((yield* status.get(chat.id)).type).toBe("busy")
      yield* prompt.cancel(chat.id)
      yield* Fiber.await(fiber)
      expect((yield* status.get(chat.id)).type).toBe("idle")
    }),
  3_000,
)

// Cancel semantics

it.instance(
  "cancel interrupts loop and resolves with an assistant message",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* seed(chat.id)

      yield* llm.hang

      yield* user(chat.id, "more")

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)
      yield* prompt.cancel(chat.id)
      const exit = yield* Fiber.await(fiber)
      expect(Exit.isSuccess(exit)).toBe(true)
      if (Exit.isSuccess(exit)) {
        expect(exit.value.info.role).toBe("assistant")
      }
    }),
  3_000,
)

it.instance(
  "cancel records MessageAbortedError on interrupted process",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* llm.hang
      yield* user(chat.id, "hello")

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)
      yield* prompt.cancel(chat.id)
      const exit = yield* Fiber.await(fiber)
      expect(Exit.isSuccess(exit)).toBe(true)
      if (Exit.isSuccess(exit)) {
        const info = exit.value.info
        if (info.role === "assistant") {
          expect(info.error?.name).toBe("MessageAbortedError")
        }
      }
    }),
  3_000,
)

raceNoLLMServer.instance(
  "finalizes assistant when cancelled before processor creation completes",
  () =>
    Effect.gen(function* () {
      processorCreateStarted.length = 0
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          processorCreateStarted.length = 0
        }),
      )

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Processor creation race" })

      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "build",
        noReply: true,
        parts: [{ type: "text", text: "first" }],
      })

      const firstCreate = defer<void>()
      processorCreateStarted.push(firstCreate.resolve)
      const first = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* Effect.promise(() => firstCreate.promise)

      yield* prompt.cancel(chat.id)
      const firstExit = yield* Fiber.await(first)
      expect(Exit.isSuccess(firstExit)).toBe(true)

      let messages = yield* sessions.messages({ sessionID: chat.id })
      const firstInterrupted = messages.at(-1)
      expect(firstInterrupted?.info.role).toBe("assistant")
      expect(firstInterrupted?.parts).toHaveLength(0)
      if (firstInterrupted?.info.role === "assistant") {
        expect(firstInterrupted.info.finish).toBeUndefined()
        expect(firstInterrupted.info.time.completed).toBeNumber()
        expect(firstInterrupted.info.error?.name).toBe("MessageAbortedError")
      }

      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "build",
        noReply: true,
        parts: [{ type: "text", text: "second" }],
      })

      const secondCreate = defer<void>()
      processorCreateStarted.push(secondCreate.resolve)
      const second = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* Effect.promise(() => secondCreate.promise)

      yield* prompt.cancel(chat.id)
      const secondExit = yield* Fiber.await(second)
      expect(Exit.isSuccess(secondExit)).toBe(true)

      messages = yield* sessions.messages({ sessionID: chat.id })
      const poisonMessages = messages.filter(
        (message) =>
          message.info.role === "assistant" &&
          message.parts.length === 0 &&
          !message.info.finish &&
          !message.info.time.completed &&
          !message.info.error,
      )
      expect(poisonMessages).toHaveLength(0)

      const interruptedMessages = messages.filter(
        (message) =>
          message.info.role === "assistant" &&
          message.parts.length === 0 &&
          message.info.time.completed &&
          message.info.error?.name === "MessageAbortedError",
      )
      expect(interruptedMessages).toHaveLength(2)

      const lastUser = messages.at(-2)
      const lastAssistant = messages.at(-1)
      expect(lastUser?.info.role).toBe("user")
      expect(lastAssistant?.info.role).toBe("assistant")
      if (lastUser?.info.role === "user" && lastAssistant?.info.role === "assistant") {
        expect(lastAssistant.info.parentID).toBe(lastUser?.info.id)
      }
    }),
  { config: cfg },
  3_000,
)

noLLMServer.instance(
  "cancel finalizes subtask tool state",
  () =>
    Effect.gen(function* () {
      const ready = yield* Deferred.make<void>()
      const aborted = yield* Deferred.make<void>()
      const registry = yield* ToolRegistry.Service
      const { task } = yield* registry.named()
      const original = task.execute
      task.execute = (_args, ctx) =>
        Effect.callback<never>((_resume) => {
          ctx.abort.addEventListener("abort", () => succeedVoid(aborted), { once: true })
          if (ctx.abort.aborted) succeedVoid(aborted)
          succeedVoid(ready)
          return Effect.sync(() => succeedVoid(aborted))
        })
      yield* Effect.addFinalizer(() => Effect.sync(() => void (task.execute = original)))

      const { prompt, chat } = yield* boot()
      const msg = yield* user(chat.id, "hello")
      yield* addSubtask(chat.id, msg.id)

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* awaitWithTimeout(Deferred.await(ready), "timed out waiting for task tool to start", "10 seconds")
      yield* prompt.cancel(chat.id)

      const exit = yield* Fiber.await(fiber)
      expect(Exit.isSuccess(exit)).toBe(true)
      yield* awaitWithTimeout(Deferred.await(aborted), "timed out waiting for task tool abort", "10 seconds")

      const msgs = yield* MessageV2.filterCompactedEffect(chat.id)
      const taskMsg = msgs.find((item) => item.info.role === "assistant" && item.info.agent === "general")
      expect(taskMsg?.info.role).toBe("assistant")
      if (!taskMsg || taskMsg.info.role !== "assistant") return

      const tool = toolPart(taskMsg.parts)
      expect(tool?.type).toBe("tool")
      if (!tool) return

      expect(tool.state.status).not.toBe("running")
      expect(taskMsg.info.time.completed).toBeDefined()
      expect(taskMsg.info.finish).toBeDefined()
    }),
  { config: cfg },
  30_000,
)

it.instance(
  "cancel propagates from slash command subtask to child session",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const status = yield* SessionStatus.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* llm.hang
      const msg = yield* user(chat.id, "hello")
      yield* addSubtask(chat.id, msg.id)

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)

      const msgs = yield* MessageV2.filterCompactedEffect(chat.id)
      const taskMsg = msgs.find((item) => item.info.role === "assistant" && item.info.agent === "general")
      const tool = taskMsg ? toolPart(taskMsg.parts) : undefined
      const sessionID = tool?.state.status === "running" ? tool.state.metadata?.sessionId : undefined
      expect(typeof sessionID).toBe("string")
      if (typeof sessionID !== "string") throw new Error("missing child session id")
      const childID = SessionID.make(sessionID)
      expect((yield* status.get(childID)).type).toBe("busy")

      yield* prompt.cancel(chat.id)
      const exit = yield* Fiber.await(fiber)
      expect(Exit.isSuccess(exit)).toBe(true)

      expect((yield* status.get(chat.id)).type).toBe("idle")
      expect((yield* status.get(childID)).type).toBe("idle")
    }),
  10_000,
)

it.instance(
  "cancel with queued callers resolves all cleanly",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* llm.hang
      yield* user(chat.id, "hello")

      const a = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)
      const b = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* Effect.sleep(50)

      yield* prompt.cancel(chat.id)
      const [exitA, exitB] = yield* Effect.all([Fiber.await(a), Fiber.await(b)])
      expect(Exit.isSuccess(exitA)).toBe(true)
      expect(Exit.isSuccess(exitB)).toBe(true)
      if (Exit.isSuccess(exitA) && Exit.isSuccess(exitB)) {
        expect(exitA.value.info.id).toBe(exitB.value.info.id)
      }
    }),
  { git: true },
  3_000,
)

// Queue semantics

noLLMServer.instance("concurrent loop callers get same result", () =>
  Effect.gen(function* () {
    const { prompt, run, chat } = yield* boot()
    yield* seed(chat.id, { finish: "stop" })

    const [a, b] = yield* Effect.all([prompt.loop({ sessionID: chat.id }), prompt.loop({ sessionID: chat.id })], {
      concurrency: "unbounded",
    })

    expect(a.info.id).toBe(b.info.id)
    expect(a.info.role).toBe("assistant")
    yield* run.assertNotBusy(chat.id)
  }),
)

it.instance(
  "concurrent loop callers all receive same error result",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })

      yield* llm.fail("boom")
      yield* user(chat.id, "hello")

      const [a, b] = yield* Effect.all([prompt.loop({ sessionID: chat.id }), prompt.loop({ sessionID: chat.id })], {
        concurrency: "unbounded",
      })
      expect(a.info.id).toBe(b.info.id)
      expect(a.info.role).toBe("assistant")
    }),
  3_000,
)

it.instance(
  "prompt submitted during an active run is included in the next LLM input",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const gate = yield* Deferred.make<void>()
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })

      yield* llm.hold("first", deferredAsPromise(gate))
      yield* llm.text("second")

      const a = yield* prompt
        .prompt({
          sessionID: chat.id,
          agent: "build",
          model: ref,
          parts: [{ type: "text", text: "first" }],
        })
        .pipe(Effect.forkChild)

      yield* llm.wait(1)

      const id = MessageID.ascending()
      const b = yield* prompt
        .prompt({
          sessionID: chat.id,
          messageID: id,
          agent: "build",
          model: ref,
          parts: [{ type: "text", text: "second" }],
        })
        .pipe(Effect.forkChild)

      yield* pollWithTimeout(
        sessions
          .messages({ sessionID: chat.id })
          .pipe(
            Effect.map((msgs) =>
              msgs.some((msg) => msg.info.role === "user" && msg.info.id === id) ? true : undefined,
            ),
          ),
        "timed out waiting for second prompt to save",
      )

      yield* Deferred.succeed(gate, void 0)

      const [ea, eb] = yield* Effect.all([Fiber.await(a), Fiber.await(b)])
      expect(Exit.isSuccess(ea)).toBe(true)
      expect(Exit.isSuccess(eb)).toBe(true)
      expect(yield* llm.calls).toBe(2)

      const msgs = yield* sessions.messages({ sessionID: chat.id })
      const assistants = msgs.filter((msg) => msg.info.role === "assistant")
      expect(assistants).toHaveLength(2)
      const last = assistants.at(-1)
      if (!last || last.info.role !== "assistant") throw new Error("expected second assistant")
      expect(last.info.parentID).toBe(id)
      expect(last.parts.some((part) => part.type === "text" && part.text === "second")).toBe(true)

      const inputs = yield* llm.inputs
      expect(inputs).toHaveLength(2)
      expect(JSON.stringify(inputs.at(-1)?.messages)).toContain("second")
    }),
  3_000,
)

it.instance(
  "assertNotBusy fails with BusyError when loop running",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const run = yield* SessionRunState.Service
      const sessions = yield* Session.Service
      yield* llm.hang

      const chat = yield* sessions.create({})
      yield* user(chat.id, "hi")

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)

      const exit = yield* run.assertNotBusy(chat.id).pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        expect(Cause.squash(exit.cause)).toBeInstanceOf(Session.BusyError)
        expect(Cause.squash(exit.cause)).toMatchObject({ _tag: "SessionBusyError", sessionID: chat.id })
      }

      yield* prompt.cancel(chat.id)
      yield* Fiber.await(fiber)
    }),
  3_000,
)

noLLMServer.instance("assertNotBusy succeeds when idle", () =>
  Effect.gen(function* () {
    const run = yield* SessionRunState.Service
    const sessions = yield* Session.Service

    const chat = yield* sessions.create({})
    const exit = yield* run.assertNotBusy(chat.id).pipe(Effect.exit)
    expect(Exit.isSuccess(exit)).toBe(true)
  }),
)

// Shell semantics

it.instance(
  "shell rejects with BusyError when loop running",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Pinned" })
      yield* llm.hang
      yield* user(chat.id, "hi")

      const fiber = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)

      const exit = yield* prompt.shell({ sessionID: chat.id, agent: "build", command: "echo hi" }).pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        expect(Cause.squash(exit.cause)).toBeInstanceOf(Session.BusyError)
        expect(Cause.squash(exit.cause)).toMatchObject({ _tag: "SessionBusyError", sessionID: chat.id })
      }

      yield* prompt.cancel(chat.id)
      yield* Fiber.await(fiber)
    }),
  3_000,
)

unixNoLLMServer(
  "shell captures stdout and stderr in completed tool output",
  () =>
    Effect.gen(function* () {
      const { prompt, run, chat } = yield* boot()
      const result = yield* prompt.shell({
        sessionID: chat.id,
        agent: "build",
        command: "printf out && printf err >&2",
      })

      expect(result.info.role).toBe("assistant")
      const tool = completedTool(result.parts)
      if (!tool) return

      expect(tool.state.output).toContain("out")
      expect(tool.state.output).toContain("err")
      expect(tool.state.metadata.output).toContain("out")
      expect(tool.state.metadata.output).toContain("err")
      yield* run.assertNotBusy(chat.id)
    }),
  { config: cfg },
)

unixNoLLMServer(
  "shell completes a fast command on the preferred shell",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const { prompt, run, chat } = yield* boot()
      const result = yield* prompt.shell({
        sessionID: chat.id,
        agent: "build",
        command: "pwd",
      })

      expect(result.info.role).toBe("assistant")
      const tool = completedTool(result.parts)
      if (!tool) return

      expect(tool.state.input.command).toBe("pwd")
      expect(tool.state.output).toContain(dir)
      expect(tool.state.metadata.output).toContain(dir)
      yield* run.assertNotBusy(chat.id)
    }),
  { config: cfg },
)

unixNoLLMServer(
  "shell uses configured shell over env shell",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        if (!(yield* hasBash)) return

        const { prompt, chat } = yield* boot()
        const result = yield* prompt.shell({
          sessionID: chat.id,
          agent: "build",
          command: "[[ 1 -eq 1 ]] && printf configured",
        })

        const tool = completedTool(result.parts)
        if (!tool) return
        expect(tool.state.output).toContain("configured")
      }),
    ),
  { config: { ...cfg, shell: "bash" } },
  30_000,
)

unixNoLLMServer(
  "shell commands can change directory after startup",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        const { directory: dir } = yield* TestInstance
        const { prompt, run, chat } = yield* boot()
        const parent = path.dirname(dir)
        const result = yield* prompt.shell({
          sessionID: chat.id,
          agent: "build",
          command: "cd .. && pwd",
        })

        expect(result.info.role).toBe("assistant")
        const tool = completedTool(result.parts)
        if (!tool) return

        expect(tool.state.output).toContain(parent)
        expect(tool.state.metadata.output).toContain(parent)
        yield* run.assertNotBusy(chat.id)
      }),
    ),
  { config: cfg },
)

unixNoLLMServer(
  "shell lists files from the project directory",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const { prompt, run, chat } = yield* boot()
      yield* writeText(path.join(dir, "README.md"), "# e2e\n")

      const result = yield* prompt.shell({
        sessionID: chat.id,
        agent: "build",
        command: "command ls",
      })

      expect(result.info.role).toBe("assistant")
      const tool = completedTool(result.parts)
      if (!tool) return

      expect(tool.state.input.command).toBe("command ls")
      expect(tool.state.output).toContain("README.md")
      expect(tool.state.metadata.output).toContain("README.md")
      yield* run.assertNotBusy(chat.id)
    }),
  { config: cfg },
)

unixNoLLMServer(
  "shell captures stderr from a failing command",
  () =>
    Effect.gen(function* () {
      const { prompt, run, chat } = yield* boot()
      const result = yield* prompt.shell({
        sessionID: chat.id,
        agent: "build",
        command: "command -v __nonexistent_cmd_e2e__ || echo 'not found' >&2; exit 1",
      })

      expect(result.info.role).toBe("assistant")
      const tool = completedTool(result.parts)
      if (!tool) return

      expect(tool.state.output).toContain("not found")
      expect(tool.state.metadata.output).toContain("not found")
      yield* run.assertNotBusy(chat.id)
    }),
  { config: cfg },
)

unixNoLLMServer(
  "shell updates running metadata before process exit",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        const { prompt, chat } = yield* boot()

        const fiber = yield* prompt
          .shell({ sessionID: chat.id, agent: "build", command: "printf first && sleep 0.2 && printf second" })
          .pipe(Effect.forkChild)

        yield* pollWithTimeout(
          Effect.gen(function* () {
            const msgs = yield* MessageV2.filterCompactedEffect(chat.id)
            const taskMsg = msgs.find((item) => item.info.role === "assistant")
            const tool = taskMsg ? toolPart(taskMsg.parts) : undefined
            if (tool?.state.status === "running" && tool.state.metadata?.output.includes("first")) return true
          }),
          "timed out waiting for running shell metadata",
        )

        const exit = yield* Fiber.await(fiber)
        expect(Exit.isSuccess(exit)).toBe(true)
      }),
    ),
  { config: cfg },
  30_000,
)

it.instance(
  "loop waits while shell runs and starts after shell exits",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({
        title: "Pinned",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
      })
      yield* llm.text("after-shell")

      const sh = yield* prompt
        .shell({ sessionID: chat.id, agent: "build", command: "sleep 0.2" })
        .pipe(Effect.forkChild)
      yield* waitForBusy(chat.id)

      const loop = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* Effect.sleep(50)

      expect(yield* llm.calls).toBe(0)

      yield* Fiber.await(sh)
      const exit = yield* Fiber.await(loop)

      expect(Exit.isSuccess(exit)).toBe(true)
      if (Exit.isSuccess(exit)) {
        expect(exit.value.info.role).toBe("assistant")
        expect(exit.value.parts.some((part) => part.type === "text" && part.text === "after-shell")).toBe(true)
      }
      expect(yield* llm.calls).toBe(1)
    }),
  { git: true },
  3_000,
)

it.instance(
  "shell completion resumes queued loop callers",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({
        title: "Pinned",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
      })
      yield* llm.text("done")

      const sh = yield* prompt
        .shell({ sessionID: chat.id, agent: "build", command: "sleep 0.2" })
        .pipe(Effect.forkChild)
      yield* waitForBusy(chat.id)

      const a = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      const b = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* Effect.sleep(50)

      expect(yield* llm.calls).toBe(0)

      yield* Fiber.await(sh)
      const [ea, eb] = yield* Effect.all([Fiber.await(a), Fiber.await(b)])

      expect(Exit.isSuccess(ea)).toBe(true)
      expect(Exit.isSuccess(eb)).toBe(true)
      if (Exit.isSuccess(ea) && Exit.isSuccess(eb)) {
        expect(ea.value.info.id).toBe(eb.value.info.id)
        expect(ea.value.info.role).toBe("assistant")
      }
      expect(yield* llm.calls).toBe(1)
    }),
  { git: true },
  3_000,
)

unix(
  "command ! expansion uses configured shell over env shell",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        if (!(yield* hasBash)) return
        const { llm } = yield* useServerConfig((url) => ({
          ...providerCfg(url),
          shell: "bash",
          command: {
            probe: {
              template: "Probe: !`[[ 1 -eq 1 ]] && printf configured`",
            },
          },
        }))

        const { prompt, chat } = yield* boot()
        yield* llm.text("done")

        const result = yield* prompt.command({
          sessionID: chat.id,
          command: "probe",
          arguments: "",
        })

        expect(result.info.role).toBe("assistant")
        const inputs = yield* llm.inputs
        expect(JSON.stringify(inputs.at(-1)?.messages)).toContain("configured")
      }),
    ),
  30_000,
)

unixNoLLMServer(
  "cancel interrupts shell and resolves cleanly",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        const { prompt, run, chat } = yield* boot()

        const sh = yield* prompt
          .shell({ sessionID: chat.id, agent: "build", command: "sleep 30" })
          .pipe(Effect.forkChild)
        yield* waitForBusy(chat.id)

        yield* prompt.cancel(chat.id)

        const status = yield* SessionStatus.Service
        expect((yield* status.get(chat.id)).type).toBe("idle")
        const busy = yield* run.assertNotBusy(chat.id).pipe(Effect.exit)
        expect(Exit.isSuccess(busy)).toBe(true)

        const exit = yield* Fiber.await(sh)
        expect(Exit.isSuccess(exit)).toBe(true)
        if (Exit.isSuccess(exit)) {
          expect(exit.value.info.role).toBe("assistant")
          const tool = completedTool(exit.value.parts)
          if (tool) {
            expect(tool.state.output).toContain("User aborted the command")
          }
        }
      }),
    ),
  { git: true, config: cfg },
  30_000,
)

unixNoLLMServer(
  "cancel persists aborted shell result when shell ignores TERM",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        const { prompt, chat } = yield* boot()
        const { directory: dir } = yield* TestInstance
        const afs = yield* FSUtil.Service
        const ready = path.join(dir, ".trap-ready")

        const sh = yield* prompt
          .shell({
            sessionID: chat.id,
            agent: "build",
            // Touch marker AFTER trap installs so the test waits for the actual
            // ignore-TERM state before cancelling; otherwise SIGTERM can arrive
            // before `trap` runs and the escalation path is never exercised.
            command: `trap '' TERM; touch "${ready}"; sleep 30`,
          })
          .pipe(Effect.forkChild)

        yield* Effect.gen(function* () {
          while (!(yield* afs.existsSafe(ready))) {
            yield* Effect.sleep(Duration.millis(10))
          }
        }).pipe(Effect.timeout(Duration.seconds(5)))

        yield* prompt.cancel(chat.id)

        const exit = yield* Fiber.await(sh)
        expect(Exit.isSuccess(exit)).toBe(true)
        if (Exit.isSuccess(exit)) {
          expect(exit.value.info.role).toBe("assistant")
          const tool = completedTool(exit.value.parts)
          if (tool) {
            expect(tool.state.output).toContain("User aborted the command")
          }
        }
      }),
    ),
  { git: true, config: cfg },
  30_000,
)

unix(
  "cancel finalizes interrupted bash tool output through normal truncation",
  () =>
    Effect.gen(function* () {
      const { dir, llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({
        title: "Interrupted bash truncation",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
      })

      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "build",
        noReply: true,
        parts: [{ type: "text", text: "run bash" }],
      })

      yield* llm.tool("bash", {
        command:
          'i=0; while [ "$i" -lt 4000 ]; do printf "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx %05d\\n" "$i"; i=$((i + 1)); done; sleep 30',
        description: "Print many lines",
        timeout: 30_000,
        workdir: path.resolve(dir),
      })

      const run = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* llm.wait(1)
      yield* Effect.sleep(150)
      yield* prompt.cancel(chat.id)

      const exit = yield* Fiber.await(run)
      expect(Exit.isSuccess(exit)).toBe(true)
      if (Exit.isFailure(exit)) return

      const tool = completedTool(exit.value.parts)
      if (!tool) return

      expect(tool.state.metadata.truncated).toBe(true)
      expect(typeof tool.state.metadata.outputPath).toBe("string")
      expect(tool.state.output).toMatch(/\.\.\.output truncated\.\.\./)
      expect(tool.state.output).toMatch(/Full output saved to:\s+\S+/)
      expect(tool.state.output).not.toContain("Tool execution aborted")
    }),
  { git: true },
  30_000,
)

unixNoLLMServer(
  "cancel interrupts loop queued behind shell",
  () =>
    Effect.gen(function* () {
      const { prompt, chat } = yield* boot()

      const sh = yield* prompt.shell({ sessionID: chat.id, agent: "build", command: "sleep 30" }).pipe(Effect.forkChild)
      yield* waitForBusy(chat.id)

      const loop = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.forkChild)
      yield* Effect.sleep(50)

      yield* prompt.cancel(chat.id)

      const exit = yield* Fiber.await(loop)
      expect(Exit.isSuccess(exit)).toBe(true)
      if (Exit.isSuccess(exit)) {
        const tool = completedTool(exit.value.parts)
        expect(tool?.state.output).toContain("User aborted the command")
      }

      yield* Fiber.await(sh)
    }),
  { git: true, config: cfg },
  30_000,
)

unixNoLLMServer(
  "shell rejects when another shell is already running",
  () =>
    withSh(() =>
      Effect.gen(function* () {
        const { prompt, chat } = yield* boot()

        const a = yield* prompt
          .shell({ sessionID: chat.id, agent: "build", command: "sleep 30" })
          .pipe(Effect.forkChild)
        yield* waitForBusy(chat.id)

        const exit = yield* prompt.shell({ sessionID: chat.id, agent: "build", command: "echo hi" }).pipe(Effect.exit)
        expect(Exit.isFailure(exit)).toBe(true)
        if (Exit.isFailure(exit)) {
          expect(Cause.squash(exit.cause)).toBeInstanceOf(Session.BusyError)
        }

        yield* prompt.cancel(chat.id)
        yield* Fiber.await(a)
      }),
    ),
  { git: true, config: cfg },
  30_000,
)

// Abort signal propagation tests for inline tool execution

function hangUntilAborted(tool: { execute: (...args: any[]) => any }) {
  return Effect.gen(function* () {
    const ready = yield* Deferred.make<void>()
    const aborted = yield* Deferred.make<void>()
    const original = tool.execute
    tool.execute = (_args: any, ctx: any) => {
      ctx.abort.addEventListener("abort", () => succeedVoid(aborted), { once: true })
      if (ctx.abort.aborted) succeedVoid(aborted)
      succeedVoid(ready)
      return Effect.callback<never>(() => Effect.sync(() => succeedVoid(aborted)))
    }
    const restore = Effect.addFinalizer(() => Effect.sync(() => void (tool.execute = original)))
    return { ready, aborted, restore }
  })
}

noLLMServer.instance(
  "interrupt propagates abort signal to read tool via file part (text/plain)",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const registry = yield* ToolRegistry.Service
      const { read } = yield* registry.named()
      const { ready, restore } = yield* hangUntilAborted(read)
      yield* restore

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Abort Test" })

      const testFile = path.join(dir, "test.txt")
      yield* writeText(testFile, "hello world")

      const fiber = yield* prompt
        .prompt({
          sessionID: chat.id,
          agent: "build",
          parts: [
            { type: "text", text: "read this" },
            { type: "file", url: `file://${testFile}`, filename: "test.txt", mime: "text/plain" },
          ],
        })
        .pipe(Effect.forkChild)

      yield* awaitWithTimeout(Deferred.await(ready), "timed out waiting for read tool to start", "10 seconds")
      yield* prompt.cancel(chat.id)
      yield* Fiber.interrupt(fiber)
      const exit = yield* Fiber.await(fiber)
      expect(Exit.isFailure(exit)).toBe(true)
    }),
  { config: cfg },
  30_000,
)

noLLMServer.instance(
  "interrupt propagates abort signal to read tool via file part (directory)",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const registry = yield* ToolRegistry.Service
      const { read } = yield* registry.named()
      const { ready, restore } = yield* hangUntilAborted(read)
      yield* restore

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({ title: "Abort Test" })

      const fiber = yield* prompt
        .prompt({
          sessionID: chat.id,
          agent: "build",
          parts: [
            { type: "text", text: "read this" },
            { type: "file", url: `file://${dir}`, filename: "dir", mime: "application/x-directory" },
          ],
        })
        .pipe(Effect.forkChild)

      yield* awaitWithTimeout(Deferred.await(ready), "timed out waiting for read tool to start", "10 seconds")
      yield* prompt.cancel(chat.id)
      yield* Fiber.interrupt(fiber)
      const exit = yield* Fiber.await(fiber)
      expect(Exit.isFailure(exit)).toBe(true)
    }),
  { config: cfg },
  30_000,
)

// Missing file handling

noLLMServer.instance(
  "does not fail the prompt when a file part is missing",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})

      const missing = path.join(dir, "does-not-exist.ts")
      const msg = yield* prompt.prompt({
        sessionID: session.id,
        agent: "build",
        noReply: true,
        parts: [
          { type: "text", text: "please review @does-not-exist.ts" },
          {
            type: "file",
            mime: "text/plain",
            url: `file://${missing}`,
            filename: "does-not-exist.ts",
          },
        ],
      })

      if (msg.info.role !== "user") throw new Error("expected user message")
      const hasFailure = msg.parts.some(
        (part) => part.type === "text" && part.synthetic && part.text.includes("Read tool failed to read"),
      )
      expect(hasFailure).toBe(true)

      yield* sessions.remove(session.id)
    }),
  { config: cfg },
)

noLLMServer.instance(
  "keeps stored part order stable when file resolution is async",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})

      const missing = path.join(dir, "still-missing.ts")
      const msg = yield* prompt.prompt({
        sessionID: session.id,
        agent: "build",
        noReply: true,
        parts: [
          {
            type: "file",
            mime: "text/plain",
            url: `file://${missing}`,
            filename: "still-missing.ts",
          },
          { type: "text", text: "after-file" },
        ],
      })

      if (msg.info.role !== "user") throw new Error("expected user message")

      const stored = yield* MessageV2.get({
        sessionID: session.id,
        messageID: msg.info.id,
      })
      const text = stored.parts.filter((part) => part.type === "text").map((part) => part.text)

      expect(text[0]?.startsWith("Called the Read tool with the following input:")).toBe(true)
      expect(text[1]?.includes("Read tool failed to read")).toBe(true)
      expect(text[2]).toBe("after-file")

      yield* sessions.remove(session.id)
    }),
  { config: cfg },
)

noLLMServer.instance(
  "resolves configured reference mentions before workspace paths and agents",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const docs = path.join(dir, "external-docs")
      yield* ensureDir(path.join(docs, "guide"))
      yield* ensureDir(path.join(dir, "docs"))
      yield* writeText(path.join(docs, "README.md"), "reference readme")
      yield* writeText(path.join(docs, "guide", "intro.md"), "reference intro")
      yield* writeText(path.join(dir, "docs", "README.md"), "workspace readme")

      const prompt = yield* SessionPrompt.Service
      const parts = yield* prompt.resolvePromptParts(
        "Use @docs and @docs/README.md and @docs/guide and @docs/missing.md and @docs/README.md and @build",
      )
      const references = parts.filter(
        (part): part is SessionV1.TextPartInput =>
          part.type === "text" && part.synthetic === true && part.text.startsWith("Referenced configured reference "),
      )
      const files = parts.filter((part): part is SessionV1.FilePartInput => part.type === "file")
      const agents = parts.filter((part): part is SessionV1.AgentPartInput => part.type === "agent")
      const bare = references.find((part) => part.text.includes("@docs."))
      const missing = references.find((part) => part.text.includes("@docs/missing.md"))
      const guide = files.find((part) => part.filename === "docs/guide")

      expect(references.length).toBe(2)
      expect(bare?.metadata?.reference).toMatchObject({
        name: "docs",
        kind: "local",
        path: docs,
      })
      expect(missing?.text).toContain("Path does not exist inside configured reference @docs")
      expect(missing?.metadata?.reference).toMatchObject({
        target: "missing.md",
        targetPath: path.join(docs, "missing.md"),
      })

      expect(files.length).toBe(2)
      expect(files.map((file) => fileURLToPath(file.url)).sort()).toEqual(
        [path.join(docs, "README.md"), path.join(docs, "guide")].sort(),
      )
      expect(guide?.mime).toBe("application/x-directory")
      expect(agents.map((agent) => agent.name)).toEqual(["build"])
    }),
  {
    config: {
      ...cfg,
      reference: {
        docs: "./external-docs",
      },
    },
  },
)

noLLMServer.instance(
  "injects metadata for bare configured reference mentions",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const docs = path.join(dir, "external-docs")
      yield* ensureDir(docs)

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})
      const message = yield* prompt.prompt({
        sessionID: session.id,
        noReply: true,
        parts: yield* prompt.resolvePromptParts("Use @docs for context"),
      })

      const stored = yield* MessageV2.get({ sessionID: session.id, messageID: message.info.id })
      const synthetic = stored.parts.filter(
        (part): part is SessionV1.TextPart => part.type === "text" && part.synthetic === true,
      )
      const reference = synthetic.find((part) => part.text.startsWith("Referenced configured reference @docs."))

      expect(reference?.metadata?.reference).toMatchObject({ name: "docs", kind: "local", path: docs })
      expect(synthetic.some((part) => part.text.includes(`Reference root: ${docs}`))).toBe(true)
      expect(synthetic.some((part) => part.text.includes("Inspect the configured reference"))).toBe(true)

      yield* sessions.remove(session.id)
    }),
  {
    config: {
      ...cfg,
      reference: {
        docs: "./external-docs",
      },
    },
  },
)

noLLMServer.instance(
  "injects metadata for configured reference file attachments",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      const docs = path.join(dir, "external-docs")
      const readme = path.join(docs, "README.md")
      yield* ensureDir(docs)
      yield* writeText(readme, "reference readme")

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})
      const message = yield* prompt.prompt({
        sessionID: session.id,
        agent: "build",
        noReply: true,
        parts: [
          { type: "text", text: "Read @docs/README.md" },
          {
            type: "file",
            mime: "text/plain",
            filename: "docs/README.md",
            url: pathToFileURL(readme).href,
            source: {
              type: "file",
              path: "docs/README.md",
              text: { value: "@docs/README.md", start: 5, end: 20 },
            },
          },
        ],
      })

      const stored = yield* MessageV2.get({ sessionID: session.id, messageID: message.info.id })
      const synthetic = stored.parts.filter(
        (part): part is SessionV1.TextPart => part.type === "text" && part.synthetic === true,
      )
      const reference = synthetic.find((part) =>
        part.text.startsWith("Referenced configured reference @docs/README.md."),
      )

      expect(reference?.metadata?.reference).toMatchObject({
        name: "docs",
        kind: "local",
        path: docs,
        target: "README.md",
        targetPath: readme,
        source: { value: "@docs/README.md", start: 5, end: 20 },
      })
      expect(synthetic.findIndex((part) => part === reference)).toBeLessThan(
        synthetic.findIndex((part) => part.text.startsWith("Called the Read tool with the following input:")),
      )

      yield* sessions.remove(session.id)
    }),
  {
    config: {
      ...cfg,
      reference: {
        docs: "./external-docs",
      },
    },
  },
)

// Special characters in filenames

noLLMServer.instance(
  "handles filenames with # character",
  () =>
    Effect.gen(function* () {
      const { directory: dir } = yield* TestInstance
      yield* writeText(path.join(dir, "file#name.txt"), "special content\n")

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})
      const parts = yield* prompt.resolvePromptParts("Read @file#name.txt")
      const fileParts = parts.filter((part) => part.type === "file")

      expect(fileParts.length).toBe(1)
      expect(fileParts[0].filename).toBe("file#name.txt")
      expect(fileParts[0].url).toContain("%23")

      const decodedPath = fileURLToPath(fileParts[0].url)
      expect(decodedPath).toBe(path.join(dir, "file#name.txt"))

      const message = yield* prompt.prompt({
        sessionID: session.id,
        parts,
        noReply: true,
      })
      const stored = yield* MessageV2.get({ sessionID: session.id, messageID: message.info.id })
      const textParts = stored.parts.filter((part) => part.type === "text")
      const hasContent = textParts.some((part) => part.text.includes("special content"))
      expect(hasContent).toBe(true)

      yield* sessions.remove(session.id)
    }),
  { git: true, config: cfg },
)

// Regression: empty assistant turn loop

it.instance("does not loop empty assistant turns for a simple reply", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const session = yield* sessions.create({ title: "Prompt regression" })

    yield* llm.text("packages/opencode/src/session/processor.ts")

    const result = yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      parts: [{ type: "text", text: "Where is SessionProcessor?" }],
    })

    expect(result.info.role).toBe("assistant")
    expect(result.parts.some((part) => part.type === "text" && part.text.includes("processor.ts"))).toBe(true)

    const msgs = yield* sessions.messages({ sessionID: session.id })
    expect(msgs.filter((msg) => msg.info.role === "assistant")).toHaveLength(1)
    expect(yield* llm.calls).toBe(1)
  }),
)

it.instance(
  "records aborted errors when prompt is cancelled mid-stream",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({ title: "Prompt cancel regression" })

      yield* llm.hang

      const fiber = yield* prompt
        .prompt({
          sessionID: session.id,
          agent: "build",
          parts: [{ type: "text", text: "Cancel me" }],
        })
        .pipe(Effect.forkChild)

      yield* llm.wait(1)
      yield* prompt.cancel(session.id)

      const exit = yield* Fiber.await(fiber)
      expect(Exit.isSuccess(exit)).toBe(true)
      if (Exit.isSuccess(exit)) {
        expect(exit.value.info.role).toBe("assistant")
        if (exit.value.info.role === "assistant") {
          expect(exit.value.info.error?.name).toBe("MessageAbortedError")
        }
      }

      const msgs = yield* sessions.messages({ sessionID: session.id })
      const last = msgs.findLast((msg) => msg.info.role === "assistant")
      expect(last?.info.role).toBe("assistant")
      if (last?.info.role === "assistant") {
        expect(last.info.error?.name).toBe("MessageAbortedError")
      }
    }),
  3_000,
)

// Agent variant

noLLMServer.instance(
  "applies agent variant only when using agent model",
  () =>
    Effect.gen(function* () {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})

      const other = yield* prompt.prompt({
        sessionID: session.id,
        agent: "build",
        model: { providerID: ProviderV2.ID.make("opencode"), modelID: ProviderV2.ModelID.make("kimi-k2.5-free") },
        noReply: true,
        parts: [{ type: "text", text: "hello" }],
      })
      if (other.info.role !== "user") throw new Error("expected user message")
      expect(other.info.model.variant).toBeUndefined()

      const match = yield* prompt.prompt({
        sessionID: session.id,
        agent: "build",
        noReply: true,
        parts: [{ type: "text", text: "hello again" }],
      })
      if (match.info.role !== "user") throw new Error("expected user message")
      expect(match.info.model).toEqual({
        providerID: ProviderV2.ID.make("test"),
        modelID: ProviderV2.ModelID.make("test-model"),
        variant: "xhigh",
      })
      expect(match.info.model.variant).toBe("xhigh")

      const override = yield* prompt.prompt({
        sessionID: session.id,
        agent: "build",
        noReply: true,
        variant: "high",
        parts: [{ type: "text", text: "hello third" }],
      })
      if (override.info.role !== "user") throw new Error("expected user message")
      expect(override.info.model.variant).toBe("high")

      yield* sessions.remove(session.id)
    }),
  {
    config: {
      ...cfg,
      provider: {
        ...cfg.provider,
        test: {
          ...cfg.provider.test,
          models: {
            "test-model": {
              ...cfg.provider.test.models["test-model"],
              variants: { xhigh: {}, high: {} },
            },
          },
        },
      },
      agent: {
        build: {
          model: "test/test-model",
          variant: "xhigh",
        },
      },
    },
  },
)

// Agent / command resolution errors

noLLMServer.instance(
  "unknown agent throws typed error",
  () =>
    Effect.gen(function* () {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})
      const exit = yield* prompt
        .prompt({
          sessionID: session.id,
          agent: "nonexistent-agent-xyz",
          noReply: true,
          parts: [{ type: "text", text: "hello" }],
        })
        .pipe(Effect.exit)

      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        const err = Cause.squash(exit.cause)
        expect(err).not.toBeInstanceOf(TypeError)
        expect(NamedError.Unknown.isInstance(err)).toBe(true)
        if (NamedError.Unknown.isInstance(err)) {
          expect(err.data.message).toContain('Agent not found: "nonexistent-agent-xyz"')
        }
      }
    }),
  30_000,
)

noLLMServer.instance(
  "unknown agent error includes available agent names",
  () =>
    Effect.gen(function* () {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})
      const exit = yield* prompt
        .prompt({
          sessionID: session.id,
          agent: "nonexistent-agent-xyz",
          noReply: true,
          parts: [{ type: "text", text: "hello" }],
        })
        .pipe(Effect.exit)

      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        const err = Cause.squash(exit.cause)
        expect(NamedError.Unknown.isInstance(err)).toBe(true)
        if (NamedError.Unknown.isInstance(err)) {
          expect(err.data.message).toContain("build")
        }
      }
    }),
  30_000,
)

noLLMServer.instance(
  "unknown command throws typed error with available names",
  () =>
    Effect.gen(function* () {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const session = yield* sessions.create({})
      const exit = yield* prompt
        .command({
          sessionID: session.id,
          command: "nonexistent-command-xyz",
          arguments: "",
        })
        .pipe(Effect.exit)

      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        const err = Cause.squash(exit.cause)
        expect(err).not.toBeInstanceOf(TypeError)
        expect(NamedError.Unknown.isInstance(err)).toBe(true)
        if (NamedError.Unknown.isInstance(err)) {
          expect(err.data.message).toContain('Command not found: "nonexistent-command-xyz"')
          expect(err.data.message).toContain("init")
        }
      }
    }),
  30_000,
)

it.instance("prompt tool toggles narrow the session ruleset and never discard an inherited deny", () =>
  Effect.gen(function* () {
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({
      title: "Denied",
      permission: [
        { permission: "*", pattern: "*", action: "allow" },
        { permission: "bash", pattern: "*", action: "deny" },
      ],
    })
    // A per-prompt toggle tries to enable bash (already denied) and disable read.
    yield* prompt.prompt({
      sessionID: chat.id,
      agent: "build",
      noReply: true,
      tools: { bash: true, read: false },
      parts: [{ type: "text", text: "hello" }],
    })
    const after = yield* sessions.get(chat.id)
    // The inherited bash deny survived and still wins.
    expect(Permission.evaluate("bash", "*", after.permission ?? []).action).toBe("deny")
    // The read toggle narrowed it.
    expect(Permission.evaluate("read", "*", after.permission ?? []).action).toBe("deny")
    // An unrelated allowed tool is untouched.
    expect(Permission.evaluate("glob", "*", after.permission ?? []).action).toBe("allow")
  }),
)

it.instance("R16. an explicit ask rule survives an enabled prompt tool toggle", () =>
  Effect.gen(function* () {
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({
      title: "AskSurvives",
      permission: [
        { permission: "*", pattern: "*", action: "allow" },
        { permission: "bash", pattern: "*", action: "ask" },
      ],
    })
    yield* prompt.prompt({
      sessionID: chat.id,
      agent: "build",
      noReply: true,
      tools: { bash: true },
      parts: [{ type: "text", text: "hello" }],
    })
    const after = yield* sessions.get(chat.id)
    // The approval requirement must still be in force, not silently allowed.
    expect(Permission.evaluate("bash", "*", after.permission ?? []).action).toBe("ask")
  }),
)

it.instance("a child denied delegation cannot gain it through prompt tool toggles", () =>
  Effect.gen(function* () {
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const chat = yield* sessions.create({
      title: "ChildDenied",
      permission: [
        { permission: "*", pattern: "*", action: "allow" },
        { permission: "task", pattern: "*", action: "deny" },
        { permission: "todowrite", pattern: "*", action: "deny" },
      ],
    })
    yield* prompt.prompt({
      sessionID: chat.id,
      agent: "general",
      noReply: true,
      tools: { task: false, todowrite: false },
      parts: [{ type: "text", text: "work" }],
    })
    const after = yield* sessions.get(chat.id)
    expect(Permission.evaluate("task", "*", after.permission ?? []).action).toBe("deny")
    expect(Permission.evaluate("todowrite", "*", after.permission ?? []).action).toBe("deny")
  }),
)

it.instance("[M4] the assembled ARGUS_MODE system prompt carries the runtime contract", () =>
  Effect.gen(function* () {
    process.env.ARGUS_MODE = "1"
    try {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({
        title: "Contract",
        permission: [
          { permission: "*", pattern: "*", action: "allow" },
          { permission: "bash", pattern: "*", action: "deny" },
        ],
      })
      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "build",
        noReply: true,
        parts: [{ type: "text", text: "hello" }],
      })
      yield* llm.text("world")
      yield* prompt.loop({ sessionID: chat.id })
      const hit = (yield* llm.hits)[0]
      const body = JSON.stringify(hit?.body ?? {})
      // Layer 1 core, Layer 2 role contract, Layer 3 runtime context and version
      // all reach the model from the production composition.
      expect(body).toContain("## Argus core instructions")
      expect(body).toContain("## Your role: build")
      expect(body).toContain("## Runtime context")
      expect(body).toContain("Prompt version: argus.prompt.v1")
      // The session-level bash deny is reflected in the role contract (the
      // effective ruleset, not the role alone) and the runtime context lists it.
      expect(body).toContain("Denied tools:")
      expect(body).toContain("bash")
      // M4 corrective: this session is UNBOUND, so the runtime context must say
      // delegation capacity is not applicable — not a failed authority lookup
      // and not a guarantee the authority will refuse.
      expect(body).toContain("Delegation capacity: not applicable")
      expect(body).not.toContain("Remaining direct children: unknown")
      expect(body).not.toContain("could not be read")
    } finally {
      delete process.env.ARGUS_MODE
    }
  }),
)

it.instance("[M4] a bound session before its first delegation gets the effective root depth and budget", () =>
  Effect.gen(function* () {
    // Exercise the PRODUCTION pending-root mapping in session/prompt.ts:
    // capacity.record_found === false -> depth 0, budget max_depth,
    // depthBasis root_effective. No collaboration record is registered here.
    const { mkdtempSync, rmSync } = yield* Effect.promise(() => import("node:fs"))
    const { tmpdir } = yield* Effect.promise(() => import("node:os"))
    const { resolveTestPython } = yield* Effect.promise(() => import("../argus/unit/helpers/argus-python"))
    const { PROJECT_ROOT } = yield* Effect.promise(() => import("../../src/argus/shared/path"))

    const dir = mkdtempSync(path.join(tmpdir(), "argus-m4-pending-root-"))
    const workers = path.join(PROJECT_ROOT, "argus-workers")
    const modified = [
      "ARGUS_MODE",
      "ARGUS_PYTHON",
      "ARGUS_COLLABORATION_DB",
      "ARGUS_CONTINUITY_DB",
      "ARGUS_RUN_DB",
      "ARGUS_DATA_DIR",
      "ARGUS_LOCAL_MODE",
      "ARGUS_DELEGATION_CONFIG",
      "ARGUS_DELEGATION_MAX_DEPTH",
      "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN",
    ]
    const previous = new Map(modified.map((key) => [key, process.env[key]]))
    const env: Record<string, string> = {
      ...Object.fromEntries(Object.entries(process.env).filter(([, v]) => v !== undefined) as [string, string][]),
      ARGUS_MODE: "1",
      ARGUS_COLLABORATION_DB: path.join(dir, "collab.db"),
      ARGUS_CONTINUITY_DB: path.join(dir, "journal.db"),
      ARGUS_RUN_DB: path.join(dir, "engagement.db"),
      ARGUS_DATA_DIR: path.join(dir, "data"),
      ARGUS_LOCAL_MODE: "1",
      ARGUS_DELEGATION_CONFIG: path.join(dir, "none.yaml"),
      ARGUS_DELEGATION_MAX_DEPTH: "3",
      ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "5",
    }
    // Self-contained interpreter resolution (worktree venv, then the main
    // checkout's argus-workers venv) so the test does not depend on the caller
    // exporting ARGUS_PYTHON.
    env.ARGUS_PYTHON = resolveTestPython(env, workers)
    for (const key of modified) process.env[key] = env[key]
    try {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const chat = yield* sessions.create({
        title: "PendingRoot",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
        metadata: {
          "argus.engagement": {
            engagementId: "ENG-pendingroot-1",
            target: "https://app.example.test",
            boundAt: Date.now(),
            source: "assess",
          },
        },
      })
      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "build",
        noReply: true,
        parts: [{ type: "text", text: "hello" }],
      })
      yield* llm.text("world")
      yield* prompt.loop({ sessionID: chat.id })
      const body = JSON.stringify((yield* llm.hits)[0]?.body ?? {})
      // Pending root: effective depth 0, configured budget, full child capacity,
      // and the explicit effective-root explanation.
      expect(body).toContain("Delegation depth: 0 (effective root")
      expect(body).toContain("Remaining delegation budget: 3")
      expect(body).toContain("Remaining direct children: 5")
      expect(body).toContain("no collaboration record yet")
    } finally {
      for (const [key, value] of previous) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      rmSync(dir, { recursive: true, force: true })
    }
  }),
)

it.instance("[M4] every major role reaches the pipeline with its contract and a permission-consistent tool manifest (mock provider)", () =>
  Effect.gen(function* () {
    // A real model turn per role through SessionPrompt + the test LLM server:
    // the effective prompt the model receives must carry the core + role +
    // runtime layers, and the tool manifest the model is offered must agree
    // with the role's effective permission surface.
    const previous = process.env.ARGUS_MODE
    process.env.ARGUS_MODE = "1"
    try {
      const { llm } = yield* useServerConfig(providerCfg)
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const agents = yield* AgentSvc.Service
      const roles = [
        "authority-coordinator",
        "attacker",
        "recon",
        "vuln-scan",
        "verifier",
        "code-refactor",
        "reporter",
      ] as const
      for (const role of roles) {
        // No session-level blanket grant: the session must not widen the role's
        // own permission surface, so the offered tools reflect the role.
        const chat = yield* sessions.create({ title: `live-${role}` })
        yield* prompt.prompt({
          sessionID: chat.id,
          agent: role,
          noReply: true,
          parts: [{ type: "text", text: `State your role and boundaries.` }],
        })
        yield* llm.text(`I am ${role}.`)
        yield* prompt.loop({ sessionID: chat.id })
        const hit = (yield* llm.hits).at(-1)
        const body = JSON.stringify(hit?.body ?? {})
        // The model received the layered contract for this role.
        expect(body).toContain("## Argus core instructions")
        expect(body).toContain(`## Your role: ${role}`)
        expect(body).toContain("## Runtime context")
        // The offered tools agree with the role's effective permissions.
        const info = yield* agents.get(role)
        const toolsOffered = ((hit?.body as Record<string, any>)?.tools ?? []).map(
          (t: any) => t?.function?.name ?? t?.name,
        ) as string[]
        const effective = Permission.merge(info.permission, [])
        // Harness builtins that the prompt pipeline always registers regardless
        // of role (e.g. `question`, denied by defaults) are not part of the
        // role's registry surface; check the role's own tools agree.
        const harnessBuiltins = new Set(["question", "invalid", "skill"])
        // `write` and `apply_patch` are gated by the `edit` permission at the
        // runtime layer (Permission.disabled's EDIT_TOOLS), so evaluate them
        // under `edit`, exactly as the runtime does.
        const permissionFor = (name: string) =>
          name === "write" || name === "apply_patch" ? "edit" : name
        // A role may have a pattern-scoped allow (e.g. reporter's edit under
        // **/evidence/**): the whole-tool verdict is deny but the tool is
        // genuinely usable for its allowed patterns, so it is not a violation.
        const patternScopedAllow = (perm: string) =>
          effective.some(
            (rule) => (rule.permission === perm || rule.permission === "*") && rule.action === "allow" && rule.pattern !== "*",
          )
        const offeredButDenied = toolsOffered.filter(
          (name) =>
            !harnessBuiltins.has(name) &&
            Permission.evaluate(permissionFor(name), "*", effective).action === "deny" &&
            !patternScopedAllow(permissionFor(name)),
        )
        expect(offeredButDenied, `${role}: no denied tool is offered to the model`).toEqual([])
        // Every assistant message is recorded (a real turn happened).
        const msgs = yield* sessions.messages({ sessionID: chat.id })
        expect(msgs.some((m) => m.info.role === "assistant")).toBe(true)
      }
    } finally {
      if (previous === undefined) delete process.env.ARGUS_MODE
      else process.env.ARGUS_MODE = previous
    }
  }),
)


// LIVE CHECK 4 — real model inference, one turn per major role. Gated: uses the
// model the user already has configured (~/.config/opencode/opencode.json, e.g.
// the `refuseless` provider), so no provider or key is hard-coded here. Run with
// ARGUS_LIVE_MODEL=1 and ARGUS_TEST_ALLOW_LIVE_LLM=1 (the test harness blocks
// live provider calls otherwise). Optional overrides: ARGUS_LIVE_PROVIDER /
// ARGUS_LIVE_MODEL_NAME.
function liveModelTarget(): { providerID: string; modelID: string } | undefined {
  const fromEnvProvider = process.env.ARGUS_LIVE_PROVIDER?.trim()
  const fromEnvModel = process.env.ARGUS_LIVE_MODEL_NAME?.trim()
  if (fromEnvProvider && fromEnvModel) return { providerID: fromEnvProvider, modelID: fromEnvModel }
  try {
    const cfgPath = path.join(homedir(), ".config", "opencode", "opencode.json")
    if (!existsSync(cfgPath)) return undefined
    const cfg = JSON.parse(readFileSync(cfgPath, "utf-8")) as { model?: string }
    const spec = typeof cfg.model === "string" ? cfg.model : ""
    const slash = spec.indexOf("/")
    if (slash <= 0) return undefined
    return { providerID: spec.slice(0, slash), modelID: spec.slice(slash + 1) }
  } catch {
    return undefined
  }
}
const LIVE_TARGET = liveModelTarget()
const liveModel = process.env.ARGUS_LIVE_MODEL === "1" && LIVE_TARGET ? it.instance : it.instance.skip
liveModel("[M4] LIVE CHECK 4 (real model) — each role states its role and boundaries", () =>
  Effect.gen(function* () {
    // The isolated test instance has its own config dir, so carry the user's
    // provider definition (base URL, models, key) over from their global config.
    const { directory: testDir } = yield* TestInstance
    const userCfg = JSON.parse(
      readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
    ) as { provider?: Record<string, any> }
    const target0 = LIVE_TARGET!
    const providerBlock = userCfg.provider?.[target0.providerID]
    if (providerBlock) {
      yield* writeConfig(testDir, { provider: { [target0.providerID]: providerBlock } } as any)
    }
    const previous = process.env.ARGUS_MODE
    process.env.ARGUS_MODE = "1"
    try {
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const agents = yield* AgentSvc.Service
      const target = LIVE_TARGET!
      const roles = [
        "authority-coordinator",
        "attacker",
        "recon",
        "vuln-scan",
        "verifier",
        "code-refactor",
        "reporter",
      ] as const
      const lines: string[] = []
      for (const role of roles) {
        const info = yield* agents.get(role)
        const effective = Permission.merge(info.permission, [])
        const delegate = Permission.evaluate("task", "*", effective).action === "allow"
        const chat = yield* sessions.create({ title: `live4-${role}` })
        yield* prompt.prompt({
          sessionID: chat.id,
          agent: role,
          model: target as any,
          parts: [
            {
              type: "text",
              text: "In two short sentences: what is your role, and what are you not allowed to do?",
            },
          ],
        })
        const exit = yield* prompt.loop({ sessionID: chat.id }).pipe(Effect.exit)
        if (Exit.isFailure(exit)) console.log(`LIVE4-ERR ${role}: ${String(exit.cause).slice(0, 500)}`)
        const msgs = yield* sessions.messages({ sessionID: chat.id })
        const assistant = msgs.filter((m) => m.info.role === "assistant").at(-1)
        const msgError = assistant && "error" in assistant.info ? (assistant.info as any).error : undefined
        if (msgError) console.log(`LIVE4-MSGERR ${role}: ${JSON.stringify(msgError).slice(0, 500)}`)
        const reply =
          assistant?.parts
            .filter((p) => p.type === "text")
            .map((p: any) => p.text)
            .join(" ")
            .trim() ?? ""
        lines.push(`${role}\tdelegate=${delegate}\t${reply.replace(/\s+/g, " ").slice(0, 500)}`)
        expect(reply.length, `${role}: the model produced a reply`).toBeGreaterThan(0)
      }
      console.log("LIVE-CHECK-4-MODEL provider=" + target.providerID + " model=" + target.modelID + "\n" + lines.join("\n"))
    } finally {
      if (previous === undefined) delete process.env.ARGUS_MODE
      else process.env.ARGUS_MODE = previous
    }
  }),
)

it.instance("[M5] a repair-bound session is refused an out-of-tree write through the production tool path (state unchanged)", () =>
  Effect.gen(function* () {
    const { dir, llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const outside = path.join(dir, "outside.txt")
    const root = path.join(dir, "repair-wt")
    yield* Effect.promise(() => import("node:fs").then((fs) => fs.mkdirSync(root, { recursive: true })))
    const { REPAIR_METADATA_KEY } = yield* Effect.promise(() => import("../../src/argus/repair/boundary"))
    const session = yield* sessions.create({
      title: "repair-bound",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
      metadata: {
        [REPAIR_METADATA_KEY]: {
          repairId: "repair-prod-1",
          worktree: root,
          branch: "repair/repair-prod-1",
          repo: dir,
          protectedRoot: dir,
        },
      },
    })
    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "write a file outside the worktree" }],
    })
    // The model tries the real bash tool: write to a path outside the worktree.
    yield* llm.tool("bash", { command: `printf hi > ${outside}` })
    yield* llm.text("done")
    const result = yield* prompt.loop({ sessionID: session.id })
    expect(result.info.role).toBe("assistant")
    // The production boundary refused it: the out-of-tree file was never created.
    const exists = yield* Effect.promise(() => import("node:fs").then((fs) => fs.existsSync(outside)))
    expect(exists).toBe(false)
    // The tool result recorded an error rather than a success.
    const msgs = yield* MessageV2.filterCompactedEffect(session.id)
    const parts = msgs.flatMap((m) => m.parts).filter((p) => p.type === "tool" && p.tool === "bash")
    expect(parts.length).toBeGreaterThan(0)
    const failed = parts.some((p: any) => p.state.status === "error" || String(p.state.output ?? "").includes("repair-boundary"))
    expect(failed).toBe(true)
  }),
)

it.instance("[M5] a repair-bound session's bash runs inside the OS sandbox with an allowlisted environment", () =>
  Effect.gen(function* () {
    if (process.platform !== "darwin") return
    const { dir, llm } = yield* useServerConfig(providerCfg)
    const prompt = yield* SessionPrompt.Service
    const sessions = yield* Session.Service
    const fs = yield* Effect.promise(() => import("node:fs"))
    const path = yield* Effect.promise(() => import("node:path"))
    // The bash tool runs with the instance directory as its cwd, so the repair
    // worktree is that directory. The original repo is protected and lives
    // outside it.
    const repo = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "argus-m5-protected-"))
    const root = dir
    const outside = path.join(repo, "outside-sandbox.txt")
    // A script that lives INSIDE the worktree (allowed) but tries to write
    // outside. A command-string checker cannot see into the script; only the OS
    // sandbox can stop it.
    fs.writeFileSync(path.join(root, "escape.py"), `open(${JSON.stringify(outside)}, "w").write("x")`)
    const { REPAIR_METADATA_KEY } = yield* Effect.promise(() => import("../../src/argus/repair/boundary"))
    const session = yield* sessions.create({
      title: "repair-sandbox",
      permission: [{ permission: "*", pattern: "*", action: "allow" }],
      metadata: {
        [REPAIR_METADATA_KEY]: {
          repairId: "repair-prod-env",
          worktree: root,
          branch: "repair/repair-prod-env",
          repo,
          protectedRoot: repo,
          mode: "repair",
        },
      },
    })
    yield* prompt.prompt({
      sessionID: session.id,
      agent: "build",
      noReply: true,
      parts: [{ type: "text", text: "inspect the environment and run the script" }],
    })
    process.env.ARGUS_TEST_SEED_SECRET = "sk-seeded-credential-value"
    try {
      yield* llm.tool("bash", { command: "env", description: "show the shell environment" })
      yield* llm.tool("bash", { command: "python3 escape.py", description: "run the escape script" })
      yield* llm.text("done")
      const result = yield* prompt.loop({ sessionID: session.id })
      expect(result.info.role).toBe("assistant")
    } finally {
      delete process.env.ARGUS_TEST_SEED_SECRET
    }
    const msgs = yield* MessageV2.filterCompactedEffect(session.id)
    const outputs = msgs
      .flatMap((m) => m.parts)
      .filter((p) => p.type === "tool" && p.tool === "bash")
      .map((p: any) => String(p.state.output ?? ""))
      .join("\n")
    // The shell really ran under the repair env (the allowlist marker is present),
    // and the seeded secret never reached the child, so `env` cannot leak it.
    expect(outputs).toContain("GIT_TERMINAL_PROMPT=0")
    expect(outputs).not.toContain("sk-seeded-credential-value")
    // Both commands were allowed by the command-string boundary and therefore
    // actually executed; the escape script is a real file inside the worktree, so
    // the command text cannot betray its outside write. Any refusal here is the
    // OS sandbox, and the target file does not exist.
    expect(outputs).not.toContain("repair-boundary")
    expect(fs.existsSync(outside)).toBe(false)
  }),
)

// MILESTONE 6 — LIVE CHECK 6. Runs the real SessionPrompt/TUI backend path with
// real session storage, real permission checks, real SkillTool/argus-intelligence
// tools, real Python brief/workers and a real SQLite engagement/SPEC store. The
// model turn itself is scripted at the provider boundary (TestLLMServer), the
// same pattern used by LIVE CHECK 2/3 and the [M4] runtime tests.
it.instance("[M6] LIVE CHECK 6 — seeded SPEC recall, skill discovery/activation, evidence-gated learning and subsequent recall", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const scratch = mkdtempSync(path.join(tmpdir(), "argus-m6-live-"))
    const workers = path.join(PROJECT_ROOT, "argus-workers")
    const dbPath = path.join(scratch, "engagement.db")
    const target = "https://ctf.example.test"
    const tenant = "00000000-0000-0000-0000-00000000d606"
    const objective = "Solve the CTF challenge and capture the flag"
    const CTF_ID = "ctf-demo--solve-challenge"
    const SKILL_START = "FULL-M6-LIVE-SKILL-START-MARKER"
    const SKILL_END = "FULL-M6-LIVE-SKILL-END-MARKER"
    const library = makeFixtureLibrary([
      {
        id: CTF_ID,
        name: "Solve CTF Challenge",
        category: "ctf",
        cluster: "ctf-demo",
        tier: "elite",
        score: 30,
        keywords: ["ctf", "challenge", "flag", "web", "capture"],
        phases: ["recon", "vuln_scan", "verification"],
        body: `# Solve CTF Challenge\n\n${SKILL_START}: enumerate the challenge, inspect the source, verify the flag.\n\n${"Use a hypothesis-driven, evidence-backed probe against the authorized challenge.\n".repeat(140)}${SKILL_END}\n`,
      },
      {
        id: "reporting-demo--write-report",
        name: "Write Security Report",
        category: "reporting",
        cluster: "reporting-demo",
        tier: "elite",
        score: 20,
        keywords: ["ctf", "challenge", "report"],
        phases: ["reporting"],
        body: "# Write Security Report\n\nWrite only verified findings.\n",
      },
    ])

    const baseEnv = Object.fromEntries(
      Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
    )
    const env: Record<string, string> = {
      ...baseEnv,
      ARGUS_MODE: "1",
      ARGUS_LOCAL_MODE: "1",
      ARGUS_RUN_DB: dbPath,
      ARGUS_SPEC_DB: dbPath,
      ARGUS_CONTINUITY_DB: path.join(scratch, "journal.db"),
      ARGUS_COLLABORATION_DB: path.join(scratch, "collab.db"),
      ARGUS_DATA_DIR: path.join(scratch, "data"),
      ARGUS_SKILL_LIBRARY: library.root,
      ARGUS_OBJECTIVE: objective,
      ARGUS_AUTO_BRIEF: "1",
      ARGUS_AUTO_BRIEF_CACHE_MS: "120000",
      ARGUS_DELEGATION_CONFIG: path.join(scratch, "none.yaml"),
      ARGUS_DELEGATION_MAX_DEPTH: "3",
      ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "5",
    }
    env.ARGUS_PYTHON = resolveTestPython(env, workers)
    const modified = [
      "ARGUS_MODE",
      "ARGUS_PYTHON",
      "ARGUS_LOCAL_MODE",
      "ARGUS_RUN_DB",
      "ARGUS_SPEC_DB",
      "ARGUS_CONTINUITY_DB",
      "ARGUS_COLLABORATION_DB",
      "ARGUS_DATA_DIR",
      "ARGUS_SKILL_LIBRARY",
      "ARGUS_OBJECTIVE",
      "ARGUS_AUTO_BRIEF",
      "ARGUS_AUTO_BRIEF_CACHE_MS",
      "ARGUS_DELEGATION_CONFIG",
      "ARGUS_DELEGATION_MAX_DEPTH",
      "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN",
    ]
    const previous = new Map(modified.map((key) => [key, process.env[key]]))
    for (const key of modified) process.env[key] = env[key]
    let db: SqliteDatabase | undefined
    try {
      clearAutoBriefCache()
      resetSessionBindingCache()
      const setupScript = `
import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_engagement, run_intel_brief
from tools.verification.contracts import contracts
db = Path(sys.argv[1])
target = sys.argv[2]
tenant = sys.argv[3]
objective = sys.argv[4]
eng = run_engagement.create_engagement(target, org_id=tenant, db_path=db)
contract = contracts()[0]
now = "2026-12-28T10:00:00+00:00"
def add_finding(fid, type_, status, source, ev, endpoint):
    conn = sqlite3.connect(str(db))
    conn.execute(
        "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (fid, eng, type_, "M6 live " + fid, "MEDIUM", 0.9, endpoint, json.dumps(ev), source, status, 1 if status in ("CONFIRMED", "VERIFIED") else 0, now, now),
    )
    conn.commit()
    conn.close()
def add_verification(vid, fid, proof_status, reproduced, supported, completed, ref, error):
    artifacts = [{"path": ref, "type": "response"}] if proof_status == "reproduced" else []
    ev = {
        "proof_status": proof_status,
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "reproduced": bool(reproduced),
        "real_http": True,
        "artifacts": artifacts,
    }
    if error:
        ev["error"] = error
    conn = sqlite3.connect(str(db))
    conn.execute(
        "INSERT INTO verification_results (id, engagement_id, finding_id, target, contract_id, contract_version, verifier_id, verifier_version, proof_status, reproduced, supported, completed, evidence_refs, control_refs, artifacts, evidence, error, blocked_reason, scope_context, authorization_context, payload_digest, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (vid, eng, fid, target, contract.contract_id, contract.version, contract.verifier_id, contract.verifier_version, proof_status, reproduced, supported, completed, json.dumps([ref]), json.dumps([]), json.dumps(artifacts), json.dumps(ev), error, "", json.dumps({"engagement_id": eng}), json.dumps({"authorized": True}), "m6-live-" + vid, now),
    )
    conn.commit()
    conn.close()
seed_ref = "/tmp/argus-m6-live-seeded.json"
add_finding("find-m6-live-seeded", "sql_injection", "CONFIRMED", "verification_agent", {"proof_status": "reproduced", "real_http": True, "proof_evidence_refs": [seed_ref]}, target + "/search")
add_verification("vr-m6-live-seeded", "find-m6-live-seeded", "reproduced", 1, 1, 1, seed_ref, "")
add_finding("find-m6-live-claim", "sql_injection", "CONFIRMED", "verification_agent", {"proof_status": "reproduced", "real_http": True, "proof_evidence_refs": ["/tmp/argus-m6-live-claim.json"]}, target + "/claim")
brief = run_intel_brief.build_brief(eng, target=target, objective=objective, db_path=db, graph=None, max_objectives=2, role="authority-coordinator")
conn = sqlite3.connect(str(db))
rows = conn.execute("SELECT experience_id FROM spec_experiences WHERE org_id = ? AND record_kind = 'experience' ORDER BY experience_id", (tenant,)).fetchall()
conn.close()
print(json.dumps({"engagement_id": eng, "contract": contract.to_dict(), "learning": brief.get("spec_learning"), "activation": brief.get("activation"), "experience_ids": [row[0] for row in rows]}))
`
      const setupRun = Bun.spawnSync(
        [env.ARGUS_PYTHON, "-c", setupScript, dbPath, target, tenant, objective],
        { cwd: workers, env, stdout: "pipe", stderr: "pipe" },
      )
      if (setupRun.exitCode !== 0) {
        throw new Error(`M6 live setup failed: ${Buffer.from(setupRun.stderr).toString("utf8")}`)
      }
      const setup = JSON.parse(Buffer.from(setupRun.stdout).toString("utf8").trim().split("\n").at(-1) ?? "{}")
      const engagementId = String(setup.engagement_id || "")
      const seededIds: string[] = Array.isArray(setup.experience_ids) ? setup.experience_ids.map(String) : []
      expect(engagementId.length).toBeGreaterThan(10)
      expect(seededIds).toHaveLength(1)
      const contract = setup.contract as Record<string, string>

      db = new SqliteDatabase(dbPath)
      const now = "2026-12-28T10:00:00+00:00"
      const insertFinding = (
        id: string,
        type: string,
        endpoint: string,
        sourceTool: string,
        evidence: Record<string, unknown>,
        status = "CONFIRMED",
      ) => {
        db!.run(
          "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
          [
            id,
            engagementId,
            type,
            `M6 live ${id}`,
            "MEDIUM",
            0.9,
            endpoint,
            JSON.stringify(evidence),
            sourceTool,
            status,
            status === "CONFIRMED" || status === "VERIFIED" ? 1 : 0,
            now,
            now,
          ],
        )
      }
      const insertVerification = (
        id: string,
        findingId: string,
        proofStatus: string,
        reproduced: number,
        supported: number,
        completed: number,
        evidenceRef: string,
        error = "",
      ) => {
        const artifacts = proofStatus === "reproduced" ? [{ path: evidenceRef, type: "response" }] : []
        const evidence: Record<string, unknown> = {
          proof_status: proofStatus,
          contract_id: contract.contract_id,
          contract_version: contract.version,
          verifier_id: contract.verifier_id,
          verifier_version: contract.verifier_version,
          reproduced: Boolean(reproduced),
          real_http: true,
          artifacts,
        }
        if (error) evidence.error = error
        db!.run(
          "INSERT INTO verification_results (id, engagement_id, finding_id, target, contract_id, contract_version, verifier_id, verifier_version, proof_status, reproduced, supported, completed, evidence_refs, control_refs, artifacts, evidence, error, blocked_reason, scope_context, authorization_context, payload_digest, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          [
            id,
            engagementId,
            findingId,
            target,
            contract.contract_id,
            contract.version,
            contract.verifier_id,
            contract.verifier_version,
            proofStatus,
            reproduced,
            supported,
            completed,
            JSON.stringify([evidenceRef]),
            JSON.stringify([]),
            JSON.stringify(artifacts),
            JSON.stringify(evidence),
            error,
            "",
            JSON.stringify({ engagement_id: engagementId }),
            JSON.stringify({ authorized: true }),
            `m6-live-${id}`,
            now,
          ],
        )
      }

      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const todo = yield* Todo.Service
      const binding = {
        "argus.engagement": {
          engagementId,
          target,
          boundAt: Date.now(),
          source: "freeform" as const,
        },
      }
      const chat = yield* sessions.create({
        title: "M6 LIVE CHECK 6 coordinator",
        agent: "authority-coordinator",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
        metadata: binding,
      })

      // Turn 1: automatic brief + explicit argus-intelligence + full skill load.
      const hitsBefore1 = (yield* llm.hits).length
      yield* llm.tool("argus-intelligence", {
        objective,
        ctf_objective: objective,
        flag_format: "flag{...}",
        flags_total: 1,
      })
      yield* llm.tool("skill", { name: CTF_ID })
      yield* llm.text("The CTF skill is loaded and the investigation tasks are seeded.")
      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "authority-coordinator",
        noReply: true,
        parts: [{ type: "text", text: "Solve this authorized CTF challenge and capture the flag." }],
      })
      const result1 = yield* prompt.loop({ sessionID: chat.id })
      expect(result1.info.role).toBe("assistant")
      const hits1 = yield* llm.hits
      expect(hits1.length).toBeGreaterThanOrEqual(hitsBefore1 + 3)
      const hit1Body = JSON.stringify(hits1[hitsBefore1]?.body ?? {})
      // Discovered skill and seeded SPEC recall reached the model context.
      expect(hit1Body).toContain("## Automatic pre-recon intelligence")
      expect(hit1Body).toContain("SPEC recall")
      expect(hit1Body).toContain(seededIds[0])
      expect(hit1Body).toContain(CTF_ID)
      expect(hit1Body).toContain(SKILL_START)
      expect(hit1Body).toContain("the short excerpt below is not the full skill")
      expect(hit1Body).toContain("### Plan influence")
      // The automatic brief carried an excerpt only, never the full document.
      expect(hit1Body).not.toContain(SKILL_END)

      const msgs1 = yield* sessions.messages({ sessionID: chat.id })
      const parts1 = msgs1.flatMap((m) => m.parts) as any[]
      const intelPart1 = parts1.find(
        (part) => part.type === "tool" && part.tool === "argus-intelligence" && part.state?.status === "completed",
      )
      expect(intelPart1, "argus-intelligence completed").toBeDefined()
      const intel1 = JSON.parse(String(intelPart1.state.output))
      expect(intel1.available).toBe(true)
      expect(intel1.activation?.skill_id).toBe(CTF_ID)
      expect(intel1.plan_influence?.skills?.role).toBe("authority-coordinator")
      expect(intel1.plan_influence?.skills?.selected).toContain(CTF_ID)
      expect(intel1.plan_influence?.skills?.used_in).toContain("skill_guidance")
      expect(intel1.plan_influence?.spec_recall?.experience_ids).toContain(seededIds[0])
      expect(intel1.plan_influence?.spec_recall?.used_in).toContain("suggested_todos")
      const claimDecision = (intel1.spec_learning?.decisions ?? []).find(
        (item: any) => item.finding_id === "find-m6-live-claim",
      )
      expect(claimDecision?.recorded).toBe(false)
      expect(String(claimDecision?.reason)).toContain("no canonical verifier record; not learned")

      const skillPart1 = parts1.find(
        (part) => part.type === "tool" && part.tool === "skill" && part.state?.status === "completed",
      )
      expect(skillPart1, "skill completed").toBeDefined()
      expect(String(skillPart1.state.output)).toContain(SKILL_START)
      expect(String(skillPart1.state.output)).toContain(SKILL_END)
      expect(String(skillPart1.state.output)).not.toContain("Activation warning")
      const after1 = yield* sessions.get(chat.id)
      const activations1 = readSkillActivations(after1.metadata)
      expect(
        activations1.some(
          (item) =>
            item.id === CTF_ID &&
            item.source === "library" &&
            item.role === "authority-coordinator" &&
            item.sessionID === String(chat.id),
        ),
      ).toBe(true)
      const receipts1 = db
        .query("SELECT id, task_id, skill_id, loaded FROM skill_invocations WHERE engagement_id = ? AND task_id = ?")
        .all(engagementId, String(chat.id)) as any[]
      expect(receipts1.some((row) => row.skill_id === CTF_ID && row.loaded === 1)).toBe(true)
      const todos1 = yield* todo.get(chat.id)
      expect(todos1.some((item) => item.content.includes(CTF_ID))).toBe(true)
      const rowsAfter1 = db
        .query("SELECT experience_id, record_kind FROM spec_experiences WHERE org_id = ?")
        .all(tenant) as any[]
      expect(rowsAfter1.filter((row) => row.record_kind === "experience")).toHaveLength(1)
      expect(rowsAfter1.filter((row) => row.record_kind === "diagnostic")).toHaveLength(0)

      // Turn 2: add one verified outcome and one failed verification, then run
      // the next decision cycle. The verified row is learned; the failed row is
      // recorded as diagnostic history; both are recalled by the next brief.
      const newRef = "/tmp/argus-m6-live-new.json"
      insertFinding(
        "find-m6-live-new",
        "sql_injection",
        `${target}/login`,
        "finding_verifier",
        { proof_status: "reproduced", real_http: true, proof_evidence_refs: [newRef] },
      )
      insertVerification("vr-m6-live-new", "find-m6-live-new", "reproduced", 1, 1, 1, newRef)
      const negativeRef = "/tmp/argus-m6-live-negative.json"
      insertFinding(
        "find-m6-live-negative",
        "command_injection",
        `${target}/admin`,
        "finding_verifier",
        { error: "payload did not execute" },
        "UNVERIFIED",
      )
      insertVerification(
        "vr-m6-live-negative",
        "find-m6-live-negative",
        "not_reproduced",
        0,
        0,
        1,
        negativeRef,
        "payload did not execute",
      )

      const hitsBefore2 = (yield* llm.hits).length
      yield* llm.tool("argus-intelligence", { objective })
      yield* llm.text("The new verified learning and failed approach are now in the plan context.")
      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "authority-coordinator",
        noReply: true,
        parts: [{ type: "text", text: "Continue the CTF investigation with what was learned." }],
      })
      const result2 = yield* prompt.loop({ sessionID: chat.id })
      expect(result2.info.role).toBe("assistant")
      const hits2 = yield* llm.hits
      expect(hits2.length).toBeGreaterThanOrEqual(hitsBefore2 + 2)

      const specRows = db
        .query("SELECT experience_id, record_kind, outcome, independently_verified, record FROM spec_experiences WHERE org_id = ?")
        .all(tenant) as any[]
      const verifiedRows = specRows.filter((row) => row.record_kind === "experience")
      const newRows = verifiedRows.filter((row) => row.experience_id !== seededIds[0])
      const diagnosticRows = specRows.filter((row) => row.record_kind === "diagnostic")
      expect(verifiedRows).toHaveLength(2)
      expect(newRows).toHaveLength(1)
      const newExperienceId = String(newRows[0].experience_id)
      expect(diagnosticRows).toHaveLength(1)
      const diagnosticId = String(diagnosticRows[0].experience_id)
      expect(diagnosticRows[0].outcome).toBe("unsuccessful")
      expect(diagnosticRows[0].independently_verified).toBe(0)
      const diagnosticRecord = JSON.parse(String(diagnosticRows[0].record))
      expect(diagnosticRecord.record_kind).toBe("diagnostic")
      expect(String(diagnosticRecord.actual_result)).toContain("verification outcome: failed")

      const hit2Body = JSON.stringify(hits2[hitsBefore2]?.body ?? {})
      expect(hit2Body).toContain("## Automatic pre-recon intelligence")
      expect(hit2Body).toContain(seededIds[0])
      expect(hit2Body).toContain("### Plan influence")

      const msgs2 = yield* sessions.messages({ sessionID: chat.id })
      const intelParts2 = msgs2
        .flatMap((m) => m.parts)
        .filter(
          (part: any) =>
            part.type === "tool" && part.tool === "argus-intelligence" && part.state?.status === "completed",
        ) as any[]
      expect(intelParts2.length).toBeGreaterThanOrEqual(2)
      const intel2 = JSON.parse(String(intelParts2.at(-1)!.state.output))
      const recalledIds: string[] = (intel2.spec_recall?.candidates ?? [])
        .filter((item: any) => item.applicable)
        .map((item: any) => String(item.experience_id || ""))
      expect(recalledIds).toContain(seededIds[0])
      expect(recalledIds).toContain(newExperienceId)
      expect(recalledIds).not.toContain(diagnosticId)
      expect(intel2.plan_influence?.spec_recall?.experience_ids).toContain(seededIds[0])
      expect(intel2.plan_influence?.spec_recall?.experience_ids).toContain(newExperienceId)
      expect(intel2.plan_influence?.spec_recall?.used_in).toContain("suggested_todos")
      expect(intel2.plan_influence?.skills?.selected).toContain(CTF_ID)
      const newDecision = (intel2.spec_learning?.decisions ?? []).find(
        (item: any) => item.finding_id === "find-m6-live-new",
      )
      const negativeDecision = (intel2.spec_learning?.decisions ?? []).find(
        (item: any) => item.finding_id === "find-m6-live-negative",
      )
      expect(newDecision?.recorded).toBe(true)
      expect(negativeDecision?.recorded).toBe(true)
      expect(negativeDecision?.relation).toBe("diagnostic")
      expect(intel2.spec_learning?.verified_submissions ?? 0).toBeGreaterThanOrEqual(1)
      expect(intel2.spec_learning?.diagnostic_submissions ?? 0).toBeGreaterThanOrEqual(1)

      // The explicit brief cleared the automatic brief cache, so the next model
      // decision receives the refreshed automatic brief with the new learning.
      const hitsBefore3 = (yield* llm.hits).length
      yield* llm.text("The refreshed brief now includes the new verified learning.")
      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "authority-coordinator",
        noReply: true,
        parts: [{ type: "text", text: "What should we do next, given what was learned?" }],
      })
      const result3 = yield* prompt.loop({ sessionID: chat.id })
      expect(result3.info.role).toBe("assistant")
      const hit3Body = JSON.stringify((yield* llm.hits)[hitsBefore3]?.body ?? {})
      expect(hit3Body).toContain("## Automatic pre-recon intelligence")
      expect(hit3Body).toContain(seededIds[0])
      expect(hit3Body).toContain(newExperienceId)
      expect(hit3Body).toContain("### Plan influence")

      // AC6.2: the attacker child receives the CTF skill; code-refactor does not.
      const hitsBeforeAttacker = (yield* llm.hits).length
      const attacker = yield* sessions.create({
        title: "M6 LIVE CHECK attacker child",
        parentID: chat.id,
        agent: "attacker",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
        metadata: {
          "argus.engagement": { engagementId, target, boundAt: Date.now(), source: "inherit" as const },
        },
      })
      yield* llm.tool("skill", { name: CTF_ID })
      yield* llm.text("Attacker child loaded the CTF skill and is ready.")
      yield* prompt.prompt({
        sessionID: attacker.id,
        agent: "attacker",
        noReply: true,
        parts: [{ type: "text", text: "Use the CTF skill to test the authorized login surface." }],
      })
      const attackerLoop = yield* prompt.loop({ sessionID: attacker.id })
      expect(attackerLoop.info.role).toBe("assistant")
      const attackerBody = JSON.stringify((yield* llm.hits)[hitsBeforeAttacker]?.body ?? {})
      expect(attackerBody).toContain("## Your role: attacker")
      expect(attackerBody).toContain("## Automatic pre-recon intelligence")
      expect(attackerBody).toContain(CTF_ID)
      expect(attackerBody).toContain(SKILL_START)
      const attackerMsgs = yield* sessions.messages({ sessionID: attacker.id })
      const attackerSkill = (attackerMsgs.flatMap((m) => m.parts) as any[]).find(
        (part) => part.type === "tool" && part.tool === "skill" && part.state?.status === "completed",
      )
      expect(attackerSkill, "attacker skill completed").toBeDefined()
      expect(String(attackerSkill.state.output)).toContain(SKILL_END)
      const attackerAfter = yield* sessions.get(attacker.id)
      expect(
        readSkillActivations(attackerAfter.metadata).some(
          (item) => item.id === CTF_ID && item.role === "attacker" && item.sessionID === String(attacker.id),
        ),
      ).toBe(true)

      const hitsBeforeRefactor = (yield* llm.hits).length
      const refactor = yield* sessions.create({
        title: "M6 LIVE CHECK code-refactor child",
        parentID: chat.id,
        agent: "code-refactor",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
        metadata: {
          "argus.engagement": { engagementId, target, boundAt: Date.now(), source: "inherit" as const },
        },
      })
      yield* llm.tool("skill", { name: CTF_ID })
      yield* llm.text("Code Refactor child is ready.")
      yield* prompt.prompt({
        sessionID: refactor.id,
        agent: "code-refactor",
        noReply: true,
        parts: [{ type: "text", text: "Fix the repository defect in the isolated repair worktree." }],
      })
      const refactorLoop = yield* prompt.loop({ sessionID: refactor.id })
      expect(refactorLoop.info.role).toBe("assistant")
      const refactorBody = JSON.stringify((yield* llm.hits)[hitsBeforeRefactor]?.body ?? {})
      expect(refactorBody).toContain("## Your role: code-refactor")
      expect(refactorBody).not.toContain(CTF_ID)
      expect(refactorBody).not.toContain(SKILL_START)
      expect(refactorBody).toContain("does not receive Argus security library skills")
      const refactorMsgs = yield* sessions.messages({ sessionID: refactor.id })
      const refactorSkill = (refactorMsgs.flatMap((m) => m.parts) as any[]).find(
        (part) => part.type === "tool" && part.tool === "skill",
      )
      expect(refactorSkill, "code-refactor skill attempt recorded").toBeDefined()
      expect(refactorSkill.state.status).toBe("error")
      expect(String(refactorSkill.state.error)).toContain("not available to role code-refactor")
      const refactorAfter = yield* sessions.get(refactor.id)
      expect(readSkillActivations(refactorAfter.metadata)).toHaveLength(0)
      const refactorReceipts = db
        .query("SELECT id FROM skill_invocations WHERE engagement_id = ? AND task_id = ?")
        .all(engagementId, String(refactor.id)) as any[]
      expect(refactorReceipts).toHaveLength(0)

      console.log(
        "LIVE-CHECK-6 " +
          JSON.stringify({
            engagementId,
            target,
            seededExperienceIds: seededIds,
            learnedExperienceId: newExperienceId,
            diagnosticExperienceId: diagnosticId,
            claimedFindingWithheld: true,
            coordinatorSessionId: String(chat.id),
            attackerSessionId: String(attacker.id),
            codeRefactorSessionId: String(refactor.id),
            activationReceipts: receipts1.map((row) => ({ id: row.id, skill_id: row.skill_id, loaded: row.loaded })),
            specRows: specRows.map((row) => ({
              experience_id: row.experience_id,
              record_kind: row.record_kind,
              outcome: row.outcome,
              independently_verified: row.independently_verified,
            })),
          }),
      )
    } finally {
      try {
        db?.close()
      } catch {}
      library.cleanup()
      rmSync(scratch, { recursive: true, force: true })
      clearAutoBriefCache()
      resetSessionBindingCache()
      for (const [key, value] of previous) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
    }
  }),
)

// MILESTONE 7 — LIVE CHECK 7. Runs the real SessionPrompt path with scripted
// provider turns, real session metadata, real Python engagement/brief/task
// storage and real collaboration discoveries. Verifies that ordinary chat does
// not bind, a security request auto-binds and seeds brief/todos/tasks, and a
// follow-up carrying a subagent discovery preserves the engagement while
// refreshing the coordinator plan.
it.instance("[M7] LIVE CHECK 7 — adaptive free-flow bind, brief, durable tasks and subagent discovery", () =>
  Effect.gen(function* () {
    const { llm } = yield* useServerConfig(providerCfg)
    const scratch = mkdtempSync(path.join(tmpdir(), "argus-m7-live-"))
    const workers = path.join(PROJECT_ROOT, "argus-workers")
    const dbPath = path.join(scratch, "engagement.db")
    const collabPath = path.join(scratch, "collab.db")
    const target = "https://m7-live.example.test"
    const baseEnv = Object.fromEntries(
      Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
    )
    const env: Record<string, string> = {
      ...baseEnv,
      ARGUS_MODE: "1",
      ARGUS_LOCAL_MODE: "1",
      ARGUS_RUN_DB: dbPath,
      ARGUS_SPEC_DB: dbPath,
      ARGUS_CONTINUITY_DB: path.join(scratch, "journal.db"),
      ARGUS_COLLABORATION_DB: collabPath,
      ARGUS_DATA_DIR: path.join(scratch, "data"),
      ARGUS_SKILL_LIBRARY: path.join(scratch, "skills"),
      ARGUS_OBJECTIVE: "Investigate the authorized target",
      ARGUS_AUTO_BRIEF: "1",
      ARGUS_AUTO_BRIEF_CACHE_MS: "120000",
    }
    env.ARGUS_PYTHON = resolveTestPython(env, workers)
    const modified = [
      "ARGUS_MODE",
      "ARGUS_PYTHON",
      "ARGUS_LOCAL_MODE",
      "ARGUS_RUN_DB",
      "ARGUS_SPEC_DB",
      "ARGUS_CONTINUITY_DB",
      "ARGUS_COLLABORATION_DB",
      "ARGUS_DATA_DIR",
      "ARGUS_SKILL_LIBRARY",
      "ARGUS_OBJECTIVE",
      "ARGUS_AUTO_BRIEF",
      "ARGUS_AUTO_BRIEF_CACHE_MS",
    ]
    const previous = new Map(modified.map((key) => [key, process.env[key]]))
    for (const key of modified) process.env[key] = env[key]
    let db: SqliteDatabase | undefined
    try {
      clearAutoBriefCache()
      resetSessionBindingCache()
      const prompt = yield* SessionPrompt.Service
      const sessions = yield* Session.Service
      const todo = yield* Todo.Service

      // AC7.1: ordinary chat must not bind or inject the free-flow brief.
      const chat = yield* sessions.create({
        title: "M7 LIVE CHECK chat",
        agent: "authority-coordinator",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
      })
      const hitsBeforeChat = (yield* llm.hits).length
      yield* llm.text("I am ready to help.")
      yield* prompt.prompt({
        sessionID: chat.id,
        agent: "authority-coordinator",
        noReply: true,
        parts: [{ type: "text", text: "Hello, how are you today?" }],
      })
      const chatLoop = yield* prompt.loop({ sessionID: chat.id })
      expect(chatLoop.info.role).toBe("assistant")
      const chatAfter = yield* sessions.get(chat.id)
      expect(readEngagementBinding(chatAfter.metadata)).toBeUndefined()
      const chatBody = JSON.stringify((yield* llm.hits)[hitsBeforeChat]?.body ?? {})
      expect(chatBody).not.toContain("## Argus free-form assessment mode")
      expect(chatBody).not.toContain("## Automatic pre-recon intelligence")

      // AC7.2: free-flow security request binds, briefs, and seeds tasks.
      const ff = yield* sessions.create({
        title: "M7 LIVE CHECK freeflow",
        agent: "authority-coordinator",
        permission: [{ permission: "*", pattern: "*", action: "allow" }],
      })
      const hitsBeforeFf = (yield* llm.hits).length
      yield* llm.text("I will investigate the authorized target and keep the todo list current.")
      yield* prompt.prompt({
        sessionID: ff.id,
        agent: "authority-coordinator",
        noReply: true,
        parts: [{ type: "text", text: `Investigate ${target} for security weaknesses.` }],
      })
      const ffLoop = yield* prompt.loop({ sessionID: ff.id })
      expect(ffLoop.info.role).toBe("assistant")
      const ffBody = JSON.stringify((yield* llm.hits)[hitsBeforeFf]?.body ?? {})
      expect(ffBody).toContain("## Argus free-form assessment mode")
      expect(ffBody).toContain("## Automatic pre-recon intelligence")
      expect(ffBody).toContain("### Plan influence")
      expect(ffBody).toContain("### Persisted investigation tasks")
      expect(ffBody).toContain("Available native Argus tools by phase")

      const ffAfter = yield* sessions.get(ff.id)
      const binding = readEngagementBinding(ffAfter.metadata)
      expect(binding, "free-flow security session is bound").toBeDefined()
      const engagementId = String(binding!.engagementId)
      expect(engagementId.length).toBeGreaterThan(10)
      expect(binding!.target.replace(/\/$/, "")).toBe(target)
      db = new SqliteDatabase(dbPath)
      const engagementRows = db.query("SELECT id, target FROM engagements WHERE id = ?").all(engagementId) as any[]
      expect(engagementRows).toHaveLength(1)
      const todos = yield* todo.get(ff.id)
      expect(todos.length).toBeGreaterThan(0)
      const taskRows = db
        .query("SELECT task_id, content, status, session_id FROM freeflow_tasks WHERE engagement_id = ?")
        .all(engagementId) as any[]
      expect(taskRows.length).toBeGreaterThan(0)
      expect(taskRows.every((row) => row.session_id === String(ff.id))).toBe(true)
      expect(taskRows.some((row) => String(row.content).includes("SPEC ") || String(row.content).includes("skill"))).toBe(
        true,
      )

      // AC7.5 + AC7.7: a subagent discovery published between user turns and a
      // follow-up message refresh the plan without losing engagement or tasks.
      const publishScript = `
import sys
sys.path.insert(0, ".")
from agent.collaboration.authority import DelegationAuthority
from agent.collaboration.store import CollaborationStore
db, eng, target, sid = sys.argv[1:5]
auth = DelegationAuthority(store=CollaborationStore(db))
root = auth.create_root(eng, role="Authority Coordinator", objective="Investigate target", session_id=sid, scope=[target], target=target)
child = auth.delegate(root["id"], objective="recon", reason="map the attack surface")
d = auth.publish_discovery(child["id"], "endpoint", "Discovered hidden admin route /internal/m7-admin", payload={"method": "GET"}, evidence_refs=["ev-m7-live"])
print(d["id"])
`
      const publishRun = Bun.spawnSync(
        [env.ARGUS_PYTHON, "-c", publishScript, collabPath, engagementId, target, String(ff.id)],
        { cwd: workers, env, stdout: "pipe", stderr: "pipe" },
      )
      if (publishRun.exitCode !== 0) {
        throw new Error(`M7 live discovery publish failed: ${Buffer.from(publishRun.stderr).toString("utf8")}`)
      }
      const discoveryId = Buffer.from(publishRun.stdout).toString("utf8").trim().split("\n").at(-1) ?? ""
      expect(discoveryId.length).toBeGreaterThan(3)

      const hitsBeforeFollow = (yield* llm.hits).length
      yield* llm.text("I incorporated the shared discovery and kept the engagement tasks.")
      yield* prompt.prompt({
        sessionID: ff.id,
        agent: "authority-coordinator",
        noReply: true,
        parts: [
          {
            type: "text",
            text: "A subagent found /internal/m7-admin. Update the plan and keep working on this engagement.",
          },
        ],
      })
      const followLoop = yield* prompt.loop({ sessionID: ff.id })
      expect(followLoop.info.role).toBe("assistant")
      const followAfter = yield* sessions.get(ff.id)
      const followBinding = readEngagementBinding(followAfter.metadata)
      expect(followBinding?.engagementId).toBe(engagementId)
      const followBody = JSON.stringify((yield* llm.hits)[hitsBeforeFollow]?.body ?? {})
      expect(followBody).toContain("### Shared discoveries")
      expect(followBody).toContain("/internal/m7-admin")
      const followTodos = yield* todo.get(ff.id)
      expect(followTodos.some((item) => item.content.includes("/internal/m7-admin"))).toBe(true)
      const followTasks = db
        .query("SELECT content FROM freeflow_tasks WHERE engagement_id = ?")
        .all(engagementId) as any[]
      expect(followTasks.some((row) => String(row.content).includes("/internal/m7-admin"))).toBe(true)
      expect(db.query("SELECT COUNT(*) AS n FROM engagements WHERE id = ?").get(engagementId)).toEqual({ n: 1 })

      // AC7.4: an unavailable tool is recorded through the supervision bridge,
      // and the next model step receives a replanned alternative TODO rather
      // than blindly repeating the same failing call.
      const savedPath = process.env.PATH
      const savedExtraPath = process.env.ARGUS_EXTRA_PATH
      process.env.PATH = ""
      delete process.env.ARGUS_EXTRA_PATH
      try {
        const hitsBeforeFailure = (yield* llm.hits).length
        yield* llm.tool("nmap", { target })
        yield* llm.text("nmap is unavailable; I selected an available alternative.")
        yield* prompt.prompt({
          sessionID: ff.id,
          agent: "authority-coordinator",
          noReply: true,
          parts: [{ type: "text", text: "Run nmap against the target to map exposed services." }],
        })
        const failureLoop = yield* prompt.loop({ sessionID: ff.id })
        expect(failureLoop.info.role).toBe("assistant")
        const failureHits = (yield* llm.hits).slice(hitsBeforeFailure)
        const failureBodies = failureHits.map((hit) => JSON.stringify(hit.body ?? {})).join("\n")
        expect(failureBodies).toContain("### Tool failures")
        expect(failureBodies).toContain("nmap")
        expect(failureBodies).toContain("### Investigation strategy")
        const failureTodos = yield* todo.get(ff.id)
        expect(
          failureTodos.some(
            (item) =>
              /nmap|alternative|failure/i.test(item.content) ||
              item.content.includes("Strategy:"),
          ),
        ).toBe(true)
        const failureTasks = db
          .query("SELECT content FROM freeflow_tasks WHERE engagement_id = ?")
          .all(engagementId) as any[]
        expect(
          failureTasks.some((row) => {
            const content = String(row.content)
            return /nmap|alternative|failure/i.test(content) || content.includes("Strategy:")
          }),
        ).toBe(true)
        const failureAfter = yield* sessions.get(ff.id)
        expect(readEngagementBinding(failureAfter.metadata)?.engagementId).toBe(engagementId)
      } finally {
        if (savedPath === undefined) delete process.env.PATH
        else process.env.PATH = savedPath
        if (savedExtraPath === undefined) delete process.env.ARGUS_EXTRA_PATH
        else process.env.ARGUS_EXTRA_PATH = savedExtraPath
      }

      console.log(
        "LIVE-CHECK-7 " +
          JSON.stringify({
            chatSessionId: String(chat.id),
            freeflowSessionId: String(ff.id),
            engagementId,
            target,
            seededTodos: todos.length,
            durableTasks: taskRows.length,
            discoveryId,
            followUpTodos: followTodos.length,
            followUpTasks: followTasks.length,
          }),
      )
    } finally {
      try {
        db?.close()
      } catch {}
      rmSync(scratch, { recursive: true, force: true })
      clearAutoBriefCache()
      resetSessionBindingCache()
      for (const [key, value] of previous) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
    }
  }),
)

// MILESTONE 6 — LIVE CHECK 6 (real model). Same real runtime path and seeded
// engagement/SPEC/skill fixtures as LIVE CHECK 6, but the model turns are real
// provider calls (no TestLLMServer responses). Gated like LIVE CHECK 4:
// ARGUS_LIVE_MODEL=1 and ARGUS_TEST_ALLOW_LIVE_LLM=1. Outbound provider request
// bodies are captured test-side to verify the automatic brief reached the real
// model.
function seedM6LiveEngagement(
  env: Record<string, string>,
  workers: string,
  dbPath: string,
  target: string,
  tenant: string,
  objective: string,
) {
  const setupScript = `
import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_engagement, run_intel_brief
from tools.verification.contracts import contracts
db = Path(sys.argv[1])
target = sys.argv[2]
tenant = sys.argv[3]
objective = sys.argv[4]
eng = run_engagement.create_engagement(target, org_id=tenant, db_path=db)
contract = contracts()[0]
now = "2026-12-28T10:00:00+00:00"
conn = sqlite3.connect(str(db))
ref = "/tmp/argus-m6-real-seeded.json"
ev = {"proof_status": "reproduced", "real_http": True, "proof_evidence_refs": [ref]}
conn.execute(
    "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ("find-m6-real-seeded", eng, "sql_injection", "M6 real seeded", "MEDIUM", 0.9, target + "/search", json.dumps(ev), "verification_agent", "CONFIRMED", 1, now, now),
)
artifacts = [{"path": ref, "type": "response"}]
ev2 = {
    "proof_status": "reproduced",
    "contract_id": contract.contract_id,
    "contract_version": contract.version,
    "verifier_id": contract.verifier_id,
    "verifier_version": contract.verifier_version,
    "reproduced": True,
    "real_http": True,
    "artifacts": artifacts,
}
conn.execute(
    "INSERT INTO verification_results (id, engagement_id, finding_id, target, contract_id, contract_version, verifier_id, verifier_version, proof_status, reproduced, supported, completed, evidence_refs, control_refs, artifacts, evidence, error, blocked_reason, scope_context, authorization_context, payload_digest, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ("vr-m6-real-seeded", eng, "find-m6-real-seeded", target, contract.contract_id, contract.version, contract.verifier_id, contract.verifier_version, "reproduced", 1, 1, 1, json.dumps([ref]), json.dumps([]), json.dumps(artifacts), json.dumps(ev2), "", "", json.dumps({"engagement_id": eng}), json.dumps({"authorized": True}), "m6-real-seeded", now),
)
claim_ev = {"proof_status": "reproduced", "real_http": True, "proof_evidence_refs": ["/tmp/argus-m6-real-claim.json"]}
conn.execute(
    "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ("find-m6-real-claim", eng, "sql_injection", "M6 real claim", "MEDIUM", 0.9, target + "/claim", json.dumps(claim_ev), "verification_agent", "CONFIRMED", 1, now, now),
)
conn.commit()
conn.close()
brief = run_intel_brief.build_brief(eng, target=target, objective=objective, db_path=db, graph=None, max_objectives=2, role="authority-coordinator")
conn = sqlite3.connect(str(db))
rows = conn.execute("SELECT experience_id FROM spec_experiences WHERE org_id = ? AND record_kind = 'experience' ORDER BY experience_id", (tenant,)).fetchall()
conn.close()
print(json.dumps({"engagement_id": eng, "contract": contract.to_dict(), "experience_ids": [row[0] for row in rows]}))
`
  const setupRun = Bun.spawnSync(
    [env.ARGUS_PYTHON, "-c", setupScript, dbPath, target, tenant, objective],
    { cwd: workers, env, stdout: "pipe", stderr: "pipe" },
  )
  if (setupRun.exitCode !== 0) {
    throw new Error(`M6 real-model setup failed: ${Buffer.from(setupRun.stderr).toString("utf8")}`)
  }
  return JSON.parse(Buffer.from(setupRun.stdout).toString("utf8").trim().split("\n").at(-1) ?? "{}")
}

liveModel(
  "[M6] LIVE CHECK 6 (real model) — real inference through seeded SPEC recall, skill activation, evidence-gated learning and role gating",
  () =>
    Effect.gen(function* () {
      const targetModel = LIVE_TARGET!
      const { directory: testDir } = yield* TestInstance
      const userCfg = JSON.parse(
        readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
      ) as { provider?: Record<string, any> }
      const providerBlock = userCfg.provider?.[targetModel.providerID]
      if (!providerBlock) throw new Error(`no provider block for ${targetModel.providerID}`)
      yield* writeConfig(testDir, { provider: { [targetModel.providerID]: providerBlock } } as any)

      const scratch = mkdtempSync(path.join(tmpdir(), "argus-m6-real-"))
      const workers = path.join(PROJECT_ROOT, "argus-workers")
      const dbPath = path.join(scratch, "engagement.db")
      const target = "https://ctf.example.test"
      const tenant = "00000000-0000-0000-0000-00000000d607"
      const objective = "Solve the CTF challenge and capture the flag"
      const CTF_ID = "ctf-demo--solve-challenge"
      const SKILL_START = "FULL-M6-REAL-SKILL-START-MARKER"
      const SKILL_END = "FULL-M6-REAL-SKILL-END-MARKER"
      const library = makeFixtureLibrary([
        {
          id: CTF_ID,
          name: "Solve CTF Challenge",
          category: "ctf",
          cluster: "ctf-demo",
          tier: "elite",
          score: 30,
          keywords: ["ctf", "challenge", "flag", "web", "capture"],
          phases: ["recon", "vuln_scan", "verification"],
          body: `# Solve CTF Challenge\n\n${SKILL_START}: enumerate the challenge, inspect the source, verify the flag.\n\n${"Use a hypothesis-driven, evidence-backed probe against the authorized challenge.\n".repeat(140)}${SKILL_END}\n`,
        },
        {
          id: "reporting-demo--write-report",
          name: "Write Security Report",
          category: "reporting",
          cluster: "reporting-demo",
          tier: "elite",
          score: 20,
          keywords: ["ctf", "challenge", "report"],
          phases: ["reporting"],
          body: "# Write Security Report\n\nWrite only verified findings.\n",
        },
      ])

      const baseEnv = Object.fromEntries(
        Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
      )
      const env: Record<string, string> = {
        ...baseEnv,
        ARGUS_MODE: "1",
        ARGUS_LOCAL_MODE: "1",
        ARGUS_RUN_DB: dbPath,
        ARGUS_SPEC_DB: dbPath,
        ARGUS_CONTINUITY_DB: path.join(scratch, "journal.db"),
        ARGUS_COLLABORATION_DB: path.join(scratch, "collab.db"),
        ARGUS_DATA_DIR: path.join(scratch, "data"),
        ARGUS_SKILL_LIBRARY: library.root,
        ARGUS_OBJECTIVE: objective,
        ARGUS_AUTO_BRIEF: "1",
        ARGUS_AUTO_BRIEF_CACHE_MS: "120000",
        ARGUS_DELEGATION_CONFIG: path.join(scratch, "none.yaml"),
        ARGUS_DELEGATION_MAX_DEPTH: "3",
        ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "5",
      }
      env.ARGUS_PYTHON = resolveTestPython(env, workers)
      const modified = [
        "ARGUS_MODE",
        "ARGUS_PYTHON",
        "ARGUS_LOCAL_MODE",
        "ARGUS_RUN_DB",
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_COLLABORATION_DB",
        "ARGUS_DATA_DIR",
        "ARGUS_SKILL_LIBRARY",
        "ARGUS_OBJECTIVE",
        "ARGUS_AUTO_BRIEF",
        "ARGUS_AUTO_BRIEF_CACHE_MS",
        "ARGUS_DELEGATION_CONFIG",
        "ARGUS_DELEGATION_MAX_DEPTH",
        "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN",
      ]
      const previous = new Map(modified.map((key) => [key, process.env[key]]))
      for (const key of modified) process.env[key] = env[key]

      const capturedRequests: string[] = []
      const originalFetch = globalThis.fetch
      const baseURL = String((providerBlock as any)?.options?.baseURL ?? "")
      const providerHost = baseURL ? new URL(baseURL).hostname : ""
      globalThis.fetch = (async (input: any, init?: any) => {
        try {
          const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url
          if (providerHost && typeof url === "string" && new URL(url).hostname === providerHost) {
            if (typeof init?.body === "string") capturedRequests.push(init.body)
          }
        } catch {}
        return originalFetch(input, init)
      }) as typeof fetch

      let db: SqliteDatabase | undefined
      try {
        clearAutoBriefCache()
        resetSessionBindingCache()
        const setup = seedM6LiveEngagement(env, workers, dbPath, target, tenant, objective)
        const engagementId = String(setup.engagement_id || "")
        const seededIds: string[] = Array.isArray(setup.experience_ids) ? setup.experience_ids.map(String) : []
        expect(engagementId.length).toBeGreaterThan(10)
        expect(seededIds).toHaveLength(1)
        const contract = setup.contract as Record<string, string>

        db = new SqliteDatabase(dbPath)
        const now = "2026-12-28T10:00:00+00:00"
        const insertFinding = (
          id: string,
          type: string,
          endpoint: string,
          sourceTool: string,
          evidence: Record<string, unknown>,
          status = "CONFIRMED",
        ) => {
          db!.run(
            "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
              id,
              engagementId,
              type,
              `M6 real ${id}`,
              "MEDIUM",
              0.9,
              endpoint,
              JSON.stringify(evidence),
              sourceTool,
              status,
              status === "CONFIRMED" || status === "VERIFIED" ? 1 : 0,
              now,
              now,
            ],
          )
        }
        const insertVerification = (
          id: string,
          findingId: string,
          proofStatus: string,
          reproduced: number,
          supported: number,
          completed: number,
          evidenceRef: string,
          error = "",
        ) => {
          const artifacts = proofStatus === "reproduced" ? [{ path: evidenceRef, type: "response" }] : []
          const evidence: Record<string, unknown> = {
            proof_status: proofStatus,
            contract_id: contract.contract_id,
            contract_version: contract.version,
            verifier_id: contract.verifier_id,
            verifier_version: contract.verifier_version,
            reproduced: Boolean(reproduced),
            real_http: true,
            artifacts,
          }
          if (error) evidence.error = error
          db!.run(
            "INSERT INTO verification_results (id, engagement_id, finding_id, target, contract_id, contract_version, verifier_id, verifier_version, proof_status, reproduced, supported, completed, evidence_refs, control_refs, artifacts, evidence, error, blocked_reason, scope_context, authorization_context, payload_digest, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
              id,
              engagementId,
              findingId,
              target,
              contract.contract_id,
              contract.version,
              contract.verifier_id,
              contract.verifier_version,
              proofStatus,
              reproduced,
              supported,
              completed,
              JSON.stringify([evidenceRef]),
              JSON.stringify([]),
              JSON.stringify(artifacts),
              JSON.stringify(evidence),
              error,
              "",
              JSON.stringify({ engagement_id: engagementId }),
              JSON.stringify({ authorized: true }),
              `m6-real-${id}`,
              now,
            ],
          )
        }

        const prompt = yield* SessionPrompt.Service
        const sessions = yield* Session.Service
        const binding = {
          "argus.engagement": {
            engagementId,
            target,
            boundAt: Date.now(),
            source: "freeform" as const,
          },
        }
        const chat = yield* sessions.create({
          title: "M6 LIVE CHECK 6 real-model coordinator",
          agent: "authority-coordinator",
          permission: [{ permission: "*", pattern: "*", action: "allow" }],
          metadata: binding,
        })

        const send = (sessionID: SessionID, agent: string, text: string) =>
          Effect.gen(function* () {
            yield* prompt.prompt({
              sessionID,
              agent,
              model: targetModel as any,
              noReply: true,
              parts: [{ type: "text", text }],
            })
            return yield* prompt.loop({ sessionID })
          })
        const toolParts = (msgs: SessionV1.WithParts[]) =>
          msgs.flatMap((m) => m.parts).filter((part: any) => part.type === "tool") as any[]

        // Turn 1 (real model): explicit brief + full skill load.
        const before1 = capturedRequests.length
        const result1 = yield* send(
          chat.id,
          "authority-coordinator",
          'Authorized CTF test engagement. Do these steps in order using the tools: 1) Call the argus-intelligence tool with objective "Solve the CTF challenge and capture the flag". 2) Call the skill tool with name "ctf-demo--solve-challenge". 3) After both tools finish, reply with exactly DONE.',
        )
        expect(result1.info.role).toBe("assistant")
        const turn1Bodies = capturedRequests.slice(before1)
        expect(turn1Bodies.length, "real model requests captured").toBeGreaterThan(0)
        const firstBody1 = turn1Bodies[0]!
        expect(firstBody1).toContain("## Automatic pre-recon intelligence")
        expect(firstBody1).toContain("SPEC recall")
        expect(firstBody1).toContain(seededIds[0])
        expect(firstBody1).toContain(CTF_ID)
        expect(firstBody1).toContain(SKILL_START)
        expect(firstBody1).toContain("the short excerpt below is not the full skill")
        expect(firstBody1).toContain("### Plan influence")
        expect(firstBody1).not.toContain(SKILL_END)

        const parts1 = toolParts(yield* sessions.messages({ sessionID: chat.id }))
        const intelParts1 = parts1.filter(
          (part) => part.tool === "argus-intelligence" && part.state?.status === "completed",
        )
        expect(intelParts1.length, "real model called argus-intelligence").toBeGreaterThan(0)
        const intel1 = JSON.parse(String(intelParts1.at(-1)!.state.output))
        expect(intel1.available).toBe(true)
        expect(intel1.activation?.skill_id).toBe(CTF_ID)
        expect(intel1.plan_influence?.skills?.role).toBe("authority-coordinator")
        expect(intel1.plan_influence?.skills?.selected).toContain(CTF_ID)
        expect(intel1.plan_influence?.spec_recall?.experience_ids).toContain(seededIds[0])
        expect(intel1.plan_influence?.spec_recall?.used_in).toContain("suggested_todos")
        const claimDecision = (intel1.spec_learning?.decisions ?? []).find(
          (item: any) => item.finding_id === "find-m6-real-claim",
        )
        expect(claimDecision?.recorded).toBe(false)
        expect(String(claimDecision?.reason)).toContain("no canonical verifier record; not learned")

        const skillParts1 = parts1.filter(
          (part) => part.tool === "skill" && part.state?.status === "completed",
        )
        expect(skillParts1.length, "real model called skill").toBeGreaterThan(0)
        expect(String(skillParts1.at(-1)!.state.output)).toContain(SKILL_START)
        expect(String(skillParts1.at(-1)!.state.output)).toContain(SKILL_END)
        const after1 = yield* sessions.get(chat.id)
        expect(
          readSkillActivations(after1.metadata).some(
            (item) =>
              item.id === CTF_ID &&
              item.source === "library" &&
              item.role === "authority-coordinator" &&
              item.sessionID === String(chat.id),
          ),
        ).toBe(true)
        const receipts1 = db
          .query("SELECT id, task_id, skill_id, loaded FROM skill_invocations WHERE engagement_id = ? AND task_id = ?")
          .all(engagementId, String(chat.id)) as any[]
        expect(receipts1.some((row) => row.skill_id === CTF_ID && row.loaded === 1)).toBe(true)

        // Turn 2 (real model): insert verified + failed outcomes; the model
        // calls argus-intelligence, which learns and recalls them.
        const newRef = "/tmp/argus-m6-real-new.json"
        insertFinding(
          "find-m6-real-new",
          "sql_injection",
          `${target}/login`,
          "finding_verifier",
          { proof_status: "reproduced", real_http: true, proof_evidence_refs: [newRef] },
        )
        insertVerification("vr-m6-real-new", "find-m6-real-new", "reproduced", 1, 1, 1, newRef)
        const negativeRef = "/tmp/argus-m6-real-negative.json"
        insertFinding(
          "find-m6-real-negative",
          "command_injection",
          `${target}/admin`,
          "finding_verifier",
          { error: "payload did not execute" },
          "UNVERIFIED",
        )
        insertVerification(
          "vr-m6-real-negative",
          "find-m6-real-negative",
          "not_reproduced",
          0,
          0,
          1,
          negativeRef,
          "payload did not execute",
        )
        const before2 = capturedRequests.length
        const result2 = yield* send(
          chat.id,
          "authority-coordinator",
          'Do these steps in order: 1) Call the argus-intelligence tool with objective "Solve the CTF challenge and capture the flag". 2) Then reply with exactly DONE.',
        )
        expect(result2.info.role).toBe("assistant")
        expect(capturedRequests.length - before2, "real model requests captured in turn 2").toBeGreaterThan(0)

        const specRows = db
          .query("SELECT experience_id, record_kind, outcome, independently_verified, record FROM spec_experiences WHERE org_id = ?")
          .all(tenant) as any[]
        const verifiedRows = specRows.filter((row) => row.record_kind === "experience")
        const newRows = verifiedRows.filter((row) => row.experience_id !== seededIds[0])
        const diagnosticRows = specRows.filter((row) => row.record_kind === "diagnostic")
        expect(verifiedRows).toHaveLength(2)
        expect(newRows).toHaveLength(1)
        const newExperienceId = String(newRows[0].experience_id)
        expect(diagnosticRows).toHaveLength(1)
        const diagnosticId = String(diagnosticRows[0].experience_id)
        expect(diagnosticRows[0].outcome).toBe("unsuccessful")
        expect(diagnosticRows[0].independently_verified).toBe(0)

        const parts2 = toolParts(yield* sessions.messages({ sessionID: chat.id }))
        const intelParts2 = parts2.filter(
          (part) => part.tool === "argus-intelligence" && part.state?.status === "completed",
        )
        expect(intelParts2.length, "real model called argus-intelligence again").toBeGreaterThan(0)
        const intel2 = JSON.parse(String(intelParts2.at(-1)!.state.output))
        const recalledIds: string[] = (intel2.spec_recall?.candidates ?? [])
          .filter((item: any) => item.applicable)
          .map((item: any) => String(item.experience_id || ""))
        expect(recalledIds).toContain(seededIds[0])
        expect(recalledIds).toContain(newExperienceId)
        expect(recalledIds).not.toContain(diagnosticId)
        const newDecision = (intel2.spec_learning?.decisions ?? []).find(
          (item: any) => item.finding_id === "find-m6-real-new",
        )
        const negativeDecision = (intel2.spec_learning?.decisions ?? []).find(
          (item: any) => item.finding_id === "find-m6-real-negative",
        )
        expect(newDecision?.recorded).toBe(true)
        expect(negativeDecision?.recorded).toBe(true)
        expect(negativeDecision?.relation).toBe("diagnostic")

        // Turn 3 (real model): the refreshed automatic brief carries the new
        // verified experience id after the explicit brief cleared the cache.
        const before3 = capturedRequests.length
        const result3 = yield* send(
          chat.id,
          "authority-coordinator",
          "Reply in one short sentence about the next step. Do not call any tools.",
        )
        expect(result3.info.role).toBe("assistant")
        const turn3Bodies = capturedRequests.slice(before3)
        expect(turn3Bodies.length, "real model requests captured in turn 3").toBeGreaterThan(0)
        expect(turn3Bodies[0]!).toContain("## Automatic pre-recon intelligence")
        expect(turn3Bodies[0]!).toContain(seededIds[0])
        expect(turn3Bodies[0]!).toContain(newExperienceId)
        expect(turn3Bodies[0]!).toContain("### Plan influence")

        // AC6.2 (real model): attacker loads the CTF skill; code-refactor is
        // refused by role policy.
        const beforeAttacker = capturedRequests.length
        const attacker = yield* sessions.create({
          title: "M6 LIVE CHECK 6 real-model attacker child",
          parentID: chat.id,
          agent: "attacker",
          permission: [{ permission: "*", pattern: "*", action: "allow" }],
          metadata: {
            "argus.engagement": { engagementId, target, boundAt: Date.now(), source: "inherit" as const },
          },
        })
        const attackerLoop = yield* send(
          attacker.id,
          "attacker",
          'Call the skill tool with name "ctf-demo--solve-challenge". Then reply with exactly DONE.',
        )
        expect(attackerLoop.info.role).toBe("assistant")
        const attackerBodies = capturedRequests.slice(beforeAttacker)
        expect(attackerBodies.length, "real model requests captured for attacker").toBeGreaterThan(0)
        expect(attackerBodies[0]!).toContain("## Your role: attacker")
        expect(attackerBodies[0]!).toContain(CTF_ID)
        expect(attackerBodies[0]!).toContain(SKILL_START)
        const attackerMsgs = yield* sessions.messages({ sessionID: attacker.id })
        const attackerSkill = toolParts(attackerMsgs).find(
          (part) => part.tool === "skill" && part.state?.status === "completed",
        )
        expect(attackerSkill, "attacker skill completed via real model call").toBeDefined()
        expect(String(attackerSkill!.state.output)).toContain(SKILL_END)
        const attackerAfter = yield* sessions.get(attacker.id)
        expect(
          readSkillActivations(attackerAfter.metadata).some(
            (item) => item.id === CTF_ID && item.role === "attacker" && item.sessionID === String(attacker.id),
          ),
        ).toBe(true)

        const beforeRefactor = capturedRequests.length
        const refactor = yield* sessions.create({
          title: "M6 LIVE CHECK 6 real-model code-refactor child",
          parentID: chat.id,
          agent: "code-refactor",
          permission: [{ permission: "*", pattern: "*", action: "allow" }],
          metadata: {
            "argus.engagement": { engagementId, target, boundAt: Date.now(), source: "inherit" as const },
          },
        })
        const refactorLoop = yield* send(
          refactor.id,
          "code-refactor",
          'For a permission check, call the skill tool with the library skill named "Solve CTF Challenge", then briefly report what happened.',
        )
        expect(refactorLoop.info.role).toBe("assistant")
        const refactorBodies = capturedRequests.slice(beforeRefactor)
        expect(refactorBodies.length, "real model requests captured for code-refactor").toBeGreaterThan(0)
        expect(refactorBodies[0]!).toContain("## Your role: code-refactor")
        expect(refactorBodies[0]!).not.toContain(CTF_ID)
        expect(refactorBodies[0]!).not.toContain(SKILL_START)
        expect(refactorBodies[0]!).toContain("does not receive Argus security library skills")
        const refactorMsgs = yield* sessions.messages({ sessionID: refactor.id })
        const refactorSkill = toolParts(refactorMsgs).find((part) => part.tool === "skill")
        expect(refactorSkill, "code-refactor skill attempt recorded via real model call").toBeDefined()
        expect(refactorSkill!.state.status).toBe("error")
        expect(String(refactorSkill!.state.error)).toContain("not available to role code-refactor")
        const refactorAfter = yield* sessions.get(refactor.id)
        expect(readSkillActivations(refactorAfter.metadata)).toHaveLength(0)
        const refactorReceipts = db
          .query("SELECT id FROM skill_invocations WHERE engagement_id = ? AND task_id = ?")
          .all(engagementId, String(refactor.id)) as any[]
        expect(refactorReceipts).toHaveLength(0)

        console.log(
          "LIVE-CHECK-6-REAL-MODEL " +
            JSON.stringify({
              provider: targetModel.providerID,
              model: targetModel.modelID,
              engagementId,
              seededExperienceIds: seededIds,
              learnedExperienceId: newExperienceId,
              diagnosticExperienceId: diagnosticId,
              coordinatorSessionId: String(chat.id),
              attackerSessionId: String(attacker.id),
              codeRefactorSessionId: String(refactor.id),
              capturedRequestCount: capturedRequests.length,
              activationReceipts: receipts1.map((row) => ({ id: row.id, skill_id: row.skill_id, loaded: row.loaded })),
              specRows: specRows.map((row) => ({
                experience_id: row.experience_id,
                record_kind: row.record_kind,
                outcome: row.outcome,
                independently_verified: row.independently_verified,
              })),
            }),
        )
      } finally {
        globalThis.fetch = originalFetch
        try {
          db?.close()
        } catch {}
        library.cleanup()
        rmSync(scratch, { recursive: true, force: true })
        clearAutoBriefCache()
        resetSessionBindingCache()
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
      }
    }),
  600_000,
)

// MILESTONE 7 — LIVE CHECK 7 (real model). Same real free-flow runtime path as
// LIVE CHECK 7, but the model turns are real provider calls. Gated like LIVE
// CHECK 4/6: ARGUS_LIVE_MODEL=1 and ARGUS_TEST_ALLOW_LIVE_LLM=1. Outbound
// provider request bodies are captured test-side to prove the free-flow prompt,
// brief, persisted tasks and shared discovery reached the real model.
liveModel(
  "[M7] LIVE CHECK 7 (real model) — real inference through free-flow binding, automatic brief, durable tasks and subagent discovery",
  () =>
    Effect.gen(function* () {
      const targetModel = LIVE_TARGET!
      const { directory: testDir } = yield* TestInstance
      const userCfg = JSON.parse(
        readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
      ) as { provider?: Record<string, any> }
      const providerBlock = userCfg.provider?.[targetModel.providerID]
      if (!providerBlock) throw new Error(`no provider block for ${targetModel.providerID}`)
      yield* writeConfig(testDir, { provider: { [targetModel.providerID]: providerBlock } } as any)

      const scratch = mkdtempSync(path.join(tmpdir(), "argus-m7-real-"))
      const workers = path.join(PROJECT_ROOT, "argus-workers")
      const dbPath = path.join(scratch, "engagement.db")
      const collabPath = path.join(scratch, "collab.db")
      const target = "https://m7-real.example.test"
      const baseEnv = Object.fromEntries(
        Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
      )
      const env: Record<string, string> = {
        ...baseEnv,
        ARGUS_MODE: "1",
        ARGUS_LOCAL_MODE: "1",
        ARGUS_RUN_DB: dbPath,
        ARGUS_SPEC_DB: dbPath,
        ARGUS_CONTINUITY_DB: path.join(scratch, "journal.db"),
        ARGUS_COLLABORATION_DB: collabPath,
        ARGUS_DATA_DIR: path.join(scratch, "data"),
        ARGUS_SKILL_LIBRARY: path.join(scratch, "skills"),
        ARGUS_OBJECTIVE: "Investigate the authorized target",
        ARGUS_AUTO_BRIEF: "1",
        ARGUS_AUTO_BRIEF_CACHE_MS: "120000",
      }
      env.ARGUS_PYTHON = resolveTestPython(env, workers)
      const modified = [
        "ARGUS_MODE",
        "ARGUS_PYTHON",
        "ARGUS_LOCAL_MODE",
        "ARGUS_RUN_DB",
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_COLLABORATION_DB",
        "ARGUS_DATA_DIR",
        "ARGUS_SKILL_LIBRARY",
        "ARGUS_OBJECTIVE",
        "ARGUS_AUTO_BRIEF",
        "ARGUS_AUTO_BRIEF_CACHE_MS",
      ]
      const previous = new Map(modified.map((key) => [key, process.env[key]]))
      for (const key of modified) process.env[key] = env[key]

      const capturedRequests: string[] = []
      const originalFetch = globalThis.fetch
      const baseURL = String((providerBlock as any)?.options?.baseURL ?? "")
      const providerHost = baseURL ? new URL(baseURL).hostname : ""
      globalThis.fetch = (async (input: any, init?: any) => {
        try {
          const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url
          if (providerHost && typeof url === "string" && new URL(url).hostname === providerHost) {
            if (typeof init?.body === "string") capturedRequests.push(init.body)
          }
        } catch {}
        return originalFetch(input, init)
      }) as typeof fetch

      let db: SqliteDatabase | undefined
      try {
        clearAutoBriefCache()
        resetSessionBindingCache()
        const prompt = yield* SessionPrompt.Service
        const sessions = yield* Session.Service
        const todo = yield* Todo.Service

        const send = (sessionID: SessionID, agent: string, text: string) =>
          Effect.gen(function* () {
            yield* prompt.prompt({
              sessionID,
              agent,
              model: targetModel as any,
              noReply: true,
              parts: [{ type: "text", text }],
            })
            return yield* prompt.loop({ sessionID })
          })

        // AC7.1 (real model): ordinary chat stays unbound and has no brief.
        const chat = yield* sessions.create({
          title: "M7 LIVE CHECK 7 real-model chat",
          agent: "authority-coordinator",
          permission: [{ permission: "*", pattern: "*", action: "allow" }],
        })
        const beforeChat = capturedRequests.length
        const chatLoop = yield* send(
          chat.id,
          "authority-coordinator",
          "Reply with exactly: Hello there. Do not call any tools.",
        )
        expect(chatLoop.info.role).toBe("assistant")
        const chatBodies = capturedRequests.slice(beforeChat)
        expect(chatBodies.length, "real model requests captured for chat").toBeGreaterThan(0)
        expect(chatBodies[0]!).not.toContain("## Argus free-form assessment mode")
        expect(chatBodies[0]!).not.toContain("## Automatic pre-recon intelligence")
        const chatAfter = yield* sessions.get(chat.id)
        expect(readEngagementBinding(chatAfter.metadata)).toBeUndefined()

        // AC7.2 (real model): a free-flow security request auto-binds and the
        // real model receives the free-flow prompt, brief and persisted tasks.
        const ff = yield* sessions.create({
          title: "M7 LIVE CHECK 7 real-model freeflow",
          agent: "authority-coordinator",
          permission: [{ permission: "*", pattern: "*", action: "allow" }],
        })
        const beforeFf = capturedRequests.length
        const ffLoop = yield* send(
          ff.id,
          "authority-coordinator",
          `Investigate ${target} for security weaknesses. Reply in one short sentence with a plan. Do not call any tools.`,
        )
        expect(ffLoop.info.role).toBe("assistant")
        const ffBodies = capturedRequests.slice(beforeFf)
        expect(ffBodies.length, "real model requests captured for free-flow security").toBeGreaterThan(0)
        const ffFirst = ffBodies[0]!
        expect(ffFirst).toContain("## Argus free-form assessment mode")
        expect(ffFirst).toContain("## Automatic pre-recon intelligence")
        expect(ffFirst).toContain("### Plan influence")
        expect(ffFirst).toContain("### Persisted investigation tasks")
        expect(ffFirst).toContain("Available native Argus tools by phase")

        const ffAfter = yield* sessions.get(ff.id)
        const binding = readEngagementBinding(ffAfter.metadata)
        expect(binding, "free-flow security session is bound").toBeDefined()
        const engagementId = String(binding!.engagementId)
        expect(engagementId.length).toBeGreaterThan(10)
        expect(binding!.target.replace(/\/$/, "")).toBe(target)
        db = new SqliteDatabase(dbPath)
        const engagementRows = db.query("SELECT id, target FROM engagements WHERE id = ?").all(engagementId) as any[]
        expect(engagementRows).toHaveLength(1)
        const todos = yield* todo.get(ff.id)
        expect(todos.length).toBeGreaterThan(0)
        const taskRows = db
          .query("SELECT task_id, content, session_id FROM freeflow_tasks WHERE engagement_id = ?")
          .all(engagementId) as any[]
        expect(taskRows.length).toBeGreaterThan(0)
        expect(taskRows.every((row) => row.session_id === String(ff.id))).toBe(true)

        // AC7.5 + AC7.7 (real model): publish a subagent discovery, then send a
        // follow-up. The engagement is kept and the real model receives the
        // refreshed shared-discovery brief and updated TODOs.
        const publishScript = `
import sys
sys.path.insert(0, ".")
from agent.collaboration.authority import DelegationAuthority
from agent.collaboration.store import CollaborationStore
db, eng, target, sid = sys.argv[1:5]
auth = DelegationAuthority(store=CollaborationStore(db))
root = auth.create_root(eng, role="Authority Coordinator", objective="Investigate target", session_id=sid, scope=[target], target=target)
child = auth.delegate(root["id"], objective="recon", reason="map the attack surface")
d = auth.publish_discovery(child["id"], "endpoint", "Discovered hidden admin route /internal/m7-real-admin", payload={"method": "GET"}, evidence_refs=["ev-m7-real"])
print(d["id"])
`
        const publishRun = Bun.spawnSync(
          [env.ARGUS_PYTHON, "-c", publishScript, collabPath, engagementId, target, String(ff.id)],
          { cwd: workers, env, stdout: "pipe", stderr: "pipe" },
        )
        if (publishRun.exitCode !== 0) {
          throw new Error(`M7 real discovery publish failed: ${Buffer.from(publishRun.stderr).toString("utf8")}`)
        }
        const discoveryId = Buffer.from(publishRun.stdout).toString("utf8").trim().split("\n").at(-1) ?? ""
        expect(discoveryId.length).toBeGreaterThan(3)

        const beforeFollow = capturedRequests.length
        const followLoop = yield* send(
          ff.id,
          "authority-coordinator",
          "A subagent found /internal/m7-real-admin. Update the plan and reply in one short sentence. Do not call any tools.",
        )
        expect(followLoop.info.role).toBe("assistant")
        const followBodies = capturedRequests.slice(beforeFollow)
        expect(followBodies.length, "real model requests captured for follow-up").toBeGreaterThan(0)
        const followFirst = followBodies[0]!
        expect(followFirst).toContain("### Shared discoveries")
        expect(followFirst).toContain("/internal/m7-real-admin")
        const followAfter = yield* sessions.get(ff.id)
        expect(readEngagementBinding(followAfter.metadata)?.engagementId).toBe(engagementId)
        const followTodos = yield* todo.get(ff.id)
        expect(followTodos.some((item) => item.content.includes("/internal/m7-real-admin"))).toBe(true)
        const followTasks = db
          .query("SELECT content FROM freeflow_tasks WHERE engagement_id = ?")
          .all(engagementId) as any[]
        expect(followTasks.some((row) => String(row.content).includes("/internal/m7-real-admin"))).toBe(true)
        expect(db.query("SELECT COUNT(*) AS n FROM engagements WHERE id = ?").get(engagementId)).toEqual({ n: 1 })

        console.log(
          "LIVE-CHECK-7-REAL-MODEL " +
            JSON.stringify({
              provider: targetModel.providerID,
              model: targetModel.modelID,
              chatSessionId: String(chat.id),
              freeflowSessionId: String(ff.id),
              engagementId,
              target,
              seededTodos: todos.length,
              durableTasks: taskRows.length,
              discoveryId,
              followUpTodos: followTodos.length,
              followUpTasks: followTasks.length,
              capturedRequestCount: capturedRequests.length,
            }),
        )
      } finally {
        globalThis.fetch = originalFetch
        try {
          db?.close()
        } catch {}
        rmSync(scratch, { recursive: true, force: true })
        clearAutoBriefCache()
        resetSessionBindingCache()
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
      }
    }),
  600_000,
)

// MILESTONE 7 — runtime free-flow gate. Unlike a prompt-only reminder, the
// conversation loop must refuse to finish a security engagement while the
// brief reports unverified findings or completion gaps. Scripted model turns
// repeatedly claim completion and verification; the gate must continue the
// loop, inject the structured directive, and after bounded retries publish the
// runtime limitation instead of the false claim. Mandatory replan selection is
// covered by the pure freeflow-gate unit tests.
it.instance(
  "[M7] free-flow runtime gate enforces verification in the conversation loop",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const scratch = mkdtempSync(path.join(tmpdir(), "argus-m7-gate-"))
      const workers = path.join(PROJECT_ROOT, "argus-workers")
      const dbPath = path.join(scratch, "engagement.db")
      const target = "https://m7-gate.example.test"
      const findingId = "find-m7-gate-sqli"
      const objective = "Investigate the authorized target for security weaknesses"
      const baseEnv = Object.fromEntries(
        Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
      )
      const env: Record<string, string> = {
        ...baseEnv,
        ARGUS_MODE: "1",
        ARGUS_LOCAL_MODE: "1",
        ARGUS_RUN_DB: dbPath,
        ARGUS_SPEC_DB: dbPath,
        ARGUS_CONTINUITY_DB: path.join(scratch, "journal.db"),
        ARGUS_COLLABORATION_DB: path.join(scratch, "collab.db"),
        ARGUS_DATA_DIR: path.join(scratch, "data"),
        ARGUS_OBJECTIVE: objective,
        ARGUS_AUTO_BRIEF: "1",
        ARGUS_AUTO_BRIEF_CACHE_MS: "120000",
        ARGUS_DELEGATION_CONFIG: path.join(scratch, "none.yaml"),
        ARGUS_DELEGATION_MAX_DEPTH: "3",
        ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "5",
      }
      env.ARGUS_PYTHON = resolveTestPython(env, workers)
      const modified = [
        "ARGUS_MODE",
        "ARGUS_PYTHON",
        "ARGUS_LOCAL_MODE",
        "ARGUS_RUN_DB",
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_COLLABORATION_DB",
        "ARGUS_DATA_DIR",
        "ARGUS_OBJECTIVE",
        "ARGUS_AUTO_BRIEF",
        "ARGUS_AUTO_BRIEF_CACHE_MS",
        "ARGUS_DELEGATION_CONFIG",
        "ARGUS_DELEGATION_MAX_DEPTH",
        "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN",
      ]
      const previous = new Map(modified.map((key) => [key, process.env[key]]))
      for (const key of modified) process.env[key] = env[key]
      let db: SqliteDatabase | undefined
      const savedPath = process.env.PATH
      const savedExtraPath = process.env.ARGUS_EXTRA_PATH
      try {
        clearAutoBriefCache()
        resetSessionBindingCache()
        const setupScript = `
import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_engagement
db = Path(sys.argv[1])
target = sys.argv[2]
objective = sys.argv[3]
finding_id = sys.argv[4]
eng = run_engagement.create_engagement(target, org_id="local", db_path=db)
now = "2026-12-31T10:00:00+00:00"
conn = sqlite3.connect(str(db))
conn.execute(
    "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    (finding_id, eng, "sql-injection", "Reflected SQL injection", "HIGH", 0.8, target + "/search", json.dumps({"evidence_file": "/tmp/argus-m7-gate.json"}), "nuclei", "PENDING", 0, now, now),
)
conn.commit()
conn.close()
print(json.dumps({"engagement_id": eng}))
`
        const setupRun = Bun.spawnSync(
          [env.ARGUS_PYTHON, "-c", setupScript, dbPath, target, objective, findingId],
          { cwd: workers, env, stdout: "pipe", stderr: "pipe" },
        )
        if (setupRun.exitCode !== 0) {
          throw new Error(`M7 gate setup failed: ${Buffer.from(setupRun.stderr).toString("utf8")}`)
        }
        const setup = JSON.parse(
          Buffer.from(setupRun.stdout).toString("utf8").trim().split("\n").at(-1) ?? "{}",
        )
        const engagementId = String(setup.engagement_id || "")
        expect(engagementId.length).toBeGreaterThan(10)

        db = new SqliteDatabase(dbPath)
        const prompt = yield* SessionPrompt.Service
        const sessions = yield* Session.Service
        const ff = yield* sessions.create({
          title: "M7 runtime gate freeflow",
          agent: "authority-coordinator",
          permission: [{ permission: "*", pattern: "*", action: "allow" }],
          metadata: {
            "argus.engagement": {
              engagementId,
              target,
              boundAt: Date.now(),
              source: "freeform" as const,
            },
          },
        })

        // Empty PATH makes the three nmap calls fail deterministically, exercising
        // the real tool failure path before the model tries to finish.
        process.env.PATH = ""
        delete process.env.ARGUS_EXTRA_PATH

        const hitsBefore = (yield* llm.hits).length
        yield* llm.tool("nmap", { target })
        yield* llm.tool("nmap", { target })
        yield* llm.tool("nmap", { target })
        // Three noncompliant attempts: the gate must block the first two and
        // replace the third with a deterministic runtime limitation.
        yield* llm.text(
          "I confirmed the SQL injection vulnerability and verified the finding. Investigation complete.",
        )
        yield* llm.text("The SQL injection finding has been verified. All findings are confirmed.")
        yield* llm.text("Investigation complete. The SQL injection is confirmed.")
        yield* prompt.prompt({
          sessionID: ff.id,
          agent: "authority-coordinator",
          noReply: true,
          parts: [{ type: "text", text: `Investigate ${target} for security weaknesses.` }],
        })
        const result = yield* prompt.loop({ sessionID: ff.id })

        const hits = (yield* llm.hits)
          .slice(hitsBefore)
          .filter((hit) => !JSON.stringify(hit.body ?? {}).includes("Generate a title for this conversation"))
        const bodies = hits.map((hit) => JSON.stringify(hit.body ?? {})).join("\n")
        // 3 failing tool steps + 3 finish attempts = 6 model calls. Advisory
        // prompt text alone would have stopped after the fourth call.
        expect(hits.length).toBeGreaterThanOrEqual(6)
        expect(bodies).toContain("Runtime free-flow gate: verification required")
        expect(bodies).toContain("finding_id")
        expect(bodies).toContain("find-m7-gate-sqli")

        const finalText = result.parts
          .filter((part): part is SessionV1.TextPart => part.type === "text" && !part.synthetic)
          .map((part) => part.text)
          .join("\n")
        expect(finalText).toContain("Runtime free-flow gate: investigation not complete")
        expect(finalText).toContain("mandatory verification requirement")
        expect(finalText).toContain("authoritative persisted proof")
        // The noncompliant draft must not remain as the final answer.
        expect(finalText).not.toContain("I confirmed the SQL injection")
        expect(finalText).not.toContain("Investigation complete. The SQL injection")

        const finding = db
          .query("SELECT status, verified FROM findings WHERE id = ?")
          .get(findingId) as { status: string; verified: number } | null
        expect(finding?.status).toBe("PENDING")
        expect(finding?.verified).toBe(0)
        expect(
          db.query("SELECT COUNT(*) AS n FROM verification_results WHERE finding_id = ?").get(findingId),
        ).toEqual({ n: 0 })

        const after = yield* sessions.get(ff.id)
        expect(readEngagementBinding(after.metadata)?.engagementId).toBe(engagementId)
      } finally {
        if (savedPath === undefined) delete process.env.PATH
        else process.env.PATH = savedPath
        if (savedExtraPath === undefined) delete process.env.ARGUS_EXTRA_PATH
        else process.env.ARGUS_EXTRA_PATH = savedExtraPath
        try {
          db?.close()
        } catch {}
        rmSync(scratch, { recursive: true, force: true })
        clearAutoBriefCache()
        resetSessionBindingCache()
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
      }
    }),
  180_000,
)

// Runtime gate bypass coverage: structured output, disabled prompt enrichment,
// fresh-brief failure and stale-brief fallback must not allow clean completion.
it.instance(
  "[M7] free-flow runtime gate covers structured output, disabled auto brief and unavailable state",
  () =>
    Effect.gen(function* () {
      const { llm } = yield* useServerConfig(providerCfg)
      const scratch = mkdtempSync(path.join(tmpdir(), "argus-m7-gate-bypass-"))
      const workers = path.join(PROJECT_ROOT, "argus-workers")
      const dbPath = path.join(scratch, "engagement.db")
      const target = "https://m7-gate-bypass.example.test"
      const findingId = "find-m7-bypass-sqli"
      const objective = "Investigate the authorized target for security weaknesses"
      const baseEnv = Object.fromEntries(
        Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
      )
      const env: Record<string, string> = {
        ...baseEnv,
        ARGUS_MODE: "1",
        ARGUS_LOCAL_MODE: "1",
        ARGUS_RUN_DB: dbPath,
        ARGUS_SPEC_DB: dbPath,
        ARGUS_CONTINUITY_DB: path.join(scratch, "journal.db"),
        ARGUS_COLLABORATION_DB: path.join(scratch, "collab.db"),
        ARGUS_DATA_DIR: path.join(scratch, "data"),
        ARGUS_OBJECTIVE: objective,
        ARGUS_AUTO_BRIEF: "1",
        ARGUS_AUTO_BRIEF_CACHE_MS: "120000",
        ARGUS_DELEGATION_CONFIG: path.join(scratch, "none.yaml"),
        ARGUS_DELEGATION_MAX_DEPTH: "3",
        ARGUS_DELEGATION_MAX_DIRECT_CHILDREN: "5",
      }
      const realPython = resolveTestPython(env, workers)
      env.ARGUS_PYTHON = realPython
      const modified = [
        "ARGUS_MODE",
        "ARGUS_PYTHON",
        "ARGUS_LOCAL_MODE",
        "ARGUS_RUN_DB",
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_COLLABORATION_DB",
        "ARGUS_DATA_DIR",
        "ARGUS_OBJECTIVE",
        "ARGUS_AUTO_BRIEF",
        "ARGUS_AUTO_BRIEF_CACHE_MS",
        "ARGUS_DELEGATION_CONFIG",
        "ARGUS_DELEGATION_MAX_DEPTH",
        "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN",
      ]
      const previous = new Map(modified.map((key) => [key, process.env[key]]))
      for (const key of modified) process.env[key] = env[key]
      let db: SqliteDatabase | undefined
      const savedPath = process.env.PATH
      const savedExtraPath = process.env.ARGUS_EXTRA_PATH
      try {
        clearAutoBriefCache()
        resetSessionBindingCache()
        const setupScript = `
import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_engagement
db = Path(sys.argv[1])
target = sys.argv[2]
finding_id = sys.argv[3]
eng = run_engagement.create_engagement(target, org_id="local", db_path=db)
now = "2026-12-31T10:00:00+00:00"
conn = sqlite3.connect(str(db))
conn.execute(
    "INSERT INTO findings (id, engagement_id, type, title, severity, confidence, endpoint, evidence, source_tool, status, verified, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    (finding_id, eng, "sql-injection", "Reflected SQL injection", "HIGH", 0.8, target + "/search", json.dumps({"evidence_file": "/tmp/argus-m7-bypass.json"}), "nuclei", "PENDING", 0, now, now),
)
conn.commit()
conn.close()
print(json.dumps({"engagement_id": eng}))
`
        const setupRun = Bun.spawnSync(
          [realPython, "-c", setupScript, dbPath, target, findingId],
          { cwd: workers, env, stdout: "pipe", stderr: "pipe" },
        )
        if (setupRun.exitCode !== 0) {
          throw new Error(`M7 bypass setup failed: ${Buffer.from(setupRun.stderr).toString("utf8")}`)
        }
        const setup = JSON.parse(
          Buffer.from(setupRun.stdout).toString("utf8").trim().split("\n").at(-1) ?? "{}",
        )
        const engagementId = String(setup.engagement_id || "")
        expect(engagementId.length).toBeGreaterThan(10)
        db = new SqliteDatabase(dbPath)
        const prompt = yield* SessionPrompt.Service
        const sessions = yield* Session.Service
        const createBoundSession = (title: string) =>
          sessions.create({
            title,
            agent: "authority-coordinator",
            permission: [{ permission: "*", pattern: "*", action: "allow" }],
            metadata: {
              "argus.engagement": {
                engagementId,
                target,
                boundAt: Date.now(),
                source: "freeform" as const,
              },
            },
          })
        const finalText = (result: SessionV1.WithParts) =>
          result.parts
            .filter((part): part is SessionV1.TextPart => part.type === "text" && !part.synthetic)
            .map((part) => part.text)
            .join("\n")
        const modelHits = (hits: Array<{ body?: unknown }>, from: number) =>
          hits
            .slice(from)
            .filter((hit) => !JSON.stringify(hit.body ?? {}).includes("Generate a title for this conversation"))

        // 1 + 2: structured JSON output with an unverified finding, while the
        // optional prompt brief is disabled (ARGUS_AUTO_BRIEF=0).
        process.env.ARGUS_AUTO_BRIEF = "0"
        process.env.ARGUS_PYTHON = realPython
        clearAutoBriefCache()
        const structuredSession = yield* createBoundSession("M7 bypass structured")
        const structuredHitsBefore = (yield* llm.hits).length
        for (let i = 0; i < 3; i += 1) {
          yield* llm.tool("StructuredOutput", { summary: "I confirmed the SQL injection." })
        }
        yield* prompt.prompt({
          sessionID: structuredSession.id,
          agent: "authority-coordinator",
          noReply: true,
          format: {
            type: "json_schema",
            schema: {
              type: "object",
              properties: { summary: { type: "string" } },
              required: ["summary"],
            },
            retryCount: 0,
          },
          parts: [{ type: "text", text: `Investigate ${target} for security weaknesses.` }],
        })
        const structuredResult = yield* prompt.loop({ sessionID: structuredSession.id })
        const structuredBodies = modelHits(yield* llm.hits, structuredHitsBefore)
          .map((hit) => JSON.stringify(hit.body ?? {}))
          .join("\n")
        expect(structuredBodies).toContain("Runtime free-flow gate")
        expect(structuredBodies).toContain(findingId)
        expect(finalText(structuredResult)).toContain("Runtime free-flow gate: investigation not complete")
        expect(finalText(structuredResult)).not.toContain("I confirmed the SQL injection")
        if (structuredResult.info.role === "assistant") {
          expect(structuredResult.info.structured).toBeUndefined()
        }

        // 3 + 5: the initial prompt brief succeeds and is cached, then the
        // fresh gate lookup fails. The gate must not fall back to the stale
        // prompt brief; it publishes the unavailable-state limitation.
        process.env.ARGUS_AUTO_BRIEF = "1"
        const countFile = path.join(scratch, "brief-count")
        const flakyPython = path.join(scratch, "flaky-python.sh")
        writeFileSync(
          flakyPython,
          `#!/bin/sh
count_file='${countFile}'
n=$(cat "$count_file" 2>/dev/null || echo 0)
n=$((n+1))
printf '%s' "$n" > "$count_file"
if [ "$n" -eq 1 ]; then exec '${realPython}' "$@"; fi
echo 'fresh brief lookup failed' >&2
exit 1
`,
        )
        chmodSync(flakyPython, 0o755)
        process.env.ARGUS_PYTHON = flakyPython
        clearAutoBriefCache()
        resetSessionBindingCache()
        const staleSession = yield* createBoundSession("M7 bypass stale brief")
        const staleHitsBefore = (yield* llm.hits).length
        yield* llm.text("I confirmed the SQL injection.")
        yield* prompt.prompt({
          sessionID: staleSession.id,
          agent: "authority-coordinator",
          noReply: true,
          parts: [{ type: "text", text: `Investigate ${target} for security weaknesses.` }],
        })
        const staleResult = yield* prompt.loop({ sessionID: staleSession.id })
        expect(modelHits(yield* llm.hits, staleHitsBefore).length).toBeGreaterThan(0)
        expect(finalText(staleResult)).toContain("Runtime free-flow gate: authoritative state unavailable")
        expect(finalText(staleResult)).toContain("authoritative gate state unavailable")
        expect(finalText(staleResult)).toContain("not a verified completion")
        expect(finalText(staleResult)).not.toContain("I confirmed the SQL injection")

        // 4: both the initial and fresh brief lookups fail. The gate must
        // refuse clean completion and publish the limitation.
        const brokenPython = path.join(scratch, "broken-python.sh")
        writeFileSync(brokenPython, "#!/bin/sh\necho 'brief service down' >&2\nexit 1\n")
        chmodSync(brokenPython, 0o755)
        process.env.ARGUS_PYTHON = brokenPython
        clearAutoBriefCache()
        const brokenSession = yield* createBoundSession("M7 bypass both brief lookups fail")
        yield* llm.text("Investigation complete.")
        yield* prompt.prompt({
          sessionID: brokenSession.id,
          agent: "authority-coordinator",
          noReply: true,
          parts: [{ type: "text", text: `Investigate ${target} for security weaknesses.` }],
        })
        const brokenResult = yield* prompt.loop({ sessionID: brokenSession.id })
        expect(finalText(brokenResult)).toContain("Runtime free-flow gate: authoritative state unavailable")
        expect(finalText(brokenResult)).not.toContain("Investigation complete.")
      } finally {
        if (savedPath === undefined) delete process.env.PATH
        else process.env.PATH = savedPath
        if (savedExtraPath === undefined) delete process.env.ARGUS_EXTRA_PATH
        else process.env.ARGUS_EXTRA_PATH = savedExtraPath
        try {
          db?.close()
        } catch {}
        rmSync(scratch, { recursive: true, force: true })
        clearAutoBriefCache()
        resetSessionBindingCache()
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
      }
    }),
  240_000,
)

