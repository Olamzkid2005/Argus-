/**
 * Milestone 1 — corrective regression scenarios (Verifier R1–R14).
 *
 * These exercise the real TaskTool execution path with the real Session
 * service, so the identity a child is created with is observed by reading the
 * persisted session row, not by injecting an engagement id into ctx.extra.
 */
import { describe, expect } from "bun:test"
import { execFileSync } from "child_process"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Database } from "@opencode-ai/core/database/database"
import { Effect, Exit, Layer } from "effect"
import { Agent } from "../../src/agent/agent"
import { BackgroundJob } from "@/background/job"
import { EventV2Bridge } from "@/event-v2-bridge"
import { Config } from "@/config/config"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { Session } from "@/session/session"
import type { SessionPrompt } from "../../src/session/prompt"
import { MessageID, PartID, SessionID } from "../../src/session/schema"
import { SessionRunState } from "@/session/run-state"
import { SessionStatus } from "@/session/status"
import { TaskTool, type TaskPromptOps } from "../../src/tool/task"
import { resetRunEngagement } from "@/argus/engagement/run-context"
import { ENGAGEMENT_METADATA_KEY, resetSessionBindingCache } from "@/argus/engagement/session-binding"
import { Truncate } from "@/tool/truncate"
import { ToolRegistry } from "@/tool/registry"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { testEffect } from "../lib/effect"
import { ProviderV2 } from "@opencode-ai/core/provider"
import { PROJECT_ROOT } from "@/argus/shared/path"
import { resolveIntelligencePython } from "@/tool/argus-intelligence"

const ref = {
  providerID: ProviderV2.ID.make("test"),
  modelID: ProviderV2.ModelID.make("test-model"),
}

const layer = () =>
  Layer.mergeAll(
    Agent.defaultLayer,
    BackgroundJob.defaultLayer,
    EventV2Bridge.defaultLayer,
    Config.defaultLayer,
    CrossSpawnSpawner.defaultLayer,
    Session.defaultLayer,
    SessionRunState.defaultLayer,
    SessionStatus.defaultLayer,
    Truncate.defaultLayer,
    ToolRegistry.defaultLayer,
    Database.defaultLayer,
    RuntimeFlags.layer({ experimentalBackgroundSubagents: true }),
  )

const it = testEffect(layer())

function workersDir() {
  return join(PROJECT_ROOT, "argus-workers")
}

type Env = { dir: string; engagementId: string; restore: () => void }

function setupEnv(): Env {
  const dir = mkdtempSync(join(tmpdir(), "argus-m1-task-"))
  const saved = {
    ARGUS_RUN_DB: process.env.ARGUS_RUN_DB,
    ARGUS_DATA_DIR: process.env.ARGUS_DATA_DIR,
    ARGUS_LOCAL_MODE: process.env.ARGUS_LOCAL_MODE,
  }
  const env: Record<string, string> = {
    ...Object.fromEntries(Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][]),
    ARGUS_RUN_DB: join(dir, "engagement.db"),
    ARGUS_DATA_DIR: join(dir, "data"),
    ARGUS_LOCAL_MODE: "1",
  }
  const python = resolveIntelligencePython(env as Record<string, string>, workersDir())
  env.ARGUS_PYTHON = python
  process.env.ARGUS_RUN_DB = env.ARGUS_RUN_DB
  process.env.ARGUS_DATA_DIR = env.ARGUS_DATA_DIR
  process.env.ARGUS_LOCAL_MODE = "1"
  delete process.env.ARGUS_ENGAGEMENT_ID
  const stdout = execFileSync(
    python,
    [join(workersDir(), "tools", "run_engagement.py"), "--target", "https://app.example.test", "--json"],
    { cwd: workersDir(), env, encoding: "utf-8" },
  )
  const engagementId = String(JSON.parse(stdout).engagement_id)
  return {
    dir,
    engagementId,
    restore: () => {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      resetRunEngagement()
      resetSessionBindingCache()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

const seed = Effect.fn("TaskEngagementTest.seed")(function* (title: string, metadata?: Record<string, unknown>) {
  const session = yield* Session.Service
  const chat = yield* session.create({ title, ...(metadata ? { metadata } : {}) })
  const user = yield* session.updateMessage({
    id: MessageID.ascending(),
    role: "user",
    sessionID: chat.id,
    agent: "build",
    model: ref,
    time: { created: Date.now() },
  })
  const assistant: SessionV1.Assistant = {
    id: MessageID.ascending(),
    role: "assistant",
    parentID: user.id,
    sessionID: chat.id,
    mode: "build",
    agent: "build",
    cost: 0,
    path: { cwd: "/tmp", root: "/tmp" },
    tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
    modelID: ref.modelID,
    providerID: ref.providerID,
    time: { created: Date.now() },
  }
  yield* session.updateMessage(assistant)
  return { chat, assistant }
})

function reply(input: SessionPrompt.PromptInput, text: string): SessionV1.WithParts {
  const id = MessageID.ascending()
  return {
    info: {
      id,
      role: "assistant",
      parentID: input.messageID ?? MessageID.ascending(),
      sessionID: input.sessionID,
      mode: input.agent ?? "general",
      agent: input.agent ?? "general",
      cost: 0,
      path: { cwd: "/tmp", root: "/tmp" },
      tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
      modelID: ref.modelID,
      providerID: ref.providerID,
      time: { created: Date.now() },
      finish: "stop",
    },
    parts: [{ id: PartID.ascending(), messageID: id, sessionID: input.sessionID, type: "text", text }],
  }
}

function stubOps(seen?: { prompts: SessionPrompt.PromptInput[] }): TaskPromptOps {
  return {
    cancel: () => Effect.void,
    resolvePromptParts: (template) => Effect.succeed([{ type: "text" as const, text: template }]),
    prompt: (input) =>
      Effect.sync(() => {
        seen?.prompts.push(input)
        return reply(input, "done")
      }),
  }
}

function ctxFor(chat: SessionID, assistant: MessageID, ops: TaskPromptOps) {
  return {
    sessionID: chat,
    messageID: assistant,
    agent: "build",
    abort: new AbortController().signal,
    // NOTE: no engagementId in extra — the tool must resolve it from the session.
    extra: { promptOps: ops, bypassAgentCheck: true },
    messages: [],
    metadata: () => Effect.void,
    ask: () => Effect.void,
  }
}

describe("milestone 1 corrective — task engagement identity", () => {
  it.instance("1. an ordinary unbound session can still spawn a general-purpose subagent", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("Ordinary")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const result = yield* def.execute(
        { description: "Normal work", prompt: "Do normal work", subagent_type: "general" },
        ctxFor(chat.id, assistant.id, stubOps()),
      )
      expect(result.metadata.state).toBe("completed")
      const child = yield* sessions.get(SessionID.make(String(result.metadata.sessionId)))
      // No engagement binding was attached to the child.
      expect((child.metadata ?? {})[ENGAGEMENT_METADATA_KEY]).toBeUndefined()
      expect(String(result.metadata.engagementId ?? "")).toBe("")
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("2. a valid-looking but nonexistent engagement id cannot spawn a security child", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      // Bind a valid-looking UUID that does not exist in the store.
      const { chat, assistant } = yield* seed("Nonexistent", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: "4df99e49-5b78-4a2a-998d-37863b1ab9c4",
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const exit = yield* def
        .execute({ description: "Child", prompt: "work", subagent_type: "general" }, ctxFor(chat.id, assistant.id, stubOps()))
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      // No child session was created.
      const children = yield* sessions.children(chat.id)
      expect(children.length).toBe(0)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("3. malformed engagement metadata cannot silently fall back to unbound", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("Malformed", {
        [ENGAGEMENT_METADATA_KEY]: { engagementId: "not-an-id", target: "" },
      })
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const exit = yield* def
        .execute({ description: "Child", prompt: "work", subagent_type: "general" }, ctxFor(chat.id, assistant.id, stubOps()))
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      expect((yield* sessions.children(chat.id)).length).toBe(0)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("4. a store lookup failure does not let a security child run untracked", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("StoreDown")
      // Bind a real engagement, then point the Python helper at a broken path so
      // the lookup fails.
      const binding = { engagementId: env.engagementId, target: "https://app.example.test" }
      yield* sessions.setMetadata({
        sessionID: chat.id,
        metadata: {
          [ENGAGEMENT_METADATA_KEY]: { ...binding, boundAt: Date.now(), source: "assess" },
        },
      })
      const savedPython = process.env.ARGUS_PYTHON
      process.env.ARGUS_PYTHON = "/nonexistent/python-binary-xyz"
      resetSessionBindingCache()
      try {
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const exit = yield* def
          .execute({ description: "Child", prompt: "work", subagent_type: "general" }, ctxFor(chat.id, assistant.id, stubOps()))
          .pipe(Effect.exit)
        expect(Exit.isFailure(exit)).toBe(true)
        expect((yield* sessions.children(chat.id)).length).toBe(0)
      } finally {
        if (savedPython === undefined) delete process.env.ARGUS_PYTHON
        else process.env.ARGUS_PYTHON = savedPython
        resetSessionBindingCache()
      }
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("5. a TaskTool-spawned child persists the validated engagement binding", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("Bound", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const result = yield* def.execute(
        { description: "Bound child", prompt: "work", subagent_type: "general" },
        ctxFor(chat.id, assistant.id, stubOps()),
      )
      expect(result.metadata.state).toBe("completed")
      const child = yield* sessions.get(SessionID.make(String(result.metadata.sessionId)))
      const stored = (child.metadata ?? {})[ENGAGEMENT_METADATA_KEY] as Record<string, unknown>
      expect(String(stored?.engagementId ?? "")).toBe(env.engagementId)
      expect(stored?.source).toBe("inherit")
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("6. a grandchild created through TaskTool retains the binding", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("Grandparent", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const result = yield* def.execute(
        { description: "Child", prompt: "work", subagent_type: "general" },
        ctxFor(chat.id, assistant.id, stubOps()),
      )
      const child = yield* sessions.get(SessionID.make(String(result.metadata.sessionId)))
      // The child now spawns a grandchild — its own binding must carry through.
      const childUser = yield* sessions.updateMessage({
        id: MessageID.ascending(),
        role: "user",
        sessionID: child.id,
        agent: "general",
        model: ref,
        time: { created: Date.now() },
      })
      const childAssistant: SessionV1.Assistant = {
        id: MessageID.ascending(),
        role: "assistant",
        parentID: childUser.id,
        sessionID: child.id,
        mode: "general",
        agent: "general",
        cost: 0,
        path: { cwd: "/tmp", root: "/tmp" },
        tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
        modelID: ref.modelID,
        providerID: ref.providerID,
        time: { created: Date.now() },
      }
      yield* sessions.updateMessage(childAssistant)
      const grand = yield* def.execute(
        { description: "Grandchild", prompt: "work", subagent_type: "general" },
        ctxFor(child.id, childAssistant.id, stubOps()),
      )
      const grandSession = yield* sessions.get(SessionID.make(String(grand.metadata.sessionId)))
      const stored = (grandSession.metadata ?? {})[ENGAGEMENT_METADATA_KEY] as Record<string, unknown>
      expect(String(stored?.engagementId ?? "")).toBe(env.engagementId)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("7. an unbound session cannot supervise another engagement's task", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("Caller-Unbound")
      const { chat: other, assistant: otherAssistant } = yield* seed("Owner", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const started = yield* def.execute(
        { description: "Owned child", prompt: "work", subagent_type: "general", background: true },
        ctxFor(other.id, otherAssistant.id, stubOps()),
      )
      const childTask = String((started.metadata as any).sessionId)
      const exit = yield* def
        .execute({ action: "inspect", task_id: childTask }, ctxFor(chat.id, assistant.id, stubOps()))
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        expect(String(exit.cause)).toContain("no engagement is bound to this session")
      }
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("8. a session cannot supervise a task belonging to an unrelated parent", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const binding = {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      }
      const { chat: owner, assistant: ownerAssistant } = yield* seed("Owner2", binding)
      const { chat: intruder, assistant: intruderAssistant } = yield* seed("Intruder", binding)
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const started = yield* def.execute(
        { description: "Owned child 2", prompt: "work", subagent_type: "general", background: true },
        ctxFor(owner.id, ownerAssistant.id, stubOps()),
      )
      const childTask = String((started.metadata as any).sessionId)
      // Same engagement, different parent: must still be refused.
      const exit = yield* def
        .execute({ action: "inspect", task_id: childTask }, ctxFor(intruder.id, intruderAssistant.id, stubOps()))
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        expect(String(exit.cause)).toContain("not a child or descendant")
      }
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("R15.1 an unrelated unbound session cannot retrieve a completed task's result", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat: owner, assistant: ownerAssistant } = yield* seed("Owner", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const { chat: stranger, assistant: strangerAssistant } = yield* seed("Stranger")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const started = yield* def.execute(
        { description: "Owned child", prompt: "work", subagent_type: "general", background: true },
        ctxFor(owner.id, ownerAssistant.id, stubOps()),
      )
      const taskId = String((started.metadata as any).sessionId)
      const exit = yield* def
        .execute(
          { description: "Owned child", prompt: "work", subagent_type: "general", task_id: taskId, retrieve: true },
          ctxFor(stranger.id, strangerAssistant.id, stubOps()),
        )
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        expect(String(exit.cause)).toContain("refusing to access task")
      }
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("R15.2 an unrelated session cannot wait on another session's running task", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const { chat: owner, assistant: ownerAssistant } = yield* seed("Owner", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const { chat: stranger, assistant: strangerAssistant } = yield* seed("Stranger", {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      })
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const started = yield* def.execute(
        { description: "Owned child", prompt: "work", subagent_type: "general", background: true },
        ctxFor(owner.id, ownerAssistant.id, stubOps()),
      )
      const taskId = String((started.metadata as any).sessionId)
      const exit = yield* def
        .execute(
          { description: "other", prompt: "work", subagent_type: "general", task_id: taskId, wait_timeout_ms: 0 },
          ctxFor(stranger.id, strangerAssistant.id, stubOps()),
        )
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        expect(String(exit.cause)).toContain("refusing to access task")
      }
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("R15.3 a different parent in the same engagement cannot retrieve or extend the task", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const binding = (source: string) => ({
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source,
        },
      })
      const { chat: owner, assistant: ownerAssistant } = yield* seed("Owner", binding("assess"))
      const { chat: sibling, assistant: siblingAssistant } = yield* seed("Sibling", binding("assess"))
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const started = yield* def.execute(
        { description: "Owned child", prompt: "work", subagent_type: "general", background: true },
        ctxFor(owner.id, ownerAssistant.id, stubOps()),
      )
      const taskId = String((started.metadata as any).sessionId)
      // Retrieve
      const retrieve = yield* def
        .execute(
          { description: "Owned child", prompt: "work", subagent_type: "general", task_id: taskId, retrieve: true },
          ctxFor(sibling.id, siblingAssistant.id, stubOps()),
        )
        .pipe(Effect.exit)
      expect(Exit.isFailure(retrieve)).toBe(true)
      // Extend / re-prompt the existing child session
      const extend = yield* def
        .execute(
          { description: "different work", prompt: "more", subagent_type: "general", task_id: taskId },
          ctxFor(sibling.id, siblingAssistant.id, stubOps()),
        )
        .pipe(Effect.exit)
      expect(Exit.isFailure(extend)).toBe(true)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("R21. an owned task with malformed engagement metadata is refused, not treated as unbound", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const binding = {
        [ENGAGEMENT_METADATA_KEY]: {
          engagementId: env.engagementId,
          target: "https://app.example.test",
          boundAt: Date.now(),
          source: "assess",
        },
      }
      const { chat: owner, assistant: ownerAssistant } = yield* seed("Owner", binding)
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const started = yield* def.execute(
        { description: "Owned child", prompt: "work", subagent_type: "general", background: true },
        ctxFor(owner.id, ownerAssistant.id, stubOps()),
      )
      const taskId = String((started.metadata as any).sessionId)
      // Corrupt the child session's binding: present, but malformed.
      const child = yield* sessions.get(SessionID.make(taskId))
      yield* sessions.setMetadata({
        sessionID: child.id,
        metadata: { ...(child.metadata ?? {}), [ENGAGEMENT_METADATA_KEY]: { engagementId: "not-an-id", target: "" } },
      })
      resetSessionBindingCache()
      const exit = yield* def
        .execute(
          { description: "Owned child", prompt: "work", subagent_type: "general", task_id: taskId, retrieve: true },
          ctxFor(owner.id, ownerAssistant.id, stubOps()),
        )
        .pipe(Effect.exit)
      expect(Exit.isFailure(exit)).toBe(true)
      if (Exit.isFailure(exit)) {
        // Fails for the binding, not for ownership: the owner IS the parent.
        expect(String(exit.cause)).not.toContain("not owned by this session")
        expect(String(exit.cause)).toMatch(/not a UUID|engagement|does not exist|binding/i)
      }
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })
})
