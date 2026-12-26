import { describe, expect } from "bun:test"
import { execFileSync } from "child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "fs"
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
import { ArgusCollaborationTool } from "@/tool/argus-collaboration"
import { callCollaborationLifecycle } from "@/argus/engagement/collaboration-lifecycle"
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

function pythonBin(env: Record<string, string | undefined> = process.env) {
  return resolveIntelligencePython({ ...process.env, ...env } as Record<string, string>, workersDir())
}

type TestEnv = {
  dir: string
  env: Record<string, string>
  engagementId: string
  restore: () => void
}

function setupEnv(): TestEnv {
  const dir = mkdtempSync(join(tmpdir(), "argus-task-supervision-"))
  const saved = {
    ARGUS_RUN_DB: process.env.ARGUS_RUN_DB,
    ARGUS_DATA_DIR: process.env.ARGUS_DATA_DIR,
    ARGUS_LOCAL_MODE: process.env.ARGUS_LOCAL_MODE,
    ARGUS_ENGAGEMENT_ID: process.env.ARGUS_ENGAGEMENT_ID,
  }
  const env: Record<string, string> = {
    ...Object.fromEntries(Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][]),
    ARGUS_RUN_DB: join(dir, "engagement.db"),
    ARGUS_DATA_DIR: join(dir, "data"),
    ARGUS_LOCAL_MODE: "1",
  }
  const python = pythonBin(env)
  env.ARGUS_PYTHON = python
  process.env.ARGUS_RUN_DB = env.ARGUS_RUN_DB
  process.env.ARGUS_DATA_DIR = env.ARGUS_DATA_DIR
  process.env.ARGUS_LOCAL_MODE = "1"
  process.env.ARGUS_PYTHON = python
  delete process.env.ARGUS_ENGAGEMENT_ID
  const stdout = execFileSync(
    python,
    [join(workersDir(), "tools", "run_engagement.py"), "--target", "https://app.example.test", "--json"],
    { cwd: workersDir(), env, encoding: "utf-8" },
  )
  const engagementId = String(JSON.parse(stdout).engagement_id)
  return {
    dir,
    env,
    engagementId,
    restore: () => {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

function bridge(env: Record<string, string>, command: string, payload: Record<string, unknown>): Record<string, any> {
  const stdout = execFileSync(
    env.ARGUS_PYTHON ?? pythonBin(env),
    [join(workersDir(), "tools", "subagent_supervision.py"), command, "--json"],
    { cwd: workersDir(), env, input: JSON.stringify(payload), encoding: "utf-8" },
  )
  return JSON.parse(stdout)
}

function investigationBridge(
  env: Record<string, string>,
  command: string,
  payload: Record<string, unknown>,
): Record<string, any> {
  const stdout = execFileSync(
    env.ARGUS_PYTHON ?? pythonBin(env),
    [join(workersDir(), "tools", "investigation_supervision.py"), command, "--json"],
    { cwd: workersDir(), env, input: JSON.stringify(payload), encoding: "utf-8" },
  )
  return JSON.parse(stdout)
}

function supervisionPayload(output: string): Record<string, any> {
  const match = output.match(/<task_supervision[^>]*>([\s\S]*?)<\/task_supervision>/)
  if (!match) throw new Error(`no supervision payload in output: ${output}`)
  return JSON.parse(match[1])
}

const seed = Effect.fn("TaskSupervisionTest.seed")(function* (title = "Pinned") {
  const session = yield* Session.Service
  const chat = yield* session.create({ title })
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
      modelID: input.model?.modelID ?? ref.modelID,
      providerID: input.model?.providerID ?? ref.providerID,
      time: { created: Date.now() },
      finish: "stop",
    },
    parts: [
      {
        id: PartID.ascending(),
        messageID: id,
        sessionID: input.sessionID,
        type: "text",
        text,
      },
    ],
  }
}

function stubOps(opts?: {
  onPrompt?: (input: SessionPrompt.PromptInput) => void
  onCancel?: (sessionID: SessionID) => void
  text?: string
}): TaskPromptOps {
  return {
    cancel: (sessionID) =>
      Effect.sync(() => {
        opts?.onCancel?.(sessionID)
      }),
    resolvePromptParts: (template) => Effect.succeed([{ type: "text" as const, text: template }]),
    prompt: (input) =>
      Effect.sync(() => {
        opts?.onPrompt?.(input)
        return reply(input, opts?.text ?? "done")
      }),
  }
}

async function waitFor<T>(
  read: () => T | Promise<T>,
  accept: (value: T) => boolean,
  timeoutMs = 30_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs
  let value = await read()
  while (!accept(value) && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100))
    value = await read()
  }
  return value
}

/**
 * Bind the engagement to the session's own metadata (Milestone 1).
 *
 * The engagement identity for a session is the validated binding persisted in
 * `Session.metadata["argus.engagement"]`; the env/global/disk fallbacks are no
 * longer identity sources, so tests establish the binding explicitly here.
 */
type SessionMetadataWriter = {
  setMetadata(input: { sessionID: SessionID; metadata: Record<string, any> }): Effect.Effect<void, unknown>
}

const bindEngagement = Effect.fn("TaskSupervisionTest.bindEngagement")(function* (
  sessions: SessionMetadataWriter,
  sessionID: SessionID,
  engagementId: string,
  target: string,
) {
  yield* sessions.setMetadata({
    sessionID,
    metadata: {
      "argus.engagement": {
        engagementId,
        target,
        boundAt: Date.now(),
        source: "assess",
      },
    },
  })
})

function ctxFor(chat: SessionID, assistant: MessageID, engagementId: string, ops: TaskPromptOps, extra: Record<string, any> = {}) {
  return {
    sessionID: chat,
    messageID: assistant,
    agent: "build",
    abort: new AbortController().signal,
    extra: { promptOps: ops, engagementId, bypassAgentCheck: true, ...extra },
    messages: [],
    metadata: () => Effect.void,
    ask: () => Effect.void,
  }
}

describe("tool.task supervision actions", () => {
  it.instance("lists, inspects, redirects, checkpoints and terminates a child through the Python store", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const background = yield* BackgroundJob.Service
      const { chat, assistant } = yield* seed()
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const taskId = "ses_controltask"
      const started = bridge(env.env, "start", {
        engagement_id: env.engagementId,
        task_id: taskId,
        parent_agent_id: chat.id,
        child_agent_id: taskId,
        agent: "general",
        objective: "Probe partner API",
      })
      expect(started.stored).toBe(true)
      bridge(env.env, "progress", {
        engagement_id: env.engagementId,
        task_id: taskId,
        snapshot: {
          new_evidence: ["EVIDENCE: partner login endpoint"],
          findings: ["FINDING: JWT confusion on partner profile"],
          current_hypothesis: "HS256 key confusion",
          next_proposed_action: "Use jwt_tool key confusion",
        },
      })

      const list = yield* def.execute({ action: "list" }, ctxFor(chat.id, assistant.id, env.engagementId, stubOps()))
      expect(list.metadata.action).toBe("list")
      const listed = supervisionPayload(list.output)
      expect(listed.subagents.some((item: any) => item.task_id === taskId)).toBe(true)

      const inspect = yield* def.execute(
        { action: "inspect", task_id: taskId },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps()),
      )
      expect(inspect.metadata.state).toBe("completed")
      const state = supervisionPayload(inspect.output)
      expect(state.found).toBe(true)
      expect(state.progress.current_hypothesis).toBe("HS256 key confusion")
      expect(state.progress.new_evidence.some((item: string) => item.includes("partner login endpoint"))).toBe(true)

      const findings = yield* def.execute(
        { action: "findings", task_id: taskId },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps()),
      )
      const found = supervisionPayload(findings.output)
      expect(found.new_evidence.some((item: string) => item.includes("partner login endpoint"))).toBe(true)
      expect(found.findings.some((item: string) => item.includes("JWT confusion"))).toBe(true)

      const history = yield* def.execute(
        { action: "history", task_id: taskId },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps()),
      )
      expect(supervisionPayload(history.output).found).toBe(true)

      const checkpoint = yield* def.execute(
        { action: "checkpoint", task_id: taskId, reason: "parent checkpoint" },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps()),
      )
      const saved = supervisionPayload(checkpoint.output)
      expect(saved.saved).toBe(true)
      expect(saved.id).toBeTruthy()

      let redirectedTo: SessionID | undefined
      let redirectText = ""
      const ops = stubOps({
        onPrompt: (input) => {
          redirectedTo = input.sessionID
          redirectText = input.parts.map((part: any) => part.text ?? "").join("\n")
        },
      })
      const redirect = yield* def.execute(
        { action: "redirect", task_id: taskId, instruction: "Focus on the partner profile endpoint", reason: "priority" },
        ctxFor(chat.id, assistant.id, env.engagementId, ops),
      )
      expect(redirect.metadata.action).toBe("redirect")
      expect(supervisionPayload(redirect.output).recorded).toBe(true)
      yield* Effect.sleep("100 millis")
      expect(redirectedTo).toBe(taskId as SessionID)
      expect(redirectText).toContain("[PARENT REDIRECT] Focus on the partner profile endpoint")

      let cancelledSession: SessionID | undefined
      const terminate = yield* def.execute(
        { action: "terminate", task_id: taskId, reason: "operator_terminated", detail: "enough" },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps({ onCancel: (id) => (cancelledSession = id) })),
      )
      const stopped = supervisionPayload(terminate.output)
      expect(stopped.termination.terminated).toBe(true)
      expect(stopped.termination.status).toBe("cancelled")
      expect(stopped.checkpoint.saved).toBe(true)
      expect(cancelledSession).toBe(taskId as SessionID)
      const after = yield* def.execute(
        { action: "inspect", task_id: taskId },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps()),
      )
      expect(supervisionPayload(after.output).lifecycle.status).toBe("cancelled")
      expect(supervisionPayload(after.output).progress.new_evidence.some((item: string) => item.includes("partner login endpoint"))).toBe(true)

      // Redirecting a terminal child is refused and must not send a prompt that
      // could restart the finished session.
      let postTerminalPrompts = 0
      const postTerminal = yield* def.execute(
        { action: "redirect", task_id: taskId, instruction: "Do not restart this child" },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps({ onPrompt: () => { postTerminalPrompts += 1 } })),
      )
      expect(supervisionPayload(postTerminal.output).recorded).toBe(false)
      yield* Effect.sleep("100 millis")
      expect(postTerminalPrompts).toBe(0)
      yield* sessions.get(chat.id)
      yield* background.get(taskId)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("replaces a child with a handover, inherited authorization and limits, and blocks duplicates", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const background = yield* BackgroundJob.Service
      const { chat, assistant } = yield* seed()
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const oldTask = "ses_oldtask"
      investigationBridge(env.env, "goal-set", {
        engagement_id: env.engagementId,
        objective: "Find the 4 flags in this public lab",
        target: "https://app.example.test",
      })
      investigationBridge(env.env, "objective-create", {
        engagement_id: env.engagementId,
        objective_id: `${env.engagementId}:obj-replace`,
        description: "Verify partner JWT confusion",
        kind: "vulnerability",
      })
      const auth = { scope: ["https://app.example.test"], parent_session: chat.id }
      bridge(env.env, "start", {
        engagement_id: env.engagementId,
        task_id: oldTask,
        parent_agent_id: chat.id,
        child_agent_id: oldTask,
        agent: "general",
        objective: "Test partner JWT",
        authorization: auth,
        limits: { stagnation_seconds: 9, hard_runtime_seconds: 42, checkpoint_grace_seconds: 3 },
      })
      const trackedOld = yield* Effect.promise(() =>
        callCollaborationLifecycle("register", {
          engagement_id: env.engagementId,
          session_id: oldTask,
          parent_session_id: String(chat.id),
          objective: "Test partner JWT",
          role: "general",
          reason: "Tracked replacement test",
          execution_mode: "tui",
          agent: "general",
          task_type: "tui_task",
        }),
      )
      expect(trackedOld.success).toBe(true)
      expect(trackedOld.status).toBe("created")
      bridge(env.env, "progress", {
        engagement_id: env.engagementId,
        task_id: oldTask,
        snapshot: {
          new_evidence: ["EVIDENCE: old clue from partner token"],
          findings: ["FINDING: HS256 confusion"],
          next_proposed_action: "Try RS256 key leak",
        },
      })

      let replacementPrompt = ""
      let replacementSession: SessionID | undefined
      const ops = stubOps({
        text: "replacement done\nEVIDENCE: RS256 clue\nFINDING: RS256 key leak",
        onPrompt: (input) => {
          replacementSession = input.sessionID
          replacementPrompt = input.parts.map((part: any) => part.text ?? "").join("\n")
        },
      })
      const result = yield* def.execute(
        {
          action: "replace",
          task_id: oldTask,
          subagent_type: "general",
          description: "Continue partner JWT with RS256",
          prompt: "Check the RS256 key exposure next",
        },
        ctxFor(chat.id, assistant.id, env.engagementId, ops),
      )
      expect(result.metadata.action).toBe("replace")
      expect(result.metadata.replacementOf).toBe(oldTask as SessionID)
      expect(result.metadata.state).toBe("running")
      const newTask = String(result.metadata.sessionId)
      expect(newTask).not.toBe(oldTask)
      const payload = supervisionPayload(result.output)
      expect(payload.old_task_id).toBe(oldTask)
      expect(payload.new_task_id).toBe(newTask)
      expect(payload.handover.available).toBe(true)
      expect(payload.handover_text_preview).toContain("Find the 4 flags in this public lab")
      expect(payload.handover_text_preview).toContain("old clue from partner token")

      const waited = yield* background.wait({ id: newTask, timeout: 10_000 })
      expect(waited.timedOut).toBe(false)
      expect(waited.info?.status).toBe("completed")
      expect(replacementSession).toBe(newTask as SessionID)
      expect(replacementPrompt).toContain("Replacement handover")
      expect(replacementPrompt).toContain("Find the 4 flags in this public lab")
      expect(replacementPrompt).toContain("EVIDENCE: old clue from partner token")
      expect(replacementPrompt).toContain("Do not repeat completed tasks")
      expect(replacementPrompt).toContain("Check the RS256 key exposure next")
      const child = yield* sessions.get(newTask as SessionID)
      expect(child.parentID).toBe(chat.id)

      const oldCollab = yield* Effect.promise(() =>
        waitFor(
          () =>
            callCollaborationLifecycle("lookup", {
              engagement_id: env.engagementId,
              session_id: oldTask,
            }),
          (result) => result.agent?.status === "cancelled",
        ),
      )
      expect(oldCollab.agent?.status).toBe("cancelled")
      const newCollab = yield* Effect.promise(() =>
        waitFor(
          () =>
            callCollaborationLifecycle("lookup", {
              engagement_id: env.engagementId,
              session_id: newTask,
            }),
          (result) => result.agent?.status === "completed",
        ),
      )
      expect(newCollab.agent?.status).toBe("completed")
      const oldState = bridge(env.env, "state", { engagement_id: env.engagementId, task_id: oldTask })
      expect(oldState.lifecycle.status).toBe("replaced")
      expect(oldState.lifecycle.replaced_by).toBe(newTask)
      expect(oldState.lifecycle.termination_reason).toBe("replaced")
      const newState = bridge(env.env, "state", { engagement_id: env.engagementId, task_id: newTask })
      expect(newState.lifecycle.replacement_of).toBe(oldTask)
      expect(newState.lifecycle.metadata.authorization).toEqual(auth)
      expect(newState.lifecycle.metadata.limits.stagnation_seconds).toBe(9)
      expect(newState.lifecycle.metadata.limits.hard_runtime_seconds).toBe(42)
      expect(newState.progress.new_evidence).toContain("RS256 clue")

      const duplicate = yield* def.execute(
        { action: "replace", task_id: oldTask, subagent_type: "general", description: "Duplicate replacement" },
        ctxFor(chat.id, assistant.id, env.engagementId, stubOps()),
      )
      expect(duplicate.metadata.state).toBe("error")
      const blocked = supervisionPayload(duplicate.output)
      expect(blocked.allowed).toBe(false)
      expect(String(blocked.reason)).toContain("duplicate")
      const children = yield* sessions.children(chat.id)
      expect(children.filter((item) => item.id === newTask)).toHaveLength(1)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  }, 240_000)

  it.instance("normal task run records supervision start and final progress snapshot", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed()
      const tool = yield* TaskTool
      const def = yield* tool.init()
      // Milestone 1: the session's own binding is the engagement identity.
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      let childTask = ""
      let childPrompt = ""
      const ops = stubOps({
        text: "EVIDENCE: partner token has tenant_id\nFINDING: JWT confusion on partner profile",
        onPrompt: (input) => {
          childTask = String(input.sessionID)
          childPrompt = input.parts.map((part: any) => part.text ?? "").join("\n")
        },
      })
      const result = yield* def.execute(
        {
          description: "Probe partner JWT",
          prompt: "Inspect the partner token flow",
          subagent_type: "general",
          heartbeat_ms: 200,
          evaluation_interval_ms: 200,
        },
        {
          sessionID: chat.id,
          messageID: assistant.id,
          agent: "build",
          abort: new AbortController().signal,
          extra: { promptOps: ops },
          messages: [],
          metadata: () => Effect.void,
          ask: () => Effect.void,
        },
      )
      expect(result.metadata.state).toBe("completed")
      expect(childTask).toBeTruthy()
      expect(String(result.metadata.sessionId)).toBe(childTask)
      // R9: the coordination note reflects the child's EFFECTIVE permissions.
      // The general role has no `task` allow rule and the task tool passes
      // `task: false`, so the child genuinely cannot delegate and the note says
      // so (the old unconditional "you may spawn" text was wrong).
      expect(childPrompt).toContain("does not delegate")
      expect(childPrompt).toContain("argus-collaboration")
      expect(childPrompt).toContain(env.engagementId)
      const state = yield* Effect.promise(() =>
        waitFor(
          () => bridge(env.env, "state", { engagement_id: env.engagementId, task_id: childTask }),
          (value) =>
            value.found === true &&
            Array.isArray(value.progress?.new_evidence) &&
            value.progress.new_evidence.includes("partner token has tenant_id"),
        ),
      )
      expect(state.found).toBe(true)
      expect(state.progress.new_evidence).toContain("partner token has tenant_id")
      expect(state.progress.findings.some((item: string) => item.includes("JWT confusion"))).toBe(true)
      const events = yield* Effect.sync(() =>
        bridge(env.env, "history", { engagement_id: env.engagementId, task_id: childTask }),
      )
      const types = new Set((events.events ?? []).map((item: any) => item.event_type))
      expect(types.has("subagent.started")).toBe(true)
      expect(types.has("subagent.progress")).toBe(true)
      expect(types.has("subagent.evidence.discovered")).toBe(true)
      // The native TUI task lifecycle updates the same collaboration agent
      // record: creation, running and completion stay on the child id.
      const lifecycle = yield* Effect.promise(() =>
        waitFor(
          () =>
            callCollaborationLifecycle("lookup", {
              engagement_id: env.engagementId,
              session_id: childTask,
            }),
          (result) => result.agent?.status === "completed",
        ),
      )
      expect(lifecycle.success).toBe(true)
      expect(lifecycle.agent?.id).toBe(childTask)
      expect(lifecycle.agent?.status).toBe("completed")
      expect(lifecycle.agent?.parent_agent_id).toBe(chat.id)
      yield* sessions.get(chat.id)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("records a failed native task on the collaboration agent record", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed()
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const failingOps: TaskPromptOps = {
        cancel: () => Effect.void,
        resolvePromptParts: (template) => Effect.succeed([{ type: "text" as const, text: template }]),
        prompt: () => Effect.die(new Error("simulated child failure")),
      }
      const result = yield* def.execute(
        {
          description: "Failing child",
          prompt: "Fail deterministically",
          subagent_type: "general",
        },
        ctxFor(chat.id, assistant.id, env.engagementId, failingOps),
      )
      expect(result.metadata.state).toBe("error")
      const childTask = String(result.metadata.sessionId)
      const lifecycle = yield* Effect.promise(() =>
        callCollaborationLifecycle("lookup", {
          engagement_id: env.engagementId,
          session_id: childTask,
        }),
      )
      expect(lifecycle.success).toBe(true)
      expect(lifecycle.agent?.status).toBe("failed")
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("enforces delegation depth for task creation without leaving an orphan session", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed()
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      let prompts = 0
      const ops = stubOps({
        onPrompt: () => {
          prompts += 1
        },
      })
      process.env.ARGUS_DELEGATION_MAX_DEPTH = "0"
      const exit = yield* Effect.exit(
        def.execute(
          {
            description: "Blocked child",
            prompt: "Must not run",
            subagent_type: "general",
          },
          ctxFor(chat.id, assistant.id, env.engagementId, ops),
        ),
      )
      expect(Exit.isFailure(exit)).toBe(true)
      expect(prompts).toBe(0)
      const children = yield* sessions.children(chat.id)
      expect(children).toHaveLength(0)
    })
    return Effect.ensuring(
      body,
      Effect.sync(() => {
        delete process.env.ARGUS_DELEGATION_MAX_DEPTH
        env.restore()
      }),
    )
  })

  it.instance("blocks replacement at the child limit without killing the old task or leaving an orphan session", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const background = yield* BackgroundJob.Service
      const { chat, assistant } = yield* seed()
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const tool = yield* TaskTool
      const def = yield* tool.init()
      let oldPrompts = 0
      let promptStarted!: () => void
      const promptReady = new Promise<void>((resolve) => {
        promptStarted = resolve
      })
      const cancelled: string[] = []
      const blockingOps: TaskPromptOps = {
        cancel: (sessionID) =>
          Effect.sync(() => {
            cancelled.push(String(sessionID))
          }),
        resolvePromptParts: (template) => Effect.succeed([{ type: "text" as const, text: template }]),
        prompt: (input) =>
          Effect.sync(() => {
            oldPrompts += 1
            promptStarted()
            return reply(input, "old task running")
          }).pipe(Effect.andThen(Effect.never)),
      }
      const started = yield* def.execute(
        {
          description: "Long running old child",
          prompt: "Stay running until replaced or cancelled",
          subagent_type: "general",
          background: true,
        },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      expect(started.metadata.background).toBe(true)
      const oldTask = String(started.metadata.sessionId)
      yield* Effect.promise(() => promptReady)
      expect(oldPrompts).toBe(1)
      // Let the background run record its running lifecycle before the limit
      // test changes the effective delegation configuration.
      yield* Effect.sleep("250 millis")
      process.env.ARGUS_DELEGATION_MAX_DIRECT_CHILDREN = "1"
      const replacement = yield* def.execute(
        {
          action: "replace",
          task_id: oldTask,
          subagent_type: "general",
          description: "Blocked replacement",
          prompt: "Continue with replacement",
        },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      expect(replacement.metadata.state).toBe("error")
      const payload = supervisionPayload(replacement.output)
      expect(payload.allowed).toBe(false)
      expect(payload.reason).toBe("max_children")
      expect(payload.old_task_id).toBe(oldTask)
      const oldJob = yield* background.get(oldTask)
      expect(oldJob?.status).toBe("running")
      expect(cancelled).not.toContain(oldTask)
      const children = yield* sessions.children(chat.id)
      expect(children.map((item) => String(item.id))).toEqual([oldTask])
      const lifecycle = yield* Effect.promise(() =>
        callCollaborationLifecycle("lookup", {
          engagement_id: env.engagementId,
          session_id: oldTask,
        }),
      )
      expect(lifecycle.agent?.status).not.toBe("cancelled")
      expect(oldPrompts).toBe(1)
      yield* background.cancel(oldTask).pipe(Effect.ignore)
    })
    return Effect.ensuring(
      body,
      Effect.sync(() => {
        delete process.env.ARGUS_DELEGATION_MAX_DIRECT_CHILDREN
        env.restore()
      }),
    )
  })

  it.instance("argus-collaboration waits on and cancels native task jobs", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const background = yield* BackgroundJob.Service
      const { chat, assistant } = yield* seed()
      // Milestone 1: the collaboration tool resolves the engagement from the
      // session's own binding, so the test binds it explicitly (no env fallback).
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const taskTool = yield* TaskTool
      const taskDef = yield* taskTool.init()
      const collaborationTool = yield* ArgusCollaborationTool
      const collaborationDef = yield* collaborationTool.init()
      const cancelled: string[] = []
      const blockingOps: TaskPromptOps = {
        cancel: (sessionID) =>
          Effect.sync(() => {
            cancelled.push(String(sessionID))
          }),
        resolvePromptParts: (template) => Effect.succeed([{ type: "text" as const, text: template }]),
        prompt: (input) =>
          Effect.sync(() => reply(input, "native child still running")).pipe(Effect.andThen(Effect.never)),
      }
      const started = yield* taskDef.execute(
        {
          description: "Native wait child",
          prompt: "Wait until cancelled",
          subagent_type: "general",
          background: true,
        },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      expect(started.metadata.background).toBe(true)
      const childTask = String(started.metadata.sessionId)
      const job = yield* background.get(childTask)
      expect(job?.status).toBe("running")

      const waitResult = yield* collaborationDef.execute(
        { action: "wait", agent_id: childTask, timeout: 0.05 },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      const waitEnvelope = JSON.parse(waitResult.output)
      expect(waitEnvelope.success).toBe(true)
      const waitPayload = JSON.parse(waitEnvelope.output)
      expect(waitPayload.status).toBe("running")
      expect(waitPayload.timedOut).toBe(true)
      expect(waitPayload.source).toBe("native_tui_task")

      const cancelResult = yield* collaborationDef.execute(
        { action: "cancel", agent_id: childTask, reason: "operator stop" },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      const cancelEnvelope = JSON.parse(cancelResult.output)
      expect(cancelEnvelope.success).toBe(true)
      const cancelPayload = JSON.parse(cancelEnvelope.output)
      expect(cancelPayload.cancelled).toContain(childTask)
      expect(cancelPayload.native_cancelled).toContain(childTask)
      expect(cancelled).toContain(childTask)
      const cancelledJob = yield* background.get(childTask)
      expect(cancelledJob?.status).toBe("cancelled")
      const lifecycle = yield* Effect.promise(() =>
        waitFor(
          () =>
            callCollaborationLifecycle("lookup", {
              engagement_id: env.engagementId,
              session_id: childTask,
            }),
          (result) => result.agent?.status === "cancelled",
        ),
      )
      expect(lifecycle.agent?.status).toBe("cancelled")

      const waitAfterCancel = yield* collaborationDef.execute(
        { action: "wait", agent_id: childTask, timeout: 0.05 },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      const afterEnvelope = JSON.parse(waitAfterCancel.output)
      const afterPayload = JSON.parse(afterEnvelope.output)
      expect(afterPayload.status).toBe("cancelled")
      expect(afterPayload.source).toBe("native_tui_task")

      // A persisted active collaboration record with no native job must not be
      // presented as a waitable native task.
      const orphan = yield* Effect.promise(() =>
        callCollaborationLifecycle("register", {
          engagement_id: env.engagementId,
          session_id: "ses_persisted_orphan",
          parent_session_id: String(chat.id),
          objective: "Persisted only child",
          reason: "no native job",
          execution_mode: "tui",
          agent: "general",
          task_type: "tui_task",
        }),
      )
      expect(orphan.success).toBe(true)
      const orphanWait = yield* collaborationDef.execute(
        { action: "wait", agent_id: "ses_persisted_orphan", timeout: 0.05 },
        ctxFor(chat.id, assistant.id, env.engagementId, blockingOps),
      )
      const orphanEnvelope = JSON.parse(orphanWait.output)
      expect(orphanEnvelope.success).toBe(false)
      expect(String(orphanEnvelope.error)).toContain("no native TUI task")
      yield* sessions.get(chat.id)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("supervision actions resolve the engagement from the session's own binding", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed()
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const taskId = "ses_boundtask"
      bridge(env.env, "start", {
        engagement_id: env.engagementId,
        task_id: taskId,
        parent_agent_id: chat.id,
        child_agent_id: taskId,
        agent: "general",
        objective: "Bound engagement supervision",
      })
      const ctx = (ops: TaskPromptOps) => ({
        sessionID: chat.id,
        messageID: assistant.id,
        agent: "build",
        abort: new AbortController().signal,
        extra: { promptOps: ops, bypassAgentCheck: true },
        messages: [],
        metadata: () => Effect.void,
        ask: () => Effect.void,
      })

      // Milestone 1: the binding persisted in Session.metadata is authoritative.
      yield* bindEngagement(sessions, chat.id, env.engagementId, "https://app.example.test")
      const list = yield* def.execute({ action: "list" }, ctx(stubOps()))
      expect(list.metadata.engagementId).toBe(env.engagementId)
      expect(supervisionPayload(list.output).subagents.some((item: any) => item.task_id === taskId)).toBe(true)

      // A stale process-global/env/disk pointer must NOT be used when the
      // session has no binding of its own: the action fails explicitly.
      const unbound = yield* seed("Unbound")
      yield* sessions.setMetadata({ sessionID: unbound.chat.id, metadata: {} })
      process.env.ARGUS_ENGAGEMENT_ID = env.engagementId
      mkdirSync(env.env.ARGUS_DATA_DIR, { recursive: true })
      writeFileSync(
        join(env.env.ARGUS_DATA_DIR, "run-engagement.json"),
        JSON.stringify({ target: "https://app.example.test", engagementId: env.engagementId }),
        "utf-8",
      )
      resetRunEngagement()
      const refusalExit = yield* def
        .execute(
          { action: "list" },
          {
            sessionID: unbound.chat.id,
            messageID: unbound.assistant.id,
            agent: "build",
            abort: new AbortController().signal,
            extra: { promptOps: stubOps(), bypassAgentCheck: true },
            messages: [],
            metadata: () => Effect.void,
            ask: () => Effect.void,
          },
        )
        .pipe(Effect.exit)
      expect(Exit.isFailure(refusalExit)).toBe(true)
      if (Exit.isFailure(refusalExit)) {
        expect(String(refusalExit.cause)).toContain("no engagement is bound to this session")
      }

      const redirect = yield* def.execute(
        { action: "redirect", task_id: taskId, instruction: "Continue from binding", reason: "bound" },
        ctx(stubOps()),
      )
      expect(redirect.metadata.engagementId).toBe(env.engagementId)
      expect(supervisionPayload(redirect.output).recorded).toBe(true)
      yield* Effect.sleep("100 millis")
      yield* sessions.get(chat.id)
    })
    return Effect.ensuring(
      body,
      Effect.sync(() => {
        delete process.env.ARGUS_ENGAGEMENT_ID
        resetRunEngagement()
        env.restore()
      }),
    )
  })
})
