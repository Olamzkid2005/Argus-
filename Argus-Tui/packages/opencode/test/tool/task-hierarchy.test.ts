/**
 * Milestone 2 — subagent hierarchy, autonomy and delegation rights (AC2.1–AC2.3,
 * AC2.7).
 *
 * These run the real TaskTool against the real Session service and the real
 * Python collaboration store, so the hierarchy that is asserted is the one that
 * was actually persisted, not a mock.
 */
import { describe, expect } from "bun:test"
import { execFileSync } from "child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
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
import { callCollaborationLifecycle } from "@/argus/engagement/collaboration-lifecycle"
import { Permission } from "@/permission"
import { Truncate } from "@/tool/truncate"
import { ToolRegistry } from "@/tool/registry"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { testEffect } from "../lib/effect"
import { ProviderV2 } from "@opencode-ai/core/provider"
import { PROJECT_ROOT } from "@/argus/shared/path"
import { resolveIntelligencePython } from "@/tool/argus-intelligence"
import * as Log from "@opencode-ai/core/util/log"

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

type TestEnv = { dir: string; env: Record<string, string>; engagementId: string; restore: () => void }

function setupEnv(): TestEnv {
  const dir = mkdtempSync(join(tmpdir(), "argus-m2-hierarchy-"))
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
  const python = resolveIntelligencePython(env, workersDir())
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

/** Read the collaboration agent record for a session straight from the store. */
function lookup(env: Record<string, string>, engagementId: string, sessionID: string) {
  const python = env.ARGUS_PYTHON ?? resolveIntelligencePython(env, workersDir())
  const stdout = execFileSync(
    python,
    [
      join(workersDir(), "tools", "collaboration_tool.py"),
      "--engagement-id",
      engagementId,
      "--lifecycle-command",
      "lookup",
      "--arguments",
      JSON.stringify({ engagement_id: engagementId, session_id: sessionID }),
    ],
    { cwd: workersDir(), env, encoding: "utf-8" },
  )
  return JSON.parse(stdout) as Record<string, any>
}

const seed = Effect.fn("TaskHierarchyTest.seed")(function* (title: string, agentName = "build") {
  const session = yield* Session.Service
  const chat = yield* session.create({ title, agent: agentName })
  const user = yield* session.updateMessage({
    id: MessageID.ascending(),
    role: "user",
    sessionID: chat.id,
    agent: agentName,
    model: ref,
    time: { created: Date.now() },
  })
  const assistant: SessionV1.Assistant = {
    id: MessageID.ascending(),
    role: "assistant",
    parentID: user.id,
    sessionID: chat.id,
    mode: agentName,
    agent: agentName,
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

/** Add a user/assistant turn to an existing session so the task tool can run in it. */
const seedTurn = Effect.fn("TaskHierarchyTest.seedTurn")(function* (sessionID: SessionID, agentName: string) {
  const session = yield* Session.Service
  const user = yield* session.updateMessage({
    id: MessageID.ascending(),
    role: "user",
    sessionID,
    agent: agentName,
    model: ref,
    time: { created: Date.now() },
  })
  const assistant: SessionV1.Assistant = {
    id: MessageID.ascending(),
    role: "assistant",
    parentID: user.id,
    sessionID,
    mode: agentName,
    agent: agentName,
    cost: 0,
    path: { cwd: "/tmp", root: "/tmp" },
    tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
    modelID: ref.modelID,
    providerID: ref.providerID,
    time: { created: Date.now() },
  }
  yield* session.updateMessage(assistant)
  return assistant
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
    parts: [{ id: PartID.ascending(), messageID: id, sessionID: input.sessionID, type: "text", text }],
  }
}

function stubOps(opts?: {
  onPrompt?: (input: SessionPrompt.PromptInput) => void
  text?: string
}): TaskPromptOps {
  return {
    cancel: () => Effect.void,
    resolvePromptParts: (template) => Effect.succeed([{ type: "text" as const, text: template }]),
    prompt: (input) =>
      Effect.sync(() => {
        opts?.onPrompt?.(input)
        return reply(input, opts?.text ?? "done")
      }),
  }
}

/** Extract the JSON payload from a `<task_supervision>` tool output. */
function supervisionJson(text: string) {
  const start = text.indexOf("{")
  const end = text.lastIndexOf("}")
  if (start < 0 || end < start) throw new Error(`no JSON in supervision output: ${text.slice(0, 200)}`)
  return JSON.parse(text.slice(start, end + 1)) as { subagents?: Array<{ task_id: string }> }
}

const bindEngagement = Effect.fn("TaskHierarchyTest.bindEngagement")(function* (
  sessionID: SessionID,
  engagementId: string,
) {
  const sessions = yield* Session.Service
  yield* sessions.setMetadata({
    sessionID,
    metadata: { "argus.engagement": { engagementId, target: "https://app.example.test", boundAt: Date.now(), source: "assess" } },
  })
})

function ctxFor(sessionID: SessionID, messageID: MessageID, ops: TaskPromptOps, agentName = "build") {
  return {
    sessionID,
    messageID,
    agent: agentName,
    abort: new AbortController().signal,
    extra: { promptOps: ops, bypassAgentCheck: true },
    messages: [],
    metadata: () => Effect.void,
    ask: () => Effect.void,
  }
}

describe("tool.task hierarchy and delegation rights", () => {
  it.instance(
    "AC2.1/AC2.2 — the coordinator registers two children before they run and an attacker child can create a grandchild",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()

        // AC2.1: both children exist in the collaboration store at the moment
        // their prompt is sent, and their parent is the coordinator session.
        const observed: Array<{ session: string; record: Record<string, any>; tools: Record<string, boolean> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            const session = String(input.sessionID)
            observed.push({
              session,
              record: lookup(env.env, env.engagementId, session),
              tools: { ...((input.tools ?? {}) as Record<string, boolean>) },
            })
          },
        })

        const recon = yield* def.execute(
          { description: "Map the login surface", prompt: "Map it", subagent_type: "recon" },
          ctxFor(chat.id, assistant.id, ops),
        )
        const attacker = yield* def.execute(
          { description: "Test credential stuffing", prompt: "Test it", subagent_type: "attacker" },
          ctxFor(chat.id, assistant.id, ops),
        )
        expect(observed).toHaveLength(2)
        for (const entry of observed) {
          expect(entry.record.success).toBe(true)
          expect(entry.record.agent?.id).toBe(entry.session)
          expect(entry.record.agent?.parent_agent_id).toBe(String(chat.id))
          expect(entry.record.agent?.depth).toBe(1)
        }
        // F3: the child's effective tool grant is computed and persisted, so a
        // narrowed role does not inherit the parent coordinator's `*` grant.
        const reconTools = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(reconTools).toContain("httpx")
        expect(reconTools).not.toContain("*")
        expect(reconTools).not.toContain("sqlmap")
        const attackerTools = (observed[1]!.record.agent?.tool_authorization ?? []) as string[]
        // F3: the grant is per resolved tool, never `*`: the derived
        // `todowrite: deny` is a named restriction the wildcard must not hide.
        expect(attackerTools).not.toContain("*")
        expect(attackerTools).toContain("task")
        expect(attackerTools).toContain("sqlmap")
        expect(attackerTools).not.toContain("todowrite")

        expect(recon.metadata.state).toBe("completed")
        expect(attacker.metadata.state).toBe("completed")

        // AC2.2: the attacker child delegates to a grandchild. Its own session
        // permits the task tool, and the grandchild is registered under it.
        const attackerSession = SessionID.make(String(attacker.metadata.sessionId))
        const childRow = yield* sessions.get(attackerSession)
        const attackerTurn = yield* seedTurn(attackerSession, "attacker")
        let grandchildPrompt = ""
        let grandchildTools: Record<string, boolean> = {}
        const grandchildOps = stubOps({
          onPrompt: (input) => {
            grandchildPrompt = input.parts.map((part: any) => part.text ?? "").join("\n")
            grandchildTools = { ...(input.tools as Record<string, boolean>) }
          },
        })
        const grandchild = yield* def.execute(
          { description: "Enumerate partner tokens", prompt: "Enumerate", subagent_type: "general" },
          ctxFor(attackerSession, attackerTurn.id, grandchildOps),
        )
        expect(grandchild.metadata.state).toBe("completed")

        // The attacker child itself received the delegation grant: its own
        // session ruleset does not deny `task` and the prompt did not disable
        // the toggle. The grandchild is a general agent, which has no grant, so
        // it is told it cannot delegate further.
        expect(Permission.evaluate("task", "*", childRow.permission ?? []).action).not.toBe("deny")
        expect(observed[1]!.tools.task).not.toBe(false)
        expect(grandchildTools.task).toBe(false)
        expect(grandchildPrompt).toContain("This role does not delegate")

        const grandchildSession = String(grandchild.metadata.sessionId)
        const grandchildRecord = lookup(env.env, env.engagementId, grandchildSession)
        expect(grandchildRecord.success).toBe(true)
        expect(grandchildRecord.agent?.parent_agent_id).toBe(String(attackerSession))
        expect(grandchildRecord.agent?.depth).toBe(2)
        expect(grandchildRecord.agent?.root_agent_id).toBe(String(chat.id))

        // Three registered levels: coordinator root, attacker child, grandchild.
        const rootRecord = lookup(env.env, env.engagementId, String(chat.id))
        expect(rootRecord.agent?.depth).toBe(0)

        // AC2.5 (F2): the list action is scoped to the caller's descendant
        // tree. The attacker child sees its grandchild only, never its sibling
        // recon branch; the coordinator (root) sees every descendant.
        const attackerList = supervisionJson(
          (yield* def.execute({ action: "list" }, ctxFor(attackerSession, attackerTurn.id, stubOps()))).output,
        )
        expect((attackerList.subagents ?? []).map((row) => row.task_id)).toEqual([grandchildSession])
        const rootList = supervisionJson(
          (yield* def.execute({ action: "list" }, ctxFor(chat.id, assistant.id, stubOps()))).output,
        )
        expect((rootList.subagents ?? []).map((row) => row.task_id).sort()).toEqual(
          [String(recon.metadata.sessionId), String(attacker.metadata.sessionId), grandchildSession].sort(),
        )
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
  )

  it.instance("AC2.3 — a role without a delegation grant is told so and its child cannot delegate", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("coordinator")
      yield* bindEngagement(chat.id, env.engagementId)
      const tool = yield* TaskTool
      const def = yield* tool.init()
      let childPrompt = ""
      let childTools: Record<string, boolean> = {}
      const ops = stubOps({
        onPrompt: (input) => {
          childPrompt = input.parts.map((part: any) => part.text ?? "").join("\n")
          childTools = { ...(input.tools as Record<string, boolean>) }
        },
      })
      const result = yield* def.execute(
        { description: "Map the login surface", prompt: "Map it", subagent_type: "recon" },
        ctxFor(chat.id, assistant.id, ops),
      )
      expect(result.metadata.state).toBe("completed")
      expect(childPrompt).toContain("This role does not delegate")
      expect(childTools.task).toBe(false)
      const child = yield* sessions.get(SessionID.make(String(result.metadata.sessionId)))
      // The derived child session ruleset keeps the deny; the prompt toggle is
      // not the only gate.
      const toggles = [{ permission: "task", pattern: "*", action: childTools.task ? ("allow" as const) : ("deny" as const) }]
      expect(Permission.evaluate("task", "*", child.permission ?? [], toggles).action).toBe("deny")

      // A recon child cannot reach the task tool at all: attempting the same
      // delegation from its session is refused by the tool's permission ask.
      const reconTurn = yield* seedTurn(child.id, "recon")
      const askDenied = {
        ...ctxFor(child.id, reconTurn.id, stubOps()),
        extra: { promptOps: stubOps() },
        ask: (input: { permission: string }) =>
          input.permission === "task"
            ? Effect.fail(new Error("permission denied: task"))
            : Effect.void,
      }
      const exit = yield* Effect.exit(
        def.execute({ description: "Nested", prompt: "Nested", subagent_type: "general" }, askDenied as any),
      )
      expect(Exit.isFailure(exit)).toBe(true)
      const children = yield* sessions.children(child.id)
      expect(children).toHaveLength(0)
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance("AC2.7 — exceeding the delegation depth refuses the grandchild and leaves no orphan session", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const { chat, assistant } = yield* seed("coordinator")
      yield* bindEngagement(chat.id, env.engagementId)
      const tool = yield* TaskTool
      const def = yield* tool.init()
      const attacker = yield* def.execute(
        { description: "Test credential stuffing", prompt: "Test it", subagent_type: "attacker" },
        ctxFor(chat.id, assistant.id, stubOps()),
      )
      const attackerSession = SessionID.make(String(attacker.metadata.sessionId))
      const attackerTurn = yield* seedTurn(attackerSession, "attacker")
      process.env.ARGUS_DELEGATION_MAX_DEPTH = "1"
      let prompts = 0
      const exit = yield* Effect.exit(
        def.execute(
          { description: "Enumerate partner tokens", prompt: "Enumerate", subagent_type: "general" },
          ctxFor(attackerSession, attackerTurn.id, stubOps({ onPrompt: () => (prompts += 1) })),
        ),
      )
      expect(Exit.isFailure(exit)).toBe(true)
      expect(prompts).toBe(0)
      expect(yield* sessions.children(attackerSession)).toHaveLength(0)
      // The coordinator's own child is still there: only the limit-breaking
      // grandchild was refused.
      expect(yield* sessions.children(chat.id)).toHaveLength(1)
    })
    return Effect.ensuring(
      body,
      Effect.sync(() => {
        delete process.env.ARGUS_DELEGATION_MAX_DEPTH
        env.restore()
      }),
    )
  })
})

describe("F1/F3 restricted coordinator hierarchy", () => {
  it.instance(
    "F1/F3 — a restricted coordinator's general child keeps the coordinator's denials and its grandchild does not widen",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const generalAgent = yield* Agent.use.get("general")
        expect(generalAgent).toBeDefined()

        const observed: Array<{ session: string; record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            const session = String(input.sessionID)
            observed.push({ session, record: lookup(env.env, env.engagementId, session) })
          },
        })
        const general = yield* def.execute(
          { description: "Audit the login flow", prompt: "Audit it", subagent_type: "general" },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(general.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)

        // The coordinator config declares `{ "*": "deny", task: { general: "allow" } }`.
        // The general child must not regain tools through its built-in defaults.
        const childID = String(general.metadata.sessionId)
        const childSessionID = SessionID.make(childID)
        const childRow = yield* sessions.get(childSessionID)
        const childEffective = Permission.merge(generalAgent!.permission, childRow.permission ?? [])
        expect(Permission.evaluate("read", "README.md", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", childEffective).action).toBe("deny")
        expect(Permission.evaluate("edit", "/x.ts", childEffective).action).toBe("deny")

        // F3: the persisted grant records what the child can actually use:
        // nothing, and never `*` (an explicit empty grant is not inheritance).
        const childGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(childGrant).toEqual([])

        // Grandchild: delegating further must not widen past the coordinator.
        const childTurn = yield* seedTurn(childSessionID, "general")
        let grandchildPrompt = ""
        const grandchild = yield* def.execute(
          { description: "Summarise the audit", prompt: "Summarise", subagent_type: "general" },
          ctxFor(
            childSessionID,
            childTurn.id,
            stubOps({
              onPrompt: (input) => {
                grandchildPrompt = input.parts.map((part: any) => part.text ?? "").join("\n")
              },
            }),
          ),
        )
        expect(grandchild.metadata.state).toBe("completed")
        const grandchildID = String(grandchild.metadata.sessionId)
        const grandchildRow = yield* sessions.get(SessionID.make(grandchildID))
        const grandchildEffective = Permission.merge(generalAgent!.permission, grandchildRow.permission ?? [])
        expect(Permission.evaluate("read", "README.md", grandchildEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", grandchildEffective).action).toBe("deny")
        expect(Permission.evaluate("edit", "/x.ts", grandchildEffective).action).toBe("deny")
        const grandchildRecord = lookup(env.env, env.engagementId, grandchildID)
        expect(grandchildRecord.success).toBe(true)
        expect(grandchildRecord.agent?.parent_agent_id).toBe(childID)
        expect(grandchildRecord.agent?.tool_authorization).toEqual([])
        expect(grandchildPrompt).toContain("This role does not delegate")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Restricted coordinator that may only delegate to general",
            mode: "all",
            permission: { "*": "deny", task: { general: "allow" } },
          },
        },
      },
    },
  )

  it.instance(
    "F1-B — wildcard permission-name deny through the real TaskTool keeps the narrower deny",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const executorAgent = yield* Agent.use.get("wildcard-name-deny-executor")
        expect(executorAgent).toBeDefined()

        const observed: Array<{ record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            observed.push({
              record: lookup(env.env, env.engagementId, String(input.sessionID)),
            })
          },
        })
        const result = yield* def.execute(
          { description: "Check the git remote", prompt: "Check it", subagent_type: "wildcard-name-deny-executor" },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(result.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)

        // The coordinator config declares `{ bash: "deny", task: { "wildcard-name-deny-executor": "allow" } }`.
        // The child role declares `bash: { "git *": "allow" }` and `"ba*": { "git push *": "deny" }`.
        const childID = String(result.metadata.sessionId)
        const childRow = yield* sessions.get(SessionID.make(childID))
        const childEffective = Permission.merge(executorAgent!.permission, childRow.permission ?? [])
        expect(Permission.evaluate("bash", "git status", childEffective).action).toBe("allow")
        expect(Permission.evaluate("bash", "git push origin", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "rm -rf /", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "*", childEffective).action).toBe("deny")

        // F3: the persisted grant must not contain unrestricted bash or the
        // wildcard permission pattern as a tool id.
        const childGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(childGrant).not.toContain("bash")
        expect(childGrant).not.toContain("ba*")
        expect(childGrant).not.toContain("*")
        expect(childGrant).toContain("read")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Restricted coordinator that denies bash and delegates to the wildcard-name executor",
            mode: "all",
            permission: { bash: "deny", task: { "wildcard-name-deny-executor": "allow" } },
          },
          "wildcard-name-deny-executor": {
            description: "Custom executor with a wildcard-name deny",
            mode: "subagent",
            permission: {
              bash: { "git *": "allow" },
              "ba*": { "git push *": "deny" },
            },
          },
        },
      },
    },
  )

  it.instance(
    "F1-B — wildcard permission-name ask through the real TaskTool keeps the narrower ask",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const executorAgent = yield* Agent.use.get("wildcard-name-ask-executor")
        expect(executorAgent).toBeDefined()

        const observed: Array<{ record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            observed.push({
              record: lookup(env.env, env.engagementId, String(input.sessionID)),
            })
          },
        })
        const result = yield* def.execute(
          { description: "Check the git remote", prompt: "Check it", subagent_type: "wildcard-name-ask-executor" },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(result.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)

        // The coordinator config declares `{ bash: "deny", task: { "wildcard-name-ask-executor": "allow" } }`.
        // The child role declares `bash: { "git *": "allow" }` and `"ba*": { "git push *": "ask" }`.
        const childID = String(result.metadata.sessionId)
        const childRow = yield* sessions.get(SessionID.make(childID))
        const childEffective = Permission.merge(executorAgent!.permission, childRow.permission ?? [])
        expect(Permission.evaluate("bash", "git status", childEffective).action).toBe("allow")
        expect(Permission.evaluate("bash", "git push origin", childEffective).action).toBe("ask")
        expect(Permission.evaluate("bash", "rm -rf /", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "*", childEffective).action).toBe("deny")

        const childGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(childGrant).not.toContain("bash")
        expect(childGrant).not.toContain("ba*")
        expect(childGrant).not.toContain("*")
        expect(childGrant).toContain("read")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Restricted coordinator that denies bash and delegates to the wildcard-name executor",
            mode: "all",
            permission: { bash: "deny", task: { "wildcard-name-ask-executor": "allow" } },
          },
          "wildcard-name-ask-executor": {
            description: "Custom executor with a wildcard-name ask",
            mode: "subagent",
            permission: {
              bash: { "git *": "allow" },
              "ba*": { "git push *": "ask" },
            },
          },
        },
      },
    },
  )

  it.instance(
    "F1-B — overlapping wildcard permission names through the real TaskTool keep the later narrower deny and ask",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const denyAgent = yield* Agent.use.get("overlap-wildcard-deny-executor")
        const askAgent = yield* Agent.use.get("overlap-wildcard-ask-executor")
        expect(denyAgent).toBeDefined()
        expect(askAgent).toBeDefined()

        const observed: Array<{ record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            observed.push({
              record: lookup(env.env, env.engagementId, String(input.sessionID)),
            })
          },
        })

        // Coordinator config declares `{ "*": "deny", task: { ...: "allow" } }`.
        // Each child role declares `{ "b?sh": { "git *": "allow" }, "ba*": { "git push *": "deny" | "ask" } }`.
        // Both wildcard permission names match `bash`, so the later narrower
        // rule must keep its precedence after the parent wildcard deny.
        const denyResult = yield* def.execute(
          {
            description: "Check the git remote",
            prompt: "Check it",
            subagent_type: "overlap-wildcard-deny-executor",
          },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(denyResult.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)
        const denyRow = yield* sessions.get(SessionID.make(String(denyResult.metadata.sessionId)))
        const denyEffective = Permission.merge(denyAgent!.permission, denyRow.permission ?? [])
        expect(Permission.evaluate("bash", "git status", denyEffective).action).toBe("allow")
        expect(Permission.evaluate("bash", "git push origin", denyEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", denyEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "*", denyEffective).action).toBe("deny")
        expect(Permission.evaluate("read", "README.md", denyEffective).action).toBe("deny")
        const denyGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(denyGrant).not.toContain("bash")
        expect(denyGrant).not.toContain("b?sh")
        expect(denyGrant).not.toContain("ba*")
        expect(denyGrant).not.toContain("*")

        const askResult = yield* def.execute(
          {
            description: "Check the git remote",
            prompt: "Check it",
            subagent_type: "overlap-wildcard-ask-executor",
          },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(askResult.metadata.state).toBe("completed")
        expect(observed).toHaveLength(2)
        expect(observed[1]!.record.success).toBe(true)
        const askRow = yield* sessions.get(SessionID.make(String(askResult.metadata.sessionId)))
        const askEffective = Permission.merge(askAgent!.permission, askRow.permission ?? [])
        expect(Permission.evaluate("bash", "git status", askEffective).action).toBe("allow")
        expect(Permission.evaluate("bash", "git push origin", askEffective).action).toBe("ask")
        expect(Permission.evaluate("bash", "ls", askEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "*", askEffective).action).toBe("deny")
        expect(Permission.evaluate("read", "README.md", askEffective).action).toBe("deny")
        const askGrant = (observed[1]!.record.agent?.tool_authorization ?? []) as string[]
        expect(askGrant).not.toContain("bash")
        expect(askGrant).not.toContain("b?sh")
        expect(askGrant).not.toContain("ba*")
        expect(askGrant).not.toContain("*")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Wildcard-denying coordinator that delegates to the overlapping wildcard-name executors",
            mode: "all",
            permission: {
              "*": "deny",
              task: {
                "overlap-wildcard-deny-executor": "allow",
                "overlap-wildcard-ask-executor": "allow",
              },
            },
          },
          "overlap-wildcard-deny-executor": {
            description: "Custom executor with overlapping wildcard-name allow and deny",
            mode: "subagent",
            permission: {
              "b?sh": { "git *": "allow" },
              "ba*": { "git push *": "deny" },
            },
          },
          "overlap-wildcard-ask-executor": {
            description: "Custom executor with overlapping wildcard-name allow and ask",
            mode: "subagent",
            permission: {
              "b?sh": { "git *": "allow" },
              "ba*": { "git push *": "ask" },
            },
          },
        },
      },
    },
  )

  it.instance(
    "F1-B — multiple overlapping wildcard permission names keep global rule precedence through the real TaskTool",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const executorAgent = yield* Agent.use.get("multi-target-overlap-executor")
        expect(executorAgent).toBeDefined()

        const observed: Array<{ record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            observed.push({
              record: lookup(env.env, env.engagementId, String(input.sessionID)),
            })
          },
        })
        const result = yield* def.execute(
          {
            description: "Check the git remote",
            prompt: "Check it",
            subagent_type: "multi-target-overlap-executor",
          },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(result.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)

        // Coordinator config declares `{ "*": "deny", task: { ...: "allow" } }`.
        // Child role declares three rules: `b?sh` allow `git *`, `ba*` deny
        // `git push *`, and `br*` allow `browser *`. The third rule overlaps
        // `b?sh` but not `ba*`; replaying targets one at a time and moving
        // duplicates to the end used to push the `b?sh` allow after the `ba*`
        // deny. Global role-rule order must keep the later `ba*` deny winning.
        const childID = String(result.metadata.sessionId)
        const childRow = yield* sessions.get(SessionID.make(childID))
        const childEffective = Permission.merge(executorAgent!.permission, childRow.permission ?? [])
        expect(Permission.evaluate("bash", "git status", childEffective).action).toBe("allow")
        expect(Permission.evaluate("bash", "git push origin", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "*", childEffective).action).toBe("deny")
        expect(Permission.evaluate("read", "README.md", childEffective).action).toBe("deny")
        const childGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(childGrant).not.toContain("bash")
        expect(childGrant).not.toContain("b?sh")
        expect(childGrant).not.toContain("ba*")
        expect(childGrant).not.toContain("br*")
        expect(childGrant).not.toContain("*")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Wildcard-denying coordinator that delegates to the multi-target overlap executor",
            mode: "all",
            permission: {
              "*": "deny",
              task: { "multi-target-overlap-executor": "allow" },
            },
          },
          "multi-target-overlap-executor": {
            description: "Custom executor with three overlapping wildcard permission names",
            mode: "subagent",
            permission: {
              "b?sh": { "git *": "allow" },
              "ba*": { "git push *": "deny" },
              "br*": { "browser *": "allow" },
            },
          },
        },
      },
    },
  )

  it.instance(
    "F1-B — overlapping role patterns through the real TaskTool keep the later narrower deny",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const executorAgent = yield* Agent.use.get("overlap-grant-executor")
        expect(executorAgent).toBeDefined()

        const observed: Array<{ record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            observed.push({
              record: lookup(env.env, env.engagementId, String(input.sessionID)),
            })
          },
        })
        const result = yield* def.execute(
          { description: "Check the git remote", prompt: "Check it", subagent_type: "overlap-grant-executor" },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(result.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)

        // The coordinator config declares `{ bash: "deny", task: { "overlap-grant-executor": "allow" } }`.
        // The child role declares `bash: { "git *": "allow", "git push *": "deny" }`.
        // The forwarded bash deny plus the role's ordered rules keep the
        // broader allow and the later narrower deny both in force.
        const childID = String(result.metadata.sessionId)
        const childRow = yield* sessions.get(SessionID.make(childID))
        const childEffective = Permission.merge(executorAgent!.permission, childRow.permission ?? [])
        expect(Permission.evaluate("bash", "git status", childEffective).action).toBe("allow")
        expect(Permission.evaluate("bash", "git push origin", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "rm -rf /", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "*", childEffective).action).toBe("deny")

        // F3: the persisted grant must not contain unrestricted bash.
        const childGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(childGrant).not.toContain("bash")
        expect(childGrant).not.toContain("*")
        expect(childGrant).toContain("read")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Restricted coordinator that denies bash and delegates to the overlapping executor",
            mode: "all",
            permission: { bash: "deny", task: { "overlap-grant-executor": "allow" } },
          },
          "overlap-grant-executor": {
            description: "Custom executor with overlapping bash allow and deny patterns",
            mode: "subagent",
            permission: { bash: { "git *": "allow", "git push *": "deny" } },
          },
        },
      },
    },
  )

  it.instance(
    "F1/F3 — a custom child with one named grant under a wildcard-denying coordinator keeps only that grant and its grandchild cannot widen it",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const sessions = yield* Session.Service
        const { chat, assistant } = yield* seed("restricted coordinator", "restricted-coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        const executorAgent = yield* Agent.use.get("limited-executor")
        expect(executorAgent).toBeDefined()

        const observed: Array<{ record: Record<string, any> }> = []
        const ops = stubOps({
          onPrompt: (input) => {
            observed.push({
              record: lookup(env.env, env.engagementId, String(input.sessionID)),
            })
          },
        })
        const result = yield* def.execute(
          { description: "Probe the login endpoint", prompt: "Probe it", subagent_type: "limited-executor" },
          ctxFor(chat.id, assistant.id, ops, "restricted-coordinator"),
        )
        expect(result.metadata.state).toBe("completed")
        expect(observed).toHaveLength(1)
        expect(observed[0]!.record.success).toBe(true)

        // The custom child is built on the normal defaults (`*: allow`) and
        // declares only `httpx: allow` plus `task: allow`. Under the
        // coordinator's `*: deny`, only the declared tools survive.
        const childID = String(result.metadata.sessionId)
        const childSessionID = SessionID.make(childID)
        const childRow = yield* sessions.get(childSessionID)
        const childEffective = Permission.merge(executorAgent!.permission, childRow.permission ?? [])
        expect(Permission.evaluate("httpx", "*", childEffective).action).toBe("allow")
        expect(Permission.evaluate("task", "*", childEffective).action).toBe("allow")
        expect(Permission.evaluate("read", "README.md", childEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", childEffective).action).toBe("deny")
        expect(Permission.evaluate("edit", "/x.ts", childEffective).action).toBe("deny")

        // F3: the persisted grant holds only the explicitly permitted tools
        // and is never the unrestricted wildcard.
        const childGrant = (observed[0]!.record.agent?.tool_authorization ?? []) as string[]
        expect(childGrant).not.toContain("*")
        expect([...childGrant].sort()).toEqual(["httpx", "task"])

        // Grandchild: delegating further cannot widen the child's grant.
        const childTurn = yield* seedTurn(childSessionID, "limited-executor")
        let grandchildPrompt = ""
        const grandchild = yield* def.execute(
          { description: "Summarise the probe", prompt: "Summarise", subagent_type: "general" },
          ctxFor(
            childSessionID,
            childTurn.id,
            stubOps({
              onPrompt: (input) => {
                grandchildPrompt = input.parts.map((part: any) => part.text ?? "").join("\n")
              },
            }),
            "limited-executor",
          ),
        )
        expect(grandchild.metadata.state).toBe("completed")
        const grandchildID = String(grandchild.metadata.sessionId)
        const grandchildRow = yield* sessions.get(SessionID.make(grandchildID))
        const generalAgent = yield* Agent.use.get("general")
        const grandchildEffective = Permission.merge(generalAgent!.permission, grandchildRow.permission ?? [])
        expect(Permission.evaluate("read", "README.md", grandchildEffective).action).toBe("deny")
        expect(Permission.evaluate("bash", "ls", grandchildEffective).action).toBe("deny")
        expect(Permission.evaluate("edit", "/x.ts", grandchildEffective).action).toBe("deny")
        expect(Permission.evaluate("httpx", "*", grandchildEffective).action).toBe("deny")
        const grandchildRecord = lookup(env.env, env.engagementId, grandchildID)
        expect(grandchildRecord.success).toBe(true)
        expect(grandchildRecord.agent?.parent_agent_id).toBe(childID)
        const grandchildGrant = (grandchildRecord.agent?.tool_authorization ?? []) as string[]
        expect(grandchildGrant).not.toContain("*")
        expect(grandchildGrant).toEqual([])
        expect(grandchildPrompt).toContain("This role does not delegate")
      })
      return Effect.ensuring(body, Effect.sync(() => env.restore()))
    },
    {
      config: {
        agent: {
          "restricted-coordinator": {
            description: "Restricted coordinator that may delegate to general and the limited executor",
            mode: "all",
            permission: { "*": "deny", task: { general: "allow", "limited-executor": "allow" } },
          },
          "limited-executor": {
            description: "Custom executor with one named tool grant on the normal defaults",
            mode: "subagent",
            permission: { httpx: "allow", task: "allow" },
          },
        },
      },
    },
  )
})

describe("tool.task best-effort visibility", () => {
  it.instance("AC2.5/supervision visibility — a failing supervision store is logged and does not fail the child", () => {
    const env = setupEnv()
    const body = Effect.gen(function* () {
      const { chat, assistant } = yield* seed("coordinator")
      yield* bindEngagement(chat.id, env.engagementId)
      const tool = yield* TaskTool
      const def = yield* tool.init()
      // The child starts under a valid store, then the store path becomes
      // unusable before its terminal lifecycle event. Supervision must degrade
      // to a logged warning, not a failed task and not a silent hole.
      const ops = stubOps({
        onPrompt: () => {
          process.env.ARGUS_RUN_DB = "/dev/null/argus-m2-unwritable/engagement.db"
        },
      })
      const result = yield* def.execute(
        { description: "Probe partner API", prompt: "Probe it", subagent_type: "general" },
        ctxFor(chat.id, assistant.id, ops),
      )
      expect(result.metadata.state).toBe("completed")
      const logfile = Log.file()
      const text = logfile ? readFileSync(logfile, "utf-8") : ""
      expect(text).toContain("call failed")
      expect(text).toContain(String(chat.id))
    })
    return Effect.ensuring(body, Effect.sync(() => env.restore()))
  })

  it.instance(
    "F4. a resolved collaboration success=false is reported, not silently swallowed",
    () => {
      const env = setupEnv()
      const body = Effect.gen(function* () {
        const { chat, assistant } = yield* seed("coordinator")
        yield* bindEngagement(chat.id, env.engagementId)
        const tool = yield* TaskTool
        const def = yield* tool.init()
        // The lifecycle bridge resolves valid JSON even when the update was
        // refused. Before the fix only a rejected promise was reported, so a
        // `success: false` completion vanished from the log.
        const wrapper = join(env.dir, "injected-python.sh")
        writeFileSync(
          wrapper,
          [
            "#!/bin/sh",
            'case "$*" in',
            '  *"--lifecycle-command completed"*) echo \'{"success":false,"error":"injected lifecycle failure"}\'; exit 0 ;;',
            "esac",
            `exec "${env.env.ARGUS_PYTHON}" "$@"`,
            "",
          ].join("\n"),
          { mode: 0o755 },
        )
        process.env.ARGUS_PYTHON = wrapper
        const result = yield* def.execute(
          { description: "Probe partner API", prompt: "Probe it", subagent_type: "general" },
          ctxFor(chat.id, assistant.id, stubOps()),
        )
        expect(result.metadata.state).toBe("completed")
        const logfile = Log.file()
        const text = logfile ? readFileSync(logfile, "utf-8") : ""
        expect(text).toContain("collaboration lifecycle call failed")
        expect(text).toContain("injected lifecycle failure")
      })
      return Effect.ensuring(
        body,
        Effect.sync(() => {
          process.env.ARGUS_PYTHON = env.env.ARGUS_PYTHON
          env.restore()
        }),
      )
    },
  )
})
