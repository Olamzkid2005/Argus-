#!/usr/bin/env bun
/**
 * Phase 4 subagent-depth probe — PREPARED HARNESS (not part of CI).
 *
 * Purpose
 * -------
 * Measure the subagent nesting behaviour of the CURRENT tree without a model
 * provider. The harness drives the real `task` tool recursively with an
 * in-process `promptOps` stub, so it exercises the real code path that creates
 * child sessions: permission derivation, `Session.create({ parentID })`, the
 * background-job registration and the `task_id` resume branch.
 *
 * What it is NOT
 * --------------
 * - It is not a provider-backed run. No LLM is called and no provider
 *   credential is read. A model that deliberately recurses is a different
 *   experiment; its result is G7 runtime and stays BLOCKED until an authorized
 *   provider-backed run is performed.
 * - It is not a permission test. `ctx.ask` is a no-op so the probe measures
 *   nesting, not approvals. Permissions are covered by the existing suites.
 *
 * Safety
 * ------
 * - An independent harness ceiling (`CEILING`) stops recursion before the
 *   unbounded baseline can run away. The ceiling is harness state only; it is
 *   never read by the product code.
 * - The probe runs in a temporary project directory, creates no network
 *   activity and does not touch a real engagement.
 *
 * Usage
 * -----
 *   cd Argus-Tui/packages/opencode
 *   bun run script/phase-4-depth-probe.ts
 *
 * Output is one JSON document on stdout; the checked-in artifact is
 * `docs/reports/artifacts/subagent-depth-cap/baseline-probe.json`.
 */
import os from "node:os"
import { Effect, Layer } from "effect"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Database } from "@opencode-ai/core/database/database"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { ProviderV2 } from "@opencode-ai/core/provider"
import { Agent } from "@/agent/agent"
import { BackgroundJob } from "@/background/job"
import { Config } from "@/config/config"
import { EventV2Bridge } from "@/event-v2-bridge"
import { Session } from "@/session/session"
import type { SessionPrompt } from "@/session/prompt"
import { MessageID, PartID, SessionID } from "@/session/schema"
import { SessionRunState } from "@/session/run-state"
import { SessionStatus } from "@/session/status"
import { TaskTool, type TaskPromptOps } from "@/tool/task"
import { ToolRegistry } from "@/tool/registry"
import { Truncate } from "@/tool/truncate"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { withTmpdirInstance } from "../test/fixture/fixture"

/** Harness-only recursion ceiling. Independent of any product configuration. */
const CEILING = 6

const ref = {
  providerID: ProviderV2.ID.make("test"),
  modelID: ProviderV2.ModelID.make("test-model"),
}

const AppLayer = Layer.mergeAll(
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

const now = () => Number(performance.now().toFixed(3))

function reply(input: SessionPrompt.PromptInput, text: string, agent: string): SessionV1.WithParts {
  const id = MessageID.ascending()
  return {
    info: {
      id,
      role: "assistant",
      parentID: input.messageID ?? MessageID.ascending(),
      sessionID: input.sessionID,
      mode: agent,
      agent,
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

const appendAssistant = (
  sessions: Session.Interface,
  sessionID: SessionID,
  agent: string,
): Effect.Effect<SessionV1.Assistant> =>
  Effect.gen(function* () {
    const assistant: SessionV1.Assistant = {
      id: MessageID.ascending(),
      role: "assistant",
      parentID: MessageID.ascending(),
      sessionID,
      mode: agent,
      agent,
      cost: 0,
      path: { cwd: "/tmp", root: "/tmp" },
      tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
      modelID: ref.modelID,
      providerID: ref.providerID,
      time: { created: Date.now() },
    }
    yield* sessions.updateMessage(assistant)
    return assistant
  })

const seedRoot = (sessions: Session.Interface) =>
  Effect.gen(function* () {
    const session = yield* sessions.create({ title: "phase4-depth-probe-root" })
    const user = yield* sessions.updateMessage({
      id: MessageID.ascending(),
      role: "user" as const,
      sessionID: session.id,
      agent: "build",
      model: ref,
      time: { created: Date.now() },
    })
    const assistant = yield* sessions.updateMessage({
      id: MessageID.ascending(),
      role: "assistant" as const,
      parentID: user.id,
      sessionID: session.id,
      mode: "build",
      agent: "build",
      cost: 0,
      path: { cwd: "/tmp", root: "/tmp" },
      tokens: { input: 0, output: 0, reasoning: 0, cache: { read: 0, write: 0 } },
      modelID: ref.modelID,
      providerID: ref.providerID,
      time: { created: Date.now() },
      finish: "tool-calls" as const,
    })
    return { session, assistant }
  })

type ProbeState = {
  sessionsCreated: Array<{ depth: number; sessionID: string }>
  prompts: Array<{ depth: number; sessionID: string }>
  nested: Array<{ childDepth: number; ok: boolean; error?: string }>
  latencies: Array<{ parentDepth: number; nestedCallMsInclusive: number }>
  terminations: string[]
  backgroundExecutionPrompts: number
  backgroundInjectedPrompts: number
}

async function main() {
  const program = Effect.gen(function* () {
    const sessions = yield* Session.Service
    const background = yield* BackgroundJob.Service
    const config = yield* Config.Service
    const tool = yield* TaskTool
    const def = yield* tool.init()
    const cfg = yield* config.get()

    const state: ProbeState = {
      sessionsCreated: [],
      prompts: [],
      nested: [],
      latencies: [],
      terminations: [],
      backgroundExecutionPrompts: 0,
      backgroundInjectedPrompts: 0,
    }

    // The task tool is invoked by the parent's assistant message. Each
    // recursion creates the child's assistant message first, exactly like
    // SessionPrompt would before the child model calls the task tool again.
    const invoke = (parentDepth: number, ctx: {
      sessionID: SessionID
      messageID: MessageID
      agent: string
    }) =>
      def
        .execute(
          {
            description: `probe depth ${parentDepth + 1}`,
            prompt: `create a subagent for depth ${parentDepth + 1}`,
            subagent_type: "general",
          },
          {
            sessionID: ctx.sessionID,
            messageID: ctx.messageID,
            agent: ctx.agent,
            abort: new AbortController().signal,
            extra: { promptOps: makeOps(parentDepth) },
            messages: [],
            metadata: () => Effect.void,
            ask: () => Effect.void,
          },
        )
        .pipe(
          Effect.map((result) => ({ ok: true as const, output: result.output })),
          Effect.catchCause((cause) => Effect.succeed({ ok: false as const, output: String(cause) })),
        )

    const makeOps = (ownerDepth: number): TaskPromptOps => ({
      cancel: () => Effect.void,
      resolvePromptParts: (template) =>
        Effect.succeed([{ type: "text" as const, text: template }]),
      prompt: (input) =>
        Effect.gen(function* () {
          const synthetic = input.parts.some((part) => part.type === "text" && part.synthetic === true)
          if (synthetic) {
            // Background completion is injected back into the parent session.
            // That is not a nesting attempt and must not recurse.
            state.backgroundInjectedPrompts++
            return reply(input, "injected", input.agent ?? "build")
          }
          const childDepth = ownerDepth + 1
          state.prompts.push({ depth: childDepth, sessionID: input.sessionID })
          const assistant = yield* appendAssistant(sessions, input.sessionID, input.agent ?? "general")
          if (childDepth < CEILING) {
            const started = now()
            const result = yield* invoke(childDepth, {
              sessionID: input.sessionID,
              messageID: assistant.id,
              agent: input.agent ?? "general",
            })
            state.latencies.push({
              parentDepth: childDepth,
              nestedCallMsInclusive: Number((now() - started).toFixed(3)),
            })
            state.nested.push({
              childDepth: childDepth + 1,
              ok: result.ok,
              ...(result.ok ? {} : { error: result.output.slice(0, 300) }),
            })
          } else {
            state.terminations.push(
              `harness ceiling ${CEILING} reached at session depth ${childDepth}; no attempt was made to create depth ${childDepth + 1}`,
            )
          }
          return reply(input, "done", input.agent ?? "general")
        }),
    })

    // --- Scenario 1: repeated nested foreground task creation -------------
    const root = yield* seedRoot(sessions)
    const toolStarted = now()
    const first = yield* invoke(0, {
      sessionID: root.session.id,
      messageID: root.assistant.id,
      agent: "build",
    })
    const totalMs = Number((now() - toolStarted).toFixed(3))
    if (!first.ok) state.terminations.push(`root task failed: ${first.output.slice(0, 300)}`)

    // Reconstruct the tree from the trusted session rows, not from harness
    // bookkeeping: parent_id is the authoritative ancestry source.
    const tree: Array<{ sessionID: string; parentID?: string; depth: number }> = []
    const walk = (parentID: SessionID, depth: number): Effect.Effect<void> =>
      Effect.gen(function* () {
        const children = yield* sessions.children(parentID)
        for (const child of children) {
          tree.push({ sessionID: child.id, parentID: child.parentID, depth })
          yield* walk(child.id, depth + 1)
        }
      })
    yield* walk(root.session.id, 1)

    // --- Scenario 2: one background child --------------------------------
    const bgRoot = yield* seedRoot(sessions)
    const bgStarted = now()
    const bgResult = yield* def
      .execute(
        {
          description: "probe background child",
          prompt: "create one background subagent",
          subagent_type: "general",
          background: true,
        },
        {
          sessionID: bgRoot.session.id,
          messageID: bgRoot.assistant.id,
          agent: "build",
          abort: new AbortController().signal,
          extra: {
            promptOps: {
              cancel: () => Effect.void,
              resolvePromptParts: (template: string) =>
                Effect.succeed([{ type: "text" as const, text: template }]),
              prompt: (input: SessionPrompt.PromptInput) => {
                if (input.parts.some((part) => part.type === "text" && part.synthetic === true)) {
                  state.backgroundInjectedPrompts++
                } else {
                  state.backgroundExecutionPrompts++
                }
                return Effect.succeed(reply(input, "background done", input.agent ?? "general"))
              },
            },
          },
          messages: [],
          metadata: () => Effect.void,
          ask: () => Effect.void,
        },
      )
      .pipe(
        Effect.map((result) => ({ ok: true as const, result })),
        Effect.catchCause((cause) => Effect.succeed({ ok: false as const, cause: String(cause) })),
      )
    const bgDispatchMs = Number((now() - bgStarted).toFixed(3))

    let bgJob: { id: string; status: string; output?: string } | undefined
    let bgChild: { sessionID: string; parentID?: string } | undefined
    if (bgResult.ok) {
      const jobId = String((bgResult.result.metadata as { jobId?: string } | undefined)?.jobId ?? "")
      if (jobId) {
        const waited = yield* background.wait({ id: jobId }).pipe(
          Effect.timeoutOrElse({ duration: "15 seconds", orElse: () => Effect.succeed(undefined) }),
          Effect.catchCause(() => Effect.succeed(undefined)),
        )
        bgJob = waited?.info
          ? { id: jobId, status: waited.info.status, output: waited.info.output }
          : { id: jobId, status: waited === undefined ? "timed_out" : "unknown" }
        const bgChildren = yield* sessions.children(bgRoot.session.id)
        bgChild = bgChildren[0] ? { sessionID: bgChildren[0].id, parentID: bgChildren[0].parentID } : undefined
      }
    }

    const depths = tree.map((node) => node.depth)
    const maxDepth = depths.length > 0 ? Math.max(...depths) : 0
    const proposedKey = (cfg as { subagent_depth?: unknown }).subagent_depth
    const proposedDefault = 3

    return {
      harness: "script/phase-4-depth-probe.ts",
      mode: "in-process structural probe; no provider call, no credential read",
      timestamp: new Date().toISOString(),
      machine: {
        platform: process.platform,
        arch: process.arch,
        cpus: os.cpus().length,
        bun: Bun.version,
        loadavg: os.loadavg(),
      },
      configuration: {
        subagent_depth: proposedKey === undefined ? null : proposedKey,
        proposed_key_status: proposedKey === undefined ? "absent (baseline has no key)" : "present",
        proposed_default_for_comparison: proposedDefault,
      },
      scenario_1_foreground: {
        harness_ceiling: CEILING,
        root_session: root.session.id,
        sessions_created_excluding_root: tree.length,
        observed_max_depth: maxDepth,
        tree,
        ancestry_checks: {
          every_child_has_parent: tree.every((node) => node.parentID !== undefined),
          depths_contiguous: depths.toSorted((a, b) => a - b).every((depth, index) => depth === index + 1),
        },
        nesting_results: state.nested,
        terminations: state.terminations,
        attempted_depth_that_would_be_next: maxDepth + 1,
        exceeded_proposed_default: maxDepth > proposedDefault,
        runtime_refusals: state.nested.filter((item) => !item.ok).length,
        total_ms: totalMs,
        nested_call_ms_inclusive: state.latencies,
      },
      scenario_2_background: {
        dispatched: bgResult.ok,
        dispatch_ms: bgDispatchMs,
        job: bgJob,
        child_session: bgChild,
        child_has_parent: bgChild?.parentID !== undefined,
        execution_prompt_calls: state.backgroundExecutionPrompts,
        injected_completion_prompts: state.backgroundInjectedPrompts,
      },
      verdict:
        maxDepth > proposedDefault
          ? "BASELINE UNBOUNDED (structural): depth exceeded the proposed default because no runtime cap exists. Provider-backed G7 remains BLOCKED."
          : "Probe did not exceed the proposed default; inspect terminations before drawing a conclusion.",
    }
  })

  return Effect.runPromise(
    program.pipe(
      withTmpdirInstance({ config: {} }),
      Effect.scoped,
      Effect.provide(AppLayer),
      Effect.catchCause((cause) =>
        Effect.sync(() => ({
          error: "probe failed",
          detail: String(cause),
        })),
      ),
    ),
  )
}

const output = await main()
console.log(JSON.stringify(output, null, 2))
if ("error" in output) process.exitCode = 1
