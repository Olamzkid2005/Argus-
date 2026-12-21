import * as Tool from "./tool"
import DESCRIPTION from "./task.txt"
import { ToolJsonSchema } from "./json-schema"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { BackgroundJob } from "@/background/job"
import { Session } from "@/session/session"
import { SessionID, MessageID } from "../session/schema"
import { MessageV2 } from "../session/message-v2"
import { Agent } from "../agent/agent"
import { deriveSubagentSessionPermission } from "../agent/subagent-permissions"
import type { SessionPrompt } from "../session/prompt"
import { Config } from "@/config/config"
import { Cause, Effect, Exit, Schema, Scope } from "effect"
import { EffectBridge } from "@/effect/bridge"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { Database } from "@opencode-ai/core/database/database"
import * as Log from "@opencode-ai/core/util/log"
import { recordSubagentResult } from "@/argus/engagement/subagent-results"

export interface TaskPromptOps {
  cancel(sessionID: SessionID): Effect.Effect<void>
  resolvePromptParts(template: string): Effect.Effect<SessionPrompt.PromptInput["parts"]>
  prompt(input: SessionPrompt.PromptInput): Effect.Effect<SessionV1.WithParts>
}

export interface TaskMetadata {
  [key: string]: unknown
  taskId?: SessionID
  sessionId: SessionID
  hasResult?: boolean
  error?: string
  state?: "running" | "completed" | "cancelled" | "error"
  timedOut?: boolean
  recovered?: boolean
  background?: boolean
  jobId?: string
  parentSessionId?: SessionID
  parentTaskId?: SessionID
  engagementId?: string
  runId?: string
  agent?: string
  objective?: string
  model?: { modelID: string; providerID: string }
}

const id = "task"
const BACKGROUND_DESCRIPTION = [
  "",
  "",
  [
    "Background mode: background=true launches the subagent asynchronously and returns immediately.",
    "Foreground is the default; use it when you need the result before continuing.",
    "Use background only for independent work that can run while you continue elsewhere.",
    "You will be notified automatically when it finishes.",
  ].join(" "),
].join("\n")

const DEFAULT_WAIT_TIMEOUT_MS = 120_000

function waitTimeout(params: { wait_timeout_ms?: number }): number {
  if (typeof params.wait_timeout_ms === "number" && Number.isFinite(params.wait_timeout_ms)) {
    return Math.max(0, Math.floor(params.wait_timeout_ms))
  }
  const configured = Number(process.env.ARGUS_TASK_WAIT_TIMEOUT_MS ?? "")
  if (Number.isFinite(configured) && configured > 0) return Math.floor(configured)
  return DEFAULT_WAIT_TIMEOUT_MS
}

const BaseParameterFields = {
  description: Schema.String.annotate({ description: "A short (3-5 words) description of the task" }),
  prompt: Schema.String.annotate({ description: "The task for the agent to perform" }),
  subagent_type: Schema.String.annotate({ description: "The type of specialized agent to use for this task" }),
  task_id: Schema.optional(Schema.String).annotate({
    description:
      "Set to resume a previous task session, or to retrieve the durable result of a task that outlived its parent's wait. A completed task is returned without running it again.",
  }),
  wait_timeout_ms: Schema.optional(Schema.Number).annotate({
    description:
      "How long the parent waits before detaching from the child (default 120000). A timeout does not cancel the child; the task keeps its task_id and its result is injected when it finishes.",
  }),
  retrieve: Schema.optional(Schema.Boolean).annotate({
    description:
      "Set true with task_id to retrieve an already-started task's result without sending another prompt or extending its work.",
  }),
  command: Schema.optional(Schema.String).annotate({ description: "The command that triggered this task" }),
}

const BaseParameters = Schema.Struct(BaseParameterFields)

export const Parameters = Schema.Struct({
  ...BaseParameterFields,
  background: Schema.optional(Schema.Boolean).annotate({
    description: "Run the agent in the background. You will be notified when it completes.",
  }),
})

function output(sessionID: SessionID, text: string) {
  return [`<task id="${sessionID}" state="completed">`, "<task_result>", text, "</task_result>", "</task>"].join("\n")
}

function stateOutput(sessionID: SessionID, state: "completed" | "running" | "error" | "cancelled", text: string) {
  const tag = state === "error" ? "task_error" : "task_result"
  return [`<task id="${sessionID}" state="${state}">`, `<${tag}>`, text, `</${tag}>`, "</task>"].join("\n")
}

function timeoutOutput(sessionID: SessionID, waitedMs: number) {
  return [
    `<task id="${sessionID}" state="running">`,
    `<summary>Parent wait timed out after ${waitedMs}ms; child task is still running</summary>`,
    "<task_result>",
    `The child task is still running. It was NOT cancelled and its discovery is NOT lost.`,
    `Call task again with task_id="${sessionID}" and retrieve=true to get the durable result, or wait for the automatic completion message.`,
    "Do not repeat the same investigation while it is running.",
    "</task_result>",
    "</task>",
  ].join("\n")
}

function cancelledOutput(sessionID: SessionID) {
  return [
    `<task id="${sessionID}" state="cancelled">`,
    "<summary>Task cancelled</summary>",
    "<task_result>",
    "The task was explicitly cancelled. This is not a negative security result.",
    "</task_result>",
    "</task>",
  ].join("\n")
}

function backgroundOutput(sessionID: SessionID) {
  return [
    `<task id="${sessionID}" state="running">`,
    "<summary>Background task started</summary>",
    "<task_result>",
    "Background task started. You will be notified automatically when it finishes; do not poll for progress.",
    "Do not duplicate its work. Continue only with non-overlapping work, or stop if there is nothing else useful to do.",
    "</task_result>",
    "</task>",
  ].join("\n")
}

function backgroundUpdateOutput(sessionID: SessionID) {
  return [
    `<task id="${sessionID}" state="running">`,
    "<summary>Background task updated</summary>",
    "<task_result>",
    "Additional context sent to the background task.",
    "</task_result>",
    "</task>",
  ].join("\n")
}

function backgroundMessage(input: {
  sessionID: SessionID
  description: string
  state: "completed" | "error"
  text: string
}) {
  const tag = input.state === "completed" ? "task_result" : "task_error"
  const title =
    input.state === "completed"
      ? `Background task completed: ${input.description}`
      : `Background task failed: ${input.description}`
  return [
    `<task id="${input.sessionID}" state="${input.state}">`,
    `<summary>${title}</summary>`,
    `<${tag}>`,
    input.text,
    `</${tag}>`,
    "</task>",
  ].join("\n")
}

export const TaskTool = Tool.define(
  id,
  Effect.gen(function* () {
    const agent = yield* Agent.Service
    const background = yield* BackgroundJob.Service
    const config = yield* Config.Service
    const sessions = yield* Session.Service
    const scope = yield* Scope.Scope
    const flags = yield* RuntimeFlags.Service
    const database = yield* Database.Service

    const run = Effect.fn("TaskTool.execute")(function* (
      params: Schema.Schema.Type<typeof Parameters>,
      ctx: Tool.Context,
    ) {
      const cfg = yield* config.get()
      const runInBackground = params.background === true
      if (runInBackground && !flags.experimentalBackgroundSubagents) {
        return yield* Effect.fail(
          new Error("Background subagents require OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true"),
        )
      }

      if (!ctx.extra?.bypassAgentCheck) {
        yield* ctx.ask({
          permission: id,
          patterns: [params.subagent_type],
          always: ["*"],
          metadata: {
            description: params.description,
            subagent_type: params.subagent_type,
          },
        })
      }

      const next = yield* agent.get(params.subagent_type)
      if (!next) {
        return yield* Effect.fail(new Error(`Unknown agent type: ${params.subagent_type} is not a valid agent type`))
      }

      // A task that outlived its parent's wait is still recorded in the durable
      // job journal. Return its completed result before touching the session or
      // starting a duplicate child. A running task is waited for (or detached
      // again) with the same task_id.
      if (params.task_id) {
        const existing = yield* background.get(params.task_id)
        if (existing) {
          const sameObjective =
            typeof existing.metadata?.objective === "string" &&
            existing.metadata.objective === params.description &&
            existing.metadata?.background !== true
          const wantsRetrieve = params.retrieve === true || sameObjective
          const canExtendRunning = existing.status === "running" && !wantsRetrieve
          if (!canExtendRunning) {
            if (existing.status === "running") {
              const waited = yield* background.wait({ id: params.task_id, timeout: waitTimeout(params) })
              if (waited.timedOut) {
                return {
                  title: params.description,
                  metadata: { ...metadataForResume(existing), state: "running" as const, timedOut: true },
                  output: timeoutOutput(SessionID.make(params.task_id), waitTimeout(params)),
                }
              }
              if (waited.info?.status === "completed") {
                return {
                  title: params.description,
                  metadata: metadataForResume(waited.info),
                  output: output(SessionID.make(params.task_id), waited.info.output ?? ""),
                }
              }
              if (waited.info?.status === "cancelled") {
                return {
                  title: params.description,
                  metadata: { ...metadataForResume(waited.info), state: "cancelled" as const },
                  output: cancelledOutput(SessionID.make(params.task_id)),
                }
              }
              return {
                title: params.description,
                metadata: { ...metadataForResume(waited.info ?? existing), state: "error" as const },
                output: stateOutput(
                  SessionID.make(params.task_id),
                  "error",
                  waited.info?.error ?? existing.error ?? "task failed",
                ),
              }
            }
            if (existing.status === "completed") {
              return {
                title: params.description,
                metadata: { ...metadataForResume(existing), state: "completed" as const, recovered: true },
                output: output(SessionID.make(params.task_id), existing.output ?? ""),
              }
            }
            if (existing.status === "cancelled") {
              return {
                title: params.description,
                metadata: { ...metadataForResume(existing), state: "cancelled" as const },
                output: cancelledOutput(SessionID.make(params.task_id)),
              }
            }
            return {
              title: params.description,
              metadata: { ...metadataForResume(existing), state: "error" as const },
              output: stateOutput(SessionID.make(params.task_id), "error", existing.error ?? "task failed"),
            }
          }
        }
      }

      const session = params.task_id
        ? yield* sessions.get(SessionID.make(params.task_id)).pipe(Effect.catchCause(() => Effect.succeed(undefined)))
        : undefined
      const parent = yield* sessions.get(ctx.sessionID)
      const parentAgent = parent.agent
        ? yield* agent.get(parent.agent).pipe(Effect.catchCause(() => Effect.succeed(undefined)))
        : undefined
      const nextSession =
        session ??
        (yield* sessions.create({
          parentID: ctx.sessionID,
          title: params.description + ` (@${next.name} subagent)`,
          permission: [
            ...deriveSubagentSessionPermission({
              parentSessionPermission: parent.permission ?? [],
              parentAgent,
              subagent: next,
            }),
            ...(cfg.experimental?.primary_tools?.map((item) => ({
              pattern: "*",
              action: "allow" as const,
              permission: item,
            })) ?? []),
          ],
        }))

      const msg = yield* MessageV2.get({ sessionID: ctx.sessionID, messageID: ctx.messageID }).pipe(
        Effect.provideService(Database.Service, database),
        Effect.orDie,
      )
      if (msg.info.role !== "assistant") return yield* Effect.fail(new Error("Not an assistant message"))

      const model = next.model ?? {
        modelID: msg.info.modelID,
        providerID: msg.info.providerID,
      }
      const engagementId =
        (process.env.ARGUS_ENGAGEMENT_ID ?? "").trim() ||
        (typeof ctx.extra?.engagementId === "string" ? String(ctx.extra.engagementId).trim() : "")
      const runId = (process.env.OPENCODE_RUN_ID ?? "").trim() || ctx.sessionID
      const metadata: TaskMetadata = {
        parentSessionId: ctx.sessionID,
        parentTaskId: ctx.sessionID,
        sessionId: nextSession.id,
        engagementId,
        runId,
        agent: next.name,
        objective: params.description,
        model,
        ...(runInBackground ? { background: true } : {}),
      }

      yield* ctx.metadata({
        title: params.description,
        metadata,
      })

      // Validate required dependencies before the start event: a launch that
      // fails validation must not leave a "started" line with no outcome.
      const ops = ctx.extra?.promptOps as TaskPromptOps | undefined
      if (!ops) return yield* Effect.fail(new Error("TaskTool requires promptOps in ctx.extra"))

      // The parent transcript only shows a one-line chip for a subagent, so the
      // log is the only place the spawn itself is auditable.
      Log.Default.info("subagent started", {
        parent_session: ctx.sessionID,
        child_session: nextSession.id,
        agent: next.name,
        background: runInBackground,
        model: `${model.providerID}/${model.modelID}`,
        description: params.description,
      })
      const subagentStartedAt = Date.now()

      const runTask = Effect.fn("TaskTool.runTask")(function* () {
        const parts = yield* ops.resolvePromptParts(params.prompt)
        const result = yield* ops.prompt({
          messageID: MessageID.ascending(),
          sessionID: nextSession.id,
          model: {
            modelID: model.modelID,
            providerID: model.providerID,
          },
          agent: next.name,
          tools: {
            ...(next.permission.some((rule) => rule.permission === "todowrite") ? {} : { todowrite: false }),
            ...(next.permission.some((rule) => rule.permission === id) ? {} : { task: false }),
            ...Object.fromEntries((cfg.experimental?.primary_tools ?? []).map((item) => [item, false])),
          },
          parts,
        })
        return result.parts.findLast((item) => item.type === "text")?.text ?? ""
      })

      /**
       * Every execution mode funnels through here — foreground, resumed
       * background, background start, cancellation — so each spawned subagent
       * gets exactly one terminal event. A "subagent started" with no matching
       * finish is then a real signal that the process died mid-run.
       */
      let terminalLogged = false
      const logTerminal = (status: "completed" | "failed" | "cancelled", error?: string) => {
        if (terminalLogged) return
        terminalLogged = true
        Log.Default.info("subagent finished", {
          parent_session: ctx.sessionID,
          child_session: nextSession.id,
          agent: next.name,
          status,
          duration: Date.now() - subagentStartedAt,
          ...(status === "completed" ? {} : { error }),
        })
      }
      const logged = (effect: Effect.Effect<string>) =>
        Effect.onExit(effect, (exit) =>
          Effect.sync(() => {
            const status = Exit.isSuccess(exit) ? "completed" : Exit.hasInterrupts(exit) ? "cancelled" : "failed"
            const error = Exit.isFailure(exit) ? Cause.pretty(exit.cause) : undefined
            const text = Exit.isSuccess(exit) ? exit.value : ""
            logTerminal(status, error)
            recordSubagentResult({
              engagementId,
              taskId: nextSession.id,
              parentSessionId: ctx.sessionID,
              agent: next.name,
              objective: params.description,
              status,
              output: text,
              error: error ?? "",
            })
          }),
        )

      function metadataForResume(info: {
        id: string
        metadata?: Record<string, unknown>
        output?: string
        error?: string
      }): TaskMetadata {
        const sessionId = SessionID.make(info.id)
        return {
          taskId: sessionId,
          sessionId,
          ...(info.metadata ?? {}),
          ...(info.output ? { hasResult: true } : {}),
          ...(info.error ? { error: info.error } : {}),
        }
      }

      const inject = Effect.fn("TaskTool.injectBackgroundResult")(function* (
        state: "completed" | "error",
        text: string,
      ) {
        const currentParent = yield* sessions.get(ctx.sessionID)
        yield* ops
          .prompt({
            sessionID: ctx.sessionID,
            agent: currentParent.agent ?? ctx.agent,
            parts: [
              {
                type: "text",
                synthetic: true,
                text: backgroundMessage({
                  sessionID: nextSession.id,
                  description: params.description,
                  state,
                  text,
                }),
              },
            ],
          })
          .pipe(Effect.ignore, Effect.forkIn(scope, { startImmediately: true }))
      })

      // Scheduling itself can fail (background start/extend) before any run
      // wrapper exists. Give those launches their own failed/cancelled event;
      // `logTerminal` ignores it when a run already logged one, so completion
      // records stay single.
      const launch = Effect.gen(function* () {
        if (yield* background.extend({ id: nextSession.id, run: logged(runTask()) })) {
          return {
            title: params.description,
            metadata: {
              ...metadata,
              background: true,
              jobId: nextSession.id,
            },
            output: backgroundUpdateOutput(nextSession.id),
          }
        }

        if (runInBackground) {
          const info = yield* background.start({
            id: nextSession.id,
            type: id,
            title: params.description,
            metadata,
            parentId: ctx.sessionID,
            run: logged(runTask()),
          })
          yield* background.wait({ id: info.id }).pipe(
            Effect.flatMap((result) => {
              if (result.info?.status === "completed") return inject("completed", result.info.output ?? "")
              if (result.info?.status === "error" || result.info?.status === "persistence_failed")
                return inject("error", result.info.error ?? "")
              return Effect.void
            }),
            Effect.forkIn(scope, { startImmediately: true }),
          )

          return {
            title: params.description,
            metadata: {
              ...metadata,
              jobId: info.id,
            },
            output: backgroundOutput(nextSession.id),
          }
        }

        // Foreground execution is durable too: the child runs as a background
        // job, the parent waits with a bounded timeout, and a timeout detaches
        // instead of cancelling. Explicit abort still cancels both the wait and
        // the child process tree.
        const started = yield* background.start({
          id: nextSession.id,
          type: id,
          title: params.description,
          metadata,
          parentId: ctx.sessionID,
          run: logged(runTask()),
        })
        const runCancel = yield* EffectBridge.make()
        const waitMs = waitTimeout(params)
        let aborted = false

        function onAbort() {
          if (aborted || !ops) return
          aborted = true
          const cancel = ops.cancel(nextSession.id).pipe(
            Effect.ignore,
            Effect.flatMap(() => background.cancel(started.id).pipe(Effect.ignore)),
            Effect.asVoid,
          )
          runCancel.fork(cancel)
        }

        return yield* Effect.acquireUseRelease(
          Effect.sync(() => {
            ctx.abort.addEventListener("abort", onAbort)
            if (ctx.abort.aborted) onAbort()
          }),
          () =>
            Effect.gen(function* () {
              const waited = yield* background.wait({ id: started.id, timeout: waitMs })
              if (waited.timedOut) {
                // Do not cancel. When the child finishes, inject the result into
                // the parent so a timed-out wait cannot lose a discovery.
                yield* background
                  .wait({ id: started.id })
                  .pipe(
                    Effect.flatMap((result) => {
                      if (result.info?.status === "completed") return inject("completed", result.info.output ?? "")
                      if (result.info?.status === "error" || result.info?.status === "persistence_failed")
                        return inject("error", result.info.error ?? "")
                      return Effect.void
                    }),
                    Effect.forkIn(scope, { startImmediately: true }),
                  )
                return {
                  title: params.description,
                  metadata: { ...metadata, state: "running" as const, timedOut: true },
                  output: timeoutOutput(nextSession.id, waitMs),
                }
              }
              const info = waited.info
              if (!info) {
                return {
                  title: params.description,
                  metadata: { ...metadata, state: "error" as const },
                  output: stateOutput(nextSession.id, "error", "task ended without a durable result"),
                }
              }
              if (info.status === "completed") {
                return {
                  title: params.description,
                  metadata: { ...metadata, state: "completed" as const },
                  output: output(nextSession.id, info.output ?? ""),
                }
              }
              if (info.status === "cancelled") {
                return {
                  title: params.description,
                  metadata: { ...metadata, state: "cancelled" as const },
                  output: cancelledOutput(nextSession.id),
                }
              }
              return {
                title: params.description,
                metadata: { ...metadata, state: "error" as const, error: info.error ?? "task failed" },
                output: stateOutput(nextSession.id, "error", info.error ?? "task failed"),
              }
            }),
          (_, exit) =>
            Effect.gen(function* () {
              if (Exit.hasInterrupts(exit)) {
                yield* ops.cancel(nextSession.id).pipe(Effect.ignore)
                yield* background.cancel(nextSession.id).pipe(Effect.ignore)
              }
            }).pipe(
              Effect.ensuring(
                Effect.sync(() => {
                  ctx.abort.removeEventListener("abort", onAbort)
                }),
              ),
            ),
        )
      })

      return yield* Effect.onExit(launch, (exit) =>
        Exit.isSuccess(exit)
          ? Effect.void
          : Effect.sync(() => {
              const status = Exit.hasInterrupts(exit) ? "cancelled" : "failed"
              logTerminal(status, Exit.isFailure(exit) ? Cause.pretty(exit.cause) : undefined)
            }),
      )
    })

    return {
      description: flags.experimentalBackgroundSubagents ? DESCRIPTION + BACKGROUND_DESCRIPTION : DESCRIPTION,
      parameters: Parameters,
      jsonSchema: flags.experimentalBackgroundSubagents ? undefined : ToolJsonSchema.fromSchema(BaseParameters),
      execute: (params: Schema.Schema.Type<typeof Parameters>, ctx: Tool.Context): Effect.Effect<Tool.ExecuteResult<TaskMetadata>> =>
        run(params, ctx).pipe(Effect.orDie),
    }
  }),
)
