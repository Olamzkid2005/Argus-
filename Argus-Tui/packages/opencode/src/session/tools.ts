import { Agent } from "@/agent/agent"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Provider } from "@/provider/provider"
import { ProviderTransform } from "@/provider/transform"
import { MCP } from "@/mcp"
import { Permission } from "@/permission"
import { Tool } from "@/tool/tool"
import { ToolJsonSchema } from "@/tool/json-schema"
import { ToolRegistry } from "@/tool/registry"
import { Truncate } from "@/tool/truncate"

import { Plugin } from "@/plugin"
import { readEngagementBinding, type EngagementBinding } from "@/argus/engagement/session-binding"
import { enforceRepairBoundary, readRepairBinding } from "@/argus/repair/boundary"
import { clearAutoBriefCache } from "@/argus/prompt/auto-brief-cache"
import { recordFreeflowToolFailure } from "@/argus/investigation/supervision-bridge"

function readRepairBindingSafe(metadata: unknown) {
  try {
    return readRepairBinding(metadata)
  } catch {
    // A malformed binding is refused by enforceRepairBoundary; here it simply
    // yields no binding, and the shell treats "malformed present" as fail-closed
    // only via the boundary gate.
    return undefined
  }
}
import type { TaskPromptOps } from "@/tool/task"
import { type Tool as AITool, tool, jsonSchema, type ToolExecutionOptions, asSchema } from "ai"
import { Effect } from "effect"
import { MessageV2 } from "./message-v2"
import { Session } from "./session"
import { SessionProcessor } from "./processor"
import { PartID } from "./schema"
import { Log } from "@opencode-ai/core/util/log"
import { EffectBridge } from "@/effect/bridge"
import { ProviderV2 } from "@opencode-ai/core/provider"

const log = Log.create({ service: "session.tools" })

export const resolve = Effect.fn("SessionTools.resolve")(function* (input: {
  agent: Agent.Info
  model: Provider.Model
  session: Session.Info
  processor: Pick<SessionProcessor.Handle, "message" | "updateToolCall" | "completeToolCall">
  bypassAgentCheck: boolean
  messages: SessionV1.WithParts[]
  promptOps: TaskPromptOps
}) {
  using _ = log.time("resolveTools")
  const tools: Record<string, AITool> = {}
  const run = yield* EffectBridge.make()
  const plugin = yield* Plugin.Service
  const permission = yield* Permission.Service
  const registry = yield* ToolRegistry.Service
  const mcp = yield* MCP.Service
  const truncate = yield* Truncate.Service

  // Engagement identity comes from this session's own validated binding
  // (Session.metadata), never from a process-global or on-disk pointer. An
  // ordinary session has no binding, so no engagement is attached. A malformed
  // binding is left absent here; the engagement-dependent tools fail explicitly
  // when they resolve it from the persisted session.
  let engagement: EngagementBinding | undefined
  try {
    engagement = readEngagementBinding(input.session.metadata)
  } catch {
    engagement = undefined
  }

  // Exact tool catalogue for this session. The task tool persists the child's
  // resolved tool grant to the collaboration authority but cannot reach the
  // registry itself, so the ids travel in the tool context.
  const mcpTools = yield* mcp.tools()
  const mcpToolIDs = Object.keys(mcpTools)
  const toolIDs = [...(yield* registry.ids()), ...mcpToolIDs]
  const registryTools = yield* registry.tools({
    modelID: ProviderV2.ModelID.make(input.model.api.id),
    providerID: input.model.providerID,
    agent: input.agent,
  })
  // The enabled, model-appropriate tool surface for this turn. The capability
  // catalogue reports disabled command-only/flag-gated tools explicitly
  // instead of pretending they are executable.
  const enabledToolIDs = [...registryTools.map((item) => item.id), ...mcpToolIDs]
  const effectivePermission = Permission.merge(input.agent.permission, input.session.permission ?? [])

  const context = (args: Record<string, unknown>, options: ToolExecutionOptions): Tool.Context => ({
    sessionID: input.session.id,
    abort: options.abortSignal!,
    messageID: input.processor.message.id,
    callID: options.toolCallId,
    extra: {
      model: input.model,
      bypassAgentCheck: input.bypassAgentCheck,
      promptOps: input.promptOps,
      toolIDs,
      enabledToolIDs,
      mcpToolIDs,
      effectivePermission,
      engagementId: engagement?.engagementId,
      engagementTarget: engagement?.target,
      repairBinding: readRepairBindingSafe(input.session.metadata),
    },
    agent: input.agent.name,
    messages: input.messages,
    metadata: (val) =>
      input.processor.updateToolCall(options.toolCallId, (match) => {
        if (!["running", "pending"].includes(match.state.status)) return match
        return {
          ...match,
          state: {
            title: val.title,
            metadata: val.metadata,
            status: "running",
            input: args,
            time: { start: Date.now() },
          },
        }
      }),
    ask: (req) =>
      permission
        .ask({
          ...req,
          sessionID: input.session.id,
          tool: { messageID: input.processor.message.id, callID: options.toolCallId },
          ruleset: Permission.merge(input.agent.permission, input.session.permission ?? []),
        })
        .pipe(Effect.orDie),
  })

  for (const item of registryTools) {
    const schema = ProviderTransform.schema(input.model, ToolJsonSchema.fromTool(item))
    tools[item.id] = tool({
      description: item.description,
      inputSchema: jsonSchema(schema),
      execute(args, options) {
        return run.promise(
          Effect.gen(function* () {
            const ctx = context(args, options)
            // Host authorization for plugin/custom tools runs above the
            // plugin `tool.execute.before` hook so no plugin event handler
            // runs before the approval gate. If a handler mutates the
            // arguments, item.execute re-checks the changed pattern signature.
            if (item.authorize) yield* item.authorize(args, ctx)
            // Repair-session boundary (Milestone 5): a session bound to a repair
            // worktree may not mutate anything outside it or integrate the
            // repair. Ordinary sessions carry no binding and are unaffected.
            yield* enforceRepairBoundary(
              { get: (id) => Session.use.get(id) as any },
              input.session.id,
              item.id,
              (args ?? {}) as Record<string, unknown>,
            )
            yield* plugin.trigger(
              "tool.execute.before",
              { tool: item.id, sessionID: ctx.sessionID, callID: ctx.callID },
              { args },
            )
            const result = yield* item.execute(args, ctx)
            // Free-flow adaptation (Milestone 7): an engagement-bound tool
            // outcome may change the next planning step. Clear the cached
            // brief, and record an unavailable/failing engagement tool so the
            // next brief replans instead of repeating the same call.
            if (engagement?.engagementId && process.env.ARGUS_MODE === "1") {
              const metadata = (result.metadata ?? {}) as Record<string, unknown>
              const failed =
                metadata.success === false ||
                /completed with issues|unavailable|not installed|not found/i.test(result.title ?? "")
              if (failed && item.id !== "todowrite" && item.id !== "argus-intelligence") {
                const errorText = [
                  typeof metadata.error === "string" ? metadata.error : "",
                  typeof result.output === "string" ? result.output.slice(0, 500) : "",
                ]
                  .filter(Boolean)
                  .join(" | ")
                clearAutoBriefCache()
                yield* Effect.promise(() =>
                  recordFreeflowToolFailure({
                    engagementId: engagement.engagementId,
                    sessionId: String(ctx.sessionID),
                    tool: item.id,
                    target: engagement.target,
                    endpoint:
                      typeof (args as Record<string, unknown>)?.target === "string"
                        ? String((args as Record<string, unknown>).target)
                        : typeof (args as Record<string, unknown>)?.url === "string"
                          ? String((args as Record<string, unknown>).url)
                          : engagement.target,
                    error: errorText,
                    agent: ctx.agent,
                  }),
                ).pipe(Effect.catch(() => Effect.succeed({ recorded: false })))
              }
            }
            if (engagement?.engagementId) clearAutoBriefCache()
            const output = {
              ...result,
              attachments: result.attachments?.map((attachment) => ({
                ...attachment,
                id: PartID.ascending(),
                sessionID: ctx.sessionID,
                messageID: input.processor.message.id,
              })),
            }
            yield* plugin.trigger(
              "tool.execute.after",
              { tool: item.id, sessionID: ctx.sessionID, callID: ctx.callID, args },
              output,
            )
            if (options.abortSignal?.aborted) {
              yield* input.processor.completeToolCall(options.toolCallId, output)
            }
            return output
          }),
        )
      },
    })
  }

  for (const [key, item] of Object.entries(mcpTools)) {
    const execute = item.execute
    if (!execute) continue

    const schema = yield* Effect.promise(() => Promise.resolve(asSchema(item.inputSchema).jsonSchema))
    const transformed = ProviderTransform.schema(input.model, schema)
    item.inputSchema = jsonSchema(transformed)
    item.execute = (args, opts) =>
      run.promise(
        Effect.gen(function* () {
          const ctx = context(args, opts)
          // Repair-session boundary applies to MCP tools too (Milestone 5).
          yield* enforceRepairBoundary(
            { get: (id) => Session.use.get(id) as any },
            input.session.id,
            key,
            (args ?? {}) as Record<string, unknown>,
          )
          yield* plugin.trigger(
            "tool.execute.before",
            { tool: key, sessionID: ctx.sessionID, callID: opts.toolCallId },
            { args },
          )
          const result: Awaited<ReturnType<NonNullable<typeof execute>>> = yield* Effect.gen(function* () {
            yield* ctx.ask({ permission: key, metadata: {}, patterns: ["*"], always: ["*"] })
            return yield* Effect.promise(() => execute(args, opts))
          }).pipe(
            Effect.withSpan("Tool.execute", {
              attributes: {
                "tool.name": key,
                "tool.call_id": opts.toolCallId,
                "session.id": ctx.sessionID,
                "message.id": input.processor.message.id,
              },
            }),
          )
          yield* plugin.trigger(
            "tool.execute.after",
            { tool: key, sessionID: ctx.sessionID, callID: opts.toolCallId, args },
            result,
          )

          const textParts: string[] = []
          const attachments: Omit<SessionV1.FilePart, "id" | "sessionID" | "messageID">[] = []
          for (const contentItem of result.content) {
            if (contentItem.type === "text") textParts.push(contentItem.text)
            else if (contentItem.type === "image") {
              attachments.push({
                type: "file",
                mime: contentItem.mimeType,
                url: `data:${contentItem.mimeType};base64,${contentItem.data}`,
              })
            } else if (contentItem.type === "resource") {
              const { resource } = contentItem
              if (resource.text) textParts.push(resource.text)
              if (resource.blob) {
                attachments.push({
                  type: "file",
                  mime: resource.mimeType ?? "application/octet-stream",
                  url: `data:${resource.mimeType ?? "application/octet-stream"};base64,${resource.blob}`,
                  filename: resource.uri,
                })
              }
            }
          }

          const truncated = yield* truncate.output(textParts.join("\n\n"), {}, input.agent)
          const metadata = {
            ...result.metadata,
            truncated: truncated.truncated,
            ...(truncated.truncated && { outputPath: truncated.outputPath }),
          }

          const output = {
            title: "",
            metadata,
            output: truncated.content,
            attachments: attachments.map((attachment) => ({
              ...attachment,
              id: PartID.ascending(),
              sessionID: ctx.sessionID,
              messageID: input.processor.message.id,
            })),
            content: result.content,
          }
          if (opts.abortSignal?.aborted) {
            yield* input.processor.completeToolCall(opts.toolCallId, output)
          }
          return output
        }),
      )
    tools[key] = item
  }

  return tools
})

export * as SessionTools from "./tools"
