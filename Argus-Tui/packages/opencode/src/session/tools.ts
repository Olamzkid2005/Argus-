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
import {
  readEngagementBinding,
  resolveSessionBinding,
  type EngagementBinding,
  type SessionBindingStore,
} from "@/argus/engagement/session-binding"
import { enforceRepairBoundary, readRepairBinding } from "@/argus/repair/boundary"
import { clearAutoBriefCache } from "@/argus/prompt/auto-brief-cache"
import { recordFreeflowToolFailure, recordFreeflowToolOutcome } from "@/argus/investigation/supervision-bridge"
import { recordNativeToolActivity } from "@/argus/security/runtime-telemetry"
import { REGISTRY_TOOL_SPECS } from "@/tool/argus-tools.specs.generated"
import {
  TWINJAR_SERVER_NAME,
  TWINJAR_SETUP_TOOLS,
  twinjarSnapshotFromMcpStatus,
  twinjarToolName,
  type TwinjarToolName,
} from "@/argus/integrations/twinjar"
import {
  captureTwinjarObservation,
  resolveTwinjarRecordContext,
  twinjarResultText,
  validateTwinjarCall,
  validateTwinjarOutputScope,
  type TwinjarCallDecision,
  type TwinjarRecordedResult,
} from "@/argus/integrations/twinjar-runtime"
import {
  RADIOCHRON_SERVER_NAME,
  radiochronSnapshotFromMcpStatus,
  radiochronToolName,
  type RadiochronToolName,
} from "@/argus/integrations/radiochron"
import {
  captureRadiochronObservation,
  radiochronResultText,
  validateRadiochronCall,
  type RadiochronCallDecision,
} from "@/argus/integrations/radiochron-runtime"
import {
  MCPAD_SERVER_NAME,
  mcpadSnapshotFromMcpStatus,
  mcpadToolName,
  type McpadToolName,
} from "@/argus/integrations/mcpad"
import {
  captureMcpadObservation,
  mcpResultText as mcpadResultText,
  validateMcpadCall,
  type McpadCallDecision,
} from "@/argus/integrations/mcpad-runtime"
import {
  PENTESTER_SERVER_NAME,
  pentesterSnapshotFromMcpStatus,
  pentesterToolName,
} from "@/argus/integrations/pentester"
import {
  capturePentesterObservation,
  mcpResultText as pentesterResultText,
  validatePentesterCall,
  type PentesterCallDecision,
} from "@/argus/integrations/pentester-runtime"

/** Tools whose execution already writes its own supervision/egress activity. */
const SELF_RECORDED_TOOL_IDS = new Set<string>([
  ...REGISTRY_TOOL_SPECS.map((spec) => spec.id),
  "shell",
  "webfetch",
  "argus-intelligence",
  "argus-history",
  "todowrite",
])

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
import { Effect, Option } from "effect"
import { MessageV2 } from "./message-v2"
import { Session } from "./session"
import { SessionProcessor } from "./processor"
import { PartID, type SessionID } from "./schema"
import { Log } from "@opencode-ai/core/util/log"
import { EffectBridge } from "@/effect/bridge"
import { ProviderV2 } from "@opencode-ai/core/provider"

const log = Log.create({ service: "session.tools" })

function mcpTextResult(text: string, isError: boolean) {
  return {
    content: [{ type: "text" as const, text }],
    isError,
    metadata: { success: !isError, ...(isError ? { error: text } : {}) },
  }
}

/**
 * Integration-owned MCP tool id prefixes. An id under one of these namespaces
 * must resolve to a known integration tool; otherwise the upstream tool list
 * drifted (renamed/added tool) or an operator overrode Pentester's tool set,
 * and running it raw would skip binding validation, target/scope checks and
 * evidence capture.
 */
const INTEGRATION_TOOL_PREFIXES = [
  { prefix: `${TWINJAR_SERVER_NAME}_`, integration: "twinjar" },
  { prefix: `${RADIOCHRON_SERVER_NAME}_`, integration: "radiochron" },
  { prefix: `${MCPAD_SERVER_NAME}_`, integration: "mcpAD" },
  { prefix: `${PENTESTER_SERVER_NAME}_`, integration: "Pentester-MCP" },
] as const

/** Refusal text for an integration-prefixed tool id no resolver recognised. */
export function integrationGovernanceRefusal(toolId: string): string | undefined {
  const integration = INTEGRATION_TOOL_PREFIXES.find((entry) => toolId.startsWith(entry.prefix))?.integration
  if (!integration) return undefined
  return `refusing ${toolId}: not a recognised ${integration} tool id; the integration's tool list changed and this call needs an Argus update`
}

/**
 * Execute an MCP tool that none of the integration resolvers claimed. A plain
 * non-integration id runs unchanged; an id under an integration prefix fails
 * closed instead of bypassing that integration's governance.
 */
export function executeUnclaimedMcpTool(input: {
  key: string
  execute: (args: any, opts: any) => Promise<any>
  args: unknown
  opts: unknown
  engagement?: EngagementBinding
}): Effect.Effect<any, never, never> {
  return Effect.gen(function* () {
    const refusal = integrationGovernanceRefusal(input.key)
    if (refusal) {
      recordNativeToolActivity({
        engagementId: input.engagement?.engagementId ?? "",
        tool: input.key,
        target: input.engagement?.target,
        success: false,
        error: refusal,
        kind: "blocked",
      })
      return mcpTextResult(refusal, true) as any
    }
    return yield* Effect.promise(() => input.execute(input.args, input.opts))
  })
}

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
  const mcpStatuses = yield* mcp.status()
  const twinjarSnapshot = twinjarSnapshotFromMcpStatus(mcpStatuses[TWINJAR_SERVER_NAME])
  const radiochronSnapshot = radiochronSnapshotFromMcpStatus(mcpStatuses[RADIOCHRON_SERVER_NAME])
  const mcpadSnapshot = mcpadSnapshotFromMcpStatus(mcpStatuses[MCPAD_SERVER_NAME])
  const pentesterSnapshot = pentesterSnapshotFromMcpStatus(mcpStatuses[PENTESTER_SERVER_NAME])

  // Resolve the validated engagement binding for an external MCP call. Identity
  // is always the session's own validated binding (never model input or env).
  const resolveValidatedBinding = Effect.fnUntraced(function* (sessionID: SessionID) {
    const maybeService = yield* Effect.serviceOption(Session.Service)
    if (Option.isNone(maybeService)) {
      return {
        ok: false as const,
        error: "no session context is available to resolve a validated engagement",
      }
    }
    return yield* resolveSessionBinding(maybeService.value as unknown as SessionBindingStore, sessionID).pipe(
      Effect.map((binding) => ({ ok: true as const, binding: binding ?? undefined })),
      Effect.catch((error) =>
        Effect.succeed({
          ok: false as const,
          error: error instanceof Error ? error.message : String(error),
        }),
      ),
    )
  })

  const preflightTwinjar = Effect.fnUntraced(function* (
    tool: TwinjarToolName,
    args: Record<string, unknown>,
    sessionID: SessionID,
  ) {
    // Setup tools (`status`, `connect_browser`) neither read recorded traffic
    // nor send a request, so they need no engagement binding and must work even
    // when no session store is available.
    let binding: EngagementBinding | undefined
    if (!TWINJAR_SETUP_TOOLS.has(tool)) {
      const bindingResult = yield* resolveValidatedBinding(sessionID)
      if (!bindingResult.ok) {
        return { ok: false as const, error: `refusing twinjar_${tool}: ${bindingResult.error}` }
      }
      binding = bindingResult.binding
    }
    const needsRecorded = tool === "send_request" || tool === "compare_accounts"
    const requestId = typeof args.request === "string" ? args.request.trim() : ""
    let recorded: TwinjarRecordedResult | undefined
    if (needsRecorded && requestId) {
      const clients = yield* mcp.clients()
      recorded = yield* Effect.promise(() =>
        resolveTwinjarRecordContext(clients[TWINJAR_SERVER_NAME], requestId),
      )
    }
    const decision: TwinjarCallDecision = validateTwinjarCall({
      binding,
      tool,
      args,
      recorded,
    })
    return decision
  })

  const preflightRadiochron = Effect.fnUntraced(function* (
    tool: RadiochronToolName,
    args: Record<string, unknown>,
    sessionID: SessionID,
  ) {
    const bindingResult = yield* resolveValidatedBinding(sessionID)
    if (!bindingResult.ok) {
      return { ok: false as const, error: `refusing radiochron_${tool}: ${bindingResult.error}` }
    }
    const decision: RadiochronCallDecision = validateRadiochronCall({
      binding: bindingResult.binding,
      tool,
      args,
    })
    return decision
  })

  const preflightMcpad = Effect.fnUntraced(function* (
    tool: McpadToolName,
    args: Record<string, unknown>,
    sessionID: SessionID,
  ) {
    const bindingResult = yield* resolveValidatedBinding(sessionID)
    if (!bindingResult.ok) {
      return { ok: false as const, error: `refusing mcpad_${tool}: ${bindingResult.error}` }
    }
    const decision: McpadCallDecision = validateMcpadCall({
      binding: bindingResult.binding,
      tool,
      args,
    })
    return decision
  })

  const preflightPentester = Effect.fnUntraced(function* (
    tool: string,
    args: Record<string, unknown>,
    sessionID: SessionID,
  ) {
    const bindingResult = yield* resolveValidatedBinding(sessionID)
    if (!bindingResult.ok) {
      return { ok: false as const, error: `refusing pentester_${tool}: ${bindingResult.error}` }
    }
    const decision: PentesterCallDecision = validatePentesterCall({
      binding: bindingResult.binding,
      tool,
      args,
    })
    return decision
  })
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
      twinjar: twinjarSnapshot,
      radiochron: radiochronSnapshot,
      mcpad: mcpadSnapshot,
      pentester: pentesterSnapshot,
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
            // Free-flow adaptation (Milestone 7): every engagement-bound tool
            // outcome may change the next planning step. Clear the cached
            // brief and record the tool outcome in the existing supervision
            // store so progress evaluation and the next brief see it. Tools
            // that already record themselves (registry, shell/webfetch egress,
            // intelligence/history, todo mirror) are skipped to avoid double
            // counting a single invocation as several activities.
            if (
              engagement?.engagementId &&
              process.env.ARGUS_MODE === "1" &&
              !SELF_RECORDED_TOOL_IDS.has(item.id)
            ) {
              const metadata = (result.metadata ?? {}) as Record<string, unknown>
              const failed =
                metadata.success === false ||
                /completed with issues|unavailable|not installed|not found/i.test(result.title ?? "")
              const toolArgs = (args ?? {}) as Record<string, unknown>
              const endpoint =
                typeof toolArgs.target === "string"
                  ? toolArgs.target
                  : typeof toolArgs.url === "string"
                    ? toolArgs.url
                    : engagement.target
              const errorText = [
                typeof metadata.error === "string" ? metadata.error : "",
                typeof result.output === "string" ? result.output.slice(0, 500) : "",
              ]
                .filter(Boolean)
                .join(" | ")
              clearAutoBriefCache()
              yield* Effect.promise(() =>
                failed
                  ? recordFreeflowToolFailure({
                      engagementId: engagement.engagementId!,
                      sessionId: String(ctx.sessionID),
                      tool: item.id,
                      target: engagement.target,
                      endpoint,
                      error: errorText,
                      agent: ctx.agent,
                    })
                  : recordFreeflowToolOutcome({
                      engagementId: engagement.engagementId!,
                      sessionId: String(ctx.sessionID),
                      tool: item.id,
                      target: engagement.target,
                      endpoint,
                      agent: ctx.agent,
                      success: true,
                    }),
              ).pipe(Effect.catch(() => Effect.succeed({ recorded: false })))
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
    // Twinjar is an external MCP server named `twinjar`; its tools are the six
    // `twinjar_*` ids. Governance only applies to those ids, leaving every
    // other MCP tool on the unchanged path.
    const twinjarName = twinjarToolName(key)
    // Radiochron is a second external MCP server named `radiochron`; its tools
    // are the `radiochron_*` ids and use the same governance/evidence pattern.
    const radiochronName = radiochronToolName(key)
    // mcpAD and Pentester-MCP follow the same pattern: every call needs
    // a validated engagement binding and successful calls are captured as
    // observed evidence.
    const mcpadName = mcpadToolName(key)
    const pentesterName = pentesterToolName(key)

    const schema = yield* Effect.promise(() => Promise.resolve(asSchema(item.inputSchema).jsonSchema))
    const transformed = ProviderTransform.schema(input.model, schema)
    item.inputSchema = jsonSchema(transformed)
    item.execute = (args, opts) =>
      run.promise(
        Effect.gen(function* () {
          const ctx = context(args, opts)
          const mcpStartedAt = Date.now()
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
            if (!twinjarName && !radiochronName && !mcpadName && !pentesterName) {
              return yield* executeUnclaimedMcpTool({ key, execute, args, opts, engagement })
            }

            if (twinjarName) {
              const callArgs = (args ?? {}) as Record<string, unknown>
              const decision = yield* preflightTwinjar(twinjarName, callArgs, input.session.id)
              if (!decision.ok) {
                recordNativeToolActivity({
                  engagementId: engagement?.engagementId ?? "",
                  tool: key,
                  durationMs: Date.now() - mcpStartedAt,
                  target: engagement?.target,
                  success: false,
                  error: decision.error,
                  kind: "blocked",
                })
                return mcpTextResult(decision.error, true) as any
              }

              const raw = (yield* Effect.promise(() => execute(decision.args, opts))) as any
              const rawText = twinjarResultText(raw)
              if (decision.context.postcheck) {
                const scope = validateTwinjarOutputScope({
                  tool: twinjarName,
                  output: rawText,
                  binding: decision.context.binding,
                })
                if (!scope.ok) {
                  recordNativeToolActivity({
                    engagementId: engagement?.engagementId ?? "",
                    tool: key,
                    durationMs: Date.now() - mcpStartedAt,
                    target: decision.context.url ?? decision.context.engagementTarget,
                    success: false,
                    error: scope.error,
                    kind: "blocked",
                  })
                  return mcpTextResult(scope.error, true) as any
                }
              }

              if (!raw.isError && decision.context.evidence && decision.context.engagementId) {
                const captured = yield* Effect.promise(() =>
                  captureTwinjarObservation({
                    engagementId: decision.context.engagementId as string,
                    agent: ctx.agent,
                    sessionID: ctx.sessionID,
                    tool: twinjarName,
                    args: decision.args,
                    context: decision.context,
                    output: rawText,
                  }),
                )
                raw.metadata = {
                  ...(raw.metadata ?? {}),
                  twinjar_evidence: captured.ok
                    ? {
                        package_id: captured.packageId,
                        artifact: captured.artifactPath,
                        manifest: captured.manifestPath,
                      }
                    : { error: captured.error },
                }
              }

              const failed = Boolean(raw.isError)
              recordNativeToolActivity({
                engagementId: engagement?.engagementId ?? "",
                tool: key,
                durationMs: Date.now() - mcpStartedAt,
                target: decision.context.url ?? decision.context.engagementTarget,
                success: !failed,
                error: failed ? rawText.slice(0, 300) : undefined,
              })
              return raw
            }

            if (!radiochronName) {
              if (mcpadName) {
                const callArgs = (args ?? {}) as Record<string, unknown>
                const decision = yield* preflightMcpad(mcpadName, callArgs, input.session.id)
                if (!decision.ok) {
                  recordNativeToolActivity({
                    engagementId: engagement?.engagementId ?? "",
                    tool: key,
                    durationMs: Date.now() - mcpStartedAt,
                    target: engagement?.target,
                    success: false,
                    error: decision.error,
                    kind: "blocked",
                  })
                  return mcpTextResult(decision.error, true) as any
                }

                const raw = (yield* Effect.promise(() => execute(decision.args, opts))) as any
                const rawText = mcpadResultText(raw)
                if (!raw.isError && decision.context.evidence && decision.context.engagementId) {
                  const captured = yield* Effect.promise(() =>
                    captureMcpadObservation({
                      engagementId: decision.context.engagementId as string,
                      agent: ctx.agent,
                      sessionID: ctx.sessionID,
                      tool: mcpadName,
                      args: decision.args,
                      context: decision.context,
                      output: rawText,
                    }),
                  )
                  raw.metadata = {
                    ...(raw.metadata ?? {}),
                    mcpad_evidence: captured.ok
                      ? {
                          package_id: captured.packageId,
                          artifact: captured.artifactPath,
                          manifest: captured.manifestPath,
                        }
                      : { error: captured.error },
                  }
                }

                const failed = Boolean(raw.isError)
                recordNativeToolActivity({
                  engagementId: engagement?.engagementId ?? "",
                  tool: key,
                  durationMs: Date.now() - mcpStartedAt,
                  target: decision.context.targets[0] ?? decision.context.engagementTarget,
                  success: !failed,
                  error: failed ? rawText.slice(0, 300) : undefined,
                })
                return raw
              }

              if (pentesterName) {
                const callArgs = (args ?? {}) as Record<string, unknown>
                const decision = yield* preflightPentester(pentesterName, callArgs, input.session.id)
                if (!decision.ok) {
                  recordNativeToolActivity({
                    engagementId: engagement?.engagementId ?? "",
                    tool: key,
                    durationMs: Date.now() - mcpStartedAt,
                    target: engagement?.target,
                    success: false,
                    error: decision.error,
                    kind: "blocked",
                  })
                  return mcpTextResult(decision.error, true) as any
                }

                const raw = (yield* Effect.promise(() => execute(decision.args, opts))) as any
                const rawText = pentesterResultText(raw)
                if (!raw.isError && decision.context.evidence && decision.context.engagementId) {
                  const captured = yield* Effect.promise(() =>
                    capturePentesterObservation({
                      engagementId: decision.context.engagementId as string,
                      agent: ctx.agent,
                      sessionID: ctx.sessionID,
                      tool: pentesterName,
                      args: decision.args,
                      context: decision.context,
                      output: rawText,
                    }),
                  )
                  raw.metadata = {
                    ...(raw.metadata ?? {}),
                    pentester_evidence: captured.ok
                      ? {
                          package_id: captured.packageId,
                          artifact: captured.artifactPath,
                          manifest: captured.manifestPath,
                        }
                      : { error: captured.error },
                  }
                }

                const failed = Boolean(raw.isError)
                recordNativeToolActivity({
                  engagementId: engagement?.engagementId ?? "",
                  tool: key,
                  durationMs: Date.now() - mcpStartedAt,
                  target: decision.context.targets[0] ?? decision.context.engagementTarget,
                  success: !failed,
                  error: failed ? rawText.slice(0, 300) : undefined,
                })
                return raw
              }

              return yield* Effect.promise(() => execute(args, opts))
            }
            const callArgs = (args ?? {}) as Record<string, unknown>
            const decision = yield* preflightRadiochron(radiochronName, callArgs, input.session.id)
            if (!decision.ok) {
              recordNativeToolActivity({
                engagementId: engagement?.engagementId ?? "",
                tool: key,
                durationMs: Date.now() - mcpStartedAt,
                target: engagement?.target,
                success: false,
                error: decision.error,
                kind: "blocked",
              })
              return mcpTextResult(decision.error, true) as any
            }

            const raw = (yield* Effect.promise(() => execute(decision.args, opts))) as any
            const rawText = radiochronResultText(raw)
            if (!raw.isError && decision.context.evidence && decision.context.engagementId) {
              const captured = yield* Effect.promise(() =>
                captureRadiochronObservation({
                  engagementId: decision.context.engagementId as string,
                  agent: ctx.agent,
                  sessionID: ctx.sessionID,
                  tool: radiochronName,
                  args: decision.args,
                  context: decision.context,
                  output: rawText,
                }),
              )
              raw.metadata = {
                ...(raw.metadata ?? {}),
                radiochron_evidence: captured.ok
                  ? {
                      package_id: captured.packageId,
                      artifact: captured.artifactPath,
                      manifest: captured.manifestPath,
                    }
                  : { error: captured.error },
              }
            }

            const failed = Boolean(raw.isError)
            recordNativeToolActivity({
              engagementId: engagement?.engagementId ?? "",
              tool: key,
              durationMs: Date.now() - mcpStartedAt,
              target: decision.context.targets[0] ?? decision.context.engagementTarget,
              success: !failed,
              error: failed ? rawText.slice(0, 300) : undefined,
            })
            return raw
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
