/**
 * Native TUI surface for the unified collaboration layer.
 *
 * The TUI task tool owns subagent execution. This tool exposes the same
 * durable collaboration records the Python workers use: shared discoveries,
 * structured agent messages, hierarchy inspection and challenge/verification
 * records. Each TUI session maps to one collaboration agent (subagent
 * sessions become children of their parent session) so hierarchy and limits
 * stay aligned with the task tree.
 *
 * Execution-requiring collaboration tools (delegate_agent,
 * delegate_agents_parallel, challenge_discovery) are refused by the helper
 * with a structured error: no executor is available here, so use the task tool
 * to spawn subagents and this tool for coordination. Planning/coordination
 * data only: it never grants execution permission or widens engagement scope.
 */
import { execFile } from "child_process"
import { join } from "path"
import { Effect, Schema } from "effect"
import * as Tool from "./tool"
import { redactSensitiveEnvValues } from "./argus-tools"
import { PROJECT_ROOT } from "../argus/shared/path"
import {
  buildIntelligenceEnv,
  resolveIntelligencePython,
} from "./argus-intelligence"
import { callCollaborationLifecycle } from "../argus/engagement/collaboration-lifecycle"
import {
  ensureSessionBinding,
  readEngagementBinding,
  resolveSessionBinding,
  targetMismatchError,
  validateEngagementId,
  type EngagementBinding,
  type SessionBindingStore,
} from "../argus/engagement/session-binding"
import { Session } from "@/session/session"
import { SessionID } from "@/session/schema"
import { BackgroundJob } from "@/background/job"
import { SessionRunState } from "@/session/run-state"

const DESCRIPTION = `Coordinate with other Argus agents through the shared collaboration layer.
Actions:
- publish_discovery: share a discovery (summary, discovery_type, optional payload JSON, confidence, status, evidence_refs)
- query_discoveries: read shared discoveries (query, discovery_type, status, limit)
- send_message: send a structured message to a related agent (recipient_id, message_type, payload JSON, correlation_id, evidence_refs)
- read_messages: read unacknowledged messages for this session (message_types, limit)
- acknowledge_messages: acknowledge processed messages (message_ids comma-separated)
- hierarchy: inspect the complete agent hierarchy with statuses and objectives
- children: list direct children of this session
- update_progress: record this agent's progress (progress, optional objective)
- request_verification: ask an independent peer to verify a discovery (discovery_id, optional agent_id, reason)
- submit_verification_result: record a verification outcome (discovery_id, outcome, evidence_refs, notes)
- wait: wait for a native TUI task and collect its result (agent_id, optional timeout in seconds)
- cancel: cancel a TUI agent or descendant and active descendants (optional agent_id, reason); cancels native tasks and updates collaboration records
Subagent execution stays with the task tool; delegation actions are refused here because no executor is configured. Discoveries are planning/coordination data: they are not confirmed findings and never authorize actions outside engagement scope.`

export const Parameters = Schema.Struct({
  action: Schema.String.annotate({
    description:
      "publish_discovery, query_discoveries, send_message, read_messages, acknowledge_messages, hierarchy, children, update_progress, request_verification, submit_verification_result, wait or cancel",
  }),
  engagement_id: Schema.optional(
    Schema.String.annotate({ description: "Engagement id; defaults to the open run engagement" }),
  ),
  target: Schema.optional(
    Schema.String.annotate({ description: "Target in engagement scope; opens an engagement when none is open" }),
  ),
  discovery_id: Schema.optional(Schema.String),
  discovery_type: Schema.optional(Schema.String),
  summary: Schema.optional(Schema.String),
  payload: Schema.optional(Schema.String),
  confidence: Schema.optional(Schema.Number),
  status: Schema.optional(Schema.String),
  evidence_refs: Schema.optional(Schema.String),
  query: Schema.optional(Schema.String),
  limit: Schema.optional(Schema.Number),
  recipient_id: Schema.optional(Schema.String),
  message_type: Schema.optional(Schema.String),
  message_types: Schema.optional(Schema.String),
  message_ids: Schema.optional(Schema.String),
  correlation_id: Schema.optional(Schema.String),
  agent_id: Schema.optional(Schema.String),
  progress: Schema.optional(Schema.String),
  objective: Schema.optional(Schema.String),
  reason: Schema.optional(Schema.String),
  outcome: Schema.optional(Schema.String),
  notes: Schema.optional(Schema.String),
  timeout: Schema.optional(Schema.Number),
})

export interface CollaborationOutcome {
  success: boolean
  tool?: string
  output?: string
  error?: string
  findings?: unknown[]
}

export interface ToolCall {
  tool: string
  args: Record<string, unknown>
}

function compact(args: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(args)) {
    if (value === undefined || value === null || value === "") continue
    out[key] = value
  }
  return out
}

/** Translate one native tool action into the Python collaboration tool call. */
export function toolCallFor(params: {
  action: string
  [key: string]: unknown
}): ToolCall {
  const action = String(params.action ?? "").trim()
  const str = (key: string) => {
    const value = params[key]
    if (value === undefined || value === null) return ""
    return typeof value === "string" ? value.trim() : String(value)
  }
  const num = (key: string) => {
    const value = Number(params[key])
    return Number.isFinite(value) ? value : undefined
  }
  switch (action) {
    case "publish_discovery":
      return {
        tool: "publish_discovery",
        args: compact({
          discovery_type: str("discovery_type"),
          summary: str("summary"),
          payload: str("payload"),
          confidence: num("confidence"),
          status: str("status"),
          evidence_refs: str("evidence_refs"),
        }),
      }
    case "query_discoveries":
      return {
        tool: "query_discoveries",
        args: compact({
          query: str("query"),
          discovery_type: str("discovery_type"),
          status: str("status"),
          limit: num("limit"),
        }),
      }
    case "send_message":
      return {
        tool: "send_agent_message",
        args: compact({
          recipient_id: str("recipient_id"),
          message_type: str("message_type"),
          payload: str("payload"),
          correlation_id: str("correlation_id"),
          evidence_refs: str("evidence_refs"),
        }),
      }
    case "read_messages":
      return {
        tool: "read_agent_messages",
        args: compact({
          message_types: str("message_types"),
          limit: num("limit"),
        }),
      }
    case "acknowledge_messages":
      return {
        tool: "acknowledge_agent_messages",
        args: compact({ message_ids: str("message_ids") }),
      }
    case "hierarchy":
      return { tool: "collaboration_hierarchy", args: {} }
    case "children":
      return { tool: "list_agent_children", args: {} }
    case "update_progress":
      return {
        tool: "update_agent_progress",
        args: compact({ progress: str("progress"), objective: str("objective") }),
      }
    case "request_verification":
      return {
        tool: "request_verification",
        args: compact({
          discovery_id: str("discovery_id"),
          verifier_agent_id: str("agent_id"),
          reason: str("reason"),
        }),
      }
    case "submit_verification_result":
      return {
        tool: "submit_verification_result",
        args: compact({
          discovery_id: str("discovery_id"),
          outcome: str("outcome"),
          evidence_refs: str("evidence_refs"),
          notes: str("notes"),
        }),
      }
    case "wait":
      return {
        tool: "wait_for_agent",
        args: compact({ agent_id: str("agent_id"), timeout: num("timeout") }),
      }
    case "cancel":
      return {
        tool: "cancel_agent_subtree",
        args: compact({
          reason: str("reason") || "cancelled",
          agent_id: str("agent_id"),
        }),
      }
    default:
      throw new Error(`Unsupported argus-collaboration action '${action}'`)
  }
}

function workersDir(): string {
  return join(PROJECT_ROOT, "argus-workers")
}

export function runCollaborationTool(
  args: {
    engagementId: string
    sessionId: string
    parentSessionId?: string
    tool: string
    arguments: Record<string, unknown>
  },
  options?: { env?: Record<string, string>; workers?: string },
): Promise<CollaborationOutcome> {
  const workers = options?.workers ?? workersDir()
  const env = options?.env ?? buildIntelligenceEnv(process.env, workers)
  const script = join(workers, "tools", "collaboration_tool.py")
  const argv = [
    script,
    "--engagement-id",
    args.engagementId,
    "--session-id",
    args.sessionId,
    "--tool",
    args.tool,
    "--arguments",
    JSON.stringify(args.arguments ?? {}),
  ]
  if (args.parentSessionId) argv.push("--parent-session-id", args.parentSessionId)
  return new Promise((resolve, reject) => {
    const child = execFile(
      resolveIntelligencePython(env, workers),
      argv,
      {
        cwd: workers,
        encoding: "utf-8",
        timeout: 30_000,
        maxBuffer: 4 * 1024 * 1024,
        env,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        try {
          const parsed = JSON.parse(out.trim()) as CollaborationOutcome
          if (parsed && typeof parsed === "object") {
            resolve(parsed)
            return
          }
        } catch {
          // fall through to the error below
        }
        const detail = redactSensitiveEnvValues(
          [
            error ? error.message : "collaboration tool produced no JSON",
            typeof stderr === "string" && stderr.trim() ? stderr.trim() : "",
          ]
            .filter(Boolean)
            .join("\n"),
          process.env,
        )
        reject(new Error(detail))
      },
    )
    child.stdin?.end()
  })
}

type Metadata = {
  tool: string
  engagementID: string
  sessionID: string
  success: boolean
  findings: number
}

export const ArgusCollaborationTool = Tool.define<
  typeof Parameters,
  Metadata,
  Session.Service | BackgroundJob.Service | SessionRunState.Service
>(
  "argus-collaboration",
  Effect.gen(function* () {
    const sessions = yield* Session.Service
    const background = yield* BackgroundJob.Service
    const runState = yield* SessionRunState.Service

    return {
      description: DESCRIPTION,
      parameters: Parameters,
      execute: (params: Schema.Schema.Type<typeof Parameters>, ctx: Tool.Context<Metadata>) =>
        Effect.gen(function* () {
          yield* ctx.ask({
            permission: "argus-collaboration",
            patterns: ["*"],
            always: ["*"],
            metadata: {},
          })

          let call: ToolCall
          try {
            call = toolCallFor(params)
          } catch (error) {
            return {
              title: "Argus collaboration unavailable",
              output: JSON.stringify({
                success: false,
                tool: "argus-collaboration",
                error: error instanceof Error ? error.message : String(error),
              }),
              metadata: {
                tool: "argus-collaboration",
                engagementID: "",
                sessionID: ctx.sessionID,
                success: false,
                findings: 0,
              },
            }
          }

          // Engagement identity comes from this session's own validated binding
          // (Session.metadata). Never the process-global run context, the
          // environment, or the on-disk pointer: they are shared across
          // sessions and survive restarts. A model-supplied engagement_id may
          // only confirm the bound id, never substitute another engagement.
          const bindingStore = sessions as unknown as SessionBindingStore
          const requestedTarget = (params.target ?? "").trim()
          const requestedEngagement =
            typeof params.engagement_id === "string" ? params.engagement_id.trim() : ""
          const refused = (error: string) => ({
            title: "Argus collaboration refused",
            output: JSON.stringify({ success: false, tool: "argus-collaboration", error }),
            metadata: {
              tool: "argus-collaboration",
              engagementID: "",
              sessionID: ctx.sessionID,
              success: false,
              findings: 0,
            },
          })
          const resolved = yield* resolveSessionBinding(bindingStore, ctx.sessionID).pipe(
            Effect.map((value) => ({ ok: true as const, value })),
            Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
          )
          if (!resolved.ok) return refused(resolved.error.message)
          let binding: EngagementBinding | undefined = resolved.value
          if (!binding && requestedTarget) {
            const ensured = yield* ensureSessionBinding(bindingStore, ctx.sessionID, requestedTarget).pipe(
              Effect.map((value) => ({ ok: true as const, value })),
              Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
            )
            if (!ensured.ok) return refused(ensured.error.message)
            binding = ensured.value
          }
          if (!binding) {
            return refused(
              "this session is not bound to a security engagement; start an assessment with /assess or pass a target",
            )
          }
          if (requestedEngagement && requestedEngagement !== binding.engagementId) {
            return refused(
              `engagement_id '${requestedEngagement}' does not match engagement ${binding.engagementId} bound to this session`,
            )
          }
          if (requestedTarget) {
            const mismatch = targetMismatchError(binding, requestedTarget, "argus-collaboration")
            if (mismatch) return refused(mismatch)
          }
          const engagementId = validateEngagementId(binding.engagementId, "engagementId")
          const target = binding.target.trim()

          const info = yield* sessions
            .get(ctx.sessionID)
            .pipe(Effect.catchCause(() => Effect.succeed(undefined)))
          const parentSessionId = info?.parentID ? String(info.parentID) : ""

          const lifecycleBestEffort = (command: string, payload: Record<string, unknown>) =>
            Effect.tryPromise({
              try: () => callCollaborationLifecycle(command, payload),
              catch: (error) => (error instanceof Error ? error : new Error(String(error))),
            }).pipe(Effect.catch(() => Effect.succeed(undefined)))

          const waitOutcome = (arguments_: Record<string, unknown>): Effect.Effect<CollaborationOutcome> =>
            Effect.gen(function* () {
              const agentId = String(arguments_.agent_id ?? "").trim()
              if (!agentId) {
                return { success: false, tool: "wait_for_agent", error: "agent_id is required" }
              }
              const job = yield* background
                .get(agentId)
                .pipe(Effect.catch(() => Effect.succeed(undefined)))
              if (job) {
                const rawTimeout = Number(arguments_.timeout)
                const timeout =
                  arguments_.timeout !== undefined && Number.isFinite(rawTimeout) && rawTimeout >= 0
                    ? Math.floor(rawTimeout * 1000)
                    : undefined
                const waitInput = timeout !== undefined ? { id: agentId, timeout } : { id: agentId }
                const waited = yield* background
                  .wait(waitInput)
                  .pipe(Effect.catch(() => Effect.succeed({ timedOut: false, info: undefined })))
                const current = waited.info
                if (waited.timedOut || !current || current.status === "running") {
                  const payload = {
                    agent_id: agentId,
                    status: "running",
                    summary: current?.output ?? "",
                    result: { summary: current?.output ?? "", source: "native_tui_task" },
                    source: "native_tui_task",
                    timedOut: Boolean(waited.timedOut),
                    native_status: current?.status ?? "running",
                  }
                  return { success: true, tool: "wait_for_agent", output: JSON.stringify(payload) }
                }
                const mapped =
                  current.status === "completed"
                    ? "completed"
                    : current.status === "cancelled"
                      ? "cancelled"
                      : "failed"
                if (mapped === "completed") {
                  yield* lifecycleBestEffort("completed", {
                    engagement_id: engagementId,
                    session_id: agentId,
                    summary: (current.output ?? "").slice(0, 2000),
                    result: { output: (current.output ?? "").slice(0, 20000) },
                  })
                } else if (mapped === "cancelled") {
                  yield* lifecycleBestEffort("cancelled", {
                    engagement_id: engagementId,
                    session_id: agentId,
                    reason: current.error ?? "cancelled",
                  })
                } else {
                  yield* lifecycleBestEffort("failed", {
                    engagement_id: engagementId,
                    session_id: agentId,
                    error: current.error ?? "task failed",
                  })
                }
                const payload = {
                  agent_id: agentId,
                  status: mapped,
                  summary: current.output ?? "",
                  result: {
                    summary: current.output ?? "",
                    native_status: current.status,
                    source: "native_tui_task",
                  },
                  source: "native_tui_task",
                  native_status: current.status,
                  ...(current.error ? { error: current.error } : {}),
                }
                return {
                  success: mapped !== "failed",
                  tool: "wait_for_agent",
                  output: JSON.stringify(payload),
                  error: mapped === "failed" ? current.error ?? "task failed" : "",
                }
              }
              // No native job exists in this process. A persisted active row is
              // not something this tool can wait on, so refuse to imply a wait.
              let fallback: CollaborationOutcome
              try {
                fallback = yield* Effect.promise(() =>
                  runCollaborationTool({
                    engagementId,
                    sessionId: ctx.sessionID,
                    parentSessionId,
                    tool: "wait_for_agent",
                    arguments: arguments_,
                  }),
                )
              } catch (error) {
                return {
                  success: false,
                  tool: "wait_for_agent",
                  error: error instanceof Error ? error.message : String(error),
                }
              }
              try {
                const parsed = JSON.parse(fallback.output ?? "{}") as Record<string, unknown>
                const persisted = String(parsed.status ?? "")
                if (["created", "running", "waiting"].includes(persisted)) {
                  return {
                    ...fallback,
                    success: false,
                    error: `no native TUI task is running for agent ${agentId}; persisted status is ${persisted}`,
                  }
                }
              } catch {
                // keep the helper outcome unchanged when output is not JSON
              }
              return fallback
            })

          const cancelOutcome = (targetCall: ToolCall): Effect.Effect<CollaborationOutcome> =>
            Effect.gen(function* () {
              let helperOutcome: CollaborationOutcome
              try {
                helperOutcome = yield* Effect.promise(() =>
                  runCollaborationTool({
                    engagementId,
                    sessionId: ctx.sessionID,
                    parentSessionId,
                    tool: targetCall.tool,
                    arguments: targetCall.args,
                  }),
                )
              } catch (error) {
                return {
                  success: false,
                  tool: targetCall.tool,
                  error: error instanceof Error ? error.message : String(error),
                }
              }
              if (helperOutcome.success === false) return helperOutcome
              let payload: Record<string, unknown> = {}
              try {
                const parsed = JSON.parse(helperOutcome.output ?? "{}")
                if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                  payload = parsed as Record<string, unknown>
                }
              } catch {
                // preserve the raw output when it is not JSON
              }
              const cancelledIds = Array.isArray(payload.cancelled)
                ? payload.cancelled.map((item) => String(item))
                : []
              const requestedId = String(targetCall.args.agent_id ?? "").trim()
              const nativeTargets = new Set(cancelledIds)
              if (requestedId) nativeTargets.add(requestedId)
              const nativeCancelled: string[] = []
              const promptOps = (ctx.extra as { promptOps?: { cancel?: (id: SessionID) => Effect.Effect<void> } } | undefined)
                ?.promptOps
              for (const id of nativeTargets) {
                const cancelledJob = yield* background
                  .cancel(id)
                  .pipe(Effect.catch(() => Effect.succeed(undefined)))
                if (cancelledJob) nativeCancelled.push(id)
                const sessionID = SessionID.make(id)
                if (id !== ctx.sessionID) {
                  yield* runState.cancel(sessionID).pipe(Effect.catch(() => Effect.void))
                  if (promptOps?.cancel) {
                    yield* promptOps.cancel(sessionID).pipe(Effect.catch(() => Effect.void))
                  }
                }
              }
              payload.native_cancelled = nativeCancelled
              return { ...helperOutcome, output: JSON.stringify(payload) }
            })

          let outcome: CollaborationOutcome
          if (!engagementId) {
            outcome = {
              success: false,
              tool: call.tool,
              error:
                "argus-collaboration needs an open engagement; pass target or engagement_id",
            }
          } else if (call.tool === "wait_for_agent") {
            outcome = yield* waitOutcome(call.args)
          } else if (call.tool === "cancel_agent_subtree") {
            outcome = yield* cancelOutcome(call)
          } else {
            try {
              outcome = yield* Effect.promise(() =>
                runCollaborationTool({
                  engagementId,
                  sessionId: ctx.sessionID,
                  parentSessionId,
                  tool: call.tool,
                  arguments: call.args,
                }),
              )
            } catch (error) {
              outcome = {
                success: false,
                tool: call.tool,
                error: error instanceof Error ? error.message : String(error),
              }
            }
          }

          const success = outcome.success !== false
          const payload = {
            ...outcome,
            success,
            engagement_id: engagementId,
            session_id: ctx.sessionID,
          }
          return {
            title: success
              ? `Argus collaboration — ${call.tool}`
              : `Argus collaboration — ${call.tool} failed`,
            output: JSON.stringify(payload, null, 2),
            metadata: {
              tool: call.tool,
              engagementID: engagementId,
              sessionID: ctx.sessionID,
              success,
              findings: Array.isArray(outcome.findings) ? outcome.findings.length : 0,
            },
          }
        }),
    } satisfies Tool.DefWithoutID<typeof Parameters, Metadata>
  }),
)
