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
import { currentRunContext, engagementForRun } from "../argus/engagement/run-context"
import { Session } from "@/session/session"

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
- wait: collect a delegated child's result (agent_id, optional timeout)
- cancel: cancel this agent and active descendants (reason)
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
        args: compact({ reason: str("reason") || "cancelled" }),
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
  Session.Service
>(
  "argus-collaboration",
  Effect.gen(function* () {
    const sessions = yield* Session.Service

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

          const context = currentRunContext()
          const target = (params.target ?? context?.target ?? "").trim()
          let engagementId = (
            params.engagement_id ??
            context?.engagementId ??
            process.env.ARGUS_ENGAGEMENT_ID ??
            ""
          ).trim()
          if (!engagementId && target) {
            const opened = engagementForRun(target)
            if (opened) engagementId = opened
          }

          const info = yield* sessions
            .get(ctx.sessionID)
            .pipe(Effect.catchCause(() => Effect.succeed(undefined)))
          const parentSessionId = info?.parentID ? String(info.parentID) : ""

          let outcome: CollaborationOutcome
          if (!engagementId) {
            outcome = {
              success: false,
              tool: call.tool,
              error:
                "argus-collaboration needs an open engagement; pass target or engagement_id",
            }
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
