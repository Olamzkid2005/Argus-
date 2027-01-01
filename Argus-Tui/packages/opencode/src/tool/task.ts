import * as Tool from "./tool"
import DESCRIPTION from "./task.txt"
import { ToolJsonSchema } from "./json-schema"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { BackgroundJob } from "@/background/job"
import { Session } from "@/session/session"
import { SessionID, MessageID } from "../session/schema"
import { MessageV2 } from "../session/message-v2"
import { isCallableSubagent } from "../agent/agent"
import { Agent } from "../agent/agent"
import { deriveSubagentSessionPermission } from "../agent/subagent-permissions"
import { Permission } from "@/permission"
import type { SessionPrompt } from "../session/prompt"
import { Config } from "@/config/config"
import { ConfigLoader } from "@/argus/config/loader"
import { REGISTRY_TOOL_SPECS } from "./argus-tools.specs.generated"
import { Cause, Effect, Exit, Schema, Scope } from "effect"
import { EffectBridge } from "@/effect/bridge"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { Database } from "@opencode-ai/core/database/database"
import * as Log from "@opencode-ai/core/util/log"
import { recordSubagentResult } from "@/argus/engagement/subagent-results"
import { callCollaborationLifecycle } from "@/argus/engagement/collaboration-lifecycle"
import {
  childEngagementMetadata,
  readEngagementBinding,
  resolveSessionBinding,
  type EngagementBinding,
  type SessionBindingStore,
} from "@/argus/engagement/session-binding"
import {
  buildProgressSnapshot,
  buildSnapshotFromText,
  callSubagentSupervision,
  formatHandoverText,
  limitsFromStoredLimits,
  limitsPayload,
  resolveSubagentLimits,
  supervisionEnabled,
  type SubagentLimitOverrides,
  type SubagentLimits,
} from "@/argus/engagement/subagent-supervision"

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
  action?: string
  replacementOf?: SessionID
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

/** Background job statuses that release a delegation capacity slot. */
export function isTerminalChildJobStatus(status: string | undefined): boolean {
  return (
    status === "completed" ||
    status === "error" ||
    status === "cancelled" ||
    status === "persistence_failed"
  )
}

function limitsFromParams(params: {
  heartbeat_ms?: number
  evaluation_interval_ms?: number
  soft_runtime_ms?: number
  stagnation_ms?: number
  checkpoint_grace_ms?: number
  hard_runtime_ms?: number
}): SubagentLimits {
  const overrides: SubagentLimitOverrides = {
    heartbeatMs: params.heartbeat_ms,
    evaluationIntervalMs: params.evaluation_interval_ms,
    softRuntimeMs: params.soft_runtime_ms,
    stagnationMs: params.stagnation_ms,
    checkpointGraceMs: params.checkpoint_grace_ms,
    hardRuntimeMs: params.hard_runtime_ms,
  }
  return resolveSubagentLimits(overrides)
}

/**
 * Engagement identity for a task-tool call.
 *
 * The authoritative value is the calling session's own persisted, validated
 * binding (`Session.metadata["argus.engagement"]`). Process environment, the
 * legacy process-global/on-disk pointer, and `ctx.extra.engagementId` are NOT
 * identity sources: `extra` is a copy made at tool-context construction, not an
 * authority, and is never read here.
 */

/** The session's own validated engagement, or the fact that it has none. */
type EngagementResolution = { kind: "bound"; binding: EngagementBinding } | { kind: "unbound" }

/**
 * Resolve the calling session's engagement from its own persisted, validated
 * binding.
 *
 * - No binding (an ordinary OpenCode session) -> `{ kind: "unbound" }`.
 * - Validated binding -> `{ kind: "bound", binding }`.
 * - Malformed binding, a store error, a missing engagement or a target
 *   mismatch -> FAIL. A broken or unverifiable binding is never treated as an
 *   ordinary unbound session, and `ctx.extra` is never trusted as identity.
 */
function resolveValidatedEngagement(
  sessions: unknown,
  sessionID: SessionID,
): Effect.Effect<EngagementResolution, Error> {
  const bindingStore = sessions as SessionBindingStore
  return resolveSessionBinding(bindingStore, sessionID).pipe(
    Effect.map((binding) =>
      binding ? ({ kind: "bound" as const, binding } as const) : ({ kind: "unbound" as const } as const),
    ),
    Effect.mapError((error) => new Error(error.message)),
  )
}

/**
 * Whether `candidate` is `ancestor` or a descendant of it in the session tree.
 * Bounded so a corrupt parent chain cannot loop.
 */
function isSessionDescendant(
  sessions: { get(id: SessionID): Effect.Effect<{ parentID?: SessionID }, unknown> },
  ancestor: SessionID,
  candidate: SessionID,
): Effect.Effect<boolean> {
  return Effect.gen(function* () {
    let cursor: SessionID | undefined = candidate
    for (let depth = 0; depth < 64 && cursor; depth++) {
      if (String(cursor) === String(ancestor)) return true
      const row: { parentID?: SessionID } | undefined = yield* sessions
        .get(cursor)
        .pipe(Effect.catchCause(() => Effect.succeed(undefined)))
      cursor = row?.parentID
    }
    return false
  })
}

/**
 * Whether `caller` is authorized to access the existing task `taskId`.
 *
 * Two independent conditions, both required:
 *
 * 1. Ownership — the caller is the task's session, an ancestor of it in the
 *    session tree, or the session recorded as the job's `parentId` (or an
 *    ancestor of that). Being in the same engagement is NOT ownership: a
 *    different parent inside one engagement must not read another's task.
 * 2. Engagement — when the task's session carries an engagement binding, the
 *    caller's own validated binding must name the same engagement. An unbound
 *    caller can never reach an engagement-scoped task.
 */
function authorizeExistingTask(
  sessions: { get(id: SessionID): Effect.Effect<{ parentID?: SessionID; metadata?: Record<string, unknown> }, unknown> },
  caller: SessionID,
  callerEngagement: string,
  taskId: SessionID,
  jobParentId: string | undefined,
): Effect.Effect<boolean, Error> {
  return Effect.gen(function* () {
    const owned =
      String(caller) === String(taskId) ||
      (yield* isSessionDescendant(sessions, caller, taskId)) ||
      (jobParentId !== undefined &&
        (String(jobParentId) === String(caller) ||
          (yield* isSessionDescendant(sessions, caller, SessionID.make(jobParentId)))))
    if (!owned) return false

    // Ownership established. Now the task's identity must be validated the same
    // way the caller's was: resolveSessionBinding() distinguishes a genuinely
    // absent binding (ordinary OpenCode task) from a present-but-malformed or
    // unverifiable one, which fails closed. A structural cast would have
    // treated a malformed binding as "no engagement" and allowed the read.
    const taskBinding = yield* resolveSessionBinding(
      sessions as unknown as SessionBindingStore,
      taskId,
    ).pipe(Effect.mapError((error) => new Error(error.message)))
    if (!taskBinding) return true // genuinely unbound, owner-owned task: ordinary OpenCode behaviour
    return Boolean(callerEngagement) && taskBinding.engagementId === callerEngagement
  })
}

/**
 * Whether the child's *effective* permission set allows it to delegate further.
 *
 * The effective set is the child role's own ruleset, then the derived
 * child-session ruleset (parent agent deny/ask rules, parent session deny/ask
 * and external_directory rules, plus the child role's defaults), followed by
 * the per-prompt tool toggles the task tool passes (`tools: { task: false }`
 * etc.). This is the same order the runtime evaluates
 * (`merge(agent.permission, session.permission)`), and `Permission.evaluate`
 * resolves with `findLast`, so a role that explicitly denies `task` is not
 * told it may delegate just because the derived defaults allow it.
 */
export function effectiveCanDelegate(
  roleRules: ReadonlyArray<{ permission: string; pattern: string; action: "allow" | "ask" | "deny" }>,
  derived: ReadonlyArray<{ permission: string; pattern: string; action: "allow" | "ask" | "deny" }>,
  toggles: Record<string, boolean>,
): boolean {
  const rules: Array<{ permission: string; pattern: string; action: "allow" | "ask" | "deny" }> = [
    ...roleRules,
    ...derived,
  ]
  for (const [tool, enabled] of Object.entries(toggles)) {
    rules.push({ permission: tool, pattern: "*", action: enabled ? "allow" : "deny" })
  }
  return Permission.evaluate("task", "*", rules).action !== "deny"
}

/**
 * The tool names the child may use, computed from its complete effective
 * ruleset (role rules, then the derived session restrictions) by evaluating
 * every candidate tool with `Permission.evaluate`. Only tools whose resolved
 * action is `allow` are recorded: `ask` is not an allow, and a later parent
 * restriction that denies a tool removes it even when a role rule or the
 * wildcard allowed it earlier. Edit-family tools resolve through the `edit`
 * permission, exactly as `Permission.disabled` does.
 *
 * Candidate tools are the registered tools the caller supplies (the
 * ToolRegistry ids at runtime; the built-in + registry-spec list otherwise)
 * plus every concrete tool name the ruleset names, so a named restriction
 * cannot hide behind a wildcard. Wildcard permission names (`ba*`) are
 * patterns, not tool ids: `Permission.evaluate` applies them to each concrete
 * candidate, so they are never recorded in the grant. `["*"]` (unrestricted) is returned only when the
 * resolved wildcard verdict is allow AND every candidate resolves to allow:
 * the wildcard must not hide a named restriction.
 *
 * The Python DelegationAuthority persists this grant so a later child
 * inherits exactly what this child could use, not the parent's wider grant.
 */
export function effectiveToolAuthorization(
  roleRules: ReadonlyArray<{ permission: string; pattern: string; action: "allow" | "ask" | "deny" }>,
  derived: ReadonlyArray<{ permission: string; pattern: string; action: "allow" | "ask" | "deny" }>,
  registeredTools: readonly string[] = [],
): string[] {
  const rules = [...roleRules, ...derived]
  const candidates = new Set<string>()
  for (const tool of registeredTools) {
    const name = tool.trim()
    if (name && name !== "*") candidates.add(name)
  }
  for (const rule of rules) {
    const name = rule.permission.trim()
    if (!name || name === "*" || name === "external_directory") continue
    if (name.includes("*") || name.includes("?")) continue
    candidates.add(name)
  }
  const allowed: string[] = []
  for (const tool of candidates) {
    const permission = EDIT_TOOLS.has(tool) ? "edit" : tool
    if (Permission.evaluate(permission, "*", rules).action === "allow") allowed.push(tool)
  }
  const wildcardAllowed = Permission.evaluate("*", "*", rules).action === "allow"
  if (wildcardAllowed && allowed.length === candidates.size) return ["*"]
  return allowed
}

const EDIT_TOOLS = new Set(["edit", "write", "apply_patch"])

/** Fallback candidate tool ids when the caller did not supply the live registry. */
const DEFAULT_TOOL_IDS: readonly string[] = [
  "invalid",
  "question",
  "bash",
  "read",
  "glob",
  "grep",
  "edit",
  "write",
  "task",
  "webfetch",
  "todowrite",
  "argus-intelligence",
  "argus-collaboration",
  "argus-capabilities",
  "websearch",
  "skill",
  "apply_patch",
  "lsp",
  "plan_exit",
  ...REGISTRY_TOOL_SPECS.map((spec) => spec.id),
]

function coordinationNote(engagementId: string, mayDelegate: boolean): string {
  const scope = engagementId ? ` Use engagement_id "${engagementId}" when calling it.` : ""
  const lines = [
    mayDelegate
      ? "[Coordination] You may spawn your own subagents with the task tool for independent chunks of work."
      : "[Coordination] This role does not delegate: do the work directly and return a complete result.",
    `Shared discoveries: publish yours with the argus-collaboration tool (action="publish_discovery") and read what other agents found with action="query_discoveries"; do not repeat work that is already published.${scope}`,
    "Parent messages arrive through action=\"read_messages\" and are cleared with action=\"acknowledge_messages\"; record your own progress with action=\"update_progress\".",
    "Report a tool failure as a failure (tool, input, error) and never state a result you did not observe.",
  ]
  return lines.join(" ")
}

function supervisionOutput(action: string, payload: unknown): string {
  const json = JSON.stringify(payload, null, 2)
  const body = json.length > 24_000 ? `${json.slice(0, 23_990)}\n...` : json
  return [`<task_supervision action="${action}">`, body, "</task_supervision>"].join("\n")
}

function waitTimeout(params: { wait_timeout_ms?: number }): number {
  if (typeof params.wait_timeout_ms === "number" && Number.isFinite(params.wait_timeout_ms)) {
    return Math.max(0, Math.floor(params.wait_timeout_ms))
  }
  const configured = Number(process.env.ARGUS_TASK_WAIT_TIMEOUT_MS ?? "")
  if (Number.isFinite(configured) && configured > 0) return Math.floor(configured)
  return DEFAULT_WAIT_TIMEOUT_MS
}

const SUPERVISION_ACTIONS = new Set([
  "list",
  "inspect",
  "progress",
  "findings",
  "history",
  "redirect",
  "checkpoint",
  "terminate",
  "replace",
])

const BaseParameterFields = {
  description: Schema.optional(Schema.String).annotate({
    description: "A short (3-5 words) description of the task (required for a normal run or replace)",
  }),
  prompt: Schema.optional(Schema.String).annotate({
    description:
      "The task for the agent to perform (required for a normal run); for redirect this is optional extra context, and for replace it is appended after the handover",
  }),
  subagent_type: Schema.optional(Schema.String).annotate({
    description: "The type of specialized agent to use for this task",
  }),
  action: Schema.optional(Schema.String).annotate({
    description:
      "Supervision action on a child task: list, inspect, progress, findings, history, redirect, checkpoint, terminate or replace. Leave unset to start or resume a task normally.",
  }),
  instruction: Schema.optional(Schema.String).annotate({
    description: "New instruction to send to a running child task (redirect action)",
  }),
  reason: Schema.optional(Schema.String).annotate({
    description: "Reason for checkpoint, redirect, terminate or replace",
  }),
  detail: Schema.optional(Schema.String).annotate({
    description: "Optional operator detail recorded with terminate",
  }),
  heartbeat_ms: Schema.optional(Schema.Number).annotate({
    description: "Per-task progress heartbeat interval in milliseconds",
  }),
  evaluation_interval_ms: Schema.optional(Schema.Number).annotate({
    description: "Per-task supervision evaluation interval in milliseconds",
  }),
  soft_runtime_ms: Schema.optional(Schema.Number).annotate({
    description: "Per-task soft runtime limit in milliseconds; a checkpoint is taken at the limit",
  }),
  stagnation_ms: Schema.optional(Schema.Number).annotate({
    description: "Per-task stagnation threshold in milliseconds",
  }),
  checkpoint_grace_ms: Schema.optional(Schema.Number).annotate({
    description: "Per-task grace period after a stagnation checkpoint in milliseconds",
  }),
  hard_runtime_ms: Schema.optional(Schema.Number).annotate({
    description: "Per-task hard runtime limit in milliseconds; the child is checkpointed and terminated",
  }),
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

    const bridge = (command: string, payload: Record<string, unknown>) =>
      Effect.tryPromise({
        try: () => callSubagentSupervision(command, payload),
        catch: (error) => (error instanceof Error ? error : new Error(String(error))),
      })

    /**
     * A supervision or collaboration call that fails must not fail the child,
     * but it must not disappear either: a silent `catch` hid broken supervision
     * for a whole run. Each failure is logged with the engagement, the task and
     * the error, so an operator can tell "no progress recorded" from "store
     * unreachable" (programme 6.3).
     */
    const reportBestEffortFailure = (
      channel: "subagent supervision" | "collaboration lifecycle",
      command: string,
      payload: Record<string, unknown>,
      error: unknown,
    ) =>
      Log.Default.warn(`${channel} call failed`, {
        command,
        engagement_id: String(payload.engagement_id ?? ""),
        session_id: String(payload.session_id ?? payload.task_id ?? ""),
        error: error instanceof Error ? error.message : String(error),
      })

    const bridgeBestEffort = (command: string, payload: Record<string, unknown>) =>
      bridge(command, payload).pipe(
        Effect.catch((error) =>
          Effect.sync(() => {
            reportBestEffortFailure("subagent supervision", command, payload, error)
            return undefined as Record<string, any> | undefined
          }),
        ),
      )

    const callCollaboration = (command: string, payload: Record<string, unknown>) =>
      Effect.tryPromise({
        try: () => callCollaborationLifecycle(command, payload),
        catch: (error) => (error instanceof Error ? error : new Error(String(error))),
      })

    const collaborationBestEffort = (command: string, payload: Record<string, unknown>) =>
      callCollaboration(command, payload).pipe(
        Effect.catch((error) =>
          Effect.sync(() => {
            reportBestEffortFailure("collaboration lifecycle", command, payload, error)
            return undefined as Record<string, any> | undefined
          }),
        ),
        // A resolved `success: false` is a failed lifecycle update, not a
        // silent no-op. Report it so supervision failures stay visible.
        Effect.tap((result) => {
          if (!result || result.success !== false) return Effect.void
          const reason = result.reason ?? result.error ?? "collaboration lifecycle returned success=false"
          return Effect.sync(() =>
            reportBestEffortFailure(
              "collaboration lifecycle",
              command,
              payload,
              new Error(String(reason)),
            ),
          )
        }),
      )

    // F-14: unbound sessions have no collaboration authority row, so enforce
    // the same depth/direct-child caps locally from session rows and config.
    const localDelegationConfig = () => {
      let maxDepth = 3
      let maxChildren = 5
      try {
        const cfg = ConfigLoader.loadDelegationConfig()
        maxDepth = cfg.max_depth
        maxChildren = cfg.max_direct_children
      } catch {
        // Malformed delegation config falls back to defaults; the loader reports it.
      }
      const envDepth = process.env.ARGUS_DELEGATION_MAX_DEPTH
      if (envDepth !== undefined && envDepth.trim() !== "") {
        const parsed = Number(envDepth)
        if (Number.isFinite(parsed) && parsed >= 0) maxDepth = Math.floor(parsed)
      }
      const envChildren = process.env.ARGUS_DELEGATION_MAX_DIRECT_CHILDREN
      if (envChildren !== undefined && envChildren.trim() !== "") {
        const parsed = Number(envChildren)
        if (Number.isFinite(parsed) && parsed >= 1) maxChildren = Math.floor(parsed)
      }
      return { maxDepth, maxChildren }
    }

    const enforceLocalDelegation = (input: {
      parentID: SessionID
      excludeChildID?: string
    }) =>
      Effect.gen(function* () {
        const { maxDepth, maxChildren } = localDelegationConfig()
        const parent = yield* sessions
          .get(input.parentID)
          .pipe(Effect.catch(() => Effect.succeed(undefined)))
        if (!parent) return
        let parentDepth = 0
        let current = parent
        let guard = 0
        while (current?.parentID && guard < 100) {
          const up = yield* sessions
            .get(current.parentID)
            .pipe(Effect.catch(() => Effect.succeed(undefined)))
          if (!up) break
          parentDepth += 1
          current = up
          guard += 1
        }
        const childDepth = parentDepth + 1
        if (childDepth > maxDepth) {
          return yield* Effect.fail(
            new Error(
              `delegation depth ${childDepth} exceeds configured maximum depth ${maxDepth}`,
            ),
          )
        }
        const children = yield* sessions
          .children(input.parentID)
          .pipe(Effect.catch(() => Effect.succeed([] as SessionV1.Info[])))
        const notExcluded = children.filter(
          (item) =>
            String(item.id) !== String(input.excludeChildID ?? "") &&
            !(item as { time?: { archived?: number } }).time?.archived,
        )
        // Terminal children (cancelled/completed/failed) must not consume a
        // delegation slot. Every spawned child has a background job keyed by
        // its session id; the job status is the authoritative terminal state.
        // A child with no job record is treated as active (fail-closed).
        const active = (
          yield* Effect.forEach(notExcluded, (item) =>
            background
              .get(String(item.id))
              .pipe(
                Effect.catch(() => Effect.succeed(undefined)),
                Effect.map((info) =>
                  info && isTerminalChildJobStatus(info.status) ? undefined : item,
                ),
              ),
          )
        ).filter((item): item is SessionV1.Info => item !== undefined)
        if (active.length >= maxChildren) {
          return yield* Effect.fail(
            new Error(
              `parent ${input.parentID} already has ${active.length} direct children; configured maximum is ${maxChildren}`,
            ),
          )
        }
      })

    const startMonitor = Effect.fn("TaskTool.startMonitor")(function* (input: {
      taskId: SessionID
      engagementId: string
      limits: SubagentLimits
      ops?: TaskPromptOps
    }) {
      const canSupervise = Boolean(input.engagementId) && supervisionEnabled()
      const heartbeat = input.limits.heartbeatMs > 0 ? input.limits.heartbeatMs : input.limits.evaluationIntervalMs
      const evaluation = input.limits.evaluationIntervalMs > 0 ? input.limits.evaluationIntervalMs : input.limits.heartbeatMs
      const tickMs = Math.max(10, Math.min(heartbeat || 10_000, evaluation || 10_000))
      const loop = Effect.gen(function* () {
        const startedAt = Date.now()
        let lastProgressAt = startedAt
        let lastProgressKey = ""
        while (true) {
          yield* Effect.sleep(`${tickMs} millis`)
          const info = yield* background.get(input.taskId)
          if (!info || info.status !== "running") return
          const msgs = yield* sessions
            .messages({ sessionID: input.taskId, limit: 40 })
            .pipe(Effect.catch(() => Effect.succeed([] as SessionV1.WithParts[])))
          const snapshot = buildProgressSnapshot({ messages: msgs, status: "running" })
          // Empty heartbeats must not compete with the child's final snapshot:
          // the store merges lists, but a late or failed empty write can still
          // hold the database lock while the durable result is being saved.
          const hasProgress =
            Boolean(snapshot.summary || snapshot.current_hypothesis || snapshot.next_proposed_action) ||
            [
              snapshot.tools_invoked,
              snapshot.endpoints_examined,
              snapshot.new_evidence,
              snapshot.findings,
              snapshot.hypotheses_rejected,
              snapshot.blockers,
              snapshot.flags,
            ].some((items) => items.length > 0)
          const progressKey = hasProgress ? JSON.stringify(snapshot) : ""
          if (progressKey && progressKey !== lastProgressKey) {
            lastProgressKey = progressKey
            lastProgressAt = Date.now()
          }
          const now = Date.now()
          let localReason = ""
          if (input.limits.hardRuntimeMs > 0 && now - startedAt >= input.limits.hardRuntimeMs) {
            localReason = "hard_runtime_limit"
          } else if (
            input.limits.stagnationMs > 0 &&
            now - lastProgressAt >= input.limits.stagnationMs
          ) {
            localReason = "stagnation"
          }
          if (canSupervise && hasProgress) {
            yield* bridgeBestEffort("progress", {
              engagement_id: input.engagementId,
              task_id: input.taskId,
              snapshot,
            })
          }
          const supervised = canSupervise
            ? yield* bridgeBestEffort("supervise", {
                engagement_id: input.engagementId,
                task_id: input.taskId,
                limits: limitsPayload(input.limits),
              })
            : undefined
          if (canSupervise && supervised?.found) {
            const action = String(supervised.action || "continue")
            if (action === "checkpoint" && supervised.checkpoint_required) {
              yield* bridgeBestEffort("checkpoint", {
                engagement_id: input.engagementId,
                task_id: input.taskId,
                reason: String(supervised.reason || "scheduled"),
                snapshot,
              })
              continue
            }
            if (action === "terminate" || action === "replace") {
              const finalMsgs = yield* sessions
                .messages({ sessionID: input.taskId, limit: 40 })
                .pipe(Effect.catch(() => Effect.succeed([] as SessionV1.WithParts[])))
              const finalSnapshot = buildProgressSnapshot({ messages: finalMsgs, status: "running" })
              yield* bridgeBestEffort("checkpoint", {
                engagement_id: input.engagementId,
                task_id: input.taskId,
                reason: String(supervised.reason || action),
                snapshot: finalSnapshot,
              })
              yield* background.cancel(input.taskId).pipe(Effect.ignore)
              if (input.ops) yield* input.ops.cancel(input.taskId).pipe(Effect.ignore)
              yield* bridgeBestEffort("terminate", {
                engagement_id: input.engagementId,
                task_id: input.taskId,
                reason: action === "terminate" ? String(supervised.reason || "hard_runtime_limit") : "stagnation",
                detail: `supervisor action=${action} reason=${String(supervised.reason || "")}`,
              })
              yield* collaborationBestEffort("cancelled", {
                engagement_id: input.engagementId,
                session_id: input.taskId,
                reason: action === "terminate" ? String(supervised.reason || "hard_runtime_limit") : "stagnation",
              })
              return
            }
          }
          // Local watchdog: caps always apply, including unbound sessions and
          // runs where the supervision bridge is unavailable/disabled.
          if (localReason && !(canSupervise && supervised?.found)) {
            yield* background.cancel(input.taskId).pipe(Effect.ignore)
            if (input.ops) yield* input.ops.cancel(input.taskId).pipe(Effect.ignore)
            if (input.engagementId) {
              yield* bridgeBestEffort("terminate", {
                engagement_id: input.engagementId,
                task_id: input.taskId,
                reason: localReason,
                detail: `local watchdog reason=${localReason}`,
              })
              yield* collaborationBestEffort("cancelled", {
                engagement_id: input.engagementId,
                session_id: input.taskId,
                reason: localReason,
              })
            }
            return
          }
        }
      })
      yield* loop.pipe(
        Effect.forkIn(scope, { startImmediately: true }),
        Effect.catch(() => Effect.void),
        Effect.asVoid,
      )
    })

    const runSupervisionAction = Effect.fn("TaskTool.supervisionAction")(function* (
      action: string,
      params: Schema.Schema.Type<typeof Parameters>,
      ctx: Tool.Context,
    ) {
      if (!SUPERVISION_ACTIONS.has(action)) {
        return yield* Effect.fail(
          new Error(`Unknown supervision action: ${action}. Valid actions: ${Array.from(SUPERVISION_ACTIONS).join(", ")}`),
        )
      }
      const taskIdText = String(params.task_id ?? "").trim()
      const existingJob = taskIdText ? yield* background.get(taskIdText) : undefined
      // The caller's own validated binding is the only identity authority.
      // A malformed/unverifiable binding fails here rather than degrading to
      // an unbound session; `ctx.extra` and the task's job metadata are never
      // substitutes for caller authorization.
      const resolved = yield* resolveValidatedEngagement(sessions, ctx.sessionID)
      if (resolved.kind === "unbound") {
        return yield* Effect.fail(
          new Error(
            "Subagent supervision requires an engagement bound to this session (no engagement is bound to this session)",
          ),
        )
      }
      const engagementId = resolved.binding.engagementId
      if (action !== "list" && !taskIdText) {
        return yield* Effect.fail(new Error(`Supervision action ${action} requires task_id`))
      }
      if (taskIdText) {
        // Ownership: the task must be this session's own child or an authorized
        // descendant of it (walking the session tree), OR — for a task recorded
        // only in the supervision store (e.g. seeded without a session row) —
        // its recorded parent_agent_id must be this session or one of its
        // descendants. A caller cannot inspect/redirect/terminate a task
        // belonging to an unrelated parent, even inside the same engagement.
        const taskSession = SessionID.make(taskIdText)
        let owned = yield* isSessionDescendant(sessions, ctx.sessionID, taskSession)
        if (!owned) {
          const state = yield* bridgeBestEffort("state", {
            engagement_id: engagementId,
            task_id: taskIdText,
          })
          const parentAgent = String(
            (state?.lifecycle as Record<string, unknown> | undefined)?.parent_agent_id ?? "",
          ).trim()
          if (parentAgent) {
            if (parentAgent !== String(ctx.sessionID)) {
              owned = yield* isSessionDescendant(sessions, ctx.sessionID, SessionID.make(parentAgent))
            } else {
              owned = true
            }
          }
        }
        if (!owned) {
          return yield* Effect.fail(
            new Error(
              `refusing to supervise task ${taskIdText}: it is not a child or descendant of this session`,
            ),
          )
        }
        // Same-engagement check: when the job records an engagement, it must
        // match the caller's validated binding.
        const jobEngagement = existingJob?.metadata?.engagementId
        if (typeof jobEngagement === "string" && jobEngagement.trim() && jobEngagement.trim() !== engagementId) {
          return yield* Effect.fail(
            new Error(
              `refusing to supervise task ${taskIdText}: it belongs to engagement ${jobEngagement.trim()}, not ${engagementId}`,
            ),
          )
        }
      }
      const limits = limitsFromParams(params)
      const ops = ctx.extra?.promptOps as TaskPromptOps | undefined
      const respond = (
        title: string,
        payload: unknown,
        extra: Partial<TaskMetadata> = {},
        state: "completed" | "error" = "completed",
      ) => ({
        title,
        metadata: {
          sessionId: taskIdText ? SessionID.make(taskIdText) : ctx.sessionID,
          engagementId,
          action,
          state,
          ...extra,
        } as TaskMetadata,
        output: supervisionOutput(action, payload),
      })
      if (action === "list") {
        // Scope the listing to the caller's own descendant tree. The
        // coordinator (a root) sees every descendant; a child sees only its
        // own subtree and can never enumerate a sibling branch.
        const result = yield* bridge("list", {
          engagement_id: engagementId,
          active_only: false,
          descendant_of: String(ctx.sessionID),
        })
        return respond("Subagent supervision: list", result)
      }
      if (action === "inspect" || action === "progress") {
        const result = yield* bridge("state", { engagement_id: engagementId, task_id: taskIdText })
        return respond(`Subagent ${action}: ${taskIdText}`, result)
      }
      if (action === "findings") {
        const result = yield* bridge("findings", { engagement_id: engagementId, task_id: taskIdText })
        return respond(`Subagent findings: ${taskIdText}`, result)
      }
      if (action === "history") {
        const result = yield* bridge("history", { engagement_id: engagementId, task_id: taskIdText, limit: 200 })
        return respond(`Subagent history: ${taskIdText}`, result)
      }
      if (action === "redirect") {
        const instruction = String(params.instruction ?? "").trim()
        if (!instruction) return yield* Effect.fail(new Error("redirect requires instruction"))
        const result = yield* bridge("redirect", {
          engagement_id: engagementId,
          task_id: taskIdText,
          instruction,
          reason: String(params.reason ?? "parent_redirect"),
        })
        // Only deliver a redirect prompt when the Python store recorded it
        // for an active child. A terminal or unknown child must not be
        // restarted by sending a new prompt.
        if (result.recorded && ops) {
          const childSession = yield* sessions
            .get(SessionID.make(taskIdText))
            .pipe(Effect.catch(() => Effect.succeed(undefined)))
          const childAgent = String(existingJob?.metadata?.agent ?? childSession?.agent ?? ctx.agent)
          yield* ops
            .prompt({
              sessionID: SessionID.make(taskIdText),
              agent: childAgent,
              parts: [{ type: "text", synthetic: true, text: `[PARENT REDIRECT] ${instruction}` }],
            })
            .pipe(Effect.ignore, Effect.forkIn(scope, { startImmediately: true }))
        }
        return respond(`Subagent redirected: ${taskIdText}`, result)
      }
      if (action === "checkpoint") {
        const msgs = yield* sessions
          .messages({ sessionID: SessionID.make(taskIdText), limit: 40 })
          .pipe(Effect.catch(() => Effect.succeed([] as SessionV1.WithParts[])))
        const snapshot = buildProgressSnapshot({ messages: msgs, status: "running" })
        const result = yield* bridge("checkpoint", {
          engagement_id: engagementId,
          task_id: taskIdText,
          reason: String(params.reason ?? "parent_checkpoint"),
          snapshot,
        })
        return respond(`Subagent checkpoint: ${taskIdText}`, result)
      }
      if (action === "terminate") {
        const msgs = yield* sessions
          .messages({ sessionID: SessionID.make(taskIdText), limit: 40 })
          .pipe(Effect.catch(() => Effect.succeed([] as SessionV1.WithParts[])))
        const snapshot = buildProgressSnapshot({ messages: msgs, status: "running" })
        const checkpoint = yield* bridgeBestEffort("checkpoint", {
          engagement_id: engagementId,
          task_id: taskIdText,
          reason: "pre-termination",
          snapshot,
        })
        yield* background.cancel(taskIdText).pipe(Effect.ignore)
        if (ops) yield* ops.cancel(SessionID.make(taskIdText)).pipe(Effect.ignore)
        const result = yield* bridge("terminate", {
          engagement_id: engagementId,
          task_id: taskIdText,
          reason: String(params.reason ?? "operator_terminated"),
          detail: String(params.detail ?? ""),
        })
        yield* collaborationBestEffort("cancelled", {
          engagement_id: engagementId,
          session_id: taskIdText,
          reason: String(params.reason ?? "operator_terminated"),
        })
        return respond(`Subagent terminated: ${taskIdText}`, { checkpoint, termination: result })
      }
      // replace: checkpoint and handover before terminating the old child, then
      // start exactly one replacement with inherited authorization and limits.
      const prep = yield* bridge("prepare-replacement", {
        engagement_id: engagementId,
        task_id: taskIdText,
        limits: limitsPayload(limits),
      })
      if (!prep.allowed) {
        return respond(`Replacement blocked: ${taskIdText}`, prep, {}, "error")
      }
      const childSession = yield* sessions
        .get(SessionID.make(taskIdText))
        .pipe(Effect.catch(() => Effect.succeed(undefined)))
      const targetAgentName = String(
        params.subagent_type ?? existingJob?.metadata?.agent ?? childSession?.agent ?? "",
      ).trim()
      if (!targetAgentName) {
        return yield* Effect.fail(new Error("replace requires subagent_type or a task session with a recorded agent"))
      }
      const description = String(
        params.description ?? existingJob?.metadata?.objective ?? "Replacement task",
      ).trim()
      if (!ctx.extra?.bypassAgentCheck) {
        yield* ctx.ask({
          permission: id,
          patterns: [targetAgentName],
          always: ["*"],
          metadata: { description, subagent_type: targetAgentName, action: "replace" },
        })
      }
      const next = yield* agent.get(targetAgentName)
      if (!next) {
        return yield* Effect.fail(new Error(`Unknown agent type: ${targetAgentName} is not a valid agent type`))
      }
      const registeredTools = (ctx.extra?.toolIDs as string[] | undefined) ?? DEFAULT_TOOL_IDS
      if (!ops) return yield* Effect.fail(new Error("TaskTool requires promptOps in ctx.extra"))
      const cfg = yield* config.get()
      const prepLifecycle = (prep.lifecycle ?? {}) as Record<string, any>
      const oldAuthorization = (prepLifecycle.metadata?.authorization ?? {}) as Record<string, unknown>
      const replacementLimits = limitsFromStoredLimits(prepLifecycle.metadata?.limits, {
        heartbeatMs: params.heartbeat_ms,
        evaluationIntervalMs: params.evaluation_interval_ms,
        softRuntimeMs: params.soft_runtime_ms,
        stagnationMs: params.stagnation_ms,
        checkpointGraceMs: params.checkpoint_grace_ms,
        hardRuntimeMs: params.hard_runtime_ms,
      })
      const msg = yield* MessageV2.get({ sessionID: ctx.sessionID, messageID: ctx.messageID }).pipe(
        Effect.provideService(Database.Service, database),
        Effect.orDie,
      )
      if (msg.info.role !== "assistant") return yield* Effect.fail(new Error("Not an assistant message"))
      const recordedModel = existingJob?.metadata?.model as NonNullable<typeof next.model> | undefined
      const model = next.model ?? recordedModel ?? {
        modelID: msg.info.modelID,
        providerID: msg.info.providerID,
      }
      const parent = yield* sessions.get(ctx.sessionID)
      const parentAgent = parent.agent
        ? yield* agent.get(parent.agent).pipe(Effect.catch(() => Effect.succeed(undefined)))
        : undefined
      // The replacement inherits the caller's validated binding (never a
      // re-read of metadata that could be malformed or stale).
      const replacementDerived = [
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
      ]
      const replacementToggles = {
        ...(next.permission.some((rule) => rule.permission === "todowrite") ? {} : { todowrite: false }),
        ...(next.permission.some((rule) => rule.permission === id) ? {} : { task: false }),
        ...Object.fromEntries((cfg.experimental?.primary_tools ?? []).map((item) => [item, false])),
      }
      const newSession = yield* sessions.create({
        parentID: ctx.sessionID,
        title: `${description} (@${next.name} replacement)`,
        metadata: childEngagementMetadata(resolved.binding),
        permission: replacementDerived,
      })
      const objective = String(
        existingJob?.metadata?.objective ?? prep.handover?.original_task?.objective ?? description,
      )
      const handoverText = formatHandoverText(prep.handover)
      const extraInstruction = String(params.prompt ?? "").trim()
      const replacementPrompt = [
        handoverText,
        "",
        "### Additional parent instruction",
        extraInstruction || "Continue from the handover. Do not repeat completed work.",
        "",
        coordinationNote(
          engagementId,
          effectiveCanDelegate(next.permission, replacementDerived, replacementToggles),
        ),
      ].join("\n")
      // Enforce both delegation limits atomically through DelegationAuthority
      // before stopping the old task. A refused replacement leaves the old
      // task untouched and removes the unused child session.
      const registration = yield* callCollaboration("register", {
        engagement_id: engagementId,
        session_id: String(newSession.id),
        parent_session_id: String(ctx.sessionID),
        objective,
        role: next.name,
        reason: description,
        execution_mode: "tui",
        agent: next.name,
        task_type: "tui_task",
        tool_authorization: effectiveToolAuthorization(next.permission, replacementDerived, registeredTools),
        replace_agent_id: taskIdText,
      }).pipe(Effect.catch((error) => Effect.succeed({ success: false, error: error.message })))
      if (registration?.success === false) {
        const denied = registration as { reason?: string; error?: string }
        yield* sessions.remove(newSession.id).pipe(Effect.ignore)
        return respond(
          `Replacement blocked: ${taskIdText}`,
          {
            allowed: false,
            reason: denied.reason ?? denied.error ?? "delegation limit reached",
            detail: denied.error ?? "delegation limit reached",
            old_task_id: taskIdText,
          },
          {},
          "error",
        )
      }
      yield* background.cancel(taskIdText).pipe(Effect.ignore)
      yield* ops.cancel(SessionID.make(taskIdText)).pipe(Effect.ignore)
      const termination = yield* bridgeBestEffort("terminate", {
        engagement_id: engagementId,
        task_id: taskIdText,
        reason: "replaced",
        detail: "parent requested replacement after handover",
      })
      yield* collaborationBestEffort("cancelled", {
        engagement_id: engagementId,
        session_id: taskIdText,
        reason: "replaced",
      })
      yield* bridgeBestEffort("start", {
        engagement_id: engagementId,
        task_id: newSession.id,
        parent_agent_id: ctx.sessionID,
        child_agent_id: newSession.id,
        child_session_id: newSession.id,
        agent: next.name,
        objective,
        replacement_of: taskIdText,
        authorization: oldAuthorization,
        limits: limitsPayload(replacementLimits),
        task: replacementPrompt,
      })
      const runId = (process.env.OPENCODE_RUN_ID ?? "").trim() || ctx.sessionID
      const replacementMeta: TaskMetadata = {
        taskId: newSession.id,
        sessionId: newSession.id,
        parentSessionId: ctx.sessionID,
        parentTaskId: ctx.sessionID,
        engagementId,
        runId,
        agent: next.name,
        objective,
        action: "replace",
        replacementOf: SessionID.make(taskIdText),
        model,
        background: params.background !== false,
      }
      const startedAt = Date.now()
      let replacementLogged = false
      const runReplacement = Effect.gen(function* () {
        yield* collaborationBestEffort("running", {
          engagement_id: engagementId,
          session_id: String(newSession.id),
          progress: description,
        })
        const parts = yield* ops.resolvePromptParts(replacementPrompt)
        const result = yield* ops.prompt({
          messageID: MessageID.ascending(),
          sessionID: newSession.id,
          model: { modelID: model.modelID, providerID: model.providerID } as NonNullable<typeof next.model>,
          agent: next.name,
          tools: {
            ...(next.permission.some((rule) => rule.permission === "todowrite") ? {} : { todowrite: false }),
            ...(next.permission.some((rule) => rule.permission === id) ? {} : { task: false }),
            ...Object.fromEntries((cfg.experimental?.primary_tools ?? []).map((item) => [item, false])),
          },
          parts,
        })
        const text = result.parts.findLast((item) => item.type === "text")?.text ?? ""
        yield* bridgeBestEffort("progress", {
          engagement_id: engagementId,
          task_id: newSession.id,
          snapshot: buildSnapshotFromText(text, "completed", objective),
        })
        return text
      })
      const runLogged = Effect.onExit(runReplacement, (exit) =>
        Effect.gen(function* () {
          if (replacementLogged) return
          replacementLogged = true
          const status = Exit.isSuccess(exit) ? "completed" : Exit.hasInterrupts(exit) ? "cancelled" : "failed"
          const error = Exit.isFailure(exit) ? Cause.pretty(exit.cause) : undefined
          const text = Exit.isSuccess(exit) ? exit.value : ""
          Log.Default.info("subagent finished", {
            parent_session: ctx.sessionID,
            child_session: newSession.id,
            agent: next.name,
            status,
            duration: Date.now() - startedAt,
            ...(status === "completed" ? {} : { error }),
          })
          recordSubagentResult({
            engagementId,
            taskId: newSession.id,
            parentSessionId: ctx.sessionID,
            agent: next.name,
            objective,
            status,
            output: text,
            error: error ?? "",
          })
          if (status === "completed") {
            yield* collaborationBestEffort("completed", {
              engagement_id: engagementId,
              session_id: String(newSession.id),
              summary: text.slice(0, 2000),
              result: { output: text.slice(0, 20000) },
            })
          } else if (status === "cancelled") {
            yield* collaborationBestEffort("cancelled", {
              engagement_id: engagementId,
              session_id: String(newSession.id),
              reason: error ?? "cancelled",
            })
          } else {
            yield* collaborationBestEffort("failed", {
              engagement_id: engagementId,
              session_id: String(newSession.id),
              error: error ?? "task failed",
            })
          }
        }),
      )
      const info = yield* background.start({
        id: newSession.id,
        type: id,
        title: description,
        metadata: replacementMeta,
        parentId: ctx.sessionID,
        run: runLogged,
      })
      yield* startMonitor({ taskId: newSession.id, engagementId, limits: replacementLimits, ops })
      const summary = {
        old_task_id: taskIdText,
        new_task_id: newSession.id,
        replacement_of: taskIdText,
        termination,
        checkpoint: prep.checkpoint,
        handover: {
          available: Boolean(prep.handover?.available),
          original_objective: prep.handover?.original_objective ?? "",
          target: prep.handover?.target ?? "",
          pending_work: prep.handover?.pending_work ?? {},
          checkpoint_id: prep.checkpoint?.id ?? "",
        },
        handover_text_preview: handoverText.slice(0, 2000),
      }
      if (params.background === false) {
        const waited = yield* background.wait({ id: info.id, timeout: waitTimeout(params) })
        if (waited.timedOut) {
          return respond(
            `Replacement running: ${newSession.id}`,
            summary,
            { taskId: newSession.id, sessionId: newSession.id, replacementOf: SessionID.make(taskIdText), state: "running", timedOut: true, background: true },
          )
        }
        const final = waited.info
        if (final?.status === "completed") {
          return respond(
            `Replacement completed: ${newSession.id}`,
            { ...summary, result: final.output ?? "" },
            { taskId: newSession.id, sessionId: newSession.id, replacementOf: SessionID.make(taskIdText), state: "completed", hasResult: true },
          )
        }
        if (final?.status === "cancelled") {
          return respond(
            `Replacement cancelled: ${newSession.id}`,
            summary,
            { taskId: newSession.id, sessionId: newSession.id, replacementOf: SessionID.make(taskIdText), state: "cancelled" },
          )
        }
        return respond(
          `Replacement failed: ${newSession.id}`,
          { ...summary, error: final?.error ?? "replacement failed" },
          { taskId: newSession.id, sessionId: newSession.id, replacementOf: SessionID.make(taskIdText), state: "error", error: final?.error ?? "replacement failed" },
        )
      }
      return respond(`Subagent replaced: ${taskIdText} -> ${newSession.id}`, summary, {
        taskId: newSession.id,
        sessionId: newSession.id,
        replacementOf: SessionID.make(taskIdText),
        background: true,
        jobId: info.id,
        state: "running" as const,
      })
    })

    const run = Effect.fn("TaskTool.execute")(function* (
      params: Schema.Schema.Type<typeof Parameters>,
      ctx: Tool.Context,
    ) {
      const cfg = yield* config.get()
      const actionName = String(params.action ?? "").trim().toLowerCase()
      if (actionName) {
        return yield* runSupervisionAction(actionName, params, ctx)
      }
      // retrieve=true with task_id reads the durable result only. It must not
      // require a new prompt/description/subagent_type and must not prompt for
      // permission to start work that is not being started.
      const retrieveOnly =
        params.retrieve === true && Boolean(String(params.task_id ?? "").trim())
      if (!retrieveOnly && (!params.description || !params.prompt || !params.subagent_type)) {
        return yield* Effect.fail(
          new Error("description, prompt and subagent_type are required when action is not set"),
        )
      }
      const description = params.description ?? (retrieveOnly ? "Retrieve task result" : "")
      const promptText = params.prompt ?? ""
      const subagentType = params.subagent_type ?? ""
      const runInBackground = params.background === true && !retrieveOnly
      if (runInBackground && !flags.experimentalBackgroundSubagents) {
        return yield* Effect.fail(
          new Error("Background subagents require OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true"),
        )
      }

      if (!retrieveOnly && !ctx.extra?.bypassAgentCheck) {
        yield* ctx.ask({
          permission: id,
          patterns: [subagentType],
          always: ["*"],
          metadata: {
            description,
            subagent_type: subagentType,
          },
        })
      }

      const next = retrieveOnly ? undefined : yield* agent.get(subagentType)
      const registeredTools = (ctx.extra?.toolIDs as string[] | undefined) ?? DEFAULT_TOOL_IDS

      // A task that outlived its parent's wait is still recorded in the durable
      // job journal. Return its completed result before touching the session or
      // starting a duplicate child. A running task is waited for (or detached
      // again) with the same task_id.
      if (params.task_id) {
        const existing = yield* background.get(params.task_id)
        // Every path that touches an existing task — retrieve, wait, extend,
        // reuse its session — is gated on ownership of that task. Being in the
        // same engagement is not ownership. The caller's own binding is
        // resolved first (fail closed on an invalid binding), then the task's
        // session/job owner must be the caller or an ancestor of it.
        const callerResolution = yield* resolveValidatedEngagement(sessions, ctx.sessionID)
        const callerEngagement =
          callerResolution.kind === "bound" ? callerResolution.binding.engagementId : ""
        const taskIdSession = SessionID.make(params.task_id)
        // Only an *existing* task needs ownership authorization. A task_id that
        // matches no job and no session is a fresh child creation request (the
        // existing OpenCode resume semantics), not access to someone's task.
        const taskRow = yield* sessions
          .get(taskIdSession)
          .pipe(Effect.catchCause(() => Effect.succeed(undefined)))
        if (existing || taskRow) {
          const jobParentId = (existing as { parentId?: string } | undefined)?.parentId
          const authorized = yield* authorizeExistingTask(
            sessions,
            ctx.sessionID,
            callerEngagement,
            taskIdSession,
            typeof jobParentId === "string" ? jobParentId : undefined,
          )
          if (!authorized) {
            return yield* Effect.fail(
              new Error(
                `refusing to access task ${params.task_id}: it is not owned by this session or an authorized ancestor, ` +
                  "or it belongs to a different engagement",
              ),
            )
          }
        }
        if (existing) {
          const sameObjective =
            typeof existing.metadata?.objective === "string" &&
            existing.metadata.objective === description &&
            existing.metadata?.background !== true
          const wantsRetrieve = params.retrieve === true || sameObjective
          const canExtendRunning = existing.status === "running" && !wantsRetrieve
          if (!canExtendRunning) {
            if (existing.status === "running") {
              const resumed = yield* resolveValidatedEngagement(sessions, ctx.sessionID)
              const resumeEngagement = resumed.kind === "bound" ? resumed.binding.engagementId : ""
              yield* startMonitor({
                taskId: SessionID.make(params.task_id),
                engagementId: resumeEngagement,
                limits: limitsFromParams(params),
                ops: ctx.extra?.promptOps as TaskPromptOps | undefined,
              })
              const waited = yield* background.wait({ id: params.task_id, timeout: waitTimeout(params) })
              if (waited.timedOut) {
                return {
                  title: description,
                  metadata: { ...metadataForResume(existing), state: "running" as const, timedOut: true },
                  output: timeoutOutput(SessionID.make(params.task_id), waitTimeout(params)),
                }
              }
              if (waited.info?.status === "completed") {
                return {
                  title: description,
                  metadata: metadataForResume(waited.info),
                  output: output(SessionID.make(params.task_id), waited.info.output ?? ""),
                }
              }
              if (waited.info?.status === "cancelled") {
                return {
                  title: description,
                  metadata: { ...metadataForResume(waited.info), state: "cancelled" as const },
                  output: cancelledOutput(SessionID.make(params.task_id)),
                }
              }
              return {
                title: description,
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
                title: description,
                metadata: { ...metadataForResume(existing), state: "completed" as const, recovered: true },
                output: output(SessionID.make(params.task_id), existing.output ?? ""),
              }
            }
            if (existing.status === "cancelled") {
              return {
                title: description,
                metadata: { ...metadataForResume(existing), state: "cancelled" as const },
                output: cancelledOutput(SessionID.make(params.task_id)),
              }
            }
            return {
              title: description,
              metadata: { ...metadataForResume(existing), state: "error" as const },
              output: stateOutput(SessionID.make(params.task_id), "error", existing.error ?? "task failed"),
            }
          }
        }
      }

      if (retrieveOnly) {
        return yield* Effect.fail(
          new Error(`No durable task record found for task_id ${String(params.task_id)} to retrieve`),
        )
      }
      if (!next) {
        return yield* Effect.fail(new Error(`Unknown agent type: ${subagentType} is not a valid agent type`))
      }
      // A hidden agent (title, summary, compaction, ...) is a system helper, not
      // a callable subagent. The prompt's callable-subagent list filters hidden
      // agents, so admission must apply the SAME eligibility rule: a permission
      // grant naming a hidden agent does not make it spawnable, and the prompt
      // cannot disagree with what the task tool will accept.
      if (!isCallableSubagent(next)) {
        return yield* Effect.fail(new Error(`Agent type "${subagentType}" is not a callable subagent`))
      }

      const session = params.task_id
        ? yield* sessions.get(SessionID.make(params.task_id)).pipe(Effect.catchCause(() => Effect.succeed(undefined)))
        : undefined
      // Reusing an existing task session to extend its work was authorized
      // above; this guard catches a row that appeared between the two reads.
      const parent = yield* sessions.get(ctx.sessionID)
      const parentAgent = parent.agent
        ? yield* agent.get(parent.agent).pipe(Effect.catchCause(() => Effect.succeed(undefined)))
        : undefined
      const engagementResolution = yield* resolveValidatedEngagement(sessions, ctx.sessionID)
      const engagementId = engagementResolution.kind === "bound" ? engagementResolution.binding.engagementId : ""
      // A child inherits its parent's validated binding by copying the binding
      // into the child's own session metadata. The child then resolves the
      // engagement from its own binding, never from a shared process global or
      // environment variable. A malformed/unverifiable binding already failed
      // above: a session with a security binding never falls back to unbound.
      const childMetadata =
        engagementResolution.kind === "bound" ? childEngagementMetadata(engagementResolution.binding) : undefined
      const childDerived = [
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
      ]
      const childToggles = {
        ...(next.permission.some((rule) => rule.permission === "todowrite") ? {} : { todowrite: false }),
        ...(next.permission.some((rule) => rule.permission === id) ? {} : { task: false }),
        ...Object.fromEntries((cfg.experimental?.primary_tools ?? []).map((item) => [item, false])),
      }
      if (!session && !engagementId) {
        yield* enforceLocalDelegation({ parentID: ctx.sessionID })
      }
      const nextSession =
        session ??
        (yield* sessions.create({
          parentID: ctx.sessionID,
          title: description + ` (@${next.name} subagent)`,
          metadata: childMetadata,
          permission: childDerived,
        }))
      if (engagementId) {
        // Creation/admission is enforced atomically by DelegationAuthority:
        // depth, direct-child count and record insertion share one transaction.
        const registration = yield* callCollaboration("register", {
          engagement_id: engagementId,
          session_id: String(nextSession.id),
          parent_session_id: String(ctx.sessionID),
          objective: description,
          role: next.name,
          reason: description,
          execution_mode: "tui",
          agent: next.name,
          task_type: "tui_task",
          tool_authorization: effectiveToolAuthorization(next.permission, childDerived, registeredTools),
        }).pipe(Effect.catch((error) => Effect.succeed({ success: false, error: error.message })))
        if (registration?.success === false) {
          if (!session) yield* sessions.remove(nextSession.id).pipe(Effect.ignore)
          return yield* Effect.fail(new Error(String(registration.error ?? "delegation limit reached")))
        }
      }

      const msg = yield* MessageV2.get({ sessionID: ctx.sessionID, messageID: ctx.messageID }).pipe(
        Effect.provideService(Database.Service, database),
        Effect.orDie,
      )
      if (msg.info.role !== "assistant") return yield* Effect.fail(new Error("Not an assistant message"))

      const model = next.model ?? {
        modelID: msg.info.modelID,
        providerID: msg.info.providerID,
      }
      const runId = (process.env.OPENCODE_RUN_ID ?? "").trim() || ctx.sessionID
      const limits = limitsFromParams(params)
      const metadata: TaskMetadata = {
        parentSessionId: ctx.sessionID,
        parentTaskId: ctx.sessionID,
        sessionId: nextSession.id,
        engagementId,
        runId,
        agent: next.name,
        objective: description,
        model,
        ...(runInBackground ? { background: true } : {}),
      }

      yield* ctx.metadata({
        title: description,
        metadata,
      })

      // Validate required dependencies before the start event: a launch that
      // fails validation must not leave a "started" line with no outcome.
      const ops = ctx.extra?.promptOps as TaskPromptOps | undefined
      if (!ops) return yield* Effect.fail(new Error("TaskTool requires promptOps in ctx.extra"))
      if (engagementId && supervisionEnabled()) {
        yield* bridgeBestEffort("start", {
          engagement_id: engagementId,
          task_id: nextSession.id,
          parent_agent_id: ctx.sessionID,
          child_agent_id: nextSession.id,
          child_session_id: nextSession.id,
          agent: next.name,
          objective: description,
          task: promptText,
          limits: limitsPayload(limits),
        })
      }

      // The parent transcript only shows a one-line chip for a subagent, so the
      // log is the only place the spawn itself is auditable.
      Log.Default.info("subagent started", {
        parent_session: ctx.sessionID,
        child_session: nextSession.id,
        agent: next.name,
        background: runInBackground,
        model: `${model.providerID}/${model.modelID}`,
        description,
      })
      const subagentStartedAt = Date.now()

      const runTask = Effect.fn("TaskTool.runTask")(function* () {
        if (engagementId) {
          yield* collaborationBestEffort("running", {
            engagement_id: engagementId,
            session_id: String(nextSession.id),
            progress: description,
          })
        }
        const effectivePrompt = session
          ? promptText
          : `${promptText}\n\n${coordinationNote(
              engagementId,
              effectiveCanDelegate(next.permission, childDerived, childToggles),
            )}`
        const parts = yield* ops.resolvePromptParts(effectivePrompt)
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
        const text = result.parts.findLast((item) => item.type === "text")?.text ?? ""
        if (engagementId && supervisionEnabled()) {
          yield* bridgeBestEffort("progress", {
            engagement_id: engagementId,
            task_id: nextSession.id,
            snapshot: buildSnapshotFromText(text, "completed", description),
          })
        }
        return text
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
          Effect.gen(function* () {
            const status = Exit.isSuccess(exit) ? "completed" : Exit.hasInterrupts(exit) ? "cancelled" : "failed"
            const error = Exit.isFailure(exit) ? Cause.pretty(exit.cause) : undefined
            const text = Exit.isSuccess(exit) ? exit.value : ""
            logTerminal(status, error)
            recordSubagentResult({
              engagementId,
              taskId: nextSession.id,
              parentSessionId: ctx.sessionID,
              agent: next.name,
              objective: description,
              status,
              output: text,
              error: error ?? "",
            })
            if (engagementId) {
              if (status === "completed") {
                yield* collaborationBestEffort("completed", {
                  engagement_id: engagementId,
                  session_id: String(nextSession.id),
                  summary: text.slice(0, 2000),
                  result: { output: text.slice(0, 20000) },
                })
              } else if (status === "cancelled") {
                yield* collaborationBestEffort("cancelled", {
                  engagement_id: engagementId,
                  session_id: String(nextSession.id),
                  reason: error ?? "cancelled",
                })
              } else {
                yield* collaborationBestEffort("failed", {
                  engagement_id: engagementId,
                  session_id: String(nextSession.id),
                  error: error ?? "task failed",
                })
              }
            }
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
                  description,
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
            title: description,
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
            title: description,
            metadata,
            parentId: ctx.sessionID,
            run: logged(runTask()),
          })
          yield* startMonitor({ taskId: nextSession.id, engagementId, limits, ops })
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
            title: description,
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
          title: description,
          metadata,
          parentId: ctx.sessionID,
          run: logged(runTask()),
        })
        yield* startMonitor({ taskId: nextSession.id, engagementId, limits, ops })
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
                  title: description,
                  metadata: { ...metadata, state: "running" as const, timedOut: true },
                  output: timeoutOutput(nextSession.id, waitMs),
                }
              }
              const info = waited.info
              if (!info) {
                return {
                  title: description,
                  metadata: { ...metadata, state: "error" as const },
                  output: stateOutput(nextSession.id, "error", "task ended without a durable result"),
                }
              }
              if (info.status === "completed") {
                return {
                  title: description,
                  metadata: { ...metadata, state: "completed" as const },
                  output: output(nextSession.id, info.output ?? ""),
                }
              }
              if (info.status === "cancelled") {
                return {
                  title: description,
                  metadata: { ...metadata, state: "cancelled" as const },
                  output: cancelledOutput(nextSession.id),
                }
              }
              return {
                title: description,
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
          : Effect.gen(function* () {
              const status = Exit.hasInterrupts(exit) ? "cancelled" : "failed"
              const error = Exit.isFailure(exit) ? Cause.pretty(exit.cause) : undefined
              logTerminal(status, error)
              if (engagementId) {
                yield* collaborationBestEffort(status === "cancelled" ? "cancelled" : "failed", {
                  engagement_id: engagementId,
                  session_id: String(nextSession.id),
                  ...(status === "cancelled" ? { reason: error ?? "cancelled" } : { error: error ?? "task failed" }),
                })
              }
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
