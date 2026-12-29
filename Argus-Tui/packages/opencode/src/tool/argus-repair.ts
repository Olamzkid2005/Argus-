/**
 * Agent-facing failure reporting and repair-status surface (Milestone 5 /
 * programme Part 4.2).
 *
 * `report` publishes the complete redacted failure-report contract (failure id,
 * engagement/session identity, agent/tool, category, error, input/output,
 * reproduction steps, expected vs actual, logs, source location and blocking
 * flag). The deterministic classifier decides whether the report is a genuine
 * Argus defect; a security/target result is recorded as an investigation
 * outcome and never launches repair.
 *
 * `status` lets the coordinator read repair progress, verifier verdicts and the
 * unmerged integration handover. Approval is deliberately NOT available here:
 * only the user approves integration.
 */
import { Effect, Schema } from "effect"
import * as Tool from "./tool"
import { Session } from "@/session/session"
import { resolveSessionBinding, type SessionBindingStore } from "../argus/engagement/session-binding"
import { reportAgentFailure } from "../argus/self-maintenance"
import { redactValue } from "../argus/self-maintenance/redaction"
import {
  getRepairActivity,
  hasRepairRunner,
  listRepairActivity,
} from "../argus/repair/autonomous"

const DESCRIPTION = `Report a failure or inspect autonomous repair status.

Actions:
- report (default): publish a structured failure report. Required: component and error_message (or error_type + error_message). Optional: operation, tool, agent, engagement_id, parent_task_id, child_task_id, failure_category, input, output, reproduction_steps, expected, actual, logs, source_location, blocking.
  A target/security result (403, rejected credentials, clean scan, no finding) is classified as an investigation outcome and never starts code repair. A genuine Argus defect is classified and may launch an isolated repair when ARGUS_AUTONOMOUS_REPAIR=1.
- status: inspect repair activity. Optional repair_id for one repair, engagement_id filter, limit. Returns status, attempts, verifier verdict, whether the patch is awaiting user approval, and the integration handover (always autoMerged=false). Approval remains with the user; this tool cannot merge or approve a repair.`

export const Parameters = Schema.Struct({
  action: Schema.optional(
    Schema.String.annotate({ description: "report (default) or status" }),
  ),
  component: Schema.optional(
    Schema.String.annotate({ description: "Component where the failure occurred, e.g. argus.planner.executor" }),
  ),
  error_message: Schema.optional(Schema.String.annotate({ description: "Error message observed" })),
  error_type: Schema.optional(Schema.String.annotate({ description: "Error class/name, e.g. TypeError" })),
  stack: Schema.optional(Schema.String.annotate({ description: "Stack trace, when available" })),
  operation: Schema.optional(Schema.String),
  tool: Schema.optional(Schema.String),
  agent: Schema.optional(Schema.String),
  engagement_id: Schema.optional(Schema.String),
  parent_task_id: Schema.optional(Schema.String),
  child_task_id: Schema.optional(Schema.String),
  failure_category: Schema.optional(
    Schema.String.annotate({ description: "Optional client category; the deterministic classifier remains authoritative" }),
  ),
  input: Schema.optional(Schema.String.annotate({ description: "Relevant tool/request input (secrets are redacted)" })),
  output: Schema.optional(Schema.String.annotate({ description: "Relevant tool/request output (secrets are redacted)" })),
  reproduction_steps: Schema.optional(Schema.String),
  expected: Schema.optional(Schema.String),
  actual: Schema.optional(Schema.String),
  logs: Schema.optional(Schema.String),
  source_location: Schema.optional(Schema.String),
  blocking: Schema.optional(Schema.Boolean),
  repair_id: Schema.optional(Schema.String),
  limit: Schema.optional(Schema.Number),
})

type Metadata = {
  action: string
  success: boolean
  failureID?: string
  category?: string
  eligible?: boolean
  blocking?: boolean
}

function parseMaybeJson(value: string | undefined): unknown {
  if (value === undefined || value === "") return undefined
  try {
    return JSON.parse(value)
  } catch {
    return value
  }
}

export const ArgusRepairTool = Tool.define<typeof Parameters, Metadata, Session.Service>(
  "argus-repair",
  Effect.gen(function* () {
    const sessions = yield* Session.Service
    return {
      description: DESCRIPTION,
      parameters: Parameters,
      execute: (params: Schema.Schema.Type<typeof Parameters>, ctx: Tool.Context<Metadata>) =>
        Effect.gen(function* () {
          yield* ctx.ask({
            permission: "argus-repair",
            patterns: ["*"],
            always: ["*"],
            metadata: {},
          })

          const action = (params.action ?? "report").trim().toLowerCase() || "report"
          const bindingStore = sessions as unknown as SessionBindingStore
          const resolvedBinding = yield* resolveSessionBinding(bindingStore, ctx.sessionID).pipe(
            Effect.map((value) => ({ ok: true as const, value })),
            Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
          )
          if (!resolvedBinding.ok) {
            return {
              title: "Argus repair refused",
              output: JSON.stringify({ success: false, error: resolvedBinding.error.message }, null, 2),
              metadata: { action, success: false },
            }
          }
          const boundEngagement = resolvedBinding.value?.engagementId ?? ""
          const refused = (error: string) => ({
            title: "Argus repair refused",
            output: JSON.stringify({ success: false, error }, null, 2),
            metadata: { action, success: false },
          })

          if (action === "status") {
            if (!boundEngagement) {
              return refused("repair status requires a session bound to an engagement")
            }
            const requestedEngagement = (params.engagement_id ?? "").trim()
            if (requestedEngagement && requestedEngagement !== boundEngagement) {
              return refused(
                `engagement_id '${requestedEngagement}' does not match engagement ${boundEngagement} bound to this session`,
              )
            }
            const repairId = (params.repair_id ?? "").trim()
            if (repairId) {
              const activity = getRepairActivity(repairId)
              if (!activity.record || activity.record.engagementId !== boundEngagement) {
                return {
                  title: `Argus repair ${repairId} not found`,
                  output: JSON.stringify({ success: false, error: `repair '${repairId}' not found` }, null, 2),
                  metadata: { action, success: false },
                }
              }
              return {
                title: `Argus repair ${repairId} — ${activity.record.status}`,
                output: JSON.stringify(
                  {
                    success: true,
                    repair: redactValue(activity.record),
                    events: redactValue(activity.events),
                    runner_registered: hasRepairRunner(),
                    integration_requires_user_approval: true,
                    auto_merged: false,
                  },
                  null,
                  2,
                ),
                metadata: { action, success: true, failureID: repairId },
              }
            }
            const records = listRepairActivity({ engagementId: boundEngagement, limit: params.limit ?? 20 })
            return {
              title: `Argus repairs (${records.length})`,
              output: JSON.stringify(
                {
                  success: true,
                  count: records.length,
                  repairs: redactValue(records),
                  runner_registered: hasRepairRunner(),
                  integration_requires_user_approval: true,
                  auto_merged: false,
                },
                null,
                2,
              ),
              metadata: { action, success: true },
            }
          }

          if (action !== "report") {
            return {
              title: "Argus repair action unsupported",
              output: JSON.stringify(
                { success: false, error: `Unsupported action '${action}'. Use report or status.` },
                null,
                2,
              ),
              metadata: { action, success: false },
            }
          }

          const component = (params.component ?? "").trim()
          const message = (params.error_message ?? "").trim()
          if (!component) {
            return {
              title: "Argus failure report rejected",
              output: JSON.stringify(
                { success: false, error: "component is required for action=report" },
                null,
                2,
              ),
              metadata: { action, success: false },
            }
          }
          if (!message && !params.error_type) {
            return {
              title: "Argus failure report rejected",
              output: JSON.stringify(
                { success: false, error: "error_message or error_type is required for action=report" },
                null,
                2,
              ),
              metadata: { action, success: false },
            }
          }

          const requestedEngagement = (params.engagement_id ?? "").trim()
          if (requestedEngagement && boundEngagement && requestedEngagement !== boundEngagement) {
            return refused(
              `engagement_id '${requestedEngagement}' does not match engagement ${boundEngagement} bound to this session`,
            )
          }

          const errorType = (params.error_type ?? "Error").trim() || "Error"
          const error = new Error(message || errorType)
          error.name = errorType
          if (params.stack?.trim()) error.stack = params.stack.trim()

          const { report, observed } = reportAgentFailure({
            component,
            error,
            operation: params.operation?.trim() || undefined,
            tool: params.tool?.trim() || undefined,
            agent: params.agent?.trim() || ctx.agent,
            engagementId: requestedEngagement || boundEngagement || undefined,
            sessionId: ctx.sessionID,
            parentTaskId: params.parent_task_id?.trim() || undefined,
            childTaskId: params.child_task_id?.trim() || undefined,
            failureCategory: params.failure_category?.trim() as
              | import("../argus/self-maintenance/types").FailureCategory
              | undefined,
            input: parseMaybeJson(params.input),
            output: parseMaybeJson(params.output),
            reproductionSteps: params.reproduction_steps?.trim() || undefined,
            expected: params.expected?.trim() || undefined,
            actual: params.actual?.trim() || undefined,
            logs: params.logs?.trim() || undefined,
            sourceLocation: params.source_location?.trim() || undefined,
            blocking: params.blocking,
            evidence: { sessionId: ctx.sessionID, messageId: ctx.messageID, callId: ctx.callID },
          })

          const eligible = report.classification.isArgusDefect && !observed.ignored
          const autonomousEnabled = process.env.ARGUS_AUTONOMOUS_REPAIR === "1"
          const runnerRegistered = hasRepairRunner()
          const started = eligible && autonomousEnabled && runnerRegistered
          const note = started
            ? "A genuine Argus defect was reported. Repair runs in an isolated clone and awaits user approval; it never merges automatically."
            : eligible
              ? autonomousEnabled
                ? "The defect is eligible for repair, but the repair runner is not registered; no repair started."
                : "The defect is eligible for repair, but autonomous repair is off; no repair started."
              : "Recorded as an investigation/environment outcome; no code repair was started."
          const payload = {
            success: true,
            failure_id: report.failureId,
            classification: report.classification,
            repair: {
              eligible,
              repair_id: observed.repairId ?? null,
              started,
              autonomous_enabled: autonomousEnabled,
              runner_registered: runnerRegistered,
              note,
            },
            report,
          }
          return {
            title: `Argus failure ${report.failureId} — ${report.classification.category}`,
            output: JSON.stringify(payload, null, 2),
            metadata: {
              action,
              success: true,
              failureID: report.failureId,
              category: report.classification.category,
              eligible,
              blocking: report.blocking,
            },
          }
        }),
    } satisfies Tool.DefWithoutID<typeof Parameters, Metadata>
  }),
)
