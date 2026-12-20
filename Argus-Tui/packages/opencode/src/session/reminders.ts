import path from "path"
import { SessionV1 } from "@opencode-ai/core/v1/session"
import { Effect } from "effect"
import { Agent } from "@/agent/agent"
import { FSUtil } from "@opencode-ai/core/fs-util"
import { InstanceState } from "@/effect/instance-state"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { PartID } from "./schema"
import { MessageV2 } from "./message-v2"
import { Session } from "./session"
import PROMPT_PLAN from "./prompt/plan.txt"
import BUILD_SWITCH from "./prompt/build-switch.txt"
import PLAN_MODE from "./prompt/plan-mode.txt"

const STAGNATION_MARKER = "<stagnation_warning>"

function canonicalInput(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return "[" + value.map(canonicalInput).join(",") + "]"
  const record = value as Record<string, unknown>
  return (
    "{" +
    Object.keys(record)
      .sort()
      .map((key) => JSON.stringify(key) + ":" + canonicalInput(record[key]))
      .join(",") +
    "}"
  )
}

function stableToolInput(input: Record<string, unknown>): string {
  const filtered: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(input ?? {})) {
    if (["description", "timeout", "title", "priority", "background"].includes(key)) continue
    filtered[key] = value
  }
  return canonicalInput(filtered)
}

function normalizedKey(key: string): string {
  return key
    .replace(/[0-9a-f]{8,}/gi, "<id>")
    .replace(/\d+/g, "<n>")
    .replace(/\s+/g, " ")
}

export interface ToolStagnation {
  tool: string
  repeats: number
  reason: string
  warning: string
}

/**
 * Detect a free-form investigation loop from the session's completed tool
 * calls. This covers shell/curl retries that bypass the Blitz governor.
 */
export function detectToolStagnation(messages: SessionV1.WithParts[]): ToolStagnation | undefined {
  const calls: Array<{ tool: string; key: string }> = []
  for (const message of messages) {
    if (message.info.role !== "assistant") continue
    for (const part of message.parts) {
      if (part.type !== "tool" || part.state.status !== "completed") continue
      const input = part.state.input ?? {}
      calls.push({ tool: part.tool, key: part.tool + "|" + stableToolInput(input) })
    }
  }
  if (calls.length < 3) return undefined
  const last = calls[calls.length - 1]
  let identical = 0
  for (let i = calls.length - 1; i >= 0 && calls[i].key === last.key; i--) identical++
  if (identical >= 3) {
    return stagnationResult(
      last.tool,
      identical,
      `the same ${last.tool} call with identical inputs`,
    )
  }
  const normalizedLast = normalizedKey(last.key)
  let similar = 0
  for (let i = calls.length - 1; i >= 0 && normalizedKey(calls[i].key) === normalizedLast; i--) similar++
  if (similar >= 4) {
    return stagnationResult(
      last.tool,
      similar,
      `similar ${last.tool} calls that only change ids or numbers`,
    )
  }
  let sameTool = 0
  for (let i = calls.length - 1; i >= 0 && calls[i].tool === last.tool; i--) sameTool++
  if (sameTool >= 6) {
    return stagnationResult(last.tool, sameTool, `${sameTool} consecutive ${last.tool} calls`)
  }
  return undefined
}

function stagnationResult(tool: string, repeats: number, reason: string): ToolStagnation {
  const warning = [
    STAGNATION_MARKER,
    `Progress check: ${reason} in a row.`,
    "Do not repeat the same inputs again. Change strategy: test a different endpoint, identity or parameter, record the blocked lead and the evidence that blocked it, then try another hypothesis or tool.",
    "</stagnation_warning>",
  ].join("\n")
  return { tool, repeats, reason, warning }
}

export const apply = Effect.fn("SessionReminders.apply")(function* (input: {
  messages: SessionV1.WithParts[]
  agent: Agent.Info
  session: Session.Info
}) {
  const flags = yield* RuntimeFlags.Service
  const fsys = yield* FSUtil.Service
  const sessions = yield* Session.Service
  const userMessage = input.messages.findLast((msg) => msg.info.role === "user")
  if (!userMessage) return input.messages

  if (process.env.ARGUS_MODE === "1") {
    const stagnation = detectToolStagnation(input.messages)
    const alreadyWarned = userMessage.parts.some(
      (part) => part.type === "text" && part.text.includes(STAGNATION_MARKER),
    )
    if (stagnation && !alreadyWarned) {
      userMessage.parts.push({
        id: PartID.ascending(),
        messageID: userMessage.info.id,
        sessionID: userMessage.info.sessionID,
        type: "text",
        text: stagnation.warning,
        synthetic: true,
      })
    }
  }

  if (!flags.experimentalPlanMode) {
    if (input.agent.name === "plan") {
      userMessage.parts.push({
        id: PartID.ascending(),
        messageID: userMessage.info.id,
        sessionID: userMessage.info.sessionID,
        type: "text",
        text: PROMPT_PLAN,
        synthetic: true,
      })
    }
    const wasPlan = input.messages.some((msg) => msg.info.role === "assistant" && msg.info.agent === "plan")
    if (wasPlan && input.agent.name === "build") {
      userMessage.parts.push({
        id: PartID.ascending(),
        messageID: userMessage.info.id,
        sessionID: userMessage.info.sessionID,
        type: "text",
        text: BUILD_SWITCH,
        synthetic: true,
      })
    }
    return input.messages
  }

  const assistantMessage = input.messages.findLast((msg) => msg.info.role === "assistant")
  if (input.agent.name !== "plan" && assistantMessage?.info.agent === "plan") {
    const ctx = yield* InstanceState.context
    const plan = Session.plan(input.session, ctx)
    const exists = yield* fsys.existsSafe(plan)
    const part = yield* sessions.updatePart({
      id: PartID.ascending(),
      messageID: userMessage.info.id,
      sessionID: userMessage.info.sessionID,
      type: "text",
      text: exists
        ? `${BUILD_SWITCH}\n\nA plan file exists at ${plan}. You should execute on the plan defined within it`
        : BUILD_SWITCH,
      synthetic: true,
    })
    userMessage.parts.push(part)
    return input.messages
  }

  if (input.agent.name !== "plan" || assistantMessage?.info.agent === "plan") return input.messages

  const ctx = yield* InstanceState.context
  const plan = Session.plan(input.session, ctx)
  const exists = yield* fsys.existsSafe(plan)
  if (!exists) yield* fsys.ensureDir(path.dirname(plan)).pipe(Effect.catch(Effect.die))
  const part = yield* sessions.updatePart({
    id: PartID.ascending(),
    messageID: userMessage.info.id,
    sessionID: userMessage.info.sessionID,
    type: "text",
    text: PLAN_MODE.replace("${planInfo}", () =>
      exists
        ? `A plan file already exists at ${plan}. You can read it and make incremental edits using the edit tool.`
        : `No plan file exists yet. You should create your plan at ${plan} using the write tool.`,
    ),
    synthetic: true,
  })
  userMessage.parts.push(part)
  return input.messages
})

export * as SessionReminders from "./reminders"
