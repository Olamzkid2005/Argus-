/**
 * Milestone 8 — navigable execution history.
 *
 * Connects existing stores only (OpenCode sessions/messages + engagement
 * SQLite + Python supervision/collaboration stores + repair records):
 * Engagement → Sessions → Agent hierarchy → Tasks → Tool calls → Evidence →
 * Results. It never writes to those stores and never duplicates a database;
 * every read is redacted before it is displayed or exported.
 *
 * Search keys: engagement, session, agent, task, event/tool/text.
 */
import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { join } from "node:path"
import { EngagementStore } from "../engagement/store"
import { readEngagementBinding } from "../engagement/session-binding"
import { readSkillActivations, type SkillActivationRecord } from "../engagement/skill-activation"
import {
  CAPABILITY_SNAPSHOT_KEY,
  PROMPT_FINGERPRINT_KEY,
  PROMPT_VERSION_KEY,
} from "../prompt/contract"
import { listRepairActivity } from "../repair/autonomous"
import { redactSecrets, redactValue } from "../self-maintenance/redaction"
import { PROJECT_ROOT } from "../shared/path"
import { resolveIntelligencePython, buildIntelligenceEnv } from "../../tool/argus-intelligence"
import { StoragePaths } from "../storage/paths"
import { isInsideRoot, resolveReal } from "../repair/boundary"

export interface HistorySession {
  id: string
  title: string
  parentID?: string
  agent?: string
  directory?: string
  created?: number
  updated?: number
  engagementId?: string
  engagementTarget?: string
  engagementSource?: string
  promptVersion?: string
  promptFingerprint?: string
  skillActivations: SkillActivationRecord[]
  capabilitySnapshot?: unknown
  metadata: Record<string, unknown>
}

export interface HistoryTimelineEvent {
  messageID: string
  role: string
  agent?: string
  timestamp?: number
  kind: "message" | "tool" | "text" | "error"
  text?: string
  tool?: string
  callID?: string
  status?: string
  input?: unknown
  output?: unknown
  error?: string
  title?: string
  durationMs?: number
  retry?: boolean
}

export interface EngagementHistoryExtras {
  engagement?: {
    id: string
    target: string
    workflow: string
    status: string
    createdAt?: string
    updatedAt?: string
  }
  phases?: Array<{ name: string; status: string; error?: string }>
  tasks?: Array<Record<string, unknown>>
  taskExecutions?: Array<Record<string, unknown>>
  findings?: Array<Record<string, unknown>>
  evidence?: Array<Record<string, unknown>>
  auditLog?: Array<Record<string, unknown>>
  repairs?: Array<Record<string, unknown>>
  supervision?: Record<string, unknown>
}

export interface SessionHistory {
  session: HistorySession
  timeline: HistoryTimelineEvent[]
  children: HistorySession[]
  engagement?: EngagementHistoryExtras
}

export interface HistoryFilter {
  engagementId?: string
  sessionId?: string
  agent?: string
  task?: string
  event?: string
  query?: string
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function text(value: unknown): string {
  return typeof value === "string" ? value : value === undefined || value === null ? "" : String(value)
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined
}

/** Extract the engagement, prompt, skill and capability metadata from a session. */
export function summarizeSession(raw: Record<string, any>): HistorySession {
  const metadata = asRecord(raw.metadata)
  let engagementId: string | undefined
  let engagementTarget: string | undefined
  let engagementSource: string | undefined
  try {
    const binding = readEngagementBinding(metadata)
    if (binding) {
      engagementId = binding.engagementId
      engagementTarget = binding.target
      engagementSource = binding.source
    }
  } catch {
    // A malformed binding is still shown raw (redacted) below; never crash history.
  }
  let skillActivations: SkillActivationRecord[] = []
  try {
    skillActivations = readSkillActivations(metadata)
  } catch {
    skillActivations = []
  }
  return {
    id: text(raw.id),
    title: text(raw.title),
    parentID: raw.parentID ? text(raw.parentID) : undefined,
    agent: raw.agent ? text(raw.agent) : undefined,
    directory: raw.directory ? text(raw.directory) : undefined,
    created: num(raw.time?.created),
    updated: num(raw.time?.updated),
    engagementId,
    engagementTarget,
    engagementSource,
    promptVersion: typeof metadata[PROMPT_VERSION_KEY] === "string" ? text(metadata[PROMPT_VERSION_KEY]) : undefined,
    promptFingerprint:
      typeof metadata[PROMPT_FINGERPRINT_KEY] === "string" ? text(metadata[PROMPT_FINGERPRINT_KEY]) : undefined,
    skillActivations,
    capabilitySnapshot: metadata[CAPABILITY_SNAPSHOT_KEY],
    metadata: redactValue(metadata) as Record<string, unknown>,
  }
}

/**
 * Convert stored session messages into one ordered timeline with per-tool
 * inputs, outputs, errors, durations and failed-call flags.
 */
export function extractTimeline(messages: ReadonlyArray<Record<string, any>>): HistoryTimelineEvent[] {
  const events: HistoryTimelineEvent[] = []
  for (const message of messages) {
    const info = asRecord(message.info)
    const messageID = text(info.id)
    const role = text(info.role) || "unknown"
    const agent = info.agent ? text(info.agent) : undefined
    const timestamp = num(asRecord(info.time).created)
    if (info.error) {
      events.push({
        messageID,
        role,
        agent,
        timestamp,
        kind: "error",
        error: redactSecrets(JSON.stringify(redactValue(info.error)), 1500),
      })
    }
    const parts = Array.isArray(message.parts) ? message.parts : []
    for (const rawPart of parts) {
      const part = asRecord(rawPart)
      const type = text(part.type)
      if (type === "text" && typeof part.text === "string" && part.text.trim()) {
        events.push({
          messageID,
          role,
          agent,
          timestamp,
          kind: "text",
          text: redactSecrets(part.text, 2000),
        })
        continue
      }
      if (type === "tool") {
        const state = asRecord(part.state)
        const stateTime = asRecord(state.time)
        const start = num(stateTime.start)
        const end = num(stateTime.end)
        const status = text(state.status) || "unknown"
        const metadata = asRecord(state.metadata)
        const retry =
          metadata.retry === true ||
          Number(metadata.attempt ?? 1) > 1 ||
          Number(metadata.attempts ?? 1) > 1
        events.push({
          messageID,
          role,
          agent,
          timestamp,
          kind: "tool",
          tool: text(part.tool) || "unknown",
          callID: part.callID ? text(part.callID) : undefined,
          status,
          title: state.title ? redactSecrets(state.title, 200) : undefined,
          input: state.input === undefined ? undefined : redactValue(state.input),
          output:
            state.output === undefined
              ? undefined
              : redactSecrets(typeof state.output === "string" ? state.output : JSON.stringify(redactValue(state.output)), 2000),
          error: state.error ? redactSecrets(typeof state.error === "string" ? state.error : JSON.stringify(redactValue(state.error)), 1500) : undefined,
          durationMs: start !== undefined && end !== undefined ? Math.max(0, end - start) : undefined,
          retry,
        })
      }
    }
  }
  return events
}

function eventText(event: HistoryTimelineEvent): string {
  return [
    event.kind,
    event.role,
    event.agent ?? "",
    event.tool ?? "",
    event.status ?? "",
    event.title ?? "",
    event.text ?? "",
    event.error ?? "",
    event.input === undefined ? "" : JSON.stringify(event.input),
    event.output === undefined ? "" : String(event.output),
  ]
    .join(" ")
    .toLowerCase()
}

/** Filter timeline and session data by engagement, session, agent, task/event or text. */
export function filterHistory(history: SessionHistory, filter: HistoryFilter): SessionHistory {
  const matchesSession = (session: HistorySession) => {
    if (filter.sessionId && session.id !== filter.sessionId) return false
    if (filter.engagementId && session.engagementId !== filter.engagementId) return false
    if (filter.agent && (session.agent ?? "").toLowerCase() !== filter.agent.toLowerCase()) return false
    return true
  }
  if (!matchesSession(history.session)) {
    return { ...history, timeline: [], children: [] }
  }
  let timeline = history.timeline
  if (filter.agent) {
    const agent = filter.agent.toLowerCase()
    timeline = timeline.filter(
      (event) => (event.agent ?? history.session.agent ?? "").toLowerCase() === agent,
    )
  }
  if (filter.event) {
    const wanted = filter.event.toLowerCase()
    timeline = timeline.filter((event) => event.kind === wanted || event.tool?.toLowerCase() === wanted)
  }
  if (filter.query) {
    const query = filter.query.toLowerCase()
    timeline = timeline.filter((event) => eventText(event).includes(query))
  }
  if (filter.task) {
    const task = filter.task.toLowerCase()
    timeline = timeline.filter((event) => {
      const input = event.input === undefined ? "" : JSON.stringify(event.input)
      return (
        eventText(event).includes(task) ||
        input.toLowerCase().includes(task) ||
        (event.title ?? "").toLowerCase().includes(task)
      )
    })
  }
  return {
    ...history,
    timeline,
    children: history.children.filter((child) => !filter.agent || matchesSession(child)),
  }
}

/** Filter a collection of sessions by engagement/session/agent/text criteria. */
export function filterSessions(
  sessions: ReadonlyArray<HistorySession>,
  filter: Pick<HistoryFilter, "engagementId" | "sessionId" | "agent" | "query">,
): HistorySession[] {
  const query = filter.query?.toLowerCase()
  return sessions.filter((session) => {
    if (filter.sessionId && session.id !== filter.sessionId) return false
    if (filter.engagementId && session.engagementId !== filter.engagementId) return false
    if (filter.agent && (session.agent ?? "").toLowerCase() !== filter.agent.toLowerCase()) return false
    if (query) {
      const haystack = [
        session.id,
        session.title,
        session.agent ?? "",
        session.engagementId ?? "",
        session.engagementTarget ?? "",
        session.promptVersion ?? "",
        session.promptFingerprint ?? "",
        ...session.skillActivations.map((item) => `${item.id ?? ""} ${item.name ?? ""} ${item.reason ?? ""}`),
      ]
        .join(" ")
        .toLowerCase()
      if (!haystack.includes(query)) return false
    }
    return true
  })
}

/** Read tasks, executions, evidence, findings, audit log, phases and repairs. */
export function collectEngagementExtras(
  engagementId: string,
  store: EngagementStore = new EngagementStore(),
): EngagementHistoryExtras {
  const extras: EngagementHistoryExtras = {}
  try {
    const engagement = store.getEngagement(engagementId)
    if (engagement) {
      extras.engagement = {
        id: engagement.id,
        target: engagement.target,
        workflow: engagement.workflow,
        status: engagement.status,
        createdAt: engagement.createdAt,
        updatedAt: engagement.updatedAt,
      }
      extras.phases = store.getPhases(engagementId).map((phase) => ({
        name: phase.name,
        status: phase.status,
        ...(phase.error ? { error: phase.error } : {}),
      }))
    }
  } catch {
    // The engagement store may be unavailable; the rest still works.
  }
  try {
    extras.tasks = (store.listTasks(engagementId) as unknown as Array<Record<string, unknown>>).map(
      (task) => redactValue(task) as Record<string, unknown>,
    )
  } catch {
    extras.tasks = []
  }
  try {
    extras.taskExecutions = (
      store.getTaskExecutions(engagementId) as unknown as Array<Record<string, unknown>>
    ).map((execution) => redactValue(execution) as Record<string, unknown>)
  } catch {
    extras.taskExecutions = []
  }
  try {
    extras.findings = (store.getFindings(engagementId) as unknown as Array<Record<string, unknown>>).map(
      (finding) => redactValue(finding) as Record<string, unknown>,
    )
  } catch {
    extras.findings = []
  }
  try {
    extras.evidence = (
      store.getEvidenceByEngagement(engagementId) as unknown as Array<Record<string, unknown>>
    ).map((item) => redactValue(item) as Record<string, unknown>)
  } catch {
    extras.evidence = []
  }
  try {
    extras.auditLog = store.getAuditLog(engagementId).map((entry) => redactValue(entry) as Record<string, unknown>)
  } catch {
    extras.auditLog = []
  }
  extras.repairs = listRepairActivity({ limit: 200 })
    .filter((record) => !record.engagementId || record.engagementId === engagementId)
    .map((record) => redactValue(record) as Record<string, unknown>)
  return extras
}

/** Read persisted free-flow tasks and collaboration data from the Python stores. */
export function collectSupervisionHistory(input: {
  engagementId: string
  sessionId?: string
  env?: Record<string, string>
  timeoutMs?: number
}): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    try {
      if (!input.engagementId) {
        resolve({ available: false, reason: "engagement id required" })
        return
      }
      const workers = join(PROJECT_ROOT, "argus-workers")
      const script = join(workers, "tools", "investigation_supervision.py")
      if (!existsSync(script)) {
        resolve({ available: false, reason: "supervision bridge not found" })
        return
      }
      const env = input.env ?? buildIntelligenceEnv(process.env, workers)
      const python = resolveIntelligencePython(env, workers)
      const child = execFile(
        python,
        [script, "execution-history", "--json"],
        {
          cwd: workers,
          env,
          encoding: "utf-8",
          timeout: input.timeoutMs ?? 15_000,
          maxBuffer: 4 * 1024 * 1024,
        },
        (error, stdout, stderr) => {
          const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
          let parsed: Record<string, unknown> | undefined
          try {
            const value = JSON.parse(out.trim())
            if (value && typeof value === "object" && !Array.isArray(value)) {
              parsed = value as Record<string, unknown>
            }
          } catch {
            // fall through to structured failure
          }
          if (error || parsed?.error) {
            resolve({
              available: false,
              error: redactSecrets(
                parsed?.error || error?.message || stderr || "supervision history bridge failed",
                400,
              ),
            })
            return
          }
          if (parsed) {
            resolve(redactValue(parsed) as Record<string, unknown>)
            return
          }
          resolve({
            available: false,
            error: redactSecrets(stderr || "supervision history bridge returned no JSON", 400),
          })
        },
      )
      child.stdin?.end(
        JSON.stringify({
          engagement_id: input.engagementId,
          session_id: input.sessionId ?? "",
        }),
      )
    } catch (error) {
      resolve({
        available: false,
        error: redactSecrets(error instanceof Error ? error.message : String(error), 400),
      })
    }
  })
}

function timeLabel(value: number | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "unknown-time"
  try {
    return new Date(value).toISOString()
  } catch {
    return String(value)
  }
}

function indent(value: unknown, max = 1200): string {
  const body = typeof value === "string" ? value : JSON.stringify(value, null, 2)
  const clean = redactSecrets(body, max)
  return clean
    .split("\n")
    .map((line) => `    ${line}`)
    .join("\n")
}

/** Human-readable session timeline for the TUI /history view. */
export function formatSessionHistory(history: SessionHistory): string {
  const { session } = history
  const lines: string[] = []
  lines.push(`Session ${session.id} — ${session.title || "(no title)"}`)
  lines.push(`  Agent: ${session.agent ?? "unknown"}${session.parentID ? `  Parent: ${session.parentID}` : "  Root session"}`)
  lines.push(`  Updated: ${timeLabel(session.updated)}${session.created ? `  Created: ${timeLabel(session.created)}` : ""}`)
  if (session.engagementId) {
    lines.push(
      `  Engagement: ${session.engagementId}${session.engagementTarget ? ` (${session.engagementTarget})` : ""}${session.engagementSource ? ` [${session.engagementSource}]` : ""}`,
    )
  } else {
    lines.push("  Engagement: none (ordinary session)")
  }
  if (session.promptVersion || session.promptFingerprint) {
    lines.push(
      `  Prompt: version=${session.promptVersion ?? "unrecorded"} fingerprint=${session.promptFingerprint ?? "unrecorded"}`,
    )
  }
  if (session.capabilitySnapshot) {
    lines.push(`  Capability snapshot: ${indent(session.capabilitySnapshot, 600)}`)
  }
  if (session.skillActivations.length > 0) {
    lines.push(`  Skill activations (${session.skillActivations.length}):`)
    for (const skill of session.skillActivations) {
      lines.push(
        `    - ${skill.name || skill.id || "skill"}${skill.id && skill.id !== skill.name ? ` (${skill.id})` : ""} (${skill.role || "unknown role"}, source=${skill.source || "?"}): ${skill.reason ?? ""}`.trim(),
      )
    }
  } else {
    lines.push("  Skill activations: none recorded")
  }

  if (history.engagement) {
    const extras = history.engagement
    if (extras.engagement) {
      lines.push("", `Engagement state: ${extras.engagement.status} target=${extras.engagement.target} workflow=${extras.engagement.workflow}`)
    }
    if (extras.phases?.length) {
      lines.push(`Phases (${extras.phases.length}):`)
      for (const phase of extras.phases) lines.push(`  - ${phase.name}: ${phase.status}${phase.error ? ` (${phase.error})` : ""}`)
    }
    if (extras.tasks?.length) {
      lines.push(`Tasks (${extras.tasks.length}):`)
      for (const task of extras.tasks) {
        lines.push(`  - ${text(task.taskId ?? task.id)} [${text(task.status)}] ${text(task.title ?? task.description ?? task.goal ?? "")}`.trimEnd())
      }
    }
    if (extras.taskExecutions?.length) {
      lines.push(`Task executions (${extras.taskExecutions.length}):`)
      for (const execution of extras.taskExecutions) {
        lines.push(
          `  - ${text(execution.executionId ?? execution.id)} task=${text(execution.taskId)} attempt=${text(execution.attemptNumber ?? execution.attempt)} status=${text(execution.status)}${execution.failureClass ? ` failure=${text(execution.failureClass)}` : ""}`,
        )
      }
    }
    if (extras.findings?.length) {
      lines.push(`Findings (${extras.findings.length}):`)
      for (const finding of extras.findings) {
        lines.push(
          `  - ${text(finding.id)} [${text(finding.severity)}] ${text(finding.title ?? finding.type ?? "")} status=${text(finding.status)}`,
        )
      }
    }
    if (extras.evidence?.length) {
      lines.push(`Evidence (${extras.evidence.length} finding group(s)):`)
      for (const item of extras.evidence) {
        lines.push(`  - ${text(item.findingId)}: ${text(item.findingTitle)} (${Array.isArray(item.packages) ? item.packages.length : 0} package(s))`)
      }
    }
    if (extras.supervision) {
      const sup = extras.supervision
      if (sup.available !== false) {
        const supErrors = [sup.error, sup.freeflow_tasks_error, sup.supervision_history_error]
          .filter((value) => typeof value === "string" && value.trim())
        if (supErrors.length) {
          lines.push(`Supervision history errors: ${supErrors.join("; ")}`)
        }
        const tasks = Array.isArray(sup.freeflow_tasks) ? sup.freeflow_tasks : []
        if (tasks.length) {
          lines.push(`Free-flow tasks (${tasks.length}):`)
          for (const task of tasks as Array<Record<string, unknown>>) {
            lines.push(`  - ${text(task.task_id)} [${text(task.status)}] ${text(task.content)}`)
          }
        }
        const replans = Array.isArray(sup.replan_decisions) ? sup.replan_decisions : []
        if (replans.length) {
          lines.push(`Planner replan decisions (${replans.length}):`)
          for (const decision of replans as Array<Record<string, unknown>>) {
            const selected = asRecord(decision.selected_strategy)
            const specIds = Array.isArray(selected.spec_experience_ids) ? selected.spec_experience_ids : []
            lines.push(
              `  - ${text(decision.decision_id)} ${text(decision.reason)} strategy=${text(selected.strategy_id ?? selected.id ?? "")}${specIds.length ? ` spec=${specIds.join(",")}` : ""}`,
            )
          }
        }
        const planDecisions = Array.isArray(sup.plan_decisions) ? sup.plan_decisions : []
        if (planDecisions.length) {
          lines.push(`Discovery planner decisions (${planDecisions.length}):`)
          for (const decision of planDecisions as Array<Record<string, unknown>>) {
            lines.push(
              `  - ${text(decision.decision_id)} ${text(decision.decision)} discovery=${text(decision.discovery_id)} ${text(decision.reason)}`,
            )
          }
        }
        const skillInvocations = Array.isArray(sup.skill_invocations) ? sup.skill_invocations : []
        if (skillInvocations.length) {
          lines.push(`Skill invocation receipts (${skillInvocations.length}):`)
          for (const receipt of skillInvocations as Array<Record<string, unknown>>) {
            lines.push(
              `  - ${text(receipt.skill_id)} role=${text(receipt.role)} loaded=${String(receipt.loaded ?? "")} reason=${text(receipt.reason)}`,
            )
          }
        }
        const activities = Array.isArray(sup.activity) ? sup.activity : []
        if (activities.length) {
          lines.push(`Investigation activity (${activities.length}):`)
          for (const item of activities.slice(0, 40) as Array<Record<string, unknown>>) {
            lines.push(`  - ${text(item.kind)} task=${text(item.task_id)} tool=${text(item.tool)} endpoint=${text(item.endpoint)} outcome=${text(item.outcome_class)}`)
          }
        }
        const collab = asRecord(sup.collaboration)
        if (collab.available !== false && sup.collaboration) {
          const agents = Array.isArray(collab.agents) ? collab.agents : []
          const discoveries = Array.isArray(collab.discoveries) ? collab.discoveries : []
          const messages = Array.isArray(collab.messages) ? collab.messages : []
          const events = Array.isArray(collab.events) ? collab.events : []
          if (agents.length) {
            lines.push(`Collaboration agents (${agents.length}):`)
            for (const agent of agents as Array<Record<string, unknown>>) {
              lines.push(`  - ${text(agent.id)} role=${text(agent.role)} status=${text(agent.status)} depth=${text(agent.depth)}`)
            }
          }
          if (discoveries.length) {
            lines.push(`Shared discoveries (${discoveries.length}):`)
            for (const discovery of discoveries as Array<Record<string, unknown>>) {
              lines.push(`  - ${text(discovery.id)} [${text(discovery.discovery_type)}] ${text(discovery.summary)} status=${text(discovery.status)}`)
            }
          }
          if (messages.length) {
            lines.push(`Collaboration messages (${messages.length}):`)
            for (const message of messages as Array<Record<string, unknown>>) {
              lines.push(`  - ${text(message.id)} ${text(message.sender_id)} → ${text(message.recipient_id)}: ${text(message.message_type)}`)
            }
          }
          if (events.length) {
            lines.push(`Collaboration events (${events.length}):`)
            for (const event of events.slice(-30) as Array<Record<string, unknown>>) {
              lines.push(`  - ${text(event.created_at)} ${text(event.event_type)} agent=${text(event.agent_id)}`)
            }
          }
        } else if (collab.error || sup.collaboration) {
          lines.push(`Collaboration data unavailable: ${text(collab.error ?? collab.reason)}`)
        }
      } else {
        lines.push(`Free-flow/collaboration history unavailable: ${text(sup.error ?? sup.reason)}`)
      }
    }
    if (extras.repairs?.length) {
      lines.push(`Repair activity (${extras.repairs.length}):`)
      for (const repair of extras.repairs) {
        const verification = asRecord(repair.verification)
        lines.push(
          `  - ${text(repair.id)} status=${text(repair.status)} decision=${text(repair.coordinatorDecision)} verdict=${text(verification.verdict ?? "")} branch=${text(repair.repairBranch ?? "")} autoMerged=false`,
        )
      }
    }
    if (extras.auditLog?.length) {
      lines.push(`Audit log (${extras.auditLog.length}):`)
      for (const entry of extras.auditLog) {
        lines.push(`  - ${text(entry.eventType)}: ${redactSecrets(text(entry.message), 240)}`)
      }
    }
  }

  if (history.children.length) {
    lines.push("", `Child sessions (${history.children.length}):`)
    for (const child of history.children) {
      lines.push(`  - ${child.id} agent=${child.agent ?? "unknown"} title=${child.title || "(no title)"}`)
    }
  }

  lines.push("", `Timeline (${history.timeline.length} event(s)):`)
  for (const event of history.timeline) {
    const who = event.agent ? `${event.role}/${event.agent}` : event.role
    const stamp = timeLabel(event.timestamp)
    if (event.kind === "text") {
      lines.push(`${stamp} [message] ${who}: ${event.text}`)
      continue
    }
    if (event.kind === "error") {
      lines.push(`${stamp} [error] ${who}: ${event.error}`)
      continue
    }
    if (event.kind === "tool") {
      const duration = event.durationMs !== undefined ? ` duration=${event.durationMs}ms` : ""
      const retry = event.retry ? " retry=true" : ""
      lines.push(`${stamp} [tool] ${who} ${event.tool} status=${event.status ?? "unknown"}${duration}${retry}`)
      if (event.title) lines.push(`  title: ${event.title}`)
      if (event.input !== undefined) lines.push(`  input: ${indent(event.input, 800)}`)
      if (event.output !== undefined) lines.push(`  output: ${indent(event.output, 1200)}`)
      if (event.error !== undefined) lines.push(`  error: ${indent(event.error, 800)}`)
    }
  }
  if (history.timeline.length === 0) lines.push("  (no events match)")
  return redactSecrets(lines.join("\n"), 50_000)
}

/** Compact session listing for `/history <engagement-id>` and search results. */
export function formatSessionList(sessions: ReadonlyArray<HistorySession>): string {
  if (sessions.length === 0) return "No sessions found."
  const lines = [`Sessions (${sessions.length}):`]
  for (const session of sessions) {
    const bits = [
      session.id,
      session.agent ?? "unknown",
      session.engagementId ? `engagement=${session.engagementId}` : "ordinary",
      `updated=${timeLabel(session.updated)}`,
      session.promptVersion ? `prompt=${session.promptVersion}` : "",
      session.skillActivations.length ? `skills=${session.skillActivations.length}` : "",
      session.parentID ? `parent=${session.parentID}` : "root",
      `"${session.title || "(no title)"}"`,
    ].filter(Boolean)
    lines.push(`  - ${bits.join(" | ")}`)
  }
  return lines.join("\n")
}

/** Redacted JSON export of one session's execution history (survives restart). */
export function exportSessionHistory(history: SessionHistory): string {
  return JSON.stringify(redactValue({ exportedAt: new Date().toISOString(), ...history }), null, 2)
}

export function defaultHistoryExportPath(sessionOrEngagement: string): string {
  const safe = sessionOrEngagement.replace(/[^A-Za-z0-9._-]/g, "_")
  return join(StoragePaths.basePath, "history", `${safe}.json`)
}

/**
 * Resolve a history export path and confine it to the dedicated history export
 * directory. Agent-facing callers must not be able to overwrite arbitrary files
 * outside the data directory through `argus-history action=export`.
 */
export function resolveHistoryExportPath(
  sessionOrEngagement: string,
  out?: string,
): { ok: true; path: string } | { ok: false; error: string } {
  const root = join(StoragePaths.basePath, "history")
  const requested = out?.trim() ? out.trim() : defaultHistoryExportPath(sessionOrEngagement)
  const resolvedRoot = resolveReal(root)
  const resolved = resolveReal(requested)
  if (!isInsideRoot(resolved, resolvedRoot)) {
    return {
      ok: false,
      error: `history export path must stay inside ${resolvedRoot}: ${resolved}`,
    }
  }
  return { ok: true, path: resolved }
}

export interface HistoryProvider {
  listSessions(): Promise<Array<Record<string, any>>>
  messages(sessionID: string): Promise<Array<Record<string, any>>>
}

/** Build one full session history from a provider (TUI server or tests). */
export async function loadSessionHistory(
  sessionID: string,
  provider: HistoryProvider,
  store?: EngagementStore,
): Promise<SessionHistory | undefined> {
  const all = await provider.listSessions()
  const raw = all.find((item) => item.id === sessionID)
  if (!raw) return undefined
  const session = summarizeSession(raw)
  const messages = await provider.messages(sessionID)
  const timeline = extractTimeline(messages as Array<Record<string, any>>)
  const children = all
    .filter((item) => item.parentID === sessionID)
    .map((item) => summarizeSession(item))
  let engagement: EngagementHistoryExtras | undefined
  if (session.engagementId) {
    engagement = collectEngagementExtras(session.engagementId, store)
    engagement.supervision = await collectSupervisionHistory({
      engagementId: session.engagementId,
      sessionId: session.id,
    })
  }
  return { session, timeline, children, engagement }
}
