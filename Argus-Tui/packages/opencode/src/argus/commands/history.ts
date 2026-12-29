/**
 * /history — navigable engagement execution history (Milestone 8).
 *
 * Reads existing stores only:
 *   /history [--engagement <id>] [--agent <role>] [--session <id>] [--search <text>]
 *   /history <engagement-id | session-id>
 *   /history search <text> [--engagement <id>] [--agent <role>] [--tool <name>]
 *   /history export <session-id> [--out <path>]
 *
 * The TUI injects a HistoryProvider backed by the worker's session API. The
 * view shows prompt version/fingerprint, capability snapshot, skill
 * activations, agent hierarchy, tasks/executions, tool inputs/outputs/errors,
 * durations/retries, findings/evidence, collaboration and repair verdicts.
 */
import { mkdirSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import { EngagementStore } from "../engagement/store"
import {
  collectEngagementExtras,
  collectSupervisionHistory,
  defaultHistoryExportPath,
  exportSessionHistory,
  extractTimeline,
  filterHistory,
  formatSessionHistory,
  formatSessionList,
  loadSessionHistory,
  summarizeSession,
  type HistoryFilter,
  type HistoryProvider,
} from "../observability/history"

export const HISTORY_USAGE = [
  "Usage:",
  "  /history [--engagement <id>] [--agent <role>] [--session <id>] [--search <text>]",
  "  /history <engagement-id | session-id>",
  "  /history search <text> [--engagement <id>] [--agent <role>] [--tool <name>]",
  "  /history export <session-id> [--out <path>]",
].join("\n")

function parseFlags(tokens: string[]): { flags: Record<string, string>; rest: string[] } {
  const flags: Record<string, string> = {}
  const rest: string[] = []
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!
    if (token.startsWith("--")) {
      const key = token.slice(2)
      const next = tokens[i + 1]
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next
        i++
      } else {
        flags[key] = "true"
      }
      continue
    }
    rest.push(token)
  }
  return { flags, rest }
}

function filterFromFlags(flags: Record<string, string>, extra: Partial<HistoryFilter> = {}): HistoryFilter {
  return {
    ...(flags.engagement ? { engagementId: flags.engagement } : {}),
    ...(flags.session ? { sessionId: flags.session } : {}),
    ...(flags.agent ? { agent: flags.agent } : {}),
    ...(flags.tool ? { event: flags.tool } : {}),
    ...(flags.task ? { task: flags.task } : {}),
    ...(flags.search || flags.query ? { query: flags.search ?? flags.query } : {}),
    ...extra,
  }
}

export async function historyCommand(
  args: string,
  provider?: HistoryProvider,
  store?: EngagementStore,
): Promise<string> {
  if (!provider) {
    return "Execution history needs the TUI server session. Restart the TUI and run /history again."
  }
  const tokens = args.trim().split(/\s+/).filter(Boolean)
  if (tokens[0] === "help" || tokens[0] === "--help") return HISTORY_USAGE
  const { flags, rest } = parseFlags(tokens)

  if (tokens[0] === "export") {
    const target = rest[1] ?? flags.session ?? ""
    if (!target) return HISTORY_USAGE
    const history = await loadSessionHistory(target, provider, store ?? new EngagementStore())
    if (!history) return `Session ${target} not found.`
    const out = flags.out || defaultHistoryExportPath(target)
    try {
      mkdirSync(dirname(out), { recursive: true })
      writeFileSync(out, exportSessionHistory(history), "utf-8")
    } catch (error) {
      return `Could not export session ${target}: ${error instanceof Error ? error.message : String(error)}`
    }
    return `Exported session ${target} (${history.timeline.length} event(s), redacted) to ${out}`
  }

  if (tokens[0] === "search") {
    const query = rest.slice(1).join(" ") || flags.search || ""
    if (!query) return HISTORY_USAGE
    const rawSessions = await provider.listSessions()
    const summaries = rawSessions.map(summarizeSession)
    const filter = filterFromFlags(flags, { query })
    const matchedSessions: string[] = []
    const matchedEvents: string[] = []
    const candidates = summaries.filter((session) => {
      if (filter.engagementId && session.engagementId !== filter.engagementId) return false
      if (filter.sessionId && session.id !== filter.sessionId) return false
      if (filter.agent && (session.agent ?? "").toLowerCase() !== filter.agent.toLowerCase()) return false
      return true
    })
    const lower = query.toLowerCase()
    for (const session of candidates.slice(0, 25)) {
      const titleHit = `${session.id} ${session.title} ${session.agent ?? ""} ${session.engagementId ?? ""}`
        .toLowerCase()
        .includes(lower)
      if (titleHit) matchedSessions.push(`${session.id} | ${session.agent ?? "unknown"} | ${session.title || "(no title)"}`)
      const messages = await provider.messages(session.id)
      const timeline = filterHistory(
        { session, timeline: extractTimeline(messages as Array<Record<string, any>>), children: [] },
        filter,
      ).timeline
      for (const event of timeline.slice(0, 10)) {
        const detail =
          event.kind === "tool"
            ? `${event.tool} ${event.status ?? ""} ${event.error ?? event.title ?? ""}`
            : event.text ?? event.error ?? ""
        matchedEvents.push(
          `${session.id} ${event.messageID} [${event.kind}] ${event.agent ?? event.role}: ${String(detail).slice(0, 200)}`,
        )
      }
    }
    if (matchedSessions.length === 0 && matchedEvents.length === 0) return `No history matches "${query}".`
    const lines = [`History search "${query}":`]
    if (matchedSessions.length) {
      lines.push("", `Matching sessions (${matchedSessions.length}):`, ...matchedSessions.map((line) => `  - ${line}`))
    }
    if (matchedEvents.length) {
      lines.push("", `Matching events (${matchedEvents.length}):`, ...matchedEvents.map((line) => `  - ${line}`))
    }
    return lines.join("\n")
  }

  // A positional argument is either an engagement id (ENG-...) or a session id.
  const positional = rest[0]
  if (positional && !flags.engagement && !flags.session) {
    if (/^ENG-/i.test(positional)) {
      flags.engagement = positional.toUpperCase()
    } else {
      flags.session = positional
    }
  }

  if (flags.session) {
    const history = await loadSessionHistory(flags.session, provider, store ?? new EngagementStore())
    if (!history) return `Session ${flags.session} not found.`
    const filtered = filterHistory(history, filterFromFlags(flags))
    return formatSessionHistory(filtered)
  }

  const rawSessions = await provider.listSessions()
  const summaries = rawSessions.map(summarizeSession)
  const filter = filterFromFlags(flags)
  const filteredSessions = summaries.filter((session) => {
    if (filter.engagementId && session.engagementId !== filter.engagementId) return false
    if (filter.sessionId && session.id !== filter.sessionId) return false
    if (filter.agent && (session.agent ?? "").toLowerCase() !== filter.agent.toLowerCase()) return false
    if (filter.query) {
      const haystack = [
        session.id,
        session.title,
        session.agent ?? "",
        session.engagementId ?? "",
        session.engagementTarget ?? "",
        session.promptVersion ?? "",
        session.promptFingerprint ?? "",
      ]
        .join(" ")
        .toLowerCase()
      if (!haystack.includes(filter.query.toLowerCase())) return false
    }
    return true
  })
  const lines: string[] = []
  if (flags.engagement) {
    const extras = collectEngagementExtras(flags.engagement, store ?? new EngagementStore())
    extras.supervision = await collectSupervisionHistory({
      engagementId: flags.engagement,
      sessionId: flags.session ?? "",
    })
    if (extras.engagement) {
      lines.push(
        `Engagement ${extras.engagement.id} — ${extras.engagement.status}`,
        `  Target: ${extras.engagement.target}`,
        `  Workflow: ${extras.engagement.workflow}`,
        `  Phases: ${extras.phases?.map((phase) => `${phase.name}=${phase.status}`).join(", ") || "none"}`,
        `  Tasks: ${extras.tasks?.length ?? 0}  Executions: ${extras.taskExecutions?.length ?? 0}  Findings: ${extras.findings?.length ?? 0}  Evidence groups: ${extras.evidence?.length ?? 0}`,
        `  Repairs: ${extras.repairs?.length ?? 0}  Audit entries: ${extras.auditLog?.length ?? 0}`,
      )
      const sup = extras.supervision
      if (Array.isArray(sup.freeflow_tasks)) lines.push(`  Free-flow tasks: ${sup.freeflow_tasks.length}`)
      const collab = (sup.collaboration ?? {}) as Record<string, unknown>
      if (Array.isArray(collab.discoveries)) lines.push(`  Shared discoveries: ${collab.discoveries.length}`)
      if (Array.isArray(collab.agents)) lines.push(`  Collaboration agents: ${collab.agents.length}`)
      lines.push("", "Open one session with: /history <session-id>")
    } else {
      lines.push(`Engagement ${flags.engagement} not found in the engagement store.`)
    }
    lines.push("")
  }
  lines.push(formatSessionList(filteredSessions))
  if (!positional && !flags.engagement && filteredSessions.length > 0) {
    lines.push("", "Open one session with: /history <session-id>  |  Export: /history export <session-id>")
  }
  return lines.join("\n")
}
