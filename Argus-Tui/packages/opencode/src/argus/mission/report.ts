/**
 * Mission reporting.
 *
 * Reports are derived exclusively from persisted mission state and real
 * timestamps. Elapsed time is wall-clock from `startedAt` to `endedAt` (or the
 * reporting instant), including recovery downtime; paused time is subtracted
 * only from the measured `activeMs`. Nothing is estimated.
 */
import { objectiveCounts } from "./objectives"
import type { MissionIntelligenceState, MissionRecord, MissionReport } from "./types"

function pausedDuration(record: MissionRecord, until: number): number {
  return record.pauseIntervals.reduce((total, interval) => {
    const end = interval.resumedAt ?? until
    if (end <= interval.pausedAt) return total
    return total + (Math.min(end, until) - interval.pausedAt)
  }, 0)
}

export function elapsedMs(record: MissionRecord, now: number, endedAt?: number): number {
  const end = endedAt ?? record.endedAt ?? now
  return Math.max(0, end - record.startedAt)
}

export function activeMs(record: MissionRecord, now: number, endedAt?: number): number {
  const end = endedAt ?? record.endedAt ?? now
  const paused = pausedDuration(record, end)
  return Math.max(0, elapsedMs(record, now, endedAt) - paused)
}

function intelligenceRows(state: MissionIntelligenceState): Array<{ system: string; status: string; detail?: string }> {
  const entries = Object.entries(state.sources ?? {})
  if (entries.length === 0) {
    return [{ system: "intelligence", status: "unavailable", detail: "no intelligence retrieval recorded" }]
  }
  return entries.map(([system, value]) => ({ system, status: value.status, detail: value.detail }))
}

function stringList(value: unknown, limit = 8): string[] {
  if (!Array.isArray(value)) return []
  return value
    .map((item) => {
      if (typeof item === "string") return item.trim()
      if (typeof item === "number" || typeof item === "boolean") return String(item)
      if (item && typeof item === "object") {
        const row = item as Record<string, unknown>
        const picked = row.description ?? row.summary ?? row.title ?? row.intelligence_id
        return typeof picked === "string" ? picked.trim() : typeof picked === "number" ? String(picked) : ""
      }
      return ""
    })
    .filter(Boolean)
    .slice(0, limit)
}

export function buildMissionReport(
  record: MissionRecord,
  options: { now: number; maxCycles: number; toolBudget: number },
): MissionReport {
  const endedAt = record.endedAt ?? options.now
  const counts = objectiveCounts(record)
  const graph = (record.intelligence.investigationGraph ?? {}) as Record<string, unknown>
  const assetGraph = (record.intelligence.assetGraph ?? {}) as Record<string, unknown>
  const hypotheses = [
    ...stringList(graph.hypotheses),
    ...stringList(graph.graphHypotheses),
  ].slice(0, 10)
  const graphDiscoveries = [
    ...stringList(assetGraph.assets),
    ...stringList(assetGraph.entities),
    ...stringList(assetGraph.relationships),
    ...stringList(graph.objectives),
  ].slice(0, 12)
  const tools = Array.from(new Set(record.toolActivity.map((activity) => activity.tool))).slice(0, 30)
  const limitations: string[] = []
  if (record.status === "TIMED_OUT") limitations.push("mission duration or configured resource budget was exhausted before completion")
  if (record.status === "BLOCKED") limitations.push("mission stopped at an explicit blocker; remaining objectives are unresolved")
  if (record.status === "STOPPED") limitations.push("mission was stopped by the operator before completion")
  if (record.status === "FAILED") limitations.push(`mission failed: ${record.statusReason ?? "runtime failure"}`)
  for (const [system, value] of Object.entries(record.intelligence.sources ?? {})) {
    if (value.status !== "connected") limitations.push(`${system} was ${value.status}${value.detail ? `: ${value.detail}` : ""}`)
  }
  const rationale =
    record.completionRationale ??
    (record.status === "COMPLETED"
      ? "all required objectives were independently verified with persisted evidence"
      : `mission is ${record.status}; ${counts.incomplete.length} objective(s) remain unresolved`)

  return {
    missionId: record.id,
    objective: record.objective,
    status: record.status,
    startedAt: record.startedAt,
    endedAt,
    elapsedMs: elapsedMs(record, options.now, endedAt),
    activeMs: activeMs(record, options.now, endedAt),
    pausedMs: pausedDuration(record, endedAt),
    cycles: record.cycles,
    completedCycles: record.completedCycles,
    objectiveSummary: {
      total: counts.total,
      required: counts.required,
      completed: counts.completed,
      incomplete: counts.incomplete.map((item) => ({
        id: item.id,
        status: item.status,
        description: item.description,
        blocker: item.blocker,
      })),
    },
    verifiedFindings: record.verifiedFindings,
    unverifiedObservations: record.unverifiedObservations.map((item) => ({ id: item.id, summary: item.summary })),
    hypotheses,
    evidenceRefs: [...record.evidenceRefs],
    intelligence: intelligenceRows(record.intelligence),
    graphDiscoveries,
    specLearning: record.intelligence.specLearning ?? { available: false, reason: "no SPEC learning recorded" },
    incrementalIntelligence: record.intelligence.incrementalIntelligence ?? { available: false },
    ...(record.intelligence.incrementalContribution
      ? { incrementalContribution: record.intelligence.incrementalContribution }
      : {}),
    delegation: {
      assignments: record.metrics.agentAssignments,
      note:
        record.metrics.agentAssignments > 0
          ? "delegation executed through the existing Authority Coordinator collaboration infrastructure"
          : "no agent assignments were recorded",
    },
    toolsExercised: tools,
    failedStrategies: record.failedStrategies,
    blockers: record.blockers,
    limitations,
    rationale,
    generatedAt: options.now,
  }
}

function iso(timestamp: number): string {
  return new Date(timestamp).toISOString()
}

function duration(ms: number): string {
  const totalSeconds = Math.floor(ms / 1000)
  const hours = Math.floor(totalSeconds / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  const seconds = totalSeconds % 60
  return `${hours}h ${String(minutes).padStart(2, "0")}m ${String(seconds).padStart(2, "0")}s (${ms} ms)`
}

/** Markdown report containing every required section. */
export function formatMissionReport(report: MissionReport): string {
  const lines: string[] = [
    `# Mission Report — ${report.missionId}`,
    "",
    `**Original objective:** ${report.objective}`,
    `**Final status:** ${report.status}`,
    `**Started at:** ${iso(report.startedAt)}`,
    `**Ended at:** ${iso(report.endedAt)}`,
    `**Actual elapsed time:** ${duration(report.elapsedMs)}`,
    `**Active execution time (non-paused elapsed; includes unmeasured downtime):** ${duration(report.activeMs)}`,
    `**Explicitly paused time:** ${duration(report.pausedMs)}`,
    `**Execution cycles:** ${report.cycles} (${report.completedCycles} completed)`,
    "",
    "## Objective completion",
    `- objectives: ${report.objectiveSummary.completed}/${report.objectiveSummary.total} completed (${report.objectiveSummary.required} required)`,
  ]
  if (report.objectiveSummary.incomplete.length === 0) {
    lines.push("- no unresolved objectives")
  } else {
    for (const item of report.objectiveSummary.incomplete) {
      lines.push(`- [${item.status}] ${item.id}: ${item.description}${item.blocker ? ` — blocker: ${item.blocker}` : ""}`)
    }
  }
  lines.push("", "## Verified findings")
  if (report.verifiedFindings.length === 0) lines.push("- none verified")
  for (const item of report.verifiedFindings) {
    lines.push(`- ${item.id}${item.title ? `: ${item.title}` : ""}${item.ref ? ` (ref: ${item.ref})` : ""}`)
  }
  lines.push("", "## Evidence references")
  if (report.evidenceRefs.length === 0) lines.push("- none")
  for (const ref of report.evidenceRefs) lines.push(`- ${ref}`)
  lines.push("", "## Unverified observations")
  if (report.unverifiedObservations.length === 0) lines.push("- none")
  for (const item of report.unverifiedObservations) lines.push(`- ${item.id}: ${item.summary}`)
  lines.push("", "## Hypotheses")
  if (report.hypotheses.length === 0) lines.push("- none")
  for (const item of report.hypotheses) lines.push(`- ${item}`)
  lines.push("", "## Intelligence systems used")
  for (const row of report.intelligence) {
    lines.push(`- ${row.system}: ${row.status}${row.detail ? ` (${row.detail})` : ""}`)
  }
  lines.push("", "## Graph discoveries")
  if (report.graphDiscoveries.length === 0) lines.push("- none recorded")
  for (const item of report.graphDiscoveries) lines.push(`- ${item}`)
  lines.push(
    "",
    "## SPEC learning updates",
    `- ${JSON.stringify(report.specLearning)}`,
    "",
    "## Incremental Intelligence",
    `- recall/use: ${JSON.stringify(report.incrementalIntelligence)}`,
    ...(report.incrementalContribution
      ? [`- governed contribution: ${JSON.stringify(report.incrementalContribution)}`]
      : ["- governed contribution: not attempted (no newly verified knowledge)"]),
    "",
    "## Delegated agent activity",
    `- assignments: ${report.delegation.assignments} — ${report.delegation.note}`,
    "",
    "## Tools and capabilities exercised",
    report.toolsExercised.length ? `- ${report.toolsExercised.join(", ")}` : "- none recorded",
    "",
    "## Failed or abandoned strategies",
  )
  if (report.failedStrategies.length === 0) lines.push("- none")
  for (const item of report.failedStrategies) {
    lines.push(`- cycle ${item.cycle}: ${item.strategy} — ${item.reason}`)
  }
  lines.push("", "## Blockers")
  if (report.blockers.length === 0) lines.push("- none")
  for (const item of report.blockers) lines.push(`- ${item}`)
  lines.push("", "## Authorization and resource limitations")
  if (report.limitations.length === 0) lines.push("- none")
  for (const item of report.limitations) lines.push(`- ${item}`)
  lines.push("", "## Final completion rationale", report.rationale, "")
  return lines.join("\n")
}

export function formatMissionStatus(record: MissionRecord, info: {
  now: number
  leaseLive: boolean
  config: { maxCycles: number; toolBudget: number; tokenBudget: number }
}): string {
  const counts = objectiveCounts(record)
  const end = record.endedAt ?? info.now
  const running = record.status === "RUNNING" && info.leaseLive
  const stale = record.status === "RUNNING" && !info.leaseLive
  const lines = [
    `Mission ${record.id}`,
    `  status: ${record.status}${stale ? " (stale: execution lease is not live)" : ""}`,
    `  objective: ${record.objective}`,
    `  session: ${record.sessionId}  engagement: ${record.engagementId}  target: ${record.target}`,
    `  cycle: ${record.cycles} (completed ${record.completedCycles})`,
    `  objectives: ${counts.completed}/${counts.total} completed (${counts.requiredCompleted}/${counts.required} required)`,
    `  elapsed: ${duration(elapsedMs(record, info.now, end))}  active: ${duration(activeMs(record, info.now, end))}`,
    `  started: ${iso(record.startedAt)}`,
    ...(record.lastResumedAt ? [`  last resumed: ${iso(record.lastResumedAt)}`] : []),
    ...(record.endedAt ? [`  ended: ${iso(record.endedAt)}`] : []),
    `  last progress: ${iso(record.lastProgressAt)}  last activity: ${iso(record.updatedAt)}`,
    `  budgets: cycles ${record.cycles}/${info.config.maxCycles}, tools ${record.metrics.toolCalls}/${info.config.toolBudget}, tokens ${record.metrics.modelTokensEstimate}/${info.config.tokenBudget}`,
    `  runtime: ${running ? "running (lease live)" : stale ? "not running (lease dead)" : record.status.toLowerCase()}`,
    `  stagnation: ${record.stagnationCount}`,
    `  steering instructions: ${record.steering.length}`,
  ]
  if (counts.incomplete.length) {
    lines.push("  outstanding objectives:")
    for (const item of counts.incomplete.slice(0, 8)) {
      lines.push(`    - [${item.status}] ${item.id}${item.required ? " (required)" : ""}: ${item.description}`)
    }
  }
  if (record.blockers.length) {
    lines.push("  blockers:")
    for (const blocker of record.blockers.slice(0, 5)) lines.push(`    - ${blocker}`)
  }
  const last = record.events.at(-1)
  if (last) lines.push(`  last event: [${last.kind}] ${last.detail}`)
  return lines.join("\n")
}
