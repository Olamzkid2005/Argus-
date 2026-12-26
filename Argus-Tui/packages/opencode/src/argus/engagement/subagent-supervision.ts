/**
 * Live subagent supervision bridge.
 *
 * The TUI monitors child sessions, turns their transcript into bounded progress
 * snapshots, and calls the Python supervision service for durable progress,
 * checkpoints, termination and replacement handover. Every call is best effort:
 * a supervision failure never cancels or changes a child's own result.
 */
import { execFile } from "node:child_process"
import { join } from "node:path"
import type { SessionV1 } from "@opencode-ai/core/v1/session"
import { PROJECT_ROOT } from "../shared/path"
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"

export interface SubagentLimits {
  heartbeatMs: number
  evaluationIntervalMs: number
  softRuntimeMs: number
  stagnationMs: number
  checkpointGraceMs: number
  hardRuntimeMs: number
}

export type SubagentLimitOverrides = Partial<SubagentLimits>

export const DEFAULT_SUBAGENT_LIMITS: SubagentLimits = {
  heartbeatMs: 30_000,
  evaluationIntervalMs: 60_000,
  softRuntimeMs: 600_000,
  stagnationMs: 300_000,
  checkpointGraceMs: 30_000,
  hardRuntimeMs: 900_000,
}

function envMs(env: NodeJS.ProcessEnv, base: string, fallback: number, extraSeconds?: string): number {
  const parse = (raw: string | undefined): number | undefined => {
    if (raw === undefined || String(raw).trim() === "") return undefined
    const value = Number(raw)
    return Number.isFinite(value) && value >= 0 ? value : undefined
  }
  const ms = parse(env[`${base}_MS`])
  if (ms !== undefined) return Math.floor(ms)
  const seconds = parse(env[`${base}_SECONDS`])
  if (seconds !== undefined) return Math.floor(seconds * 1000)
  if (extraSeconds) {
    const extra = parse(env[extraSeconds])
    if (extra !== undefined) return Math.floor(extra * 1000)
  }
  return fallback
}

function boundedMs(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) return undefined
  return Math.max(0, Math.floor(value))
}

/** Global defaults from env, overridden per task by explicit millisecond fields. */
export function resolveSubagentLimits(
  overrides?: SubagentLimitOverrides,
  env: NodeJS.ProcessEnv = process.env,
): SubagentLimits {
  const base: SubagentLimits = {
    heartbeatMs: envMs(env, "ARGUS_SUBAGENT_HEARTBEAT", DEFAULT_SUBAGENT_LIMITS.heartbeatMs),
    evaluationIntervalMs: envMs(
      env,
      "ARGUS_SUBAGENT_EVALUATION_INTERVAL",
      DEFAULT_SUBAGENT_LIMITS.evaluationIntervalMs,
    ),
    softRuntimeMs: envMs(env, "ARGUS_SUBAGENT_SOFT_RUNTIME", DEFAULT_SUBAGENT_LIMITS.softRuntimeMs),
    stagnationMs: envMs(
      env,
      "ARGUS_SUBAGENT_STAGNATION",
      DEFAULT_SUBAGENT_LIMITS.stagnationMs,
      "ARGUS_STAGNATION_REVIEW_SECONDS",
    ),
    checkpointGraceMs: envMs(
      env,
      "ARGUS_SUBAGENT_CHECKPOINT_GRACE",
      DEFAULT_SUBAGENT_LIMITS.checkpointGraceMs,
    ),
    hardRuntimeMs: envMs(env, "ARGUS_SUBAGENT_HARD_RUNTIME", DEFAULT_SUBAGENT_LIMITS.hardRuntimeMs),
  }
  if (!overrides) return base
  return {
    heartbeatMs: boundedMs(overrides.heartbeatMs) ?? base.heartbeatMs,
    evaluationIntervalMs: boundedMs(overrides.evaluationIntervalMs) ?? base.evaluationIntervalMs,
    softRuntimeMs: boundedMs(overrides.softRuntimeMs) ?? base.softRuntimeMs,
    stagnationMs: boundedMs(overrides.stagnationMs) ?? base.stagnationMs,
    checkpointGraceMs: boundedMs(overrides.checkpointGraceMs) ?? base.checkpointGraceMs,
    hardRuntimeMs: boundedMs(overrides.hardRuntimeMs) ?? base.hardRuntimeMs,
  }
}

/**
 * Resolve replacement limits: inherit the old task's stored limits, then apply
 * explicit per-task millisecond overrides. Missing old values fall back to the
 * global/env defaults.
 */
export function limitsFromStoredLimits(
  stored: unknown,
  overrides?: SubagentLimitOverrides,
  env: NodeJS.ProcessEnv = process.env,
): SubagentLimits {
  const base = resolveSubagentLimits(overrides, env)
  if (!stored || typeof stored !== "object") return base
  const row = stored as Record<string, unknown>
  const pick = (key: string, fallback: number, override: unknown): number => {
    if (boundedMs(override) !== undefined) return boundedMs(override) as number
    const raw = row[key]
    if (raw === undefined || raw === null || String(raw).trim() === "") return fallback
    const seconds = Number(raw)
    if (Number.isFinite(seconds) && seconds >= 0) return Math.floor(seconds * 1000)
    return fallback
  }
  return {
    heartbeatMs: pick("heartbeat_seconds", base.heartbeatMs, overrides?.heartbeatMs),
    evaluationIntervalMs: pick(
      "evaluation_interval_seconds",
      base.evaluationIntervalMs,
      overrides?.evaluationIntervalMs,
    ),
    softRuntimeMs: pick("soft_runtime_seconds", base.softRuntimeMs, overrides?.softRuntimeMs),
    stagnationMs: pick("stagnation_seconds", base.stagnationMs, overrides?.stagnationMs),
    checkpointGraceMs: pick(
      "checkpoint_grace_seconds",
      base.checkpointGraceMs,
      overrides?.checkpointGraceMs,
    ),
    hardRuntimeMs: pick("hard_runtime_seconds", base.hardRuntimeMs, overrides?.hardRuntimeMs),
  }
}

export function limitsPayload(limits: SubagentLimits): Record<string, number> {
  return {
    heartbeat_ms: limits.heartbeatMs,
    evaluation_interval_ms: limits.evaluationIntervalMs,
    soft_runtime_ms: limits.softRuntimeMs,
    stagnation_ms: limits.stagnationMs,
    checkpoint_grace_ms: limits.checkpointGraceMs,
    hard_runtime_ms: limits.hardRuntimeMs,
  }
}

export function supervisionEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = String(env.ARGUS_SUBAGENT_SUPERVISION ?? "").trim().toLowerCase()
  return !(raw === "0" || raw === "false" || raw === "off" || raw === "no")
}

/**
 * Run one subagent supervision bridge command. Rejects on bridge failure so
 * callers can decide whether to ignore (best effort) or surface the error.
 */
export function callSubagentSupervision(
  command: string,
  payload: Record<string, unknown>,
  options?: { env?: NodeJS.ProcessEnv; timeoutMs?: number },
): Promise<Record<string, any>> {
  const workers = join(PROJECT_ROOT, "argus-workers")
  const env = buildIntelligenceEnv(options?.env ?? process.env, workers)
  // The engagement id comes from the caller's validated binding (payload).
  // The ambient env var is not an identity source; propagation below is an
  // explicit handoff of the payload's value.
  const engagementId = String(payload.engagement_id ?? "").trim()
  if (engagementId) env.ARGUS_ENGAGEMENT_ID = engagementId
  const script = join(workers, "tools", "subagent_supervision.py")
  return new Promise((resolve, reject) => {
    const child = execFile(
      resolveIntelligencePython(env, workers),
      [script, command, "--json"],
      {
        cwd: workers,
        env,
        timeout: options?.timeoutMs ?? 8_000,
        maxBuffer: 4 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const out = String(stdout ?? "").trim()
        try {
          const parsed = JSON.parse(out)
          if (parsed && typeof parsed === "object") {
            if (typeof parsed.error === "string" && parsed.error) {
              reject(new Error(parsed.error))
              return
            }
            resolve(parsed as Record<string, any>)
            return
          }
        } catch {
          // fall through to the error path below
        }
        if (error) {
          reject(new Error(`${error.message}${stderr ? `: ${String(stderr).slice(0, 300)}` : ""}`))
          return
        }
        reject(new Error("subagent supervision bridge returned no JSON"))
      },
    )
    child.stdin?.end(JSON.stringify(payload))
  })
}

export interface ProgressSnapshot {
  status: string
  summary: string
  current_objective: string
  current_hypothesis: string
  next_proposed_action: string
  tools_invoked: string[]
  endpoints_examined: string[]
  new_evidence: string[]
  findings: string[]
  hypotheses_rejected: string[]
  blockers: string[]
  flags: string[]
}

const LIST_LIMIT = 50
const ITEM_LIMIT = 600
const URL_PATTERN = /\bhttps?:\/\/[^\s"'<>)\]]+/gi
const FLAG_PATTERN = /\b[A-Za-z0-9_]{2,32}\{[^{}\s]{4,160}\}/g
const MARKER_PATTERN =
  /^\s*(EVIDENCE|FINDING|HYPOTHESIS|REJECTED|BLOCKER|NEXT|OBJECTIVE|ENDPOINT|TOOL|FLAG)\s*:\s*(.+?)\s*$/i

function trimItem(value: string): string {
  const text = value.replace(/\s+/g, " ").trim()
  return text.length > ITEM_LIMIT ? `${text.slice(0, ITEM_LIMIT - 3)}...` : text
}

function addUnique(list: string[], value: string): void {
  const item = trimItem(value)
  if (!item || list.includes(item) || list.length >= LIST_LIMIT) return
  list.push(item)
}

export function emptyProgressSnapshot(status = "running"): ProgressSnapshot {
  return {
    status,
    summary: "",
    current_objective: "",
    current_hypothesis: "",
    next_proposed_action: "",
    tools_invoked: [],
    endpoints_examined: [],
    new_evidence: [],
    findings: [],
    hypotheses_rejected: [],
    blockers: [],
    flags: [],
  }
}

function extractFromText(text: string, snapshot: ProgressSnapshot): void {
  if (!text) return
  for (const line of text.split(/\r?\n/)) {
    const marker = MARKER_PATTERN.exec(line)
    if (!marker) continue
    const kind = marker[1].toUpperCase()
    const value = trimItem(marker[2])
    if (!value) continue
    if (kind === "EVIDENCE") addUnique(snapshot.new_evidence, value)
    else if (kind === "FINDING") addUnique(snapshot.findings, value)
    else if (kind === "REJECTED") addUnique(snapshot.hypotheses_rejected, value)
    else if (kind === "BLOCKER") addUnique(snapshot.blockers, value)
    else if (kind === "HYPOTHESIS") {
      if (!snapshot.current_hypothesis) snapshot.current_hypothesis = value
      addUnique(snapshot.new_evidence, `HYPOTHESIS: ${value}`)
    } else if (kind === "NEXT") {
      if (!snapshot.next_proposed_action) snapshot.next_proposed_action = value
    } else if (kind === "OBJECTIVE") {
      snapshot.current_objective = value
    } else if (kind === "ENDPOINT") {
      addUnique(snapshot.endpoints_examined, value)
    } else if (kind === "TOOL") {
      addUnique(snapshot.tools_invoked, value)
    } else if (kind === "FLAG") {
      const flag = value.split(/\s+/)[0] ?? value
      addUnique(snapshot.flags, flag)
      addUnique(snapshot.findings, `FLAG: ${flag}`)
      addUnique(snapshot.new_evidence, `FLAG: ${flag}`)
    }
  }
  for (const match of text.matchAll(URL_PATTERN)) {
    addUnique(snapshot.endpoints_examined, match[0].replace(/[.,;:!?]+$/, ""))
  }
  for (const match of text.matchAll(FLAG_PATTERN)) {
    const flag = match[0]
    addUnique(snapshot.flags, flag)
    addUnique(snapshot.findings, `FLAG: ${flag}`)
    addUnique(snapshot.new_evidence, `FLAG: ${flag}`)
  }
}

function toolParts(message: SessionV1.WithParts): unknown[] {
  const parts = (message as { parts?: unknown }).parts
  return Array.isArray(parts) ? parts : []
}

/**
 * Build a bounded progress snapshot from a child session transcript. Only
 * structured markers, URLs, flags and tool metadata are extracted; the full
 * transcript is never copied into supervision storage.
 */
export function buildProgressSnapshot(input: {
  messages?: SessionV1.WithParts[]
  status?: string
  summary?: string
  objective?: string
}): ProgressSnapshot {
  const snapshot = emptyProgressSnapshot(input?.status || "running")
  if (input?.objective) snapshot.current_objective = trimItem(input.objective)
  let lastText = ""
  for (const message of input?.messages ?? []) {
    for (const rawPart of toolParts(message)) {
      if (!rawPart || typeof rawPart !== "object") continue
      const part = rawPart as Record<string, any>
      if (part.type === "text" && typeof part.text === "string") {
        lastText = part.text
        extractFromText(part.text, snapshot)
        continue
      }
      if (part.type !== "tool") continue
      const toolName = String(part.tool ?? part.toolName ?? "").trim()
      if (toolName) addUnique(snapshot.tools_invoked, toolName)
      const state = (part.state ?? {}) as Record<string, any>
      const toolInput = (state.input ?? {}) as Record<string, any>
      for (const key of ["url", "endpoint", "target", "host", "base_url", "baseUrl"]) {
        const value = toolInput[key]
        if (typeof value === "string" && value.trim()) {
          addUnique(snapshot.endpoints_examined, value)
          extractFromText(value, snapshot)
        }
      }
      if (typeof state.output === "string") {
        lastText = state.output
        extractFromText(state.output, snapshot)
      }
      if (typeof state.error === "string" && state.error.trim()) {
        addUnique(snapshot.new_evidence, `Tool failure (${toolName || "tool"}): ${state.error}`)
      }
    }
  }
  const summary = input?.summary?.trim() || lastText?.trim() || ""
  snapshot.summary = trimItem(summary)
  return snapshot
}

export function buildSnapshotFromText(text: string, status = "completed", objective = ""): ProgressSnapshot {
  const snapshot = emptyProgressSnapshot(status)
  if (objective) snapshot.current_objective = trimItem(objective)
  extractFromText(text, snapshot)
  snapshot.summary = trimItem(text || "")
  return snapshot
}

function compactList(items: unknown, limit = 8): string[] {
  if (!Array.isArray(items)) return []
  return items
    .map((item) => {
      if (typeof item === "string") return item
      if (item && typeof item === "object") {
        const row = item as Record<string, unknown>
        const label = row.title ?? row.description ?? row.id ?? row.tool ?? ""
        const detail = row.status ?? row.rationale ?? row.reason ?? ""
        return detail ? `${String(label)} (${String(detail)})` : String(label)
      }
      return String(item ?? "")
    })
    .map((item) => trimItem(item))
    .filter(Boolean)
    .slice(0, limit)
}

/** Turn the structured Python handover package into prompt text for the replacement. */
export function formatHandoverText(handover: Record<string, any> | undefined): string {
  if (!handover || handover.available === false) {
    return [
      "## Replacement handover",
      "No structured handover was available. Re-read the engagement objectives and checkpoint before acting; do not repeat completed work.",
    ].join("\n")
  }
  const lines: string[] = ["## Replacement handover", "You replace a previous subagent. Continue the same objective; do not restart it."]
  if (handover.original_objective) lines.push(`- Original engagement objective: ${String(handover.original_objective)}`)
  if (handover.target) lines.push(`- Target: ${String(handover.target)}`)
  const originalTask = (handover.original_task ?? {}) as Record<string, any>
  if (originalTask.objective) lines.push(`- Previous task objective: ${String(originalTask.objective)}`)
  if (originalTask.expected_outcome) lines.push(`- Expected outcome: ${String(originalTask.expected_outcome)}`)
  const strategy = (handover.strategy ?? {}) as Record<string, any>
  const active = (strategy.active ?? {}) as Record<string, any>
  if (active.name || active.strategy_key) {
    lines.push(`- Current strategy: ${String(active.name || active.strategy_key)}`)
  }
  if (handover.blocker) lines.push(`- Blocker: ${typeof handover.blocker === "string" ? handover.blocker : JSON.stringify(handover.blocker)}`)
  const completed = (handover.completed_work ?? {}) as Record<string, any>
  const completedObjectives = compactList(completed.objectives, 10)
  const completedTasks = compactList(completed.subagents, 10)
  if (completedObjectives.length) lines.push("", "### Completed objectives (do not redo)", ...completedObjectives.map((item) => `- ${item}`))
  if (completedTasks.length) lines.push("", "### Completed subagent tasks", ...completedTasks.map((item) => `- ${item}`))
  const activeHypotheses = compactList(handover.active_hypotheses, 10)
  if (activeHypotheses.length) lines.push("", "### Active hypotheses", ...activeHypotheses.map((item) => `- ${item}`))
  const discoveries = (handover.discoveries ?? {}) as Record<string, any>
  const evidence = compactList(discoveries.new_evidence, 10)
  if (evidence.length) lines.push("", "### Discovered evidence", ...evidence.map((item) => `- ${item}`))
  const findings = compactList(discoveries.findings, 10)
  if (findings.length) lines.push("", "### Findings", ...findings.map((item) => `- ${item}`))
  const rejected = compactList(handover.rejected_hypotheses, 10)
  if (rejected.length) {
    lines.push("", "### Rejected hypotheses (do not retry without new evidence)", ...rejected.map((item) => `- ${item}`))
  }
  const negative = compactList(handover.negative_results, 8)
  if (negative.length) lines.push("", "### Negative results", ...negative.map((item) => `- ${item}`))
  const failures = compactList(handover.tool_failures, 8)
  if (failures.length) lines.push("", "### Tool failures", ...failures.map((item) => `- ${item}`))
  const skills = compactList(handover.loaded_skills, 5)
  if (skills.length) lines.push("", "### Loaded skills", ...skills.map((item) => `- ${item}`))
  const doNotRepeat = (handover.do_not_repeat ?? {}) as Record<string, any>
  if (doNotRepeat.note) lines.push("", `Rules: ${String(doNotRepeat.note)}`)
  lines.push("", "Stay inside the engagement scope and recorded authorization. A skill or brief never grants execution authority.")
  const text = lines.join("\n")
  return text.length > 8_000 ? `${text.slice(0, 7_990)}\n...` : text
}
