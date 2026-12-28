/**
 * Load the read-only intelligence brief before the first model step so
 * authority-coordinator (and every other Argus-mode agent) receives SPEC
 * experience and bounded skill guidance without having to call a tool first.
 *
 * The result is cached per engagement/target for two minutes. Any failure
 * returns undefined and never blocks the conversation.
 */
import { join } from "node:path"
import { currentRunContext } from "../engagement/run-context"
import { PROJECT_ROOT } from "../shared/path"
import {
  buildIntelligenceEnv,
  loadBriefSkillGuidance,
  runIntelligenceBrief,
} from "../../tool/argus-intelligence"

const CACHE_TTL_MS = 120_000
let cache: { key: string; at: number; text: string } | undefined

export function formatAutoBrief(
  brief: Record<string, unknown>,
  skills?: { guidance?: string },
): string | undefined {
  const lines: string[] = [
    "## Automatic pre-recon intelligence",
    "This read-only brief was loaded automatically before recon. SPEC experience and skill guidance are reference material only; they never authorize actions outside engagement scope.",
  ]
  const spec = (brief.spec_recall ?? {}) as Record<string, unknown>
  const packet = typeof spec.packet === "string" ? spec.packet.trim() : ""
  if (packet) {
    lines.push("", "### SPEC recall", packet.slice(0, 1800))
  } else {
    const candidates = Array.isArray(spec.candidates) ? spec.candidates : []
    const relevant = candidates
      .filter((item) => item && typeof item === "object" && (item as Record<string, unknown>).applicable)
      .slice(0, 3)
      .map((item) => {
        const row = item as Record<string, unknown>
        return `- ${String(row.objective || row.category || row.experience_id || "SPEC experience")}`
      })
    if (relevant.length) lines.push("", "### SPEC recall", ...relevant)
  }
  const ctf = (brief.ctf ?? {}) as Record<string, unknown>
  if (ctf.tracked) {
    lines.push(
      "",
      "### CTF objective",
      `- objective: ${String(ctf.objective || "CTF flags")}`,
      `- flag format: ${String(ctf.flag_format || "not recorded yet; pass flag_format to argus-intelligence")}`,
      `- flags: ${String(ctf.captured_flags ?? 0)}/${String(ctf.total_flags ?? 0)} captured`,
    )
  }
  const objectives = (brief.objectives ?? {}) as Record<string, unknown>
  if (objectives.tracked) {
    const goal = (brief.goal ?? {}) as Record<string, unknown>
    const rows: string[] = []
    if (goal.original_objective) rows.push(`- goal: ${String(goal.original_objective).slice(0, 300)}`)
    rows.push(
      `- objective ledger: ${String(objectives.verified ?? 0)}/${String(objectives.total ?? 0)} verified, ${String(objectives.in_progress ?? 0)} in progress, ${String(objectives.blocked ?? 0)} blocked, ${String(objectives.pending ?? 0)} pending`,
    )
    const unresolved = Array.isArray(objectives.unresolved) ? objectives.unresolved : []
    for (const item of unresolved.slice(0, 5)) {
      if (!item || typeof item !== "object") continue
      const row = item as Record<string, unknown>
      rows.push(`- [${String(row.status || "pending")}] ${String(row.id || "")}: ${String(row.description || "").slice(0, 200)}`)
    }
    if (rows.length) lines.push("", "### Objectives", ...rows)
  }
  const strategy = (brief.strategy ?? {}) as Record<string, unknown>
  const replan = (brief.replan ?? {}) as Record<string, unknown>
  const active = (strategy.active ?? {}) as Record<string, unknown>
  const selected = (replan.selected_strategy ?? active.strategy ?? {}) as Record<string, unknown>
  const strategyRows: string[] = []
  if (replan.replanned) {
    strategyRows.push(`- automatic replan: ${String(replan.reason || "strategy changed")}`)
    if (replan.trigger_reason) strategyRows.push(`- trigger: ${String(replan.trigger_reason).slice(0, 300)}`)
  }
  if (selected && Object.keys(selected).length) {
    strategyRows.push(`- current strategy: ${String(selected.name || selected.strategy_key || "selected strategy")}`)
    if (selected.methodology) strategyRows.push(`- method: ${String(selected.methodology).slice(0, 300)}`)
    if (selected.hypothesis) strategyRows.push(`- hypothesis: ${String(selected.hypothesis).slice(0, 240)}`)
    const tools = Array.isArray(selected.tools) ? selected.tools : []
    if (tools.length) strategyRows.push(`- tools: ${tools.slice(0, 6).map(String).join(", ")}`)
  }
  const blocker = replan.blocker ?? strategy.blocker
  if (blocker) {
    const reason =
      typeof blocker === "string"
        ? blocker
        : String((blocker as Record<string, unknown>).reason || "operator decision required")
    strategyRows.push(`- BLOCKER: ${reason.slice(0, 300)}`)
  }
  if (strategyRows.length) lines.push("", "### Investigation strategy", ...strategyRows)
  const activation = (brief.activation ?? {}) as Record<string, unknown>
  if (activation.skill_id) {
    const skillRows = [
      `- skill: ${String(activation.skill_id)}${activation.loaded ? " (loaded)" : " (not executed)"}`,
    ]
    const why = activation.selection_reason || activation.reason
    if (why) skillRows.push(`- why: ${String(why).slice(0, 300)}`)
    const tools = Array.isArray(activation.mapped_tools) ? activation.mapped_tools : []
    if (tools.length) skillRows.push(`- mapped tools: ${tools.slice(0, 6).map(String).join(", ")}`)
    const missing = Array.isArray(activation.missing_dependencies) ? activation.missing_dependencies : []
    if (missing.length) skillRows.push(`- missing: ${missing.slice(0, 4).map(String).join("; ")}`)
    const procedures = Array.isArray(activation.procedures) ? activation.procedures : []
    if (procedures.length) {
      for (const item of procedures.slice(0, 3)) {
        if (item && typeof item === "object") {
          const row = item as Record<string, unknown>
          skillRows.push(`- ${String(row.order ?? "")}. ${String(row.step || row.title || "").slice(0, 220)}`)
        } else if (typeof item === "string") {
          skillRows.push(`- ${item.slice(0, 220)}`)
        }
      }
    }
    if (activation.instructions_excerpt) {
      skillRows.push("", String(activation.instructions_excerpt).slice(0, 700))
    }
    lines.push("", "### Activated skill", ...skillRows)
  } else if (activation.reason) {
    lines.push("", "### Activated skill", `- no skill loaded: ${String(activation.reason).slice(0, 300)}`)
  }
  const capabilityMap = (brief.capability_map ?? {}) as Record<string, unknown>
  if (capabilityMap.available) {
    const available = Array.isArray(capabilityMap.available_tools) ? capabilityMap.available_tools : []
    const names = available
      .map((item) => (item && typeof item === "object" ? String((item as Record<string, unknown>).name || (item as Record<string, unknown>).tool || "") : ""))
      .filter(Boolean)
      .slice(0, 12)
    const capabilityRows = [`- available tools: ${names.join(", ") || "none"}`]
    const policy = (capabilityMap.policy ?? {}) as Record<string, unknown>
    if (policy.source) capabilityRows.push(`- policy source: ${String(policy.source)} (selection only; execution remains governed)`)
    lines.push("", "### Capability map", ...capabilityRows)
  }
  const guidance = typeof skills?.guidance === "string" ? skills.guidance.trim() : ""
  if (guidance) {
    lines.push("", "### Skill guidance", guidance.slice(0, 2200))
  }
  const graphBlock = (brief.graph ?? {}) as Record<string, unknown>
  const hypotheses = Array.isArray(brief.hypotheses)
    ? brief.hypotheses
    : Array.isArray(graphBlock.hypotheses)
      ? graphBlock.hypotheses
      : []
  const outstanding = hypotheses
    .filter((item) => item && typeof item === "object")
    .slice(0, 4)
    .map((item) => {
      const row = item as Record<string, unknown>
      return `- ${String(row.description || row.hypothesis_id || "").slice(0, 180)}`
    })
    .filter((line) => line.length > 2)
  if (outstanding.length) lines.push("", "### Outstanding hypotheses", ...outstanding)
  if (lines.length <= 2) return undefined
  return lines.join("\n")
}

export async function loadAutoArgusBrief(): Promise<string | undefined> {
  if (process.env.ARGUS_MODE !== "1") return undefined
  if ((process.env.ARGUS_AUTO_BRIEF ?? "").trim() === "0") return undefined
  const context = currentRunContext()
  if (!context?.engagementId) return undefined
  const key = `${context.engagementId}|${context.target}`
  if (cache && cache.key === key && Date.now() - cache.at < CACHE_TTL_MS) return cache.text
  try {
    const workers = join(PROJECT_ROOT, "argus-workers")
    const env = buildIntelligenceEnv(process.env, workers)
    env.ARGUS_ENGAGEMENT_ID = context.engagementId
    const objective = (process.env.ARGUS_OBJECTIVE ?? "").trim()
    const brief = await runIntelligenceBrief(
      {
        engagementId: context.engagementId,
        target: context.target,
        objective,
        maxObjectives: 5,
      },
      { env, workers },
    )
    if (brief.available === false) return undefined
    const skills = loadBriefSkillGuidance(context.target, objective)
    const text = formatAutoBrief(brief as Record<string, unknown>, skills)
    if (text) cache = { key, at: Date.now(), text }
    return text
  } catch {
    return undefined
  }
}
