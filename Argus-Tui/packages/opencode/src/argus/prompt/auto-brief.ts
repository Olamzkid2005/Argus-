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
  const guidance = typeof skills?.guidance === "string" ? skills.guidance.trim() : ""
  if (guidance) {
    lines.push("", "### Skill guidance", guidance.slice(0, 2200))
  }
  const hypotheses = Array.isArray(brief.hypotheses) ? brief.hypotheses : []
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
