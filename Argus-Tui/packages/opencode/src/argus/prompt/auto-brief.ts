/**
 * Load the read-only intelligence brief before the first model step so
 * authority-coordinator (and every other Argus-mode agent) receives SPEC
 * experience and bounded skill guidance without having to call a tool first.
 *
 * The result is cached per engagement/target for two minutes. Any failure
 * returns undefined and never blocks the conversation.
 */
import { join } from "node:path"
import { readEngagementBinding, type EngagementBinding } from "../engagement/session-binding"
import { PROJECT_ROOT } from "../shared/path"
import {
  buildIntelligenceEnv,
  loadBriefSkillGuidance,
  runIntelligenceBrief,
  type IntelBrief,
} from "../../tool/argus-intelligence"
import {
  autoBriefCacheTtlMs,
  readAutoBriefCache,
  writeAutoBriefCache,
} from "./auto-brief-cache"

export interface AutoBriefSkills {
  guidance?: string
  refs?: Array<{ id: string; reason?: string }>
  role?: string
  reason?: string
  not_selected?: Array<{ id: string; reason?: string }>
}

export function formatAutoBrief(
  brief: Record<string, unknown>,
  skills?: AutoBriefSkills,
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
  const evaluation = (brief.evaluation ?? {}) as Record<string, unknown>
  const failedTools = Array.isArray(evaluation.failed_tools) ? evaluation.failed_tools : []
  if (failedTools.length) {
    lines.push(
      "",
      "### Tool failures",
      `- unavailable or failing tools: ${failedTools.slice(0, 6).map(String).join(", ")}`,
      "- do not repeat the same failing call; select an available alternative from the replan strategy and update the TODO list",
    )
  }
  const supervisionReasons = Array.isArray(evaluation.reasons)
    ? evaluation.reasons.map(String).filter(Boolean)
    : []
  const supervisionDetected = evaluation.detected === true
  const supervisionWaiting = evaluation.waiting === true
  if (
    supervisionDetected ||
    supervisionWaiting ||
    supervisionReasons.length > 0 ||
    typeof evaluation.activity_count === "number"
  ) {
    const rows: string[] = []
    if (supervisionDetected) {
      rows.push(
        `- stagnation detected: ${supervisionReasons.slice(0, 3).join("; ") || String(evaluation.reason || "investigation is not making material progress")}`,
      )
    } else if (supervisionWaiting) {
      rows.push(`- status: waiting (${String(evaluation.wait_reason || "long-running operation in progress")})`)
    } else if (supervisionReasons.length > 0) {
      rows.push(`- status: ${supervisionReasons.slice(0, 3).join("; ")}`)
    } else {
      rows.push("- status: active")
    }
    if (typeof evaluation.activity_count === "number" || typeof evaluation.material_progress_count === "number") {
      rows.push(
        `- activity: ${String(evaluation.activity_count ?? 0)} event(s), ${String(evaluation.material_progress_count ?? 0)} material progress event(s)`,
      )
    }
    if (
      evaluation.recommended_action &&
      String(evaluation.recommended_action) !== "none" &&
      !supervisionWaiting
    ) {
      rows.push(`- recommended action: ${String(evaluation.recommended_action)}`)
    }
    lines.push("", "### Supervision", ...rows)
  }
  const verification = (brief.verification ?? {}) as Record<string, unknown>
  if (verification.available === true) {
    const rows: string[] = [
      `- findings: ${String(verification.total ?? 0)} total, ${String(verification.verified ?? 0)} verified, ${String(verification.unverified ?? 0)} unverified`,
    ]
    if (Number(verification.confirmed_claims ?? 0) > 0) {
      rows.push(
        `- confirmed claims without persisted proof: ${String(verification.confirmed_claims)}`,
      )
    }
    if (Number(verification.failed ?? 0) > 0) {
      rows.push(`- latest verification attempt did not reproduce: ${String(verification.failed)}`)
    }
    const unverified = Array.isArray(verification.unverified_findings)
      ? verification.unverified_findings
      : []
    for (const item of unverified.slice(0, 4)) {
      if (!item || typeof item !== "object") continue
      const row = item as Record<string, unknown>
      rows.push(
        `- unverified: ${String(row.id || "finding")} ${String(row.title || row.type || "").slice(0, 120)} (${String(row.severity || "UNKNOWN")})`,
      )
    }
    if (unverified.length > 0) {
      rows.push(
        "- next step: verify each unverified finding with verification_agent or finding_verifier (pass finding_id); a persisted reproduced verification result is required before confirmation",
      )
    }
    lines.push("", "### Verification status", ...rows)
  }
  const completion = (brief.completion ?? {}) as Record<string, unknown>
  if (completion && Object.keys(completion).length > 0) {
    const complete = completion.complete === true
    const rows: string[] = [
      `- status: ${String(completion.status || (complete ? "COMPLETED" : "INCOMPLETE"))}`,
    ]
    if (completion.outcome) rows.push(`- engagement outcome: ${String(completion.outcome)}`)
    const gaps = Array.isArray(completion.gaps) ? completion.gaps.map(String) : []
    for (const gap of gaps.slice(0, 5)) rows.push(`- gap: ${gap.slice(0, 240)}`)
    if (!complete) {
      rows.push(
        "- do not claim the engagement is complete while gaps remain; resolve them or report each as an explicit limitation",
      )
    }
    lines.push("", "### Completion gate", ...rows)
  }
  const strategy = (brief.strategy ?? {}) as Record<string, unknown>
  const replan = (brief.replan ?? {}) as Record<string, unknown>
  const active = (strategy.active ?? {}) as Record<string, unknown>
  const selected = (replan.selected_strategy ?? active.strategy ?? {}) as Record<string, unknown>
  const strategyRows: string[] = []
  if (replan.replanned) {
    strategyRows.push(`- automatic replan: ${String(replan.reason || "strategy changed")}`)
    if (replan.trigger_reason) strategyRows.push(`- trigger: ${String(replan.trigger_reason).slice(0, 300)}`)
  } else if (replan.reason && String(replan.reason) !== "not_stagnant") {
    strategyRows.push(`- replan not applied: ${String(replan.reason).slice(0, 200)}`)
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
  const discoveriesBlock = (brief.collaboration_discoveries ?? {}) as Record<string, unknown>
  const discoveries = Array.isArray(discoveriesBlock.discoveries) ? discoveriesBlock.discoveries : []
  if (discoveries.length) {
    const rows = discoveries.slice(0, 6).map((item) => {
      if (!item || typeof item !== "object") return ""
      const row = item as Record<string, unknown>
      return `- [${String(row.discovery_type || "finding")}] ${String(row.id || "")}: ${String(row.summary || "").slice(0, 220)}`
    }).filter(Boolean)
    if (rows.length) lines.push("", "### Shared discoveries", ...rows)
  }
  const taskBlock = (brief.freeflow_tasks ?? {}) as Record<string, unknown>
  if (taskBlock.persisted === true) {
    const counts = (taskBlock.counts ?? {}) as Record<string, unknown>
    lines.push(
      "",
      "### Persisted investigation tasks",
      `- engagement tasks: ${String(counts.total ?? taskBlock.count ?? 0)} total, ${String(counts.in_progress ?? 0)} in progress, ${String(counts.pending ?? 0)} pending, ${String(counts.completed ?? 0)} completed`,
    )
  }
  const activation = (brief.activation ?? {}) as Record<string, unknown>
  if (activation.skill_id) {
    const skillRows = [
      `- selected skill: ${String(activation.skill_id)}${activation.loaded ? " (activation receipt recorded; excerpt only)" : " (not loaded)"}`,
      "- the short excerpt below is not the full skill; call the skill tool to load the complete document before applying it",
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
  } else if (!activation.skill_id && skills?.reason) {
    const skillRows = [
      `- role: ${String(skills.role || "unknown")}; no library skill loaded: ${String(skills.reason).slice(0, 300)}`,
    ]
    for (const item of (skills.not_selected ?? []).slice(0, 3)) {
      if (item && typeof item === "object" && item.id) {
        skillRows.push(`- not selected: ${String(item.id)} (${String(item.reason || "role policy").slice(0, 200)})`)
      }
    }
    lines.push("", "### Skill selection", ...skillRows)
  }
  // Milestone 6: make the plan's inputs explicit instead of leaving the model
  // (and the operator) to infer them from separate blocks.
  const influenceRows: string[] = []
  const specBlock = (brief.spec_recall ?? {}) as Record<string, unknown>
  if (specBlock.available === true) {
    const count = Number(specBlock.applicable_count ?? 0) || 0
    const applicable = Array.isArray(specBlock.candidates)
      ? specBlock.candidates.filter((item) => item && typeof item === "object" && (item as Record<string, unknown>).applicable)
      : []
    const ids = applicable
      .slice(0, 3)
      .map((item) => String((item as Record<string, unknown>).experience_id || ""))
      .filter(Boolean)
    if (count > 0 || ids.length > 0) {
      influenceRows.push(
        `- SPEC recall: ${count || ids.length} applicable experience(s) influenced suggested todos${ids.length ? ` (${ids.join(", ")})` : ""}`,
      )
    } else {
      influenceRows.push("- SPEC recall: queried, no applicable experience matched")
    }
  } else if (specBlock.reason) {
    influenceRows.push(`- SPEC recall: unavailable (${String(specBlock.reason).slice(0, 200)})`)
  }
  const intel = (brief.incremental_intelligence ?? {}) as Record<string, unknown>
  if (intel && Object.keys(intel).length > 0) {
    const available = intel.available === true && intel.authorized !== false
    if (available) {
      const recommendations = Array.isArray(intel.recommendations) ? intel.recommendations.length : 0
      const avoid = Array.isArray(intel.avoid) ? intel.avoid.length : 0
      influenceRows.push(
        `- Incremental Intelligence: ${recommendations} recommendation(s)${avoid ? `, ${avoid} approach(es) to avoid` : ""} available for planning`,
      )
    } else {
      influenceRows.push(
        `- Incremental Intelligence: not used (${String(intel.reason || "unavailable or not authorized").slice(0, 200)})`,
      )
    }
  }
  if (skills?.refs && skills.refs.length > 0) {
    const ids = skills.refs.slice(0, 2).map((ref) => ref.id)
    influenceRows.push(`- Skills: ${ids.join(", ")} guided planning for role ${String(skills.role || "unknown")}`)
  } else if (skills?.reason) {
    influenceRows.push(`- Skills: none selected for role ${String(skills.role || "unknown")} (${String(skills.reason).slice(0, 200)})`)
  }
  if (activation.skill_id) {
    influenceRows.push(
      `- Selected skill: ${String(activation.skill_id)}${activation.loaded ? " (activation recorded; full content requires the skill tool)" : " (not loaded)"}${activation.role ? ` for role ${String(activation.role)}` : ""}`,
    )
  }
  if (influenceRows.length) lines.push("", "### Plan influence", ...influenceRows)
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

export interface AutoBriefResult {
  text?: string
  brief?: IntelBrief
  skills?: AutoBriefSkills
}

/** Load the brief and return its structured payload for TODO seeding.
 *
 * A cache hit returns only the formatted text: the first turn already seeded
 * the session todos, and tool outcomes clear the cache before the next brief.
 */
export async function loadAutoArgusBriefWithData(
  binding?: EngagementBinding,
  role?: string,
  options?: { sessionID?: string; objective?: string; userMessage?: string; fresh?: boolean },
): Promise<AutoBriefResult> {
  if (process.env.ARGUS_MODE !== "1") return {}
  if ((process.env.ARGUS_AUTO_BRIEF ?? "").trim() === "0") return {}
  if (!binding?.engagementId) return {}
  const context = { engagementId: binding.engagementId, target: binding.target }
  const effectiveRole = (role ?? "").trim() || "authority-coordinator"
  const sessionSuffix = (options?.sessionID ?? "").trim()
  const objective = (options?.objective ?? process.env.ARGUS_OBJECTIVE ?? "").trim()
  // User turns can change the investigation without a tool call (AC7.7). The
  // user message is part of the cache key, so a new user turn refreshes the
  // brief while repeated model steps in the same turn reuse the cached text.
  // It is not the goal objective: a follow-up message must not look like an
  // attempt to replace the immutable original goal.
  const userMessage = (options?.userMessage ?? "").trim()
  const messageKey = userMessage.replace(/\s+/g, " ").slice(0, 180)
  const key = `${context.engagementId}|${context.target}|${effectiveRole}${sessionSuffix ? `|${sessionSuffix}` : ""}${messageKey ? `|${messageKey}` : ""}`
  const ttl = autoBriefCacheTtlMs()
  const cached = options?.fresh ? undefined : readAutoBriefCache(key, { ttlMs: ttl })
  if (cached) return { text: cached }
  try {
    const workers = join(PROJECT_ROOT, "argus-workers")
    const env = buildIntelligenceEnv(process.env, workers)
    env.ARGUS_ENGAGEMENT_ID = context.engagementId
    const brief = await runIntelligenceBrief(
      {
        engagementId: context.engagementId,
        target: context.target,
        objective,
        maxObjectives: 5,
        role: effectiveRole,
        sessionId: sessionSuffix || undefined,
      },
      { env, workers },
    )
    if (brief.available === false) return {}
    const activation = brief.activation
    const preferredSkillId =
      activation && typeof activation === "object"
        ? (() => {
            const id = (activation as Record<string, unknown>).skill_id
            return typeof id === "string" && id.trim() ? id.trim() : undefined
          })()
        : undefined
    const skills = loadBriefSkillGuidance(context.target, objective, effectiveRole, preferredSkillId)
    const text = formatAutoBrief(brief as Record<string, unknown>, skills)
    if (text) writeAutoBriefCache(key, text)
    return { text, brief, skills }
  } catch {
    return {}
  }
}

export async function loadAutoArgusBrief(
  binding?: EngagementBinding,
  role?: string,
): Promise<string | undefined> {
  const result = await loadAutoArgusBriefWithData(binding, role)
  return result.text
}

/**
 * Authoritative gate state for a bound free-flow conversation.
 *
 * The prompt-enrichment brief is optional and controlled by ARGUS_AUTO_BRIEF.
 * Enforcement is not: the runtime gate asks for this state directly, never
 * reuses a cached or older prompt brief, and refuses clean completion when the
 * state cannot be obtained.
 */
export type FreeflowGateState =
  | { available: true; brief: IntelBrief }
  | { available: false; reason: string }

export async function loadAutoArgusGateState(
  binding?: EngagementBinding,
  role?: string,
  options?: { sessionID?: string; objective?: string },
): Promise<FreeflowGateState> {
  if (!binding?.engagementId || !binding.engagementId.trim()) {
    return { available: false, reason: "no usable engagement binding" }
  }
  if (!binding.target || !binding.target.trim()) {
    return { available: false, reason: "engagement binding has no target" }
  }
  const context = { engagementId: binding.engagementId, target: binding.target }
  const effectiveRole = (role ?? "").trim() || "authority-coordinator"
  const sessionSuffix = (options?.sessionID ?? "").trim()
  const objective = (options?.objective ?? process.env.ARGUS_OBJECTIVE ?? "").trim()
  try {
    const workers = join(PROJECT_ROOT, "argus-workers")
    const env = buildIntelligenceEnv(process.env, workers)
    env.ARGUS_ENGAGEMENT_ID = context.engagementId
    const brief = await runIntelligenceBrief(
      {
        engagementId: context.engagementId,
        target: context.target,
        objective,
        maxObjectives: 5,
        role: effectiveRole,
        sessionId: sessionSuffix || undefined,
      },
      { env, workers },
    )
    if (brief.available === false) {
      return {
        available: false,
        reason: String(brief.reason || "authoritative intelligence brief unavailable"),
      }
    }
    const verification = brief.verification
    const completion = brief.completion
    if (
      !verification ||
      typeof verification !== "object" ||
      (verification as Record<string, unknown>).available !== true ||
      !completion ||
      typeof completion !== "object" ||
      (completion as Record<string, unknown>).available !== true
    ) {
      return {
        available: false,
        reason: "authoritative gate state is missing verification/completion data",
      }
    }
    return { available: true, brief }
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return {
      available: false,
      reason: `authoritative gate state unavailable: ${detail.slice(0, 300)}`,
    }
  }
}
