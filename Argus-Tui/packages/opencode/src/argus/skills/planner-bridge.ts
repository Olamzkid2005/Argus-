/**
 * The narrow seam between the existing planner and skill discovery.
 *
 * `WorkflowPlanner` calls this to turn the context it already has (target type,
 * phase, capabilities, tech stack, findings, hypotheses) into persisted skill
 * *references*. It runs after, and independently of, every capability/tool
 * decision: a skill can never add a capability, change tool eligibility or
 * start execution. If discovery fails for any reason the planner proceeds
 * exactly as before with no skills attached.
 *
 * References carry id + library version + content hash + reason, never the
 * document body, so a checkpoint stays small and recovery can verify the exact
 * content the plan was built on.
 */

import { SkillDiscovery } from "./discovery"
import { SkillLoader } from "./loader"
import { SkillRegistry } from "./registry"
import { renderPlanningSkillGuidance } from "./sanitize"
import type { SkillDiscoveryContext, SkillReference } from "./types"

/** Set to `1`/`true`/`off` to disable skill discovery entirely. */
export const SKILLS_DISABLED_ENV = "ARGUS_SKILLS_DISABLED"
/** Maximum skills attached to one phase. Default 2. */
export const SKILLS_PER_PHASE_ENV = "ARGUS_SKILLS_PER_PHASE"

let warnedOnce = false

export function skillsEnabled(): boolean {
  const value = (process.env[SKILLS_DISABLED_ENV] ?? "").trim().toLowerCase()
  return !(value === "1" || value === "true" || value === "yes" || value === "on")
}

export function maxSkillsPerPhase(): number {
  const raw = process.env[SKILLS_PER_PHASE_ENV]
  if (raw === undefined || raw.trim() === "") return 2
  const n = Number(raw)
  return Number.isFinite(n) && n >= 0 ? Math.min(5, Math.trunc(n)) : 2
}

/**
 * Map the capabilities a phase will exercise onto the assessment phase name the
 * library indexes. Used by replan phases, whose names are capability-derived
 * (`replan-sqli_detection`) rather than workflow phase names.
 */
export function phaseForCapabilities(capabilities: readonly string[]): string {
  const caps = capabilities.map((c) => c.toLowerCase())
  const has = (...names: string[]) => names.some((name) => caps.includes(name))
  if (has("report_generation")) return "reporting"
  if (has("finding_verification", "browser_verification")) return "verification"
  if (has("ai_vulnerability_testing", "ai_surface_mapping")) return "ai_testing"
  if (has("api_probing", "graphql_assessment", "api_docs_analysis")) return "api_discovery"
  if (has("auth_detection", "credential_analysis", "jwt_analysis")) return "auth_detection"
  if (has("web_recon", "port_scanning", "technology_detection", "content_discovery")) return "recon"
  if (
    has(
      "post_exploitation",
      "lateral_movement",
      "command_injection",
      "credential_replay",
      "session_hijack_attempt",
      "phishing_chain",
      "cloud_metadata_probe",
      "database_exfiltration",
    )
  ) {
    return "post_exploitation"
  }
  return "vuln_scan"
}

export interface SkillSelectionRequest {
  target: string
  targetType?: string
  phase?: string
  capabilities?: readonly string[]
  techStack?: readonly string[]
  findings?: ReadonlyArray<{ title?: string; subtype?: string; description?: string }>
  hypotheses?: ReadonlyArray<{ description?: string }>
  observations?: readonly string[]
  usedSkillIds?: readonly string[]
  maxSkills?: number
}

/**
 * Discover skills for one phase and return persistable references.
 *
 * Never throws. A missing or broken library means "no skill guidance", which is
 * a normal operating mode, not a planning failure.
 */
export function selectSkillsForPhase(request: SkillSelectionRequest): SkillReference[] {
  if (!skillsEnabled()) return []
  const maxSkills = request.maxSkills ?? maxSkillsPerPhase()
  if (maxSkills <= 0) return []

  try {
    const registry = SkillRegistry.tryLoad()
    if (!registry) return []
    const context: SkillDiscoveryContext = {
      target: request.target,
      targetType: request.targetType,
      phase: request.phase ?? (request.capabilities ? phaseForCapabilities(request.capabilities) : undefined),
      capabilities: request.capabilities ? [...request.capabilities] : undefined,
      techStack: request.techStack ? [...request.techStack] : undefined,
      findings: request.findings ? request.findings.map((f) => ({ ...f })) : undefined,
      hypotheses: request.hypotheses ? request.hypotheses.map((h) => ({ ...h })) : undefined,
      observations: request.observations ? [...request.observations] : undefined,
      usedSkillIds: request.usedSkillIds ? [...request.usedSkillIds] : undefined,
      maxSkills,
    }
    const result = new SkillDiscovery(registry).discover(context)
    return result.selected.map((selection) => ({
      id: selection.record.id,
      libraryVersion: registry.libraryVersion,
      contentHash: selection.record.contentHash,
      reason: selection.reason,
    }))
  } catch (error) {
    if (!warnedOnce) {
      warnedOnce = true
      process.stderr.write(
        `[argus] Skill discovery unavailable, continuing without skill guidance: ${(error as Error).message}\n`,
      )
    }
    return []
  }
}

export interface PlanningSkillGuidance {
  /** Framed, sanitised reference text for a planning prompt; "" when none. */
  guidance: string
  /** References for the skills actually included. */
  refs: SkillReference[]
  problems: string[]
}

/**
 * Select and load bounded skill guidance for the planner's own LLM calls.
 *
 * This is the planning half of skill delivery: the model that suggests
 * capabilities and eligible tools sees the same selected knowledge the worker
 * will later use. Content is capped at two documents and 12k characters and is
 * framed as untrusted reference material.
 *
 * Never throws: a missing or broken library yields empty guidance.
 */
export function loadSkillGuidanceForPlanning(
  request: SkillSelectionRequest,
  options: { maxSkills?: number; maxChars?: number } = {},
): PlanningSkillGuidance {
  if (!skillsEnabled()) return { guidance: "", refs: [], problems: [] }
  try {
    const registry = SkillRegistry.tryLoad()
    if (!registry) return { guidance: "", refs: [], problems: [] }
    const context: SkillDiscoveryContext = {
      target: request.target,
      targetType: request.targetType,
      phase: request.phase ?? (request.capabilities ? phaseForCapabilities(request.capabilities) : undefined),
      capabilities: request.capabilities ? [...request.capabilities] : undefined,
      techStack: request.techStack ? [...request.techStack] : undefined,
      findings: request.findings ? request.findings.map((f) => ({ ...f })) : undefined,
      hypotheses: request.hypotheses ? request.hypotheses.map((h) => ({ ...h })) : undefined,
      observations: request.observations ? [...request.observations] : undefined,
      usedSkillIds: request.usedSkillIds ? [...request.usedSkillIds] : undefined,
      maxSkills: options.maxSkills ?? Math.min(2, maxSkillsPerPhase()),
    }
    const selected = new SkillDiscovery(registry).discover(context).selected
    if (selected.length === 0) return { guidance: "", refs: [], problems: [] }

    const loader = new SkillLoader(registry, { maxBytesPerSkill: 6000 })
    const loaded: Array<{
      id: string
      name: string
      reason: string
      body: string
      truncated: boolean
      source: { repository: string; licence: string }
    }> = []
    const refs: SkillReference[] = []
    const problems: string[] = []
    for (const selection of selected) {
      try {
        const skill = loader.load(
          {
            id: selection.record.id,
            libraryVersion: registry.libraryVersion,
            contentHash: selection.record.contentHash,
            reason: selection.reason,
          },
          { maxBytesPerSkill: 6000 },
        )
        loaded.push({
          id: skill.ref.id,
          name: skill.name,
          reason: skill.ref.reason,
          body: skill.body,
          truncated: skill.truncated,
          source: { repository: skill.source.repository, licence: skill.source.licence },
        })
        refs.push(skill.ref)
      } catch (error) {
        problems.push(`${selection.record.id}: ${(error as Error).message}`)
      }
    }
    const guidance = renderPlanningSkillGuidance(loaded, options.maxChars ?? 12_000)
    return { guidance, refs, problems }
  } catch (error) {
    if (!warnedOnce) {
      warnedOnce = true
      process.stderr.write(`[argus] Planning skill guidance unavailable: ${(error as Error).message}\n`)
    }
    return { guidance: "", refs: [], problems: [] }
  }
}

/** Skill ids already attached to any phase in a plan. */
export function collectSkillIds(phases: ReadonlyArray<{ config?: Record<string, unknown> }>): string[] {
  const ids = new Set<string>()
  for (const phase of phases) {
    const refs = phase.config?.skills
    if (!Array.isArray(refs)) continue
    for (const ref of refs) {
      if (ref && typeof ref === "object" && typeof (ref as { id?: unknown }).id === "string") {
        ids.add((ref as { id: string }).id)
      }
    }
  }
  return [...ids]
}

/** Test-only reset of the one-time warning latch. */
export function resetSkillWarningLatch(): void {
  warnedOnce = false
}
