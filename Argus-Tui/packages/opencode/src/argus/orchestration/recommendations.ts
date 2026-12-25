/**
 * Structured recommendation intake for the Workflow Runner.
 *
 * Intelligence components (SPEC, Incremental Intelligence, Dual Graph,
 * discovery/replan output, Offensive Intelligence) may propose follow-up work
 * as a structured recommendation. A recommendation is never execution
 * authorization: it carries an objective and capability requirements, not a
 * command. The runner validates engagement identity, source, scope, shape
 * and duplicate status before it creates a managed task.
 */

import { createHash } from "crypto"
import type { AssessmentTask, TaskCompletionContract, TaskSource } from "./types"

export interface TaskRecommendation {
  engagementId: string
  objective: string
  source: TaskSource | string
  sourceId?: string
  phaseId?: string
  /**
   * Optional target the work concerns. It must stay within the engagement's
   * authorized origin and pass the scope validator. Omit to use the
   * engagement target.
   */
  target?: string
  capabilities?: string[]
  dependencies?: string[]
  priority?: number
  evidenceReferences?: string[]
  /** Optional task completion requirements (evidence count / verification). */
  completion?: TaskCompletionContract
}

export interface RecommendationScopeValidator {
  authorizeTarget(target: string): { valid: boolean; message?: string }
}

export interface RecommendationContext {
  engagementId: string
  engagementTarget: string
  existingTasks: AssessmentTask[]
  validator?: RecommendationScopeValidator
  /** Hard cap on tasks created for one engagement (generation bound). */
  maxTasks?: number
  /** Maximum tasks sharing one objective (generation bound). */
  maxPerObjective?: number
  now?: Date
}

export type RecommendationResult =
  | { ok: true; duplicate: boolean; task: AssessmentTask; reason?: string }
  | { ok: false; code: string; reason: string }

const ALLOWED_SOURCES: ReadonlySet<string> = new Set([
  "plan",
  "replan",
  "discovery",
  "spec",
  "incremental-intelligence",
  "dual-graph",
  "offensive-intelligence",
  "operator",
  "recovery",
])

/**
 * Fields that would turn a recommendation into direct execution authority or
 * model-generated instructions. A valid recommendation names an objective and
 * capabilities; the executor and policy layer choose the tool and arguments.
 */
const FORBIDDEN_FIELDS: readonly string[] = [
  "command",
  "commands",
  "argv",
  "args",
  "arguments",
  "tool",
  "tools",
  "payload",
  "payloads",
  "script",
  "execute",
  "exec",
  "run",
  "shell",
  "approved",
  "authorized",
]

function normalizeText(value: string): string {
  return value.trim().replace(/\s+/g, " ").toLowerCase()
}

export function normalizeObjective(objective: string): string {
  return normalizeText(objective)
}

/** Stable duplicate-detection key for a recommendation. */
export function recommendationDedupKey(rec: Pick<TaskRecommendation, "objective" | "source" | "sourceId" | "capabilities">): string {
  if (typeof rec.sourceId === "string" && rec.sourceId.trim().length > 0) {
    return `${rec.source}:${rec.sourceId.trim()}`
  }
  const capabilities = [...(rec.capabilities ?? [])].map((c) => c.trim().toLowerCase()).filter(Boolean).sort().join(",")
  const material = `${normalizeObjective(rec.objective)}|${capabilities}`
  return `obj:${createHash("sha256").update(material).digest("hex").slice(0, 24)}`
}

function originOf(value: string): string | null {
  try {
    const url = new URL(value)
    return `${url.protocol}//${url.host}`.toLowerCase()
  } catch {
    return null
  }
}

function taskIdFor(engagementId: string, dedupKey: string): string {
  const digest = createHash("sha256").update(`${engagementId}|${dedupKey}`).digest("hex").slice(0, 16)
  return `task-${digest}`
}

export function validateRecommendation(
  rec: TaskRecommendation,
  ctx: RecommendationContext,
): RecommendationResult {
  if (!rec || typeof rec !== "object") {
    return { ok: false, code: "invalid_shape", reason: "recommendation must be an object" }
  }
  for (const field of FORBIDDEN_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(rec as unknown as Record<string, unknown>, field)) {
      return {
        ok: false,
        code: "forbidden_field",
        reason: `recommendation cannot carry "${field}": recommendations never become direct execution instructions`,
      }
    }
  }
  const engagementId = typeof rec.engagementId === "string" ? rec.engagementId.trim() : ""
  if (!engagementId) {
    return { ok: false, code: "missing_engagement", reason: "recommendation has no engagementId" }
  }
  if (engagementId !== ctx.engagementId) {
    return {
      ok: false,
      code: "cross_engagement",
      reason: `recommendation targets engagement ${engagementId}, not ${ctx.engagementId}`,
    }
  }
  const source = typeof rec.source === "string" ? rec.source.trim() : ""
  if (!ALLOWED_SOURCES.has(source)) {
    return {
      ok: false,
      code: "invalid_source",
      reason: `recommendation source "${source || "unknown"}" is not an accepted intelligence source`,
    }
  }
  const objective = typeof rec.objective === "string" ? rec.objective.trim() : ""
  if (objective.length === 0 || objective.length > 500) {
    return { ok: false, code: "invalid_objective", reason: "objective must be a non-empty string of at most 500 characters" }
  }
  if (/[\r\n]/.test(objective)) {
    return { ok: false, code: "invalid_objective", reason: "objective must be a single line" }
  }

  const capabilities = Array.isArray(rec.capabilities)
    ? rec.capabilities.filter((cap): cap is string => typeof cap === "string" && cap.trim().length > 0).map((cap) => cap.trim())
    : []
  if (capabilities.length > 10) {
    return { ok: false, code: "invalid_capabilities", reason: "at most 10 capabilities may be requested" }
  }

  // Scope: a recommendation cannot expand the engagement's authorized origin,
  // and an explicit target must pass the same scope validator as any run.
  if (rec.target !== undefined) {
    if (typeof rec.target !== "string" || rec.target.trim().length === 0) {
      return { ok: false, code: "invalid_target", reason: "target must be a non-empty string when provided" }
    }
    const target = rec.target.trim()
    const engagementOrigin = originOf(ctx.engagementTarget)
    const targetOrigin = originOf(target)
    if (!engagementOrigin || !targetOrigin || engagementOrigin !== targetOrigin) {
      return {
        ok: false,
        code: "out_of_scope",
        reason: `target ${target} is outside the engagement scope ${ctx.engagementTarget}`,
      }
    }
    if (ctx.validator) {
      const allowed = ctx.validator.authorizeTarget(target)
      if (!allowed.valid) {
        return {
          ok: false,
          code: "out_of_scope",
          reason: allowed.message ?? `target ${target} is not authorized`,
        }
      }
    }
  }

  let completionContract: TaskCompletionContract | undefined
  if (rec.completion !== undefined) {
    if (rec.completion === null || typeof rec.completion !== "object" || Array.isArray(rec.completion)) {
      return { ok: false, code: "invalid_completion", reason: "completion must be an object" }
    }
    const allowed = new Set(["requiredEvidenceCount", "verificationRequired"])
    if (Object.keys(rec.completion as unknown as Record<string, unknown>).some((key) => !allowed.has(key))) {
      return { ok: false, code: "invalid_completion", reason: "completion contains an unsupported requirement" }
    }
    const requiredEvidenceCount = (rec.completion as TaskCompletionContract).requiredEvidenceCount
    const verificationRequired = (rec.completion as TaskCompletionContract).verificationRequired
    if (
      requiredEvidenceCount !== undefined &&
      (!Number.isInteger(requiredEvidenceCount) || requiredEvidenceCount < 0 || requiredEvidenceCount > 100)
    ) {
      return { ok: false, code: "invalid_completion", reason: "completion.requiredEvidenceCount must be an integer from 0 to 100" }
    }
    if (verificationRequired !== undefined && typeof verificationRequired !== "boolean") {
      return { ok: false, code: "invalid_completion", reason: "completion.verificationRequired must be boolean" }
    }
    completionContract = {
      ...(requiredEvidenceCount !== undefined ? { requiredEvidenceCount } : {}),
      ...(verificationRequired !== undefined ? { verificationRequired } : {}),
    }
  }

  const priority = Number.isFinite(rec.priority) ? Math.max(-100, Math.min(100, Math.floor(rec.priority as number))) : 0
  const evidenceReferences = Array.isArray(rec.evidenceReferences)
    ? rec.evidenceReferences.filter((ref): ref is string => typeof ref === "string" && ref.trim().length > 0)
    : []

  const dedupKey = recommendationDedupKey({ objective, source, sourceId: rec.sourceId, capabilities })
  const existing = ctx.existingTasks.find(
    (task) => task.dedupKey === dedupKey || normalizeObjective(task.objective) === normalizeObjective(objective),
  )
  if (existing) {
    return {
      ok: true,
      duplicate: true,
      task: existing,
      reason: `duplicate recommendation matches existing task ${existing.taskId}`,
    }
  }

  // Generation bound: an adapter that keeps proposing work cannot grow the
  // engagement without limit.
  const maxTasks = ctx.maxTasks ?? 200
  const maxPerObjective = ctx.maxPerObjective ?? 3
  if (ctx.existingTasks.length >= maxTasks) {
    return { ok: false, code: "generation_limit", reason: `task generation limit reached (${maxTasks})` }
  }
  const sameObjective = ctx.existingTasks.filter(
    (task) => normalizeObjective(task.objective) === normalizeObjective(objective),
  ).length
  if (sameObjective >= maxPerObjective) {
    return { ok: false, code: "generation_limit", reason: `objective generation limit reached (${maxPerObjective})` }
  }

  const knownTaskIds = new Set(ctx.existingTasks.map((task) => task.taskId))
  const dependencies = Array.isArray(rec.dependencies)
    ? rec.dependencies.filter((dep): dep is string => typeof dep === "string" && dep.trim().length > 0)
    : []
  const unknownDependency = dependencies.find((dep) => !knownTaskIds.has(dep))
  if (unknownDependency) {
    return { ok: false, code: "unknown_dependency", reason: `unknown dependency ${unknownDependency}` }
  }

  const phaseId = typeof rec.phaseId === "string" && rec.phaseId.trim() ? rec.phaseId.trim() : undefined
  if (phaseId && !ctx.existingTasks.some((task) => task.phaseId === phaseId || task.taskId === phaseId)) {
    return {
      ok: false,
      code: "invalid_phase_association",
      reason: `recommendation phase ${phaseId} is not an existing task or phase in this engagement`,
    }
  }
  const normalizedTarget = typeof rec.target === "string" && rec.target.trim() ? rec.target.trim() : undefined
  const now = (ctx.now ?? new Date()).toISOString()
  const task: AssessmentTask = {
    taskId: taskIdFor(ctx.engagementId, dedupKey),
    engagementId: ctx.engagementId,
    phaseId,
    objective,
    source: source as TaskSource,
    sourceId: rec.sourceId,
    status: "PENDING",
    dependencies: [...new Set(dependencies)],
    priority,
    attemptCount: 0,
    evidenceReferences: [...new Set(evidenceReferences)],
    ...(capabilities.length > 0 ? { capabilities: [...new Set(capabilities)] } : {}),
    ...(normalizedTarget ? { target: normalizedTarget } : {}),
    ...(completionContract ? { completionContract } : {}),
    dedupKey,
    createdAt: now,
    updatedAt: now,
  }
  return { ok: true, duplicate: false, task }
}
