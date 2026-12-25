import { WorkflowRunner, type RecommendationIntakeResult } from "../workflow-runner"
import type { TaskRecommendation } from "../orchestration/recommendations"
import type { IEngagementStore } from "../engagement/types"

export interface RecommendCommandOptions {
  objective: string
  /** Originating intelligence component; defaults to the operator. */
  source?: string
  sourceId?: string
  target?: string
  capabilities?: string[]
  dependencies?: string[]
  priority?: number
  evidenceReferences?: string[]
  completion?: { requiredEvidenceCount?: number; verificationRequired?: boolean }
  /** Optional store override (tests / TUI). */
  store?: IEngagementStore
  /** Optional runner override (tests). */
  runner?: WorkflowRunner
}

/**
 * Validate a structured recommendation and persist it as a PENDING task.
 *
 * The recommendation carries an objective and capability requirements only;
 * it is never execution authority. Accepted work still reaches execution
 * through the normal scheduler, policy, approval and executor boundaries
 * (subsequent run/resume admits pending dynamic tasks).
 */
export async function recommendCommand(
  engagementId: string,
  options: RecommendCommandOptions,
): Promise<RecommendationIntakeResult> {
  const recommendation: TaskRecommendation = {
    engagementId,
    objective: options.objective,
    source: options.source ?? "operator",
    ...(options.sourceId ? { sourceId: options.sourceId } : {}),
    ...(options.target ? { target: options.target } : {}),
    ...(options.capabilities && options.capabilities.length ? { capabilities: options.capabilities } : {}),
    ...(options.dependencies && options.dependencies.length ? { dependencies: options.dependencies } : {}),
    ...(options.priority !== undefined ? { priority: options.priority } : {}),
    ...(options.evidenceReferences && options.evidenceReferences.length
      ? { evidenceReferences: options.evidenceReferences }
      : {}),
    ...(options.completion ? { completion: options.completion } : {}),
  }
  const runner = options.runner ?? new WorkflowRunner(options.store ? { store: options.store } : undefined)
  return runner.submitRecommendation(engagementId, recommendation)
}

export interface ParsedRecommendArgs {
  engagementId?: string
  options?: RecommendCommandOptions
  error?: string
}

const RECOMMEND_FLAGS: Record<string, string> = {
  "--source": "source",
  "--source-id": "sourceId",
  "--target": "target",
  "--capability": "capability",
  "--capabilities": "capability",
  "--dependency": "dependency",
  "--dependencies": "dependency",
  "--priority": "priority",
  "--evidence": "evidence",
  "--evidence-ref": "evidence",
  "--required-evidence": "requiredEvidence",
  "--verify": "verify",
  "--verification-required": "verify",
}

function splitCsv(value: string): string[] {
  return value
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
}

/**
 * Parse the TUI `/recommend` argument string:
 *   <engagement-id> <objective...> [--source s] [--capability c] [--target u]
 *   [--source-id id] [--dependency id] [--priority n] [--evidence ref]
 *   [--required-evidence n] [--verify]
 */
export function parseRecommendArgs(raw: string): ParsedRecommendArgs {
  const tokens = raw.trim().split(/\s+/).filter(Boolean)
  if (tokens.length < 2) {
    return {
      error:
        "Usage: /recommend <engagement-id> <objective> [--source operator] [--capability X] [--target URL]",
    }
  }
  const engagementId = tokens[0]
  const objectiveParts: string[] = []
  const capabilities: string[] = []
  const dependencies: string[] = []
  const evidenceReferences: string[] = []
  let source = "operator"
  let sourceId: string | undefined
  let target: string | undefined
  let priority: number | undefined
  let requiredEvidence: number | undefined
  let verify = false

  for (let i = 1; i < tokens.length; i++) {
    const token = tokens[i]
    if (!token.startsWith("--")) {
      objectiveParts.push(token)
      continue
    }
    const eq = token.indexOf("=")
    const flag = eq >= 0 ? token.slice(0, eq) : token
    const key = RECOMMEND_FLAGS[flag]
    if (!key) return { error: `Unknown option ${flag}` }

    if (key === "verify") {
      verify = true
      continue
    }

    let value: string | undefined = eq >= 0 ? token.slice(eq + 1) : undefined
    if (value === undefined) {
      const next = tokens[i + 1]
      if (next === undefined || next.startsWith("--")) {
        return { error: `Missing value for ${flag}` }
      }
      value = next
      i++
    }

    if (key === "capability") capabilities.push(...splitCsv(value))
    else if (key === "dependency") dependencies.push(...splitCsv(value))
    else if (key === "evidence") evidenceReferences.push(...splitCsv(value))
    else if (key === "priority") {
      const parsed = Number(value)
      if (!Number.isFinite(parsed)) return { error: "--priority must be a number" }
      priority = parsed
    } else if (key === "requiredEvidence") {
      const parsed = Number(value)
      if (!Number.isInteger(parsed) || parsed < 0) {
        return { error: "--required-evidence must be a non-negative integer" }
      }
      requiredEvidence = parsed
    } else if (key === "source") source = value
    else if (key === "sourceId") sourceId = value
    else if (key === "target") target = value
  }

  const objective = objectiveParts.join(" ").trim()
  if (!objective) return { error: "Objective is required" }

  const completion =
    requiredEvidence !== undefined || verify
      ? {
          ...(requiredEvidence !== undefined ? { requiredEvidenceCount: requiredEvidence } : {}),
          ...(verify ? { verificationRequired: true } : {}),
        }
      : undefined

  return {
    engagementId,
    options: {
      objective,
      source,
      sourceId,
      target,
      capabilities,
      dependencies,
      priority,
      evidenceReferences,
      completion,
    },
  }
}

export function formatRecommendResult(result: RecommendationIntakeResult): string {
  if (!result.accepted) {
    return `Recommendation rejected${result.code ? ` (${result.code})` : ""}: ${result.reason ?? "unknown reason"}`
  }
  if (result.duplicate) {
    return `Recommendation already tracked as task ${result.taskId} (duplicate)`
  }
  return `Recommendation accepted as pending task ${result.taskId}. It will be scheduled on the next run/resume.`
}
