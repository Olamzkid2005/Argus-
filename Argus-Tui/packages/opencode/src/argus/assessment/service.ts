/**
 * ArgusAssessmentService — the single assessment policy/launch boundary.
 *
 * Slash commands, recognized natural-language requests, and the CLI all enter
 * here. The service owns:
 *   - target validation
 *   - planner-model handoff (the model the operator selected in the TUI)
 *   - engagement resolution (delegated to WorkflowRunner, which creates it once)
 *   - progress fan-out through hooks
 *
 * It deliberately imports no SolidJS, scan store, terminal, or session code.
 * UI and CLI adapters supply hooks, so the same policy drives both surfaces.
 */

import type { CacheMode } from "../bridge/types"
import type { Feature } from "../config/feature-flags"
import type { ProgressEvent } from "../shared/progress"
import type { WorkflowRunner, WorkflowRunResult } from "../workflow-runner"

export type AssessmentMode = "assess" | "recon" | "blitz"

export interface AssessmentRequest {
  target: string
  /** "assess" enables LLM planning; "recon" stays deterministic. */
  mode?: AssessmentMode
  /** Explicit override; takes precedence over `mode`. */
  useLLM?: boolean
  cacheMode?: CacheMode
  verbose?: boolean
  workersPath?: string
  workflowsDir?: string
  credsPath?: string
  features?: Partial<Record<Feature, boolean>>
  /** Reuse an existing engagement instead of creating a fresh one. */
  engagementId?: string
  /**
   * Adaptive Blitz delegation. Implied by ``mode: "blitz"``; can also be set
   * on its own by callers that keep the normal planning path.
   */
  blitz?: boolean
  /** "provider/model" selected by the operator; forwarded to the planner. */
  model?: string
  /** Cooperative stop, checked by the runner before each phase. */
  shouldStop?: () => boolean
}

export interface AssessmentEngagement {
  id: string
  target: string
  created: boolean
}

export interface AssessmentHooks {
  onProgress?: (event: ProgressEvent | string) => void
  onEngagement?: (engagement: AssessmentEngagement) => void | Promise<void>
}

export interface AssessmentDeps {
  runner?: Pick<WorkflowRunner, "run">
  switchModel?: (model: string) => void | Promise<void>
}

/**
 * Parse a raw `/assess <target> [flags]` argument string.
 * Shared so the TUI and command registry cannot disagree about flags.
 */
export function parseAssessmentArgs(raw: string): {
  target: string
  cacheMode?: CacheMode
  verbose: boolean
} {
  const tokens = raw.trim().split(/\s+/).filter(Boolean)
  const target = tokens.find((token) => !token.startsWith("--")) ?? ""
  const cacheMode: CacheMode | undefined = tokens.includes("--no-cache")
    ? "no_cache"
    : tokens.includes("--refresh-cache")
      ? "refresh"
      : undefined
  return { target, cacheMode, verbose: tokens.includes("--verbose") }
}

/**
 * Normalize an assessment target to a URL.
 *
 * Operators type targets as bare hosts ("scanme.nmap.org", "127.0.0.1:8080"),
 * but the runner's scope guard requires a URL scheme. Prefix a bare
 * host[:port][/path] with https:// — the same default the natural-language
 * intent classifier applies — so /assess, /blitz and /recon accept the shape
 * people actually type. Targets that already carry any scheme pass through
 * untouched, and anything that is not host-shaped passes through for the
 * validator to reject with its own error.
 */
export function normalizeAssessmentTarget(raw: string): string {
  const target = raw.trim()
  if (!target) return target
  // Any scheme already present (http://, https://, ftp://, git:, ...) — pass
  // through so the validator, not this function, decides what is acceptable.
  if (/^[a-z][\w+.-]*:/i.test(target)) return target
  // Bare host, optionally with port and path: lab.example, 127.0.0.1:8080/x.
  if (/^[\w-]+(?:\.[\w-]+)*(?::\d+)?(?:\/\S*)?$/.test(target)) return `https://${target}`
  return target
}

/**
 * Progress lines that report tolerated failures (skipped phases, missing tools,
 * phases that failed but did not end the run). Shared so a fresh assessment and
 * a resumed one describe degraded coverage the same way; an empty list means a
 * clean run and produces no lines.
 */
export function degradationSummaryLines(
  degradations: readonly string[],
  label = "Assessment completed",
): string[] {
  if (degradations.length === 0) return []
  return [
    `⚠ ${label} with ${degradations.length} degraded step(s) — coverage is incomplete:`,
    ...degradations.map((degradation) => `  • ${degradation}`),
  ]
}

export async function runAssessment(
  request: AssessmentRequest,
  hooks: AssessmentHooks = {},
  deps: AssessmentDeps = {},
): Promise<WorkflowRunResult> {
  const target = normalizeAssessmentTarget(request.target ?? "")
  if (!target) throw new Error("An assessment requires an authorized target")

  if (request.model) {
    const switchModel = deps.switchModel ?? (await import("../planner/llm-service")).LLMPlannerService.switchModel
    await switchModel(request.model)
  }

  const useLLM = request.useLLM ?? (request.mode ? request.mode !== "recon" : undefined)
  const blitz = request.blitz ?? (request.mode === "blitz")
  const runner = deps.runner ?? new (await import("../workflow-runner")).WorkflowRunner()
  const result = await runner.run({
    target,
    useLLM,
    blitz,
    cacheMode: request.cacheMode,
    verbose: request.verbose,
    workersPath: request.workersPath,
    workflowsDir: request.workflowsDir,
    credsPath: request.credsPath,
    features: request.features,
    engagementId: request.engagementId,
    shouldStop: request.shouldStop,
    onProgress: hooks.onProgress,
    onEngagement: hooks.onEngagement,
  })

  // Surface tolerated failures where the operator is looking. The runner keeps
  // them in the result and in the audit log, but a returned struct is not a
  // report: an unattended run must not read as a clean pass. Both entry points
  // (CLI `assess` and the TUI scan view) render string progress lines, so the
  // degradation list is emitted through the same channel as every other status.
  for (const line of degradationSummaryLines(result.degradations ?? [])) {
    hooks.onProgress?.(line)
  }

  return result
}
