import { assessCommand } from "./assess"
import type { WorkflowRunResult } from "../workflow-runner"
import type { Feature } from "../config/feature-flags"
import type { ProgressEvent } from "../shared/progress"

export interface BlitzCommandOptions {
  workersPath?: string
  credsPath?: string
  cacheMode?: "normal" | "no_cache" | "refresh"
  verbose?: boolean
  features?: Partial<Record<Feature, boolean>>
  onProgress?: (event: ProgressEvent | string) => void
  /** CLI writes the report to stdout unless a TUI caller opts out. */
  writeReport?: boolean
  shouldStop?: () => boolean
}

/**
 * `/blitz` — the same assessment lifecycle as `/assess`, with adaptive,
 * LLM-directed multi-agent execution in every phase.
 *
 * This is a thin adapter over the one assessment command path: it sets the
 * Blitz execution mode and changes nothing about engagement creation,
 * authorization, phases, tool availability, evidence, reporting,
 * checkpointing or the audit bundle. Keeping the report/bundle publisher in
 * `assessCommand` prevents the two commands from drifting apart.
 */
export async function blitzCommand(
  target: string,
  options?: BlitzCommandOptions,
): Promise<WorkflowRunResult> {
  return assessCommand(target, {
    ...options,
    mode: "blitz",
  })
}
