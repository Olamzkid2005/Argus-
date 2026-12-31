import { runAssessment, type AssessmentMode } from "../assessment/service"
import type { WorkflowRunResult } from "../workflow-runner"
import { ReportGenerator, persistedReportOptions } from "../reporting/generator"
import { EngagementStore } from "../engagement/store"
import { reconcileFindings } from "../engagement/reconciliation"
import type { Feature } from "../config/feature-flags"
import type { ProgressEvent } from "../shared/progress"
import { cliProgress } from "./progress"

export interface AssessCommandOptions {
  workersPath?: string
  useLLM?: boolean
  credsPath?: string
  cacheMode?: "normal" | "no_cache" | "refresh"
  verbose?: boolean
  features?: Partial<Record<Feature, boolean>>
  onProgress?: (event: ProgressEvent | string) => void
  /**
   * When true (default for CLI, false for TUI), writes a markdown summary
   * to stdout after the assessment completes. TUI callers should set this
   * to false to avoid raw markdown polluting the terminal UI.
   */
  writeReport?: boolean
  /** Cooperative cancellation, checked by the runner at each phase boundary. */
  shouldStop?: () => boolean
  /**
   * Internal mode selector shared by /assess and /blitz. Both commands run the
   * same assessment lifecycle, report writer and audit-bundle writer; Blitz
   * only sets the per-phase execution mode and the bundle's Blitz metadata.
   */
  mode?: Extract<AssessmentMode, "assess" | "blitz">
}

/**
 * Single command-level assessment path for `/assess` and `/blitz`.
 *
 * `runAssessment` owns target validation, engagement resolution and the
 * WorkflowRunner; this function owns the one report/audit-bundle publisher.
 * Blitz passes `mode: "blitz"` and nothing else forks.
 */
export async function assessCommand(target: string, options?: AssessCommandOptions): Promise<WorkflowRunResult> {
  const mode = options?.mode ?? "assess"
  const result = await runAssessment(
    {
      target,
      ...(mode === "blitz" ? { mode: "blitz" as const, blitz: true } : {}),
      useLLM: options?.useLLM,
      workersPath: options?.workersPath,
      credsPath: options?.credsPath,
      cacheMode: options?.cacheMode,
      verbose: options?.verbose,
      features: options?.features,
      shouldStop: options?.shouldStop,
    },
    { onProgress: options?.onProgress ?? cliProgress },
  )

  // Render once and always leave the report on disk — stdout is easy to lose in
  // an unattended run, and "0 findings" is exactly when an artifact matters.
  // The report is generated FROM THE PERSISTED STORE, not the in-memory
  // accumulation: raw scanner outputs that never normalized must never inflate
  // confirmed counts. Any divergence between the two is recorded in the audit
  // bundle instead of silently published.
  const reportGen = new ReportGenerator()
  const store = new EngagementStore()
  const reportOptions = {
    ...persistedReportOptions(store, result.engagementId),
    ...(result.goals ? { goalStatus: result.goals } : {}),
  }
  const report = reportGen.generateFromEngagement(result.engagementId, "markdown", store, reportOptions)
  try {
    const reportPath = reportGen.writeArtifact(result.engagementId, report, "markdown")
    process.stderr.write(
      mode === "blitz"
        ? `\n✓ Blitz report written: ${reportPath}\n`
        : `\n✓ Report written: ${reportPath}\n`,
    )
  } catch (err) {
    process.stderr.write(`\n⚠ Could not write the report artifact: ${(err as Error).message}\n`)
  }

  // Per-checkpoint audit bundle: initial state, tool execution, evidence,
  // hypothesis changes, replan decisions, phase insertions, final findings,
  // and DB/report reconciliation — everything a reviewer needs to reproduce
  // the claim "Argus did what it says" without re-running two hours.
  try {
    const persisted = store.getFindings(result.engagementId)
    const bySeverity: Record<string, number> = {}
    for (const f of persisted) {
      const k = String(f.severity)
      bySeverity[k] = (bySeverity[k] ?? 0) + 1
    }
    const auditLog = store.getAuditLog(result.engagementId)
    const bundle = {
      engagementId: result.engagementId,
      target,
      generatedAt: new Date().toISOString(),
      success: result.success,
      ...(mode === "blitz"
        ? {
            mode: "blitz",
            blitz: {
              requests: auditLog.filter((entry) => String(entry.eventType ?? "").startsWith("BLITZ_")),
            },
          }
        : {}),
      intel: result.intel ?? null,
      goals: result.goals ?? [],
      findings: {
        inMemoryReported: result.findings,
        persisted: persisted.length,
        // Measured, not asserted: identity-by-identity comparison of what the
        // run reported against what the store holds (engagement/reconciliation.ts).
        reconciliation: reconcileFindings(result.allFindings ?? [], persisted),
        bySeverityPersisted: bySeverity,
      },
      phases: store.getPhases(result.engagementId).map((p) => ({ name: p.name, status: p.status })),
      degradations: result.degradations ?? [],
      auditLog,
    }
    // writeArtifact names its own file; the bundle writes directly.
    const { mkdirSync, writeFileSync } = await import("node:fs")
    const { join } = await import("node:path")
    const { StoragePaths } = await import("../storage/paths")
    const bundleDir = StoragePaths.engagementDir(result.engagementId)
    mkdirSync(bundleDir, { recursive: true })
    const bundlePath = join(bundleDir, "audit-bundle.json")
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2), "utf-8")
    process.stderr.write(
      mode === "blitz" ? `✓ Blitz audit bundle written: ${bundlePath}\n` : `✓ Audit bundle written: ${bundlePath}\n`,
    )
  } catch (err) {
    process.stderr.write(`⚠ Could not write the audit bundle: ${(err as Error).message}\n`)
  }

  // Keep stdout clean for piping/redirecting, and unchanged for TUI callers.
  if (result.allFindings.length > 0 && (options?.writeReport ?? true)) {
    process.stdout.write(report + "\n")
  }

  return result
}
