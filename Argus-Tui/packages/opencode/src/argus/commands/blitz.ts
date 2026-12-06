import { runAssessment } from "../assessment/service"
import type { WorkflowRunResult } from "../workflow-runner"
import { ReportGenerator, persistedReportOptions } from "../reporting/generator"
import { EngagementStore } from "../engagement/store"
import { reconcileFindings } from "../engagement/reconciliation"
import type { Feature } from "../config/feature-flags"
import type { ProgressEvent } from "../shared/progress"
import { cliProgress } from "./progress"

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
 * Nothing about engagement creation, authorization, phases, tool availability,
 * evidence, reporting or checkpointing changes: Blitz only changes how the work
 * inside a phase is distributed. If the supervisor cannot orchestrate a phase,
 * the run continues as a normal phase and the degradation is reported.
 */
export async function blitzCommand(
  target: string,
  options?: BlitzCommandOptions,
): Promise<WorkflowRunResult> {
  const result = await runAssessment(
    {
      target,
      mode: "blitz",
      blitz: true,
      workersPath: options?.workersPath,
      credsPath: options?.credsPath,
      cacheMode: options?.cacheMode,
      verbose: options?.verbose,
      features: options?.features,
      shouldStop: options?.shouldStop,
    },
    { onProgress: options?.onProgress ?? cliProgress },
  )

  // Same artifacts as /assess: the report is generated from the persisted
  // store, and the audit bundle records the Blitz activity that the phase
  // supervisor emitted.
  const reportGen = new ReportGenerator()
  const store = new EngagementStore()
  const reportOptions = {
    ...persistedReportOptions(store, result.engagementId),
    ...(result.goals ? { goalStatus: result.goals } : {}),
  }
  const report = reportGen.generateFromEngagement(result.engagementId, "markdown", store, reportOptions)
  try {
    const reportPath = reportGen.writeArtifact(result.engagementId, report, "markdown")
    process.stderr.write(`\n✓ Blitz report written: ${reportPath}\n`)
  } catch (err) {
    process.stderr.write(`\n⚠ Could not write the report artifact: ${(err as Error).message}\n`)
  }

  try {
    const persisted = store.getFindings(result.engagementId)
    const bySeverity: Record<string, number> = {}
    for (const f of persisted) {
      const k = String(f.severity)
      bySeverity[k] = (bySeverity[k] ?? 0) + 1
    }
    const bundle = {
      engagementId: result.engagementId,
      target,
      mode: "blitz",
      generatedAt: new Date().toISOString(),
      success: result.success,
      blitz: {
        requests: store.getAuditLog(result.engagementId).filter((entry) =>
          String(entry.eventType ?? "").startsWith("BLITZ_"),
        ),
      },
      intel: result.intel ?? null,
      goals: result.goals ?? [],
      findings: {
        inMemoryReported: result.findings,
        persisted: persisted.length,
        reconciliation: reconcileFindings(result.allFindings ?? [], persisted),
        bySeverityPersisted: bySeverity,
      },
      phases: store.getPhases(result.engagementId).map((p) => ({ name: p.name, status: p.status })),
      degradations: result.degradations ?? [],
      auditLog: store.getAuditLog(result.engagementId),
    }
    const { mkdirSync, writeFileSync } = await import("node:fs")
    const { join } = await import("node:path")
    const { StoragePaths } = await import("../storage/paths")
    const bundleDir = StoragePaths.engagementDir(result.engagementId)
    mkdirSync(bundleDir, { recursive: true })
    const bundlePath = join(bundleDir, "audit-bundle.json")
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2), "utf-8")
    process.stderr.write(`✓ Audit bundle written: ${bundlePath}\n`)
  } catch (err) {
    process.stderr.write(`⚠ Could not write the audit bundle: ${(err as Error).message}\n`)
  }

  if (result.allFindings.length > 0 && (options?.writeReport ?? true)) {
    process.stdout.write(report + "\n")
  }

  return result
}
