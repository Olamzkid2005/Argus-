import { ReportGenerator, persistedReportOptions } from "../reporting/generator"
import { EngagementStore } from "../engagement/store"
import type { IEngagementStore } from "../engagement/types"
import { FindingAnalyzer } from "../engagement/finding-analyzer"
import { getLlmClient } from "../engagement/llm-client"
import { Feature, getFeatureFlags } from "../config/feature-flags"
import type { FindingAnalysis } from "../shared/types"
import type { ProgressCallback } from "../shared/progress"

export async function enhanceReportWithAnalysis(
  engagementId: string,
  onProgress?: ProgressCallback,
  injectedAnalyzer?: FindingAnalyzer,
  store?: IEngagementStore,
): Promise<FindingAnalysis[]> {
  const db = store ?? new EngagementStore()
  const findings = db.getFindings(engagementId)
  const analyzer = injectedAnalyzer ?? await (async () => {
    const { FindingAnalyzer: FA } = await import("../engagement/finding-analyzer")
    const { getLlmClient: getLLM } = await import("../engagement/llm-client")
    const llmClient = getLLM()
    return new FA(db, llmClient.isConfigured() ? llmClient : undefined)
  })()
  const hasLlm = analyzer.hasLlmClient()
  const CONCURRENCY = 3
  const results: FindingAnalysis[] = []
  let processed = 0

  for (let i = 0; i < findings.length; i += CONCURRENCY) {
    const batch = findings.slice(i, i + CONCURRENCY)

    // Emit progress before batch processing
    onProgress?.({
      type: "analysis_progress",
      current: processed,
      total: findings.length,
    })

    // Phase 4.5.6: Add a hard timeout per analysis call (blocker 43).
    // Without this, a single LLM hang blocks the entire report indefinitely.
    const ANALYSIS_TIMEOUT_MS = 60_000  // 60 seconds per finding
    const batchResults = await Promise.allSettled(
      batch.map(async (f) => {
        try {
          const result = await Promise.race([
            analyzer.analyze(f, []),
            new Promise<null>((_, reject) =>
              setTimeout(() => reject(new Error(`Analysis timed out after ${ANALYSIS_TIMEOUT_MS}ms for finding ${f.id}`)), ANALYSIS_TIMEOUT_MS)
            ),
          ])
          return result
        } catch (err) {
          console.warn(`Report analysis failed for finding ${f.id}: ${(err as Error).message}`)
          return null
        }
      })
    )
    for (const r of batchResults) {
      if (r.status === "fulfilled" && r.value) {
        results.push(r.value)
      } else if (r.status === "fulfilled" && !r.value) {
        console.warn("Analysis returned null for finding — LLM client may not be configured")
      } else if (r.status === "rejected") {
        console.warn("Analysis failed for finding:", r.reason)
      }
      processed++
    }

    // Rate-limit gap between batches (skip when no LLM client — all calls return instantly)
    if (hasLlm && i + CONCURRENCY < findings.length) {
      await new Promise((r) => setTimeout(r, 1000))
    }
  }

  // Final progress emission
  onProgress?.({ type: "analysis_progress", current: findings.length, total: findings.length })

  return results
}

export async function reportCommand(
  engagementId: string,
  format: "markdown" | "json" | "sarif" | "html" = "markdown",
  store?: IEngagementStore,
  onProgress?: ProgressCallback,
  useLLM?: boolean,
): Promise<string> {
  const db = store ?? new EngagementStore()
  const engagement = db.getEngagement(engagementId)

  if (!engagement) {
    return `Engagement not found: ${engagementId}`
  }

  const findings = db.getFindings(engagementId)
  const generator = new ReportGenerator()
  const contentOptions = persistedReportOptions(db, engagementId)

  const llmEnabled = useLLM ?? getFeatureFlags().isEnabled(Feature.LLM_FINDING_ANALYSIS)
  if (llmEnabled) {
    const llmClient = getLlmClient()
    const analyzer = new FindingAnalyzer(db, llmClient.isConfigured() ? llmClient : undefined)
    // Reuse the caller's store: a second EngagementStore would re-open the
    // same encrypted engagement and sweep/rewrite the .decrypted temp file,
    // stomping this store's open sqlite handle (disk I/O errors on writes).
    const analyses = await enhanceReportWithAnalysis(engagementId, onProgress, analyzer, db)
    generator.setAnalyses(analyses)
  }

      switch (format) {
    case "json":
      return generator.generateJSON(findings, engagementId, engagement.target, engagement.workflow, contentOptions)
    case "sarif":
      return generator.generateSARIF(findings, engagementId, engagement.target, engagement.workflow, contentOptions)
    case "html":
      return generator.generateHTML(findings, engagementId, engagement.target, engagement.workflow, contentOptions)
    default:
      return generator.generateMarkdown(findings, engagementId, engagement.target, engagement.workflow, contentOptions)
  }

}
