/**
 * Cross-ledger task reconciliation at run start (C4).
 *
 * The TUI stores assessment tasks in the per-engagement SQLite database
 * (`assessment_tasks` / `task_executions`), while the Python coordination
 * runtime stores its tasks in `coord_tasks` (SQLite in local mode). This
 * module runs the Python reconciler (`coordination.ledger_reconciliation`) for
 * one engagement and returns its report so the runner can record per-phase
 * divergence (status, attempt count, terminal outcome) at run start.
 *
 * The reconciler is read-only. A failure to run it is returned, never hidden:
 * the caller records it as a diagnostic/audit entry.
 */
import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { join } from "node:path"
import { PROJECT_ROOT } from "../shared/path"
import { StoragePaths } from "../storage/paths"
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"

export interface LedgerReconciliationReport {
  engagement_id: string
  divergent: boolean
  tsqlite_count: number
  coordination_count: number
  matched_count: number
  in_sync_count: number
  divergence_count: number
  phase_divergence_count?: number
  divergences: Array<Record<string, unknown>>
  by_phase?: Array<Record<string, unknown>>
  comparisons?: Array<Record<string, unknown>>
  [key: string]: unknown
}

export interface LedgerReconciliationOutcome {
  ran: boolean
  skippedReason?: string
  report?: LedgerReconciliationReport
  error?: string
}

export function reconcileTaskLedgersAtRunStart(input: {
  engagementId: string
  engagementDbPath?: string
  timeoutMs?: number
  env?: Record<string, string>
  workers?: string
}): Promise<LedgerReconciliationOutcome> {
  const engagementId = String(input.engagementId ?? "").trim()
  if (!engagementId) {
    return Promise.resolve({ ran: false, skippedReason: "missing engagement id" })
  }
  if (process.env.ARGUS_AUTO_RECONCILE_TASKS === "0") {
    return Promise.resolve({ ran: false, skippedReason: "ARGUS_AUTO_RECONCILE_TASKS=0" })
  }
  const engagementDbPath = input.engagementDbPath ?? StoragePaths.engagementDbPath(engagementId)
  if (!engagementDbPath || !existsSync(engagementDbPath)) {
    return Promise.resolve({
      ran: false,
      skippedReason: `engagement database not found: ${engagementDbPath}`,
    })
  }
  const workers = input.workers ?? join(PROJECT_ROOT, "argus-workers")
  const env = input.env ?? buildIntelligenceEnv(process.env, workers)
  const argv = [
    "-m",
    "cli",
    "coordination",
    engagementId,
    "--reconcile-tasks",
    engagementDbPath,
    "--json",
  ]
  return new Promise((resolve) => {
    execFile(
      resolveIntelligencePython(env, workers),
      argv,
      {
        cwd: workers,
        env,
        encoding: "utf-8",
        timeout: input.timeoutMs ?? 15_000,
        maxBuffer: 8 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        if (!error) {
          try {
            const parsed = JSON.parse(out.trim()) as LedgerReconciliationReport
            if (parsed && typeof parsed === "object") {
              resolve({ ran: true, report: parsed })
              return
            }
          } catch {
            // fall through to the reported error below
          }
        }
        const detail = [
          error ? error.message : "task ledger reconciliation produced no JSON",
          typeof stderr === "string" && stderr.trim() ? stderr.trim().slice(0, 500) : "",
          out.trim() ? out.trim().slice(0, 500) : "",
        ]
          .filter(Boolean)
          .join("\n")
        resolve({ ran: false, error: detail || "task ledger reconciliation failed" })
      },
    )
  })
}
