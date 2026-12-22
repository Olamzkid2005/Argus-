/**
 * Out-of-process fixer worker entry.
 *
 * Spawned by the RepairCoordinator with the canonical process helper, this
 * script is the only place where repair git operations, source edits and test
 * execution happen. Nothing here runs inside the TUI or engagement process, so
 * a crash, timeout or kill of this process cannot affect the active session.
 *
 * Usage:  bun run fixer-worker.ts <request.json> <result.json>
 *         (request/result may also use "-" for stdin/stdout)
 */

import { readFileSync, writeFileSync } from "fs"
import { runFixer } from "./fixer"
import { loadStrategy } from "./strategies"
import { redactSecrets } from "./redaction"
import type { FailureEvent, FixerProgress, FixerResult } from "./types"

export interface FixerWorkerRequest {
  repairId: string
  attempt?: number
  attemptToken?: string
  failure: FailureEvent
  sourceRepo: string
  baseSha: string
  workRoot: string
  branchName?: string
  timeoutMs?: number
  strategyModule?: string
}

async function readJson(source: string): Promise<FixerWorkerRequest> {
  const raw = source === "-" ? await Bun.stdin.text() : readFileSync(source, "utf-8")
  return JSON.parse(raw) as FixerWorkerRequest
}

export async function runWorkerFromRequest(
  request: FixerWorkerRequest,
  deps: { signal?: AbortSignal; onProgress?: (p: FixerProgress) => void } = {},
): Promise<FixerResult> {
  try {
    const strategy = await loadStrategy(request.strategyModule)
    const result = await runFixer(
      {
        repairId: request.repairId,
        failure: request.failure,
        sourceRepo: request.sourceRepo,
        baseSha: request.baseSha,
        workRoot: request.workRoot,
        branchName: request.branchName,
        timeoutMs: request.timeoutMs,
        signal: deps.signal,
        strategy,
        onProgress: deps.onProgress,
      },
      {},
    )
    return { ...result, attemptToken: request.attemptToken }
  } catch (error) {
    return {
      outcome: "failed",
      error: redactSecrets(error instanceof Error ? error.message : String(error), 500),
    }
  }
}

async function main(): Promise<void> {
  const [, , requestPath, resultPath] = process.argv
  const controller = new AbortController()
  process.on("SIGTERM", () => controller.abort())
  process.on("SIGINT", () => controller.abort())

  let result: FixerResult
  try {
    if (!requestPath) {
      result = { outcome: "failed", error: "missing request path" }
    } else {
      const request = await readJson(requestPath)
      result = await runWorkerFromRequest(request, { signal: controller.signal })
    }
  } catch (error) {
    result = { outcome: "failed", error: redactSecrets(error instanceof Error ? error.message : String(error), 500) }
  }

  const payload = JSON.stringify(result)
  try {
    if (resultPath && resultPath !== "-") writeFileSync(resultPath, payload, "utf-8")
    else process.stdout.write(payload)
  } catch {
    process.stdout.write(payload)
  }
}

if (import.meta.main) {
  void main()
}
