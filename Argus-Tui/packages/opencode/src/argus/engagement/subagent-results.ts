import { execFile } from "node:child_process"
import { join } from "node:path"
import * as Log from "@opencode-ai/core/util/log"
import { PROJECT_ROOT } from "../shared/path"
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"

export interface SubagentResultInput {
  engagementId: string
  taskId: string
  parentSessionId?: string
  agent?: string
  objective?: string
  status: string
  output?: string
  error?: string
}

/**
 * Persist a subagent's final status and answer in the engagement database.
 * Best effort: a persistence failure is logged and never changes the child's
 * result returned to the parent.
 */
export function recordSubagentResult(input: SubagentResultInput): void {
  const engagementId = String(input.engagementId ?? "").trim()
  const taskId = String(input.taskId ?? "").trim()
  if (!engagementId || !taskId) return
  try {
    const workers = join(PROJECT_ROOT, "argus-workers")
    const env = buildIntelligenceEnv(process.env, workers)
    env.ARGUS_ENGAGEMENT_ID = engagementId
    const script = join(workers, "tools", "record_subagent_result.py")
    const child = execFile(
      resolveIntelligencePython(env, workers),
      [script, "--json"],
      { cwd: workers, env, timeout: 10_000, maxBuffer: 2 * 1024 * 1024 },
      (error) => {
        if (error) {
          Log.Default.warn("subagent result persistence failed", {
            task_id: taskId,
            engagement_id: engagementId,
            error: error.message,
          })
        }
      },
    )
    child.stdin?.end(
      JSON.stringify({
        engagement_id: engagementId,
        task_id: taskId,
        parent_session_id: input.parentSessionId ?? "",
        agent: input.agent ?? "",
        objective: input.objective ?? "",
        status: input.status,
        output: input.output ?? "",
        error: input.error ?? "",
      }),
    )
  } catch (error) {
    Log.Default.warn("subagent result persistence could not start", {
      task_id: taskId,
      error: error instanceof Error ? error.message : String(error),
    })
  }
}
