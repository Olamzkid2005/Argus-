/**
 * Thin TypeScript bridge to the existing Python supervision services.
 *
 * Used by the free-flow path to record tool failures (so the next brief can
 * replan) and to mirror the session Todo list into engagement-scoped durable
 * storage. Reuses investigation_supervision.py; no new service or store.
 */
import { execFile } from "node:child_process"
import { join } from "node:path"
import { PROJECT_ROOT } from "../shared/path"
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"

export interface SupervisionBridgeResult {
  [key: string]: unknown
}

export function callInvestigationSupervision(
  command: string,
  payload: Record<string, unknown>,
  options?: { env?: Record<string, string>; timeoutMs?: number; workers?: string },
): Promise<SupervisionBridgeResult> {
  const workers = options?.workers ?? join(PROJECT_ROOT, "argus-workers")
  const env = options?.env ?? buildIntelligenceEnv(process.env, workers)
  const engagementId = String(payload.engagement_id ?? "").trim()
  if (engagementId) env.ARGUS_ENGAGEMENT_ID = engagementId
  const script = join(workers, "tools", "investigation_supervision.py")
  const argv = [script, command, "--json"]
  const db = String(payload.db_path ?? "").trim()
  if (db) argv.push("--db", db)
  return new Promise((resolve, reject) => {
    const child = execFile(
      resolveIntelligencePython(env, workers),
      argv,
      {
        cwd: workers,
        env,
        encoding: "utf-8",
        timeout: options?.timeoutMs ?? 15_000,
        maxBuffer: 4 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        try {
          const parsed = JSON.parse(out.trim()) as SupervisionBridgeResult
          if (parsed && typeof parsed === "object" && !parsed.error) {
            resolve(parsed)
            return
          }
          if (parsed && typeof parsed === "object" && parsed.error) {
            reject(new Error(String(parsed.error)))
            return
          }
        } catch {
          // fall through to the error below
        }
        const detail = [
          error ? error.message : "supervision bridge produced no JSON",
          typeof stderr === "string" && stderr.trim() ? stderr.trim().slice(0, 500) : "",
        ]
          .filter(Boolean)
          .join("\n")
        reject(new Error(detail))
      },
    )
    child.stdin?.end(JSON.stringify(payload))
  })
}

export interface FreeflowToolFailureInput {
  engagementId: string
  sessionId: string
  tool: string
  target?: string
  error?: string
  endpoint?: string
  agent?: string
}

/** Record an unavailable/failing tool call so the next brief replans. */
export async function recordFreeflowToolFailure(
  input: FreeflowToolFailureInput,
  options?: { env?: Record<string, string>; timeoutMs?: number; workers?: string },
): Promise<SupervisionBridgeResult> {
  if (!input.engagementId.trim()) return { recorded: false, reason: "no engagement" }
  const errorText = String(input.error ?? "").trim().slice(0, 1000)
  return callInvestigationSupervision(
    "tool-call",
    {
      engagement_id: input.engagementId,
      task_id: input.sessionId,
      tool: input.tool,
      endpoint: input.endpoint || input.target || "",
      error: errorText || "tool unavailable or failed",
      outcome_class: "EXECUTION_FAILED",
      response_class: "tool_failure",
      unsuccessful: true,
      payload: { session_id: input.sessionId, agent: input.agent ?? "" },
    },
    options,
  )
}

export interface FreeflowToolOutcomeInput extends FreeflowToolFailureInput {
  /** Whether the engagement tool completed successfully. */
  success: boolean
}

/**
 * Record one engagement-bound free-flow tool outcome (success or failure) so
 * progress evaluation and the next brief see every tool the model invoked,
 * not only unavailable/failing ones.
 */
export async function recordFreeflowToolOutcome(
  input: FreeflowToolOutcomeInput,
  options?: { env?: Record<string, string>; timeoutMs?: number; workers?: string },
): Promise<SupervisionBridgeResult> {
  if (!input.engagementId.trim()) return { recorded: false, reason: "no engagement" }
  const errorText = String(input.error ?? "").trim().slice(0, 1000)
  return callInvestigationSupervision(
    "tool-call",
    {
      engagement_id: input.engagementId,
      task_id: input.sessionId,
      tool: input.tool,
      endpoint: input.endpoint || input.target || "",
      outcome_class: input.success ? "EXECUTION_COMPLETED" : "EXECUTION_FAILED",
      response_class: input.success ? "" : "tool_failure",
      unsuccessful: !input.success,
      error: input.success ? "" : errorText || "tool unavailable or failed",
      payload: {
        session_id: input.sessionId,
        agent: input.agent ?? "",
        success: input.success,
        source: "freeflow_tool",
      },
    },
    options,
  )
}

export interface DurableTaskItem {
  content: string
  status?: string
  priority?: string
}

/** Mirror the in-session todo list into engagement-scoped durable storage. */
export async function syncFreeflowTasks(
  input: {
    engagementId: string
    sessionId: string
    items: DurableTaskItem[]
    agentId?: string
    replace?: boolean
    source?: string
  },
  options?: { env?: Record<string, string>; timeoutMs?: number; workers?: string },
): Promise<SupervisionBridgeResult> {
  if (!input.engagementId.trim()) return { synced: false, reason: "no engagement" }
  const items = Array.isArray(input.items)
    ? input.items
        .filter((item) => item && typeof item.content === "string" && item.content.trim())
        .slice(0, 100)
        .map((item) => ({
          content: item.content.trim().slice(0, 1000),
          status: item.status ?? "pending",
          priority: item.priority ?? "medium",
        }))
    : []
  return callInvestigationSupervision(
    "freeflow-task-sync",
    {
      engagement_id: input.engagementId,
      session_id: input.sessionId,
      agent_id: input.agentId ?? "",
      items,
      replace: input.replace === true,
      source: input.source ?? "todo",
    },
    options,
  )
}
