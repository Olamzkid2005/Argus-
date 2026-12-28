/**
 * Durable collaboration lifecycle bridge for native TUI task sessions.
 *
 * The TUI task tool creates and runs subagent sessions. This helper keeps one
 * collaboration agent record (keyed to the session id) in sync with that
 * native lifecycle: creation/admission, running, completion, failure and
 * cancellation. Limits for creation are enforced atomically by the Python
 * DelegationAuthority, not by separate TypeScript depth/child checks.
 */
import { execFile } from "node:child_process"
import { join } from "node:path"
import { PROJECT_ROOT } from "../shared/path"
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"

export interface CollaborationLifecycleResult {
  success: boolean
  command?: string
  created?: boolean
  duplicate?: boolean
  ignored?: boolean
  agent_id?: string
  status?: string
  error?: string
  reason?: string
  cancelled?: string[]
  agent?: Record<string, unknown>
  [key: string]: unknown
}

export function callCollaborationLifecycle(
  command: string,
  payload: Record<string, unknown>,
  options?: { env?: Record<string, string>; timeoutMs?: number; workers?: string },
): Promise<CollaborationLifecycleResult> {
  const workers = options?.workers ?? join(PROJECT_ROOT, "argus-workers")
  const env = options?.env ?? buildIntelligenceEnv(process.env, workers)
  // The engagement id must come from the caller's validated binding (passed in
  // the payload). The ambient env var is not an identity source: propagation to
  // the child below is an explicit handoff of the payload's value, not a read.
  const engagementId = String(payload.engagement_id ?? "").trim()
  if (engagementId) env.ARGUS_ENGAGEMENT_ID = engagementId
  const script = join(workers, "tools", "collaboration_tool.py")
  const argv = [
    script,
    "--engagement-id",
    engagementId,
    "--lifecycle-command",
    command,
    "--arguments",
    JSON.stringify(payload),
  ]
  return new Promise((resolve, reject) => {
    const child = execFile(
      resolveIntelligencePython(env, workers),
      argv,
      {
        cwd: workers,
        env,
        encoding: "utf-8",
        // The Python store waits up to 15s for a SQLite write lock. The
        // process timeout must be larger, or a busy database looks like a
        // failed lifecycle update.
        timeout: options?.timeoutMs ?? 30_000,
        maxBuffer: 4 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "")
        try {
          const parsed = JSON.parse(out.trim()) as CollaborationLifecycleResult
          if (parsed && typeof parsed === "object") {
            resolve(parsed)
            return
          }
        } catch {
          // fall through to the error below
        }
        const detail = [
          error ? error.message : "collaboration lifecycle bridge produced no JSON",
          typeof stderr === "string" && stderr.trim() ? stderr.trim().slice(0, 500) : "",
        ]
          .filter(Boolean)
          .join("\n")
        reject(new Error(detail))
      },
    )
    child.stdin?.end()
  })
}

export interface DelegationCapacity {
  max_depth: number
  max_direct_children: number
  current_children: number
  remaining_direct_children: number
  /** False when this bound session has no collaboration record yet (e.g. a root
   *  coordinator before its first delegation, which creates the root record). */
  record_found: boolean
  /** Persisted authority depth of this session's agent record (the value the
   *  authority uses for `child_depth = parent.depth + 1`); null if no record. */
  depth: number | null
  remaining_depth: number | null
  config_source: string
}

/**
 * Read the effective delegation limits and current direct-child count from the
 * Python DelegationAuthority — the same configuration resolution and persisted
 * table the admission check uses. Read-only; returns undefined when it cannot
 * be retrieved so the caller renders capacity as unknown instead of assuming
 * zero children.
 */
export async function readDelegationCapacity(
  engagementId: string,
  sessionId: string,
  options?: { env?: Record<string, string>; timeoutMs?: number; workers?: string },
): Promise<DelegationCapacity | undefined> {
  if (!engagementId.trim() || !sessionId.trim()) return undefined
  try {
    const result = await callCollaborationLifecycle(
      "capacity",
      { engagement_id: engagementId, session_id: sessionId },
      { ...options, timeoutMs: options?.timeoutMs ?? 8_000 },
    )
    if (result?.success !== true) return undefined
    const maxDepth = Number(result.max_depth)
    const maxChildren = Number(result.max_direct_children)
    const current = Number(result.current_children)
    if (!Number.isFinite(maxDepth) || !Number.isFinite(maxChildren) || !Number.isFinite(current)) return undefined
    const rawDepth = result.depth
    const rawRemaining = result.remaining_depth
    const depth = typeof rawDepth === "number" && Number.isFinite(rawDepth) ? rawDepth : null
    const remainingDepth =
      typeof rawRemaining === "number" && Number.isFinite(rawRemaining) ? rawRemaining : null
    return {
      max_depth: maxDepth,
      max_direct_children: maxChildren,
      current_children: current,
      remaining_direct_children: Math.max(0, maxChildren - current),
      record_found: result.record_found === true,
      depth,
      remaining_depth: remainingDepth,
      config_source: String(result.config_source ?? ""),
    }
  } catch {
    return undefined
  }
}
