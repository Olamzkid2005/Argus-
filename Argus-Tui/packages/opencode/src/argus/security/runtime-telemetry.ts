/**
 * Runtime activity bridge from native TUI tool execution to the Python
 * investigation store.
 *
 * Native registry tools (and the shell egress gate) run in the TUI process,
 * so their execution never reached `investigation_activity`. The December 28
 * assessment performed extensive reconnaissance and exploitation while
 * `evaluate_investigation` reported `activity_count: 0`.
 *
 * This bridge records one activity row per native execution through the
 * existing supervision CLI (`argus-workers/tools/investigation_supervision.py
 * activity`). It is best effort and never blocks or fails a tool call.
 * Material progress stays tied to findings and verified outcomes recorded by
 * the worker/shim paths; a tool invocation is activity, not progress.
 */
import { spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

function projectRoot(): string {
  let dir = dirname(fileURLToPath(import.meta.url))
  for (let i = 0; i < 12; i++) {
    if (existsSync(join(dir, "argus-workers", "tools", "investigation_supervision.py"))) return dir
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return ""
}

export interface NativeToolActivity {
  /** Session-bound engagement id that owns and authorizes this tool run. */
  engagementId: string
  tool: string
  target?: unknown
  success: boolean
  error?: string
  /** "tool_call" by default; "blocked" for a policy denial. */
  kind?: string
  outcomeClass?: string
  responseClass?: string
  destinations?: string[]
}

/** Build the supervision activity payload for one native tool run. */
export function buildNativeActivityPayload(activity: NativeToolActivity): Record<string, unknown> | undefined {
  const engagementId = typeof activity.engagementId === "string" ? activity.engagementId.trim() : ""
  // No fallback to the process-global run context, `ARGUS_ENGAGEMENT_ID` or the
  // on-disk pointer: those are shared between sessions. An unattributed call
  // records nothing instead of attaching a stale engagement.
  if (!engagementId) return undefined
  const target = typeof activity.target === "string" ? activity.target : ""
  const kind = activity.kind ?? "tool_call"
  const outcomeClass =
    activity.outcomeClass ?? (activity.success ? "EXECUTION_COMPLETED" : "EXECUTION_FAILED")
  return {
    engagement_id: engagementId,
    kind,
    tool: activity.tool,
    endpoint: target,
    signature: `${activity.tool}:${target}:${outcomeClass}`,
    outcome_class: outcomeClass,
    response_class:
      activity.responseClass ?? (kind === "blocked" ? "policy_denied" : activity.success ? "" : "tool_failure"),
    material: false,
    payload: {
      source: "tui_native_tool",
      target,
      success: activity.success,
      unsuccessful: !activity.success || kind === "blocked",
      error: activity.error ? String(activity.error).slice(0, 300) : "",
      ...(activity.destinations?.length ? { destinations: activity.destinations } : {}),
    },
  }
}

/** Record one native tool execution in the supervision store (best effort). */
export function recordNativeToolActivity(activity: NativeToolActivity): void {
  try {
    const payload = buildNativeActivityPayload(activity)
    if (!payload) return
    const root = projectRoot()
    if (!root) return
    const script = join(root, "argus-workers", "tools", "investigation_supervision.py")
    const python = (process.env.ARGUS_PYTHON ?? "").trim() || "python3"
    const child = spawn(python, [script, "activity", "--json"], {
      cwd: join(root, "argus-workers"),
      env: process.env,
      stdio: ["pipe", "ignore", "ignore"],
    })
    child.on("error", () => {})
    child.stdin?.end(JSON.stringify(payload))
    child.unref()
  } catch {
    // Telemetry must never break the tool path.
  }
}
