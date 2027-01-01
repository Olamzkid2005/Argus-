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
import { buildIntelligenceEnv, resolveIntelligencePython } from "../../tool/argus-intelligence"
import { EngagementStore } from "../engagement/store"

let _telemetryStore: EngagementStore | undefined
function telemetryStore(): EngagementStore {
  if (!_telemetryStore) _telemetryStore = new EngagementStore()
  return _telemetryStore
}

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
  /** Wall-clock duration of the tool call in milliseconds, when known. */
  durationMs?: number
  /** Normalized target type (url, host, domain, ip, path, unknown). */
  targetType?: string
  /** Tool capability category (recon, scan, exploit, verify, ...). */
  capability?: string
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

export interface SupervisionProcessContext {
  root: string
  workers: string
  python: string
  script: string
  env: Record<string, string>
}

/**
 * Resolve the interpreter and environment for a Python supervision child.
 *
 * The old telemetry path spawned a bare `python3` with the raw TUI
 * environment. In a normal install that interpreter lacks the worker
 * dependencies (or `ARGUS_DATA_DIR`/DB settings are filtered differently from
 * the bridge), so activity silently never landed and the free-flow supervisor
 * reported `activity_count: 0`. This uses the same worker-aware environment
 * and interpreter resolution as the intelligence/supervision bridges.
 */
export function supervisionProcessContext(
  root: string = projectRoot(),
  parentEnv: NodeJS.ProcessEnv = process.env,
): SupervisionProcessContext | undefined {
  if (!root) return undefined
  const workers = join(root, "argus-workers")
  const script = join(workers, "tools", "investigation_supervision.py")
  if (!existsSync(script)) return undefined
  const env = buildIntelligenceEnv(parentEnv, workers)
  return {
    root,
    workers,
    python: resolveIntelligencePython(env, workers),
    script,
    env,
  }
}

/** Send one activity payload to the Python supervision store (best effort). */
export function dispatchSupervisionActivity(payload: Record<string, unknown>): void {
  try {
    const context = supervisionProcessContext()
    if (!context) return
    const child = spawn(context.python, [context.script, "activity", "--json"], {
      cwd: context.workers,
      env: context.env,
      stdio: ["pipe", "ignore", "ignore"],
    })
    child.on("error", () => {})
    child.stdin?.end(JSON.stringify(payload))
    child.unref()
  } catch {
    // Telemetry must never break the tool path.
  }
}

/** Record one native tool execution in the supervision store (best effort). */
export function recordNativeToolActivity(activity: NativeToolActivity): void {
  const payload = buildNativeActivityPayload(activity)
  if (!payload) return
  dispatchSupervisionActivity(payload)
  // Persist the execution to the engagement's tool_execution_log so tool
  // activity can be reconstructed locally (was write-only schema, F-07).
  try {
    const target = typeof activity.target === "string" ? activity.target : ""
    const targetType =
      activity.targetType ??
      (/^https?:\/\//i.test(target) ? "url" : /^[\d.]+$/.test(target) ? "ip" : target ? "host" : "unknown")
    telemetryStore().recordToolExecution({
      engagementId: payload.engagement_id as string,
      toolName: activity.tool,
      targetType,
      capability: activity.capability ?? "",
      succeeded: Boolean(activity.success) && activity.kind !== "blocked",
      durationMs: activity.durationMs ?? 0,
      target,
      outcomeClass: String(payload.outcome_class ?? ""),
      error: activity.error ? String(activity.error) : "",
    })
  } catch {
    // Tool execution logging must never break the tool path.
  }
}
