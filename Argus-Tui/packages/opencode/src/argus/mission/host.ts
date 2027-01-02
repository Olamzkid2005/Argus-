/**
 * Process-wide mission host for the Argus TUI/CLI.
 *
 * Holds the single MissionRuntime instance used by the `/mission` command and
 * wires its event sink to the session transcript. The TUI configures the
 * executor once (a real Free-flow `session.prompt` round-trip) and the host
 * keeps it across command invocations.
 */
import { MissionRuntime, type MissionRuntimeOptions } from "./runtime"
import { ProductionMissionIntelligence } from "./intelligence"
import type { MissionCycleExecutor, MissionCycleResult, MissionEvent, MissionRecord } from "./types"
import { formatMissionReport } from "./report"

export interface MissionNotify {
  notify?: (text: string, record?: MissionRecord) => void | Promise<void>
}

let runtime: MissionRuntime | undefined
let notify: MissionNotify["notify"]

function isTerminalEvent(kind: string): boolean {
  return (
    kind === "mission.completed" ||
    kind === "mission.timed_out" ||
    kind === "mission.blocked" ||
    kind === "mission.stopped" ||
    kind === "mission.failed"
  )
}

async function deliver(text: string, record: MissionRecord): Promise<void> {
  if (!notify) return
  // A terminal event can fire in the instant the session is returning to idle.
  // Retry the non-model notice instead of dropping the final report on a
  // transient busy rejection.
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      await notify(text, record)
      return
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 250 * (attempt + 1)))
    }
  }
}

function eventSink(event: MissionEvent, record: MissionRecord): void {
  if (!notify) return
  if (isTerminalEvent(event.kind)) {
    const report = record.report ?? undefined
    const text = report
      ? formatMissionReport(report)
      : `Mission ${record.id} reached ${record.status}: ${event.detail}`
    void deliver(text, record)
    return
  }
  if (event.kind === "mission.started" || event.kind === "mission.paused" || event.kind === "mission.resumed") {
    void deliver(`[mission ${record.id}] ${event.kind.replace("mission.", "")}: ${event.detail}`, record)
  }
  if (event.kind === "mission.blocked" || event.kind === "mission.stagnation") {
    void deliver(`[mission ${record.id}] ${event.detail}`, record)
  }
}

export function configureMissionHost(
  options: Partial<MissionRuntimeOptions> & {
    runtime?: MissionRuntime
    notify?: MissionNotify["notify"]
    reset?: boolean
  } = {},
): MissionRuntime {
  if (options.reset) {
    runtime = undefined
    notify = undefined
  }
  if (runtime && !options.runtime) {
    if (options.executor) runtime.setExecutor(options.executor)
    if (options.notify !== undefined) notify = options.notify
    else if (notify === undefined) notify = options.notify
    return runtime
  }
  if (options.notify !== undefined) notify = options.notify
  if (options.runtime) {
    runtime = options.runtime
    if (options.executor) runtime.setExecutor(options.executor)
    if (options.notify !== undefined) runtime.setEventSink(eventSink)
    return runtime
  }
  const intelligence = options.intelligence ?? new ProductionMissionIntelligence()
  runtime = new MissionRuntime({
      store: options.store,
      storeOptions: options.storeOptions,
      clock: options.clock,
      intelligence,
      config: options.config,
      executor: options.executor,
      workerId: options.workerId,
    eventSink: eventSink,
  })
  return runtime
}

export function getMissionRuntime(): MissionRuntime {
  return runtime ?? configureMissionHost()
}

export function setMissionExecutor(executor: MissionCycleExecutor | undefined): void {
  getMissionRuntime().setExecutor(executor)
}

export function setMissionNotify(sink: MissionNotify["notify"]): void {
  notify = sink
  // An injected runtime may have been configured before notifications existed;
  // attach the transcript sink so lifecycle events actually reach the session.
  if (runtime && sink) runtime.setEventSink(eventSink)
}

export function resetMissionHost(): void {
  runtime = undefined
  notify = undefined
}

export function missionCycleExecutorFromPrompt(
  prompt: (input: { sessionId: string; text: string; signal?: AbortSignal }) => Promise<{
    ok: boolean
    text?: string
    error?: string
    toolCalls?: Array<{ tool: string; signature: string; ok: boolean }>
    tokensEstimate?: number
    interrupted?: boolean
  }>,
): MissionCycleExecutor {
  return async (input): Promise<MissionCycleResult> => {
    const result = await prompt({ sessionId: input.sessionId, text: input.prompt, signal: input.signal })
    const interrupted = Boolean(result.interrupted || input.signal.aborted)
    if (!result.ok) {
      return {
        ok: false,
        error: result.error ?? "prompt cycle failed",
        ...(interrupted ? { interrupted: true } : {}),
      }
    }
    return {
      ok: true,
      text: result.text,
      ...(result.toolCalls ? { toolCalls: result.toolCalls } : {}),
      ...(typeof result.tokensEstimate === "number" ? { tokensEstimate: result.tokensEstimate } : {}),
      ...(interrupted ? { interrupted: true } : {}),
    }
  }
}
