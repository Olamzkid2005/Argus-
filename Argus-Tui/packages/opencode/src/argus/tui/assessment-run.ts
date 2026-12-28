/**
 * TUI adapter for the single assessment service.
 *
 * Structured ProgressEvents go to the scan store; plain progress strings go to
 * the scan log. Assessment output never reaches session.prompt, so a scan can
 * not turn into a coding-agent conversation.
 *
 * Two concurrency rules live here:
 *   - single-flight per target/engagement, so a duplicate submission cannot
 *     start a second run or a second engagement;
 *   - a cooperative stop flag checked by the runner at each phase boundary.
 */

import * as Log from "@opencode-ai/core/util/log"
import {
  runAssessment,
  type AssessmentDeps,
  type AssessmentEngagement,
  type AssessmentRequest,
} from "../assessment/service"
import type { WorkflowRunResult } from "../workflow-runner"
import { navigateTo } from "./navigator"
import { ReportGenerator, persistedReportOptions } from "../reporting/generator"
import { EngagementStore } from "../engagement/store"
import { appendLog, completeScan, handleProgressEvent, initScan, setPlannerModel, setTotalFindings } from "./scan-store"
import { reportInternalFailure } from "../self-maintenance"

export type TuiAssessmentStatus = "completed" | "partial" | "stopped" | "failed"

/**
 * Append a breadcrumb to `<data dir>/tui-assessment-trace.log`.
 *
 * The TUI once finished every phase and then never drew the terminal line: the
 * transcript stopped mid-assessment while the engagement database kept moving.
 * A file survives a frozen renderer, so the next run says where it stopped.
 */
function makeTrace(): (line: string) => void {
  const { appendFileSync } = require("node:fs") as typeof import("node:fs")
  const { join } = require("node:path") as typeof import("node:path")
  const { homedir } = require("node:os") as typeof import("node:os")
  const dir = process.env["ARGUS_DATA_DIR"] || join(homedir(), ".argus")
  const file = join(dir, "tui-assessment-trace.log")
  return (line: string) => {
    try {
      appendFileSync(file, `${new Date().toISOString()} ${line}\n`)
    } catch {
      // Tracing must never break an assessment.
    }
  }
}

/**
 * Stray stderr used to be redirected here, into a private
 * `<data dir>/tui-stderr.log`, by replacing `process.stderr.write` at module
 * load. That made two systems own the same channel: it silently overwrote the
 * TUI log capture, so planner and approval output stopped reaching the central
 * log, and it wrote raw text that never passed through redaction.
 *
 * The channel now has exactly one owner (`cli/cmd/tui/util/log-capture.ts`),
 * which records every stderr line in the normal log file. This module states
 * the invariant once per process so a reintroduced override shows up in the
 * log next to the lines it swallows.
 */
const assessmentLog = Log.create({ service: "argus.assessment" })
if (process.env.ARGUS_MODE === "1") {
  assessmentLog.debug("stderr is owned by the TUI log capture", { sink: "dev.log" })
}

export interface TuiAssessmentOutcome {
  result: WorkflowRunResult
  engagementId: string
  status: TuiAssessmentStatus
}

export type TuiAssessmentOptions = AssessmentDeps & {
  /** Skip navigating to the scan route (tests, headless callers). */
  navigate?: boolean
  /**
   * Called when the assessment's engagement is created or reused. The prompt
   * uses it to bind the engagement to the originating session (Session.metadata),
   * which is the authoritative identity tools resolve from.
   */
  onEngagement?: (engagement: AssessmentEngagement) => void | Promise<void>
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function runKey(request: AssessmentRequest): string {
  return request.engagementId ?? request.target.trim().toLowerCase()
}

interface Control {
  stop: boolean
}

const controls = new Map<string, Control>()
const inFlight = new Map<string, Promise<TuiAssessmentOutcome>>()

/**
 * Request a cooperative stop at the next phase boundary. With no target, every
 * running assessment is asked to stop. Returns true when at least one run was
 * actually running.
 */
export function requestAssessmentStop(target?: string): boolean {
  const key = target?.trim().toLowerCase()
  let requested = false
  for (const [id, control] of controls) {
    if (key && id !== key) continue
    control.stop = true
    requested = true
  }
  return requested
}

export function isAssessmentRunning(target?: string): boolean {
  if (target === undefined) return controls.size > 0
  return controls.has(target.trim().toLowerCase())
}

/**
 * Stop assessments and close every open engagement during TUI shutdown.
 *
 * A quit must not orphan the assessment in the background. Requesting a stop
 * lets an in-flight run reach its phase boundary and write INTERRUPTED; the
 * short grace period avoids hanging the exit on a wedged phase. Any row still
 * open after that is closed explicitly, because the process is about to
 * disappear and no later status write can happen.
 */
export async function shutdownTuiAssessments(graceMs = 2000): Promise<string[]> {
  requestAssessmentStop()
  const runs = Array.from(new Set(inFlight.values()))
  if (runs.length > 0) {
    await Promise.race([
      Promise.allSettled(runs).then(() => undefined),
      new Promise<void>((resolve) => setTimeout(resolve, graceMs)),
    ])
  }

  let closed: string[] = []
  try {
    const { EngagementStore } = await import("../engagement/store")
    const store = new EngagementStore()
    closed = store.closeOpenEngagements("Argus exited before the assessment completed")
    store.close()
  } catch {
    // Best-effort: shutdown must not fail because the store is unavailable.
  }
  return closed
}

export function runTuiAssessment(
  request: AssessmentRequest,
  options: TuiAssessmentOptions = {},
): Promise<TuiAssessmentOutcome> {
  const key = runKey(request)
  const existing = inFlight.get(key)
  if (existing) return existing

  const run = executeTuiAssessment(request, options, key).finally(() => {
    inFlight.delete(key)
    controls.delete(key)
  })
  inFlight.set(key, run)
  return run
}

async function executeTuiAssessment(
  request: AssessmentRequest,
  options: TuiAssessmentOptions,
  key: string,
): Promise<TuiAssessmentOutcome> {
  const control: Control = { stop: false }
  controls.set(key, control)

  let engagementId = request.engagementId ?? ""
  let partial = false
  // Serialize progress so the terminal `completeScan` cannot be overtaken by an
  // in-flight `scan_complete` event and flip a failure back to "completed".
  let queue: Promise<void> = Promise.resolve()
  const enqueue = (work: () => void | Promise<void>) => {
    queue = queue.then(work).catch(() => {})
  }
  const trace = makeTrace()

  let result: WorkflowRunResult
  try {
    result = await runAssessment(
      { ...request, shouldStop: () => control.stop },
      {
        async onEngagement(engagement) {
          engagementId = engagement.id
          initScan(engagement.target, engagement.id)
          if (request.model) setPlannerModel(request.model, `ARGUS_PLANNER_MODEL=${request.model}`)
          if (options.navigate !== false) {
            navigateTo({ type: "scan", target: engagement.target, engagementId: engagement.id })
          }
          // The assessment id lives in the TypeScript store; the session-binding
          // authority validates against the Python store. Register the same id
          // there first so an ENG-* assessment engagement can be bound. Failure
          // aborts: an unregistered engagement must not be silently left
          // unbound.
          const { registerRunEngagement } = await import("../engagement/run-context")
          const registered = registerRunEngagement(engagement.id, engagement.target)
          if (!registered.ok) {
            throw new Error(
              `could not register engagement ${engagement.id} for the session binding: ${registered.error ?? "unknown error"}`,
            )
          }
          // Awaited: the assessment must not proceed past the engagement
          // boundary unless the originating session was actually bound. A
          // binding failure propagates out of runAssessment to the caller.
          await options.onEngagement?.(engagement)
        },
        onProgress(event) {
          if (typeof event !== "string") {
            if (event.type === "phase_error" || (event.type === "phase_complete" && event.status === "PARTIAL")) {
              partial = true
            }
          }
          enqueue(() => {
            trace(typeof event === "string" ? `log ${event.slice(0, 80)}` : `event ${event.type}`)
            return typeof event === "string" ? appendLog(event) : handleProgressEvent(event, engagementId || undefined)
          })
        },
      },
      { runner: options.runner, switchModel: options.switchModel },
    )
  } catch (error) {
    await queue
    completeScan("failed")
    appendLog(`Assessment failed: ${message(error)}`)
    // Best-effort internal defect reporting; never blocks or throws, and the
    // assessment error itself is still rethrown to the caller unchanged.
    reportInternalFailure({
      component: "argus.tui.assessment-run",
      error,
      operation: "runAssessment",
      engagementId: engagementId || undefined,
    })
    throw error
  }

  // Diagnostic breadcrumb: a run can finish its phases and still never reach
  // the terminal line (the screen froze mid-assessment once and the marker was
  // never drawn), so record the boundary in the data directory next to the
  // engagement it belongs to.
  trace("runAssessment returned")
  await queue
  trace("progress queue drained")
  if (!engagementId) engagementId = result.engagementId

  // A run that skipped or failed steps is not a clean pass: the scan view and
  // the terminal line must say so, otherwise degraded coverage reads as a
  // complete assessment with suspiciously few findings.
  const degradedSteps = result.degradations?.length ?? 0
  const degraded = degradedSteps > 0
  const status: TuiAssessmentStatus = result.stopped
    ? "stopped"
    : !result.success
      ? "failed"
      : partial || degraded
        ? "partial"
        : "completed"

  // The CLI adapter always leaves a markdown report on disk; the TUI used to
  // stop at the rendered dashboard, so a finished TUI assessment had no
  // artifact to read afterwards. Write the same file here (no stdout: that
  // would paint over the view).
  let reportPath: string | undefined
  if (status !== "failed" && engagementId) {
    try {
      const generator = new ReportGenerator()
      const markdown = generator.generateMarkdown(
        result.allFindings,
        engagementId,
        request.target,
        "assessment",
        persistedReportOptions(new EngagementStore(), engagementId),
      )
      reportPath = generator.writeArtifact(engagementId, markdown, "markdown")
      trace(`report written ${reportPath}`)
    } catch (error) {
      appendLog(`Could not write the report artifact: ${message(error)}`)
      trace(`report write failed: ${message(error)}`)
    }
  }

  // Phase counts overlap (one finding can be reported by several phases), so
  // the dashboard total read higher than the report: 119 vs the 43 deduplicated
  // findings in the artifact. Once the run is over the authoritative number is
  // the one the report and the terminal line print.
  setTotalFindings(result.findings)
  completeScan(status)
  trace(`completeScan(${status})`)
  if (reportPath) appendLog(`Report written: ${reportPath}`)
  if (status === "failed") appendLog(`Assessment failed: ${result.error ?? "unknown error"}`)
  if (status === "partial") appendLog("Assessment finished with partial coverage")
  if (degraded) appendLog(`Assessment finished with ${degradedSteps} degraded step(s)`)
  if (status === "stopped") appendLog("Assessment stopped at a phase boundary")
  // Every other outcome prints a terminal line; a clean finish used to print
  // nothing, so anything watching the log for a completion marker (the Gate A
  // harness, an operator reading the transcript) saw the run hang forever even
  // though the scan dashboard had already flipped to COMPLETED.
  const breakdown = `${result.critical} critical, ${result.high} high, ${result.medium} medium`
  const summary = `Assessment complete — ${result.findings} finding(s) (${breakdown})`
  if (status === "completed") appendLog(summary)

  // Also write the terminal line to the terminal itself. The scan screen is a
  // rendered view: when its render loop stops (observed: the screen froze after
  // a mid-run approval while the assessment kept going), a log line that only
  // exists in that view is never drawn and the run looks hung. A line on the
  // terminal is the operator's guarantee that the run ended and how.
  const terminalLine =
    status === "completed"
      ? summary
      : status === "partial"
        ? `Assessment finished — partial coverage${degraded ? ` (${degradedSteps} degraded step(s))` : ""} (${result.findings} finding(s): ${breakdown})`
        : status === "stopped"
          ? `Assessment stopped at a phase boundary (${result.findings} finding(s))`
          : `Assessment failed: ${result.error ?? "unknown error"}`
  process.stderr.write(`\n${terminalLine}\n`)
  trace("terminal line written")

  return { result, engagementId, status }
}
