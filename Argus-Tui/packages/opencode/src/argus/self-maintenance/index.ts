/**
 * Non-disruptive autonomous self-maintenance.
 *
 * Public entry point for failure hooks: `reportInternalFailure()` is
 * best-effort and can be called from any failure path without awaiting, without
 * throwing and without blocking the TUI or the active engagement.
 */

import { randomUUID } from "node:crypto"
import { Log } from "@opencode-ai/core/util/log"
import { getRepairCoordinator, shutdownRepairCoordinator, type ObserveResult } from "./coordinator"
import { maybeStartAutonomousRepair } from "../repair/autonomous"
import { captureError, classifyFailure } from "./classification"
import { firstSourceLocation, redactSecrets, redactValue } from "./redaction"
import type { AgentFailureReport, RawFailure } from "./types"

const reportLog = Log.create({ service: "argus.failure-report" })

export { RepairCoordinator, getRepairCoordinator, resetRepairCoordinator, shutdownRepairCoordinator, OutOfProcessFixerDispatcher } from "./coordinator"
export type { ObserveResult, RepairCoordinatorOptions, FixerDispatcher, DispatchRequest, DispatcherHandle } from "./coordinator"
export { classifyFailure, captureError, isArgusDefect } from "./classification"
export { fingerprintFailure } from "./fingerprint"
export { classifyRepairRisk, isProtectedPath } from "./risk"
export { resolveTrustedSource, resolveTrustedSourceAsync } from "./source"
export { redactSecrets, redactStack, redactValue } from "./redaction"
export { runFixer, buildEscalation, candidateFilesFromFailure } from "./fixer"
export { createScriptedStrategy, loadStrategy, unavailableStrategy } from "./strategies"
export { submitEscalation, listEscalations, ESCALATION_AUDIT_EVENT } from "./authority"
export { notifyRepair, subscribeRepairNotices, buildNotice } from "./notify"
export type { RepairNotice, RepairNoticeKind } from "./notify"
export { recordRepairLesson, buildRepairLesson, isVerifiedRepair } from "./knowledge"
export type { KnowledgeResult, RepairLesson, RecordLessonOptions, SpecRunner } from "./knowledge"
export { EngagementRepairPersistence, MemoryRepairPersistence, SafeRepairPersistence, getRepairPersistence, resetRepairPersistence } from "./persistence"
export type { RepairPersistence } from "./persistence"
export * from "./types"

/**
 * Report a runtime failure. Best-effort: any exception raised inside failure
 * reporting is contained and never reaches the TUI or the active engagement.
 */
export function reportInternalFailure(raw: RawFailure): ObserveResult {
  try {
    const observed = getRepairCoordinator().observe(raw)
    // Milestone 5: if a genuine Argus defect is observed and autonomous repair is
    // enabled, start the isolated repair workflow in the background. Fire-and-
    // forget: it never blocks, throws into, or cancels the caller's execution.
    try {
      maybeStartAutonomousRepair(raw, observed)
    } catch {
      // best-effort; autonomous repair off or unavailable must not affect reporting
    }
    return observed
  } catch {
    return { repairId: null, ignored: true, reason: "observer-error" }
  }
}

/**
 * Best-effort shutdown of the process-wide repair coordinator. Never creates a
 * coordinator just to shut it down and never throws.
 */
export function shutdownSelfMaintenance(): void {
  try {
    shutdownRepairCoordinator()
  } catch {
    // Best-effort during process exit.
  }
}

/**
 * Build the complete, redacted failure report an agent publishes (programme
 * Part 4.2). Secrets and tokens are never returned or logged.
 */
export function buildAgentFailureReport(raw: RawFailure): AgentFailureReport {
  const captured = captureError(raw.error)
  const message = redactSecrets(captured.message, 2000)
  const stack = redactSecrets(captured.stack, 4000)
  const classification = classifyFailure({ errorType: captured.errorType, message, stack })
  const failureId = raw.failureId?.trim() || `fail-${randomUUID().slice(0, 12)}`
  const sourceLocation = raw.sourceLocation?.trim() || firstSourceLocation(stack) || undefined
  const logs = raw.logs ? redactSecrets(raw.logs, 4000) : undefined
  const rawEvidenceSessionId =
    raw.evidence && typeof raw.evidence.sessionId === "string" ? raw.evidence.sessionId.trim() : ""
  const sessionId = raw.sessionId?.trim() || rawEvidenceSessionId || undefined
  return {
    failureId,
    engagementId: raw.engagementId?.trim() || undefined,
    sessionId,
    parentTaskId: raw.parentTaskId?.trim() || undefined,
    childTaskId: raw.childTaskId?.trim() || undefined,
    agent: raw.agent,
    tool: raw.tool,
    component: raw.component,
    operation: raw.operation,
    failureCategory: raw.failureCategory ?? classification.category,
    classification,
    errorType: captured.errorType,
    errorMessage: message,
    timestamp: raw.timestamp ?? Date.now(),
    input: raw.input === undefined ? undefined : redactValue(raw.input),
    output: raw.output === undefined ? undefined : redactValue(raw.output),
    reproductionSteps: raw.reproductionSteps ? redactSecrets(raw.reproductionSteps, 2000) : undefined,
    expected: raw.expected ? redactSecrets(raw.expected, 1000) : undefined,
    actual: raw.actual ? redactSecrets(raw.actual, 1000) : undefined,
    logs,
    sourceLocation,
    blocking: raw.blocking === true,
  }
}

/**
 * Publish an agent failure report. Always returns the redacted report; a
 * genuine internal defect also enters the existing self-maintenance/repair
 * path (and launches autonomous repair only when enabled). A target or
 * security outcome is recorded as an investigation result, never a defect.
 */
export function reportAgentFailure(raw: RawFailure): {
  report: AgentFailureReport
  observed: ObserveResult
} {
  const report = buildAgentFailureReport(raw)
  reportLog.warn("agent failure report", {
    failureId: report.failureId,
    engagementId: report.engagementId,
    sessionId: report.sessionId,
    agent: report.agent,
    tool: report.tool,
    component: report.component,
    category: report.classification.category,
    errorType: report.errorType,
    blocking: report.blocking,
    sourceLocation: report.sourceLocation,
  })
  const observed = reportInternalFailure({
    ...raw,
    failureId: report.failureId,
    engagementId: report.engagementId,
    sessionId: report.sessionId,
    parentTaskId: report.parentTaskId,
    childTaskId: report.childTaskId,
    failureCategory: report.failureCategory,
    input: report.input,
    output: report.output,
    reproductionSteps: report.reproductionSteps,
    expected: report.expected,
    actual: report.actual,
    logs: report.logs,
    sourceLocation: report.sourceLocation,
    blocking: report.blocking,
  })
  return { report, observed }
}

/** Convenience wrapper for hooks that have a caught error and a component name. */
export function reportUnexpectedError(
  component: string,
  error: unknown,
  context: Omit<RawFailure, "component" | "error"> = {},
): ObserveResult {
  return reportInternalFailure({ component, error, ...context })
}
