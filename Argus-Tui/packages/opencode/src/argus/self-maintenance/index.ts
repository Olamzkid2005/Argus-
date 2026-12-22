/**
 * Non-disruptive autonomous self-maintenance.
 *
 * Public entry point for failure hooks: `reportInternalFailure()` is
 * best-effort and can be called from any failure path without awaiting, without
 * throwing and without blocking the TUI or the active engagement.
 */

import { getRepairCoordinator, shutdownRepairCoordinator, type ObserveResult } from "./coordinator"
import type { RawFailure } from "./types"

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
    return getRepairCoordinator().observe(raw)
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

/** Convenience wrapper for hooks that have a caught error and a component name. */
export function reportUnexpectedError(
  component: string,
  error: unknown,
  context: Omit<RawFailure, "component" | "error"> = {},
): ObserveResult {
  return reportInternalFailure({ component, error, ...context })
}
