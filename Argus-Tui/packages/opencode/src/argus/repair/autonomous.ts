/**
 * Milestone 5 — autonomous repair trigger (review finding 9).
 *
 * Wires the repair workflow into the real failure-reporting path
 * (`reportInternalFailure`). It runs INDEPENDENTLY of the original
 * investigation: the trigger is strictly fire-and-forget, never rejects into the
 * caller, never blocks or cancels the engagement. It is off by default
 * (`ARGUS_AUTONOMOUS_REPAIR=1` enables it), so ordinary runs and tests are
 * unaffected.
 */
import { execFile } from "node:child_process"
import { mkdirSync } from "node:fs"
import path from "node:path"
import os from "node:os"
import { PROJECT_ROOT } from "../shared/path"
import type { ObserveResult } from "../self-maintenance/index"
import type { RawFailure } from "../self-maintenance/types"
import { classifyRepairFailure, type RepairFailureReport } from "./workflow"
import { orchestrateRepair, type OrchestrationDeps, type OrchestrationResult } from "./orchestrate"
import { redactSecrets, redactValue } from "../self-maintenance/redaction"
import { buildNotice, notifyRepair } from "../self-maintenance/notify"
import { getRepairPersistence } from "../self-maintenance/persistence"
import type { RepairRecord, RepairStatus, RepairVerification } from "../self-maintenance/types"

export interface RepairTriggerTarget {
  repo: string
  protectedRoot: string
  baseSha: string
  root: string
}

/** Reports of repairs started from the failure path, newest last. */
const started: Array<Promise<OrchestrationResult>> = []
let lastTarget: RepairTriggerTarget | undefined

export function setRepairTriggerTarget(target: RepairTriggerTarget | undefined): void {
  lastTarget = target
}

export function inFlightRepairs(): ReadonlyArray<Promise<OrchestrationResult>> {
  return started
}

export async function drainRepairs(): Promise<OrchestrationResult[]> {
  return Promise.all(started)
}

export function resetRepairTrigger(): void {
  started.length = 0
  lastTarget = undefined
}

function gitHead(repo: string): Promise<string | undefined> {
  return new Promise((resolve) => {
    execFile("git", ["rev-parse", "HEAD"], { cwd: repo, timeout: 10_000 }, (error, stdout) => {
      resolve(error ? undefined : String(stdout).trim() || undefined)
    })
  })
}

/** Derive the report the classifier expects from a raw failure observation. */
export function reportFromFailure(raw: RawFailure, observed: ObserveResult): RepairFailureReport {
  const error = raw.error instanceof Error ? raw.error : new Error(String(raw.error))
  return {
    failureId: observed.repairId ?? `fail-${Date.now()}`,
    component: raw.component,
    operation: raw.operation,
    tool: raw.tool,
    agent: raw.agent,
    engagementId: raw.engagementId,
    sessionId:
      typeof raw.evidence?.sessionId === "string" ? (raw.evidence.sessionId as string) : undefined,
    errorType: error.name || "Error",
    message: redactSecrets(error.message ?? "", 400),
    stack: error.stack,
    expected: typeof raw.expected === "string" ? raw.expected : undefined,
    observed: typeof raw.actual === "string" ? raw.actual : undefined,
    reproductionSteps: typeof raw.reproductionSteps === "string" ? raw.reproductionSteps : undefined,
    blocking: raw.blocking === true,
  }
}

/**
 * Called from reportInternalFailure after a failure is observed. Returns
 * immediately; any repair runs in the background. Failures here are swallowed so
 * they never reach the caller's execution path.
 */
export function maybeStartAutonomousRepair(raw: RawFailure, observed: ObserveResult): void {
  if (process.env.ARGUS_AUTONOMOUS_REPAIR !== "1") return
  if (observed.ignored || !observed.repairId) return
  const report = reportFromFailure(raw, observed)
  const classification = classifyRepairFailure(report)
  if (!classification.eligible) return

  const repo = lastTarget?.repo ?? PROJECT_ROOT
  const root = lastTarget?.root ?? path.join(os.tmpdir(), "argus-repairs")
  const protectedRoot = lastTarget?.protectedRoot ?? repo

  notifyRepair(
    buildNotice(
      "repair_started",
      report.failureId,
      `Repair started for ${report.component ?? "Argus"}: ${report.message}`,
    ),
  )

  const task = (async (): Promise<OrchestrationResult> => {
    let result: OrchestrationResult
    try {
      const baseSha = lastTarget?.baseSha ?? (await gitHead(repo)) ?? ""
      if (!baseSha) {
        result = { started: false, classification, attempts: [], decision: "abandon", error: "no base commit" }
      } else {
        mkdirSync(root, { recursive: true })
        const deps: OrchestrationDeps = defaultDeps()
        result = await orchestrateRepair({ report, repo, protectedRoot, baseSha, root, deps })
      }
    } catch (error) {
      result = {
        started: false,
        classification,
        attempts: [],
        decision: "abandon",
        error: error instanceof Error ? error.message : String(error),
      }
    }
    recordRepairOutcome(report, result)
    return result
  })()
  started.push(task)
  void task.catch(() => undefined)
}

/**
 * Persist the repair outcome and notify the UI/coordinator. A verified repair
 * stays explicitly unmerged and `await_user_approval`; nothing here merges,
 * pushes or tags.
 */
export function recordRepairOutcome(report: RepairFailureReport, result: OrchestrationResult): void {
  const repairId = report.failureId
  const last = result.attempts.at(-1)
  const verifier = result.verification ?? last?.verification
  const verified = result.decision === "await_user_approval"
  const verdict = verifier?.verdict
  const status: RepairStatus = verified
    ? "AWAITING_INTEGRATION"
    : result.decision === "abandon" &&
        (verdict === "REJECTED" || verdict === "INSUFFICIENT_EVIDENCE")
      ? "REJECTED"
      : result.started || result.error
        ? "FAILED"
        : "CLASSIFIED"
  try {
    const persistence = getRepairPersistence()
    const existing = persistence.getRecord(repairId)
    const now = Date.now()
    const verification: RepairVerification | undefined = verifier
      ? {
          reproduced: verifier.verdict === "VERIFIED" || verifier.verdict === "VERIFIED_WITH_LIMITATIONS",
          checks: (verifier.testsRun ?? []).map((test) => ({
            name: redactSecrets(test.name, 200),
            command: redactSecrets(test.name, 200),
            exitCode: test.passed ? 0 : 1,
            passed: test.passed,
          })),
          rejectedReason: result.error
            ? redactSecrets(result.error, 500)
            : verifier.verdict === "REJECTED" || verifier.verdict === "INSUFFICIENT_EVIDENCE"
              ? redactSecrets(verifier.reasons?.join("; ") || "rejected by verifier", 500)
              : undefined,
          verdict: verifier.verdict,
          reasons: verifier.reasons?.map((reason) => redactSecrets(reason, 500)),
          candidateCommit: verifier.candidateCommit,
          checkedCommit: verifier.checkedCommit,
        }
      : existing?.verification
    const record: RepairRecord = {
      id: repairId,
      failureId: existing?.failureId ?? report.failureId,
      fingerprint: existing?.fingerprint ?? repairId,
      engagementId: report.engagementId ?? existing?.engagementId,
      runId: existing?.runId,
      component: report.component ?? existing?.component,
      errorType: report.errorType ?? existing?.errorType,
      status,
      sourceRepo: result.workspace?.repo ?? existing?.sourceRepo,
      baseSha: result.workspace?.baseSha ?? existing?.baseSha,
      repairBranch: result.workspace?.branch ?? existing?.repairBranch,
      worktreePath: result.workspace?.worktree ?? existing?.worktreePath,
      rootCause: redactSecrets(last?.handover?.rootCause ?? existing?.rootCause ?? "", 1000) || undefined,
      changedFiles: last?.handover?.changedFiles ?? existing?.changedFiles ?? [],
      regressionTests: last?.handover?.regressionTests ?? existing?.regressionTests ?? [],
      verification,
      commitSha: last?.handover?.repairCommit ?? existing?.commitSha,
      coordinatorDecision: result.decision,
      finalOutcome: verified
        ? `await_user_approval${verdict ? `:${verdict}` : ""}`
        : result.decision === "abandon"
          ? `abandoned${verdict ? `:${verdict}` : ""}`
          : result.decision,
      occurrences: existing?.occurrences ?? 1,
      attempts: Math.max(existing?.attempts ?? 0, result.attempts.length),
      ownerPid: process.pid,
      lastError: result.error ? redactSecrets(result.error, 500) : undefined,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      dispatchedAt: existing?.dispatchedAt ?? now,
      completedAt: now,
    }
    persistence.saveRecord(record)
    persistence.appendEvent(
      repairId,
      verified ? "verification_verified" : "repair_finished",
      verified
        ? `Verifier verdict ${verdict ?? "unknown"}; awaiting user approval (not merged).`
        : redactSecrets(result.error ?? `Repair ended: ${result.decision ?? "abandon"}`, 400),
      {
        decision: result.decision,
        verdict,
        attempts: result.attempts.length,
        branch: result.workspace?.branch,
        commit: last?.handover?.repairCommit,
        autoMerged: false,
      },
    )
  } catch {
    // Persistence is best-effort; the notice below still reaches the UI.
  }
  if (verified) {
    notifyRepair(
      buildNotice(
        "repair_verified",
        repairId,
        `Verifier verdict ${verdict ?? "unknown"} on branch ${result.workspace?.branch ?? "unknown"}; awaiting user approval (not merged).`,
      ),
    )
  } else {
    notifyRepair(
      buildNotice(
        "repair_failed",
        repairId,
        result.error ?? `Repair ended without a verified patch (${verdict ?? result.decision ?? "abandon"}).`,
      ),
    )
  }
}

/**
 * Record the user's integration decision for a verified repair. Approval only
 * records the decision — it never merges, pushes or alters a branch.
 */
export function recordRepairApproval(repairId: string, decision: "approved" | "rejected", note?: string): boolean {
  try {
    const persistence = getRepairPersistence()
    const existing = persistence.getRecord(repairId)
    if (!existing) return false
    if (existing.status !== "AWAITING_INTEGRATION" && existing.status !== "VERIFIED") return false
    const targetDecision =
      decision === "approved" ? "user_approved_for_integration" : "user_rejected_integration"
    if (existing.coordinatorDecision === targetDecision) return true
    const now = Date.now()
    persistence.saveRecord({
      ...existing,
      status: decision === "rejected" ? "REJECTED" : existing.status,
      coordinatorDecision: targetDecision,
      finalOutcome: `${existing.finalOutcome ?? "await_user_approval"}:user_${decision}`,
      updatedAt: now,
      completedAt: existing.completedAt ?? now,
    })
    persistence.appendEvent(
      repairId,
      `user_${decision}`,
      redactSecrets(note?.trim() || `User ${decision} integration. No automatic merge was performed.`, 400),
      { decision, autoMerged: false },
    )
    return true
  } catch {
    return false
  }
}

/** Repair records visible to the coordinator/UI; newest first. */
export function listRepairActivity(filter?: {
  status?: string
  engagementId?: string
  limit?: number
}): RepairRecord[] {
  try {
    return getRepairPersistence().listRecords(filter)
  } catch {
    return []
  }
}

export function getRepairActivity(repairId: string): {
  record: RepairRecord | null
  events: Array<{ id: string; repairId: string; kind: string; detail: string; metadata?: Record<string, unknown>; createdAt: number }>
} {
  try {
    const persistence = getRepairPersistence()
    const record = persistence.getRecord(repairId)
    const events = persistence.getEvents(repairId).map((event) => ({
      ...event,
      detail: redactSecrets(event.detail, 500),
      metadata: event.metadata ? (redactValue(event.metadata) as Record<string, unknown>) : undefined,
    }))
    const safeRecord = record
      ? (redactValue(record) as RepairRecord)
      : null
    return { record: safeRecord, events }
  } catch {
    return { record: null, events: [] }
  }
}


/**
 * Default deps that drive the real Code Refactor and Verifier agent turns in
 * their own isolated session/instance. Kept minimal here: the live check supplies
 * the same shape directly; this hook is the wiring seam for the runtime.
 */
/**
 * Deferred runner: when no repair runner is registered, every repair attempt
 * fails with a clear, observable error (the orchestration records it as a
 * failed attempt with that message) — never a silent success.
 */
function defaultDeps(): OrchestrationDeps {
  const impl = loadRuntimeRunner()
  if (!impl) {
    return {
      async runRepair() {
        throw new Error("repair runner not registered in this runtime; repair not attempted")
      },
      async runVerifier() {
        throw new Error("repair runner not registered in this runtime; verification not attempted")
      },
    }
  }
  return impl
}

/** True when a repair runner has been registered (production integration present). */
export function hasRepairRunner(): boolean {
  return loadRuntimeRunner() !== undefined
}

/** Overridable seam so a runtime (TUI/server) can supply the real agent runner. */
let runner: OrchestrationDeps | undefined
export function setRepairRunner(deps: OrchestrationDeps | undefined): void {
  runner = deps
}
function loadRuntimeRunner(): OrchestrationDeps | undefined {
  return runner
}
