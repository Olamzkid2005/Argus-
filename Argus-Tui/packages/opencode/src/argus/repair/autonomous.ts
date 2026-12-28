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
import { redactSecrets } from "../self-maintenance/redaction"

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

  const task = (async (): Promise<OrchestrationResult> => {
    try {
      const baseSha = lastTarget?.baseSha ?? (await gitHead(repo)) ?? ""
      if (!baseSha) {
        return { started: false, classification, attempts: [], decision: "abandon", error: "no base commit" }
      }
      mkdirSync(root, { recursive: true })
      const deps: OrchestrationDeps = defaultDeps()
      return await orchestrateRepair({ report, repo, protectedRoot, baseSha, root, deps })
    } catch (error) {
      return {
        started: false,
        classification,
        attempts: [],
        decision: "abandon",
        error: error instanceof Error ? error.message : String(error),
      }
    }
  })()
  started.push(task)
  void task.catch(() => undefined)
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
