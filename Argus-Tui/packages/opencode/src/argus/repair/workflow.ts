/**
 * Milestone 5 — isolated repair workflow.
 *
 * The smallest state machine that ties the pieces together without a new
 * orchestration framework:
 *
 *   failure → classify → (genuine Argus defect) → isolated worktree+branch →
 *   repair session bound to that worktree → code-refactor handover →
 *   independent verifier verdict (on the immutable commit) → bounded retry or
 *   await user approval.
 *
 * Reuses the existing self-maintenance classifier, persistence and record
 * types; adds only the worktree/branch/session binding and the verdict gate.
 */
import { execFile } from "node:child_process"
import { existsSync, mkdirSync } from "node:fs"
import path from "node:path"
import { REPAIR_METADATA_KEY, type RepairBinding } from "./boundary"
import { classifyFailure } from "../self-maintenance/classification"
import type { FailureCategory } from "../self-maintenance/types"

export interface RepairFailureReport {
  failureId: string
  component?: string
  operation?: string
  tool?: string
  agent?: string
  engagementId?: string
  sessionId?: string
  errorType: string
  message: string
  stack?: string
  expected?: string
  observed?: string
  reproductionSteps?: string
  blocking?: boolean
}

export type RepairClass = "argus_defect" | "security_result" | "environment" | "agent_execution" | "unresolved"

export interface RepairClassification {
  cls: RepairClass
  reason: string
  /** True only for a genuine, well-evidenced Argus defect. */
  eligible: boolean
}

/**
 * Messages that are a security-assessment OUTCOME, not an Argus defect. These
 * outrank a defect-looking error type: a 403 or a clean scan is never a reason
 * to repair Argus (AC5.8).
 */
const SECURITY_OUTCOME_PATTERNS: RegExp[] = [
  /\b(401|403)\b/i,
  /\bhttp\s*40[13]\b/i,
  /\bforbidden\b/i,
  /\bunauthori[sz]ed\b/i,
  /\bcredentials? (rejected|invalid|missing)\b/i,
  /\bno (vulnerabilit(y|ies)|findings?|issues?) (detected|found)\b/i,
  /\bclean scan\b/i,
  /\b(nothing|no results?) found\b/i,
]

/** A stack frame that originates in this repository's source (not node_modules). */
const ARGUS_FRAME = /(?:src[\\/]argus[\\/]|src[\\/]session[\\/]|src[\\/]tool[\\/]|src[\\/]background[\\/]|packages[\\/]opencode[\\/]src[\\/]|argus-workers[\\/])/

function hasArgusProvenance(report: RepairFailureReport): boolean {
  const stack = report.stack ?? ""
  if (ARGUS_FRAME.test(stack)) return true
  // An explicitly Argus-scoped component is provenance when the report names it.
  const component = (report.component ?? "").trim().toLowerCase()
  if (component.startsWith("argus.") || component.startsWith("argus/")) return true
  return false
}

/** Deterministic classification; model input may confirm but never promote to defect. */
export function classifyRepairFailure(report: RepairFailureReport): RepairClassification {
  const outcome = `${report.errorType ?? ""} ${report.message ?? ""}`
  if (SECURITY_OUTCOME_PATTERNS.some((pattern) => pattern.test(outcome))) {
    return {
      cls: "security_result",
      reason: "security-assessment outcome (target response / clean scan), not an Argus defect",
      eligible: false,
    }
  }
  const raw = classifyFailure({ errorType: report.errorType, message: report.message, stack: report.stack })
  if (raw.isArgusDefect) {
    // A defect signal alone is not enough to claim a repair: require Argus
    // provenance — at least one stack frame inside this repository's source
    // (or a component/scoped operation attributed to Argus). A bare TypeError
    // with no Argus frame is left unresolved rather than auto-repaired.
    if (hasArgusProvenance(report)) {
      return { cls: "argus_defect", reason: raw.reason, eligible: true }
    }
    return {
      cls: "unresolved",
      reason: "defect-like error with no Argus source provenance; not auto-repaired",
      eligible: false,
    }
  }
  const category: FailureCategory = raw.category
  if (category === "external_target") return { cls: "security_result", reason: raw.reason, eligible: false }
  if (category === "network" || category === "config" || category === "environment")
    return { cls: "environment", reason: raw.reason, eligible: false }
  if (category === "permission" || category === "policy_denial")
    return { cls: "security_result", reason: raw.reason, eligible: false }
  return { cls: "unresolved", reason: raw.reason || "classification inconclusive", eligible: false }
}

async function git(args: string[], cwd: string, timeoutMs = 30_000): Promise<{ code: number; text: string }> {
  return new Promise((resolve) => {
    execFile(
      "git",
      ["-c", "core.hooksPath=/dev/null", ...args],
      { cwd, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
      (error, stdout, stderr) => {
        resolve({ code: error ? 1 : 0, text: String(stderr || stdout || "") })
      },
    )
  })
}

export interface RepairWorkspace {
  repairId: string
  repo: string
  baseSha: string
  worktree: string
  branch: string
  protectedRoot: string
}

/**
 * Create an isolated repair workspace and branch at baseSha, under `root`.
 * The workspace is a separate git clone of the repository (with its own `.git`
 * directory inside the repair root), so the original repository's git metadata
 * (`main` ref, config, hooks, other refs) is never writable by the repair
 * process. Returns the binding and the session metadata to persist so the
 * repair session is bound to this workspace and subject to the runtime boundary.
 */
export async function createRepairWorkspace(input: {
  repairId: string
  repo: string
  protectedRoot: string
  baseSha: string
  root: string
}): Promise<{ workspace: RepairWorkspace; metadata: Record<string, unknown> } | { error: string }> {
  const branch = `repair/${input.repairId}`
  const worktree = path.join(input.root, input.repairId)
  if (existsSync(worktree)) return { error: `repair worktree already exists: ${worktree}` }
  mkdirSync(input.root, { recursive: true })
  // A shared-objects clone writes new objects into its OWN `.git/objects` (the
  // alternates file only reads the original objects), so a local repair commit
  // works without touching the original repository.
  const cloned = await git(["clone", "--quiet", "--shared", path.resolve(input.repo), worktree], input.root, 60_000)
  if (cloned.code !== 0) return { error: `repair workspace creation failed: ${cloned.text.slice(0, 300)}` }
  const branched = await git(["checkout", "--quiet", "-b", branch, input.baseSha], worktree, 60_000)
  if (branched.code !== 0) return { error: `repair branch creation failed: ${branched.text.slice(0, 300)}` }
  // The original repository is never a push/fetch target for the repair clone.
  // This is defense in depth; the OS sandbox is what blocks publishing.
  await git(["remote", "remove", "origin"], worktree)
  const workspace: RepairWorkspace = {
    repairId: input.repairId,
    repo: path.resolve(input.repo),
    baseSha: input.baseSha,
    worktree: path.resolve(worktree),
    branch,
    protectedRoot: path.resolve(input.protectedRoot),
  }
  const binding: RepairBinding = {
    repairId: input.repairId,
    worktree: workspace.worktree,
    branch,
    repo: workspace.repo,
    baseSha: input.baseSha,
    protectedRoot: workspace.protectedRoot,
  }
  return { workspace, metadata: { [REPAIR_METADATA_KEY]: binding } }
}

export type RepairVerdict = "VERIFIED" | "VERIFIED_WITH_LIMITATIONS" | "REJECTED" | "INSUFFICIENT_EVIDENCE"

export interface VerifierReport {
  verdict: RepairVerdict
  candidateCommit: string
  /** What the verifier independently observed. */
  checkedCommit?: string
  reasons: string[]
  testsRun?: Array<{ name: string; passed: boolean }>
}

export interface CodeRefactorHandover {
  rootCause: string
  changedFiles: string[]
  fixExplanation: string
  regressionTests: string[]
  commandsRun: Array<{ command: string; result: string }>
  worktree: string
  branch: string
  baseSha: string
  repairCommit: string
  limitations?: string[]
}

/**
 * Validate a Code Refactor handover against its own workspace. The handover
 * must name the repair commit, and the worktree/branch must be the isolated
 * ones — a handover that claims a different branch or tree is rejected.
 */
export function validateHandover(
  handover: CodeRefactorHandover,
  workspace: RepairWorkspace,
): { ok: true } | { ok: false; error: string } {
  if (!/^[0-9a-f]{7,40}$/i.test(handover.repairCommit.trim())) {
    return { ok: false, error: "handover must name the repair commit SHA" }
  }
  if (path.resolve(handover.worktree) !== workspace.worktree) {
    return { ok: false, error: `handover worktree ${handover.worktree} is not the isolated repair worktree` }
  }
  if (handover.branch !== workspace.branch) {
    return { ok: false, error: `handover branch ${handover.branch} is not the repair branch ${workspace.branch}` }
  }
  if (!handover.rootCause.trim()) return { ok: false, error: "handover must state the root cause" }
  return { ok: true }
}

/**
 * Decide the workflow action after a verifier verdict. INSUFFICIENT_EVIDENCE is
 * never treated as VERIFIED. Retries are bounded; after `maxAttempts` the
 * defect is abandoned and surfaced to the user.
 */
export function decideAfterVerdict(input: {
  verdict: RepairVerdict
  attempts: number
  maxAttempts: number
}): "await_user_approval" | "retry" | "abandon" {
  if (input.verdict === "VERIFIED" || input.verdict === "VERIFIED_WITH_LIMITATIONS") {
    return "await_user_approval"
  }
  // REJECTED or INSUFFICIENT_EVIDENCE: retry while bounded, else abandon.
  return input.attempts < input.maxAttempts ? "retry" : "abandon"
}

/**
 * The final user-facing handover for a verified repair. Never merges: the
 * repair stays on its branch/worktree until the user decides.
 */
export function buildIntegrationHandover(input: {
  workspace: RepairWorkspace
  handover: CodeRefactorHandover
  report: VerifierReport
}): Record<string, unknown> {
  return {
    status: "awaiting_user_approval",
    repairId: input.workspace.repairId,
    branch: input.workspace.branch,
    worktree: input.workspace.worktree,
    baseSha: input.workspace.baseSha,
    candidateCommit: input.handover.repairCommit,
    verdict: input.report.verdict,
    tests: input.report.testsRun ?? input.handover.commandsRun.map((c) => ({ name: c.command, passed: false })),
    diffSummary: input.handover.changedFiles,
    regressionTests: input.handover.regressionTests,
    limitations: [...(input.handover.limitations ?? []), ...input.report.reasons],
    autoMerged: false,
  }
}
