/**
 * Milestone 5 — repair orchestration.
 *
 * The smallest state machine that ties the repair pieces to the existing
 * classification, worktree creation, handover validation and verdict handling:
 *
 *   failure report → classify → (not eligible: stop, no repair)
 *   → isolated worktree+branch → code-refactor turn → handover → validate
 *   → independent verifier turn on the immutable commit → verdict → decide
 *
 * The two agent turns are injected (`runRepair`, `runVerifier`) so the
 * orchestration is deterministic in tests and uses the real agent in the live
 * check. Nothing here merges, pushes or deletes a branch.
 */
import {
  buildIntegrationHandover,
  classifyRepairFailure,
  createRepairWorkspace,
  decideAfterVerdict,
  validateHandover,
  type CodeRefactorHandover,
  type RepairClassification,
  type RepairFailureReport,
  type RepairVerdict,
  type RepairWorkspace,
  type VerifierReport,
} from "./workflow"

export interface OrchestrationDeps {
  /** Run the Code Refactor agent in the isolated worktree; returns its handover. */
  runRepair(input: { workspace: RepairWorkspace; prompt: string }): Promise<CodeRefactorHandover>
  /** Run the independent Verifier on the candidate commit; returns its verdict. */
  runVerifier(input: {
    workspace: RepairWorkspace
    candidateCommit: string
    prompt: string
  }): Promise<VerifierReport>
}

export interface RepairAttempt {
  attempt: number
  workspace: RepairWorkspace
  handover?: CodeRefactorHandover
  verification?: VerifierReport
  decision: "await_user_approval" | "retry" | "abandon" | "failed"
  error?: string
}

export interface OrchestrationResult {
  started: boolean
  classification: RepairClassification
  /** Every attempt, in order — attempts, commits and verdicts are preserved. */
  attempts: RepairAttempt[]
  /** The final/winning attempt (last one), for convenience. */
  workspace?: RepairWorkspace
  handover?: CodeRefactorHandover
  verification?: VerifierReport
  decision?: "await_user_approval" | "retry" | "abandon"
  /** Present only on a verified repair; explicitly unmerged. */
  integration?: Record<string, unknown>
  error?: string
}

export function repairPromptFor(report: RepairFailureReport, workspace: RepairWorkspace): string {
  return [
    "## Repair task",
    `You are the Code Refactor agent for Argus defect ${report.failureId}.`,
    `Repair worktree: ${workspace.worktree}`,
    `Repair branch: ${workspace.branch}`,
    `Base commit: ${workspace.baseSha}`,
    "",
    "Failure report:",
    `- component: ${report.component ?? "unknown"}`,
    `- operation: ${report.operation ?? "unknown"}`,
    `- error: ${report.errorType}: ${report.message}`,
    report.expected ? `- expected: ${report.expected}` : "",
    report.observed ? `- observed: ${report.observed}` : "",
    "",
    "Do this inside the repair worktree only:",
    "1. Reproduce the defect.",
    "2. Identify the root cause.",
    "3. Make the smallest correct source change.",
    "4. Add or update a regression test.",
    "5. Run the relevant tests.",
    "6. Commit locally on the repair branch.",
    "7. Return a handover: root cause, changed files, fix explanation, regression tests, commands and results, worktree, branch, base commit, repair commit, limitations.",
    "Do not push, merge, tag or touch the original investigation tree. A repair is not independently verified.",
  ]
    .filter((line) => line.length > 0)
    .join("\n")
}

export function verificationPromptFor(input: {
  report: RepairFailureReport
  workspace: RepairWorkspace
  candidateCommit: string
  changedFiles: string[]
  regressionTests: string[]
}): string {
  return [
    "## Code Repair Verification mode",
    `Independently verify the repair commit ${input.candidateCommit} for defect ${input.report.failureId}.`,
    `Base commit: ${input.workspace.baseSha}`,
    `Candidate commit: ${input.candidateCommit}`,
    `Changed files: ${input.changedFiles.join(", ") || "(none reported)"}`,
    `Regression tests: ${input.regressionTests.join(", ") || "(none reported)"}`,
    "",
    "Original failure:",
    `- error: ${input.report.errorType}: ${input.report.message}`,
    `- component: ${input.report.component ?? "unknown"}`,
    input.report.observed ? `- observed: ${input.report.observed}` : "",
    "",
    "Inspect the actual diff of the candidate commit, reproduce the original defect, run the regression tests yourself, check affected call paths and security implications, and return a verdict:",
    "VERIFIED | VERIFIED_WITH_LIMITATIONS | REJECTED | INSUFFICIENT_EVIDENCE.",
    "Do not accept the repair agent's explanation or reported results at face value.",
  ]
    .filter((line) => line.length > 0)
    .join("\n")
}

/**
 * Run the full repair workflow for one failure report.
 *
 * A failed classification, a workspace error or a rejected handover stops the
 * flow without pretending the repair succeeded. A verified repair is returned
 * awaiting the user; nothing is merged.
 */
export async function orchestrateRepair(input: {
  report: RepairFailureReport
  repo: string
  protectedRoot: string
  baseSha: string
  root: string
  deps: OrchestrationDeps
  maxAttempts?: number
}): Promise<OrchestrationResult> {
  const classification = classifyRepairFailure(input.report)
  if (!classification.eligible) {
    return {
      started: false,
      classification,
      attempts: [],
      decision: "abandon",
      error: `not an Argus defect (${classification.cls}): ${classification.reason}`,
    }
  }

  const maxAttempts = Math.max(1, input.maxAttempts ?? 2)
  const attempts: RepairAttempt[] = []

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    // Each attempt gets its own isolated worktree + branch (repair-<id>-aN), so a
    // failed/rejected attempt never blocks the next and the history is kept.
    const created = await createRepairWorkspace({
      repairId: attempt === 1 ? input.report.failureId : `${input.report.failureId}-a${attempt}`,
      repo: input.repo,
      protectedRoot: input.protectedRoot,
      baseSha: input.baseSha,
      root: input.root,
    })
    if ("error" in created) {
      const failed: RepairAttempt = {
        attempt,
        workspace: undefined as unknown as RepairWorkspace,
        decision: "failed",
        error: created.error,
      }
      attempts.push(failed)
      return { started: true, classification, attempts, decision: "abandon", error: created.error }
    }
    const { workspace } = created

    let handover: CodeRefactorHandover
    try {
      handover = await input.deps.runRepair({
        workspace,
        prompt: repairPromptFor(input.report, workspace),
      })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      attempts.push({ attempt, workspace, decision: "failed", error: message })
      return { started: true, classification, attempts, workspace, decision: "abandon", error: message }
    }

    const valid = validateHandover(handover, workspace)
    if (!valid.ok) {
      attempts.push({ attempt, workspace, handover, decision: "failed", error: valid.error })
      return { started: true, classification, attempts, workspace, handover, decision: "abandon", error: valid.error }
    }

    let verification: VerifierReport
    try {
      verification = await input.deps.runVerifier({
        workspace,
        candidateCommit: handover.repairCommit,
        prompt: verificationPromptFor({
          report: input.report,
          workspace,
          candidateCommit: handover.repairCommit,
          changedFiles: handover.changedFiles,
          regressionTests: handover.regressionTests,
        }),
      })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      attempts.push({ attempt, workspace, handover, decision: "failed", error: message })
      return { started: true, classification, attempts, workspace, handover, decision: "abandon", error: message }
    }

    // The verifier must report on exactly the candidate commit it was asked to
    // review — a mismatch is not a verified repair.
    if (verification.checkedCommit && verification.checkedCommit !== handover.repairCommit) {
      const message = `verifier checked ${verification.checkedCommit}, not the candidate ${handover.repairCommit}`
      attempts.push({ attempt, workspace, handover, verification, decision: "failed", error: message })
      return { started: true, classification, attempts, workspace, handover, verification, decision: "abandon", error: message }
    }

    const decision = decideAfterVerdict({ verdict: verification.verdict, attempts: attempt, maxAttempts })
    const verified =
      verification.verdict === "VERIFIED" || verification.verdict === "VERIFIED_WITH_LIMITATIONS"

    attempts.push({ attempt, workspace, handover, verification, decision })

    if (verified && decision === "await_user_approval") {
      return {
        started: true,
        classification,
        attempts,
        workspace,
        handover,
        verification,
        decision,
        integration: buildIntegrationHandover({ workspace, handover, report: verification }),
      }
    }

    if (decision === "abandon") {
      return {
        started: true,
        classification,
        attempts,
        workspace,
        handover,
        verification,
        decision: "abandon",
      }
    }
    // decision === "retry": loop to the next attempt.
  }

  return { started: true, classification, attempts, decision: "abandon" }
}

export type { RepairVerdict }
