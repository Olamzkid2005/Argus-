/**
 * Milestone 5 — repair orchestration (AC5.1, AC5.2, AC5.5, AC5.6, AC5.7, AC5.8).
 *
 * The repair and verifier agent turns are injected, so the orchestration is
 * deterministic: a genuine defect flows through worktree creation, handover
 * validation, verifier verdict and the unmerged integration handover; a
 * security-assessment outcome never starts a repair.
 */
import { describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { orchestrateRepair, repairPromptFor, verificationPromptFor } from "../../../src/argus/repair/orchestrate"
import type { CodeRefactorHandover, RepairFailureReport, VerifierReport } from "../../../src/argus/repair/workflow"

function commitIn(worktree: string, file = "app.ts", content = "export const a = 2\n") {
  writeFileSync(path.join(worktree, file), content)
  const git = (args: string[]) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
      cwd: worktree,
      encoding: "utf-8",
    })
  git(["add", "-A"])
  git(["commit", "-q", "-m", "change"])
  return git(["rev-parse", "HEAD"]).trim()
}

function gitRepo(): { dir: string; repo: string; baseSha: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-orch-"))
  const repo = path.join(dir, "repo")
  mkdirSync(repo)
  const git = (args: string[], cwd = repo) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd, encoding: "utf-8" })
  git(["init", "-q", "-b", "main"])
  writeFileSync(path.join(repo, "app.ts"), "export const a = 1\n")
  git(["add", "-A"])
  git(["commit", "-q", "-m", "base"])
  return { dir, repo, baseSha: git(["rev-parse", "HEAD"]).trim() }
}

const defect: RepairFailureReport = {
  failureId: "repair-orb-1",
  component: "argus.planner.executor",
  operation: "pagination clamp",
  errorType: "TypeError",
  message: "cannot read properties of undefined (reading 'offset')",
  expected: "page offset defaults to 0",
  observed: "throws on an empty result page",
}

describe("milestone 5 — orchestration", () => {
  test("a genuine Argus defect runs the full isolated repair workflow and ends awaiting the user", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      const commits: string[] = []
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            // Commit the fix on the repair branch inside the isolated worktree.
            writeFileSync(path.join(workspace.worktree, "app.ts"), "export const a = 2\n")
            const git = (args: string[], cwd = workspace.worktree) =>
              execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd, encoding: "utf-8" })
            git(["add", "-A"])
            git(["commit", "-q", "-m", "fix: clamp paging offset"])
            const commit = git(["rev-parse", "HEAD"]).trim()
            commits.push(commit)
            return {
              rootCause: "paging offset read off an empty array",
              changedFiles: ["app.ts"],
              fixExplanation: "default the offset to 0",
              regressionTests: ["test/paging.test.ts"],
              commandsRun: [{ command: "bun test test/paging.test.ts", result: "pass" }],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            } satisfies CodeRefactorHandover
          },
          async runVerifier({ candidateCommit, checkout }) {
            const checked = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkout, encoding: "utf-8" }).trim()
            return {
              verdict: "VERIFIED",
              candidateCommit,
              checkedCommit: checked,
              reasons: ["reproduced at base, fixed at candidate, tests pass"],
              testsRun: [{ name: "paging", passed: true }],
            } satisfies VerifierReport
          },
        },
        maxAttempts: 2,
      })

      expect(result.started).toBe(true)
      expect(result.classification.cls).toBe("argus_defect")
      expect(result.workspace?.branch).toBe("repair/repair-orb-1")
      expect(existsSync(result.workspace!.worktree)).toBe(true)
      expect(result.handover?.repairCommit).toBe(commits[0])
      expect(result.verification?.verdict).toBe("VERIFIED")
      expect(result.decision).toBe("await_user_approval")
      // AC5.7 — the repair is never auto-merged: original branch/HEAD unchanged.
      const mainHead = execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()
      expect(mainHead).toBe(baseSha)
      expect(result.integration?.autoMerged).toBe(false)
      expect(result.integration?.status).toBe("awaiting_user_approval")
      expect(result.integration?.candidateCommit).toBe(commits[0])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("AC5.8 — an ordinary security-assessment outcome never starts a repair", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      let repairRan = false
      for (const outcome of [
        { errorType: "HTTPError", message: "HTTP 403 Forbidden" },
        { errorType: "AuthError", message: "401 unauthorized: credentials rejected" },
        { errorType: "TypeError", message: "no vulnerabilities detected; clean scan" },
      ]) {
        const result = await orchestrateRepair({
          report: { ...defect, ...outcome },
          repo,
          protectedRoot: repo,
          baseSha,
          root: roots,
          deps: {
            async runRepair() {
              repairRan = true
              throw new Error("repair must not run for a security outcome")
            },
            async runVerifier() {
              repairRan = true
              throw new Error("verifier must not run for a security outcome")
            },
          },
        })
        expect(result.started, `should not start for ${outcome.message}`).toBe(false)
        expect(result.classification.cls).toBe("security_result")
        expect(result.workspace).toBeUndefined()
      }
      expect(repairRan).toBe(false)
      // No repair branch was created for a non-defect.
      const branches = execFileSync("git", ["branch", "--list", "repair/*"], { cwd: repo, encoding: "utf-8" })
      expect(branches.trim()).toBe("")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("AC5.6 — a rejected repair is retried while bounded, then abandoned; no integration handover", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      // Attempt 1 is REJECTED; a retry must really run attempt 2, which succeeds.
      let repairRuns = 0
      let verifierRuns = 0
      const branches: string[] = []
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            repairRuns++
            branches.push(workspace.branch)
            const commit = commitIn(workspace.worktree, "app.ts", `export const a = ${repairRuns + 1}\n`)
            return {
              rootCause: repairRuns === 1 ? "wrong root cause" : "offset ignored",
              changedFiles: ["app.ts"],
              fixExplanation: repairRuns === 1 ? "no-op" : "fix",
              regressionTests: ["test/sum.test.ts"],
              commandsRun: [],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            }
          },
          async runVerifier({ candidateCommit, checkout }) {
            verifierRuns++
            // The verifier reports the SHA it actually read from its checkout.
            const checked = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkout, encoding: "utf-8" }).trim()
            return {
              verdict: verifierRuns === 1 ? "REJECTED" : "VERIFIED",
              candidateCommit,
              checkedCommit: checked,
              reasons: [verifierRuns === 1 ? "defect still reproduces" : "fixed"],
            }
          },
        },
        maxAttempts: 2,
      })
      // The second attempt really ran in its own isolated branch/worktree.
      expect(repairRuns).toBe(2)
      expect(verifierRuns).toBe(2)
      expect(branches[0]).toBe("repair/repair-orb-1")
      expect(branches[1]).toBe("repair/repair-orb-1-a2")
      expect(branches[0]).not.toBe(branches[1])
      // Both attempts, commits and verdicts are preserved.
      expect(result.attempts).toHaveLength(2)
      expect(result.attempts[0]!.verification?.verdict).toBe("REJECTED")
      expect(result.attempts[0]!.decision).toBe("retry")
      expect(result.attempts[1]!.verification?.verdict).toBe("VERIFIED")
      expect(result.attempts[1]!.decision).toBe("await_user_approval")
      expect(result.decision).toBe("await_user_approval")
      expect(result.integration?.candidateCommit).toBe(result.handover?.repairCommit)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("AC5.6 — retries stop at the configured limit and abandon, never looping forever", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      let repairRuns = 0
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            repairRuns++
            const commit = commitIn(workspace.worktree, "app.ts", `export const a = ${repairRuns + 1}\n`)
            return {
              rootCause: "wrong",
              changedFiles: [],
              fixExplanation: "x",
              regressionTests: [],
              commandsRun: [],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            }
          },
          async runVerifier({ candidateCommit, checkout }) {
            const checked = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkout, encoding: "utf-8" }).trim()
            return { verdict: "REJECTED", candidateCommit, checkedCommit: checked, reasons: ["no"] }
          },
        },
        maxAttempts: 3,
      })
      expect(repairRuns).toBe(3)
      expect(result.attempts).toHaveLength(3)
      expect(result.decision).toBe("abandon")
      expect(result.integration).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a failed Code Refactor turn fails the attempt and never verifies", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      let verifierRan = false
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair() {
            throw new Error("agent turn failed: interrupted")
          },
          async runVerifier() {
            verifierRan = true
            throw new Error("verifier must not run after a failed repair turn")
          },
        },
      })
      expect(result.decision).toBe("abandon")
      expect(result.error ?? "").toContain("agent turn failed")
      expect(result.attempts[0]!.decision).toBe("failed")
      expect(result.verification).toBeUndefined()
      expect(result.integration).toBeUndefined()
      expect(verifierRan).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a failed Verifier turn fails the attempt and never becomes verified", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            const commit = commitIn(workspace.worktree)
            return {
              rootCause: "offset ignored",
              changedFiles: ["app.ts"],
              fixExplanation: "fix",
              regressionTests: [],
              commandsRun: [],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            }
          },
          async runVerifier() {
            throw new Error("verifier turn failed: interrupted")
          },
        },
      })
      expect(result.decision).toBe("abandon")
      expect(result.error ?? "").toContain("verifier turn failed")
      expect(result.attempts[0]!.decision).toBe("failed")
      expect(result.integration).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a verifier that modifies a tracked candidate file cannot produce a verified result", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            const commit = commitIn(workspace.worktree)
            return {
              rootCause: "offset ignored",
              changedFiles: ["app.ts"],
              fixExplanation: "fix",
              regressionTests: [],
              commandsRun: [],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            }
          },
          async runVerifier({ candidateCommit, checkout }) {
            writeFileSync(path.join(checkout, "app.ts"), "hacked by verifier\n")
            const checked = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkout, encoding: "utf-8" }).trim()
            return { verdict: "VERIFIED", candidateCommit, checkedCommit: checked, reasons: ["ok"] }
          },
        },
      })
      expect(result.decision).toBe("abandon")
      expect(result.error ?? "").toContain("modified during verification")
      expect(result.integration).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a verifier that creates an untracked candidate file cannot produce a verified result", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair({ workspace }) {
            const commit = commitIn(workspace.worktree)
            return {
              rootCause: "offset ignored",
              changedFiles: ["app.ts"],
              fixExplanation: "fix",
              regressionTests: [],
              commandsRun: [],
              worktree: workspace.worktree,
              branch: workspace.branch,
              baseSha: workspace.baseSha,
              repairCommit: commit,
            }
          },
          async runVerifier({ candidateCommit, checkout }) {
            writeFileSync(path.join(checkout, "untracked.txt"), "created by verifier\n")
            const checked = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkout, encoding: "utf-8" }).trim()
            return { verdict: "VERIFIED", candidateCommit, checkedCommit: checked, reasons: ["ok"] }
          },
        },
      })
      expect(result.decision).toBe("abandon")
      expect(result.error ?? "").toContain("modified during verification")
      expect(result.integration).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a handover that does not name the isolated worktree is rejected before verification", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const roots = path.join(dir, "worktrees")
      mkdirSync(roots)
      let verifierRan = false
      const result = await orchestrateRepair({
        report: defect,
        repo,
        protectedRoot: repo,
        baseSha,
        root: roots,
        deps: {
          async runRepair() {
            return {
              rootCause: "x",
              changedFiles: [],
              fixExplanation: "x",
              regressionTests: [],
              commandsRun: [],
              worktree: repo, // claims the original tree, not the isolated worktree
              branch: "main",
              baseSha,
              repairCommit: "abc1234",
            }
          },
          async runVerifier() {
            verifierRan = true
            throw new Error("verifier must not run on an invalid handover")
          },
        },
      })
      expect(result.error ?? "").toContain("isolated repair worktree")
      expect(verifierRan).toBe(false)
      expect(result.verification).toBeUndefined()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("milestone 5 — repair prompts", () => {
  test("the repair prompt carries the worktree, branch, base commit and the failure", () => {
    const ws = { repairId: "r1", repo: "/r", baseSha: "aaa", worktree: "/r-wt", branch: "repair/r1", protectedRoot: "/r" }
    const prompt = repairPromptFor(defect, ws)
    expect(prompt).toContain("/r-wt")
    expect(prompt).toContain("repair/r1")
    expect(prompt).toContain("aaa")
    expect(prompt).toContain("TypeError")
    expect(prompt).toContain("Do not push, merge, tag")
  })
  test("the verification prompt names the candidate commit, the diff files and the verdict set", () => {
    const ws = { repairId: "r1", repo: "/r", baseSha: "aaa", worktree: "/r-wt", branch: "repair/r1", protectedRoot: "/r" }
    const prompt = verificationPromptFor({
      report: defect,
      workspace: ws,
      candidateCommit: "bbb2222",
      changedFiles: ["app.ts"],
      regressionTests: ["test/paging.test.ts"],
    })
    expect(prompt).toContain("Code Repair Verification")
    expect(prompt).toContain("bbb2222")
    expect(prompt).toContain("app.ts")
    expect(prompt).toContain("INSUFFICIENT_EVIDENCE")
  })
})
