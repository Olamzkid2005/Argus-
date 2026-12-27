/**
 * Milestone 5 — repair workflow decisions (AC5.1, AC5.4, AC5.5, AC5.6, AC5.8).
 */
import { describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { REPAIR_METADATA_KEY, readRepairBinding } from "../../../src/argus/repair/boundary"
import {
  buildIntegrationHandover,
  classifyRepairFailure,
  createRepairWorkspace,
  decideAfterVerdict,
  validateHandover,
  type CodeRefactorHandover,
  type RepairFailureReport,
  type RepairWorkspace,
} from "../../../src/argus/repair/workflow"

function report(overrides: Partial<RepairFailureReport> = {}): RepairFailureReport {
  return {
    failureId: "fail-1",
    errorType: "TypeError",
    message: "cannot read properties of undefined",
    ...overrides,
  }
}

function gitRepo(): { dir: string; repo: string; baseSha: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-flow-"))
  const repo = path.join(dir, "repo")
  mkdirSync(repo)
  const git = (args: string[], cwd = repo) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd, encoding: "utf-8" })
  git(["init", "-q", "-b", "main"])
  writeFileSync(path.join(repo, "app.ts"), "export const a = 1\n")
  git(["add", "-A"])
  git(["commit", "-q", "-m", "base"])
  const baseSha = git(["rev-parse", "HEAD"]).trim()
  return { dir, repo, baseSha }
}

describe("milestone 5 — failure classification (AC5.1, AC5.8)", () => {
  test("a genuine Argus defect is eligible for repair", () => {
    // A defect signal WITH Argus provenance (an Argus source frame) is eligible.
    const c = classifyRepairFailure(
      report({
        errorType: "TypeError",
        message: "cannot read x of undefined",
        stack: "TypeError: cannot read x of undefined\n    at clamp (packages/opencode/src/argus/planner/executor.ts:120:9)",
      }),
    )
    expect(c.cls).toBe("argus_defect")
    expect(c.eligible).toBe(true)
  })

  test("a bare TypeError with no Argus provenance stays unresolved (not auto-repaired)", () => {
    const c = classifyRepairFailure(
      report({
        errorType: "TypeError",
        message: "cannot read x of undefined",
        stack: "TypeError: cannot read x of undefined\n    at vendor (node_modules/some-lib/index.js:10:2)",
      }),
    )
    expect(c.cls).toBe("unresolved")
    expect(c.eligible).toBe(false)
  })

  test("an ordinary security result is NOT eligible (AC5.8)", () => {
    for (const r of [
      report({ errorType: "HTTPError", message: "HTTP 403 Forbidden" }),
      report({ errorType: "AuthError", message: "401 unauthorized: credentials rejected" }),
      // Even an otherwise defect-looking error type must not make a clean scan
      // into a repair justification (AC5.8).
      report({ errorType: "TypeError", message: "no vulnerabilities detected; clean scan" }),
    ]) {
      const c = classifyRepairFailure(r)
      expect(c.eligible, `expected not eligible for ${r.message}`).toBe(false)
      expect(c.cls).not.toBe("argus_defect")
    }
  })

  test("an environment/dependency failure is not eligible", () => {
    const c = classifyRepairFailure(report({ errorType: "ENOENT", message: "spawn nmap ENOENT" }))
    expect(c.cls).toBe("environment")
    expect(c.eligible).toBe(false)
  })

  test("an ambiguous failure is unresolved and not eligible (no speculative repair)", () => {
    const c = classifyRepairFailure(report({ errorType: "Error", message: "something went wrong" }))
    expect(c.eligible).toBe(false)
    expect(c.cls === "unresolved" || c.cls === "agent_execution").toBe(true)
  })
})

describe("milestone 5 — isolated repair workspace (AC5.3)", () => {
  test("creates a dedicated worktree and branch from the base commit and binds the session metadata", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      const root = path.join(dir, "worktrees")
      mkdirSync(root)
      const result = await createRepairWorkspace({
        repairId: "repair-x1",
        repo,
        protectedRoot: repo,
        baseSha,
        root,
      })
      expect("workspace" in result).toBe(true)
      if (!("workspace" in result)) return
      const ws: RepairWorkspace = result.workspace
      expect(ws.branch).toBe("repair/repair-x1")
      expect(existsSync(ws.worktree)).toBe(true)
      expect(ws.worktree).not.toBe(repo)
      // The workspace is an isolated clone with its own .git directory: the
      // repair branch lives there and points at the base commit.
      const head = execFileSync("git", ["rev-parse", "repair/repair-x1"], {
        cwd: ws.worktree,
        encoding: "utf-8",
      }).trim()
      expect(head).toBe(baseSha)
      // The original repository is untouched: no repair branch, main unchanged.
      expect(
        execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim(),
      ).toBe(baseSha)
      expect(
        execFileSync("git", ["branch", "--list", "repair/*"], { cwd: repo, encoding: "utf-8" }).trim(),
      ).toBe("")
      const wtGitDir = execFileSync("git", ["rev-parse", "--absolute-git-dir"], {
        cwd: ws.worktree,
        encoding: "utf-8",
      }).trim()
      const origGitDir = execFileSync("git", ["rev-parse", "--absolute-git-dir"], {
        cwd: repo,
        encoding: "utf-8",
      }).trim()
      expect(wtGitDir).not.toBe(origGitDir)
      // The session metadata carries the repair binding for the boundary gate.
      const binding = readRepairBinding(result.metadata)
      expect(binding?.worktree).toBe(ws.worktree)
      expect(binding?.branch).toBe("repair/repair-x1")
      expect(binding?.protectedRoot).toBe(path.resolve(repo))
      expect((result.metadata as Record<string, any>)[REPAIR_METADATA_KEY]).toBeTruthy()
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("milestone 5 — Code Refactor handover validation (AC5.4)", () => {
  const ws: RepairWorkspace = {
    repairId: "repair-1",
    repo: "/r",
    baseSha: "aaaaaaa",
    worktree: "/r-wt",
    branch: "repair/repair-1",
    protectedRoot: "/r",
  }
  const good: CodeRefactorHandover = {
    rootCause: "off-by-one in paging clamp",
    changedFiles: ["src/paging.ts"],
    fixExplanation: "clamp upper bound",
    regressionTests: ["test/paging.test.ts"],
    commandsRun: [{ command: "bun test test/paging.test.ts", result: "pass" }],
    worktree: "/r-wt",
    branch: "repair/repair-1",
    baseSha: "aaaaaaa",
    repairCommit: "bbbbbbb",
  }

  test("a well-formed handover validates", () => {
    expect(validateHandover(good, ws).ok).toBe(true)
  })
  test("a handover naming a different branch or worktree is rejected", () => {
    expect(validateHandover({ ...good, branch: "main" }, ws).ok).toBe(false)
    expect(validateHandover({ ...good, worktree: "/r" }, ws).ok).toBe(false)
  })
  test("a handover without a commit SHA or root cause is rejected", () => {
    expect(validateHandover({ ...good, repairCommit: "" }, ws).ok).toBe(false)
    expect(validateHandover({ ...good, rootCause: "  " }, ws).ok).toBe(false)
  })
})

const HANDOVER: CodeRefactorHandover = {
  rootCause: "off-by-one in paging clamp",
  changedFiles: ["src/paging.ts"],
  fixExplanation: "clamp upper bound",
  regressionTests: ["test/paging.test.ts"],
  commandsRun: [{ command: "bun test test/paging.test.ts", result: "pass" }],
  worktree: "/r-wt",
  branch: "repair/repair-1",
  baseSha: "aaaaaaa",
  repairCommit: "bbbbbbb",
}

const HANDOVER_WS: RepairWorkspace = {
  repairId: "repair-1",
  repo: "/r",
  baseSha: "aaaaaaa",
  worktree: "/r-wt",
  branch: "repair/repair-1",
  protectedRoot: "/r",
}

describe("milestone 5 — verdict and bounded retry (AC5.5, AC5.6)", () => {
  test("VERIFIED and VERIFIED_WITH_LIMITATIONS await user approval, never auto-merge", () => {
    expect(decideAfterVerdict({ verdict: "VERIFIED", attempts: 1, maxAttempts: 3 })).toBe("await_user_approval")
    expect(
      decideAfterVerdict({ verdict: "VERIFIED_WITH_LIMITATIONS", attempts: 3, maxAttempts: 3 }),
    ).toBe("await_user_approval")
  })
  test("REJECTED retries while bounded, then abandons", () => {
    expect(decideAfterVerdict({ verdict: "REJECTED", attempts: 1, maxAttempts: 3 })).toBe("retry")
    expect(decideAfterVerdict({ verdict: "REJECTED", attempts: 3, maxAttempts: 3 })).toBe("abandon")
  })
  test("INSUFFICIENT_EVIDENCE is never treated as VERIFIED", () => {
    expect(decideAfterVerdict({ verdict: "INSUFFICIENT_EVIDENCE", attempts: 1, maxAttempts: 2 })).toBe("retry")
    expect(decideAfterVerdict({ verdict: "INSUFFICIENT_EVIDENCE", attempts: 2, maxAttempts: 2 })).toBe("abandon")
  })
  test("the integration handover is explicitly unmerged and awaiting the user", () => {
    const h = buildIntegrationHandover({
      workspace: { ...HANDOVER_WS },
      handover: HANDOVER,
      report: { verdict: "VERIFIED", candidateCommit: "bbbbbbb", reasons: ["reproduced, fixed, tests pass"] },
    })
    expect(h.status).toBe("awaiting_user_approval")
    expect(h.autoMerged).toBe(false)
    expect(h.branch).toBe("repair/repair-1")
    expect(h.candidateCommit).toBe("bbbbbbb")
    expect(h.verdict).toBe("VERIFIED")
  })
})
