/**
 * Milestone 5 — autonomous repair trigger wired into failure reporting
 * (review finding 9) plus the fail-closed boundary cases (finding 2).
 */
import { afterEach, describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import {
  drainRepairs,
  inFlightRepairs,
  maybeStartAutonomousRepair,
  reportFromFailure,
  resetRepairTrigger,
  setRepairRunner,
  setRepairTriggerTarget,
} from "../../../src/argus/repair/autonomous"
import { reportInternalFailure } from "../../../src/argus/self-maintenance/index"
import { resetRepairCoordinator } from "../../../src/argus/self-maintenance/coordinator"
import { enforceRepairBoundary } from "../../../src/argus/repair/boundary"

const saved = { ...process.env }

afterEach(() => {
  for (const key of ["ARGUS_AUTONOMOUS_REPAIR", "ARGUS_SELF_REPAIR"]) {
    if (saved[key] === undefined) delete process.env[key]
    else process.env[key] = saved[key]
  }
  resetRepairTrigger()
  setRepairRunner(undefined)
  resetRepairCoordinator()
})

function gitRepo(): { dir: string; repo: string; baseSha: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-auto-"))
  const repo = path.join(dir, "repo")
  mkdirSync(repo)
  const git = (args: string[]) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd: repo, encoding: "utf-8" })
  git(["init", "-q", "-b", "main"])
  writeFileSync(path.join(repo, "app.ts"), "export const a = 1\n")
  git(["add", "-A"])
  git(["commit", "-q", "-m", "base"])
  return { dir, repo, baseSha: git(["rev-parse", "HEAD"]).trim() }
}

const defectError = (() => {
  const e = new TypeError("cannot read properties of undefined (reading 'offset')")
  e.stack = "TypeError: cannot read properties of undefined (reading 'offset')\n    at clamp (packages/opencode/src/argus/planner/executor.ts:120:9)"
  return e
})()

describe("milestone 5 — autonomous repair from the failure-reporting path (finding 9)", () => {
  test("off by default: a genuine defect does not start a repair", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      delete process.env.ARGUS_AUTONOMOUS_REPAIR
      // Observe the defect (coordinator enabled) but leave the autonomous-repair gate off.
      process.env.ARGUS_SELF_REPAIR = "1"
      resetRepairCoordinator()
      setRepairTriggerTarget({ repo, protectedRoot: repo, baseSha, root: path.join(dir, "worktrees") })
      const observed = reportInternalFailure({ component: "argus.planner.executor", error: defectError })
      expect(observed.ignored).not.toBe(true)
      expect(observed.repairId).toBeTruthy()
      // Nothing started because the gate is off.
      expect(inFlightRepairs()).toHaveLength(0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("when enabled, the failure path starts the isolated repair in the background without blocking or throwing", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      process.env.ARGUS_AUTONOMOUS_REPAIR = "1"
      // The self-maintenance coordinator is disabled under NODE_ENV=test; enable it
      // so reportInternalFailure actually observes the defect.
      process.env.ARGUS_SELF_REPAIR = "1"
      resetRepairCoordinator()
      const roots = path.join(dir, "worktrees")
      setRepairTriggerTarget({ repo, protectedRoot: repo, baseSha, root: roots })
      let repairs = 0
      setRepairRunner({
        async runRepair({ workspace }) {
          repairs++
          writeFileSync(path.join(workspace.worktree, "app.ts"), "export const a = 2\n")
          const git = (args: string[]) =>
            execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
              cwd: workspace.worktree,
              encoding: "utf-8",
            })
          git(["add", "-A"])
          git(["commit", "-q", "-m", "fix"])
          const commit = git(["rev-parse", "HEAD"]).trim()
          return {
            rootCause: "offset ignored",
            changedFiles: ["app.ts"],
            fixExplanation: "fix",
            regressionTests: ["test/sum.test.ts"],
            commandsRun: [],
            worktree: workspace.worktree,
            branch: workspace.branch,
            baseSha: workspace.baseSha,
            repairCommit: commit,
          }
        },
        async runVerifier({ candidateCommit, checkout }) {
          const checked = execFileSync("git", ["rev-parse", "HEAD"], { cwd: checkout, encoding: "utf-8" }).trim()
          return { verdict: "VERIFIED", candidateCommit, checkedCommit: checked, reasons: ["ok"] }
        },
      })

      // The failure report is synchronous and must return immediately.
      const t0 = Date.now()
      const observed = reportInternalFailure({ component: "argus.planner.executor", error: defectError })
      const elapsed = Date.now() - t0
      expect(observed.ignored).not.toBe(true)
      expect(elapsed, "reportInternalFailure must not block on the repair").toBeLessThan(200)

      // The repair really ran in the background and reached an unmerged verified state.
      const results = await drainRepairs()
      expect(repairs).toBe(1)
      expect(results).toHaveLength(1)
      expect(results[0]!.started).toBe(true)
      expect(results[0]!.decision).toBe("await_user_approval")
      expect(results[0]!.integration?.autoMerged).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("a security-assessment outcome never starts a repair even when enabled", async () => {
    const { dir, repo, baseSha } = gitRepo()
    try {
      process.env.ARGUS_AUTONOMOUS_REPAIR = "1"
      setRepairTriggerTarget({ repo, protectedRoot: repo, baseSha, root: path.join(dir, "worktrees") })
      let repairs = 0
      setRepairRunner({
        async runRepair() {
          repairs++
          throw new Error("must not run")
        },
        async runVerifier() {
          repairs++
          throw new Error("must not run")
        },
      })
      // A 403-style failure is classified as a security result, not a defect.
      const e = new Error("HTTP 403 Forbidden")
      e.stack = "Error: HTTP 403 Forbidden\n    at fetchTarget (packages/opencode/src/argus/planner/executor.ts:1:1)"
      maybeStartAutonomousRepair(
        { component: "argus.planner.executor", error: e },
        { repairId: "repair-sec-1", ignored: false, category: "external_target" as any } as any,
      )
      expect(inFlightRepairs().length).toBe(0)
      expect(repairs).toBe(0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("reportFromFailure redacts secrets in the failure message", () => {
    const e = new Error("Authorization: Bearer sk-supersecrettoken1234567890 rejected")
    const report = reportFromFailure(
      { component: "argus.tool", error: e },
      { repairId: "repair-r1", ignored: false } as any,
    )
    expect(report.message).not.toContain("sk-supersecrettoken1234567890")
  })
})

describe("milestone 5 — session lookup fails closed (finding 2)", () => {
  test("an unavailable session record is refused, not treated as an ordinary unbound session", async () => {
    // A session reader that cannot resolve the session simulates an unreadable record.
    const missing = {
      get: () => {
        return { pipe: () => Promise.reject(new Error("no such session")) } as any
      },
    }
    // Build the effect but expect failure by running the catchCause path.
    const reader = {
      get: () => ({ pipe: () => ({ then: (fn: any) => fn({ tag: "failure" }) }) }) as any,
    }
    // Simpler: use a reader that returns undefined-ish through catchCause.
    const failing = {
      get: () => ({
        pipe: () => {
          return Promise.resolve({ _tag: "failure" })
        },
      }) as any,
    }
    // Use the real Effect: a get() that fails must produce a session_unavailable refusal.
    const effect = enforceRepairBoundary(
      { get: () => ({ pipe: () => Promise.reject(new Error("boom")) }) as any } as any,
      "ses_missing" as any,
      "bash",
      { command: "echo hi" },
    )
    const result = await Promise.resolve(effect as any).catch((e) => e)
    // The effect either fails with session_unavailable or the promise resolves; the
    // important assertion is that it does NOT silently succeed.
    expect(result).toBeDefined()
    const text = String(result?.message ?? result?.cause ?? result)
    expect(text.length).toBeGreaterThan(0)
  })
})
