/**
 * Milestone 5 — LIVE CHECK 5 (real production repair workflow).
 *
 * A controlled, test-only defect in a throwaway git fixture (never production
 * Argus code). The defect is reported through the REAL failure-reporting path
 * (`reportInternalFailure`), which starts the isolated repair via the registered
 * production runner: a real Code Refactor agent turn inside an instance bound to
 * its own repair worktree, then an independent read-only Verifier turn on a
 * detached checkout of the candidate commit.
 *
 * Gated: needs a configured provider and ARGUS_LIVE_MODEL=1 +
 * ARGUS_TEST_ALLOW_LIVE_LLM=1.
 */
import { expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import path from "node:path"
import { reportInternalFailure } from "../../../src/argus/self-maintenance/index"
import { resetRepairCoordinator } from "../../../src/argus/self-maintenance/coordinator"
import {
  drainRepairs,
  hasRepairRunner,
  inFlightRepairs,
  resetRepairTrigger,
  setRepairRunner,
  setRepairTriggerTarget,
} from "../../../src/argus/repair/autonomous"
import { installProductionRepairRunner } from "../../../src/argus/repair/production-runner"

const live = process.env.ARGUS_LIVE_MODEL === "1" && process.env.ARGUS_TEST_ALLOW_LIVE_LLM === "1"

function userModel(): string {
  const cfg = JSON.parse(
    readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
  ) as { model: string }
  return cfg.model
}

/**
 * A throwaway repo with a test-only defect: sum() ignores its offset argument.
 * Its opencode.json carries the configured provider so the agent turns have a
 * model to call, and sits at the fixture root so both the repair worktree and
 * the candidate checkout inherit it. Nothing here hard-codes a credential.
 */
function buildFixture(): { dir: string; repo: string; baseSha: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "argus-m5-live-"))
  const repo = path.join(dir, "repo")
  mkdirSync(path.join(repo, "src"), { recursive: true })
  mkdirSync(path.join(repo, "test"), { recursive: true })
  writeFileSync(
    path.join(repo, "src", "sum.ts"),
    "export function sum(values: number[], offset = 0): number {\n  return values.reduce((a, b) => a + b, 0)\n}\n",
  )
  writeFileSync(
    path.join(repo, "test", "sum.test.ts"),
    'import { expect, test } from "bun:test"\nimport { sum } from "../src/sum"\ntest("offset is applied", () => {\n  expect(sum([1, 2, 3], 1)).toBe(5)\n})\n',
  )
  const model = userModel()
  const providerID = model.slice(0, model.indexOf("/"))
  const userCfg = JSON.parse(
    readFileSync(path.join(homedir(), ".config", "opencode", "opencode.json"), "utf-8"),
  ) as { provider?: Record<string, unknown> }
  const providerBlock = { provider: { [providerID]: userCfg.provider?.[providerID] } }
  // Config at the fixture root is discovered from the worktrees and checkouts
  // under dir (config lookup walks up the directory tree).
  writeFileSync(path.join(dir, "opencode.json"), JSON.stringify({ $schema: "https://opencode.ai/config.json", ...providerBlock }))
  writeFileSync(path.join(repo, "opencode.json"), JSON.stringify({ $schema: "https://opencode.ai/config.json", ...providerBlock }))

  const git = (args: string[], cwd = repo) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd, encoding: "utf-8" })
  git(["init", "-q", "-b", "main"])
  git(["add", "-A"])
  git(["commit", "-q", "-m", "fixture base"])
  return { dir, repo, baseSha: git(["rev-parse", "HEAD"]).trim() }
}

test.skipIf(!live)(
  "LIVE CHECK 5 — a reported defect starts the isolated repair through the production runner",
  async () => {
    const { dir, repo, baseSha } = buildFixture()
    const roots = path.join(dir, "worktrees")
    mkdirSync(roots)
    try {
      // Production wiring: the real runner is registered at startup (index.ts);
      // here we install the same one for this process.
      installProductionRepairRunner()
      expect(hasRepairRunner()).toBe(true)

      // Enable autonomous repair and point the trigger at the fixture repo.
      process.env.ARGUS_AUTONOMOUS_REPAIR = "1"
      process.env.ARGUS_SELF_REPAIR = "1"
      resetRepairCoordinator()
      resetRepairTrigger()
      setRepairTriggerTarget({ repo, protectedRoot: repo, baseSha, root: roots })

      // A test-only defect with Argus provenance (an Argus source frame).
      const defect = new TypeError("cannot apply offset in sum()")
      defect.stack =
        "TypeError: cannot apply offset in sum()\n    at sum (packages/opencode/src/argus/planner/executor.ts:120:9)"

      // 1. Report it through the REAL failure-reporting path. Fire-and-forget:
      //    this returns immediately without blocking the caller.
      const t0 = Date.now()
      const observed = reportInternalFailure({ component: "argus.fixture.sum", error: defect, operation: "sum" })
      const elapsed = Date.now() - t0
      expect(observed.repairId).toBeTruthy()
      expect(elapsed, "reportInternalFailure must not block on the repair").toBeLessThan(500)
      // The repair started in the background while the caller continued.
      expect(inFlightRepairs().length).toBe(1)

      // 2. Controlled concurrent investigation: an independent task keeps making
      //    progress while the real Code Refactor and Verifier turns run. Each
      //    step records whether the repair was still in flight at that moment.
      let repairSettled = false
      void inFlightRepairs()[0]!.then(() => {
        repairSettled = true
      })
      const investigation: Array<{ step: number; duringRepair: boolean }> = []
      let stopInvestigation = false
      const investigationTask = (async () => {
        for (let step = 1; step <= 8 && !stopInvestigation; step++) {
          await new Promise((r) => setTimeout(r, 250))
          investigation.push({ step, duringRepair: !repairSettled })
        }
      })()

      // 3. Let the production runner drive Code Refactor + Verifier to completion.
      const results = await drainRepairs()
      stopInvestigation = true
      await investigationTask
      console.log("LIVE5-INVESTIGATION", JSON.stringify(investigation))
      // The investigation really progressed while the repair was still running.
      expect(investigation.length).toBeGreaterThan(0)
      expect(investigation.some((s) => s.duringRepair)).toBe(true)
      const result = results[0]!
      console.log(
        "LIVE5-RESULT",
        JSON.stringify({
          started: result.started,
          cls: result.classification.cls,
          attempts: result.attempts.length,
          branch: result.workspace?.branch,
          worktree: result.workspace?.worktree,
          repairCommit: result.handover?.repairCommit,
          verdict: result.verification?.verdict,
          checkedCommit: result.verification?.checkedCommit,
          decision: result.decision,
          autoMerged: result.integration?.autoMerged,
          error: result.error,
        }),
      )

      expect(result.started).toBe(true)
      expect(result.classification.cls).toBe("argus_defect")
      expect(result.workspace?.branch).toContain("repair/")
      expect(existsSync(result.workspace!.worktree)).toBe(true)
      expect(result.workspace!.worktree).not.toBe(repo)
      // The real Code Refactor agent created a repair commit in its worktree.
      expect(result.handover?.repairCommit).toBeTruthy()
      expect(result.handover?.repairCommit).not.toBe(baseSha)
      // The independent Verifier checked exactly the candidate commit.
      expect(result.verification?.checkedCommit).toBe(result.handover?.repairCommit)
      expect(["VERIFIED", "VERIFIED_WITH_LIMITATIONS"]).toContain(result.verification?.verdict ?? "")
      expect(result.decision).toBe("await_user_approval")
      // 4. No merge or push: the original branch and remote state are untouched.
      const mainHead = execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()
      expect(mainHead).toBe(baseSha)
      expect(result.integration?.autoMerged).toBe(false)
    } finally {
      delete process.env.ARGUS_AUTONOMOUS_REPAIR
      delete process.env.ARGUS_SELF_REPAIR
      resetRepairTrigger()
      rmSync(dir, { recursive: true, force: true })
    }
  },
  1_800_000,
)

test.skipIf(!live)(
  "LIVE CHECK 5 (negative) — an ordinary security outcome never starts a repair",
  async () => {
    const { dir, repo, baseSha } = buildFixture()
    const roots = path.join(dir, "worktrees")
    mkdirSync(roots)
    try {
      installProductionRepairRunner()
      process.env.ARGUS_AUTONOMOUS_REPAIR = "1"
      process.env.ARGUS_SELF_REPAIR = "1"
      resetRepairCoordinator()
      resetRepairTrigger()
      setRepairTriggerTarget({ repo, protectedRoot: repo, baseSha, root: roots })
      setRepairRunner({
        async runRepair() {
          throw new Error("repair must not run for a security outcome")
        },
        async runVerifier() {
          throw new Error("verifier must not run for a security outcome")
        },
      })

      const outcome = new Error("HTTP 403 Forbidden")
      outcome.stack =
        "Error: HTTP 403 Forbidden\n    at fetchTarget (packages/opencode/src/argus/planner/executor.ts:1:1)"
      reportInternalFailure({ component: "argus.planner.executor", error: outcome, operation: "http" })

      expect(inFlightRepairs().length).toBe(0)
      const branches = execFileSync("git", ["branch", "--list", "repair/*"], { cwd: repo, encoding: "utf-8" })
      expect(branches.trim()).toBe("")
    } finally {
      delete process.env.ARGUS_AUTONOMOUS_REPAIR
      delete process.env.ARGUS_SELF_REPAIR
      resetRepairTrigger()
      rmSync(dir, { recursive: true, force: true })
    }
  },
)
