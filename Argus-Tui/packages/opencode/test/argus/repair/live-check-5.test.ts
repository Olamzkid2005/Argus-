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
 * A separate controlled investigation task keeps reading the investigation
 * fixture and recording progress while the real Code Refactor and Verifier
 * turns are running.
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
import {
  installProductionRepairRunner,
  type RepairTurnEvent,
} from "../../../src/argus/repair/production-runner"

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
  "LIVE CHECK 5 — a reported defect starts the isolated repair while a concurrent investigation progresses",
  async () => {
    const { dir, repo, baseSha } = buildFixture()
    const roots = path.join(dir, "worktrees")
    mkdirSync(roots)
    try {
      const turnEvents: RepairTurnEvent[] = []
      let activeTurn: "repair" | "verify" | null = null
      const observer = (event: RepairTurnEvent) => {
        turnEvents.push(event)
        if (event.status === "started") activeTurn = event.phase
        else if (activeTurn === event.phase) activeTurn = null
        console.log(
          "LIVE5-TURN",
          JSON.stringify({
            phase: event.phase,
            status: event.status,
            sessionID: event.sessionID,
            verdict: event.verdict,
            error: event.error,
            textChars: event.text?.length,
          }),
        )
        if (event.status === "completed" && event.text) {
          // Full final assistant reply of the real agent session.
          console.log(
            `LIVE5-${event.phase.toUpperCase()}-TRANSCRIPT`,
            JSON.stringify({ sessionID: event.sessionID, text: event.text }),
          )
        }
      }

      // Production wiring: the real runner is registered at startup (index.ts);
      // here we install the same one for this process, with a diagnostic
      // observer that never changes execution.
      installProductionRepairRunner(observer)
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

      // 2. Controlled concurrent investigation task: it does independent work
      //    (reads the fixture source and tests, records progress) and keeps
      //    running while both real agent turns are active.
      let repairSettled = false
      void inFlightRepairs()[0]!.then(() => {
        repairSettled = true
      })
      const investigation: Array<{
        step: number
        at: number
        phase: "repair" | "verify" | "idle"
        duringRepair: boolean
        inputBytes: number
      }> = []
      let stopInvestigation = false
      let investigationError: unknown
      const investigationTask = (async () => {
        try {
          for (let step = 1; !stopInvestigation; step++) {
            const source = readFileSync(path.join(repo, "src", "sum.ts"), "utf-8")
            const tests = readFileSync(path.join(repo, "test", "sum.test.ts"), "utf-8")
            investigation.push({
              step,
              at: Date.now(),
              phase: activeTurn ?? "idle",
              duringRepair: !repairSettled,
              inputBytes: source.length + tests.length,
            })
            await new Promise((r) => setTimeout(r, 25))
          }
        } catch (error) {
          investigationError = error
        }
      })()

      // 3. Let the production runner drive Code Refactor + Verifier to completion.
      const results = await drainRepairs()
      stopInvestigation = true
      await investigationTask
      const duringRepair = investigation.filter((step) => step.duringRepair)
      const duringRepairTurn = investigation.filter((step) => step.phase === "repair")
      const duringVerifyTurn = investigation.filter((step) => step.phase === "verify")
      console.log(
        "LIVE5-INVESTIGATION",
        JSON.stringify({
          totalSteps: investigation.length,
          stepsDuringRepair: duringRepair.length,
          stepsDuringRepairTurn: duringRepairTurn.length,
          stepsDuringVerifyTurn: duringVerifyTurn.length,
          first: investigation[0],
          last: investigation.at(-1),
        }),
      )
      // The independent investigation really progressed while the real Code
      // Refactor turn and the real Verifier turn were running.
      expect(investigationError).toBeUndefined()
      expect(investigation.length).toBeGreaterThan(2)
      expect(duringRepairTurn.length, "investigation must progress during the Code Refactor turn").toBeGreaterThan(0)
      expect(duringVerifyTurn.length, "investigation must progress during the Verifier turn").toBeGreaterThan(0)
      const startedPhases = turnEvents.filter((e) => e.status === "started").map((e) => e.phase)
      expect(startedPhases.filter((phase) => phase === "repair").length).toBeGreaterThan(0)
      expect(startedPhases.filter((phase) => phase === "verify").length).toBeGreaterThan(0)
      expect(startedPhases[0]).toBe("repair")
      expect(startedPhases.at(-1)).toBe("verify")

      const result = results[0]!
      console.log(
        "LIVE5-RESULT",
        JSON.stringify({
          started: result.started,
          cls: result.classification.cls,
          attempts: result.attempts.length,
          attemptSummary: result.attempts.map((attempt) => ({
            attempt: attempt.attempt,
            verdict: attempt.verification?.verdict,
            decision: attempt.decision,
            error: attempt.error,
          })),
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
      // 4. No merge or push: the original branch is untouched.
      const mainHead = execFileSync("git", ["rev-parse", "main"], { cwd: repo, encoding: "utf-8" }).trim()
      expect(mainHead).toBe(baseSha)
      expect(result.integration?.autoMerged).toBe(false)
    } finally {
      delete process.env.ARGUS_AUTONOMOUS_REPAIR
      delete process.env.ARGUS_SELF_REPAIR
      resetRepairCoordinator()
      resetRepairTrigger()
      setRepairRunner(undefined)
      rmSync(dir, { recursive: true, force: true })
    }
  },
  3_600_000,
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
      const observed = reportInternalFailure({ component: "argus.planner.executor", error: outcome, operation: "http" })
      const branches = execFileSync("git", ["branch", "--list", "repair/*"], { cwd: repo, encoding: "utf-8" })
      console.log(
        "LIVE5-NEGATIVE",
        JSON.stringify({
          ignored: observed.ignored,
          inFlightRepairs: inFlightRepairs().length,
          repairBranches: branches.trim(),
        }),
      )

      expect(inFlightRepairs().length).toBe(0)
      expect(branches.trim()).toBe("")
    } finally {
      delete process.env.ARGUS_AUTONOMOUS_REPAIR
      delete process.env.ARGUS_SELF_REPAIR
      resetRepairCoordinator()
      resetRepairTrigger()
      setRepairRunner(undefined)
      rmSync(dir, { recursive: true, force: true })
    }
  },
  300_000,
)
