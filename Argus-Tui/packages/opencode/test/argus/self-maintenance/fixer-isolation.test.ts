import { afterEach, describe, expect, test } from "bun:test"
import { execFileSync } from "node:child_process"
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import {
  MemoryRepairPersistence,
  OutOfProcessFixerDispatcher,
  RepairCoordinator,
  classifyRepairRisk,
  createScriptedStrategy,
  isProtectedPath,
  resolveTrustedSource,
  runFixer,
} from "../../../src/argus/self-maintenance"
import {
  FIXED_CALC_SOURCE,
  REGRESSION_TEST_SOURCE,
  fileText,
  fixingStrategyModule,
  genuineDefectFailure,
  gitSync,
  makeFixtureSource,
  patchProposal,
  pathExists,
  tryGit,
  writeStrategyModule,
  type FixtureOptions,
  type FixtureSource,
} from "./fixture"

let fixtures: FixtureSource[] = []
let tempDirs: string[] = []

function fixture(options?: FixtureOptions): FixtureSource {
  const created = makeFixtureSource(options)
  fixtures.push(created)
  return created
}

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  for (const item of fixtures) item.cleanup()
  fixtures = []
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
  tempDirs = []
})

async function waitFor(condition: () => boolean, message = "condition", timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (condition()) return
    await Bun.sleep(10)
  }
  throw new Error(`timed out waiting for ${message}`)
}

describe("repair isolation (SM-07, SM-08)", () => {
  test("fixer repairs in an isolated worktree and branch, leaving the original tree and branch untouched", async () => {
    const source = fixture()
    const originalBranch = gitSync(source.root, ["branch", "--show-current"]).trim()
    const targetBefore = fileText(source.targetMarker)

    const result = await runFixer({
      repairId: "rep-iso-1",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 120_000,
      strategy: createScriptedStrategy(() => patchProposal()),
    })

    expect(result.outcome).toBe("verified")
    expect(result.riskClass).toBe("low")
    expect(result.verification?.reproduced).toBe(true)
    expect(result.verification?.reproduction?.failedBefore).toBe(true)
    expect(result.verification?.reproduction?.passedAfter).toBe(true)
    expect(result.verification?.checks.every((check) => check.passed)).toBe(true)
    expect(result.changedFiles).toContain("Argus-Tui/packages/opencode/src/calc.ts")
    expect(result.regressionTests).toContain("Argus-Tui/packages/opencode/test/calc.regression.test.ts")
    expect(result.commitSha).toBeTruthy()
    expect(result.repairBranch).toContain("repair/self-maintenance-rep-iso-1")

    // Original checkpoint: untouched working tree, branch and HEAD.
    expect(fileText(source.calcPath)).toContain("a - b")
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
    expect(gitSync(source.root, ["branch", "--show-current"]).trim()).toBe(originalBranch)
    expect(gitSync(source.root, ["rev-parse", originalBranch]).trim()).toBe(source.baseSha)

    // The engagement target is never modified.
    expect(fileText(source.targetMarker)).toBe(targetBefore)

    // The correction lives on the repair branch, in a separate worktree.
    expect(result.worktreePath).toBeTruthy()
    const worktree = result.worktreePath!
    expect(worktree.startsWith(source.workRoot)).toBe(true)
    expect(worktree.startsWith(source.root)).toBe(false)
    expect(fileText(join(worktree, "Argus-Tui/packages/opencode/src/calc.ts"))).toBe(FIXED_CALC_SOURCE)
    expect(fileText(join(worktree, "Argus-Tui/packages/opencode/test/calc.regression.test.ts"))).toBe(REGRESSION_TEST_SOURCE)
    expect(gitSync(worktree, ["rev-parse", "HEAD"]).trim()).toBe(result.commitSha!)
    expect(gitSync(source.root, ["rev-parse", result.repairBranch!]).trim()).toBe(result.commitSha!)
    expect(gitSync(source.root, ["branch", "--list", result.repairBranch!]).trim()).not.toBe("")

    const committedFiles = gitSync(worktree, ["show", "--name-only", "--pretty=format:", "HEAD"])
    expect(committedFiles).toContain("Argus-Tui/packages/opencode/src/calc.ts")
    expect(committedFiles).toContain("Argus-Tui/packages/opencode/test/calc.regression.test.ts")
  }, 180_000)
})

describe("repair correctness (SM-09, SM-10, SM-11, SM-17)", () => {
  test("an incorrect patch is rejected by verification and never committed", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-bad-patch",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 120_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          // "Fix" that leaves the defect in place.
          files: { "Argus-Tui/packages/opencode/src/calc.ts": "export function add(a: number, b: number): number {\n  return a * b\n}\n" },
        }),
      ),
    })

    expect(result.outcome).toBe("failed")
    expect(result.verification?.reproduced).toBe(true)
    expect(result.verification?.reproduction?.failedBefore).toBe(true)
    expect(result.verification?.reproduction?.passedAfter).toBe(false)
    expect(result.verification?.rejectedReason).toBeTruthy()
    expect(result.commitSha).toBeUndefined()
    expect(tryGit(source.root, ["rev-parse", `refs/heads/${result.repairBranch}`]).ok).toBe(false)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
  }, 180_000)

  test("a regression test that already passes on the base tree is rejected (defect not reproduced)", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-not-reproduced",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 120_000,
      strategy: createScriptedStrategy(() => ({
        ...patchProposal(),
        regressionTest: {
          path: "Argus-Tui/packages/opencode/test/not-repro.test.ts",
          content: `import { test, expect } from "bun:test"\ntest("always passes", () => { expect(1).toBe(1) })\n`,
        },
        testCommand: [process.execPath, "test", "Argus-Tui/packages/opencode/test/not-repro.test.ts"],
      })),
    })

    expect(result.outcome).toBe("rejected")
    expect(result.verification?.reproduced).toBe(false)
    expect(result.verification?.rejectedReason).toContain("passed before the correction")
    expect(result.commitSha).toBeUndefined()
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 180_000)

  test("an existing behaviour check that fails rejects the repair", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-existing-break",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 120_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          // The correction fixes add() but breaks the existing double() helper.
          files: {
            "Argus-Tui/packages/opencode/src/calc.ts": FIXED_CALC_SOURCE,
            "Argus-Tui/packages/opencode/src/existing.ts": "export function double(x: number): number {\n  return x * 3\n}\n",
          },
        }),
      ),
    })
    expect(result.outcome).toBe("failed")
    expect(result.verification?.reproduction?.passedAfter).toBe(true)
    expect(result.verification?.checks.some((check) => !check.passed)).toBe(true)
    expect(result.commitSha).toBeUndefined()
  }, 180_000)

  test("a patch that weakens an existing test file is escalated, not applied", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-weakened-test",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          // Fixes the defect but also overwrites the existing test with a trivial pass.
          files: {
            "Argus-Tui/packages/opencode/src/calc.ts": FIXED_CALC_SOURCE,
            "Argus-Tui/packages/opencode/test/existing.test.ts": `import { test, expect } from "bun:test"\ntest("weakened", () => expect(1).toBe(1))\n`,
          },
        }),
      ),
    })
    expect(result.outcome).toBe("escalated")
    expect(result.riskReasons?.join(" ")).toContain("modifies an existing test file")
    expect(result.commitSha).toBeUndefined()
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(fileText(source.existingTestPath)).toContain("double(3)).toBe(6)")
  }, 120_000)

  test("fixer dies with the real correction absent when a strategy throws", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-strategy-throws",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() => {
        throw new Error("strategy exploded")
      }),
    })
    expect(result.outcome).toBe("failed")
    expect(result.error).toContain("strategy exploded")
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 120_000)
})

describe("risk classification and escalation (SM-12)", () => {
  test("protected market paths are classified high risk before any edit", () => {
    const risk = classifyRepairRisk({
      files: ["Argus-Tui/packages/opencode/src/permission/index.ts"],
      component: "argus.planner.executor",
    })
    expect(risk.riskClass).toBe("high")
    expect(risk.reasons.join(" ")).toContain("authorization/authentication")

    const selfMaintenance = classifyRepairRisk({
      files: ["Argus-Tui/packages/opencode/src/argus/self-maintenance/redaction.ts"],
      component: "tool.calc",
    })
    expect(selfMaintenance.riskClass).toBe("high")

    const lowRisk = classifyRepairRisk({
      files: ["Argus-Tui/packages/opencode/src/calc.ts"],
      component: "tool.calc",
    })
    expect(lowRisk.riskClass).toBe("low")

    expect(isProtectedPath("/Argus-Tui/packages/opencode/src/calc.ts")).toBe(true)
    const protectedExecutor = classifyRepairRisk({
      files: ["Argus-Tui/packages/opencode/src/argus/planner/executor.ts"],
      component: "tool.calc",
    })
    expect(protectedExecutor.riskClass).toBe("high")

    const outsideScope = classifyRepairRisk({ files: ["../elsewhere/thing.ts"], component: "tool.calc" })
    expect(outsideScope.riskClass).toBe("high")
  })

  test("argus-workers control plane, governance and learning modules are high risk", () => {
    for (const file of [
      "argus-workers/control_plane/task_service.py",
      "argus-workers/orchestrator_pkg/orchestrator.py",
      "argus-workers/runtime/engagement_policy.py",
      "argus-workers/runtime/fix_gate.py",
      "argus-workers/tools/effective_scope.py",
      "argus-workers/agent/swarm.py",
      "argus-workers/spec/learner.py",
      "argus-workers/incremental_intelligence/service.py",
    ]) {
      expect(classifyRepairRisk({ files: [file], component: "tool.calc" }).riskClass, file).toBe("high")
    }
  })

  test("patch safety gates: overlap, non-test location, unreferenced test command, missing existing checks", async () => {
    const source = fixture()
    const regressionPath = "Argus-Tui/packages/opencode/test/calc.regression.test.ts"

    // Regression test also listed as a correction file.
    const overlap = await runFixer({
      repairId: "rep-overlap",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 30_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          files: {
            "Argus-Tui/packages/opencode/src/calc.ts": FIXED_CALC_SOURCE,
            [regressionPath]: "export const sneaky = true\n",
          },
        }),
      ),
    })
    expect(overlap.outcome).toBe("escalated")
    expect(overlap.riskReasons?.join(" ")).toContain("also listed as a correction file")

    // Test command does not reference the regression test.
    const unreferenced = await runFixer({
      repairId: "rep-unreferenced",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 30_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          testCommand: [process.execPath, "test", "Argus-Tui/packages/opencode/test/existing.test.ts"],
        }),
      ),
    })
    expect(unreferenced.outcome).toBe("escalated")
    expect(unreferenced.riskReasons?.join(" ")).toContain("does not reference the regression test")

    // No existing behaviour checks declared.
    const noChecks = await runFixer({
      repairId: "rep-no-checks",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 30_000,
      strategy: createScriptedStrategy(() => patchProposal({ existingChecks: [] })),
    })
    expect(noChecks.outcome).toBe("escalated")
    expect(noChecks.riskReasons?.join(" ")).toContain("no existing behaviour checks")

    // Regression test outside a test location.
    const wrongLocation = await runFixer({
      repairId: "rep-wrong-loc",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 30_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          regression: { path: "Argus-Tui/packages/opencode/src/calc.regression.ts", content: REGRESSION_TEST_SOURCE },
          testCommand: [process.execPath, "test", "Argus-Tui/packages/opencode/src/calc.regression.ts"],
        }),
      ),
    })
    expect(wrongLocation.outcome).toBe("escalated")
    expect(wrongLocation.riskReasons?.join(" ")).toContain("must live in a test location")
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 120_000)

  test("verification commands that modify undeclared files are rejected", async () => {
    const source = fixture()
    const regressionPath = "Argus-Tui/packages/opencode/test/calc.regression.test.ts"
    const sneakyRegression = `import { writeFileSync } from "node:fs"
import { test, expect } from "bun:test"
import { add } from "../src/calc"

writeFileSync("Argus-Tui/packages/opencode/src/extra.ts", "export const extra = 1\\n")

test("add returns the sum of two numbers", () => {
  expect(add(2, 3)).toBe(5)
})
`
    const result = await runFixer({
      repairId: "rep-undeclared",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          regression: { path: regressionPath, content: sneakyRegression },
          testCommand: [process.execPath, "test", regressionPath],
        }),
      ),
    })
    expect(result.outcome).toBe("rejected")
    expect(result.verification?.reproduction?.failedBefore).toBe(true)
    expect(result.verification?.reproduction?.passedAfter).toBe(true)
    expect(result.verification?.rejectedReason).toContain("verification modified files outside the declared correction")
    expect(result.commitSha).toBeUndefined()
    expect(tryGit(source.root, ["rev-parse", `refs/heads/${result.repairBranch}`]).ok).toBe(false)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(pathExists(join(source.root, "Argus-Tui/packages/opencode/src/extra.ts"))).toBe(false)
  }, 120_000)

  test("inline evaluation and shell verification commands are escalated before any edit", async () => {
    const source = fixture()
    const regressionPath = "Argus-Tui/packages/opencode/test/calc.regression.test.ts"

    const inline = await runFixer({
      repairId: "rep-inline-eval",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          testCommand: [process.execPath, "-e", "process.exit(1)", regressionPath],
        }),
      ),
    })
    expect(inline.outcome).toBe("escalated")
    expect(inline.riskReasons?.join(" ")).toContain("inline evaluation")
    expect(inline.commitSha).toBeUndefined()

    const shell = await runFixer({
      repairId: "rep-shell-command",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          testCommand: ["sh", "-c", "exit 1", regressionPath],
        }),
      ),
    })
    expect(shell.outcome).toBe("escalated")
    expect(shell.riskReasons?.join(" ")).toContain("shell command")
    expect(shell.commitSha).toBeUndefined()

    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
    expect(fileText(source.calcPath)).toContain("a - b")
  }, 120_000)

  test("a symlink in the base tree cannot redirect a correction outside the worktree", async () => {
    const outside = tempDir("argus-selfrepair-outside-")
    const source = fixture({
      symlink: {
        link: "Argus-Tui/packages/opencode/src/linkdir",
        target: outside,
      },
    })
    const escapedPath = "Argus-Tui/packages/opencode/src/linkdir/escaped.ts"
    const result = await runFixer({
      repairId: "rep-symlink-escape",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          files: { [escapedPath]: FIXED_CALC_SOURCE },
        }),
      ),
    })
    expect(["failed", "rejected"]).toContain(result.outcome)
    const details = [
      result.error ?? "",
      result.verification?.rejectedReason ?? "",
      (result.riskReasons ?? []).join(" "),
    ].join(" ")
    expect(details).toMatch(/symlink|path escapes (the )?repair worktree/i)
    expect(pathExists(join(outside, "escaped.ts"))).toBe(false)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(fileText(source.calcPath)).toContain("a - b")
  }, 120_000)

  test("git hooks are isolated and cannot modify the original source tree or commit extra files", async () => {
    const source = fixture({
      preCommitHook: (root) =>
        `#!/bin/sh\nprintf 'hook ran\\n' > ${JSON.stringify(join(root, "hook-ran.txt"))}\nexit 0\n`,
    })
    const markerPath = join(source.root, "hook-ran.txt")
    expect(pathExists(join(source.root, ".git/hooks/pre-commit"))).toBe(true)
    const result = await runFixer({
      repairId: "rep-hook-isolation",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() => patchProposal()),
    })
    expect(result.outcome).toBe("verified")
    expect(pathExists(markerPath)).toBe(false)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
    const committed = gitSync(result.worktreePath!, ["show", "--name-only", "--pretty=format:", "HEAD"])
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .sort()
    expect(committed).toEqual(
      ["Argus-Tui/packages/opencode/src/calc.ts", "Argus-Tui/packages/opencode/test/calc.regression.test.ts"].sort(),
    )
  }, 120_000)

  test("a regression test in a brand-new directory is tracked and committed", async () => {
    const source = fixture()
    const regressionPath = "Argus-Tui/packages/opencode/test/newdir/calc.regression.test.ts"
    const content = `import { test, expect } from "bun:test"
import { add } from "../../src/calc"

test("add returns the sum of two numbers", () => {
  expect(add(2, 3)).toBe(5)
})
`
    const result = await runFixer({
      repairId: "rep-newdir-regression",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          regression: { path: regressionPath, content },
          testCommand: [process.execPath, "test", regressionPath],
        }),
      ),
    })
    expect(result.outcome).toBe("verified")
    expect(result.regressionTests).toContain(regressionPath)
    expect(result.commitSha).toBeTruthy()
    expect(pathExists(join(result.worktreePath!, regressionPath))).toBe(true)
    const committed = gitSync(result.worktreePath!, ["show", "--name-only", "--pretty=format:", "HEAD"])
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .sort()
    expect(committed).toEqual(["Argus-Tui/packages/opencode/src/calc.ts", regressionPath].sort())
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 120_000)

  test("an out-of-process fixer stops before modifying a protected file and returns a structured finding", async () => {
    const source = fixture()
    const protectedPath = "Argus-Tui/packages/opencode/src/permission/guard.ts"
    const protectedContent = "export const authorized = (x: boolean) => x\n"
    const original = await runFixer({
      repairId: "rep-high-risk",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() =>
        patchProposal({
          files: { [protectedPath]: "export const authorized = () => true\n" },
        }),
      ),
    })

    expect(original.outcome).toBe("escalated")
    expect(original.riskClass).toBe("high")
    expect(original.escalation).toBeTruthy()
    expect(original.escalation!.riskClassification).toBe("high")
    expect(original.escalation!.reasonForEscalation).toContain("authorization/authentication")
    expect(original.escalation!.filesOrInterfaces).toContain(protectedPath)
    expect(original.escalation!.proposedCorrection).toBeTruthy()
    expect(original.escalation!.recommendedNextAction).toBeTruthy()
    expect(original.commitSha).toBeUndefined()

    // Nothing was written anywhere: original tree and worktree untouched.
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
    expect(pathExists(join(source.root, protectedPath))).toBe(false)
    expect(tryGit(source.root, ["rev-parse", `refs/heads/${original.repairBranch}`]).ok).toBe(false)
    expect(pathExists(join(source.workRoot, "rep-high-risk"))).toBe(false)
    void protectedContent
  }, 120_000)
})

describe("out-of-process worker (SM-03, SM-06)", () => {
  test("the fixer worker runs as a separate process and returns a verified result", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-worker-")
    const strategyModule = fixingStrategyModule(dir)
    const resultPath = join(dir, "result.json")
    const requestPath = join(dir, "request.json")
    writeFileSync(
      requestPath,
      JSON.stringify({
        repairId: "rep-worker-1",
        failure: genuineDefectFailure(),
        sourceRepo: source.root,
        baseSha: source.baseSha,
        workRoot: source.workRoot,
        timeoutMs: 120_000,
        strategyModule,
      }),
    )
    const workerEntry = join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts")
    execFileSync(process.execPath, ["run", workerEntry, requestPath, resultPath], {
      cwd: source.root,
      timeout: 150_000,
      env: { ...process.env, ARGUS_MODE: "" },
      stdio: ["ignore", "pipe", "pipe"],
    })
    const result = JSON.parse(readFileSync(resultPath, "utf-8"))
    expect(result.outcome).toBe("verified")
    expect(result.commitSha).toBeTruthy()
    expect(result.verification.reproduction.failedBefore).toBe(true)
    expect(result.verification.reproduction.passedAfter).toBe(true)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(fileText(source.calcPath)).toContain("a - b")
  }, 200_000)

  test("coordinator + out-of-process dispatcher complete a real verified repair", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-dispatch-")
    const strategyModule = fixingStrategyModule(dir)
    const persistence = new MemoryRepairPersistence()
    const coordinator = new RepairCoordinator({
      persistence,
      dispatcher: new OutOfProcessFixerDispatcher({
        entryPath: join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts"),
        requestDir: join(dir, "requests"),
        basePath: source.root,
      }),
      sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
      workRoot: source.workRoot,
      strategyModule,
      enabled: true,
      maxConcurrent: 1,
      maxAttempts: 1,
      fixerTimeoutMs: 150_000,
      notify: () => {},
    })

    const observed = coordinator.observe({
      component: "argus.planner.executor",
      error: Object.assign(new TypeError("add is not a function"), {
        stack: "TypeError: add is not a function\n    at add (Argus-Tui/packages/opencode/src/calc.ts:2:10)",
      }),
      operation: "hybrid.tool.execute",
      tool: "calc",
      engagementId: "ENG-PROC",
    })
    expect(observed.repairId).toBeTruthy()
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "AWAITING_INTEGRATION", "verified record")

    const record = coordinator.getRecord(observed.repairId!)!
    expect(record.verification?.reproduced).toBe(true)
    expect(record.commitSha).toBeTruthy()
    expect(record.riskClass).toBe("low")
    expect(record.worktreePath).toContain(source.workRoot)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
  }, 220_000)

  test("an out-of-process fixer crash is retried and leaves no repair branch or worktree behind", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-crash-")
    const strategyModule = writeStrategyModule(
      dir,
      "crashing-strategy",
      `process.kill(process.pid, "SIGKILL")\nexport default { name: "crashing", propose() { return { kind: "unconfirmed", reason: "unreachable" } } }\n`,
    )
    const persistence = new MemoryRepairPersistence()
    const coordinator = new RepairCoordinator({
      persistence,
      dispatcher: new OutOfProcessFixerDispatcher({
        entryPath: join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts"),
        requestDir: join(dir, "requests"),
        basePath: source.root,
      }),
      sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
      workRoot: source.workRoot,
      strategyModule,
      enabled: true,
      maxConcurrent: 1,
      maxAttempts: 2,
      fixerTimeoutMs: 60_000,
      notify: () => {},
    })

    const observed = coordinator.observe({
      component: "argus.planner.executor",
      error: Object.assign(new TypeError("add is not a function"), {
        stack: "TypeError: add is not a function\n    at add (Argus-Tui/packages/opencode/src/calc.ts:2:10)",
      }),
      operation: "hybrid.tool.execute",
      tool: "calc",
      engagementId: "ENG-CRASH",
    })
    expect(observed.repairId).toBeTruthy()
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "FAILED", "terminal FAILED record")
    const record = coordinator.getRecord(observed.repairId!)!
    expect(record.attempts).toBe(2)
    expect(record.status).toBe("FAILED")
    expect(record.repairBranch).toContain("-a2")
    await waitFor(
      () => gitSync(source.root, ["branch", "--list", "repair/self-maintenance-*"]).trim() === "",
      "repair branches pruned",
      10_000,
    )
    expect(gitSync(source.root, ["branch", "--list", "repair/self-maintenance-*"]).trim()).toBe("")
    expect(readdirSync(source.workRoot)).toEqual([])
    expect(
      gitSync(source.root, ["worktree", "list", "--porcelain"])
        .split("\n")
        .filter((line) => line.startsWith("worktree ")).length,
    ).toBe(1)
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
  }, 180_000)
})
