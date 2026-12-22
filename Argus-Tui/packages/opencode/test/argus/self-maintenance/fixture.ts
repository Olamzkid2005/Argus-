/**
 * Test fixtures for non-disruptive self-maintenance.
 *
 * Builds a real (small) git repository with the Argus installation layout and a
 * genuine, reproducible defect, plus an unrelated "engagement target" directory
 * that the fixer must never modify.
 */

import { execFileSync } from "child_process"
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"

import type { FailureEvent } from "../../../src/argus/self-maintenance/types"

export interface FixtureSource {
  root: string
  baseSha: string
  workRoot: string
  targetDir: string
  targetMarker: string
  calcPath: string
  existingTestPath: string
  cleanup(): void
}

export interface FixtureOptions {
  /** Symlink committed into the base tree at `link` pointing to `target`. */
  symlink?: { link: string; target: string }
  /** Pre-commit hook installed in the fixture repo after the base commit. */
  preCommitHook?: string | ((root: string) => string)
}

const BUGGY_CALC = `export function add(a: number, b: number): number {\n  return a - b\n}\n`
const FIXED_CALC = `export function add(a: number, b: number): number {\n  return a + b\n}\n`
const EXISTING_SOURCE = `export function double(x: number): number {\n  return x * 2\n}\n`
const EXISTING_TEST = `import { test, expect } from "bun:test"\nimport { double } from "../src/existing"\n\ntest("double multiplies by two", () => {\n  expect(double(3)).toBe(6)\n})\n`
const REGRESSION_TEST = `import { test, expect } from "bun:test"\nimport { add } from "../src/calc"\n\ntest("add returns the sum of two numbers", () => {\n  expect(add(2, 3)).toBe(5)\n})\n`

export const FIXED_CALC_SOURCE = FIXED_CALC
export const REGRESSION_TEST_SOURCE = REGRESSION_TEST

export function gitSync(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf-8",
    env: {
      ...process.env,
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_SYSTEM: "/dev/null",
      GIT_AUTHOR_NAME: "Argus Test",
      GIT_AUTHOR_EMAIL: "argus-test@example.com",
      GIT_COMMITTER_NAME: "Argus Test",
      GIT_COMMITTER_EMAIL: "argus-test@example.com",
    },
    stdio: ["ignore", "pipe", "pipe"],
  })
}

export function tryGit(cwd: string, args: string[]): { ok: boolean; out: string } {
  try {
    return { ok: true, out: gitSync(cwd, args) }
  } catch (error) {
    return { ok: false, out: String(error) }
  }
}

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content, "utf-8")
}

export function makeFixtureSource(options: FixtureOptions = {}): FixtureSource {
  const root = mkdtempSync(join(tmpdir(), "argus-selfrepair-source-"))
  const workRoot = mkdtempSync(join(tmpdir(), "argus-selfrepair-work-"))
  const targetDir = mkdtempSync(join(tmpdir(), "argus-selfrepair-target-"))

  // Argus installation layout expected by resolveTrustedSource.
  write(root, "Argus-Tui/packages/opencode/package.json", JSON.stringify({ name: "fixture-opencode" }))
  write(root, "argus-workers/mcp_server.py", "# fixture argus-workers\n")
  // The reproducible defect and the unrelated existing behaviour.
  write(root, "Argus-Tui/packages/opencode/src/calc.ts", BUGGY_CALC)
  write(root, "Argus-Tui/packages/opencode/src/existing.ts", EXISTING_SOURCE)
  write(root, "Argus-Tui/packages/opencode/test/existing.test.ts", EXISTING_TEST)

  if (options.symlink) {
    const linkPath = join(root, options.symlink.link)
    mkdirSync(dirname(linkPath), { recursive: true })
    symlinkSync(options.symlink.target, linkPath)
  }

  // The engagement target: must remain byte-identical.
  const targetMarker = join(targetDir, "target.txt")
  writeFileSync(targetMarker, "engagement target data — must never be modified\n", "utf-8")

  gitSync(root, ["init", "-q"])
  gitSync(root, ["add", "-A"])
  gitSync(root, ["commit", "-q", "-m", "fixture base"])
  const baseSha = gitSync(root, ["rev-parse", "HEAD"]).trim()

  if (options.preCommitHook) {
    const hookPath = join(root, ".git/hooks/pre-commit")
    const body = typeof options.preCommitHook === "function" ? options.preCommitHook(root) : options.preCommitHook
    mkdirSync(dirname(hookPath), { recursive: true })
    writeFileSync(hookPath, body, "utf-8")
    chmodSync(hookPath, 0o755)
  }

  return {
    root,
    baseSha,
    workRoot,
    targetDir,
    targetMarker,
    calcPath: join(root, "Argus-Tui/packages/opencode/src/calc.ts"),
    existingTestPath: join(root, "Argus-Tui/packages/opencode/test/existing.test.ts"),
    cleanup() {
      rmSync(root, { recursive: true, force: true })
      rmSync(workRoot, { recursive: true, force: true })
      rmSync(targetDir, { recursive: true, force: true })
    },
  }
}

export function genuineDefectFailure(overrides: Partial<FailureEvent> = {}): FailureEvent {
  const stack = [
    "TypeError: add is not a function",
    "    at add (Argus-Tui/packages/opencode/src/calc.ts:2:10)",
    "    at runPhase (Argus-Tui/packages/opencode/src/existing.ts:4:3)",
    "    at node_modules/some-dep/index.js:10:5",
  ].join("\n")
  return {
    failureId: "fail-fixture-0001",
    timestamp: Date.now(),
    component: "argus.planner.executor",
    errorType: "TypeError",
    message: "add is not a function",
    stack,
    engagementId: "ENG-FIXTURE",
    runId: "run-fixture",
    tool: "calc",
    operation: "hybrid.tool.execute",
    sourceLocation: "Argus-Tui/packages/opencode/src/calc.ts:2:10",
    classification: { category: "internal_defect", isArgusDefect: true, reason: "runtime defect with Argus source frame" },
    ...overrides,
  }
}

export function patchProposal(input: {
  files?: Record<string, string>
  regression?: { path: string; content: string }
  testCommand?: string[]
  existingChecks?: Array<{ name: string; command: string[] }>
} = {}) {
  return {
    kind: "patch" as const,
    files: input.files ?? { "Argus-Tui/packages/opencode/src/calc.ts": FIXED_CALC },
    regressionTest: input.regression ?? {
      path: "Argus-Tui/packages/opencode/test/calc.regression.test.ts",
      content: REGRESSION_TEST,
    },
    testCommand: input.testCommand ?? [process.execPath, "test", "Argus-Tui/packages/opencode/test/calc.regression.test.ts"],
    existingChecks: input.existingChecks ?? [
      { name: "existing-calc-suite", command: [process.execPath, "test", "Argus-Tui/packages/opencode/test/existing.test.ts"] },
    ],
  }
}

export function fileText(path: string): string {
  return readFileSync(path, "utf-8")
}

export function pathExists(path: string): boolean {
  return existsSync(path)
}

/** Write a strategy module that the out-of-process worker can load by path. */
export function writeStrategyModule(dir: string, name: string, body: string): string {
  const file = join(dir, `${name}.ts`)
  writeFileSync(file, body, "utf-8")
  return file
}

export function slowUnconfirmedStrategyModule(dir: string, delayMs: number): string {
  return writeStrategyModule(
    dir,
    "slow-strategy",
    `export default {\n  name: "slow",\n  async propose() {\n    await Bun.sleep(${delayMs})\n    return { kind: "unconfirmed", reason: "slow fixture strategy" }\n  },\n}\n`,
  )
}

export function fixingStrategyModule(dir: string): string {
  return writeStrategyModule(
    dir,
    "fixing-strategy",
    `export default {\n  name: "fixture-fix",\n  propose() {\n    return {\n      kind: "patch",\n      files: { "Argus-Tui/packages/opencode/src/calc.ts": ${JSON.stringify(FIXED_CALC)} },\n      regressionTest: { path: "Argus-Tui/packages/opencode/test/calc.regression.test.ts", content: ${JSON.stringify(REGRESSION_TEST)} },\n      testCommand: [${JSON.stringify(process.execPath)}, "test", "Argus-Tui/packages/opencode/test/calc.regression.test.ts"],\n      existingChecks: [{ name: "existing", command: [${JSON.stringify(process.execPath)}, "test", "Argus-Tui/packages/opencode/test/existing.test.ts"] }],\n    }\n  },\n}\n`,
  )
}
