/**
 * Scope resolution tests.
 *
 * `argus.config.yaml` ships mode: warn with an empty allowed_targets list, so an
 * authorized run needs a way to declare its scope without editing committed
 * config — and `doctor` plus the autonomous-mode guard must read exactly the
 * values the enforcer uses. These tests pin ARGUS_SCOPE_MODE /
 * ARGUS_ALLOWED_TARGETS and their precedence over the file.
 */

import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { PROJECT_ROOT } from "../../../../src/argus/shared/path"
import { resetTargetValidator } from "../../../../src/argus/shared/target-validator"
import { setConfigPaths } from "../../../../src/argus/config/paths"

const ENV_MODE = "ARGUS_SCOPE_MODE"
const ENV_TARGETS = "ARGUS_ALLOWED_TARGETS"

let savedEnv: Record<string, string | undefined> = {}
let projectConfig: string
let savedCwd: string

beforeEach(() => {
  // `process.chdir` is process-global and bun runs every test file in one
  // process. Changing cwd here used to silently break unrelated files that
  // resolve assets relative to it (doctor's tool-definitions, the config
  // writer's child processes, the TUI dialog harness). Recorded so the leak
  // fails here instead of somewhere else.
  savedCwd = process.cwd()
  savedEnv = { [ENV_MODE]: process.env[ENV_MODE], [ENV_TARGETS]: process.env[ENV_TARGETS] }
  delete process.env[ENV_MODE]
  delete process.env[ENV_TARGETS]
  // The validator reads the project config from the configured path, so tests
  // point it at their own file instead of depending on the process cwd.
  projectConfig = join(mkdtempSync(join(tmpdir(), "scope-resolution-")), "argus.config.yaml")
  setConfigPaths({ project: projectConfig, user: join(tmpdir(), "no-such-user-config.yaml") })
  // `TargetValidator.load()` caches the first scope it reads, and
  // `scopeEnvironment()` reads through the process-wide singleton. Without this
  // reset a test that sets ARGUS_SCOPE_MODE=allowlist leaves `allowlist` +
  // empty allowlist cached for every later test file in this process, which
  // then refuses targets no test configured.
  resetTargetValidator()
})

afterEach(() => {
  // Restore first so a failure is attributed to the test that leaked, then
  // fail that test: a silent cwd change breaks sibling files in this process.
  const leaked = process.cwd() !== savedCwd
  if (leaked) process.chdir(savedCwd)
  setConfigPaths({})
  rmSync(projectConfig, { force: true })
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  resetTargetValidator()
  expect({ cwdChanged: leaked }).toEqual({ cwdChanged: false })
})

async function loadScope() {
  const { TargetValidator } = await import("../../../../src/argus/shared/target-validator")
  // No constructor config => load() reads the file (if any) then env overrides.
  return new TargetValidator().load().scope!
}

describe("scope configuration resolution", () => {
  test("defaults to warn with no targets when nothing is configured", async () => {
    const scope = await loadScope()
    expect(scope.mode).toBe("warn")
    expect(scope.allowed_targets).toEqual([])
  })

  test("reads mode and targets from argus.config.yaml", async () => {
    writeFileSync(projectConfig, "security:\n  scope:\n    mode: allowlist\n    allowed_targets:\n      - file.example.com\n")
    const scope = await loadScope()
    expect(scope.mode).toBe("allowlist")
    expect(scope.allowed_targets).toEqual(["file.example.com"])
  })

  test("the committed project config resolves as warn", async () => {
    setConfigPaths({ project: join(PROJECT_ROOT, "argus.config.yaml") })
    const scope = await loadScope()
    // The committed config is intentionally conservative.
    expect(scope.mode).toBe("warn")
  })

  test("ARGUS_SCOPE_MODE overrides the file", async () => {
    writeFileSync(projectConfig, "security:\n  scope:\n    mode: warn\n")
    process.env[ENV_MODE] = "allowlist"
    const scope = await loadScope()
    expect(scope.mode).toBe("allowlist")
  })

  test("ARGUS_ALLOWED_TARGETS is parsed, trimmed and overrides the file", async () => {
    writeFileSync(projectConfig, "security:\n  scope:\n    allowed_targets:\n      - file.example.com\n")
    process.env[ENV_TARGETS] = " 127.0.0.1 , example.com ,, "
    const scope = await loadScope()
    expect(scope.allowed_targets).toEqual(["127.0.0.1", "example.com"])
  })

  test("env overrides apply even with no config file", async () => {
    process.env[ENV_MODE] = "allowlist"
    process.env[ENV_TARGETS] = "127.0.0.1"
    const scope = await loadScope()
    expect(scope.mode).toBe("allowlist")
    expect(scope.allowed_targets).toEqual(["127.0.0.1"])
  })

  test("a blank ARGUS_ALLOWED_TARGETS does not clear the file's targets", async () => {
    // Read the committed config through the configured path. Chdir would leak
    // into every later test file in this bun process (cwd is global).
    setConfigPaths({ project: join(PROJECT_ROOT, "argus.config.yaml") })
    process.env[ENV_TARGETS] = "   "
    const scope = await loadScope()
    // Committed config has no targets; the point is that the blank value is
    // ignored rather than producing [""].
    expect(scope.allowed_targets).toEqual([])
  })

  test("env-scoped allowlist actually rejects out-of-scope targets", async () => {
    process.env[ENV_MODE] = "allowlist"
    process.env[ENV_TARGETS] = "127.0.0.1"
    const { TargetValidator } = await import("../../../../src/argus/shared/target-validator")
    const validator = new TargetValidator()

    const allowed = await validator.validateTarget("http://127.0.0.1:8899")
    expect(allowed.valid).toBe(true)

    const denied = await validator.validateTarget("http://example.org")
    expect(denied.valid).toBe(false)
    expect(denied.reason).toBe("not_in_allowed_targets")
  })
})

describe("scopeEnvironment worker forwarding", () => {
  // Regression: only allowlist mode was forwarded, so a run authorized as
  // warn/open at the phase level was denied tool-by-tool in the worker
  // (web_scanner M-25) under the allowlist default. Every configured mode
  // must travel to the worker so both layers agree.
  async function forwardedEnv() {
    const mod = await import("../../../../src/argus/shared/target-validator")
    mod.resetTargetValidator()
    return mod.scopeEnvironment()
  }

  test("warn mode is forwarded even with an empty allowlist", async () => {
    setConfigPaths({ project: join(PROJECT_ROOT, "argus.config.yaml") })
    const env = await forwardedEnv()
    expect(env[ENV_MODE]).toBe("warn")
    expect(ENV_TARGETS in env).toBe(false)
  })

  test("allowlist with targets forwards mode and targets", async () => {
    process.env[ENV_MODE] = "allowlist"
    process.env[ENV_TARGETS] = "example.com, 127.0.0.1"
    const env = await forwardedEnv()
    expect(env[ENV_MODE]).toBe("allowlist")
    expect(env[ENV_TARGETS]).toBe("example.com,127.0.0.1")
  })

  test("allowlist with no targets stays fail-closed via the sentinel", async () => {
    process.env[ENV_MODE] = "allowlist"
    const env = await forwardedEnv()
    expect(env[ENV_MODE]).toBe("allowlist")
    expect(env[ENV_TARGETS]).toBe(" ")
  })
})
