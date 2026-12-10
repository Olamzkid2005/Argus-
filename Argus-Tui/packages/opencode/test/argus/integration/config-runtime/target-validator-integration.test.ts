/**
 * TargetValidator integration with the real configuration files.
 *
 * These tests exercise the enforcement singleton (getTargetValidator), not a
 * hand-built validator: they prove the overlay's saved values reach the same
 * instance an assessment uses, with User → Project → Environment precedence.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { setConfigPaths } from "../../../../src/argus/config/paths"
import {
  getTargetValidator,
  refreshTargetValidator,
  resetTargetValidator,
  scopeEnvironment,
} from "../../../../src/argus/shared/target-validator"
import { writeSetting, SETTINGS } from "../../../../src/argus/config/settings"

let dir: string
let savedEnv: Record<string, string | undefined>

const ENV_KEYS = ["ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_BLOCKED_TARGETS"] as const

const userConfig = () => join(dir, "user", "config.yaml")
const projectConfig = () => join(dir, "project", "argus.config.yaml")

function write(path: string, contents: string) {
  mkdirSync(join(path, ".."), { recursive: true })
  writeFileSync(path, contents)
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "target-validator-integration-"))
  savedEnv = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]))
  for (const key of ENV_KEYS) delete process.env[key]
  setConfigPaths({ user: userConfig(), project: projectConfig() })
  resetTargetValidator()
})

afterEach(() => {
  setConfigPaths({})
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key]
    else process.env[key] = savedEnv[key]
  }
  resetTargetValidator()
  rmSync(dir, { recursive: true, force: true })
})

describe("TargetValidator reads the real configuration files", () => {
  test("user scope settings are read", () => {
    write(userConfig(), "security:\n  scope:\n    mode: allowlist\n    allowed_targets:\n      - user.example.com\n")
    const scope = getTargetValidator().load().scope
    expect(scope?.mode).toBe("allowlist")
    expect(scope?.allowed_targets).toEqual(["user.example.com"])
  })

  test("project settings override user settings", () => {
    write(userConfig(), "security:\n  scope:\n    mode: allowlist\n    allowed_targets:\n      - user.example.com\n")
    write(projectConfig(), "security:\n  scope:\n    mode: warn\n    allowed_targets:\n      - project.example.com\n")
    const scope = getTargetValidator().load().scope
    expect(scope?.mode).toBe("warn")
    expect(scope?.allowed_targets).toEqual(["project.example.com"])
  })

  test("environment settings override both files", () => {
    write(userConfig(), "security:\n  scope:\n    mode: open\n")
    write(projectConfig(), "security:\n  scope:\n    mode: warn\n")
    process.env["ARGUS_SCOPE_MODE"] = "allowlist"
    process.env["ARGUS_ALLOWED_TARGETS"] = "env.example.com"
    const scope = getTargetValidator().load().scope
    expect(scope?.mode).toBe("allowlist")
    expect(scope?.allowed_targets).toEqual(["env.example.com"])
  })

  test("a saved security setting refreshes the singleton in the same process", () => {
    expect(getTargetValidator().load().scope?.mode).toBe("warn")

    const setting = SETTINGS.find((entry) => entry.id === "security.scope.mode")!
    writeSetting(setting, "user", "allowlist")
    refreshTargetValidator()

    expect(getTargetValidator().load().scope?.mode).toBe("allowlist")
  })

  test("a subsequent assessment uses the newly saved scope", async () => {
    const setting = SETTINGS.find((entry) => entry.id === "security.scope.allowed_targets")!
    writeSetting(setting, "user", "127.0.0.1")
    // A saved allowlist still needs allowlist mode to reject anything.
    writeSetting(SETTINGS.find((entry) => entry.id === "security.scope.mode")!, "user", "allowlist")
    refreshTargetValidator()

    const validator = getTargetValidator()
    expect((await validator.validateTarget("http://127.0.0.1:8899")).valid).toBe(true)
    const denied = await validator.validateTarget("http://out.example.org")
    expect(denied.valid).toBe(false)
    expect(denied.reason).toBe("not_in_allowed_targets")
  })

  test("the forwarded worker environment reflects the saved scope", () => {
    writeSetting(SETTINGS.find((entry) => entry.id === "security.scope.allowed_targets")!, "user", "a.example.com,b.example.com")
    writeSetting(SETTINGS.find((entry) => entry.id === "security.scope.mode")!, "user", "allowlist")
    refreshTargetValidator()

    const env = scopeEnvironment()
    expect(env["ARGUS_SCOPE_MODE"]).toBe("allowlist")
    expect(env["ARGUS_ALLOWED_TARGETS"]).toBe("a.example.com,b.example.com")
  })

  test("a malformed config file fails closed instead of opening scope", () => {
    // An unterminated flow collection is a real YAML parse error.
    write(projectConfig(), "security:\n  scope: {mode: allowlist\n")
    const validator = getTargetValidator()
    // Unreadable config resolves to allowlist mode with no allowlist, so the
    // worker receives the fail-closed sentinel rather than an allow-all scope.
    expect(validator.load().scope?.mode).toBe("allowlist")
    const env = scopeEnvironment()
    expect(env["ARGUS_SCOPE_MODE"]).toBe("allowlist")
    expect(env["ARGUS_ALLOWED_TARGETS"]).toBe(" ")
  })

  test("blocked targets from user config are enforced", async () => {
    write(userConfig(), "security:\n  scope:\n    blocked_targets:\n      - blocked.example.com\n")
    const result = await getTargetValidator().validateTarget("http://blocked.example.com")
    expect(result.valid).toBe(false)
    expect(result.reason).toBe("blocked_target")
  })
})
