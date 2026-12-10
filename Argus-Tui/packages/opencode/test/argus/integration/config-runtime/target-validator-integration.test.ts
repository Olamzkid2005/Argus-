/**
 * TargetValidator integration with the real configuration files.
 *
 * These tests exercise the enforcement singleton (getTargetValidator), not a
 * hand-built validator: they prove the overlay's saved values reach the same
 * instance an assessment uses, with User → Project → Environment precedence.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from "fs"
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
  dir = realpathSync(mkdtempSync(join(tmpdir(), "target-validator-integration-")))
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

  test("a malformed project config makes validateTarget deny the target", async () => {
    // An unterminated flow collection is a real YAML parse error.
    write(projectConfig(), "security:\n  scope: {mode: allowlist\n")
    const validator = getTargetValidator()
    expect(validator.scopeConfigurationState).toBe("fail_closed")
    const result = await validator.validateTarget("http://127.0.0.1:8899")
    expect(result.valid).toBe(false)
    expect(result.reason).toBe("configuration_fail_closed")
    // It remains deny-all for an ordinary hostname, not only IP literals.
    expect((await validator.validateTarget("https://example.com")).valid).toBe(false)
  })

  test("blocked targets from user config are enforced", async () => {
    write(userConfig(), "security:\n  scope:\n    blocked_targets:\n      - blocked.example.com\n")
    const result = await getTargetValidator().validateTarget("http://blocked.example.com")
    expect(result.valid).toBe(false)
    expect(result.reason).toBe("blocked_target")
  })

  // The project file is merged field by field: previously the whole config was
  // replaced per file, so a project file with only `mode` reset the user
  // file's allowed_targets to [] and silently disabled the allowlist.
  test("a project file only overrides the fields it sets", () => {
    write(userConfig(), "security:\n  scope:\n    mode: allowlist\n    allowed_targets:\n      - user.example.com\n    blocked_targets:\n      - evil.example.com\n")
    write(projectConfig(), "security:\n  scope:\n    mode: warn\n")
    const scope = getTargetValidator().load().scope
    expect(scope?.mode).toBe("warn")
    expect(scope?.allowed_targets).toEqual(["user.example.com"])
    expect(scope?.blocked_targets).toEqual(["evil.example.com"])
  })

  test("mixed-field user/project configuration keeps both sources", async () => {
    write(userConfig(), "security:\n  scope:\n    allowed_targets:\n      - user.example.com\n")
    write(projectConfig(), "security:\n  scope:\n    blocked_targets:\n      - project-blocked.example.com\n")
    const validator = getTargetValidator()
    const scope = validator.load().scope
    expect(scope?.allowed_targets).toEqual(["user.example.com"])
    expect(scope?.blocked_targets).toEqual(["project-blocked.example.com"])
    // Both lists are live: the user allowlist still authorizes, the project
    // denylist still rejects.
    expect(validator.isScopeAuthorized("http://user.example.com")).toBe(true)
    const blocked = await validator.validateTarget("http://project-blocked.example.com")
    expect(blocked.reason).toBe("blocked_target")
  })

  test("a malformed user file stays fail-closed even with a valid project file", async () => {
    write(userConfig(), "security:\n  scope: {mode: allowlist\n")
    write(projectConfig(), "security:\n  scope:\n    mode: open\n    allowed_targets:\n      - *\n")
    const validator = getTargetValidator()
    // The later valid file must not silently reopen scope after the error.
    expect(validator.scopeConfigurationState).toBe("fail_closed")
    expect(validator.load().scope?.mode).toBe("allowlist")
    expect(validator.load().scope?.allowed_targets).toEqual([])
    expect((await validator.validateTarget("https://example.com")).valid).toBe(false)
    expect(scopeEnvironment()["ARGUS_ALLOWED_TARGETS"]).toBe(" ")
  })

  test("environment overrides do not reopen a malformed configuration", async () => {
    write(projectConfig(), "security:\n  scope: {mode: allowlist\n")
    process.env["ARGUS_SCOPE_MODE"] = "open"
    process.env["ARGUS_ALLOWED_TARGETS"] = "*"
    const result = await getTargetValidator().validateTarget("https://example.com")
    expect(result.valid).toBe(false)
    expect(result.reason).toBe("configuration_fail_closed")
  })

  test("an intentionally empty allowlist in allowlist mode rejects targets", async () => {
    write(projectConfig(), "security:\n  scope:\n    mode: allowlist\n    allowed_targets: []\n")
    expect(getTargetValidator().scopeConfigurationState).toBe("configured")
    const result = await getTargetValidator().validateTarget("https://example.com")
    expect(result.valid).toBe(false)
    expect(result.reason).toBe("not_in_allowed_targets")
  })

  test("an unconfigured installation retains warn-mode compatibility", async () => {
    const result = await getTargetValidator().validateTarget("https://example.com")
    expect(getTargetValidator().scopeConfigurationState).toBe("unconfigured")
    expect(result.valid).toBe(true)
  })

  // The Python worker reads its own argus_config.yaml, so the policy must travel
  // in the worker environment or it only ever reaches the TS validator.
  test("the git-host policy is forwarded to the worker environment", () => {
    write(projectConfig(), "security:\n  scope:\n    git_host_policy: allow_all\n    allowed_git_hosts:\n      - extra.example.com\n")
    const env = scopeEnvironment()
    expect(env["ARGUS_GIT_HOST_POLICY"]).toBe("allow_all")
    expect(env["ARGUS_ALLOWED_GIT_HOSTS"]).toBe("extra.example.com")
  })

  test("an explicitly empty forwarded git-host list remains present", () => {
    write(projectConfig(), "security:\n  scope:\n    mode: allowlist\n    git_host_policy: allowlist\n    allowed_git_hosts: []\n")
    const env = scopeEnvironment()
    expect(env["ARGUS_GIT_HOST_POLICY"]).toBe("allowlist")
    expect("ARGUS_ALLOWED_GIT_HOSTS" in env).toBe(true)
    expect(env["ARGUS_ALLOWED_GIT_HOSTS"]).toBe("")
  })

  test("environment still wins over the merged files", () => {
    write(userConfig(), "security:\n  scope:\n    mode: warn\n    allowed_targets:\n      - user.example.com\n")
    write(projectConfig(), "security:\n  scope:\n    allowed_targets:\n      - project.example.com\n")
    process.env["ARGUS_SCOPE_MODE"] = "allowlist"
    process.env["ARGUS_ALLOWED_TARGETS"] = "env.example.com"
    const scope = getTargetValidator().load().scope
    expect(scope?.mode).toBe("allowlist")
    expect(scope?.allowed_targets).toEqual(["env.example.com"])
  })
})
