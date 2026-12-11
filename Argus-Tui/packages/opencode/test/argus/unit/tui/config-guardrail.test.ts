/**
 * Confirmation semantics for security-sensitive changes.
 *
 * The allowlist comparison used to be reversed: narrowing the allowlist asked
 * for confirmation while widening it did not.
 */
import { describe, expect, test } from "bun:test"
import { weakensGuardrail } from "../../../../src/argus/tui/config-dialog"
import { SETTINGS } from "../../../../src/argus/config/settings"

const setting = (id: string) => SETTINGS.find((entry) => entry.id === id)!

describe("weakensGuardrail", () => {
  test("expanding the allowlist requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.allowed_targets"), "a.test, b.test", "a.test")).toBe(true)
  })

  test("a same-count allowlist replacement requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.allowed_targets"), "b.test", "a.test")).toBe(true)
  })

  test("clearing a non-empty allowlist requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.allowed_targets"), "", "a.test")).toBe(true)
  })

  test("narrowing the allowlist does not require confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.allowed_targets"), "a.test", "a.test, b.test")).toBe(false)
  })

  test("re-ordering the allowlist does not require confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.allowed_targets"), "b.test, a.test", "a.test, b.test")).toBe(false)
  })

  test("removing a blocked entry requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.blocked_targets"), "a.test", "a.test, evil.test")).toBe(true)
  })

  test("a same-count blocked replacement requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.blocked_targets"), "other.test", "evil.test")).toBe(true)
  })

  test("adding a blocked entry does not require confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.blocked_targets"), "a.test, evil.test", "a.test")).toBe(false)
  })

  test("loosening scope mode requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.mode"), "warn", "allowlist")).toBe(true)
    expect(weakensGuardrail(setting("security.scope.mode"), "open", "warn")).toBe(true)
  })

  test("tightening scope mode does not require confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.mode"), "allowlist", "warn")).toBe(false)
  })

  test("disabling approval gates or encryption requires confirmation", () => {
    expect(weakensGuardrail(setting("features.approval_gates"), "false", "true")).toBe(true)
    expect(weakensGuardrail(setting("storage.encryption.enabled"), "false", "true")).toBe(true)
    expect(weakensGuardrail(setting("features.approval_gates"), "true", "false")).toBe(false)
  })

  test("switching the git host policy to allow_all requires confirmation", () => {
    expect(weakensGuardrail(setting("security.scope.git_host_policy"), "allow_all", "allowlist")).toBe(true)
    expect(weakensGuardrail(setting("security.scope.git_host_policy"), "allowlist", "allow_all")).toBe(false)
  })
})
