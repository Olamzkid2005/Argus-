import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  BrowserEgressScopeError,
  hostEntryFor,
  resolveBrowserScope,
} from "../../../../src/argus/browser/engagement-egress"
import {
  getTargetValidator,
  resetTargetValidator,
} from "../../../../src/argus/shared/target-validator"
import { setConfigPaths } from "../../../../src/argus/config/paths"
import { resetStrictEgress } from "../../../../src/argus/browser/strict-mode"

const managed = [
  "ARGUS_SCOPE_MODE",
  "ARGUS_ALLOWED_TARGETS",
  "ARGUS_BLOCKED_TARGETS",
  "ARGUS_STRICT_EGRESS",
  "ARGUS_FF_STRICT_EGRESS",
]

function clearEnv() {
  for (const key of managed) delete process.env[key]
  setConfigPaths({})
  resetTargetValidator()
  resetStrictEgress()
}

describe("authoritative browser scope", () => {
  beforeEach(clearEnv)
  afterEach(clearEnv)

  test("refuses to resolve without an engagement", () => {
    expect(() => resolveBrowserScope("", "http://app.example")).toThrow(BrowserEgressScopeError)
    expect(() => resolveBrowserScope("  ", "http://app.example")).toThrow(
      /requires an engagement/,
    )
  })

  test("refuses a target that is not an absolute http(s) URL", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "app.example"
    expect(() => resolveBrowserScope("eng-1", "app.example")).toThrow(/absolute http\(s\) URL/)
    expect(() => resolveBrowserScope("eng-1", "")).toThrow(/no target/)
  })

  test("allowlist mode with a matching target succeeds", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "app.example,*.api.example"
    process.env.ARGUS_BLOCKED_TARGETS = "admin.example"
    const scope = resolveBrowserScope("eng-1", "https://app.example/login")
    expect(scope.mode).toBe("allowlist")
    expect(scope.origin).toBe("https://app.example:443")
    expect(scope.allowedTargets).toContain("app.example:443")
    expect(scope.allowedTargets).toContain("app.example")
    expect(scope.allowedTargets).toContain("*.api.example")
    expect(scope.blockedTargets).toEqual(["admin.example"])
  })

  test("allowlist mode with a nonmatching target fails", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "other.example"
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /not authorized by the operator's allowlist/,
    )
  })

  test("warn mode with a non-empty allowlist denies a nonmatching target", () => {
    process.env.ARGUS_SCOPE_MODE = "warn"
    process.env.ARGUS_ALLOWED_TARGETS = "other.example"
    // The existing validator denies it, so the browser must too.
    expect(getTargetValidator().authorizeTarget("https://app.example").valid).toBe(false)
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /not authorized by the operator's allowlist/,
    )
    expect(resolveBrowserScope("eng-1", "https://other.example").origin).toBe(
      "https://other.example:443",
    )
  })

  test("open mode with a non-empty allowlist follows the validator", () => {
    process.env.ARGUS_SCOPE_MODE = "open"
    process.env.ARGUS_ALLOWED_TARGETS = "other.example"
    expect(getTargetValidator().authorizeTarget("https://app.example").valid).toBe(false)
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      BrowserEgressScopeError,
    )
    expect(resolveBrowserScope("eng-1", "https://other.example").allowedTargets).toContain(
      "other.example:443",
    )
  })

  test("warn mode without an allowlist keeps the configured policy", () => {
    process.env.ARGUS_SCOPE_MODE = "warn"
    const scope = resolveBrowserScope("eng-1", "https://app.example")
    expect(scope.allowedTargets).toEqual(["app.example:443"])
  })

  test("a configured but empty allowlist denies instead of opening up", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = " "
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      BrowserEgressScopeError,
    )
  })

  test("a blocked target is rejected even when it matches the allowlist", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "app.example"
    process.env.ARGUS_BLOCKED_TARGETS = "app.example"
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /blocked by the operator/,
    )
  })

  test("a malformed configuration fails closed for the browser", () => {
    const directory = mkdtempSync(join(tmpdir(), "argus-browser-scope-"))
    const broken = join(directory, "argus.config.yaml")
    writeFileSync(broken, "security: [unterminated\n", "utf-8")
    setConfigPaths({ user: join(directory, "missing.yaml"), project: broken })
    resetTargetValidator()
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /denying every browser target/,
    )
  })

  test("a denied target is never added to a resolved allowlist", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "app.example"
    const scope = resolveBrowserScope("eng-1", "https://app.example")
    expect(() => resolveBrowserScope("eng-1", "https://evil.example")).toThrow(
      BrowserEgressScopeError,
    )
    expect(scope.allowedTargets).not.toContain("evil.example:443")
    expect(scope.allowedTargets).not.toContain("evil.example")
  })

  test("the strict decision is the shared one, including the flag store", () => {
    process.env.ARGUS_SCOPE_MODE = "warn"
    expect(resolveBrowserScope("eng-1", "http://app.example").strict).toBe(false)
    resetStrictEgress()
    process.env.ARGUS_STRICT_EGRESS = "1"
    expect(resolveBrowserScope("eng-1", "http://app.example").strict).toBe(true)
  })

  test("IPv6 targets get a bracketed host entry", () => {
    expect(hostEntryFor({ scheme: "https", host: "2001:db8::1", port: 8443 })).toBe(
      "[2001:db8::1]:8443",
    )
    expect(hostEntryFor({ scheme: "http", host: "app.example", port: 80 })).toBe(
      "app.example:80",
    )
  })
})
