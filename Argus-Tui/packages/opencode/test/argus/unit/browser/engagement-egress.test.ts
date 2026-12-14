import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import {
  BrowserEgressScopeError,
  hostEntryFor,
  resolveBrowserScope,
} from "../../../../src/argus/browser/engagement-egress"
import { resetTargetValidator } from "../../../../src/argus/shared/target-validator"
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

  test("carries the operator allowlist and the target's port-scoped host entry", () => {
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

  test("an allowlist that does not authorize the target refuses the browser", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "other.example"
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /not authorized by the operator's allowlist/,
    )
  })

  test("a configured but empty allowlist denies instead of opening up", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = " "
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      BrowserEgressScopeError,
    )
  })

  test("the strict decision is the shared one, including the flag store", () => {
    const previousMode = process.env.ARGUS_SCOPE_MODE
    const previousStrict = process.env.ARGUS_STRICT_EGRESS
    try {
      process.env.ARGUS_SCOPE_MODE = "warn"
      process.env.ARGUS_STRICT_EGRESS = "0"
      resetStrictEgress()
      expect(resolveBrowserScope("eng-1", "http://app.example").strict).toBe(false)
      process.env.ARGUS_STRICT_EGRESS = "1"
      expect(resolveBrowserScope("eng-1", "http://app.example").strict).toBe(true)
    } finally {
      if (previousMode === undefined) delete process.env.ARGUS_SCOPE_MODE
      else process.env.ARGUS_SCOPE_MODE = previousMode
      if (previousStrict === undefined) delete process.env.ARGUS_STRICT_EGRESS
      else process.env.ARGUS_STRICT_EGRESS = previousStrict
      resetStrictEgress()
    }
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
