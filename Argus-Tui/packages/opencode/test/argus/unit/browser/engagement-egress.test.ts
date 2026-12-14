import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  BrowserEgressScopeError,
  hostEntryFor,
  resolveBrowserScope,
  tunnelGrantFor,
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

  test("an explicit host grant authorizes the browser and its tunnel", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "app.example,*.api.example"
    process.env.ARGUS_BLOCKED_TARGETS = "admin.example"
    const scope = resolveBrowserScope("eng-1", "https://app.example/login")
    expect(scope.mode).toBe("allowlist")
    expect(scope.origin).toBe("https://app.example:443")
    expect(scope.authorization).toBe("operator-allowlist")
    expect(scope.tunnelGrant).toBe("app.example")
    // The operator's entries are passed through unchanged: no synthetic
    // host:port entry is added for the engagement target.
    expect(scope.allowedTargets).toEqual(["app.example", "*.api.example"])
    expect(scope.allowedTargets).not.toContain("app.example:443")
    expect(scope.blockedTargets).toEqual(["admin.example"])
  })

  test("a host-and-port grant authorizes only that port", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "app.example:443"
    const at443 = resolveBrowserScope("eng-1", "https://app.example/")
    expect(at443.tunnelGrant).toBe("app.example:443")
    expect(at443.allowedTargets).toEqual(["app.example:443"])

    // The same host on another port is not authorized by that grant, and the
    // resolver never widens it.
    expect(() => resolveBrowserScope("eng-1", "https://app.example:8443/")).toThrow(
      /not authorized by the operator's allowlist/,
    )
    expect(tunnelGrantFor(["app.example:443"], "app.example", 8443)).toBeNull()
  })

  test("an HTTPS origin-only grant does not authorize an opaque tunnel", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "https://app.example"
    // The exact URL is authorized for HTTPS on 443...
    expect(getTargetValidator().authorizeTarget("https://app.example").valid).toBe(true)
    // ...but a CONNECT tunnel is opaque, so the browser refuses to start.
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /not in a form that can authorize an opaque browser CONNECT tunnel/,
    )
    expect(() => resolveBrowserScope("eng-1", "https://app.example")).toThrow(
      /scheme-agnostic grant "app\.example:443"/,
    )
  })

  test("a path-specific grant does not become a host-wide tunnel grant", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "https://app.example/safe"
    expect(() => resolveBrowserScope("eng-1", "https://app.example/safe")).toThrow(
      BrowserEgressScopeError,
    )
  })

  test("a caller override cannot expand an origin or path permission", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "https://app.example"
    expect(() =>
      resolveBrowserScope("eng-1", "https://app.example", { targetSource: "override" }),
    ).toThrow(/scheme-agnostic grant/)
    // An override to a different host is denied outright.
    expect(() =>
      resolveBrowserScope("eng-1", "https://evil.example/", { targetSource: "override" }),
    ).toThrow(/not authorized by the operator's allowlist/)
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
    expect(resolveBrowserScope("eng-1", "https://other.example").allowedTargets).toEqual([
      "other.example",
    ])
  })

  test("warn mode without an allowlist keeps the configured policy", () => {
    process.env.ARGUS_SCOPE_MODE = "warn"
    const scope = resolveBrowserScope("eng-1", "https://app.example")
    // Documented legacy behaviour: an unconfigured scope uses the engagement
    // target, and says so, instead of claiming an operator grant.
    expect(scope.authorization).toBe("unconfigured-target")
    expect(scope.tunnelGrant).toBe("")
    expect(scope.allowedTargets).toEqual(["app.example:443"])
  })

  test("an explicit host wildcard authorizes a one-label subdomain tunnel", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "*.app.example"
    const scope = resolveBrowserScope("eng-1", "https://api.app.example")
    expect(scope.tunnelGrant).toBe("*.app.example")
    expect(tunnelGrantFor(["*.app.example"], "deep.api.app.example", 443)).toBeNull()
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
    expect(scope.allowedTargets).toEqual(["app.example"])
    expect(scope.allowedTargets).not.toContain("evil.example:443")
    expect(scope.allowedTargets).not.toContain("evil.example")
  })

  test("the resolved list is never broader than the operator's grant", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "https://app.example/safe,app.example"
    // The path grant alone is too narrow; the explicit host grant authorizes
    // the tunnel and the list is still passed through unchanged.
    const scope = resolveBrowserScope("eng-1", "https://app.example/safe")
    expect(scope.allowedTargets).toEqual(["https://app.example/safe", "app.example"])
    expect(scope.tunnelGrant).toBe("app.example")
    expect(scope.allowedTargets).not.toContain("app.example:443")
  })

  test("an unconfigured override is labelled as target-derived, not operator", () => {
    process.env.ARGUS_SCOPE_MODE = "warn"
    const scope = resolveBrowserScope("eng-1", "https://override.example", {
      targetSource: "override",
    })
    expect(scope.targetSource).toBe("override")
    expect(scope.authorization).toBe("unconfigured-target")
  })

  test("an IPv6 host-and-port grant is passed through and authorizes its tunnel", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "[2001:db8::1]:8443"
    const scope = resolveBrowserScope("eng-1", "https://[2001:db8::1]:8443/")
    expect(scope.origin).toBe("https://[2001:db8::1]:8443")
    expect(scope.allowedTargets).toEqual(["[2001:db8::1]:8443"])
    expect(scope.tunnelGrant).toBe("[2001:db8::1]:8443")
    // The same host on another port is not covered by the port-scoped grant.
    expect(() => resolveBrowserScope("eng-1", "https://[2001:db8::1]/")).toThrow(
      /not authorized by the operator's allowlist/,
    )
  })

  test("an IPv6 CIDR grant authorizes a tunnel inside its range", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "2001:db8::/32"
    const scope = resolveBrowserScope("eng-1", "https://[2001:db8::5]/")
    expect(scope.allowedTargets).toEqual(["2001:db8::/32"])
    expect(scope.tunnelGrant).toBe("2001:db8::/32")
    expect(() => resolveBrowserScope("eng-1", "https://[2001:db9::5]/")).toThrow(
      /not authorized by the operator's allowlist/,
    )
  })

  test("an IPv4 CIDR grant is honored by the validator and the tunnel check", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "127.0.0.0/8"
    const scope = resolveBrowserScope("eng-1", "http://127.0.0.1:8899/")
    expect(scope.tunnelGrant).toBe("127.0.0.0/8")
    expect(scope.allowedTargets).toEqual(["127.0.0.0/8"])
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
