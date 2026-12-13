import { beforeEach, describe, expect, test } from "bun:test"
import {
  queryStrictEgress,
  resetStrictEgress,
  resolveStrictEgress,
  strictEgressFromEnvironment,
} from "../../../../src/argus/browser/strict-mode"
import { strictEgressEnabled } from "../../../../src/argus/browser/engine"

describe("strict egress configuration", () => {
  beforeEach(() => {
    resetStrictEgress()
    delete process.env.ARGUS_STRICT_EGRESS
  })

  test("recognized environment values decide, like Python", () => {
    for (const value of ["1", "true", "YES", " on "]) {
      expect(strictEgressFromEnvironment({ ARGUS_STRICT_EGRESS: value })?.enabled).toBe(true)
    }
    for (const value of ["0", "false", "No", "off"]) {
      expect(strictEgressFromEnvironment({ ARGUS_STRICT_EGRESS: value })?.enabled).toBe(false)
    }
    expect(strictEgressFromEnvironment({})).toBeNull()
  })

  test("an unrecognized value fails closed instead of assuming permissive", () => {
    const decision = strictEgressFromEnvironment({ ARGUS_STRICT_EGRESS: "maybe" })
    expect(decision?.enabled).toBe(true)
    expect(decision?.reason).toContain("refusing to assume permissive")
    expect(strictEgressEnabled({ ARGUS_STRICT_EGRESS: "maybe" })).toBe(true)
  })

  test("the Python flag store decides when the environment does not", () => {
    const decision = resolveStrictEgress({ query: () => ({ enabled: true, source: "feature_flag", reason: "" }) })
    expect(decision.enabled).toBe(true)
    expect(decision.source).toBe("feature_flag")
  })

  test("an unreadable configuration fails closed", () => {
    const failed = resolveStrictEgress({
      query: () => {
        throw new Error("flag store unavailable")
      },
    })
    expect(failed.enabled).toBe(true)
    expect(failed.source).toBe("unreadable")
    expect(failed.reason).toContain("unavailable")
  })

  test("a helper that cannot answer fails closed", () => {
    const decision = resolveStrictEgress({ query: () => null })
    expect(decision.enabled).toBe(true)
    expect(decision.source).toBe("unreadable")
  })

  test("a disabled flag store is honoured, so strict is not forced on", () => {
    const decision = resolveStrictEgress({ query: () => ({ enabled: false, source: "default", reason: "" }) })
    expect(decision.enabled).toBe(false)
  })

  test("the real Python decision is one boolean and matches its own module", () => {
    const decision = queryStrictEgress()
    expect(typeof decision.enabled).toBe("boolean")
    expect(["environment", "feature_flag", "default", "unreadable"]).toContain(decision.source)
  })
})
