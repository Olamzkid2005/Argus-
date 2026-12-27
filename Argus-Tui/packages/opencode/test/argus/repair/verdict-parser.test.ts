/**
 * Milestone 5 — fail-safe verdict parsing (review round 2).
 *
 * A negated, ambiguous, missing or failed-tool reply must never be read as
 * VERIFIED.
 */
import { describe, expect, test } from "bun:test"
import { parseVerdict } from "../../../src/argus/repair/production-runner"

describe("milestone 5 — verdict parser", () => {
  test("an exact standalone verdict token parses", () => {
    expect(parseVerdict("VERIFIED")).toBe("VERIFIED")
    expect(parseVerdict("REJECTED")).toBe("REJECTED")
    expect(parseVerdict("INSUFFICIENT_EVIDENCE")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("VERIFIED_WITH_LIMITATIONS")).toBe("VERIFIED_WITH_LIMITATIONS")
  })

  test("an explicit Verdict declaration wins", () => {
    expect(parseVerdict("## Verdict: **VERIFIED**\n\nI checked the diff.")).toBe("VERIFIED")
    expect(parseVerdict("Verdict: REJECTED because the defect reproduces.")).toBe("REJECTED")
  })

  test("NOT VERIFIED and UNVERIFIED never produce VERIFIED", () => {
    expect(parseVerdict("NOT VERIFIED")).toBe("REJECTED")
    expect(parseVerdict("## Verdict: NOT VERIFIED")).toBe("REJECTED")
    expect(parseVerdict("The repair is UNVERIFIED.")).toBe("REJECTED")
    expect(parseVerdict("this is not verified")).toBe("REJECTED")
  })

  test("ambiguous output (multiple verdict tokens) is INSUFFICIENT_EVIDENCE, never VERIFIED", () => {
    expect(parseVerdict("VERIFIED OR REJECTED")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("maybe VERIFIED, maybe VERIFIED_WITH_LIMITATIONS")).toBe("INSUFFICIENT_EVIDENCE")
  })

  test("missing or empty output is INSUFFICIENT_EVIDENCE", () => {
    expect(parseVerdict("")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("   ")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("No verdict here, just prose.")).toBe("INSUFFICIENT_EVIDENCE")
  })

  test("a failed tool execution never produces VERIFIED", () => {
    expect(parseVerdict("VERIFIED", { toolFailed: true })).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("## Verdict: VERIFIED", { toolFailed: true })).toBe("INSUFFICIENT_EVIDENCE")
  })
})
