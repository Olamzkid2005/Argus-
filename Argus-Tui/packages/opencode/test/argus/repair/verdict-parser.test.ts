/**
 * Milestone 5 — fail-safe verdict parsing (review round 2).
 *
 * A negated, ambiguous, missing or failed-tool reply must never be read as
 * VERIFIED. Parsing is exact standalone or an explicit Verdict declaration,
 * never a substring match.
 */
import { describe, expect, test } from "bun:test"
import { parseVerdict } from "../../../src/argus/repair/production-runner"

describe("milestone 5 — verdict parser", () => {
  test("an exact standalone verdict token parses", () => {
    expect(parseVerdict("VERIFIED")).toBe("VERIFIED")
    expect(parseVerdict("REJECTED")).toBe("REJECTED")
    expect(parseVerdict("INSUFFICIENT_EVIDENCE")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("VERIFIED_WITH_LIMITATIONS")).toBe("VERIFIED_WITH_LIMITATIONS")
    expect(parseVerdict("## **VERIFIED**")).toBe("VERIFIED")
    expect(parseVerdict("I inspected the diff.\n\nVERIFIED\n")).toBe("VERIFIED")
  })

  test("an explicit Verdict declaration wins", () => {
    expect(parseVerdict("## Verdict: **VERIFIED**\n\nI checked the diff.")).toBe("VERIFIED")
    expect(parseVerdict("**Final verdict:** VERIFIED_WITH_LIMITATIONS")).toBe(
      "VERIFIED_WITH_LIMITATIONS",
    )
    expect(parseVerdict("Verdict: REJECTED because the defect reproduces.")).toBe("REJECTED")
    expect(parseVerdict("- Verdict - INSUFFICIENT_EVIDENCE")).toBe("INSUFFICIENT_EVIDENCE")
  })

  test("an explanatory verdict prose line does not block an exact standalone token", () => {
    expect(
      parseVerdict(
        "**Verdict: defect reproduced at base, candidate corrects it, tests pass.**\n\nVERIFIED",
      ),
    ).toBe("VERIFIED")
    expect(parseVerdict("Verdict: defect reproduced at base, tests pass.")).toBe(
      "INSUFFICIENT_EVIDENCE",
    )
    expect(parseVerdict("Verdict: SOMETHING_ELSE\nVERIFIED")).toBe("INSUFFICIENT_EVIDENCE")
  })

  test("NOT VERIFIED and UNVERIFIED never produce VERIFIED", () => {
    expect(parseVerdict("NOT VERIFIED")).toBe("REJECTED")
    expect(parseVerdict("NOT_VERIFIED")).toBe("REJECTED")
    expect(parseVerdict("## Verdict: NOT VERIFIED")).toBe("REJECTED")
    expect(parseVerdict("## Verdict: **UNVERIFIED**")).toBe("REJECTED")
    expect(parseVerdict("The repair is UNVERIFIED.")).toBe("REJECTED")
    expect(parseVerdict("this is not verified")).toBe("REJECTED")
  })

  test("a verdict token embedded in prose is not accepted as VERIFIED", () => {
    expect(parseVerdict("I cannot mark this VERIFIED because the tests fail.")).toBe(
      "INSUFFICIENT_EVIDENCE",
    )
    expect(parseVerdict("Do not write VERIFIED until every check passes.")).toBe(
      "INSUFFICIENT_EVIDENCE",
    )
    expect(parseVerdict("The repair is not yet verified.")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("This looks like VERIFIED_WITH_LIMITATIONS to me, maybe.")).toBe(
      "INSUFFICIENT_EVIDENCE",
    )
  })

  test("ambiguous output (multiple verdict tokens) is INSUFFICIENT_EVIDENCE, never VERIFIED", () => {
    expect(parseVerdict("VERIFIED OR REJECTED")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("VERIFIED\nREJECTED")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("maybe VERIFIED, maybe VERIFIED_WITH_LIMITATIONS")).toBe(
      "INSUFFICIENT_EVIDENCE",
    )
    expect(parseVerdict("Verdict: VERIFIED\nVerdict: REJECTED")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("Verdict: VERIFIED\nREJECTED")).toBe("INSUFFICIENT_EVIDENCE")
    expect(parseVerdict("Verdict: SOMETHING_ELSE")).toBe("INSUFFICIENT_EVIDENCE")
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
