/** @jsxImportSource @opentui/solid */
import { describe, expect, test } from "bun:test"
import { subagentLabel, subagentPosition, subagentTokens } from "../../../../src/cli/cmd/tui/routes/session/subagent-footer"

describe("subagent footer resilience", () => {
  test("label survives a session whose title has not arrived yet", () => {
    expect(subagentLabel(undefined)).toBe("Subagent")
    expect(subagentLabel("")).toBe("Subagent")
    expect(subagentLabel("Audit agent core (@general subagent)")).toBe("General")
  })

  test("position survives a session with no parent or no timestamps", () => {
    expect(subagentPosition({ session: undefined, sessions: [] })).toEqual({ index: 0, total: 0 })

    const parentID = "ses_parent"
    const sessions = [
      { id: "ses_b", parentID },
      { id: "ses_a", parentID, time: { created: 1 } },
      { id: "ses_other", parentID: "ses_elsewhere" },
    ]
    // `ses_a` has the only timestamp, so it sorts first; a sibling without
    // `time` must not throw and must not be dropped from the count.
    expect(subagentPosition({ session: sessions[0], sessions })).toEqual({ index: 1, total: 2 })
    expect(subagentPosition({ session: sessions[1], sessions })).toEqual({ index: 2, total: 2 })
    expect(subagentPosition({ session: { id: "ses_a" }, sessions })).toEqual({ index: 0, total: 0 })
  })

  test("token total tolerates partially populated token blocks", () => {
    expect(subagentTokens({ tokens: undefined })).toBe(0)
    expect(subagentTokens({ tokens: {} })).toBe(0)
    expect(subagentTokens({ tokens: { input: 3, output: 2 } })).toBe(5)
    expect(
      subagentTokens({ tokens: { input: 1, output: 1, reasoning: 1, cache: { read: 1, write: 1 } } }),
    ).toBe(5)
  })
})
