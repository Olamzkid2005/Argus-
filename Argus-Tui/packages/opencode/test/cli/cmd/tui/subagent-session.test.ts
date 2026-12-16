import { describe, expect, test } from "bun:test"
import { resolveSubagentSessionID } from "../../../../src/cli/cmd/tui/routes/session/subagent-session"

const parentID = "ses_0123456789abcdefghijklmnop"
const childID = "ses_1123456789abcdefghijklmnop"
const otherID = "ses_2123456789abcdefghijklmnop"

const sessions = [
  { id: childID, parentID, title: "Fix bug (@recon subagent)", time: { created: 10 } },
  { id: otherID, parentID: "ses_3123456789abcdefghijklmnop", title: "Fix bug (@recon subagent)", time: { created: 20 } },
]

describe("resolveSubagentSessionID", () => {
  test("uses a valid recorded session id", () => {
    expect(
      resolveSubagentSessionID({
        recorded: childID,
        description: "Fix bug",
        agent: "recon",
        parentSessionID: parentID,
        sessions,
      }),
    ).toBe(childID)
  })

  test("recovers the child session when metadata was redacted", () => {
    expect(
      resolveSubagentSessionID({
        recorded: "__REDACTED__",
        description: "Fix bug",
        agent: "recon",
        parentSessionID: parentID,
        sessions,
      }),
    ).toBe(childID)
  })

  test("does not pick a child from another parent with the same title", () => {
    expect(
      resolveSubagentSessionID({
        recorded: undefined,
        description: "Fix bug",
        agent: "recon",
        parentSessionID: "ses_4123456789abcdefghijklmnop",
        sessions,
      }),
    ).toBeUndefined()
  })

  test("picks the newest matching child session", () => {
    expect(
      resolveSubagentSessionID({
        recorded: undefined,
        description: "Fix bug",
        agent: "recon",
        parentSessionID: parentID,
        sessions: [
          { id: "ses_0123456789abcdefghijklmnoa", parentID, title: "Fix bug (@recon subagent)", time: { created: 1 } },
          { id: "ses_0123456789abcdefghijklmnob", parentID, title: "Fix bug (@recon subagent)", time: { created: 5 } },
        ],
      }),
    ).toBe("ses_0123456789abcdefghijklmnob")
  })

  test("returns undefined when nothing matches", () => {
    expect(
      resolveSubagentSessionID({
        recorded: "__REDACTED__",
        description: "Missing task",
        agent: "recon",
        parentSessionID: parentID,
        sessions,
      }),
    ).toBeUndefined()
  })
})
