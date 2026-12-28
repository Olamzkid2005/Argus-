import { describe, expect, test } from "bun:test"
import { classifyFreeflowIntent } from "../../../src/argus/investigation/freeflow"

describe("Milestone 7 free-flow intent classification", () => {
  test("ordinary conversation stays chat", () => {
    expect(classifyFreeflowIntent("Hello, how are you today?")).toEqual({ kind: "chat" })
    expect(classifyFreeflowIntent("Thanks, can you summarize this document?")).toEqual({ kind: "chat" })
  })

  test("cybersecurity questions stay chat", () => {
    expect(classifyFreeflowIntent("What is SQL injection?")).toEqual({ kind: "chat" })
    expect(classifyFreeflowIntent("Explain how XSS works")).toEqual({ kind: "chat" })
  })

  test("slash commands are not auto-bound", () => {
    expect(classifyFreeflowIntent("/assess https://example.test")).toEqual({
      kind: "slash",
      command: "assess",
    })
    expect(classifyFreeflowIntent("/status")).toEqual({ kind: "slash", command: "status" })
  })

  test("free-flow security request with a target activates the engagement", () => {
    const intent = classifyFreeflowIntent("Investigate https://example.test for security weaknesses")
    expect(intent.kind).toBe("security")
    if (intent.kind === "security") {
      expect(intent.target).toBe("https://example.test/")
      expect(intent.reason.length).toBeGreaterThan(4)
    }
  })

  test("authorized security request without a URL is recognized but has no target", () => {
    const intent = classifyFreeflowIntent("Investigate this authorized web application for security weaknesses.")
    expect(intent.kind).toBe("security")
    if (intent.kind === "security") expect(intent.target).toBe("")
  })
})
