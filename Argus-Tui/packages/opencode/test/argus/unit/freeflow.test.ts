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

  test("local network targets activate the engagement", () => {
    const localhost = classifyFreeflowIntent("Scan localhost:8080 for vulnerabilities")
    expect(localhost.kind).toBe("security")
    if (localhost.kind === "security") expect(localhost.target).toBe("https://localhost:8080/")

    const ipv4 = classifyFreeflowIntent("Investigate 127.0.0.1:3000 for security weaknesses")
    expect(ipv4.kind).toBe("security")
    if (ipv4.kind === "security") expect(ipv4.target).toBe("https://127.0.0.1:3000/")

    const ipv6 = classifyFreeflowIntent("Assess [::1]:8443 for security issues")
    expect(ipv6.kind).toBe("security")
    if (ipv6.kind === "security") expect(ipv6.target).toBe("https://[::1]:8443/")

    expect(classifyFreeflowIntent("How do I configure localhost?")).toEqual({ kind: "chat" })
  })
})
