import { describe, expect, test } from "bun:test"
import { ConfigRedact } from "../../src/v1/config/redact"

/**
 * The shared redactor is the single source of truth behind the CLI, the desktop app and
 * the HTTP schema-error middleware. These cases pin the message shapes Effect actually
 * produces (verified against the live formatter) so no surface has to re-implement them.
 */
describe("ConfigRedact.redactMessage", () => {
  const SECRET = "sk-live-SECRETVALUE"

  test("strips the echoed value from an expectation", () => {
    expect(ConfigRedact.redactMessage(`Expected string, got "${SECRET}"`)).toBe("Expected string")
    expect(ConfigRedact.redactMessage("Expected array, got \"nope\"")).toBe("Expected array")
    expect(ConfigRedact.redactMessage("Expected a value greater than 0, got -5")).toBe(
      "Expected a value greater than 0",
    )
    expect(ConfigRedact.redactMessage(`Expected object, got "${SECRET}"`)).toBe("Expected object")
  })

  test("keeps the expected shape from a root-level union failure", () => {
    const message = `Expected { readonly "type": "local", ... } | { readonly "type": "remote", ... }, got {"apiKey":"${SECRET}"}`
    const result = ConfigRedact.redactMessage(message)
    expect(result).not.toContain(SECRET)
    expect(result).toContain("Expected")
    expect(result).toContain('readonly "type"')
  })

  test("keeps value-free messages intact", () => {
    expect(ConfigRedact.redactMessage("Missing key")).toBe("Missing key")
    expect(ConfigRedact.redactMessage("Unrecognized key: theme, tui")).toBe("Unrecognized key: theme, tui")
    expect(ConfigRedact.redactMessage("ValueExpected at line 3, column 1")).toBe("ValueExpected at line 3, column 1")
    expect(ConfigRedact.redactMessage("Required")).toBe("Required")
  })

  test("a bare serialized value carries no diagnostic information", () => {
    expect(ConfigRedact.redactMessage(`{"apiKey":"${SECRET}"}`)).toBe("invalid value")
    expect(ConfigRedact.redactMessage("")).toBe("")
    expect(ConfigRedact.redactMessage(undefined)).toBe("")
  })

  test("caps very long messages", () => {
    const long = "Expected " + "x".repeat(500)
    const result = ConfigRedact.redactMessage(long)
    expect(result.length).toBeLessThanOrEqual(201)
    expect(result.endsWith("…")).toBe(true)
  })

  test("masks credentials redaction recognises by key", () => {
    const result = ConfigRedact.redactMessage('got {"password":"hunter2"}')
    expect(result).not.toContain("hunter2")
  })
})

describe("ConfigRedact.redactIssues", () => {
  const SECRET = "sk-live-SECRETVALUE"

  test("keeps paths and drops values", () => {
    const issues = ConfigRedact.redactIssues([
      { path: ["provider", "options", "apiKey"], message: `Expected string, got "${SECRET}"` },
      { path: ["mode"], message: "Missing key" },
    ])
    expect(issues).toEqual([
      { path: ["provider", "options", "apiKey"], message: "Expected string" },
      { path: ["mode"], message: "Missing key" },
    ])
  })

  test("ignores malformed input instead of throwing", () => {
    expect(ConfigRedact.redactIssues(undefined)).toEqual([])
    expect(ConfigRedact.redactIssues("nope")).toEqual([])
    expect(ConfigRedact.redactIssues([null, 42, { message: "Missing key" }])).toEqual([
      { path: [], message: "Missing key" },
    ])
  })

  test("caps the number of issues", () => {
    const many = Array.from({ length: 50 }, (_, index) => ({ path: ["p", String(index)], message: "Missing key" }))
    expect(ConfigRedact.redactIssues(many).length).toBe(20)
  })
})
