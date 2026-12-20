import { describe, expect, test } from "bun:test"
import { detectToolStagnation } from "../../src/session/reminders"

function sessionWith(inputs: Array<{ tool: string; input: Record<string, unknown>; status?: string }>) {
  return [
    {
      info: { id: "msg-1", role: "assistant", sessionID: "ses-1" },
      parts: inputs.map((item, index) => ({
        id: `part-${index}`,
        type: "tool",
        callID: `call-${index}`,
        tool: item.tool,
        state:
          item.status === "error"
            ? { status: "error", input: item.input, error: "failed" }
            : { status: "completed", input: item.input, output: "", title: "", metadata: {} },
      })),
    },
  ] as any
}

describe("free-form tool stagnation detection", () => {
  test("detects three identical completed tool calls", () => {
    const messages = sessionWith([
      { tool: "bash", input: { command: "curl https://t.test/a", description: "one" } },
      { tool: "bash", input: { command: "curl https://t.test/a", description: "two" } },
      { tool: "bash", input: { command: "curl https://t.test/a", description: "three" } },
    ])
    const stagnation = detectToolStagnation(messages)
    expect(stagnation).toBeDefined()
    expect(stagnation?.repeats).toBe(3)
    expect(stagnation?.warning).toContain("<stagnation_warning>")
  })

  test("does not trigger for two calls or for changed commands", () => {
    expect(
      detectToolStagnation(
        sessionWith([
          { tool: "bash", input: { command: "curl https://t.test/a" } },
          { tool: "bash", input: { command: "curl https://t.test/a" } },
        ]),
      ),
    ).toBeUndefined()
    expect(
      detectToolStagnation(
        sessionWith([
          { tool: "bash", input: { command: "curl https://t.test/a" } },
          { tool: "bash", input: { command: "curl https://t.test/b" } },
          { tool: "bash", input: { command: "curl https://t.test/c" } },
        ]),
      ),
    ).toBeUndefined()
  })

  test("detects repeated calls that only change ids or numbers", () => {
    const messages = sessionWith([
      { tool: "bash", input: { command: "curl https://t.test/item/1" } },
      { tool: "bash", input: { command: "curl https://t.test/item/2" } },
      { tool: "bash", input: { command: "curl https://t.test/item/3" } },
      { tool: "bash", input: { command: "curl https://t.test/item/4" } },
    ])
    const stagnation = detectToolStagnation(messages)
    expect(stagnation?.repeats).toBe(4)
    expect(stagnation?.reason).toContain("ids or numbers")
  })

  test("ignores failed tool states", () => {
    const messages = sessionWith([
      { tool: "bash", input: { command: "curl https://t.test/a" }, status: "error" },
      { tool: "bash", input: { command: "curl https://t.test/a" }, status: "error" },
      { tool: "bash", input: { command: "curl https://t.test/a" }, status: "error" },
    ])
    expect(detectToolStagnation(messages)).toBeUndefined()
  })
})
