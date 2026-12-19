import { describe, expect, it } from "bun:test"
import { setFlowsExecutor, flowsCommand } from "../../../../src/argus/commands/flows"

describe("/flows TUI command", () => {
  it("prints usage when called without arguments", async () => {
    const output = await flowsCommand("")
    expect(output).toContain("Usage: /flows")
  })

  it("delegates to the Python business-flows CLI with the same arguments", async () => {
    const calls: Array<{ python: string; args: string[] }> = []
    setFlowsExecutor(async (python: string, args: string[]) => {
      calls.push({ python, args })
      return "ok\n"
    })
    try {
      const output = await flowsCommand(
        "flow-approve eng-1 bill-history-bola --target https://lab.example --approved-by operator",
        "/venv/python"
      )
      expect(output).toBe("ok")
      expect(calls[0]?.args).toEqual([
        "-m",
        "cli.main",
        "business-flows",
        "flow-approve",
        "eng-1",
        "bill-history-bola",
        "--target",
        "https://lab.example",
        "--approved-by",
        "operator",
      ])
    } finally {
      setFlowsExecutor(undefined)
    }
  })

  it("is registered as a TUI slash command", async () => {
    const { findArgusTuiCommand } = await import("../../../../src/argus/tui-commands")
    const cmd = findArgusTuiCommand("flows")
    expect(cmd).toBeDefined()
    expect(cmd!.name).toBe("flows")
  })
})
