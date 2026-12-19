import { describe, expect, it } from "bun:test"
import { setVulnbankExecutor, vulnbankCommand } from "../../../../src/argus/commands/vulnbank"

describe("/vulnbank TUI command", () => {
  it("prints usage when called without arguments", async () => {
    const output = await vulnbankCommand("")
    expect(output).toContain("Usage: /vulnbank")
  })

  it("delegates to the Python vulnbank CLI with the same arguments", async () => {
    const calls: Array<{ python: string; args: string[] }> = []
    setVulnbankExecutor(async (python: string, args: string[]) => {
      calls.push({ python, args })
      return "ok\n"
    })
    try {
      const output = await vulnbankCommand(
        "flow-approve eng-1 bill-history-bola --target https://lab.example --approved-by operator",
        "/venv/python"
      )
      expect(output).toBe("ok")
      expect(calls[0]?.args).toEqual([
        "-m",
        "cli.main",
        "vulnbank",
        "flow-approve",
        "eng-1",
        "bill-history-bola",
        "--target",
        "https://lab.example",
        "--approved-by",
        "operator",
      ])
    } finally {
      setVulnbankExecutor(undefined)
    }
  })

  it("is registered as a TUI slash command", async () => {
    const { findArgusTuiCommand } = await import("../../../../src/argus/tui-commands")
    const cmd = findArgusTuiCommand("vulnbank")
    expect(cmd).toBeDefined()
    expect(cmd!.name).toBe("vulnbank")
  })
})
