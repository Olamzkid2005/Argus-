import { describe, it, expect, afterEach } from "bun:test"

import { setSpecExecutor, specCommand } from "../../../src/argus/commands/spec"

type Call = { python: string; args: string[] }

function fakeExecutor(output: string, calls: Call[]) {
  return async (python: string, args: string[]) => {
    calls.push({ python, args })
    return output
  }
}

afterEach(() => setSpecExecutor(undefined))

describe("/spec command", () => {
  it("delegates to the Python SPEC CLI instead of reading SQLite itself", async () => {
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    await specCommand("list", "/usr/bin/python3")
    expect(calls).toHaveLength(1)
    expect(calls[0].python).toBe("/usr/bin/python3")
    expect(calls[0].args).toEqual(["-m", "cli.main", "spec", "list", "--json"])
  })

  it("renders the rows the backend returned", async () => {
    const rows = [
      {
        experience_id: "exp-1",
        record_kind: "experience",
        category: "privilege-escalation",
        objective: "sudo misconfiguration",
        state: "verified",
        independently_verified: true,
      },
    ]
    setSpecExecutor(fakeExecutor(JSON.stringify(rows), []))
    const output = await specCommand("list", "/usr/bin/python3")
    expect(output).toContain("[privilege-escalation]")
    expect(output).toContain("sudo misconfiguration")
    expect(output).toContain("verified")
  })

  it("shows a non-default backend's rows without knowing the backend", async () => {
    // The Python service resolved PostgreSQL; the TUI has no SQLite file at
    // all. Because it asks the CLI, it still sees the records.
    const rows = [
      {
        experience_id: "pg-1",
        record_kind: "experience",
        category: "sqli",
        objective: "boolean blind injection",
        state: "revalidated",
        independently_verified: true,
      },
    ]
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor(JSON.stringify(rows), calls))
    const output = await specCommand("list", "/usr/bin/python3")
    expect(output).toContain("boolean blind injection")
    expect(calls[0].args).toContain("--json")
  })

  it("reports an empty catalogue honestly", async () => {
    setSpecExecutor(fakeExecutor("[]", []))
    expect(await specCommand("list", "/usr/bin/python3")).toBe(
      "No experiences recorded yet."
    )
  })

  it("summarises stats", async () => {
    setSpecExecutor(
      fakeExecutor(JSON.stringify({ byState: { verified: 2 }, reusable: 2 }), [])
    )
    const output = await specCommand("stats", "/usr/bin/python3")
    expect(output).toContain("verified: 2")
    expect(output).toContain("reusable verified procedures: 2")
  })

  it("surfaces the CLI's failure reason instead of pretending it is empty", async () => {
    setSpecExecutor(async () => {
      throw new Error("a tenant context is required")
    })
    const output = await specCommand("list", "/usr/bin/python3")
    expect(output).toContain("SPEC unavailable")
    expect(output).toContain("tenant")
    expect(output).not.toContain("No experiences")
  })

  it("rejects unknown actions with usage", async () => {
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    const output = await specCommand("delete", "/usr/bin/python3")
    expect(output).toContain("Usage: /spec")
    expect(calls).toHaveLength(0)
  })

  it("passes operator arguments through to the CLI", async () => {
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    await specCommand("list --engagement-id ENG-1", "/usr/bin/python3")
    expect(calls[0].args).toEqual([
      "-m",
      "cli.main",
      "spec",
      "list",
      "--json",
      "--engagement-id",
      "ENG-1",
    ])
  })
})
