import { describe, it, expect, afterEach, afterAll, beforeEach } from "bun:test"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

import { setSpecExecutor, specCommand } from "../../../src/argus/commands/spec"

type Call = { python: string; args: string[] }

function fakeExecutor(output: string, calls: Call[]) {
  return async (python: string, args: string[]) => {
    calls.push({ python, args })
    return output
  }
}

// The command adds --local (and the run's engagement) from the process
// environment. Phase 12 / DEF-018: pin the environment per test instead of
// once at module load, because restoring a repo-exported DATABASE_URL or a
// real ~/.argus/run-engagement.json after the first case made later cases
// depend on the host.
const ENV_KEYS = [
  "DATABASE_URL",
  "ARGUS_ENGAGEMENT_ID",
  "ARGUS_DATA_DIR",
  "ARGUS_RUN_DB",
  "ARGUS_LOCAL_DB",
  "HOME",
]
const savedEnv = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]))
let emptyDataDir = ""

beforeEach(() => {
  for (const key of ENV_KEYS) delete process.env[key]
  emptyDataDir = mkdtempSync(join(tmpdir(), "argus-spec-test-"))
  process.env.ARGUS_DATA_DIR = emptyDataDir
  process.env.HOME = emptyDataDir
})

afterEach(() => {
  setSpecExecutor(undefined)
  if (emptyDataDir) {
    rmSync(emptyDataDir, { recursive: true, force: true })
    emptyDataDir = ""
  }
})

afterAll(() => {
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key]
    else process.env[key] = savedEnv[key]
  }
})

describe("/spec command", () => {
  it("delegates to the Python SPEC CLI instead of reading SQLite itself", async () => {
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    await specCommand("list", "/usr/bin/python3")
    expect(calls).toHaveLength(1)
    expect(calls[0].python).toBe("/usr/bin/python3")
    expect(calls[0].args).toEqual(["-m", "cli.main", "spec", "list", "--json", "--local"])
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

  it("explains that no engagement exists instead of reporting a backend failure", async () => {
    setSpecExecutor(async () => {
      throw new Error("a tenant context is required")
    })
    const output = await specCommand("list", "/usr/bin/python3")
    expect(output).toContain("No SPEC experiences yet")
    expect(output).toContain("/assess")
    expect(output).not.toContain("SPEC unavailable")
  })

  it("surfaces the CLI's failure reason when an engagement id was supplied", async () => {
    setSpecExecutor(async () => {
      throw new Error("a tenant context is required")
    })
    const output = await specCommand("list --engagement-id BAD", "/usr/bin/python3")
    expect(output).toContain("SPEC unavailable")
    expect(output).toContain("tenant")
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
      "--local",
      "--engagement-id",
      "ENG-1",
    ])
  })

  it("names the run's engagement when the operator does not", async () => {
    process.env.ARGUS_ENGAGEMENT_ID = "RUN-ENG"
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    await specCommand("list", "/usr/bin/python3")
    expect(calls[0].args).toEqual([
      "-m",
      "cli.main",
      "spec",
      "list",
      "--json",
      "--local",
      "--engagement-id",
      "RUN-ENG",
    ])
  })

  it("keeps the operator's engagement id over the run's", async () => {
    process.env.ARGUS_ENGAGEMENT_ID = "RUN-ENG"
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    await specCommand("list --engagement-id ENG-1", "/usr/bin/python3")
    expect(calls[0].args.filter((arg) => arg === "--engagement-id")).toHaveLength(1)
    expect(calls[0].args).toContain("ENG-1")
    expect(calls[0].args).not.toContain("RUN-ENG")
  })

  it("drops --local when a PostgreSQL backend is configured", async () => {
    process.env.DATABASE_URL = "postgresql://example/argus"
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor("[]", calls))
    await specCommand("list", "/usr/bin/python3")
    expect(calls[0].args).toEqual(["-m", "cli.main", "spec", "list", "--json"])
  })

  it("delegates show and audit actions to the Python CLI (F-08)", async () => {
    const showCalls: Call[] = []
    setSpecExecutor(fakeExecutor(JSON.stringify({ experience_id: "exp-1" }), showCalls))
    const shown = await specCommand("show exp-1", "/usr/bin/python3")
    expect(shown).toContain("exp-1")
    expect(showCalls[0].args).toContain("show")
    expect(showCalls[0].args).toContain("exp-1")

    const auditCalls: Call[] = []
    setSpecExecutor(fakeExecutor(JSON.stringify([{ experience_id: "exp-1", issue: "missing" }]), auditCalls))
    const audited = await specCommand("audit --reconcile", "/usr/bin/python3")
    expect(audited).toContain("missing")
    expect(auditCalls[0].args).toContain("audit")
    expect(auditCalls[0].args).toContain("--reconcile")
  })

  it("keeps a quoted recall objective as one argument (F-08)", async () => {
    const calls: Call[] = []
    setSpecExecutor(fakeExecutor(JSON.stringify({ reason: "match", packet: "" }), calls))
    await specCommand('recall "exposed debug endpoint reveals stack traces"', "/usr/bin/python3")
    expect(calls[0].args).toContain("recall")
    expect(calls[0].args).toContain("exposed debug endpoint reveals stack traces")
    expect(calls[0].args.filter((arg) => arg === "recall")).toHaveLength(1)
  })
})
