import { afterEach, describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  buildIntelligenceEnv,
  loadBriefSkillGuidance,
  mergeTodos,
  resolveIntelligencePython,
  resolveIntelligenceScope,
  resolveMaxObjectives,
  runIntelligenceBrief,
  syncSuggestedTodos,
} from "../../../src/tool/argus-intelligence"
import { argusFreeformPrompt } from "../../../src/argus/prompt/freeform"
import { SECURITY_ROLES } from "../../../src/argus/agents/security-roles"
import { currentRunContext, resetRunEngagement } from "../../../src/argus/engagement/run-context"

const tempDirs: string[] = []
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "argus-intel-"))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  delete process.env.ARGUS_MODE
  delete process.env.ARGUS_PYTHON
  delete process.env.ARGUS_DATA_DIR
  delete process.env.ARGUS_ENGAGEMENT_ID
  resetRunEngagement()
  while (tempDirs.length) {
    const dir = tempDirs.pop()
    if (dir) rmSync(dir, { recursive: true, force: true })
  }
})

describe("argus-intelligence environment", () => {
  test("keeps engagement/DB settings, drops credential-looking ARGUS values and augments PATH", () => {
    const workers = tempDir()
    const env = buildIntelligenceEnv(
      {
        PATH: "/usr/bin",
        HOME: "/tmp/home",
        DATABASE_URL: "postgres://user:pw@localhost/argus",
        ARGUS_ENGAGEMENT_ID: "eng-1",
        ARGUS_SPEC_DB: "/tmp/assessments.db",
        ARGUS_API_KEY: "secret-value",
        ARGUS_PASSWORD: "secret-password",
        ARGUS_LOCAL_MODE: "1",
        ARGUS_EXTRA_PATH: "/opt/argus-tools",
        NOT_ARGUS: "ignored",
      },
      workers,
    )
    expect(env.DATABASE_URL).toBe("postgres://user:pw@localhost/argus")
    expect(env.ARGUS_ENGAGEMENT_ID).toBe("eng-1")
    expect(env.ARGUS_SPEC_DB).toBe("/tmp/assessments.db")
    expect(env.ARGUS_LOCAL_MODE).toBe("1")
    expect(env.ARGUS_API_KEY).toBeUndefined()
    expect(env.ARGUS_PASSWORD).toBeUndefined()
    expect(env.NOT_ARGUS).toBeUndefined()
    const parts = env.PATH.split(":")
    expect(parts[0]).toBe("/opt/argus-tools")
    expect(parts).toContain(join(workers, "venv", "bin"))
    expect(parts[parts.length - 1]).toBe("/usr/bin")
  })

  test("prefers configured ARGUS_PYTHON, then a repo venv, then python3", () => {
    const workers = tempDir()
    const configured = buildIntelligenceEnv({ ARGUS_PYTHON: "/custom/python" }, workers)
    expect(resolveIntelligencePython(configured, workers)).toBe("/custom/python")
    expect(resolveIntelligencePython(buildIntelligenceEnv({}, workers), workers)).toBe("python3")
    const venvBin = join(workers, "venv", "bin")
    mkdirSync(venvBin, { recursive: true })
    writeFileSync(join(venvBin, "python3"), "#!/bin/sh\n")
    expect(resolveIntelligencePython(buildIntelligenceEnv({}, workers), workers)).toBe(
      join(venvBin, "python3"),
    )
  })

  test("runIntelligenceBrief parses helper JSON and rejects non-JSON output", async () => {
    const dir = tempDir()
    const ok = join(dir, "ok-python")
    writeFileSync(
      ok,
      `#!/bin/sh\nprintf '%s' '{"available":true,"engagement_id":"eng-1","suggested_todos":[]}'\n`,
    )
    chmodSync(ok, 0o755)
    process.env.ARGUS_PYTHON = ok
    const brief = await runIntelligenceBrief({
      engagementId: "eng-1",
      target: "https://app.example.test",
      objective: "",
      maxObjectives: 5,
    })
    expect(brief.available).toBe(true)
    expect(brief.engagement_id).toBe("eng-1")

    const bad = join(dir, "bad-python")
    writeFileSync(bad, "#!/bin/sh\necho not-json >&2\nexit 2\n")
    chmodSync(bad, 0o755)
    process.env.ARGUS_PYTHON = bad
    await expect(
      runIntelligenceBrief({
        engagementId: "eng-1",
        target: "",
        objective: "",
        maxObjectives: 5,
      }),
    ).rejects.toThrow()
    delete process.env.ARGUS_PYTHON
  })

  test("loadBriefSkillGuidance returns empty guidance when the library is absent", () => {
    process.env.ARGUS_SKILL_LIBRARY = join(tempDir(), "missing-library")
    const result = loadBriefSkillGuidance("https://ctf.example.test", "Capture all 4 CTF flags")
    expect(result.available).toBe(true)
    expect(result.guidance).toBe("")
    expect(result.refs).toEqual([])
    delete process.env.ARGUS_SKILL_LIBRARY
  })

  test("runIntelligenceBrief forwards CTF objective, flag total and flag updates", async () => {
    const dir = tempDir()
    const echo = join(dir, "echo-python")
    writeFileSync(
      echo,
      `#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({"available": True, "argv": sys.argv[1:]}))\n`,
    )
    chmodSync(echo, 0o755)
    process.env.ARGUS_PYTHON = echo
    const brief = await runIntelligenceBrief({
      engagementId: "eng-ctf",
      target: "https://ctf.example.test",
      objective: "capture flags",
      maxObjectives: 3,
      ctfObjective: "Capture 2 CTF flags",
      flagFormat: "flag{...}",
      flagsTotal: 2,
      flagUpdates: [{ flag_id: "flag-1", status: "in_progress" }],
    })
    const argv = brief.argv as string[]
    expect(argv).toContain("--ctf-objective")
    expect(argv[argv.indexOf("--ctf-objective") + 1]).toBe("Capture 2 CTF flags")
    expect(argv[argv.indexOf("--flag-format") + 1]).toBe("flag{...}")
    expect(argv[argv.indexOf("--flags-total") + 1]).toBe("2")
    expect(JSON.parse(argv[argv.indexOf("--flag-updates") + 1])).toEqual([
      { flag_id: "flag-1", status: "in_progress" },
    ])
    delete process.env.ARGUS_PYTHON
  })
})

describe("argus-intelligence todo sync", () => {
  test("merges suggestions without overwriting existing work or duplicating content", () => {
    const existing = [
      { content: "Check auth", status: "in_progress", priority: "high" },
      { content: "Read scope", status: "completed", priority: "low" },
    ]
    const merged = mergeTodos(
      existing,
      [
        { content: "  check   AUTH ", status: "pending", priority: "high" },
        { content: "SPEC WEB.INJECTION.SQL_INJECTION", status: "pending", priority: "high" },
        { content: "Inspect headers", status: "pending", priority: "bogus" },
      ],
      4,
    )
    expect(merged.added).toBe(2)
    expect(merged.updated).toBe(0)
    expect(merged.todos).toEqual([
      { content: "Check auth", status: "in_progress", priority: "high" },
      { content: "Read scope", status: "completed", priority: "low" },
      { content: "SPEC WEB.INJECTION.SQL_INJECTION", status: "pending", priority: "high" },
      { content: "Inspect headers", status: "pending", priority: "medium" },
    ])
    // Completed items no longer consume the cap, so finished work cannot
    // freeze suggestion sync; two active items still block a third.
    expect(mergeTodos(existing, [{ content: "One", status: "pending", priority: "high" }], 2).added).toBe(1)
    expect(
      mergeTodos(
        [
          { content: "A", status: "pending", priority: "high" },
          { content: "B", status: "in_progress", priority: "high" },
        ],
        [{ content: "One", status: "pending", priority: "high" }],
        2,
      ).added,
    ).toBe(0)
  })

  test("advancing both status and priority counts one updated item", () => {
    const merged = mergeTodos(
      [{ content: "Check auth", status: "pending", priority: "low" }],
      [{ content: "Check auth", status: "in_progress", priority: "high" }],
    )
    expect(merged.updated).toBe(1)
    expect(merged.todos[0]).toEqual({
      content: "Check auth",
      status: "in_progress",
      priority: "high",
    })
  })

  test("syncSuggestedTodos writes only when new work is added and respects sync_todos=false", async () => {
    let stored = [{ content: "Check auth", status: "in_progress", priority: "high" }]
    let updates = 0
    const todo = {
      get: (_sessionID: unknown) => Effect.succeed(stored),
      update: (input: { todos: typeof stored }) =>
        Effect.sync(() => {
          stored = input.todos
          updates += 1
        }),
    }
    const brief = {
      available: true,
      suggested_todos: [
        { content: "Check auth", status: "pending", priority: "high" },
        { content: "SPEC API auth", status: "pending", priority: "high" },
      ],
    }
    const disabled = await Effect.runPromise(
      syncSuggestedTodos(todo, "sess-1" as never, brief, false),
    )
    expect(disabled).toEqual({ added: 0, updated: 0, total: 1 })
    expect(updates).toBe(0)

    const first = await Effect.runPromise(
      syncSuggestedTodos(todo, "sess-1" as never, brief, true),
    )
    expect(first).toEqual({ added: 1, updated: 0, total: 2 })
    expect(updates).toBe(1)
    expect(stored[0]).toEqual({ content: "Check auth", status: "in_progress", priority: "high" })

    const second = await Effect.runPromise(
      syncSuggestedTodos(todo, "sess-1" as never, brief, true),
    )
    expect(second).toEqual({ added: 0, updated: 0, total: 2 })
    expect(updates).toBe(1)
  })
})

describe("currentRunContext", () => {
  test("recovers the target and engagement from the recorded run pointer", () => {
    const data = tempDir()
    writeFileSync(
      join(data, "run-engagement.json"),
      JSON.stringify({ target: "https://app.example.test", engagementId: "eng-disk" }),
    )
    process.env.ARGUS_DATA_DIR = data
    expect(currentRunContext()).toEqual({
      target: "https://app.example.test",
      engagementId: "eng-disk",
    })
    process.env.ARGUS_ENGAGEMENT_ID = "eng-env"
    expect(currentRunContext()).toEqual({ target: "", engagementId: "eng-env" })
  })
})

describe("Argus free-form guidance", () => {
  test("lists native Argus tools, intelligence brief and todo handling only in ARGUS_MODE", () => {
    delete process.env.ARGUS_MODE
    expect(argusFreeformPrompt()).toBeUndefined()
    process.env.ARGUS_MODE = "1"
    const prompt = argusFreeformPrompt() ?? ""
    expect(prompt).toContain("argus-intelligence")
    expect(prompt).toContain("todowrite")
    expect(prompt).toContain("httpx")
    expect(prompt).toContain("planning data only")
    // Command-only orchestration is not advertised to the conversational model.
    expect(prompt).not.toContain("assessment-orchestrator")
  })

  test("all security roles permit the read-only intelligence brief", () => {
    for (const role of SECURITY_ROLES) {
      expect(role.permission["argus-intelligence"], role.name).toBe("allow")
    }
  })
})


describe("argus-intelligence scope and limits", () => {
  test("clamps max_objectives to 1-10 without treating 0 as unset", () => {
    expect(resolveMaxObjectives(undefined)).toBe(5)
    expect(resolveMaxObjectives(null)).toBe(5)
    expect(resolveMaxObjectives(Number.NaN)).toBe(5)
    expect(resolveMaxObjectives(0)).toBe(1)
    expect(resolveMaxObjectives(-4)).toBe(1)
    expect(resolveMaxObjectives(1)).toBe(1)
    expect(resolveMaxObjectives(5)).toBe(5)
    expect(resolveMaxObjectives(10)).toBe(10)
    expect(resolveMaxObjectives(11)).toBe(10)
    expect(resolveMaxObjectives(7.9)).toBe(7)
  })

  test("does not pair a different explicit target with the open run engagement", () => {
    const context = { target: "https://a.example.test", engagementId: "eng-a" }
    expect(resolveIntelligenceScope("", context)).toEqual({
      target: "https://a.example.test",
      engagementId: "eng-a",
      reopen: false,
    })
    expect(resolveIntelligenceScope("https://a.example.test", context)).toEqual({
      target: "https://a.example.test",
      engagementId: "eng-a",
      reopen: false,
    })
    expect(resolveIntelligenceScope("https://b.example.test", context)).toEqual({
      target: "https://b.example.test",
      engagementId: "",
      reopen: true,
    })
    // An env-pinned engagement with an unknown run target is still usable.
    expect(
      resolveIntelligenceScope("https://b.example.test", {
        target: "",
        engagementId: "eng-pinned",
      }),
    ).toEqual({
      target: "https://b.example.test",
      engagementId: "eng-pinned",
      reopen: false,
    })
  })
})
