/**
 * Workstream 4 — free-flow supervision child processes reuse the worker
 * interpreter/environment, and non-registry tool outcomes reach the existing
 * supervision bridge as success/failure records.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import {
  recordFreeflowToolFailure,
  recordFreeflowToolOutcome,
} from "../../../../src/argus/investigation/supervision-bridge"
import { supervisionProcessContext } from "../../../../src/argus/security/runtime-telemetry"
import { PROJECT_ROOT } from "../../../../src/argus/shared/path"
import { resolveIntelligencePython } from "../../../../src/tool/argus-intelligence"

let scratch: string
let captureBase: string
let fakePython: string
let saved: Record<string, string | undefined> = {}

beforeEach(() => {
  scratch = mkdtempSync(join(tmpdir(), "argus-supervision-runtime-"))
  captureBase = join(scratch, "capture")
  fakePython = join(scratch, "fake-python.sh")
  writeFileSync(
    fakePython,
    [
      "#!/bin/sh",
      'printf "%s\\n" "$@" > "$ARGUS_CAPTURE.args"',
      'cat > "$ARGUS_CAPTURE.body"',
      'printf \'{"recorded":true}\\n\'',
      "",
    ].join("\n"),
  )
  chmodSync(fakePython, 0o755)
  saved = {
    ARGUS_PYTHON: process.env.ARGUS_PYTHON,
    ARGUS_DATA_DIR: process.env.ARGUS_DATA_DIR,
    ARGUS_API_KEY: process.env.ARGUS_API_KEY,
  }
  process.env.ARGUS_PYTHON = fakePython
  process.env.ARGUS_DATA_DIR = join(scratch, "data")
  process.env.ARGUS_API_KEY = "top-secret-value"
})

afterEach(() => {
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  rmSync(scratch, { recursive: true, force: true })
})

describe("free-flow supervision runtime", () => {
  test("resolves the worker supervision script with the configured interpreter and sanitized env", () => {
    const context = supervisionProcessContext(PROJECT_ROOT, process.env)
    expect(context).toBeDefined()
    expect(context!.python).toBe(fakePython)
    expect(context!.script).toBe(join(PROJECT_ROOT, "argus-workers", "tools", "investigation_supervision.py"))
    expect(context!.env.ARGUS_PYTHON).toBe(fakePython)
    expect(context!.env.ARGUS_DATA_DIR).toBe(join(scratch, "data"))
    expect(context!.env.ARGUS_API_KEY).toBeUndefined()
    expect(resolveIntelligencePython(context!.env, context!.workers)).toBe(fakePython)
  })

  test("records a successful non-registry tool outcome as completed activity", async () => {
    const env = {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      ARGUS_PYTHON: fakePython,
      ARGUS_CAPTURE: captureBase,
    }
    const result = await recordFreeflowToolOutcome(
      {
        engagementId: "ENG-ff-1",
        sessionId: "sess-1",
        tool: "task",
        target: "https://ff.example.test",
        endpoint: "https://ff.example.test",
        agent: "build",
        success: true,
      },
      { env },
    )
    expect(result.recorded).toBe(true)
    expect(readFileSync(`${captureBase}.args`, "utf-8")).toContain("tool-call")
    const payload = JSON.parse(readFileSync(`${captureBase}.body`, "utf-8"))
    expect(payload.engagement_id).toBe("ENG-ff-1")
    expect(payload.tool).toBe("task")
    expect(payload.outcome_class).toBe("EXECUTION_COMPLETED")
    expect(payload.unsuccessful).toBe(false)
    expect(payload.error).toBe("")
    expect(payload.session_id ?? payload.payload?.session_id).toBe("sess-1")
  })

  test("records a failing tool once as unsuccessful activity", async () => {
    const env = {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      ARGUS_PYTHON: fakePython,
      ARGUS_CAPTURE: captureBase,
    }
    await recordFreeflowToolFailure(
      {
        engagementId: "ENG-ff-1",
        sessionId: "sess-1",
        tool: "argus-collaboration",
        target: "https://ff.example.test",
        error: "child delegation failed",
        agent: "build",
      },
      { env },
    )
    const payload = JSON.parse(readFileSync(`${captureBase}.body`, "utf-8"))
    expect(payload.outcome_class).toBe("EXECUTION_FAILED")
    expect(payload.unsuccessful).toBe(true)
    expect(payload.error).toBe("child delegation failed")
  })

  test("does not spawn a child without an engagement binding", async () => {
    const result = await recordFreeflowToolOutcome({
      engagementId: "  ",
      sessionId: "sess-1",
      tool: "task",
      success: true,
    })
    expect(result).toEqual({ recorded: false, reason: "no engagement" })
  })
})
