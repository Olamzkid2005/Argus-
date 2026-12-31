/**
 * Workstream 1 — native tool telemetry and egress use the session-bound
 * engagement identity.
 *
 * The legacy process-global run context (`currentRunContext`), the
 * `ARGUS_ENGAGEMENT_ID` environment variable and the on-disk
 * `run-engagement.json` pointer are shared between sessions and survive
 * restarts. These tests prove that native activity and egress audit records
 * carry the validated session binding, never a stale global value, and that
 * two concurrent sessions cannot be attributed to each other.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { execFileSync } from "child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import { Effect, Layer } from "effect"
import { Agent } from "../../../../src/agent/agent"
import { BackgroundJob } from "@/background/job"
import { EventV2Bridge } from "@/event-v2-bridge"
import { Config } from "@/config/config"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { Database } from "@opencode-ai/core/database/database"
import { Session } from "@/session/session"
import { SessionRunState } from "@/session/run-state"
import { SessionStatus } from "@/session/status"
import { Truncate } from "@/tool/truncate"
import { ToolRegistry } from "@/tool/registry"
import { RuntimeFlags } from "@/effect/runtime-flags"
import {
  ENGAGEMENT_METADATA_KEY,
  childEngagementMetadata,
  resetSessionBindingCache,
  type EngagementBinding,
} from "../../../../src/argus/engagement/session-binding"
import { resetRunEngagement } from "../../../../src/argus/engagement/run-context"
import { resolveToolEgressIdentity } from "../../../../src/argus/engagement/tool-context"
import {
  enforceFetchEgress,
  enforceShellEgress,
} from "../../../../src/argus/security/shell-egress-runtime"
import {
  buildNativeActivityPayload,
  recordNativeToolActivity,
} from "../../../../src/argus/security/runtime-telemetry"
import {
  runRegistryInvocation,
  runRegistryInvocationAsync,
  type RegistryToolSpec,
} from "../../../../src/tool/argus-tools"
import { resolveIntelligencePython } from "../../../../src/tool/argus-intelligence"
import { PROJECT_ROOT } from "../../../../src/argus/shared/path"
import { testEffect } from "../../../lib/effect"

const ENV_KEYS = [
  "ARGUS_SCOPE_MODE",
  "ARGUS_ALLOWED_TARGETS",
  "ARGUS_ENGAGEMENT_ID",
  "ARGUS_PYTHON",
  "ARGUS_ACTIVITY_CAPTURE",
  "ARGUS_DATA_DIR",
  "ARGUS_RUN_DB",
  "ARGUS_LOCAL_MODE",
] as const

let scratch: string
let captureFile: string
let saved: Record<string, string | undefined> = {}

function fakePythonCapture(): string {
  const script = join(scratch, "capture.sh")
  writeFileSync(
    script,
    [
      "#!/bin/sh",
      'if [ "$2" = "--lookup" ]; then',
      '  if [ "$3" = "ENG-egress-3" ]; then',
      `    printf '%s\\n' '{"found":true,"engagement":{"target":"https://lab1.example"},"scope":{"policy":"allowlist","source":"test_engagement_scope","authorized":true,"scope":{"domains":["allowed.example"],"ipRanges":[]}}}'`,
      "  else",
      `    printf '%s\\n' '{"found":true,"engagement":{"target":"https://lab1.example"},"scope":{"policy":"allowlist","source":"test_engagement_scope","authorized":true,"scope":{"domains":["lab1.example"],"ipRanges":[]}}}'`,
      "  fi",
      "  exit 0",
      "fi",
      'payload=$(cat)',
      'printf \'%s\\n\' "$payload" >> "$ARGUS_ACTIVITY_CAPTURE"',
      "",
    ].join("\n"),
  )
  chmodSync(script, 0o755)
  return script
}

function explicitScope(domains: string[]) {
  return {
    policy: "allowlist",
    source: "test_engagement_scope",
    authorized: true,
    domains,
    ipRanges: [],
    unscopedAllowed: false,
  }
}

function writeStalePointer(): void {
  const dataDir = join(scratch, "data")
  mkdirSync(dataDir, { recursive: true })
  // The legacy pointer names a different engagement. It must never be used.
  writeFileSync(
    join(scratch, "run-engagement.json"),
    JSON.stringify({ target: "https://stale.example", engagementId: "ENG-stale-9" }),
    "utf-8",
  )
  writeFileSync(
    join(dataDir, "run-engagement.json"),
    JSON.stringify({ target: "https://stale.example", engagementId: "ENG-stale-9" }),
    "utf-8",
  )
}

beforeEach(() => {
  saved = {}
  for (const key of ENV_KEYS) saved[key] = process.env[key]
  scratch = mkdtempSync(join(tmpdir(), "argus-telemetry-identity-"))
  captureFile = join(scratch, "activity.ndjson")
  process.env.ARGUS_DATA_DIR = join(scratch, "data")
  process.env.ARGUS_ACTIVITY_CAPTURE = captureFile
  process.env.ARGUS_PYTHON = fakePythonCapture()
  process.env.ARGUS_ENGAGEMENT_ID = "ENG-stale-9"
  delete process.env.ARGUS_SCOPE_MODE
  delete process.env.ARGUS_ALLOWED_TARGETS
  resetSessionBindingCache()
  resetRunEngagement()
  writeStalePointer()
})

afterEach(() => {
  for (const key of ENV_KEYS) {
    if (saved[key] === undefined) delete process.env[key]
    else process.env[key] = saved[key]
  }
  resetSessionBindingCache()
  resetRunEngagement()
  rmSync(scratch, { recursive: true, force: true })
})

async function waitForLines(count: number, timeoutMs = 5000): Promise<string[]> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (existsSync(captureFile)) {
      const lines = readFileSync(captureFile, "utf-8")
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean)
      if (lines.length >= count) return lines
    }
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  if (!existsSync(captureFile)) return []
  return readFileSync(captureFile, "utf-8")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
}

function auditRows(): Record<string, any>[] {
  const file = join(process.env.ARGUS_DATA_DIR!, "audit", "shell-egress.jsonl")
  if (!existsSync(file)) return []
  return readFileSync(file, "utf-8")
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line))
}

function completedSpec(id: string): RegistryToolSpec {
  return {
    id,
    toolName: id,
    command: process.execPath,
    args: ["-e", "console.log('ok')"],
    params: [{ name: "target", flag: null }],
    timeoutMs: 30_000,
    requiredEnv: [],
    optionalEnv: [],
    dependencies: [],
    phases: ["recon"],
    risk: "low",
    findingsExitCodes: [],
  }
}

function failingSpec(id: string): RegistryToolSpec {
  return {
    ...completedSpec(id),
    args: ["-e", "console.log('failed'); process.exit(3)"],
  }
}

const TARGET = "https://lab1.example"

describe("native activity payload identity", () => {
  test("uses the explicit engagement id, not the stale env or pointer", () => {
    const payload = buildNativeActivityPayload({
      engagementId: "ENG-bound-1",
      tool: "httpx",
      target: TARGET,
      success: true,
    })
    expect(payload?.engagement_id).toBe("ENG-bound-1")
  })

  test("an empty engagement id records nothing instead of a stale engagement", () => {
    const payload = buildNativeActivityPayload({
      engagementId: "",
      tool: "httpx",
      target: TARGET,
      success: true,
    })
    expect(payload).toBeUndefined()
  })

  test("recordNativeToolActivity sends the explicit engagement id", async () => {
    recordNativeToolActivity({
      engagementId: "ENG-bound-2",
      tool: "nuclei",
      target: TARGET,
      success: false,
      error: "timeout",
    })
    const lines = await waitForLines(1)
    expect(lines).toHaveLength(1)
    const row = JSON.parse(lines[0])
    expect(row.engagement_id).toBe("ENG-bound-2")
    expect(row.tool).toBe("nuclei")
    expect(row.outcome_class).toBe("EXECUTION_FAILED")
    expect(row.payload.success).toBe(false)
  })
})

describe("native registry invocation telemetry", () => {
  test("a successful invocation records its bound engagement id", async () => {
    const result = runRegistryInvocation(completedSpec("telemetry-ok"), { target: TARGET }, {
      engagementId: "ENG-bound-3",
      target: TARGET,
      scope: explicitScope(["lab1.example"]),
    })
    expect(result.success).toBe(true)
    const lines = await waitForLines(1)
    expect(lines).toHaveLength(1)
    const row = JSON.parse(lines[0])
    expect(row.engagement_id).toBe("ENG-bound-3")
    expect(row.tool).toBe("telemetry-ok")
    expect(row.outcome_class).toBe("EXECUTION_COMPLETED")
  })

  test("a failed invocation is still attributed to its bound engagement", async () => {
    const result = runRegistryInvocation(failingSpec("telemetry-fail"), { target: TARGET }, {
      engagementId: "ENG-bound-4",
      target: TARGET,
      scope: explicitScope(["lab1.example"]),
    })
    expect(result.success).toBe(false)
    const lines = await waitForLines(1)
    expect(lines).toHaveLength(1)
    const row = JSON.parse(lines[0])
    expect(row.engagement_id).toBe("ENG-bound-4")
    expect(row.outcome_class).toBe("EXECUTION_FAILED")
    expect(row.payload.success).toBe(false)
  })

  test("a policy-refused invocation is recorded as blocked under its engagement", async () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "https://allowed.example"
    const result = runRegistryInvocation(completedSpec("telemetry-blocked"), { target: TARGET }, {
      engagementId: "ENG-bound-5",
      target: TARGET,
      scope: explicitScope(["allowed.example"]),
    })
    expect(result.success).toBe(false)
    expect(result.error).toContain("outside the engagement scope")
    const lines = await waitForLines(1)
    expect(lines).toHaveLength(1)
    const row = JSON.parse(lines[0])
    expect(row.engagement_id).toBe("ENG-bound-5")
    expect(row.kind).toBe("blocked")
    expect(row.response_class).toBe("policy_denied")
  })

  test("an invocation without an engagement binding is not attributed to the stale run", async () => {
    // Configure an operator allowlist so preflight reaches the binding gate:
    // an unbound invocation must fail because it has no engagement, not because
    // the ambient scope happens to deny the target.
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = TARGET
    const result = runRegistryInvocation(completedSpec("telemetry-unbound"), { target: TARGET })
    expect(result.success).toBe(false)
    expect(result.error).toContain("no engagement is bound")
    // Give any stray child process time to write, then prove nothing did.
    await new Promise((resolve) => setTimeout(resolve, 150))
    expect(existsSync(captureFile)).toBe(false)
  })

  test("two concurrent sessions keep their own engagement ids", async () => {
    const [first, second] = await Promise.all([
      runRegistryInvocationAsync(completedSpec("concurrent-a"), { target: "https://a.example" }, {
        engagementId: "ENG-concurrent-1",
        target: "https://a.example",
        scope: explicitScope(["a.example"]),
      }).then((result) => ({ result, engagementId: "ENG-concurrent-1", tool: "concurrent-a" })),
      runRegistryInvocationAsync(completedSpec("concurrent-b"), { target: "https://b.example" }, {
        engagementId: "ENG-concurrent-2",
        target: "https://b.example",
        scope: explicitScope(["b.example"]),
      }).then((result) => ({ result, engagementId: "ENG-concurrent-2", tool: "concurrent-b" })),
    ])
    expect(first.result.success).toBe(true)
    expect(second.result.success).toBe(true)
    const lines = await waitForLines(2)
    expect(lines).toHaveLength(2)
    const rows = lines.map((line) => JSON.parse(line))
    const byTool = new Map(rows.map((row) => [row.tool, row]))
    expect(byTool.get("concurrent-a")?.engagement_id).toBe("ENG-concurrent-1")
    expect(byTool.get("concurrent-b")?.engagement_id).toBe("ENG-concurrent-2")
  })
})

describe("shell and webfetch egress identity", () => {
  test("a bound session egress audit row carries the session engagement id", async () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "lab1.example"
    const decision = enforceShellEgress(`curl -s ${TARGET}/api`, undefined, {
      kind: "bound",
      engagementId: "ENG-egress-1",
      target: TARGET,
    })
    expect(decision.allowed).toBe(true)
    const rows = auditRows()
    expect(rows).toHaveLength(1)
    expect(rows[0].engagement_id).toBe("ENG-egress-1")
    expect(rows[0].target).toBe(TARGET)
    expect(rows[0].decision).toBe("allowed")

    // The activity event also carries the same bound engagement, not the stale env.
    const lines = await waitForLines(1)
    expect(lines).toHaveLength(1)
    const activity = JSON.parse(lines[0])
    expect(activity.engagement_id).toBe("ENG-egress-1")
    expect(activity.tool).toBe("shell")
  })

  test("webfetch audit row carries the bound engagement id", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "lab1.example"
    const verdict = enforceFetchEgress(`${TARGET}/page`, {
      kind: "bound",
      engagementId: "ENG-egress-2",
      target: TARGET,
    })
    expect(verdict.ok).toBe(true)
    const rows = auditRows()
    expect(rows).toHaveLength(1)
    expect(rows[0].tool).toBe("webfetch")
    expect(rows[0].engagement_id).toBe("ENG-egress-2")
    expect(rows[0].decision).toBe("allowed")
  })

  test("an unbound session is never attributed to the stale run", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "lab1.example"
    const decision = enforceShellEgress(`curl -s ${TARGET}/api`, undefined, { kind: "unbound" })
    expect(decision.allowed).toBe(true)
    const rows = auditRows()
    expect(rows).toHaveLength(1)
    expect(rows[0].engagement_id).toBe("")
    expect(rows[0].target).toBe("")
  })

  test("an invalid session binding refuses network commands and records the failure", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "lab1.example"
    const identity = { kind: "invalid" as const, error: "engagement ENG-ghost-1 does not exist in the store" }
    const decision = enforceShellEgress(`curl -s ${TARGET}/api`, undefined, identity)
    expect(decision.allowed).toBe(false)
    expect(decision.reason).toContain("does not exist in the store")
    const rows = auditRows()
    expect(rows).toHaveLength(1)
    expect(rows[0].decision).toBe("denied")
    expect(rows[0].engagement_id).toBe("")
    expect(rows[0].identity_error).toContain("does not exist in the store")

    const fetch = enforceFetchEgress(`${TARGET}/page`, identity)
    expect(fetch.ok).toBe(false)
    if (!fetch.ok) expect(fetch.reason).toContain("does not exist in the store")
  })

  test("local commands still run when the session binding is invalid", () => {
    const decision = enforceShellEgress("echo hello", undefined, {
      kind: "invalid",
      error: "binding broken",
    })
    expect(decision.allowed).toBe(true)
  })

  test("a denied network destination is audited under the bound engagement", () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    process.env.ARGUS_ALLOWED_TARGETS = "allowed.example"
    const decision = enforceShellEgress(`curl -s ${TARGET}/api`, undefined, {
      kind: "bound",
      engagementId: "ENG-egress-3",
      target: TARGET,
    })
    expect(decision.allowed).toBe(false)
    const rows = auditRows()
    expect(rows).toHaveLength(1)
    expect(rows[0].decision).toBe("denied")
    expect(rows[0].engagement_id).toBe("ENG-egress-3")
  })
})

// ── Session → identity resolution (real Session service) ─────────────

const sessionLayer = () =>
  Layer.mergeAll(
    Agent.defaultLayer,
    BackgroundJob.defaultLayer,
    EventV2Bridge.defaultLayer,
    Config.defaultLayer,
    CrossSpawnSpawner.defaultLayer,
    Session.defaultLayer,
    SessionRunState.defaultLayer,
    SessionStatus.defaultLayer,
    Truncate.defaultLayer,
    ToolRegistry.defaultLayer,
    Database.defaultLayer,
    RuntimeFlags.defaultLayer,
  )

const it = testEffect(sessionLayer())

function setupEngagement(): { dir: string; engagementId: string; restore: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "argus-identity-store-"))
  const keys = ["ARGUS_RUN_DB", "ARGUS_DATA_DIR", "ARGUS_LOCAL_MODE", "ARGUS_PYTHON", "ARGUS_ENGAGEMENT_ID"]
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]))
  const env: Record<string, string> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([, value]) => value !== undefined) as [string, string][],
    ),
    ARGUS_RUN_DB: join(dir, "engagement.db"),
    ARGUS_DATA_DIR: join(dir, "data"),
    ARGUS_LOCAL_MODE: "1",
  }
  delete env.ARGUS_PYTHON
  const python = resolveIntelligencePython(env as Record<string, string>, join(PROJECT_ROOT, "argus-workers"))
  env.ARGUS_PYTHON = python
  process.env.ARGUS_RUN_DB = env.ARGUS_RUN_DB
  process.env.ARGUS_DATA_DIR = env.ARGUS_DATA_DIR
  process.env.ARGUS_LOCAL_MODE = "1"
  process.env.ARGUS_PYTHON = python
  delete process.env.ARGUS_ENGAGEMENT_ID
  const stdout = execFileSync(
    python,
    [join(PROJECT_ROOT, "argus-workers", "tools", "run_engagement.py"), "--target", "https://app.example.test", "--json"],
    { cwd: join(PROJECT_ROOT, "argus-workers"), env, encoding: "utf-8" },
  )
  const engagementId = String(JSON.parse(stdout).engagement_id)
  return {
    dir,
    engagementId,
    restore: () => {
      for (const key of keys) {
        if (previous[key] === undefined) delete process.env[key]
        else process.env[key] = previous[key]
      }
      resetSessionBindingCache()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

const bindingFor = (engagementId: string): EngagementBinding => ({
  engagementId,
  target: "https://app.example.test",
  boundAt: Date.now(),
  source: "assess",
})

describe("session binding → tool egress identity", () => {
  it.instance("a bound session resolves its own engagement and a child keeps it", () => {
    const store = setupEngagement()
    const body = Effect.gen(function* () {
      const sessions = yield* Session.Service
      const bound = yield* sessions.create({
        title: "Bound",
        metadata: { [ENGAGEMENT_METADATA_KEY]: bindingFor(store.engagementId) },
      })
      const identity = yield* resolveToolEgressIdentity(bound.id)
      expect(identity).toEqual({
        kind: "bound",
        engagementId: store.engagementId,
        target: "https://app.example.test",
      })

      const child = yield* sessions.create({
        title: "Child",
        metadata: childEngagementMetadata(bindingFor(store.engagementId)),
      })
      expect(yield* resolveToolEgressIdentity(child.id)).toEqual({
        kind: "bound",
        engagementId: store.engagementId,
        target: "https://app.example.test",
      })

      const ordinary = yield* sessions.create({ title: "Ordinary" })
      expect(yield* resolveToolEgressIdentity(ordinary.id)).toEqual({ kind: "unbound" })
    })
    return Effect.ensuring(body, Effect.sync(() => store.restore()))
  })

  it.instance("a stale env id and pointer never replace the session binding", () => {
    const store = setupEngagement()
    const body = Effect.gen(function* () {
      // Populate every legacy fallback with a different, valid engagement.
      const other = execFileSync(
        process.env.ARGUS_PYTHON!,
        [
          join(PROJECT_ROOT, "argus-workers", "tools", "run_engagement.py"),
          "--target",
          "https://stale.example",
          "--json",
        ],
        {
          cwd: join(PROJECT_ROOT, "argus-workers"),
          env: process.env,
          encoding: "utf-8",
        },
      )
      const staleId = String(JSON.parse(other).engagement_id)
      process.env.ARGUS_ENGAGEMENT_ID = staleId
      mkdirSync(process.env.ARGUS_DATA_DIR!, { recursive: true })
      writeFileSync(
        join(process.env.ARGUS_DATA_DIR!, "run-engagement.json"),
        JSON.stringify({ target: "https://stale.example", engagementId: staleId }),
        "utf-8",
      )
      const sessions = yield* Session.Service
      const bound = yield* sessions.create({
        title: "Bound",
        metadata: { [ENGAGEMENT_METADATA_KEY]: bindingFor(store.engagementId) },
      })
      const identity = yield* resolveToolEgressIdentity(bound.id)
      expect(identity.kind).toBe("bound")
      if (identity.kind === "bound") expect(identity.engagementId).toBe(store.engagementId)
      const ordinary = yield* sessions.create({ title: "Ordinary" })
      expect(yield* resolveToolEgressIdentity(ordinary.id)).toEqual({ kind: "unbound" })
    })
    return Effect.ensuring(body, Effect.sync(() => store.restore()))
  })

  it.instance("a session with an unverifiable binding resolves invalid, not another engagement", () => {
    const store = setupEngagement()
    const body = Effect.gen(function* () {
      process.env.ARGUS_ENGAGEMENT_ID = store.engagementId
      const sessions = yield* Session.Service
      const ghost = yield* sessions.create({
        title: "Ghost",
        metadata: {
          [ENGAGEMENT_METADATA_KEY]: {
            engagementId: "4df99e49-5b78-4a2a-998d-37863b1ab9c4",
            target: "https://ghost.example",
            boundAt: Date.now(),
            source: "assess",
          },
        },
      })
      const identity = yield* resolveToolEgressIdentity(ghost.id)
      expect(identity.kind).toBe("invalid")
      if (identity.kind === "invalid") expect(identity.error).toContain("does not exist in the store")
    })
    return Effect.ensuring(body, Effect.sync(() => store.restore()))
  })
})
