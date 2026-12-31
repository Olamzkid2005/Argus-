/**
 * Registry-driven native tools: argv parity with the Python builder, the
 * per-tool child environment and generated-surface sanity.
 *
 * `buildRegistryArgv` must mirror `agent/tool_arguments.build_tool_argv`
 * exactly — the TUI runner and the worker can never disagree about how a
 * tool is invoked. `buildNativeToolEnv` must mirror the worker's locked
 * environment: process plumbing plus only the variables a tool declares, so
 * no undeclared credential crosses the process boundary. The spec checks
 * pin the generator contract (every native tool addressable by a required
 * target, unique kebab ids).
 */

import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { delimiter, join } from "path"
import { REGISTRY_GENERATED_TOOLS } from "../../../../src/tool/argus-tools.generated"
import { REGISTRY_TOOL_SPECS } from "../../../../src/tool/argus-tools.specs.generated"
import {
  buildNativeToolEnv,
  buildRegistryArgv,
  checkNativeAvailability,
  checkNativeScope,
  formatRegistryResult,
  isSensitiveEnvName,
  findProjectRoot,
  resolveDeclaredDependency,
  runRegistryInvocation,
  runRegistryInvocationAsync,
  type RegistryToolSpec,
} from "../../../../src/tool/argus-tools"
import { resetTargetValidator } from "../../../../src/argus/shared/target-validator"
import { engagementForRun, resetRunEngagement } from "../../../../src/argus/engagement/run-context"

const ORIGINAL_ENGAGEMENT_ID = process.env["ARGUS_ENGAGEMENT_ID"]
const ORIGINAL_SCOPE_MODE = process.env["ARGUS_SCOPE_MODE"]
const ORIGINAL_ALLOWED_TARGETS = process.env["ARGUS_ALLOWED_TARGETS"]

// The scope gate reads the process-wide validator singleton, which caches the
// first scope it loads. F-01 made scope fail-closed by default, so unrelated
// tests in this file run under an explicit allowlist; the scope-specific
// tests override or clear it to assert the boundary itself.
beforeEach(() => {
  resetTargetValidator()
  resetRunEngagement()
  process.env["ARGUS_SCOPE_MODE"] = "allowlist"
  process.env["ARGUS_ALLOWED_TARGETS"] = "*"
  // Bound native calls: tests that need an unbound call delete this var.
  process.env["ARGUS_ENGAGEMENT_ID"] = "ENG-native-test"
})
afterEach(() => {
  resetTargetValidator()
  resetRunEngagement()
  if (ORIGINAL_ENGAGEMENT_ID === undefined) delete process.env["ARGUS_ENGAGEMENT_ID"]
  else process.env["ARGUS_ENGAGEMENT_ID"] = ORIGINAL_ENGAGEMENT_ID
  if (ORIGINAL_SCOPE_MODE === undefined) delete process.env["ARGUS_SCOPE_MODE"]
  else process.env["ARGUS_SCOPE_MODE"] = ORIGINAL_SCOPE_MODE
  if (ORIGINAL_ALLOWED_TARGETS === undefined) delete process.env["ARGUS_ALLOWED_TARGETS"]
  else process.env["ARGUS_ALLOWED_TARGETS"] = ORIGINAL_ALLOWED_TARGETS
})

const KATANA_LIKE: RegistryToolSpec = {
  id: "katana",
  toolName: "katana",
  command: "katana",
  args: ["-jsonl", "-silent"],
  params: [
    { name: "target", flag: "-u" },
    { name: "depth", flag: "-d" },
  ],
  timeoutMs: 300_000,
  requiredEnv: [],
  optionalEnv: [],
  dependencies: [],
  phases: ["recon"],
  risk: "low",
  findingsExitCodes: [],
}

describe("command-only registry metadata", () => {
  test("assessment-orchestrator is marked commandOnly in the generated specs", () => {
    const commandOnly = REGISTRY_TOOL_SPECS.filter((spec) => spec.commandOnly).map((spec) => spec.id)
    expect(commandOnly).toContain("assessment-orchestrator")
    // Ordinary conversational tools are not restricted to slash commands.
    expect(REGISTRY_TOOL_SPECS.find((spec) => spec.id === "httpx")?.commandOnly).toBeUndefined()
  })
})

describe("buildRegistryArgv", () => {
  test("static args first, then flag/value pairs in declaration order", () => {
    expect(buildRegistryArgv(KATANA_LIKE, { target: "https://t.example", depth: 3 })).toEqual([
      "-jsonl",
      "-silent",
      "-u",
      "https://t.example",
      "-d",
      "3",
    ])
  })

  test("absent optional parameters are not invented", () => {
    expect(buildRegistryArgv(KATANA_LIKE, { target: "https://t.example" })).toEqual([
      "-jsonl",
      "-silent",
      "-u",
      "https://t.example",
    ])
  })

  test("parameters the schema does not declare are ignored", () => {
    expect(
      buildRegistryArgv(KATANA_LIKE, { target: "https://t.example", bogus: "x" }),
    ).toEqual(["-jsonl", "-silent", "-u", "https://t.example"])
  })

  test("true booleans are switches, false booleans vanish", () => {
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      params: [
        { name: "target", flag: null },
        { name: "deep", flag: "--deep" },
      ],
    }
    expect(buildRegistryArgv(spec, { target: "https://t.example", deep: true })).toEqual([
      "-jsonl",
      "-silent",
      "https://t.example",
      "--deep",
    ])
    expect(buildRegistryArgv(spec, { target: "https://t.example", deep: false })).toEqual([
      "-jsonl",
      "-silent",
      "https://t.example",
    ])
  })

  test("flag-less parameters stay positional", () => {
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      params: [{ name: "target", flag: null }],
    }
    expect(buildRegistryArgv(spec, { target: "10.0.0.5" })).toEqual([
      "-jsonl",
      "-silent",
      "10.0.0.5",
    ])
  })

  test("nikto gains -ssl for https targets only", () => {
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      id: "nikto",
      toolName: "nikto",
      command: "nikto",
      args: [],
    }
    expect(buildRegistryArgv(spec, { target: "https://t.example" })).toContain("-ssl")
    expect(buildRegistryArgv(spec, { target: "http://t.example" })).not.toContain("-ssl")
  })
})

describe("runRegistryInvocation", () => {
  test("missing required env fails fast without spawning", () => {
    const spec: RegistryToolSpec = { ...KATANA_LIKE, requiredEnv: ["ARGUS_TEST_MISSING_KEY_XYZ"] }
    const result = runRegistryInvocation(spec, { target: "https://t.example" }, ENGAGEMENT)
    expect(result.success).toBe(false)
    expect(result.error).toContain("ARGUS_TEST_MISSING_KEY_XYZ")
  })

  test("missing optional env does not make the tool unavailable", () => {
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      command: process.execPath,
      args: [],
      requiredEnv: [],
      optionalEnv: ["ARGUS_TEST_MISSING_KEY_XYZ"],
    }
    expect(checkNativeAvailability(spec)).toBeNull()
  })

  test("an out-of-scope target is refused without spawning", () => {
    const mode = process.env["ARGUS_SCOPE_MODE"]
    const targets = process.env["ARGUS_ALLOWED_TARGETS"]
    process.env["ARGUS_SCOPE_MODE"] = "allowlist"
    process.env["ARGUS_ALLOWED_TARGETS"] = "https://allowed.example"
    try {
      // No engagement binding: this is the ambient operator-scope path for a
      // genuinely unbound invocation. A bound invocation uses its own scope.
      const result = runRegistryInvocation(KATANA_LIKE, { target: "https://evil.example" })
      expect(result.success).toBe(false)
      expect(result.error).toContain("outside the engagement scope")
    } finally {
      if (mode === undefined) delete process.env["ARGUS_SCOPE_MODE"]
      else process.env["ARGUS_SCOPE_MODE"] = mode
      if (targets === undefined) delete process.env["ARGUS_ALLOWED_TARGETS"]
      else process.env["ARGUS_ALLOWED_TARGETS"] = targets
    }
  })
})

// ── Native child environment ─────────────────────────────────────────
//
// These run a real (but local and inert) child process so they cover the
// environment the tool actually receives, not just the helper's return value.
// No network requests and no real credentials: every value here is a
// throwaway fixture string.

const ENV_FIXTURE = join(import.meta.dir, "..", "..", "fixtures", "env-dump.ts")
const FIXTURE_TARGET = "https://t.example"
const MARKER_VAR = "ARGUS_ENV_FIXTURE_MARKER"
// Explicit validated engagement binding for every invocation in this file.
// Milestone 1 removed the ARGUS_ENGAGEMENT_ID / on-disk / process-global
// fallbacks: a native tool invocation must be handed a validated binding.
const ENGAGEMENT = {
  engagementId: "ENG-native-test",
  target: FIXTURE_TARGET,
  scope: {
    policy: "allowlist",
    source: "test_explicit_allowlist",
    authorized: true,
    domains: ["t.example"],
    ipRanges: [],
    unscopedAllowed: false,
  },
}

function envFixtureSpec(overrides: Partial<RegistryToolSpec> = {}): RegistryToolSpec {
  return {
    id: "env-fixture",
    toolName: "env-fixture",
    command: process.execPath,
    args: [ENV_FIXTURE],
    params: [{ name: "target", flag: null }],
    timeoutMs: 60_000,
    requiredEnv: [],
    optionalEnv: [],
    dependencies: [],
    phases: ["recon"],
    risk: "low",
    findingsExitCodes: [],
    ...overrides,
  }
}

function childEnvOf(data: string): Record<string, string> {
  return (JSON.parse(data) as { env: Record<string, string> }).env
}

/**
 * Set parent-process variables for one test and restore them afterwards.
 *
 * Restoring (rather than deleting) leaves a real credential that happens to
 * exist in the surrounding environment intact; every fixture value here is a
 * throwaway string. Restoring happens after the callback settles, because a
 * plain `finally` would run before an async callback had finished reading.
 */
function withEnv<T>(vars: Record<string, string>, run: () => T): T {
  const saved = new Map<string, string | undefined>()
  for (const [name, value] of Object.entries(vars)) {
    saved.set(name, process.env[name])
    process.env[name] = value
  }
  const restore = () => {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  }
  let result: T
  try {
    result = run()
  } catch (error) {
    restore()
    throw error
  }
  if (result instanceof Promise) return (result as Promise<unknown>).finally(restore) as T
  restore()
  return result
}

let markerDir: string | null = null
function markerPath(): string {
  if (!markerDir) markerDir = mkdtempSync(join(tmpdir(), "argus-native-env-"))
  return join(markerDir, `marker-${Date.now()}-${Math.random().toString(16).slice(2)}`)
}

afterEach(() => {
  if (markerDir) {
    rmSync(markerDir, { recursive: true, force: true })
    markerDir = null
  }
})

describe("buildNativeToolEnv", () => {
  test("copies operational and declared values only, without mutating the parent", () => {
    const parent: NodeJS.ProcessEnv = {
      PATH: "/usr/bin",
      HOME: "/home/tester",
      GITHUB_TOKEN: "ghp_fixture_declared",
      AWS_SECRET_ACCESS_KEY: "aws_fixture_undeclared",
      UNRELATED_SETTING: "plain_fixture_undeclared",
    }
    const spec = envFixtureSpec({
      requiredEnv: ["ARGUS_TEST_REQUIRED_KEY"],
      optionalEnv: ["GITHUB_TOKEN"],
    })
    const env = buildNativeToolEnv(spec, parent)
    // Fix 6: the repo venv and tool dirs are prepended to the inherited PATH so
    // `python3` resolves to the interpreter that has the repo's dependencies.
    const dirs = env["PATH"]!.split(delimiter)
    expect(dirs[0]).toBe(join(findProjectRoot(), "argus-workers", "venv", "bin"))
    expect(dirs).toContain("/usr/bin")
    expect(env["HOME"]).toBe("/home/tester")
    // Declared and present — copied.
    expect(env["GITHUB_TOKEN"]).toBe("ghp_fixture_declared")
    // Declared but absent — omitted, never synthesized.
    expect(env).not.toHaveProperty("ARGUS_TEST_REQUIRED_KEY")
    // Undeclared, sensitive or not — never inherited.
    expect(env).not.toHaveProperty("AWS_SECRET_ACCESS_KEY")
    expect(env).not.toHaveProperty("UNRELATED_SETTING")
    // The parent environment is left untouched.
    expect(parent).toEqual({
      PATH: "/usr/bin",
      HOME: "/home/tester",
      GITHUB_TOKEN: "ghp_fixture_declared",
      AWS_SECRET_ACCESS_KEY: "aws_fixture_undeclared",
      UNRELATED_SETTING: "plain_fixture_undeclared",
    })
  })

  test("credential-shaped names are recognised, operational names are not", () => {
    for (const name of [
      "GITHUB_TOKEN",
      "OPENAI_API_KEY",
      "AWS_SECRET_ACCESS_KEY",
      "DB_PASSWORD",
      "ARGUS_AUTH_REFRESH_TOKEN",
      "PGPASSWORD",
      "SERVICE_CREDENTIALS",
    ]) {
      expect(isSensitiveEnvName(name), name).toBe(true)
    }
    for (const name of ["PATH", "HOME", "TMPDIR", "LANG", "ARGUS_SCOPE_MODE"]) {
      expect(isSensitiveEnvName(name), name).toBe(false)
    }
  })
})

describe("native tool child environment", () => {
  test("a tool declaring optionalEnv GITHUB_TOKEN receives it", () => {
    const token = "ghp_fixture_optional_token"
    withEnv({ GITHUB_TOKEN: token }, () => {
      const spec = envFixtureSpec({ optionalEnv: ["GITHUB_TOKEN"] })
      const result = runRegistryInvocation(spec, { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(true)
      expect(childEnvOf(result.data)["GITHUB_TOKEN"]).toBe(token)
    })
  })

  test("a tool that does not declare GITHUB_TOKEN never receives it", () => {
    const token = "ghp_fixture_undeclared_token"
    withEnv({ GITHUB_TOKEN: token }, () => {
      const result = runRegistryInvocation(envFixtureSpec(), { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(true)
      const childEnv = childEnvOf(result.data)
      expect(childEnv).not.toHaveProperty("GITHUB_TOKEN")
      expect(JSON.stringify(childEnv)).not.toContain(token)
    })
  })

  test("a tool receives its declared required variables", () => {
    const value = "fixture-required-value"
    withEnv({ ARGUS_TEST_REQUIRED_KEY: value }, () => {
      const spec = envFixtureSpec({ requiredEnv: ["ARGUS_TEST_REQUIRED_KEY"] })
      const result = runRegistryInvocation(spec, { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(true)
      expect(childEnvOf(result.data)["ARGUS_TEST_REQUIRED_KEY"]).toBe(value)
    })
  })

  test("a missing required variable prevents spawning", () => {
    const marker = markerPath()
    withEnv({ [MARKER_VAR]: marker }, () => {
      const spec = envFixtureSpec({
        requiredEnv: ["ARGUS_TEST_MISSING_KEY_XYZ"],
        optionalEnv: [MARKER_VAR],
      })
      const result = runRegistryInvocation(spec, { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(false)
      expect(result.error).toContain("ARGUS_TEST_MISSING_KEY_XYZ")
      // The fixture writes this marker when it runs: absent proves no spawn.
      expect(existsSync(marker)).toBe(false)
    })
  })

  test("missing optional variables do not prevent spawning", () => {
    const marker = markerPath()
    withEnv({ [MARKER_VAR]: marker }, () => {
      const spec = envFixtureSpec({
        optionalEnv: ["ARGUS_TEST_MISSING_OPTIONAL_XYZ", MARKER_VAR],
      })
      const result = runRegistryInvocation(spec, { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(true)
      expect(existsSync(marker)).toBe(true)
      expect(readFileSync(marker, "utf-8")).toContain("spawned")
      expect(childEnvOf(result.data)).not.toHaveProperty("ARGUS_TEST_MISSING_OPTIONAL_XYZ")
    })
  })

  test("undeclared sensitive parent variables are not exposed", () => {
    const secrets: Record<string, string> = {
      GITHUB_TOKEN: "ghp_fixture_unexposed",
      OPENAI_API_KEY: "sk-fixture-unexposed",
      AWS_SECRET_ACCESS_KEY: "aws-fixture-unexposed",
      DATABASE_URL: "postgres://fixture:fixture@db.fixture/app",
      ARGUS_AUTH_TOKEN: "session-fixture-unexposed",
      UNRELATED_SETTING: "plain-fixture-unexposed",
    }
    withEnv(secrets, () => {
      const result = runRegistryInvocation(envFixtureSpec(), { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(true)
      const childEnv = childEnvOf(result.data)
      for (const name of Object.keys(secrets)) {
        expect(childEnv, name).not.toHaveProperty(name)
      }
      // Operational plumbing still reaches the child.
      expect(childEnv["PATH"]).toBeDefined()
      if (process.env["HOME"]) expect(childEnv["HOME"]).toBe(process.env["HOME"])
      // The parent environment keeps its values.
      for (const [name, value] of Object.entries(secrets)) expect(process.env[name]).toBe(value)
    })
  })

  test("the async path uses the same scoped environment", async () => {
    const token = "ghp_fixture_async_token"
    await withEnv(
      {
        GITHUB_TOKEN: token,
        AWS_SECRET_ACCESS_KEY: "aws-fixture-async-unexposed",
      },
      async () => {
        const spec = envFixtureSpec({ optionalEnv: ["GITHUB_TOKEN"] })
        const result = await runRegistryInvocationAsync(spec, { target: FIXTURE_TARGET }, ENGAGEMENT)
        expect(result.success).toBe(true)
        const childEnv = childEnvOf(result.data)
        expect(childEnv["GITHUB_TOKEN"]).toBe(token)
        expect(childEnv).not.toHaveProperty("AWS_SECRET_ACCESS_KEY")
      },
    )
  })
})

describe("checkNativeScope", () => {
  test("cloud-metadata targets are always refused", () => {
    const verdict = checkNativeScope("http://169.254.169.254/latest/meta-data/")
    expect(verdict.ok).toBe(false)
  })

  test("allowlist mode refuses targets outside the engagement scope", () => {
    const mode = process.env["ARGUS_SCOPE_MODE"]
    const targets = process.env["ARGUS_ALLOWED_TARGETS"]
    process.env["ARGUS_SCOPE_MODE"] = "allowlist"
    process.env["ARGUS_ALLOWED_TARGETS"] = "https://allowed.example"
    try {
      expect(checkNativeScope("https://allowed.example/app").ok).toBe(true)
      const verdict = checkNativeScope("https://evil.example")
      expect(verdict.ok).toBe(false)
      if (!verdict.ok) expect(verdict.reason).toContain("outside the engagement scope")
    } finally {
      if (mode === undefined) delete process.env["ARGUS_SCOPE_MODE"]
      else process.env["ARGUS_SCOPE_MODE"] = mode
      if (targets === undefined) delete process.env["ARGUS_ALLOWED_TARGETS"]
      else process.env["ARGUS_ALLOWED_TARGETS"] = targets
    }
  })

  test("an unset or legacy scope mode never authorizes a target (F-01)", () => {
    // No allowlist configured: fail closed. Legacy warn/open values are parsed
    // but are not authorization either.
    const mode = process.env["ARGUS_SCOPE_MODE"]
    const targets = process.env["ARGUS_ALLOWED_TARGETS"]
    try {
      delete process.env["ARGUS_SCOPE_MODE"]
      delete process.env["ARGUS_ALLOWED_TARGETS"]
      resetTargetValidator()
      expect(checkNativeScope("https://anything.example").ok).toBe(false)
      process.env["ARGUS_SCOPE_MODE"] = "warn"
      resetTargetValidator()
      expect(checkNativeScope("https://anything.example").ok).toBe(false)
      process.env["ARGUS_SCOPE_MODE"] = "open"
      resetTargetValidator()
      expect(checkNativeScope("https://anything.example").ok).toBe(false)
    } finally {
      if (mode === undefined) delete process.env["ARGUS_SCOPE_MODE"]
      else process.env["ARGUS_SCOPE_MODE"] = mode
      if (targets === undefined) delete process.env["ARGUS_ALLOWED_TARGETS"]
      else process.env["ARGUS_ALLOWED_TARGETS"] = targets
      resetTargetValidator()
    }
  })
})

describe("checkNativeAvailability", () => {
  test("a missing binary is reported, not spawned", () => {
    const spec: RegistryToolSpec = { ...KATANA_LIKE, command: "argus-definitely-not-installed-xyz" }
    const reason = checkNativeAvailability(spec)
    expect(reason).toContain("not installed on PATH")
  })

  test("a missing launcher script is reported distinctly", () => {
    // `node` resolves, but the script its argv names does not exist. Reporting
    // the tool available on the interpreter alone scheduled a run that could
    // only fail with a bare spawn error.
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      command: "python3",
      args: ["argus-workers/tools/scripts/does-not-exist-xyz.py"],
    }
    const reason = checkNativeAvailability(spec)
    expect(reason).toContain("launcher script")
    expect(reason).not.toContain("required dependency")
  })

  test("a missing declared dependency is reported distinctly", () => {
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      command: "python3",
      args: [],
      dependencies: ["argus-definitely-not-installed-xyz"],
    }
    const reason = checkNativeAvailability(spec)
    expect(reason).toContain("required dependency")
    expect(reason).toContain("argus-definitely-not-installed-xyz")
    expect(reason).not.toContain("launcher script")
  })

  test("a provisioned launcher is available", () => {
    const spec: RegistryToolSpec = {
      ...KATANA_LIKE,
      command: "python3",
      args: ["argus-workers/tools/scripts/delegate_shim.py"],
      requiredEnv: [],
      optionalEnv: [],
      dependencies: [],
    }
    expect(checkNativeAvailability(spec)).toBeNull()
  })
})

describe("declared dependency resolution (Zword contract)", () => {
  // The registry, the worker and this native runner must agree: an explicitly
  // configured ARGUS_ZWORD_BIN that the adapter calls healthy must not leave
  // the nine zword tools reported unavailable here.
  const ZWORD_SPEC: RegistryToolSpec = {
    ...KATANA_LIKE,
    id: "zword-decompile",
    command: "python3",
    args: ["argus-workers/tools/scripts/zword_shim.py", "--op", "decompile"],
    requiredEnv: [],
    optionalEnv: [],
    dependencies: ["zword"],
  }

  function withEnv<T>(vars: Record<string, string | undefined>, fn: () => T): T {
    const saved = new Map<string, string | undefined>()
    for (const [key, value] of Object.entries(vars)) {
      saved.set(key, process.env[key])
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    try {
      return fn()
    } finally {
      for (const [key, value] of saved) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
    }
  }

  function fakeZword(): { dir: string; path: string } {
    const dir = mkdtempSync(join(tmpdir(), "argus-zword-resolve-"))
    const path = join(dir, "zword")
    writeFileSync(path, "#!/bin/sh\nexit 0\n")
    chmodSync(path, 0o755)
    return { dir, path }
  }

  const EMPTY_PATH = "/usr/bin:/bin"

  test("resolves on PATH", () => {
    const { dir } = fakeZword()
    withEnv({ PATH: `${dir}${delimiter}${EMPTY_PATH}`, ARGUS_EXTRA_PATH: undefined, ARGUS_ZWORD_BIN: undefined }, () => {
      expect(resolveDeclaredDependency("zword")).toBe(join(dir, "zword"))
      expect(checkNativeAvailability(ZWORD_SPEC)).toBeNull()
    })
  })

  test("resolves through ARGUS_EXTRA_PATH", () => {
    const { dir } = fakeZword()
    withEnv({ PATH: EMPTY_PATH, ARGUS_EXTRA_PATH: dir, ARGUS_ZWORD_BIN: undefined }, () => {
      expect(resolveDeclaredDependency("zword")).toBe(join(dir, "zword"))
      expect(checkNativeAvailability(ZWORD_SPEC)).toBeNull()
    })
  })

  test("resolves through ARGUS_ZWORD_BIN without a PATH entry", () => {
    const { path } = fakeZword()
    withEnv({ PATH: EMPTY_PATH, ARGUS_EXTRA_PATH: undefined, ARGUS_ZWORD_BIN: path }, () => {
      expect(resolveDeclaredDependency("zword")).toBe(path)
      expect(checkNativeAvailability(ZWORD_SPEC)).toBeNull()
    })
  })

  test("a broken ARGUS_ZWORD_BIN does not fall back to PATH", () => {
    const { dir } = fakeZword()
    withEnv(
      { PATH: `${dir}${delimiter}${EMPTY_PATH}`, ARGUS_EXTRA_PATH: undefined, ARGUS_ZWORD_BIN: join(dir, "missing") },
      () => {
        expect(resolveDeclaredDependency("zword")).toBeNull()
        const reason = checkNativeAvailability(ZWORD_SPEC)
        expect(reason).toContain("required dependency zword")
        expect(reason).toContain("ARGUS_ZWORD_BIN")
      },
    )
  })

  test("a missing Zword is reported and names the variable that fixes it", () => {
    withEnv({ PATH: EMPTY_PATH, ARGUS_EXTRA_PATH: undefined, ARGUS_ZWORD_BIN: undefined }, () => {
      expect(resolveDeclaredDependency("zword")).toBeNull()
      const reason = checkNativeAvailability(ZWORD_SPEC)
      expect(reason).toContain("required dependency zword")
      expect(reason).toContain("ARGUS_ZWORD_BIN")
    })
  })
})

describe("per-tool exit codes", () => {
  test("findings-bearing tools declare exit 1; others declare nothing", () => {
    const byId = new Map(REGISTRY_TOOL_SPECS.map((s) => [s.id, s]))
    for (const id of ["nuclei", "semgrep", "dalfox", "gitleaks", "trivy", "pip-audit", "bandit"]) {
      expect(byId.get(id)?.findingsExitCodes, id).toEqual([1])
    }
    expect(byId.get("httpx")?.findingsExitCodes).toEqual([])
    expect(byId.get("nmap")?.findingsExitCodes).toEqual([])
  })
})

describe("formatRegistryResult", () => {
  test("success passes data through, failure surfaces the error first", () => {
    const ok = formatRegistryResult("katana", {
      success: true,
      data: "out",
      error: "",
      durationMs: 5,
    })
    expect(ok.title).toBe("katana completed")
    expect(ok.output).toBe("out")
    const bad = formatRegistryResult("katana", {
      success: false,
      data: "partial",
      error: "boom",
      durationMs: 5,
    })
    expect(bad.output).toContain("boom")
    expect(bad.output).toContain("partial")
    expect(bad.metadata.success).toBe(false)
  })
})

describe("generated registry surface", () => {
  test("every executable registry tool has a wrapper with a unique id", () => {
    expect(REGISTRY_GENERATED_TOOLS.length).toBeGreaterThan(50)
    const ids = REGISTRY_TOOL_SPECS.map((s) => s.id)
    expect(new Set(ids).size).toBe(ids.length)
    for (const id of ids) expect(id).toMatch(/^[a-z0-9-]+$/)
  })

  test("every wrapper is addressable by a required target parameter", () => {
    for (const spec of REGISTRY_TOOL_SPECS) {
      const target = spec.params.find((p) => p.name === "target")
      expect(target, `${spec.id} declares no target parameter`).toBeDefined()
    }
  })

  test("phases and risk travel with the spec for role eligibility", () => {
    for (const spec of REGISTRY_TOOL_SPECS) {
      expect(spec.phases.length, `${spec.id} has no phase`).toBeGreaterThan(0)
      expect(["low", "medium", "high", "critical", "unclassified"]).toContain(spec.risk)
    }
  })
})

describe("hard dependencies", () => {
  test("testssl treats openssl as optional, not a launch gate", () => {
    // Protocol support comes from Python's ssl module; openssl only enriches
    // certificate details, and the shim reports a coverage gap when it is
    // absent. Declaring it here hid a working tool from the planner.
    const testssl = REGISTRY_TOOL_SPECS.find((spec) => spec.id === "testssl")
    expect(testssl).toBeDefined()
    expect(testssl?.dependencies ?? []).toEqual([])
  })
})

describe("native child I/O and environment boundaries", () => {
  test("closes stdin so stdin-reading tools receive an immediate EOF", () => {
    // ProjectDiscovery tools switch to stdin mode whenever stdin is a pipe,
    // even an idle one. An empty `input` is the contract that gives EOF.
    const code = [
      'let data=""',
      'process.stdin.on("data", (chunk) => { data += chunk })',
      'process.stdin.on("end", () => { process.stdout.write(data === "" ? "stdin-eof" : "stdin-data"); process.exit(0) })',
      "setTimeout(() => process.exit(4), 1000)",
    ].join(";")

    const result = runRegistryInvocation(
      { ...KATANA_LIKE, command: process.execPath, args: ["-e", code] },
      { target: FIXTURE_TARGET },
      ENGAGEMENT,
    )

    expect(result.success).toBe(true)
    expect(result.data).toContain("stdin-eof")
  })

  test("async native path closes stdin too", async () => {
    const code = [
      'const done = () => { process.stdout.write("async-stdin-eof"); process.exit(0) }',
      'process.stdin.on("end", done)',
      // Reading the pipe is what makes the stream emit `end`; attaching the
      // listener alone leaves it paused and the test would be measuring that.
      "process.stdin.resume()",
      // A failure guard, not a timing assumption: if EOF never arrives the
      // child exits non-zero instead of hanging the suite.
      "setTimeout(() => process.exit(4), 10000)",
    ].join(";")

    const result = await runRegistryInvocationAsync(
      { ...KATANA_LIKE, command: process.execPath, args: ["-e", code] },
      { target: FIXTURE_TARGET },
      ENGAGEMENT,
    )

    expect(result.success).toBe(true)
    expect(result.data).toContain("async-stdin-eof")
  })

  test("surfaces child stderr instead of only 'Command failed'", () => {
    const code = 'process.stderr.write("fatal: fixture denied\\n"); process.exit(2)'

    const result = runRegistryInvocation(
      { ...KATANA_LIKE, command: process.execPath, args: ["-e", code] },
      { target: FIXTURE_TARGET },
      ENGAGEMENT,
    )

    expect(result.success).toBe(false)
    expect(result.error).toContain("fatal: fixture denied")
  })

  test("redacts sensitive environment values from child stderr", () => {
    withEnv({ ARGUS_TEST_SECRET_TOKEN: "fixture-only-super-secret" }, () => {
      const code = 'process.stderr.write(process.env.ARGUS_TEST_SECRET_TOKEN); process.exit(2)'
      const spec = envFixtureSpec({
        args: ["-e", code],
        requiredEnv: ["ARGUS_TEST_SECRET_TOKEN"],
      })

      const result = runRegistryInvocation(spec, { target: FIXTURE_TARGET }, ENGAGEMENT)

      expect(result.success).toBe(false)
      expect(result.error).not.toContain("fixture-only-super-secret")
      expect(result.error).toContain("[REDACTED]")
    })
  })

  test("runs every native tool from the repository root", () => {
    const result = runRegistryInvocation(
      { ...KATANA_LIKE, command: process.execPath, args: ["-e", "process.stdout.write(process.cwd())"] },
      { target: FIXTURE_TARGET },
      ENGAGEMENT,
    )

    expect(result.success).toBe(true)
    expect(result.data.trim()).toBe(findProjectRoot())
  })

  test("prepends the repository venv to the child PATH", () => {
    const result = runRegistryInvocation(
      { ...KATANA_LIKE, command: process.execPath, args: ["-e", "process.stdout.write(process.env.PATH ?? '')"] },
      { target: FIXTURE_TARGET },
      ENGAGEMENT,
    )

    expect(result.success).toBe(true)
    expect(result.data.split(delimiter)).toContain(join(findProjectRoot(), "argus-workers", "venv", "bin"))
  })
})

describe("engagement binding", () => {
  test("an unbound native call is refused before spawning", () => {
    resetRunEngagement()
    const marker = markerPath()
    const previous = process.env["ARGUS_ENGAGEMENT_ID"]
    const scratch = mkdtempSync(join(tmpdir(), "argus-no-engagement-"))
    delete process.env["ARGUS_ENGAGEMENT_ID"]
    try {
      withEnv(
        {
          [MARKER_VAR]: marker,
          ARGUS_PYTHON: "argus-no-such-python-xyz",
          ARGUS_DATA_DIR: scratch,
        },
        () => {
          const result = runRegistryInvocation(
            envFixtureSpec({ optionalEnv: [MARKER_VAR] }),
            { target: FIXTURE_TARGET },
          )
          expect(result.success).toBe(false)
          expect(result.error).toContain("no engagement is bound")
          expect(result.error).toContain("/assess")
          expect(existsSync(marker)).toBe(false)
        },
      )
    } finally {
      if (previous === undefined) delete process.env["ARGUS_ENGAGEMENT_ID"]
      else process.env["ARGUS_ENGAGEMENT_ID"] = previous
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test("an unbound path tool is refused before spawning", () => {
    resetRunEngagement()
    const marker = markerPath()
    const previous = process.env["ARGUS_ENGAGEMENT_ID"]
    const scratch = mkdtempSync(join(tmpdir(), "argus-no-engagement-path-"))
    delete process.env["ARGUS_ENGAGEMENT_ID"]
    try {
      withEnv(
        {
          [MARKER_VAR]: marker,
          ARGUS_PYTHON: "argus-no-such-python-xyz",
          ARGUS_DATA_DIR: scratch,
        },
        () => {
          const result = runRegistryInvocation(
            envFixtureSpec({ targetKind: "path", optionalEnv: [MARKER_VAR] }),
            { target: ENV_FIXTURE },
          )
          expect(result.success).toBe(false)
          expect(result.error).toContain("no engagement is bound")
          expect(existsSync(marker)).toBe(false)
        },
      )
    } finally {
      if (previous === undefined) delete process.env["ARGUS_ENGAGEMENT_ID"]
      else process.env["ARGUS_ENGAGEMENT_ID"] = previous
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test("every child receives the run engagement id", () => {
    const result = runRegistryInvocation(envFixtureSpec(), { target: FIXTURE_TARGET }, ENGAGEMENT)
    expect(result.success).toBe(true)
    expect(childEnvOf(result.data)["ARGUS_ENGAGEMENT_ID"]).toBe("ENG-native-test")
  })

  test("a path-only tool is bound to the run engagement", () => {
    const result = runRegistryInvocation(
      envFixtureSpec({ targetKind: "path" }),
      { target: ENV_FIXTURE },
      ENGAGEMENT,
    )
    expect(result.success).toBe(true)
    expect(childEnvOf(result.data)["ARGUS_ENGAGEMENT_ID"]).toBe("ENG-native-test")
  })

  test("a model-supplied engagement id cannot replace the run binding", () => {
    const spec = envFixtureSpec({
      params: [
        { name: "target", flag: null },
        { name: "engagement_id", flag: "--engagement-id" },
      ],
    })
    const result = runRegistryInvocation(
      spec,
      {
        target: FIXTURE_TARGET,
        engagement_id: "ENG-model-supplied",
      },
      ENGAGEMENT,
    )
    expect(result.success).toBe(true)
    const body = JSON.parse(result.data) as { argv: string[]; env: Record<string, string> }
    expect(body.argv).toContain("--engagement-id")
    expect(body.argv[body.argv.indexOf("--engagement-id") + 1]).toBe("ENG-native-test")
    expect(body.argv).not.toContain("ENG-model-supplied")
    expect(body.env["ARGUS_ENGAGEMENT_ID"]).toBe("ENG-native-test")
  })

  test("one engagement is opened and reused for every target in a run", () => {
    const scratch = mkdtempSync(join(tmpdir(), "argus-run-context-"))
    const log = join(scratch, "calls.log")
    const fakePython = join(scratch, "python-helper.sh")
    writeFileSync(
      fakePython,
      '#!/bin/sh\necho call >> "$ARGUS_FAKE_CALL_LOG"\nprintf \'{"engagement_id":"ENG-run-first"}\'\n',
    )
    chmodSync(fakePython, 0o755)
    const previous = process.env["ARGUS_ENGAGEMENT_ID"]
    delete process.env["ARGUS_ENGAGEMENT_ID"]
    resetRunEngagement()
    try {
      withEnv(
        {
          ARGUS_PYTHON: fakePython,
          ARGUS_DATA_DIR: scratch,
          ARGUS_FAKE_CALL_LOG: log,
        },
        () => {
          expect(engagementForRun("https://first.example")).toBe("ENG-run-first")
          expect(engagementForRun("https://first.example/admin")).toBe("ENG-run-first")
          expect(engagementForRun("https://second.example")).toBeUndefined()
          expect(readFileSync(log, "utf-8").trim().split("\n")).toHaveLength(1)
        },
      )
    } finally {
      if (previous === undefined) delete process.env["ARGUS_ENGAGEMENT_ID"]
      else process.env["ARGUS_ENGAGEMENT_ID"] = previous
      resetRunEngagement()
      rmSync(scratch, { recursive: true, force: true })
    }
  })
})

describe("engagement attach failure (BUG-004)", () => {
  // Exit 3 from a delegate shim means "the scan succeeded, the persistence step
  // did not". It must stay a success (the findings are real) while carrying the
  // reason, because an exit 0 made a lost run look exactly like a recorded one.
  const attachSpec = (code: string): RegistryToolSpec => ({
    ...KATANA_LIKE,
    command: process.execPath,
    // A real repository path, so the availability gate is satisfied; the
    // process under test is `execPath -e`, not the shim itself.
    args: ["-e", code, "argus-workers/tools/scripts/delegate_shim.py"],
  })

  const withEngagementId = <T>(fn: () => T): T => {
    const previous = process.env["ARGUS_ENGAGEMENT_ID"]
    // An explicit id is honoured as-is, so the test never spawns the Python
    // helper that creates a real engagement in the operator's store.
    process.env["ARGUS_ENGAGEMENT_ID"] = "ENG-test-attach"
    try {
      return fn()
    } finally {
      if (previous === undefined) delete process.env["ARGUS_ENGAGEMENT_ID"]
      else process.env["ARGUS_ENGAGEMENT_ID"] = previous
    }
  }

  test("exit 3 keeps the result a success and surfaces the reason", () =>
    withEngagementId(() => {
      const code = [
        'process.stdout.write(JSON.stringify([{ type: "AI_ENDPOINT_EXPOSURE" }]))',
        'console.error("delegate_shim: could not attach the run to engagement ENG-x: disk full")',
        "process.exit(3)",
      ].join(";")

      const result = runRegistryInvocation(attachSpec(code), { target: FIXTURE_TARGET }, ENGAGEMENT)

      expect(result.success).toBe(true)
      expect(result.data).toContain("AI_ENDPOINT_EXPOSURE")
      expect(result.error).toContain("could not attach the run")
    }))

  test("the same reason reaches the model through formatRegistryResult", () =>
    withEngagementId(() => {
      const code = [
        'console.error("delegate_shim: could not attach the run to engagement ENG-x: disk full")',
        "process.exit(3)",
      ].join(";")

      const result = runRegistryInvocation(attachSpec(code), { target: FIXTURE_TARGET }, ENGAGEMENT)
      const formatted = formatRegistryResult("ai-surface", result)

      expect(formatted.output).toContain("completed with issues")
      expect(formatted.output).toContain("disk full")
      expect(formatted.metadata.success).toBe(true)
    }))

  test("the async path applies the same contract", () =>
    withEngagementId(async () => {
      const code = [
        'process.stdout.write("[]")',
        'console.error("delegate_shim: could not attach the run to engagement ENG-x: disk full")',
        "process.exit(3)",
      ].join(";")

      const result = await runRegistryInvocationAsync(attachSpec(code), { target: FIXTURE_TARGET }, ENGAGEMENT)

      expect(result.success).toBe(true)
      expect(result.error).toContain("could not attach the run")
    }))

  test("any other non-zero exit is still a failure", () =>
    withEngagementId(() => {
      const result = runRegistryInvocation(attachSpec("process.exit(2)"), { target: FIXTURE_TARGET }, ENGAGEMENT)
      expect(result.success).toBe(false)
    }))
})
