/**
 * The native TUI runner and the Python worker must present Zword the same way.
 *
 * These tests run the *real* shim in a real child process, with a fake `zword`
 * executable, and assert on what that child actually saw: the operator's data
 * directory, store, import root, evidence directory, budgets and disabled
 * state. A helper that returns the right object but a child that never receives
 * it is exactly the bug being fixed, so the assertions read the child's own
 * output and the files it wrote.
 */

import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "fs"
import { tmpdir } from "os"
import { delimiter, join } from "path"
import { REGISTRY_TOOL_SPECS } from "../../../../src/tool/argus-tools.specs.generated"
import {
  buildNativeToolEnv,
  checkLocalPathInput,
  checkZwordPathInput,
  checkNativeAvailability,
  checkNativeScope,
  declaredDependencyDisabled,
  findProjectRoot,
  resolveDeclaredDependency,
  runRegistryInvocation,
  runRegistryInvocationAsync,
  type RegistryToolSpec,
} from "../../../../src/tool/argus-tools"
import { SECURITY_ROLES } from "../../../../src/argus/agents/security-roles"
import { resetTargetValidator } from "../../../../src/argus/shared/target-validator"

const ZWORD_ENV_VARS = [
  "ARGUS_DATA_DIR",
  "ARGUS_ENGAGEMENT_ID",
  "ARGUS_ZWORD_BIN",
  "ARGUS_ZWORD_MCP_BIN",
  "ARGUS_ZWORD_DISABLED",
  "ARGUS_ZWORD_STORE",
  "ARGUS_ZWORD_IMPORT_ROOT",
  "ARGUS_ZWORD_SOURCE_ROOTS",
  "ARGUS_ZWORD_EVIDENCE_DIR",
  "ARGUS_ZWORD_MAX_BYTES",
  "ARGUS_ZWORD_BUDGET_BYTES",
  "ARGUS_ZWORD_TIMEOUT",
  "ARGUS_ZWORD_COMMIT",
  "ARGUS_EXTRA_PATH",
] as const

const IMPORT_SPEC: RegistryToolSpec = {
  id: "zword-import-artifact",
  toolName: "zword_import_artifact",
  command: "python3",
  targetKind: "path",
  args: ["argus-workers/tools/scripts/zword_shim.py", "--op", "import_artifact"],
  params: [
    { name: "target", flag: "--artifact" },
    { name: "engagement_id", flag: "--engagement-id" },
  ],
  timeoutMs: 120_000,
  requiredEnv: [],
  optionalEnv: [],
  dependencies: ["zword"],
  phases: ["analyze"],
  risk: "medium",
  findingsExitCodes: [],
}

let scratch: string | null = null
const saved: Record<string, string | undefined> = {}
let savedPath: string | undefined

function scratchDir(): string {
  if (!scratch) scratch = mkdtempSync(join(tmpdir(), "argus-zword-native-"))
  return scratch
}

/** point every Zword variable at a fresh directory under the scratch root */
function useScratchEnv(extra: Record<string, string | undefined> = {}): string {
  const data = join(scratchDir(), "data")
  mkdirSync(data, { recursive: true })
  const env: Record<string, string | undefined> = {
    ARGUS_DATA_DIR: data,
    ARGUS_ENGAGEMENT_ID: "ENG-NATIVE-1",
    ARGUS_ZWORD_BIN: undefined,
    ARGUS_ZWORD_MCP_BIN: undefined,
    ARGUS_ZWORD_DISABLED: undefined,
    ARGUS_ZWORD_STORE: join(data, "store"),
    ARGUS_ZWORD_IMPORT_ROOT: undefined,
    ARGUS_ZWORD_SOURCE_ROOTS: undefined,
    ARGUS_ZWORD_EVIDENCE_DIR: undefined,
    ARGUS_ZWORD_MAX_BYTES: undefined,
    ARGUS_ZWORD_BUDGET_BYTES: undefined,
    ARGUS_ZWORD_TIMEOUT: undefined,
    ARGUS_ZWORD_COMMIT: undefined,
    ...extra,
  }
  for (const [key, value] of Object.entries(env)) {
    if (!(key in saved)) saved[key] = process.env[key]
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  return data
}

/** a stand-in `zword`: a version string for --version, else one JSON document */
function fakeZword(): string {
  const dir = join(scratchDir(), "bin")
  mkdirSync(dir, { recursive: true })
  const path = join(dir, "zword")
  writeFileSync(
    path,
    [
      "#!/usr/bin/env python3",
      "import json, sys",
      'if sys.argv[1:] == ["--version"]:',
      '    print("zword 0.2.0")',
      "    sys.exit(0)",
      'print(json.dumps({"status": "ok", "kind": "elf", "image": {"architecture": "x86_64"}}))',
      "",
    ].join("\n"),
  )
  chmodSync(path, 0o755)
  return path
}

/**
 * A `python3` the shim can actually run under.
 *
 * The shim needs `datetime.UTC` (3.11+), and the native runner takes the
 * interpreter from PATH. A worktree has no `argus-workers/venv`, so relying on
 * the checkout's venv would pass in one tree and fail in another; instead the
 * candidate list is probed and the first interpreter that works is exposed as
 * `python3` in a scratch directory passed through ARGUS_EXTRA_PATH.
 */
function python3Dir(): string {
  const dir = join(scratchDir(), "python")
  const link = join(dir, "python3")
  if (existsSync(link)) return dir
  mkdirSync(dir, { recursive: true })
  const candidates = [
    process.env["ARGUS_TEST_PYTHON"],
    "python3.14",
    "python3.13",
    "python3.12",
    "python3.11",
    "python3",
  ].filter((c): c is string => Boolean(c))
  for (const candidate of candidates) {
    try {
      const probe = Bun.spawnSync([candidate, "-c", "from datetime import UTC; print('ok')"])
      if (probe.exitCode === 0) {
        const resolved = Bun.spawnSync(["sh", "-c", `command -v ${candidate}`]).stdout.toString().trim()
        if (!resolved) continue
        symlinkSync(resolved, link)
        return dir
      }
    } catch {
      continue
    }
  }
  throw new Error("no python3 >= 3.11 found to run the Zword shim")
}

function stagedSample(name = "sample.bin"): string {
  const dir = join(scratchDir(), "sources")
  mkdirSync(dir, { recursive: true })
  const path = join(dir, name)
  writeFileSync(path, "MZ\x01\x02fixture")
  return path
}

beforeEach(() => {
  resetTargetValidator()
  for (const name of ZWORD_ENV_VARS) {
    if (!(name in saved)) saved[name] = process.env[name]
  }
  savedPath = process.env["PATH"]
})

afterEach(() => {
  resetTargetValidator()
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  for (const key of Object.keys(saved)) delete saved[key]
  if (savedPath !== undefined) process.env["PATH"] = savedPath
  if (scratch) {
    rmSync(scratch, { recursive: true, force: true })
    scratch = null
  }
})

describe("native child environment forwards the Zword configuration", () => {
  test("every operational Zword variable reaches the child, and nothing else does", () => {
    const data = useScratchEnv({
      ARGUS_EXTRA_PATH: "/opt/zword/bin",
      ARGUS_ZWORD_STORE: "/srv/zword/store",
      ARGUS_ZWORD_MAX_BYTES: "1024",
    })
    const spec: RegistryToolSpec = { ...IMPORT_SPEC, command: "python3" }
    const env = buildNativeToolEnv(spec, {
      PATH: "/usr/bin",
      HOME: "/home/tester",
      ARGUS_EXTRA_PATH: "/opt/zword/bin",
      ARGUS_ZWORD_BIN: "/opt/zword/bin/zword",
      ARGUS_ZWORD_DISABLED: "0",
      ARGUS_ZWORD_STORE: "/srv/zword/store",
      ARGUS_ZWORD_EVIDENCE_DIR: "/srv/evidence",
      ARGUS_ZWORD_TIMEOUT: "60",
      ARGUS_ZWORD_MAX_BYTES: "1024",
      ARGUS_ZWORD_BUDGET_BYTES: "512",
      ARGUS_DATA_DIR: data,
      GITHUB_TOKEN: "ghp_fixture_undeclared",
    })

    expect(env["ARGUS_DATA_DIR"]).toBe(data)
    expect(env["ARGUS_ZWORD_STORE"]).toBe("/srv/zword/store")
    expect(env["ARGUS_ZWORD_EVIDENCE_DIR"]).toBe("/srv/evidence")
    expect(env["ARGUS_ZWORD_TIMEOUT"]).toBe("60")
    expect(env["ARGUS_ZWORD_MAX_BYTES"]).toBe("1024")
    expect(env["ARGUS_ZWORD_BUDGET_BYTES"]).toBe("512")
    expect(env["ARGUS_ZWORD_BIN"]).toBe("/opt/zword/bin/zword")
    expect(env["ARGUS_ZWORD_DISABLED"]).toBe("0")
    // Undeclared credentials still never cross the boundary.
    expect(env).not.toHaveProperty("GITHUB_TOKEN")
    // The operator's extra tool directories are searchable by the child.
    expect(env["PATH"]!.split(delimiter)).toContain("/opt/zword/bin")
  })

  test("a real child sees the operator's data directory and writes evidence there", async () => {
    const data = useScratchEnv({
      ARGUS_ZWORD_BIN: fakeZword(),
      ARGUS_EXTRA_PATH: python3Dir(),
      // The staging directory is approved through the operator variable, so the
      // child proves it received ARGUS_ZWORD_SOURCE_ROOTS and not just the rest.
      ARGUS_ZWORD_SOURCE_ROOTS: join(scratchDir(), "sources"),
    })
    const sample = stagedSample()

    const result = await runRegistryInvocationAsync(
      IMPORT_SPEC,
      {
        target: sample,
        engagement_id: "ENG-NATIVE-1",
      },
      { engagementId: "ENG-NATIVE-1", target: "" },
    )

    expect(result.error ?? "").toBe("")
    expect(result.success).toBe(true)
    const payload = JSON.parse(result.data) as {
      artifact: { path: string; sha256: string }
      provenance: { evidence: { path: string; type: string }[] }
    }
    const evidence = payload.provenance.evidence
    // macOS reports /var and /private/var for the same directory, so compare
    // resolved paths rather than the raw strings the child printed.
    const dataReal = realpathSync(data)
    expect(realpathSync(payload.artifact.path).startsWith(dataReal)).toBe(true)
    expect(payload.artifact.path).toContain("ENG-NATIVE-1")
    expect(evidence.length).toBeGreaterThan(0)
    for (const ref of evidence) {
      expect(realpathSync(ref.path).startsWith(dataReal)).toBe(true)
      expect(existsSync(ref.path)).toBe(true)
    }
    // The record the child wrote names the engagement it was invoked for.
    const recordPath = evidence.find((r) => r.path.endsWith(".json"))!.path
    const record = JSON.parse(readFileSync(recordPath, "utf-8")) as {
      engagement_id: string
      binary: { sha256: string }
    }
    expect(record.engagement_id).toBe("ENG-NATIVE-1")
    expect(record.binary.sha256).toBe(payload.artifact.sha256)
  })
})

describe("Zword disablement is a dependency state, not just an adapter switch", () => {
  test("a disabled Zword resolves to nothing whatever is installed", () => {
    const path = fakeZword()
    useScratchEnv({ ARGUS_ZWORD_BIN: path, ARGUS_ZWORD_DISABLED: "true" })

    expect(declaredDependencyDisabled("zword")).toBe(true)
    expect(resolveDeclaredDependency("zword")).toBeNull()
    expect(checkNativeAvailability(IMPORT_SPEC)).toContain("disabled by ARGUS_ZWORD_DISABLED")
  })

  test("an invocation is refused, and no child ever starts", async () => {
    const data = useScratchEnv({ ARGUS_ZWORD_BIN: fakeZword(), ARGUS_ZWORD_DISABLED: "yes" })
    const sample = stagedSample()

    const result = await runRegistryInvocationAsync(IMPORT_SPEC, { target: sample })

    expect(result.success).toBe(false)
    expect(result.error).toContain("disabled by ARGUS_ZWORD_DISABLED")
    // Nothing was imported and no evidence was written: the refusal happened
    // before any subprocess, not inside one.
    expect(existsSync(join(data, "zword", "imports"))).toBe(false)
  })

  test("falsy spellings do not disable the backend", () => {
    useScratchEnv({ ARGUS_ZWORD_BIN: fakeZword(), ARGUS_ZWORD_DISABLED: "0" })
    expect(declaredDependencyDisabled("zword")).toBe(false)
    expect(resolveDeclaredDependency("zword")).not.toBeNull()
  })
})

describe("explicit binary overrides resolve like the worker's", () => {
  test("a directory named by ARGUS_ZWORD_BIN is not an executable", () => {
    const path = fakeZword()
    const directory = join(path, "..")
    useScratchEnv({ ARGUS_ZWORD_BIN: directory, ARGUS_EXTRA_PATH: undefined })
    process.env["PATH"] = `${directory}${delimiter}/usr/bin${delimiter}/bin`

    expect(resolveDeclaredDependency("zword")).toBeNull()
    expect(checkNativeAvailability(IMPORT_SPEC)).toContain("executable file")
  })

  test("a non-executable regular file is not an executable", () => {
    const path = fakeZword()
    chmodSync(path, 0o644)
    useScratchEnv({ ARGUS_ZWORD_BIN: path })
    expect(resolveDeclaredDependency("zword")).toBeNull()
  })

  test("an override wins over a different binary on PATH", () => {
    const override = fakeZword()
    useScratchEnv({ ARGUS_ZWORD_BIN: override })
    process.env["PATH"] = `${join(scratchDir(), "bin")}${delimiter}/usr/bin${delimiter}/bin`
    expect(resolveDeclaredDependency("zword")).toBe(override)
  })
})

describe("a local artifact is authorized as a file, never as a hostname", () => {
  test("checkLocalPathInput accepts an existing regular file only", () => {
    const sample = stagedSample()
    expect(checkLocalPathInput(sample)).toEqual({ ok: true })
    expect(checkLocalPathInput("")).toMatchObject({ ok: false })
    expect(checkLocalPathInput(join(scratchDir(), "missing.bin"))).toMatchObject({ ok: false })
    expect(checkLocalPathInput(scratchDir())).toMatchObject({ ok: false })
    expect(checkLocalPathInput("https://example.com/x.bin")).toMatchObject({ ok: false })
    expect(checkLocalPathInput("/tmp/bad\u0000name")).toMatchObject({ ok: false })
  })

  test("a symlinked input is refused and the real file passes", () => {
    const sample = stagedSample()
    const link = join(scratchDir(), "link.bin")
    try {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      require("fs").symlinkSync(sample, link)
    } catch {
      return // platform without symlink support
    }
    expect(checkLocalPathInput(link)).toMatchObject({ ok: false })
    expect(checkLocalPathInput(sample)).toEqual({ ok: true })
  })

  test("a path tool is not scope-refused under an allowlist that omits it", () => {
    const sample = stagedSample()
    process.env["ARGUS_SCOPE_MODE"] = "enforce"
    process.env["ARGUS_ALLOWED_TARGETS"] = "allowed.example"
    try {
      resetTargetValidator()
      // The URL gate would refuse this path (it is not `allowed.example`), so an
      // unchanged runner refuses a legitimate engagement sample.
      expect(checkNativeScope(sample).ok).toBe(false)
      // ...and the tool's own path gate is what decides, and it accepts.
      expect(checkLocalPathInput(sample)).toEqual({ ok: true })
    } finally {
      delete process.env["ARGUS_SCOPE_MODE"]
      delete process.env["ARGUS_ALLOWED_TARGETS"]
      resetTargetValidator()
    }
  })
})

describe("declared risk and role enforcement agree", () => {
  function allowed(role: "recon" | "vuln-scan" | "attacker" | "verifier", id = "zword-import-artifact"): boolean {
    const entry = SECURITY_ROLES.find((r) => r.name === role)!
    return entry.permission[id] === "allow"
  }

  test("importing a local sample is medium risk, so recon cannot call it", () => {
    const spec = REGISTRY_TOOL_SPECS.find((s) => s.id === "zword-import-artifact")!
    expect(spec.risk).toBe("medium")
    expect(spec.targetKind).toBe("path")
    expect(allowed("recon")).toBe(false)
    expect(allowed("vuln-scan")).toBe(true)
    // The attacker is unrestricted, so even medium-risk analysis tools pass.
    expect(allowed("attacker")).toBe(true)
    // Importing is an `analyze`-phase step; the verifier runs recon/scan
    // phases only, so it re-verifies with the read-only tools instead.
    expect(allowed("verifier")).toBe(false)
  })

  test("a low-risk analysis tool is allowed to the scanner and refused to recon", () => {
    const inspect = REGISTRY_TOOL_SPECS.find((s) => s.id === "zword-inspect-artifact")!
    expect(inspect.risk).toBe("low")
    // Declared phases are what the roles read: this tool is an `analyze`-phase
    // tool, so the recon role (recon phase, low risk) does not receive it and
    // the scanner does. The declaration and the enforcement agree.
    expect(inspect.phases).toEqual(["analyze"])
    expect(allowed("recon", "zword-inspect-artifact")).toBe(false)
    expect(allowed("vuln-scan", "zword-inspect-artifact")).toBe(true)
  })
})

describe("generator contract", () => {
  test("only artifact tools declare targetKind, so repo scans keep their gate", () => {
    for (const spec of REGISTRY_TOOL_SPECS) {
      if (spec.targetKind !== "path") continue
      const target = spec.params.find((p) => p.name === "target")
      expect(["--artifact", "--artifact-b"], spec.toolName).toContain(target?.flag ?? "")
    }
    const bandit = REGISTRY_TOOL_SPECS.find((s) => s.id === "bandit")!
    expect(bandit.targetKind).toBeUndefined()
    expect(REGISTRY_TOOL_SPECS.filter((s) => s.targetKind === "path").length).toBe(9)
  })
})

test("the project root is where the shim lives", () => {
  const root = findProjectRoot()
  expect(root).not.toBeNull()
  expect(existsSync(join(root!, "argus-workers", "tools", "scripts", "zword_shim.py"))).toBe(true)
})

// A quick guard that the spec used above is the generated one, not a fiction.
test("the import spec matches the generated registry", () => {
  const generated = REGISTRY_TOOL_SPECS.find((s) => s.id === IMPORT_SPEC.id)!
  expect(generated.args).toEqual(IMPORT_SPEC.args)
  expect(generated.risk).toBe(IMPORT_SPEC.risk)
  expect(generated.dependencies).toEqual(IMPORT_SPEC.dependencies)
})

// runRegistryInvocation stays referenced so the sync path is type-checked too.
void runRegistryInvocation

describe("a relative path resolves inside the approved Zword roots, never the cwd", () => {
  test("a relative source name is accepted for an import", () => {
    useScratchEnv({ ARGUS_ZWORD_SOURCE_ROOTS: join(scratchDir(), "sources") })
    stagedSample()

    expect(checkZwordPathInput("import_artifact", "sample.bin").ok).toBe(true)
  })

  test("a relative analysis artifact resolves inside the import root", () => {
    const data = useScratchEnv()
    const imports = join(data, "zword", "imports")
    mkdirSync(imports, { recursive: true })
    writeFileSync(join(imports, "sample.bin"), "MZ\x01\x02fixture")

    expect(checkZwordPathInput("inspect_artifact", "sample.bin").ok).toBe(true)
  })

  test("an analysis artifact cannot name a file that is only in a source root", () => {
    useScratchEnv({ ARGUS_ZWORD_SOURCE_ROOTS: join(scratchDir(), "sources") })
    stagedSample()

    const verdict = checkZwordPathInput("inspect_artifact", "sample.bin")

    expect(verdict.ok).toBe(false)
    if (!verdict.ok) expect(verdict.reason).toContain("does not exist in any approved Zword directory")
  })

  test("the working directory is not an authorization", () => {
    useScratchEnv()
    const cwd = join(scratchDir(), "cwd")
    mkdirSync(cwd, { recursive: true })
    writeFileSync(join(cwd, "loose.bin"), "MZ\x01\x02fixture")
    const previous = process.cwd()
    process.chdir(cwd)
    try {
      const verdict = checkZwordPathInput("inspect_artifact", "loose.bin")
      expect(verdict.ok).toBe(false)
    } finally {
      process.chdir(previous)
    }
  })

  test("a traversal segment is refused", () => {
    useScratchEnv()
    const verdict = checkZwordPathInput("import_artifact", "../../etc/passwd")
    expect(verdict.ok).toBe(false)
    if (!verdict.ok) expect(verdict.reason).toContain("traversal")
  })

  test("a symlinked candidate inside a root is refused", () => {
    const data = useScratchEnv()
    const sources = join(scratchDir(), "sources")
    mkdirSync(sources, { recursive: true })
    process.env["ARGUS_ZWORD_SOURCE_ROOTS"] = sources
    const real = join(sources, "real.bin")
    writeFileSync(real, "MZ\x01\x02fixture")
    symlinkSync(real, join(sources, "link.bin"))

    const verdict = checkZwordPathInput("import_artifact", "link.bin")

    expect(verdict.ok).toBe(false)
    if (!verdict.ok) expect(verdict.reason).toContain("symlink")
    expect(data).toBeTruthy()
  })

  test("the native execution path imports a relative source", async () => {
    const data = useScratchEnv({
      ARGUS_ZWORD_BIN: fakeZword(),
      ARGUS_EXTRA_PATH: python3Dir(),
      ARGUS_ZWORD_SOURCE_ROOTS: join(scratchDir(), "sources"),
    })
    stagedSample()

    const result = await runRegistryInvocationAsync(
      IMPORT_SPEC,
      {
        target: "sample.bin",
        engagement_id: "ENG-RELATIVE-1",
      },
      { engagementId: "ENG-RELATIVE-1", target: "" },
    )

    expect(result.error ?? "").toBe("")
    expect(result.success).toBe(true)
    const payload = JSON.parse(result.data) as { artifact: { path: string } }
    expect(realpathSync(payload.artifact.path).startsWith(realpathSync(data))).toBe(true)
  })

  test("the native execution path refuses a cwd-only relative sample", async () => {
    const data = useScratchEnv({
      ARGUS_ZWORD_BIN: fakeZword(),
      ARGUS_EXTRA_PATH: python3Dir(),
      ARGUS_ZWORD_SOURCE_ROOTS: join(scratchDir(), "sources"),
    })
    const cwd = join(scratchDir(), "cwd")
    mkdirSync(cwd, { recursive: true })
    writeFileSync(join(cwd, "loose.bin"), "MZ\x01\x02fixture")
    const previous = process.cwd()
    process.chdir(cwd)
    try {
      const result = await runRegistryInvocationAsync(
        IMPORT_SPEC,
        {
          target: "loose.bin",
          engagement_id: "ENG-RELATIVE-1",
        },
        { engagementId: "ENG-RELATIVE-1", target: "" },
      )
      expect(result.success).toBe(false)
      expect(result.error).toContain("does not exist in any approved Zword directory")
    } finally {
      process.chdir(previous)
    }
    expect(existsSync(join(data, "zword", "imports"))).toBe(false)
  })
})

describe("a PATH candidate must be a regular executable file", () => {
  test("a directory named zword inside ARGUS_EXTRA_PATH is not a binary", () => {
    const decoy = join(scratchDir(), "decoy")
    mkdirSync(join(decoy, "zword"), { recursive: true })
    chmodSync(join(decoy, "zword"), 0o755)
    useScratchEnv({ ARGUS_ZWORD_BIN: undefined, ARGUS_EXTRA_PATH: decoy })
    process.env["PATH"] = "/usr/bin:/bin"

    expect(resolveDeclaredDependency("zword")).toBeNull()
    expect(checkNativeAvailability(IMPORT_SPEC)).toContain("not installed")
  })

  test("a regular executable in ARGUS_EXTRA_PATH still resolves", () => {
    const path = fakeZword()
    useScratchEnv({ ARGUS_ZWORD_BIN: undefined, ARGUS_EXTRA_PATH: join(path, "..") })
    process.env["PATH"] = "/usr/bin:/bin"

    expect(resolveDeclaredDependency("zword")).toBe(path)
  })
})

describe("the PATH builder uses the supplied environment, not process.env", () => {
  test("a parentEnv ARGUS_EXTRA_PATH that differs from process.env wins", () => {
    useScratchEnv({ ARGUS_EXTRA_PATH: "/from/global/process/env" })

    const env = buildNativeToolEnv(
      { ...IMPORT_SPEC, command: "python3" },
      { PATH: "/usr/bin", ARGUS_EXTRA_PATH: "/from/supplied/parent" },
    )

    const dirs = env["PATH"]!.split(delimiter)
    expect(dirs).toContain("/from/supplied/parent")
    expect(dirs).not.toContain("/from/global/process/env")
    // The parent environment object itself is never mutated.
    expect(process.env["PATH"]).not.toBe(env["PATH"])
  })
})
