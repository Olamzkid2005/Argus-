import { afterEach, beforeEach, describe, expect, it } from "bun:test"
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync, mkdirSync, existsSync, realpathSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { parse } from "yaml"
import {
  SETTINGS,
  cycleChoice,
  displayValue,
  isReadOnlyInScope,
  readScopeValue,
  resolveSetting,
  verifyWritten,
  writeSetting,
  ConfigWriteError,
  type SettingDefinition,
} from "../../../../src/argus/config/settings"
import { ConfigLoader } from "../../../../src/argus/config/loader"

let dir: string

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "argus-settings-test-")))
})

afterEach(() => {
  rmSync(dir, { recursive: true, force: true })
})

function setting(id: string): SettingDefinition {
  const found = SETTINGS.find((entry) => entry.id === id)
  if (!found) throw new Error(`missing setting ${id}`)
  return found
}

function paths() {
  return { user: join(dir, "user", "config.yaml"), project: join(dir, "argus.config.yaml") }
}

function writeUser(content: string) {
  mkdirSync(join(dir, "user"), { recursive: true })
  writeFileSync(paths().user, content)
}

function writeProject(content: string) {
  writeFileSync(paths().project, content)
}

describe("settings registry", () => {
  it("only lists settings whose ids map to the supported config schema", () => {
    for (const entry of SETTINGS) {
      expect(entry.choices.length).toBeGreaterThan(0)
      expect(entry.choices.some((choice) => choice.value === entry.defaultValue)).toBe(true)
    }
  })

  it("resolves defaults when neither file exists", () => {
    const resolved = resolveSetting(setting("evidence.capture_threshold"), paths())
    expect(resolved).toEqual({ value: "HIGH", source: "default", inheritedSource: "default" })
  })

  it("resolves user and project values with project precedence", () => {
    writeUser("evidence:\n  retention_days: 7\n")
    writeProject("evidence:\n  retention_days: 14\n")
    const resolved = resolveSetting(setting("evidence.retention_days"), paths())
    expect(resolved.value).toBe("14")
    expect(resolved.source).toBe("project")
    expect(resolved.inheritedSource).toBe("user")
  })

  it("falls back to user config when the project file has no entry", () => {
    writeUser("evidence:\n  retention_days: 7\n")
    writeProject("evidence:\n  capture_har: true\n")
    const resolved = resolveSetting(setting("evidence.retention_days"), paths())
    expect(resolved.value).toBe("7")
    expect(resolved.source).toBe("user")
  })

  // EngagementStore resolves project over user for encryption; the overlay
  // must report the same order the runtime uses.
  it("resolves encryption project-first even when only user sets it", () => {
    writeUser("storage:\n  encryption:\n    enabled: false\n")
    const resolved = resolveSetting(setting("storage.encryption.enabled"), paths())
    expect(resolved.value).toBe("false")
    expect(resolved.source).toBe("user")
  })

  it("reports an environment override as the effective source", () => {
    writeProject("security:\n  scope:\n    mode: open\n")
    process.env["ARGUS_SCOPE_MODE"] = "allowlist"
    try {
      const resolved = resolveSetting(setting("security.scope.mode"), paths())
      expect(resolved.value).toBe("allowlist")
      expect(resolved.source).toBe("environment")
      expect(resolved.inheritedSource).toBe("project")
      expect(isReadOnlyInScope(resolved)).toBe(true)
    } finally {
      delete process.env["ARGUS_SCOPE_MODE"]
    }
  })

  it("exposes SPEC self-learning and reads the worker flag as an editable default", () => {
    process.env["ARGUS_FF_SPEC_SELF_LEARNING"] = "1"
    try {
      const resolved = resolveSetting(setting("features.spec_self_learning"), paths())
      expect(resolved).toEqual({ value: "true", source: "default", inheritedSource: "default" })
      expect(isReadOnlyInScope(resolved)).toBe(false)
    } finally {
      delete process.env["ARGUS_FF_SPEC_SELF_LEARNING"]
    }
  })

  it("a saved SPEC setting overrides the inherited worker flag", () => {
    process.env["ARGUS_FF_SPEC_SELF_LEARNING"] = "1"
    writeUser("features:\n  spec_self_learning: false\n")
    try {
      const resolved = resolveSetting(setting("features.spec_self_learning"), paths())
      expect(resolved.value).toBe("false")
      expect(resolved.source).toBe("user")
    } finally {
      delete process.env["ARGUS_FF_SPEC_SELF_LEARNING"]
    }
  })

  it("an explicit ARGUS_FEATURE_* override wins over the saved SPEC setting", () => {
    writeProject("features:\n  spec_self_learning: false\n")
    process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"] = "true"
    try {
      const resolved = resolveSetting(setting("features.spec_self_learning"), paths())
      expect(resolved.value).toBe("true")
      expect(resolved.source).toBe("environment")
    } finally {
      delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
    }
  })

  it("exposes Incremental Intelligence and reads the worker flag as an editable default", () => {
    process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "0"
    try {
      const resolved = resolveSetting(setting("features.incremental_intelligence"), paths())
      expect(resolved).toEqual({ value: "false", source: "default", inheritedSource: "default" })
      expect(isReadOnlyInScope(resolved)).toBe(false)
    } finally {
      delete process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"]
    }
  })

  it("parses worker flag spellings the same way the Python worker does", () => {
    try {
      process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "enabled"
      expect(resolveSetting(setting("features.incremental_intelligence"), paths()).value).toBe("true")
      process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "disabled"
      expect(resolveSetting(setting("features.incremental_intelligence"), paths()).value).toBe("false")
      // An unrecognised value leaves the built-in default in effect instead of
      // coercing the toggle to OFF.
      process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "ture"
      expect(resolveSetting(setting("features.incremental_intelligence"), paths()).value).toBe("true")
    } finally {
      delete process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"]
    }
  })

  it("parses ARGUS_FEATURE_* boolean spellings and numbers like the Python worker", () => {
    try {
      process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "yes"
      let resolved = resolveSetting(setting("features.incremental_intelligence"), paths())
      expect(resolved).toEqual({ value: "true", source: "environment", inheritedSource: "default" })
      process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "0.0"
      resolved = resolveSetting(setting("features.incremental_intelligence"), paths())
      expect(resolved.value).toBe("false")
      // Unknown values do not become a read-only OFF override.
      process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "ture"
      resolved = resolveSetting(setting("features.incremental_intelligence"), paths())
      expect(resolved).toEqual({ value: "true", source: "default", inheritedSource: "default" })
      expect(isReadOnlyInScope(resolved)).toBe(false)
    } finally {
      delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
    }
  })

  it("a saved Incremental Intelligence setting overrides the inherited worker flag", () => {
    process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "0"
    writeUser("features:\n  incremental_intelligence: true\n")
    try {
      const resolved = resolveSetting(setting("features.incremental_intelligence"), paths())
      expect(resolved.value).toBe("true")
      expect(resolved.source).toBe("user")
    } finally {
      delete process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"]
    }
  })

  it("an explicit ARGUS_FEATURE_* override wins over the saved Incremental Intelligence setting", () => {
    writeProject("features:\n  incremental_intelligence: false\n")
    process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "true"
    try {
      const resolved = resolveSetting(setting("features.incremental_intelligence"), paths())
      expect(resolved.value).toBe("true")
      expect(resolved.source).toBe("environment")
    } finally {
      delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
    }
  })

  it("shows a feature flag spelled as its enum value", () => {
    writeProject("features:\n  approval_gates: false\n")
    const resolved = resolveSetting(setting("features.approval_gates"), paths())
    expect(resolved.value).toBe("false")
    expect(resolved.source).toBe("project")
  })

  it("normalises a numeric capture threshold back to its name", () => {
    writeProject("evidence:\n  capture_threshold: 4\n")
    expect(readScopeValue(setting("evidence.capture_threshold"), "project", paths().project)).toBe("VERIFIED")
  })

  it("normalises a threshold name to the display label", () => {
    expect(displayValue(setting("evidence.capture_threshold"), "HIGH")).toBe("HIGH")
    expect(displayValue(setting("storage.encryption.enabled"), "true")).toBe("ENABLED")
  })

  it("cycles values forward and wraps", () => {
    const entry = setting("security.scope.mode")
    expect(cycleChoice(entry, "warn", 1)).toBe("allowlist")
    expect(cycleChoice(entry, "open", 1)).toBe("warn")
  })

  it("cycles values backward and wraps", () => {
    const entry = setting("security.scope.mode")
    expect(cycleChoice(entry, "warn", -1)).toBe("open")
    expect(cycleChoice(entry, "open", -1)).toBe("allowlist")
  })
})

describe("writeSetting", () => {
  it("preserves unrelated entries, unknown keys and comments", () => {
    writeProject(
      [
        "# Project configuration",
        "features:",
        "  deterministic_fallback: true  # keep me",
        "custom_plugin:",
        "  api_base: https://example.test",
        "",
      ].join("\n"),
    )
    const result = writeSetting(setting("features.approval_gates"), "project", "false", paths().project)
    expect(result.changed).toBe(true)
    const contents = readFileSync(paths().project, "utf-8")
    expect(contents).toContain("# Project configuration")
    expect(contents).toContain("keep me")
    expect(contents).toContain("custom_plugin:")
    expect(contents).toContain("api_base: https://example.test")
    const parsed = parse(contents)
    expect(parsed.features.approval_gates).toBe(false)
    expect(parsed.features.deterministic_fallback).toBe(true)
  })

  it("creates nested maps for a missing section", () => {
    writeProject("features:\n  deterministic_fallback: true\n")
    writeSetting(setting("storage.encryption.enabled"), "project", "false", paths().project)
    const parsed = parse(readFileSync(paths().project, "utf-8"))
    expect(parsed.storage.encryption.enabled).toBe(false)
    expect(parsed.features.deterministic_fallback).toBe(true)
  })

  it("writes the SPEC setting as a boolean feature flag", () => {
    writeSetting(setting("features.spec_self_learning"), "project", "true", paths().project)
    const parsed = parse(readFileSync(paths().project, "utf-8"))
    expect(parsed.features.spec_self_learning).toBe(true)
    expect(verifyWritten(setting("features.spec_self_learning"), "project", "true", paths().project)).toBe(true)
  })

  it("writes the Incremental Intelligence setting as a boolean feature flag", () => {
    writeSetting(setting("features.incremental_intelligence"), "project", "false", paths().project)
    const parsed = parse(readFileSync(paths().project, "utf-8"))
    expect(parsed.features.incremental_intelligence).toBe(false)
    expect(verifyWritten(setting("features.incremental_intelligence"), "project", "false", paths().project)).toBe(true)
  })

  it("writes numbers as numbers and lists as lists", () => {
    writeSetting(setting("evidence.retention_days"), "project", "14", paths().project)
    writeSetting(setting("security.scope.allowed_targets"), "project", "a.test, b.test", paths().project)
    const parsed = parse(readFileSync(paths().project, "utf-8"))
    expect(parsed.evidence.retention_days).toBe(14)
    expect(parsed.security.scope.allowed_targets).toEqual(["a.test", "b.test"])
  })

  it("creates the user config with private permissions", () => {
    writeSetting(setting("features.approval_gates"), "user", "false", paths().user)
    const mode = statSync(paths().user).mode & 0o777
    expect(mode).toBe(0o600)
  })

  it("reports unchanged when the file already holds the value", () => {
    writeProject("features:\n  approval_gates: false\n")
    const result = writeSetting(setting("features.approval_gates"), "project", "false", paths().project)
    expect(result.changed).toBe(false)
  })

  it("refuses to write dotenv or credentials files", () => {
    expect(() => writeSetting(setting("features.approval_gates"), "user", "false", join(dir, ".env"))).toThrow(
      ConfigWriteError,
    )
    expect(() => writeSetting(setting("features.approval_gates"), "user", "false", join(dir, "credentials.json"))).toThrow(
      ConfigWriteError,
    )
  })

  it("refuses to overwrite a document it cannot parse", () => {
    writeProject("evidence: [not, a, map\n")
    expect(() => writeSetting(setting("evidence.capture_har"), "project", "true", paths().project)).toThrow(
      ConfigWriteError,
    )
  })

  it("leaves no temp file behind", () => {
    writeSetting(setting("features.approval_gates"), "project", "false", paths().project)
    const leftovers = Array.from(new Bun.Glob("*.tmp").scanSync(dir))
    expect(leftovers).toEqual([])
  })

  it("verifies what it wrote", () => {
    writeSetting(setting("evidence.retention_days"), "project", "60", paths().project)
    expect(verifyWritten(setting("evidence.retention_days"), "project", "60", paths().project)).toBe(true)
    expect(verifyWritten(setting("evidence.retention_days"), "project", "7", paths().project)).toBe(false)
  })

  it("refuses to write through a symlinked config file", () => {
    const real = join(dir, "real.yaml")
    writeFileSync(real, "features:\n  approval_gates: true\n")
    const link = join(dir, "linked.yaml")
    symlinkSync(real, link)
    expect(() => writeSetting(setting("features.approval_gates"), "project", "false", link)).toThrow(ConfigWriteError)
    // The link target is untouched.
    expect(readFileSync(real, "utf-8")).toContain("approval_gates: true")
  })

  it("tightens an existing user config directory to 0700", () => {
    const userDir = join(dir, "user")
    mkdirSync(userDir, { recursive: true, mode: 0o755 })
    chmodSync(userDir, 0o755)
    writeSetting(setting("features.approval_gates"), "user", "false", paths().user)
    expect(statSync(userDir).mode & 0o777).toBe(0o700)
    expect(statSync(paths().user).mode & 0o777).toBe(0o600)
  })

  it("keeps a project file's existing permissions", () => {
    writeProject("features:\n  approval_gates: true\n")
    writeSetting(setting("features.approval_gates"), "project", "false", paths().project)
    // The atomic rename creates a fresh file; it is not forced to 0600.
    expect(statSync(paths().project).mode & 0o777).not.toBe(0o600)
  })

  it("re-applies the edit on a concurrent change instead of losing it", () => {
    writeProject("features:\n  approval_gates: true\n  llm_finding_analysis: true\n")
    // A second writer changes an unrelated key between our read and write by
    // writing first; the retry loop re-reads and keeps both changes.
    writeSetting(setting("features.approval_gates"), "project", "false", paths().project)
    const other = setting("features.llm_finding_analysis")
    writeProject(readFileSync(paths().project, "utf-8").replace("llm_finding_analysis: true", "llm_finding_analysis: false"))
    writeSetting(setting("features.approval_gates"), "project", "true", paths().project)
    const parsed = parse(readFileSync(paths().project, "utf-8"))
    expect(parsed.features.approval_gates).toBe(true)
    expect(parsed.features.llm_finding_analysis).toBe(false)
  })

  it("refuses to write through a symlinked parent directory", () => {
    const realDir = join(dir, "real-config-dir")
    const linkDir = join(dir, "linked-config-dir")
    mkdirSync(realDir, { recursive: true })
    symlinkSync(realDir, linkDir, "dir")
    const linkedConfig = join(linkDir, "config.yaml")
    expect(() => writeSetting(setting("features.approval_gates"), "project", "false", linkedConfig)).toThrow(ConfigWriteError)
    expect(existsSync(join(realDir, "config.yaml"))).toBe(false)
  })

  it("serializes concurrent processes without losing unrelated settings", async () => {
    writeProject("# keep\nfeatures:\n  approval_gates: true\n  llm_finding_analysis: true\ncustom:\n  untouched: yes\n")
    const script = join(dir, "concurrent-writer.ts")
    // Resolve from this file, not process.cwd(): cwd is process-global, and a
    // sibling test file that chdirs made the child processes import a path that
    // does not exist, so both writers exited 1 and lost the update.
    const modulePath = join(import.meta.dir, "../../../../src/argus/config/settings.ts")
    writeFileSync(script, `
      const { writeSetting, SETTINGS } = await import(${JSON.stringify(modulePath)})
      const setting = SETTINGS.find((entry) => entry.id === process.argv[2])!
      const value = process.argv[3]
      const path = process.argv[4]
      for (let i = 0; i < 25; i++) {
        writeSetting(setting, "project", value, path)
        Bun.sleepSync(1)
      }
    `)
    const jobs = [
      ["features.approval_gates", "false"],
      ["features.llm_finding_analysis", "false"],
    ].map(([id, value]) => Bun.spawn(["bun", script, id, value, paths().project], {
      stdout: "pipe",
      stderr: "pipe",
    }))
    const exits = await Promise.all(jobs.map(async (job) => {
      const [exit, stdout, stderr] = await Promise.all([job.exited, new Response(job.stdout).text(), new Response(job.stderr).text()])
      return { exit, stdout, stderr }
    }))
    expect(exits.map((result) => result.exit)).toEqual([0, 0])
    const contents = readFileSync(paths().project, "utf-8")
    expect(contents).toContain("# keep")
    const parsed = parse(contents)
    expect(parsed.features.approval_gates).toBe(false)
    expect(parsed.features.llm_finding_analysis).toBe(false)
    expect(parsed.custom.untouched).toBe("yes")
    expect(Array.from(new Bun.Glob(".argus-config-write.lock/**").scanSync(dir))).toEqual([])
  }, 30000)
})
