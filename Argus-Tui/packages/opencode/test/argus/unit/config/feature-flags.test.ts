import { describe, expect, test, beforeEach, afterEach } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { FeatureFlags, Feature, getFeatureFlags, isAutonomousMode, parseEnvBoolean, resetFeatureFlags } from "../../../../src/argus/config/feature-flags"

describe("FeatureFlags", () => {
  let flags: FeatureFlags

  beforeEach(() => {
    resetFeatureFlags()
    flags = new FeatureFlags()
  })

  test("autonomy features default to true", () => {
    expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
    expect(flags.isEnabled(Feature.LLM_FINDING_ANALYSIS)).toBe(true)
    expect(flags.isEnabled(Feature.SPEC_SELF_LEARNING)).toBe(true)
    expect(flags.isEnabled(Feature.INCREMENTAL_INTELLIGENCE)).toBe(true)
  })

  test("DETERMINISTIC_FALLBACK defaults to true (auto-fallback)", () => {
    expect(flags.isEnabled(Feature.DETERMINISTIC_FALLBACK)).toBe(true)
  })

  test("constructor overrides enable features", () => {
    const f = new FeatureFlags({ [Feature.APPROVAL_GATES]: false })
    expect(f.isEnabled(Feature.APPROVAL_GATES)).toBe(false)
    expect(f.isEnabled(Feature.LLM_FINDING_ANALYSIS)).toBe(true)
  })

  test("applyOverrides updates features and records source", () => {
    flags.applyOverrides({ [Feature.APPROVAL_GATES]: true }, "config")
    expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
    const dump = flags.dump()
    expect(dump["approval_gates"].source).toBe("config")
  })

  test("allEnabled returns true only when all features are enabled", () => {
    const f = new FeatureFlags({
      [Feature.APPROVAL_GATES]: true,
      [Feature.LLM_FINDING_ANALYSIS]: true,
      [Feature.DETERMINISTIC_FALLBACK]: false,
    })
    expect(f.allEnabled(Feature.APPROVAL_GATES, Feature.LLM_FINDING_ANALYSIS)).toBe(true)
    expect(f.allEnabled(Feature.APPROVAL_GATES, Feature.DETERMINISTIC_FALLBACK)).toBe(false)
  })

  test("anyEnabled returns true when any feature is enabled", () => {
    const f = new FeatureFlags({ [Feature.APPROVAL_GATES]: false, [Feature.LLM_FINDING_ANALYSIS]: false })
    expect(f.anyEnabled(Feature.APPROVAL_GATES, Feature.LLM_FINDING_ANALYSIS)).toBe(false)
    expect(f.anyEnabled(Feature.LLM_FINDING_ANALYSIS, Feature.SPEC_SELF_LEARNING)).toBe(true)
  })

  test("loadFromEnv reads ARGUS_FEATURE_* environment variables", () => {
    process.env["ARGUS_FEATURE_APPROVAL_GATES"] = "0"
    flags.loadFromEnv()
    expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(false)
    expect(flags.isEnabled(Feature.LLM_FINDING_ANALYSIS)).toBe(true)
    delete process.env["ARGUS_FEATURE_APPROVAL_GATES"]
  })

  test("loadFromEnv parses the same boolean spellings as the Python worker", () => {
    process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"] = "enabled"
    process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "0.0"
    process.env["ARGUS_FEATURE_DETERMINISTIC_FALLBACK"] = "ture"
    process.env["ARGUS_FEATURE_APPROVAL_GATES"] = "2"
    try {
      flags.loadFromEnv()
      expect(flags.isEnabled(Feature.SPEC_SELF_LEARNING)).toBe(true)
      expect(flags.isEnabled(Feature.INCREMENTAL_INTELLIGENCE)).toBe(false)
      // Unknown value leaves the built-in default (true) in place.
      expect(flags.isEnabled(Feature.DETERMINISTIC_FALLBACK)).toBe(true)
      expect(flags.dump()["deterministic_fallback"].source).toBe("default")
      expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
    } finally {
      delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
      delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
      delete process.env["ARGUS_FEATURE_DETERMINISTIC_FALLBACK"]
      delete process.env["ARGUS_FEATURE_APPROVAL_GATES"]
    }
  })

  test("loadFromConfig reads feature config object", () => {
    flags.loadFromConfig({ "approval_gates": true })
    expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
  })

  test("precedence: CLI overrides env overrides config over defaults", () => {
    // config sets it false
    flags.loadFromConfig({ "approval_gates": false })
    // env overrides to true
    process.env["ARGUS_FEATURE_APPROVAL_GATES"] = "true"
    flags.loadFromEnv()
    // CLI overrides back to true
    flags.applyOverrides({ [Feature.DETERMINISTIC_FALLBACK]: true }, "cli")

    expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
    expect(flags.dump()["approval_gates"].source).toBe("env")

    delete process.env["ARGUS_FEATURE_APPROVAL_GATES"]
  })

  test("dump returns all features with current state", () => {
    const dump = flags.dump()
    expect(Object.keys(dump).length).toBe(Object.values(Feature).length)
    for (const [key, val] of Object.entries(dump)) {
      expect(val).toHaveProperty("enabled")
      expect(val).toHaveProperty("source")
    }
  })

  // getFeatureFlags() used to apply the user config after the project config,
  // so a user-wide file beat the project file. The documented order is
  // CLI > env > project > user > defaults.
  describe("getFeatureFlags() precedence", () => {
    let dir: string

    beforeEach(() => {
      dir = mkdtempSync(join(tmpdir(), "feature-flags-precedence-"))
      writeFileSync(join(dir, "argus.config.yaml"), "features:\n  approval_gates: true\n")
      writeFileSync(join(dir, "user.yaml"), "features:\n  approval_gates: false\n")
      resetFeatureFlags()
    })

    afterEach(() => {
      resetFeatureFlags()
      delete process.env["ARGUS_FEATURE_APPROVAL_GATES"]
      rmSync(dir, { recursive: true, force: true })
    })

    function load() {
      const paths = { project: join(dir, "argus.config.yaml"), user: join(dir, "user.yaml") }
      return getFeatureFlags(paths)
    }

    test("project config overrides user config", () => {
      expect(load().isEnabled(Feature.APPROVAL_GATES)).toBe(true)
      expect(load().dump()["approval_gates"].source).toBe("project_config")
    })

    test("environment overrides both config files", () => {
      process.env["ARGUS_FEATURE_APPROVAL_GATES"] = "false"
      expect(load().isEnabled(Feature.APPROVAL_GATES)).toBe(false)
      expect(load().dump()["approval_gates"].source).toBe("env")
    })
  })

  describe("boolean env grammar parity with Python", () => {
    test("blank/unknown values keep the built-in default", () => {
      process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = ""
      process.env["ARGUS_FEATURE_APPROVAL_GATES"] = "   "
      process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"] = "unknown"
      try {
        flags.loadFromEnv()
        expect(flags.isEnabled(Feature.INCREMENTAL_INTELLIGENCE)).toBe(true)
        expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
        expect(flags.isEnabled(Feature.SPEC_SELF_LEARNING)).toBe(true)
        expect(flags.dump()["spec_self_learning"].source).toBe("default")
      } finally {
        delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
        delete process.env["ARGUS_FEATURE_APPROVAL_GATES"]
        delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
      }
    })

    test("numeric grammar rejects underscores, inf and nan", () => {
      expect(parseEnvBoolean("1_000")).toBeUndefined()
      expect(parseEnvBoolean("inf")).toBeUndefined()
      expect(parseEnvBoolean("nan")).toBeUndefined()
      expect(parseEnvBoolean("0")).toBe(false)
      expect(parseEnvBoolean("-2.5e1")).toBe(true)
    })

    test("ARGUS_AUTONOMOUS accepts the shared spellings", () => {
      for (const value of ["1", "on", "YES", "2"]) {
        process.env["ARGUS_AUTONOMOUS"] = value
        expect(isAutonomousMode()).toBe(true)
      }
      for (const value of ["0", "off", "", "nope"]) {
        process.env["ARGUS_AUTONOMOUS"] = value
        expect(isAutonomousMode()).toBe(false)
      }
      delete process.env["ARGUS_AUTONOMOUS"]
    })
  })
})
