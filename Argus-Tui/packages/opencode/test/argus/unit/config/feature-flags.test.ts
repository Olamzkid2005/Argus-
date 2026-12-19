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
    expect(flags.isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(true)
    expect(flags.isEnabled(Feature.ENGAGEMENT_STORE)).toBe(true)
    expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
    expect(flags.isEnabled(Feature.LLM_FINDING_ANALYSIS)).toBe(true)
    expect(flags.isEnabled(Feature.ENCRYPTION_AT_REST)).toBe(false)
    expect(flags.isEnabled(Feature.SPEC_SELF_LEARNING)).toBe(true)
    expect(flags.isEnabled(Feature.INCREMENTAL_INTELLIGENCE)).toBe(true)
  })

  test("DETERMINISTIC_FALLBACK defaults to true (auto-fallback)", () => {
    expect(flags.isEnabled(Feature.DETERMINISTIC_FALLBACK)).toBe(true)
  })

  test("constructor overrides enable features", () => {
    const f = new FeatureFlags({ [Feature.WORKFLOW_REGISTRY]: false })
    expect(f.isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(false)
    expect(f.isEnabled(Feature.ENGAGEMENT_STORE)).toBe(true)
  })

  test("applyOverrides updates features and records source", () => {
    flags.applyOverrides({ [Feature.WORKFLOW_REGISTRY]: true }, "config")
    expect(flags.isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(true)
    const dump = flags.dump()
    expect(dump["workflow_registry"].source).toBe("config")
  })

  test("allEnabled returns true only when all features are enabled", () => {
    const f = new FeatureFlags({
      [Feature.WORKFLOW_REGISTRY]: true,
      [Feature.ENGAGEMENT_STORE]: true,
      [Feature.APPROVAL_GATES]: true,
    })
    expect(f.allEnabled(Feature.WORKFLOW_REGISTRY, Feature.ENGAGEMENT_STORE)).toBe(true)
    expect(f.allEnabled(Feature.WORKFLOW_REGISTRY, Feature.ENCRYPTION_AT_REST)).toBe(false)
  })

  test("anyEnabled returns true when any feature is enabled", () => {
    const f = new FeatureFlags({ [Feature.WORKFLOW_REGISTRY]: false, [Feature.ENGAGEMENT_STORE]: false })
    expect(f.anyEnabled(Feature.WORKFLOW_REGISTRY, Feature.ENGAGEMENT_STORE)).toBe(false)
    expect(f.anyEnabled(Feature.ENGAGEMENT_STORE, Feature.APPROVAL_GATES)).toBe(true)
  })

  test("loadFromEnv reads ARGUS_FEATURE_* environment variables", () => {
    process.env["ARGUS_FEATURE_ENCRYPTION_AT_REST"] = "1"
    flags.loadFromEnv()
    expect(flags.isEnabled(Feature.ENCRYPTION_AT_REST)).toBe(true)
    expect(flags.isEnabled(Feature.ENGAGEMENT_STORE)).toBe(true)
    delete process.env["ARGUS_FEATURE_ENCRYPTION_AT_REST"]
  })

  test("loadFromEnv parses the same boolean spellings as the Python worker", () => {
    process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"] = "enabled"
    process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "0.0"
    process.env["ARGUS_FEATURE_ENCRYPTION_AT_REST"] = "ture"
    process.env["ARGUS_FEATURE_APPROVAL_GATES"] = "2"
    try {
      flags.loadFromEnv()
      expect(flags.isEnabled(Feature.SPEC_SELF_LEARNING)).toBe(true)
      expect(flags.isEnabled(Feature.INCREMENTAL_INTELLIGENCE)).toBe(false)
      // Unknown value leaves the built-in default (false) in place.
      expect(flags.isEnabled(Feature.ENCRYPTION_AT_REST)).toBe(false)
      expect(flags.dump()["encryption_at_rest"].source).toBe("default")
      expect(flags.isEnabled(Feature.APPROVAL_GATES)).toBe(true)
    } finally {
      delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
      delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
      delete process.env["ARGUS_FEATURE_ENCRYPTION_AT_REST"]
      delete process.env["ARGUS_FEATURE_APPROVAL_GATES"]
    }
  })

  test("loadFromConfig reads feature config object", () => {
    flags.loadFromConfig({ "workflow_registry": true })
    expect(flags.isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(true)
  })

  test("precedence: CLI overrides env overrides config over defaults", () => {
    // config sets it false
    flags.loadFromConfig({ "workflow_registry": false })
    // env overrides to true
    process.env["ARGUS_FEATURE_WORKFLOW_REGISTRY"] = "true"
    flags.loadFromEnv()
    // CLI overrides back to false
    flags.applyOverrides({ [Feature.DETERMINISTIC_FALLBACK]: true }, "cli")

    expect(flags.isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(true)
    expect(flags.dump()["workflow_registry"].source).toBe("env")

    delete process.env["ARGUS_FEATURE_WORKFLOW_REGISTRY"]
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
      writeFileSync(join(dir, "argus.config.yaml"), "features:\n  workflow_registry: true\n")
      writeFileSync(join(dir, "user.yaml"), "features:\n  workflow_registry: false\n")
      resetFeatureFlags()
    })

    afterEach(() => {
      resetFeatureFlags()
      delete process.env["ARGUS_FEATURE_WORKFLOW_REGISTRY"]
      rmSync(dir, { recursive: true, force: true })
    })

    function load() {
      const paths = { project: join(dir, "argus.config.yaml"), user: join(dir, "user.yaml") }
      return getFeatureFlags(paths)
    }

    test("project config overrides user config", () => {
      expect(load().isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(true)
      expect(load().dump()["workflow_registry"].source).toBe("project_config")
    })

    test("environment overrides both config files", () => {
      process.env["ARGUS_FEATURE_WORKFLOW_REGISTRY"] = "false"
      expect(load().isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(false)
      expect(load().dump()["workflow_registry"].source).toBe("env")
    })
  })

  describe("boolean env grammar parity with Python", () => {
    test("blank/unknown values keep the built-in default", () => {
      process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = ""
      process.env["ARGUS_FEATURE_ENCRYPTION_AT_REST"] = "   "
      process.env["ARGUS_FEATURE_WORKFLOW_REGISTRY"] = "unknown"
      try {
        flags.loadFromEnv()
        expect(flags.isEnabled(Feature.INCREMENTAL_INTELLIGENCE)).toBe(true)
        expect(flags.isEnabled(Feature.ENCRYPTION_AT_REST)).toBe(false)
        expect(flags.isEnabled(Feature.WORKFLOW_REGISTRY)).toBe(true)
        expect(flags.dump()["workflow_registry"].source).toBe("default")
      } finally {
        delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
        delete process.env["ARGUS_FEATURE_ENCRYPTION_AT_REST"]
        delete process.env["ARGUS_FEATURE_WORKFLOW_REGISTRY"]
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
