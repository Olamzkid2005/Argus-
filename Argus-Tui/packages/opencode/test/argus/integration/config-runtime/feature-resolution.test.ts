/**
 * Feature-flag resolution used by the assessment runner.
 *
 * The runner used to build its own FeatureFlags and load only the project file,
 * which ignored user config and let project/env values overwrite CLI flags.
 * These tests pin the single resolution: CLI > env > project > user > defaults.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { setConfigPaths } from "../../../../src/argus/config/paths"
import {
  Feature,
  getFeatureFlags,
  resetFeatureFlags,
  resolveFeatureFlags,
} from "../../../../src/argus/config/feature-flags"

let dir: string
let savedEnv: string | undefined

const userConfig = () => join(dir, "user", "config.yaml")
const projectConfig = () => join(dir, "project", "argus.config.yaml")

function write(path: string, contents: string) {
  mkdirSync(join(path, ".."), { recursive: true })
  writeFileSync(path, contents)
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "feature-resolution-"))
  savedEnv = process.env["ARGUS_FEATURE_LLM_FINDING_ANALYSIS"]
  delete process.env["ARGUS_FEATURE_LLM_FINDING_ANALYSIS"]
  setConfigPaths({ user: userConfig(), project: projectConfig() })
  resetFeatureFlags()
})

afterEach(() => {
  setConfigPaths({})
  if (savedEnv === undefined) delete process.env["ARGUS_FEATURE_LLM_FINDING_ANALYSIS"]
  else process.env["ARGUS_FEATURE_LLM_FINDING_ANALYSIS"] = savedEnv
  resetFeatureFlags()
  rmSync(dir, { recursive: true, force: true })
})

describe("resolveFeatureFlags (assessment runner path)", () => {
  const feature = Feature.LLM_FINDING_ANALYSIS

  test("user feature flags are honoured", () => {
    write(userConfig(), "features:\n  llm_finding_analysis: false\n")
    expect(resolveFeatureFlags().isEnabled(feature)).toBe(false)
  })

  test("project overrides user", () => {
    write(userConfig(), "features:\n  llm_finding_analysis: false\n")
    write(projectConfig(), "features:\n  llm_finding_analysis: true\n")
    const flags = resolveFeatureFlags()
    expect(flags.isEnabled(feature)).toBe(true)
    expect(flags.dump()["llm_finding_analysis"].source).toBe("project_config")
  })

  test("environment overrides project and user", () => {
    write(userConfig(), "features:\n  llm_finding_analysis: true\n")
    write(projectConfig(), "features:\n  llm_finding_analysis: true\n")
    process.env["ARGUS_FEATURE_LLM_FINDING_ANALYSIS"] = "false"
    expect(resolveFeatureFlags().isEnabled(feature)).toBe(false)
  })

  test("CLI overrides remain highest priority", () => {
    write(userConfig(), "features:\n  llm_finding_analysis: true\n")
    write(projectConfig(), "features:\n  llm_finding_analysis: true\n")
    process.env["ARGUS_FEATURE_LLM_FINDING_ANALYSIS"] = "true"
    const flags = resolveFeatureFlags({ cli: { [feature]: false } })
    expect(flags.isEnabled(feature)).toBe(false)
    expect(flags.dump()["llm_finding_analysis"].source).toBe("cli")
  })

  test("a CLI override also wins over a disabled project value", () => {
    write(projectConfig(), "features:\n  llm_finding_analysis: false\n")
    expect(resolveFeatureFlags({ cli: { [feature]: true } }).isEnabled(feature)).toBe(true)
  })

  test("the singleton uses the same resolution as the runner", () => {
    write(userConfig(), "features:\n  llm_finding_analysis: false\n")
    expect(getFeatureFlags().isEnabled(feature)).toBe(false)
    expect(getFeatureFlags().dump()["llm_finding_analysis"].source).toBe("user_config")
  })
})
