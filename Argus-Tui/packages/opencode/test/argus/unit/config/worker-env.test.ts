import { afterEach, beforeEach, describe, expect, it } from "bun:test"
import { mkdtempSync, mkdirSync, realpathSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { setConfigPaths } from "../../../../src/argus/config/paths"
import { workerFeatureEnvironment } from "../../../../src/argus/config/worker-env"

let dir: string

const paths = () => ({
  user: join(dir, "user", "config.yaml"),
  project: join(dir, "argus.config.yaml"),
})

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "argus-worker-env-")))
  setConfigPaths(paths())
  delete process.env["ARGUS_FF_SPEC_SELF_LEARNING"]
  delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
})

afterEach(() => {
  setConfigPaths({})
  delete process.env["ARGUS_FF_SPEC_SELF_LEARNING"]
  delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
  rmSync(dir, { recursive: true, force: true })
})

describe("workerFeatureEnvironment", () => {
  it("turns SPEC off by default", () => {
    expect(workerFeatureEnvironment()).toEqual({ ARGUS_FF_SPEC_SELF_LEARNING: "0" })
  })

  it("forwards a saved user config value to the worker", () => {
    mkdirSync(join(dir, "user"), { recursive: true })
    writeFileSync(paths().user, "features:\n  spec_self_learning: true\n")
    expect(workerFeatureEnvironment()).toEqual({ ARGUS_FF_SPEC_SELF_LEARNING: "1" })
  })

  it("lets project config override user config", () => {
    mkdirSync(join(dir, "user"), { recursive: true })
    writeFileSync(paths().user, "features:\n  spec_self_learning: true\n")
    writeFileSync(paths().project, "features:\n  spec_self_learning: false\n")
    expect(workerFeatureEnvironment()).toEqual({ ARGUS_FF_SPEC_SELF_LEARNING: "0" })
  })

  it("lets ARGUS_FEATURE_* override the config file", () => {
    writeFileSync(paths().project, "features:\n  spec_self_learning: false\n")
    process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"] = "1"
    expect(workerFeatureEnvironment()).toEqual({ ARGUS_FF_SPEC_SELF_LEARNING: "1" })
  })

  it("ignores a malformed config file instead of blocking the worker spawn", () => {
    writeFileSync(paths().project, "features: [not, a, map\n")
    expect(workerFeatureEnvironment()).toEqual({})
  })
})
