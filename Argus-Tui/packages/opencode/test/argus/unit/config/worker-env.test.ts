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
  delete process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"]
  delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
})

afterEach(() => {
  setConfigPaths({})
  delete process.env["ARGUS_FF_SPEC_SELF_LEARNING"]
  delete process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"]
  delete process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"]
  delete process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"]
  rmSync(dir, { recursive: true, force: true })
})

describe("workerFeatureEnvironment", () => {
  const defaults = {
    ARGUS_FF_SPEC_SELF_LEARNING: "1",
    ARGUS_FF_INCREMENTAL_INTELLIGENCE: "1",
  }

  it("turns SPEC and Incremental Intelligence on by default", () => {
    expect(workerFeatureEnvironment()).toEqual(defaults)
  })

  it("forwards a saved user config value to the worker", () => {
    mkdirSync(join(dir, "user"), { recursive: true })
    writeFileSync(paths().user, "features:\n  spec_self_learning: true\n  incremental_intelligence: false\n")
    expect(workerFeatureEnvironment()).toEqual({
      ARGUS_FF_SPEC_SELF_LEARNING: "1",
      ARGUS_FF_INCREMENTAL_INTELLIGENCE: "0",
    })
  })

  it("lets project config override user config", () => {
    mkdirSync(join(dir, "user"), { recursive: true })
    writeFileSync(paths().user, "features:\n  spec_self_learning: true\n  incremental_intelligence: true\n")
    writeFileSync(paths().project, "features:\n  spec_self_learning: false\n  incremental_intelligence: false\n")
    expect(workerFeatureEnvironment()).toEqual({
      ARGUS_FF_SPEC_SELF_LEARNING: "0",
      ARGUS_FF_INCREMENTAL_INTELLIGENCE: "0",
    })
  })

  it("lets ARGUS_FEATURE_* override the config file", () => {
    writeFileSync(paths().project, "features:\n  spec_self_learning: false\n  incremental_intelligence: false\n")
    process.env["ARGUS_FEATURE_SPEC_SELF_LEARNING"] = "1"
    process.env["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE"] = "1"
    expect(workerFeatureEnvironment()).toEqual(defaults)
  })

  it("forwards each toggle independently", () => {
    writeFileSync(paths().project, "features:\n  spec_self_learning: false\n  incremental_intelligence: true\n")
    expect(workerFeatureEnvironment()).toEqual({
      ARGUS_FF_SPEC_SELF_LEARNING: "0",
      ARGUS_FF_INCREMENTAL_INTELLIGENCE: "1",
    })
  })

  it("treats an unrecognised inherited worker flag as the default instead of forcing it off", () => {
    process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "ture"
    expect(workerFeatureEnvironment()).toEqual(defaults)
  })

  it("forwards Python-accepted boolean spellings", () => {
    process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "disabled"
    expect(workerFeatureEnvironment()).toEqual({
      ARGUS_FF_SPEC_SELF_LEARNING: "1",
      ARGUS_FF_INCREMENTAL_INTELLIGENCE: "0",
    })
  })

  it("treats numeric worker flags the way Python bool(number) does", () => {
    process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "0.0"
    expect(workerFeatureEnvironment()).toEqual({
      ARGUS_FF_SPEC_SELF_LEARNING: "1",
      ARGUS_FF_INCREMENTAL_INTELLIGENCE: "0",
    })
    process.env["ARGUS_FF_INCREMENTAL_INTELLIGENCE"] = "2"
    expect(workerFeatureEnvironment()).toEqual({
      ARGUS_FF_SPEC_SELF_LEARNING: "1",
      ARGUS_FF_INCREMENTAL_INTELLIGENCE: "1",
    })
  })

  it("ignores a malformed config file instead of blocking the worker spawn", () => {
    writeFileSync(paths().project, "features: [not, a, map\n")
    expect(workerFeatureEnvironment()).toEqual({})
  })
})
