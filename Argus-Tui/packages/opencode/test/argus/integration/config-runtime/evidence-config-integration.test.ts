/**
 * Evidence settings affect EvidenceCollector behavior.
 *
 * The settings are written to real YAML files and read back through
 * ConfigLoader.loadEvidenceConfig(), so this proves the configuration path,
 * not a hand-passed object literal.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync } from "fs"
import { SETTINGS, writeSetting } from "../../../../src/argus/config/settings"
import { join } from "path"
import { tmpdir } from "os"
import { setConfigPaths } from "../../../../src/argus/config/paths"
import { ConfigLoader } from "../../../../src/argus/config/loader"
import { EvidenceCollector } from "../../../../src/argus/evidence/collector"
import { Confidence } from "../../../../src/argus/shared/types"

let dir: string

const userConfig = () => join(dir, "user", "config.yaml")
const projectConfig = () => join(dir, "project", "argus.config.yaml")
const evidenceDir = () => join(dir, "evidence")

function write(path: string, contents: string) {
  mkdirSync(join(path, ".."), { recursive: true })
  writeFileSync(path, contents)
}

function harFile() {
  const harDir = join(dir, "har")
  mkdirSync(harDir, { recursive: true })
  writeFileSync(
    join(harDir, "capture.har"),
    JSON.stringify({
      log: {
        entries: [
          {
            request: { method: "GET", url: "https://example.com/", headers: [], httpVersion: "HTTP/1.1" },
            response: { status: 200, statusText: "OK", headers: [], content: { text: "hi", mimeType: "text/html" } },
            startedDateTime: new Date().toISOString(),
            time: 1,
          },
        ],
      },
    }),
  )
  return harDir
}

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "evidence-config-")))
  setConfigPaths({ user: userConfig(), project: projectConfig() })
})

afterEach(() => {
  setConfigPaths({})
  rmSync(dir, { recursive: true, force: true })
})

describe("EvidenceCollector reads the real evidence configuration", () => {
  test("project config overrides user config", () => {
    write(userConfig(), "evidence:\n  retention_days: 7\n  capture_har: true\n")
    write(projectConfig(), "evidence:\n  retention_days: 14\n  capture_har: false\n")
    const config = ConfigLoader.loadEvidenceConfig()
    expect(config.retention_days).toBe(14)
    expect(config.capture_har).toBe(false)
  })

  test("capture_har gates HAR ingestion", async () => {
    const harDir = harFile()

    write(projectConfig(), "evidence:\n  capture_har: false\n")
    const disabled = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    expect(await disabled.ingestHarFiles("ENG-1", "FIND-1", harDir)).toEqual([])

    write(projectConfig(), "evidence:\n  capture_har: true\n")
    const enabled = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    const artifacts = await enabled.ingestHarFiles("ENG-1", "FIND-1", harDir)
    expect(artifacts.length).toBe(2)
  })

  test("capture_threshold gates artifacts by confidence", () => {
    write(projectConfig(), "evidence:\n  capture_threshold: HIGH\n")
    const collector = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    expect(collector.shouldCapture(Confidence.LOW)).toBe(false)
    expect(collector.shouldCapture(Confidence.HIGH)).toBe(true)
    expect(collector.shouldCapture(Confidence.CONFIRMED)).toBe(true)

    write(projectConfig(), "evidence:\n  capture_threshold: CONFIRMED\n")
    const strict = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    expect(strict.shouldCapture(Confidence.HIGH)).toBe(false)
    expect(strict.shouldCapture(Confidence.CONFIRMED)).toBe(true)
  })

  test("capture_video is exposed to callers", () => {
    write(projectConfig(), "evidence:\n  capture_video: true\n")
    expect(new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig()).capturesVideo).toBe(true)
    write(projectConfig(), "evidence:\n  capture_video: false\n")
    expect(new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig()).capturesVideo).toBe(false)
  })

  test("retention_days decides what pruneEngagement deletes", async () => {
    const findingDir = join(evidenceDir(), "ENG-1", "artifacts", "FIND-1", "screenshots")
    mkdirSync(findingDir, { recursive: true })
    const oldFile = join(findingDir, "old.png")
    writeFileSync(oldFile, "x")
    // 40 days old: pruned at 30 days, kept at 60.
    const fortyDaysAgo = Date.now() / 1000 - 40 * 86400
    utimesSync(oldFile, fortyDaysAgo, fortyDaysAgo)

    write(projectConfig(), "evidence:\n  retention_days: 60\n")
    const keep = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    expect(await keep.pruneEngagement("ENG-1")).toBe(0)

    write(projectConfig(), "evidence:\n  retention_days: 30\n")
    const prune = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    expect(await prune.pruneEngagement("ENG-1")).toBe(1)
  })

  test("max_engagement_size_mb bounds what is stored", async () => {
    // The smallest supported limit is honoured: a 1 MB limit is exceeded by a
    // 2 MB artifact in the engagement directory.
    write(projectConfig(), "evidence:\n  max_engagement_size_mb: 1\n")
    const collector = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    const saturatedDir = join(evidenceDir(), "ENG-2", "artifacts", "FIND-1", "logs")
    mkdirSync(saturatedDir, { recursive: true })
    writeFileSync(join(saturatedDir, "big.txt"), Buffer.alloc(2 * 1024 * 1024))
    expect(await collector.checkStorageLimit("ENG-2")).toBe(false)
  })

  test("a malformed evidence value is rejected instead of silently defaulted", () => {
    write(projectConfig(), "evidence:\n  retention_days: -5\n")
    expect(() => ConfigLoader.loadEvidenceConfig()).toThrow()
  })

  test("syntactically malformed YAML is rejected instead of treated as empty config", () => {
    write(projectConfig(), "evidence:\n  capture_threshold: [HIGH\n")
    expect(() => ConfigLoader.loadEvidenceConfig()).toThrow(/Could not parse/)
    expect(() => ConfigLoader.readRaw(projectConfig())).toThrow(/Could not parse/)
  })

  test("saveVideo persists a captured browser video as a hashed artifact", async () => {
    const sourceVideo = join(dir, "captured.webm")
    writeFileSync(sourceVideo, Buffer.from("webm-fixture"))
    write(projectConfig(), "evidence:\n  capture_video: true\n")
    const collector = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    const artifact = await collector.saveVideo("ENG-VIDEO", "FIND-VIDEO", sourceVideo)
    expect(artifact.type).toBe("video")
    expect(artifact.path).toContain("videos/")
    expect(artifact.path).toEndWith(".webm")
    expect(artifact.size_bytes).toBe(Buffer.byteLength("webm-fixture"))
    const manifest = await collector.createPackage("ENG-VIDEO", "FIND-VIDEO", [artifact], {
      source_tool: "test",
      phase: "verify",
      target_url: "https://example.com",
    })
    expect(manifest.artifacts).toContainEqual(artifact)
    expect(manifest.package_hash).toHaveLength(64)

    write(projectConfig(), "evidence:\n  capture_video: false\n")
    const disabled = new EvidenceCollector(evidenceDir(), ConfigLoader.loadEvidenceConfig())
    await expect(disabled.saveVideo("ENG-VIDEO", "FIND-VIDEO", sourceVideo)).rejects.toThrow(/capture_video/)
  })

  // Regression: the files were parsed (filling every field with a default)
  // before being merged, so a project file with one evidence key reset the
  // user file's other explicit values back to defaults.
  test("a partial project evidence section keeps explicit user values", () => {
    write(userConfig(), "evidence:\n  capture_har: true\n  retention_days: 7\n")
    write(projectConfig(), "evidence:\n  capture_threshold: HIGH\n")
    const config = ConfigLoader.loadEvidenceConfig()
    expect(config.capture_har).toBe(true)
    expect(config.retention_days).toBe(7)
    expect(config.capture_threshold).toBe(Confidence.HIGH)
    // Fields neither file sets still get their schema defaults.
    expect(config.capture_video).toBe(false)
    expect(config.max_engagement_size_mb).toBe(500)
  })

  test("project evidence values still override user values", () => {
    write(userConfig(), "evidence:\n  capture_har: true\n  retention_days: 7\n")
    write(projectConfig(), "evidence:\n  capture_har: false\n")
    const config = ConfigLoader.loadEvidenceConfig()
    expect(config.capture_har).toBe(false)
    expect(config.retention_days).toBe(7)
  })

  test("project capture_threshold overrides user, and comments survive the save", () => {
    write(userConfig(), "# user settings\n  # keep this note\nevidence:\n  capture_threshold: LOW # trailing note\n")
    const setting = SETTINGS.find((entry) => entry.id === "evidence.capture_threshold")!
    writeSetting(setting, "project", "CONFIRMED")

    const project = readFileSync(projectConfig(), "utf-8")
    expect(ConfigLoader.loadEvidenceConfig().capture_threshold).toBe(Confidence.CONFIRMED)
    // The user file is untouched.
    const user = readFileSync(userConfig(), "utf-8")
    expect(user).toContain("# user settings")
    expect(user).toContain("# keep this note")
    expect(user).toContain("# trailing note")
  })
})
