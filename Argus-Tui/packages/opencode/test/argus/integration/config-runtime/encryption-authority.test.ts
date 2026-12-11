/**
 * Encryption authority.
 *
 * Two controls used to exist: the `encryption_at_rest` feature flag (no
 * consumer) and `storage.encryption.enabled` (read by EngagementStore). The
 * overlay now exposes only the latter, and a save refreshes the in-memory flag.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { setConfigPaths } from "../../../../src/argus/config/paths"
import { SETTINGS, refreshRuntimeConfig, writeSetting } from "../../../../src/argus/config/settings"
import { EngagementStore } from "../../../../src/argus/engagement/store"

let dir: string
let saved: boolean

beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "encryption-authority-")))
  saved = EngagementStore.encryptionEnabled
  setConfigPaths({ user: join(dir, "user", "config.yaml"), project: join(dir, "project", "argus.config.yaml") })
})

afterEach(() => {
  EngagementStore.encryptionEnabled = saved
  setConfigPaths({})
  rmSync(dir, { recursive: true, force: true })
})

describe("storage.encryption.enabled is the authoritative encryption setting", () => {
  test("the overlay exposes exactly one encryption control", () => {
    const controls = SETTINGS.filter((setting) => setting.id.includes("encryption"))
    expect(controls.map((setting) => setting.id)).toEqual(["storage.encryption.enabled"])
  })

  test("a saved value refreshes EngagementStore in the same process", async () => {
    const setting = SETTINGS.find((entry) => entry.id === "storage.encryption.enabled")!
    EngagementStore.encryptionEnabled = true
    writeSetting(setting, "user", "false")
    await refreshRuntimeConfig()
    expect(EngagementStore.encryptionEnabled).toBe(false)
  })
})
