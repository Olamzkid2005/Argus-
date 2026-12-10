/** @jsxImportSource @opentui/solid */
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { testRender, useRenderer } from "@opentui/solid"
import { createDefaultOpenTuiKeymap } from "@opentui/keymap/opentui"
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync, existsSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { parse } from "yaml"
import { OpencodeKeymapProvider, registerOpencodeKeymap } from "@/cli/cmd/tui/keymap"
import { DialogProvider } from "@tui/ui/dialog"
import { ToastProvider } from "@tui/ui/toast"
import { ThemeProvider } from "@tui/context/theme"
import { TuiConfigProvider } from "@tui/context/tui-config"
import { KVProvider } from "@tui/context/kv"
import { createTuiResolvedConfig } from "../../../fixture/tui-runtime"
import { ConfigDialog } from "../../../../src/argus/tui/config-dialog"
import { setConfigPaths } from "../../../../src/argus/config/settings"

let dir: string
let previous: { data?: string; home?: string; scope?: string }

const USER_CONFIG = () => join(dir, "argus-data", "config.yaml")
const PROJECT_CONFIG = () => join(dir, "project", "argus.config.yaml")

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "argus-config-dialog-"))
  mkdirSync(join(dir, "project"), { recursive: true })
  previous = { data: process.env.ARGUS_DATA_DIR, home: process.env.HOME, scope: process.env.ARGUS_SCOPE_MODE }
  process.env.ARGUS_DATA_DIR = join(dir, "argus-data")
  process.env.HOME = join(dir, "home")
  delete process.env.ARGUS_SCOPE_MODE
  setConfigPaths({ user: USER_CONFIG(), project: PROJECT_CONFIG() })
})

afterEach(() => {
  setConfigPaths({})
  for (const [key, value] of [
    ["ARGUS_DATA_DIR", previous.data],
    ["HOME", previous.home],
    ["ARGUS_SCOPE_MODE", previous.scope],
  ] as const) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  rmSync(dir, { recursive: true, force: true })
})

async function mountDialog(initialQuery?: string) {
  let offKeymap: (() => void) | undefined

  function Harness() {
    const renderer = useRenderer()
    const keymap = createDefaultOpenTuiKeymap(renderer)
    const resolvedConfig = createTuiResolvedConfig()
    offKeymap = registerOpencodeKeymap(keymap, renderer, resolvedConfig)

    return (
      <OpencodeKeymapProvider keymap={keymap}>
        <TuiConfigProvider config={resolvedConfig}>
          <KVProvider>
            <ThemeProvider mode="dark">
              <ToastProvider>
                <DialogProvider>
                  <ConfigDialog initialQuery={initialQuery} />
                </DialogProvider>
              </ToastProvider>
            </ThemeProvider>
          </KVProvider>
        </TuiConfigProvider>
      </OpencodeKeymapProvider>
    )
  }

  const app = await testRender(() => <Harness />, { width: 100, height: 44, kittyKeyboard: true })
  await settle(app)
  return {
    ...app,
    cleanup() {
      app.renderer.currentFocusedRenderable?.blur()
      app.renderer.currentFocusedEditor?.blur()
      offKeymap?.()
      app.renderer.destroy()
    },
  }
}

/**
 * The ThemeProvider resolves its palette asynchronously, so early frames are
 * blank. Render until the overlay has painted, then return the frame.
 */
async function settle(
  app: { renderOnce: () => Promise<void>; captureCharFrame: () => string },
  expected = "ARGUS CONFIGURATION",
) {
  for (let attempt = 0; attempt < 100; attempt++) {
    await app.renderOnce()
    if (app.captureCharFrame().includes(expected)) return app.captureCharFrame()
    await Bun.sleep(20)
  }
  return app.captureCharFrame()
}

async function press(app: Awaited<ReturnType<typeof mountDialog>>, key: string, times = 1) {
  for (let i = 0; i < times; i++) app.mockInput.pressKey(key)
  await settle(app)
}

describe("ConfigDialog", () => {
  test("renders the settings overlay with categories and source badges", async () => {
    const app = await mountDialog()
    try {
      const frame = app.captureCharFrame()
      expect(frame).toContain("ARGUS CONFIGURATION")
      expect(frame).toContain("FEATURES")
      expect(frame).toContain("Workflow registry")
      expect(frame).toContain("DEFAULT")
      expect(frame).toContain("Search settings...")
    } finally {
      app.cleanup()
    }
  })

  test("typing filters the setting list", async () => {
    const app = await mountDialog()
    try {
      // Drive the search input directly: mock key input only reaches it once
      // the deferred focus tick has run, which makes key-driven typing racy.
      let input: { insertText: (text: string) => void; isDestroyed?: boolean } | undefined
      for (let attempt = 0; attempt < 50; attempt++) {
        await app.renderOnce()
        const focused = app.renderer.currentFocusedEditor as { insertText?: (text: string) => void } | undefined
        if (focused?.insertText) {
          input = focused as { insertText: (text: string) => void }
          break
        }
        await Bun.sleep(10)
      }
      if (!input) throw new Error("search input did not take focus")
      input.insertText("retention")
      await settle(app)
      const frame = app.captureCharFrame()
      expect(frame).toContain("Retention")
      expect(frame).not.toContain("Workflow registry")
    } finally {
      app.cleanup()
    }
  })

  test("/config <query> opens with the search prefilled", async () => {
    const app = await mountDialog("har")
    try {
      const frame = app.captureCharFrame()
      expect(frame).toContain("HAR capture")
      expect(frame).not.toContain("Workflow registry")
    } finally {
      app.cleanup()
    }
  })

  test("down moves the selection to the next setting", async () => {
    const app = await mountDialog()
    try {
      expect(app.captureCharFrame()).toContain("> Workflow registry")
      await press(app, "ARROW_DOWN")
      expect(app.captureCharFrame()).toContain("> Engagement persistence")
    } finally {
      app.cleanup()
    }
  })

  test("Tab previews the next value without writing the file", async () => {
    const app = await mountDialog()
    try {
      await press(app, "TAB")
      const frame = app.captureCharFrame()
      expect(frame).toContain("[OFF*]")
      expect(frame).toContain("pending")
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  })

  test("Shift+Tab cycles backwards", async () => {
    const app = await mountDialog()
    try {
      await press(app, "TAB", 2)
      expect(app.captureCharFrame()).toContain("[ON*]")
      app.mockInput.pressKey("TAB", { shift: true })
      await settle(app)
      expect(app.captureCharFrame()).toContain("[OFF*]")
    } finally {
      app.cleanup()
    }
  })

  test("Enter persists the pending value to the user config", async () => {
    const app = await mountDialog()
    try {
      await press(app, "TAB")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).features.workflow_registry).toBe(false)
      expect(app.captureCharFrame()).toContain("Saved ✓")
      expect(app.captureCharFrame()).not.toContain("OFF*")
    } finally {
      app.cleanup()
    }
  })

  test("Esc discards an uncommitted change", async () => {
    const app = await mountDialog()
    try {
      await press(app, "TAB")
      expect(app.captureCharFrame()).toContain("[OFF*]")
      await press(app, "ESCAPE")
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  })

  test("a setting overridden by the environment cannot be changed", async () => {
    process.env.ARGUS_SCOPE_MODE = "allowlist"
    const app = await mountDialog("scope enforcement")
    try {
      expect(app.captureCharFrame()).toContain("ENVIRONMENT")
      await press(app, "TAB")
      expect(app.captureCharFrame()).toContain("change that source instead")
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  })

  test("weakening a guardrail asks for confirmation before saving", async () => {
    writeFileSync(PROJECT_CONFIG(), "security:\n  scope:\n    mode: allowlist\n")
    const app = await mountDialog("scope enforcement")
    try {
      await press(app, "TAB")
      app.mockInput.pressEnter()
      await settle(app, "Confirm security-sensitive change")
      expect(app.captureCharFrame()).toContain("Confirm security-sensitive change")
      expect(readFileSync(PROJECT_CONFIG(), "utf-8")).toContain("allowlist")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(app.captureCharFrame()).toContain("Saved ✓")
    } finally {
      app.cleanup()
    }
  })

  test("scope can be switched to project with ctrl+right", async () => {
    const app = await mountDialog()
    try {
      app.mockInput.pressKey("ARROW_RIGHT", { ctrl: true })
      await settle(app)
      expect(app.captureCharFrame()).toContain("[ Project ]")
      await press(app, "TAB")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(PROJECT_CONFIG(), "utf-8")).features.workflow_registry).toBe(false)
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  })
})
