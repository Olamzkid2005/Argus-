/** @jsxImportSource @opentui/solid */
import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { testRender, useRenderer } from "@opentui/solid"
import { CliRenderer } from "@opentui/core"
import { createDefaultOpenTuiKeymap } from "@opentui/keymap/opentui"
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync, mkdirSync, existsSync } from "fs"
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
import { setConfigPaths } from "../../../../src/argus/config/paths"

let dir: string
let previous: {
  data?: string
  home?: string
  scope?: string
  specWorkerFlag?: string
  specFeatureFlag?: string
  incrementalWorkerFlag?: string
  incrementalFeatureFlag?: string
}

const USER_CONFIG = () => join(dir, "argus-data", "config.yaml")
const PROJECT_CONFIG = () => join(dir, "project", "argus.config.yaml")

beforeEach(() => {
  // realpath: on macOS the temp dir is reached through the /var → /private/var
  // symlink, and the config writer (correctly) refuses symlinked paths.
  dir = realpathSync(mkdtempSync(join(tmpdir(), "argus-config-dialog-")))
  mkdirSync(join(dir, "project"), { recursive: true })
  previous = {
    data: process.env.ARGUS_DATA_DIR,
    home: process.env.HOME,
    scope: process.env.ARGUS_SCOPE_MODE,
    specWorkerFlag: process.env.ARGUS_FF_SPEC_SELF_LEARNING,
    specFeatureFlag: process.env.ARGUS_FEATURE_SPEC_SELF_LEARNING,
    incrementalWorkerFlag: process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE,
    incrementalFeatureFlag: process.env.ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE,
  }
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
    ["ARGUS_FF_SPEC_SELF_LEARNING", previous.specWorkerFlag],
    ["ARGUS_FEATURE_SPEC_SELF_LEARNING", previous.specFeatureFlag],
    ["ARGUS_FF_INCREMENTAL_INTELLIGENCE", previous.incrementalWorkerFlag],
    ["ARGUS_FEATURE_INCREMENTAL_INTELLIGENCE", previous.incrementalFeatureFlag],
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
  // The palette/custom-theme bootstrap is async, so the first frames are blank.
  // Poll on a wall-clock budget rather than a fixed attempt count: a shared CI
  // runner can take far longer per frame than a developer machine, and the old
  // fixed budget silently returned the blank frame, which then failed every
  // assertion with an opaque whitespace diff.
  const deadline = Date.now() + 30_000
  let frame = app.captureCharFrame()
  while (Date.now() < deadline) {
    await app.renderOnce()
    frame = app.captureCharFrame()
    if (frame.includes(expected)) return frame
    await Bun.sleep(20)
  }
  // Never hand back whitespace: report what was being waited for so a genuine
  // rendering regression is obvious instead of looking like a missing feature.
  throw new Error(
    `ConfigDialog never rendered ${JSON.stringify(expected)} within 30s. ` +
      `Last frame (${frame.length} chars, ${frame.trim().length} non-space): ${JSON.stringify(frame.slice(0, 400))}`,
  )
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
      expect(frame).toContain("SPEC")
      expect(frame).toContain("SPEC self-learning")
      expect(frame).toContain("INTELLIGENCE")
      expect(frame).toContain("Incremental Intelligence")
      expect(frame).toContain("FEATURES")
      expect(frame).toContain("LLM finding analysis")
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
      expect(frame).not.toContain("LLM finding analysis")
    } finally {
      app.cleanup()
    }
  })

  test("/config <query> opens with the search prefilled", async () => {
    const app = await mountDialog("har")
    try {
      const frame = app.captureCharFrame()
      expect(frame).toContain("HAR capture")
      expect(frame).not.toContain("LLM finding analysis")
    } finally {
      app.cleanup()
    }
  })

  test("down moves the selection to the next setting", async () => {
    const app = await mountDialog()
    try {
      expect(app.captureCharFrame()).toContain("> SPEC self-learning")
      await press(app, "ARROW_DOWN")
      expect(app.captureCharFrame()).toContain("> Incremental Intelligence")
      await press(app, "ARROW_DOWN")
      expect(app.captureCharFrame()).toContain("> LLM finding analysis")
      await press(app, "ARROW_DOWN")
      expect(app.captureCharFrame()).toContain("> Deterministic fallback")
    } finally {
      app.cleanup()
    }
  })

  test("Tab previews the next value without writing the file", async () => {
    const app = await mountDialog("llm finding")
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
    const app = await mountDialog("llm finding")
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
    const app = await mountDialog("llm finding")
    try {
      await press(app, "TAB")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).features.llm_finding_analysis).toBe(false)
      expect(app.captureCharFrame()).toContain("Saved ✓")
      expect(app.captureCharFrame()).not.toContain("OFF*")
    } finally {
      app.cleanup()
    }
  })

  test("Esc discards an uncommitted change", async () => {
    const app = await mountDialog("llm finding")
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
    const app = await mountDialog("llm finding")
    try {
      app.mockInput.pressKey("ARROW_RIGHT", { ctrl: true })
      await settle(app)
      expect(app.captureCharFrame()).toContain("[ Project ]")
      await press(app, "TAB")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(PROJECT_CONFIG(), "utf-8")).features.llm_finding_analysis).toBe(false)
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  })

  test("allowed targets can be edited, validated and saved", async () => {
    const app = await mountDialog("allowed targets")
    try {
      await press(app, "TAB")
      await settle(app, "type hosts/globs")
      // The inline editor input is focused; type an invalid entry first.
      await typeIntoFocusedInput(app, "bad entry!")
      await press(app, "RETURN")
      await settle(app, "Not saved")
      expect(app.captureCharFrame()).toContain("Not saved")
      expect(existsSync(USER_CONFIG())).toBe(false)

      // A valid multi-entry list is accepted and persisted as an array.
      await typeIntoFocusedInput(app, "*.example.com, api.example.com")
      await press(app, "RETURN")
      // Expanding the allowlist broadens authorization, so it asks first.
      await settle(app, "Confirm security-sensitive change")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).security.scope.allowed_targets).toEqual([
        "*.example.com",
        "api.example.com",
      ])
    } finally {
      app.cleanup()
    }
  }, 20000)

  test("an empty list is refused rather than becoming allow-all", async () => {
    const app = await mountDialog("allowed targets")
    try {
      await press(app, "TAB")
      await settle(app, "type hosts/globs")
      await typeIntoFocusedInput(app, "   ,  ")
      await press(app, "RETURN")
      await settle(app, "Not saved")
      expect(app.captureCharFrame()).toContain("empty list is not a policy")
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  }, 20000)

  // The theme provider gates every child on its async bootstrap. A terminal
  // that never answers the palette query used to leave the whole overlay
  // blank (measured on CI: 44 empty frames for 30s, then every test in this
  // file timed out). Ready must be bounded, not tied to a query reply.
  test("an unanswered palette query must not leave the interface blank", async () => {
    const spy = spyOn(CliRenderer.prototype as any, "getPalette").mockImplementation(
      () => new Promise(() => {}) as any,
    )
    const app = await mountDialog()
    try {
      expect(app.captureCharFrame()).toContain("ARGUS CONFIGURATION")
    } finally {
      app.cleanup()
      spy.mockRestore()
    }
  }, 20000)

  test("SPEC self-learning is on by default and can be turned off from the overlay", async () => {
    const app = await mountDialog("spec")
    try {
      const frame = app.captureCharFrame()
      expect(frame).toContain("SPEC")
      expect(frame).toContain("> SPEC self-learning")
      expect(frame).toContain("ENABLED")
      await press(app, "TAB")
      expect(app.captureCharFrame()).toContain("[DISABLED*]")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).features.spec_self_learning).toBe(false)
      expect(app.captureCharFrame()).toContain("Saved ✓")
    } finally {
      app.cleanup()
    }
  })

  test("SPEC self-learning can be turned off over the inherited worker flag", async () => {
    process.env.ARGUS_FF_SPEC_SELF_LEARNING = "1"
    const app = await mountDialog("spec")
    try {
      // The worker flag seeds the value, but the row stays editable because a
      // saved config file value overrides it.
      expect(app.captureCharFrame()).toContain("ENABLED")
      expect(app.captureCharFrame()).not.toContain("ENVIRONMENT")
      await press(app, "TAB")
      expect(app.captureCharFrame()).toContain("[DISABLED*]")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).features.spec_self_learning).toBe(false)
    } finally {
      app.cleanup()
      delete process.env.ARGUS_FF_SPEC_SELF_LEARNING
    }
  })

  test("Incremental Intelligence is on by default and can be turned off from the overlay", async () => {
    const app = await mountDialog("incremental")
    try {
      const frame = app.captureCharFrame()
      expect(frame).toContain("INTELLIGENCE")
      expect(frame).toContain("> Incremental Intelligence")
      expect(frame).toContain("ENABLED")
      await press(app, "TAB")
      expect(app.captureCharFrame()).toContain("[DISABLED*]")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).features.incremental_intelligence).toBe(false)
      expect(app.captureCharFrame()).toContain("Saved ✓")
    } finally {
      app.cleanup()
    }
  })

  test("Incremental Intelligence can be turned off over the inherited worker flag", async () => {
    process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE = "1"
    const app = await mountDialog("incremental")
    try {
      expect(app.captureCharFrame()).toContain("ENABLED")
      expect(app.captureCharFrame()).not.toContain("ENVIRONMENT")
      await press(app, "TAB")
      expect(app.captureCharFrame()).toContain("[DISABLED*]")
      app.mockInput.pressEnter()
      await settle(app, "Saved ✓")
      expect(parse(readFileSync(USER_CONFIG(), "utf-8")).features.incremental_intelligence).toBe(false)
    } finally {
      app.cleanup()
      delete process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE
    }
  })

  test("Esc cancels a list edit without writing", async () => {
    const app = await mountDialog("allowed targets")
    try {
      await press(app, "TAB")
      await settle(app, "type hosts/globs")
      await typeIntoFocusedInput(app, "example.com")
      await press(app, "ESCAPE")
      await settle(app, "cancelled")
      expect(app.captureCharFrame()).toContain("cancelled")
      expect(existsSync(USER_CONFIG())).toBe(false)
    } finally {
      app.cleanup()
    }
  }, 20000)
})

/** Set the inline list editor's text, as a keystroke-driven paste would. */
async function typeIntoFocusedInput(app: Awaited<ReturnType<typeof mountDialog>>, text: string) {
  // The inline editor focuses on a deferred tick; the search input is focused
  // until then, so wait for the editor specifically (traits.status LIST).
  for (let attempt = 0; attempt < 50; attempt++) {
    await app.renderOnce()
    const input = app.renderer.currentFocusedEditor as { value?: string; traits?: { status?: string } } | undefined
    if (input && "value" in input && input.traits?.status === "LIST") {
      input.value = text
      await app.renderOnce()
      return
    }
    await Bun.sleep(10)
  }
  throw new Error("list editor did not take focus")
}
