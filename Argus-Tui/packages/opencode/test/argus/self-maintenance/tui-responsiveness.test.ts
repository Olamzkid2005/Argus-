import { afterEach, describe, expect, spyOn, test } from "bun:test"
import { TextareaRenderable } from "@opentui/core"
import { createTestRenderer } from "@opentui/core/testing"
import { Global } from "@opencode-ai/core/global"
import { Effect } from "effect"
import { mkdir } from "node:fs/promises"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir as osTmpdir } from "node:os"
import path from "node:path"

import { pollWithTimeout } from "../../lib/effect"
import { tmpdir } from "../../fixture/fixture"
import { createTuiResolvedConfig } from "../../fixture/tui-runtime"
import { createEventSource, createFetch, directory } from "../../fixture/tui-sdk"
import { TuiPluginRuntime } from "../../../src/cli/cmd/tui/plugin/runtime"
import { tui, type TuiHandle } from "../../../src/cli/cmd/tui/app"
import {
  MemoryRepairPersistence,
  OutOfProcessFixerDispatcher,
  RepairCoordinator,
  resolveTrustedSource,
  type DispatcherHandle,
  type DispatchRequest,
  type FixerDispatcher,
  type FixerResult,
} from "../../../src/argus/self-maintenance"
import { canonicalPath } from "../../../src/argus/self-maintenance/source"
import { EngagementStore } from "../../../src/argus/engagement/store"
import {
  genuineDefectFailure,
  gitSync,
  makeFixtureSource,
  slowUnconfirmedStrategyModule,
  type FixtureSource,
} from "./fixture"

type TestRendererSetup = Awaited<ReturnType<typeof createTestRenderer>>
type TmpDir = Awaited<ReturnType<typeof tmpdir>>

const disabledInternalPlugins = {
  "internal:home-footer": false,
  "internal:home-tips": false,
  "internal:sidebar-context": false,
  "internal:sidebar-mcp": false,
  "internal:sidebar-lsp": false,
  "internal:sidebar-todo": false,
  "internal:sidebar-files": false,
  "internal:sidebar-footer": false,
  "internal:plugin-manager": false,
  "internal:session-v2-debug": false,
  "which-key": false,
}

let active: { handle?: TuiHandle; setup?: TestRendererSetup; restore?: () => void; tmp?: TmpDir } | undefined
let fixtures: FixtureSource[] = []
let dirs: string[] = []

function fixture(): FixtureSource {
  const created = makeFixtureSource()
  fixtures.push(created)
  return created
}

function tempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(osTmpdir(), prefix))
  dirs.push(dir)
  return dir
}

afterEach(async () => {
  const current = active
  active = undefined
  await current?.handle?.exit().catch(() => {})
  await current?.handle?.done.catch(() => {})
  await current?.handle?.ready.catch(() => {})
  if (current?.setup && !current.setup.renderer.isDestroyed) current.setup.renderer.destroy()
  current?.restore?.()
  await Bun.sleep(20)
  await current?.tmp?.[Symbol.asyncDispose]()
  await TuiPluginRuntime.dispose().catch(() => {})
  for (const item of fixtures) item.cleanup()
  fixtures = []
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
  dirs = []
})

async function startTui() {
  const previousEnv = {
    mode: process.env.ARGUS_MODE,
    route: process.env.OPENCODE_ROUTE,
    data: process.env.ARGUS_DATA_DIR,
  }
  const tmp = await tmpdir()
  await Bun.write(path.join(tmp.path, "config.yaml"), "storage:\n  encryption:\n    enabled: false\n")
  process.env.ARGUS_DATA_DIR = tmp.path
  process.env.ARGUS_MODE = "1"
  process.env.OPENCODE_ROUTE = '{"type":"home"}'
  const restorePaths = await isolateGlobalPaths(tmp.path)
  const restore = async () => {
    restorePaths()
    for (const [key, value] of [
      ["ARGUS_MODE", previousEnv.mode],
      ["OPENCODE_ROUTE", previousEnv.route],
      ["ARGUS_DATA_DIR", previousEnv.data],
    ] as const) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
  const setup = await createTestRenderer({ width: 120, height: 50, useThread: false, maxFps: Number.POSITIVE_INFINITY })
  let resolveTheme!: (value: "dark" | "light" | null) => void
  const themePromise = new Promise<"dark" | "light" | null>((resolve) => {
    resolveTheme = resolve
  })
  const waitForThemeMode = spyOn(setup.renderer, "waitForThemeMode").mockImplementation(() => themePromise as any)
  setup.renderer.once("destroy", () => resolveTheme(null))

  const calls = createFetch()
  const events = createEventSource()
  const handle = tui({
    url: "http://test",
    renderer: setup.renderer,
    config: createTuiResolvedConfig({ plugin_enabled: disabledInternalPlugins }),
    directory,
    fetch: calls.fetch,
    events: events.source,
    args: {},
  })
  active = {
    handle,
    setup,
    tmp,
    restore: () => {
      waitForThemeMode.mockRestore()
      void restore()
    },
  }
  return { handle, setup, theme: { resolve: (mode: "dark" | "light" | null) => resolveTheme(mode) } }
}

async function isolateGlobalPaths(root: string) {
  const previous = { config: Global.Path.config, state: Global.Path.state }
  Global.Path.config = path.join(root, "config")
  Global.Path.state = path.join(root, "state")
  await mkdir(Global.Path.config, { recursive: true })
  await mkdir(Global.Path.state, { recursive: true })
  await Bun.write(path.join(Global.Path.state, "kv.json"), JSON.stringify({ animations_enabled: false }))
  return () => {
    Global.Path.config = previous.config
    Global.Path.state = previous.state
  }
}

async function waitFor(condition: () => boolean, message: string, timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (condition()) return
    await Bun.sleep(10)
  }
  throw new Error(`timed out waiting for ${message}`)
}

async function frameText(setup: TestRendererSetup): Promise<string> {
  await setup.renderOnce()
  return setup.captureCharFrame()
}

async function focusPrompt(setup: TestRendererSetup): Promise<void> {
  await Effect.runPromise(
    pollWithTimeout(
      Effect.promise(async () => {
        await setup.renderOnce()
        const editor = setup.renderer.currentFocusedEditor
        return editor instanceof TextareaRenderable ? editor : undefined
      }),
      "Argus prompt did not take focus",
      "10 seconds",
    ),
  )
}

function defectObservation(tag = "tui") {
  const failure = genuineDefectFailure()
  const error = new TypeError("add is not a function")
  error.stack = `TypeError: add is not a function\n    at add (Argus-Tui/packages/opencode/src/calc.ts:2:10)\n    at ${tag} (Argus-Tui/packages/opencode/src/calc.ts:9:1)`
  return {
    component: "argus.planner.executor",
    error,
    operation: "hybrid.tool.execute",
    tool: "calc",
    engagementId: `ENG-${tag}`,
    evidence: { fixture: failure.failureId },
  }
}

class RejectingDispatcher implements FixerDispatcher {
  dispatch(_request: DispatchRequest): DispatcherHandle {
    return {
      promise: Promise.reject(new Error("fixer process exploded")),
      cancel: () => {},
    }
  }
}

class NeverResolvingDispatcher implements FixerDispatcher {
  dispatch(_request: DispatchRequest): DispatcherHandle {
    return { promise: new Promise<FixerResult>(() => {}), cancel: () => {} }
  }
}

const ACTIVE = ["DETECTED", "CLASSIFIED", "DISPATCHED", "INVESTIGATING", "REPRODUCING", "REPAIRING", "VERIFYING"]

describe("TUI protection (SM-04, SM-05, SM-06)", () => {
  test("the TUI stays responsive and keeps accepting input while a real out-of-process fixer runs", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-tui-")
    const strategyModule = slowUnconfirmedStrategyModule(dir, 2_500)
    const coordinator = new RepairCoordinator({
      persistence: new MemoryRepairPersistence(),
      dispatcher: new OutOfProcessFixerDispatcher({
        entryPath: path.join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts"),
        requestDir: path.join(dir, "requests"),
        basePath: source.root,
      }),
      sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
      workRoot: source.workRoot,
      strategyModule,
      enabled: true,
      maxConcurrent: 1,
      maxAttempts: 1,
      fixerTimeoutMs: 60_000,
      notify: () => {},
    })

    const app = await startTui()
    app.theme.resolve("dark")
    await app.handle.ready
    await Effect.runPromise(
      pollWithTimeout(
        Effect.promise(async () => {
          const frame = await frameText(app.setup)
          if (frame.includes("fatal error")) throw new Error(frame)
          return frame.includes("/assess") ? frame : undefined
        }),
        "Argus home did not mount",
        "10 seconds",
      ),
    )
    await focusPrompt(app.setup)

    const observed = coordinator.observe(defectObservation("tui-live"))
    expect(observed.repairId).toBeTruthy()
    expect(observed.category).toBe("internal_defect")

    // While the fixer runs out-of-process, the TUI keeps rendering frames and
    // accepting keyboard input; several input/render round-trips complete
    // before the fixer finishes.
    let roundTrips = 0
    let sawInputDuringRepair = false
    let observedActiveStatus: string | undefined
    const deadline = Date.now() + 30_000
    while (Date.now() < deadline) {
      const record = coordinator.getRecord(observed.repairId!)
      if (!record || !ACTIVE.includes(record.status)) break
      const marker = `repair-probe-${roundTrips}`
      await app.setup.mockInput.pasteBracketedText(marker)
      const frame = await frameText(app.setup)
      if (frame.includes(marker)) {
        sawInputDuringRepair = true
        observedActiveStatus = record.status
      }
      roundTrips++
      await Bun.sleep(15)
    }

    expect(roundTrips).toBeGreaterThanOrEqual(3)
    expect(sawInputDuringRepair).toBe(true)
    expect(observedActiveStatus).toBeDefined()

    // The fixer finished independently; the TUI was never blocked or restarted.
    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "UNCONFIRMED", "fixer terminal state")
    const record = coordinator.getRecord(observed.repairId!)!
    expect(canonicalPath(record.sourceRepo!)).toBe(canonicalPath(source.root))
    expect(record.attempts).toBe(1)

    const finalFrame = await frameText(app.setup)
    expect(finalFrame).toContain("/assess")
    expect(finalFrame).not.toContain("fatal error")

    // The source tree was never touched (the fixer only used its own worktree).
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)

    coordinator.shutdown()
  }, 180_000)

  test("fixer exception, timeout and failed repair do not crash the TUI or erase engagement state", async () => {
    const source = fixture()
    const app = await startTui()
    app.theme.resolve("dark")
    await app.handle.ready
    await Effect.runPromise(
      pollWithTimeout(
        Effect.promise(async () => {
          const frame = await frameText(app.setup)
          if (frame.includes("fatal error")) throw new Error(frame)
          return frame.includes("/assess") ? frame : undefined
        }),
        "Argus home did not mount",
        "10 seconds",
      ),
    )
    await focusPrompt(app.setup)

    // Existing engagement state in the default Argus store (the same
    // ARGUS_DATA_DIR database the TUI's EngagementStore opens) that must
    // survive a failed repair.
    const previousEncryption = EngagementStore.encryptionEnabled
    EngagementStore.encryptionEnabled = false
    try {
      const store = new EngagementStore()
      try {
        const engagement = store.createEngagement("https://target.example", "full_assessment")

        const assertTuiStillWorks = async (marker: string) => {
          const frame = await frameText(app.setup)
          expect(frame).toContain("/assess")
          expect(frame).not.toContain("fatal error")
          await app.setup.mockInput.pasteBracketedText(marker)
          const next = await frameText(app.setup)
          expect(next).toContain(marker)
        }

        // 1. Fixer rejects / explodes.
        const rejecting = new RepairCoordinator({
          persistence: new MemoryRepairPersistence(),
          dispatcher: new RejectingDispatcher(),
          sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
          workRoot: source.workRoot,
          enabled: true,
          maxConcurrent: 1,
          maxAttempts: 1,
          fixerTimeoutMs: 5_000,
          notify: () => {},
        })
        const first = rejecting.observe(defectObservation("reject"))
        await waitFor(() => rejecting.getRecord(first.repairId!)?.status === "FAILED", "rejecting fixer failed")
        expect(rejecting.getRecord(first.repairId!)?.lastError).toContain("fixer process exploded")
        await assertTuiStillWorks("alive-after-reject")
        expect(store.getEngagement(engagement.id)?.id).toBe(engagement.id)
        rejecting.shutdown()

        // 2. Fixer never finishes -> timeout is enforced off the TUI loop.
        const hanging = new RepairCoordinator({
          persistence: new MemoryRepairPersistence(),
          dispatcher: new NeverResolvingDispatcher(),
          sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
          workRoot: source.workRoot,
          enabled: true,
          maxConcurrent: 1,
          maxAttempts: 1,
          fixerTimeoutMs: 120,
          notify: () => {},
        })
        const second = hanging.observe(defectObservation("timeout"))
        await waitFor(() => hanging.getRecord(second.repairId!)?.status === "FAILED", "timed-out fixer failed")
        expect(hanging.getRecord(second.repairId!)?.lastError).toContain("timed out")
        expect(hanging.getRecord(second.repairId!)?.finalOutcome).toBe("failed")
        await assertTuiStillWorks("alive-after-timeout")
        expect(store.getEngagement(engagement.id)?.id).toBe(engagement.id)
        hanging.shutdown()

        // 3. A failed repair does not erase engagement state or the persisted record.
        expect(store.getEngagement(engagement.id)?.target).toBe("https://target.example")
        const frame = await frameText(app.setup)
        expect(frame).not.toContain("fatal error")
      } finally {
        store.close()
      }
    } finally {
      EngagementStore.encryptionEnabled = previousEncryption
    }
  }, 180_000)
})
