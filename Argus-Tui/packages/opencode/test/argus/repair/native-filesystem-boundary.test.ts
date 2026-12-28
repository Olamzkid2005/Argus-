/**
 * Milestone 5 — native filesystem tools obey the repair/verifier boundary.
 *
 * Native ReadTool/GrepTool/GlobTool/ListTool run in the Argus process, not
 * inside the Bash sandbox. A repair or verifier session must therefore keep
 * every native read within the assigned workspace, with symlinks resolved
 * before containment, so a link inside the workspace cannot point at an
 * outside credential file.
 */
import { afterEach, describe, expect } from "bun:test"
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { Cause, Effect, Exit, Layer } from "effect"
import { Agent } from "../../../src/agent/agent"
import { CrossSpawnSpawner } from "@opencode-ai/core/cross-spawn-spawner"
import { FSUtil } from "@opencode-ai/core/fs-util"
import { Config } from "@/config/config"
import { RuntimeFlags } from "@/effect/runtime-flags"
import { LSP } from "@/lsp/lsp"
import { Instruction } from "../../../src/session/instruction"
import { SessionID, MessageID } from "../../../src/session/schema"
import { ReadTool } from "../../../src/tool/read"
import { Truncate } from "@/tool/truncate"
import { Reference } from "@/reference/reference"
import { RepositoryCache } from "@/reference/repository-cache"
import {
  REPAIR_METADATA_KEY,
  checkRepairToolCall,
  openRepairReadFile,
  type RepairBinding,
} from "../../../src/argus/repair/boundary"
import { disposeAllInstances, provideInstance, testInstanceStoreLayer } from "../../fixture/fixture"
import { testEffect } from "../../lib/effect"

afterEach(async () => {
  await disposeAllInstances()
})

const referenceLayer = () =>
  Reference.layer.pipe(
    Layer.provide(Config.defaultLayer),
    Layer.provide(RepositoryCache.defaultLayer),
    Layer.provide(RuntimeFlags.layer({})),
  )

const readLayer = () =>
  Layer.mergeAll(
    Agent.defaultLayer,
    FSUtil.defaultLayer,
    CrossSpawnSpawner.defaultLayer,
    Instruction.defaultLayer,
    LSP.defaultLayer,
    referenceLayer(),
    Truncate.defaultLayer,
  )

const it = testEffect(Layer.mergeAll(readLayer(), testInstanceStoreLayer))

function makeCtx(extra?: Record<string, unknown>) {
  return {
    sessionID: SessionID.make("ses_test"),
    messageID: MessageID.make("msg_test"),
    callID: "",
    agent: "build",
    abort: AbortSignal.any([]),
    messages: [],
    metadata: () => Effect.void,
    ask: () => Effect.void,
    ...(extra ? { extra } : {}),
  }
}

function makeFixture() {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "argus-m5-native-fs-")))
  const workspace = path.join(root, "workspace")
  const outside = path.join(root, "outside")
  const original = path.join(root, "original")
  mkdirSync(workspace)
  mkdirSync(outside)
  mkdirSync(original)
  const secret = "FAKE-OPENCODE-AUTH-DO-NOT-LEAK-7f3a9c2e"
  const contents = `{\n  "provider": "fake-provider",\n  "token": "${secret}"\n}\n`
  const credential = path.join(outside, "auth.json")
  writeFileSync(credential, contents)
  writeFileSync(path.join(workspace, "app.ts"), "export const ok = true\n")
  // A symlink inside the workspace pointing at the outside credential file,
  // and a second directory symlink pointing outside the workspace.
  symlinkSync(credential, path.join(workspace, "credentials-link"))
  symlinkSync(outside, path.join(workspace, "outside-link"))
  return { root, workspace, outside, original, credential, secret, contents }
}

function binding(fx: ReturnType<typeof makeFixture>, mode: "repair" | "verify"): RepairBinding {
  return {
    repairId: "repair-native-fs",
    worktree: fx.workspace,
    branch: "repair/repair-native-fs",
    repo: fx.workspace,
    baseSha: "abc1234",
    protectedRoot: fx.original,
    mode,
  }
}

function readThroughTool(dir: string, filePath: string, ctx: ReturnType<typeof makeCtx>) {
  return Effect.gen(function* () {
    const info = yield* ReadTool
    const tool = yield* info.init()
    return yield* provideInstance(dir)(tool.execute({ filePath }, ctx).pipe(Effect.exit))
  })
}

function visibleText(exit: Exit.Exit<{ output: string }>): string {
  if (Exit.isSuccess(exit)) return exit.value.output
  const error = Cause.squash(exit.cause)
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error)
}

function expectNoCredentialLeak(text: string, fx: ReturnType<typeof makeFixture>) {
  expect(text).not.toContain(fx.secret)
  expect(text).not.toContain("FAKE-OPENCODE-AUTH-DO-NOT-LEAK")
  for (const line of fx.contents
    .split("\n")
    .map((value) => value.trim())
    .filter((value) => value.length > 2)) {
    expect(text).not.toContain(line)
  }
}

describe("milestone 5 — native ReadTool path boundary", () => {
  for (const mode of ["repair", "verify"] as const) {
    describe(`${mode} mode`, () => {
      it.live(`refuses symlinks to an outside credential file and leaks no content (${mode})`, () =>
        Effect.gen(function* () {
          const fx = makeFixture()
          try {
            const b = binding(fx, mode)
            const ctx = makeCtx({ repairBinding: b })

            for (const target of [
              path.join(fx.workspace, "credentials-link"),
              path.join(fx.workspace, "outside-link"),
            ]) {
              const exit = yield* readThroughTool(fx.workspace, target, ctx)
              expect(Exit.isFailure(exit), `expected ${target} to be refused`).toBe(true)
              const text = visibleText(exit)
              expect(text).toContain("path_outside_worktree")
              expectNoCredentialLeak(text, fx)
            }

            // A normal in-workspace read still works.
            const ok = yield* readThroughTool(fx.workspace, path.join(fx.workspace, "app.ts"), ctx)
            expect(Exit.isSuccess(ok)).toBe(true)
            if (Exit.isSuccess(ok)) expect(ok.value.output).toContain("export const ok = true")
          } finally {
            rmSync(fx.root, { recursive: true, force: true })
          }
        }),
      )

      it.live(`keeps checkRepairToolCall read/grep/glob/list within the workspace (${mode})`, () =>
        Effect.sync(() => {
          const fx = makeFixture()
          try {
            const b = binding(fx, mode)
            const meta = { [REPAIR_METADATA_KEY]: b }
            const linkFile = path.join(fx.workspace, "credentials-link")
            const linkDir = path.join(fx.workspace, "outside-link")

            // read
            expect(checkRepairToolCall(meta, "read", { filePath: path.join(fx.workspace, "app.ts") })).toBeUndefined()
            expect(checkRepairToolCall(meta, "read", { filePath: "app.ts" })).toBeUndefined()
            expect(checkRepairToolCall(meta, "read", { filePath: linkFile })?.code).toBe("path_outside_worktree")
            expect(checkRepairToolCall(meta, "read", { filePath: linkDir })?.code).toBe("path_outside_worktree")
            expect(checkRepairToolCall(meta, "read", { filePath: fx.credential })?.code).toBe("path_outside_worktree")
            expect(checkRepairToolCall(meta, "read", { filePath: "../outside/auth.json" })?.code).toBe(
              "path_outside_worktree",
            )
            expect(checkRepairToolCall(meta, "read", {})?.code).toBe("path_outside_worktree")

            // grep and glob: omitted/relative paths default to the workspace.
            for (const tool of ["grep", "glob"] as const) {
              expect(checkRepairToolCall(meta, tool, { pattern: "x" })).toBeUndefined()
              expect(checkRepairToolCall(meta, tool, { pattern: "x", path: fx.workspace })).toBeUndefined()
              expect(checkRepairToolCall(meta, tool, { pattern: "x", path: "." })).toBeUndefined()
              expect(checkRepairToolCall(meta, tool, { pattern: "x", path: linkFile })?.code).toBe(
                "path_outside_worktree",
              )
              expect(checkRepairToolCall(meta, tool, { pattern: "x", path: linkDir })?.code).toBe(
                "path_outside_worktree",
              )
              expect(checkRepairToolCall(meta, tool, { pattern: "x", path: fx.outside })?.code).toBe(
                "path_outside_worktree",
              )
            }

            // list uses `target`; omitted/relative paths default to the workspace.
            expect(checkRepairToolCall(meta, "list", {})).toBeUndefined()
            expect(checkRepairToolCall(meta, "list", { target: "." })).toBeUndefined()
            expect(checkRepairToolCall(meta, "list", { target: fx.workspace })).toBeUndefined()
            expect(checkRepairToolCall(meta, "list", { target: linkDir })?.code).toBe("path_outside_worktree")
            expect(checkRepairToolCall(meta, "list", { target: linkFile })?.code).toBe("path_outside_worktree")
            expect(checkRepairToolCall(meta, "list", { target: fx.outside })?.code).toBe("path_outside_worktree")
          } finally {
            rmSync(fx.root, { recursive: true, force: true })
          }
        }),
      )
    })
  }

  for (const mode of ["repair", "verify"] as const) {
    it.live(`pins the validated target so a symlink swapped before open cannot leak (${mode})`, () =>
      Effect.sync(() => {
        const fx = makeFixture()
        try {
          const b = binding(fx, mode)

          // 1. The validated file itself is replaced by a symlink to the outside
          //    credential file between validation and the OS open.
          const raceFile = path.join(fx.workspace, "race-file.txt")
          writeFileSync(raceFile, "safe inside\n")
          let firstError = ""
          let firstLeak = ""
          try {
            const handle = openRepairReadFile(b, raceFile, {
              onValidated: (resolved) => {
                expect(resolved).toBe(raceFile)
                unlinkSync(resolved)
                symlinkSync(fx.credential, resolved)
              },
            })
            try {
              const buffer = Buffer.alloc(4096)
              const count = readSync(handle.fd, buffer, 0, buffer.length, 0)
              firstLeak = buffer.subarray(0, count).toString("utf-8")
            } finally {
              closeSync(handle.fd)
            }
          } catch (error) {
            firstError = error instanceof Error ? error.message : String(error)
          }
          expect(firstError).toContain("path_outside_worktree")
          expect(firstLeak).not.toContain(fx.secret)

          // 2. A directory component of the resolved path is replaced by a
          //    symlink to a directory containing an outside file with the same
          //    basename between validation and the OS open.
          const outsideTarget = path.join(fx.outside, "target.txt")
          writeFileSync(outsideTarget, `OUTSIDE-TARGET-${fx.secret}\n`)
          const safeDir = path.join(fx.workspace, "safe-dir")
          mkdirSync(safeDir)
          const safeFile = path.join(safeDir, "target.txt")
          writeFileSync(safeFile, "safe directory target\n")
          let secondError = ""
          let secondLeak = ""
          try {
            const handle = openRepairReadFile(b, safeFile, {
              onValidated: (resolved) => {
                expect(resolved).toBe(safeFile)
                const backup = path.join(fx.workspace, "safe-dir-saved")
                renameSync(safeDir, backup)
                symlinkSync(fx.outside, safeDir)
              },
            })
            try {
              const chunks: Buffer[] = []
              const chunk = Buffer.alloc(4096)
              let position = 0
              while (true) {
                const count = readSync(handle.fd, chunk, 0, chunk.length, position)
                if (count <= 0) break
                chunks.push(Buffer.from(chunk.subarray(0, count)))
                position += count
              }
              secondLeak = Buffer.concat(chunks).toString("utf-8")
            } finally {
              closeSync(handle.fd)
            }
          } catch (error) {
            secondError = error instanceof Error ? error.message : String(error)
          }
          expect(secondError).toContain("path_outside_worktree")
          expect(secondLeak).not.toContain(fx.secret)
        } finally {
          rmSync(fx.root, { recursive: true, force: true })
        }
      }),
    )
  }

  it.live("ordinary (non-repair) ReadTool still reads a symlink target normally", () =>
    Effect.gen(function* () {
      const fx = makeFixture()
      try {
        const exit = yield* readThroughTool(fx.workspace, path.join(fx.workspace, "credentials-link"), makeCtx())
        expect(Exit.isSuccess(exit)).toBe(true)
        if (Exit.isSuccess(exit)) expect(exit.value.output).toContain(fx.secret)
      } finally {
        rmSync(fx.root, { recursive: true, force: true })
      }
    }),
  )
})
