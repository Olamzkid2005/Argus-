import { describe, expect, test } from "bun:test"
import fs from "fs/promises"
import path from "path"
import { Global } from "@opencode-ai/core/global"
import * as Log from "@opencode-ai/core/util/log"
import { tmpdir } from "../../../fixture/fixture"
import { captureLine, installLogCapture, redactTerminal } from "../../../../src/cli/cmd/tui/util/log-capture"

async function withLogFile(run: (dir: string) => Promise<void>) {
  const previous = Global.Path.log
  const runID = process.env.OPENCODE_RUN_ID
  const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
  await using tmp = await tmpdir()
  Global.Path.log = tmp.path
  process.env.OPENCODE_RUN_ID = `capture-${Math.random()}`
  delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
  await Log.init({ print: false, dev: true, level: "DEBUG" })
  try {
    await run(tmp.path)
  } finally {
    Global.Path.log = previous
    if (runID === undefined) delete process.env.OPENCODE_RUN_ID
    else process.env.OPENCODE_RUN_ID = runID
    if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
  }
}

describe("log capture", () => {
  test("maps console levels and skips renderer frames", () => {
    const seen: { channel: string; level: string; line: string }[] = []
    captureLine("console", "plain info", (entry) => seen.push(entry))
    captureLine("console", "Warning: deprecated flag", (entry) => seen.push(entry))
    captureLine("stderr", "Traceback (most recent call last):", (entry) => seen.push(entry))
    captureLine("stderr", `\u001b[32m${"x".repeat(600)}\u001b[0m`, (entry) => seen.push(entry))

    expect(seen).toHaveLength(3)
    expect(seen[0]).toMatchObject({ channel: "console", level: "info" })
    expect(seen[1]?.level).toBe("warn")
    expect(seen[2]).toMatchObject({ channel: "stderr", level: "error" })
  })

  test("strips control sequences and caps very long lines", () => {
    expect(redactTerminal("\u001b[31mred\u001b[0m")).toBe("red")
    const seen: { line: string }[] = []
    captureLine("stderr", "a".repeat(3000), (entry) => seen.push(entry))
    expect(seen[0]!.line.length).toBeLessThan(2100)
    expect(seen[0]!.line).toContain("chars)")
  })

  test("installed capture writes console and stderr into the log file", async () => {
    await withLogFile(async (dir) => {
      const release = installLogCapture()
      try {
        console.log("hello from console")
        console.error("something exploded")
        process.stderr.write("[planner] LLM suggested 3 phase(s)\n")
        process.stderr.write("[approval] destructive_tools approved=false\n")
      } finally {
        release()
      }
      await Log.flush()
      const text = await fs.readFile(path.join(dir, "dev.log"), "utf8")
      expect(text).toContain("hello from console")
      expect(text).toContain("something exploded")
      expect(text).toContain("LLM suggested 3 phase(s)")
      expect(text).toContain("destructive_tools approved=false")
      expect(text).toContain("service=console")
    })
  })

  test("mirroring stderr invokes the caller's callback exactly once", async () => {
    await withLogFile(async () => {
      const original = process.stderr.write
      const mirrored: string[] = []
      process.stderr.write = ((chunk: any, encoding?: any, callback?: any) => {
        mirrored.push(String(chunk))
        const done = typeof encoding === "function" ? encoding : callback
        if (typeof done === "function") done()
        return true
      }) as typeof process.stderr.write
      let callbacks = 0
      const release = installLogCapture({ mirrorStderr: true })
      try {
        process.stderr.write("mirrored line\n", () => callbacks++)
      } finally {
        release()
        process.stderr.write = original
      }
      expect(mirrored.join("")).toContain("mirrored line")
      expect(callbacks).toBe(1)
    })
  })

  test("print mode output is not swallowed by the capture layer", async () => {
    const previous = Global.Path.log
    await using tmp = await tmpdir()
    Global.Path.log = tmp.path
    await Log.init({ print: true, level: "DEBUG" })
    expect(Log.printMode()).toBe(true)
    const release = installLogCapture()
    const captureWrite = process.stderr.write
    let captured = false
    process.stderr.write = ((..._args: any[]) => {
      captured = true
      return true
    }) as typeof process.stderr.write
    try {
      // The logger must write through its saved binding, not through the
      // capture hook that now owns process.stderr.
      Log.Default.info("print mode line")
    } finally {
      process.stderr.write = captureWrite
      release()
      Global.Path.log = previous
    }
    expect(captured).toBe(false)
  })

  test("release restores the original stderr write", () => {
    const before = process.stderr.write
    const release = installLogCapture()
    expect(process.stderr.write).not.toBe(before)
    release()
    expect(process.stderr.write).toBe(before)
  })

  test("capture does not leak console output to the terminal", async () => {
    await withLogFile(async () => {
      const original = process.stdout.write.bind(process.stdout)
      const written: string[] = []
      process.stdout.write = ((chunk: any) => {
        written.push(String(chunk))
        return true
      }) as typeof process.stdout.write
      const release = installLogCapture()
      try {
        console.log("must not hit the screen")
      } finally {
        release()
        process.stdout.write = original
      }
      expect(written.join("")).not.toContain("must not hit the screen")
    })
  })
})
