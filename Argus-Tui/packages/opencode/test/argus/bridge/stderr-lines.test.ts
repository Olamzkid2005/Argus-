import { describe, expect, test } from "bun:test"
import { splitStderrLines, stderrLevel, StderrLineSplitter } from "../../../src/argus/shared/stderr-lines"

describe("worker stderr lines", () => {
  test("keeps a partial line until its newline arrives", () => {
    const first = splitStderrLines("", "Traceback (most recent call las")
    expect(first.lines).toEqual([])
    expect(first.carry).toBe("Traceback (most recent call las")

    const second = splitStderrLines(first.carry, "t):\nValueError: nope\n")
    expect(second.lines).toEqual(["Traceback (most recent call last):", "ValueError: nope"])
    expect(second.carry).toBe("")
  })

  test("emits complete lines from one chunk and drops blank ones", () => {
    const split = splitStderrLines("", "a\n\nb\r\n")
    expect(split.lines).toEqual(["a", "b"])
    expect(split.carry).toBe("")
  })

  test("decodes a UTF-8 character split across chunks without corruption", () => {
    const splitter = new StderrLineSplitter()
    const bytes = Buffer.from("caf\u00e9 worker\n", "utf8")
    // Cut inside the two-byte encoding of e-acute.
    expect(splitter.push(bytes.subarray(0, 4))).toEqual([])
    expect(splitter.push(bytes.subarray(4))).toEqual(["caf\u00e9 worker"])
  })

  test("flushes the final unterminated line exactly once", () => {
    const splitter = new StderrLineSplitter()
    expect(splitter.push("Traceback (most recent call last):\nValueError: no")).toEqual([
      "Traceback (most recent call last):",
    ])
    expect(splitter.flush()).toEqual(["ValueError: no"])
    expect(splitter.flush()).toEqual([])
    expect(splitter.push("late")).toEqual([])
  })

  test("maps tracebacks and failures to error and warnings to warn", () => {
    expect(stderrLevel("Traceback (most recent call last):")).toBe("error")
    expect(stderrLevel("ERROR worker exited with code 1")).toBe("error")
    expect(stderrLevel("Warning: skipped phase recon")).toBe("warn")
    expect(stderrLevel("[planner] selected 3 phases")).toBe("info")
  })
})
