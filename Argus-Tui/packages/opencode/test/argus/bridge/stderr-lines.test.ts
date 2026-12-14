import { describe, expect, test } from "bun:test"
import { splitStderrLines, stderrLevel } from "../../../src/argus/shared/stderr-lines"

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

  test("maps tracebacks and failures to error and warnings to warn", () => {
    expect(stderrLevel("Traceback (most recent call last):")).toBe("error")
    expect(stderrLevel("ERROR worker exited with code 1")).toBe("error")
    expect(stderrLevel("Warning: skipped phase recon")).toBe("warn")
    expect(stderrLevel("[planner] selected 3 phases")).toBe("info")
  })
})
