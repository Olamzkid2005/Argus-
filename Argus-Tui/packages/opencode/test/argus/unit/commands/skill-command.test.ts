/**
 * `argus skill verify` must fail the process on a failed integrity check in
 * both output modes: `--json` changes the rendering, not the verdict. Scripts
 * and CI gate on the exit code, so a `{"ok": false}` payload exiting 0 is a
 * silent pass where a broken library should stop the pipeline.
 */

import { describe, expect, test } from "bun:test"

import { skillCommand, skillCommandExitCode } from "../../../../src/argus/commands/skill"

describe("skillCommandExitCode", () => {
  test("human output: OK exits 0, FAILED exits 1", () => {
    expect(skillCommandExitCode("verify", "Skill library integrity: OK\n", {})).toBe(0)
    expect(skillCommandExitCode("verify", "Skill library integrity: FAILED\n", {})).toBe(1)
  })

  test("JSON output follows the report's own verdict", () => {
    expect(skillCommandExitCode("verify", JSON.stringify({ ok: true }, null, 2), { json: true })).toBe(0)
    expect(skillCommandExitCode("verify", JSON.stringify({ ok: false }, null, 2), { json: true })).toBe(1)
  })

  test("unparseable JSON output is a failure, not a silent pass", () => {
    expect(skillCommandExitCode("verify", "not json", { json: true })).toBe(1)
  })

  test("other actions never fail the process", () => {
    expect(skillCommandExitCode("list", "", {})).toBe(0)
    expect(skillCommandExitCode("list", "[]", { json: true })).toBe(0)
  })

  test("a real verify run reports its verdict through the exit code in both modes", async () => {
    const json = await skillCommand("verify", [], { json: true })
    const report = JSON.parse(json) as { ok: boolean }
    expect(skillCommandExitCode("verify", json, { json: true })).toBe(report.ok ? 0 : 1)

    const human = await skillCommand("verify", [], {})
    expect(skillCommandExitCode("verify", human, {})).toBe(report.ok ? 0 : 1)
    expect(human.startsWith(report.ok ? "Skill library integrity: OK" : "Skill library integrity: FAILED")).toBe(true)
  })
})
