import { afterEach, describe, expect, test } from "bun:test"

import {
  MemoryRepairPersistence,
  RepairCoordinator,
  buildRepairLesson,
  isVerifiedRepair,
  recordRepairLesson,
  resolveTrustedSource,
  type FixerDispatcher,
  type FixerResult,
  type RepairRecord,
  type SpecRunner,
} from "../../../src/argus/self-maintenance"
import { makeFixtureSource, type FixtureSource } from "./fixture"

function verifiedRecord(overrides: Partial<RepairRecord> = {}): RepairRecord {
  return {
    id: "rep-lesson-1",
    failureId: "fail-lesson-1",
    fingerprint: "fp-lesson",
    engagementId: "ENG-LESSON",
    component: "argus.planner.executor",
    errorType: "TypeError",
    status: "AWAITING_INTEGRATION",
    rootCause: "add() subtracts instead of adding",
    riskClass: "low",
    changedFiles: ["Argus-Tui/packages/opencode/src/calc.ts"],
    regressionTests: ["Argus-Tui/packages/opencode/test/calc.regression.test.ts"],
    verification: {
      reproduced: true,
      reproduction: { command: "bun test calc.regression.test.ts", failedBefore: true, passedAfter: true },
      checks: [{ name: "regression-test", command: "bun test calc.regression.test.ts", exitCode: 0, passed: true }],
    },
    commitSha: "abc123def4567890",
    baseSha: "base000",
    repairBranch: "repair/self-maintenance-rep-lesson-1",
    occurrences: 1,
    attempts: 1,
    createdAt: 1,
    updatedAt: 2,
    ...overrides,
  }
}

const savedSpec = process.env.ARGUS_REPAIR_SPEC
const savedIi = process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE
const savedShare = process.env.ARGUS_REPAIR_SHARE_KNOWLEDGE
const savedFakeProviderKey = process.env.FAKE_PROVIDER_API_KEY

afterEach(() => {
  for (const [key, value] of [
    ["ARGUS_REPAIR_SPEC", savedSpec],
    ["ARGUS_FF_INCREMENTAL_INTELLIGENCE", savedIi],
    ["ARGUS_REPAIR_SHARE_KNOWLEDGE", savedShare],
    ["FAKE_PROVIDER_API_KEY", savedFakeProviderKey],
  ] as const) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
})

describe("knowledge reuse governance (SM-16, SM-17)", () => {
  test("only a verified repair produces a lesson", () => {
    expect(isVerifiedRepair(verifiedRecord())).toBe(true)
    expect(buildRepairLesson(verifiedRecord())?.commitSha).toBe("abc123def4567890")

    for (const status of ["FAILED", "REJECTED", "ESCALATED", "UNCONFIRMED", "CANCELLED"] as const) {
      const record = verifiedRecord({ status, commitSha: undefined })
      expect(isVerifiedRepair(record)).toBe(false)
      expect(buildRepairLesson(record)).toBeNull()
    }

    // Verification evidence is required: a verified status alone is not enough.
    expect(isVerifiedRepair(verifiedRecord({ verification: undefined }))).toBe(false)
    expect(
      isVerifiedRepair(
        verifiedRecord({
          verification: {
            reproduced: true,
            checks: [{ name: "regression-test", command: "x", exitCode: 0, passed: true }],
            rejectedReason: "rejected",
          },
        }),
      ),
    ).toBe(false)
    expect(
      isVerifiedRepair(
        verifiedRecord({
          verification: {
            reproduced: true,
            checks: [{ name: "existing", command: "x", exitCode: 1, passed: false }],
          },
        }),
      ),
    ).toBe(false)
    // A lesson requires an engagement scope (tenant) to stay isolated.
    expect(buildRepairLesson(verifiedRecord({ engagementId: undefined }))).toBeNull()
  })

  test("verified lesson is recorded through the existing SPEC CLI boundary with redacted content", async () => {
    process.env.ARGUS_REPAIR_SPEC = "1"
    delete process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE
    delete process.env.ARGUS_REPAIR_SHARE_KNOWLEDGE

    const fakeProviderKeyValue = ["provider", "secret", "value"].join("-")
    process.env.FAKE_PROVIDER_API_KEY = fakeProviderKeyValue
    const calls: Array<{ command: string[]; cwd: string; env: NodeJS.ProcessEnv }> = []
    const runner: SpecRunner = async (command, options) => {
      calls.push({ command, cwd: options.cwd, env: options.env })
      return { exitCode: 0, stdout: "{}", stderr: "" }
    }
    const fakeSecret = ["sk", "lesson", "fake", "0000000000"].join("-")
    const record = verifiedRecord({
      rootCause: `wrong operator; leaked header ${["Author", "ization"].join("")}: Bearer ${fakeSecret}`,
    })
    const result = await recordRepairLesson(record, { runner })
    expect(result.specRecorded).toBe(true)
    expect(result.incrementalEligible).toBe(false)
    expect(result.incrementalSubmitted).toBe(false)
    expect(calls).toHaveLength(1)
    const command = calls[0].command
    expect(command.slice(1, 5)).toEqual(["-m", "cli.main", "spec", "remember"])
    expect(command).toContain("--engagement-id")
    expect(command[command.indexOf("--engagement-id") + 1]).toBe("ENG-LESSON")
    expect(command).toContain("--json")
    expect(command.join(" ")).not.toContain(fakeSecret)
    expect(command[command.indexOf("--meaning") + 1]).toContain("Root cause")
    expect(calls[0].cwd.endsWith("argus-workers")).toBe(true)
    // The runner receives an allowlisted environment: no provider secrets,
    // while basic runtime variables are preserved.
    expect(calls[0].env.FAKE_PROVIDER_API_KEY).toBeUndefined()
    expect(Object.values(calls[0].env)).not.toContain(fakeProviderKeyValue)
    if (process.env.PATH !== undefined) expect(calls[0].env.PATH).toBe(process.env.PATH)
    if (process.env.HOME !== undefined) expect(calls[0].env.HOME).toBe(process.env.HOME)
  })

  test("cross-engagement eligibility follows the existing Incremental Intelligence governance and never bypasses accumulation", async () => {
    process.env.ARGUS_REPAIR_SPEC = "1"
    process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE = "1"
    process.env.ARGUS_REPAIR_SHARE_KNOWLEDGE = "1"
    const runner: SpecRunner = async () => ({ exitCode: 0, stdout: "{}", stderr: "" })
    const result = await recordRepairLesson(verifiedRecord(), { runner })
    expect(result.specRecorded).toBe(true)
    expect(result.incrementalEligible).toBe(true)
    expect(result.incrementalSubmitted).toBe(false)
    expect(result.reason).toContain("existing Incremental Intelligence gate")

    process.env.ARGUS_FF_INCREMENTAL_INTELLIGENCE = "0"
    const disabled = await recordRepairLesson(verifiedRecord(), { runner })
    expect(disabled.incrementalEligible).toBe(false)
  })

  test("knowledge recording degrades safely on failures and configuration", async () => {
    process.env.ARGUS_REPAIR_SPEC = "1"
    const failing: SpecRunner = async () => ({ exitCode: 1, stdout: "", stderr: "tenant unresolved" })
    const failed = await recordRepairLesson(verifiedRecord(), { runner: failing })
    expect(failed.specRecorded).toBe(false)
    expect(failed.reason).toContain("tenant unresolved")

    const throwing: SpecRunner = async () => {
      throw new Error("python missing")
    }
    const thrown = await recordRepairLesson(verifiedRecord(), { runner: throwing })
    expect(thrown.specRecorded).toBe(false)
    expect(thrown.reason).toContain("python missing")

    process.env.ARGUS_REPAIR_SPEC = "0"
    const disabled = await recordRepairLesson(verifiedRecord(), {
      runner: async () => ({ exitCode: 0, stdout: "", stderr: "" }),
    })
    expect(disabled.specRecorded).toBe(false)
    expect(disabled.reason).toContain("disabled")

    const unverified = await recordRepairLesson(verifiedRecord({ status: "FAILED", commitSha: undefined }), {
      runner: async () => ({ exitCode: 0, stdout: "", stderr: "" }),
    })
    expect(unverified.specRecorded).toBe(false)
    expect(unverified.reason).toContain("not verified")
  })

  test("the coordinator records knowledge only after a verified repair", async () => {
    const source = makeFixtureSource()
    const fixtures: FixtureSource[] = [source]
    try {
      const recorded: RepairRecord[] = []
      let resolveOuter: ((result: FixerResult) => void) | undefined
      const dispatcher: FixerDispatcher = {
        dispatch: () => ({
          promise: new Promise<FixerResult>((resolve) => {
            resolveOuter = resolve
          }),
          cancel: () => {},
        }),
      }
      const coordinator = new RepairCoordinator({
        persistence: new MemoryRepairPersistence(),
        dispatcher,
        sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
        workRoot: source.workRoot,
        enabled: true,
        maxConcurrent: 1,
        maxAttempts: 1,
        notify: () => {},
        knowledgeRecorder: (record) => {
          recorded.push(record)
        },
      })
      const error = new TypeError("add is not a function")
      error.stack = "TypeError: add is not a function\n    at add (Argus-Tui/packages/opencode/src/calc.ts:2:10)"
      const observed = coordinator.observe({ component: "argus.planner.executor", error, engagementId: "ENG-LESSON" })
      const deadline = Date.now() + 10_000
      while (Date.now() < deadline && !resolveOuter) await Bun.sleep(5)
      resolveOuter!({
        outcome: "verified",
        rootCause: "wrong operator",
        riskClass: "low",
        changedFiles: ["Argus-Tui/packages/opencode/src/calc.ts"],
        regressionTests: ["Argus-Tui/packages/opencode/test/calc.regression.test.ts"],
        verification: {
          reproduced: true,
          reproduction: { command: "bun test", failedBefore: true, passedAfter: true },
          checks: [{ name: "regression-test", command: "bun test", exitCode: 0, passed: true }],
        },
        commitSha: "c0ffee",
        repairBranch: "repair/self-maintenance-test",
      })
      while (Date.now() < deadline && coordinator.getRecord(observed.repairId!)?.status !== "AWAITING_INTEGRATION") {
        await Bun.sleep(5)
      }
      expect(coordinator.getRecord(observed.repairId!)?.status).toBe("AWAITING_INTEGRATION")
      expect(recorded).toHaveLength(1)
      expect(recorded[0].commitSha).toBe("c0ffee")
      expect(recorded[0].engagementId).toBe("ENG-LESSON")

      coordinator.shutdown()
    } finally {
      for (const item of fixtures) item.cleanup()
    }
  })
})
