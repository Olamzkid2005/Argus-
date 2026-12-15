import { describe, expect, test } from "bun:test"
import fs from "fs/promises"
import path from "path"
import { Global } from "@opencode-ai/core/global"
import * as Log from "@opencode-ai/core/util/log"
import { tmpdir } from "../../../../fixture/fixture"
import { VerificationRunner } from "../../../../../src/argus/browser/verifiers/runner"
import type { VerificationScenario, VerifierResult } from "../../../../../src/argus/browser/types"
import { Confidence } from "../../../../../src/argus/planner/types"
import { ProofStatus } from "../../../../../src/argus/shared/types"

const passingScenario: VerificationScenario = {
  name: "test",
  description: "test",
  setup: async () => {},
  execute: async () => {},
  verify: async () => ({
    passed: true,
    confidence: Confidence.HIGH,
    confidenceScore: 0.9,
    evidence: [],
    summary: "ok",
  }),
  collectEvidence: async () => ({
    packageId: "",
    findingId: "",
    screenshots: [],
    requests: [],
    responses: [],
    logs: [],
    createdAt: "",
  }) as any,
}

describe("VerificationRunner", () => {
  test("run() executes setup, execute, verify, collectEvidence in order", async () => {
    const order: string[] = []
    const scenario: VerificationScenario = {
      name: "ordered",
      description: "ordered",
      setup: async () => {
        order.push("setup")
      },
      execute: async () => {
        order.push("execute")
      },
      verify: async () => {
        order.push("verify")
        return {
          passed: true,
          confidence: Confidence.HIGH,
          confidenceScore: 0.9,
          evidence: [],
          summary: "ok",
        }
      },
      collectEvidence: async () => {
        order.push("collectEvidence")
        return {
          packageId: "pkg-1",
          findingId: "f-1",
          screenshots: [],
          requests: [],
          responses: [],
          logs: [],
          createdAt: "",
        } as any
      },
    }
    const runner = new VerificationRunner()
    await runner.run(scenario)
    expect(order).toEqual(["setup", "execute", "verify", "collectEvidence"])
  })

  test("Returns result with evidence array from collectEvidence", async () => {
    const evidence = {
      packageId: "ev-1",
      findingId: "f-1",
      screenshots: ["shot1"],
      requests: [],
      responses: [],
      logs: [],
      artifacts: [],
      packageHash: "",
      createdAt: "2024-01-01",
    }
    const scenario: VerificationScenario = {
      name: "ev-test",
      description: "ev-test",
      setup: async () => {},
      execute: async () => {},
      verify: async () => ({
        passed: true,
        confidence: Confidence.MEDIUM,
        confidenceScore: 0.6,
        evidence: [],
        summary: "verified",
      }),
      collectEvidence: async () => evidence,
    }
    const runner = new VerificationRunner()
    const result = await runner.run(scenario)
    expect(result.evidence).toHaveLength(1)
    expect(result.evidence[0]).toBe(evidence)
    expect(result.passed).toBe(true)
  })

  test("Handles errors by returning failed result with error summary", async () => {
    const scenario: VerificationScenario = {
      name: "error-test",
      description: "error-test",
      setup: async () => {
        throw new Error("Setup failed")
      },
      execute: async () => {},
      verify: async () => ({
        passed: true,
        confidence: Confidence.HIGH,
        confidenceScore: 0.9,
        evidence: [],
        summary: "ok",
      }),
      collectEvidence: async () => ({
        packageId: "",
        findingId: "",
        screenshots: [],
        requests: [],
        responses: [],
        logs: [],
        createdAt: "",
      }) as any,
    }
    const runner = new VerificationRunner()
    const result = await runner.run(scenario)
    expect(result.passed).toBe(false)
    expect(result.confidence).toBe(0)
    expect(result.evidence).toHaveLength(0)
    // The summary names the failing step so "could not verify" is not
    // indistinguishable from a negative (Stage 4.1).
    expect(result.summary).toBe("Verification failed during setup: Setup failed")
    expect(result.proofStatus).toBe(ProofStatus.INCONCLUSIVE)
    expect(result.error).toMatchObject({ step: "setup", message: "Setup failed" })
  })

  test("reports completion after cleanup and names a failed cleanup", async () => {
    const previous = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    await using tmp = await tmpdir()
    Global.Path.log = tmp.path
    process.env.OPENCODE_RUN_ID = `verifier-${Math.random()}`
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    await Log.init({ print: false, dev: true, level: "DEBUG" })
    try {
      const scenario: VerificationScenario = {
        ...passingScenario,
        name: "cleanup-fails",
        cleanup: async () => {
          throw new Error("browser close refused")
        },
      }
      const result = await new VerificationRunner().run(scenario)
      await Log.flush()

      expect(result.cleanup).toMatchObject({ ok: false })
      const text = await fs.readFile(path.join(tmp.path, "dev.log"), "utf8")
      const failedCleanup = text.indexOf("browser verifier cleanup failed")
      const finished = text.indexOf("browser verifier finished")
      // The completion line must come after teardown ran, not before it.
      expect(failedCleanup).toBeGreaterThan(-1)
      expect(finished).toBeGreaterThan(failedCleanup)
      // Structured keys come before the message, so read the whole line.
      const finishedLine = text.split("\n").find((line) => line.includes("browser verifier finished"))
      expect(finishedLine).toContain("cleanup=failed")
      expect(finishedLine).toContain("status=ran")
    } finally {
      Global.Path.log = previous
      if (runID === undefined) delete process.env.OPENCODE_RUN_ID
      else process.env.OPENCODE_RUN_ID = runID
      if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
      else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
    }
  })

  test("logs a cleanup failure reported through cleanupOutcome without a throw", async () => {
    const previous = Global.Path.log
    const runID = process.env.OPENCODE_RUN_ID
    const initialized = process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    await using tmp = await tmpdir()
    Global.Path.log = tmp.path
    process.env.OPENCODE_RUN_ID = `verifier-${Math.random()}`
    delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
    await Log.init({ print: false, dev: true, level: "DEBUG" })
    try {
      const scenario: VerificationScenario = {
        ...passingScenario,
        name: "cleanup-outcome-fails",
        cleanup: async () => {},
        cleanupOutcome: () => ({ ok: false, detail: "browser close refused" }),
      }
      const result = await new VerificationRunner().run(scenario)
      await Log.flush()

      expect(result.cleanup).toMatchObject({ ok: false, detail: "browser close refused" })
      const text = await fs.readFile(path.join(tmp.path, "dev.log"), "utf8")
      const failedCleanup = text.indexOf("browser verifier cleanup failed")
      const finished = text.indexOf("browser verifier finished")
      expect(failedCleanup).toBeGreaterThan(-1)
      expect(finished).toBeGreaterThan(failedCleanup)
      const failedLine = text.split("\n").find((line) => line.includes("browser verifier cleanup failed"))
      expect(failedLine).toContain("browser close refused")
      const finishedLine = text.split("\n").find((line) => line.includes("browser verifier finished"))
      expect(finishedLine).toContain("cleanup=failed")
    } finally {
      Global.Path.log = previous
      if (runID === undefined) delete process.env.OPENCODE_RUN_ID
      else process.env.OPENCODE_RUN_ID = runID
      if (initialized === undefined) delete process.env.OPENCODE_LOG_INITIALIZED_RUN_ID
      else process.env.OPENCODE_LOG_INITIALIZED_RUN_ID = initialized
    }
  })

  test("Handles scenario where verify returns passed=false", async () => {
    const scenario: VerificationScenario = {
      name: "fail-test",
      description: "fail-test",
      setup: async () => {},
      execute: async () => {},
      verify: async () => ({
        passed: false,
        confidence: Confidence.LOW,
        confidenceScore: 0.2,
        evidence: [],
        summary: "verification did not pass",
      }),
      collectEvidence: async () => ({
        packageId: "",
        findingId: "",
        screenshots: [],
        requests: [],
        responses: [],
        logs: [],
        createdAt: "",
      }) as any,
    }
    const runner = new VerificationRunner()
    const result = await runner.run(scenario)
    expect(result.passed).toBe(false)
    expect(result.summary).toBe("verification did not pass")
  })
})
