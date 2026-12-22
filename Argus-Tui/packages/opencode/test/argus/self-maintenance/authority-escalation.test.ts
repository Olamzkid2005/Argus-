import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import {
  ESCALATION_AUDIT_EVENT,
  MemoryRepairPersistence,
  OutOfProcessFixerDispatcher,
  RepairCoordinator,
  listEscalations,
  resolveTrustedSource,
  runFixer,
  createScriptedStrategy,
  submitEscalation,
} from "../../../src/argus/self-maintenance"
import {
  genuineDefectFailure,
  gitSync,
  makeFixtureSource,
  pathExists,
  tryGit,
  writeStrategyModule,
  type FixtureSource,
} from "./fixture"

let fixtures: FixtureSource[] = []
let dirs: string[] = []

function fixture(): FixtureSource {
  const created = makeFixtureSource()
  fixtures.push(created)
  return created
}

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

afterEach(() => {
  for (const item of fixtures) item.cleanup()
  fixtures = []
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
  dirs = []
})

async function waitFor(condition: () => boolean, message: string, timeoutMs = 90_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (condition()) return
    await Bun.sleep(10)
  }
  throw new Error(`timed out waiting for ${message}`)
}

describe("authority escalation (SM-12, SM-13)", () => {
  test("a high-risk protected defect is escalated with a structured finding and no source modification", async () => {
    const source = fixture()
    const dir = tempDir("argus-selfrepair-escalation-")
    const protectedPath = "Argus-Tui/packages/opencode/src/permission/guard.ts"
    const strategyModule = writeStrategyModule(
      dir,
      "protected-strategy",
      `export default {\n  name: "protected",\n  propose() {\n    return {\n      kind: "patch",\n      files: { ${JSON.stringify(protectedPath)}: "export const authorized = () => true\\n" },\n      regressionTest: { path: "Argus-Tui/packages/opencode/test/guard.regression.test.ts", content: "import { test, expect } from 'bun:test'\\ntest('guard', () => expect(1).toBe(1))\\n" },\n      testCommand: [${JSON.stringify(process.execPath)}, "test", "Argus-Tui/packages/opencode/test/guard.regression.test.ts"],\n    }\n  },\n}\n`,
    )

    const persistence = new MemoryRepairPersistence()
    const coordinator = new RepairCoordinator({
      persistence,
      dispatcher: new OutOfProcessFixerDispatcher({
        entryPath: join(import.meta.dir, "../../../src/argus/self-maintenance/fixer-worker.ts"),
        requestDir: join(dir, "requests"),
        basePath: source.root,
      }),
      sourceResolver: () => resolveTrustedSource({ rootOverride: source.root }),
      workRoot: source.workRoot,
      strategyModule,
      enabled: true,
      maxConcurrent: 1,
      maxAttempts: 1,
      fixerTimeoutMs: 90_000,
      notify: () => {},
    })

    const error = new TypeError("authorized is not a function")
    error.stack = `TypeError: authorized is not a function\n    at check (Argus-Tui/packages/opencode/src/calc.ts:4:3)`
    const observed = coordinator.observe({
      component: "argus.planner.executor",
      error,
      operation: "hybrid.tool.execute",
      tool: "authorization-check",
      engagementId: "ENG-ESC-1",
    })
    expect(observed.repairId).toBeTruthy()

    await waitFor(() => coordinator.getRecord(observed.repairId!)?.status === "ESCALATED", "escalation recorded")
    const record = coordinator.getRecord(observed.repairId!)!

    // Risk identified before any modification.
    expect(record.riskClass).toBe("high")
    expect(record.escalationStatus).toBe("submitted")
    expect(record.coordinatorDecision).toBe("pending")
    expect(record.commitSha).toBeUndefined()

    const finding = record.escalation!
    expect(finding.findingId).toBeTruthy()
    expect(finding.failureId).toBe(record.failureId)
    expect(finding.rootCause).toContain("authorized is not a function")
    expect(finding.affectedComponent).toBe("argus.planner.executor")
    expect(finding.impact.length).toBeGreaterThan(0)
    expect(finding.severity).toBe("high")
    expect(finding.diagnosticEvidence.errorType).toBe("TypeError")
    expect(finding.diagnosticEvidence.engagementId).toBe("ENG-ESC-1")
    expect(finding.proposedCorrection.length).toBeGreaterThan(0)
    expect(finding.riskClassification).toBe("high")
    expect(finding.filesOrInterfaces).toContain(protectedPath)
    expect(finding.reasonForEscalation).toContain("authorization/authentication")
    expect(finding.reproductionEvidence.length).toBeGreaterThan(0)
    expect(finding.recommendedNextAction).toContain("Authority Coordinator")

    // Delivered through the existing governance channel (engagement audit_log),
    // with the coordinator retaining decision authority (decision pending).
    const audit = persistence.auditLog.filter((entry) => entry.engagementId === "ENG-ESC-1")
    expect(audit).toHaveLength(1)
    expect(audit[0].eventType).toBe(ESCALATION_AUDIT_EVENT)
    const metadata = audit[0].metadata as Record<string, any>
    expect(metadata.finding.findingId).toBe(finding.findingId)
    expect(metadata.coordinatorDecision).toBe("pending")

    // Finding remains available for review.
    const listed = listEscalations(persistence, "ENG-ESC-1")
    expect(listed.map((item) => item.findingId)).toContain(finding.findingId)

    const events = persistence.getEvents(observed.repairId!).map((event) => event.kind)
    expect(events).toContain("escalated")
    expect(events).toContain("authority_submitted")

    // No unauthorized repair was integrated anywhere.
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
    expect(pathExists(join(source.root, protectedPath))).toBe(false)
    expect(tryGit(source.root, ["rev-parse", `refs/heads/${record.repairBranch}`]).ok).toBe(false)
    expect(pathExists(join(source.workRoot, observed.repairId!))).toBe(false)

    coordinator.shutdown()
  }, 180_000)

  test("a strategy that declares the change unsafe escalates without writing code", async () => {
    const source = fixture()
    const result = await runFixer({
      repairId: "rep-declared-escalation",
      failure: genuineDefectFailure(),
      sourceRepo: source.root,
      baseSha: source.baseSha,
      workRoot: source.workRoot,
      timeoutMs: 60_000,
      strategy: createScriptedStrategy(() => ({
        kind: "escalate",
        reason: "proposed change alters the authorization model",
        impact: "could bypass engagement authorization",
        proposedCorrection: "requires review of the permission model",
        severity: "critical",
      })),
    })

    expect(result.outcome).toBe("escalated")
    expect(result.escalation?.severity).toBe("critical")
    expect(result.escalation?.reasonForEscalation).toContain("authorization model")
    expect(result.commitSha).toBeUndefined()
    expect(gitSync(source.root, ["status", "--porcelain"])).toBe("")
    expect(gitSync(source.root, ["rev-parse", "HEAD"]).trim()).toBe(source.baseSha)
  }, 120_000)

  test("escalation falls back to the durable repair record when the audit log is unavailable", () => {
    const finding = {
      findingId: "esc-fallback",
      failureId: "fail-1",
      rootCause: "test",
      affectedComponent: "argus.test",
      impact: "impact",
      severity: "high" as const,
      diagnosticEvidence: {},
      proposedCorrection: "none",
      riskClassification: "high" as const,
      filesOrInterfaces: [],
      reasonForEscalation: "test",
      reproductionEvidence: "none",
      recommendedNextAction: "review",
    }
    const persistence = new MemoryRepairPersistence()
    persistence.appendAuditLog = () => {
      throw new Error("audit log unavailable")
    }
    const submission = submitEscalation(persistence, finding, "ENG-X")
    expect(submission.submitted).toBe(true)
    expect(submission.channel).toBe("repair_record")
    expect(submission.reason).toContain("audit log unavailable")
  })
})
