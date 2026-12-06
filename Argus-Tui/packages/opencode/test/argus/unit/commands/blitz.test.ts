import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test"
import { WorkflowRunner } from "../../../../src/argus/workflow-runner"
import { ReportGenerator } from "../../../../src/argus/reporting/generator"
import type { WorkflowRunResult } from "../../../../src/argus/workflow-runner"

// Prototype-level mocking keeps this file from leaking a module mock into
// other tests (same approach as commands/assess.test.ts).
const mockRun = mock<(opts: any) => Promise<WorkflowRunResult>>()
const mockGenerateFromEngagement = mock<(engagementId: string, format: string, store: any, options: any) => string>()
const mockWriteArtifact = mock<(engagementId: string, content: string, format?: string) => string>()

let originalRun: any
let originalGenerateFromEngagement: any
let originalWriteArtifact: any

beforeEach(() => {
  originalRun = WorkflowRunner.prototype.run
  originalGenerateFromEngagement = ReportGenerator.prototype.generateFromEngagement
  originalWriteArtifact = ReportGenerator.prototype.writeArtifact

  WorkflowRunner.prototype.run = mockRun as any
  ReportGenerator.prototype.generateFromEngagement = mockGenerateFromEngagement as any
  ReportGenerator.prototype.writeArtifact = mockWriteArtifact as any

  mockRun.mockReset()
  mockGenerateFromEngagement.mockReset()
  mockWriteArtifact.mockReset()
  mockGenerateFromEngagement.mockReturnValue("# Blitz report")
  mockWriteArtifact.mockReturnValue("/tmp/argus/engagements/eng-1/report.md")
})

afterEach(() => {
  if (originalRun) WorkflowRunner.prototype.run = originalRun
  if (originalGenerateFromEngagement) ReportGenerator.prototype.generateFromEngagement = originalGenerateFromEngagement
  if (originalWriteArtifact) ReportGenerator.prototype.writeArtifact = originalWriteArtifact
})

const makeResult = (overrides: Partial<WorkflowRunResult> = {}): WorkflowRunResult =>
  ({
    allFindings: [],
    findings: [],
    engagementId: "eng-1",
    toolsExecuted: new Set(),
    replanCount: 0,
    success: true,
    degradations: [],
    ...overrides,
  }) as unknown as WorkflowRunResult

describe("blitzCommand", () => {
  test("runs the assessment in blitz mode against the same target", async () => {
    mockRun.mockResolvedValue(makeResult())
    const { blitzCommand } = await import("../../../../src/argus/commands/blitz")

    await blitzCommand("https://example.com", { writeReport: false })

    expect(mockRun).toHaveBeenCalledTimes(1)
    const opts = mockRun.mock.calls[0][0]
    expect(opts.target).toBe("https://example.com")
    // The runner receives the blitz execution flag (the request's `mode` is the
    // command-facing spelling; the runner contract is `blitz`).
    expect(opts.blitz).toBe(true)
    expect(opts.blitz).toBe(true)
    // Blitz still plans and reasons with the LLM.
    expect(opts.useLLM).toBe(true)
  })

  test("forwards cancellation and cache options", async () => {
    mockRun.mockResolvedValue(makeResult())
    const { blitzCommand } = await import("../../../../src/argus/commands/blitz")
    const shouldStop = () => false

    await blitzCommand("https://example.com", {
      cacheMode: "no_cache",
      shouldStop,
      writeReport: false,
    })

    const opts = mockRun.mock.calls[0][0]
    expect(opts.cacheMode).toBe("no_cache")
    expect(opts.shouldStop).toBe(shouldStop)
  })

  test("does not print markdown to stdout when writeReport is false", async () => {
    mockRun.mockResolvedValue(
      makeResult({ allFindings: [{ id: "f1" }] as any }),
    )
    const original = process.stdout.write
    let written = ""
    ;(process.stdout as any).write = (chunk: any) => {
      written += String(chunk)
      return true
    }
    try {
      const { blitzCommand } = await import("../../../../src/argus/commands/blitz")
      await blitzCommand("https://example.com", { writeReport: false })
    } finally {
      ;(process.stdout as any).write = original
    }
    expect(written).toBe("")
  })

  test("normalizes a scheme-less target to https:// before launching", async () => {
    mockRun.mockResolvedValue(makeResult())
    const { blitzCommand } = await import("../../../../src/argus/commands/blitz")

    await blitzCommand("lab.example", { writeReport: false })

    expect(mockRun.mock.calls[0][0].target).toBe("https://lab.example")
  })

  test("/assess behaviour is unchanged: assessCommand does not set blitz", async () => {
    mockRun.mockResolvedValue(makeResult())
    const { assessCommand } = await import("../../../../src/argus/commands/assess")

    await assessCommand("https://example.com", { writeReport: false })

    const opts = mockRun.mock.calls[0][0]
    expect(opts.blitz).toBeFalsy()
    expect(opts.useLLM).toBeUndefined()
  })
})
