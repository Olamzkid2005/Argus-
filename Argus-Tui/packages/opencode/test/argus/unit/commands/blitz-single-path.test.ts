/**
 * WS9: `/assess` and `/blitz` share one command-level assessment path.
 *
 * `blitzCommand` is a thin adapter setting the Blitz mode; report generation,
 * audit-bundle publication and stdout behaviour come from `assessCommand`.
 * The Blitz bundle keeps its `mode: "blitz"` and `blitz.requests` metadata.
 */
import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test"
import { existsSync, readFileSync, rmSync } from "fs"
import { WorkflowRunner, type WorkflowRunResult } from "../../../../src/argus/workflow-runner"
import { ReportGenerator } from "../../../../src/argus/reporting/generator"
import { StoragePaths } from "../../../../src/argus/storage/paths"

const mockRun = mock<(opts: any) => Promise<WorkflowRunResult>>()
const mockGenerateFromEngagement = mock<(engagementId: string, format: string, store: any, options: any) => string>()
const mockWriteArtifact = mock<(engagementId: string, content: string, format?: string) => string>()

let originalRun: any
let originalGenerateFromEngagement: any
let originalWriteArtifact: any
let originalStderrWrite: typeof process.stderr.write
let stderrText = ""

const makeResult = (engagementId: string): WorkflowRunResult =>
  ({
    allFindings: [],
    findings: [],
    engagementId,
    toolsExecuted: new Set(),
    replanCount: 0,
    success: true,
    degradations: [],
  }) as unknown as WorkflowRunResult

beforeEach(() => {
  originalRun = WorkflowRunner.prototype.run
  originalGenerateFromEngagement = ReportGenerator.prototype.generateFromEngagement
  originalWriteArtifact = ReportGenerator.prototype.writeArtifact
  originalStderrWrite = process.stderr.write

  WorkflowRunner.prototype.run = mockRun as any
  ReportGenerator.prototype.generateFromEngagement = mockGenerateFromEngagement as any
  ReportGenerator.prototype.writeArtifact = mockWriteArtifact as any
  mockRun.mockReset()
  mockGenerateFromEngagement.mockReset()
  mockWriteArtifact.mockReset()
  mockGenerateFromEngagement.mockReturnValue("# Report")
  mockWriteArtifact.mockReturnValue("/tmp/report.md")
  stderrText = ""
  ;(process.stderr as any).write = (chunk: any) => {
    stderrText += String(chunk)
    return true
  }
})

afterEach(() => {
  if (originalRun) WorkflowRunner.prototype.run = originalRun
  if (originalGenerateFromEngagement) ReportGenerator.prototype.generateFromEngagement = originalGenerateFromEngagement
  if (originalWriteArtifact) ReportGenerator.prototype.writeArtifact = originalWriteArtifact
  if (originalStderrWrite) process.stderr.write = originalStderrWrite
})

function bundleOf(engagementId: string): Record<string, any> {
  const path = `${StoragePaths.engagementDir(engagementId)}/audit-bundle.json`
  expect(existsSync(path)).toBe(true)
  return JSON.parse(readFileSync(path, "utf-8")) as Record<string, any>
}

describe("single assessment command path", () => {
  test("/blitz delegates to the shared command and writes Blitz bundle metadata", async () => {
    const id = `eng-blitz-single-${Date.now()}`
    mockRun.mockResolvedValue(makeResult(id))
    try {
      const { blitzCommand } = await import("../../../../src/argus/commands/blitz")
      await blitzCommand("https://example.com", { writeReport: false })

      expect(mockRun).toHaveBeenCalledTimes(1)
      expect(mockRun.mock.calls[0][0].target).toBe("https://example.com")
      expect(mockRun.mock.calls[0][0].blitz).toBe(true)
      expect(mockRun.mock.calls[0][0].useLLM).toBe(true)
      expect(mockGenerateFromEngagement).toHaveBeenCalledTimes(1)
      expect(stderrText).toContain("Blitz report written")
      expect(stderrText).toContain("Blitz audit bundle written")

      const bundle = bundleOf(id)
      expect(bundle.mode).toBe("blitz")
      expect(Array.isArray(bundle.blitz.requests)).toBe(true)
    } finally {
      rmSync(StoragePaths.engagementDir(id), { recursive: true, force: true })
    }
  })

  test("/assess uses the same publisher without Blitz metadata", async () => {
    const id = `eng-assess-single-${Date.now()}`
    mockRun.mockResolvedValue(makeResult(id))
    try {
      const { assessCommand } = await import("../../../../src/argus/commands/assess")
      await assessCommand("https://example.com", { writeReport: false })

      expect(mockRun).toHaveBeenCalledTimes(1)
      expect(mockRun.mock.calls[0][0].blitz).toBeFalsy()
      expect(mockGenerateFromEngagement).toHaveBeenCalledTimes(1)
      expect(stderrText).toContain("Report written")
      expect(stderrText).not.toContain("Blitz report written")

      const bundle = bundleOf(id)
      expect(bundle.mode).toBeUndefined()
      expect(bundle.blitz).toBeUndefined()
    } finally {
      rmSync(StoragePaths.engagementDir(id), { recursive: true, force: true })
    }
  })
})
