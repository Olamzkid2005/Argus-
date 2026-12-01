import { describe, expect, test } from "bun:test"
import type { ProgressEvent, ProgressCallback } from "../../../src/argus/shared/progress"

describe("ProgressEvent types", () => {
  test("phase_start event has correct shape", () => {
    const event: ProgressEvent = { type: "phase_start", phaseId: "p1", name: "recon", total: 5, phaseIndex: 0 }
    expect(event.type).toBe("phase_start")
    expect(event.phaseId).toBe("p1")
    expect(event.name).toBe("recon")
    expect(event.total).toBe(5)
    expect(event.phaseIndex).toBe(0)
  })

  test("phase_complete event has correct shape", () => {
    const event: ProgressEvent = { type: "phase_complete", phaseId: "p1", name: "recon", findings: 3, status: "COMPLETED" }
    expect(event.type).toBe("phase_complete")
    expect(event.findings).toBe(3)
  })

  test("phase_error event has error field", () => {
    const event: ProgressEvent = { type: "phase_error", phaseId: "p1", name: "recon", error: "connection failed" }
    expect(event.error).toBe("connection failed")
  })

  test("tool_start event has tool field", () => {
    const event: ProgressEvent = { type: "tool_start", phaseId: "p1", tool: "nuclei" }
    expect(event.tool).toBe("nuclei")
  })

  test("tool_complete event has tool and findings", () => {
    const event: ProgressEvent = { type: "tool_complete", phaseId: "p1", tool: "nuclei", findings: 5 }
    expect(event.findings).toBe(5)
  })

  test("finding event has severity and title", () => {
    const event: ProgressEvent = { type: "finding", phaseId: "p1", severity: "HIGH", title: "SQL injection" }
    expect(event.severity).toBe("HIGH")
    expect(event.title).toBe("SQL injection")
  })

  test("scan_complete event has totalFindings", () => {
    const event: ProgressEvent = { type: "scan_complete", totalFindings: 42 }
    expect(event.totalFindings).toBe(42)
  })

  test("verification_start event has correct shape", () => {
    const event: ProgressEvent = { type: "verification_start", phaseId: "p1", total: 5 }
    expect(event.type).toBe("verification_start")
    expect(event.phaseId).toBe("p1")
    expect(event.total).toBe(5)
  })

  test("verification_progress event has correct shape", () => {
    const event: ProgressEvent = { type: "verification_progress", phaseId: "p1", current: 2, total: 5, findingTitle: "XSS", findingSubtype: "xss" }
    expect(event.current).toBe(2)
    expect(event.total).toBe(5)
    expect(event.findingTitle).toBe("XSS")
    expect(event.findingSubtype).toBe("xss")
  })

  test("verification_progress event works without optional fields", () => {
    const event: ProgressEvent = { type: "verification_progress", phaseId: "p1", current: 1, total: 3 }
    expect(event.current).toBe(1)
    expect(event.total).toBe(3)
    expect(event.findingTitle).toBeUndefined()
  })

  test("verification_complete event has correct shape", () => {
    const event: ProgressEvent = { type: "verification_complete", phaseId: "p1", passed: 3, failed: 1, total: 4 }
    expect(event.passed).toBe(3)
    expect(event.failed).toBe(1)
    expect(event.total).toBe(4)
  })

  test("ProgressCallback is assignable", () => {
    const cb: ProgressCallback = (event: ProgressEvent) => {
      if (event.type === "scan_complete") {
        expect(event.totalFindings).toBeGreaterThanOrEqual(0)
      }
    }
    cb({ type: "scan_complete", totalFindings: 10 })
  })
})

describe("scan_complete reports retained findings, not raw observations", () => {
  test("the CLI line names both numbers when they differ", async () => {
    const { cliProgress } = await import("../../../src/argus/commands/progress")
    const written: string[] = []
    const original = process.stderr.write.bind(process.stderr)
    ;(process.stderr as any).write = (chunk: string) => { written.push(String(chunk)); return true }
    try {
      cliProgress({ type: "scan_complete", totalFindings: 92, observations: 27132 })
    } finally {
      ;(process.stderr as any).write = original
    }
    const text = written.join("")
    // A run that kept 92 findings out of 27,132 observations must not announce
    // 27,132 as its finding count.
    expect(text).toContain("92 total finding(s)")
    expect(text).toContain("27132 observation(s)")
  })

  test("a run with no rollup prints one number", async () => {
    const { cliProgress } = await import("../../../src/argus/commands/progress")
    const written: string[] = []
    const original = process.stderr.write.bind(process.stderr)
    ;(process.stderr as any).write = (chunk: string) => { written.push(String(chunk)); return true }
    try {
      cliProgress({ type: "scan_complete", totalFindings: 7, observations: 7 })
    } finally {
      ;(process.stderr as any).write = original
    }
    const text = written.join("")
    expect(text).toContain("7 total finding(s)")
    expect(text).not.toContain("observation(s)")
  })
})
