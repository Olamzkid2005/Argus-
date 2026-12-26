import { beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { WorkflowRunOptions, WorkflowRunResult } from "../../../../src/argus/workflow-runner"
import { isAssessmentRunning, requestAssessmentStop, runTuiAssessment } from "../../../../src/argus/tui/assessment-run"
import { getScanState, resetScan } from "../../../../src/argus/tui/scan-store"

function result(overrides: Partial<WorkflowRunResult> = {}): WorkflowRunResult {
  return {
    engagementId: "ENG-1",
    findings: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    durationMs: 0,
    success: true,
    allFindings: [],
    ...overrides,
  }
}

beforeEach(() => resetScan())

describe("runTuiAssessment", () => {
  test("streams structured progress into the scan store", async () => {
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-7", target: options.target, created: true })
        await options.onProgress?.({ type: "phase_start", phaseId: "phase-0", name: "recon", total: 2, phaseIndex: 0 })
        await options.onProgress?.({
          type: "phase_complete",
          phaseId: "phase-0",
          name: "recon",
          findings: 2,
          status: "COMPLETED",
        })
        await options.onProgress?.({ type: "scan_complete", totalFindings: 2 })
        return result({ engagementId: "ENG-7", findings: 2 })
      },
    }

    const outcome = await runTuiAssessment(
      { target: "https://lab.example", model: "openai/gpt-4o-mini" },
      { runner, navigate: false },
    )

    const state = getScanState()
    expect(outcome.status).toBe("completed")
    expect(outcome.engagementId).toBe("ENG-7")
    expect(state.engagementId).toBe("ENG-7")
    expect(state.target).toBe("https://lab.example")
    expect(state.phases).toHaveLength(1)
    expect(state.phases[0]!.name).toBe("recon")
    expect(state.phases[0]!.status).toBe("completed")
    expect(state.totalFindings).toBe(2)
    expect(state.status).toBe("completed")
    expect(state.llmPlanningModel).toBe("openai/gpt-4o-mini")
  })

  test("prints a completion line so a clean run is observable", async () => {
    // A fully successful run used to print nothing at all: the dashboard said
    // COMPLETED while the transcript stopped at the last phase, so the Gate A
    // harness (and any operator) waited forever for a terminal marker.
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-10", target: options.target, created: true })
        return result({ engagementId: "ENG-10", findings: 3, high: 1, medium: 2 })
      },
    }

    const outcome = await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })

    const log = getScanState().log.join("\n")
    expect(outcome.status).toBe("completed")
    expect(log).toContain("Assessment complete")
    expect(log).toContain("3 finding(s)")
  })

  test("routes plain progress strings to the scan log", async () => {
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-8", target: options.target, created: true })
        await options.onProgress?.("✓ Engagement created")
        return result({ engagementId: "ENG-8" })
      },
    }

    await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })
    expect(getScanState().log).toContain("✓ Engagement created")
  })

  test("marks the scan failed when the run fails", async () => {
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-9", target: options.target, created: true })
        return result({ engagementId: "ENG-9", success: false, error: "worker crashed" })
      },
    }

    const outcome = await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })
    expect(outcome.status).toBe("failed")
    expect(getScanState().status).toBe("failed")
    expect(getScanState().log.join("\n")).toContain("worker crashed")
  })

  test("marks the scan failed when the service throws", async () => {
    const runner = {
      async run(): Promise<WorkflowRunResult> {
        throw new Error("worker refused to start")
      },
    }

    await expect(runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })).rejects.toThrow(
      "worker refused to start",
    )
    expect(getScanState().status).toBe("failed")
    expect(getScanState().log.join("\n")).toContain("worker refused to start")
  })

  test("a late failure wins over an emitted scan_complete", async () => {
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-10", target: options.target, created: true })
        await options.onProgress?.({ type: "scan_complete", totalFindings: 1 })
        return result({ engagementId: "ENG-10", success: false, error: "late failure" })
      },
    }

    await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })
    expect(getScanState().status).toBe("failed")
  })

  test("reports partial coverage when a phase errors but the run succeeds", async () => {
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-11", target: options.target, created: true })
        await options.onProgress?.({ type: "phase_error", phaseId: "phase-0", name: "recon", error: "tool timeout" })
        return result({ engagementId: "ENG-11", success: true })
      },
    }

    const outcome = await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })
    expect(outcome.status).toBe("partial")
    expect(getScanState().status).toBe("partial")
  })

  test("reports a degraded run as partial with a degraded-step transcript line", async () => {
    // The runner tolerates skipped/failed phases and records them in
    // `degradations`; the TUI must not then show a clean pass. No phase_error
    // event is emitted here, so the status can only come from the result.
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-15", target: options.target, created: true })
        await options.onProgress?.("⚠ Degraded (phase-failed) — recon failed and was skipped")
        return result({
          engagementId: "ENG-15",
          findings: 1,
          degradations: [
            "capability-missing: reporting (no installed tool for report_generation)",
            "phase-failed: recon failed and was skipped",
          ],
        })
      },
    }

    const written: string[] = []
    const originalWrite = process.stderr.write
    process.stderr.write = ((chunk: string | Uint8Array) => {
      written.push(String(chunk))
      return true
    }) as typeof process.stderr.write

    let outcome: Awaited<ReturnType<typeof runTuiAssessment>>
    try {
      outcome = await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })
    } finally {
      process.stderr.write = originalWrite
    }

    expect(outcome.status).toBe("partial")
    expect(getScanState().status).toBe("partial")
    const log = getScanState().log.join("\n")
    expect(log).toContain("Assessment finished with 2 degraded step(s)")
    expect(log).toContain("Assessment finished with partial coverage")
    expect(written.join("")).toContain("partial coverage (2 degraded step(s))")
  })

  test("reports a stopped run without claiming success", async () => {
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-12", target: options.target, created: true })
        return result({ engagementId: "ENG-12", success: false, stopped: true })
      },
    }

    const outcome = await runTuiAssessment({ target: "https://lab.example" }, { runner, navigate: false })
    expect(outcome.status).toBe("stopped")
    expect(getScanState().status).toBe("stopped")
  })

  test("a duplicate submission joins the in-flight run instead of launching twice", async () => {
    let runs = 0
    let release!: () => void
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const runner = {
      async run(options: WorkflowRunOptions) {
        runs++
        options.onEngagement?.({ id: "ENG-13", target: options.target, created: true })
        await gate
        return result({ engagementId: "ENG-13" })
      },
    }

    const first = runTuiAssessment({ target: "https://dup.example" }, { runner, navigate: false })
    const second = runTuiAssessment({ target: "https://dup.example" }, { runner, navigate: false })

    expect(second).toBe(first)
    release()
    await Promise.all([first, second])
    expect(runs).toBe(1)
  })

  test("a stop request is visible to the runner and cleared after the run", async () => {
    let observed = false
    const runner = {
      async run(options: WorkflowRunOptions) {
        options.onEngagement?.({ id: "ENG-14", target: options.target, created: true })
        expect(isAssessmentRunning("https://stop.example")).toBe(true)
        expect(requestAssessmentStop("https://stop.example")).toBe(true)
        observed = options.shouldStop?.() ?? false
        return result({ engagementId: "ENG-14", success: false, stopped: true })
      },
    }

    await runTuiAssessment({ target: "https://stop.example" }, { runner, navigate: false })
    expect(observed).toBe(true)
    expect(isAssessmentRunning("https://stop.example")).toBe(false)
  })

  test("/assess awaits the session-binding callback before the run proceeds", async () => {
    // Isolate: registerRunEngagement writes to the Python store, so point it at
    // a throwaway db rather than the operator's real one.
    const scratch = mkdtempSync(join(tmpdir(), "argus-assess-bind-"))
    const savedSpecDb = process.env.ARGUS_SPEC_DB
    process.env.ARGUS_SPEC_DB = join(scratch, "assessments.db")
    let bound = false
    const runner = {
      async run(options: WorkflowRunOptions) {
        await options.onEngagement?.({ id: "ENG-21", target: options.target, created: true })
        // The callback was awaited before the runner got past the boundary.
        expect(bound).toBe(true)
        return result({ engagementId: "ENG-21" })
      },
    }
    await runTuiAssessment(
      { target: "https://bind.example" },
      {
        runner,
        navigate: false,
        onEngagement: async () => {
          await new Promise((r) => setTimeout(r, 25))
          bound = true
        },
      },
    )
    if (savedSpecDb === undefined) delete process.env.ARGUS_SPEC_DB
    else process.env.ARGUS_SPEC_DB = savedSpecDb
    rmSync(scratch, { recursive: true, force: true })
  })

  test("/assess propagates a binding persistence failure instead of continuing", async () => {
    const scratch = mkdtempSync(join(tmpdir(), "argus-assess-bindfail-"))
    const savedSpecDb = process.env.ARGUS_SPEC_DB
    process.env.ARGUS_SPEC_DB = join(scratch, "assessments.db")
    let ranAfterBind = false
    const runner = {
      async run(options: WorkflowRunOptions) {
        await options.onEngagement?.({ id: "ENG-22", target: options.target, created: true })
        ranAfterBind = true
        return result({ engagementId: "ENG-22" })
      },
    }
    await expect(
      runTuiAssessment(
        { target: "https://bindfail.example" },
        {
          runner,
          navigate: false,
          onEngagement: async () => {
            throw new Error("session update failed: 400")
          },
        },
      ),
    ).rejects.toThrow(/session update failed/)
    expect(ranAfterBind).toBe(false)
    if (savedSpecDb === undefined) delete process.env.ARGUS_SPEC_DB
    else process.env.ARGUS_SPEC_DB = savedSpecDb
    rmSync(scratch, { recursive: true, force: true })
  })

  test("assessment modules never reference the coding agent", async () => {
    const sources = ["assessment/service.ts", "tui/assessment-run.ts"]
    for (const source of sources) {
      const text = await Bun.file(new URL(`../../../../src/argus/${source}`, import.meta.url)).text()
      expect(text).not.toContain("sdk.client.session.prompt")
      expect(text).not.toContain("sdk.client")
    }

    const prompt = await Bun.file(
      new URL("../../../../src/cli/cmd/tui/component/prompt/index.tsx", import.meta.url),
    ).text()
    expect(prompt).toContain("runTuiAssessment")
    expect(prompt).not.toContain("formatFindingsSummary")
    expect(prompt).not.toContain("store.createEngagement")
  })
})
