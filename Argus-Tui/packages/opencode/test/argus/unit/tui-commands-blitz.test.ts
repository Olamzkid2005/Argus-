import { afterEach, describe, expect, it } from "bun:test"
import type { AssessmentRequest } from "../../../src/argus/assessment/service"
import { findArgusTuiCommand, getArgusTuiCommands, setAssessmentLauncher } from "../../../src/argus/tui-commands"
import type { TuiAssessmentOutcome } from "../../../src/argus/tui/assessment-run"

function outcome(overrides: { success?: boolean; error?: string; degradations?: string[] } = {}): TuiAssessmentOutcome {
  return {
    result: {
      success: overrides.success ?? true,
      error: overrides.error,
      degradations: overrides.degradations ?? [],
    },
  } as unknown as TuiAssessmentOutcome
}

describe("/blitz command registration and dispatch", () => {
  afterEach(() => setAssessmentLauncher(undefined))

  it("is registered as a target-taking slash command", () => {
    const blitz = getArgusTuiCommands().find((command) => command.name === "blitz")
    expect(blitz).toBeDefined()
    expect(blitz!.slashes).toContain("blitz")
    expect(blitz!.needsTarget).toBe(true)
    expect(findArgusTuiCommand("blitz")).toBe(blitz)
  })

  it("launches the shared assessment service in blitz mode", async () => {
    const calls: AssessmentRequest[] = []
    setAssessmentLauncher(async (request) => {
      calls.push(request)
      return outcome()
    })

    const output = await findArgusTuiCommand("blitz")!.handler("https://lab.example --refresh-cache")

    expect(calls).toHaveLength(1)
    expect(calls[0]).toMatchObject({
      target: "https://lab.example",
      mode: "blitz",
      cacheMode: "refresh",
    })
    expect(output).toContain("Blitz assessment completed")
  })

  it("never launches without a target", async () => {
    let launched = false
    setAssessmentLauncher(async () => {
      launched = true
      return outcome()
    })

    const output = await findArgusTuiCommand("blitz")!.handler("")

    expect(launched).toBe(false)
    expect(output).toContain("Usage: /blitz")
  })

  it("surfaces a degraded adaptive orchestration instead of a clean success line", async () => {
    setAssessmentLauncher(async () =>
      outcome({ degradations: ["recon: Blitz planning unavailable", "scanning: Blitz planning unavailable"] }),
    )

    const output = await findArgusTuiCommand("blitz")!.handler("https://lab.example")

    expect(output).toContain("2 degraded step")
    expect(output).toContain("Blitz planning unavailable")
  })

  it("/assess still dispatches assess mode and keeps its own wording", async () => {
    const calls: AssessmentRequest[] = []
    setAssessmentLauncher(async (request) => {
      calls.push(request)
      return outcome()
    })

    const output = await findArgusTuiCommand("assess")!.handler("https://lab.example")

    expect(calls[0]!.mode).toBe("assess")
    expect(output).toContain("Assessment completed")
    expect(output).not.toContain("Blitz")
  })

  it("appears in /help next to /assess", async () => {
    setAssessmentLauncher(async () => outcome())
    const help = await findArgusTuiCommand("help")!.handler("")
    expect(help).toContain("/blitz <target>")
  })

  it("/blitz passes the engagement-binding hook to the assessment launcher", async () => {
    const bound: Array<{ id: string; target: string; source?: string }> = []
    let receivedOnEngagement: ((engagement: { id: string; target: string }) => void | Promise<void>) | undefined
    setAssessmentLauncher(async (_request, options) => {
      receivedOnEngagement = options?.onEngagement as typeof receivedOnEngagement
      return outcome()
    })
    await findArgusTuiCommand("blitz")!.handler("https://lab.example", {
      sessionID: "ses_1",
      bindEngagement: async (engagementId, target, source) => {
        bound.push({ id: engagementId, target, source })
      },
    })
    expect(receivedOnEngagement).toBeDefined()
    await receivedOnEngagement!({ id: "ENG-1-1", target: "https://lab.example" })
    expect(bound).toEqual([{ id: "ENG-1-1", target: "https://lab.example", source: "blitz" }])
  })
})
