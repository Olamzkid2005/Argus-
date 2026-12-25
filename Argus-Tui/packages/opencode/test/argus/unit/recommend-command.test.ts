import { describe, it, expect } from "bun:test"

import {
  parseRecommendArgs,
  recommendCommand,
  formatRecommendResult,
} from "../../../src/argus/commands/recommend"
import {
  formatReconcileResult,
  reconcileCommand,
} from "../../../src/argus/commands/reconcile"

describe("recommend command parsing", () => {
  it("parses engagement id, objective and flags", () => {
    const parsed = parseRecommendArgs(
      "ENG-001 follow up on /admin --source discovery --source-id disc-1 --capability api_scanning,xss_detection --target https://example.com/admin --priority 5 --verify",
    )
    expect(parsed.error).toBeUndefined()
    expect(parsed.engagementId).toBe("ENG-001")
    expect(parsed.options?.objective).toBe("follow up on /admin")
    expect(parsed.options?.source).toBe("discovery")
    expect(parsed.options?.sourceId).toBe("disc-1")
    expect(parsed.options?.capabilities).toEqual(["api_scanning", "xss_detection"])
    expect(parsed.options?.target).toBe("https://example.com/admin")
    expect(parsed.options?.priority).toBe(5)
    expect(parsed.options?.completion).toEqual({ verificationRequired: true })
  })

  it("returns a usage error when the objective is missing", () => {
    expect(parseRecommendArgs("   ").error).toContain("Usage: /recommend")
    expect(parseRecommendArgs("ENG-001").error).toContain("Usage: /recommend")
  })

  it("rejects an unknown option", () => {
    expect(parseRecommendArgs("ENG-001 objective --bogus value").error).toContain("Unknown option")
  })

  it("parses an inline flag value and comma-separated lists", () => {
    const parsed = parseRecommendArgs(
      "ENG-002 check headers --capability=web_recon,http_probe --required-evidence=2",
    )
    expect(parsed.options?.capabilities).toEqual(["web_recon", "http_probe"])
    expect(parsed.options?.completion).toEqual({ requiredEvidenceCount: 2 })
  })
})

describe("recommendCommand wiring", () => {
  it("delegates to the runner with a validated recommendation shape", async () => {
    let captured: { engagementId: string; recommendation: unknown } | undefined
    const fakeRunner = {
      async submitRecommendation(engagementId: string, recommendation: unknown) {
        captured = { engagementId, recommendation }
        return { accepted: true, taskId: "task-abc" }
      },
    }
    const result = await recommendCommand("ENG-1", {
      objective: "verify the exposed admin route",
      source: "operator",
      capabilities: ["web_recon"],
      runner: fakeRunner as never,
    })
    expect(result.accepted).toBe(true)
    expect(result.taskId).toBe("task-abc")
    expect(captured?.engagementId).toBe("ENG-1")
    const rec = captured?.recommendation as Record<string, unknown>
    expect(rec.objective).toBe("verify the exposed admin route")
    expect(rec.source).toBe("operator")
    expect(rec.capabilities).toEqual(["web_recon"])
    // No execution-shaped fields are added.
    expect(rec).not.toHaveProperty("command")
    expect(rec).not.toHaveProperty("tool")
  })

  it("formats accepted, duplicate and rejected outcomes", () => {
    expect(formatRecommendResult({ accepted: true, taskId: "t1" })).toContain("accepted")
    expect(formatRecommendResult({ accepted: true, duplicate: true, taskId: "t1" })).toContain("duplicate")
    expect(formatRecommendResult({ accepted: false, code: "invalid_source", reason: "bad" })).toContain("rejected")
  })
})

describe("reconcile command", () => {
  it("rejects an unknown outcome without touching storage", async () => {
    const result = await reconcileCommand("ENG-1", "exec-1", "not_a_real_outcome" as never)
    expect(result.reconciled).toBe(false)
    expect(result.reason).toContain("unknown reconciliation outcome")
  })

  it("formats refused and confirmed outcomes", () => {
    expect(formatReconcileResult({ reconciled: false, reason: "none" })).toContain("refused")
    expect(
      formatReconcileResult({ reconciled: true, taskId: "t1", taskStatus: "READY" }),
    ).toContain("t1")
  })
})

describe("TUI slash commands", () => {
  it("registers /recommend and /reconcile with usage handlers", async () => {
    const { findArgusTuiCommand, getArgusTuiCommands } = await import(
      "../../../src/argus/tui-commands"
    )
    const names = getArgusTuiCommands().map((c) => c.name)
    expect(names).toContain("recommend")
    expect(names).toContain("reconcile")

    const recommend = findArgusTuiCommand("recommend")!
    expect(recommend.slashes).toEqual(["recommend"])
    expect(await recommend.handler("   ")).toContain("Usage: /recommend")

    const reconcile = findArgusTuiCommand("reconcile")!
    expect(reconcile.slashes).toEqual(["reconcile"])
    expect(await reconcile.handler("ENG-1")).toContain("Usage: /reconcile")
  })
})

describe("CLI command definitions", () => {
  it("exports recommend and reconcile commands", async () => {
    const { ArgusRecommendCommand, ArgusReconcileCommand } = await import("../../../src/argus/cli")
    expect(ArgusRecommendCommand.command).toBe("recommend <engagement-id>")
    expect(ArgusReconcileCommand.command).toBe("reconcile <engagement-id>")
  })
})
